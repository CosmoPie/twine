//! Live running Windows 11 `.exe` process enumeration for per-app routing rules.

use std::collections::BTreeMap;
use std::path::PathBuf;

use twine_core::runtime::{ProcessEnumerator, RunningProcess};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use crate::error::WinError;

/// Enumerates running Windows 11 processes via `Toolhelp32` + `QueryFullProcessImageNameW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WinProcessEnumerator;

impl ProcessEnumerator for WinProcessEnumerator {
    type Error = WinError;

    fn list_running(&self) -> Result<Vec<RunningProcess>, Self::Error> {
        // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 takes a valid system process snapshot.
        let snapshot =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|source| {
                WinError::Win32 {
                    context: "CreateToolhelp32Snapshot",
                    source,
                }
            })?;

        let mut dedup: BTreeMap<String, RunningProcess> = BTreeMap::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(size_of::<PROCESSENTRY32W>())
                .expect("PROCESSENTRY32W fits in u32"),
            ..PROCESSENTRY32W::default()
        };

        // SAFETY: `snapshot` is a valid Toolhelp handle and `entry.dwSize` is initialized.
        let mut has_entry = unsafe { Process32FirstW(snapshot, &raw mut entry) }.is_ok();
        while has_entry {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]);

            if should_include_process(&exe_name) {
                let key = exe_name.to_ascii_lowercase();
                let resolved_path = query_process_path(entry.th32ProcessID);

                dedup
                    .entry(key)
                    .and_modify(|existing| {
                        if existing.path.is_none() && resolved_path.is_some() {
                            existing.path.clone_from(&resolved_path);
                        }
                    })
                    .or_insert_with(|| RunningProcess {
                        name: exe_name,
                        path: resolved_path,
                        android_package: None,
                    });
            }

            // SAFETY: Continuing iteration over the same valid `snapshot`.
            has_entry = unsafe { Process32NextW(snapshot, &raw mut entry) }.is_ok();
        }

        // SAFETY: `snapshot` is owned locally and closed once.
        let _ = unsafe { CloseHandle(snapshot) };

        Ok(dedup.into_values().collect())
    }
}

/// Lists PIDs of running processes whose full executable path canonicalizes to one of `targets`.
pub(crate) fn list_pids_matching_paths(targets: &[PathBuf]) -> Vec<u32> {
    if targets.is_empty() {
        return Vec::new();
    }
    // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 takes a valid system process snapshot.
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };

    let mut matched = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).expect("PROCESSENTRY32W fits in u32"),
        ..PROCESSENTRY32W::default()
    };

    // SAFETY: `snapshot` is a valid Toolhelp handle and `entry.dwSize` is initialized.
    let mut has_entry = unsafe { Process32FirstW(snapshot, &raw mut entry) }.is_ok();
    while has_entry {
        if let Some(path) = query_process_path(entry.th32ProcessID)
            && path.canonicalize().is_ok_and(|c| targets.contains(&c))
        {
            matched.push(entry.th32ProcessID);
        }
        // SAFETY: Continuing iteration over the same valid `snapshot`.
        has_entry = unsafe { Process32NextW(snapshot, &raw mut entry) }.is_ok();
    }

    // SAFETY: `snapshot` is owned locally and closed once.
    let _ = unsafe { CloseHandle(snapshot) };
    matched
}

fn should_include_process(name: &str) -> bool {
    let trimmed = name.trim();
    std::path::Path::new(trimmed)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn query_process_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` is safe for querying image path without elevation.
    let handle: HANDLE =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;

    let mut buf = vec![0u16; 1024];
    let mut len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `handle` is valid and `buf` holds `len` UTF-16 code units.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
    }
    .is_ok();

    // SAFETY: Close the locally opened process handle.
    let _ = unsafe { CloseHandle(handle) };

    if ok && len > 0 {
        let path = String::from_utf16_lossy(&buf[..(len as usize)]);
        Some(PathBuf::from(path))
    } else {
        None
    }
}
