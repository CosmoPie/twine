//! Live running Windows 11 `.exe` process enumeration for per-app routing rules.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use twine_core::runtime::{ProcessEnumerator, RunningProcess};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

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

/// Discovers installed Windows `.exe` paths for closed applications via fast Registry lookups:
/// 1. `HKCU`/`HKLM` `App Paths`
/// 2. `HKCU`/`HKLM` `Uninstall` (`DisplayIcon` and `InstallLocation`, including Squirrel `app-*` dirs)
/// 3. `HKCU` `MuiCache` (`.FriendlyAppName` entries)
///
/// Every returned entry maps a lowercase `.exe` filename to an existing file on disk (`is_file()`).
#[must_use]
pub fn discover_installed_exe_paths() -> HashMap<String, PathBuf> {
    let mut found: HashMap<String, PathBuf> = HashMap::new();

    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        scan_app_paths(
            hive,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            &mut found,
        );
    }

    for (hive, subkey) in [
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ] {
        scan_uninstall_keys(hive, subkey, &mut found);
    }

    scan_muicache(&mut found);
    found
}

/// Parses a Windows `DisplayIcon` registry string into an executable path, stripping quotes and icon indices.
#[must_use]
pub fn parse_display_icon_exe(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split_once('"').map_or(rest, |(p, _)| p)
    } else if let Some((left, right)) = trimmed.rsplit_once(',') {
        let idx = right.trim();
        if !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit() || c == '-') {
            left.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let expanded = expand_env_vars(path_part.trim());
    let path = PathBuf::from(expanded);
    has_exe_extension(&path).then_some(path)
}

/// Parses a `MuiCache` value name (e.g. `C:\Apps\Telegram.exe.FriendlyAppName`) into an `.exe` path.
#[must_use]
pub fn parse_muicache_exe_key(name: &str) -> Option<PathBuf> {
    let base = name.strip_suffix(".FriendlyAppName")?;
    let path = PathBuf::from(base.trim());
    has_exe_extension(&path).then_some(path)
}

fn has_exe_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn insert_if_exe_exists(found: &mut HashMap<String, PathBuf>, path: PathBuf) {
    if !has_exe_extension(&path) || !path.is_file() {
        return;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let lower = name.to_ascii_lowercase();
    found.entry(lower).or_insert(path);
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn expand_env_vars(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty()
                && let Ok(val) = std::env::var(var_name)
            {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn open_reg_key(root: HKEY, subkey: &str) -> Option<HKEY> {
    let wide = to_wide(subkey);
    let mut key = HKEY::default();
    // SAFETY: `wide` is null-terminated UTF-16 and `key` receives the opened handle.
    let status =
        unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &raw mut key) };
    status.is_ok().then_some(key)
}

fn close_reg_key(key: HKEY) {
    // SAFETY: Handle was opened via `RegOpenKeyExW` and is closed once.
    let _ = unsafe { RegCloseKey(key) };
}

fn query_reg_string(key: HKEY, name: Option<&str>) -> Option<String> {
    let wide_name = name.map(to_wide);
    let name_ptr = wide_name
        .as_ref()
        .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let mut len: u32 = 0;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: First call queries required byte size.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_ptr,
            None,
            Some(&raw mut kind),
            None,
            Some(&raw mut len),
        )
    };
    if status.is_err() || (kind != REG_SZ && kind != REG_EXPAND_SZ) || len < 2 {
        return None;
    }
    let mut buf = vec![0u16; (len as usize).div_ceil(2)];
    // SAFETY: `buf` holds at least `len` bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_ptr,
            None,
            Some(&raw mut kind),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&raw mut len),
        )
    };
    if status.is_err() || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return None;
    }
    let units = (len as usize / size_of::<u16>()).min(buf.len());
    let slice = &buf[..units];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

fn scan_app_paths(root: HKEY, subkey: &str, found: &mut HashMap<String, PathBuf>) {
    let Some(parent) = open_reg_key(root, subkey) else {
        return;
    };
    let mut name_buf = vec![0u16; 260];
    let mut idx = 0u32;
    loop {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
        // SAFETY: Valid open registry key and properly sized output buffer.
        let status = unsafe {
            RegEnumKeyExW(
                parent,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &raw mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if status.is_err() {
            break;
        }
        idx += 1;
        let child_name = String::from_utf16_lossy(&name_buf[..(name_len as usize)]);
        if !child_name.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        if let Some(child_key) = open_reg_key(parent, &child_name) {
            if let Some(raw_path) = query_reg_string(child_key, None) {
                let cleaned = expand_env_vars(raw_path.trim().trim_matches('"'));
                insert_if_exe_exists(found, PathBuf::from(cleaned));
            }
            close_reg_key(child_key);
        }
    }
    close_reg_key(parent);
}

fn scan_uninstall_keys(root: HKEY, subkey: &str, found: &mut HashMap<String, PathBuf>) {
    let Some(parent) = open_reg_key(root, subkey) else {
        return;
    };
    let mut name_buf = vec![0u16; 260];
    let mut idx = 0u32;
    loop {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
        // SAFETY: Valid open registry key and properly sized output buffer.
        let status = unsafe {
            RegEnumKeyExW(
                parent,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &raw mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if status.is_err() {
            break;
        }
        idx += 1;
        let child_name = String::from_utf16_lossy(&name_buf[..(name_len as usize)]);
        let Some(child_key) = open_reg_key(parent, &child_name) else {
            continue;
        };
        if let Some(icon_raw) = query_reg_string(child_key, Some("DisplayIcon"))
            && let Some(exe) = parse_display_icon_exe(&icon_raw)
        {
            insert_if_exe_exists(found, exe);
        }
        if let Some(loc_raw) = query_reg_string(child_key, Some("InstallLocation")) {
            let dir = PathBuf::from(expand_env_vars(loc_raw.trim().trim_matches('"')));
            if dir.is_dir() {
                scan_install_dir_for_exes(&dir, found);
            }
        }
        close_reg_key(child_key);
    }
    close_reg_key(parent);
}

fn scan_install_dir_for_exes(dir: &Path, found: &mut HashMap<String, PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut squirrel_dirs: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            insert_if_exe_exists(found, path);
        } else if path.is_dir()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("app-"))
        {
            squirrel_dirs.push(path);
        }
    }
    // Prefer newest Squirrel version directory (`app-1.0.9275` before older versions).
    squirrel_dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    if let Some(latest) = squirrel_dirs.first()
        && let Ok(sub_entries) = std::fs::read_dir(latest)
    {
        for entry in sub_entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                insert_if_exe_exists(found, path);
            }
        }
    }
}

fn scan_muicache(found: &mut HashMap<String, PathBuf>) {
    let Some(key) = open_reg_key(
        HKEY_CURRENT_USER,
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    ) else {
        return;
    };
    let mut name_buf = vec![0u16; 1024];
    let mut idx = 0u32;
    loop {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(1024);
        // SAFETY: Valid open registry key and properly sized output buffer.
        let status = unsafe {
            RegEnumValueW(
                key,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &raw mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if status.is_err() {
            break;
        }
        idx += 1;
        let val_name = String::from_utf16_lossy(&name_buf[..(name_len as usize)]);
        if let Some(exe) = parse_muicache_exe_key(&val_name) {
            insert_if_exe_exists(found, exe);
        }
    }
    close_reg_key(key);
}
