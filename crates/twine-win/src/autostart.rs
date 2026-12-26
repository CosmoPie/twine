//! Windows startup (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) management.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW,
};
use windows::core::PCWSTR;

const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const VALUE_NAME: &str = "Twine";

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Returns `true` if Twine is registered to start automatically with Windows (`REG_SZ` non-empty).
#[must_use]
pub fn is_autostart_enabled() -> bool {
    let subkey = wide(RUN_SUBKEY);
    let name = wide(VALUE_NAME);
    let mut key = HKEY::default();
    // SAFETY: `subkey` is null-terminated UTF-16.
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &raw mut key,
        )
    }
    .is_err()
    {
        return false;
    }
    let mut len: u32 = 0;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: Querying value type and size only with null buffer.
    let ok = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&raw mut kind),
            None,
            Some(&raw mut len),
        )
        .is_ok()
    };
    // SAFETY: `key` was opened above.
    let _ = unsafe { RegCloseKey(key) };
    ok && kind == REG_SZ && len > 2
}

/// Enables or disables starting Twine with Windows (`HKCU`, no UAC required).
#[must_use]
pub fn set_autostart(enabled: bool, start_minimized: bool) -> bool {
    let subkey = wide(RUN_SUBKEY);
    let name = wide(VALUE_NAME);
    let mut key = HKEY::default();
    // SAFETY: `subkey` is null-terminated UTF-16; `RegCreateKeyExW` handles missing `Run` keys cleanly.
    if unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &raw mut key,
            None,
        )
    }
    .is_err()
    {
        return false;
    }

    let ok = if enabled {
        let Ok(exe) = std::env::current_exe() else {
            // SAFETY: `key` was opened above.
            let _ = unsafe { RegCloseKey(key) };
            return false;
        };
        let cmd = if start_minimized {
            format!("\"{}\" --minimized", exe.display())
        } else {
            format!("\"{}\"", exe.display())
        };
        let value = wide(&cmd);
        let bytes: &[u8] =
            // SAFETY: UTF-16 slice has exact byte length `value.len() * 2`.
            unsafe { std::slice::from_raw_parts(value.as_ptr().cast::<u8>(), value.len() * 2) };
        // SAFETY: `key`, `name`, and `bytes` are valid for the duration of the call.
        unsafe { RegSetValueExW(key, PCWSTR(name.as_ptr()), Some(0), REG_SZ, Some(bytes)).is_ok() }
    } else {
        // SAFETY: Only treat `ERROR_FILE_NOT_FOUND` (already removed) as success; report real failures.
        let status = unsafe { RegDeleteValueW(key, PCWSTR(name.as_ptr())) };
        status.is_ok() || status == ERROR_FILE_NOT_FOUND
    };

    // SAFETY: `key` was opened above.
    let _ = unsafe { RegCloseKey(key) };
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_query_does_not_panic() {
        let _ = is_autostart_enabled();
    }
}
