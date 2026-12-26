//! Windows 11 System Proxy (`WinINet` / Registry) management with crash-safe backup & restoration.

use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use twine_core::runtime::SystemProxyAdapter;
use windows::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::core::PCWSTR;

use crate::error::WinError;

const INTERNET_SETTINGS_SUBKEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

const DEFAULT_BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

/// Snapshot of `WinINet` per-user proxy values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySnapshot {
    /// `ProxyEnable` DWORD (`0` = off, `1` = on).
    pub enable: u32,
    /// `ProxyServer` string, if present.
    pub server: Option<String>,
    /// `ProxyOverride` string, if present.
    pub override_list: Option<String>,
    /// `AutoConfigURL` (PAC script) string, if present.
    #[serde(default)]
    pub auto_config_url: Option<String>,
}

/// Manages Windows 11 per-user system proxy settings with automatic crash-recovery.
///
/// On `enable()`, snapshots the previous `WinINet` registry state into `sysproxy-backup.json`
/// (one tiny file written strictly on Connect) and removes it on `disable()`. If Twine
/// crashes or is killed forcefully, the `--proxy-guard` watchdog and `recover_if_dirty()`
/// restore the original settings immediately.
#[derive(Debug, Clone)]
pub struct WinSystemProxy {
    backup_path: PathBuf,
}

impl WinSystemProxy {
    /// Creates a new [`WinSystemProxy`] storing its crash-recovery snapshot inside `app_data_dir`.
    #[must_use]
    pub fn new(app_data_dir: impl Into<PathBuf>) -> Self {
        Self {
            backup_path: app_data_dir.into().join("sysproxy-backup.json"),
        }
    }

    /// Creates a [`WinSystemProxy`] pointing directly at an explicit backup file path.
    #[must_use]
    pub fn with_backup_path(backup_path: PathBuf) -> Self {
        Self { backup_path }
    }

    /// Returns the path to the transient `sysproxy-backup.json` crash-recovery snapshot.
    #[must_use]
    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    /// Reads the current `WinINet` proxy configuration from `HKCU` (read-only).
    pub fn read_current_state() -> Result<ProxySnapshot, WinError> {
        let key = open_internet_settings(KEY_READ)?;
        let snapshot = ProxySnapshot {
            enable: query_dword(key, "ProxyEnable").unwrap_or(0),
            server: query_sz(key, "ProxyServer"),
            override_list: query_sz(key, "ProxyOverride"),
            auto_config_url: query_sz(key, "AutoConfigURL"),
        };
        close_key(key);
        Ok(snapshot)
    }

    /// Restores Windows System Proxy during uninstallation ONLY if owned by Twine:
    /// - If `sysproxy-backup.json` exists, restores the exact pre-Twine snapshot and removes the backup.
    /// - Otherwise, if `ProxyEnable != 0` and `ProxyServer` points to a local loopback endpoint
    ///   (`127.0.0.1:*` / `localhost:*`), disables it cleanly without touching third-party proxies.
    ///
    /// Returns `Ok(true)` if registry settings were modified, `Ok(false)` if left untouched.
    pub fn reset_if_twine_owned(&self) -> Result<bool, WinError> {
        if self.backup_path.exists() {
            self.disable()?;
            return Ok(true);
        }
        let mut current = Self::read_current_state()?;
        if current.enable != 0
            && current
                .server
                .as_deref()
                .is_some_and(is_loopback_proxy_server)
        {
            current.enable = 0;
            current.server = None;
            Self::apply_state(&current)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Forcefully clears all `WinINet` proxy values (`ProxyEnable=0`, deletes `ProxyServer`,
    /// `ProxyOverride`, and `AutoConfigURL`) and removes Twine's backup file.
    pub fn force_reset_all(&self) -> Result<(), WinError> {
        Self::apply_state(&ProxySnapshot {
            enable: 0,
            server: None,
            override_list: None,
            auto_config_url: None,
        })?;
        let _ = fs::remove_file(&self.backup_path);
        Ok(())
    }

    fn apply_state(state: &ProxySnapshot) -> Result<(), WinError> {
        let key = open_internet_settings(KEY_WRITE)?;
        let result: Result<(), WinError> = (|| {
            set_dword(key, "ProxyEnable", state.enable)?;
            match &state.server {
                Some(val) => set_sz(key, "ProxyServer", val)?,
                None => delete_value_if_exists(key, "ProxyServer"),
            }
            match &state.override_list {
                Some(val) => set_sz(key, "ProxyOverride", val)?,
                None => delete_value_if_exists(key, "ProxyOverride"),
            }
            match &state.auto_config_url {
                Some(val) => set_sz(key, "AutoConfigURL", val)?,
                None => delete_value_if_exists(key, "AutoConfigURL"),
            }
            Ok(())
        })();
        close_key(key);
        result?;

        notify_wininet_refresh();
        Ok(())
    }
}

impl SystemProxyAdapter for WinSystemProxy {
    type Error = WinError;

    fn enable(&self, host: &str, port: u16) -> Result<(), Self::Error> {
        // Only capture original backup if we aren't already overriding the proxy.
        if !self.backup_path.exists() {
            let mut snapshot = Self::read_current_state()?;
            // Do not snapshot a stale disabled loopback entry left by a previous crash.
            if snapshot.enable == 0
                && snapshot
                    .server
                    .as_deref()
                    .is_some_and(|s| s.starts_with("127.0.0.1:") || s.starts_with("localhost:"))
            {
                snapshot.server = None;
            }
            if let Some(parent) = self.backup_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let data = serde_json::to_vec(&snapshot)?;
            fs::write(&self.backup_path, data)?;
        }

        let target = ProxySnapshot {
            enable: 1,
            server: Some(format!("{host}:{port}")),
            override_list: Some(DEFAULT_BYPASS_LIST.to_owned()),
            auto_config_url: None,
        };
        Self::apply_state(&target)
    }

    fn disable(&self) -> Result<(), Self::Error> {
        if self.backup_path.exists() {
            let content = fs::read_to_string(&self.backup_path)?;
            let mut restore =
                serde_json::from_str::<ProxySnapshot>(&content).unwrap_or(ProxySnapshot {
                    enable: 0,
                    server: None,
                    override_list: None,
                    auto_config_url: None,
                });
            // Never leave a disabled loopback ProxyServer string sitting in the registry.
            if restore.enable == 0
                && restore
                    .server
                    .as_deref()
                    .is_some_and(|s| s.starts_with("127.0.0.1:") || s.starts_with("localhost:"))
            {
                restore.server = None;
            }
            Self::apply_state(&restore)?;
            let _ = fs::remove_file(&self.backup_path);
            return Ok(());
        }

        // No backup file present; ensure ProxyEnable is 0 cleanly.
        let mut current = Self::read_current_state()?;
        if current.enable != 0 {
            current.enable = 0;
            if current
                .server
                .as_deref()
                .is_some_and(|s| s.starts_with("127.0.0.1:") || s.starts_with("localhost:"))
            {
                current.server = None;
            }
            Self::apply_state(&current)?;
        }
        Ok(())
    }

    fn recover_if_dirty(&self) -> Result<(), Self::Error> {
        if self.backup_path.exists() {
            self.disable()?;
        }
        Ok(())
    }
}

fn is_loopback_proxy_server(server: &str) -> bool {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Handles both `127.0.0.1:2080` and per-protocol lists like `http=127.0.0.1:2080;https=127.0.0.1:2080`.
    trimmed.split(';').all(|part| {
        let endpoint = part
            .trim()
            .split_once('=')
            .map_or(part.trim(), |(_, rhs)| rhs.trim())
            .to_ascii_lowercase();
        endpoint.starts_with("127.0.0.1:")
            || endpoint.starts_with("localhost:")
            || endpoint.starts_with("[::1]:")
    })
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn open_internet_settings(
    access: windows::Win32::System::Registry::REG_SAM_FLAGS,
) -> Result<HKEY, WinError> {
    let subkey = to_wide(INTERNET_SETTINGS_SUBKEY);
    let mut key = HKEY::default();
    // SAFETY: `subkey` is null-terminated UTF-16 and `key` receives the opened registry handle.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            access,
            &raw mut key,
        )
    };
    status.ok().map_err(|source| WinError::Win32 {
        context: "RegOpenKeyExW(Internet Settings)",
        source,
    })?;
    Ok(key)
}

fn close_key(key: HKEY) {
    // SAFETY: `key` was opened via `RegOpenKeyExW` and is closed once.
    let _ = unsafe { RegCloseKey(key) };
}

fn query_dword(key: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide(name);
    let mut value: u32 = 0;
    let mut len = u32::try_from(size_of::<u32>()).ok()?;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: `wname` is null-terminated; `value` has `len` bytes capacity.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&raw mut kind),
            Some((&raw mut value).cast::<u8>()),
            Some(&raw mut len),
        )
    };
    (status.is_ok() && kind == REG_DWORD).then_some(value)
}

fn query_sz(key: HKEY, name: &str) -> Option<String> {
    let wname = to_wide(name);
    let mut len: u32 = 0;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: Query required byte size first with `None` buffer.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&raw mut kind),
            None,
            Some(&raw mut len),
        )
    };
    if status.is_err() || kind != REG_SZ || len < 2 {
        return None;
    }

    let mut buf = vec![0u16; (len as usize).div_ceil(2)];
    // SAFETY: `buf` is allocated with at least `len` bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&raw mut kind),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&raw mut len),
        )
    };
    if status.is_err() || kind != REG_SZ {
        return None;
    }

    let valid_units = (len as usize / size_of::<u16>()).min(buf.len());
    let valid_slice = &buf[..valid_units];
    let end = valid_slice
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(valid_slice.len());
    Some(String::from_utf16_lossy(&valid_slice[..end]))
}

fn set_dword(key: HKEY, name: &str, value: u32) -> Result<(), WinError> {
    let wname = to_wide(name);
    let bytes = value.to_le_bytes();
    // SAFETY: `wname` is null-terminated UTF-16 and `bytes` is a 4-byte DWORD.
    unsafe {
        RegSetValueExW(
            key,
            PCWSTR(wname.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&bytes),
        )
    }
    .ok()
    .map_err(|source| WinError::Win32 {
        context: "RegSetValueExW(REG_DWORD)",
        source,
    })
}

fn set_sz(key: HKEY, name: &str, value: &str) -> Result<(), WinError> {
    let wname = to_wide(name);
    let wval = to_wide(value);
    // SAFETY: `wval` is a valid slice of `u16`; reinterpreting its byte span is valid for `REG_SZ`.
    let bytes = unsafe {
        std::slice::from_raw_parts(wval.as_ptr().cast::<u8>(), wval.len() * size_of::<u16>())
    };
    // SAFETY: `wname` and `wval` are null-terminated UTF-16 strings.
    unsafe { RegSetValueExW(key, PCWSTR(wname.as_ptr()), Some(0), REG_SZ, Some(bytes)) }
        .ok()
        .map_err(|source| WinError::Win32 {
            context: "RegSetValueExW(REG_SZ)",
            source,
        })
}

fn delete_value_if_exists(key: HKEY, name: &str) {
    let wname = to_wide(name);
    // SAFETY: `wname` is null-terminated UTF-16; missing values are ignored intentionally.
    let _ = unsafe { RegDeleteValueW(key, PCWSTR(wname.as_ptr())) };
}

fn notify_wininet_refresh() {
    // SAFETY: Passing `None` handle and null buffer with length 0 is the documented WinINet broadcast pattern.
    unsafe {
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_snapshot_deserializes_legacy_backup_without_pac() {
        let legacy = r#"{"enable":0,"server":"127.0.0.1:2080","override_list":null}"#;
        let parsed: ProxySnapshot = serde_json::from_str(legacy).expect("legacy backup");
        assert_eq!(parsed.enable, 0);
        assert_eq!(parsed.auto_config_url, None);
    }

    #[test]
    fn loopback_proxy_detector_ignores_external_proxies() {
        assert!(is_loopback_proxy_server("127.0.0.1:2080"));
        assert!(is_loopback_proxy_server("localhost:10808"));
        assert!(is_loopback_proxy_server(
            "http=127.0.0.1:2080;https=127.0.0.1:2080"
        ));
        assert!(!is_loopback_proxy_server("proxy.corp.example:8080"));
        assert!(!is_loopback_proxy_server(
            "http=127.0.0.1:2080;https=10.0.0.5:3128"
        ));
        assert!(!is_loopback_proxy_server(""));
    }
}
