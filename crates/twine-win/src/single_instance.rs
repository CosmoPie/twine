//! Single-instance Named Mutex guard, hardened activation/deep-link IPC pipe, and HKCU URI scheme registration.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, GENERIC_WRITE, GetLastError, HANDLE,
    HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE,
    OPEN_EXISTING, PIPE_ACCESS_INBOUND, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::PCWSTR;

const MUTEX_NAME: &str = "Local\\TwineDesktopSingleInstance";
const DEEP_LINK_SCHEMES: &[&str] = &["twine", "vless", "happ"];
const MAX_PAYLOAD_BYTES: usize = 8192;

/// SDDL granting access ONLY to the Creator Owner (current user SID) and enforcing Medium Integrity
/// so remote clients, other users, and low-integrity sandboxed processes cannot inject deep links.
const UI_PIPE_SDDL: &str = "D:(A;;GA;;;OW)(A;;GA;;;SY)S:(ML;;NW;;;ME)";

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Returns a per-user scoped Named Pipe name to prevent cross-user squatting.
fn ui_pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    // FNV-1a 64-bit hash over `USERDOMAIN\USERNAME` so pipe name has no special chars or raw username.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in domain
        .bytes()
        .chain(std::iter::once(b'\\'))
        .chain(user.bytes())
    {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!(r"\\.\pipe\twine-ui-activate-{hash:016x}")
}

/// Holds the single-instance mutex and optional activation listener for the lifetime of the app.
pub struct SingleInstanceGuard {
    mutex: HANDLE,
    stop_flag: Arc<AtomicBool>,
}

impl SingleInstanceGuard {
    /// Attempts to acquire the single-instance mutex.
    /// Returns `None` if another instance of Twine is already running.
    #[must_use]
    pub fn acquire() -> Option<Self> {
        let name = wide(MUTEX_NAME);
        // SAFETY: `name` is null-terminated UTF-16.
        let handle = unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) }.ok()?;
        // SAFETY: Called immediately after `CreateMutexW`.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: Close the duplicate handle we just opened.
            let _ = unsafe { CloseHandle(handle) };
            return None;
        }
        Some(Self {
            mutex: handle,
            stop_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Starts a lightweight background thread listening for activation / deep-link payloads
    /// from secondary `twine.exe` invocations over a hardened per-session Named Pipe.
    pub fn spawn_listener(&self, on_message: impl Fn(String) + Send + Sync + 'static) {
        let pipe_name = wide(&ui_pipe_name());
        let sddl_wide = wide(UI_PIPE_SDDL);
        let stop = Arc::clone(&self.stop_flag);

        thread::Builder::new()
            .name("twine-single-instance".to_owned())
            .spawn(move || {
                let mut first_instance = true;
                while !stop.load(Ordering::Acquire) {
                    let Ok(pipe) = create_ui_pipe(&pipe_name, &sddl_wide, first_instance) else {
                        thread::sleep(std::time::Duration::from_millis(500));
                        continue;
                    };
                    first_instance = false;

                    // SAFETY: Wait for a secondary instance to connect.
                    let connected = unsafe { ConnectNamedPipe(pipe, None) };
                    let ready = match connected {
                        Ok(()) => true,
                        Err(err) => err.code() == ERROR_PIPE_CONNECTED.to_hresult(),
                    };
                    if !ready || stop.load(Ordering::Acquire) {
                        // SAFETY: Disconnect and close handle on shutdown.
                        let _ = unsafe { DisconnectNamedPipe(pipe) };
                        let _ = unsafe { CloseHandle(pipe) };
                        continue;
                    }

                    let mut buf = vec![0_u8; MAX_PAYLOAD_BYTES];
                    let mut read: u32 = 0;
                    // SAFETY: `buf` is valid for `buf.len()` bytes.
                    let ok = unsafe { ReadFile(pipe, Some(&mut buf), Some(&raw mut read), None) };
                    // SAFETY: Disconnect and close client handle.
                    let _ = unsafe { DisconnectNamedPipe(pipe) };
                    let _ = unsafe { CloseHandle(pipe) };

                    if ok.is_ok() && read > 0 {
                        let len = usize::try_from(read).unwrap_or(0).min(buf.len());
                        if let Ok(msg) = String::from_utf8(buf[..len].to_vec()) {
                            let trimmed = msg.trim().to_owned();
                            if trimmed == "ACTIVATE"
                                || trimmed == "QUIT"
                                || is_deep_link_arg(&trimmed)
                            {
                                on_message(trimmed);
                            }
                        }
                    }
                }
            })
            .ok();
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if !self.mutex.is_invalid() {
            // SAFETY: Owned mutex handle released once on drop.
            let _ = unsafe { CloseHandle(self.mutex) };
            self.mutex = HANDLE::default();
        }
    }
}

fn create_ui_pipe(
    pipe_name: &[u16],
    sddl_wide: &[u16],
    first_instance: bool,
) -> std::io::Result<HANDLE> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is null-terminated; on success `sd` is freed via `LocalFree`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &raw mut sd,
            None,
        )
    }
    .map_err(std::io::Error::other)?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    let mut open_mode = PIPE_ACCESS_INBOUND;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    // SAFETY: Creating a local byte-stream named pipe with explicit DACL and remote-client rejection.
    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_name.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            4,
            0,
            u32::try_from(MAX_PAYLOAD_BYTES).unwrap_or(8192),
            0,
            Some(&raw const sa),
        )
    };
    let err = (pipe == INVALID_HANDLE_VALUE).then(std::io::Error::last_os_error);

    // SAFETY: Free security descriptor after `CreateNamedPipeW`.
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };

    if let Some(e) = err { Err(e) } else { Ok(pipe) }
}

/// Sends an activation command or deep-link URI to the already-running Twine instance.
#[must_use]
pub fn forward_to_running_instance(payload: &str) -> bool {
    let pipe_name = wide(&ui_pipe_name());
    let flags = FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_ANONYMOUS.0);
    // SAFETY: Connecting as a short-lived anonymous client to our own per-session named pipe.
    let Ok(pipe) = (unsafe {
        CreateFileW(
            PCWSTR(pipe_name.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }) else {
        return false;
    };
    let bytes = payload.as_bytes();
    let max_len = bytes.len().min(MAX_PAYLOAD_BYTES);
    let mut written: u32 = 0;
    // SAFETY: Writing bounded slice to valid pipe handle.
    let ok = unsafe { WriteFile(pipe, Some(&bytes[..max_len]), Some(&raw mut written), None) };
    // SAFETY: Closing client pipe handle.
    let _ = unsafe { CloseHandle(pipe) };
    ok.is_ok()
}

/// Returns `true` if `twine://` deep-link handler is registered under `HKCU\Software\Classes`.
#[must_use]
pub fn are_uri_schemes_registered() -> bool {
    let subkey = wide("Software\\Classes\\twine");
    let mut key = HKEY::default();
    // SAFETY: `subkey` is null-terminated UTF-16.
    let ok = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &raw mut key,
        )
        .is_ok()
    };
    if ok {
        // SAFETY: `key` was opened above.
        let _ = unsafe { RegCloseKey(key) };
    }
    ok
}

fn set_reg_default(key: HKEY, val: &str) -> bool {
    let data = wide(val);
    let bytes: &[u8] =
        // SAFETY: UTF-16 slice has exact byte length `data.len() * 2`.
        unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
    // SAFETY: Setting unnamed default (`""`) string value.
    unsafe { RegSetValueExW(key, PCWSTR::null(), Some(0), REG_SZ, Some(bytes)).is_ok() }
}

fn command_targets_twine(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("twine.exe")
}

fn uri_scheme_command_points_to_twine(scheme: &str) -> bool {
    let subkey = wide(&format!(
        "Software\\Classes\\{scheme}\\shell\\open\\command"
    ));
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
    // SAFETY: Query default value (`PCWSTR::null()`) type and byte size.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR::null(),
            None,
            Some(&raw mut kind),
            None,
            Some(&raw mut len),
        )
    };
    if status.is_err() || !matches!(kind, REG_SZ | REG_EXPAND_SZ) || len < 2 {
        // SAFETY: `key` was opened above.
        let _ = unsafe { RegCloseKey(key) };
        return false;
    }

    let mut buf = vec![0u16; (len as usize).div_ceil(2)];
    // SAFETY: `buf` has capacity for at least `len` bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR::null(),
            None,
            Some(&raw mut kind),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&raw mut len),
        )
    };
    // SAFETY: `key` was opened above.
    let _ = unsafe { RegCloseKey(key) };
    if status.is_err() || !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return false;
    }

    let valid_units = (len as usize / size_of::<u16>()).min(buf.len());
    let valid_slice = &buf[..valid_units];
    let end = valid_slice
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(valid_slice.len());
    let cmd = String::from_utf16_lossy(&valid_slice[..end]);
    command_targets_twine(&cmd)
}

/// Registers or unregisters `twine://`, `vless://`, and `happ://` protocol handlers under `HKCU` (no UAC).
///
/// On unregister, `twine://` is always removed while `vless://` and `happ://` are removed ONLY if
/// their registered `shell\open\command` currently points to `twine.exe` (third-party apps are untouched).
#[must_use]
pub fn set_uri_schemes_registered(enabled: bool) -> bool {
    if !enabled {
        for &scheme in DEEP_LINK_SCHEMES {
            if scheme != "twine" && !uri_scheme_command_points_to_twine(scheme) {
                continue;
            }
            let path = wide(&format!("Software\\Classes\\{scheme}"));
            // SAFETY: Removing only our own per-user scheme subtree under HKCU.
            let _ = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr())) };
        }
        return true;
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    // Explicit `--deep-link` flag prevents URI payloads from being parsed as internal CLI flags
    // (such as `--proxy-guard`).
    let cmd = format!("\"{}\" --deep-link \"%1\"", exe.display());
    for scheme in DEEP_LINK_SCHEMES {
        let base_path = wide(&format!("Software\\Classes\\{scheme}"));
        let mut base_key = HKEY::default();
        // SAFETY: Creating per-user protocol key under HKCU.
        if unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(base_path.as_ptr()),
                Some(0),
                None,
                windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &raw mut base_key,
                None,
            )
        }
        .is_err()
        {
            return false;
        }
        let _ = set_reg_default(base_key, &format!("URL:Twine {scheme} Protocol"));
        let empty = wide("");
        let empty_bytes: &[u8] =
            // SAFETY: Valid UTF-16 null terminator.
            unsafe { std::slice::from_raw_parts(empty.as_ptr().cast::<u8>(), empty.len() * 2) };
        let url_proto = wide("URL Protocol");
        // SAFETY: Standard Windows URI scheme marker value.
        let _ = unsafe {
            RegSetValueExW(
                base_key,
                PCWSTR(url_proto.as_ptr()),
                Some(0),
                REG_SZ,
                Some(empty_bytes),
            )
        };
        // SAFETY: `base_key` opened above.
        let _ = unsafe { RegCloseKey(base_key) };

        let cmd_path = wide(&format!(
            "Software\\Classes\\{scheme}\\shell\\open\\command"
        ));
        let mut cmd_key = HKEY::default();
        // SAFETY: Creating command subkey under HKCU.
        if unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(cmd_path.as_ptr()),
                Some(0),
                None,
                windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &raw mut cmd_key,
                None,
            )
        }
        .is_ok()
        {
            let _ = set_reg_default(cmd_key, &cmd);
            // SAFETY: `cmd_key` opened above.
            let _ = unsafe { RegCloseKey(cmd_key) };
        }
    }
    true
}

/// Checks whether a CLI argument looks like a supported deep link URI.
#[must_use]
pub fn is_deep_link_arg(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    DEEP_LINK_SCHEMES
        .iter()
        .any(|s| lower.starts_with(&format!("{s}://")))
        || lower.starts_with("vmess://")
        || lower.starts_with("trojan://")
        || lower.starts_with("ss://")
        || lower.starts_with("hysteria2://")
        || lower.starts_with("hy2://")
        || lower.starts_with("tuic://")
}

/// Extracts payload from a `twine://import?url=...` wrapper or returns raw proxy URI.
#[must_use]
pub fn extract_deep_link_payload(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("twine://")
        .or_else(|| trimmed.strip_prefix("TWINE://"))
        && let Some(query_pos) = rest.find('?')
    {
        for pair in rest[query_pos + 1..].split('&') {
            if let Some(val) = pair
                .strip_prefix("url=")
                .or_else(|| pair.strip_prefix("uri="))
            {
                return percent_decode_simple(val);
            }
        }
    }
    if let Some(rest) = trimmed.strip_prefix("happ://add/") {
        return rest.to_owned();
    }
    trimmed.to_owned()
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_twine_and_happ_deep_links() {
        assert!(is_deep_link_arg(
            "twine://import?url=https%3A%2F%2Fexample.com%2Fsub"
        ));
        assert!(is_deep_link_arg("vless://uuid@host:443#DE"));
        assert!(!is_deep_link_arg("--minimized"));
        assert_eq!(
            extract_deep_link_payload("twine://import?url=https%3A%2F%2Fexample.com%2Fsub"),
            "https://example.com/sub"
        );
        assert_eq!(
            extract_deep_link_payload("happ://add/https://example.com/sub"),
            "https://example.com/sub"
        );
    }

    #[test]
    fn uri_scheme_query_does_not_panic() {
        let _ = are_uri_schemes_registered();
    }

    #[test]
    fn command_targets_twine_matches_only_twine_executable() {
        assert!(command_targets_twine(
            r#""C:\Program Files\Twine\twine.exe" --deep-link "%1""#
        ));
        assert!(command_targets_twine(r#""D:\Portable\TWINE.EXE" "%1""#));
        assert!(!command_targets_twine(
            r#""C:\Program Files\Happ\Happ.exe" "%1""#
        ));
        assert!(!command_targets_twine(""));
    }
}
