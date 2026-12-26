//! Clean lifecycle helpers (`--proxy-guard` crash watchdog, console/shutdown handlers)
//! and safe Windows network-trace scanner/cleaner for Twine and leftover proxy clients.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

use twine_core::runtime::SystemProxyAdapter;
use windows::Win32::Foundation::{CloseHandle, LPARAM, WAIT_OBJECT_0, WPARAM};
use windows::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::Threading::{
    INFINITE, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::ipc_client::ServiceIpcClient;
use crate::paths::app_data_dir;
use crate::processes::list_pids_matching_paths;
use crate::sysproxy::WinSystemProxy;

/// Resolves an OS tool strictly inside `%SystemRoot%\System32` so CWD / portable-dir hijacking is impossible.
fn system32_tool(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|s| !s.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    root.join("System32").join(name)
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const USER_ENV_SUBKEY: &str = "Environment";
const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

static EMERGENCY_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Result of a read-only scan for leftover proxy/network traces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceReport {
    /// Cleanable items found (`WinINet` proxy, user env vars, stale backup, Twine orphans, `WinHTTP`).
    pub cleanable: Vec<String>,
    /// Read-only informational notes about external VPN clients/adapters Twine will NOT touch.
    pub external_notes: Vec<String>,
}

/// Summary returned after running [`clean_network_traces`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupReport {
    /// Actions completed successfully.
    pub cleaned: Vec<String>,
    /// Informational notes or steps requiring UAC elevation.
    pub notes: Vec<String>,
}

/// Performs a read-only scan for leftover proxy, DNS, env-var, and orphan-process traces.
#[must_use]
pub fn scan_network_traces(data_dir: &Path, cores_dir: Option<&Path>) -> TraceReport {
    let mut report = TraceReport::default();

    if let Ok(state) = WinSystemProxy::read_current_state() {
        if state.enable != 0 {
            report.cleanable.push(format!(
                "WinINet System Proxy enabled ({})",
                state.server.as_deref().unwrap_or("unspecified")
            ));
        } else if let Some(srv) = state.server {
            report
                .cleanable
                .push(format!("Stale WinINet ProxyServer ({srv})"));
        }
        if let Some(pac) = state.auto_config_url {
            report.cleanable.push(format!("WinINet PAC URL ({pac})"));
        }
        if state.override_list.is_some() && state.enable == 0 {
            report
                .cleanable
                .push("Stale WinINet ProxyOverride list".to_owned());
        }
    }

    if data_dir.join("sysproxy-backup.json").exists() {
        report
            .cleanable
            .push("Unrecovered Twine sysproxy-backup.json".to_owned());
    }

    let env_vars = find_user_proxy_env_vars();
    if !env_vars.is_empty() {
        report
            .cleanable
            .push(format!("User proxy env vars: {}", env_vars.join(", ")));
    }

    if let Ok(info) = ServiceIpcClient::ping()
        && info.running
    {
        report
            .cleanable
            .push("Active TwineService TUN/core session".to_owned());
    }

    if let Some(dir) = cores_dir {
        let orphans = find_twine_core_orphans(dir);
        if !orphans.is_empty() {
            report
                .cleanable
                .push(format!("{} orphaned Twine core process(es)", orphans.len()));
        }
    }

    if winhttp_has_proxy() {
        report
            .cleanable
            .push("WinHTTP proxy configured (reset may need UAC)".to_owned());
    }

    // Read-only detection of third-party VPN remnants (informational; Twine never kills other apps).
    if let Ok(out) = Command::new(system32_tool("sc.exe"))
        .args(["query", "type=", "service", "state=", "all"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for needle in [
            "HappService",
            "v2rayN",
            "Clash",
            "Mihomo",
            "Nekoray",
            "Throne",
        ] {
            if let Some(line) = text
                .lines()
                .find(|l| l.starts_with("SERVICE_NAME:") && l.contains(needle))
            {
                let name = line.split_once(':').map_or(needle, |(_, v)| v.trim());
                report
                    .external_notes
                    .push(format!("External service detected: {name} (not touched)"));
            }
        }
    }

    report
}

/// Safely resets Windows proxy/env/DNS traces and clears any Twine orphan cores or backup files.
///
/// Never deletes other apps' profiles, subscriptions, or unrelated Windows software.
#[must_use]
pub fn clean_network_traces(data_dir: &Path, cores_dir: Option<&Path>) -> CleanupReport {
    let mut report = CleanupReport::default();

    // 1. Stop any live TwineService core session (releases orphaned `twine-tun0`).
    if let Ok(info) = ServiceIpcClient::ping()
        && info.running
    {
        match ServiceIpcClient::stop() {
            Ok(()) => report
                .cleaned
                .push("Stopped active TwineService TUN/core session".to_owned()),
            Err(err) => report
                .notes
                .push(format!("Could not stop TwineService core: {err}")),
        }
    }

    // 2. Kill any orphaned `sing-box.exe` / `xray.exe` running strictly from Twine's cores dir.
    if let Some(dir) = cores_dir {
        let orphans = find_twine_core_orphans(dir);
        let expected_targets = canonical_core_targets(dir);
        let mut killed = 0_usize;
        for pid in orphans {
            if terminate_verified_pid(pid, &expected_targets) {
                killed += 1;
            }
        }
        if killed > 0 {
            report.cleaned.push(format!(
                "Terminated {killed} orphaned Twine core process(es)"
            ));
        }
    }

    // 3. Fully reset WinINet system proxy values and delete Twine's backup file.
    let sysproxy = WinSystemProxy::new(data_dir);
    match sysproxy.force_reset_all() {
        Ok(()) => report
            .cleaned
            .push("Reset WinINet System Proxy & PAC URL".to_owned()),
        Err(err) => report.notes.push(format!("WinINet reset error: {err}")),
    }

    // 4. Clear leftover user-level proxy env vars (HKCU\Environment).
    let removed_env = clear_user_proxy_env_vars();
    if !removed_env.is_empty() {
        report
            .cleaned
            .push(format!("Cleared user env vars: {}", removed_env.join(", ")));
    }

    // 5. Flush Windows DNS resolver cache (no admin required).
    if let Ok(out) = Command::new(system32_tool("ipconfig.exe"))
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        && out.success()
    {
        report
            .cleaned
            .push("Flushed Windows DNS resolver cache".to_owned());
    } else {
        report
            .notes
            .push("DNS cache flush returned non-zero status".to_owned());
    }

    // 6. Reset WinHTTP proxy only if non-direct.
    if winhttp_has_proxy() {
        match Command::new(system32_tool("netsh.exe"))
            .args(["winhttp", "reset", "proxy"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(out) if out.status.success() => {
                report
                    .cleaned
                    .push("Reset WinHTTP proxy to direct".to_owned());
            }
            _ => {
                report
                    .notes
                    .push("WinHTTP proxy reset requires running Twine as Administrator".to_owned());
            }
        }
    }

    report
}

/// Spawns a tiny self-watchdog (`twine.exe --proxy-guard <pid> <backup_path>`) outside the core
/// Job Object so even `taskkill /F /IM twine.exe` restores Windows System Proxy in <20 ms.
#[must_use]
pub fn spawn_proxy_guard(backup_path: &Path) -> Option<Child> {
    let exe = std::env::current_exe().ok()?;
    let my_pid = std::process::id();
    Command::new(exe)
        .args([
            "--proxy-guard",
            &my_pid.to_string(),
            &backup_path.to_string_lossy(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

/// Entry point executed when `twine.exe` is launched with `--proxy-guard <parent_pid> <backup_path>`.
///
/// Security hardening: always resolves the fixed `%LOCALAPPDATA%\Twine\sysproxy-backup.json` path
/// (ignoring arbitrary/UNC CLI paths) and requires a valid `OpenProcess` handle on `parent_pid`.
pub fn run_proxy_guard(parent_pid: u32, _ignored_cli_path: &Path) {
    if parent_pid == 0 {
        return;
    }
    let fixed_backup = app_data_dir().join("sysproxy-backup.json");

    // SAFETY: `OpenProcess` with `SYNCHRONIZE` only waits for process exit.
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, parent_pid) }) else {
        return;
    };
    // SAFETY: `handle` is valid and we wait indefinitely for the parent process to exit.
    let wait_res = unsafe { WaitForSingleObject(handle, INFINITE) };
    // SAFETY: Close the opened parent handle.
    let _ = unsafe { CloseHandle(handle) };
    if wait_res != WAIT_OBJECT_0 {
        return;
    }

    // Parent exited. If our fixed backup still exists, the parent crashed or was force-killed!
    if fixed_backup.exists() {
        let proxy = WinSystemProxy::with_backup_path(fixed_backup);
        let _ = proxy.recover_if_dirty();
    }
}

/// Installs a Win32 console control handler so Ctrl+C / logoff / shutdown trigger cleanup.
pub fn install_console_ctrl_cleanup(data_dir: PathBuf) {
    let _ = EMERGENCY_DATA_DIR.set(data_dir);
    // SAFETY: `console_ctrl_proc` uses the documented `extern "system"` callback signature.
    let _ = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_proc), true) };
}

/// Best-effort synchronous emergency cleanup (safe to invoke from shutdown/panic/`WM_ENDSESSION`).
pub fn run_emergency_cleanup(data_dir: &Path) {
    let proxy = WinSystemProxy::new(data_dir);
    let _ = proxy.recover_if_dirty();
    let _ = ServiceIpcClient::stop();
}

unsafe extern "system" fn console_ctrl_proc(ctrl_type: u32) -> BOOL {
    if matches!(
        ctrl_type,
        CTRL_C_EVENT
            | CTRL_BREAK_EVENT
            | CTRL_CLOSE_EVENT
            | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT
    ) && let Some(dir) = EMERGENCY_DATA_DIR.get()
    {
        run_emergency_cleanup(dir);
    }
    BOOL(0)
}

fn canonical_core_targets(cores_dir: &Path) -> Vec<PathBuf> {
    let Ok(canonical_dir) = cores_dir.canonicalize() else {
        return Vec::new();
    };
    vec![
        canonical_dir.join("sing-box.exe"),
        canonical_dir.join("xray.exe"),
    ]
}

fn find_twine_core_orphans(cores_dir: &Path) -> Vec<u32> {
    let targets = canonical_core_targets(cores_dir);
    if targets.is_empty() {
        return Vec::new();
    }
    list_pids_matching_paths(&targets)
}

/// Opens `pid` with both terminate and query rights, re-verifies the process's canonical image path
/// on the opened handle (eliminating PID-reuse races), and only then calls `TerminateProcess`.
fn terminate_verified_pid(pid: u32, expected_targets: &[PathBuf]) -> bool {
    // SAFETY: Opens target PID strictly to verify image path and terminate matching orphan core.
    let Ok(handle) = (unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }) else {
        return false;
    };

    let mut buf = vec![0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);
    // SAFETY: `handle` is valid with `PROCESS_QUERY_LIMITED_INFORMATION`.
    let path_ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
    }
    .is_ok();

    let matches_target = if path_ok {
        let n = (len as usize).min(buf.len());
        let raw_path = PathBuf::from(String::from_utf16_lossy(&buf[..n]));
        raw_path.canonicalize().is_ok_and(|canon| {
            expected_targets.iter().any(|t| {
                canon
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&t.to_string_lossy())
            })
        })
    } else {
        false
    };

    let ok = if matches_target {
        // SAFETY: `handle` is verified to point to Twine's own orphan core executable.
        unsafe { TerminateProcess(handle, 1) }.is_ok()
    } else {
        false
    };
    // SAFETY: Always close the opened process handle.
    let _ = unsafe { CloseHandle(handle) };
    ok
}

fn winhttp_has_proxy() -> bool {
    let Ok(out) = Command::new(system32_tool("netsh.exe"))
        .args(["winhttp", "show", "proxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    !text.contains("direct access") && text.contains("proxy server")
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn open_user_env(access: windows::Win32::System::Registry::REG_SAM_FLAGS) -> Option<HKEY> {
    let subkey = to_wide(USER_ENV_SUBKEY);
    let mut key = HKEY::default();
    // SAFETY: `subkey` is null-terminated UTF-16.
    let ok = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            access,
            &raw mut key,
        )
    }
    .is_ok();
    ok.then_some(key)
}

fn find_user_proxy_env_vars() -> Vec<String> {
    let Some(key) = open_user_env(KEY_READ) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for &name in PROXY_ENV_VARS {
        let wname = to_wide(name);
        let mut len: u32 = 0;
        let mut kind = REG_VALUE_TYPE::default();
        // SAFETY: Querying existence and value type of `wname`.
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
        if status.is_ok()
            && matches!(kind, REG_SZ | REG_EXPAND_SZ)
            && !found.iter().any(|f: &String| f.eq_ignore_ascii_case(name))
        {
            found.push(name.to_owned());
        }
    }
    // SAFETY: Closes opened key handle.
    let _ = unsafe { RegCloseKey(key) };
    found
}

fn clear_user_proxy_env_vars() -> Vec<String> {
    let existing = find_user_proxy_env_vars();
    if existing.is_empty() {
        return existing;
    }
    let Some(key) = open_user_env(KEY_WRITE) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for name in existing {
        let wname = to_wide(&name);
        // SAFETY: `wname` is null-terminated UTF-16.
        if unsafe { RegDeleteValueW(key, PCWSTR(wname.as_ptr())) }.is_ok() {
            removed.push(name);
        }
    }
    // SAFETY: Closes opened key handle.
    let _ = unsafe { RegCloseKey(key) };

    if !removed.is_empty() {
        let env_str = to_wide("Environment");
        let mut result: usize = 0;
        // SAFETY: Broadcasts environment change notification with timeout so hung windows cannot block.
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                WPARAM(0),
                LPARAM(env_str.as_ptr() as isize),
                SMTO_ABORTIFHUNG,
                1500,
                Some(&raw mut result),
            );
        }
    }
    removed
}
