//! Windows 11 theme detection, DWM dark titlebar, display refresh rate, and 1 ms high-FPS timer.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{DEVMODEW, ENUM_CURRENT_SETTINGS, EnumDisplaySettingsW};
use windows::Win32::Media::{TIMERR_NOERROR, timeBeginPeriod, timeEndPeriod};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    IsIconic, SPI_GETCLIENTAREAANIMATION, SW_RESTORE, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    SetForegroundWindow, ShowWindow, SystemParametersInfoW,
};
use windows::core::PCWSTR;

const PERSONALIZE_SUBKEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";

/// Returns `true` if Windows 11 is currently configured to use Dark Mode for apps.
#[must_use]
pub fn is_windows_dark_theme() -> bool {
    let subkey: Vec<u16> = OsStr::new(PERSONALIZE_SUBKEY)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let value_name: Vec<u16> = OsStr::new("AppsUseLightTheme")
        .encode_wide()
        .chain(Some(0))
        .collect();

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
        return true;
    }

    let mut apps_use_light: u32 = 1;
    let mut len = u32::try_from(size_of::<u32>()).unwrap_or(4);
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: `value_name` is null-terminated and `apps_use_light` holds 4 bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&raw mut kind),
            Some((&raw mut apps_use_light).cast::<u8>()),
            Some(&raw mut len),
        )
    };
    // SAFETY: `key` was opened above and is closed once.
    let _ = unsafe { RegCloseKey(key) };

    if status.is_ok() && kind == REG_DWORD {
        apps_use_light == 0
    } else {
        true
    }
}

/// Applies Windows 11 native immersive dark or light titlebar chrome (`DWMWA_USE_IMMERSIVE_DARK_MODE`).
pub fn set_window_dark_titlebar(hwnd_raw: isize, dark: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let enabled: i32 = i32::from(dark);
    // SAFETY: `hwnd` is a valid top-level window handle and `enabled` is a 4-byte Win32 BOOL.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const enabled).cast::<c_void>(),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
        )
    };
}

/// Queries the primary display's current refresh rate in Hz (falls back to `60` if unavailable).
#[must_use]
pub fn primary_monitor_refresh_hz() -> u32 {
    let mut devmode = DEVMODEW {
        dmSize: u16::try_from(size_of::<DEVMODEW>()).unwrap_or(0),
        ..DEVMODEW::default()
    };
    // SAFETY: `devmode.dmSize` is initialized to `size_of::<DEVMODEW>()` as required by Win32.
    let ok =
        unsafe { EnumDisplaySettingsW(PCWSTR::null(), ENUM_CURRENT_SETTINGS, &raw mut devmode) };
    if ok.as_bool() && devmode.dmDisplayFrequency >= 30 {
        devmode.dmDisplayFrequency
    } else {
        60
    }
}

/// Returns `true` if Windows client-area animations are enabled (opposite of reduced motion).
#[must_use]
pub fn are_windows_animations_enabled() -> bool {
    let mut enabled: i32 = 1;
    // SAFETY: `enabled` is a valid 4-byte Win32 BOOL buffer for `SPI_GETCLIENTAREAANIMATION`.
    let res = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some((&raw mut enabled).cast::<c_void>()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    if res.is_ok() { enabled != 0 } else { true }
}

/// Restores a minimized window if needed and brings it to the foreground.
pub fn bring_window_to_front(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    // SAFETY: `hwnd` is a non-null top-level window handle passed by the caller on the UI thread.
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
    }
}

/// RAII guard requesting 1 ms Windows multimedia timer resolution (`timeBeginPeriod(1)`).
///
/// Windows defaults to a 15.625 ms timer tick (~64 Hz), which caps `winit`'s frame throttle even on
/// 120/144/165/240 Hz monitors. Hold this guard while Twine's window is visible and drop it when
/// hidden to tray so idle power consumption stays at zero.
#[derive(Debug)]
pub struct HighResTimerGuard {
    active: bool,
}

impl HighResTimerGuard {
    /// Requests 1 ms OS timer granularity for high-refresh-rate UI animations.
    #[must_use]
    pub fn acquire() -> Self {
        // SAFETY: Standard Win32 multimedia timer period request; paired with `timeEndPeriod(1)` in Drop.
        let active = unsafe { timeBeginPeriod(1) == TIMERR_NOERROR };
        Self { active }
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Paired 1:1 with the successful `timeBeginPeriod(1)` call in `acquire()`.
            unsafe {
                let _ = timeEndPeriod(1);
            }
            self.active = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_animations_query_does_not_panic() {
        let _enabled = are_windows_animations_enabled();
    }

    #[test]
    fn bring_window_to_front_ignores_null_hwnd() {
        bring_window_to_front(0);
    }
}
