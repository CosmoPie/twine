//! Windows 11 theme detection, DWM dark titlebar, display refresh rate, and 1 ms high-FPS timer.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::{COLORREF, HWND, RECT};
use windows::Win32::Graphics::Dwm::{
    DWMWA_CAPTION_COLOR, DWMWA_CLOAK, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    CreateSolidBrush, DEVMODEW, DeleteObject, ENUM_CURRENT_SETTINGS, EnumDisplaySettingsW,
    FillRect, GetDC, ReleaseDC,
};
use windows::Win32::Media::{TIMERR_NOERROR, timeBeginPeriod, timeEndPeriod};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClientRect, IsIconic, SPI_GETCLIENTAREAANIMATION, SW_RESTORE,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SetForegroundWindow, ShowWindow, SystemParametersInfoW,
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

/// Applies Windows 11 native immersive dark or light titlebar chrome (`DWMWA_USE_IMMERSIVE_DARK_MODE`)
/// and matches the caption color (`DWMWA_CAPTION_COLOR`) to Twine's canvas (`#171717` / `#F3F3F3`).
pub fn set_window_dark_titlebar(hwnd_raw: isize, dark: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let enabled: i32 = i32::from(dark);
    let caption_color: u32 = if dark { 0x0017_1717 } else { 0x00F3_F3F3 };
    // SAFETY: `hwnd` is a valid top-level window handle and both values are 4-byte Win32 scalars.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const enabled).cast::<c_void>(),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&raw const caption_color).cast::<c_void>(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
        );
    }
}

/// Cloaks or uncloaks a top-level window via DWM (`DWMWA_CLOAK`).
///
/// While cloaked, the window stays logically visible so the renderer initializes and draws
/// its first frame normally, while DWM hides it from screen — eliminating the white Win32 startup flash.
pub fn set_window_cloaked(hwnd_raw: isize, cloaked: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let value: i32 = i32::from(cloaked);
    // SAFETY: `hwnd` is a valid top-level window handle and `value` is a 4-byte Win32 BOOL.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK,
            (&raw const value).cast::<c_void>(),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
        )
    };
}

/// Immediately fills a window's client area with Twine's theme canvas (`#171717` dark / `#F3F3F3` light)
/// so the OS never displays an unpainted white rectangle before the first Slint frame presents.
pub fn paint_window_background(hwnd_raw: isize, dark: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let color = COLORREF(if dark { 0x0017_1717 } else { 0x00F3_F3F3 });
    let mut rect = RECT::default();
    // SAFETY: `hwnd` is a valid window handle; DC and solid brush are released before returning.
    unsafe {
        if GetClientRect(hwnd, &raw mut rect).is_err() {
            return;
        }
        let hdc = GetDC(Some(hwnd));
        if hdc.is_invalid() {
            return;
        }
        let brush = CreateSolidBrush(color);
        if !brush.is_invalid() {
            let _ = FillRect(hdc, &raw const rect, brush);
            let _ = DeleteObject(brush.into());
        }
        let _ = ReleaseDC(Some(hwnd), hdc);
    }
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
        set_window_cloaked(0, true);
        set_window_cloaked(0, false);
        paint_window_background(0, true);
    }
}
