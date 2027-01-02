//! Windows 11 theme detection, DWM dark/OLED titlebar, Mica backdrop, zero-flash creation cloak,
//! display refresh rate, and 1 ms high-FPS timer.

use std::cell::Cell;
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWM_SYSTEMBACKDROP_TYPE, DWMSBT_MAINWINDOW, DWMSBT_NONE, DWMSBT_TABBEDWINDOW,
    DWMSBT_TRANSIENTWINDOW, DWMWA_CAPTION_COLOR, DWMWA_CLOAK, DWMWA_COLOR_DEFAULT,
    DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmExtendFrameIntoClientArea,
    DwmFlush, DwmSetWindowAttribute,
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
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::WindowsAndMessaging::{
    CBT_CREATEWNDW, CallNextHookEx, GetClientRect, HCBT_CREATEWND, HHOOK, IsIconic,
    SPI_GETCLIENTAREAANIMATION, SW_RESTORE, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SetForegroundWindow, SetWindowPos, SetWindowsHookExW,
    ShowWindow, SystemParametersInfoW, UnhookWindowsHookEx, WH_CBT, WS_CHILD,
};
use windows::core::PCWSTR;

const PERSONALIZE_SUBKEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";

thread_local! {
    static CLOAK_HOOK: Cell<isize> = const { Cell::new(0) };
    static CLOAK_DARK: Cell<bool> = const { Cell::new(true) };
    static CLOAK_OLED: Cell<bool> = const { Cell::new(false) };
    static CLOAK_MATERIAL: Cell<i32> = const { Cell::new(0) };
    static CLOAKED_HWND: Cell<isize> = const { Cell::new(0) };
}

/// Returns the Win32 `COLORREF` (`0x00BBGGRR`) matching Twine's theme canvas.
#[must_use]
pub const fn canvas_color_bgr(dark: bool, oled: bool) -> u32 {
    if oled {
        0x0000_0000 // #000000 OLED Black
    } else if dark {
        0x0016_1414 // #141416 Refined Dark
    } else {
        0x00F6_F4F3 // #F3F4F6 Architectural Light
    }
}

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
    set_window_material(hwnd_raw, 0, dark, false);
}

/// Applies Windows 11 immersive dark/light titlebar chrome, caption color, and optional Mica/Acrylic backdrop.
///
/// `material_idx`: `0 = Solid`, `1 = Mica`, `2 = Mica Alt`, `3 = Acrylic`.
pub fn set_window_material(hwnd_raw: isize, material_idx: i32, dark: bool, oled: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let enabled: i32 = i32::from(dark);
    let full_sheet = MARGINS {
        cxLeftWidth: -1,
        cxRightWidth: -1,
        cyTopHeight: -1,
        cyBottomHeight: -1,
    };
    let (backdrop, margins, caption_color): (DWM_SYSTEMBACKDROP_TYPE, MARGINS, u32) =
        match material_idx {
            1 => (DWMSBT_MAINWINDOW, full_sheet, DWMWA_COLOR_DEFAULT),
            2 => (DWMSBT_TABBEDWINDOW, full_sheet, DWMWA_COLOR_DEFAULT),
            3 => (DWMSBT_TRANSIENTWINDOW, full_sheet, DWMWA_COLOR_DEFAULT),
            _ => (
                DWMSBT_NONE,
                MARGINS {
                    cxLeftWidth: 0,
                    cxRightWidth: 0,
                    cyTopHeight: 0,
                    cyBottomHeight: 0,
                },
                canvas_color_bgr(dark, oled),
            ),
        };
    // SAFETY: `hwnd` is a valid top-level window handle and all values are plain Win32 scalars/structs.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const enabled).cast::<c_void>(),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&raw const backdrop).cast::<c_void>(),
            u32::try_from(size_of::<DWM_SYSTEMBACKDROP_TYPE>()).unwrap_or(4),
        );
        let _ = DwmExtendFrameIntoClientArea(hwnd, &raw const margins);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&raw const caption_color).cast::<c_void>(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
        );
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
        );
    }
}

/// Waits for DWM to finish composing the current frame (reduces flicker right before uncloaking).
pub fn dwm_flush() {
    // SAFETY: Standard DWM synchronization call with no pointers or preconditions.
    let _ = unsafe { DwmFlush() };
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

/// Immediately fills a window's client area with Twine's theme canvas so the OS never displays
/// an unpainted white rectangle before the first Slint frame presents.
pub fn paint_window_background(hwnd_raw: isize, dark: bool) {
    paint_window_background_ex(hwnd_raw, dark, false, false);
}

/// Fills a window's client area with the exact canvas color for Dark, OLED, Light, or Mica mode.
pub fn paint_window_background_ex(hwnd_raw: isize, dark: bool, oled: bool, mica: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let bgr = if mica {
        0x0000_0000
    } else {
        canvas_color_bgr(dark, oled)
    };
    let color = COLORREF(bgr);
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

/// Thread-local `WH_CBT` guard that cloaks newly created top-level windows *at birth*
/// (during `CreateWindowExW` -> `HCBT_CREATEWND`, before `ShowWindow` can ever composite
/// a white Win32 frame onto the screen).
pub struct CreateCloakGuard {
    hhook: Option<HHOOK>,
}

impl CreateCloakGuard {
    /// Installs the temporary creation cloak hook on the current UI thread.
    #[must_use]
    pub fn install(material_idx: i32, dark: bool, oled: bool) -> Self {
        CLOAK_DARK.with(|c| c.set(dark));
        CLOAK_OLED.with(|c| c.set(oled));
        CLOAK_MATERIAL.with(|c| c.set(material_idx));
        CLOAKED_HWND.with(|c| c.set(0));
        // SAFETY: Installs a thread-local `WH_CBT` hook targeting only the current UI thread.
        let tid = unsafe { GetCurrentThreadId() };
        let hhook = unsafe { SetWindowsHookExW(WH_CBT, Some(cbt_cloak_proc), None, tid) }.ok();
        if let Some(h) = hhook {
            CLOAK_HOOK.with(|c| c.set(h.0 as isize));
        }
        Self { hhook }
    }

    /// Returns the raw `HWND` captured and cloaked during creation, if any.
    #[must_use]
    pub fn captured_hwnd(&self) -> Option<isize> {
        let raw = CLOAKED_HWND.with(Cell::get);
        (raw != 0).then_some(raw)
    }
}

impl Drop for CreateCloakGuard {
    fn drop(&mut self) {
        if let Some(h) = self.hhook.take() {
            CLOAK_HOOK.with(|c| c.set(0));
            // SAFETY: Paired 1:1 with `SetWindowsHookExW` on the same UI thread.
            unsafe {
                let _ = UnhookWindowsHookEx(h);
            }
        }
    }
}

unsafe extern "system" fn cbt_cloak_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == i32::try_from(HCBT_CREATEWND).unwrap_or(3) && lparam.0 != 0 {
        let hwnd = HWND(wparam.0 as *mut c_void);
        // SAFETY: When `code == HCBT_CREATEWND`, `lparam` points to a valid `CBT_CREATEWNDW`.
        let is_child = unsafe {
            let cbt = &*(lparam.0 as *const CBT_CREATEWNDW);
            if cbt.lpcs.is_null() {
                true
            } else {
                let style = u32::try_from((*cbt.lpcs).style).unwrap_or(0);
                (style & WS_CHILD.0) != 0
            }
        };
        if !is_child {
            let dark = CLOAK_DARK.with(Cell::get);
            let oled = CLOAK_OLED.with(Cell::get);
            let material = CLOAK_MATERIAL.with(Cell::get);
            let raw = hwnd.0 as isize;
            set_window_cloaked(raw, true);
            set_window_material(raw, material, dark, oled);
            if CLOAKED_HWND.with(Cell::get) == 0 {
                CLOAKED_HWND.with(|c| c.set(raw));
            }
        }
    }
    let hook_raw = CLOAK_HOOK.with(Cell::get);
    let hhook = (hook_raw != 0).then_some(HHOOK(hook_raw as *mut c_void));
    // SAFETY: Standard Win32 hook chaining.
    unsafe { CallNextHookEx(hhook, code, wparam, lparam) }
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
    fn canvas_colors_match_themes() {
        assert_eq!(canvas_color_bgr(true, false), 0x0016_1414);
        assert_eq!(canvas_color_bgr(true, true), 0x0000_0000);
        assert_eq!(canvas_color_bgr(false, false), 0x00F6_F4F3);
    }

    #[test]
    fn bring_window_to_front_ignores_null_hwnd() {
        bring_window_to_front(0);
        set_window_cloaked(0, true);
        set_window_cloaked(0, false);
        set_window_material(0, 1, true, false);
        paint_window_background(0, true);
        paint_window_background_ex(0, true, true, false);
    }
}
