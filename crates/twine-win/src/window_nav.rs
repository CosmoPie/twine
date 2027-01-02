//! Native Windows `HWND` subclass hook capturing mouse side buttons (`M4` Back / `M5` Forward)
//! across the entire Twine window, including over child buttons, inputs, titlebar, and scroll views.

use std::cell::Cell;
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateSolidBrush, DeleteObject, FillRect, HDC};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClientRect, WM_APPCOMMAND, WM_ENDSESSION, WM_ERASEBKGND, WM_HOTKEY, WM_NCDESTROY,
    WM_NCXBUTTONDOWN, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_XBUTTONDOWN,
};

const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
const PBT_APMRESUMESUSPEND: usize = 0x0007;

static NEXT_SUBCLASS_ID: AtomicUsize = AtomicUsize::new(0x5457_4E45); // "TWNE"
const XBUTTON1: u16 = 0x0001; // Mouse 4 (Back)
const XBUTTON2: u16 = 0x0002; // Mouse 5 (Forward)
const APPCOMMAND_BROWSER_BACKWARD: u16 = 1;
const APPCOMMAND_BROWSER_FORWARD: u16 = 2;
const FAPPCOMMAND_MASK: u16 = 0xF000;

/// Direction emitted when a mouse side button (`M4` / `M5`) is pressed inside Twine's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseNavButton {
    /// Mouse 4 (`XBUTTON1` / `APPCOMMAND_BROWSER_BACKWARD`) — Navigate back.
    Back,
    /// Mouse 5 (`XBUTTON2` / `APPCOMMAND_BROWSER_FORWARD`) — Navigate forward.
    Forward,
}

type NavCallback = Box<dyn Fn(MouseNavButton) + 'static>;
type SessionEndCallback = Box<dyn Fn() + 'static>;
type PowerResumeCallback = Box<dyn Fn() + 'static>;
type HotkeyCallback = Box<dyn Fn(i32) + 'static>;

#[allow(clippy::struct_field_names)]
struct HookState {
    on_nav: NavCallback,
    on_session_end: Option<SessionEndCallback>,
    on_power_resume: Option<PowerResumeCallback>,
    on_hotkey: Option<HotkeyCallback>,
    erase_bgr: Cell<u32>,
}

/// Decodes a Win32 `WM_XBUTTONDOWN`, `WM_NCXBUTTONDOWN`, or `WM_APPCOMMAND` message
/// into a [`MouseNavButton`] if it represents Mouse 4 (Back) or Mouse 5 (Forward).
#[must_use]
pub fn decode_nav_message(msg: u32, wparam: usize, lparam: isize) -> Option<MouseNavButton> {
    match msg {
        WM_XBUTTONDOWN | WM_NCXBUTTONDOWN => {
            let xbutton = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
            match xbutton {
                XBUTTON1 => Some(MouseNavButton::Back),
                XBUTTON2 => Some(MouseNavButton::Forward),
                _ => None,
            }
        }
        WM_APPCOMMAND => {
            let raw = u16::try_from((lparam >> 16) & 0xFFFF).unwrap_or(0);
            let cmd = raw & !FAPPCOMMAND_MASK;
            match cmd {
                APPCOMMAND_BROWSER_BACKWARD => Some(MouseNavButton::Back),
                APPCOMMAND_BROWSER_FORWARD => Some(MouseNavButton::Forward),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Guard owning the `SetWindowSubclass` hook attached to Twine's main `HWND`.
///
/// Uses an `Rc<HookState>` and unique monotonic subclass ID to guarantee safety against
/// re-entrant callback destruction, double-installs, and `HWND` reuse.
pub struct XButtonHook {
    hwnd: HWND,
    raw_hwnd: isize,
    subclass_id: usize,
    data_ptr: usize,
}

impl XButtonHook {
    /// Returns the raw `HWND` value this hook is attached to.
    #[must_use]
    pub const fn raw_hwnd(&self) -> isize {
        self.raw_hwnd
    }

    /// Updates the `WM_ERASEBKGND` canvas fill color (`0x00BBGGRR`) to prevent white flashes
    /// across theme/material switches, resizes, and tray restores.
    pub fn set_erase_color(&self, bgr: u32) {
        if self.data_ptr != 0 {
            let ptr = self.data_ptr as *const HookState;
            // SAFETY: `self.data_ptr` holds a live `Rc<HookState>` on the UI thread while `self` exists.
            unsafe {
                (*ptr).erase_bgr.set(bgr);
            }
        }
    }

    /// Installs a window-local M4/M5 (`WM_XBUTTONDOWN` / `WM_NCXBUTTONDOWN` / `WM_APPCOMMAND`) hook.
    ///
    /// Must be called on the UI thread that owns `hwnd_raw`, and dropped on that same thread.
    ///
    /// # Safety
    /// `hwnd_raw` must be a valid top-level window handle owned by the calling UI thread.
    #[must_use]
    pub unsafe fn install(
        hwnd_raw: isize,
        on_nav: impl Fn(MouseNavButton) + 'static,
    ) -> Option<Self> {
        // SAFETY: Caller upholds `hwnd_raw` invariants.
        unsafe { Self::install_with_session_cleanup(hwnd_raw, on_nav, None::<fn()>) }
    }

    /// Installs a window-local M4/M5 hook plus an optional `WM_ENDSESSION` cleanup callback.
    ///
    /// # Safety
    /// `hwnd_raw` must be a valid top-level window handle owned by the calling UI thread.
    #[must_use]
    pub unsafe fn install_with_session_cleanup(
        hwnd_raw: isize,
        on_nav: impl Fn(MouseNavButton) + 'static,
        on_session_end: Option<impl Fn() + 'static>,
    ) -> Option<Self> {
        // SAFETY: Caller upholds `hwnd_raw` invariants.
        unsafe {
            Self::install_full(
                hwnd_raw,
                on_nav,
                on_session_end,
                None::<fn()>,
                None::<fn(i32)>,
            )
        }
    }

    /// Installs the full subclass hook (M4/M5 nav, `WM_ENDSESSION`, `WM_POWERBROADCAST`, `WM_HOTKEY`).
    ///
    /// # Safety
    /// `hwnd_raw` must be a valid top-level window handle owned by the calling UI thread.
    #[must_use]
    pub unsafe fn install_full(
        hwnd_raw: isize,
        on_nav: impl Fn(MouseNavButton) + 'static,
        on_session_end: Option<impl Fn() + 'static>,
        on_power_resume: Option<impl Fn() + 'static>,
        on_hotkey: Option<impl Fn(i32) + 'static>,
    ) -> Option<Self> {
        if hwnd_raw == 0 {
            return None;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let subclass_id = NEXT_SUBCLASS_ID.fetch_add(1, Ordering::Relaxed);
        let state = Rc::new(HookState {
            on_nav: Box::new(on_nav),
            on_session_end: on_session_end.map(|f| Box::new(f) as SessionEndCallback),
            on_power_resume: on_power_resume.map(|f| Box::new(f) as PowerResumeCallback),
            on_hotkey: on_hotkey.map(|f| Box::new(f) as HotkeyCallback),
            erase_bgr: Cell::new(0x0017_1717),
        });
        let raw_ptr = Rc::into_raw(state) as usize;

        // SAFETY: `hwnd` is owned by the calling UI thread, `subclass_id` is unique,
        // and the `Rc` reference count keeps `HookState` alive across re-entrant callbacks.
        let ok = unsafe { SetWindowSubclass(hwnd, Some(subclass_proc), subclass_id, raw_ptr) };
        if ok.as_bool() {
            Some(Self {
                hwnd,
                raw_hwnd: hwnd_raw,
                subclass_id,
                data_ptr: raw_ptr,
            })
        } else {
            // SAFETY: Hook installation failed, reclaim our `Rc` immediately.
            unsafe {
                drop(Rc::from_raw(raw_ptr as *const HookState));
            }
            None
        }
    }
}

impl Drop for XButtonHook {
    fn drop(&mut self) {
        if self.data_ptr != 0 {
            // SAFETY: `self.subclass_id` is monotonically unique per hook instance and paired with
            // `subclass_proc`, so `RemoveWindowSubclass` can only detach this exact instance even
            // across double-installs or `HWND` reuse (returns `false` if `WM_NCDESTROY` already
            // detached and dropped it). Avoids `GetWindowSubclass`, which `comctl32.dll` v5.82
            // does not export by name when no Common Controls v6 manifest is embedded.
            unsafe {
                if RemoveWindowSubclass(self.hwnd, Some(subclass_proc), self.subclass_id).as_bool()
                {
                    drop(Rc::from_raw(self.data_ptr as *const HookState));
                }
            }
            self.data_ptr = 0;
        }
    }
}

/// Temporarily clones the `Rc<HookState>` stored in `ref_data` without consuming the subclass's
/// own reference, preventing Use-After-Free if a callback destroys the window re-entrantly.
unsafe fn clone_rc_from_ref(ref_data: usize) -> Option<Rc<HookState>> {
    if ref_data == 0 {
        return None;
    }
    let ptr = ref_data as *const HookState;
    // SAFETY: Caller guarantees `ref_data` is a live `Rc::into_raw` owned by the active subclass on the UI thread.
    unsafe {
        Rc::increment_strong_count(ptr);
        Some(Rc::from_raw(ptr))
    }
}

unsafe extern "system" fn subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uid_subclass: usize,
    ref_data: usize,
) -> LRESULT {
    if msg == WM_NCDESTROY && ref_data != 0 {
        // SAFETY: Window is being destroyed; detach and release the subclass's `Rc` reference.
        unsafe {
            if RemoveWindowSubclass(hwnd, Some(subclass_proc), uid_subclass).as_bool() {
                drop(Rc::from_raw(ref_data as *const HookState));
            }
            return DefSubclassProc(hwnd, msg, wparam, lparam);
        }
    }

    if let Some(state) = unsafe { clone_rc_from_ref(ref_data) } {
        if let Some(button) = decode_nav_message(msg, wparam.0, lparam.0) {
            (state.on_nav)(button);
            return LRESULT(1);
        }

        if msg == WM_QUERYENDSESSION {
            return LRESULT(1);
        }

        if msg == WM_ENDSESSION
            && wparam.0 != 0
            && let Some(cb) = &state.on_session_end
        {
            cb();
        }

        if msg == WM_POWERBROADCAST
            && (wparam.0 == PBT_APMRESUMEAUTOMATIC || wparam.0 == PBT_APMRESUMESUSPEND)
            && let Some(cb) = &state.on_power_resume
        {
            cb();
        }

        if msg == WM_ERASEBKGND {
            let hdc = HDC(wparam.0 as *mut c_void);
            if !hdc.is_invalid() {
                let mut rect = RECT::default();
                let color = COLORREF(state.erase_bgr.get());
                // SAFETY: `hwnd` and `hdc` are supplied by Windows during `WM_ERASEBKGND`.
                unsafe {
                    if GetClientRect(hwnd, &raw mut rect).is_ok() {
                        let brush = CreateSolidBrush(color);
                        if !brush.is_invalid() {
                            let _ = FillRect(hdc, &raw const rect, brush);
                            let _ = DeleteObject(brush.into());
                        }
                    }
                }
            }
            return LRESULT(1);
        }

        if msg == WM_HOTKEY {
            if let Some(cb) = &state.on_hotkey {
                let id = i32::try_from(wparam.0).unwrap_or(0);
                cb(id);
            }
            return LRESULT(0);
        }
    }

    // SAFETY: Pass all unhandled messages to the next subclass / default window procedure.
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_xbutton_and_appcommand_messages() {
        assert_eq!(
            decode_nav_message(WM_XBUTTONDOWN, usize::from(XBUTTON1) << 16, 0),
            Some(MouseNavButton::Back)
        );
        assert_eq!(
            decode_nav_message(WM_XBUTTONDOWN, usize::from(XBUTTON2) << 16, 0),
            Some(MouseNavButton::Forward)
        );
        assert_eq!(
            decode_nav_message(WM_NCXBUTTONDOWN, usize::from(XBUTTON1) << 16, 0),
            Some(MouseNavButton::Back)
        );
        let app_back =
            isize::try_from(u32::from(APPCOMMAND_BROWSER_BACKWARD | 0x8000) << 16).unwrap_or(0);
        let app_fwd =
            isize::try_from(u32::from(APPCOMMAND_BROWSER_FORWARD | 0x8000) << 16).unwrap_or(0);
        assert_eq!(
            decode_nav_message(WM_APPCOMMAND, 0, app_back),
            Some(MouseNavButton::Back)
        );
        assert_eq!(
            decode_nav_message(WM_APPCOMMAND, 0, app_fwd),
            Some(MouseNavButton::Forward)
        );
        assert_eq!(decode_nav_message(WM_XBUTTONDOWN, 0, 0), None);
    }
}
