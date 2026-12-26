//! System-wide global hotkey (`RegisterHotKey` / `UnregisterHotKey`) guard on Twine's main `HWND`.

use std::ffi::c_void;

use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
};

/// Well-known hotkey ID dispatched via `WM_HOTKEY` for Connect / Disconnect (`Ctrl+Alt+T`).
pub const TOGGLE_CONNECT_HOTKEY_ID: i32 = 0x5457;
const VK_T: u32 = 0x54;

/// RAII guard owning a registered global hotkey attached to Twine's top-level window.
pub struct GlobalHotkeyGuard {
    hwnd: HWND,
    id: i32,
}

impl GlobalHotkeyGuard {
    /// Registers `Ctrl+Alt+T` as a system-wide Connect/Disconnect toggle.
    #[must_use]
    pub fn register_toggle_connect(hwnd_raw: isize) -> Option<Self> {
        if hwnd_raw == 0 {
            return None;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let mods: HOT_KEY_MODIFIERS = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
        // SAFETY: Valid top-level window owned by calling UI thread.
        let ok = unsafe { RegisterHotKey(Some(hwnd), TOGGLE_CONNECT_HOTKEY_ID, mods, VK_T) };
        ok.is_ok().then_some(Self {
            hwnd,
            id: TOGGLE_CONNECT_HOTKEY_ID,
        })
    }
}

impl Drop for GlobalHotkeyGuard {
    fn drop(&mut self) {
        // SAFETY: Paired with `RegisterHotKey`.
        unsafe {
            let _ = UnregisterHotKey(Some(self.hwnd), self.id);
        }
    }
}
