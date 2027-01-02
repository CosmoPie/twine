//! Native Windows 11 system tray icon (`Shell_NotifyIconW`) and flyout window helpers.
//!
//! Replaces the rigid native Win32 `HMENU` with click callbacks so Twine can display a
//! custom-styled, theme-aware, scrollable Slint flyout popup positioned cleanly above
//! the taskbar, with Windows 11 native rounded corners and auto-dismiss on focus loss.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWM_WINDOW_CORNER_PREFERENCE, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, GetDC, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
    ReleaseDC,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    DefSubclassProc, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, RemoveWindowSubclass, SetWindowSubclass, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow,
    DispatchMessageW, GWL_EXSTYLE, GetCursorPos, GetMessageW, GetWindowLongPtrW, HICON,
    HWND_TOPMOST, ICONINFO, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE,
    SWP_NOZORDER, SWP_SHOWWINDOW, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos,
    TranslateMessage, WA_INACTIVE, WINDOW_EX_STYLE, WM_ACTIVATE, WM_APP, WM_CLOSE,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NCDESTROY, WM_RBUTTONUP, WNDCLASSW, WS_EX_APPWINDOW,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_OVERLAPPEDWINDOW,
};
use windows::core::{BOOL, PCWSTR};

const WM_TRAY_CALLBACK: u32 = WM_APP + 41;
const WM_TRAY_UPDATE: u32 = WM_APP + 42;
const FLYOUT_SUBCLASS_ID: usize = 0x5457_464C; // "TWFL"

/// Click events emitted by [`WinTrayIcon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayClickEvent {
    /// Left-click or double-click on the tray icon (restores/opens main window).
    LeftClick,
    /// Right-click on the tray icon at physical screen coordinates `(x, y)`.
    RightClick { x: i32, y: i32 },
}

struct PendingUpdate {
    rgba: Vec<u8>,
    tooltip: String,
    dirty: bool,
}

struct TrayThreadContext {
    pending: Arc<Mutex<PendingUpdate>>,
    on_event: Arc<dyn Fn(TrayClickEvent) + Send + Sync>,
    current_icon: Mutex<Option<HICON>>,
    taskbar_created_msg: u32,
}

/// Native Windows 11 system tray icon running on a lightweight dedicated Win32 message thread.
pub struct WinTrayIcon {
    hwnd_raw: Arc<AtomicIsize>,
    pending: Arc<Mutex<PendingUpdate>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl WinTrayIcon {
    /// Spawns the tray icon with an initial 32x32 RGBA icon and tooltip string.
    #[must_use]
    pub fn spawn(
        initial_rgba: Vec<u8>,
        initial_tooltip: String,
        on_event: impl Fn(TrayClickEvent) + Send + Sync + 'static,
    ) -> Self {
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let pending = Arc::new(Mutex::new(PendingUpdate {
            rgba: initial_rgba,
            tooltip: initial_tooltip,
            dirty: false,
        }));
        let on_event: Arc<dyn Fn(TrayClickEvent) + Send + Sync> = Arc::new(on_event);

        let hwnd_bg = Arc::clone(&hwnd_raw);
        let pending_bg = Arc::clone(&pending);
        let handle = thread::Builder::new()
            .name("twine-tray".to_owned())
            .spawn(move || {
                run_tray_message_loop(&hwnd_bg, pending_bg, on_event);
            })
            .ok();

        Self {
            hwnd_raw,
            pending,
            thread: Mutex::new(handle),
        }
    }

    /// Updates the 32x32 RGBA tray icon and hover tooltip (non-blocking, safe from any thread).
    pub fn update(&self, rgba: Vec<u8>, tooltip: impl Into<String>) {
        if let Ok(mut guard) = self.pending.lock() {
            guard.rgba = rgba;
            guard.tooltip = tooltip.into();
            guard.dirty = true;
        }
        let raw = self.hwnd_raw.load(Ordering::Acquire);
        if raw != 0 {
            let hwnd = HWND(raw as *mut c_void);
            // SAFETY: `hwnd` belongs to the running tray thread; `PostMessageW` is thread-safe.
            let _ = unsafe { PostMessageW(Some(hwnd), WM_TRAY_UPDATE, WPARAM(0), LPARAM(0)) };
        }
    }
}

impl Drop for WinTrayIcon {
    fn drop(&mut self) {
        let raw = self.hwnd_raw.swap(0, Ordering::AcqRel);
        if raw != 0 {
            let hwnd = HWND(raw as *mut c_void);
            // SAFETY: Requesting clean shutdown of the tray message window.
            let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
        }
        if let Ok(mut guard) = self.thread.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn run_tray_message_loop(
    hwnd_slot: &Arc<AtomicIsize>,
    pending: Arc<Mutex<PendingUpdate>>,
    on_event: Arc<dyn Fn(TrayClickEvent) + Send + Sync>,
) {
    let class_name = wide_null("TwineWinTrayHostClass");
    let taskbar_msg_name = wide_null("TaskbarCreated");

    // SAFETY: Standard Win32 module handle and class registration on this thread.
    let hinstance = unsafe { GetModuleHandleW(PCWSTR::null()) }.unwrap_or_default();
    let wc = WNDCLASSW {
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance.into(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..WNDCLASSW::default()
    };
    // SAFETY: `wc` references valid static function pointer and null-terminated `class_name`.
    let _ = unsafe { RegisterClassW(&raw const wc) };

    // SAFETY: Null-terminated UTF-16 message name.
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(PCWSTR(taskbar_msg_name.as_ptr())) };

    let ctx = Box::new(TrayThreadContext {
        pending,
        on_event,
        current_icon: Mutex::new(None),
        taskbar_created_msg,
    });
    let ctx_ptr = Box::into_raw(ctx);

    // SAFETY: Creates a hidden top-level message host window owned by this thread.
    let hwnd_res = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR::null(),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(hinstance.into()),
            None,
        )
    };
    let Ok(hwnd) = hwnd_res else {
        // SAFETY: Window creation failed; reclaim boxed context.
        unsafe { drop(Box::from_raw(ctx_ptr)) };
        return;
    };

    // Store context pointer in `GWLP_USERDATA` via `SetWindowLongPtrW`.
    // SAFETY: `hwnd` is valid and owned by this thread.
    unsafe {
        SetWindowLongPtrW(
            hwnd,
            windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ctx_ptr as isize,
        );
    }

    // Add initial tray icon.
    // SAFETY: `ctx_ptr` is alive for the entire message loop below.
    unsafe {
        add_or_modify_tray_icon(hwnd, &*ctx_ptr, true);
    }
    hwnd_slot.store(hwnd.0 as isize, Ordering::Release);

    let mut msg = MSG::default();
    // SAFETY: Standard Win32 message loop; check `.0 > 0` so error (`-1`) exits instead of looping forever.
    while unsafe { GetMessageW(&raw mut msg, None, 0, 0) }.0 > 0 {
        // SAFETY: Standard message dispatch.
        unsafe {
            let _ = TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }

    hwnd_slot.store(0, Ordering::Release);

    // SAFETY: Message loop exited (`WM_QUIT`); destroy any remaining HICON and free context.
    unsafe {
        let ctx = Box::from_raw(ctx_ptr);
        if let Ok(mut guard) = ctx.current_icon.lock()
            && let Some(hicon) = guard.take()
        {
            let _ = DestroyIcon(hicon);
        }
    }
}

unsafe fn add_or_modify_tray_icon(hwnd: HWND, ctx: &TrayThreadContext, add: bool) {
    let (rgba, tooltip) = {
        let Ok(mut guard) = ctx.pending.lock() else {
            return;
        };
        guard.dirty = false;
        (guard.rgba.clone(), guard.tooltip.clone())
    };

    let new_icon = rgba_to_hicon(&rgba, 32, 32);
    let old_icon = if let Ok(mut guard) = ctx.current_icon.lock() {
        let prev = *guard;
        if let Some(icon) = new_icon {
            *guard = Some(icon);
        }
        prev
    } else {
        None
    };

    let icon_to_use = new_icon.or(old_icon).unwrap_or_default();
    let mut nid = NOTIFYICONDATAW {
        cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        hIcon: icon_to_use,
        ..NOTIFYICONDATAW::default()
    };

    let tip_wide: Vec<u16> = OsStr::new(&tooltip).encode_wide().collect();
    let max_len = nid.szTip.len().saturating_sub(1);
    let mut copy_len = tip_wide.len().min(max_len);
    // Avoid splitting a UTF-16 surrogate pair at the 127-unit tooltip boundary.
    if copy_len > 0 && (0xD800..=0xDBFF).contains(&tip_wide[copy_len - 1]) {
        copy_len -= 1;
    }
    nid.szTip[..copy_len].copy_from_slice(&tip_wide[..copy_len]);
    nid.szTip[copy_len] = 0;

    let cmd = if add { NIM_ADD } else { NIM_MODIFY };
    // SAFETY: `nid` is initialized with `cbSize` and valid handles.
    let _ = unsafe { Shell_NotifyIconW(cmd, &raw const nid) };

    if new_icon.is_some()
        && let Some(prev) = old_icon
    {
        // SAFETY: `prev` is no longer referenced by `NOTIFYICONDATAW`.
        let _ = unsafe { DestroyIcon(prev) };
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Reading `GWLP_USERDATA` stored by `run_tray_message_loop`.
    let raw_ptr =
        unsafe { GetWindowLongPtrW(hwnd, windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA) };
    let ctx_opt = (raw_ptr != 0).then_some(raw_ptr as *const TrayThreadContext);

    if let Some(ctx_ptr) = ctx_opt {
        // SAFETY: `ctx_ptr` remains valid until after `GetMessageW` returns false.
        let ctx = unsafe { &*ctx_ptr };

        if msg == WM_TRAY_CALLBACK {
            let mouse_msg = u32::try_from(lparam.0 & 0xFFFF).unwrap_or(0);
            match mouse_msg {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    (ctx.on_event)(TrayClickEvent::LeftClick);
                }
                WM_RBUTTONUP => {
                    let mut pt = POINT::default();
                    // SAFETY: `pt` is a valid out-parameter.
                    let _ = unsafe { GetCursorPos(&raw mut pt) };
                    (ctx.on_event)(TrayClickEvent::RightClick { x: pt.x, y: pt.y });
                }
                _ => {}
            }
            return LRESULT(0);
        }

        if msg == WM_TRAY_UPDATE {
            // SAFETY: Called on tray thread with valid `hwnd` and `ctx`.
            unsafe { add_or_modify_tray_icon(hwnd, ctx, false) };
            return LRESULT(0);
        }

        if ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg {
            // Re-register tray icon after Explorer restart.
            // SAFETY: Called on tray thread with valid `hwnd` and `ctx`.
            unsafe { add_or_modify_tray_icon(hwnd, ctx, true) };
            return LRESULT(0);
        }
    }

    if msg == WM_CLOSE {
        let nid = NOTIFYICONDATAW {
            cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: hwnd,
            uID: 1,
            ..NOTIFYICONDATAW::default()
        };
        // SAFETY: Removes the tray icon cleanly before destroying the host window.
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &raw const nid) };
        // SAFETY: Destroys the hidden host window.
        let _ = unsafe { DestroyWindow(hwnd) };
        return LRESULT(0);
    }

    if msg == WM_NCDESTROY {
        // SAFETY: Terminates the tray thread's `GetMessageW` loop.
        unsafe { PostQuitMessage(0) };
        return LRESULT(0);
    }

    // SAFETY: Standard Win32 default window procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Converts a top-down 32-bit RGBA buffer (`width * height * 4` bytes) into a Win32 `HICON`.
fn rgba_to_hicon(rgba: &[u8], width: u32, height: u32) -> Option<HICON> {
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if rgba.len() < expected {
        return None;
    }

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).ok()?,
            biWidth: i32::try_from(width).ok()?,
            biHeight: -i32::try_from(height).ok()?, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..BITMAPINFOHEADER::default()
        },
        ..BITMAPINFO::default()
    };

    // SAFETY: Standard GDI DIB creation and icon assembly; all GDI handles are validated and freed before return.
    unsafe {
        let hdc = GetDC(None);
        if hdc.is_invalid() {
            return None;
        }
        let mut bits: *mut c_void = std::ptr::null_mut();
        let dib_res = CreateDIBSection(
            Some(hdc),
            &raw const bmi,
            DIB_RGB_COLORS,
            &raw mut bits,
            None,
            0,
        );
        // Always release `hdc` even when `CreateDIBSection` fails.
        let _ = ReleaseDC(None, hdc);
        let hbm_color = dib_res.ok()?;

        if bits.is_null() {
            let _ = DeleteObject(hbm_color.into());
            return None;
        }

        let dst = std::slice::from_raw_parts_mut(bits.cast::<u8>(), expected);
        for i in (0..expected).step_by(4) {
            dst[i] = rgba[i + 2]; // B
            dst[i + 1] = rgba[i + 1]; // G
            dst[i + 2] = rgba[i]; // R
            dst[i + 3] = rgba[i + 3]; // A
        }

        let hbm_mask = CreateBitmap(
            i32::try_from(width).ok()?,
            i32::try_from(height).ok()?,
            1,
            1,
            None,
        );
        if hbm_mask.is_invalid() {
            let _ = DeleteObject(hbm_color.into());
            return None;
        }
        let icon_info = ICONINFO {
            fIcon: BOOL(1),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&raw const icon_info).ok();
        let _ = DeleteObject(hbm_mask.into());
        let _ = DeleteObject(hbm_color.into());
        icon
    }
}

/// Configures a frameless Slint popup `HWND` as a Windows 11 tray flyout:
/// hidden from taskbar & Alt+Tab (`WS_EX_TOOLWINDOW | WS_EX_TOPMOST`), native rounded corners
/// with DWM hardware shadow (`DWMWCP_ROUND`), and matching dark/light chrome.
pub fn configure_tray_flyout_hwnd(hwnd_raw: isize, dark: bool) {
    configure_tray_flyout_hwnd_ex(hwnd_raw, dark, false);
}

/// Same as [`configure_tray_flyout_hwnd`] with explicit OLED black caption support.
pub fn configure_tray_flyout_hwnd_ex(hwnd_raw: isize, dark: bool, oled: bool) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let caption = crate::theme::canvas_color_bgr(dark, oled);
    // SAFETY: `hwnd` is a valid top-level Slint window handle on the UI thread.
    unsafe {
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let add_bits = isize::try_from(WS_EX_TOOLWINDOW.0 | WS_EX_TOPMOST.0).unwrap_or(0);
        let strip_bits = isize::try_from(WS_EX_APPWINDOW.0).unwrap_or(0);
        let new_ex = (ex | add_bits) & !strip_bits;
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);

        let dark_val: i32 = i32::from(dark);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark_val).cast::<c_void>(),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
        );

        let _ = DwmSetWindowAttribute(
            hwnd,
            windows::Win32::Graphics::Dwm::DWMWA_CAPTION_COLOR,
            (&raw const caption).cast::<c_void>(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
        );

        let corner: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast::<c_void>(),
            u32::try_from(size_of::<DWM_WINDOW_CORNER_PREFERENCE>()).unwrap_or(4),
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

/// Positions a tray flyout window cleanly above/below the taskbar near `(cursor_x, cursor_y)`
/// (clamped to the monitor's work area) and activates it so clicking outside dismisses it.
///
/// Returns `true` when anchored near the top edge (taskbar at top), or `false` when anchored
/// near the bottom edge (taskbar at bottom) so the reveal animation glides away from the taskbar.
#[must_use]
pub fn position_and_show_flyout(
    hwnd_raw: isize,
    cursor_x: i32,
    cursor_y: i32,
    phys_w: i32,
    phys_h: i32,
) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let pt = POINT {
        x: cursor_x,
        y: cursor_y,
    };

    // SAFETY: Queries the work area of the monitor nearest to `(cursor_x, cursor_y)`.
    let work = unsafe {
        let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: u32::try_from(size_of::<MONITORINFO>()).unwrap_or(0),
            ..MONITORINFO::default()
        };
        if GetMonitorInfoW(hmon, &raw mut mi).as_bool() {
            mi.rcWork
        } else {
            windows::Win32::Foundation::RECT {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            }
        }
    };

    let margin = 10;
    let max_x = (work.right - phys_w - margin).max(work.left + margin);
    let x = (cursor_x - phys_w / 2).clamp(work.left + margin, max_x);

    let mid_y = i32::midpoint(work.top, work.bottom);
    let anchored_top = cursor_y < mid_y;
    let raw_y = if anchored_top {
        work.top + margin
    } else {
        work.bottom - phys_h - margin
    };
    let max_y = (work.bottom - phys_h - margin).max(work.top + margin);
    let y = raw_y.clamp(work.top + margin, max_y);

    // SAFETY: Moves and shows the topmost flyout window and grants it foreground focus.
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOPMOST),
            x,
            y,
            phys_w,
            phys_h,
            SWP_SHOWWINDOW | SWP_NOOWNERZORDER,
        );
        let _ = SetForegroundWindow(hwnd);
    }
    anchored_top
}

type DismissCallback = Box<dyn Fn() + 'static>;

static NEXT_FLYOUT_SUBCLASS_ID: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(FLYOUT_SUBCLASS_ID);

/// Win32 `SetWindowSubclass` guard that invokes `on_dismiss` whenever the flyout window
/// loses activation (`WM_ACTIVATE` with `WA_INACTIVE`), hiding it cleanly like a native tray menu.
pub struct FlyoutDismissHook {
    hwnd: HWND,
    raw_hwnd: isize,
    subclass_id: usize,
    data_ptr: usize,
}

impl FlyoutDismissHook {
    /// Returns the raw `HWND` this hook is attached to.
    #[must_use]
    pub const fn raw_hwnd(&self) -> isize {
        self.raw_hwnd
    }

    /// Attaches the focus-loss dismiss hook to `hwnd_raw` on the UI thread.
    ///
    /// # Safety
    /// `hwnd_raw` must be a valid top-level window handle owned by the calling UI thread.
    #[must_use]
    pub unsafe fn install(hwnd_raw: isize, on_dismiss: impl Fn() + 'static) -> Option<Self> {
        if hwnd_raw == 0 {
            return None;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let subclass_id = NEXT_FLYOUT_SUBCLASS_ID.fetch_add(1, Ordering::Relaxed);
        let rc: std::rc::Rc<DismissCallback> = std::rc::Rc::new(Box::new(on_dismiss));
        let ptr = std::rc::Rc::into_raw(rc) as usize;
        // SAFETY: `hwnd` is valid and `Rc` refcount keeps callback alive across re-entrancy on the UI thread.
        let ok = unsafe { SetWindowSubclass(hwnd, Some(flyout_subclass_proc), subclass_id, ptr) };
        if ok.as_bool() {
            Some(Self {
                hwnd,
                raw_hwnd: hwnd_raw,
                subclass_id,
                data_ptr: ptr,
            })
        } else {
            // SAFETY: Subclass registration failed; reclaim `Rc`.
            unsafe { drop(std::rc::Rc::from_raw(ptr as *const DismissCallback)) };
            None
        }
    }
}

impl Drop for FlyoutDismissHook {
    fn drop(&mut self) {
        if self.data_ptr != 0 {
            // SAFETY: `self.subclass_id` is monotonically unique per hook instance and paired with
            // `flyout_subclass_proc`, so `RemoveWindowSubclass` can only detach this exact
            // instance (returns `false` if `WM_NCDESTROY` already detached and dropped it).
            // Avoids `GetWindowSubclass`, which `comctl32.dll` v5.82 does not export by name
            // when no Common Controls v6 manifest is embedded.
            unsafe {
                if RemoveWindowSubclass(self.hwnd, Some(flyout_subclass_proc), self.subclass_id)
                    .as_bool()
                {
                    drop(std::rc::Rc::from_raw(
                        self.data_ptr as *const DismissCallback,
                    ));
                }
            }
            self.data_ptr = 0;
        }
    }
}

unsafe extern "system" fn flyout_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uid_subclass: usize,
    ref_data: usize,
) -> LRESULT {
    if msg == WM_NCDESTROY && ref_data != 0 {
        // SAFETY: Detach before window destruction and drop the subclass's `Rc` reference.
        unsafe {
            if RemoveWindowSubclass(hwnd, Some(flyout_subclass_proc), uid_subclass).as_bool() {
                drop(std::rc::Rc::from_raw(ref_data as *const DismissCallback));
            }
            return DefSubclassProc(hwnd, msg, wparam, lparam);
        }
    }
    if msg == WM_ACTIVATE && (wparam.0 & 0xFFFF) == (WA_INACTIVE as usize) && ref_data != 0 {
        let ptr = ref_data as *const DismissCallback;
        // SAFETY: Clone the `Rc` before calling `cb()` so re-entrant destroy cannot UAF.
        let cb = unsafe {
            std::rc::Rc::increment_strong_count(ptr);
            std::rc::Rc::from_raw(ptr)
        };
        cb();
    }
    // SAFETY: Forward all messages to the original window procedure.
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}
