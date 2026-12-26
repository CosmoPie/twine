//! Minimal Win32 clipboard reader/writer (UTF-16 `CF_UNICODETEXT`) with bounded `GlobalSize` reads.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};

use crate::error::WinError;

const CF_UNICODETEXT: u32 = 13;
// Bounded scan up to 1M UTF-16 code units (further clamped by `GlobalSize`).
const MAX_CLIPBOARD_UNITS: usize = 1_048_576;

/// Copies UTF-8 text into the Windows clipboard as `CF_UNICODETEXT`.
pub fn copy_text_to_clipboard(text: &str) -> Result<(), WinError> {
    let wide: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let byte_len = wide.len() * size_of::<u16>();

    // SAFETY: Opening clipboard with `None` associates it with the current task.
    unsafe { OpenClipboard(None) }.map_err(|source| WinError::Win32 {
        context: "OpenClipboard",
        source,
    })?;

    let result: Result<(), WinError> = (|| {
        // SAFETY: Clipboard is open and owned by this thread.
        unsafe { EmptyClipboard() }.map_err(|source| WinError::Win32 {
            context: "EmptyClipboard",
            source,
        })?;

        // SAFETY: Allocate moveable global memory sized for null-terminated UTF-16 string.
        let hglobal: HGLOBAL =
            unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }.map_err(|source| WinError::Win32 {
                context: "GlobalAlloc",
                source,
            })?;

        // SAFETY: `hglobal` is a freshly allocated valid handle.
        let ptr_mem = unsafe { GlobalLock(hglobal) };
        if ptr_mem.is_null() {
            let err = windows::core::Error::from_win32();
            // SAFETY: `SetClipboardData` was not called, so we still own `hglobal`.
            let _ = unsafe { GlobalFree(Some(hglobal)) };
            return Err(WinError::Win32 {
                context: "GlobalLock",
                source: err,
            });
        }

        // SAFETY: `ptr_mem` has `byte_len` bytes capacity matching `wide`.
        unsafe {
            ptr::copy_nonoverlapping(wide.as_ptr(), ptr_mem.cast::<u16>(), wide.len());
            let _ = GlobalUnlock(hglobal);
        }

        // SAFETY: On success Windows takes ownership of `hglobal`; on failure we must free it.
        if let Err(source) = unsafe { SetClipboardData(CF_UNICODETEXT, Some(HANDLE(hglobal.0))) } {
            let _ = unsafe { GlobalFree(Some(hglobal)) };
            return Err(WinError::Win32 {
                context: "SetClipboardData",
                source,
            });
        }
        Ok(())
    })();

    // SAFETY: Always close the clipboard before returning.
    let _ = unsafe { CloseClipboard() };
    result
}

/// Reads UTF-8 text from the Windows clipboard (`CF_UNICODETEXT`), strictly bounded by `GlobalSize`.
pub fn read_text_from_clipboard() -> Result<String, WinError> {
    // SAFETY: Opening clipboard with `None` associates it with the current task.
    unsafe { OpenClipboard(None) }.map_err(|source| WinError::Win32 {
        context: "OpenClipboard",
        source,
    })?;

    let result: Result<String, WinError> = (|| {
        // SAFETY: Clipboard is open and owned by this thread; `CF_UNICODETEXT` yields an `HGLOBAL`.
        let handle =
            unsafe { GetClipboardData(CF_UNICODETEXT) }.map_err(|source| WinError::Win32 {
                context: "GetClipboardData",
                source,
            })?;
        let hglobal = HGLOBAL(handle.0);
        // SAFETY: Query actual allocation size before locking/reading so malformed buffers cannot OOB-read.
        let alloc_bytes = unsafe { GlobalSize(hglobal) };
        let max_units = (alloc_bytes / size_of::<u16>()).min(MAX_CLIPBOARD_UNITS);
        if max_units == 0 {
            return Ok(String::new());
        }

        // SAFETY: `hglobal` is owned by the clipboard while it remains open.
        let ptr_mem = unsafe { GlobalLock(hglobal) };
        if ptr_mem.is_null() {
            return Err(WinError::Win32 {
                context: "GlobalLock",
                source: windows::core::Error::from_win32(),
            });
        }

        let wide_ptr = ptr_mem.cast::<u16>();
        // SAFETY: `wide_ptr` is valid for at least `max_units` UTF-16 code units while locked.
        let text = unsafe {
            let slice = std::slice::from_raw_parts(wide_ptr, max_units);
            let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let decoded = String::from_utf16_lossy(&slice[..len]);
            let _ = GlobalUnlock(hglobal);
            decoded
        };
        Ok(text)
    })();

    // SAFETY: Always close the clipboard before returning.
    let _ = unsafe { CloseClipboard() };
    result
}
