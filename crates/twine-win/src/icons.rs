//! In-memory Windows executable icon extraction via `SHGetFileInfoW` + GDI `GetDIBits`.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, ReleaseDC,
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON, SHGetFileInfoW};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
use windows::core::PCWSTR;

/// Extracts the small icon (typically 16x16) of a Windows `.exe` file directly into RGBA8 bytes in RAM.
#[must_use]
pub fn extract_exe_icon_rgba(path: &Path) -> Option<(u32, u32, Vec<u8>)> {
    if !path.is_file() {
        return None;
    }
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
    let mut shfi = SHFILEINFOW::default();

    // SAFETY: `wide` is null-terminated UTF-16 and `shfi` is valid writable storage.
    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&raw mut shfi),
            u32::try_from(size_of::<SHFILEINFOW>()).unwrap_or(0),
            SHGFI_ICON | SHGFI_SMALLICON,
        )
    };
    if res == 0 || shfi.hIcon.is_invalid() {
        return None;
    }

    let mut icon_info = ICONINFO::default();
    // SAFETY: `shfi.hIcon` is valid and owned by us; destroyed before returning.
    let got_info = unsafe { GetIconInfo(shfi.hIcon, &raw mut icon_info) }.is_ok();
    if !got_info {
        // SAFETY: Always destroy the extracted icon handle.
        let _ = unsafe { DestroyIcon(shfi.hIcon) };
        return None;
    }

    let mut bm = BITMAP::default();
    // SAFETY: Querying bitmap dimensions of the icon's color bitmap.
    let got_bm = unsafe {
        GetObjectW(
            icon_info.hbmColor.into(),
            i32::try_from(size_of::<BITMAP>()).unwrap_or(0),
            Some((&raw mut bm).cast()),
        )
    } > 0;

    let mut out = None;
    if got_bm
        && bm.bmWidth > 0
        && bm.bmHeight > 0
        && bm.bmWidth <= 1024
        && bm.bmHeight <= 1024
        && let Ok(width) = u32::try_from(bm.bmWidth)
        && let Ok(height) = u32::try_from(bm.bmHeight)
        && let Some(byte_len) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
    {
        let mut bgra = vec![0u8; byte_len];
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(0),
                biWidth: bm.bmWidth,
                biHeight: -bm.bmHeight, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..BITMAPINFOHEADER::default()
            },
            ..BITMAPINFO::default()
        };

        // SAFETY: Reading icon pixels into owned BGRA buffer with valid DC.
        let copied = unsafe {
            let hdc = GetDC(None);
            if hdc.is_invalid() {
                0
            } else {
                let lines = GetDIBits(
                    hdc,
                    icon_info.hbmColor,
                    0,
                    height,
                    Some(bgra.as_mut_ptr().cast()),
                    &raw mut bmi,
                    DIB_RGB_COLORS,
                );
                let _ = ReleaseDC(None, hdc);
                lines
            }
        };

        if copied > 0 {
            // Convert BGRA -> RGBA and synthesize opaque alpha if all alpha bytes are zero.
            let has_alpha = bgra.as_chunks::<4>().0.iter().any(|p| p[3] != 0);
            for px in bgra.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
                if !has_alpha {
                    px[3] = 255;
                }
            }
            out = Some((width, height, bgra));
        }
    }

    // SAFETY: Release GDI bitmaps and icon handle created by `GetIconInfo` / `SHGetFileInfoW`.
    unsafe {
        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor.into());
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask.into());
        }
        let _ = DestroyIcon(shfi.hIcon);
    }

    out
}
