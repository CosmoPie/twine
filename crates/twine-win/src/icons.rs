//! In-memory Windows executable icon extraction via thread-safe `ExtractIconExW`
//! (with `SHGetFileInfoW` fallback) + GDI `GetDIBits`.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, ReleaseDC,
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::UI::Shell::{
    ExtractIconExW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW,
};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};
use windows::core::PCWSTR;

/// Extracts the icon (prefers crisp 32x32 large icon) of a Windows `.exe` file directly into RGBA8 bytes in RAM.
#[must_use]
pub fn extract_exe_icon_rgba(path: &Path) -> Option<(u32, u32, Vec<u8>)> {
    if !path.is_file() {
        return None;
    }
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();

    // 1. Prefer ExtractIconExW — does not require COM initialization and is thread-safe.
    if let Some(hicon) = extract_via_extract_icon_ex(&wide) {
        let out = hicon_to_rgba(hicon);
        // SAFETY: Destroy extracted icon handle once.
        let _ = unsafe { DestroyIcon(hicon) };
        if out.is_some() {
            return out;
        }
    }

    // 2. Fallback to SHGetFileInfoW (large icon).
    let mut shfi = SHFILEINFOW::default();
    // SAFETY: `wide` is null-terminated UTF-16 and `shfi` is valid writable storage.
    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&raw mut shfi),
            u32::try_from(size_of::<SHFILEINFOW>()).unwrap_or(0),
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res == 0 || shfi.hIcon.is_invalid() {
        return None;
    }
    let out = hicon_to_rgba(shfi.hIcon);
    // SAFETY: Always destroy the extracted icon handle.
    let _ = unsafe { DestroyIcon(shfi.hIcon) };
    out
}

fn extract_via_extract_icon_ex(wide_path: &[u16]) -> Option<HICON> {
    let mut large = HICON::default();
    let mut small = HICON::default();
    // SAFETY: `wide_path` is null-terminated UTF-16; both output slots are valid storage.
    let count = unsafe {
        ExtractIconExW(
            PCWSTR(wide_path.as_ptr()),
            0,
            Some(&raw mut large),
            Some(&raw mut small),
            1,
        )
    };
    if count == 0 || count == u32::MAX {
        return None;
    }
    if !large.is_invalid() {
        if !small.is_invalid() {
            // SAFETY: Discard unused small icon handle.
            let _ = unsafe { DestroyIcon(small) };
        }
        return Some(large);
    }
    (!small.is_invalid()).then_some(small)
}

fn hicon_to_rgba(hicon: HICON) -> Option<(u32, u32, Vec<u8>)> {
    let mut icon_info = ICONINFO::default();
    // SAFETY: `hicon` is valid and owned by caller.
    let got_info = unsafe { GetIconInfo(hicon, &raw mut icon_info) }.is_ok();
    if !got_info {
        return None;
    }

    let mut out = None;
    if !icon_info.hbmColor.is_invalid() {
        let mut bm = BITMAP::default();
        // SAFETY: Querying bitmap dimensions of the icon's color bitmap.
        let got_bm = unsafe {
            GetObjectW(
                icon_info.hbmColor.into(),
                i32::try_from(size_of::<BITMAP>()).unwrap_or(0),
                Some((&raw mut bm).cast()),
            )
        } > 0;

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
    }

    // SAFETY: Release GDI bitmaps created by `GetIconInfo`.
    unsafe {
        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor.into());
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask.into());
        }
    }

    out
}
