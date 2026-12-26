//! In-memory QR code decoding from image files (`GetOpenFileNameW`) or screen capture (GDI `BitBlt`).

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};
use windows::core::{PCWSTR, PWSTR};

use crate::error::WinError;

/// Opens a native Windows file dialog to pick a QR image file.
#[must_use]
pub fn pick_qr_image_file() -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 1024];
    let filter: Vec<u16> = "Image files\0*.png;*.jpg;*.jpeg;*.bmp;*.webp\0All files\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = OsStr::new("Select QR code image")
        .encode_wide()
        .chain(Some(0))
        .collect();

    let mut ofn = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(0),
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: u32::try_from(file_buf.len()).unwrap_or(0),
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..OPENFILENAMEW::default()
    };

    // SAFETY: `ofn` points to valid UTF-16 buffers kept alive during the modal call.
    let ok = unsafe { GetOpenFileNameW(&raw mut ofn) }.as_bool();
    if !ok {
        return None;
    }
    let end = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    (end > 0).then(|| PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
}

/// Decodes the first QR code found in an image file strictly in RAM.
pub fn decode_qr_from_file(path: &Path) -> Result<String, WinError> {
    let img = image::open(path)
        .map_err(|e| WinError::Io(std::io::Error::other(format!("Failed to open image: {e}"))))?;
    let gray = img.to_luma8();
    decode_luma_qr(gray.width(), gray.height(), gray.as_raw())
}

/// Captures the virtual desktop into RAM via GDI `BitBlt` and decodes the first QR code found.
pub fn decode_qr_from_screen() -> Result<String, WinError> {
    // SAFETY: Querying virtual screen bounds requires no special privileges.
    let (left, top, screen_w, screen_h) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    if screen_w <= 0 || screen_h <= 0 || screen_w > 32_768 || screen_h > 32_768 {
        return Err(WinError::Io(std::io::Error::other(
            "Unable to query valid screen dimensions",
        )));
    }

    let width = usize::try_from(screen_w).unwrap_or(0);
    let height = usize::try_from(screen_h).unwrap_or(0);
    let byte_len = width
        .checked_mul(height)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| WinError::Io(std::io::Error::other("Screen buffer size overflow")))?;
    let mut bgra = vec![0u8; byte_len];

    // SAFETY: Standard Win32 GDI desktop capture into an owned DIB buffer, validating and releasing all handles.
    unsafe {
        let hdc_screen = GetDC(None);
        if hdc_screen.is_invalid() {
            return Err(WinError::Io(std::io::Error::other("GetDC(None) failed")));
        }
        let hdc_mem = CreateCompatibleDC(Some(hdc_screen));
        if hdc_mem.is_invalid() {
            let _ = ReleaseDC(None, hdc_screen);
            return Err(WinError::Io(std::io::Error::other(
                "CreateCompatibleDC failed",
            )));
        }
        let hbm = CreateCompatibleBitmap(hdc_screen, screen_w, screen_h);
        if hbm.is_invalid() {
            let _ = DeleteDC(hdc_mem);
            let _ = ReleaseDC(None, hdc_screen);
            return Err(WinError::Io(std::io::Error::other(
                "CreateCompatibleBitmap failed",
            )));
        }
        let old = SelectObject(hdc_mem, hbm.into());
        let blt_ok = BitBlt(
            hdc_mem,
            0,
            0,
            screen_w,
            screen_h,
            Some(hdc_screen),
            left,
            top,
            SRCCOPY,
        )
        .is_ok();

        // MSDN precondition: `hbm` must NOT be selected into a DC when calling `GetDIBits`.
        let _ = SelectObject(hdc_mem, old);

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(0),
                biWidth: screen_w,
                biHeight: -screen_h, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..BITMAPINFOHEADER::default()
            },
            ..BITMAPINFO::default()
        };

        let lines = if blt_ok {
            GetDIBits(
                hdc_mem,
                hbm,
                0,
                u32::try_from(screen_h).unwrap_or(0),
                Some(bgra.as_mut_ptr().cast()),
                &raw mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        let _ = DeleteObject(hbm.into());
        let _ = DeleteDC(hdc_mem);
        let _ = ReleaseDC(None, hdc_screen);

        if !blt_ok || lines == 0 {
            return Err(WinError::Io(std::io::Error::other(
                "Screen capture failed (BitBlt/GetDIBits)",
            )));
        }
    }

    let mut luma = Vec::with_capacity(width.saturating_mul(height));
    for &[blue, green, red, _] in bgra.as_chunks::<4>().0 {
        let y_val = (u32::from(red) * 77 + u32::from(green) * 150 + u32::from(blue) * 29) >> 8;
        #[allow(clippy::cast_possible_truncation)]
        luma.push(y_val as u8);
    }

    decode_luma_qr(
        u32::try_from(screen_w).unwrap_or(0),
        u32::try_from(screen_h).unwrap_or(0),
        &luma,
    )
}

fn decode_luma_qr(width: u32, height: u32, luma: &[u8]) -> Result<String, WinError> {
    let w = usize::try_from(width).unwrap_or(0);
    let h = usize::try_from(height).unwrap_or(0);
    if w == 0 || h == 0 || luma.len() < w.saturating_mul(h) {
        return Err(WinError::Io(std::io::Error::other("Invalid image buffer")));
    }

    // 1. Original grayscale.
    if let Some(text) = try_rqrr(w, h, luma) {
        return Ok(text);
    }

    // 2. Contrast-binarized passes catch low-contrast gray-on-white QRs (e.g. Telegram Desktop
    //    surrounded by a dark theme where adaptive global thresholding gets skewed).
    let mut bin_buf = vec![0u8; luma.len()];
    for threshold in [210_u8, 175_u8, 130_u8] {
        for (dst, &src) in bin_buf.iter_mut().zip(luma.iter()) {
            *dst = if src < threshold { 0 } else { 255 };
        }
        if let Some(text) = try_rqrr(w, h, &bin_buf) {
            return Ok(text);
        }
    }

    // 3. Downscaled 2x passes (handles very large / high-DPI QR codes).
    if w >= 200 && h >= 200 {
        let (dw, dh, small) = downscale_2x(w, h, luma);
        if let Some(text) = try_rqrr(dw, dh, &small) {
            return Ok(text);
        }
        let mut small_bin = vec![0u8; small.len()];
        for threshold in [210_u8, 175_u8] {
            for (dst, &src) in small_bin.iter_mut().zip(small.iter()) {
                *dst = if src < threshold { 0 } else { 255 };
            }
            if let Some(text) = try_rqrr(dw, dh, &small_bin) {
                return Ok(text);
            }
        }
    }

    // 4. Downscaled 3x pass (handles huge 4K / multi-monitor captures).
    if w >= 600 && h >= 600 {
        let (dw, dh, small) = downscale_3x(w, h, luma);
        if let Some(text) = try_rqrr(dw, dh, &small) {
            return Ok(text);
        }
        let mut small_bin = vec![0u8; small.len()];
        for (dst, &src) in small_bin.iter_mut().zip(small.iter()) {
            *dst = if src < 200 { 0 } else { 255 };
        }
        if let Some(text) = try_rqrr(dw, dh, &small_bin) {
            return Ok(text);
        }
    }

    Err(WinError::Io(std::io::Error::other("No QR code detected")))
}

fn try_rqrr(width: usize, height: usize, luma: &[u8]) -> Option<String> {
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |col, row| {
        luma.get(row * width + col).copied().unwrap_or(255)
    });
    for grid in prepared.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn downscale_2x(width: usize, height: usize, luma: &[u8]) -> (usize, usize, Vec<u8>) {
    let dw = width / 2;
    let dh = height / 2;
    let mut out = Vec::with_capacity(dw * dh);
    for row in 0..dh {
        let r0 = (row * 2) * width;
        let r1 = r0 + width;
        for col in 0..dw {
            let c0 = col * 2;
            let sum = u32::from(luma[r0 + c0])
                + u32::from(luma[r0 + c0 + 1])
                + u32::from(luma[r1 + c0])
                + u32::from(luma[r1 + c0 + 1]);
            #[allow(clippy::cast_possible_truncation)]
            out.push((sum / 4) as u8);
        }
    }
    (dw, dh, out)
}

fn downscale_3x(width: usize, height: usize, luma: &[u8]) -> (usize, usize, Vec<u8>) {
    let dw = width / 3;
    let dh = height / 3;
    let mut out = Vec::with_capacity(dw * dh);
    for row in 0..dh {
        let base_r = row * 3;
        for col in 0..dw {
            let base_c = col * 3;
            let mut sum = 0_u32;
            for dr in 0..3 {
                let r_off = (base_r + dr) * width;
                for dc in 0..3 {
                    sum += u32::from(luma[r_off + base_c + dc]);
                }
            }
            #[allow(clippy::cast_possible_truncation)]
            out.push((sum / 9) as u8);
        }
    }
    (dw, dh, out)
}
