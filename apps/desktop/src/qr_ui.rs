//! In-memory QR code bitmap renderer for Slint UI (zero disk writes).

use qrcode::{Color, QrCode};
use slint::{Rgba8Pixel, SharedPixelBuffer};

/// Renders `payload` as a crisp black-on-white QR code pixel buffer with a 4-module quiet zone.
///
/// Returns `SharedPixelBuffer` (which is `Send`) so it can be converted into a `slint::Image`
/// on the UI event loop thread.
#[must_use]
pub fn render_qr_buffer(payload: &str) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    let code = QrCode::new(payload.as_bytes()).ok()?;
    let modules = code.width();
    let quiet = 4_usize;
    let total_modules = modules + quiet * 2;
    let scale = (280 / total_modules).clamp(4, 10);
    let px_size = total_modules * scale;

    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(
        u32::try_from(px_size).ok()?,
        u32::try_from(px_size).ok()?,
    );
    let slice = buffer.make_mut_slice();
    slice.fill(Rgba8Pixel {
        r: 255,
        g: 255,
        b: 255,
        a: 255,
    });

    for y in 0..modules {
        for x in 0..modules {
            if code[(x, y)] == Color::Dark {
                let x0 = (x + quiet) * scale;
                let y0 = (y + quiet) * scale;
                for dy in 0..scale {
                    let row = (y0 + dy) * px_size;
                    for dx in 0..scale {
                        slice[row + x0 + dx] = Rgba8Pixel {
                            r: 18,
                            g: 18,
                            b: 18,
                            a: 255,
                        };
                    }
                }
            }
        }
    }

    Some(buffer)
}
