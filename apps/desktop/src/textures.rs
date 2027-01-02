//! Procedural in-memory textures (halftone dot matrix, radial gauge dial) and crisp circular
//! country flag icons (64×64 RGBA, zero disk assets, zero Unicode emoji tofu on Windows).

use std::cell::RefCell;
use std::collections::HashMap;

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

thread_local! {
    static FLAG_CACHE: RefCell<HashMap<String, Image>> = RefCell::new(HashMap::new());
}

/// Visual state for the central radial power dial texture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialState {
    Disconnected,
    Working,
    Connected,
}

/// Renders a razor-sharp 1:1 physical-pixel halftone tile strip (1 dot pitch wide) for the hero canvas.
///
/// Paired with `horizontal-tiling: ImageTiling.repeat` in Slint, resizing the window horizontally
/// costs 0 ms and never leaves empty gaps. Uses an integer physical dot pitch (`round(14 * scale)`)
/// so every dot aligns to the exact same pixel phase with zero bilinear blur, moiré, or stretching
/// at any Windows DPI scale (100%–250%). OLED mode uses softer dot alpha so `#000000` stays deep black.
/// Returns `(image, tile_logical_w, exact_logical_h)`.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn render_halftone_bg_ex(
    _logical_w: f32,
    logical_h: f32,
    scale_factor: f32,
    dark: bool,
    oled: bool,
) -> (Image, f32, f32) {
    let safe_scale = if scale_factor.is_finite() {
        scale_factor
    } else {
        1.0
    };
    let scale = safe_scale.clamp(1.0, 4.0);
    let height = (logical_h.max(200.0) * scale).round().clamp(200.0, 2160.0) as u32;

    let pitch_u = (14.0 * scale).round().max(10.0) as u32;
    let width = pitch_u;
    let pitch = pitch_u as f32;
    let half_pitch = pitch * 0.5;
    let max_radius = 1.85 * scale;

    // Pure neutral achromatic gray (neither warm nor cold) so it pairs cleanly with every accent.
    let (red, green, blue): (u8, u8, u8) = if dark { (228, 228, 228) } else { (40, 40, 40) };
    let peak_alpha: f32 = if oled {
        24.0
    } else if dark {
        38.0
    } else {
        28.0
    };

    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(width, height);
    let pixels = buffer.make_mut_slice();
    let pitch_usize = pitch_u as usize;
    let hf = height as f32;

    for row in 0..height {
        // Anchor the vertical dot lattice to the bottom edge so resizing never jumps dots.
        let dist_from_bottom_px = (height - 1 - row) as f32;
        let from_bottom = dist_from_bottom_px / hf;
        let grad = 1.0 - smoothstep(0.0, 0.64, from_bottom);
        let row_t = grad.powf(1.22);
        let radius = row_t * max_radius;

        let row_start = row as usize * pitch_usize;
        if radius < 0.25 {
            pixels[row_start..row_start + pitch_usize].fill(Rgba8Pixel::new(0, 0, 0, 0));
            continue;
        }

        let fy = (dist_from_bottom_px % pitch) - half_pitch;
        for col in 0..pitch_usize {
            let fx = (col as f32 + 0.5) - half_pitch;
            let d_dot = fx.hypot(fy);
            let coverage = smoothstep(radius + 0.55, radius - 0.45, d_dot);
            let alpha = (coverage * row_t * peak_alpha).clamp(0.0, 255.0) as u8;
            pixels[row_start + col] = Rgba8Pixel::new(red, green, blue, alpha);
        }
    }

    (
        Image::from_rgba8(buffer),
        pitch / scale,
        height as f32 / scale,
    )
}

fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = ((x - edge0) / (edge1 - edge0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Renders DPI-locked concentric halo rings (244 logical px) behind the central power button.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn render_dial_ticks(
    state: DialState,
    dark: bool,
    accent_rgb: (u8, u8, u8),
    scale_factor: f32,
) -> Image {
    let scale = scale_factor.clamp(1.0, 3.0);
    let size = (244.0 * scale).round() as u32;
    let cx = size as f32 * 0.5;
    let cy = size as f32 * 0.5;
    let r_scale = size as f32 / 244.0;

    let (active_r, active_g, active_b) = match state {
        DialState::Connected => accent_rgb,
        DialState::Working => (229, 154, 46), // Warm studio amber
        DialState::Disconnected => {
            if dark {
                (224, 224, 224)
            } else {
                (48, 48, 48)
            }
        }
    };

    let (glow_peak, ring1_alpha, ring2_alpha) = match state {
        DialState::Disconnected => {
            if dark {
                (20.0_f32, 34.0_f32, 18.0_f32)
            } else {
                (20.0_f32, 42.0_f32, 22.0_f32)
            }
        }
        DialState::Working => (50.0, 102.0, 40.0),
        DialState::Connected => (66.0, 132.0, 48.0),
    };

    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size, size);
    let pixels = buffer.make_mut_slice();

    let inner_start = 60.0 * r_scale;
    let inner_edge = 64.0 * r_scale;
    let outer_edge = 118.0 * r_scale;
    let collar_r = 84.0 * r_scale;
    let aura_r = 105.0 * r_scale;
    let band_lo = 66.0 * r_scale;
    let ring1_w = 1.15 * r_scale;
    let ring2_w = 0.95 * r_scale;

    for y in 0..size {
        let dy = (y as f32 + 0.5) - cy;
        for x in 0..size {
            let dx = (x as f32 + 0.5) - cx;
            let dist = dx.hypot(dy);

            let ambient = if (inner_start..=outer_edge).contains(&dist) {
                let t = ((dist - inner_edge) / (outer_edge - inner_edge)).clamp(0.0, 1.0);
                let falloff = (1.0 - t) * (1.0 - t);
                falloff * glow_peak
            } else {
                0.0
            };

            let d1 = (dist - collar_r).abs();
            let ring1 = ((ring1_w - d1) / ring1_w).clamp(0.0, 1.0) * ring1_alpha;

            let d2 = (dist - aura_r).abs();
            let ring2 = ((ring2_w - d2) / ring2_w).clamp(0.0, 1.0) * ring2_alpha;

            let band = if (band_lo..=collar_r).contains(&dist) {
                if state == DialState::Disconnected {
                    if dark { 11.0 } else { 8.0 }
                } else {
                    20.0
                }
            } else {
                0.0
            };

            let alpha = (ambient + band + ring1 + ring2).clamp(0.0, 255.0) as u8;
            pixels[(y * size + x) as usize] = Rgba8Pixel::new(active_r, active_g, active_b, alpha);
        }
    }

    Image::from_rgba8(buffer)
}

/// Returns a cached crisp 64×64 anti-aliased circular country flag icon (or minimal globe fallback).
///
/// Must be called on the UI thread (reuses the exact same `slint::Image` handle so `FemtoVG` keeps
/// one GPU texture per country across all refreshes and ping ticks).
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn render_country_flag(code: &str) -> Image {
    const SIZE: u32 = 64;
    let upper = code.trim().to_ascii_uppercase();
    let normalized = match upper.as_str() {
        "UK" => "GB",
        s if s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) => s,
        _ => "__GLOBE__",
    };
    if let Some(cached) = FLAG_CACHE.with(|cache| cache.borrow().get(normalized).cloned()) {
        return cached;
    }

    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(SIZE, SIZE);
    let pixels = buffer.make_mut_slice();
    let center = (SIZE as f32 - 1.0) * 0.5;
    let radius = 29.0_f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = x as f32;
            let fy = y as f32;
            let dx = fx - center;
            let dy = fy - center;
            let dist = dx.hypot(dy);
            if dist > radius + 1.0 {
                pixels[(y * SIZE + x) as usize] = Rgba8Pixel::new(0, 0, 0, 0);
                continue;
            }

            let u_norm = ((fx - (center - radius)) / (radius * 2.0)).clamp(0.0, 1.0);
            let v_norm = ((fy - (center - radius)) / (radius * 2.0)).clamp(0.0, 1.0);

            let (mut red, mut green, mut blue) = sample_flag(normalized, u_norm, v_norm);

            // Subtle inner bezel rim so white flags stand out cleanly on any surface.
            if dist > radius - 1.4 {
                let rim = ((dist - (radius - 1.4)) / 1.4).clamp(0.0, 1.0);
                red = lerp_u8(red, 255, rim * 0.20);
                green = lerp_u8(green, 255, rim * 0.20);
                blue = lerp_u8(blue, 255, rim * 0.20);
            }

            let alpha = ((radius + 0.7 - dist).clamp(0.0, 1.0) * 255.0) as u8;
            pixels[(y * SIZE + x) as usize] = Rgba8Pixel::new(red, green, blue, alpha);
        }
    }

    let img = Image::from_rgba8(buffer);
    FLAG_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .insert(normalized.to_owned(), img.clone());
    });
    img
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    let af = f32::from(a);
    let bf = f32::from(b);
    (af + (bf - af) * t.clamp(0.0, 1.0)) as u8
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::if_same_then_else
)]
fn sample_flag(code: &str, u: f32, v: f32) -> (u8, u8, u8) {
    const WHITE: (u8, u8, u8) = (244, 245, 248);
    const BLACK: (u8, u8, u8) = (28, 30, 34);
    const RED: (u8, u8, u8) = (212, 46, 52);
    const BLUE: (u8, u8, u8) = (24, 78, 168);
    const NAVY: (u8, u8, u8) = (22, 46, 110);
    const SKY: (u8, u8, u8) = (56, 148, 224);
    const GREEN: (u8, u8, u8) = (24, 142, 74);
    const YELLOW: (u8, u8, u8) = (244, 200, 36);
    const ORANGE: (u8, u8, u8) = (232, 118, 36);

    match code {
        // Nordic crosses
        "FI" => nordic_cross(u, v, WHITE, (0, 56, 148), None),
        "SE" => nordic_cross(u, v, (0, 106, 167), (254, 204, 0), None),
        "DK" => nordic_cross(u, v, (200, 16, 46), WHITE, None),
        "NO" => nordic_cross(u, v, (186, 12, 47), WHITE, Some((0, 32, 91))),
        "IS" => nordic_cross(u, v, (2, 82, 156), WHITE, Some((220, 30, 53))),

        // Horizontal tricolors & bicolors
        "NL" => h3(v, (174, 28, 40), WHITE, (33, 70, 139)),
        "LU" => h3(v, (234, 53, 53), WHITE, SKY),
        "DE" => h3(v, BLACK, (214, 38, 38), (248, 202, 24)),
        "AM" => h3(v, (217, 0, 18), (0, 51, 160), (242, 168, 0)),
        "RU" => h3(v, WHITE, (0, 57, 166), (213, 43, 30)),
        "AT" => h3(v, RED, WHITE, RED),
        "HU" => h3(v, (206, 41, 57), WHITE, (71, 112, 80)),
        "BG" => h3(v, WHITE, (0, 150, 110), (214, 38, 18)),
        "EE" => h3(v, (0, 114, 206), BLACK, WHITE),
        "LT" => h3(v, (253, 185, 19), (0, 106, 68), (193, 39, 45)),
        "LV" => {
            if (0.38..=0.62).contains(&v) {
                WHITE
            } else {
                (158, 48, 57)
            }
        }
        "UA" => h2(v, (0, 91, 187), (255, 213, 0)),
        "PL" => h2(v, WHITE, (220, 20, 60)),
        "BY" => h2(v, (210, 39, 48), (0, 138, 72)),
        "ID" => h2(v, (206, 17, 38), WHITE),
        "CZ" => {
            if u < (0.5 - (v - 0.5).abs()) * 1.15 {
                (17, 69, 126)
            } else {
                h2(v, WHITE, (215, 20, 26))
            }
        }
        "ES" => {
            if (0.26..=0.74).contains(&v) {
                (255, 196, 0)
            } else {
                (198, 11, 30)
            }
        }
        "AZ" => h3(v, (0, 181, 226), (239, 51, 64), (80, 158, 47)),
        "UZ" => h3(v, (0, 153, 181), WHITE, (30, 181, 58)),
        "KZ" => {
            if (u - 0.5).hypot(v - 0.5) < 0.16 {
                YELLOW
            } else {
                (0, 175, 202)
            }
        }

        // Vertical tricolors
        "IE" => v3(u, (22, 155, 98), WHITE, ORANGE),
        "FR" => v3(u, (0, 35, 149), WHITE, (237, 41, 57)),
        "IT" => v3(u, (0, 146, 70), WHITE, (206, 43, 55)),
        "BE" => v3(u, BLACK, (253, 218, 36), (239, 51, 64)),
        "RO" => v3(u, (0, 43, 127), (252, 209, 22), (206, 17, 38)),
        "PT" => {
            if u < 0.4 {
                (0, 102, 0)
            } else {
                (255, 0, 0)
            }
        }
        // Canada
        "CA" => {
            if !(0.25..=0.75).contains(&u) || ((u - 0.5).abs() < 0.11 && (v - 0.5).abs() < 0.14) {
                (216, 6, 33)
            } else {
                WHITE
            }
        }

        // United Kingdom (Union Jack)
        "GB" => {
            let dx = (u - 0.5).abs();
            let dy = (v - 0.5).abs();
            let diag = (u - v).abs().min((u + v - 1.0).abs());
            if dx < 0.08 || dy < 0.08 {
                (200, 16, 46)
            } else if dx < 0.14 || dy < 0.14 {
                WHITE
            } else if diag < 0.04 {
                (200, 16, 46)
            } else if diag < 0.085 {
                WHITE
            } else {
                (1, 33, 105)
            }
        }

        // United States
        "US" => {
            if u < 0.48 && v < 0.54 {
                NAVY
            } else if ((v * 13.0).floor() as i32) % 2 == 0 {
                (178, 34, 52)
            } else {
                WHITE
            }
        }

        // Switzerland
        "CH" => {
            let dx = (u - 0.5).abs();
            let dy = (v - 0.5).abs();
            if (dx < 0.095 && dy < 0.28) || (dy < 0.095 && dx < 0.28) {
                WHITE
            } else {
                (213, 43, 30)
            }
        }

        // Japan
        "JP" => {
            if (u - 0.5).hypot(v - 0.5) < 0.24 {
                (188, 0, 45)
            } else {
                WHITE
            }
        }

        // Turkey
        "TR" => {
            let d_outer = (u - 0.44).hypot(v - 0.5);
            let d_inner = (u - 0.50).hypot(v - 0.5);
            if d_outer < 0.22 && d_inner > 0.175 {
                WHITE
            } else {
                (227, 10, 23)
            }
        }

        // Singapore
        "SG" => {
            if v < 0.5 {
                if (u - 0.28).hypot(v - 0.28) < 0.12 && (u - 0.33).hypot(v - 0.28) > 0.10 {
                    WHITE
                } else {
                    (239, 51, 64)
                }
            } else {
                WHITE
            }
        }

        // Hong Kong
        "HK" => {
            if (u - 0.5).hypot(v - 0.5) < 0.18 {
                WHITE
            } else {
                (222, 41, 16)
            }
        }

        // Georgia
        "GE" => {
            if (u - 0.5).abs() < 0.09 || (v - 0.5).abs() < 0.09 {
                (255, 0, 0)
            } else {
                WHITE
            }
        }

        // Israel
        "IL" => {
            if (0.14..=0.28).contains(&v) || (0.72..=0.86).contains(&v) {
                (0, 56, 184)
            } else if (u - 0.5).hypot(v - 0.5) < 0.13 && (u - 0.5).hypot(v - 0.5) > 0.08 {
                (0, 56, 184)
            } else {
                WHITE
            }
        }

        // United Arab Emirates
        "AE" => {
            if u < 0.26 {
                RED
            } else {
                h3(v, (0, 115, 47), WHITE, BLACK)
            }
        }

        // India
        "IN" => h3(v, (255, 153, 51), WHITE, (19, 136, 8)),

        // Greece
        "GR" => {
            if ((v * 9.0).floor() as i32) % 2 == 0 {
                BLUE
            } else {
                WHITE
            }
        }

        // Brazil
        "BR" => {
            let diamond = (u - 0.5).abs() / 0.36 + (v - 0.5).abs() / 0.28;
            if (u - 0.5).hypot(v - 0.5) < 0.16 {
                BLUE
            } else if diamond < 1.0 {
                (254, 223, 0)
            } else {
                GREEN
            }
        }

        // Default: crisp geometric globe emblem (for "Авто выбор" / unknown locations)
        _ => {
            let dx = u - 0.5;
            let dy = v - 0.5;
            let r = dx.hypot(dy);
            let meridian = (dx.abs() - (1.0 - (dy * 2.1).powi(2).min(1.0)).sqrt() * 0.22).abs();
            let on_line = (dy.abs() < 0.025
                || (dy.abs() - 0.20).abs() < 0.022
                || dx.abs() < 0.025
                || meridian < 0.022)
                && r < 0.36;
            if on_line || (r - 0.34).abs() < 0.025 {
                (206, 214, 224)
            } else {
                (36, 41, 48)
            }
        }
    }
}

fn h2(v: f32, top: (u8, u8, u8), bottom: (u8, u8, u8)) -> (u8, u8, u8) {
    if v < 0.5 { top } else { bottom }
}

fn h3(v: f32, a: (u8, u8, u8), b: (u8, u8, u8), c: (u8, u8, u8)) -> (u8, u8, u8) {
    if v < 0.333 {
        a
    } else if v < 0.666 {
        b
    } else {
        c
    }
}

fn v3(u: f32, a: (u8, u8, u8), b: (u8, u8, u8), c: (u8, u8, u8)) -> (u8, u8, u8) {
    if u < 0.333 {
        a
    } else if u < 0.666 {
        b
    } else {
        c
    }
}

fn nordic_cross(
    u: f32,
    v: f32,
    bg: (u8, u8, u8),
    cross_outer: (u8, u8, u8),
    cross_inner: Option<(u8, u8, u8)>,
) -> (u8, u8, u8) {
    let cx = (u - 0.36).abs();
    let cy = (v - 0.50).abs();
    if let Some(inner) = cross_inner
        && (cx < 0.055 || cy < 0.055)
    {
        return inner;
    }
    if cx < 0.11 || cy < 0.11 {
        cross_outer
    } else {
        bg
    }
}
