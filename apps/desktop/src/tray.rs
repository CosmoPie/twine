//! 32x32 RGBA system tray icon built from the Twine app icon (`twine-icon-256.png`)
//! with a mode-colored status indicator dot in the **top-right** corner (zero disk writes).

use std::sync::OnceLock;

use twine_core::model::InboundMode;

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/twine-icon-256.png");
const SIZE: u32 = 32;

/// Visual status indicator for the Windows 11 system tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    /// Neutral gray — VPN disconnected.
    Disconnected,
    /// Amber — connecting / disconnecting.
    Working,
    /// Blue — connected in System Proxy mode.
    ConnectedProxy,
    /// Red — connected in TUN mode.
    ConnectedTun,
    /// Emerald — connected in Mixed (local port) mode.
    ConnectedMixed,
}

impl TrayIconState {
    /// Maps an active [`InboundMode`] to its distinct tray indicator color.
    #[must_use]
    pub const fn from_inbound_connected(mode: InboundMode) -> Self {
        match mode {
            InboundMode::SystemProxy => Self::ConnectedProxy,
            InboundMode::Tun => Self::ConnectedTun,
            InboundMode::Mixed => Self::ConnectedMixed,
        }
    }

    /// Integer status kind mirrored in `TrayApp.status-kind`.
    #[must_use]
    pub const fn to_status_kind(self) -> i32 {
        match self {
            Self::Disconnected => 0,
            Self::Working => 1,
            Self::ConnectedProxy => 2,
            Self::ConnectedTun => 3,
            Self::ConnectedMixed => 4,
        }
    }

    const fn badge_rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Disconnected => (132, 132, 138),  // neutral gray
            Self::Working => (229, 154, 46),        // amber
            Self::ConnectedProxy => (59, 130, 246), // blue
            Self::ConnectedTun => (239, 68, 68),    // red
            Self::ConnectedMixed => (16, 185, 129), // emerald
        }
    }
}

fn base_icon_rgba() -> &'static [u8] {
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE.get_or_init(|| {
        image::load_from_memory(APP_ICON_PNG).map_or_else(
            |_| vec![0_u8; (SIZE * SIZE * 4) as usize],
            |img| {
                img.resize_exact(SIZE, SIZE, image::imageops::FilterType::Lanczos3)
                    .to_rgba8()
                    .into_raw()
            },
        )
    })
}

/// Renders the 32x32 Twine app icon with a top-right mode-colored status dot as raw RGBA bytes.
#[must_use]
pub fn render_tray_icon_rgba(state: TrayIconState) -> Vec<u8> {
    let base = base_icon_rgba();
    let badge_rgb = state.badge_rgb();
    let mut out = vec![0_u8; (SIZE * SIZE * 4) as usize];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let b = ((y * SIZE + x) * 4) as usize;
            let mut r = base[b];
            let mut g = base[b + 1];
            let mut bl = base[b + 2];
            let mut a = base[b + 3];

            // Top-right status dot with crisp dark cutout halo
            #[allow(clippy::cast_precision_loss)]
            let fx = x as f32 + 0.5;
            #[allow(clippy::cast_precision_loss)]
            let fy = y as f32 + 0.5;
            let bd = (fx - 25.0).hypot(fy - 7.0);
            if bd <= 7.0 {
                if bd <= 5.0 {
                    let aa = ((5.0 - bd).clamp(0.0, 1.0) * 255.0).max(225.0);
                    r = badge_rgb.0;
                    g = badge_rgb.1;
                    bl = badge_rgb.2;
                    a = f_to_u8(aa);
                } else {
                    let aa = (7.0 - bd).clamp(0.0, 1.0) * 255.0;
                    r = 20;
                    g = 20;
                    bl = 22;
                    a = f_to_u8(aa);
                }
            }

            out[b] = r;
            out[b + 1] = g;
            out[b + 2] = bl;
            out[b + 3] = a;
        }
    }

    out
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "input is clamped to 0.0..=255.0 before converting to u8"
)]
fn f_to_u8(value: f32) -> u8 {
    value.clamp(0.0, 255.0) as u8
}
