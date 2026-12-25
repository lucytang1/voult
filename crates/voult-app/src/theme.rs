//! The only place with colours, sizes and type (plan 11.3, DESIGN 3).
//!
//! Text colours may only be used on the backgrounds listed in `TEXT_PAIRS`;
//! a test holds every pair to 4.5:1 and the focus ring to 3:1.

use gpui::{App, Hsla, Pixels, Rems, Window, px, rgb};
use gpui_component::{Theme, ThemeMode};

pub const GROUND: u32 = 0x0C0B13;
pub const PANEL: u32 = 0x160D1B;
pub const SURFACE: u32 = 0x1A1A1B;
pub const HOVER: u32 = 0x231A2A;
pub const TEXT: u32 = 0xF2F4F7;
/// 4.4:1 on the hover colour: never on hovered or selected rows.
pub const MUTED: u32 = 0x7E8590;
/// Fill only; needs a border to be seen.
pub const ACCENT: u32 = 0x3F072C;
pub const ACCENT_HOVER: u32 = 0x55103D;
/// Decorative borders only.
pub const ACCENT_LINE: u32 = 0x7C2A63;
/// Focus rings, links and the selected marker.
pub const ACCENT_TEXT: u32 = 0xD89AC6;
pub const DANGER: u32 = 0xFF8F8F;
pub const WARN: u32 = 0xE0B34E;
/// Separators between areas.
pub const HAIRLINE: u32 = 0x2C2533;
/// Outlines of controls.
pub const BORDER: u32 = 0x463D50;

/// Muted fills of the letter tiles.
pub const TILES: [u32; 7] = [
    0x4A2A45, 0x2A3A55, 0x24443A, 0x4A3A22, 0x4A2A2A, 0x33304F, 0x1F4450,
];

pub const FONT: &str = "Inter";

/// The body text size at 100%. All sizes are relative to it (in rems), so the
/// whole window grows with the desktop's text size.
const BASE: f32 = 13.;

/// A length given in pixels at the usual text size.
pub const fn at(pixels: f32) -> Rems {
    Rems(pixels / BASE)
}

pub const BODY: Rems = at(13.);
pub const SMALL: Rems = at(12.);
pub const SECTION: Rems = at(15.);
pub const TITLE: Rems = at(20.);

pub const CONTROL: Rems = at(32.);
pub const TALL_ROW: Rems = at(48.);
pub const TITLE_BAR: Rems = at(48.);
pub const SIDEBAR: Rems = at(200.);
pub const LIST: Rems = at(320.);
pub const RADIUS: Pixels = px(6.);
pub const WINDOW_RADIUS: Pixels = px(10.);

/// Too narrow for three columns: a small window, or large text.
pub fn narrow(window: &Window) -> bool {
    window.viewport_size().width < window.rem_size() * 60.
}

pub fn color(hex: u32) -> Hsla {
    rgb(hex).into()
}

/// Loads Inter and points gpui-component's theme at our tokens.
pub fn load(cx: &mut App) {
    let fonts = vec![
        include_bytes!("../assets/fonts/Inter-Regular.ttf")
            .as_slice()
            .into(),
        include_bytes!("../assets/fonts/Inter-Medium.ttf")
            .as_slice()
            .into(),
        include_bytes!("../assets/fonts/Inter-SemiBold.ttf")
            .as_slice()
            .into(),
    ];
    if let Err(error) = cx.text_system().add_fonts(fonts) {
        crate::LOG.error(
            format_args!("bundled font not loaded: {error:#}"),
            logger::Metadata::new(),
        );
    }
    apply(cx);
}

/// Again whenever the desktop's text size changes.
pub fn apply(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    let size = px(BASE * cx.text_scale_factor());
    Theme::update(cx, |t| {
        t.font_family = FONT.into();
        // Root makes this the rem size of every window.
        t.font_size = size;
        t.radius = RADIUS;
        t.window_radius = WINDOW_RADIUS;
        t.focus_ring = true;
        t.shadow = false;
        let c = &mut t.colors;
        c.background = color(GROUND);
        c.foreground = color(TEXT);
        c.muted = color(SURFACE);
        c.muted_foreground = color(MUTED);
        c.border = color(HAIRLINE);
        c.window_border = color(BORDER);
        c.input = color(BORDER);
        c.ring = color(ACCENT_TEXT);
        c.caret = color(TEXT);
        c.selection = color(ACCENT_LINE);
        c.link = color(ACCENT_TEXT);
        c.popover = color(SURFACE);
        c.popover_foreground = color(TEXT);
        c.accent = color(ACCENT);
        c.accent_foreground = color(TEXT);
        c.primary = color(ACCENT);
        c.primary_hover = color(ACCENT_HOVER);
        c.primary_active = color(ACCENT_HOVER);
        c.primary_foreground = color(TEXT);
        c.secondary = color(SURFACE);
        c.secondary_hover = color(HOVER);
        c.secondary_active = color(HOVER);
        c.secondary_foreground = color(TEXT);
        c.danger = color(DANGER);
        c.danger_foreground = color(GROUND);
        c.warning = color(WARN);
        c.scrollbar_thumb = color(BORDER);
        c.scrollbar_thumb_hover = color(MUTED);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const DARK: [u32; 3] = [GROUND, PANEL, SURFACE];

    /// Every text colour with every background it is drawn on.
    fn text_pairs() -> Vec<(u32, u32)> {
        let lifted = [GROUND, PANEL, SURFACE, HOVER, ACCENT];
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        pairs.extend(lifted.map(|bg| (TEXT, bg)));
        pairs.extend(lifted.map(|bg| (ACCENT_TEXT, bg)));
        pairs.extend(DARK.map(|bg| (MUTED, bg)));
        pairs.extend(DARK.map(|bg| (WARN, bg)));
        pairs.extend(DARK.map(|bg| (DANGER, bg)));
        pairs.push((DANGER, HOVER));
        pairs.push((TEXT, ACCENT_HOVER));
        // Selected text inside an input, and the letter tiles.
        pairs.push((TEXT, ACCENT_LINE));
        pairs.extend(TILES.map(|bg| (TEXT, bg)));
        // The close button under the pointer.
        pairs.push((GROUND, DANGER));
        pairs
    }

    fn luminance(hex: u32) -> f64 {
        let channel = |shift: u32| {
            let c = f64::from((hex >> shift) & 0xFF) / 255.;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
    }

    fn contrast(a: u32, b: u32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn every_text_pair_is_readable() {
        for (fg, bg) in text_pairs() {
            let ratio = contrast(fg, bg);
            assert!(ratio >= 4.5, "{fg:06X} on {bg:06X} is {ratio:.2}:1");
        }
    }

    #[test]
    fn the_focus_ring_stands_out() {
        for bg in [GROUND, PANEL, SURFACE, HOVER, ACCENT] {
            let ratio = contrast(ACCENT_TEXT, bg);
            assert!(ratio >= 3., "ring on {bg:06X} is {ratio:.2}:1");
        }
    }
}
