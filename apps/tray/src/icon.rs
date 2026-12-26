//! The tray icons, drawn at each size from signed distances so that edges stay
//! crisp. A light padlock with a dark rim reads on dark and light panels alike.

use ksni::Icon;

const SIZES: [i32; 6] = [16, 22, 24, 32, 40, 48];
const FILL: [u8; 3] = [0xF2, 0xF4, 0xF7];
const RIM: [u8; 3] = [0x0C, 0x0B, 0x13];
const RIM_ALPHA: f32 = 0.85;
const BADGE: [u8; 3] = [0xE0, 0xB3, 0x4E];

/// A padlock, closed or open, with an amber dot when Voult needs the user.
pub fn draw(unlocked: bool, attention: bool) -> Vec<Icon> {
    SIZES
        .iter()
        .map(|&size| Icon {
            width: size,
            height: size,
            data: pixels(size, unlocked, attention),
        })
        .collect()
}

/// ARGB32 in network byte order, not premultiplied.
fn pixels(size: i32, unlocked: bool, attention: bool) -> Vec<u8> {
    let s = size as f32;
    let rim = (s / 20.0).max(1.0);
    // The body's edges sit on whole pixels.
    let (left, top, bottom) = ((s * 0.16).round(), (s * 0.5).round(), s - rim.round());
    let stroke = (s * 0.12).round().max(2.0);
    let (cx, r) = (s / 2.0, (s * 0.2).round());
    // Open: the shackle is lifted and its right leg no longer reaches the body.
    let cy = rim.round() + stroke / 2.0 + r + if unlocked { 0.0 } else { (s * 0.07).round() };
    let body = |x, y| rounded_box(x, y, (left, top, s - left, bottom), s * 0.09);
    let hole = |x, y| {
        rounded_box(
            x,
            y,
            (
                cx - stroke / 2.0,
                top + (bottom - top) * 0.28,
                cx + stroke / 2.0,
                bottom - (bottom - top) * 0.25,
            ),
            stroke / 2.0,
        )
    };
    let shackle = |x: f32, y: f32| {
        let arc = if y <= cy {
            ((x - cx).hypot(y - cy) - r).abs()
        } else {
            f32::MAX
        };
        let leg = |lx: f32, end: f32| (x - lx).hypot(y - y.clamp(cy, end));
        let right = if unlocked {
            leg(cx + r, cy)
        } else {
            leg(cx + r, top)
        };
        arc.min(leg(cx - r, top)).min(right) - stroke / 2.0
    };
    // Small and far into the corner: the gap under the open shackle must stay
    // visible beside it.
    let (dot, dot_r) = (s * 0.78, s * 0.19);

    let mut data = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let (x, y) = (px as f32 + 0.5, py as f32 + 0.5);
            let mut lock = body(x, y).max(-hole(x, y)).min(shackle(x, y));
            let badge = if attention {
                (x - dot).hypot(y - dot) - dot_r
            } else {
                f32::MAX
            };
            if attention {
                lock = lock.max(rim * 1.5 - badge);
            }
            let distance = lock.min(badge);
            let inside = coverage(distance);
            let ring = (coverage(distance - rim) - inside) * RIM_ALPHA;
            let alpha = inside + ring;
            let fill = if badge < lock { BADGE } else { FILL };
            data.push((alpha * 255.0).round() as u8);
            data.extend((0..3).map(|i| {
                if alpha == 0.0 {
                    0
                } else {
                    ((f32::from(fill[i]) * inside + f32::from(RIM[i]) * ring) / alpha).round() as u8
                }
            }));
        }
    }
    data
}

/// How much of a pixel lies inside a shape whose edge is `distance` away.
fn coverage(distance: f32) -> f32 {
    (0.5 - distance).clamp(0.0, 1.0)
}

fn rounded_box(x: f32, y: f32, (x0, y0, x1, y1): (f32, f32, f32, f32), radius: f32) -> f32 {
    let qx = (x - (x0 + x1) / 2.0).abs() - (x1 - x0) / 2.0 + radius;
    let qy = (y - (y0 + y1) / 2.0).abs() - (y1 - y0) / 2.0 + radius;
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - radius
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dot must not hide what tells the two padlocks apart: the right leg
    /// of the shackle meeting the body.
    #[test]
    fn attention_keeps_the_lock_state_visible() {
        for size in SIZES {
            let (closed, open) = (pixels(size, false, true), pixels(size, true, true));
            let s = size as f32;
            let x = (s / 2.0 + (s * 0.2).round()) as i32;
            let y = (s * 0.5).round() as i32 - 1;
            let alpha = |data: &[u8], x| data[((y * size + x) * 4) as usize];
            let rgb = |data: &[u8], x| data[((y * size + x) * 4) as usize + 1];
            let lit = |data: &[u8]| (x - 1..=x).any(|x| alpha(data, x) > 200 && rgb(data, x) > 200);
            assert!(lit(&closed), "closed at {size}");
            assert!(!lit(&open), "open at {size}");
        }
    }
}
