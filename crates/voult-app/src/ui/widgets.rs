//! Rows, tiles, empty states, notices, times and the clipboard.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::Sizable as _;
use voult_proto::Text;
use voult_proto::app::{Reply, Request};

use super::button::focus_ring;
use super::icons::icon;
use super::toast::toast;
use crate::daemon;
use crate::theme::{self, color};

/// An "…" button that opens a menu (`DropdownMenu::dropdown_menu`).
pub fn menu_button(id: impl Into<ElementId>, name: &'static str) -> gpui_component::button::Button {
    use gpui_component::button::ButtonVariants as _;
    gpui_component::button::Button::new(id)
        .icon(gpui_component::Icon::empty().path("icons/ellipsis.svg"))
        .ghost()
        .small()
        .accessibility_label(name)
        .tooltip(name)
}

/// A computer's or browser's name, fit to stand inside a sentence: they come
/// from elsewhere, and a long one would push the buttons out of a small window.
pub fn short_name(name: &str) -> String {
    const MOST: usize = 40;
    let clean = name.chars().map(|c| if c.is_control() { ' ' } else { c });
    let mut short: String = clean.clone().take(MOST).collect();
    if clean.count() > MOST {
        short.push('\u{2026}');
    }
    short
}

/// The one large title of a screen.
pub fn heading(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(theme::TITLE)
        .font_weight(FontWeight::SEMIBOLD)
        .truncate()
        .child(text.into())
}

/// An element id for static text: two call sites may show the same words
/// beside each other, and duplicate ids panic once a screen reader is on.
fn text_id(at: &std::panic::Location, text: &str) -> ElementId {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    ElementId::NamedInteger(at.to_string().into(), hasher.finish())
}

/// An inline error, under the control it is about.
#[track_caller]
pub fn error_line(text: impl Into<SharedString>) -> impl IntoElement {
    let text = text.into();
    let id = text_id(std::panic::Location::caller(), &text);
    div()
        .id(id)
        .role(Role::Alert)
        .aria_label(text.clone())
        .flex()
        .gap_2()
        .text_color(color(theme::DANGER))
        .child(
            div()
                .pt_0p5()
                .child(icon("triangle-alert", color(theme::DANGER))),
        )
        .child(div().flex_1().min_w_0().child(text))
}

/// Static text that screen readers can find: plain GPUI text is invisible to
/// them.
#[track_caller]
pub fn text(text: impl Into<SharedString>) -> Stateful<Div> {
    let text = text.into();
    div()
        .id(text_id(std::panic::Location::caller(), &text))
        .role(Role::Label)
        // A label's name comes from its value.
        .aria_value(text.clone())
        .child(text)
}

/// Nothing to show: a title, a sentence and perhaps one action (`.child`).
pub fn empty(title: impl Into<SharedString>, body: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_2()
        .p_6()
        .text_center()
        .child(
            text(title)
                .text_size(theme::SECTION)
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(text(body).max_w(px(320.)).text_color(color(theme::MUTED)))
}

/// A bar across the window for something to be told once. Add buttons with `.child`.
pub fn notice(text: impl Into<SharedString>) -> Div {
    let text = text.into();
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap_3()
        .px_3()
        .py_1()
        .bg(color(theme::SURFACE))
        .border_b_1()
        .border_color(color(theme::HAIRLINE))
        .child(icon("info", color(theme::WARN)))
        .child(
            div()
                .id(ElementId::Name(text.clone()))
                .role(Role::Status)
                .aria_label(text.clone())
                .flex_1()
                .min_w_0()
                .child(text),
        )
}

/// A sidebar entry. Add `.on_click`.
pub fn nav_row(
    id: impl Into<ElementId>,
    icon_name: &'static str,
    label: impl Into<SharedString>,
    count: Option<usize>,
    selected: bool,
) -> Stateful<Div> {
    let label = label.into();
    let name = match count {
        Some(n) => format!("{label}, {n}").into(),
        None => label.clone(),
    };
    // Muted text fails contrast on the selected fill and on hover.
    let quiet = color(if selected { theme::TEXT } else { theme::MUTED });
    div()
        .id(id)
        .group("nav")
        .role(Role::Button)
        .aria_label(name)
        .aria_selected(selected)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .h(theme::CONTROL)
        .px_2()
        .rounded(theme::RADIUS)
        .border_l_2()
        .border_color(transparent_black())
        .cursor_pointer()
        .when(selected, |d| {
            d.bg(color(theme::ACCENT))
                .border_color(color(theme::ACCENT_TEXT))
        })
        .when(!selected, |d| d.hover(|s| s.bg(color(theme::HOVER))))
        .focus_visible(focus_ring)
        .child(icon(icon_name, color(theme::TEXT)))
        .child(div().flex_1().min_w_0().truncate().child(label))
        .children(count.map(|n| {
            div()
                .text_size(theme::SMALL)
                .text_color(quiet)
                .when(!selected, |d| {
                    d.group_hover("nav", |s| s.text_color(color(theme::TEXT)))
                })
                .child(n.to_string())
        }))
}

/// The letter tile standing in for a site icon; colour derived from the title.
pub fn letter_tile(title: &str) -> Div {
    let letter = title
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".into());
    let hash = title
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b.into()));
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(24.))
        .rounded(theme::RADIUS)
        .bg(color(theme::TILES[hash as usize % theme::TILES.len()]))
        .text_size(theme::SMALL)
        .font_weight(FontWeight::SEMIBOLD)
        .child(letter)
}

/// A two-line list row: tile, title, subtitle. The list adds the role, name,
/// click and `aria_active_descendant` (see docs/notes/gpui.md, Accessibility).
pub fn item_row(
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    let (title, subtitle) = (title.into(), subtitle.into());
    let quiet = color(if selected { theme::TEXT } else { theme::MUTED });
    div()
        .id(id)
        .group("row")
        .flex()
        .items_center()
        .gap_3()
        .w_full()
        .h(theme::TALL_ROW)
        .px_3()
        .rounded(theme::RADIUS)
        .border_l_2()
        .border_color(transparent_black())
        .cursor_pointer()
        .when(selected, |d| {
            d.bg(color(theme::ACCENT))
                .border_color(color(theme::ACCENT_TEXT))
        })
        .when(!selected, |d| d.hover(|s| s.bg(color(theme::HOVER))))
        .child(letter_tile(&title))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .truncate()
                        .font_weight(FontWeight::MEDIUM)
                        .child(title),
                )
                .child(
                    div()
                        .truncate()
                        .text_size(theme::SMALL)
                        .text_color(quiet)
                        .when(!selected, |d| {
                            d.group_hover("row", |s| s.text_color(color(theme::TEXT)))
                        })
                        .child(subtitle),
                ),
        )
}

/// Puts a secret on the clipboard and tells the daemon, which clears it later.
pub fn copy_secret(cx: &mut App, secret: Text) {
    cx.write_to_clipboard(ClipboardItem::new_string(secret.expose().to_string()));
    let told = daemon::request(cx, Request::Copied { text: secret });
    let settings = daemon::request(cx, Request::Settings);
    cx.spawn(async move |cx| {
        let text = match (told.await, settings.await) {
            (Err(_), _) => "Copied. Voult cannot clear it for you this time.".into(),
            (_, Ok(Reply::Settings(s))) => {
                format!("Copied. Clears in {} s.", s.clear_clipboard_seconds)
            }
            _ => "Copied.".into(),
        };
        cx.update(|cx| toast(cx, text));
    })
    .detach();
}

/// "just now", "5 min ago", "3 days ago".
pub fn ago(ms: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let minutes = now.saturating_sub(ms) / 60_000;
    match minutes {
        0 => "just now".into(),
        1..60 => format!("{minutes} min ago"),
        60..1440 => plural(minutes / 60, "hour"),
        1440..43200 => plural(minutes / 1440, "day"),
        _ => date(ms),
    }
}

fn plural(n: u64, unit: &str) -> String {
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

/// "3 March 2026", in the computer's time zone.
pub fn date(ms: u64) -> String {
    day(ms, &chrono::Local)
}

fn day<Z: chrono::TimeZone<Offset: std::fmt::Display>>(ms: u64, zone: &Z) -> String {
    // Frames carry the writer's clock, so any number can turn up here.
    i64::try_from(ms)
        .ok()
        .and_then(|ms| zone.timestamp_millis_opt(ms).single())
        .map_or_else(
            || "an unknown date".into(),
            |t| t.format("%-d %B %Y").to_string(),
        )
}

#[cfg(test)]
mod tests {
    // Not `super::*`: `gpui::*` brings in a `test` macro that shadows the built-in one.
    use super::day;

    #[test]
    fn dates() {
        assert_eq!(day(0, &chrono::Utc), "1 January 1970");
        assert_eq!(day(951_782_400_000, &chrono::Utc), "29 February 2000");
        assert_eq!(day(1_772_496_000_000, &chrono::Utc), "3 March 2026");
    }
}
