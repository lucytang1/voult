//! The icons the app draws, so no asset crate is needed. Names follow
//! gpui-component's (`icons/<name>.svg`), which its menus also load.

use std::borrow::Cow;

use gpui::{AssetSource, Hsla, IntoElement, SharedString, Styled as _, svg};

pub struct Assets;

/// Stroke paths on a 24 x 24 grid.
const ICONS: &[(&str, &str)] = &[
    ("window-minimize", "M5 12h14"),
    ("window-maximize", "M5 5h14v14H5z"),
    ("window-restore", "M8 8h11v11H8z M5 16V5h11"),
    ("window-close", "M6 6l12 12 M18 6L6 18"),
    ("close", "M6 6l12 12 M18 6L6 18"),
    (
        "eye",
        "M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7z M12 9a3 3 0 1 0 0 6a3 3 0 0 0 0-6z",
    ),
    (
        "eye-off",
        "M3 3l18 18 M10.6 5.1c.5-.1.9-.1 1.4-.1 6 0 10 7 10 7a17 17 0 0 1-3 3.7 M6.6 6.6C3.7 8.6 2 12 2 12s4 7 10 7c1.6 0 3-.4 4.3-1.1 M9.9 9.9a3 3 0 0 0 4.2 4.2",
    ),
    ("copy", "M9 9h11v11H9z M5 15H4V4h11v1"),
    ("plus", "M12 5v14 M5 12h14"),
    ("search", "M11 4a7 7 0 1 0 0 14a7 7 0 0 0 0-14z M20 20l-4-4"),
    ("lock", "M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4"),
    ("ellipsis", "M5 12h.01 M12 12h.01 M19 12h.01"),
    ("trash", "M4 7h16 M9 7V4h6v3 M6 7l1 13h10l1-13"),
    (
        "settings",
        "M4 7h10 M18 7h2 M4 17h2 M10 17h10 M16 5v4 M8 15v4",
    ),
    ("devices", "M4 5h16v11H4z M2 20h20"),
    ("folder", "M3 6h6l2 2h10v11H3z"),
    ("items", "M5 7h14 M5 12h14 M5 17h14"),
    ("external-link", "M14 4h6v6 M20 4l-9 9 M19 14v6H4V5h6"),
    ("edit", "M4 20h4L19 9l-4-4L4 16z"),
    ("check", "M4 12l5 5L20 6"),
    ("chevron-down", "M6 9l6 6 6-6"),
    ("chevron-up", "M6 15l6-6 6 6"),
    ("chevron-right", "M9 6l6 6-6 6"),
    ("chevron-left", "M15 6l-6 6 6 6"),
    ("arrow-left", "M19 12H5 M11 6l-6 6 6 6"),
    ("triangle-alert", "M12 4l9 16H3z M12 10v4 M12 17h.01"),
    (
        "info",
        "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18z M12 11v5 M12 8h.01",
    ),
    ("refresh", "M20 12a8 8 0 1 1-2.5-5.8 M20 4v5h-5"),
    (
        "key",
        "M8 11a4 4 0 1 0 0 8a4 4 0 0 0 0-8z M11 12l9-9 M16 7l3 3",
    ),
];

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        let name = path
            .strip_prefix("icons/")
            .and_then(|p| p.strip_suffix(".svg"));
        let found = ICONS.iter().find(|(n, _)| Some(*n) == name);
        Ok(found.map(|(_, d)| {
            let svg = format!(
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="{d}"/></svg>"#
            );
            Cow::Owned(svg.into_bytes())
        }))
    }

    fn list(&self, _: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(Vec::new())
    }
}

/// A 16 px icon from the table above.
pub fn icon(name: &str, color: Hsla) -> impl IntoElement {
    svg()
        .path(SharedString::from(format!("icons/{name}.svg")))
        .size(crate::theme::at(16.))
        .flex_none()
        .text_color(color)
}
