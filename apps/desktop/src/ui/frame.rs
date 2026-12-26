//! The window: background, rounded corners, our own title bar (GNOME gives
//! none) and the activity signal for the idle lock.

use gpui::prelude::FluentBuilder as _;
use gpui::*;

use super::button::{Button, icon_button};
use super::toast;
use crate::daemon;
use crate::theme::{self, color};

/// The window's corner radii; square where it is tiled or maximised. Give them
/// to anything with its own background that touches a window corner.
pub fn corners(window: &Window, cx: &App) -> Corners<Pixels> {
    gpui_component::window_corner_radii(window, cx)
}

/// The root element of every window. Add the title bar and the body.
pub fn frame(window: &mut Window, cx: &mut App) -> Div {
    let radii = corners(window, cx);
    super::widgets::new_frame();
    div()
        .relative()
        .flex()
        .flex_col()
        .size_full()
        .overflow_hidden()
        .rounded_tl(radii.top_left)
        .rounded_tr(radii.top_right)
        .rounded_bl(radii.bottom_left)
        .rounded_br(radii.bottom_right)
        .bg(color(theme::GROUND))
        .text_color(color(theme::TEXT))
        .font_family(theme::FONT)
        .text_size(theme::BODY)
        .line_height(relative(1.45))
        .capture_any_mouse_down(|_, _, cx| daemon::activity(cx))
        .on_mouse_move(|_, _, cx| daemon::activity(cx))
        .on_scroll(|_, _, cx| daemon::activity(cx))
        .children(toast::layer(cx))
}

#[derive(IntoElement)]
pub struct TitleBar {
    children: Vec<AnyElement>,
    /// Minimise and maximise as well as close.
    all_controls: bool,
}

/// A bar that drags the window, with the window buttons at its end.
pub fn title_bar() -> TitleBar {
    TitleBar {
        children: Vec::new(),
        all_controls: true,
    }
}

impl TitleBar {
    /// Close only, for the small windows.
    pub fn close_only(mut self) -> Self {
        self.all_controls = false;
        self
    }
}

impl ParentElement for TitleBar {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.children.extend(elements);
    }
}

fn controls(all: bool, window: &Window) -> Vec<Button> {
    let supported = window.window_controls();
    let mut out = Vec::new();
    if all && supported.minimize {
        out.push(
            icon_button("minimize", "window-minimize", "Minimise")
                .on_click(|_, w, _| w.minimize_window()),
        );
    }
    if all && supported.maximize {
        let (icon, name) = match window.is_maximized() {
            true => ("window-restore", "Restore size"),
            false => ("window-maximize", "Maximise"),
        };
        out.push(icon_button("maximize", icon, name).on_click(|_, w, _| w.zoom_window()));
    }
    out.push(
        icon_button("close", "window-close", "Close").on_click(|_, w, cx| {
            // Deferred: removing the window while it handles the click drops the handler.
            if crate::shell::may_close(cx) {
                w.defer(cx, |w, _| w.remove_window())
            }
        }),
    );
    out
}

impl RenderOnce for TitleBar {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let radii = corners(window, cx);
        // Moving starts on the first motion after a press, so a double click
        // still reaches us.
        let pressed = window.use_keyed_state("title-press", cx, |_, _| false);
        let press = pressed.clone();
        let release = pressed.clone();
        div()
            .id("title-bar")
            .flex()
            .flex_none()
            .items_center()
            .gap_3()
            .h(theme::TITLE_BAR)
            .pl_4()
            .pr_2()
            .rounded_tl(radii.top_left)
            .rounded_tr(radii.top_right)
            .bg(color(theme::PANEL))
            .border_b_1()
            .border_color(color(theme::HAIRLINE))
            .on_mouse_down(MouseButton::Left, move |event, window, cx| {
                if event.click_count == 2 {
                    window.zoom_window();
                } else {
                    press.update(cx, |p, _| *p = true);
                }
            })
            .on_mouse_up(MouseButton::Left, move |_, _, cx| {
                release.update(cx, |p, _| *p = false)
            })
            .on_mouse_move(move |_, window, cx| {
                if *pressed.read(cx) {
                    pressed.update(cx, |p, _| *p = false);
                    window.start_window_move();
                }
            })
            .children(self.children)
            .child(
                div()
                    .flex()
                    .flex_none()
                    .gap_1()
                    .when(self.all_controls, |d| d.ml_1())
                    .children(controls(self.all_controls, window)),
            )
    }
}
