//! One short message at the bottom of the window, gone after a few seconds.

use std::time::Duration;

use gpui::*;

use crate::theme::{self, color};

#[derive(Default)]
struct Toast {
    text: Option<SharedString>,
    serial: u64,
}
impl Global for Toast {}

const SHOWN_FOR: Duration = Duration::from_secs(4);

/// Shows `text`. Never put vault content in it.
pub fn toast(cx: &mut App, text: impl Into<SharedString>) {
    let toast = cx.default_global::<Toast>();
    toast.text = Some(text.into());
    toast.serial += 1;
    let serial = toast.serial;
    cx.refresh_windows();
    cx.spawn(async move |cx| {
        cx.background_executor().timer(SHOWN_FOR).await;
        cx.update(|cx| {
            let toast = cx.default_global::<Toast>();
            if toast.serial == serial {
                toast.text = None;
                cx.refresh_windows();
            }
        });
    })
    .detach();
}

/// The overlay, drawn by [`super::frame`] above everything else.
pub(super) fn layer(cx: &App) -> Option<impl IntoElement> {
    let text = cx.try_global::<Toast>()?.text.clone()?;
    Some(deferred(
        div()
            .absolute()
            .bottom_4()
            .w_full()
            .flex()
            .justify_center()
            .child(
                div()
                    .id("toast")
                    .role(Role::Status)
                    .aria_label(text.clone())
                    .px_4()
                    .py_2()
                    .rounded(theme::RADIUS)
                    .bg(color(theme::SURFACE))
                    .border_1()
                    .border_color(color(theme::BORDER))
                    .child(text),
            ),
    ))
}
