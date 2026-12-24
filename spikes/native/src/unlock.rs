//! The unlock window stand-in. It reports on stdout when it first paints and
//! when it gains focus, and closes on Escape.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    App, Bounds, Context, FocusHandle, KeyDownEvent, TitlebarOptions, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, rgb, size,
};

struct Unlock {
    focus: FocusHandle,
    painted: bool,
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

impl Render for Unlock {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.painted {
            self.painted = true;
            // Runs after this frame has been submitted.
            window.on_next_frame(|_, _| {
                println!("painted");
                eprintln!("spike-unlock first paint at {} ms", now_ms());
            });
        }
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(rgb(0x0c0b13))
            .text_color(rgb(0xf2f4f7))
            .child(
                div()
                    .id("password")
                    .track_focus(&self.focus)
                    .on_key_down(cx.listener(|_, event: &KeyDownEvent, _, cx| {
                        if event.keystroke.key == "escape" {
                            cx.quit();
                        }
                    }))
                    .w(px(260.))
                    .p_2()
                    .border_2()
                    .border_color(rgb(0xd89ac6))
                    .rounded_md()
                    .child("Master password (press Escape)"),
            )
    }
}

fn main() {
    gpui_platform::application().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(360.), px(180.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Unlock Voult".into()),
                ..Default::default()
            }),
            app_id: Some("app.voult.spike".into()),
            ..Default::default()
        };
        let opened = cx.open_window(options, |window, cx| {
            cx.new(|cx| {
                let focus = cx.focus_handle();
                window.focus(&focus, cx);
                cx.observe_window_activation(window, |_, window, _| {
                    if window.is_window_active() {
                        println!("active");
                    }
                })
                .detach();
                Unlock { focus, painted: false }
            })
        });
        cx.spawn(async move |_| {
            if let Err(error) = opened.await {
                eprintln!("spike-unlock cannot open a window: {error:#}");
                std::process::exit(1);
            }
        })
        .detach();
        cx.on_window_closed(|cx, _| cx.quit()).detach();
    });
}
