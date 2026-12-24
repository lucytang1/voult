//! M0 prototype 1: is GPUI usable for Voult? Throwaway code, see NOTES.md.
//!
//! `VOULT_SPIKE_LOG=<file>` records state (including the typed secret) and frame times for
//! check.py. `VOULT_SPIKE_ANIMATE=1` redraws every frame so frame times can be measured.

mod secret_field;

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::button::Button;
use gpui_component::{Theme, ThemeMode};
use secret_field::SecretField;

/// Plan section 11.3.
#[allow(non_snake_case)]
pub mod palette {
    use gpui::{Rgba, rgb};
    pub fn GROUND() -> Rgba {
        rgb(0x0C0B13)
    }
    pub fn PANEL() -> Rgba {
        rgb(0x160D1B)
    }
    pub fn SURFACE() -> Rgba {
        rgb(0x1A1A1B)
    }
    pub fn TEXT() -> Rgba {
        rgb(0xF2F4F7)
    }
    pub fn MUTED() -> Rgba {
        rgb(0x7E8590)
    }
    pub fn ACCENT() -> Rgba {
        rgb(0x3F072C)
    }
    pub fn ACCENT_LINE() -> Rgba {
        rgb(0x7C2A63)
    }
    pub fn FOCUS() -> Rgba {
        rgb(0xD89AC6)
    }
}

const ROWS: usize = 1000;
const FONT: &[u8] = include_bytes!("../../../apps/client/assets/fonts/SpaceMono-Regular.ttf");

actions!(spike, [Up, Down, First, Last, CloseAndReopen]);

/// Wall clock, so check.py can compare it with the moment it injected a key.
fn micros() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
}

pub fn log_line(line: std::fmt::Arguments) {
    static LOG: OnceLock<Option<File>> = OnceLock::new();
    let file = LOG.get_or_init(|| {
        let path = std::env::var_os("VOULT_SPIKE_LOG")?;
        OpenOptions::new().create(true).append(true).open(path).ok()
    });
    if let Some(mut file) = file.as_ref() {
        // One write per line, so a reader never sees half a line.
        let _ = file.write_all(format!("{line}\n").as_bytes());
    }
}

struct Spike {
    field: Entity<SecretField>,
    list: FocusHandle,
    scroll: UniformListScrollHandle,
    selected: usize,
    clicks: usize,
    animate: bool,
    logged_gpu: bool,
}

impl Spike {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let field = cx.new(SecretField::new);
        field.read(cx).focus_handle().focus(window, cx);
        Self {
            field,
            list: cx.focus_handle().tab_stop(true),
            scroll: UniformListScrollHandle::new(),
            selected: 0,
            clicks: 0,
            animate: std::env::var_os("VOULT_SPIKE_ANIMATE").is_some(),
            logged_gpu: false,
        }
    }

    fn select(&mut self, row: usize, cx: &mut Context<Self>) {
        self.selected = row.min(ROWS - 1);
        self.scroll
            .scroll_to_item(self.selected, ScrollStrategy::Nearest);
        log_line(format_args!("select {} {}", self.selected, micros()));
        cx.notify();
    }

    fn row(&self, ix: usize, cx: &mut Context<Self>) -> Stateful<Div> {
        let selected = ix == self.selected;
        let name = SharedString::from(format!("Login {:04}", ix + 1));
        div()
            .id(ix)
            .group("row")
            .role(Role::ListBoxOption)
            .aria_label(name.clone())
            .aria_selected(selected)
            // AccessKit counts from 0 and the AT-SPI adapter adds 1.
            .aria_position_in_set(ix)
            // Focus stays on the list; this reports the selected row as focused.
            .when(selected, |el| el.aria_active_descendant())
            .flex()
            .items_center()
            .justify_between()
            .w_full()
            .h(px(32.))
            .px_3()
            .border_l_2()
            .border_color(if selected {
                palette::FOCUS()
            } else {
                palette::PANEL()
            })
            .when(selected, |el| el.bg(palette::ACCENT()))
            // Muted text fails contrast on hovered and selected rows.
            .hover(|style| style.bg(palette::ACCENT_LINE()))
            .child(name)
            .child(
                div()
                    .text_color(if selected {
                        palette::TEXT()
                    } else {
                        palette::MUTED()
                    })
                    .group_hover("row", |style| style.text_color(palette::TEXT()))
                    .child(format!("user{}@example.com", ix + 1)),
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.list.focus(window, cx);
                this.select(ix, cx);
            }))
    }
}

impl Render for Spike {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let began = micros();
        log_line(format_args!("frame {began}"));
        if self.animate {
            window.request_animation_frame();
        }
        if !self.logged_gpu
            && let Some(gpu) = window.gpu_specs()
        {
            self.logged_gpu = true;
            log_line(format_args!(
                "gpu device={:?} driver={:?} {:?} software={}",
                gpu.device_name, gpu.driver_name, gpu.driver_info, gpu.is_software_emulated
            ));
        }
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .bg(palette::GROUND())
            .text_color(palette::TEXT())
            .text_size(px(14.))
            .on_action(
                cx.listener(|_, _: &CloseAndReopen, window, cx| close_and_reopen(window, cx)),
            )
            .child(
                div()
                    .font_family("Space Mono")
                    .text_size(px(18.))
                    .child("Voult GPUI spike"),
            )
            .child(self.field.clone())
            .child(
                div()
                    .id("items")
                    .key_context("ItemList")
                    .track_focus(&self.list)
                    .role(Role::ListBox)
                    .aria_label("Items")
                    // The AT-SPI adapter reads the set size from the container, not the rows.
                    .aria_size_of_set(ROWS)
                    .on_action(cx.listener(|this, _: &Up, _, cx| {
                        this.select(this.selected.saturating_sub(1), cx)
                    }))
                    .on_action(
                        cx.listener(|this, _: &Down, _, cx| this.select(this.selected + 1, cx)),
                    )
                    .on_action(cx.listener(|this, _: &First, _, cx| this.select(0, cx)))
                    .on_action(cx.listener(|this, _: &Last, _, cx| this.select(ROWS - 1, cx)))
                    .flex_1()
                    .min_h_0()
                    .rounded_md()
                    .border_2()
                    .border_color(palette::PANEL())
                    .focus(|style| style.border_color(palette::FOCUS()))
                    .bg(palette::PANEL())
                    .child(
                        uniform_list(
                            "rows",
                            ROWS,
                            cx.processor(|this, range: std::ops::Range<usize>, _, cx| {
                                log_line(format_args!("rows {} {}", range.start, range.end));
                                range.map(|ix| this.row(ix, cx)).collect()
                            }),
                        )
                        .track_scroll(&self.scroll)
                        .size_full(),
                    ),
            )
            .child(
                div().flex().child(
                    Button::new("copy")
                        .label("Copy password")
                        .bg(palette::ACCENT())
                        .text_color(palette::TEXT())
                        .border_1()
                        .border_color(palette::ACCENT_LINE())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clicks += 1;
                            log_line(format_args!("click {}", this.clicks));
                            cx.notify();
                        })),
                ),
            )
            // Painted last: the difference is the CPU time to build, lay out and paint.
            .child(canvas(
                |_, _, _| (),
                move |_, _, _, _| log_line(format_args!("cpu {}", micros() - began)),
            ))
    }
}

/// The app outlives its window (the tray and prompt cases): close, wait, open a fresh one.
fn close_and_reopen(window: &mut Window, cx: &mut App) {
    window.remove_window();
    cx.spawn(async move |cx| {
        cx.background_executor()
            .timer(Duration::from_millis(700))
            .await;
        cx.update(open_window);
        log_line(format_args!("reopened"));
    })
    .detach();
}

fn open_window(cx: &mut App) {
    let bounds = Bounds::centered(None, size(px(520.), px(640.)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some("Voult spike".into()),
            ..Default::default()
        }),
        app_id: Some("dev.voult.spike".into()),
        ..Default::default()
    };
    let opened = cx.open_window(options, |window, cx| {
        let view = cx.new(|cx| Spike::new(window, cx));
        // Root provides Tab and Shift-Tab, and hosts gpui-component's overlays.
        cx.new(|cx| gpui_component::Root::new(view, window, cx))
    });
    cx.spawn(async move |cx| {
        if let Err(error) = opened.await {
            eprintln!("cannot open a window: {error:#}");
            log_line(format_args!("error {error:#}"));
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

fn main() {
    gpui_platform::application()
        .with_quit_mode(QuitMode::Explicit)
        .run(|cx: &mut App| {
            gpui_component::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            let theme = Theme::global_mut(cx);
            theme.colors.ring = palette::FOCUS().into();
            theme.focus_ring = true;
            if let Err(error) = cx.text_system().add_fonts(vec![FONT.into()]) {
                eprintln!("bundled font not loaded: {error:#}");
            }
            secret_field::bind_keys(cx);
            cx.bind_keys([
                KeyBinding::new("up", Up, Some("ItemList")),
                KeyBinding::new("down", Down, Some("ItemList")),
                KeyBinding::new("home", First, Some("ItemList")),
                KeyBinding::new("end", Last, Some("ItemList")),
                KeyBinding::new("ctrl-w", CloseAndReopen, None),
            ]);
            open_window(cx);
        });
}
