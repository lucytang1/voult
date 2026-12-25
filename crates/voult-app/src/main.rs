//! The Voult app: `voult-app` (main window), `voult-app --unlock` and
//! `voult-app --prompt`. See DESIGN.md.

#![forbid(unsafe_op_in_unsafe_fn)]

mod daemon;
mod instance;
mod items;
mod prompts;
mod removed;
mod sandboxed;
mod settings;
mod setup;
mod shell;
mod small;
mod theme;
mod ui;
mod unlock;

use std::io::Write as _;
use std::sync::atomic::{AtomicI32, Ordering};

use futures::StreamExt as _;
use gpui::*;
use logger::{Metadata, VoultContext, VoultLogger};

pub(crate) const LOG: VoultLogger = logger::Logger::create(VoultContext::App);
const APP_ID: &str = "dev.voult.app";

/// The exit code of the small windows: dismissed until something succeeds.
static EXIT: AtomicI32 = AtomicI32::new(1);

pub(crate) fn succeed() {
    EXIT.store(0, Ordering::SeqCst);
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Main,
    Unlock,
    Prompt,
}

fn main() {
    logger::init();
    let mut args = std::env::args().skip(1);
    let mode = match (args.next().as_deref(), args.next()) {
        (None, _) => Mode::Main,
        (Some("--unlock"), None) => Mode::Unlock,
        (Some("--prompt"), None) => Mode::Prompt,
        _ => {
            eprintln!("usage: voult-app [--unlock | --prompt]");
            std::process::exit(2);
        }
    };
    let others = match mode {
        Mode::Main => match instance::claim() {
            instance::Claim::Mine(others) => Some(others),
            instance::Claim::Forwarded => return,
            instance::Claim::Unavailable => None,
        },
        _ => None,
    };
    if mode == Mode::Main {
        succeed();
    }

    gpui_platform::application()
        .with_assets(ui::Assets)
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx| {
            gpui_component::init(cx);
            theme::apply(cx);
            ui::bind_keys(cx);
            daemon::start(cx, mode == Mode::Main);
            cx.on_action(|_: &ui::keys::Lock, cx| daemon::lock(cx));
            cx.observe_keystrokes(|_, _, cx| daemon::activity(cx))
                .detach();
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
            open(mode, cx);
            if let Some(mut others) = others {
                cx.spawn(async move |cx| {
                    while others.next().await.is_some() {
                        cx.update(bring_forward);
                    }
                })
                .detach();
            }
        });
    std::process::exit(EXIT.load(Ordering::SeqCst));
}

/// A second `voult-app` was started. GPUI cannot activate an existing window
/// with a token handed to it, but GNOME focuses new windows: replace ours,
/// unless that would lose typed text.
fn bring_forward(cx: &mut App) {
    let old = cx.windows();
    if let Some(window) = old.first() {
        let done = window.update(cx, |_, window, cx| {
            let stay = window.is_window_active() || shell::unsaved(cx);
            if stay {
                window.activate_window();
            }
            stay
        });
        if done.unwrap_or(false) {
            return;
        }
    }
    open(Mode::Main, cx);
    for window in old {
        let _ = window.update(cx, |_, window, _| window.remove_window());
    }
}

fn open(mode: Mode, cx: &mut App) {
    // The window's size includes the client-side shadow around it.
    let (width, height) = match mode {
        Mode::Main => (1100., 720.),
        Mode::Unlock => (360., 420.),
        Mode::Prompt => (400., 360.),
    };
    let margin = 40.;
    let bounds = Bounds::centered(None, size(px(width + margin), px(height + margin)), cx);
    let title = match mode {
        Mode::Main => "Voult",
        Mode::Unlock => "Unlock Voult",
        Mode::Prompt => "Voult request",
    };
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        // Unlike the bounds, the minimum is of the visible frame.
        window_min_size: (mode == Mode::Main).then(|| size(px(900.), px(600.))),
        is_resizable: mode == Mode::Main,
        titlebar: Some(TitlebarOptions {
            title: Some(title.into()),
            appears_transparent: true,
            traffic_light_position: None,
        }),
        window_decorations: Some(WindowDecorations::Client),
        window_background: WindowBackgroundAppearance::Transparent,
        app_id: Some(APP_ID.into()),
        ..Default::default()
    };
    let opened = cx.open_window(options, move |window, cx| {
        window.set_window_title(title);
        if mode != Mode::Main {
            announce_focus(window, cx);
        }
        let view: AnyView = match mode {
            Mode::Main => cx.new(|cx| shell::MainWindow::new(window, cx)).into(),
            _ => cx
                .new(|cx| small::SmallWindow::new(mode == Mode::Prompt, window, cx))
                .into(),
        };
        // Root provides Tab, Shift-Tab, the frame's shadow and overlays.
        cx.new(|cx| gpui_component::Root::new(view, window, cx))
    });
    cx.spawn(async move |cx| {
        if let Err(error) = opened.await {
            LOG.error(
                format_args!("cannot open a window: {error:#}"),
                Metadata::new(),
            );
            EXIT.store(1, Ordering::SeqCst);
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

/// Prints `focused` once: the daemon raises a notification if it never comes.
fn announce_focus(window: &mut Window, cx: &mut App) {
    let watcher = cx.new(|_| false);
    let report = |done: &mut bool, window: &Window| {
        if window.is_window_active() && !*done {
            *done = true;
            let mut out = std::io::stdout();
            let _ = writeln!(out, "focused").and_then(|()| out.flush());
        }
    };
    watcher.update(cx, |done, cx| {
        report(done, window);
        cx.observe_window_activation(window, move |done, window, _| report(done, window))
            .detach();
    });
    // Kept alive as long as the window.
    window.on_window_should_close(cx, move |_, _| {
        let _ = &watcher;
        true
    });
}
