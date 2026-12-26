//! Pieces shared by Settings, Devices and first run: a dialog with a view of its
//! own, a checkbox and a choice chip, and the password pair.

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_proto::Text;
use voult_proto::app::{MIN_PASSWORD, Provider, Reply, Request};

use crate::daemon;
use crate::theme::{self, color};
use crate::ui::{self, SecretEvent, SecretField};

/// Emitted by a dialog's view when it is done with.
pub struct Closed;

/// A dialog with a view of its own, and where focus was before it. The view
/// says `Closed` when it is done with.
pub struct Opened {
    view: AnyView,
    previous: Option<FocusHandle>,
    _sub: Subscription,
}

impl Opened {
    /// `slot` names the field of the screen that holds the dialog.
    pub fn open<S: 'static, V: Render + EventEmitter<Closed>>(
        slot: fn(&mut S) -> &mut Option<Opened>,
        window: &mut Window,
        cx: &mut Context<S>,
        build: fn(&mut Window, &mut Context<V>) -> V,
    ) -> Self {
        let previous = window.focused(cx);
        let view = cx.new(|cx| build(window, cx));
        let sub = cx.subscribe_in(&view, window, move |this, _, _: &Closed, window, cx| {
            if let Some(Opened {
                previous: Some(previous),
                ..
            }) = slot(this).take()
            {
                previous.focus(window, cx);
            }
            cx.notify();
        });
        Self {
            view: view.into(),
            previous,
            _sub: sub,
        }
    }

    pub fn view(&self) -> AnyView {
        self.view.clone()
    }
}

/// A muted paragraph.
#[track_caller]
pub fn muted(text: impl Into<SharedString>) -> Stateful<Div> {
    ui::text(text).text_color(color(theme::MUTED))
}

/// A warning with its icon.
#[track_caller]
pub fn warning(text: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .gap_2()
        .child(
            div()
                .pt_0p5()
                .child(ui::icon("triangle-alert", color(theme::WARN))),
        )
        .child(ui::text(text).flex_1().min_w_0())
}

/// The title of a part of a screen, with a hairline above it.
#[track_caller]
pub fn section(title: &'static str) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_none()
        .gap_3()
        .py_4()
        .border_t_1()
        .border_color(color(theme::HAIRLINE))
        .child(
            ui::text(title)
                .text_size(theme::SECTION)
                .font_weight(FontWeight::SEMIBOLD),
        )
}

/// A row of buttons that wraps.
pub fn actions() -> Div {
    div().flex().flex_wrap().items_center().gap_2()
}

pub fn checkbox(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let label = ui::shown(label);
    div()
        .id(id)
        .role(Role::CheckBox)
        .aria_label(label.clone())
        .aria_toggled(if checked {
            Toggled::True
        } else {
            Toggled::False
        })
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .gap_2()
        .min_h(theme::CONTROL)
        .px_1()
        .rounded(theme::RADIUS)
        .cursor_pointer()
        .hover(|s| s.bg(color(theme::HOVER)))
        .focus_visible(ui::focus_ring)
        .on_click(on_click)
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(theme::at(20.))
                .rounded_sm()
                .border_1()
                .border_color(color(if checked {
                    theme::ACCENT_TEXT
                } else {
                    theme::MUTED
                }))
                .when(checked, |d| {
                    d.bg(color(theme::ACCENT))
                        .child(ui::icon("check", color(theme::TEXT)))
                }),
        )
        .child(div().flex_1().min_w_0().child(label))
}

/// One of a few values side by side.
pub fn choice(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    name: impl Into<SharedString>,
    selected: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::RadioButton)
        .aria_label(ui::shown(name))
        .aria_toggled(if selected {
            Toggled::True
        } else {
            Toggled::False
        })
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .h(theme::CONTROL)
        .px_3()
        .rounded(theme::RADIUS)
        .border_1()
        .border_color(color(if selected {
            theme::ACCENT_TEXT
        } else {
            theme::BORDER
        }))
        .bg(color(if selected {
            theme::ACCENT
        } else {
            theme::SURFACE
        }))
        .cursor_pointer()
        .when(!selected, |d| d.hover(|s| s.bg(color(theme::HOVER))))
        .focus_visible(ui::focus_ring)
        .on_click(on_click)
        .child(ui::shown(label))
}

pub fn provider_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Drive => "Google Drive",
        Provider::Dropbox => "Dropbox",
        Provider::Folder => "a folder",
    }
}

// -- keyboard --------------------------------------------------------------

/// GPUI does not scroll to what gets focus. Put the parts of a scrolling column
/// through this, as its first and direct children, and a part that Tab moves
/// into is scrolled into view.
#[derive(Default)]
pub struct Follow {
    pub scroll: ScrollHandle,
    parts: Vec<FocusHandle>,
    seen: Option<FocusHandle>,
}

impl Follow {
    pub fn parts(&mut self, parts: Vec<Div>, window: &Window, cx: &App) -> Vec<Div> {
        self.parts.resize_with(parts.len(), || cx.focus_handle());
        let focused = window.focused(cx);
        if focused != self.seen {
            // A click needs no help, and must not make the page jump.
            if window.last_input_was_keyboard()
                && let Some(ix) = self
                    .parts
                    .iter()
                    .position(|part| part.contains_focused(window, cx))
            {
                self.scroll.scroll_to_item(ix);
            }
            self.seen = focused;
        }
        let parts = parts.into_iter().zip(&self.parts);
        parts
            .map(|(part, handle)| part.track_focus(handle))
            .collect()
    }
}

// -- a new password --------------------------------------------------------

/// The daemon refuses a shorter master password; said while typing.
const TOO_SHORT: &str = "Use at least 8 characters.";

/// A new password typed twice, with the daemon's strength estimate.
pub struct PasswordPair {
    first: Entity<SecretField>,
    again: Entity<SecretField>,
    score: Option<u8>,
    /// Only the estimate of the latest text counts.
    asked: u64,
    /// Words the estimate should treat as easy to guess.
    pub context: Vec<String>,
    _subs: [Subscription; 2],
}

pub enum PairEvent {
    Changed,
    Submit,
}

impl EventEmitter<PairEvent> for PasswordPair {}

impl Focusable for PasswordPair {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.first.focus_handle(cx)
    }
}

impl PasswordPair {
    pub fn new(
        first: &'static str,
        again: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let first = cx.new(|cx| SecretField::new(first, cx));
        let again = cx.new(|cx| SecretField::new(again, cx));
        let subs = [
            cx.subscribe_in(&first, window, |this, _, event, window, cx| match event {
                SecretEvent::Changed => this.changed(cx),
                SecretEvent::Submit => this.again.focus_handle(cx).focus(window, cx),
            }),
            cx.subscribe_in(&again, window, |_, _, event, _, cx| match event {
                SecretEvent::Changed => {
                    cx.emit(PairEvent::Changed);
                    cx.notify();
                }
                SecretEvent::Submit => cx.emit(PairEvent::Submit),
            }),
        ];
        Self {
            first,
            again,
            score: None,
            asked: 0,
            context: Vec::new(),
            _subs: subs,
        }
    }

    pub fn is_empty(&self, cx: &App) -> bool {
        self.first.read(cx).is_empty() || self.again.read(cx).is_empty()
    }

    /// Anything in either field, which going back would lose.
    pub fn typed(&self, cx: &App) -> bool {
        !self.first.read(cx).is_empty() || !self.again.read(cx).is_empty()
    }

    /// The password, or what to tell the user.
    pub fn password(&self, cx: &App) -> Result<Text, &'static str> {
        if self.first.read(cx).chars() < MIN_PASSWORD {
            return Err(TOO_SHORT);
        }
        if !self.first.read(cx).matches(self.again.read(cx)) {
            return Err("The two passwords differ.");
        }
        Ok(self.first.read(cx).text())
    }

    pub fn set_read_only(&self, read_only: bool, cx: &mut App) {
        for field in [&self.first, &self.again] {
            field.update(cx, |f, cx| f.set_read_only(read_only, cx));
        }
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        for field in [&self.first, &self.again] {
            field.update(cx, |f, cx| f.clear(cx));
        }
        self.changed(cx);
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        self.asked += 1;
        cx.emit(PairEvent::Changed);
        if self.first.read(cx).is_empty() {
            self.score = None;
            return cx.notify();
        }
        let asked = self.asked;
        let request = Request::Strength {
            password: self.first.read(cx).text(),
            context: self.context.clone(),
        };
        let reply = daemon::request(cx, request);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                if let (true, Ok(Reply::Strength(s))) = (this.asked == asked, reply) {
                    this.score = Some(s.score);
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for PasswordPair {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let chars = self.first.read(cx).chars();
        let (filled, words, tone) = match self.score {
            None => (0, "A few unrelated words make a strong one.", theme::MUTED),
            Some(0 | 1) => (1, "Too easy to guess", theme::DANGER),
            Some(2) => (2, "Could be stronger", theme::WARN),
            Some(3) => (3, "Good", theme::ACCENT_TEXT),
            Some(_) => (4, "Strong", theme::ACCENT_TEXT),
        };
        // Said before anything about its strength.
        let (filled, words, tone) = match chars {
            1..MIN_PASSWORD => (filled.min(1), TOO_SHORT, theme::WARN),
            _ => (filled, words, tone),
        };
        let bar = (0..4).map(|i| {
            div()
                .flex_1()
                .h(theme::at(4.))
                .rounded_sm()
                .bg(color(if i < filled { tone } else { theme::HAIRLINE }))
        });
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(self.first.clone())
            .child(div().flex().gap_1().children(bar))
            .child(
                ui::text(words)
                    .text_size(theme::SMALL)
                    .text_color(color(tone)),
            )
            .child(self.again.clone())
    }
}
