//! `SecretField` (plan 11.4): a password input written on GPUI's input handler.
//! No undo, no copy, no input-method suggestions, nothing readable by assistive
//! technology, wiped on drop.
//!
//! What cannot be wiped: each typed character passes through GPUI's keystroke
//! strings, and a revealed secret through its text layout.

use std::time::Duration;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_proto::Text;
use zeroize::Zeroize as _;

use super::button::icon_button;
use super::secret_buf::{Move, SecretBuf};
use crate::theme::{self, color};

actions!(
    secret_field,
    [
        Backspace,
        Delete,
        WordBackspace,
        WordDelete,
        Left,
        Right,
        WordLeft,
        WordRight,
        Home,
        End,
        SelectLeft,
        SelectRight,
        SelectWordLeft,
        SelectWordRight,
        SelectHome,
        SelectEnd,
        SelectAll,
        Paste,
        Submit,
        Swallow,
    ]
);

const HIDE_AFTER: Duration = Duration::from_secs(30);

pub(super) fn bind_keys(cx: &mut App) {
    let c = Some("SecretField");
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, c),
        KeyBinding::new("shift-backspace", Backspace, c),
        KeyBinding::new("delete", Delete, c),
        KeyBinding::new("ctrl-backspace", WordBackspace, c),
        KeyBinding::new("ctrl-delete", WordDelete, c),
        KeyBinding::new("left", Left, c),
        KeyBinding::new("right", Right, c),
        KeyBinding::new("ctrl-left", WordLeft, c),
        KeyBinding::new("ctrl-right", WordRight, c),
        KeyBinding::new("home", Home, c),
        KeyBinding::new("end", End, c),
        KeyBinding::new("shift-left", SelectLeft, c),
        KeyBinding::new("shift-right", SelectRight, c),
        KeyBinding::new("ctrl-shift-left", SelectWordLeft, c),
        KeyBinding::new("ctrl-shift-right", SelectWordRight, c),
        KeyBinding::new("shift-home", SelectHome, c),
        KeyBinding::new("shift-end", SelectEnd, c),
        KeyBinding::new("ctrl-a", SelectAll, c),
        KeyBinding::new("ctrl-v", Paste, c),
        KeyBinding::new("shift-insert", Paste, c),
        KeyBinding::new("enter", Submit, c),
        // A secret is never copied from here, and these must not reach a
        // binding further out that copies something else.
        KeyBinding::new("ctrl-c", Swallow, c),
        KeyBinding::new("ctrl-x", Swallow, c),
    ]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretEvent {
    Changed,
    /// Enter was pressed.
    Submit,
}

pub struct SecretField {
    label: SharedString,
    focus: FocusHandle,
    buf: SecretBuf,
    revealed: bool,
    /// While set, keys are ignored (an unlock is running).
    read_only: bool,
    _hide: Option<Task<()>>,
}

impl EventEmitter<SecretEvent> for SecretField {}

impl Focusable for SecretField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl SecretField {
    /// `label` is the placeholder and the name for screen readers. Create it
    /// with `cx.new`, and `cx.subscribe` to [`SecretEvent`].
    pub fn new(label: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            label: label.into(),
            focus: cx.focus_handle().tab_stop(true),
            buf: SecretBuf::default(),
            revealed: false,
            read_only: false,
            _hide: None,
        }
    }

    /// A copy to send to the daemon; wiped when dropped.
    pub fn text(&self) -> Text {
        Text::new(self.buf.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn chars(&self) -> usize {
        self.buf.as_str().chars().count()
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.buf.as_str() == other.buf.as_str()
    }

    /// Fills the field (editing an item, a generated password). Emits no event.
    pub fn set(&mut self, text: &str, cx: &mut Context<Self>) {
        self.buf.clear();
        self.buf.insert(text);
        cx.notify();
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.buf.clear();
        self.reveal(false, cx);
    }

    /// After a wrong password the text stays, selected, so typing replaces it.
    pub fn select_all(&mut self, cx: &mut Context<Self>) {
        self.buf.select_all();
        cx.notify();
    }

    pub fn set_read_only(&mut self, read_only: bool, cx: &mut Context<Self>) {
        self.read_only = read_only;
        cx.notify();
    }

    /// Shows or hides the characters. Shown ones hide again after 30 s.
    pub fn reveal(&mut self, revealed: bool, cx: &mut Context<Self>) {
        self.revealed = revealed;
        self._hide = revealed.then(|| {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(HIDE_AFTER).await;
                let _ = this.update(cx, |this, cx| this.reveal(false, cx));
            })
        });
        cx.notify();
    }

    fn edit(&mut self, cx: &mut Context<Self>, change: impl FnOnce(&mut SecretBuf, bool)) {
        if !self.read_only {
            change(&mut self.buf, self.revealed);
            cx.emit(SecretEvent::Changed);
            cx.notify();
        }
    }

    fn go(&mut self, to: Move, extend: bool, cx: &mut Context<Self>) {
        self.buf.go(to, extend, self.revealed);
        cx.notify();
    }

    fn insert(&mut self, text: &str, cx: &mut Context<Self>) {
        self.edit(cx, |buf, _| {
            if !buf.insert(text) {
                crate::LOG.warn("secret field is full", logger::Metadata::new());
            }
        });
    }

    fn paste(&mut self, _: &Paste, _: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = cx.read_from_clipboard() else {
            return;
        };
        // Take ownership of the clipboard strings so these copies are wiped too.
        for entry in item.into_entries() {
            if let ClipboardEntry::String(string) = entry {
                let mut text = string.into_text();
                self.insert(&text, cx);
                text.zeroize();
            }
        }
    }

    /// What is shown, as (before the selection, selected, after).
    fn pieces(&self) -> [SharedString; 3] {
        let text = self.buf.as_str();
        let selection = self.buf.selection();
        let shown = |part: &str| {
            if self.revealed {
                SharedString::from(part.to_owned())
            } else {
                "\u{2022}".repeat(part.chars().count()).into()
            }
        };
        [
            shown(&text[..selection.start]),
            shown(&text[selection.clone()]),
            shown(&text[selection.end..]),
        ]
    }
}

impl EntityInputHandler for SecretField {
    /// The platform can never read the secret back.
    fn text_for_range(
        &mut self,
        _: std::ops::Range<usize>,
        _: &mut Option<std::ops::Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        None
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: 0..0,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<std::ops::Range<usize>> {
        None
    }

    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {}

    fn replace_text_in_range(
        &mut self,
        _: Option<std::ops::Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.insert(text, cx);
    }

    /// Preedit (dead keys, input methods) is discarded; the composed result
    /// arrives through `replace_text_in_range`.
    fn replace_and_mark_text_in_range(
        &mut self,
        _: Option<std::ops::Range<usize>>,
        _: &str,
        _: Option<std::ops::Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) {
    }

    fn bounds_for_range(
        &mut self,
        _: std::ops::Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(bounds)
    }

    fn character_index_for_point(
        &mut self,
        _: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }

    /// `false` makes GPUI disable the Wayland input method while this field has
    /// focus, so no candidates or learning. Plain keys still arrive.
    fn accepts_text_input(&self, _: &mut Window, _: &mut Context<Self>) -> bool {
        false
    }
}

impl Render for SecretField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus.is_focused(window);
        let entity = cx.entity();
        let focus = self.focus.clone();
        let empty = self.buf.is_empty();
        let backwards = self.buf.caret() == self.buf.selection().start;
        let [before, selected, after] = self.pieces();
        let caret = || {
            div()
                .flex_none()
                .w(px(1.))
                .h(crate::theme::at(16.))
                .when(focused, |d| d.bg(color(theme::TEXT)))
        };
        let (eye, name) = match self.revealed {
            true => ("eye-off", "Hide"),
            false => ("eye", "Show"),
        };

        macro_rules! on {
            ($el:ident, $action:ident, $f:expr) => {
                $el = $el.on_action(cx.listener(move |this, _: &$action, _, cx| $f(this, cx)));
            };
        }
        let mut input = div()
            .id("secret")
            .key_context("SecretField")
            .track_focus(&self.focus)
            // No value and no text runs: screen readers get name and role only.
            .role(Role::PasswordInput)
            .aria_label(self.label.clone())
            .relative()
            .flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .items_center()
            .overflow_hidden()
            .whitespace_nowrap()
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(|_, _: &Swallow, _, _| {}))
            .on_action(cx.listener(|_, _: &Submit, _, cx| cx.emit(SecretEvent::Submit)));
        on!(input, Backspace, |t: &mut Self, cx| t
            .edit(cx, |b, w| b.delete(Move::Left, w)));
        on!(input, Delete, |t: &mut Self, cx| t
            .edit(cx, |b, w| b.delete(Move::Right, w)));
        on!(input, WordBackspace, |t: &mut Self, cx| t
            .edit(cx, |b, w| b.delete(Move::WordLeft, w)));
        on!(input, WordDelete, |t: &mut Self, cx| t
            .edit(cx, |b, w| b.delete(Move::WordRight, w)));
        on!(input, Left, |t: &mut Self, cx| t.go(Move::Left, false, cx));
        on!(input, Right, |t: &mut Self, cx| t.go(
            Move::Right,
            false,
            cx
        ));
        on!(input, WordLeft, |t: &mut Self, cx| t.go(
            Move::WordLeft,
            false,
            cx
        ));
        on!(input, WordRight, |t: &mut Self, cx| t.go(
            Move::WordRight,
            false,
            cx
        ));
        on!(input, Home, |t: &mut Self, cx| t.go(Move::Home, false, cx));
        on!(input, End, |t: &mut Self, cx| t.go(Move::End, false, cx));
        on!(input, SelectLeft, |t: &mut Self, cx| t.go(
            Move::Left,
            true,
            cx
        ));
        on!(input, SelectRight, |t: &mut Self, cx| t.go(
            Move::Right,
            true,
            cx
        ));
        on!(input, SelectWordLeft, |t: &mut Self, cx| t.go(
            Move::WordLeft,
            true,
            cx
        ));
        on!(input, SelectWordRight, |t: &mut Self, cx| t.go(
            Move::WordRight,
            true,
            cx
        ));
        on!(input, SelectHome, |t: &mut Self, cx| t.go(
            Move::Home,
            true,
            cx
        ));
        on!(input, SelectEnd, |t: &mut Self, cx| t.go(
            Move::End,
            true,
            cx
        ));
        on!(input, SelectAll, |t: &mut Self, cx| t.select_all(cx));

        let input = input
            .map(|d| {
                if empty {
                    d.child(caret()).child(
                        div()
                            .text_color(color(theme::MUTED))
                            .truncate()
                            .child(self.label.clone()),
                    )
                } else {
                    let selected = (!selected.is_empty()).then(|| {
                        div()
                            .flex_none()
                            .bg(color(theme::ACCENT_LINE))
                            .child(selected)
                    });
                    let (left, right) = match backwards {
                        true => (None, selected),
                        false => (selected, None),
                    };
                    // A long secret overflows to the left of the caret and to
                    // the right of what follows it, so the caret never leaves.
                    d.child(
                        div()
                            .flex()
                            .justify_end()
                            .min_w_0()
                            .overflow_hidden()
                            .child(div().flex_none().child(before))
                            .children(left),
                    )
                    .child(caret())
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .children(right)
                            .child(div().flex_none().child(after)),
                    )
                }
            })
            // Text input is registered during paint; an invisible canvas does that.
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        window.handle_input(&focus, ElementInputHandler::new(bounds, entity), cx);
                    },
                )
                .absolute()
                .size_full(),
            );

        div()
            .flex()
            .items_center()
            .w_full()
            .h(theme::CONTROL)
            .pl_3()
            .rounded(theme::RADIUS)
            .bg(color(theme::SURFACE))
            .border_1()
            .border_color(color(if focused {
                theme::ACCENT_TEXT
            } else {
                theme::BORDER
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| this.focus.clone().focus(window, cx)),
            )
            .child(input)
            .child(
                icon_button(
                    "reveal",
                    eye,
                    format!("{name} {}", self.label.to_lowercase()),
                )
                .on_click(cx.listener(|this, _, _, cx| this.reveal(!this.revealed, cx))),
            )
    }
}
