//! A password input written straight on GPUI's input handler. It has no undo, copy or cut,
//! keeps no input-method preedit, and holds the secret in one fixed buffer that is wiped.

use std::ops::Range;
use std::sync::atomic::{Ordering, compiler_fence};

use gpui::prelude::FluentBuilder as _;
use gpui::*;

use crate::{log_line, palette};

actions!(secret_field, [Backspace, Clear, Paste]);

const CAPACITY: usize = 1024;

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some("SecretField")),
        KeyBinding::new("ctrl-backspace", Clear, Some("SecretField")),
        KeyBinding::new("ctrl-v", Paste, Some("SecretField")),
    ]);
}

/// Volatile writes, so the compiler cannot drop the wipe of memory that is never read again.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn wipe_string(text: String) {
    wipe(&mut text.into_bytes());
}

/// Fixed capacity on the heap: it never reallocates, so no stale copy is left behind.
struct SecretBuf {
    bytes: Box<[u8; CAPACITY]>,
    len: usize,
}

impl SecretBuf {
    fn as_str(&self) -> &str {
        // Only whole `&str`s are appended and whole chars removed.
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }

    fn fits(&self, more: usize) -> bool {
        more <= CAPACITY - self.len
    }

    /// Refuses input that does not fit: a silently truncated password would be worse.
    fn push(&mut self, text: &str) -> bool {
        if !self.fits(text.len()) {
            return false;
        }
        let end = self.len + text.len();
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        true
    }

    fn pop(&mut self) {
        if let Some(c) = self.as_str().chars().next_back() {
            let start = self.len - c.len_utf8();
            wipe(&mut self.bytes[start..self.len]);
            self.len = start;
        }
    }

    fn clear(&mut self) {
        wipe(&mut self.bytes[..]);
        self.len = 0;
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.clear();
    }
}

pub struct SecretField {
    focus: FocusHandle,
    secret: SecretBuf,
}

impl SecretField {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle().tab_stop(true),
            secret: SecretBuf {
                bytes: Box::new([0; CAPACITY]),
                len: 0,
            },
        }
    }

    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    fn insert(&mut self, text: &str, cx: &mut Context<Self>) {
        // Line breaks and other controls never belong in a password.
        let parts = || text.split(char::is_control);
        // Checked up front: a multi-line paste must not be kept in part.
        if !self.secret.fits(parts().map(str::len).sum()) {
            eprintln!("secret field is full, input dropped");
            return;
        }
        for part in parts() {
            self.secret.push(part);
        }
        self.changed(cx);
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        // Spike only, and only when VOULT_SPIKE_LOG is set: lets check.py verify the content.
        log_line(format_args!("secret={}", self.secret.as_str()));
        cx.notify();
    }

    fn backspace(&mut self, _: &Backspace, _: &mut Window, cx: &mut Context<Self>) {
        self.secret.pop();
        self.changed(cx);
    }

    fn clear(&mut self, _: &Clear, _: &mut Window, cx: &mut Context<Self>) {
        self.secret.clear();
        self.changed(cx);
    }

    fn paste(&mut self, _: &Paste, _: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = cx.read_from_clipboard() else {
            return;
        };
        // Take ownership of the clipboard strings so this copy can be wiped too.
        for entry in item.into_entries() {
            if let ClipboardEntry::String(string) = entry {
                let text = string.into_text();
                self.insert(&text, cx);
                wipe_string(text);
            }
        }
    }
}

impl EntityInputHandler for SecretField {
    /// The platform can never read the secret back.
    fn text_for_range(
        &mut self,
        _: Range<usize>,
        _: &mut Option<Range<usize>>,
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
        let end = self.secret.as_str().encode_utf16().count();
        Some(UTF16Selection {
            range: end..end,
            reversed: false,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        None
    }

    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {}

    fn replace_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.insert(text, cx);
    }

    /// Preedit (dead keys, input methods) is discarded; the composed result arrives
    /// through `replace_text_in_range`.
    fn replace_and_mark_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        _: &str,
        _: Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) {
    }

    fn bounds_for_range(
        &mut self,
        _: Range<usize>,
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

    /// `false` makes GPUI disable the Wayland input method while this field has focus, so no
    /// candidates or learning. Plain key presses still reach `replace_text_in_range`.
    fn accepts_text_input(&self, _: &mut Window, _: &mut Context<Self>) -> bool {
        false
    }
}

impl Render for SecretField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let chars = self.secret.as_str().chars().count();
        let focused = self.focus.is_focused(window);
        let entity = cx.entity();
        let focus = self.focus.clone();
        div()
            .id("secret")
            .key_context("SecretField")
            .track_focus(&self.focus)
            // No aria value and no text runs: assistive technology gets the name and role only.
            .role(Role::PasswordInput)
            .aria_label("Master password")
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::clear))
            .on_action(cx.listener(Self::paste))
            .on_click(cx.listener(|this, _, window, cx| this.focus.focus(window, cx)))
            .relative()
            .flex()
            .items_center()
            .h(px(36.))
            .px_3()
            .overflow_hidden()
            .rounded_md()
            .border_2()
            .border_color(palette::ACCENT_LINE())
            .focus(|style| style.border_color(palette::FOCUS()))
            .bg(palette::SURFACE())
            .cursor(CursorStyle::IBeam)
            .child(if chars == 0 {
                div().text_color(palette::MUTED()).child("Master password")
            } else {
                div().whitespace_nowrap().child("\u{2022}".repeat(chars))
            })
            .when(focused && chars > 0, |el| {
                el.child(div().w(px(1.5)).h(px(18.)).bg(palette::TEXT()))
            })
            // Text input has to be registered during paint; an invisible canvas does that.
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        window.handle_input(&focus, ElementInputHandler::new(bounds, entity), cx);
                    },
                )
                .absolute()
                .size_full(),
            )
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: `gpui::*` brings in a `test` macro that shadows the built-in one.
    use super::{CAPACITY, SecretBuf};

    #[test]
    fn wipes_removed_bytes_and_refuses_overflow() {
        let mut buf = SecretBuf {
            bytes: Box::new([0; CAPACITY]),
            len: 0,
        };
        assert!(buf.push("pa\u{e9}"));
        buf.pop();
        assert_eq!(buf.as_str(), "pa");
        assert_eq!(&buf.bytes[2..4], &[0, 0]);

        assert!(!buf.push(&"x".repeat(CAPACITY - 1)));
        assert_eq!(buf.as_str(), "pa");

        buf.clear();
        assert!(buf.bytes.iter().all(|b| *b == 0));
    }
}
