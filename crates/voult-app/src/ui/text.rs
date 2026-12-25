//! Ordinary (not secret) text input, on gpui-component's input.

use gpui::*;
use gpui_component::input::{Input, InputState, Textarea, TextareaState};

use crate::theme::{self, color};

/// Create once, in the view's `new`. Subscribe with `cx.subscribe_in` for
/// `InputEvent::{Change, PressEnter}`; read with `state.read(cx).value()`.
pub fn input_state(
    window: &mut Window,
    cx: &mut App,
    placeholder: &'static str,
    value: &str,
) -> Entity<InputState> {
    let value = value.to_string();
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .default_value(value)
    })
}

/// Several lines, for notes.
pub fn textarea_state(window: &mut Window, cx: &mut App, value: &str) -> Entity<TextareaState> {
    let value = value.to_string();
    cx.new(|cx| TextareaState::new(window, cx).rows(5).default_value(value))
}

/// A small muted label above a control.
pub fn labelled(label: impl Into<SharedString>, control: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_size(theme::SMALL)
                .text_color(color(theme::MUTED))
                .child(label.into()),
        )
        .child(control)
}

/// A single-line field, 32 px high like the other controls. `Input::h` itself
/// only applies to several lines, and its sizes count in rems (here 13 px).
pub fn input(state: &Entity<InputState>) -> Input {
    Styled::h(Input::new(state), theme::CONTROL)
}

/// A labelled single-line field.
pub fn text_field(label: &'static str, state: &Entity<InputState>) -> Div {
    labelled(label, input(state).aria_label(label))
}

/// A labelled multi-line field.
pub fn text_area(label: &'static str, state: &Entity<TextareaState>) -> Div {
    labelled(label, Textarea::new(state).aria_label(label))
}
