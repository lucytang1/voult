//! A modal dialog: scrim, card, focus kept inside, and given back on close.

use std::rc::Rc;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::FocusTrapElement as _;

use super::keys::Back;
use crate::theme::{self, color};

/// Keep one beside the dialog's open state.
pub struct DialogFocus {
    pub handle: FocusHandle,
    previous: Option<FocusHandle>,
}

impl DialogFocus {
    /// Remembers where focus was and moves it into the dialog. Focus a field
    /// afterwards if the dialog has one to fill in.
    pub fn open(window: &mut Window, cx: &mut App) -> Self {
        let previous = window.focused(cx);
        let handle = cx.focus_handle();
        handle.focus(window, cx);
        Self { handle, previous }
    }

    /// Call when the dialog is taken down.
    pub fn close(self, window: &mut Window, cx: &mut App) {
        if let Some(previous) = self.previous {
            previous.focus(window, cx);
        }
    }
}

type Dismiss = Rc<dyn Fn(&mut Window, &mut App)>;

#[derive(IntoElement)]
pub struct Dialog {
    title: SharedString,
    focus: FocusHandle,
    body: Vec<AnyElement>,
    actions: Vec<AnyElement>,
    dismiss: Option<Dismiss>,
}

/// `.child(..)` adds to the body, `.action(..)` to the button row.
pub fn dialog(focus: &DialogFocus, title: impl Into<SharedString>) -> Dialog {
    Dialog {
        title: title.into(),
        focus: focus.handle.clone(),
        body: Vec::new(),
        actions: Vec::new(),
        dismiss: None,
    }
}

impl Dialog {
    /// Buttons, safest first.
    pub fn action(mut self, button: impl IntoElement) -> Self {
        self.actions.push(button.into_any_element());
        self
    }

    /// What `Esc` does.
    pub fn on_dismiss(mut self, f: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.dismiss = Some(Rc::new(f));
        self
    }
}

impl ParentElement for Dialog {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.body.extend(elements);
    }
}

impl RenderOnce for Dialog {
    fn render(self, _: &mut Window, _: &mut App) -> impl IntoElement {
        let card = div()
            .id("dialog")
            .role(Role::Dialog)
            .aria_label(self.title.clone())
            .key_context("Dialog")
            .when_some(self.dismiss, |d, f| {
                d.on_action(move |_: &Back, window, cx| f(window, cx))
            })
            .flex()
            .flex_col()
            .gap_3()
            .w(px(400.))
            .max_h_full()
            .p_6()
            .rounded(theme::WINDOW_RADIUS)
            .bg(color(theme::PANEL))
            .border_1()
            .border_color(color(theme::BORDER))
            .child(
                div()
                    .flex_none()
                    .line_clamp(3)
                    .text_ellipsis()
                    .text_size(theme::SECTION)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.title),
            )
            .children(self.body)
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .pt_2()
                    .children(self.actions),
            )
            .focus_trap("dialog", &self.focus);
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .p_4()
            .bg(rgba(0x0000_00A0))
            .occlude()
            .child(card)
    }
}
