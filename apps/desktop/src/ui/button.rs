//! Buttons. Every one is a tab stop with a keyboard-only focus ring, and fires
//! on click, Enter and Space.

use std::rc::Rc;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::tooltip::Tooltip;

use super::icons::icon;
use crate::theme::{self, color};

type Handler = Rc<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// The 2 px ring, 2 px off the control.
pub fn focus_ring(style: StyleRefinement) -> StyleRefinement {
    let ring = |hex, spread| BoxShadow {
        color: color(hex),
        offset: point(px(0.), px(0.)),
        blur_radius: px(0.),
        spread_radius: px(spread),
        inset: false,
    };
    style.shadow(vec![ring(theme::ACCENT_TEXT, 4.), ring(theme::GROUND, 2.)])
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Normal,
    Primary,
    Danger,
    Link,
    /// No outline: icons and quiet actions.
    Ghost,
}

#[derive(IntoElement)]
pub struct Button {
    id: ElementId,
    label: SharedString,
    kind: Kind,
    icon: Option<&'static str>,
    icon_only: bool,
    disabled: bool,
    busy: bool,
    full: bool,
    name: Option<SharedString>,
    focus: Option<FocusHandle>,
    on_click: Option<Handler>,
}

/// A normal button with a text label.
pub fn button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
    Button {
        id: id.into(),
        label: super::shown(label),
        kind: Kind::Normal,
        icon: None,
        icon_only: false,
        disabled: false,
        busy: false,
        full: false,
        name: None,
        focus: None,
        on_click: None,
    }
}

/// An icon alone. `name` is its tooltip and its name for screen readers.
pub fn icon_button(
    id: impl Into<ElementId>,
    icon: &'static str,
    name: impl Into<SharedString>,
) -> Button {
    let mut b = button(id, name);
    b.kind = Kind::Ghost;
    b.icon = Some(icon);
    b.icon_only = true;
    b
}

impl Button {
    /// The one main action of a view.
    pub fn primary(mut self) -> Self {
        self.kind = Kind::Primary;
        self
    }
    pub fn danger(mut self) -> Self {
        self.kind = Kind::Danger;
        self
    }
    pub fn link(mut self) -> Self {
        self.kind = Kind::Link;
        self
    }
    pub fn ghost(mut self) -> Self {
        self.kind = Kind::Ghost;
        self
    }
    pub fn icon(mut self, name: &'static str) -> Self {
        self.icon = Some(name);
        self
    }
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
    /// Its action is running: looks disabled and ignores presses, but keeps
    /// the keyboard focus it has.
    pub fn busy(mut self, busy: bool) -> Self {
        self.busy = busy;
        self
    }
    /// Stretches to the width of its container.
    pub fn full(mut self) -> Self {
        self.full = true;
        self
    }
    /// A longer name for screen readers than the visible label.
    pub fn name(mut self, name: impl Into<SharedString>) -> Self {
        self.name = Some(super::shown(name));
        self
    }
    /// To give the button focus from code.
    pub fn focus(mut self, handle: &FocusHandle) -> Self {
        self.focus = Some(handle.clone());
        self
    }
    pub fn on_click(mut self, f: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static) -> Self {
        self.on_click = Some(Rc::new(f));
        self
    }
}

impl RenderOnce for Button {
    fn render(self, _: &mut Window, _: &mut App) -> impl IntoElement {
        let (bg, hover, border, fg) = match self.kind {
            Kind::Normal => (
                Some(theme::SURFACE),
                theme::HOVER,
                theme::BORDER,
                theme::TEXT,
            ),
            Kind::Primary => (
                Some(theme::ACCENT),
                theme::ACCENT_HOVER,
                theme::ACCENT_LINE,
                theme::TEXT,
            ),
            Kind::Danger => (
                Some(theme::SURFACE),
                theme::HOVER,
                theme::BORDER,
                theme::DANGER,
            ),
            Kind::Link => (None, theme::HOVER, 0, theme::ACCENT_TEXT),
            Kind::Ghost => (None, theme::HOVER, 0, theme::TEXT),
        };
        let outlined = bg.is_some();
        let label = self.label.clone();
        let tooltip = self.icon_only.then(|| label.clone());
        div()
            .id(self.id)
            .role(Role::Button)
            .aria_label(self.name.unwrap_or_else(|| label.clone()))
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .gap_2()
            .h(theme::CONTROL)
            .map(|d| match self.icon_only {
                true => d.w(theme::CONTROL),
                false => d.px_3(),
            })
            .when(self.full, |d| d.w_full())
            .rounded(theme::RADIUS)
            .border_1()
            .when_some(bg, |d, bg| d.bg(color(bg)))
            .border_color(if outlined {
                color(border)
            } else {
                transparent_black()
            })
            .text_color(color(fg))
            .font_weight(FontWeight::MEDIUM)
            .whitespace_nowrap()
            .when(self.disabled || self.busy, |d| d.opacity(0.45))
            .when(!self.disabled && !self.busy, |d| {
                d.cursor_pointer().hover(move |s| s.bg(color(hover)))
            })
            .when(!self.disabled || self.busy, |d| {
                d.map(|d| match &self.focus {
                    Some(handle) => d.track_focus(&handle.clone().tab_stop(true)),
                    None => d.tab_index(0),
                })
                .focus_visible(focus_ring)
            })
            .when_some(tooltip, |d, text| {
                d.tooltip(move |window, cx| Tooltip::new(text.clone()).build(window, cx))
            })
            // A press on a button must not start a window drag or move focus away.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .when_some(self.icon, |d, name| d.child(icon(name, color(fg))))
            .when(!self.icon_only, |d| d.child(label))
            .when_some(
                self.on_click.filter(|_| !self.disabled && !self.busy),
                |d, f| d.on_click(move |event, window, cx| f(event, window, cx)),
            )
    }
}
