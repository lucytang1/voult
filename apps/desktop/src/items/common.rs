//! Small things the list, details and editor share.

use chrono::TimeZone as _;
use gpui::*;
use gpui_component::button::Button as Trigger;
use gpui_component::input::InputState;
use voult_core::FolderId;
use voult_proto::app::{Reply, Request};
use voult_proto::{Code, Error};

use crate::daemon;
use crate::theme::{self, color};
use crate::ui::{self, DropdownMenu as _, PopupMenuItem};

/// "3 March 2026, 14:05": two versions often share a day.
pub fn when(ms: u64) -> String {
    i64::try_from(ms)
        .ok()
        .and_then(|ms| chrono::Local.timestamp_millis_opt(ms).single())
        .map_or_else(
            || "an unknown date".into(),
            |t| t.format("%-d %B %Y, %H:%M").to_string(),
        )
}

/// Sends `request`; `then` runs with the reply, and a refusal is shown. After a
/// lock there is nothing to say.
pub fn act(cx: &mut App, request: Request, then: impl FnOnce(Reply, &mut App) + 'static) {
    let reply = daemon::request(cx, request);
    cx.spawn(async move |cx| {
        let reply = reply.await;
        cx.update(|cx| match reply {
            Ok(reply) => then(reply, cx),
            Err(error) => refused(cx, &error),
        });
    })
    .detach();
}

pub fn refused(cx: &mut App, error: &Error) {
    if error.code != Code::Locked {
        crate::LOG.warn(
            format_args!("an item request was refused: {:?}", error.code),
            logger::Metadata::new(),
        );
        ui::toast(cx, error.message.clone());
    }
}

pub fn folder_name(cx: &App, folder: Option<FolderId>) -> String {
    let list = daemon::session(cx).read(cx).list.clone();
    let found = list.folders.iter().find(|f| Some(f.id) == folder);
    found.map_or_else(|| "Unfiled".into(), |f| f.name.clone())
}

/// A button that opens a menu of choices.
pub fn choose<T: Clone + 'static>(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    name: impl Into<SharedString>,
    choices: Vec<(T, String)>,
    pick: impl Fn(T, &mut Window, &mut App) + Clone + 'static,
) -> impl IntoElement {
    Trigger::new(id)
        .label(ui::shown(label))
        .accessibility_label(ui::shown(name))
        .outline()
        .dropdown_caret(true)
        .h(theme::CONTROL)
        .max_w_full()
        .dropdown_menu(move |mut menu, _, _| {
            for (value, label) in choices.clone() {
                let pick = pick.clone();
                menu = menu.item(
                    PopupMenuItem::new(ui::shown(label))
                        .on_click(move |_, window, cx| pick(value.clone(), window, cx)),
                );
            }
            menu.max_h(px(320.)).scrollable(true)
        })
}

/// Every folder, and "Unfiled", for [`choose`].
pub fn folder_choices(cx: &App) -> Vec<(Option<FolderId>, String)> {
    let list = daemon::session(cx).read(cx).list.clone();
    let folders = list.folders.iter().map(|f| (Some(f.id), f.name.clone()));
    std::iter::once((None, "Unfiled".into()))
        .chain(folders)
        .collect()
}

/// A text field holding `value`, with the caret at its end.
pub fn input(
    window: &mut Window,
    cx: &mut App,
    placeholder: &'static str,
    value: &str,
) -> Entity<InputState> {
    let state = ui::input_state(window, cx, placeholder, "");
    let value = value.to_string();
    state.update(cx, |state, cx| state.set_value(value, window, cx));
    state
}

/// A small muted label.
pub fn caption(label: impl Into<SharedString>) -> impl IntoElement {
    ui::text(label)
        .text_size(theme::SMALL)
        .text_color(color(theme::MUTED))
}

/// A secret on screen: spaced in fours for reading aloud, with a visible mark
/// for real spaces. Plain GPUI text, so it is not in the accessibility tree.
pub fn shown_secret(secret: &str) -> Div {
    let chars: Vec<char> = secret
        .chars()
        .map(|c| if c == ' ' { '\u{2423}' } else { c })
        .collect();
    div()
        .flex()
        .flex_wrap()
        .gap_x_2()
        .min_w_0()
        .map_figures()
        .children(
            chars
                .chunks(4)
                .map(|four| div().child(four.iter().collect::<String>())),
        )
}

trait Figures: Styled + Sized {
    fn map_figures(mut self) -> Self {
        self.text_style().font_features =
            Some(FontFeatures(std::sync::Arc::new(vec![("tnum".into(), 1)])));
        self
    }
}
impl Figures for Div {}

/// The widest the details and the editor get.
pub const COLUMN: Rems = theme::at(600.);

/// Keeps the part of a scrolling column that has keyboard focus in view; GPUI
/// does not do that by itself. Wrap every direct child in [`Follow::part`].
#[derive(Default)]
pub struct Follow {
    scroll: ScrollHandle,
    parts: Vec<FocusHandle>,
    focused: Option<usize>,
}

impl Follow {
    pub fn column(
        &mut self,
        id: &'static str,
        children: Vec<AnyElement>,
        window: &Window,
        cx: &mut App,
    ) -> Stateful<Div> {
        while self.parts.len() < children.len() {
            self.parts.push(cx.focus_handle());
        }
        let parts = &self.parts[..children.len()];
        let focused = parts.iter().position(|p| p.contains_focused(window, cx));
        if focused != self.focused {
            self.focused = focused;
            if let Some(ix) = focused {
                self.scroll.scroll_to_item(ix);
            }
        }
        let wrapped = children
            .into_iter()
            .zip(parts)
            .enumerate()
            .map(|(i, (child, focus))| {
                div()
                    .id((id, i))
                    .flex_none()
                    .w_full()
                    // A wide window must not push the buttons far from
                    // what they act on.
                    .max_w(COLUMN)
                    .track_focus(focus)
                    // Room for focus rings, which scrolling would clip.
                    .px_6()
                    .py_2()
                    .child(child)
            });
        div()
            .id(id)
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .py_2()
            .overflow_y_scroll()
            .track_scroll(&self.scroll)
            .children(wrapped)
    }
}
