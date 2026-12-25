//! Items: the list and details columns, and the questions they ask.
//!
//! The screen lives as long as the unlocked shell, so a lock drops the list
//! state, the details, the editor and every revealed secret with it.

mod common;
mod detail;
mod editor;
mod generator;
mod list;
mod model;
mod questions;
mod sidebar;

use gpui::*;
use gpui_component::input::InputState;
use voult_core::ItemId;

pub use sidebar::Sidebar;

use self::detail::{Detail, DetailEvent};
use self::editor::{Editor, EditorEvent};
use self::questions::named;
use crate::daemon;
use crate::shell::{self, Nav, Place};
use crate::ui::{self, DialogFocus, keys};

/// What waits until the user has let go of their edits.
#[derive(Clone, Copy)]
pub enum Then {
    Show(ItemId),
    New,
    Close,
}

/// A question on screen.
pub enum Ask {
    Discard(Then),
    Purge(Vec<ItemId>),
    Merge { into: ItemId, from: ItemId },
}

pub struct ItemsScreen {
    nav: Entity<Nav>,
    search: Entity<InputState>,
    list: FocusHandle,
    scroll: UniformListScrollHandle,
    shown: list::Shown,
    selected: Vec<ItemId>,
    cursor: Option<ItemId>,
    anchor: Option<ItemId>,
    /// Just saved: selected before the list that holds it has arrived.
    coming: Option<ItemId>,
    /// `coming` is new: if the search or folder hides it, show it anyway.
    reveal: bool,
    detail: Option<(Entity<Detail>, Subscription)>,
    editor: Option<(Entity<Editor>, Subscription)>,
    ask: Option<(DialogFocus, Ask)>,
    _subs: [Subscription; 3],
}

impl ItemsScreen {
    pub fn new(
        nav: Entity<Nav>,
        search: Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let session = daemon::session(cx);
        let subs = [
            cx.observe_in(&session, window, |this, _, window, cx| {
                this.refilter(window, cx);
                cx.notify();
            }),
            cx.observe_in(&nav, window, |this, _, window, cx| {
                this.refilter(window, cx);
                cx.notify();
            }),
            cx.observe_in(&search, window, |this, _, window, cx| {
                this.refilter(window, cx);
                cx.notify();
            }),
        ];
        let mut this = Self {
            nav,
            search,
            list: cx.focus_handle().tab_stop(true),
            scroll: UniformListScrollHandle::new(),
            shown: list::Shown::default(),
            selected: Vec::new(),
            cursor: None,
            anchor: None,
            coming: None,
            reveal: false,
            detail: None,
            editor: None,
            ask: None,
            _subs: subs,
        };
        this.refilter(window, cx);
        this
    }

    /// Makes the details follow the selection.
    fn show_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let one = self.cursor.filter(|_| self.selected.len() == 1);
        let shown = self.detail.as_ref().map(|(d, _)| d.read(cx).item);
        if one != shown {
            // A new entity: nothing revealed carries over to another item.
            self.detail = one.map(|item| {
                let detail = cx.new(|cx| Detail::new(item, cx));
                let sub = cx.subscribe_in(&detail, window, Self::detail_event);
                (detail, sub)
            });
        }
        cx.notify();
    }

    /// Whether unsaved edits stand in the way; if so, asks, and `then` waits.
    fn keep_edits(&mut self, then: Then, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let dirty = self
            .editor
            .as_ref()
            .is_some_and(|(e, _)| e.read(cx).dirty(cx));
        if dirty && self.ask.is_none() {
            self.put(Ask::Discard(then), window, cx);
        }
        dirty
    }

    fn put(&mut self, ask: Ask, window: &mut Window, cx: &mut Context<Self>) {
        if self.ask.is_none() {
            self.ask = Some((DialogFocus::open(window, cx), ask));
            cx.notify();
        }
    }

    fn close_editor(&mut self, cx: &mut Context<Self>) {
        if self.editor.take().is_some() {
            shell::set_unsaved(cx, false);
            cx.notify();
        }
    }

    fn open_editor(&mut self, editor: Entity<Editor>, window: &mut Window, cx: &mut Context<Self>) {
        let sub = cx.subscribe_in(&editor, window, Self::editor_event);
        self.editor = Some((editor, sub));
        cx.notify();
    }

    /// `ctrl-n` and the plus button.
    pub fn new_item(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.ask.is_some() || self.keep_edits(Then::New, window, cx) {
            return;
        }
        self.close_editor(cx);
        let place = self.nav.read(cx).place;
        if place == Place::Trash {
            self.nav.update(cx, |nav, cx| nav.go(Place::All, cx));
        }
        let folder = match place {
            Place::Folder(id) => Some(id),
            _ => None,
        };
        self.selected.clear();
        self.cursor = None;
        self.show_selected(window, cx);
        let editor = cx.new(|cx| Editor::new(None, folder, window, cx));
        self.open_editor(editor, window, cx);
    }

    fn edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.editor.is_some() {
            return;
        }
        let Some(view) = self.detail.as_ref().and_then(|(d, _)| {
            let view = d.read(cx).view.as_ref()?;
            (!view.trashed).then(|| (view.row.clone(), view.has_notes))
        }) else {
            return;
        };
        let editor = cx.new(|cx| Editor::new(Some((&view.0, view.1)), None, window, cx));
        self.open_editor(editor, window, cx);
    }

    fn editor_event(
        &mut self,
        _: &Entity<Editor>,
        event: &EditorEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match *event {
            EditorEvent::Close => {
                if self.keep_edits(Then::Close, window, cx) {
                    return;
                }
                self.close_editor(cx);
            }
            EditorEvent::Saved { item, new } => {
                self.close_editor(cx);
                self.reveal = new;
                self.expect(item, window, cx);
                ui::toast(cx, "Saved.");
            }
        }
        self.list.focus(window, cx);
    }

    fn detail_event(
        &mut self,
        detail: &Entity<Detail>,
        event: &DetailEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let item = detail.read(cx).item;
        match *event {
            DetailEvent::Edit => self.edit(window, cx),
            DetailEvent::Trash => self.remove_selected(window, cx),
            DetailEvent::Restore => self.restore_selected(window, cx),
            DetailEvent::Purge => self.put(Ask::Purge(vec![item]), window, cx),
            DetailEvent::Merge { from } => self.put(Ask::Merge { into: item, from }, window, cx),
        }
    }

    /// Selects `item`, now or when the list that holds it arrives.
    fn expect(&mut self, item: ItemId, window: &mut Window, cx: &mut Context<Self>) {
        self.coming = Some(item);
        self.selected = vec![item];
        self.cursor = Some(item);
        self.anchor = Some(item);
        // The list that holds it may be here already: it can overtake the reply.
        self.refilter(window, cx);
        self.show_selected(window, cx);
    }

    /// Opens a login asked for from another screen.
    pub fn show(&mut self, item: ItemId, window: &mut Window, cx: &mut Context<Self>) {
        if self.keep_edits(Then::Show(item), window, cx) {
            return;
        }
        self.close_editor(cx);
        let list = daemon::session(cx).read(cx).list.clone();
        if list.trash.iter().any(|r| r.id == item) {
            self.nav.update(cx, |nav, cx| nav.go(Place::Trash, cx));
        }
        self.refilter(window, cx);
        self.expect(item, window, cx);
        self.list.focus(window, cx);
    }

    /// Enter in the list: into the details.
    fn open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((editor, _)) = &self.editor {
            editor.update(cx, |e, cx| e.focus(window, cx));
        } else if let Some((detail, _)) = &self.detail {
            detail.read(cx).first.clone().focus(window, cx);
        }
    }

    /// One step back: out of the editor, the history, the details, the
    /// selection. Then the shell clears the search.
    fn back(&mut self, _: &keys::Back, window: &mut Window, cx: &mut Context<Self>) {
        if self.editor.is_some() {
            if !self.keep_edits(Then::Close, window, cx) {
                self.close_editor(cx);
                self.list.focus(window, cx);
            }
        } else if let Some((detail, _)) = self.detail.as_ref().filter(|(d, _)| d.read(cx).history) {
            detail.update(cx, |d, cx| d.close_history(window, cx));
        } else if !self.list.is_focused(window) {
            self.list.focus(window, cx);
        } else if !self.selected.is_empty() {
            self.selected.clear();
            self.cursor = None;
            self.show_selected(window, cx);
        } else {
            cx.propagate();
        }
    }

    fn several(&self, cx: &mut Context<Self>) -> Div {
        let count = self.selected.len();
        let actions = div().flex().flex_wrap().justify_center().gap_2().pt_2();
        let actions = if self.trash_place() {
            actions
                .child(
                    ui::button("restore-all", "Restore")
                        .on_click(cx.listener(|this, _, w, cx| this.restore_selected(w, cx))),
                )
                .child(
                    ui::button("purge-all", "Delete for good")
                        .danger()
                        .on_click(cx.listener(|this, _, w, cx| this.remove_selected(w, cx))),
                )
        } else {
            let items = self.selected.clone();
            actions
                .child(common::choose(
                    "move",
                    "Move to folder",
                    "Move to folder",
                    common::folder_choices(cx),
                    move |folder, _, cx| editor::move_to(items.clone(), folder, cx),
                ))
                .child(
                    ui::button("trash-all", "Move to Trash")
                        .icon("trash")
                        .on_click(cx.listener(|this, _, w, cx| this.remove_selected(w, cx))),
                )
        };
        ui::empty(
            format!("{count} items selected"),
            "Ctrl or Shift and click to change which.",
        )
        .child(actions)
    }
}

impl Render for ItemsScreen {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let details = if let Some((editor, _)) = &self.editor {
            div().size_full().child(editor.clone())
        } else if self.selected.len() > 1 {
            self.several(cx)
        } else if let Some((detail, _)) = &self.detail {
            div().size_full().child(detail.clone())
        } else {
            ui::empty(
                "Nothing selected",
                "Choose an item, or press Ctrl+N for a new one.",
            )
        };
        div()
            .key_context("Items")
            .on_action(cx.listener(Self::back))
            .on_action(cx.listener(|this, _: &keys::Edit, window, cx| this.edit(window, cx)))
            .on_action(cx.listener(|this, _: &keys::Save, _, cx| {
                if let Some((editor, _)) = &this.editor {
                    editor.update(cx, |e, cx| e.save(cx));
                }
            }))
            .on_action(cx.listener(|this, _: &keys::CopyPassword, _, cx| {
                if let (None, Some((detail, _))) = (&this.editor, &this.detail) {
                    detail.update(cx, |d, cx| d.copy_password(cx));
                }
            }))
            .on_action(cx.listener(|this, _: &keys::CopyUsername, _, cx| {
                if let (None, Some((detail, _))) = (&this.editor, &this.detail) {
                    detail.update(cx, |d, cx| d.copy_username(cx));
                }
            }))
            .flex()
            .size_full()
            .child(self.column(window, cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(details),
            )
    }
}
