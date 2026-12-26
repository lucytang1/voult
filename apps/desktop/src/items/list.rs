//! The middle column: which rows are shown, which are selected, and the keys
//! that move between them.

use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_core::ItemId;
use voult_proto::app::ItemRow;

use super::model::{self, Index};
use super::{ItemsScreen, Then};
use crate::daemon::{self, Listing};
use crate::shell::Place;
use crate::theme::{self, color};
use crate::ui::{self, keys};

/// What the list was last built from.
#[derive(Default)]
pub struct Shown {
    list: Arc<voult_proto::app::List>,
    live: Index,
    trashed: Index,
    place: Option<Place>,
    query: String,
    /// Ids in the order shown, and each one's position in the list it is from.
    pub ids: Rc<Vec<ItemId>>,
    rows: Rc<Vec<usize>>,
}

impl ItemsScreen {
    pub fn trash_place(&self) -> bool {
        self.shown.place == Some(Place::Trash)
    }

    /// Recomputes the rows if the list, the place or the search changed, and
    /// drops selected items that are no longer there.
    pub fn refilter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let (list, ready) = {
            let session = session.read(cx);
            (session.list.clone(), session.listing == Listing::Ready)
        };
        let place = self.nav.read(cx).place;
        let query = self.search.read(cx).value().to_string();
        let new_list = !Arc::ptr_eq(&list, &self.shown.list);
        let moved = self.shown.place != Some(place);
        if !new_list && !moved && query == self.shown.query {
            return;
        }
        let start = Instant::now();
        if new_list {
            self.shown.live = Index::new(&list.items);
            self.shown.trashed = Index::new(&list.trash);
            self.shown.list = list.clone();
        }
        let trash = place == Place::Trash;
        let (rows, index) = match trash {
            true => (&list.trash, &self.shown.trashed),
            false => (&list.items, &self.shown.live),
        };
        let found = index.search(&query, |i| match place {
            Place::Folder(id) => rows[i].folder == Some(id),
            Place::Unfiled => rows[i].folder.is_none(),
            _ => true,
        });
        crate::LOG.debug(
            format_args!(
                "filtered {} of {} rows in {} us",
                found.len(),
                rows.len(),
                start.elapsed().as_micros()
            ),
            logger::Metadata::new(),
        );
        self.shown.ids = Rc::new(found.iter().map(|&i| rows[i].id).collect());
        self.shown.rows = Rc::new(found);
        // A new item that the search or the folder hides: show it all the same.
        let hidden = self
            .coming
            .filter(|id| self.reveal && ready && !self.shown.ids.contains(id))
            .and_then(|id| rows.iter().find(|r| r.id == id));
        let elsewhere = hidden.map(|row| row.folder.map_or(Place::All, Place::Folder));
        let narrowed = moved || query != self.shown.query;
        // Going somewhere else shows its list, unless an item is on its way.
        if moved && self.coming.is_none() {
            self.pane_open = false;
        }
        self.shown.place = Some(place);
        self.shown.query = query;
        if let Some(there) = elsewhere {
            // Once. Both changes come back here.
            self.reveal = false;
            self.search
                .update(cx, |search, cx| search.set_value("", window, cx));
            self.nav.update(cx, |nav, cx| nav.go(there, cx));
            return;
        }
        if narrowed {
            // Nothing that is out of sight stays selected.
            let ids = self.shown.ids.clone();
            self.selected.retain(|id| ids.contains(id));
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        } else if ready {
            // Trashed, restored or removed, here or on another computer.
            let there: std::collections::HashSet<ItemId> = rows.iter().map(|r| r.id).collect();
            let coming = self.coming;
            self.selected
                .retain(|id| there.contains(id) || Some(*id) == coming);
            // Arrived, even if the search hides it: stop waiting for it.
            if self.shown.ids.iter().all(|&id| Some(id) != coming)
                && coming.is_some_and(|id| there.contains(&id))
            {
                self.coming = None;
            }
        }
        if let Some(coming) = self.coming
            && let Some(ix) = self.shown.ids.iter().position(|&id| id == coming)
        {
            self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
            self.coming = None;
        }
        if self.cursor.is_some_and(|c| !self.selected.contains(&c)) {
            self.cursor = self.selected.last().copied();
        }
        self.show_selected(window, cx);
    }

    fn cursor_index(&self) -> Option<usize> {
        let cursor = self.cursor?;
        self.shown.ids.iter().position(|&id| id == cursor)
    }

    /// Selects only `item`, as a click or an arrow key does.
    pub fn select(&mut self, item: ItemId, window: &mut Window, cx: &mut Context<Self>) {
        if self.cursor != Some(item) || self.selected.len() != 1 {
            if self.keep_edits(Then::Show(item), window, cx) {
                return;
            }
            self.close_editor(cx);
        }
        self.selected = vec![item];
        self.cursor = Some(item);
        self.anchor = Some(item);
        self.show_selected(window, cx);
        if let Some(ix) = self.cursor_index() {
            self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
        }
    }

    /// Selects from the anchor to `item` (Shift).
    fn extend(&mut self, item: ItemId, window: &mut Window, cx: &mut Context<Self>) {
        if self.keep_edits(Then::Show(item), window, cx) {
            return;
        }
        self.close_editor(cx);
        let anchor = self.anchor.unwrap_or(item);
        self.selected = model::range(&self.shown.ids, anchor, item);
        self.anchor = Some(anchor);
        self.cursor = Some(item);
        self.show_selected(window, cx);
        if let Some(ix) = self.cursor_index() {
            self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
        }
    }

    /// Adds or removes one row (Ctrl).
    fn toggle(&mut self, item: ItemId, window: &mut Window, cx: &mut Context<Self>) {
        if self.keep_edits(Then::Show(item), window, cx) {
            return;
        }
        self.close_editor(cx);
        match self.selected.iter().position(|&id| id == item) {
            Some(at) => {
                self.selected.remove(at);
            }
            None => self.selected.push(item),
        }
        self.cursor = Some(item);
        self.anchor = Some(item);
        self.show_selected(window, cx);
    }

    fn step(&mut self, by: isize, extend: bool, window: &mut Window, cx: &mut Context<Self>) {
        let count = self.shown.ids.len();
        if count == 0 {
            return;
        }
        let at = match self.cursor_index() {
            Some(at) => at.saturating_add_signed(by).min(count - 1),
            None if by < 0 => count - 1,
            None => 0,
        };
        let item = self.shown.ids[at];
        match extend {
            true => self.extend(item, window, cx),
            false => self.select(item, window, cx),
        }
    }

    /// Down or Enter in the search field: into the results.
    pub fn focus_list(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refilter(window, cx);
        self.list.focus(window, cx);
        if self.cursor_index().is_none() {
            self.step(1, false, window, cx);
        }
        cx.notify();
    }

    /// `focused`: the list has focus. `keyboard`: and keys are what is in use.
    fn row(
        &self,
        ix: usize,
        focused: bool,
        keyboard: bool,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        let rows: &[ItemRow] = match self.trash_place() {
            true => &self.shown.list.trash,
            false => &self.shown.list.items,
        };
        let row = rows.get(*self.shown.rows.get(ix)?)?;
        let item = row.id;
        let selected = self.selected.contains(&item);
        let title = model::one_line(&row.title);
        let subtitle = model::one_line(&model::subtitle(row));
        let mut name = format!("{title}, {subtitle}");
        if row.two_versions {
            name.push_str(", two versions");
        }
        let cursor = self.cursor == Some(item);
        let element = ui::item_row(("row", ix), title, subtitle, selected)
            .relative()
            // Drawn over the row, so that other selected rows keep only their
            // marker and the keyboard's place among them stays visible.
            .when(focused && cursor && keyboard, |d| {
                d.child(
                    div()
                        .absolute()
                        .inset_0()
                        .rounded(theme::RADIUS)
                        .border_2()
                        .border_color(color(theme::ACCENT_TEXT)),
                )
            })
            .role(Role::ListBoxOption)
            .aria_label(name)
            .aria_selected(selected)
            .aria_position_in_set(ix)
            .when(focused && cursor, |d| d.aria_active_descendant())
            .when(row.two_versions, |d| {
                d.child(ui::icon("triangle-alert", color(theme::WARN)))
            })
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                this.list.focus(window, cx);
                if event.modifiers().shift {
                    this.extend(item, window, cx);
                } else if event.modifiers().control {
                    this.toggle(item, window, cx);
                } else {
                    this.select(item, window, cx);
                    if theme::narrow(window) && this.selected == [item] {
                        this.pane_open = true;
                        this.pane.focus(window, cx);
                    }
                }
            }));
        Some(element)
    }

    fn rows(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let session = daemon::session(cx);
        match &session.read(cx).listing {
            Listing::Loading => return ui::empty("Loading\u{2026}", "").into_any_element(),
            Listing::Failed(why) => {
                return ui::empty("Your items did not load", why.clone())
                    .child(
                        ui::button("reload", "Try again")
                            .on_click(move |_, _, cx| session.update(cx, |s, cx| s.load_list(cx))),
                    )
                    .into_any_element();
            }
            Listing::Ready => {}
        }
        let count = self.shown.ids.len();
        if count == 0 {
            let (title, body) = match self.shown.place {
                _ if !self.shown.query.trim().is_empty() => ("No matches", "Try another word."),
                Some(Place::Trash) => ("Trash is empty", ""),
                Some(Place::Folder(_)) => ("No items", "This folder is empty."),
                _ => ("No items", "Press Ctrl+N to add your first one."),
            };
            return ui::empty(title, body).into_any_element();
        }
        let focused = self.list.is_focused(window);
        uniform_list(
            "rows",
            count,
            cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                let keyboard = window.last_input_was_keyboard();
                range
                    .filter_map(|ix| this.row(ix, focused, keyboard, cx))
                    .collect()
            }),
        )
        .track_scroll(&self.scroll)
        .size_full()
        .into_any_element()
    }

    pub fn column(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let name: SharedString = match self.shown.place {
            Some(Place::Trash) => "Trash".into(),
            Some(Place::Unfiled) => "Unfiled".into(),
            Some(Place::Folder(id)) => super::common::folder_name(cx, Some(id)).into(),
            _ => "All items".into(),
        };
        let header = div()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .h(theme::CONTROL)
            .pl_3()
            .child(
                ui::text(name)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_weight(FontWeight::SEMIBOLD),
            )
            .when(!self.trash_place(), |d| {
                d.child(
                    ui::icon_button("new-item", "plus", "New item")
                        .on_click(cx.listener(|this, _, window, cx| this.new_item(window, cx))),
                )
            });
        macro_rules! on {
            ($el:ident, $action:ident, $f:expr) => {
                $el = $el.on_action(
                    cx.listener(move |this, _: &keys::$action, window, cx| $f(this, window, cx)),
                );
            };
        }
        let mut rows = div()
            .id("item-list")
            .key_context("ItemList")
            .track_focus(&self.list)
            .role(Role::ListBox)
            .aria_label("Items")
            .aria_size_of_set(self.shown.ids.len())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .rounded(theme::RADIUS)
            .border_1()
            .border_color(transparent_black())
            // With no row to mark, the list itself shows where focus is.
            .when(self.cursor.is_none(), |d| {
                d.focus_visible(|s| s.border_color(color(theme::ACCENT_TEXT)))
            });
        on!(rows, SelectPrevious, |t: &mut Self, w, cx| t
            .step(-1, false, w, cx));
        on!(rows, SelectNext, |t: &mut Self, w, cx| t
            .step(1, false, w, cx));
        on!(rows, ExtendPrevious, |t: &mut Self, w, cx| t
            .step(-1, true, w, cx));
        on!(rows, ExtendNext, |t: &mut Self, w, cx| t
            .step(1, true, w, cx));
        on!(rows, SelectFirst, |t: &mut Self, w, cx| t.step(
            isize::MIN,
            false,
            w,
            cx
        ));
        on!(rows, SelectLast, |t: &mut Self, w, cx| t.step(
            isize::MAX,
            false,
            w,
            cx
        ));
        on!(rows, Open, |t: &mut Self, w, cx| t.open(w, cx));
        on!(rows, TrashSelected, |t: &mut Self, w, cx| t
            .remove_selected(w, cx));
        on!(
            rows,
            SelectAllRows,
            |t: &mut Self, w: &mut Window, cx: &mut Context<Self>| {
                if !t.keep_edits(Then::Close, w, cx) {
                    t.close_editor(cx);
                    t.selected = t.shown.ids.to_vec();
                    t.cursor = t.selected.first().copied();
                    t.anchor = t.cursor;
                    t.show_selected(w, cx);
                }
            }
        );
        let rows = rows.child(self.rows(window, cx));
        div()
            .flex()
            .flex_col()
            .when(theme::narrow(window), |d| d.w_full().flex_1().min_h_0())
            .when(!theme::narrow(window), |d| {
                d.flex_none().w(theme::LIST).h_full()
            })
            .p_1()
            .gap_1()
            .border_r_1()
            .border_color(color(theme::HAIRLINE))
            .child(header)
            .child(rows)
    }
}
