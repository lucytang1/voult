//! Items: the list and details columns.
//!
//! PLACEHOLDER apart from `sidebar.rs`: rows are shown and filtered so the
//! shell can be tried. The constructor and the two public methods are what the
//! shell uses.

mod sidebar;

use gpui::*;
use gpui_component::input::InputState;
use voult_core::items::ItemType;
use voult_proto::app::ItemRow;

pub use sidebar::Sidebar;

use crate::daemon::{self, Listing};
use crate::shell::{Nav, Place};
use crate::theme::{self, color};
use crate::ui;

pub struct ItemsScreen {
    nav: Entity<Nav>,
    search: Entity<InputState>,
    list: FocusHandle,
    scroll: UniformListScrollHandle,
    _subs: [Subscription; 3],
}

impl ItemsScreen {
    pub fn new(
        nav: Entity<Nav>,
        search: Entity<InputState>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let session = daemon::session(cx);
        let subs = [
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.observe(&nav, |_, _, cx| cx.notify()),
            cx.observe(&search, |_, _, cx| cx.notify()),
        ];
        Self {
            nav,
            search,
            list: cx.focus_handle().tab_stop(true),
            scroll: UniformListScrollHandle::new(),
            _subs: subs,
        }
    }

    /// `ctrl-n`.
    pub fn new_item(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        ui::toast(cx, "Adding items is not built yet.");
    }

    /// Down or Enter in the search field.
    pub fn focus_list(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list.focus(window, cx);
    }

    /// Indices into the list (or the trash) of what the place and search show.
    fn visible(&self, cx: &App) -> Vec<usize> {
        let place = self.nav.read(cx).place;
        let query = self.search.read(cx).value().to_lowercase();
        let list = daemon::session(cx).read(cx).list.clone();
        let rows = if place == Place::Trash {
            &list.trash
        } else {
            &list.items
        };
        let hit = |r: &ItemRow| {
            let folder = match place {
                Place::Folder(id) => r.folder == Some(id),
                Place::Unfiled => r.folder.is_none(),
                _ => true,
            };
            folder
                && (query.is_empty()
                    || std::iter::once(&r.title)
                        .chain([&r.username])
                        .chain(&r.urls)
                        .any(|s| s.to_lowercase().contains(&query)))
        };
        (0..rows.len()).filter(|&i| hit(&rows[i])).collect()
    }
}

impl Render for ItemsScreen {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let visible = self.visible(cx);
        let count = visible.len();
        let trash = self.nav.read(cx).place == Place::Trash;
        let rows = uniform_list("rows", count, move |range, _, cx| {
            let list = daemon::session(cx).read(cx).list.clone();
            let rows = if trash { &list.trash } else { &list.items };
            range
                .filter_map(|ix| {
                    let row = rows.get(*visible.get(ix)?)?;
                    let subtitle = match row.kind {
                        ItemType::Note => "Note",
                        ItemType::Login => &row.username,
                    };
                    Some(ui::item_row(
                        ix,
                        row.title.clone(),
                        subtitle.to_string(),
                        false,
                    ))
                })
                .collect()
        })
        .track_scroll(&self.scroll)
        .size_full();
        let column = div()
            .id("item-list")
            .key_context("ItemList")
            .track_focus(&self.list)
            .role(Role::ListBox)
            .aria_label("Items")
            .flex()
            .flex_col()
            .flex_none()
            .w(theme::LIST)
            .h_full()
            .p_1()
            .border_r_1()
            .border_color(color(theme::HAIRLINE));
        let session = daemon::session(cx);
        let column = match &session.read(cx).listing {
            Listing::Loading => column.child(ui::empty("Loading…", "")),
            Listing::Failed(why) => column.child(
                ui::empty("Your items did not load", why.clone()).child(
                    ui::button("reload", "Try again")
                        .on_click(move |_, _, cx| session.update(cx, |s, cx| s.load_list(cx))),
                ),
            ),
            Listing::Ready if count == 0 => {
                column.child(ui::empty("No items", "Nothing matches here."))
            }
            Listing::Ready => column.child(rows),
        };
        div()
            .key_context("Items")
            .flex()
            .size_full()
            .child(column)
            .child(ui::empty(
                "Nothing selected",
                "Choose an item, or press Ctrl+N for a new one.",
            ))
    }
}
