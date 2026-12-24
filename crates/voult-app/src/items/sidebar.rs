//! Folders and the other places.

use gpui::prelude::FluentBuilder as _;
use gpui::*;

use crate::daemon::{self, Listing};
use crate::shell::{Nav, Place};
use crate::theme::{self, color};
use crate::ui;

pub struct Sidebar {
    nav: Entity<Nav>,
    _subs: [Subscription; 2],
}

impl Sidebar {
    pub fn new(nav: Entity<Nav>, _: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let subs = [
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.observe(&nav, |_, _, cx| cx.notify()),
        ];
        Self { nav, _subs: subs }
    }

    fn entry(
        &self,
        id: impl Into<ElementId>,
        icon: &'static str,
        label: impl Into<SharedString>,
        count: Option<usize>,
        place: Place,
        cx: &App,
    ) -> Stateful<Div> {
        let selected = self.nav.read(cx).place == place;
        let nav = self.nav.clone();
        ui::nav_row(id, icon, label, count, selected)
            .on_click(move |_, _, cx| nav.update(cx, |nav, cx| nav.go(place, cx)))
    }
}

impl Render for Sidebar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = daemon::session(cx);
        let session = session.read(cx);
        let ready = session.listing == Listing::Ready;
        let list = session.list.clone();
        let unfiled = list.items.iter().filter(|i| i.folder.is_none()).count();
        let folders: Vec<_> = list
            .folders
            .iter()
            .enumerate()
            .map(|(i, f)| {
                self.entry(
                    ("folder", i),
                    "folder",
                    f.name.clone(),
                    Some(f.count as usize),
                    Place::Folder(f.id),
                    cx,
                )
            })
            .collect();
        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(theme::SIDEBAR)
            .h_full()
            .p_2()
            .gap_1()
            .rounded_bl(ui::corners(window, cx).bottom_left)
            .bg(color(theme::PANEL))
            .border_r_1()
            .border_color(color(theme::HAIRLINE))
            .child(self.entry(
                "all",
                "items",
                "All items",
                ready.then_some(list.items.len()),
                Place::All,
                cx,
            ))
            .child(
                div()
                    .id("folders")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .gap_1()
                    // Room for the focus ring, which scrolling would clip.
                    .m(px(-4.))
                    .p(px(4.))
                    .overflow_y_scroll()
                    .children(folders)
                    .when(unfiled > 0 && !list.folders.is_empty(), |d| {
                        d.child(self.entry(
                            "unfiled",
                            "folder",
                            "Unfiled",
                            Some(unfiled),
                            Place::Unfiled,
                            cx,
                        ))
                    }),
            )
            .child(self.entry(
                "trash",
                "trash",
                "Trash",
                ready.then_some(list.trash.len()),
                Place::Trash,
                cx,
            ))
            .child(self.entry("devices", "devices", "Devices", None, Place::Devices, cx))
            .child(self.entry(
                "settings",
                "settings",
                "Settings",
                None,
                Place::Settings,
                cx,
            ))
    }
}
