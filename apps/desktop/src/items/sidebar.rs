//! Folders and the other places. Folders are made, renamed and removed here.

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use voult_core::FolderId;
use voult_proto::app::{Reply, Request};

use crate::daemon::{self, Listing};
use crate::settings::common::Follow;
use crate::shell::{Nav, Place};
use crate::theme::{self, color};
use crate::ui::{self, DialogFocus, DropdownMenu as _, PopupMenuItem};

enum Ask {
    /// A new folder, or the one being renamed.
    Name {
        folder: Option<FolderId>,
        input: Entity<InputState>,
        error: Option<SharedString>,
        _enter: Subscription,
    },
    Remove {
        folder: FolderId,
        name: String,
        items: Vec<String>,
    },
}

pub struct Sidebar {
    nav: Entity<Nav>,
    ask: Option<(DialogFocus, Ask)>,
    /// A request from the dialog is on its way.
    busy: bool,
    /// Counts dialogs, so that a late answer leaves a newer one alone.
    dialogs: u64,
    /// The folders as last seen.
    folders: Vec<FolderId>,
    follow: Follow,
    _subs: [Subscription; 2],
}

impl Sidebar {
    pub fn new(nav: Entity<Nav>, _: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let subs = [
            cx.observe(&session, |this: &mut Self, session, cx| {
                let list = session.read(cx).list.clone();
                let now: Vec<FolderId> = list.folders.iter().map(|f| f.id).collect();
                // The open folder was removed, here or on another computer. One
                // that was never listed is new and still on its way.
                if session.read(cx).listing == Listing::Ready {
                    if let Place::Folder(open) = this.nav.read(cx).place
                        && this.folders.contains(&open)
                        && !now.contains(&open)
                    {
                        this.nav.update(cx, |nav, cx| nav.go(Place::All, cx));
                    }
                    this.folders = now;
                }
                cx.notify();
            }),
            cx.observe(&nav, |_, _, cx| cx.notify()),
        ];
        Self {
            nav,
            ask: None,
            busy: false,
            dialogs: 0,
            folders: Vec::new(),
            follow: Follow::default(),
            _subs: subs,
        }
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

    fn name_dialog(
        &mut self,
        folder: Option<FolderId>,
        current: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let focus = DialogFocus::open(window, cx);
        let input = super::common::input(window, cx, "Folder name", current);
        let enter = cx.subscribe_in(&input, window, |this, _, event, window, cx| match event {
            InputEvent::PressEnter { .. } => this.submit(window, cx),
            InputEvent::Change => {
                if let Some((_, Ask::Name { error, .. })) = &mut this.ask
                    && error.take().is_some()
                {
                    cx.notify();
                }
            }
            _ => {}
        });
        input.update(cx, |input, cx| input.focus(window, cx));
        self.ask = Some((
            focus,
            Ask::Name {
                folder,
                input,
                error: None,
                _enter: enter,
            },
        ));
        cx.notify();
    }

    fn remove_dialog(&mut self, folder: FolderId, window: &mut Window, cx: &mut Context<Self>) {
        let list = daemon::session(cx).read(cx).list.clone();
        let Some(found) = list.folders.iter().find(|f| f.id == folder) else {
            return;
        };
        let inside = list.items.iter().filter(|i| i.folder == Some(folder));
        let ask = Ask::Remove {
            folder,
            name: ui::short_name(&found.name),
            items: inside.map(|i| ui::short_name(&i.title)).collect(),
        };
        self.ask = Some((DialogFocus::open(window, cx), ask));
        cx.notify();
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((focus, _)) = self.ask.take() {
            focus.close(window, cx);
            self.busy = false;
            self.dialogs += 1;
            cx.notify();
        }
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((_, ask)) = &self.ask else { return };
        if self.busy {
            return;
        }
        let (request, go) = match ask {
            Ask::Name { folder, input, .. } => {
                let name = input.read(cx).value().to_string();
                (
                    Request::SaveFolder {
                        folder: *folder,
                        name,
                    },
                    None,
                )
            }
            Ask::Remove { folder, .. } => {
                (Request::TrashFolder { folder: *folder }, Some(Place::All))
            }
        };
        self.busy = true;
        let dialog = self.dialogs;
        let reply = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.dialogs != dialog {
                    // Given up on; only a refusal is still worth saying.
                    if let Err(refusal) = reply {
                        super::common::refused(cx, &refusal);
                    }
                    return;
                }
                this.busy = false;
                match reply {
                    Ok(reply) => {
                        let go = match reply {
                            Reply::Folder(id) => Some(Place::Folder(id)),
                            _ => go,
                        };
                        this.close(window, cx);
                        if let Some(place) = go {
                            this.nav.update(cx, |nav, cx| nav.go(place, cx));
                        }
                    }
                    Err(refusal) => match &mut this.ask {
                        Some((_, Ask::Name { error, .. })) => {
                            *error = Some(refusal.message.into());
                        }
                        _ => ui::toast(cx, refusal.message),
                    },
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Drawn by the shell, over the whole window.
    pub fn dialog(&self, cx: &mut Context<Self>) -> Option<ui::Dialog> {
        let (focus, ask) = self.ask.as_ref()?;
        let this = cx.weak_entity();
        let cancel = move |window: &mut Window, cx: &mut App| {
            let _ = this.update(cx, |this, cx| this.close(window, cx));
        };
        let dismiss = cancel.clone();
        let cancel =
            ui::button("folder-cancel", "Cancel").on_click(move |_, window, cx| cancel(window, cx));
        let yes = |label: &'static str| {
            ui::button("folder-yes", label)
                .busy(self.busy)
                .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx)))
        };
        let dialog = match ask {
            Ask::Name {
                folder,
                input,
                error,
                ..
            } => {
                let (title, label) = match folder {
                    Some(_) => ("Rename folder", "Rename"),
                    None => ("New folder", "Create folder"),
                };
                ui::dialog(focus, title)
                    .child(ui::text_field("Folder name", input))
                    .children(error.clone().map(ui::error_line))
                    .action(cancel)
                    .action(yes(label).primary())
            }
            Ask::Remove { name, items, .. } => {
                let what = match items.len() {
                    0 => "The folder is empty.".to_string(),
                    1 => "The item in it moves to Trash too:".into(),
                    n => format!("The {n} items in it move to Trash too:"),
                };
                let body = std::iter::once(what).chain(super::named(items.clone()));
                ui::dialog(
                    focus,
                    format!("Move the folder \u{201c}{name}\u{201d} to Trash?"),
                )
                .children(body.map(|line| ui::text(line).truncate()))
                .action(cancel)
                .action(yes("Move to Trash").danger())
            }
        };
        Some(dialog.on_dismiss(dismiss))
    }

    /// "…" beside the folder that is open.
    fn folder_menu(
        &self,
        folder: FolderId,
        name: String,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let this = cx.weak_entity();
        ui::menu_button("folder-menu", "Folder actions").dropdown_menu(move |menu, _, _| {
            let (rename, remove, name) = (this.clone(), this.clone(), name.clone());
            menu.item(
                PopupMenuItem::new("Rename\u{2026}").on_click(move |_, window, cx| {
                    let (this, name) = (rename.clone(), name.clone());
                    // After the menu has given focus back, or it would take it
                    // from the dialog.
                    window.defer(cx, move |window, cx| {
                        let _ = this.update(cx, |this, cx| {
                            this.name_dialog(Some(folder), &name, window, cx)
                        });
                    });
                }),
            )
            .item(
                PopupMenuItem::new("Move to Trash\u{2026}").on_click(move |_, window, cx| {
                    let this = remove.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = this.update(cx, |this, cx| this.remove_dialog(folder, window, cx));
                    });
                }),
            )
        })
    }
}

impl Render for Sidebar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = daemon::session(cx);
        let session = session.read(cx);
        let ready = session.listing == Listing::Ready;
        let list = session.list.clone();
        let unfiled = list.items.iter().filter(|i| i.folder.is_none()).count();
        let place = self.nav.read(cx).place;
        let mut folders: Vec<Div> = list
            .folders
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let row = self.entry(
                    ("folder", i),
                    "folder",
                    f.name.clone(),
                    Some(f.count as usize),
                    Place::Folder(f.id),
                    cx,
                );
                let open = place == Place::Folder(f.id);
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap_1()
                    .child(row.flex_1().min_w_0())
                    .when(open, |d| {
                        d.child(self.folder_menu(f.id, f.name.clone(), cx))
                    })
            })
            .collect();
        if unfiled > 0 && !list.folders.is_empty() {
            let row = self.entry(
                "unfiled",
                "folder",
                "Unfiled",
                Some(unfiled),
                Place::Unfiled,
                cx,
            );
            folders.push(div().flex().flex_col().flex_none().child(row));
        }
        if ready {
            let new = ui::button("new-folder", "New folder")
                .ghost()
                .icon("plus")
                .on_click(
                    cx.listener(|this, _, window, cx| this.name_dialog(None, "", window, cx)),
                );
            folders.push(div().flex().flex_none().child(new));
        }
        let folders = self.follow.parts(folders, window, cx);
        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(if theme::narrow(window) {
                theme::at(150.)
            } else {
                theme::SIDEBAR
            })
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
                    .track_scroll(&self.follow.scroll)
                    .children(folders),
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
