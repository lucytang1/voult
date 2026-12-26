//! One item, read only: fields, "Two versions", the duplicate hint and history.
//! A new entity per item opened, so revealed secrets never carry over.

mod versions;

use std::collections::HashMap;
use std::time::Duration;

use gpui::*;
use voult_core::ItemId;
use voult_core::items::{self, ItemType};
use voult_proto::app::{ItemView, Reply, Request};
use voult_proto::{Event, Text};

use super::common::{self, Follow, act, caption};
use super::model;
use crate::daemon;
use crate::theme::{self, color};
use crate::ui;

const HIDE_AFTER: Duration = Duration::from_secs(30);

pub enum DetailEvent {
    Edit,
    Trash,
    Restore,
    Purge,
    Merge { from: ItemId },
}

pub struct Detail {
    pub item: ItemId,
    pub view: Option<ItemView>,
    failed: Option<SharedString>,
    pub history: bool,
    /// By field and version, each with the timer that hides it again.
    revealed: HashMap<(&'static str, u32), (Text, Task<()>)>,
    /// The Edit (or Restore) button, where Enter in the list lands.
    pub first: FocusHandle,
    follow: Follow,
    asked: u64,
    _subs: [Subscription; 2],
}

impl EventEmitter<DetailEvent> for Detail {}

impl Detail {
    pub fn new(item: ItemId, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let subs = [
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.subscribe(&session, |this, _, event, cx| {
                if *event == Event::VaultChanged {
                    // Version numbers may have moved under what is shown.
                    this.revealed.clear();
                    this.load(cx);
                }
            }),
        ];
        let mut this = Self {
            item,
            view: None,
            failed: None,
            history: false,
            revealed: HashMap::new(),
            first: cx.focus_handle(),
            follow: Follow::default(),
            asked: 0,
            _subs: subs,
        };
        this.load(cx);
        this
    }

    fn load(&mut self, cx: &mut Context<Self>) {
        self.asked += 1;
        let asked = self.asked;
        let reply = daemon::request(cx, Request::Item { item: self.item });
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                if this.asked != asked {
                    return;
                }
                match reply {
                    Ok(Reply::Item(view)) => {
                        this.view = Some(*view);
                        this.failed = None;
                    }
                    Ok(_) => return,
                    Err(error) => this.failed = Some(error.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Fetches one secret and hands it to `then`.
    fn fetch(
        &self,
        field: &'static str,
        version: u32,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, Text, &mut Context<Self>) + 'static,
    ) {
        let this = cx.weak_entity();
        let request = Request::Reveal {
            item: self.item,
            field: field.into(),
            version,
        };
        act(cx, request, move |reply, cx| {
            if let Reply::Secret(secret) = reply {
                let _ = this.update(cx, |this, cx| then(this, secret, cx));
            }
        });
    }

    fn toggle(&mut self, field: &'static str, version: u32, cx: &mut Context<Self>) {
        if self.revealed.remove(&(field, version)).is_some() {
            return cx.notify();
        }
        let loaded = self.asked;
        self.fetch(field, version, cx, move |this, secret, cx| {
            // The vault changed meanwhile: the number may name another version.
            if this.asked != loaded {
                return;
            }
            let hide = cx.spawn(async move |this, cx| {
                cx.background_executor().timer(HIDE_AFTER).await;
                let _ = this.update(cx, |this, cx| {
                    this.revealed.remove(&(field, version));
                    cx.notify();
                });
            });
            this.revealed.insert((field, version), (secret, hide));
            cx.notify();
        });
    }

    pub fn copy_password(&mut self, cx: &mut Context<Self>) {
        if self.view.as_ref().is_some_and(|v| v.row.has_password) {
            self.copy(items::PASSWORD, 0, cx);
        }
    }

    fn copy(&mut self, field: &'static str, version: u32, cx: &mut Context<Self>) {
        self.fetch(field, version, cx, |_, secret, cx| {
            ui::copy_secret(cx, secret)
        });
    }

    pub fn copy_username(&mut self, cx: &mut Context<Self>) {
        let name = self.view.as_ref().map(|v| v.row.username.clone());
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            copy_plain(cx, name);
        }
    }

    fn use_version(
        &mut self,
        field: &'static str,
        version: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // The button may go with the version it settles.
        self.first.focus(window, cx);
        let request = Request::UseVersion {
            item: self.item,
            field: field.into(),
            version,
        };
        act(cx, request, |_, cx| ui::toast(cx, "Saved."));
    }

    /// The Reveal and Copy buttons of one secret. `of` names it for screen readers.
    fn secret_buttons(
        &self,
        field: &'static str,
        version: u32,
        of: &str,
        copy: bool,
        cx: &mut Context<Self>,
    ) -> [Option<AnyElement>; 2] {
        let shown = self.revealed.contains_key(&(field, version));
        let word = if shown { "Hide" } else { "Reveal" };
        let id = |what: &str| SharedString::from(format!("{what}-{field}-{version}"));
        let reveal = ui::button(id("reveal"), word)
            .ghost()
            .name(format!("{word} {of}"))
            .on_click(cx.listener(move |this, _, _, cx| this.toggle(field, version, cx)));
        let copy = copy.then(|| {
            ui::button(id("copy"), "Copy")
                .ghost()
                .name(format!("Copy {of}"))
                .on_click(cx.listener(move |this, _, _, cx| this.copy(field, version, cx)))
                .into_any_element()
        });
        [Some(reveal.into_any_element()), copy]
    }

    /// Dots, or the secret once revealed.
    fn value(&self, field: &'static str, version: u32) -> AnyElement {
        match self.revealed.get(&(field, version)) {
            Some((secret, _)) if field == items::NOTES => div()
                .min_w_0()
                .child(secret.expose().to_string())
                .into_any_element(),
            Some((secret, _)) => common::shown_secret(secret.expose()).into_any_element(),
            None => caption("\u{2022}".repeat(12)).into_any_element(),
        }
    }

    fn header(&self, view: &ItemView, cx: &mut Context<Self>) -> Div {
        let row = &view.row;
        let actions = if view.trashed {
            vec![
                ui::button("restore", "Restore")
                    .focus(&self.first)
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(DetailEvent::Restore))),
                ui::button("purge", "Delete for good")
                    .danger()
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(DetailEvent::Purge))),
            ]
        } else {
            vec![
                ui::button("edit", "Edit")
                    .icon("edit")
                    .focus(&self.first)
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(DetailEvent::Edit))),
                ui::button("trash-item", "Move to Trash")
                    .ghost()
                    .icon("trash")
                    .on_click(cx.listener(|_, event, _, cx| {
                        // The next item's button appears under the pointer.
                        if single(event) {
                            cx.emit(DetailEvent::Trash);
                        }
                    })),
            ]
        };
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(ui::letter_tile(&row.title))
                    .child(
                        ui::text(model::one_line(&title_of(&row.title)))
                            .flex_1()
                            .min_w_0()
                            .line_clamp(2)
                            .text_ellipsis()
                            .text_size(theme::TITLE)
                            .font_weight(FontWeight::SEMIBOLD),
                    ),
            )
            .child(div().flex().gap_2().children(actions))
    }

    fn fields(&self, view: &ItemView, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let row = &view.row;
        let mut parts = vec![self.header(view, cx).into_any_element()];
        let live = daemon::session(cx).read(cx).list.clone();
        let other = view.duplicate_of.filter(|_| !view.trashed);
        if let Some(other) = other.filter(|id| live.items.iter().any(|r| r.id == *id)) {
            parts.push(self.duplicate(other, cx));
        }
        if row.kind == ItemType::Login {
            if !row.username.is_empty() {
                let name = row.username.clone();
                let copy = ui::button("copy-username", "Copy")
                    .ghost()
                    .name("Copy username")
                    .on_click(move |_, _, cx| copy_plain(cx, name.clone()));
                parts.push(field(
                    "Username",
                    ui::text(model::one_line(&row.username)).truncate(),
                    [Some(copy.into_any_element()), None],
                ));
            }
            if row.has_password {
                let buttons = self.secret_buttons(items::PASSWORD, 0, "password", true, cx);
                parts.push(field("Password", self.value(items::PASSWORD, 0), buttons));
            }
            if !view.password_rivals.is_empty() {
                parts.push(self.two_versions(view, cx));
            }
            for (i, url) in row.urls.iter().enumerate() {
                let open = model::web_address(url).map(|address| {
                    ui::button(("open", i), "Open")
                        .ghost()
                        .icon("external-link")
                        .name(format!("Open {url}"))
                        .on_click(move |_, _, cx| cx.open_url(&address))
                        .into_any_element()
                });
                parts.push(field(
                    "Website",
                    ui::text(model::one_line(url)).truncate(),
                    [open, None],
                ));
            }
            for (i, sso) in row.sso.iter().enumerate() {
                let account = sso.account.clone();
                let copy = (!account.is_empty()).then(|| {
                    let account = account.clone();
                    ui::button(("copy-sso", i), "Copy")
                        .ghost()
                        .name(format!("Copy {} account", model::provider(sso.provider)))
                        .on_click(move |_, _, cx| copy_plain(cx, account.clone()))
                        .into_any_element()
                });
                let account = if account.is_empty() {
                    "Account not known".into()
                } else {
                    account
                };
                parts.push(field(
                    model::sso_line(sso),
                    ui::text(model::one_line(&account)).truncate(),
                    [copy, None],
                ));
            }
        }
        if view.has_notes {
            let [reveal, _] = self.secret_buttons(items::NOTES, 0, "notes", false, cx);
            parts.push(field("Notes", self.value(items::NOTES, 0), [reveal, None]));
        }
        let folder = common::folder_name(cx, row.folder);
        parts.push(field("Folder", ui::text(folder).truncate(), [None, None]));
        parts.push(self.footer(view, cx));
        parts
    }

    fn footer(&self, view: &ItemView, cx: &mut Context<Self>) -> AnyElement {
        let newest = view.history.values().filter_map(|v| v.first());
        let changed = match newest.max_by_key(|v| v.created_ms) {
            Some(v) => format!(
                "Changed {} on {}",
                ui::date(v.created_ms),
                ui::short_name(&v.device_name)
            ),
            None => format!("Changed {}", ui::date(view.row.modified_ms)),
        };
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap_1()
            .child(caption(changed))
            .child(
                div()
                    .ml_neg_3()
                    .child(
                        ui::button("history", "History")
                            .link()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.history = true;
                                this.first.focus(window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .into_any_element()
    }

    fn duplicate(&self, other: ItemId, cx: &mut Context<Self>) -> AnyElement {
        let list = daemon::session(cx).read(cx).list.clone();
        let title = list.items.iter().find(|r| r.id == other);
        let title = title.map_or_else(String::new, |r| ui::short_name(&r.title));
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap_2()
            .child(warning(format!(
                "Same address and username as \u{201c}{title}\u{201d}"
            )))
            .child(ui::button("merge", "Merge\u{2026}").on_click(
                cx.listener(move |_, _, _, cx| cx.emit(DetailEvent::Merge { from: other })),
            ))
            .into_any_element()
    }

    pub fn close_history(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.history = false;
        self.first.focus(window, cx);
        cx.notify();
    }
}

impl Render for Detail {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let column = div().flex().flex_col().size_full();
        let Some(view) = self.view.take() else {
            return match &self.failed {
                Some(why) => column.child(ui::empty("This item did not load", why.clone())),
                None => column.child(ui::empty("Loading\u{2026}", "")),
            };
        };
        let parts = if self.history {
            self.history_parts(&view, cx)
        } else {
            self.fields(&view, cx)
        };
        self.view = Some(view);
        column.child(self.follow.column("detail", parts, window, cx))
    }
}

fn title_of(title: &str) -> String {
    if title.is_empty() {
        "Untitled".into()
    } else {
        title.to_string()
    }
}

fn warning(text: String) -> Div {
    div()
        .flex()
        .gap_2()
        .text_color(color(theme::WARN))
        .child(
            div()
                .pt_0p5()
                .child(ui::icon("triangle-alert", color(theme::WARN))),
        )
        .child(ui::text(text).flex_1().min_w_0())
}

/// False for the second click of a double click, on a button that puts
/// something else in its own place.
fn single(event: &ClickEvent) -> bool {
    event.click_count() < 2
}

/// A label, a value and up to two buttons on the right.
fn field(
    label: impl Into<SharedString>,
    value: impl IntoElement,
    buttons: [Option<AnyElement>; 2],
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(caption(label))
                .child(value),
        )
        .children(buttons.into_iter().flatten())
        .into_any_element()
}

/// For what is not a secret: the daemon is not asked to clear it.
fn copy_plain(cx: &mut App, text: String) {
    cx.write_to_clipboard(ClipboardItem::new_string(text));
    ui::toast(cx, "Copied.");
}
