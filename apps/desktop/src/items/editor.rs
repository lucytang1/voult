//! Editing and adding one item. Holds its own copy of what was typed, so list
//! updates never disturb it, and sends only the fields that changed.

mod form;

use std::collections::BTreeMap;

use gpui::*;
use gpui_component::input::{InputEvent, InputState, TextareaState};
use voult_core::items::{self, ItemType, SsoProvider, SsoSignIn};
use voult_core::{FolderId, ItemId};
use voult_proto::app::{Input, ItemRow, Reply, Request};
use voult_proto::{Code, Text};

use super::common::{self, Follow, act};
use super::generator::{Generator, GeneratorEvent};
use crate::daemon;
use crate::shell;
use crate::ui::{self, SecretEvent, SecretField};

pub enum EditorEvent {
    Saved {
        item: ItemId,
        /// It did not exist when the editor opened.
        new: bool,
    },
    /// Cancel or Esc; the screen asks first if something was typed.
    Close,
}

/// The password of the item being edited.
#[derive(Clone, Copy, PartialEq)]
enum Password {
    /// Not fetched and not sent.
    Keep,
    /// The field is shown; what is in it replaces the password.
    Replace,
    Remove,
}

struct SignIn {
    provider: SsoProvider,
    account: Entity<InputState>,
    _sub: Subscription,
}

pub struct Editor {
    pub item: Option<ItemId>,
    new: bool,
    kind: ItemType,
    /// What the item held when editing began; empty for a new one.
    before: Before,
    title: Entity<InputState>,
    username: Entity<InputState>,
    password: Entity<SecretField>,
    mode: Password,
    generator: Entity<Generator>,
    urls: Vec<(Entity<InputState>, Subscription)>,
    sso: Vec<SignIn>,
    notes: Entity<TextareaState>,
    /// The notes are still on their way, or did not come: leave them alone.
    notes_ready: bool,
    notes_failed: bool,
    /// Where focus goes when a password or sign-in button removes itself; if
    /// it went nowhere, Esc and Ctrl+S would no longer reach the editor.
    password_part: FocusHandle,
    sso_part: FocusHandle,
    folder: Option<FolderId>,
    saving: bool,
    error: Option<SharedString>,
    follow: Follow,
    _subs: Vec<Subscription>,
}

/// The fields as the text boxes hold them, which may differ from what is stored
/// by line breaks and the like; comparing like with like keeps an untouched
/// item unchanged.
#[derive(Default)]
struct Before {
    title: String,
    username: String,
    urls: Vec<String>,
    sso: Vec<SsoSignIn>,
    notes: Text,
    folder: Option<FolderId>,
    has_password: bool,
    /// Only what a save from this editor sent.
    password: Text,
}

impl EventEmitter<EditorEvent> for Editor {}

impl Editor {
    /// `row` is `None` for a new item, which starts in `folder`.
    pub fn new(
        row: Option<(&ItemRow, bool)>,
        folder: Option<FolderId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let before = row.map_or_else(
            || Before {
                folder,
                ..Before::default()
            },
            |(r, _)| Before {
                title: r.title.clone(),
                username: r.username.clone(),
                urls: r.urls.clone(),
                sso: r.sso.clone(),
                notes: Text::default(),
                folder: r.folder,
                has_password: r.has_password,
                password: Text::default(),
            },
        );
        let title = common::input(window, cx, "Name", &before.title);
        let username = common::input(window, cx, "Username or email", &before.username);
        let password = cx.new(|cx| SecretField::new("Password", cx));
        let notes = ui::textarea_state(window, cx, "");
        let generator = cx.new(|_| Generator::default());
        let subs = vec![
            watch(&title, window, cx),
            watch(&username, window, cx),
            cx.subscribe_in(&notes, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.changed(cx);
                }
            }),
            cx.subscribe(&password, |this, _, event, cx| match event {
                SecretEvent::Changed => {
                    this.changed(cx);
                    this.rate(cx);
                }
                SecretEvent::Submit => this.save(cx),
            }),
            cx.subscribe(&generator, |this, _, event, cx| {
                let GeneratorEvent::Made(made) = event;
                this.password.update(cx, |field, cx| {
                    field.set(made.expose(), cx);
                    field.reveal(true, cx);
                });
                this.changed(cx);
                this.rate(cx);
            }),
        ];
        let mut this = Self {
            item: row.map(|(r, _)| r.id),
            new: row.is_none(),
            kind: row.map_or(ItemType::Login, |(r, _)| r.kind),
            title,
            username,
            password,
            mode: if before.has_password {
                Password::Keep
            } else {
                Password::Replace
            },
            generator,
            urls: Vec::new(),
            sso: Vec::new(),
            notes,
            notes_ready: true,
            notes_failed: false,
            password_part: cx.focus_handle(),
            sso_part: cx.focus_handle(),
            folder: before.folder,
            saving: false,
            error: None,
            follow: Follow::default(),
            before,
            _subs: subs,
        };
        for url in this.before.urls.clone() {
            this.add_url(&url, window, cx);
        }
        if this.urls.is_empty() {
            this.add_url("", window, cx);
        }
        for sso in this.before.sso.clone() {
            this.add_sso(sso, window, cx);
        }
        this.before = Before {
            notes: Text::default(),
            has_password: this.before.has_password,
            password: Text::default(),
            ..this.held(cx)
        };
        if let Some((row, true)) = row {
            this.load_notes(row.id, window, cx);
        }
        this.title.update(cx, |title, cx| title.focus(window, cx));
        this
    }

    fn load_notes(&mut self, item: ItemId, window: &mut Window, cx: &mut Context<Self>) {
        self.notes_ready = false;
        let request = Request::Reveal {
            item,
            field: items::NOTES.into(),
            version: 0,
        };
        let reply = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match reply {
                    Ok(Reply::Secret(notes)) => {
                        let value = notes.expose().to_string();
                        this.notes
                            .update(cx, |state, cx| state.set_value(value, window, cx));
                        // As the widget holds it, so that it never looks edited.
                        this.before.notes = Text::new(this.notes.read(cx).value().to_string());
                        this.notes_ready = true;
                    }
                    Ok(_) => {}
                    Err(error) if error.code == Code::Locked => {}
                    Err(error) => {
                        let why = format!("The notes did not load: {}", error.message);
                        this.error = Some(why.into());
                        this.notes_failed = true;
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn add_url(&mut self, url: &str, window: &mut Window, cx: &mut Context<Self>) {
        let state = common::input(window, cx, "https://", url);
        let sub = watch(&state, window, cx);
        self.urls.push((state, sub));
    }

    fn add_sso(&mut self, sso: SsoSignIn, window: &mut Window, cx: &mut Context<Self>) {
        let account = common::input(window, cx, "Account, if you know it", &sso.account);
        let sub = watch(&account, window, cx);
        self.sso.push(SignIn {
            provider: sso.provider,
            account,
            _sub: sub,
        });
    }

    pub fn focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.title.update(cx, |title, cx| title.focus(window, cx));
    }

    /// What is in the editor now.
    fn held(&self, cx: &App) -> Before {
        let value = |state: &Entity<InputState>| state.read(cx).value().to_string();
        Before {
            title: value(&self.title),
            username: value(&self.username),
            urls: self
                .urls
                .iter()
                .map(|(state, _)| value(state))
                .filter(|url| !url.trim().is_empty())
                .collect(),
            sso: self
                .sso
                .iter()
                .map(|s| SsoSignIn {
                    provider: s.provider,
                    account: value(&s.account),
                })
                .collect(),
            notes: Text::new(self.notes.read(cx).value().to_string()),
            folder: self.folder,
            has_password: match self.mode {
                Password::Keep => self.before.has_password,
                Password::Replace => self.before.has_password || !self.password.read(cx).is_empty(),
                Password::Remove => false,
            },
            password: match self.mode {
                Password::Replace => self.password.read(cx).text(),
                _ => Text::default(),
            },
        }
    }

    /// The fields that differ from what the item held.
    pub fn changes(&self, cx: &App) -> BTreeMap<String, Input> {
        let held = self.held(cx);
        let mut fields = BTreeMap::new();
        let mut put = |name: &str, input| fields.insert(name.to_string(), input);
        let text = |value: &str| match value.is_empty() {
            true => Input::Clear,
            false => Input::Text(Text::new(value)),
        };
        if held.title != self.before.title {
            put(items::TITLE, text(held.title.trim()));
        }
        if self.kind == ItemType::Login {
            if held.username != self.before.username {
                put(items::USERNAME, text(held.username.trim()));
            }
            if held.urls != self.before.urls {
                let urls: Vec<String> = held.urls.iter().map(|u| u.trim().into()).collect();
                let empty = urls.is_empty();
                put(
                    items::URLS,
                    if empty {
                        Input::Clear
                    } else {
                        Input::Urls(urls)
                    },
                );
            }
            if held.sso != self.before.sso {
                let mut sso = held.sso;
                for s in &mut sso {
                    s.account = s.account.trim().into();
                }
                let empty = sso.is_empty();
                put(
                    items::SSO,
                    if empty { Input::Clear } else { Input::Sso(sso) },
                );
            }
            match self.mode {
                Password::Replace
                    if !held.password.expose().is_empty()
                        && held.password.expose() != self.before.password.expose() =>
                {
                    put(items::PASSWORD, Input::Text(held.password));
                }
                Password::Remove if self.before.has_password => {
                    put(items::PASSWORD, Input::Clear);
                }
                _ => {}
            }
        }
        if self.notes_ready && held.notes.expose() != self.before.notes.expose() {
            put(items::NOTES, text(held.notes.expose()));
        }
        if held.folder != self.before.folder {
            put(items::FOLDER, Input::Folder(held.folder));
        }
        fields
    }

    /// Whether closing would lose something typed.
    pub fn dirty(&self, cx: &App) -> bool {
        if !self.changes(cx).is_empty() {
            return true;
        }
        // Login fields of a new item that was then switched to a note: they
        // are not saved, but they were typed.
        let held = self.held(cx);
        self.item.is_none()
            && self.kind == ItemType::Note
            && !(held.username.is_empty()
                && held.urls.is_empty()
                && held.sso.is_empty()
                && held.password.expose().is_empty())
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        let dirty = self.dirty(cx);
        shell::set_unsaved(cx, dirty);
        self.error = None;
        cx.notify();
    }

    fn rate(&mut self, cx: &mut Context<Self>) {
        let password = self.password.read(cx).text();
        let context = [&self.title, &self.username]
            .map(|s| s.read(cx).value().to_string())
            .to_vec();
        self.generator
            .update(cx, |g, cx| g.rate(password, context, cx));
    }

    pub fn save(&mut self, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let mut fields = self.changes(cx);
        if self.title.read(cx).value().trim().is_empty() {
            self.error = Some("Give it a name first.".into());
            return cx.notify();
        }
        if self.item.is_none() {
            // A new item: folder as chosen, and its kind.
            if self.folder.is_some() {
                fields.insert(items::FOLDER.into(), Input::Folder(self.folder));
            }
            if self.kind == ItemType::Note {
                fields.insert(items::TYPE.into(), Input::Text(Text::new("note")));
            }
        }
        if let Some(item) = self.item.filter(|_| fields.is_empty()) {
            return cx.emit(EditorEvent::Saved {
                item,
                new: self.new,
            });
        }
        self.saving = true;
        self.error = None;
        let sent = self.held(cx);
        cx.notify();
        let reply = daemon::request(
            cx,
            Request::Save {
                item: self.item,
                fields,
            },
        );
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                this.saving = false;
                match reply {
                    Ok(Reply::Id(id)) => {
                        this.item = Some(id);
                        this.before = sent;
                        // Typed while the save was on its way: stay open.
                        if this.dirty(cx) {
                            shell::set_unsaved(cx, true);
                            ui::toast(cx, "Saved. What you typed since is not saved yet.");
                        } else {
                            cx.emit(EditorEvent::Saved {
                                item: id,
                                new: this.new,
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(error) => this.error = Some(error.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

/// Typing marks the editor as changed; Enter saves.
fn watch(
    state: &Entity<InputState>,
    window: &mut Window,
    cx: &mut Context<Editor>,
) -> Subscription {
    cx.subscribe_in(state, window, |this, _, event, _, cx| match event {
        InputEvent::Change => this.changed(cx),
        InputEvent::PressEnter { .. } => this.save(cx),
        _ => {}
    })
}

/// Moves items as one change.
pub fn move_to(items: Vec<ItemId>, folder: Option<FolderId>, cx: &mut App) {
    act(cx, Request::MoveItems { items, folder }, |_, _| {});
}
