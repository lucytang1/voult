//! Devices and Settings. The shell creates both with `new(window, cx)` when the
//! vault is unlocked and drops them on lock.

pub mod common;
mod devices;
pub mod export;
pub mod files;
mod import;
pub mod mailbox;
mod password;
pub mod recovery;
pub mod remove;
mod sections;

use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::scroll::ScrollableElement as _;
use voult_proto::Event;
use voult_proto::app::{Browser, Reply, Request, Settings};

pub use devices::{DevicesEvent, DevicesScreen};

use self::common::{Closed, Follow, Opened, actions, muted, provider_name, section, warning};
use self::mailbox::{Connected, MailboxConnect};
use crate::daemon;
use crate::theme::{self, color};
use crate::ui::{self, DialogFocus};

/// The question before something is taken away.
struct Ask {
    focus: DialogFocus,
    title: SharedString,
    body: &'static str,
    action: &'static str,
    request: Request,
}

pub struct SettingsScreen {
    name: Entity<InputState>,
    /// What the field was filled with, to follow a rename made elsewhere.
    name_shown: String,
    settings: Option<Settings>,
    browsers: Option<Vec<Browser>>,
    /// "Never for this site".
    never: Vec<String>,
    mailbox: Entity<MailboxConnect>,
    dialog: Option<Opened>,
    ask: Option<Ask>,
    follow: Follow,
    error: Option<SharedString>,
    _subs: Vec<Subscription>,
}

impl SettingsScreen {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref();
        let name_shown = status
            .and_then(|s| s.vault_name.clone())
            .unwrap_or_default();
        let name = ui::input_state(window, cx, "Vault name", &name_shown);
        let mailbox = cx.new(MailboxConnect::new);
        let subs = vec![
            cx.observe_in(&session, window, |this, _, window, cx| {
                this.follow_name(window, cx);
                cx.notify();
            }),
            cx.subscribe(&session, |this, _, event, cx| match event {
                Event::BrowserApproved | Event::BrowserRequestGone => this.load_browsers(cx),
                // The sites are synced: the browser or another computer adds one.
                Event::VaultChanged => this.load_never(cx),
                _ => {}
            }),
            cx.subscribe(&name, |this, _, event, cx| match event {
                InputEvent::PressEnter { .. } => this.rename(cx),
                InputEvent::Change => cx.notify(),
                _ => {}
            }),
            cx.subscribe(&mailbox, |_, _, connected: &Connected, cx| {
                let name = provider_name(connected.0);
                ui::toast(cx, format!("Connected to {name}."));
            }),
            cx.observe(&mailbox, |_, _, cx| cx.notify()),
        ];
        let mut this = Self {
            name,
            name_shown,
            settings: None,
            browsers: None,
            never: Vec::new(),
            mailbox,
            dialog: None,
            ask: None,
            follow: Follow::default(),
            error: None,
            _subs: subs,
        };
        this.load(cx);
        this.load_browsers(cx);
        this.load_never(cx);
        this
    }

    /// Keeps the field in step with the vault, unless the user is typing in it.
    fn follow_name(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref();
        let Some(name) = status.and_then(|s| s.vault_name.clone()) else {
            return;
        };
        if name != self.name_shown && self.name.read(cx).value() == self.name_shown {
            self.name_shown = name.clone();
            self.name.update(cx, |f, cx| f.set_value(name, window, cx));
        }
    }

    fn load(&mut self, cx: &mut Context<Self>) {
        let reply = daemon::request(cx, Request::Settings);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(Reply::Settings(settings)) => this.settings = Some(settings),
                    Ok(_) => {}
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn load_browsers(&mut self, cx: &mut Context<Self>) {
        let reply = daemon::request(cx, Request::Browsers);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(Reply::Browsers(browsers)) => this.browsers = Some(browsers),
                    Ok(_) => {}
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn load_never(&mut self, cx: &mut Context<Self>) {
        let reply = daemon::request(cx, Request::NeverSites);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(Reply::NeverSites(sites)) => this.never = sites,
                    Ok(_) => {}
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        self.load(cx);
        self.load_browsers(cx);
        self.load_never(cx);
        cx.notify();
    }

    /// A request whose failure is shown at the top; `then` runs on success.
    fn send(
        &mut self,
        request: Request,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) {
        self.error = None;
        let reply = daemon::request(cx, request);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(_) => then(this, cx),
                    Err(e) => {
                        ui::toast(cx, e.message.clone());
                        this.error = Some(e.message.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn change(&mut self, change: impl FnOnce(&mut Settings), cx: &mut Context<Self>) {
        let Some(mut settings) = self.settings else {
            return;
        };
        change(&mut settings);
        // Shown at once; read back if the daemon refuses it.
        self.settings = Some(settings);
        self.error = None;
        let reply = daemon::request(cx, Request::SetSettings { settings });
        cx.spawn(async move |this, cx| {
            if let Err(e) = reply.await {
                let _ = this.update(cx, |this, cx| {
                    ui::toast(cx, e.message);
                    this.load(cx);
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn rename(&mut self, cx: &mut Context<Self>) {
        let name = self.name.read(cx).value().trim().to_string();
        if name.is_empty() || name == self.name_shown {
            return;
        }
        let request = Request::RenameVault { name: name.clone() };
        self.send(request, cx, move |this, cx| {
            this.name_shown = name;
            ui::toast(cx, "Vault renamed.");
        });
    }

    fn open<V: Render + EventEmitter<Closed>>(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        build: fn(&mut Window, &mut Context<V>) -> V,
    ) {
        self.dialog = Some(Opened::open(|this| &mut this.dialog, window, cx, build));
        cx.notify();
    }

    /// The recovery dialog, as asked for from outside this screen.
    pub fn replace_recovery(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.dialog.is_none() && self.ask.is_none() {
            self.open(window, cx, recovery::RecoveryDialog::replace);
        }
    }

    fn ask(
        &mut self,
        title: impl Into<SharedString>,
        body: &'static str,
        action: &'static str,
        request: Request,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ask = Some(Ask {
            focus: DialogFocus::open(window, cx),
            title: title.into(),
            body,
            action,
            request,
        });
        cx.notify();
    }

    fn answer(&mut self, yes: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ask) = self.ask.take() else { return };
        ask.focus.close(window, cx);
        if yes {
            self.send(ask.request, cx, |this, cx| {
                this.load_browsers(cx);
                daemon::session(cx).update(cx, |s, cx| s.refresh(cx));
            });
        }
        cx.notify();
    }

    fn question(&self, cx: &mut Context<Self>) -> Option<ui::Dialog> {
        let ask = self.ask.as_ref()?;
        let this = cx.weak_entity();
        Some(
            ui::dialog(&ask.focus, ask.title.clone())
                .on_dismiss(move |window, cx| {
                    let _ = this.update(cx, |this, cx| this.answer(false, window, cx));
                })
                .child(ui::text(ask.body))
                .action(
                    ui::button("keep", "Cancel").on_click(
                        cx.listener(|this, _, window, cx| this.answer(false, window, cx)),
                    ),
                )
                .action(
                    ui::button("do", ask.action)
                        .danger()
                        .on_click(cx.listener(|this, _, window, cx| this.answer(true, window, cx))),
                ),
        )
    }
}

impl Render for SettingsScreen {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref();
        let sync = status.map(|s| s.sync.clone());
        let lost = status.is_some_and(|s| s.recovery_file_lost);
        let typed = self.name.read(cx).value().trim().to_string();
        let vault = section("Vault").child(
            div()
                .flex()
                .items_end()
                .gap_2()
                .child(ui::text_field("Name", &self.name).flex_1())
                .child(
                    ui::button("rename", "Rename")
                        .disabled(typed.is_empty() || typed == self.name_shown)
                        .on_click(cx.listener(|this, _, _, cx| this.rename(cx))),
                ),
        );
        let password =
            section("Master password")
                .child(muted(
                    "Your other computers take the new one when they next sync.",
                ))
                .child(actions().child(
                    ui::button("password", "Change master password…").on_click(cx.listener(
                        |this, _, window, cx| this.open(window, cx, password::ChangePassword::new),
                    )),
                ));
        let replace = ui::button(
            "replace",
            if lost {
                "Make a new recovery file…"
            } else {
                "Replace recovery file…"
            },
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.open(window, cx, recovery::RecoveryDialog::replace)
        }));
        let recovery =
            section("Recovery file")
                .child(match lost {
                    true => warning(ui::RECOVERY_LOST).into_any_element(),
                    false => muted(
                        "It opens your vault if you forget your password. Replace it if someone \
                         else may have seen it.",
                    )
                    .into_any_element(),
                })
                .child(
                    actions()
                        .child(if lost { replace.primary() } else { replace })
                        .child(ui::button("take-back", "Take back control…").on_click(
                            cx.listener(|this, _, window, cx| {
                                this.open(window, cx, recovery::RecoveryDialog::take_back)
                            }),
                        )),
                );
        let transfer = section("Import and export").child(
            actions()
                .child(ui::button("import", "Import…").on_click(cx.listener(
                    |this, _, window, cx| this.open(window, cx, import::ImportDialog::new),
                )))
                .child(ui::button("export", "Export…").on_click(cx.listener(
                    |this, _, window, cx| this.open(window, cx, export::ExportDialog::new),
                ))),
        );
        let missing = self.settings.is_none() || self.browsers.is_none();
        let top = div()
            .flex()
            .flex_col()
            .child(ui::heading("Settings").pb_4())
            .children(self.error.clone().map(ui::error_line))
            .children((missing && self.error.is_some()).then(|| {
                actions().py_2().child(
                    ui::button("reload", "Try again")
                        .on_click(cx.listener(|this, _, _, cx| this.reload(cx))),
                )
            }));
        let mut parts = vec![top, vault];
        parts.extend(
            self.settings
                .map(|s| self.locking(s, cx))
                .into_iter()
                .flatten(),
        );
        parts.extend(sync.map(|sync| self.syncing(&sync, cx)));
        let here = section("This computer")
            .child(muted(
                "Delete the vault from this computer, for example before giving it away.",
            ))
            .child(
                actions().child(
                    ui::button("remove-vault", "Remove from this computer\u{2026}")
                        .danger()
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open(window, cx, remove::RemoveHere::new)
                        })),
                ),
            );
        parts.extend([password, recovery, self.browser_list(cx)]);
        parts.extend(self.never_list(cx));
        parts.extend([transfer, here]);
        let parts = self.follow.parts(parts, window, cx);
        div()
            .size_full()
            .bg(color(theme::GROUND))
            .child(
                div()
                    .size_full()
                    .child(
                        div()
                            .id("settings")
                            .flex()
                            .flex_col()
                            .size_full()
                            .p_6()
                            .overflow_y_scroll()
                            .track_scroll(&self.follow.scroll)
                            .children(
                                parts
                                    .into_iter()
                                    .map(|p| p.flex_none().max_w(theme::at(512.))),
                            ),
                    )
                    .vertical_scrollbar(&self.follow.scroll),
            )
            .children(self.question(cx))
            .children(self.dialog.as_ref().map(Opened::view))
    }
}
