//! "Restore from a recovery file": every computer is gone, the mailbox and the
//! file are left.

use std::path::PathBuf;

use gpui::*;
use gpui_component::input::InputState;
use voult_proto::app::Request;
use voult_proto::{Bytes, Code};

use super::{Cancelled, centred, page};
use crate::daemon;
use crate::settings::common::{PairEvent, PasswordPair, actions, muted, provider_name};
use crate::settings::files::{just_asked, pick_file, read_recovery};
use crate::settings::mailbox::{Connected, MailboxConnect, another_account};
use crate::ui::{self, keys::Back};

pub struct RestoreView {
    device_name: Entity<InputState>,
    mailbox: Entity<MailboxConnect>,
    password: Entity<PasswordPair>,
    file: Option<(String, Bytes)>,
    /// A file that opens only part of the vault, until the user has decided.
    incomplete: Option<(String, Bytes)>,
    /// They want the part that is there.
    partial: bool,
    /// The daemon opened the vault and waits for the go-ahead.
    found: bool,
    first: FocusHandle,
    /// The sign-in page has no button of its own to hold the keyboard.
    page: FocusHandle,
    busy: bool,
    /// Waiting for the file chooser; replaced or dropped, its answer is moot.
    chooser: Option<Task<()>>,
    /// Reading a chosen file and asking the daemon whether it opens the vault.
    /// Choosing another meanwhile replaces it.
    checking: Option<Task<()>>,
    error: Option<SharedString>,
    _subs: Vec<Subscription>,
}

impl EventEmitter<Cancelled> for RestoreView {}

impl RestoreView {
    pub fn new(device: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let device_name = ui::input_state(window, cx, "Computer name", &device);
        let mailbox = cx.new(MailboxConnect::new);
        let password = cx
            .new(|cx| PasswordPair::new("New master password", "Repeat new password", window, cx));
        let session = daemon::session(cx);
        let subs = vec![
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.observe(&mailbox, |_, _, cx| cx.notify()),
            // The sign-in buttons are gone: on to "Choose recovery file".
            cx.subscribe_in(&mailbox, window, |this, _, _: &Connected, window, cx| {
                this.first.focus(window, cx)
            }),
            cx.subscribe_in(
                &password,
                window,
                |this, _, event, window, cx| match event {
                    PairEvent::Changed => {
                        this.error = None;
                        cx.notify();
                    }
                    PairEvent::Submit => this.prepare(window, cx),
                },
            ),
        ];
        let first = cx.focus_handle();
        let page = cx.focus_handle();
        match session
            .read(cx)
            .status
            .as_ref()
            .and_then(|s| s.sync.mailbox)
        {
            Some(_) => first.focus(window, cx),
            None => page.focus(window, cx),
        }
        Self {
            device_name,
            mailbox,
            password,
            file: None,
            incomplete: None,
            partial: false,
            found: false,
            first,
            page,
            busy: false,
            chooser: None,
            checking: None,
            error: None,
            _subs: subs,
        }
    }

    fn choose(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.found || just_asked() {
            return;
        }
        // Not busy: a chooser may never answer, and Back must still work.
        let path = pick_file("Open recovery file", cx);
        self.chooser = Some(cx.spawn_in(window, async move |this, cx| {
            let path = path.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match path {
                    Ok(Some(path)) => this.load(path, window, cx),
                    Ok(None) => {}
                    Err(e) => this.error = Some(e),
                }
                cx.notify();
            });
        }));
    }

    /// Takes a file only if it can restore from this account, so that nobody
    /// types a new password twice to learn that it cannot.
    fn load(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.found {
            return;
        }
        self.chooser = None;
        self.file = None;
        self.incomplete = None;
        self.partial = false;
        self.error = None;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let read = read_recovery(path, cx);
        self.check(name.unwrap_or_default(), read, window, cx);
    }

    fn check(
        &mut self,
        name: String,
        read: Task<Result<Bytes, SharedString>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.checking = Some(cx.spawn_in(window, async move |this, cx| {
            let checked = async {
                let file = read.await?;
                let asked = this.update(cx, |_, cx| {
                    let file = file.clone();
                    daemon::request(cx, Request::CheckRecoveryFile { file })
                });
                let Ok(asked) = asked else {
                    return Err(SharedString::default());
                };
                match asked.await {
                    Ok(_) => Ok((file, true)),
                    Err(e) if e.code == Code::Incomplete => Ok((file, false)),
                    Err(e) => Err(refusal(e)),
                }
            }
            .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.checking = None;
                this.incomplete = None;
                match checked {
                    Ok((file, true)) => {
                        this.file = Some((name, file));
                        this.password.focus_handle(cx).focus(window, cx);
                    }
                    Ok((file, false)) => {
                        this.incomplete = Some((name, file));
                        this.first.focus(window, cx);
                    }
                    Err(e) => {
                        this.error = Some(e);
                        this.first.focus(window, cx);
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// The other computers may have synced meanwhile.
    fn try_again(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((name, file)) = self.incomplete.clone()
            && self.checking.is_none()
        {
            self.check(name, Task::ready(Ok(file)), window, cx);
        }
    }

    fn accept_partial(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.checking.is_some() {
            return;
        }
        self.file = self.incomplete.take();
        self.partial = true;
        self.password.focus_handle(cx).focus(window, cx);
        cx.notify();
    }

    fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        self.password.update(cx, |p, cx| p.set_read_only(busy, cx));
        cx.notify();
    }

    fn prepare(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.password.read(cx).is_empty(cx) {
            return;
        }
        let Some((_, file)) = &self.file else { return };
        let file = file.clone();
        let password = match self.password.read(cx).password(cx) {
            Ok(password) => password,
            Err(why) => {
                self.error = Some(why.into());
                return cx.notify();
            }
        };
        let device_name = self.device_name.read(cx).value().trim().to_string();
        if device_name.is_empty() {
            self.error = Some("Give this computer a name.".into());
            return cx.notify();
        }
        self.error = None;
        self.set_busy(true, cx);
        let request = Request::PrepareRestore {
            file,
            device_name,
            password,
            partial: self.partial,
        };
        let reply = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.set_busy(false, cx);
                match reply {
                    Ok(_) => {
                        this.found = true;
                        this.first.focus(window, cx);
                    }
                    Err(e) => {
                        // The account may have changed since the check.
                        if e.code == Code::Incomplete {
                            this.incomplete = this.file.take();
                        } else {
                            if e.code == Code::RecoveryFile {
                                this.file = None;
                            }
                            this.error = Some(refusal(e));
                        }
                        match this.file {
                            Some(_) => this.password.focus_handle(cx).focus(window, cx),
                            None => this.first.focus(window, cx),
                        }
                    }
                }
            });
        })
        .detach();
    }

    fn commit(&mut self, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.busy, true) {
            return;
        }
        self.error = None;
        let reply = daemon::request(cx, Request::CommitSetup);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                if let Err(e) = reply {
                    this.error = Some(e.message.into());
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn back(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.found {
            daemon::request(cx, Request::CancelSetup).detach();
        }
        cx.emit(Cancelled);
    }
}

/// The daemon says which mistake it was, except for an account without a vault.
fn refusal(error: voult_proto::Error) -> SharedString {
    match error.code {
        Code::NotFound => "There is no Voult vault in this account. Check that it is the one \
                           your computers used."
            .into(),
        _ => error.message.into(),
    }
}

impl Render for RestoreView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = daemon::session(cx);
        let connected = session
            .read(cx)
            .status
            .as_ref()
            .and_then(|s| s.sync.mailbox);
        let busy = self.busy;
        let content =
            if self.found {
                page("Your vault was found", None)
                    .child(
                        muted("Restore it on this computer with your new master password.")
                            .text_center(),
                    )
                    .child(
                        ui::button(
                            "commit",
                            if busy {
                                "Restoring…"
                            } else {
                                "Restore vault"
                            },
                        )
                        .primary()
                        .full()
                        .busy(busy)
                        .focus(&self.first)
                        .on_click(cx.listener(|this, _, _, cx| this.commit(cx))),
                    )
            } else if self.incomplete.is_some() && connected.is_some() {
                let checking = self.checking.is_some();
                page("Part of your vault is missing", None)
                .child(ui::text(
                    "Voult could not read everything from this account. If another computer \
                     still has your vault, open Voult there, let it sync, and try again.",
                ))
                .child(ui::text(
                    "If not, you can restore what is here. The missing changes may be lost, and \
                     a computer you removed or a recovery file you replaced may count again.",
                ))
                .child(
                    ui::button("again", if checking { "Checking\u{2026}" } else { "Try again" })
                        .primary()
                        .full()
                        .busy(checking)
                        .focus(&self.first)
                        .on_click(cx.listener(|this, _, window, cx| this.try_again(window, cx))),
                )
                .child(
                    ui::button("partial", "Restore what is here")
                        .full()
                        .disabled(checking)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.accept_partial(window, cx)),
                        ),
                )
            } else if let Some(provider) = connected {
                let chosen = self.file.as_ref().map(|(name, _)| name.clone());
                let checking = self.checking.is_some();
                let choose = ui::button("choose", "Choose recovery file…")
                    .full()
                    .focus(&self.first)
                    .on_click(cx.listener(|this, _, window, cx| this.choose(window, cx)));
                let column = page("Open your recovery file", None).child(
                    muted(format!(
                        "Signed in to {}. Choose your recovery file, or drop it on this window.",
                        provider_name(provider)
                    ))
                    .text_center(),
                );
                let column = match chosen {
                    None => column
                        .child(choose.primary())
                        .children(checking.then(|| muted("Checking the file\u{2026}"))),
                    Some(name) => column
                        .child(choose)
                        .child(ui::text(format!("Chosen: {name}")).truncate())
                        .child(ui::text_field("This computer's name", &self.device_name))
                        .child(self.password.clone())
                        .child(
                            ui::button("restore", if busy { "Looking…" } else { "Continue" })
                                .primary()
                                .full()
                                .disabled(self.password.read(cx).is_empty(cx))
                                .busy(busy)
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.prepare(window, cx)),
                                ),
                        ),
                };
                column.child(
                    actions()
                        .justify_center()
                        .child(another_account().disabled(busy)),
                )
            } else {
                page("Restore your vault", None)
                    .child(ui::text(
                        "You need your recovery file and the Drive or Dropbox your vault synced \
                     with. First sign in to it.",
                    ))
                    .child(self.mailbox.clone())
                    .child(muted(
                        "If you never connected one and no computer with Voult is left, the vault \
                     cannot be restored.",
                    ))
            };
        let content = content
            .children(self.error.clone().map(ui::error_line))
            .child(
                actions().justify_center().child(
                    ui::button("back", "Back")
                        .link()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.back(cx))),
                ),
            );
        div()
            .id("restore")
            .key_context("Dialog")
            .track_focus(&self.page)
            .on_action(cx.listener(|this, _: &Back, _, cx| this.back(cx)))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                if let Some(path) = paths.paths().first() {
                    this.load(path.clone(), window, cx)
                }
            }))
            .size_full()
            .child(centred("restore-page", content))
    }
}
