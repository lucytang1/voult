//! The unlock form, alone in the `--unlock` window or in place in the main
//! window, and the way back in with a recovery file.

use std::path::PathBuf;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_proto::app::{LockedBy, Request};
use voult_proto::{Code, Error};
use zeroize::Zeroizing;

use crate::daemon;
use crate::settings::common::{Opened, PairEvent, PasswordPair};
use crate::settings::files::{just_asked, pick_file};
use crate::settings::remove::RemoveHere;
use crate::theme::{self, color};
use crate::ui::{self, SecretEvent, SecretField, keys::Back};

/// A recovery file is under 2 KiB; re-saved by other software, still small.
const MAX_FILE: u64 = 1024 * 1024;

#[derive(PartialEq)]
enum Stage {
    Password,
    /// "Forgot password?": the recovery file, or removing the vault.
    Forgot,
    ChooseFile,
    NewPassword,
}

pub struct UnlockForm {
    stage: Stage,
    password: Entity<SecretField>,
    new: Entity<PasswordPair>,
    /// "Remove from this computer".
    remove: Option<Opened>,
    /// The recovery file opens the vault: wiped when the form goes.
    file: Option<Zeroizing<Vec<u8>>>,
    choose: FocusHandle,
    busy: bool,
    /// Waiting for the file chooser; replaced or dropped, its answer is moot.
    chooser: Option<Task<()>>,
    /// Reading a chosen file and asking the daemon whether it opens the vault.
    checking: Option<Task<()>>,
    error: Option<SharedString>,
    _subs: Vec<Subscription>,
}

impl UnlockForm {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let password = cx.new(|cx| SecretField::new("Master password", cx));
        let new = cx
            .new(|cx| PasswordPair::new("New master password", "Repeat new password", window, cx));
        let subs = vec![
            cx.subscribe(&password, |this: &mut Self, _, event, cx| match event {
                SecretEvent::Changed => {
                    this.error = None;
                    cx.notify();
                }
                SecretEvent::Submit => this.unlock(cx),
            }),
            cx.subscribe_in(&new, window, |this, _, event, window, cx| match event {
                PairEvent::Changed => {
                    this.error = None;
                    cx.notify();
                }
                PairEvent::Submit => this.reset(window, cx),
            }),
            // Why it is locked arrives with the status, after the form.
            cx.observe(&daemon::session(cx), |_, _, cx| cx.notify()),
        ];
        password.focus_handle(cx).focus(window, cx);
        Self {
            stage: Stage::Password,
            password,
            new,
            remove: None,
            file: None,
            choose: cx.focus_handle(),
            busy: false,
            chooser: None,
            checking: None,
            error: None,
            _subs: subs,
        }
    }

    fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        self.password.update(cx, |f, cx| f.set_read_only(busy, cx));
        self.new.update(cx, |p, cx| p.set_read_only(busy, cx));
        cx.notify();
    }

    fn unlock(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.password.read(cx).is_empty() {
            return;
        }
        let password = self.password.read(cx).text();
        self.error = None;
        self.set_busy(true, cx);
        let reply = daemon::request(cx, Request::Unlock { password });
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                this.set_busy(false, cx);
                match reply {
                    Ok(_) => this.password.update(cx, |f, cx| f.clear(cx)),
                    Err(e) => {
                        this.fail(e, cx);
                        this.password.update(cx, |f, cx| f.select_all(cx));
                    }
                }
            });
        })
        .detach();
    }

    fn fail(&mut self, error: Error, cx: &mut Context<Self>) {
        self.error = Some(match error.code {
            // A locked computer still has the old password after a change elsewhere.
            Code::WrongPassword => "Wrong password. If you changed it on another computer, \
                                    use the old one here once."
                .into(),
            _ => error.message.into(),
        });
        cx.notify();
    }

    fn show(&mut self, stage: Stage, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        // Leaving the step abandons what it was waiting for.
        (self.chooser, self.checking) = (None, None);
        match stage {
            Stage::Password => self.password.focus_handle(cx).focus(window, cx),
            Stage::Forgot | Stage::ChooseFile => self.choose.focus(window, cx),
            Stage::NewPassword => self.new.focus_handle(cx).focus(window, cx),
        }
        if stage != Stage::NewPassword {
            self.file = None;
            self.new.update(cx, |p, cx| p.clear(cx));
        }
        self.stage = stage;
        cx.notify();
    }

    /// `Esc`: one step back, never discarding typed text. On the first step it
    /// is not ours, and closes the small window.
    fn back(&mut self, _: &Back, window: &mut Window, cx: &mut Context<Self>) {
        if self.stage == Stage::Password {
            return cx.propagate();
        }
        let typed = self.new.read(cx).typed(cx);
        if !self.busy && !typed {
            self.show(Stage::Password, window, cx);
        }
    }

    fn choose_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Pressing again opens a new chooser: the last may never answer.
        if just_asked() {
            return;
        }
        let path = pick_file("Open recovery file", cx);
        self.chooser = Some(cx.spawn_in(window, async move |this, cx| {
            let chosen = path.await;
            let _ = this.update_in(cx, |this, window, cx| match chosen {
                Ok(Some(path)) => this.load(vec![path], window, cx),
                Ok(None) => {}
                Err(_) => {
                    this.error =
                        Some("The file chooser did not open. Drop the file here instead.".into());
                    cx.notify();
                }
            });
        }));
    }

    /// Reads a chosen or dropped file and asks whether it opens this computer,
    /// before asking for a new password.
    fn load(&mut self, paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = paths.into_iter().next() else {
            return;
        };
        if self.busy {
            return;
        }
        // Without this a file dropped on the password step would keep the old
        // one in place while the new one is checked.
        self.show(Stage::ChooseFile, window, cx);
        let read = cx.background_spawn(async move {
            if std::fs::metadata(&path).ok()?.len() > MAX_FILE {
                return None;
            }
            std::fs::read(&path).ok().map(Zeroizing::new)
        });
        self.checking = Some(cx.spawn_in(window, async move |this, cx| {
            let checked = async {
                let unreadable = || Error {
                    code: Code::RecoveryFile,
                    message: "That file could not be read as a recovery file.".into(),
                };
                let file = read.await.ok_or_else(unreadable)?;
                let asked = this.update(cx, |_, cx| {
                    let file = voult_proto::Bytes::new(file.to_vec());
                    daemon::request(cx, Request::CheckRecoveryFile { file })
                });
                asked.map_err(|_| unreadable())?.await.map(|_| file)
            }
            .await;
            let _ = this.update_in(cx, |this, window, cx| match checked {
                Ok(file) => {
                    this.show(Stage::NewPassword, window, cx);
                    this.file = Some(file);
                }
                Err(e) => {
                    this.checking = None;
                    this.fail(e, cx);
                }
            });
        }));
    }

    fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.new.read(cx).is_empty(cx) {
            return;
        }
        let new = match self.new.read(cx).password(cx) {
            Ok(new) => new,
            Err(why) => {
                self.error = Some(why.into());
                return cx.notify();
            }
        };
        let Some(file) = &self.file else { return };
        let request = Request::ResetPassword {
            file: voult_proto::Bytes::new(file.to_vec()),
            new,
        };
        self.error = None;
        self.set_busy(true, cx);
        let reply = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.set_busy(false, cx);
                match reply {
                    Ok(_) => ui::toast(cx, "Master password changed."),
                    Err(e) if e.code == Code::RecoveryFile => {
                        this.show(Stage::ChooseFile, window, cx);
                        this.fail(e, cx);
                    }
                    Err(e) => this.fail(e, cx),
                }
            });
        })
        .detach();
    }
}

impl Render for UnlockForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let error = self.error.clone().map(ui::error_line);
        let busy = self.busy;
        let back = ui::button("back", "Back")
            .link()
            .disabled(busy)
            .on_click(cx.listener(|this, _, window, cx| this.show(Stage::Password, window, cx)));
        let title = match self.stage {
            Stage::Password => "Unlock Voult",
            Stage::Forgot => "Forgot password?",
            Stage::ChooseFile => "Use your recovery file",
            Stage::NewPassword => "Choose a new password",
        };
        let column = ui::column("unlock-column", theme::at(280.))
            .child(
                div().flex().justify_center().child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(theme::at(44.))
                        .rounded(theme::WINDOW_RADIUS)
                        .bg(color(theme::ACCENT))
                        .border_1()
                        .border_color(color(theme::ACCENT_LINE))
                        .text_size(theme::TITLE)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color(theme::ACCENT_TEXT))
                        .child("V"),
                ),
            )
            .child(
                ui::text(title)
                    .text_center()
                    .text_size(theme::SECTION)
                    .font_weight(FontWeight::SEMIBOLD),
            );
        let session = daemon::session(cx);
        let locked_by = session.read(cx).status.as_ref().and_then(|s| s.locked_by);
        let column = match self.stage {
            Stage::Password => column
                .children(locked_by.map(|why| {
                    ui::text(why_locked(why))
                        .text_center()
                        .text_color(color(theme::MUTED))
                }))
                .child(self.password.clone())
                .children(error)
                .child(
                    ui::button("unlock", if busy { "Unlocking…" } else { "Unlock" })
                        .primary()
                        .full()
                        .disabled(self.password.read(cx).is_empty())
                        .busy(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.unlock(cx))),
                )
                .child(
                    div().flex().justify_center().child(
                        ui::button("forgot", "Forgot password?")
                            .link()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.show(Stage::Forgot, window, cx)
                            })),
                    ),
                ),
            Stage::Forgot => column
                .child(
                    ui::text(
                        "Your recovery file opens the vault and lets you choose a new password. \
                         Without it, the vault on this computer cannot be opened.",
                    )
                    .text_center()
                    .text_color(color(theme::MUTED)),
                )
                .child(
                    ui::button("recover", "Use recovery file")
                        .primary()
                        .full()
                        .focus(&self.choose)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.show(Stage::ChooseFile, window, cx)
                        })),
                )
                .child(
                    div().flex().justify_center().child(
                        ui::button("remove-vault", "Remove from this computer\u{2026}")
                            .link()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.remove = Some(Opened::open(
                                    |this: &mut Self| &mut this.remove,
                                    window,
                                    cx,
                                    RemoveHere::new,
                                ));
                                cx.notify();
                            })),
                    ),
                )
                .child(div().flex().justify_center().child(back)),
            Stage::ChooseFile => column
                .child(
                    ui::text("Choose your newest recovery file, or drop it on this window.")
                        .text_center()
                        .text_color(color(theme::MUTED)),
                )
                .children(error)
                .child(
                    ui::button("choose", "Choose file…")
                        .primary()
                        .full()
                        .focus(&self.choose)
                        .on_click(cx.listener(|this, _, window, cx| this.choose_file(window, cx))),
                )
                .child(div().flex().justify_center().child(back)),
            Stage::NewPassword => column
                .child(self.new.clone())
                .children(error)
                .child(
                    ui::button(
                        "reset",
                        if busy {
                            "Changing…"
                        } else {
                            "Change password"
                        },
                    )
                    .primary()
                    .full()
                    .disabled(self.new.read(cx).is_empty(cx))
                    .busy(busy)
                    .on_click(cx.listener(|this, _, window, cx| this.reset(window, cx))),
                )
                .child(div().flex().justify_center().child(back)),
        };
        div()
            .id("unlock")
            .key_context("Dialog")
            .on_action(cx.listener(Self::back))
            .size_full()
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                this.load(paths.paths().to_vec(), window, cx)
            }))
            .when(busy, |d| d.cursor(CursorStyle::Arrow))
            .child(column)
            .children(self.remove.as_ref().map(Opened::view))
    }
}

fn why_locked(by: LockedBy) -> &'static str {
    match by {
        LockedBy::User => "You locked Voult.",
        LockedBy::Idle => "Locked after a while without use.",
        LockedBy::Screen => "Locked with your screen.",
        LockedBy::Sleep => "Locked when the computer went to sleep.",
    }
}
