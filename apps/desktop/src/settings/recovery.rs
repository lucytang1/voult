//! The recovery file dialogs: replace it, and take back control with it.

use std::path::PathBuf;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::scroll::ScrollableElement as _;
use voult_core::PrincipalId;
use voult_proto::app::{Device, Reply, Request, VaultState};
use voult_proto::{Bytes, Code, Error, Text};

use super::common::{Closed, Follow, actions, checkbox, muted, warning};
use super::files::{just_asked, pick_file, read_recovery, save_recovery};
use crate::daemon;
use crate::theme;
use crate::ui::{self, DialogFocus, SecretEvent, SecretField, keys};

enum Step {
    /// Is the old file at hand?
    Ask,
    ChooseOld,
    /// The daemon made a new file; it is not in use before `CommitRecoveryFile`.
    Save {
        file: Bytes,
        name: String,
    },
    /// Saved there, but the daemon has not taken it into use yet.
    Commit(PathBuf),
    Done(PathBuf),
    // -- take back control
    ChooseFile,
    Choose {
        file: Bytes,
    },
}

/// Who "Take back control" can keep, and whose saved data it can count again.
/// Nothing is ticked until the user ticks it.
struct Choices {
    members: Vec<(Device, bool)>,
    removed: Vec<(Device, bool)>,
}

pub struct RecoveryDialog {
    focus: DialogFocus,
    /// Holds the keyboard on the steps without a field.
    first: FocusHandle,
    step: Step,
    /// Take back control. `None` until the daemon listed them: nobody is
    /// removed unseen.
    choices: Option<Choices>,
    choices_error: Option<SharedString>,
    /// This computer was removed: its vault is closed, so listing the
    /// computers needs the master password too.
    removed: bool,
    follow: Follow,
    password: Entity<SecretField>,
    busy: bool,
    /// Waiting for the file chooser; replaced or dropped, its answer is moot.
    chooser: Option<Task<()>>,
    error: Option<SharedString>,
    /// The daemon refused the file: offer to choose another.
    bad_file: bool,
    _sub: Subscription,
}

impl EventEmitter<Closed> for RecoveryDialog {}

impl RecoveryDialog {
    pub fn replace(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new(Step::Ask, window, cx)
    }

    pub fn take_back(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut this = Self::new(Step::ChooseFile, window, cx);
        if !this.removed {
            this.load_choices(None, window, cx);
        }
        this
    }

    fn load_choices(
        &mut self,
        password: Option<Text>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.choices_error = None;
        self.error = None;
        // Only the one with a password keeps the user waiting.
        self.busy = password.is_some();
        let reply = daemon::request(cx, Request::TakeBackChoices { password });
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                let off = |all: Vec<Device>| all.into_iter().map(|d| (d, false)).collect();
                match reply {
                    Ok(Reply::TakeBackChoices { members, removed }) => {
                        this.choices = Some(Choices {
                            members: off(members),
                            removed: off(removed),
                        });
                    }
                    Ok(_) => {}
                    Err(e) if this.removed => {
                        this.error = Some(e.message.into());
                        this.password.update(cx, |f, cx| f.select_all(cx));
                        this.password.focus_handle(cx).focus(window, cx);
                    }
                    Err(e) => this.choices_error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn new(step: Step, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = DialogFocus::open(window, cx);
        // The daemon opens this computer's keys with it, and it stays the
        // password here: not a new one.
        let password = cx.new(|cx| SecretField::new("Master password", cx));
        let sub = cx.subscribe_in(
            &password,
            window,
            |this, _, event, window, cx| match event {
                SecretEvent::Changed => {
                    this.error = None;
                    cx.notify();
                }
                SecretEvent::Submit => this.take_back_now(window, cx),
            },
        );
        let removed = daemon::session(cx).read(cx).state() == Some(VaultState::Removed);
        let first = cx.focus_handle();
        first.focus(window, cx);
        Self {
            focus,
            first,
            step,
            choices: None,
            choices_error: None,
            removed,
            follow: Follow::default(),
            password,
            busy: false,
            chooser: None,
            error: None,
            bad_file: false,
            _sub: sub,
        }
    }

    fn go(&mut self, step: Step, window: &mut Window, cx: &mut Context<Self>) {
        self.step = step;
        self.chooser = None;
        self.error = None;
        self.bad_file = false;
        match self.step {
            Step::Choose { .. } => self.password.focus_handle(cx).focus(window, cx),
            _ => self.first.focus(window, cx),
        }
        cx.notify();
    }

    /// Sends `request` and hands a successful reply to `then`.
    fn send(
        &mut self,
        request: Request,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, Reply, &mut Window, &mut Context<Self>) + 'static,
    ) {
        self.busy = true;
        self.chooser = None;
        self.error = None;
        let reply = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply: Result<Reply, Error> = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match reply {
                    Ok(reply) => then(this, reply, window, cx),
                    Err(e) => {
                        this.error = Some(e.message.into());
                        this.first.focus(window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn prepare(&mut self, old: Option<Bytes>, window: &mut Window, cx: &mut Context<Self>) {
        self.send(
            Request::PrepareRecoveryFile { old },
            window,
            cx,
            |this, reply, window, cx| {
                if let Reply::RecoveryFile { file, name } = reply {
                    this.go(Step::Save { file, name }, window, cx);
                }
            },
        );
    }

    fn choose(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || just_asked() {
            return;
        }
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

    /// The old or current recovery file, chosen or dropped.
    fn load(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !matches!(self.step, Step::ChooseOld | Step::ChooseFile) {
            return;
        }
        let read = read_recovery(path, cx);
        cx.spawn_in(window, async move |this, cx| {
            let file = read.await;
            let _ = this.update_in(cx, |this, window, cx| match file {
                Ok(file) if matches!(this.step, Step::ChooseOld) => {
                    this.prepare(Some(file), window, cx)
                }
                Ok(file) => this.go(Step::Choose { file }, window, cx),
                Err(e) => {
                    this.error = Some(e);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Step::Save { file, name } = &self.step else {
            return;
        };
        if self.busy || just_asked() {
            return;
        }
        let writing = |this: &mut Self, cx: &mut Context<Self>| {
            this.busy = true;
            cx.notify();
        };
        let saved = save_recovery(file.clone(), name.clone(), writing, cx);
        self.error = None;
        self.chooser = Some(cx.spawn_in(window, async move |this, cx| {
            let saved = saved.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match saved {
                    // At once: the user may have saved over the old file.
                    Ok(Some(path)) => {
                        this.go(Step::Commit(path), window, cx);
                        this.commit(window, cx);
                    }
                    Ok(None) => {}
                    Err(e) => this.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn commit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.send(
            Request::CommitRecoveryFile,
            window,
            cx,
            |this, _, window, cx| {
                if let Step::Commit(path) = &this.step {
                    let path = path.clone();
                    this.go(Step::Done(path), window, cx);
                }
            },
        );
    }

    fn take_back_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Step::Choose { file } = &self.step else {
            return;
        };
        if self.busy || self.password.read(cx).is_empty() {
            return;
        }
        let password = self.password.read(cx).text();
        let Some(choices) = &self.choices else {
            if self.removed {
                self.load_choices(Some(password), window, cx);
            }
            return;
        };
        let ticked = |list: &[(Device, bool)]| -> Vec<PrincipalId> {
            list.iter()
                .filter(|(_, on)| *on)
                .map(|(d, _)| d.id)
                .collect()
        };
        let request = Request::TakeBackControl {
            file: file.clone(),
            keep: ticked(&choices.members),
            history: ticked(&choices.removed),
            password,
        };
        self.busy = true;
        self.chooser = None;
        self.error = None;
        let reply = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            // Said here: on a removed computer the screen holding this dialog
            // is gone as soon as the vault opens.
            if reply.is_ok() {
                let _ = cx.update(|_, cx| ui::toast(cx, "Your vault is yours again."));
            }
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match reply {
                    Ok(_) => cx.emit(Closed),
                    Err(e) => {
                        this.error = Some(e.message.into());
                        this.password.update(cx, |f, cx| f.select_all(cx));
                        this.password.focus_handle(cx).focus(window, cx);
                        // Another file may do; unticking may do as well.
                        this.bad_file = e.code == Code::RecoveryFile;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// What the old file did before it was replaced stays, so the computers in
    /// the vault are shown.
    fn done(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.dispatch_action(Box::new(keys::ShowDevices), cx);
        cx.emit(Closed);
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if matches!(self.step, Step::Done(_)) {
            return self.done(window, cx);
        }
        // A file that was made but never taken into use is thrown away.
        if matches!(self.step, Step::Save { .. } | Step::Commit(_)) {
            daemon::request(cx, Request::CancelRecoveryFile).detach();
        }
        cx.emit(Closed);
    }

    /// The checkboxes, scrolling together when there are many.
    fn lists(&mut self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let mut parts = Vec::new();
        let choices = self.choices.iter();
        for (i, (d, keep)) in choices.flat_map(|c| c.members.iter()).enumerate() {
            parts.push(div().child(checkbox(
                ("keep", i),
                format!("Keep {}", ui::short_name(&d.name)),
                *keep,
                cx.listener(move |this, _, _, cx| this.tick(false, i, cx)),
            )));
        }
        if self.choices.as_ref().is_some_and(|c| !c.removed.is_empty()) {
            parts.push(
                div()
                    .pt_2()
                    .child(ui::text("Removed computers").font_weight(FontWeight::SEMIBOLD))
                    .child(muted(
                        "Tick one to count what it saved again. Leave a stolen computer \
                         unticked.",
                    )),
            );
        }
        let choices = self.choices.iter();
        for (i, (d, on)) in choices.flat_map(|c| c.removed.iter()).enumerate() {
            let seen = match d.last_seen_ms {
                Some(ms) => format!("last synced {}", ui::ago(ms)),
                None => "never synced".into(),
            };
            parts.push(div().child(checkbox(
                ("count", i),
                format!("Count {}, {seen}", ui::short_name(&d.name)),
                *on,
                cx.listener(move |this, _, _, cx| this.tick(true, i, cx)),
            )));
        }
        let parts = self.follow.parts(parts, window, cx);
        div()
            .flex()
            .flex_col()
            .child(
                div()
                    .id("choices")
                    .flex()
                    .flex_col()
                    .max_h(theme::at(180.))
                    .overflow_y_scroll()
                    .track_scroll(&self.follow.scroll)
                    .children(parts.into_iter().map(|p| p.flex_none())),
            )
            .vertical_scrollbar(&self.follow.scroll)
    }

    fn tick(&mut self, removed: bool, i: usize, cx: &mut Context<Self>) {
        if let Some(choices) = &mut self.choices {
            let list = match removed {
                true => &mut choices.removed,
                false => &mut choices.members,
            };
            list[i].1 = !list[i].1;
            self.error = None;
            cx.notify();
        }
    }
}

impl Render for RecoveryDialog {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy;
        let this = cx.weak_entity();
        let cancel = |label: &'static str, cx: &mut Context<Self>| {
            ui::button("cancel", label)
                .disabled(busy)
                .on_click(cx.listener(|this, _, window, cx| this.close(window, cx)))
        };
        let choose = |cx: &mut Context<Self>, first: &FocusHandle| {
            ui::button("choose", "Choose file…")
                .primary()
                .focus(first)
                .on_click(cx.listener(|this, _, window, cx| this.choose(window, cx)))
        };
        let title = match self.step {
            Step::ChooseFile | Step::Choose { .. } => "Take back control",
            Step::Done(_) => "New recovery file in use",
            _ => "Replace recovery file",
        };
        let dialog = ui::dialog(&self.focus, title).on_dismiss(move |window, cx| {
            let _ = this.update(cx, |this, cx| this.close(window, cx));
        });
        let lists = (matches!(self.step, Step::Choose { .. })
            && self
                .choices
                .as_ref()
                .is_some_and(|c| !c.members.is_empty() || !c.removed.is_empty()))
        .then(|| self.lists(window, cx));
        let dialog = match &self.step {
            Step::Ask => dialog
                .child(ui::text(
                    "You get a new file. Do you still have the old one?",
                ))
                .child(muted(
                    "If you have it, the old file can no longer read new data or take back \
                     control, but with the synced folder it can still shut computers out.",
                ))
                .child(warning(
                    "Without it, somebody with the old file and the synced folder can still \
                     take over this vault. If somebody else may have it, start a new vault from \
                     an export instead.",
                ))
                .action(cancel("Cancel", cx))
                .action(
                    ui::button("without", "I don't have it")
                        .busy(busy)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.prepare(None, window, cx)),
                        ),
                )
                .action(
                    ui::button("with", "I have it")
                        .primary()
                        .focus(&self.first)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.go(Step::ChooseOld, window, cx)),
                        ),
                ),
            Step::ChooseOld => dialog
                .child(muted("Choose your current recovery file, or drop it here."))
                .action(cancel("Cancel", cx))
                .action(choose(cx, &self.first)),
            Step::Save { .. } => dialog
                .child(ui::text("Save the new file somewhere safe."))
                .child(warning(
                    "Keep it out of the Drive or Dropbox that Voult syncs with: together they \
                     open your vault.",
                ))
                .action(cancel("Cancel", cx))
                .action(
                    ui::button("save", "Save recovery file…")
                        .primary()
                        .focus(&self.first)
                        .busy(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
                ),
            Step::Commit(_) => dialog
                .child(ui::text(if busy {
                    "Taking the new file into use…"
                } else {
                    "The new file is saved but not in use yet. Until it is, only the old file \
                     works."
                }))
                .action(cancel("Cancel", cx))
                .action(
                    ui::button("retry", "Try again")
                        .primary()
                        .focus(&self.first)
                        .busy(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.commit(window, cx))),
                ),
            Step::Done(path) => dialog
                .child(ui::text(format!("Saved as {}.", path.display())))
                .child(muted("Delete or destroy every copy of the old file."))
                .action(
                    ui::button("done", "Done")
                        .primary()
                        .focus(&self.first)
                        .on_click(cx.listener(|this, _, window, cx| this.done(window, cx))),
                ),
            Step::ChooseFile => dialog
                .child(ui::text(
                    "Use this if a computer you no longer control is changing your vault. It \
                     removes every computer you don't keep.",
                ))
                .child(muted("Choose your recovery file, or drop it here."))
                .action(cancel("Cancel", cx))
                .action(choose(cx, &self.first)),
            Step::Choose { .. } => {
                let listed = self.choices.as_ref();
                // On a removed computer the password comes first.
                let ask_first = self.removed && listed.is_none();
                let label = match (busy, ask_first) {
                    (true, _) => "Working…",
                    (false, true) => "Continue",
                    (false, false) => "Take back control",
                };
                let take = ui::button("take", label)
                    .disabled(
                        (listed.is_none() && !self.removed) || self.password.read(cx).is_empty(),
                    )
                    .busy(busy)
                    .on_click(cx.listener(|this, _, window, cx| this.take_back_now(window, cx)));
                dialog
                    .child(muted(match (listed, &self.choices_error) {
                        (Some(c), _) if c.members.is_empty() => {
                            "Only this computer stays in your vault."
                        }
                        (Some(_), _) => "This computer stays. Tick the others you still trust.",
                        (None, _) if self.removed => {
                            "Enter your master password to see your computers."
                        }
                        (None, None) => "Looking up your computers…",
                        (None, Some(_)) => "Your computers could not be listed.",
                    }))
                    .children(self.choices_error.clone().map(ui::error_line))
                    .when(self.choices_error.is_some(), |d| {
                        d.child(actions().child(ui::button("reload", "Try again").on_click(
                            cx.listener(|this, _, window, cx| {
                                // The button goes with its own press.
                                this.password.focus_handle(cx).focus(window, cx);
                                this.load_choices(None, window, cx)
                            }),
                        )))
                    })
                    .children(lists)
                    .child(self.password.clone())
                    .action(cancel("Cancel", cx))
                    .action(match ask_first {
                        true => take.primary(),
                        false => take.danger(),
                    })
            }
        };
        let dialog = dialog.children(self.error.clone().map(ui::error_line));
        let dialog = dialog.when(self.bad_file, |d| {
            d.child(
                actions().child(ui::button("another-file", "Choose another file").on_click(
                    cx.listener(|this, _, window, cx| this.go(Step::ChooseFile, window, cx)),
                )),
            )
        });
        let this = cx.weak_entity();
        dialog.on_drop(move |paths, window, cx| {
            if let Some(path) = paths.paths().first() {
                let path = path.clone();
                let _ = this.update(cx, |this, cx| this.load(path, window, cx));
            }
        })
    }
}
