//! The unlock form, alone in the `--unlock` window or in place in the main
//! window, and the way back in with a recovery file.

use std::path::PathBuf;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_proto::app::Request;
use voult_proto::{Code, Error};
use zeroize::Zeroizing;

use crate::daemon;
use crate::theme::{self, color};
use crate::ui::{self, SecretEvent, SecretField, keys::Back};

/// A recovery file is under 2 KiB; re-saved by other software, still small.
const MAX_FILE: u64 = 1024 * 1024;

#[derive(PartialEq)]
enum Stage {
    Password,
    ChooseFile,
    NewPassword,
}

pub struct UnlockForm {
    stage: Stage,
    password: Entity<SecretField>,
    new: Entity<SecretField>,
    again: Entity<SecretField>,
    /// The recovery file opens the vault: wiped when the form goes.
    file: Option<Zeroizing<Vec<u8>>>,
    choose: FocusHandle,
    busy: bool,
    /// A file chooser is open.
    choosing: bool,
    error: Option<SharedString>,
    _subs: Vec<Subscription>,
}

impl UnlockForm {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let password = cx.new(|cx| SecretField::new("Master password", cx));
        let new = cx.new(|cx| SecretField::new("New master password", cx));
        let again = cx.new(|cx| SecretField::new("Repeat new password", cx));
        let subs = [&password, &new, &again]
            .map(|field| {
                cx.subscribe_in(
                    field,
                    window,
                    |this, field, event, window, cx| match event {
                        SecretEvent::Changed => {
                            this.error = None;
                            cx.notify();
                        }
                        SecretEvent::Submit if this.stage == Stage::NewPassword => {
                            // Enter in the first field moves on to the second.
                            if *field == this.new {
                                this.again.focus_handle(cx).focus(window, cx);
                            } else {
                                this.reset(window, cx);
                            }
                        }
                        SecretEvent::Submit => this.unlock(cx),
                    },
                )
            })
            .into();
        password.focus_handle(cx).focus(window, cx);
        Self {
            stage: Stage::Password,
            password,
            new,
            again,
            file: None,
            choose: cx.focus_handle(),
            busy: false,
            choosing: false,
            error: None,
            _subs: subs,
        }
    }

    fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        for field in [&self.password, &self.new, &self.again] {
            field.update(cx, |f, cx| f.set_read_only(busy, cx));
        }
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
        match stage {
            Stage::Password => self.password.focus_handle(cx).focus(window, cx),
            Stage::ChooseFile => self.choose.focus(window, cx),
            Stage::NewPassword => self.new.focus_handle(cx).focus(window, cx),
        }
        if stage != Stage::NewPassword {
            self.file = None;
            for field in [&self.new, &self.again] {
                field.update(cx, |f, cx| f.clear(cx));
            }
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
        let typed = !self.new.read(cx).is_empty() || !self.again.read(cx).is_empty();
        if !self.busy && !typed {
            self.show(Stage::Password, window, cx);
        }
    }

    fn choose_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.choosing, true) {
            return;
        }
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open recovery file".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let chosen = paths.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.choosing = false;
                match chosen {
                    Ok(Ok(Some(paths))) => this.load(paths, window, cx),
                    Ok(Err(e)) => {
                        crate::LOG
                            .warn(format_args!("file chooser: {e:#}"), logger::Metadata::new());
                        this.error = Some(
                            "The file chooser did not open. Drop the file here instead.".into(),
                        );
                        cx.notify();
                    }
                    _ => {}
                }
            });
        })
        .detach();
    }

    /// Reads a chosen or dropped file off the UI thread.
    fn load(&mut self, paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = paths.into_iter().next() else {
            return;
        };
        if self.busy {
            return;
        }
        let read = cx.background_spawn(async move {
            if std::fs::metadata(&path).ok()?.len() > MAX_FILE {
                return None;
            }
            std::fs::read(&path).ok().map(Zeroizing::new)
        });
        cx.spawn_in(window, async move |this, cx| {
            let file = read.await;
            let _ = this.update_in(cx, |this, window, cx| match file {
                Some(file) => {
                    this.show(Stage::NewPassword, window, cx);
                    this.file = Some(file);
                }
                None => {
                    this.show(Stage::ChooseFile, window, cx);
                    this.error = Some("That file could not be read as a recovery file.".into());
                }
            });
        })
        .detach();
    }

    fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.new.read(cx).is_empty() {
            return;
        }
        if !self.new.read(cx).matches(self.again.read(cx)) {
            self.error = Some("The two passwords differ.".into());
            cx.notify();
            return;
        }
        let Some(file) = &self.file else { return };
        let request = Request::ResetPassword {
            file: voult_proto::Bytes::new(file.to_vec()),
            new: self.new.read(cx).text(),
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
            Stage::ChooseFile => "Use your recovery file",
            Stage::NewPassword => "Choose a new password",
        };
        let column = div()
            .flex()
            .flex_col()
            .w_full()
            .max_w(px(280.))
            .gap_3()
            .child(
                div().flex().justify_center().child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(44.))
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
        let column = match self.stage {
            Stage::Password => column
                .child(self.password.clone())
                .children(error)
                .child(
                    ui::button("unlock", if busy { "Unlocking…" } else { "Unlock" })
                        .primary()
                        .full()
                        .disabled(busy || self.password.read(cx).is_empty())
                        .on_click(cx.listener(|this, _, _, cx| this.unlock(cx))),
                )
                .child(
                    div().flex().justify_center().child(
                        ui::button("recover", "Use recovery file")
                            .link()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.show(Stage::ChooseFile, window, cx)
                            })),
                    ),
                ),
            Stage::ChooseFile => column
                .child(
                    ui::text(
                        "Choose the file you saved when you set up Voult, or drop it on this window.",
                    )
                    .text_center()
                    .text_color(color(theme::MUTED)),
                )
                .children(error)
                .child(
                    ui::button("choose", "Choose file…")
                        .primary()
                        .full()
                        .focus(&self.choose)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.choose_file(window, cx)),
                        ),
                )
                .child(div().flex().justify_center().child(back)),
            Stage::NewPassword => column
                .child(self.new.clone())
                .child(self.again.clone())
                .children(error)
                .child(
                    ui::button("reset", if busy { "Changing…" } else { "Change password" })
                        .primary()
                        .full()
                        .disabled(busy || self.new.read(cx).is_empty())
                        .on_click(cx.listener(|this, _, window, cx| this.reset(window, cx))),
                )
                .child(div().flex().justify_center().child(back)),
        };
        div()
            .id("unlock")
            .key_context("Dialog")
            .on_action(cx.listener(Self::back))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .size_full()
            .px_6()
            .pb_6()
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                this.load(paths.paths().to_vec(), window, cx)
            }))
            .when(busy, |d| d.cursor(CursorStyle::Arrow))
            .child(column)
    }
}
