//! Export. The daemon writes the file; the app only chooses where.

use std::path::PathBuf;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_proto::Code;
use voult_proto::app::{ExportKind, Request};

use super::common::{Closed, actions, choice, muted, warning};
use super::files::{just_asked, pick_new_file};
use crate::daemon;
use crate::ui::{self, DialogFocus, SecretEvent, SecretField};

pub struct ExportDialog {
    focus: DialogFocus,
    first: FocusHandle,
    kind: ExportKind,
    password: Entity<SecretField>,
    saved: Option<PathBuf>,
    /// The chosen file exists: asking whether to replace it.
    taken: Option<PathBuf>,
    busy: bool,
    /// The open "save as" chooser. It may never answer, so it does not make the
    /// dialog busy; choosing again drops it, and its late answer with it.
    chooser: Option<Task<()>>,
    error: Option<SharedString>,
    /// No recovery file works, so only a CSV export is possible.
    offer_csv: bool,
    _sub: Subscription,
}

impl EventEmitter<Closed> for ExportDialog {}

impl ExportDialog {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = DialogFocus::open(window, cx);
        let password = cx.new(|cx| SecretField::new("Master password", cx));
        let sub = cx.subscribe_in(
            &password,
            window,
            |this, _, event, window, cx| match event {
                SecretEvent::Changed => {
                    this.error = None;
                    this.taken = None;
                    cx.notify();
                }
                SecretEvent::Submit => this.export(window, cx),
            },
        );
        password.focus_handle(cx).focus(window, cx);
        Self {
            focus,
            first: cx.focus_handle(),
            kind: ExportKind::Voult,
            password,
            saved: None,
            taken: None,
            busy: false,
            chooser: None,
            error: None,
            offer_csv: false,
            _sub: sub,
        }
    }

    fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        self.password.update(cx, |f, cx| f.set_read_only(busy, cx));
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || just_asked() || self.password.read(cx).is_empty() {
            return;
        }
        self.error = None;
        self.taken = None;
        let name = match self.kind {
            ExportKind::Voult => "Voult export.voult",
            ExportKind::Csv => "Voult export.csv",
        };
        let path = pick_new_file(name, cx);
        self.chooser = Some(cx.spawn_in(window, async move |this, cx| {
            let chosen = path.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match chosen {
                    // The password may have been cleared in the meantime.
                    Ok(Some(path)) if !this.password.read(cx).is_empty() => {
                        this.write(path, false, window, cx)
                    }
                    Ok(_) => {}
                    Err(e) => this.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// `overwrite` only after the question about the file that is there.
    fn write(
        &mut self,
        path: PathBuf,
        overwrite: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(text) = path.to_str().map(String::from) else {
            self.error = Some("Choose a file name in plain letters.".into());
            return cx.notify();
        };
        self.error = None;
        self.offer_csv = false;
        self.taken = None;
        self.set_busy(true, cx);
        let request = Request::Export {
            path: text,
            kind: self.kind,
            password: self.password.read(cx).text(),
            overwrite,
        };
        let request = daemon::request(cx, request);
        cx.spawn_in(window, async move |this, cx| {
            let reply = request.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.set_busy(false, cx);
                match reply {
                    Ok(_) => {
                        this.password.update(cx, |f, cx| f.clear(cx));
                        this.saved = Some(path);
                        this.first.focus(window, cx);
                    }
                    // On "Choose another…", so that Enter replaces nothing.
                    Err(e) if e.code == Code::Exists => {
                        this.taken = Some(path);
                        this.first.focus(window, cx);
                    }
                    Err(e) => {
                        this.offer_csv = e.code == Code::RecoveryFile;
                        this.error = Some(e.message.into());
                        this.password.update(cx, |f, cx| f.select_all(cx));
                        this.password.focus_handle(cx).focus(window, cx);
                    }
                }
            });
        })
        .detach();
    }

    fn kind_choice(
        &self,
        kind: ExportKind,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        choice(
            label,
            label,
            label,
            self.kind == kind,
            cx.listener(move |this, _, _, cx| {
                if !this.busy {
                    // A chooser still open suggests the other kind's name.
                    this.chooser = None;
                    this.kind = kind;
                    this.taken = None;
                    this.error = None;
                    this.offer_csv = false;
                    cx.notify();
                }
            }),
        )
    }
}

impl Render for ExportDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy;
        let this = cx.weak_entity();
        let dialog = ui::dialog(&self.focus, "Export").on_dismiss(move |_, cx| {
            if !busy {
                let _ = this.update(cx, |_, cx| cx.emit(Closed));
            }
        });
        let cancel = ui::button("cancel", "Cancel")
            .disabled(busy)
            .on_click(cx.listener(|_, _, _, cx| cx.emit(Closed)));
        let dialog = match &self.saved {
            Some(path) => {
                let dialog = dialog.child(ui::text(format!("Saved as {}.", path.display())));
                let dialog = match self.kind {
                    ExportKind::Csv => dialog.child(warning(
                        "Delete it as soon as you're done. It holds your passwords in plain text.",
                    )),
                    ExportKind::Voult => {
                        dialog.child(muted("Your recovery file opens it. Keep the two apart."))
                    }
                };
                dialog.action(
                    ui::button("done", "Done")
                        .primary()
                        .focus(&self.first)
                        .on_click(cx.listener(|_, _, _, cx| cx.emit(Closed))),
                )
            }
            None if self.taken.is_some() => {
                let path = self.taken.clone().unwrap_or_default();
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                dialog
                    .child(warning(format!(
                        "A file named {} is already there. Replace it?",
                        ui::short_name(&name)
                    )))
                    .action(cancel)
                    .action(
                        ui::button("another", "Choose another…")
                            .focus(&self.first)
                            .on_click(cx.listener(|this, _, window, cx| this.export(window, cx))),
                    )
                    .action(
                        ui::button("replace-file", "Replace")
                            .danger()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.write(path.clone(), true, window, cx)
                            })),
                    )
            }
            None => dialog
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(self.kind_choice(ExportKind::Voult, "Encrypted file", cx))
                        .child(self.kind_choice(ExportKind::Csv, "CSV, not encrypted", cx)),
                )
                .child(match self.kind {
                    ExportKind::Voult => muted(
                        "A backup only your recovery file can open. Import brings it into \
                             this vault or a new one.",
                    )
                    .into_any_element(),
                    ExportKind::Csv => warning(
                        "A CSV file holds every password in plain text. Anyone who gets it can \
                         read them all, and spreadsheet programs may run cells that start \
                         with = + - @. Sign-in methods such as \"Continue with Google\" are left \
                         out.",
                    )
                    .into_any_element(),
                })
                .child(self.password.clone())
                .action(cancel)
                .action(
                    ui::button("export", if busy { "Exporting…" } else { "Export…" })
                        .primary()
                        .disabled(self.password.read(cx).is_empty())
                        .busy(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.export(window, cx))),
                ),
        };
        dialog
            .children(self.error.clone().map(ui::error_line))
            .when(self.offer_csv, |d| {
                d.child(
                    actions().child(ui::button("csv-instead", "Export CSV instead").on_click(
                        cx.listener(|this, _, window, cx| {
                            this.kind = ExportKind::Csv;
                            this.error = None;
                            this.offer_csv = false;
                            // The button goes with its own press.
                            this.password.focus_handle(cx).focus(window, cx);
                            cx.notify();
                        }),
                    )),
                )
            })
    }
}
