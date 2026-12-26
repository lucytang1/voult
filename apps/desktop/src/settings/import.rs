//! Import from another password manager or from a Voult export. The daemon
//! reads the file; the app only chooses it (and the recovery file that opens an
//! export).

use std::path::PathBuf;

use gpui::*;
use gpui_component::scroll::ScrollableElement as _;
use voult_core::import::{SkipReason, Source, Unsupported};
use voult_proto::Bytes;
use voult_proto::app::{ImportPreview, Reply, Request};

use super::common::{Closed, checkbox, muted, warning};
use super::files::{just_asked, pick_file, read_recovery};
use crate::daemon;
use crate::theme;
use crate::ui::keys::{SelectNext, SelectPrevious};
use crate::ui::{self, DialogFocus};

/// How many skipped rows are listed one by one.
const SKIPS_SHOWN: usize = 50;

fn source_name(source: Source) -> &'static str {
    match source {
        Source::ChromeCsv => "Chrome",
        Source::BitwardenJson => "Bitwarden",
        Source::OnePasswordCsv | Source::OnePasswordPux => "1Password",
        Source::VoultCsv | Source::Voult => "Voult",
    }
}

fn skip_reason(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Empty => "empty",
        SkipReason::Malformed => "not readable",
        SkipReason::UnsupportedType => "a kind of item Voult does not have",
        SkipReason::Deleted => "deleted or archived",
        SkipReason::TooLarge => "too long",
    }
}

fn unsupported(kind: Unsupported) -> &'static str {
    match kind {
        Unsupported::Totp => "One-time code secrets",
        Unsupported::Passkey => "Passkeys",
        Unsupported::Attachment => "Attachments",
        Unsupported::CustomField => "Custom fields",
        Unsupported::PasswordHistory => "Old passwords",
    }
}

fn count(n: u32, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

enum Step {
    Start,
    /// The file is an encrypted export: its recovery file is needed.
    Recovery,
    Preview(ImportPreview),
    Done(u32, Source),
}

pub struct ImportDialog {
    focus: DialogFocus,
    first: FocusHandle,
    step: Step,
    path: PathBuf,
    include_duplicates: bool,
    /// The preview's, to read it with the arrow keys.
    scroll: ScrollHandle,
    busy: bool,
    /// The open file chooser. It may never answer, so it does not make the
    /// dialog busy; choosing again drops it, and its late answer with it.
    chooser: Option<Task<()>>,
    error: Option<SharedString>,
}

impl EventEmitter<Closed> for ImportDialog {}

impl ImportDialog {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = DialogFocus::open(window, cx);
        let first = cx.focus_handle();
        first.focus(window, cx);
        Self {
            focus,
            first,
            step: Step::Start,
            path: PathBuf::new(),
            include_duplicates: false,
            scroll: ScrollHandle::new(),
            busy: false,
            chooser: None,
            error: None,
        }
    }

    fn choose(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || just_asked() {
            return;
        }
        self.error = None;
        let path = pick_file("Open the exported file", cx);
        self.chooser = Some(cx.spawn_in(window, async move |this, cx| {
            let chosen = path.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match chosen {
                    Ok(Some(path)) => {
                        this.path = path;
                        this.read(None, window, cx);
                    }
                    Ok(None) => {}
                    Err(e) => this.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn choose_recovery(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || just_asked() {
            return;
        }
        self.error = None;
        let path = pick_file("Open the recovery file", cx);
        self.chooser = Some(cx.spawn_in(window, async move |this, cx| {
            let file = match path.await {
                Ok(Some(path)) => match this.update(cx, |_, cx| read_recovery(path, cx)) {
                    Ok(read) => read.await.map(Some),
                    Err(_) => return,
                },
                Ok(None) => Ok(None),
                Err(e) => Err(e),
            };
            let _ = this.update_in(cx, |this, window, cx| {
                match file {
                    Ok(Some(file)) => this.read(Some(file), window, cx),
                    Ok(None) => {}
                    Err(e) => this.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Asks the daemon what is in the chosen file.
    fn read(&mut self, recovery: Option<Bytes>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = self.path.to_str().map(String::from) else {
            self.error = Some("Rename the file to plain letters and try again.".into());
            return;
        };
        self.busy = true;
        let request = daemon::request(cx, Request::PreviewImport { path, recovery });
        cx.spawn_in(window, async move |this, cx| {
            let reply = request.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match reply {
                    Ok(Reply::NeedsRecoveryFile) => {
                        this.step = Step::Recovery;
                        this.first.focus(window, cx);
                    }
                    Ok(Reply::ImportPreview(preview)) => {
                        this.step = Step::Preview(preview);
                        // A button with nothing to import cannot hold focus.
                        match &this.step {
                            Step::Preview(p) if this.total(p) == 0 => {
                                this.focus.handle.focus(window, cx)
                            }
                            _ => this.first.focus(window, cx),
                        }
                    }
                    Ok(_) => {}
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn total(&self, preview: &ImportPreview) -> u32 {
        let all = preview.logins + preview.notes;
        match self.include_duplicates {
            true => all,
            false => all.saturating_sub(preview.duplicates),
        }
    }

    fn commit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Step::Preview(preview) = &self.step else {
            return;
        };
        let (total, source) = (self.total(preview), preview.source);
        if std::mem::replace(&mut self.busy, true) {
            return;
        }
        self.error = None;
        let reply = daemon::request(
            cx,
            Request::CommitImport {
                include_duplicates: self.include_duplicates,
            },
        );
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match reply {
                    Ok(_) => {
                        this.step = Step::Done(total, source);
                        this.first.focus(window, cx);
                    }
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn close(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if matches!(self.step, Step::Preview(_)) {
            daemon::request(cx, Request::CancelImport).detach();
        }
        cx.emit(Closed);
    }

    fn scroll_by(&mut self, lines: f32, cx: &mut Context<Self>) {
        let mut offset = self.scroll.offset();
        offset.y = (offset.y - px(20. * lines)).clamp(-self.scroll.max_offset().y, px(0.));
        self.scroll.set_offset(offset);
        cx.notify();
    }

    fn preview(&self, preview: &ImportPreview, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let mut lines = vec![format!(
            "From {}: {} and {}.",
            source_name(preview.source),
            count(preview.logins, "login"),
            count(preview.notes, "note"),
        )];
        if preview.duplicates > 0 {
            lines.push(match preview.duplicates {
                1 => "1 of them is already in your vault.".into(),
                n => format!("{n} of them are already in your vault."),
            });
        }
        for (kind, n) in &preview.unsupported {
            lines.push(format!("{}: {n}, not imported.", unsupported(*kind)));
        }
        if !preview.skipped.is_empty() {
            let rows = count(preview.skipped.len() as u32, "row");
            lines.push(format!("{rows} skipped:"));
            for (row, reason) in preview.skipped.iter().take(SKIPS_SHOWN) {
                lines.push(format!("Row {row}: {}", skip_reason(*reason)));
            }
            if preview.skipped.len() > SKIPS_SHOWN {
                lines.push(format!("and {} more", preview.skipped.len() - SKIPS_SHOWN));
            }
        }
        let list = div()
            .id("preview")
            .key_context("ItemList")
            .on_action(cx.listener(|this, _: &SelectNext, _, cx| this.scroll_by(1., cx)))
            .on_action(cx.listener(|this, _: &SelectPrevious, _, cx| this.scroll_by(-1., cx)))
            .tab_index(0)
            .focus_visible(ui::focus_ring)
            .flex()
            .flex_col()
            .gap_1()
            .max_h(theme::at(220.))
            .overflow_y_scroll()
            .track_scroll(&self.scroll)
            .children(lines.into_iter().map(ui::text));
        div()
            .flex()
            .flex_col()
            .child(list)
            .vertical_scrollbar(&self.scroll)
    }
}

impl Render for ImportDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy;
        let this = cx.weak_entity();
        let cancel = ui::button("cancel", "Cancel")
            .disabled(busy)
            .on_click(cx.listener(|this, _, _, cx| this.close(cx)));
        let dialog = ui::dialog(&self.focus, "Import").on_dismiss(move |_, cx| {
            let _ = this.update(cx, |this, cx| this.close(cx));
        });
        let preview_list = match &self.step {
            Step::Preview(p) => Some(self.preview(p, cx)),
            _ => None,
        };
        let dialog = match &self.step {
            Step::Start => dialog
                .child(ui::text(
                    "Choose a file exported from Voult, Chrome (CSV), Bitwarden (JSON) or \
                     1Password (1PUX or CSV).",
                ))
                .child(muted("Nothing is added until you have seen what is in it."))
                .action(cancel)
                .action(
                    ui::button("choose", if busy { "Reading…" } else { "Choose file…" })
                        .primary()
                        .busy(busy)
                        .focus(&self.first)
                        .on_click(cx.listener(|this, _, window, cx| this.choose(window, cx))),
                ),
            Step::Recovery => dialog
                .child(ui::text(
                    "This is an encrypted Voult export. Choose the recovery file that was \
                     current when it was made.",
                ))
                .action(cancel)
                .action(
                    ui::button(
                        "recovery",
                        if busy {
                            "Reading…"
                        } else {
                            "Choose recovery file…"
                        },
                    )
                    .primary()
                    .busy(busy)
                    .focus(&self.first)
                    .on_click(cx.listener(|this, _, window, cx| this.choose_recovery(window, cx))),
                ),
            Step::Preview(preview) => {
                let total = self.total(preview);
                let mut dialog = dialog.children(preview_list);
                if preview.duplicates > 0 {
                    dialog = dialog.child(checkbox(
                        "duplicates",
                        "Import duplicates too",
                        self.include_duplicates,
                        cx.listener(|this, _, _, cx| {
                            this.include_duplicates = !this.include_duplicates;
                            cx.notify();
                        }),
                    ));
                }
                dialog.action(cancel).action(
                    ui::button("import", format!("Import {}", count(total, "item")))
                        .primary()
                        .focus(&self.first)
                        .disabled(total == 0)
                        .busy(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.commit(window, cx))),
                )
            }
            Step::Done(n, source) => {
                let dialog = dialog.child(ui::text(format!("Imported {}.", count(*n, "item"))));
                // An encrypted export is safe to keep.
                let dialog = match source {
                    Source::Voult => dialog,
                    _ => dialog.child(warning(format!(
                        "Now delete {}. It holds your passwords in plain text.",
                        self.path.display()
                    ))),
                };
                dialog.action(
                    ui::button("done", "Done")
                        .primary()
                        .focus(&self.first)
                        .on_click(cx.listener(|_, _, _, cx| cx.emit(Closed))),
                )
            }
        };
        dialog.children(self.error.clone().map(ui::error_line))
    }
}
