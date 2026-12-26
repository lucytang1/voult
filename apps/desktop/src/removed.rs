//! This computer was removed from the vault: what it still holds can be saved,
//! and it can start over.

use gpui::*;
use voult_proto::app::Request;

use crate::daemon;
use crate::settings::common::{Closed, Opened, actions, muted, warning};
use crate::settings::export::ExportDialog;
use crate::settings::recovery::RecoveryDialog;
use crate::setup::{centred, page};
use crate::ui::{self, DialogFocus};

pub struct RemovedView {
    /// The export, or "Take back control".
    dialog: Option<Opened>,
    /// "Start over?"
    confirm: Option<DialogFocus>,
    /// The safe choice, focused when the screen or the question opens.
    first: FocusHandle,
    cancel: FocusHandle,
    busy: bool,
    error: Option<SharedString>,
}

impl RemovedView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let first = cx.focus_handle();
        first.focus(window, cx);
        cx.observe(&daemon::session(cx), |_, _, cx| cx.notify())
            .detach();
        Self {
            dialog: None,
            confirm: None,
            first,
            cancel: cx.focus_handle(),
            busy: false,
            error: None,
        }
    }

    fn ask(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm = Some(DialogFocus::open(window, cx));
        self.cancel.focus(window, cx);
        self.error = None;
        cx.notify();
    }

    fn keep(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if let Some(dialog) = self.confirm.take() {
            dialog.close(window, cx);
            cx.notify();
        }
    }

    /// Deletes the copy here. The daemon then reports that there is no vault,
    /// which brings back the first screen.
    fn start_over(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.error = None;
        let reply = daemon::request(cx, Request::StartOver);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match reply {
                    Ok(_) => daemon::session(cx).update(cx, |s, cx| s.refresh(cx)),
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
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

    fn question(&self, cx: &mut Context<Self>) -> Option<ui::Dialog> {
        let focus = self.confirm.as_ref()?;
        let this = cx.weak_entity();
        Some(
            ui::dialog(focus, "Start over?")
                .child(ui::text(
                    "This deletes every login, note and folder still held on this computer, and \
                     its sign-in to Drive or Dropbox. Your other computers are not affected. \
                     Export first if you may need any of it.",
                ))
                .children(self.error.clone().map(ui::error_line))
                .action(
                    ui::button("cancel", "Cancel")
                        .focus(&self.cancel)
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.keep(window, cx))),
                )
                .action(
                    ui::button("start-over-confirm", "Delete and start over")
                        .danger()
                        .busy(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| this.start_over(cx))),
                )
                .on_dismiss(move |window, cx| {
                    let _ = this.update(cx, |this, cx| this.keep(window, cx));
                }),
        )
    }
}

impl Render for RemovedView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let buttons = actions()
            .justify_center()
            .child(
                ui::button("start-over", "Start over…")
                    .danger()
                    .on_click(cx.listener(|this, _, window, cx| this.ask(window, cx))),
            )
            .child(ui::button("take-back", "Take back control…").on_click(
                cx.listener(|this, _, window, cx| this.open(window, cx, RecoveryDialog::take_back)),
            ))
            .child(
                ui::button("export-held", "Export what it holds…")
                    .primary()
                    .focus(&self.first)
                    .on_click(
                        cx.listener(|this, _, window, cx| this.open(window, cx, ExportDialog::new)),
                    ),
            );
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref();
        let undone =
            status.is_some_and(|s| s.take_back_undone).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .child(warning(
                        "\u{201c}Take back control\u{201d} was undone. Export a copy.",
                    ))
                    .child(ui::button("dismiss-undone", "Dismiss").ghost().on_click(
                        move |_, _, cx| session.update(cx, |s, cx| s.dismiss_take_back_undone(cx)),
                    ))
            });
        let content = page("This computer was removed from your vault", None)
            .children(undone)
            .child(
                muted(
                    "Voult here can no longer open or sync it. It still holds a copy of what \
                     it had. If you did not remove it, take back control with your recovery \
                     file.",
                )
                .text_center(),
            )
            .child(buttons);
        div()
            .size_full()
            .child(centred("removed", content))
            .children(self.dialog.as_ref().map(Opened::view))
            .children(self.question(cx))
    }
}
