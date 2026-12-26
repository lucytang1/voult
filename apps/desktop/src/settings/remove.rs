//! "Remove from this computer": deletes the vault here and nothing anywhere
//! else. Reached from Settings, and from "Forgot password?" on the unlock
//! window when there is no recovery file.

use gpui::*;
use voult_proto::app::{Request, SyncState, VaultState};

use super::common::{Closed, checkbox, muted, warning};
use crate::daemon;
use crate::ui::{self, DialogFocus};

pub struct RemoveHere {
    focus: DialogFocus,
    cancel: FocusHandle,
    /// The second, deliberate step.
    sure: bool,
    busy: bool,
    error: Option<SharedString>,
}

impl EventEmitter<Closed> for RemoveHere {}

impl RemoveHere {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = DialogFocus::open(window, cx);
        // Never the deleting button: Enter must be harmless.
        let cancel = cx.focus_handle();
        cancel.focus(window, cx);
        cx.observe(&daemon::session(cx), |_, _, cx| cx.notify())
            .detach();
        Self {
            focus,
            cancel,
            sure: false,
            busy: false,
            error: None,
        }
    }

    fn close(&mut self, cx: &mut Context<Self>) {
        if !self.busy {
            cx.emit(Closed);
        }
    }

    fn remove(&mut self, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref();
        let Some(vault) = status.and_then(|s| s.vault_id) else {
            return;
        };
        if self.busy || !self.sure {
            return;
        }
        (self.busy, self.error) = (true, None);
        let reply = daemon::request(cx, Request::RemoveVaultHere { vault });
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match reply {
                    // The daemon now has no vault, which brings the first screen.
                    Ok(_) => {
                        daemon::session(cx).update(cx, |s, cx| s.refresh(cx));
                        cx.emit(Closed);
                    }
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for RemoveHere {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = daemon::session(cx);
        let session = session.read(cx);
        let status = session.status.as_ref();
        // No mailbox and no other computer: this is the only copy.
        let only_copy = status.is_none_or(|s| s.sync.state == SyncState::NotBackedUp);
        let open = status.is_some_and(|s| s.state == VaultState::Unlocked);
        let this = cx.weak_entity();
        let lost = muted(
            "This deletes your passwords, notes and folders from this computer, and its sign-in \
             to Drive or Dropbox.",
        );
        let kept = match only_copy {
            true => warning(match open {
                true => {
                    "This vault is nowhere else: no other computer and no Drive or Dropbox. \
                     Everything in it will be lost. Export a copy first."
                }
                false => {
                    "This vault is nowhere else: no other computer and no Drive or Dropbox. \
                     Everything in it will be lost."
                }
            })
            .into_any_element(),
            false => ui::text(
                "Your other computers, and what is in Drive or Dropbox, stay as they are. To get \
                 the vault back here, add this computer again.",
            )
            .into_any_element(),
        };
        ui::dialog(&self.focus, "Remove Voult from this computer?")
            .on_dismiss(move |_, cx| {
                let _ = this.update(cx, |this, cx| this.close(cx));
            })
            .child(lost)
            .child(kept)
            .child(checkbox(
                "sure",
                "I understand this cannot be undone",
                self.sure,
                cx.listener(|this, _, _, cx| {
                    this.sure = !this.sure;
                    cx.notify();
                }),
            ))
            .children(self.error.clone().map(ui::error_line))
            .action(
                ui::button("cancel", "Cancel")
                    .focus(&self.cancel)
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, _, cx| this.close(cx))),
            )
            .action(
                ui::button("remove-here", "Remove from this computer")
                    .danger()
                    .disabled(!self.sure)
                    .busy(self.busy)
                    .on_click(cx.listener(|this, _, _, cx| this.remove(cx))),
            )
    }
}
