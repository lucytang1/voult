//! "Change master password".

use gpui::*;
use voult_proto::Code;
use voult_proto::app::Request;

use super::common::{Closed, PairEvent, PasswordPair};
use crate::daemon;
use crate::ui::{self, DialogFocus, SecretEvent, SecretField};

pub struct ChangePassword {
    focus: DialogFocus,
    current: Entity<SecretField>,
    new: Entity<PasswordPair>,
    busy: bool,
    error: Option<SharedString>,
    _subs: [Subscription; 2],
}

impl EventEmitter<Closed> for ChangePassword {}

impl ChangePassword {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = DialogFocus::open(window, cx);
        let current = cx.new(|cx| SecretField::new("Current master password", cx));
        let new = cx
            .new(|cx| PasswordPair::new("New master password", "Repeat new password", window, cx));
        let subs = [
            cx.subscribe_in(&current, window, |this, _, event, window, cx| match event {
                SecretEvent::Changed => this.edited(cx),
                // Retyped after a wrong one: the new ones are already there.
                SecretEvent::Submit if !this.new.read(cx).is_empty(cx) => this.submit(window, cx),
                SecretEvent::Submit => this.new.focus_handle(cx).focus(window, cx),
            }),
            cx.subscribe_in(&new, window, |this, _, event, window, cx| match event {
                PairEvent::Changed => this.edited(cx),
                PairEvent::Submit => this.submit(window, cx),
            }),
        ];
        current.focus_handle(cx).focus(window, cx);
        Self {
            focus,
            current,
            new,
            busy: false,
            error: None,
            _subs: subs,
        }
    }

    fn edited(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        cx.notify();
    }

    fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        self.current.update(cx, |f, cx| f.set_read_only(busy, cx));
        self.new.update(cx, |p, cx| p.set_read_only(busy, cx));
        cx.notify();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.current.read(cx).is_empty() || self.new.read(cx).is_empty(cx) {
            return;
        }
        let new = match self.new.read(cx).password(cx) {
            Ok(new) => new,
            Err(why) => {
                self.error = Some(why.into());
                return cx.notify();
            }
        };
        let current = self.current.read(cx).text();
        self.set_busy(true, cx);
        let reply = daemon::request(cx, Request::ChangePassword { current, new });
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.set_busy(false, cx);
                match reply {
                    Ok(_) => {
                        ui::toast(cx, "Master password changed.");
                        cx.emit(Closed);
                    }
                    Err(e) if e.code == Code::WrongPassword => {
                        this.error = Some("That is not your current password.".into());
                        this.current.update(cx, |f, cx| f.select_all(cx));
                        this.current.focus_handle(cx).focus(window, cx);
                    }
                    Err(e) => {
                        this.error = Some(e.message.into());
                        this.current.focus_handle(cx).focus(window, cx);
                    }
                }
            });
        })
        .detach();
    }
}

impl Render for ChangePassword {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let empty = self.current.read(cx).is_empty() || self.new.read(cx).is_empty(cx);
        let this = cx.weak_entity();
        let busy = self.busy;
        ui::dialog(&self.focus, "Change master password")
            .on_dismiss(move |_, cx| {
                if !busy {
                    let _ = this.update(cx, |_, cx| cx.emit(Closed));
                }
            })
            .child(self.current.clone())
            .child(self.new.clone())
            .children(self.error.clone().map(ui::error_line))
            .action(
                ui::button("cancel", "Cancel")
                    .disabled(busy)
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(Closed))),
            )
            .action(
                ui::button(
                    "change",
                    if busy {
                        "Changing…"
                    } else {
                        "Change password"
                    },
                )
                .primary()
                .disabled(empty)
                .busy(busy)
                .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
            )
    }
}
