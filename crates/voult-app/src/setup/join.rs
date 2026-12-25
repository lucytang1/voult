//! "I already have Voult on another computer". What is shown follows the
//! daemon's `joining` progress.

use gpui::*;
use gpui_component::input::InputState;
use voult_proto::Code;
use voult_proto::app::{JoinFailure, Joining, Provider, Request};

use super::{Cancelled, Sheet, centred, page};
use crate::daemon;
use crate::settings::common::{actions, muted, provider_name};
use crate::settings::mailbox::{Connected, MailboxConnect, another_account};
use crate::theme::{self, color};
use crate::ui::{self, SecretEvent, SecretField, keys::Back};

pub struct JoinView {
    device_name: Entity<InputState>,
    mailbox: Entity<MailboxConnect>,
    password: Entity<SecretField>,
    /// The way the last attempt went, for "Try again".
    through: Option<Provider>,
    /// The step shown, to move focus when it changes.
    step: Option<Joining>,
    first: FocusHandle,
    busy: bool,
    /// The user saw another number: said why, until they move on.
    denied: bool,
    error: Option<SharedString>,
    _subs: Vec<Subscription>,
}

impl EventEmitter<Cancelled> for JoinView {}

fn failure(reason: JoinFailure, through: Option<Provider>) -> &'static str {
    match reason {
        JoinFailure::Refused => {
            "The other computer did not allow it. If that was a mistake, try again."
        }
        JoinFailure::Expired => {
            "The request ran out of time. Try again and choose Allow on the other computer \
             within 10 minutes."
        }
        JoinFailure::Mismatch => {
            "The two computers did not agree, so nothing was copied. Someone on the network \
             may be interfering. Try again on a network you trust."
        }
        JoinFailure::NoVaultFound if through.is_some() => {
            "No Voult vault was found in that account. Check that it is the one your other \
             computer uses."
        }
        JoinFailure::NoVaultFound => {
            "No computer was found. On the other one, open Voult, go to Devices, choose Add a \
             computer, and check both are on the same network."
        }
        JoinFailure::Offline => "Voult could not reach it. Check your connection and try again.",
    }
}

impl JoinView {
    pub fn new(device: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let device_name = ui::input_state(window, cx, "Computer name", &device);
        let mailbox = cx.new(MailboxConnect::new);
        let password = cx.new(|cx| SecretField::new("Master password", cx));
        let session = daemon::session(cx);
        let subs = vec![
            cx.observe_in(&session, window, |this, _, window, cx| {
                this.sync(window, cx)
            }),
            cx.subscribe(&mailbox, |this, _, connected: &Connected, cx| {
                this.start(Some(connected.0), cx)
            }),
            cx.observe(&mailbox, |_, _, cx| cx.notify()),
            cx.subscribe_in(
                &password,
                window,
                |this, _, event, window, cx| match event {
                    SecretEvent::Changed => {
                        this.error = None;
                        cx.notify();
                    }
                    SecretEvent::Submit => this.finish(window, cx),
                },
            ),
        ];
        let first = cx.focus_handle();
        first.focus(window, cx);
        let mut this = Self {
            device_name,
            mailbox,
            password,
            through: None,
            step: None,
            first,
            busy: false,
            denied: false,
            error: None,
            _subs: subs,
        };
        this.sync(window, cx);
        this
    }

    fn sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref();
        let step = status.and_then(|s| s.joining.clone());
        if step == self.step {
            return;
        }
        match step {
            Some(Joining::Password) => self.password.focus_handle(cx).focus(window, cx),
            _ => self.first.focus(window, cx),
        }
        // What was typed must not wait around for another attempt.
        if step != Some(Joining::Password) {
            self.password.update(cx, |f, cx| f.clear(cx));
        }
        self.step = step;
        self.error = None;
        cx.notify();
    }

    fn start(&mut self, through: Option<Provider>, cx: &mut Context<Self>) {
        let device_name = self.device_name.read(cx).value().trim().to_string();
        if device_name.is_empty() {
            self.error = Some("Give this computer a name.".into());
            return cx.notify();
        }
        self.through = through;
        self.denied = false;
        self.error = None;
        let request = Request::StartJoin {
            device_name,
            mailbox: through.is_some(),
        };
        let reply = daemon::request(cx, request);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| match reply {
                Ok(_) => daemon::session(cx).update(cx, |s, cx| s.refresh(cx)),
                Err(e) => {
                    this.error = Some(e.message.into());
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn finish(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.password.read(cx).is_empty() {
            return;
        }
        let password = self.password.read(cx).text();
        self.busy = true;
        self.error = None;
        self.password.update(cx, |f, cx| f.set_read_only(true, cx));
        let reply = daemon::request(cx, Request::FinishJoin { password });
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                this.password.update(cx, |f, cx| f.set_read_only(false, cx));
                match reply {
                    Ok(_) => this.password.update(cx, |f, cx| f.clear(cx)),
                    Err(e) => {
                        this.error = Some(match e.code {
                            Code::WrongPassword => {
                                "Wrong password. Use the master password of your other computer."
                                    .into()
                            }
                            _ => e.message.into(),
                        });
                        this.password.update(cx, |f, cx| f.select_all(cx));
                        this.password.focus_handle(cx).focus(window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Both sides confirm: without this, whoever answered first on the network
    /// could lead this computer into a vault of their own.
    fn confirm(&mut self, cx: &mut Context<Self>) {
        let reply = daemon::request(cx, Request::ConfirmJoin);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| match reply {
                Ok(_) => daemon::session(cx).update(cx, |s, cx| s.refresh(cx)),
                Err(e) => {
                    this.error = Some(e.message.into());
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Stops looking and goes back one page.
    fn cancel(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if std::mem::take(&mut self.denied) {
            return cx.notify();
        }
        if self.step.is_none() {
            return cx.emit(Cancelled);
        }
        self.stop(cx);
    }

    fn stop(&mut self, cx: &mut Context<Self>) {
        let reply = daemon::request(cx, Request::CancelJoin);
        cx.spawn(async move |_, cx| {
            let _ = reply.await;
            cx.update(|cx| daemon::session(cx).update(cx, |s, cx| s.refresh(cx)));
        })
        .detach();
    }

    fn choose_way(&self, cx: &mut Context<Self>) -> Sheet {
        let session = daemon::session(cx);
        // Already signed in, for example after a first try.
        let connected = session
            .read(cx)
            .status
            .as_ref()
            .and_then(|s| s.sync.mailbox);
        let column = page("Add this computer", None)
            .child(muted("Your other computer has to say yes.").text_center())
            .child(ui::text_field("This computer's name", &self.device_name))
            .child(ui::text(
                "Over your network: on the other computer, open Voult, go to Devices and choose \
                 Add a computer. Then:",
            ))
            .child(
                ui::button("network", "Connect over this network")
                    .primary()
                    .full()
                    .focus(&self.first)
                    .on_click(cx.listener(|this, _, _, cx| this.start(None, cx))),
            )
            .child(ui::text(
                "Or through the Drive or Dropbox your other computer syncs with:",
            ));
        match connected {
            Some(provider) => column
                .child(
                    ui::button(
                        "mailbox",
                        format!("Connect through {}", provider_name(provider)),
                    )
                    .full()
                    .on_click(cx.listener(move |this, _, _, cx| this.start(Some(provider), cx))),
                )
                .child(actions().justify_center().child(another_account())),
            None => column.child(self.mailbox.clone()),
        }
    }

    /// The user said the numbers differ.
    fn denied_view(&self, cx: &mut Context<Self>) -> Sheet {
        let through = self.through;
        let who = match through {
            Some(_) => "Somebody else may have answered",
            None => "Somebody else on the network may have answered",
        };
        page("This computer was not added", None)
            .child(
                ui::text(format!(
                    "{who} instead of your computer. Nothing was copied. Try again, and \
                     check that both show the same number."
                ))
                .text_center(),
            )
            .child(
                actions()
                    .justify_center()
                    .child(
                        ui::button("cancel", "Back")
                            .focus(&self.first)
                            .on_click(cx.listener(|this, _, _, cx| this.cancel(cx))),
                    )
                    .child(
                        ui::button("retry", "Try again")
                            .primary()
                            .on_click(cx.listener(move |this, _, _, cx| this.start(through, cx))),
                    ),
            )
    }

    fn progress(&self, step: &Joining, cx: &mut Context<Self>) -> Sheet {
        let cancel = |label: &'static str, cx: &mut Context<Self>| {
            ui::button("cancel", label)
                .focus(&self.first)
                .disabled(self.busy)
                .on_click(cx.listener(|this, _, _, cx| this.cancel(cx)))
        };
        match step {
            Joining::Searching => page("Looking for your other computer…", None)
                .child(
                    muted(match self.through {
                        Some(_) => "Open Voult on your other computer and unlock it.",
                        None => {
                            "On the other computer, open Voult, go to Devices and choose Add a \
                             computer."
                        }
                    })
                    .text_center(),
                )
                .child(actions().justify_center().child(cancel("Cancel", cx))),
            Joining::Compare {
                number,
                confirmed: false,
            } => page("Compare the number", None)
                .child(
                    ui::text(
                        "Does your other computer show this number, and did you press Allow \
                         there?",
                    )
                    .text_center()
                    .track_focus(&self.first),
                )
                .child(ui::number(number))
                .children(self.error.clone().map(ui::error_line))
                .child(
                    actions()
                        .justify_center()
                        .child(
                            ui::button("deny", "No").on_click(cx.listener(|this, _, _, cx| {
                                this.denied = true;
                                this.stop(cx);
                            })),
                        )
                        .child(
                            ui::button("matches", "Yes, it matches")
                                .primary()
                                .on_click(cx.listener(|this, _, _, cx| this.confirm(cx))),
                        ),
                ),
            Joining::Compare { number, .. } => page("Waiting for the other computer…", None)
                .child(muted("It is sending your vault.").text_center())
                .child(ui::number(number))
                .child(actions().justify_center().child(cancel("Cancel", cx))),
            Joining::Password => page("Enter your master password", None)
                .child(muted("The same one you use on your other computer.").text_center())
                .child(self.password.clone())
                .children(self.error.clone().map(ui::error_line))
                .child(
                    ui::button("finish", if self.busy { "Unlocking…" } else { "Finish" })
                        .primary()
                        .full()
                        .disabled(self.password.read(cx).is_empty())
                        .busy(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.finish(window, cx))),
                )
                .child(actions().justify_center().child(cancel("Cancel", cx))),
            Joining::Failed { reason } => {
                let through = self.through;
                page("This computer was not added", None)
                    .child(
                        ui::text(failure(*reason, through))
                            .text_center()
                            .text_color(color(theme::TEXT)),
                    )
                    .children(self.error.clone().map(ui::error_line))
                    .child(
                        actions().justify_center().child(cancel("Back", cx)).child(
                            ui::button("retry", "Try again").primary().on_click(
                                cx.listener(move |this, _, _, cx| this.start(through, cx)),
                            ),
                        ),
                    )
            }
        }
    }
}

impl Render for JoinView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match self.step.clone() {
            _ if self.denied => self.denied_view(cx),
            None => self
                .choose_way(cx)
                .children(self.error.clone().map(ui::error_line))
                .child(
                    actions().justify_center().child(
                        ui::button("back", "Back")
                            .link()
                            .on_click(cx.listener(|this, _, _, cx| this.cancel(cx))),
                    ),
                ),
            Some(step) => self.progress(&step, cx),
        };
        div()
            .id("join")
            .key_context("Dialog")
            .on_action(cx.listener(|this, _: &Back, _, cx| this.cancel(cx)))
            .size_full()
            .child(centred("join-page", content))
    }
}
