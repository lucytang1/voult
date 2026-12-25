//! Signing in to Drive or Dropbox: the browser does it, and the daemon says how
//! far it is (`SyncStatus::signing_in`).

use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use voult_proto::Text;
use voult_proto::app::{Provider, Reply, Request, SigningIn, SyncState};

use super::common::{actions, muted, provider_name};
use crate::daemon;
use crate::ui;

pub struct MailboxConnect {
    /// The one asked for here, until it is connected or given up.
    provider: Option<Provider>,
    /// The page to sign in on, once the daemon gave it.
    url: Option<String>,
    /// `ConnectMailbox` is on its way: the status does not show it yet.
    asking: bool,
    /// The field for the code Dropbox shows, made when it is first needed.
    code: Option<(Entity<InputState>, Subscription)>,
    /// The first button of whatever is shown, so that the keyboard stays here
    /// when the one it was on is replaced.
    first: FocusHandle,
    error: Option<SharedString>,
    /// Answers to a cancelled or repeated sign-in are ignored.
    attempt: u64,
    _sub: Subscription,
}

pub struct Connected(pub Provider);

impl EventEmitter<Connected> for MailboxConnect {}

/// Signed in to the wrong account while there is no vault yet: without this the
/// first run offers only that account until the daemon restarts.
pub fn another_account() -> ui::Button {
    ui::button("another-account", "Use another account")
        .link()
        .on_click(|_, _, cx| {
            let reply = daemon::request(cx, Request::DisconnectMailbox);
            cx.spawn(async move |cx| {
                let _ = reply.await;
                cx.update(|cx| daemon::session(cx).update(cx, |s, cx| s.refresh(cx)));
            })
            .detach();
        })
}

fn signing_in(cx: &App) -> Option<SigningIn> {
    let session = daemon::session(cx);
    let status = session.read(cx).status.as_ref();
    status.and_then(|s| s.sync.signing_in)
}

impl MailboxConnect {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let sub = cx.observe(&session, |this, _, cx| this.check(cx));
        Self {
            provider: None,
            url: None,
            asking: false,
            code: None,
            first: cx.focus_handle(),
            error: None,
            attempt: 0,
            _sub: sub,
        }
    }

    /// A sign-in is under way, or failed and waits for an answer.
    pub fn waiting(&self, cx: &App) -> bool {
        self.asking || signing_in(cx).is_some()
    }

    fn check(&mut self, cx: &mut Context<Self>) {
        cx.notify();
        // Only after the daemon has answered: until then the status may still
        // show the account as it was before.
        let (Some(provider), false) = (self.provider, self.asking) else {
            return;
        };
        let session = daemon::session(cx);
        let connected = session.read(cx).status.as_ref().is_some_and(|s| {
            s.sync.signing_in.is_none()
                && s.sync.mailbox == Some(provider)
                && s.sync.state != SyncState::SignInNeeded
        });
        if connected {
            self.forget();
            cx.emit(Connected(provider));
        }
    }

    fn forget(&mut self) {
        self.provider = None;
        self.url = None;
        self.code = None;
        self.asking = false;
        self.error = None;
        self.attempt += 1;
    }

    pub fn connect(&mut self, provider: Provider, window: &mut Window, cx: &mut Context<Self>) {
        self.first.focus(window, cx);
        self.forget();
        self.provider = Some(provider);
        self.asking = true;
        let attempt = self.attempt;
        let reply = daemon::request(cx, Request::ConnectMailbox { provider });
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                if this.attempt != attempt {
                    return;
                }
                match reply {
                    Ok(Reply::OpenUrl(url)) => {
                        cx.open_url(&url);
                        this.url = Some(url);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        this.provider = None;
                        this.asking = false;
                        this.error = Some(e.message.into());
                        return cx.notify();
                    }
                }
                this.answered(attempt, cx);
            });
        })
        .detach();
        cx.notify();
    }

    /// Reads the status that came with the answer before trusting it.
    fn answered(&mut self, attempt: u64, cx: &mut Context<Self>) {
        let status = daemon::request(cx, Request::Status);
        cx.spawn(async move |this, cx| {
            let _ = status.await;
            let _ = this.update(cx, |this, cx| {
                if this.attempt == attempt {
                    this.asking = false;
                    daemon::session(cx).update(cx, |s, cx| s.refresh(cx));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.first.focus(window, cx);
        self.forget();
        let reply = daemon::request(cx, Request::CancelSignIn);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                if let Err(e) = reply {
                    this.error = Some(e.message.into());
                }
                daemon::session(cx).update(cx, |s, cx| s.refresh(cx));
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn send_code(&mut self, cx: &mut Context<Self>) {
        let Some((code, _)) = &self.code else {
            return;
        };
        let code = Text::new(code.read(cx).value().trim());
        if code.expose().is_empty() {
            return;
        }
        self.error = None;
        let reply = daemon::request(cx, Request::MailboxCode { code });
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(_) => daemon::session(cx).update(cx, |s, cx| s.refresh(cx)),
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn choices(&self, cx: &mut Context<Self>) -> Div {
        let choice = |id, label, provider, cx: &mut Context<Self>| {
            ui::button(id, label).on_click(
                cx.listener(move |this, _, window, cx| this.connect(provider, window, cx)),
            )
        };
        actions()
            .child(choice("drive", "Connect Google Drive", Provider::Drive, cx).focus(&self.first))
            .child(choice("dropbox", "Connect Dropbox", Provider::Dropbox, cx))
    }
}

impl Render for MailboxConnect {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let state = signing_in(cx);
        let column = div().flex().flex_col().gap_3();
        // The daemon does not say which one, if another view asked for it.
        let name = self.provider.map_or("your account", provider_name);
        let cancel = ui::button("stop", "Cancel")
            .on_click(cx.listener(|this, _, window, cx| this.cancel(window, cx)));
        let again = self.url.clone().map(|url| {
            ui::button("reopen", "Open the page again").on_click(move |_, _, cx| cx.open_url(&url))
        });
        let column = match state {
            None if !self.asking => column.child(self.choices(cx)),
            None | Some(SigningIn::Browser) => column
                .child(muted(format!(
                    "Sign in to {name} in your browser, then come back here."
                )))
                .child(actions().child(cancel.focus(&self.first)).children(again)),
            Some(SigningIn::Code) => {
                let code = self
                    .code
                    .get_or_insert_with(|| {
                        let code = ui::input_state(window, cx, "Code", "");
                        code.focus_handle(cx).focus(window, cx);
                        let enter = cx.subscribe(&code, |this: &mut Self, _, event, cx| {
                            if matches!(event, InputEvent::PressEnter { .. }) {
                                this.send_code(cx);
                            }
                        });
                        (code, enter)
                    })
                    .0
                    .clone();
                column
                    .child(muted(format!(
                        "Sign in to {name} in your browser and paste the code it shows."
                    )))
                    .child(ui::text_field("Code", &code))
                    .child(
                        actions().child(cancel).children(again).child(
                            ui::button("send-code", "Continue")
                                .on_click(cx.listener(|this, _, _, cx| this.send_code(cx))),
                        ),
                    )
            }
            Some(SigningIn::Failed) => {
                // The code field goes, and may have had the keyboard.
                if self.code.take().is_some() {
                    self.first.focus(window, cx);
                }
                let provider = self.provider;
                column
                    .child(ui::error_line(format!(
                        "Signing in to {name} did not work. Check your connection and try again."
                    )))
                    .child(match provider {
                        Some(provider) => actions().child(cancel).child(
                            ui::button("retry", "Try again")
                                .focus(&self.first)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.connect(provider, window, cx)
                                })),
                        ),
                        None => self.choices(cx).child(cancel),
                    })
            }
        };
        column.children(self.error.clone().map(ui::error_line))
    }
}
