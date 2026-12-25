//! First run: create, join or restore.
//!
//! Shown by the main window while there is no vault, below its title bar. It
//! stays after the vault appears as long as `wants_to_stay` is true (the
//! optional last step).

mod join;
mod restore;
mod steps;

use std::path::PathBuf;

use gpui::*;
use gpui_component::input::InputState;
use gpui_component::scroll::ScrollableElement as _;
use logger::Metadata;
use voult_proto::Bytes;
use voult_proto::app::{Reply, Request, VaultState};

use self::join::JoinView;
use self::restore::RestoreView;
use crate::settings::common::{PairEvent, PasswordPair, muted, provider_name};
use crate::settings::files::{just_asked, save_recovery};
use crate::settings::mailbox::{Connected, MailboxConnect};
use crate::theme;
use crate::ui::{self, keys::Back};
use crate::{LOG, daemon};

/// Leaves a view of one of the other two ways in.
pub struct Cancelled;

enum Page {
    Welcome,
    /// Step 1.
    Name,
    /// Step 2: nothing is on disk until Continue.
    Save {
        file: Bytes,
        name: String,
        saved: Option<PathBuf>,
    },
    /// Step 3, with the vault open.
    Done,
    Join(Entity<JoinView>),
    Restore(Entity<RestoreView>),
}

pub struct Setup {
    page: Page,
    vault_name: Entity<InputState>,
    device_name: Entity<InputState>,
    password: Entity<PasswordPair>,
    mailbox: Entity<MailboxConnect>,
    /// Set from the moment the vault is committed until the user moves on.
    stay: bool,
    busy: bool,
    /// Waiting for the file chooser; replaced or dropped, its answer is moot.
    chooser: Option<Task<()>>,
    error: Option<SharedString>,
    first: FocusHandle,
    subs: Vec<Subscription>,
}

/// This computer's name, as a starting point.
fn host_name() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    match name.trim() {
        "" => "My computer".into(),
        name => name.into(),
    }
}

/// The centred column every first-run page sits in.
pub(crate) fn page(title: &'static str, step: Option<u8>) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .max_w(px(400.))
        .gap_3()
        .children(step.map(|n| {
            muted(format!("Step {n} of 3"))
                .text_center()
                .text_size(theme::SMALL)
        }))
        .child(
            ui::text(title)
                .text_center()
                .text_size(theme::TITLE)
                .font_weight(FontWeight::SEMIBOLD),
        )
}

/// Centres a page and scrolls it if the window is too low.
pub(crate) fn centred(id: &'static str, content: impl IntoElement) -> impl IntoElement {
    div().size_full().child(
        div()
            .id(id)
            .size_full()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .min_h_full()
                    .p_6()
                    .child(content),
            )
            .overflow_y_scrollbar(),
    )
}

impl Setup {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let vault_name = ui::input_state(window, cx, "Vault name", "Personal");
        let device_name = ui::input_state(window, cx, "Computer name", &host_name());
        let password =
            cx.new(|cx| PasswordPair::new("Master password", "Repeat password", window, cx));
        let mailbox = cx.new(MailboxConnect::new);
        let subs = vec![
            cx.subscribe_in(
                &password,
                window,
                |this, _, event, window, cx| match event {
                    PairEvent::Changed => {
                        this.error = None;
                        cx.notify();
                    }
                    PairEvent::Submit => this.prepare(window, cx),
                },
            ),
            cx.subscribe(&mailbox, |_, _, connected: &Connected, cx| {
                let name = provider_name(connected.0);
                ui::toast(cx, format!("Connected to {name}."));
            }),
            cx.observe(&mailbox, |_, _, cx| cx.notify()),
        ];
        let first = cx.focus_handle();
        first.focus(window, cx);
        let mut this = Self {
            page: Page::Welcome,
            vault_name,
            device_name,
            password,
            mailbox,
            stay: false,
            busy: false,
            chooser: None,
            error: None,
            first,
            subs,
        };
        // A join started before this window was opened is still going.
        let session = daemon::session(cx);
        if session
            .read(cx)
            .status
            .as_ref()
            .is_some_and(|s| s.joining.is_some())
        {
            this.join(window, cx);
        }
        this
    }

    pub fn wants_to_stay(&self) -> bool {
        self.stay
    }

    fn welcome(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.page = Page::Welcome;
        self.error = None;
        self.subs.truncate(3);
        self.first.focus(window, cx);
        cx.notify();
    }

    fn name_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.page = Page::Name;
        self.error = None;
        self.password.focus_handle(cx).focus(window, cx);
        cx.notify();
    }

    fn join(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let device = host_name();
        let view = cx.new(|cx| JoinView::new(device, window, cx));
        self.subs.truncate(3);
        self.subs.push(
            cx.subscribe_in(&view, window, |this, _, _: &Cancelled, window, cx| {
                this.welcome(window, cx)
            }),
        );
        self.page = Page::Join(view);
        cx.notify();
    }

    fn restore(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let device = host_name();
        let view = cx.new(|cx| RestoreView::new(device, window, cx));
        self.subs.truncate(3);
        self.subs.push(
            cx.subscribe_in(&view, window, |this, _, _: &Cancelled, window, cx| {
                this.welcome(window, cx)
            }),
        );
        self.page = Page::Restore(view);
        cx.notify();
    }

    fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        self.password.update(cx, |p, cx| p.set_read_only(busy, cx));
        cx.notify();
    }

    fn prepare(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.password.read(cx).is_empty(cx) {
            return;
        }
        let password = match self.password.read(cx).password(cx) {
            Ok(password) => password,
            Err(why) => {
                self.error = Some(why.into());
                return cx.notify();
            }
        };
        let name = self.vault_name.read(cx).value().trim().to_string();
        let device_name = self.device_name.read(cx).value().trim().to_string();
        if name.is_empty() || device_name.is_empty() {
            self.error = Some("Give the vault and this computer a name.".into());
            return cx.notify();
        }
        self.error = None;
        self.set_busy(true, cx);
        let reply = daemon::request(
            cx,
            Request::PrepareVault {
                name,
                device_name,
                password,
            },
        );
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.set_busy(false, cx);
                match reply {
                    Ok(Reply::RecoveryFile { file, name }) => {
                        this.page = Page::Save {
                            file,
                            name,
                            saved: None,
                        };
                        this.first.focus(window, cx);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        this.error = Some(e.message.into());
                        this.password.focus_handle(cx).focus(window, cx);
                    }
                }
            });
        })
        .detach();
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let Page::Save { file, name, .. } = &self.page else {
            return;
        };
        if self.busy || just_asked() {
            return;
        }
        let writing = |this: &mut Self, cx: &mut Context<Self>| {
            this.busy = true;
            cx.notify();
        };
        let saving = save_recovery(file.clone(), name.clone(), writing, cx);
        self.error = None;
        self.chooser = Some(cx.spawn(async move |this, cx| {
            let result = saving.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match (result, &mut this.page) {
                    (Ok(Some(path)), Page::Save { saved, .. }) => *saved = Some(path),
                    (Err(e), _) => this.error = Some(e),
                    _ => {}
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.chooser = None;
        match self.page {
            Page::Name => {
                self.password.update(cx, |p, cx| p.clear(cx));
                self.welcome(window, cx);
            }
            Page::Save { .. } => {
                daemon::request(cx, Request::CancelSetup).detach();
                self.name_page(window, cx);
            }
            _ => {}
        }
    }

    fn commit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !matches!(self.page, Page::Save { saved: Some(_), .. }) {
            return;
        }
        self.error = None;
        self.busy = true;
        // Before the request: the daemon reports the vault open before it
        // answers, and the window must not move on without step 3.
        self.stay = true;
        let reply = daemon::request(cx, Request::CommitSetup);
        cx.spawn_in(window, async move |this, cx| {
            let reply = reply.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match reply {
                    Ok(_) => {
                        LOG.log("vault created", Metadata::new());
                        this.password.update(cx, |p, cx| p.clear(cx));
                        this.page = Page::Done;
                        this.first.focus(window, cx);
                    }
                    Err(e) => {
                        this.stay = false;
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

    fn finish(&mut self, cx: &mut Context<Self>) {
        self.stay = false;
        cx.notify();
    }

    fn welcome_view(&self, cx: &mut Context<Self>) -> Div {
        page("Welcome to Voult", None)
            .child(muted("Your passwords, on your own computers. No account needed.").text_center())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .pt_2()
                    .child(
                        ui::button("create", "Create a new vault")
                            .primary()
                            .full()
                            .focus(&self.first)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.name_page(window, cx)),
                            ),
                    )
                    .child(
                        ui::button("join", "I already have Voult on another computer")
                            .full()
                            .on_click(cx.listener(|this, _, window, cx| this.join(window, cx))),
                    )
                    .child(
                        ui::button("restore", "Restore from a recovery file")
                            .full()
                            .on_click(cx.listener(|this, _, window, cx| this.restore(window, cx))),
                    ),
            )
    }

    fn name_view(&self, cx: &mut Context<Self>) -> Div {
        let busy = self.busy;
        page("Choose a master password", Some(1))
            .child(
                muted("It is the one password you have to remember. Voult cannot look it up.")
                    .text_center(),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(
                        ui::text_field("Vault name", &self.vault_name)
                            .flex_1()
                            .min_w_0(),
                    )
                    .child(
                        ui::text_field("This computer", &self.device_name)
                            .flex_1()
                            .min_w_0(),
                    ),
            )
            .child(self.password.clone())
            .children(self.error.clone().map(ui::error_line))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .pt_2()
                    .child(
                        ui::button("back", "Back")
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| this.back(window, cx))),
                    )
                    .child(
                        ui::button("continue", if busy { "Preparing…" } else { "Continue" })
                            .primary()
                            .disabled(self.password.read(cx).is_empty(cx))
                            .busy(busy)
                            .on_click(cx.listener(|this, _, window, cx| this.prepare(window, cx))),
                    ),
            )
    }
}

impl Render for Setup {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Locked during step 3: the window shows the unlock form instead.
        let session = daemon::session(cx);
        if session.read(cx).state() == Some(VaultState::Locked) {
            return div().size_full().into_any_element();
        }
        let content = match &self.page {
            Page::Welcome => centred("welcome", self.welcome_view(cx)).into_any_element(),
            Page::Name => centred("name", self.name_view(cx)).into_any_element(),
            Page::Save { saved, .. } => {
                let saved = saved.clone();
                centred("save", self.save_view(saved.as_ref(), cx)).into_any_element()
            }
            Page::Done => centred("done", self.done_view(cx)).into_any_element(),
            Page::Join(view) => view.clone().into_any_element(),
            Page::Restore(view) => view.clone().into_any_element(),
        };
        div()
            .id("setup")
            .key_context("Dialog")
            .on_action(cx.listener(|this, _: &Back, window, cx| this.back(window, cx)))
            .size_full()
            .child(content)
            .into_any_element()
    }
}
