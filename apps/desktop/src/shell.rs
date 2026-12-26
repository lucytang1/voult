//! The main window: which view fills it for the vault's state, and the unlocked
//! shell (title bar with search, sync line and Lock; sidebar; screen).
//!
//! Locking replaces the shell, which drops every view that held vault content.

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::WindowExt as _;
use voult_core::FolderId;
use voult_proto::app::{Request, VaultState};

use crate::daemon::{self, Link};
use crate::prompts::{Prompt, PromptView};
use crate::removed::RemovedView;
use crate::setup::Setup;
use crate::ui::{self, DialogFocus};
use crate::unlock::UnlockForm;

mod view;

use self::view::Shell;

/// Where the user is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    All,
    Folder(FolderId),
    Unfiled,
    Trash,
    Devices,
    Settings,
}

/// Shared by the sidebar and the screens; observe it, change it with `go`.
pub struct Nav {
    pub place: Place,
}

impl Nav {
    pub fn go(&mut self, place: Place, cx: &mut Context<Self>) {
        self.place = place;
        cx.notify();
    }
}

#[derive(Default)]
struct Unsaved {
    typed: bool,
    /// The user tried to close the window over it.
    close_asked: bool,
}
impl Global for Unsaved {}

/// Set by an editor while it holds typed text that closing would lose.
pub fn set_unsaved(cx: &mut App, unsaved: bool) {
    let state = cx.default_global::<Unsaved>();
    state.typed = unsaved;
    state.close_asked &= unsaved;
}

pub fn unsaved(cx: &App) -> bool {
    cx.try_global::<Unsaved>().is_some_and(|u| u.typed)
}

/// Whether the window may close now. If not, the main window asks first.
pub fn may_close(cx: &mut App) -> bool {
    let typed = unsaved(cx);
    if typed {
        cx.global_mut::<Unsaved>().close_asked = true;
    }
    !typed
}

enum Content {
    Waiting,
    Setup(Entity<Setup>),
    Unlock(Entity<UnlockForm>),
    Shell(Entity<Shell>),
    Removed(Entity<RemovedView>),
}

pub struct MainWindow {
    content: Content,
    prompt: Option<Entity<PromptView>>,
    /// "Discard your changes?"
    closing: Option<DialogFocus>,
    _subs: [Subscription; 3],
    /// Watches the setup steps while they are the content.
    _setup: Option<Subscription>,
}

impl MainWindow {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let sub = cx.observe_in(&session, window, |this, _, window, cx| {
            this.sync(window, cx)
        });
        window.on_window_should_close(cx, |_, cx| may_close(cx));
        cx.default_global::<Unsaved>();
        let asked = cx.observe_global_in::<Unsaved>(window, |this, window, cx| {
            let asked = cx.global::<Unsaved>().close_asked;
            if asked && this.closing.is_none() {
                this.closing = Some(DialogFocus::open(window, cx));
                cx.notify();
            }
        });
        let front = cx.observe_window_activation(window, |this, window, cx| {
            if window.is_window_active() {
                daemon::focused(cx);
                this.seen(window, cx);
            }
        });
        let mut this = Self {
            content: Content::Waiting,
            prompt: None,
            closing: None,
            _subs: [sub, asked, front],
            _setup: None,
        };
        this.sync(window, cx);
        this
    }

    /// Makes the content match the daemon's state.
    fn sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let state = daemon::session(cx).read(cx).state();
        let keep = match (&self.content, state) {
            (Content::Waiting, None)
            | (Content::Setup(_), Some(VaultState::None))
            | (Content::Unlock(_), Some(VaultState::Locked))
            | (Content::Shell(_), Some(VaultState::Unlocked))
            | (Content::Removed(_), Some(VaultState::Removed)) => true,
            // Setup stays for its last step after the vault exists.
            (Content::Setup(setup), Some(VaultState::Unlocked)) => setup.read(cx).wants_to_stay(),
            _ => false,
        };
        if !keep {
            // Dialogs go first: closing one moves focus back into the content
            // that is being replaced.
            self.close_prompt(window, cx);
            self.keep_editing(window, cx);
            set_unsaved(cx, false);
            if matches!(self.content, Content::Shell(_)) {
                // gpui-component holds on to the focused input, with its text
                // and undo history, until asked while it is not focused.
                window.blur(cx);
                let _ = window.focused_input(cx);
            }
            self.content = match state {
                None => Content::Waiting,
                Some(VaultState::None) => {
                    let setup = cx.new(|cx| Setup::new(window, cx));
                    self._setup =
                        Some(cx.observe_in(&setup, window, |this, _, window, cx| {
                            this.sync(window, cx)
                        }));
                    Content::Setup(setup)
                }
                Some(VaultState::Locked) => {
                    Content::Unlock(cx.new(|cx| UnlockForm::new(window, cx)))
                }
                Some(VaultState::Unlocked) => Content::Shell(cx.new(|cx| Shell::new(window, cx))),
                Some(VaultState::Removed) => {
                    Content::Removed(cx.new(|cx| RemovedView::new(window, cx)))
                }
            };
            cx.notify();
        }
        self.sync_prompt(window, cx);
    }

    /// Join and browser prompts appear over the unlocked window.
    fn sync_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let session = session.read(cx);
        let prompt = session
            .status
            .as_ref()
            .filter(|_| session.unlocked())
            .and_then(Prompt::from_status);
        let shown = self.prompt.as_ref().map(|p| p.read(cx).prompt().clone());
        if shown != prompt {
            self.close_prompt(window, cx);
            self.prompt = prompt.map(|p| cx.new(|cx| PromptView::in_dialog(p, window, cx)));
            cx.notify();
        }
        // Every time: the daemon starts waiting anew when a question is raised.
        self.seen(window, cx);
    }

    /// Tells the daemon that the question is in front of the user. Silence makes
    /// it raise a notification.
    fn seen(&self, window: &Window, cx: &mut Context<Self>) {
        if self.prompt.is_some() && window.is_window_active() {
            daemon::request(cx, Request::PromptSeen).detach();
        }
    }

    fn close_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(old) = self.prompt.take() {
            old.update(cx, |old, cx| old.close_dialog(window, cx));
        }
    }

    fn keep_editing(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(dialog) = self.closing.take() {
            cx.default_global::<Unsaved>().close_asked = false;
            dialog.close(window, cx);
            cx.notify();
        }
    }

    fn discard_dialog(&self, cx: &mut Context<Self>) -> Option<ui::Dialog> {
        let focus = self.closing.as_ref()?;
        let this = cx.weak_entity();
        let keep = move |window: &mut Window, cx: &mut App| {
            let _ = this.update(cx, |this, cx| this.keep_editing(window, cx));
        };
        let dismiss = keep.clone();
        Some(
            ui::dialog(focus, "Discard your changes?")
                .child(ui::text("What you typed has not been saved."))
                .action(
                    ui::button("keep", "Keep editing")
                        .on_click(move |_, window, cx| keep(window, cx)),
                )
                .action(
                    ui::button("discard", "Discard and close")
                        .danger()
                        .on_click(|_, window, cx| {
                            set_unsaved(cx, false);
                            window.defer(cx, |window, _| window.remove_window());
                        }),
                )
                .on_dismiss(dismiss)
                .priority(2),
        )
    }

    fn standalone(&self, cx: &mut Context<Self>) -> AnyElement {
        match &self.content {
            Content::Setup(setup) => setup.clone().into_any_element(),
            Content::Unlock(form) => form.clone().into_any_element(),
            Content::Removed(view) => view.clone().into_any_element(),
            Content::Waiting => {
                let session = daemon::session(cx);
                match session.read(cx).link {
                    Link::Down(why) => ui::empty("Voult is not running", why)
                        .child(ui::button("start", "Start Voult").primary().on_click(
                            move |_, _, cx| session.update(cx, |s, cx| s.start_daemon(cx)),
                        ))
                        .into_any_element(),
                    _ => ui::empty("Starting Voult…", "").into_any_element(),
                }
            }
            Content::Shell(shell) => shell.clone().into_any_element(),
        }
    }
}

impl Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // The frame first: it starts the count of this frame's static texts.
        let frame = ui::frame(window, cx);
        let body = self.standalone(cx);
        frame
            // The shell has its own title bar.
            .when(!matches!(self.content, Content::Shell(_)), |d| {
                d.child(
                    ui::title_bar().child(
                        div()
                            .flex_1()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Voult"),
                    ),
                )
            })
            .child(div().flex().flex_col().flex_1().min_h_0().child(body))
            // Above the dialogs of the screens, which are deferred too.
            .children(self.prompt.clone())
            .children(self.discard_dialog(cx))
    }
}
