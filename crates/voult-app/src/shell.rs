//! The main window: which view fills it for the vault's state, and the unlocked
//! shell (title bar with search, sync line and Lock; sidebar; screen).
//!
//! Locking replaces the shell, which drops every view that held vault content.

use std::time::Duration;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::WindowExt as _;
use gpui_component::input::{Input, InputEvent, InputState};
use logger::Metadata;
use voult_core::FolderId;
use voult_proto::app::{Notice, Provider, SyncState, SyncStatus, VaultState};

use crate::LOG;
use crate::daemon::{self, Link};
use crate::items::{ItemsScreen, Sidebar};
use crate::prompts::{Prompt, PromptView};
use crate::settings::{DevicesScreen, SettingsScreen};
use crate::setup::Setup;
use crate::theme::{self, color};
use crate::ui::{self, DialogFocus, keys};
use crate::unlock::UnlockForm;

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
    Removed,
}

pub struct MainWindow {
    content: Content,
    prompt: Option<Entity<PromptView>>,
    /// "Discard your changes?"
    closing: Option<DialogFocus>,
    _subs: Vec<Subscription>,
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
        let mut this = Self {
            content: Content::Waiting,
            prompt: None,
            closing: None,
            _subs: vec![sub, asked],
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
            | (Content::Removed, Some(VaultState::Removed)) => true,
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
                    self._subs.truncate(2);
                    self._subs.push(
                        cx.observe_in(&setup, window, |this, _, window, cx| this.sync(window, cx)),
                    );
                    Content::Setup(setup)
                }
                Some(VaultState::Locked) => {
                    Content::Unlock(cx.new(|cx| UnlockForm::new(window, cx)))
                }
                Some(VaultState::Unlocked) => Content::Shell(cx.new(|cx| Shell::new(window, cx))),
                Some(VaultState::Removed) => Content::Removed,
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
        if shown == prompt {
            return;
        }
        self.close_prompt(window, cx);
        self.prompt = prompt.map(|p| cx.new(|cx| PromptView::in_dialog(p, window, cx)));
        cx.notify();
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
                .on_dismiss(dismiss),
        )
    }

    fn standalone(&self, cx: &mut Context<Self>) -> AnyElement {
        match &self.content {
            Content::Setup(setup) => setup.clone().into_any_element(),
            Content::Unlock(form) => form.clone().into_any_element(),
            Content::Removed => ui::empty(
                "This computer was removed",
                "Another computer removed it from your vault. Voult here can no longer open it.",
            )
            .into_any_element(),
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
        let body = self.standalone(cx);
        ui::frame(window, cx)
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
            .children(self.prompt.clone())
            .children(self.discard_dialog(cx))
    }
}

struct Shell {
    nav: Entity<Nav>,
    sidebar: Entity<Sidebar>,
    items: Entity<ItemsScreen>,
    devices: Entity<DevicesScreen>,
    settings: Entity<SettingsScreen>,
    search: Entity<InputState>,
    focus: FocusHandle,
    _subs: Vec<Subscription>,
    /// Keeps "Synced 2 min ago" true.
    _tick: Task<()>,
}

impl Shell {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let nav = cx.new(|_| Nav { place: Place::All });
        let search = ui::input_state(window, cx, "Search", "");
        // What was typed must not outlive a lock; the tests watch for this.
        search.update(cx, |_, cx| {
            cx.on_release(|_, _| LOG.debug("search field released", Metadata::new()))
                .detach();
        });
        let sidebar = cx.new(|cx| Sidebar::new(nav.clone(), window, cx));
        let items = cx.new(|cx| ItemsScreen::new(nav.clone(), search.clone(), window, cx));
        let devices = cx.new(|cx| DevicesScreen::new(window, cx));
        let settings = cx.new(|cx| SettingsScreen::new(window, cx));
        let focus = cx.focus_handle();
        let session = daemon::session(cx);
        let subs = vec![
            cx.observe(&nav, |_, _, cx| cx.notify()),
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.subscribe_in(&search, window, |this, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.focus_results(window, cx),
                InputEvent::Change => this.show_items(cx),
                _ => {}
            }),
            // Keys keep working when the focused element goes away.
            cx.on_focus_lost(window, |this, window, cx| this.focus.focus(window, cx)),
        ];
        search.update(cx, |search, cx| search.focus(window, cx));
        let tick = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(30))
                    .await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    return;
                }
            }
        });
        Self {
            nav,
            sidebar,
            items,
            devices,
            settings,
            search,
            focus,
            _subs: subs,
            _tick: tick,
        }
    }

    /// Searching from Devices or Settings goes back to the items.
    fn show_items(&mut self, cx: &mut Context<Self>) {
        self.nav.update(cx, |nav, cx| {
            if matches!(nav.place, Place::Devices | Place::Settings) {
                nav.go(Place::All, cx);
            }
        });
    }

    fn focus_results(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_items(cx);
        self.items
            .update(cx, |items, cx| items.focus_list(window, cx));
    }

    fn sync_line(&self, sync: &SyncStatus) -> impl IntoElement + use<> {
        let provider = match sync.mailbox {
            Some(Provider::Drive) => "Drive",
            Some(Provider::Dropbox) => "Dropbox",
            _ => "the backup folder",
        };
        let (text, warn): (String, bool) = match sync.state {
            SyncState::NotBackedUp => ("Not backed up".into(), false),
            SyncState::Synced => match sync.last_ms {
                Some(ms) => (format!("Synced {}", ui::ago(ms)), false),
                None => ("Synced".into(), false),
            },
            SyncState::Syncing => ("Syncing…".into(), false),
            SyncState::Waiting => (format!("Waiting for {provider}"), false),
            SyncState::SignInNeeded => (format!("Sign in to {provider} again"), true),
        };
        let nav = self.nav.clone();
        let tone = color(if warn { theme::WARN } else { theme::MUTED });
        div()
            .id("sync-line")
            .role(Role::Button)
            .aria_label(text.clone())
            .tab_index(0)
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .h(theme::CONTROL)
            .px_2()
            .rounded(theme::RADIUS)
            .text_size(theme::SMALL)
            .text_color(tone)
            .cursor_pointer()
            .hover(|s| s.bg(color(theme::HOVER)).text_color(color(theme::TEXT)))
            .focus_visible(ui::focus_ring)
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(move |_, _, cx| nav.update(cx, |nav, cx| nav.go(Place::Settings, cx)))
            .when(warn, |d| d.child(ui::icon("triangle-alert", tone)))
            .child(text)
    }

    fn title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let session = daemon::session(cx);
        let sync = session.read(cx).status.as_ref().map(|s| s.sync.clone());
        let search = div()
            .w(theme::LIST - px(16.))
            .flex_none()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            // Down moves into the results.
            .capture_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                if event.keystroke.key == "down" {
                    cx.stop_propagation();
                    this.focus_results(window, cx);
                }
            }))
            .child(
                Input::new(&self.search)
                    .aria_label("Search")
                    .prefix(ui::icon("search", color(theme::MUTED)))
                    .cleanable(true)
                    .h(theme::CONTROL),
            );
        ui::title_bar()
            .child(
                div()
                    .w(theme::SIDEBAR - px(16.))
                    .flex_none()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Voult"),
            )
            .child(search)
            .child(div().flex_1())
            .children(sync.map(|sync| self.sync_line(&sync)))
            .child(
                ui::button("lock", "Lock")
                    .icon("lock")
                    .ghost()
                    .on_click(|_, _, cx| daemon::lock(cx)),
            )
    }

    fn notices(&self, cx: &mut Context<Self>) -> Vec<Div> {
        let session = daemon::session(cx);
        let notices = session.read(cx).notices();
        notices
            .into_iter()
            .enumerate()
            .map(|(i, n)| {
                let text = match &n {
                    Notice::PasswordChangedElsewhere { device_name } => {
                        let name = ui::short_name(device_name);
                        format!("Your Voult password was changed on {name}.")
                    }
                    Notice::RecoveryFileReplaced { device_name } => {
                        let name = ui::short_name(device_name);
                        format!("The recovery file was replaced on {name}.")
                    }
                    Notice::DeviceAdded { device_name } => {
                        format!("{} was added to your vault.", ui::short_name(device_name))
                    }
                    Notice::RemovedHere => "This computer was removed from your vault.".into(),
                };
                let session = session.clone();
                ui::notice(text).child(
                    ui::button(("dismiss", i), "Dismiss")
                        .ghost()
                        .on_click(move |_, _, cx| {
                            session.update(cx, |s, cx| s.dismiss(n.clone(), cx))
                        }),
                )
            })
            .collect()
    }
}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let screen: AnyElement = match self.nav.read(cx).place {
            Place::Devices => self.devices.clone().into_any_element(),
            Place::Settings => self.settings.clone().into_any_element(),
            _ => self.items.clone().into_any_element(),
        };
        let radii = ui::corners(window, cx);
        div()
            .key_context("Shell")
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &keys::Search, window, cx| {
                this.show_items(cx);
                this.search
                    .update(cx, |search, cx| search.focus(window, cx));
            }))
            .on_action(cx.listener(|this, _: &keys::NewItem, window, cx| {
                this.show_items(cx);
                this.items
                    .update(cx, |items, cx| items.new_item(window, cx));
            }))
            // One step back: an unused Esc clears the search.
            .on_action(cx.listener(|this, _: &keys::Back, window, cx| {
                this.search.update(cx, |search, cx| {
                    search.set_value("", window, cx);
                    search.focus(window, cx);
                });
                cx.notify();
            }))
            .flex()
            .flex_col()
            .size_full()
            .child(self.title_bar(cx))
            .children(self.notices(cx))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .rounded_bl(radii.bottom_left)
                    .rounded_br(radii.bottom_right)
                    .child(self.sidebar.clone())
                    .child(div().flex().flex_1().min_w_0().h_full().child(screen)),
            )
    }
}
