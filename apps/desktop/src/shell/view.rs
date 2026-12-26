//! The unlocked window: title bar with search, sync line and Lock, the sidebar
//! and the screen it points at.

use std::time::Duration;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use logger::Metadata;
use voult_proto::app::{Notice, Provider, SyncState, SyncStatus};

use super::{Nav, Place, unsaved};
use crate::LOG;
use crate::daemon;
use crate::items::{ItemsScreen, Sidebar};
use crate::settings::common::Opened;
use crate::settings::export::ExportDialog;
use crate::settings::{DevicesEvent, DevicesScreen, SettingsScreen};
use crate::theme::{self, color};
use crate::ui::{self, keys};

pub(super) struct Shell {
    nav: Entity<Nav>,
    sidebar: Entity<Sidebar>,
    items: Entity<ItemsScreen>,
    devices: Entity<DevicesScreen>,
    settings: Entity<SettingsScreen>,
    search: Entity<InputState>,
    focus: FocusHandle,
    /// The export offered by a notice.
    export: Option<Opened>,
    /// The "recovery file replaced" notice the computers were last shown for.
    replaced: Option<Notice>,
    _subs: Vec<Subscription>,
    /// Keeps "Synced 2 min ago" true.
    _tick: Task<()>,
}

impl Shell {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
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
            cx.observe(&session, |this, _, cx| {
                this.show_replaced(cx);
                cx.notify();
            }),
            cx.subscribe_in(&search, window, |this, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.focus_results(window, cx),
                InputEvent::Change => this.show_items(cx),
                _ => {}
            }),
            cx.subscribe_in(&devices, window, |this, _, event, window, cx| {
                let DevicesEvent::Show(item) = *event;
                this.nav.update(cx, |nav, cx| nav.go(Place::All, cx));
                this.search
                    .update(cx, |search, cx| search.set_value("", window, cx));
                this.items
                    .update(cx, |items, cx| items.show(item, window, cx));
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
        let mut this = Self {
            nav,
            sidebar,
            items,
            devices,
            settings,
            search,
            focus,
            export: None,
            replaced: None,
            _subs: subs,
            _tick: tick,
        };
        this.show_replaced(cx);
        this
    }

    /// Somebody else replaced the recovery file: the computers are shown, once,
    /// unless that would take the user away from something half done.
    fn show_replaced(&mut self, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let replaced = |n: &Notice| matches!(n, Notice::RecoveryFileReplaced { .. });
        let notice = session.read(cx).notices().into_iter().rfind(replaced);
        if notice.is_some() && notice != self.replaced && !unsaved(cx) && !ui::dialog_open() {
            self.replaced = notice;
            self.go(Place::Devices, cx);
        }
    }

    fn go(&mut self, place: Place, cx: &mut Context<Self>) {
        self.nav.update(cx, |nav, cx| nav.go(place, cx));
    }

    /// What a warning about the vault leads to.
    fn warning_buttons(&self, bar: Div, id: usize, cx: &mut Context<Self>) -> Div {
        bar.child(
            ui::button(("devices", id), "Show devices")
                .on_click(cx.listener(|this, _, _, cx| this.go(Place::Devices, cx))),
        )
        .child(ui::button(("export", id), "Export…").on_click(cx.listener(
            |this, _, window, cx| {
                this.export = Some(Opened::open(
                    |this: &mut Self| &mut this.export,
                    window,
                    cx,
                    ExportDialog::new,
                ));
                cx.notify();
            },
        )))
    }

    /// Kept until dismissed, also over a restart.
    fn take_back_undone(&self, cx: &mut Context<Self>) -> Option<Div> {
        let session = daemon::session(cx);
        let undone = session.read(cx).status.as_ref()?.take_back_undone;
        undone.then(|| {
            let bar = self.warning_buttons(ui::notice(ui::TAKE_BACK_UNDONE), usize::MAX, cx);
            bar.child(
                ui::button("dismiss-undone", "Dismiss")
                    .ghost()
                    .on_click(move |_, _, cx| {
                        session.update(cx, |s, cx| s.dismiss_take_back_undone(cx))
                    }),
            )
        })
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

    /// Narrow windows have room for its icon and a few words of it at most.
    fn sync_line(&self, sync: &SyncStatus, narrow: bool) -> impl IntoElement + use<> {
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
            .when(narrow, |d| d.max_w(theme::at(120.)))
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
            .child(div().min_w_0().truncate().child(text))
    }

    fn title_bar(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let narrow = theme::narrow(window);
        let session = daemon::session(cx);
        let sync = session.read(cx).status.as_ref().map(|s| s.sync.clone());
        let search = div()
            .when(narrow, |d| d.flex_1().min_w_0())
            .when(!narrow, |d| d.w(theme::at(304.)).flex_none())
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            // Down moves into the results.
            .capture_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                if event.keystroke.key == "down" {
                    cx.stop_propagation();
                    this.focus_results(window, cx);
                }
            }))
            .child(
                ui::input(&self.search)
                    .aria_label("Search")
                    .prefix(ui::icon("search", color(theme::MUTED)))
                    .cleanable(true)
                    .h(theme::CONTROL),
            );
        // Everything here but the window's own buttons; a dialog covers it.
        let bar = div()
            .relative()
            .flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .items_center()
            .gap_3()
            .when(!narrow, |bar| {
                bar.child(
                    div()
                        .w(theme::at(184.))
                        .flex_none()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Voult"),
                )
            })
            .child(search)
            .when(!narrow, |bar| bar.child(div().flex_1()))
            .children(sync.map(|sync| self.sync_line(&sync, narrow)))
            .child(
                match narrow {
                    true => ui::icon_button("lock", "lock", "Lock"),
                    false => ui::button("lock", "Lock").icon("lock").ghost(),
                }
                .on_click(|_, _, cx| daemon::lock(cx)),
            )
            .when(ui::dialog_open(), |bar| {
                // Over the title bar's own padding too, which is 1 rem.
                bar.child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .right_0()
                        .left(rems(-1.))
                        .occlude()
                        .bg(rgba(ui::SCRIM)),
                )
            });
        ui::title_bar().child(bar)
    }

    /// Stays until a new file is made: without one, a forgotten password
    /// cannot be recovered from.
    fn recovery_lost(&self, cx: &mut Context<Self>) -> Option<Div> {
        let session = daemon::session(cx);
        let status = session.read(cx).status.as_ref()?;
        status.recovery_file_lost.then(|| {
            ui::notice(ui::RECOVERY_LOST).child(
                ui::button("new-recovery", "Make a new one").on_click(cx.listener(
                    |this, _, window, cx| {
                        this.nav.update(cx, |nav, cx| nav.go(Place::Settings, cx));
                        this.settings
                            .update(cx, |settings, cx| settings.replace_recovery(window, cx));
                    },
                )),
            )
        })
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
                    Notice::RecoveryFileReplaced { device_name, at_ms } => {
                        let name = ui::short_name(device_name);
                        format!(
                            "The recovery file was replaced on {name} ({}). If this was not \
                             you, start a new vault from an export.",
                            ui::ago(*at_ms)
                        )
                    }
                    Notice::DeviceAdded { device_name } => {
                        format!("{} was added to your vault.", ui::short_name(device_name))
                    }
                    Notice::RemovedHere => "This computer was removed from your vault.".into(),
                };
                let session = session.clone();
                let mut bar = ui::notice(text);
                if matches!(n, Notice::RecoveryFileReplaced { .. }) {
                    bar = self.warning_buttons(bar, i, cx);
                }
                bar.child(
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
            .on_action(
                cx.listener(|this, _: &keys::ShowDevices, _, cx| this.go(Place::Devices, cx)),
            )
            .flex()
            .flex_col()
            .size_full()
            .child(self.title_bar(window, cx))
            .children(self.recovery_lost(cx))
            .children(self.take_back_undone(cx))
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
            .children(self.sidebar.update(cx, |sidebar, cx| sidebar.dialog(cx)))
            .children(self.items.update(cx, |items, cx| items.dialog(cx)))
            .children(self.export.as_ref().map(Opened::view))
    }
}
