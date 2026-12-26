//! The longer parts of the Settings screen.

use gpui::*;
use voult_proto::app::{Request, Settings, SyncState, SyncStatus};

use super::SettingsScreen;
use super::common::{actions, checkbox, choice, muted, provider_name, section, warning};
use crate::theme;
use crate::ui;

/// Idle lock in minutes and what to call it.
const IDLE: [(Option<u32>, &str); 7] = [
    (Some(1), "1 min"),
    (Some(5), "5 min"),
    (Some(15), "15 min"),
    (Some(30), "30 min"),
    (Some(60), "1 hour"),
    (Some(240), "4 hours"),
    (None, "Never"),
];
const CLIPBOARD: [u32; 4] = [10, 30, 60, 120];

impl SettingsScreen {
    pub(super) fn locking(&self, settings: Settings, cx: &mut Context<Self>) -> [Div; 2] {
        let mut idle: Vec<(Option<u32>, String)> =
            IDLE.iter().map(|(v, l)| (*v, l.to_string())).collect();
        if !idle.iter().any(|(v, _)| *v == settings.idle_minutes) {
            let minutes = settings.idle_minutes.unwrap_or_default();
            idle.insert(0, (settings.idle_minutes, format!("{minutes} min")));
        }
        let idle = actions().children(idle.into_iter().enumerate().map(|(i, (value, label))| {
            choice(
                ("idle", i),
                label.clone(),
                format!("Lock after {label}"),
                settings.idle_minutes == value,
                cx.listener(move |this, _, _, cx| this.change(|s| s.idle_minutes = value, cx)),
            )
        }));
        let mut seconds = CLIPBOARD.to_vec();
        if !seconds.contains(&settings.clear_clipboard_seconds) {
            seconds.insert(0, settings.clear_clipboard_seconds);
        }
        let seconds = actions().children(seconds.into_iter().map(|value| {
            choice(
                ("clear", value as usize),
                format!("{value} s"),
                format!("Clear the clipboard after {value} seconds"),
                settings.clear_clipboard_seconds == value,
                cx.listener(move |this, _, _, cx| {
                    this.change(|s| s.clear_clipboard_seconds = value, cx)
                }),
            )
        }));
        [
            section("Locking")
                .child(muted(
                    "Lock when you have been away this long. Voult also locks with the screen \
                     and before sleep.",
                ))
                .child(idle),
            section("Clipboard")
                .child(muted("Clear a copied password after"))
                .child(seconds)
                .child(muted(
                    "Clipboard history tools may keep their own copy of what you copy.",
                )),
        ]
    }

    pub(super) fn syncing(&self, sync: &SyncStatus, cx: &mut Context<Self>) -> Div {
        let part = section("Sync");
        let part = match self.settings {
            Some(settings) => part.child(checkbox(
                "nearby",
                "Sync with my computers on the same network",
                settings.sync_nearby,
                cx.listener(|this, _, _, cx| this.change(|s| s.sync_nearby = !s.sync_nearby, cx)),
            )),
            None => part,
        };
        let Some(provider) = sync.mailbox else {
            return part
                .child(muted(
                    "Connect your own Drive or Dropbox to back up your vault and sync \
                     computers that are not on together. It only ever holds encrypted data.",
                ))
                .child(self.mailbox.clone());
        };
        let name = provider_name(provider);
        let state = match sync.state {
            SyncState::Syncing => "Syncing…".into(),
            SyncState::Waiting => "Trying again by itself.".into(),
            SyncState::SignInNeeded => "The sign-in has expired.".into(),
            _ => match sync.last_ms {
                Some(ms) => format!("Synced {}", ui::ago(ms)),
                None => "Synced".into(),
            },
        };
        let expired = sync.state == SyncState::SignInNeeded;
        let part = part
            .child(ui::text(format!("Connected to {name}")))
            .child(match expired {
                true => warning(state).into_any_element(),
                false => muted(state).into_any_element(),
            });
        if self.mailbox.read(cx).waiting(cx) {
            return part.child(self.mailbox.clone());
        }
        let mailbox = self.mailbox.clone();
        part.child(
            actions()
                .child(match expired {
                    true => ui::button("again", "Sign in again").primary().on_click(
                        move |_, window, cx| {
                            mailbox.update(cx, |m, cx| m.connect(provider, window, cx))
                        },
                    ),
                    false => ui::button("sync", "Sync now").on_click(
                        cx.listener(|this, _, _, cx| this.send(Request::SyncNow, cx, |_, _| {})),
                    ),
                })
                .child(ui::button("disconnect", "Disconnect").on_click(cx.listener(
                    move |this, _, window, cx| {
                        this.ask(
                            format!("Disconnect {name}?"),
                            "This computer stops syncing through it, and changes made here \
                                 are no longer backed up.",
                            "Disconnect",
                            Request::DisconnectMailbox,
                            window,
                            cx,
                        )
                    },
                ))),
        )
    }

    /// Only once there is one: the browser's "Never for this site" makes them.
    pub(super) fn never_list(&self, cx: &mut Context<Self>) -> Option<Div> {
        if self.never.is_empty() {
            return None;
        }
        let part = section("Never for this site")
            .child(muted("Voult does not offer to save logins on these sites."));
        Some(
            part.children(self.never.iter().enumerate().map(|(i, origin)| {
                let shown = ui::shown(origin.clone());
                let origin = origin.clone();
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap_3()
                    .min_h(theme::CONTROL)
                    .child(ui::text(shown.clone()).flex_1().min_w_0().truncate())
                    .child(
                        ui::button(("forget-never", i), "Remove")
                            .name(format!("Remove {shown}"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let origin = origin.clone();
                                this.send(Request::ForgetNeverSite { origin }, cx, |this, cx| {
                                    this.load_never(cx)
                                });
                            })),
                    )
            })),
        )
    }

    pub(super) fn browser_list(&self, cx: &mut Context<Self>) -> Div {
        let part = section("Browsers").children(crate::sandboxed::warning().map(warning));
        let Some(browsers) = &self.browsers else {
            return part.child(muted("Loading…"));
        };
        if browsers.is_empty() {
            return part.child(muted(
                "No browser can use Voult yet. Add the Voult extension; it asks here the \
                 first time.",
            ));
        }
        part.children(browsers.iter().enumerate().map(|(i, b)| {
            let name = ui::short_name(&b.name);
            let (id, title) = (b.id.clone(), format!("Remove {name}?"));
            // An id of its own: two browsers may read the same.
            div()
                .id(("browser", i))
                .flex()
                .items_center()
                .gap_3()
                .h(theme::TALL_ROW)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .child(ui::text(name.clone()).truncate())
                        .child(
                            muted(format!("Allowed {}", ui::date(b.approved_ms)))
                                .text_size(theme::SMALL),
                        ),
                )
                .child(
                    ui::button(("remove-browser", i), "Remove")
                        .name(format!("Remove {name}"))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.ask(
                                title.clone(),
                                "It can no longer fill or save logins. It has to ask again.",
                                "Remove",
                                Request::RemoveBrowser {
                                    browser: id.clone(),
                                },
                                window,
                                cx,
                            )
                        })),
                )
        }))
    }
}
