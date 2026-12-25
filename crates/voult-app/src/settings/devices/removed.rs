//! What is left to do once a computer has been removed (plan 7.4).

use std::sync::Arc;

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_proto::app::{ItemRow, Provider};

use super::super::common::{Opened, actions, muted, warning};
use super::super::recovery::RecoveryDialog;
use super::{DevicesEvent, DevicesScreen};
use crate::daemon;
use crate::theme::{self, color};
use crate::ui;
use crate::ui::keys::{Open, SelectFirst, SelectLast, SelectNext, SelectPrevious};

/// Where the password can be changed: only web addresses are opened.
fn address(row: &ItemRow) -> Option<String> {
    let url = row.urls.first();
    url.filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .cloned()
}

impl DevicesScreen {
    /// Moves the keyboard's row among `count` of them.
    fn move_to(&mut self, ix: usize, count: usize, cx: &mut Context<Self>) {
        self.selected = ix.min(count.saturating_sub(1));
        self.readable_scroll
            .scroll_to_item(self.selected, ScrollStrategy::Nearest);
        cx.notify();
    }

    /// Plan 7.4: what the removed computer could read, and what to do about it.
    pub(super) fn after_removal(
        &mut self,
        name: &str,
        added_ms: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        if std::mem::take(&mut self.grab) {
            self.readable.focus(window, cx);
        }
        let session = daemon::session(cx);
        let session = session.read(cx);
        let status = session.status.as_ref();
        let mailbox = status.and_then(|s| s.sync.mailbox);
        // Lost, the banner above says so. Else a file made while the computer
        // was a member is one it may have seen.
        let lost = status.is_some_and(|s| s.recovery_file_lost);
        let made_then = status
            .and_then(|s| s.recovery_made_ms)
            .is_some_and(|made| made >= added_ms);
        let list = session.list.clone();
        // What is in the trash was readable too.
        let logins: Arc<[ItemRow]> = list
            .items
            .iter()
            .chain(&list.trash)
            .filter(|row| row.has_password)
            .cloned()
            .collect();
        let count = logins.len();
        let change = match count {
            0 => "It had no passwords to read.".into(),
            1 => "Change this password.".into(),
            n => format!("Change these {n} passwords."),
        };
        let selected = self.selected.min(count.saturating_sub(1));
        let marked = self.readable.is_focused(window) && window.last_input_was_keyboard();
        // Enter goes where the password is changed, else to the login here.
        let chosen = logins.get(selected).map(|row| (row.id, address(row)));
        let this = cx.weak_entity();
        let rows = uniform_list("readable", count, move |range, _, _| {
            range
                .map(|ix| {
                    let row = &logins[ix];
                    // Two logins may share a title or a username.
                    div()
                        .id(("readable-row", ix))
                        .flex()
                        .items_center()
                        .gap_3()
                        .w_full()
                        .h(theme::TALL_ROW)
                        .px_2()
                        .rounded(theme::RADIUS)
                        .when(marked && ix == selected, |d| d.bg(color(theme::ACCENT)))
                        .child(ui::letter_tile(&row.title))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w_0()
                                .child(ui::text(row.title.clone()).truncate())
                                .child(
                                    muted(row.username.clone())
                                        .text_size(theme::SMALL)
                                        .truncate(),
                                ),
                        )
                        .child({
                            let (this, id) = (this.clone(), row.id);
                            ui::button(("show", ix), "Open")
                                .name(format!("Open {}", row.title))
                                .ghost()
                                .on_click(move |_, _, cx| {
                                    let _ =
                                        this.update(cx, |_, cx| cx.emit(DevicesEvent::Show(id)));
                                })
                        })
                        .children(address(row).map(|url| {
                            ui::button(("open", ix), "Change password")
                                .name(format!("Change password for {}", row.title))
                                .link()
                                .icon("external-link")
                                .on_click(move |_, _, cx| cx.open_url(&url))
                        }))
                })
                .collect()
        })
        .track_scroll(&self.readable_scroll)
        .size_full();
        let rows = div()
            .id("readable-list")
            .role(Role::List)
            .aria_label("Passwords to change")
            .key_context("ItemList")
            .track_focus(&self.readable)
            .on_action(cx.listener(move |this, _: &SelectNext, _, cx| {
                this.move_to(this.selected + 1, count, cx)
            }))
            .on_action(cx.listener(move |this, _: &SelectPrevious, _, cx| {
                this.move_to(this.selected.saturating_sub(1), count, cx)
            }))
            .on_action(cx.listener(move |this, _: &SelectFirst, _, cx| this.move_to(0, count, cx)))
            .on_action(
                cx.listener(move |this, _: &SelectLast, _, cx| this.move_to(count, count, cx)),
            )
            .on_action(cx.listener(move |_, _: &Open, _, cx| match &chosen {
                Some((_, Some(url))) => cx.open_url(url),
                Some((id, None)) => cx.emit(DevicesEvent::Show(*id)),
                None => {}
            }))
            .flex_1()
            .min_h(theme::at(96.))
            .child(rows);
        let signed_in = mailbox.filter(|p| *p != Provider::Folder).map(|p| {
            let (name, account) = match p {
                Provider::Dropbox => ("Dropbox", "your Dropbox account"),
                _ => ("Google Drive", "your Google account"),
            };
            warning(format!(
                "It may still be signed in to {name}. To stop that, remove Voult's access in \
                 {account}. That signs out every computer, this one too, so connect each one \
                 again in Settings."
            ))
        });
        div()
            .flex()
            .flex_col()
            .size_full()
            .max_w(theme::at(640.))
            .gap_3()
            .p_6()
            .child(ui::heading(format!("{name} was removed")))
            .child(ui::text(format!(
                "It gets nothing new, but keeps what it had. {change}"
            )))
            .child(rows)
            .children(signed_in)
            .child(muted(
                "If it was unlocked, or someone knew your master password, change that as well.",
            ))
            .children((!lost).then(|| {
                match made_then {
                    true => warning(format!(
                        "Your recovery file was made while {name} was in your vault. If it could \
                     have seen the file, make a new one."
                    ))
                    .into_any_element(),
                    false => {
                        muted("If your recovery file was saved or opened on it, make a new one.")
                            .into_any_element()
                    }
                }
            }))
            .child(
                actions()
                    .justify_end()
                    .child(
                        ui::button("replace", "Replace recovery file…").on_click(cx.listener(
                            |this, _, window, cx| {
                                this.replace = Some(Opened::open(
                                    |this: &mut Self| &mut this.replace,
                                    window,
                                    cx,
                                    RecoveryDialog::replace,
                                ));
                                cx.notify();
                            },
                        )),
                    )
                    .child(ui::button("done", "Done").primary().on_click(cx.listener(
                        |this, _, _, cx| {
                            this.removed = None;
                            cx.notify();
                        },
                    ))),
            )
    }
}
