//! Creating a vault, steps 2 and 3: the recovery file, then what else to do.

use std::path::PathBuf;

use gpui::prelude::FluentBuilder as _;
use gpui::*;

use super::{Setup, Sheet, page};
use crate::daemon;
use crate::settings::common::{actions, muted, provider_name, warning};
use crate::theme::{self, color};
use crate::ui;

impl Setup {
    pub(super) fn save_view(&self, saved: Option<&PathBuf>, cx: &mut Context<Self>) -> Sheet {
        let busy = self.busy;
        let save = ui::button(
            "save",
            match saved {
                Some(_) => "Save another copy…",
                None => "Save recovery file…",
            },
        )
        .full()
        .busy(busy)
        .focus(&self.first)
        .on_click(cx.listener(|this, _, _, cx| this.save(cx)));
        page("Save your recovery file", Some(2))
            .child(ui::text(
                "It opens your vault if you forget your password. Keep it somewhere safe, or \
                 print it and keep the file too.",
            ))
            .child(warning(
                "Do not keep it in the Drive or Dropbox you sync with: together they open your \
                 vault.",
            ))
            .child(muted(
                "If you lose every computer and never connected Drive or Dropbox, your \
                 passwords cannot be brought back.",
            ))
            .child(if saved.is_some() {
                save
            } else {
                save.primary()
            })
            .children(saved.map(|path| {
                div()
                    .flex()
                    .gap_2()
                    .child(
                        div()
                            .pt_0p5()
                            .child(ui::icon("check", color(theme::ACCENT_TEXT))),
                    )
                    .child(
                        ui::text(format!("Saved and checked: {}", path.display()))
                            .flex_1()
                            .min_w_0(),
                    )
            }))
            .children(self.error.clone().map(ui::error_line))
            .child(
                muted("Nothing is saved on this computer until you press Continue.")
                    .text_size(theme::SMALL),
            )
            .child(
                div()
                    .flex()
                    .justify_between()
                    .child(
                        ui::button("back", "Back")
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| this.back(window, cx))),
                    )
                    .child(
                        ui::button("continue", "Continue")
                            .when(saved.is_some(), |b| b.primary())
                            .disabled(saved.is_none())
                            .busy(busy)
                            .on_click(cx.listener(|this, _, window, cx| this.commit(window, cx))),
                    ),
            )
    }

    pub(super) fn done_view(&self, cx: &mut Context<Self>) -> Sheet {
        let session = daemon::session(cx);
        let mailbox = session
            .read(cx)
            .status
            .as_ref()
            .and_then(|s| s.sync.mailbox);
        let part = |title: &'static str| {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .py_3()
                .border_t_1()
                .border_color(color(theme::HAIRLINE))
                .child(ui::text(title).font_weight(FontWeight::SEMIBOLD))
        };
        let backup = part("Back up and sync");
        let backup = match mailbox {
            Some(provider) => {
                backup.child(muted(format!("Connected to {}.", provider_name(provider))))
            }
            None => backup
                .child(muted(
                    "Use your own Drive or Dropbox. It only gets encrypted data.",
                ))
                .child(self.mailbox.clone()),
        };
        page("Your vault is ready", Some(3))
            .child(muted("Two things you can do now, or later in Settings.").text_center())
            .child(backup)
            .child(
                part("Fill passwords in your browser")
                    .child(muted(
                        "Add the Voult extension to Chrome. It asks you here before it can see \
                         anything.",
                    ))
                    .children(crate::sandboxed::warning().map(warning)),
            )
            .child(
                actions().justify_center().child(
                    ui::button("open", "Open Voult")
                        .primary()
                        .focus(&self.first)
                        .on_click(cx.listener(|this, _, _, cx| this.finish(cx))),
                ),
            )
    }
}
