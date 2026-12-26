//! "Two versions" and the history of each field.

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use voult_core::items;
use voult_proto::app::{ItemView, Version};

use super::{Detail, single, warning};
use crate::items::common::{caption, when};
use crate::theme::{self, color};
use crate::ui;

/// Fields with a history worth showing, and whether their old values can be read.
const HISTORY: [(&str, &str, bool); 7] = [
    (items::PASSWORD, "Password", true),
    (items::USERNAME, "Username", true),
    (items::TITLE, "Name", true),
    (items::NOTES, "Notes", true),
    (items::URLS, "Websites", false),
    (items::SSO, "Sign-ins", false),
    (items::FOLDER, "Folder", false),
];

impl Detail {
    pub(super) fn two_versions(&self, view: &ItemView, cx: &mut Context<Self>) -> AnyElement {
        let versions = view.history.get(items::PASSWORD);
        let mut block = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(warning("Two versions of this password".into()));
        for version in std::iter::once(0).chain(view.password_rivals.iter().copied()) {
            let Some(saved) = versions.and_then(|v| v.get(version as usize)) else {
                continue;
            };
            let device = ui::short_name(&saved.device_name);
            let of = format!("version from {device}");
            let [reveal, copy] = self.secret_buttons(items::PASSWORD, version, &of, true, cx);
            let shown = self.revealed.contains_key(&(items::PASSWORD, version));
            let choose = ui::button(("use", version as usize), "Use this one")
                .name(format!("Use this one, {of}"))
                .on_click(cx.listener(move |this, event, window, cx| {
                    if single(event) {
                        this.use_version(items::PASSWORD, version, window, cx)
                    }
                }));
            block = block.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .pl_3()
                    .border_l_2()
                    .border_color(color(theme::HAIRLINE))
                    .child(ui::text(saved_line(saved)))
                    .when(shown, |d| d.child(self.value(items::PASSWORD, version)))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(choose)
                            .children(reveal)
                            .children(copy),
                    ),
            );
        }
        block.into_any_element()
    }

    pub(super) fn history_parts(&self, view: &ItemView, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let back = ui::button("history-back", "Back")
            .ghost()
            .icon("arrow-left")
            .focus(&self.first)
            .on_click(cx.listener(|this, _, window, cx| this.close_history(window, cx)));
        let mut parts = vec![
            div()
                .flex()
                .flex_col()
                .items_start()
                .gap_2()
                .child(div().ml_neg_3().child(back))
                .child(
                    ui::text(format!("History of {}", ui::short_name(&view.row.title)))
                        .text_size(theme::SECTION)
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .into_any_element(),
        ];
        for (name, label, readable) in HISTORY {
            let Some(versions) = view.history.get(name).filter(|v| v.len() > 1) else {
                continue;
            };
            parts.push(caption(label).into_any_element());
            for (version, saved) in versions.iter().enumerate() {
                let version = version as u32;
                let of = format!("{} {}", label.to_lowercase(), version + 1);
                let shown = self.revealed.contains_key(&(name, version));
                let [reveal, copy] = if readable {
                    self.secret_buttons(name, version, &of, name == items::PASSWORD, cx)
                } else {
                    [None, None]
                };
                let restore = (version > 0 && !view.trashed).then(|| {
                    ui::button(
                        SharedString::from(format!("back-{name}-{version}")),
                        "Restore",
                    )
                    .name(format!("Restore {of}"))
                    .on_click(cx.listener(move |this, event, window, cx| {
                        if single(event) {
                            this.use_version(name, version, window, cx)
                        }
                    }))
                });
                let now = if version == 0 { "Current. " } else { "" };
                parts.push(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(ui::text(format!("{now}{}", saved_line(saved))))
                        .when(shown, |d| d.child(self.value(name, version)))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap_2()
                                // Without Restore the row starts with a quiet
                                // button, whose padding would indent it.
                                .when(restore.is_none(), |d| d.ml_neg_3())
                                .children(restore)
                                .children(reveal)
                                .children(copy),
                        )
                        .into_any_element(),
                );
            }
        }
        if parts.len() == 1 {
            parts.push(caption("Nothing has been changed yet.").into_any_element());
        }
        parts
    }
}

fn saved_line(saved: &Version) -> String {
    format!(
        "Saved {} on {}",
        when(saved.created_ms),
        ui::short_name(&saved.device_name)
    )
}
