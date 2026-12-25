//! How the editor looks.

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{Copy, Cut, IndentInline, OutdentInline};
use voult_core::items::{ItemType, SsoProvider, SsoSignIn};
use voult_proto::Text;

use super::{Editor, EditorEvent, Password};
use crate::items::common::{self, caption};
use crate::items::model;
use crate::theme::{self, color};
use crate::ui;

const PROVIDERS: [SsoProvider; 5] = [
    SsoProvider::Google,
    SsoProvider::Github,
    SsoProvider::Apple,
    SsoProvider::Microsoft,
    SsoProvider::Custom,
];

impl Editor {
    fn password_part(&self, cx: &mut Context<Self>) -> Div {
        let mode = |to: Password| {
            cx.listener(move |this, _, window, cx| {
                this.mode = to;
                this.password.update(cx, |field, cx| {
                    field.clear(cx);
                    match to {
                        Password::Replace => field.focus_handle(cx).focus(window, cx),
                        _ => this.password_part.focus(window, cx),
                    }
                });
                this.changed(cx);
            })
        };
        let part = div()
            .track_focus(&self.password_part)
            .flex()
            .flex_col()
            .gap_1()
            .child(caption("Password"));
        match self.mode {
            Password::Keep => part.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().child(caption("Unchanged")))
                    .child(
                        ui::button("new-password", "Change")
                            .name("Change password")
                            .on_click(mode(Password::Replace)),
                    )
                    .child(
                        ui::button("remove-password", "Remove")
                            .ghost()
                            .name("Remove password")
                            .on_click(mode(Password::Remove)),
                    ),
            ),
            Password::Remove => part.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().child(caption("Removed when you save")))
                    .child(ui::button("keep-password", "Keep it").on_click(mode(Password::Keep))),
            ),
            Password::Replace => part
                .child(self.password.clone())
                .child(self.generator.clone())
                .when(self.before.has_password, |d| {
                    d.child(
                        div().flex().ml_neg_3().child(
                            ui::button("keep-password", "Keep the current one")
                                .link()
                                .on_click(mode(Password::Keep)),
                        ),
                    )
                }),
        }
    }

    fn notes_copied(&self, cx: &mut Context<Self>) {
        let selected = self.notes.read(cx).selected_value();
        if !selected.is_empty() {
            let text = Text::new(selected.to_string());
            // After the input has put it on the clipboard.
            cx.defer(move |cx| ui::clear_later(cx, text));
        }
    }

    fn urls_part(&self, cx: &mut Context<Self>) -> Div {
        let rows = self.urls.iter().enumerate().map(|(i, (state, _))| {
            let name = format!("Website {}", i + 1);
            div()
                .flex()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(ui::input(state).aria_label(name)),
                )
                .child(
                    ui::icon_button(
                        ("remove-url", i),
                        "close",
                        format!("Remove website {}", i + 1),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        drop(this.urls.remove(i));
                        if this.urls.is_empty() {
                            this.add_url("", window, cx);
                        }
                        let (next, _) = &this.urls[i.min(this.urls.len() - 1)];
                        next.update(cx, |s, cx| s.focus(window, cx));
                        this.changed(cx);
                    })),
                )
        });
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(caption("Websites"))
            .children(rows)
            .child(
                div().flex().ml_neg_3().child(
                    ui::button("add-url", "Add website")
                        .ghost()
                        .icon("plus")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.add_url("", window, cx);
                            if let Some((state, _)) = this.urls.last() {
                                state.update(cx, |s, cx| s.focus(window, cx));
                            }
                            cx.notify();
                        })),
                ),
            )
    }

    fn sso_part(&self, cx: &mut Context<Self>) -> Div {
        let this = cx.weak_entity();
        let rows = self.sso.iter().enumerate().map(|(i, s)| {
            let this = this.clone();
            let choices = PROVIDERS
                .map(|p| (p, model::provider(p).to_string()))
                .to_vec();
            let picker = common::choose(
                ("provider", i),
                model::provider(s.provider),
                format!("Sign-in {} provider", i + 1),
                choices,
                move |provider, _, cx| {
                    let _ = this.update(cx, |this, cx| {
                        if let Some(s) = this.sso.get_mut(i) {
                            s.provider = provider;
                            this.changed(cx);
                        }
                    });
                },
            );
            div()
                .flex()
                .gap_2()
                .child(div().w(px(112.)).flex_none().child(picker))
                .child(
                    div().flex_1().min_w_0().child(
                        ui::input(&s.account).aria_label(format!("Sign-in {} account", i + 1)),
                    ),
                )
                .child(
                    ui::icon_button(
                        ("remove-sso", i),
                        "close",
                        format!("Remove sign-in {}", i + 1),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.sso.remove(i);
                        this.sso_part.focus(window, cx);
                        this.changed(cx);
                    })),
                )
        });
        div()
            .track_focus(&self.sso_part)
            .flex()
            .flex_col()
            .gap_1()
            .child(caption("Sign in with another account"))
            .children(rows.collect::<Vec<_>>())
            .child(
                div().flex().ml_neg_3().child(
                    ui::button("add-sso", "Add sign-in")
                        .ghost()
                        .icon("plus")
                        .on_click(cx.listener(|this, _, window, cx| {
                            let new = SsoSignIn {
                                provider: SsoProvider::Google,
                                account: String::new(),
                            };
                            this.add_sso(new, window, cx);
                            this.changed(cx);
                        })),
                ),
            )
    }

    fn parts(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut heading = div().flex().flex_col().gap_3().child(
            ui::text(match self.item {
                Some(_) => "Edit item",
                None => "New item",
            })
            .text_size(theme::SECTION)
            .font_weight(FontWeight::SEMIBOLD),
        );
        if self.item.is_none() {
            let kinds = [(ItemType::Login, "Login"), (ItemType::Note, "Note")];
            heading = heading.child(div().flex().gap_2().children(kinds.map(|(kind, label)| {
                let button =
                    ui::button(label, label).on_click(cx.listener(move |this, _, _, cx| {
                        this.kind = kind;
                        this.changed(cx);
                    }));
                match self.kind == kind {
                    true => button.primary().name(format!("{label}, chosen")),
                    false => button,
                }
            })));
        }
        let mut parts = vec![
            heading.into_any_element(),
            ui::text_field("Name", &self.title).into_any_element(),
        ];
        if self.kind == ItemType::Login {
            parts.push(ui::text_field("Username", &self.username).into_any_element());
            parts.push(self.password_part(cx).into_any_element());
            parts.push(self.urls_part(cx).into_any_element());
            parts.push(self.sso_part(cx).into_any_element());
        }
        let notes = match self.notes_ready {
            // Tab moves on: a note needs no indentation, and the keyboard must
            // be able to leave it.
            true => ui::text_area("Notes", &self.notes)
                // Notes are secret: what leaves them by keys or menu is cleared
                // from the clipboard like a password.
                .capture_action(cx.listener(|this, _: &Copy, _, cx| this.notes_copied(cx)))
                .capture_action(cx.listener(|this, _: &Cut, _, cx| this.notes_copied(cx)))
                .capture_action(|_: &IndentInline, window, cx| {
                    cx.stop_propagation();
                    window.focus_next(cx);
                })
                .capture_action(|_: &OutdentInline, window, cx| {
                    cx.stop_propagation();
                    window.focus_prev(cx);
                }),
            false if self.notes_failed => ui::labelled("Notes", caption("Left as they are.")),
            false => ui::labelled("Notes", caption("Loading\u{2026}")),
        };
        parts.push(notes.into_any_element());
        let this = cx.weak_entity();
        let folder = common::choose(
            "folder-choice",
            common::folder_name(cx, self.folder),
            format!("Folder, {}", common::folder_name(cx, self.folder)),
            common::folder_choices(cx),
            move |folder, _, cx| {
                let _ = this.update(cx, |this, cx| {
                    this.folder = folder;
                    this.changed(cx);
                });
            },
        );
        parts.push(ui::labelled("Folder", div().flex().child(folder)).into_any_element());
        parts
    }
}

impl Render for Editor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let parts = self.parts(cx);
        let footer = div()
            .flex()
            .flex_col()
            .flex_none()
            .gap_2()
            .px_6()
            .py_3()
            .border_t_1()
            .border_color(color(theme::HAIRLINE))
            .children(self.error.clone().map(ui::error_line))
            .child(
                div()
                    .flex()
                    .max_w(common::COLUMN - px(48.))
                    .justify_end()
                    .gap_2()
                    .child(
                        ui::button("cancel", "Cancel")
                            .on_click(cx.listener(|_, _, _, cx| cx.emit(EditorEvent::Close))),
                    )
                    .child(
                        ui::button("save", "Save")
                            .primary()
                            .busy(self.saving)
                            .on_click(cx.listener(|this, _, _, cx| this.save(cx))),
                    ),
            );
        div()
            .flex()
            .flex_col()
            .size_full()
            .child(self.follow.column("editor", parts, window, cx))
            .child(footer)
    }
}
