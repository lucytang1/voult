//! "A computer wants to join" and "Allow this browser?". Shown in a `--prompt`
//! window of their own, or as a dialog over the unlocked main window.

use std::time::Duration;

use gpui::*;
use voult_proto::app::{BrowserPrompt, JoinPrompt, Request, Status};

use crate::daemon;
use crate::theme::{self, color};
use crate::ui::{self, DialogFocus};

/// An Allow that can be pressed the instant it appears catches stray input.
const ARM_AFTER: Duration = Duration::from_millis(500);

#[derive(Clone, PartialEq, Eq)]
pub enum Prompt {
    Join(JoinPrompt),
    Browser(BrowserPrompt),
}

impl Prompt {
    pub fn from_status(status: &Status) -> Option<Self> {
        let join = status.join.clone().map(Self::Join);
        join.or_else(|| status.browser.clone().map(Self::Browser))
    }
}

/// Emitted once the user has answered.
pub struct Answered;

pub struct PromptView {
    prompt: Prompt,
    /// Set when shown over the main window.
    dialog: Option<DialogFocus>,
    /// Holds focus in the small window: nothing is the default button.
    focus: FocusHandle,
    armed: bool,
    busy: bool,
    error: Option<SharedString>,
    _arm: Task<()>,
}

impl EventEmitter<Answered> for PromptView {}

impl PromptView {
    pub fn new(prompt: Prompt, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let arm = cx.spawn(async move |this, cx| {
            cx.background_executor().timer(ARM_AFTER).await;
            let _ = this.update(cx, |this, cx| {
                this.armed = true;
                cx.notify();
            });
        });
        Self {
            prompt,
            dialog: None,
            focus,
            armed: false,
            busy: false,
            error: None,
            _arm: arm,
        }
    }

    pub fn in_dialog(prompt: Prompt, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let dialog = DialogFocus::open(window, cx);
        let mut this = Self::new(prompt, window, cx);
        dialog.handle.focus(window, cx);
        this.dialog = Some(dialog);
        this
    }

    pub fn prompt(&self) -> &Prompt {
        &self.prompt
    }

    /// The answer is on its way: the request disappearing is expected.
    pub fn answering(&self) -> bool {
        self.busy
    }

    pub fn close_dialog(&mut self, window: &mut Window, cx: &mut App) {
        if let Some(dialog) = self.dialog.take() {
            dialog.close(window, cx);
        }
    }

    fn answer(&mut self, allow: bool, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        let request = match &self.prompt {
            Prompt::Join(p) => Request::AnswerJoin {
                session: p.session.clone(),
                allow,
            },
            Prompt::Browser(p) => Request::AnswerBrowser {
                browser: p.browser.clone(),
                allow,
            },
        };
        let reply = daemon::request(cx, request);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| match reply {
                Ok(_) => {
                    cx.emit(Answered);
                    daemon::session(cx).update(cx, |s, cx| s.refresh(cx));
                }
                Err(e) => {
                    this.busy = false;
                    this.error = Some(e.message.into());
                    cx.notify();
                    // An expired request is gone from the status: close then.
                    daemon::session(cx).update(cx, |s, cx| s.refresh(cx));
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn title(&self) -> String {
        match &self.prompt {
            Prompt::Join(p) => format!("{} wants to join", ui::short_name(&p.device_name)),
            Prompt::Browser(p) => format!("Allow {} to use Voult?", ui::short_name(&p.name)),
        }
    }

    fn body(&self) -> Vec<AnyElement> {
        let mut body: Vec<AnyElement> = Vec::new();
        match &self.prompt {
            Prompt::Join(p) => {
                // "482 913" on screen, one digit at a time for screen readers.
                let (a, b) = p.number.split_at(p.number.len() / 2);
                let spelled = |half: &str| {
                    let digits: Vec<String> = half.chars().map(String::from).collect();
                    digits.join(" ")
                };
                body.push(
                    ui::text("Does it show this number?")
                        .text_color(color(theme::MUTED))
                        .into_any_element(),
                );
                body.push(
                    div()
                        .id("number")
                        .role(Role::Label)
                        .aria_value(format!("{}, {}", spelled(a), spelled(b)))
                        .py_2()
                        .text_center()
                        .text_size(px(32.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .font_features(FontFeatures(std::sync::Arc::new(vec![("tnum".into(), 1)])))
                        .child(format!("{a} {b}"))
                        .into_any_element(),
                );
                body.push(
                    div()
                        .flex()
                        .gap_2()
                        .text_color(color(theme::WARN))
                        .child(
                            div()
                                .pt_0p5()
                                .child(ui::icon("triangle-alert", color(theme::WARN))),
                        )
                        .child(
                            ui::text("Only allow this if you're setting up a computer right now.")
                                .flex_1()
                                .min_w_0(),
                        )
                        .into_any_element(),
                );
            }
            Prompt::Browser(_) => body.push(
                ui::text("It will be able to fill and save logins while Voult is unlocked.")
                    .text_color(color(theme::MUTED))
                    .into_any_element(),
            ),
        }
        body.extend(
            self.error
                .clone()
                .map(|e| ui::error_line(e).into_any_element()),
        );
        body
    }

    fn buttons(&self, cx: &mut Context<Self>) -> [ui::Button; 2] {
        [
            ui::button("deny", "Don't allow")
                .disabled(self.busy)
                .on_click(cx.listener(|this, _, _, cx| this.answer(false, cx))),
            ui::button("allow", "Allow")
                .primary()
                .disabled(self.busy || !self.armed)
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.armed {
                        this.answer(true, cx)
                    }
                })),
        ]
    }
}

impl Render for PromptView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let [deny, allow] = self.buttons(cx);
        let body = self.body();
        if let Some(focus) = &self.dialog {
            let mut dialog = ui::dialog(focus, self.title()).action(deny).action(allow);
            dialog.extend(body);
            return dialog.into_any_element();
        }
        div()
            .track_focus(&self.focus)
            .flex()
            .flex_col()
            .size_full()
            .gap_3()
            .p_6()
            .child(
                div()
                    .id("title")
                    .role(Role::Heading)
                    .aria_label(self.title())
                    .text_size(theme::SECTION)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.title()),
            )
            .children(body)
            .child(div().flex_1())
            .child(div().flex().justify_end().gap_2().child(deny).child(allow))
            .into_any_element()
    }
}
