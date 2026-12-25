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

/// What the daemon saw of the asker, in a sentence of its own. A long path
/// keeps both ends, where the folder and the program's name are.
fn program_line(program: Option<&str>) -> String {
    const HEAD: usize = 40;
    const TAIL: usize = 80;
    let Some(program) = program else {
        return "Voult could not see which program is asking.".into();
    };
    let clean: Vec<char> = voult_proto::shown(program)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let path: String = match clean.len() > HEAD + TAIL {
        true => (clean[..HEAD].iter().chain(&['\u{2026}']))
            .chain(&clean[clean.len() - TAIL..])
            .collect(),
        false => clean.iter().collect(),
    };
    format!("The program asking is {path}")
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
    /// Counts down while the window has focus.
    arm: Option<Task<()>>,
    _activation: Subscription,
}

impl EventEmitter<Answered> for PromptView {}

impl PromptView {
    pub fn new(prompt: Prompt, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let activation = cx.observe_window_activation(window, Self::arm);
        let mut this = Self {
            prompt,
            dialog: None,
            focus,
            armed: false,
            busy: false,
            error: None,
            arm: None,
            _activation: activation,
        };
        this.arm(window, cx);
        this
    }

    /// The delay before `Allow` counts from when the window has focus: a window
    /// that opened behind another must not be ready the instant it is raised.
    fn arm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.armed = false;
        self.arm = window.is_window_active().then(|| {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(ARM_AFTER).await;
                let _ = this.update(cx, |this, cx| {
                    this.armed = true;
                    cx.notify();
                });
            })
        });
        cx.notify();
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
            // The name is the asker's own word, so it is not the question.
            Prompt::Browser(_) => "Allow a browser to use Voult?".into(),
        }
    }

    fn body(&self) -> Vec<AnyElement> {
        let mut body: Vec<AnyElement> = Vec::new();
        match &self.prompt {
            Prompt::Join(p) => {
                body.push(
                    ui::text("Does it show this number?")
                        .text_color(color(theme::MUTED))
                        .into_any_element(),
                );
                body.push(ui::number(&p.number).into_any_element());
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
            Prompt::Browser(p) => {
                body.push(
                    ui::text(format!(
                        "It calls itself \u{201c}{}\u{201d}. Voult cannot check that.",
                        ui::short_name(&p.name)
                    ))
                    .into_any_element(),
                );
                body.push(
                    ui::text(program_line(p.program.as_deref()))
                        .line_clamp(4)
                        .text_color(color(theme::WARN))
                        .into_any_element(),
                );
                body.push(
                    ui::text(
                        "It will be able to fill and save logins while Voult is unlocked. \
                         Only allow this if you just set up the extension there.",
                    )
                    .text_color(color(theme::MUTED))
                    .into_any_element(),
                );
            }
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
                .busy(self.busy)
                .on_click(cx.listener(|this, _, _, cx| this.answer(false, cx))),
            ui::button("allow", "Allow")
                .primary()
                .disabled(!self.armed)
                .busy(self.busy)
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
            let mut dialog = ui::dialog(focus, self.title())
                .priority(1)
                .action(deny)
                .action(allow);
            dialog.extend(body);
            return dialog.into_any_element();
        }
        ui::column("prompt-column", theme::at(400.))
            .child(
                div()
                    .track_focus(&self.focus)
                    .id("title")
                    .role(Role::Heading)
                    .aria_label(self.title())
                    .text_size(theme::SECTION)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.title()),
            )
            .children(body)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .justify_end()
                    .gap_2()
                    .child(deny)
                    .child(allow),
            )
            .into_any_element()
    }
}
