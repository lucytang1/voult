//! The content of the `--unlock` and `--prompt` windows. Each is a process of
//! its own that ends when its job is done: exit 0 done, 1 dismissed.

use gpui::*;
use voult_proto::app::VaultState;

use crate::daemon::{self, Link};
use crate::prompts::{Answered, Prompt, PromptView};
use crate::ui::{self, keys::Back};
use crate::unlock::UnlockForm;

enum Content {
    Waiting,
    Unlock(Entity<UnlockForm>),
    Prompt(Entity<PromptView>),
}

pub struct SmallWindow {
    /// Answer a prompt, unlocking first if need be. Otherwise only unlock.
    prompt: bool,
    content: Content,
    answered: bool,
    _subs: Vec<Subscription>,
}

impl SmallWindow {
    pub fn new(prompt: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let sub = cx.observe_in(&session, window, |this, _, window, cx| {
            this.sync(window, cx)
        });
        let mut this = Self {
            prompt,
            content: Content::Waiting,
            answered: false,
            _subs: vec![sub],
        };
        this.sync(window, cx);
        this
    }

    fn sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = daemon::session(cx);
        let session = session.read(cx);
        // Answering finishes through `Answered`, not through the status: the
        // daemon reports the request gone before it replies.
        let answering = matches!(&self.content, Content::Prompt(p) if p.read(cx).answering());
        if self.answered || answering {
            return;
        }
        let Some(status) = &session.status else {
            if matches!(session.link, Link::Down(_)) {
                finish(false, window, cx);
            }
            return;
        };
        let locked = status.state == VaultState::Locked;
        if !self.prompt {
            match status.state {
                VaultState::Unlocked => return finish(true, window, cx),
                VaultState::Locked => {}
                _ => return finish(false, window, cx),
            }
        }
        let wanted = self.prompt.then(|| Prompt::from_status(status)).flatten();
        // A prompt that expired or was answered elsewhere.
        if self.prompt && wanted.is_none() {
            return finish(false, window, cx);
        }
        if locked {
            if !matches!(self.content, Content::Unlock(_)) {
                self.content = Content::Unlock(cx.new(|cx| UnlockForm::new(window, cx)));
                cx.notify();
            }
        } else if let Some(wanted) = wanted
            && !matches!(&self.content, Content::Prompt(p) if *p.read(cx).prompt() == wanted)
        {
            let view = cx.new(|cx| PromptView::new(wanted, window, cx));
            self._subs.truncate(1);
            self._subs.push(
                cx.subscribe_in(&view, window, |this, _, _: &Answered, window, cx| {
                    this.answered = true;
                    finish(true, window, cx);
                }),
            );
            self.content = Content::Prompt(view);
            cx.notify();
        }
    }
}

/// Records the exit code and closes the window, which ends the process.
fn finish(done: bool, window: &mut Window, cx: &mut App) {
    if done {
        crate::succeed();
    }
    window.defer(cx, |window, _| window.remove_window());
}

impl Render for SmallWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let frame = ui::frame(window, cx);
        let body = match &self.content {
            Content::Waiting => None,
            Content::Unlock(form) => Some(form.clone().into_any_element()),
            Content::Prompt(prompt) => Some(prompt.clone().into_any_element()),
        };
        frame
            .key_context("Dialog")
            .on_action(|_: &Back, window, cx| finish(false, window, cx))
            .child(ui::title_bar().close_only().child(div().flex_1()))
            .child(div().flex().flex_col().flex_1().min_h_0().children(body))
    }
}
