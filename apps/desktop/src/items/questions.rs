//! What deletes, restores or joins items, and the questions asked first.

use gpui::*;
use voult_core::ItemId;
use voult_proto::app::Request;

use super::common::act;
use super::{Ask, ItemsScreen, Then};
use crate::daemon;
use crate::ui;

impl ItemsScreen {
    /// Delete, and "Move to Trash". In the Trash it asks to delete for good.
    pub(super) fn remove_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let items = self.selected.clone();
        if items.is_empty() {
            return;
        }
        if self.trash_place() {
            return self.put(Ask::Purge(items), window, cx);
        }
        // The row after the last one removed takes the selection.
        let ids = self.shown.ids.clone();
        let after = ids.iter().rposition(|id| items.contains(id)).unwrap_or(0);
        let next = ids[after..]
            .iter()
            .chain(ids[..after].iter().rev())
            .find(|id| !items.contains(id))
            .copied();
        act(cx, Request::Trash { items }, |_, cx| {
            ui::toast(cx, "Moved to Trash.")
        });
        self.selected = next.into_iter().collect();
        self.cursor = next;
        self.anchor = next;
        self.show_selected(window, cx);
        self.list.focus(window, cx);
    }

    pub(super) fn restore_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The button goes with the item; the list keeps the keyboard.
        self.list.focus(window, cx);
        let items = self.selected.clone();
        act(cx, Request::Restore { items }, |_, cx| {
            ui::toast(cx, "Restored.")
        });
    }

    /// Takes the question down; `yes` does what it asked about.
    pub(super) fn answer(&mut self, yes: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some((focus, ask)) = self.ask.take() else {
            return;
        };
        focus.close(window, cx);
        cx.notify();
        if !yes {
            return;
        }
        match ask {
            Ask::Discard(then) => {
                self.close_editor(cx);
                match then {
                    Then::Show(item) => {
                        self.select(item, window, cx);
                        self.list.focus(window, cx);
                    }
                    Then::New => self.new_item(window, cx),
                    Then::Close => self.list.focus(window, cx),
                }
            }
            Ask::Purge(items) => {
                act(cx, Request::Purge { items }, |_, cx| {
                    ui::toast(cx, "Deleted.")
                });
                self.list.focus(window, cx);
            }
            Ask::Merge { into, from } => {
                act(cx, Request::Merge { into, from }, |_, cx| {
                    ui::toast(cx, "Merged.")
                });
                self.list.focus(window, cx);
            }
        }
    }

    /// The titles of these items, for a question about them.
    pub(super) fn titles(&self, items: &[ItemId], cx: &App) -> Vec<String> {
        let list = daemon::session(cx).read(cx).list.clone();
        let rows = list.items.iter().chain(&list.trash);
        rows.filter(|r| items.contains(&r.id))
            .map(|r| ui::short_name(&r.title))
            .collect()
    }

    /// Drawn by the shell, over the whole window.
    pub fn dialog(&self, cx: &mut Context<Self>) -> Option<ui::Dialog> {
        let (focus, ask) = self.ask.as_ref()?;
        let (title, body, no, yes, danger): (String, Vec<String>, _, _, _) = match ask {
            Ask::Discard(_) => (
                "Discard your changes?".into(),
                vec!["What you typed has not been saved.".into()],
                "Keep editing",
                "Discard",
                true,
            ),
            Ask::Purge(items) => {
                let mut names = self.titles(items, cx);
                let title = match (names.len(), names.first()) {
                    (1, Some(name)) => format!("Delete \u{201c}{name}\u{201d} for good?"),
                    _ => format!("Delete {} items for good?", items.len()),
                };
                if names.len() == 1 {
                    names.clear();
                }
                let mut body = named(names);
                body.push("This cannot be undone.".into());
                (title, body, "Cancel", "Delete for good", true)
            }
            Ask::Merge { into, from } => {
                let name = |id| self.titles(&[id], cx).pop().unwrap_or_default();
                let body = format!(
                    "\u{201c}{}\u{201d} stays and gets the addresses of both. \
                     \u{201c}{}\u{201d} moves to Trash.",
                    name(*into),
                    name(*from)
                );
                (
                    "Merge these logins?".into(),
                    vec![body],
                    "Cancel",
                    "Merge",
                    false,
                )
            }
        };
        let this = cx.weak_entity();
        let answer = move |yes: bool| {
            let this = this.clone();
            move |window: &mut Window, cx: &mut App| {
                let _ = this.update(cx, |this, cx| this.answer(yes, window, cx));
            }
        };
        let (keep, act) = (answer(false), answer(true));
        let confirm = ui::button("ask-yes", yes).on_click(move |_, window, cx| act(window, cx));
        let dialog = ui::dialog(focus, title)
            .children(body.into_iter().map(ui::text))
            .action(ui::button("ask-no", no).on_click(move |_, window, cx| keep(window, cx)))
            .action(if danger {
                confirm.danger()
            } else {
                confirm.primary()
            })
            .on_dismiss(answer(false));
        Some(dialog)
    }
}

/// The first few names, one per line.
pub(super) fn named(mut names: Vec<String>) -> Vec<String> {
    const MOST: usize = 5;
    if names.len() > MOST + 1 {
        let rest = names.len() - MOST;
        names.truncate(MOST);
        names.push(format!("and {rest} more"));
    }
    names
}
