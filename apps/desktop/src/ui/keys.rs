//! The actions and key bindings of plan 11.1. Contexts keep them out of the way
//! while the user types:
//!
//! | Context | Put it on | Keys |
//! |---|---|---|
//! | `Shell` | the main window's content | `ctrl-f`, `ctrl-n`, `escape` |
//! | `Items` | list and details | `ctrl-e`, `ctrl-c`, `ctrl-shift-c`, `ctrl-s` |
//! | `ItemList` | the focused list | `up`, `down`, `home`, `end`, `enter`, shift variants, `ctrl-a`, `delete` |
//! | `Dialog` | set by `ui::dialog` | `escape` |
//!
//! `ctrl-l` locks from anywhere. Text inputs have their own deeper contexts, so their `ctrl-c` and arrows win.

use gpui::{App, KeyBinding, actions};

actions!(
    voult,
    [
        Search,
        NewItem,
        Lock,
        Back,
        Edit,
        Open,
        CopyPassword,
        CopyUsername,
        SelectPrevious,
        SelectNext,
        SelectFirst,
        SelectLast,
        ExtendPrevious,
        ExtendNext,
        SelectAllRows,
        TrashSelected,
        Save,
        // Sent by a view inside the shell; no key.
        ShowDevices,
    ]
);

pub fn bind(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-f", Search, Some("Shell")),
        KeyBinding::new("ctrl-n", NewItem, Some("Shell")),
        // Everywhere, dialogs included.
        KeyBinding::new("ctrl-l", Lock, None),
        KeyBinding::new("escape", Back, Some("Shell")),
        KeyBinding::new("escape", Back, Some("Dialog")),
        // A dialog is drawn inside the shell; its shortcuts stop at the dialog.
        KeyBinding::new("ctrl-f", gpui::NoAction, Some("Dialog")),
        KeyBinding::new("ctrl-n", gpui::NoAction, Some("Dialog")),
        KeyBinding::new("ctrl-e", Edit, Some("Items")),
        KeyBinding::new("ctrl-c", CopyPassword, Some("Items")),
        KeyBinding::new("ctrl-shift-c", CopyUsername, Some("Items")),
        KeyBinding::new("enter", Open, Some("ItemList")),
        KeyBinding::new("up", SelectPrevious, Some("ItemList")),
        KeyBinding::new("down", SelectNext, Some("ItemList")),
        KeyBinding::new("home", SelectFirst, Some("ItemList")),
        KeyBinding::new("end", SelectLast, Some("ItemList")),
        KeyBinding::new("shift-up", ExtendPrevious, Some("ItemList")),
        KeyBinding::new("shift-down", ExtendNext, Some("ItemList")),
        KeyBinding::new("ctrl-a", SelectAllRows, Some("ItemList")),
        KeyBinding::new("delete", TrashSelected, Some("ItemList")),
        KeyBinding::new("ctrl-s", Save, Some("Items")),
    ]);
}
