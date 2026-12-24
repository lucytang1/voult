//! The shared pieces. Views use these and `theme`, never their own colours or
//! sizes, and should not need to edit this directory.
//!
//! - [`frame`] + [`title_bar`]: the root element of a window. `corners` for
//!   anything with its own background that touches a window corner.
//! - Buttons: [`button`] (`.primary()`, `.danger()`, `.link()`, `.ghost()`,
//!   `.icon(..)`, `.disabled(..)`, `.full()`, `.focus(&handle)`) and
//!   [`icon_button`] (the name is tooltip and screen-reader name). [`menu_button`]
//!   opens a menu: `menu_button(id, name).dropdown_menu(|m, _, _| m.item(..))`.
//! - Text: `input_state` + `text_field`, `textarea_state` + `text_area`,
//!   `labelled`. Secrets only in [`SecretField`] (an entity: `set`, `text`,
//!   `reveal`, `clear`; subscribe to [`SecretEvent`]).
//! - [`dialog`] + [`DialogFocus`]: modal, traps focus, returns it, `Esc`.
//! - Static text a screen reader must find goes through [`text`] (plain GPUI
//!   text is not in the accessibility tree).
//! - [`toast`], [`notice`], [`empty`], [`error_line`], [`heading`],
//!   [`nav_row`], [`item_row`], [`letter_tile`], [`icon`], [`ago`], [`date`].
//! - [`copy_secret`]: the only way to put a secret on the clipboard.
//! - Names from other computers or browsers go through [`short_name`].
//! - `daemon::Session::listing` says whether the list is loading, ready or
//!   failed; only `Ready` may be shown as empty. `load_list` retries.
//! - `shell::set_unsaved(cx, true)` while an editor holds typed text: closing
//!   the window then asks first.
//! - [`keys`]: actions and the key contexts they are bound in.
//!
//! Daemon calls: `crate::daemon::request(cx, Request::..)` returns a task;
//! await it in `cx.spawn` and update the view. A reply that arrives after a lock
//! is `Code::Locked`. Views holding vault content are dropped on lock by the
//! main window, so keep that content in fields, not in globals or statics.

// Pieces for screens that are still placeholders. Remove once they are built.
#![allow(dead_code, unused_imports)]

mod button;
mod dialog;
mod frame;
mod icons;
pub mod keys;
mod secret;
mod secret_buf;
mod text;
mod toast;
mod widgets;

pub use button::{Button, button, focus_ring, icon_button};
pub use dialog::{Dialog, DialogFocus, dialog};
pub use frame::{TitleBar, corners, frame, title_bar};
pub use gpui_component::menu::{DropdownMenu, PopupMenu, PopupMenuItem};
pub use icons::{Assets, icon};
pub use secret::{SecretEvent, SecretField};
pub use text::{input_state, labelled, text_area, text_field, textarea_state};
pub use toast::toast;
pub use widgets::*;

pub fn bind_keys(cx: &mut gpui::App) {
    keys::bind(cx);
    secret::bind_keys(cx);
}
