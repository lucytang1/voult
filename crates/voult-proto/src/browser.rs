//! Messages for the browser extension (plan 10.2). The host passes them through.

use serde::{Deserialize, Serialize};
use voult_core::ItemId;
use voult_core::generator::Options;
use voult_core::items::{SsoProvider, SsoSignIn};
use voult_core::matching::Rank;

use crate::Text;
use crate::app::FolderRow;

/// Results of `Search` per page, so a reply stays under Chrome's 1 MB limit.
pub const PAGE: usize = 100;

/// Everything except `Connect` answers `NeedsApproval` until the user has approved
/// this browser, and `Locked` while locked unless noted.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Request {
    /// First message on every connection. `secret` is random and belongs to one
    /// browser profile; the daemon stores only its hash. An unknown secret asks
    /// the user "Allow Chrome to use Voult?".
    Connect {
        secret: Text,
        browser: String,
    },
    /// Allowed in any state.
    State,
    /// Opens the unlock window; answers when unlocked or dismissed.
    RequestUnlock,
    LoginsFor {
        origin: String,
    },
    Fill {
        item: ItemId,
        origin: String,
    },
    LinkOrigin {
        item: ItemId,
        origin: String,
    },
    Search {
        text: String,
        page: u32,
    },
    Reveal {
        item: ItemId,
        field: String,
    },
    /// What to offer after a sign-in: save, update, or nothing.
    CheckLogin {
        origin: String,
        username: String,
        password: Text,
    },
    Save {
        origin: String,
        username: String,
        password: Text,
        title: Option<String>,
        folder: Option<String>,
        favicon: Option<String>,
    },
    Update {
        item: ItemId,
        origin: String,
        password: Text,
    },
    /// What to offer after "Continue with X".
    CheckSso {
        origin: String,
        provider: SsoProvider,
    },
    SaveSso {
        origin: String,
        provider: SsoProvider,
        account: String,
        folder: Option<String>,
        favicon: Option<String>,
    },
    /// Never offer to save on this site.
    Never {
        origin: String,
    },
    Folders,
    Generate {
        options: Options,
    },
    /// See `app::Request::Copied`.
    Copied {
        text: Text,
    },
    OpenApp,
    Lock,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "is", content = "with", rename_all = "snake_case")]
pub enum Reply {
    Done,
    State {
        state: State,
        clear_clipboard_seconds: u32,
    },
    Logins(Vec<Login>),
    Credentials {
        username: String,
        password: Text,
    },
    Search {
        items: Vec<Login>,
        more: bool,
    },
    Secret(Text),
    SaveOffer(SaveOffer),
    SsoOffer {
        offer: bool,
        accounts: Vec<String>,
    },
    Folders {
        folders: Vec<FolderRow>,
        default: Option<String>,
    },
    Id(ItemId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NeedsApproval,
    NoVault,
    /// Another computer removed this one.
    Removed,
    Locked,
    Unlocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Login {
    pub item: ItemId,
    pub title: String,
    pub username: String,
    /// Only in `LoginsFor`.
    pub rank: Option<Rank>,
    /// The saved address to show, next to the page's own for `related`.
    pub address: String,
    pub has_password: bool,
    pub sso: Vec<SsoSignIn>,
    pub favicon: Option<String>,
    pub folder: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "offer", rename_all = "snake_case")]
pub enum SaveOffer {
    Nothing,
    Save,
    Update { item: ItemId, title: String },
}
