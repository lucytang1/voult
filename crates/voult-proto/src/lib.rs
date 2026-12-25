//! Messages between `voultd` and its clients, over a Unix socket.
//!
//! Framing: `u32 LE length || JSON`. A client first sends `Hello`; the daemon
//! answers it like any request. Replies carry the request's id and may arrive
//! out of order. Events carry no id and start after `Subscribe`.
//!
//! Lists never contain secrets. Secrets travel one at a time in `Text`, which is
//! wiped on drop.

#![forbid(unsafe_code)]

pub mod app;
pub mod browser;
mod display;
mod frame;
mod text;

pub use display::shown;
pub use frame::{FrameError, MAX_APP, MAX_BROWSER, client, read, write};
pub use text::{Bytes, Text};

use serde::{Deserialize, Serialize};

/// Raised on any incompatible change. A mismatch asks the user to restart Voult.
pub const PROTOCOL: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    App,
    /// Only `voult-browser-host`. May send nothing but `browser::Request`.
    Browser,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u32,
    pub role: Role,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelloReply {
    pub protocol: u32,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub id: u64,
    pub body: T,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMessage<T> {
    Reply { id: u64, result: Result<T, Error> },
    Event(Event),
}

/// Sent to subscribers. Browser clients get only `Locked`, `Unlocked`,
/// `VaultChanged` and `BrowserApproved`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Locked,
    Unlocked,
    VaultChanged,
    SyncStatus(app::SyncStatus),
    JoinRequest(app::JoinPrompt),
    /// The join prompt was answered, expired or withdrawn.
    JoinRequestGone,
    /// Progress on the computer that is joining; `None` when it ended.
    Joining {
        progress: Option<app::Joining>,
    },
    BrowserRequest(app::BrowserPrompt),
    /// The browser prompt was answered or expired.
    BrowserRequestGone,
    BrowserApproved,
    /// `Status.recovery_file_lost` changed.
    RecoveryFileLost {
        lost: bool,
    },
    /// `Status.take_back_undone` became true.
    TakeBackUndone,
    /// Something the user should be told once.
    Notice(app::Notice),
}

/// Codes clients can act on. `message` is plain language and never holds secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message}")]
pub struct Error {
    pub code: Code,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Protocol,
    /// The role may not send this.
    Forbidden,
    NoVault,
    VaultExists,
    Locked,
    WrongPassword,
    /// This computer was removed from the vault.
    NotMember,
    NotFound,
    Invalid,
    NeedsApproval,
    RecoveryFile,
    /// Part of the vault is missing from the account. Only `PrepareRestore` with
    /// `partial` goes ahead without it.
    Incomplete,
    /// There is a file there already.
    Exists,
    /// A sign-in to Drive or Dropbox is needed.
    SignIn,
    Offline,
    Busy,
    Storage,
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;
    use app::{BrowserPrompt, JoinFailure, JoinPrompt, Joining, Notice, SyncStatus};

    /// Serde refuses some shapes in tagged enums only at run time.
    #[test]
    fn every_event_survives_the_wire() {
        let reason = JoinFailure::Mismatch;
        for event in [
            Event::Locked,
            Event::Unlocked,
            Event::VaultChanged,
            Event::SyncStatus(SyncStatus::default()),
            Event::JoinRequest(JoinPrompt {
                session: "s".into(),
                device_name: "Laptop".into(),
                number: "123456".into(),
                expires_ms: 1,
            }),
            Event::JoinRequestGone,
            Event::Joining { progress: None },
            Event::Joining {
                progress: Some(Joining::Failed { reason }),
            },
            Event::BrowserRequest(BrowserPrompt {
                browser: "b".into(),
                name: "Chrome".into(),
                program: None,
            }),
            Event::BrowserRequestGone,
            Event::BrowserApproved,
            Event::RecoveryFileLost { lost: true },
            Event::Notice(Notice::RemovedHere),
            Event::TakeBackUndone,
        ] {
            let mut wire = Vec::new();
            write(
                &mut wire,
                &ServerMessage::<app::Reply>::Event(event.clone()),
            )
            .unwrap();
            match read(&mut wire.as_slice(), MAX_BROWSER).unwrap() {
                Some(ServerMessage::<app::Reply>::Event(back)) => assert_eq!(back, event),
                other => panic!("{event:?} became {other:?}"),
            }
        }
    }
}
