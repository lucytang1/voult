//! The engine: one thread that owns the store and the vault (DESIGN section 4).
//!
//! Everything else talks to it through [`Handle`]. It never touches sockets,
//! D-Bus, windows or timers; it asks the runtime for those with [`Effect`]s.

use std::path::PathBuf;

use tokio::sync::{broadcast, mpsc, oneshot};
use voult_proto::{Error, Event, app, browser};

/// Identifies a client connection, so browser approval and setup state can be
/// tied to it and cleaned up when it closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason {
    Manual,
    Idle,
    ScreenLock,
    Sleep,
    Quit,
}

/// Something the engine wants the runtime to do.
#[derive(Clone, Debug)]
pub enum Effect {
    /// Start a fresh window (DESIGN section 6).
    OpenWindow(Window),
    /// The idle limit in minutes changed; `None` is "never".
    IdleLimit(Option<u32>),
    /// Clear the clipboard after `seconds` if it still holds this hash.
    WatchClipboard { sha256: [u8; 32], seconds: u32 },
    /// Clear it now, if it still holds the watched hash.
    ClearClipboard,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Main,
    Unlock,
    Prompt,
}

pub(crate) enum Command {
    App { conn: ConnId, request: app::Request, reply: oneshot::Sender<Result<app::Reply, Error>> },
    /// The reply may be sent much later (`RequestUnlock` waits for the user).
    Browser { conn: ConnId, request: browser::Request, reply: oneshot::Sender<Result<browser::Reply, Error>> },
    Closed(ConnId),
    /// An unlock or prompt window's process ended.
    WindowClosed(Window),
    /// Answered after keys are gone, so a sleep inhibitor can be released.
    Lock { reason: LockReason, done: oneshot::Sender<()> },
}

#[derive(Clone)]
pub struct Handle {
    pub(crate) commands: mpsc::UnboundedSender<Command>,
    pub(crate) events: broadcast::Sender<Event>,
}

/// Starts the engine thread on the data directory.
pub fn start(data_dir: PathBuf) -> Result<(Handle, mpsc::UnboundedReceiver<Effect>), voult_store::StoreError> {
    let _ = data_dir;
    todo!()
}
