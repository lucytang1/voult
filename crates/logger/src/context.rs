//! Hardcoded, typed log contexts.
//!
//! [`VoultContext`] is for the daemon and its clients; [`DefaultContext`] backs
//! the crate-level `logger` instance. Context values are enums rather than strings so a typo is a compile error and every log
//! site uses one of a known set of labels.

use crate::Logger;

/// A hardcoded context label carried by a [`Logger`].
pub trait LogContext: Copy {
    /// Fixed lowercase label rendered in the `(context)` slot.
    fn label(self) -> &'static str;
}

/// Context for the default `logger` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultContext {
    Default,
}

impl LogContext for DefaultContext {
    fn label(self) -> &'static str {
        "logger"
    }
}

/// Every context used by the Voult daemon and its clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoultContext {
    /// Daemon lifecycle and process hardening.
    Daemon,
    /// Client connections and roles.
    Socket,
    /// Creating, unlocking, locking, passwords, recovery.
    Vault,
    /// Idle, sleep and screen-lock signals.
    Lock,
    /// Files and the database.
    Store,
    /// Exchange with other computers, whatever the route.
    Sync,
    /// Drive and Dropbox.
    Mailbox,
    /// Adding computers.
    Join,
    /// Extension, native host, approvals.
    Browser,
    /// The GPUI app.
    App,
    Tray,
}

impl LogContext for VoultContext {
    fn label(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::Socket => "socket",
            Self::Vault => "vault",
            Self::Lock => "lock",
            Self::Store => "store",
            Self::Sync => "sync",
            Self::Mailbox => "mailbox",
            Self::Join => "join",
            Self::Browser => "browser",
            Self::App => "app",
            Self::Tray => "tray",
        }
    }
}

/// Logger type used by the daemon and its clients.
pub type VoultLogger = Logger<VoultContext>;
