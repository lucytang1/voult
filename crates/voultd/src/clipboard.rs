//! Clearing a copied secret (DESIGN section 8, plan 11.5). Only a hash of what
//! was copied is kept. `ext-data-control` is used where the desktop has it, and
//! the X11 clipboard (which mutter bridges to Wayland) otherwise.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use logger::{Logger, Metadata, VoultContext, VoultLogger, metadata};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::oneshot;

mod wayland;
mod x11;

const LOG: VoultLogger = Logger::create(VoultContext::Daemon);

/// How long to stay after putting empty text on the clipboard before quitting,
/// so the compositor's clipboard keeper can take it over.
const KEEPER_WAIT: Duration = Duration::from_millis(300);

/// The types a text owner offers and a reader tries, best first.
const TEXT_TYPES: [&str; 5] = [
    "text/plain;charset=utf-8",
    "UTF8_STRING",
    "text/plain",
    "STRING",
    "TEXT",
];

fn matches(text: &[u8], sha256: &[u8; 32]) -> bool {
    bool::from(Sha256::digest(text).as_slice().ct_eq(sha256))
}

enum Message {
    Watch { sha256: [u8; 32], seconds: u32 },
    Clear,
    Finish(oneshot::Sender<()>),
}

pub struct Clipboard {
    messages: Sender<Message>,
}

impl Clipboard {
    pub fn start() -> Self {
        let (messages, queue) = channel();
        // Its own thread: talking to a display blocks.
        if let Err(error) = std::thread::Builder::new()
            .name("clipboard".to_owned())
            .spawn(move || run(&queue))
        {
            LOG.error(
                format!("cannot clear the clipboard: {error}"),
                Metadata::new(),
            );
        }
        Self { messages }
    }

    /// Clears after `seconds` if the clipboard still holds this text. A newer
    /// call replaces the older one.
    pub fn watch(&self, sha256: [u8; 32], seconds: u32) {
        let _ = self.messages.send(Message::Watch { sha256, seconds });
    }

    /// Clears now, if the watched text is still there.
    pub fn clear(&self) {
        let _ = self.messages.send(Message::Clear);
    }

    /// Before the daemon exits.
    pub async fn shutdown(&self) {
        let (done, finished) = oneshot::channel();
        if self.messages.send(Message::Finish(done)).is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(5), finished).await;
        }
    }
}

fn run(queue: &Receiver<Message>) {
    let mut watched: Option<([u8; 32], Instant)> = None;
    let mut unavailable_logged = false;
    let mut claimed: Option<Instant> = None;
    let mut wipe = |sha256: [u8; 32], claimed: &mut Option<Instant>| match clear(&sha256) {
        Ok(true) => {
            *claimed = Some(Instant::now());
            LOG.log("cleared a copied secret", Metadata::new());
        }
        Ok(false) => LOG.debug("the clipboard holds something else", Metadata::new()),
        Err(error) if !unavailable_logged => {
            unavailable_logged = true;
            LOG.warn(
                "cannot reach the clipboard; copied secrets stay on it",
                metadata! { "cause" => error },
            );
        }
        Err(_) => {}
    };
    loop {
        let message = match watched {
            Some((sha256, due)) => {
                match queue.recv_timeout(due.saturating_duration_since(Instant::now())) {
                    Err(RecvTimeoutError::Timeout) => {
                        watched = None;
                        wipe(sha256, &mut claimed);
                        continue;
                    }
                    other => other.ok(),
                }
            }
            None => queue.recv().ok(),
        };
        match message {
            Some(Message::Watch { sha256, seconds }) => {
                let delay = Duration::from_secs(seconds.into());
                watched = Some((sha256, Instant::now() + delay));
            }
            Some(Message::Clear) => {
                if let Some((sha256, _)) = watched.take() {
                    wipe(sha256, &mut claimed);
                }
            }
            Some(Message::Finish(done)) => {
                if let Some((sha256, _)) = watched.take() {
                    wipe(sha256, &mut claimed);
                }
                if let Some(at) = claimed {
                    std::thread::sleep(KEEPER_WAIT.saturating_sub(at.elapsed()));
                }
                let _ = done.send(());
                return;
            }
            None => return,
        }
    }
}

/// Replaces the clipboard with empty text if it holds the hashed text. The empty
/// text is then served from its own thread until something else is copied.
fn clear(sha256: &[u8; 32]) -> Result<bool, String> {
    match wayland::clear(sha256) {
        Ok(Some(cleared)) => Ok(cleared),
        Ok(None) => x11::clear(sha256),
        Err(wayland) => x11::clear(sha256).map_err(|x11| format!("{wayland}; {x11}")),
    }
}
