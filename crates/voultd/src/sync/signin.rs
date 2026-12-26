//! Signing in to a mailbox, and reading a whole vault out of one for a restore.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use logger::{Metadata, metadata};
use voult_core::frame::Frame;
use voult_core::{FrameHash, VaultId};
use voult_proto::app::{Provider, Reply, SigningIn};
use voult_proto::{Code, Error, Text};
use voult_sync::mailbox::{self, AnyMailbox, Knowledge, Mailbox, MailboxError};
use voult_sync::signin::{self, Secret};
use voult_sync::{Log, Own, Received};
use zeroize::Zeroizing;

use super::{LOG, Task, error};
use crate::engine::{AppReply, Peer, incomplete};

/// Frame bytes a restore takes from a mailbox at most.
const MAX_LOG: usize = 256 * 1024 * 1024;
/// Rounds a restore makes at most.
const ROUNDS: u32 = 16;
/// Of those, how many may leave a file unread. The mailbox says when it is due
/// again: at once, then after 5, 10 and 20 seconds.
const UNREAD_ROUNDS: u32 = 4;

/// The sign-in under way. A new one replaces it.
pub(super) struct SignIn {
    peer: Peer,
    cloud: Option<String>,
    waiting: Option<Waiting>,
}

enum Waiting {
    /// For the browser; the task ends the sign-in.
    Browser(#[allow(dead_code)] Task),
    /// For a pasted code.
    Code(Arc<signin::Pending>),
    /// For the folder's path.
    Folder,
}

impl SignIn {
    pub fn new(peer: Peer, cloud: Option<String>) -> Self {
        Self {
            peer,
            cloud,
            waiting: None,
        }
    }

    pub fn cancel(&mut self) {
        self.waiting = None;
    }

    pub fn app(&self, provider: Provider) -> Result<signin::App, Error> {
        let (kind, name) = match provider {
            Provider::Drive => (signin::Provider::Drive, "Google Drive"),
            Provider::Dropbox => (signin::Provider::Dropbox, "Dropbox"),
            Provider::Folder => return Err(error(Code::Invalid, "A folder has no sign-in.")),
        };
        let mut app = signin::App::configured(kind).ok_or_else(|| Error {
            code: Code::Invalid,
            message: format!("{name} is not available in this build of Voult."),
        })?;
        if let Some(base) = &self.cloud {
            let drive = provider == Provider::Drive;
            app.endpoints = signin::Endpoints {
                authorize: format!(
                    "{base}{}",
                    if drive {
                        "/o/oauth2/v2/auth"
                    } else {
                        "/oauth2/authorize"
                    }
                ),
                token: format!("{base}{}", if drive { "/token" } else { "/oauth2/token" }),
                api: base.clone(),
                content: base.clone(),
            };
        }
        Ok(app)
    }

    fn report(peer: &Peer, state: Option<SigningIn>) {
        peer.post(move |engine| engine.report_signing_in(state));
    }

    fn finish(peer: &Peer, provider: Provider, token: Result<Secret, signin::SignInError>) {
        match token {
            Ok(token) => peer.post(move |engine| engine.linked(provider, token)),
            Err(why) => {
                LOG.warn(format!("sign-in failed: {why}"), Metadata::new());
                Self::report(peer, Some(SigningIn::Failed));
            }
        }
    }

    pub async fn connect(&mut self, provider: Provider, reply: AppReply) {
        // The earlier sign-in ends here, also if this one cannot start.
        self.waiting = None;
        Self::report(&self.peer, None);
        if provider == Provider::Folder {
            // Its path comes as the "code". Never in a release build.
            let answer = if cfg!(debug_assertions) {
                self.waiting = Some(Waiting::Folder);
                Self::report(&self.peer, Some(SigningIn::Code));
                Ok(Reply::Done)
            } else {
                Err(error(Code::Invalid, "Choose Drive or Dropbox."))
            };
            let _ = reply.send(answer);
            return;
        }
        let pending = match self.app(provider) {
            Ok(app) => signin::begin(app).await.map_err(|why| {
                LOG.warn(format!("cannot start a sign-in: {why}"), Metadata::new());
                error(Code::Internal, "Voult could not start the sign-in.")
            }),
            Err(error) => Err(error),
        };
        let pending = match pending {
            Ok(pending) => pending,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        LOG.log(
            "sign-in started",
            metadata! { "provider" => format!("{provider:?}") },
        );
        let url = pending.url.clone();
        if pending.needs_code() {
            self.waiting = Some(Waiting::Code(Arc::new(pending)));
            Self::report(&self.peer, Some(SigningIn::Code));
        } else {
            Self::report(&self.peer, Some(SigningIn::Browser));
            let peer = self.peer.clone();
            self.waiting = Some(Waiting::Browser(Task::spawn(async move {
                Self::finish(&peer, provider, pending.wait().await);
            })));
        }
        let _ = reply.send(Ok(Reply::OpenUrl(url)));
    }

    pub fn code(&mut self, code: Text, reply: AppReply) {
        let answer = match &self.waiting {
            Some(Waiting::Folder) => {
                let path = PathBuf::from(code.expose());
                if path.is_absolute() && path.is_dir() {
                    let secret = Secret::new(code.expose().to_owned());
                    self.peer
                        .post(move |engine| engine.linked(Provider::Folder, secret));
                    self.waiting = None;
                    Ok(Reply::Done)
                } else {
                    Err(error(Code::Invalid, "That is not a folder."))
                }
            }
            Some(Waiting::Code(pending)) => {
                let (pending, peer) = (pending.clone(), self.peer.clone());
                // Only Dropbox shows codes.
                self.waiting = Some(Waiting::Browser(Task::spawn(async move {
                    let token = pending.finish(code.expose()).await;
                    Self::finish(&peer, Provider::Dropbox, token);
                })));
                Ok(Reply::Done)
            }
            _ => Err(error(Code::Invalid, "No sign-in is waiting for a code.")),
        };
        let _ = reply.send(answer);
    }
}

/// Collects what a mailbox round hands over.
#[derive(Clone, Default)]
struct Collect(Arc<Mutex<Held>>);

#[derive(Default)]
struct Held {
    frames: HashMap<FrameHash, Vec<u8>>,
    bytes: usize,
    /// Something was left out for being over [`MAX_LOG`].
    full: bool,
}

impl Log for Collect {
    async fn have(&self) -> Vec<FrameHash> {
        Vec::new()
    }

    async fn missing(&self, _: Vec<FrameHash>) -> Vec<Vec<u8>> {
        Vec::new()
    }

    async fn all(&self) -> HashSet<FrameHash> {
        self.0
            .lock()
            .map(|s| s.frames.keys().copied().collect())
            .unwrap_or_default()
    }

    async fn get(&self, _: Vec<FrameHash>) -> Vec<Vec<u8>> {
        // Everything held came from the mailbox, so nothing is ever uploaded.
        Vec::new()
    }

    async fn receive(&self, _: String, frames: Vec<Vec<u8>>) -> Received {
        let mut received = Received::default();
        let Ok(mut held) = self.0.lock() else {
            return received;
        };
        for bytes in frames {
            let Ok(frame) = Frame::parse(bytes) else {
                continue;
            };
            if held.frames.contains_key(&frame.hash()) {
                continue;
            }
            if held.bytes >= MAX_LOG {
                held.full = true;
                continue;
            }
            held.bytes += frame.bytes().len();
            received.added += 1;
            held.frames.insert(frame.hash(), frame.into_bytes());
        }
        received
    }
}

/// Every frame of one vault in the mailbox.
pub(super) async fn download(
    mailbox: &AnyMailbox,
    vault: VaultId,
    partial: bool,
) -> Result<Vec<Frame>, Error> {
    let failed = |why: MailboxError| match why {
        MailboxError::SignIn => error(Code::SignIn, "Sign in again."),
        _ => error(Code::Offline, "Voult could not read the mailbox."),
    };
    let tag = voult_sync::vault_tag(&vault);
    let listing = mailbox.list().await.map_err(failed)?;
    let packs: Vec<&str> = listing
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| n.starts_with("v1.") && n.ends_with(".pack"))
        .collect();
    if packs.is_empty() {
        return Err(error(
            Code::NotFound,
            "There is no Voult vault in this account.",
        ));
    }
    if !packs.iter().any(|n| n.starts_with(&format!("v1.{tag}."))) {
        return Err(error(
            Code::RecoveryFile,
            "That recovery file belongs to another vault. Check that this is the right account.",
        ));
    }
    let own = Own {
        vault_tag: tag,
        device_tag: "0".repeat(16),
        net: Zeroizing::new([0; 32]),
    };
    let log = Collect::default();
    let mut knowledge = Knowledge::default();
    let mut unread_rounds = 0;
    let mut complete = false;
    for _ in 0..ROUNDS {
        let outcome = mailbox::round(mailbox, &log, &own, &mut knowledge)
            .await
            .map_err(failed)?;
        if outcome.unread == 0 {
            complete = !outcome.again;
            if complete {
                break;
            }
            continue;
        }
        unread_rounds += 1;
        if unread_rounds == UNREAD_ROUNDS {
            break;
        }
        tokio::time::sleep(outcome.retry.unwrap_or_default()).await;
    }
    let held = log.0.lock().map(|mut s| std::mem::take(&mut *s));
    let held = held.unwrap_or_default();
    if held.full {
        return Err(error(Code::Invalid, "This vault is too large to restore."));
    }
    if !complete {
        LOG.warn(
            "could not read the whole vault from the mailbox",
            Metadata::new(),
        );
        if !partial {
            return Err(incomplete());
        }
    }
    Ok(held
        .frames
        .into_values()
        .filter_map(|bytes| Frame::parse(bytes).ok())
        .collect())
}
