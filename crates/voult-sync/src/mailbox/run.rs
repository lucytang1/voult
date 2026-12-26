//! Carries out rounds, and the loop that decides when.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{StreamExt, stream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use voult_core::frame::Frame;
use voult_core::{VaultId, pack};

use super::plan::Found;
use super::{Knowledge, LOG, Mailbox, MailboxError, RemoteFile, join, random};
use crate::{Log, Own, Peers, device_tag, unpack};

/// Packs fetched at once.
const FETCHES: usize = 4;
/// Pack bytes collected before their frames are handed over.
const BATCH: usize = 64 * 1024 * 1024;
/// Listings per round while packs keep vanishing under us.
const RELISTS: usize = 3;
/// Downloads lost to the network one after the other before the round stops
/// asking. Fewer are blamed on the files.
const OFFLINE_IN_A_ROW: usize = 8;

const AFTER_GROWTH: Duration = Duration::from_secs(2);
const EVERY_UNLOCKED: Duration = Duration::from_secs(60);
const EVERY_LOCKED: Duration = Duration::from_secs(300);
const BACKOFF_FIRST: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(900);
/// A hint of zero must not become a busy loop.
const WAIT_MIN: Duration = Duration::from_secs(1);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Frames the engine took.
    pub added: usize,
    pub uploaded: usize,
    /// Frames held, when the round ended, that no listed pack has. The mailbox
    /// is complete only at zero.
    pub left: usize,
    /// Listed files that could not be downloaded.
    pub unread: usize,
    /// Another round soon would get further.
    pub again: bool,
    /// In how long a file that did not download is due again.
    pub retry: Option<Duration>,
}

/// One round. Safe to drop at any point.
///
/// A file that does not download does not fail the round: it is counted in
/// [`Outcome::unread`] and tried again later. Whoever needs everything the
/// mailbox holds, as a restore does, has to look at that.
pub async fn round<M: Mailbox, L: Log>(
    mailbox: &M,
    log: &L,
    own: &Own,
    knowledge: &mut Knowledge,
) -> Result<Outcome, MailboxError> {
    let mut outcome = Outcome::default();
    let mut failed = None;
    let mut packs = Vec::new();
    for attempt in 0..RELISTS {
        let listing = mailbox.list().await?;
        if attempt == 0 {
            join::sweep(mailbox, &listing).await;
        }
        let seen = knowledge.see(&listing, &own.vault_tag);
        if seen.ignored > 0 {
            LOG.warn(
                format_args!("ignoring {} oversized or surplus files", seen.ignored),
                logger::Metadata::new(),
            );
        }
        let vanished = fetch(
            mailbox,
            log,
            knowledge,
            seen.fetch,
            &mut outcome,
            &mut failed,
        )
        .await?;
        packs = seen.packs;
        outcome.again |= seen.more;
        // A vanished pack was probably merged: its frames are in a file this
        // listing may not show, so look again before uploading anything.
        if !vanished {
            break;
        }
    }

    let held = log.all().await;
    let unlisted = knowledge.unlisted(&held);
    let frames = parsed(log, unlisted).await;
    let chosen = knowledge.choose(
        &frames
            .iter()
            .map(|f| (f.hash(), is_own(f, own)))
            .collect::<Vec<_>>(),
    );
    let upload: Vec<Frame> = frames
        .into_iter()
        .filter(|f| chosen.contains(&f.hash()))
        .collect();
    outcome.uploaded = upload.len();
    put(mailbox, own, knowledge, upload).await?;

    merge(mailbox, log, own, knowledge, &packs, &held).await?;

    outcome.again |= knowledge.retry(&held, outcome.added > 0);
    outcome.left = incomplete(log, knowledge).await;
    outcome.again |= outcome.left > 0;
    (outcome.unread, outcome.retry) = knowledge.failing();
    match failed {
        Some(error) => Err(error),
        None => Ok(outcome),
    }
}

/// The source of everything in the mailbox, for the limit on frames that wait.
/// Not the device in a pack's name: whoever can write there makes up any number.
const SOURCE: &str = "mailbox";

/// Frames read and not yet handed over, with the files they came in.
#[derive(Default)]
struct Batch {
    frames: Vec<Frame>,
    files: Vec<(String, Vec<Found>)>,
    bytes: usize,
}

impl Batch {
    /// Parents first across all packs, or the engine would have to hold many
    /// frames waiting and might drop some. All at once: the round is cut short
    /// as soon as a frame says that this computer was removed, and "Take back
    /// control" can only vouch for changes that were stored.
    async fn deliver<L: Log>(
        &mut self,
        log: &L,
        knowledge: &mut Knowledge,
        failed: &mut Option<MailboxError>,
    ) -> usize {
        self.frames
            .sort_by_cached_key(|f| (f.header().depth, f.hash()));
        let frames: Vec<Vec<u8>> = (self.frames.drain(..).map(Frame::into_bytes)).collect();
        let mut added = 0;
        let mut lost = false;
        if !frames.is_empty() {
            let received = log.receive(SOURCE.into(), frames).await;
            (added, lost) = (received.added, received.failed);
        }
        // Only now, so that a crash before this reads them again. So does a
        // store that failed: a pack remembered then would never be read again.
        if lost {
            *failed = Some(MailboxError::Other("what arrived was not saved".into()));
            self.files.clear();
        } else if !self.files.is_empty() {
            let held = log.all().await;
            for (id, found) in self.files.drain(..) {
                knowledge.read(&id, &found, &held);
            }
        }
        self.bytes = 0;
        added
    }
}

/// Reads packs into the engine. Says whether any had vanished.
async fn fetch<M: Mailbox, L: Log>(
    mailbox: &M,
    log: &L,
    knowledge: &mut Knowledge,
    files: Vec<RemoteFile>,
    outcome: &mut Outcome,
    failed: &mut Option<MailboxError>,
) -> Result<bool, MailboxError> {
    let mut vanished = false;
    let mut batch = Batch::default();
    let mut stopped = None;
    let mut offline = 0;
    let mut replies = stream::iter(files)
        .map(|file| async move {
            let bytes = mailbox.get(&file.id).await;
            (file, bytes)
        })
        .buffer_unordered(FETCHES);
    while let Some((file, bytes)) = replies.next().await {
        if !matches!(bytes, Err(MailboxError::Offline)) {
            offline = 0;
        }
        match bytes {
            // Remembering it would pass over its frames for good.
            Ok(bytes) if (bytes.len() as u64) < file.size => {
                unreadable(knowledge, &file.id, &"it arrived cut short");
            }
            Ok(bytes) => {
                batch.bytes += bytes.len();
                let frames = unpack(&bytes).unwrap_or_else(|error| {
                    LOG.warn(
                        format_args!("unreadable pack: {error}"),
                        logger::Metadata::new(),
                    );
                    Vec::new()
                });
                let mut found = Vec::new();
                // What does not parse is no frame and will never be held.
                for frame in frames.into_iter().filter_map(|b| Frame::parse(b).ok()) {
                    found.push(Found::from(&frame));
                    batch.frames.push(frame);
                }
                batch.files.push((file.id, found));
                if batch.bytes >= BATCH {
                    outcome.added += batch.deliver(log, knowledge, failed).await;
                }
            }
            // Merged away, usually: the next listing shows.
            Err(MailboxError::Gone) => {
                knowledge.forget(&file.id);
                unreadable(knowledge, &file.id, &MailboxError::Gone);
                vanished = true;
            }
            Err(error @ (MailboxError::SignIn | MailboxError::RateLimited(_))) => {
                stopped = Some(error);
                break;
            }
            Err(MailboxError::Offline) => {
                offline += 1;
                unreadable(knowledge, &file.id, &MailboxError::Offline);
                if offline == OFFLINE_IN_A_ROW {
                    stopped = Some(MailboxError::Offline);
                    break;
                }
            }
            // One bad file must not stop the others.
            Err(error) => unreadable(knowledge, &file.id, &error),
        }
    }
    // Also after a failure: what did arrive counts.
    outcome.added += batch.deliver(log, knowledge, failed).await;
    stopped.map_or(Ok(vanished), Err)
}

fn unreadable(knowledge: &mut Knowledge, id: &str, why: &dyn std::fmt::Display) {
    if knowledge.failed(id) {
        LOG.warn(
            format_args!("a file in the mailbox cannot be read, trying on: {why}"),
            logger::Metadata::new(),
        );
    }
}

/// How many frames held, as of now, no listed pack has.
async fn incomplete<L: Log>(log: &L, knowledge: &Knowledge) -> usize {
    let hashes = knowledge.unlisted(&log.all().await);
    // Only what can be had can ever be uploaded.
    parsed(log, hashes).await.len()
}

/// The frames held, parents before children.
async fn parsed<L: Log>(log: &L, hashes: Vec<voult_core::FrameHash>) -> Vec<Frame> {
    if hashes.is_empty() {
        return Vec::new();
    }
    let mut frames: Vec<Frame> = log
        .get(hashes)
        .await
        .into_iter()
        .filter_map(|bytes| Frame::parse(bytes).ok())
        .collect();
    frames.sort_by_key(|f| (f.header().depth, f.hash()));
    frames
}

fn is_own(frame: &Frame, own: &Own) -> bool {
    let header = frame.header();
    // Genesis cannot name the vault that is its own hash.
    let vault = if header.vault_id == VaultId::ZERO {
        VaultId::from(frame.hash())
    } else {
        header.vault_id
    };
    device_tag(&vault, &header.author) == own.device_tag
}

/// Uploads frames in as few packs as they fit, returning the new ids.
async fn put<M: Mailbox>(
    mailbox: &M,
    own: &Own,
    knowledge: &mut Knowledge,
    frames: Vec<Frame>,
) -> Result<Vec<String>, MailboxError> {
    let mut ids = Vec::new();
    for bytes in pack::encode(frames.iter().map(Frame::bytes)) {
        let name = format!(
            "v1.{}.{}.{}.pack",
            own.vault_tag,
            own.device_tag,
            hex::encode(random::<16>()?)
        );
        let inside = unpack(&bytes)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|frame| Frame::parse(frame).ok())
            .map(|frame| frame.hash())
            .collect();
        let id = mailbox.put(&name, bytes).await?;
        knowledge.wrote(&id, inside);
        ids.push(id);
    }
    Ok(ids)
}

async fn merge<M: Mailbox, L: Log>(
    mailbox: &M,
    log: &L,
    own: &Own,
    knowledge: &mut Knowledge,
    packs: &[RemoteFile],
    held: &HashSet<voult_core::FrameHash>,
) -> Result<(), MailboxError> {
    let old = knowledge.merge(packs, &own.device_tag, held);
    if old.is_empty() {
        return Ok(());
    }
    let wanted: HashSet<_> = old
        .iter()
        .flat_map(|f| knowledge.frames(&f.id).unwrap_or_default())
        .copied()
        .collect();
    let frames = parsed(log, wanted.into_iter().collect()).await;
    let written: HashSet<_> = frames.iter().map(Frame::hash).collect();
    let new = put(mailbox, own, knowledge, frames).await?;
    // Delete nothing until the replacement is visible to others.
    let listed: HashSet<String> = mailbox.list().await?.into_iter().map(|f| f.id).collect();
    if !new.iter().all(|id| listed.contains(id)) {
        return Ok(());
    }
    let mut deleted = 0;
    for file in &old {
        let covered = knowledge
            .frames(&file.id)
            .is_some_and(|frames| frames.iter().all(|h| written.contains(h)));
        if covered {
            mailbox.delete(&file.id).await?;
            knowledge.forget(&file.id);
            deleted += 1;
        }
    }
    LOG.log(
        format_args!("merged {deleted} packs into {}", new.len()),
        logger::Metadata::new(),
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    /// Nothing tried yet: no vault is known.
    #[default]
    Starting,
    Syncing,
    /// Every frame held is in a pack listed in the mailbox.
    Synced,
    Offline,
    /// Failing, told to wait, or a file does not download; tried again by
    /// itself.
    Waiting,
    /// The provider has no room.
    Full,
    /// The loop has stopped. The only state that asks for the user.
    SignIn,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// Seconds since 1970 of the last round that ended [`State::Synced`].
    pub synced: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct Wake {
    unlocked: bool,
    now: u64,
}

/// The running loop. It stops when this is dropped.
pub struct Handle {
    wake: watch::Sender<Wake>,
    status: watch::Receiver<Status>,
    task: JoinHandle<()>,
}

impl Handle {
    /// Unlocking also syncs at once.
    pub fn set_unlocked(&self, unlocked: bool) {
        self.wake.send_modify(|wake| {
            wake.now += u64::from(unlocked && !wake.unlocked);
            wake.unlocked = unlocked;
        });
    }

    /// The app got focus, the network changed, or the user asked.
    pub fn now(&self) {
        self.wake.send_modify(|wake| wake.now += 1);
    }

    pub fn status(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts syncing. `saved` is what `save` was last given.
pub fn spawn<M, L>(
    mailbox: Arc<M>,
    log: L,
    peers: watch::Receiver<Peers>,
    saved: &[u8],
    save: impl Fn(Vec<u8>) + Send + 'static,
) -> Handle
where
    M: Mailbox + 'static,
    L: Log,
{
    let (wake, woken) = watch::channel(Wake::default());
    let (report, status) = watch::channel(Status::default());
    let knowledge = Knowledge::decode(saved);
    let task = tokio::spawn(run(mailbox, log, peers, woken, report, knowledge, save));
    Handle { wake, status, task }
}

async fn run<M: Mailbox, L: Log>(
    mailbox: Arc<M>,
    log: L,
    mut peers: watch::Receiver<Peers>,
    mut woken: watch::Receiver<Wake>,
    report: watch::Sender<Status>,
    mut knowledge: Knowledge,
    save: impl Fn(Vec<u8>) + Send,
) {
    let mut grown = peers.borrow().grown;
    let mut known = peers.borrow().own.is_some();
    let mut saved = knowledge.encode();
    let mut backoff = BACKOFF_FIRST;
    // Set by a rate limit: nothing may run before it.
    let mut not_before = Instant::now();
    let mut due = Instant::now();
    let mut failing = false;
    let mut now = woken.borrow().now;
    loop {
        tokio::select! {
            () = sleep_until(due.max(not_before)) => {}
            changed = woken.changed() => {
                if changed.is_err() {
                    return;
                }
                let wake = *woken.borrow_and_update();
                if wake.now != now {
                    now = wake.now;
                    due = Instant::now();
                }
                continue;
            }
            changed = peers.changed() => {
                if changed.is_err() {
                    return;
                }
                let (seen, has_own) = {
                    let peers = peers.borrow_and_update();
                    (peers.grown, peers.own.is_some())
                };
                // The vault becoming known, at the first unlock, starts us.
                if has_own && !known {
                    due = Instant::now();
                }
                known = has_own;
                // Growth does not cut short the wait after an error.
                if seen != grown && !failing {
                    grown = seen;
                    due = due.min(Instant::now() + AFTER_GROWTH);
                    // Said at once, unless it grew by what the mailbox gave us.
                    if report.borrow().state == State::Synced
                        && incomplete(&log, &knowledge).await > 0
                    {
                        report.send_modify(|s| s.state = State::Syncing);
                    }
                }
                continue;
            }
        }
        let unlocked = woken.borrow().unlocked;
        let every = if unlocked {
            EVERY_UNLOCKED
        } else {
            EVERY_LOCKED
        };
        let (own, seen) = {
            let peers = peers.borrow();
            (peers.own.clone(), peers.grown)
        };
        let Some(own) = own else {
            due = Instant::now() + every;
            continue;
        };
        grown = seen;
        // A routine look does not take `Synced` back.
        report.send_if_modified(|s| {
            let show = s.state != State::Synced;
            if show {
                s.state = State::Syncing;
            }
            show
        });
        let result = {
            let mut growth = peers.clone();
            let mut watching = true;
            let mut round = std::pin::pin!(round(&*mailbox, &log, &own, &mut knowledge));
            loop {
                tokio::select! {
                    result = &mut round => break result,
                    // A round can hang on the network for minutes: what is
                    // made meanwhile takes `Synced` back now, not after it.
                    changed = growth.changed(), if watching => {
                        watching = changed.is_ok();
                        if growth.borrow_and_update().grown != seen {
                            report.send_if_modified(|s| {
                                let was = s.state == State::Synced;
                                if was {
                                    s.state = State::Syncing;
                                }
                                was
                            });
                        }
                    }
                }
            }
        };
        let bytes = knowledge.encode();
        if bytes != saved {
            saved = bytes;
            save(saved.clone());
        }

        let was_failing = failing;
        failing = result.is_err();
        let state = match result {
            Ok(outcome) => {
                backoff = BACKOFF_FIRST;
                let next = if outcome.again {
                    AFTER_GROWTH
                } else {
                    outcome
                        .retry
                        .map_or(every, |wait| wait.clamp(AFTER_GROWTH, every))
                };
                due = Instant::now() + next;
                if was_failing {
                    LOG.log("sync works again", logger::Metadata::new());
                }
                if outcome.left > 0 {
                    State::Syncing
                } else if outcome.unread > 0 {
                    // The mailbox may hold what we never got.
                    State::Waiting
                } else {
                    let at = SystemTime::now().duration_since(UNIX_EPOCH);
                    report.send_modify(|s| s.synced = at.ok().map(|at| at.as_secs()));
                    State::Synced
                }
            }
            Err(MailboxError::SignIn) => {
                report.send_modify(|s| s.state = State::SignIn);
                return;
            }
            Err(error) => {
                if !was_failing {
                    LOG.warn(
                        format_args!("sync failed: {error}"),
                        logger::Metadata::new(),
                    );
                }
                let wait = match error {
                    MailboxError::RateLimited(Some(told)) => told.max(WAIT_MIN),
                    _ => backoff,
                };
                due = Instant::now() + wait;
                if matches!(error, MailboxError::RateLimited(_)) {
                    not_before = due;
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                match error {
                    MailboxError::Offline => State::Offline,
                    MailboxError::Full => State::Full,
                    _ => State::Waiting,
                }
            }
        };
        report.send_modify(|s| s.state = state);
    }
}
