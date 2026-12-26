//! The exchange protocol, `voult/sync/1` (DESIGN section 2), over any pair of
//! byte streams. The peer is a current member but not trusted: every message is
//! bounded, and what is queued for it never grows with what it sends.

use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use logger::{Logger, Metadata, VoultContext, VoultLogger};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until};
use voult_core::FrameHash;
use voult_core::pack::{self, MAX_PACK};

use crate::{Log, Peers};

#[cfg(test)]
pub(crate) mod testlog;
#[cfg(test)]
mod tests;

const LOG: VoultLogger = Logger::create(VoultContext::Sync);

/// The largest message on the wire.
const MAX_MESSAGE: usize = MAX_PACK + 1024;
/// 1,000 heads and a sample of older frames is far below this.
const MAX_HAVE: usize = 4096;
/// Hashes remembered per connection. More than any real log holds.
const MAX_KNOWN: usize = 1_000_000;
/// A frame ends in a 64-byte signature, so nothing shorter is one. Dropping
/// those early bounds how many allocations one pack can turn into.
const MIN_FRAME: usize = 64;
/// A `Have` is answered at most this often; the newest one wins meanwhile.
const ANSWER_EVERY: Duration = Duration::from_millis(500);
/// Our own repeated `Have` while frames wait for parents.
const ASK_EVERY: Duration = Duration::from_secs(1);

/// The variant order is part of the wire format.
#[derive(Serialize, Deserialize)]
enum Message<'a> {
    Have(Vec<FrameHash>),
    Frames(#[serde(borrow)] &'a [u8]),
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("connection: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed message: {0}")]
    Malformed(&'static str),
    #[error("what arrived could not be saved")]
    Store,
}

/// Reads `u32 LE length ‖ bytes` messages. Cancel-safe, and the buffer only
/// grows as bytes actually arrive, whatever length is announced.
pub(crate) struct Messages<R> {
    reader: R,
    buffer: Vec<u8>,
    max: usize,
}

impl<R: AsyncRead + Unpin> Messages<R> {
    pub(crate) fn new(reader: R, max: usize) -> Self {
        Self {
            reader,
            buffer: Vec::new(),
            max,
        }
    }

    /// `None` when the stream ends between two messages.
    pub(crate) async fn next(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            if let Some((length, rest)) = self.buffer.split_first_chunk::<4>() {
                let length = u32::from_le_bytes(*length) as usize;
                if length > self.max {
                    return Err(Error::Malformed("too long"));
                }
                if let Some(message) = rest.get(..length) {
                    let message = message.to_vec();
                    self.buffer.drain(..4 + length);
                    self.buffer.shrink_to(64 * 1024);
                    return Ok(Some(message));
                }
            }
            self.buffer.reserve(8 * 1024);
            if self.reader.read_buf(&mut self.buffer).await? == 0 {
                return match self.buffer.is_empty() {
                    true => Ok(None),
                    false => Err(Error::Malformed("cut short")),
                };
            }
        }
    }
}

/// What the reading half tells the writing half. Everything here is a set, a
/// flag or a single slot, so a peer cannot make it queue up work.
#[derive(Default)]
struct Shared {
    /// Frames the peer is known to have: received from it or sent to it.
    known: Mutex<HashSet<FrameHash>>,
    /// Its latest unanswered `Have`.
    have: Mutex<Option<Vec<FrameHash>>>,
    /// Frames of ours wait for parents.
    waiting: AtomicBool,
    wake: Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs one connection until the peer closes it, breaks the protocol, or
/// `allowed` no longer holds. `from` names the peer for the pending limit.
/// `ready` is called once, when the peer's first `Have` has been answered.
pub async fn run<L, R, W>(
    log: &L,
    from: &str,
    reader: R,
    writer: W,
    peers: watch::Receiver<Peers>,
    allowed: impl Fn(&Peers) -> bool,
    ready: impl FnOnce(),
) -> Result<(), Error>
where
    L: Log,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let shared = Shared::default();
    // Both halves run at once: a side that only wrote, or only read, could
    // deadlock with the other when both have a lot to send.
    tokio::select! {
        result = read(log, from, Messages::new(reader, MAX_MESSAGE), &shared) => result,
        result = write(log, writer, peers, allowed, ready, &shared) => result,
    }
}

async fn read<L: Log, R: AsyncRead + Unpin>(
    log: &L,
    from: &str,
    mut messages: Messages<R>,
    shared: &Shared,
) -> Result<(), Error> {
    // Frames this peer has actually sent, to tell news from repetition.
    let mut got = HashSet::new();
    while let Some(bytes) = messages.next().await? {
        // Buffered messages need no waiting, so a flood would otherwise keep
        // the writing half, and the check for a removal, from ever running.
        tokio::task::consume_budget().await;
        match postcard::take_from_bytes::<Message>(&bytes) {
            Ok((Message::Have(hashes), [])) if hashes.len() <= MAX_HAVE => {
                *lock(&shared.have) = Some(hashes);
            }
            Ok((Message::Frames(bytes), [])) => {
                let mut frames = crate::unpack(bytes).map_err(|_| Error::Malformed("pack"))?;
                frames.retain(|frame| frame.len() >= MIN_FRAME);
                let mut fresh = false;
                {
                    // Before `receive`, which makes the log grow: these must
                    // not be sent back.
                    let mut known = lock(&shared.known);
                    for frame in &frames {
                        let hash = FrameHash(Sha256::digest(frame).into());
                        fresh |= got.insert(hash);
                        known.insert(hash);
                    }
                    if known.len() > MAX_KNOWN {
                        return Err(Error::Malformed("too many frames"));
                    }
                }
                let received = log.receive(from.to_owned(), frames).await;
                // They are marked as known to the peer, so only a new
                // connection asks for them again.
                if received.failed {
                    return Err(Error::Store);
                }
                // Asking again over nothing but repetition could go on for ever.
                if received.waiting > 0 && (fresh || received.added > 0) {
                    shared.waiting.store(true, Ordering::Relaxed);
                }
            }
            _ => return Err(Error::Malformed("message")),
        }
        shared.wake.notify_one();
    }
    Ok(())
}

async fn write<L: Log, W: AsyncWrite + Unpin>(
    log: &L,
    mut writer: W,
    mut peers: watch::Receiver<Peers>,
    allowed: impl Fn(&Peers) -> bool,
    ready: impl FnOnce(),
    shared: &Shared,
) -> Result<(), Error> {
    let mut ready = Some(ready);
    let mut watching = true;
    // Growth before the first answer is covered by that answer.
    let mut seen = 0;
    let mut answer_at = Instant::now();
    let mut ask_at = Instant::now() + ASK_EVERY;
    if !allowed(&peers.borrow()) {
        return Ok(());
    }
    send(&mut writer, &Message::Have(log.have().await)).await?;
    loop {
        let grown = {
            let current = peers.borrow_and_update();
            if !allowed(&current) {
                return Ok(());
            }
            current.grown
        };
        let now = Instant::now();
        if now >= ask_at && shared.waiting.swap(false, Ordering::Relaxed) {
            send(&mut writer, &Message::Have(log.have().await)).await?;
            ask_at = now + ASK_EVERY;
            continue;
        }
        let have = match now >= answer_at {
            true => lock(&shared.have).take(),
            false => None,
        };
        let frames = if let Some(theirs) = have {
            answer_at = now + ANSWER_EVERY;
            seen = grown;
            let frames = log.missing(theirs.clone()).await;
            let mut known = lock(&shared.known);
            known.extend(theirs);
            if known.len() > MAX_KNOWN {
                return Err(Error::Malformed("too many frames"));
            }
            Some(frames)
        } else if ready.is_none() && grown != seen {
            seen = grown;
            // Everything admitted that the peer does not have. A frame that
            // still waits for its parent is not counted as sent, so it goes out
            // once it is admitted.
            let known = lock(&shared.known).iter().copied().collect();
            Some(log.missing(known).await)
        } else {
            None
        };
        if let Some(frames) = frames {
            lock(&shared.known).extend(
                frames
                    .iter()
                    .map(|frame| FrameHash(Sha256::digest(frame).into())),
            );
            for pack in pack::encode(frames.iter().map(Vec::as_slice)) {
                // Membership may have changed while the frames were collected.
                if !allowed(&peers.borrow()) {
                    return Ok(());
                }
                send(&mut writer, &Message::Frames(&pack)).await?;
            }
            if let Some(ready) = ready.take() {
                ready();
            }
            continue;
        }
        let have_due = lock(&shared.have).is_some();
        let waiting = shared.waiting.load(Ordering::Relaxed);
        tokio::select! {
            () = shared.wake.notified() => {}
            changed = peers.changed(), if watching => watching = changed.is_ok(),
            () = sleep_until(answer_at), if have_due => {}
            () = sleep_until(ask_at), if waiting => {}
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(writer: &mut W, message: &Message<'_>) -> Result<(), Error> {
    let body = postcard::to_stdvec(message).map_err(|_| Error::Malformed("encoding"))?;
    if body.len() > MAX_MESSAGE {
        LOG.warn("message too large to send", Metadata::new());
        return Err(Error::Malformed("too long"));
    }
    writer.write_all(&(body.len() as u32).to_le_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}
