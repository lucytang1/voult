//! Carries joining messages as small files (DESIGN section 4). It looks no
//! further into them than their session, to pass over junk: the state machines
//! that make and check them are elsewhere.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::{Instant, sleep, timeout_at};
use voult_core::frame::Frame;
use voult_core::pack;

use super::{LOG, Mailbox, MailboxError, RemoteFile, is_hex, pack_name};
use crate::join::session_of;
use crate::unpack;

/// Both sides look this often.
const EVERY: Duration = Duration::from_secs(3);
const LIFETIME: Duration = Duration::from_secs(600);
/// The new computer shows this often that it is still there.
const BEAT: Duration = Duration::from_secs(10);
/// Without a sign for this long it has gone. Below a minute, the pace at which
/// requests are looked for, so a dead one holds up others no longer than that.
const DEAD: Duration = Duration::from_secs(40);
/// Tries of one call on a failing network, this far apart.
const TRIES: u8 = 3;
const RETRY: Duration = Duration::from_secs(3);
/// Join files older than this are deleted by whoever sees them.
const STALE: u64 = 3600;
const MAX_MESSAGE: usize = 64 * 1024;
/// Messages one side may send in a session.
const MAX_MESSAGES: u8 = 16;
const MAX_VAULTS: usize = 3;
/// Listings while the new computer reads the log and packs vanish under it.
const LISTINGS: u8 = 3;
const OFFLINE_IN_A_ROW: u8 = 4;
/// Hello is 50 bytes. Anything much larger is not a request.
const MAX_REQUEST: u64 = 1024;
/// Files read in one look for a message, so that junk costs a bounded amount
/// and is got past in the looks that follow.
const MAX_READS: usize = 64;
/// Ids of files that were not the message they were named as, so they are not
/// read again.
const MAX_REJECTED: usize = 10_000;
/// Most bytes of frames the new computer collects.
const MAX_LOG: u64 = 256 * 1024 * 1024;

pub type Session = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JoinError {
    #[error("no Voult vault in this account")]
    NoVault,
    #[error("too many vaults in this account")]
    TooManyVaults,
    #[error("the request expired")]
    Expired,
    #[error(transparent)]
    Mailbox(#[from] MailboxError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    New,
    Existing,
}

impl Side {
    fn letter(self) -> char {
        match self {
            Self::New => 'n',
            Self::Existing => 'e',
        }
    }
}

/// `v1.<vault tag>.join.<session>.<n|e|a><counter>`: messages of the new and
/// the existing computer, and the new one's signs of life.
fn parse(name: &str) -> Option<(&str, Session, char, u8)> {
    let mut parts = name.strip_prefix("v1.")?.split('.');
    let (vault, kind) = (parts.next()?, parts.next()?);
    let (session, last) = (parts.next()?, parts.next()?);
    if parts.next().is_some() || kind != "join" || !is_hex(vault, 16) || !is_hex(session, 32) {
        return None;
    }
    let mut id = [0; 16];
    hex::decode_to_slice(session, &mut id).ok()?;
    let side = last
        .chars()
        .next()
        .filter(|c| matches!(c, 'n' | 'e' | 'a'))?;
    let counter = last.get(1..)?.parse().ok()?;
    Some((vault, id, side, counter))
}

/// Stands for a junk file among the answered sessions, which are random, so
/// that it is not read again. Its session stays open: anybody can see the id in
/// a file name and put junk under it.
fn junk(file: &RemoteFile) -> Session {
    let mut key = [0; 16];
    key.copy_from_slice(&Sha256::digest(file.id.as_bytes())[..16]);
    key
}

/// "Now" by the provider's clock: the newest time it lists. The local clock may
/// be anything.
fn clock(listing: &[RemoteFile]) -> u64 {
    listing.iter().filter_map(|f| f.modified).max().unwrap_or(0)
}

fn age(file: &RemoteFile, now: u64) -> u64 {
    file.modified.map_or(0, |at| now.saturating_sub(at))
}

fn transient(error: &MailboxError) -> bool {
    !matches!(error, MailboxError::SignIn | MailboxError::Gone)
}

/// Makes a call again while the network fails it.
async fn retry<T, F>(mut call: impl FnMut() -> F) -> Result<T, MailboxError>
where
    F: Future<Output = Result<T, MailboxError>>,
{
    for _ in 1..TRIES {
        match call().await {
            Err(error) if transient(&error) => {
                let told = match error {
                    MailboxError::RateLimited(wait) => wait,
                    _ => None,
                };
                sleep(told.map_or(RETRY, |w| w.clamp(RETRY, DEAD))).await;
            }
            done => return done,
        }
    }
    call().await
}

/// Deletes what abandoned sessions left. Failures wait for the next round.
pub(super) async fn sweep<M: Mailbox>(mailbox: &M, listing: &[RemoteFile]) {
    let now = clock(listing);
    let stale = listing
        .iter()
        .filter(|f| parse(&f.name).is_some() && age(f, now) > STALE);
    for file in stale.take(100) {
        if mailbox.delete(&file.id).await.is_err() {
            break;
        }
    }
}

/// What a look for the other side's next message found.
enum Look {
    Message(Vec<u8>),
    Nothing,
    /// The new computer has given up or stopped.
    Left,
}

/// One side of one session.
pub struct Channel<M> {
    mailbox: Arc<M>,
    side: Side,
    session: Session,
    /// The vaults asked. One once somebody answered.
    tags: Vec<String>,
    sent: u8,
    received: u8,
    files: Vec<String>,
    deadline: Instant,
    rejected: HashSet<String>,
    /// The new computer: signs of life written, the last of them, and when the
    /// next is due.
    beats: u8,
    beat: Vec<String>,
    next_beat: Instant,
    /// The existing computer: the latest sign of life seen, and when.
    heard: (u8, Instant),
}

/// The new computer: finds the vaults in the account. The first `send` asks
/// each of them.
pub async fn start<M: Mailbox>(mailbox: Arc<M>, session: Session) -> Result<Channel<M>, JoinError> {
    let tags: BTreeSet<String> = retry(|| mailbox.list())
        .await?
        .iter()
        .filter_map(|f| pack_name(&f.name))
        .map(|(vault, _)| vault.to_owned())
        .collect();
    match tags.len() {
        0 => Err(JoinError::NoVault),
        n if n > MAX_VAULTS => Err(JoinError::TooManyVaults),
        _ => Ok(Channel::new(
            mailbox,
            Side::New,
            session,
            tags.into_iter().collect(),
        )),
    }
}

/// An existing computer: looks once for a request it has not answered. Returns
/// its first message and the channel to answer on. `answered` belongs to the
/// caller and lasts as long as the process.
pub async fn answer<M: Mailbox>(
    mailbox: Arc<M>,
    vault_tag: &str,
    answered: &mut HashSet<Session>,
) -> Result<Option<(Vec<u8>, Channel<M>)>, JoinError> {
    let listing = mailbox.list().await?;
    sweep(&*mailbox, &listing).await;
    let now = clock(&listing);
    // When each session's new computer last wrote something.
    let mut heard = BTreeMap::new();
    let mut requests = Vec::new();
    for file in &listing {
        let Some((vault, session, side, counter)) = parse(&file.name) else {
            continue;
        };
        if vault != vault_tag || side == 'e' {
            continue;
        }
        let at: &mut u64 = heard.entry(session).or_default();
        *at = (*at).max(file.modified.unwrap_or(now));
        if side == 'n'
            && counter == 0
            && file.size <= MAX_REQUEST
            && age(file, now) <= LIFETIME.as_secs()
            && !answered.contains(&session)
            && !answered.contains(&junk(file))
        {
            requests.push((session, file));
        }
    }
    // One that stopped showing signs of life is not answered at all. Of the
    // others the liveliest comes first.
    requests.retain(|(session, _)| now.saturating_sub(heard[session]) <= DEAD.as_secs());
    requests.sort_by_key(|(session, _)| std::cmp::Reverse(heard[session]));
    let mut failed = None;
    let mut found = None;
    for (session, file) in requests.into_iter().take(MAX_READS) {
        // A second copy of the request just taken.
        if answered.contains(&session) {
            continue;
        }
        match mailbox.get(&file.id).await {
            // Junk under a request's name is passed over here, so that it does
            // not take the place of one that is real.
            Ok(hello) if session_of(&hello) == Some(session) => {
                answered.insert(session);
                found = Some((hello, session));
                break;
            }
            Ok(_) => {
                answered.insert(junk(file));
            }
            Err(MailboxError::Gone) => {}
            // One that cannot be read must not stand in the way of the rest.
            Err(error @ (MailboxError::Other(_) | MailboxError::Offline)) => failed = Some(error),
            Err(error) => return Err(error.into()),
        }
    }
    let Some((hello, session)) = found else {
        return failed.map_or(Ok(None), |error| Err(error.into()));
    };
    LOG.log("a computer asks to join", logger::Metadata::new());
    let mut channel = Channel::new(mailbox, Side::Existing, session, vec![vault_tag.to_owned()]);
    channel.received = 1;
    Ok(Some((hello, channel)))
}

impl<M: Mailbox> Channel<M> {
    fn new(mailbox: Arc<M>, side: Side, session: Session, tags: Vec<String>) -> Self {
        Self {
            mailbox,
            side,
            session,
            tags,
            sent: 0,
            received: 0,
            files: Vec::new(),
            deadline: Instant::now() + LIFETIME,
            rejected: HashSet::new(),
            beats: 0,
            beat: Vec::new(),
            next_beat: Instant::now() + BEAT,
            heard: (0, Instant::now()),
        }
    }

    pub async fn send(&mut self, message: &[u8]) -> Result<(), JoinError> {
        if self.sent >= MAX_MESSAGES || message.len() > MAX_MESSAGE {
            return Err(MailboxError::Other("join message limit".into()).into());
        }
        for tag in &self.tags {
            let name = format!(
                "v1.{tag}.join.{}.{}{}",
                hex::encode(self.session),
                self.side.letter(),
                self.sent
            );
            let id = self.mailbox.put(&name, message.to_vec()).await?;
            self.files.push(id);
        }
        self.sent += 1;
        Ok(())
    }

    /// Waits for the other side's next message until the session expires. The
    /// new computer shows that it is there only while it waits here, and the
    /// existing one gets [`JoinError::Expired`] once it has gone.
    pub async fn recv(&mut self) -> Result<Vec<u8>, JoinError> {
        let deadline = self.deadline;
        timeout_at(deadline, self.wait())
            .await
            .map_err(|_| JoinError::Expired)?
    }

    async fn wait(&mut self) -> Result<Vec<u8>, JoinError> {
        let other = match self.side {
            Side::New => 'e',
            Side::Existing => 'n',
        };
        loop {
            if self.side == Side::New && Instant::now() >= self.next_beat {
                self.beat().await;
            }
            match self.look(other).await {
                Ok(Look::Message(message)) => return Ok(message),
                Ok(Look::Left) => return Err(JoinError::Expired),
                Err(MailboxError::SignIn) => return Err(MailboxError::SignIn.into()),
                Err(MailboxError::RateLimited(wait)) => {
                    sleep(wait.unwrap_or(EVERY).max(EVERY)).await
                }
                // Also a server error: one in ten minutes of looking must not
                // end the session, and the deadline ends one that keeps on.
                Ok(Look::Nothing) | Err(_) => sleep(EVERY).await,
            }
        }
    }

    /// Writes the next sign of life and takes away the last. A failure is left
    /// to the next one.
    async fn beat(&mut self) {
        self.next_beat = Instant::now() + BEAT;
        self.beats = self.beats.saturating_add(1);
        let last = std::mem::take(&mut self.beat);
        for tag in &self.tags {
            let name = format!(
                "v1.{tag}.join.{}.a{}",
                hex::encode(self.session),
                self.beats
            );
            if let Ok(id) = self.mailbox.put(&name, Vec::new()).await {
                self.beat.push(id);
            }
        }
        for id in last {
            if self.mailbox.delete(&id).await.is_err() {
                break;
            }
        }
    }

    async fn look(&mut self, other: char) -> Result<Look, MailboxError> {
        let mut present = false;
        let mut reads = 0;
        for file in self.mailbox.list().await? {
            let Some((vault, session, side, counter)) = parse(&file.name) else {
                continue;
            };
            if session != self.session || !self.tags.iter().any(|t| t == vault) {
                continue;
            }
            present |= matches!(side, 'n' | 'a');
            if side == 'a' && counter > self.heard.0 {
                self.heard = (counter, Instant::now());
            }
            if side == other
                && counter == self.received
                && file.size <= MAX_MESSAGE as u64
                && reads < MAX_READS
                && !self.rejected.contains(&file.id)
            {
                reads += 1;
                let vault = vault.to_owned();
                let message = match self.mailbox.get(&file.id).await {
                    Ok(message) => message,
                    Err(MailboxError::Gone) => continue,
                    Err(error) => return Err(error),
                };
                // Anybody who writes to the folder can put a file under this
                // name. Whether the message is genuine is for the number.
                if message.len() > MAX_MESSAGE || session_of(&message) != Some(self.session) {
                    if self.rejected.len() < MAX_REJECTED {
                        self.rejected.insert(file.id);
                    }
                    continue;
                }
                self.tags = vec![vault];
                self.received += 1;
                // A message is a sign of life too.
                self.heard.1 = Instant::now();
                return Ok(Look::Message(message));
            }
        }
        // More to read: say nothing about the other side yet.
        if reads == MAX_READS {
            return Ok(Look::Nothing);
        }
        if self.side == Side::Existing && (!present || self.heard.1.elapsed() >= DEAD) {
            LOG.log(
                "the computer asking to join has gone",
                logger::Metadata::new(),
            );
            return Ok(Look::Left);
        }
        Ok(Look::Nothing)
    }

    /// Every frame in the answering vault's packs, for the new computer to check
    /// after `Welcome`. Call once somebody has answered.
    pub async fn frames(&self) -> Result<Vec<Vec<u8>>, JoinError> {
        let [tag] = self.tags.as_slice() else {
            return Err(MailboxError::Other("nobody has answered".into()).into());
        };
        // Files that do not download are left out: what the new computer
        // needs of the log is checked against `Welcome`, and the rest syncs.
        let mut unreadable = HashSet::new();
        let mut offline = 0;
        'listing: for attempt in 1..=LISTINGS {
            let mut frames = Vec::new();
            let mut seen = HashSet::new();
            let mut total = 0;
            for file in retry(|| self.mailbox.list()).await? {
                if pack_name(&file.name).is_none_or(|(vault, _)| vault != tag)
                    || file.size > pack::MAX_PACK as u64
                    || unreadable.contains(&file.id)
                {
                    continue;
                }
                let whole = || async {
                    let bytes = self.mailbox.get(&file.id).await?;
                    match (bytes.len() as u64) < file.size {
                        true => Err(MailboxError::Other("a pack arrived cut short".into())),
                        false => Ok(bytes),
                    }
                };
                let bytes = match retry(whole).await {
                    Ok(bytes) => bytes,
                    // Merged away: the replacement is in a newer listing.
                    Err(MailboxError::Gone) if attempt < LISTINGS => continue 'listing,
                    Err(error @ (MailboxError::SignIn | MailboxError::RateLimited(_))) => {
                        return Err(error.into());
                    }
                    Err(error) => {
                        offline = match error {
                            MailboxError::Offline => offline + 1,
                            _ => 0,
                        };
                        if offline == OFFLINE_IN_A_ROW {
                            return Err(error.into());
                        }
                        LOG.warn(
                            format_args!("leaving out a pack: {error}"),
                            logger::Metadata::new(),
                        );
                        unreadable.insert(file.id.clone());
                        continue;
                    }
                };
                offline = 0;
                // Only frames, each once: a pack of millions of tiny slices,
                // or the same one over and over, must not fill memory.
                for bytes in unpack(&bytes).unwrap_or_default() {
                    let Ok(frame) = Frame::parse(bytes) else {
                        continue;
                    };
                    if !seen.insert(frame.hash()) {
                        continue;
                    }
                    total += frame.bytes().len() as u64;
                    if total > MAX_LOG {
                        return Err(MailboxError::Other("the vault is too large".into()).into());
                    }
                    frames.push(frame.into_bytes());
                }
            }
            return Ok(frames);
        }
        // Not reached: the last listing skips what is gone.
        Err(MailboxError::Gone.into())
    }

    /// Deletes this side's files. What cannot be deleted goes when stale.
    pub async fn close(self) {
        let own = |side| match self.side {
            Side::New => matches!(side, 'n' | 'a'),
            Side::Existing => side == 'e',
        };
        let mut ids: BTreeSet<String> = self.files.iter().chain(&self.beat).cloned().collect();
        // Also those whose writing seemed to fail and did not.
        if let Ok(listing) = self.mailbox.list().await {
            ids.extend(listing.into_iter().filter_map(|file| {
                let (_, session, side, _) = parse(&file.name)?;
                (session == self.session && own(side)).then_some(file.id)
            }));
        }
        for id in ids.iter().take(2 * usize::from(u8::MAX)) {
            // One failure must not leave the rest behind.
            let _ = self.mailbox.delete(id).await;
        }
    }
}
