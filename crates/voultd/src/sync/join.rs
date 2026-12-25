//! The join carriers. Both kinds move the same bytes: the network's stream and
//! the mailbox's small files.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use logger::{Metadata, metadata};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};
use voult_core::crypto::{DeviceKeys, DevicePubs, Key};
use voult_core::frame::{Frame, FrameKind};
use voult_core::member::MemberOp;
use voult_core::{FrameHash, ItemId};
use voult_proto::app::JoinFailure;
use voult_sync::join::{
    Failure, Joiner, JoinerEvent, Output, SessionId, Starts, is_welcome, session_of,
};
use voult_sync::mailbox::{self, AnyMailbox, Knowledge, MailboxError};
use voult_sync::{Peers, lan};

use super::LOG;
use crate::engine::{Carrier as Route, Outgoing, Peer};

pub(super) const OPEN_FOR_MS: u64 = 10 * 60 * 1000;
/// How long the new computer looks and waits (voult-sync DESIGN section 4).
const LIFETIME: Duration = Duration::from_secs(600);
/// How long the inviting side leaves its last files for the other to read.
const LINGER: Duration = Duration::from_secs(60);
/// How long the log is tried to be put into the mailbox for a new computer.
const UPLOAD_FOR: Duration = Duration::from_secs(300);
/// Computers answered at once, per carrier.
const AT_ONCE: usize = 4;
/// How often the mailbox is looked at for a computer that asks to join, locked
/// or not.
const POLL: Duration = Duration::from_secs(60);

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

enum Carrier {
    Network(lan::join::Channel),
    Mailbox(Box<mailbox::join::Channel<AnyMailbox>>),
}

impl Carrier {
    async fn send(&mut self, message: &[u8]) -> bool {
        match self {
            Self::Network(c) => c.send(message).await.is_ok(),
            Self::Mailbox(c) => {
                // A file that could not be written is written again under the
                // same name: the other side reads one of them.
                let mut left = TRIES;
                loop {
                    match c.send(message).await {
                        Ok(()) => return true,
                        Err(why) if again(&why, &mut left) => sleep(RETRY).await,
                        Err(_) => return false,
                    }
                }
            }
        }
    }

    /// Cancel-safe. `None` once nothing more will come.
    async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Network(c) => c.recv().await.ok().flatten(),
            Self::Mailbox(c) => c.recv().await.ok(),
        }
    }

    async fn close(self) {
        match self {
            Self::Network(c) => c.finish().await,
            Self::Mailbox(c) => c.close().await,
        }
    }
}

/// A mailbox call in the middle of a join is made this often: giving up after
/// Allow leaves a computer in the list that never got the vault.
const TRIES: u8 = 4;
const RETRY: Duration = Duration::from_secs(3);

/// Whether to try once more. Signing in again needs the user.
fn again(why: &mailbox::join::JoinError, left: &mut u8) -> bool {
    use mailbox::join::JoinError as E;
    *left = left.saturating_sub(1);
    *left > 0 && matches!(why, E::Mailbox(e) if *e != MailboxError::SignIn)
}

/// Tells the engine that the other side of a session is gone, also when the
/// task is cut short. Not once the engine itself ended it.
struct Lost(Peer, Option<SessionId>);

impl Drop for Lost {
    fn drop(&mut self) {
        if let Some(session) = self.1.take() {
            self.0.post(move |engine| engine.join_dropped(session));
        }
    }
}

// -- the existing computer

/// One computer that asks: its messages go to the engine, the engine's go back.
/// Returns its session if the engine turned it away without an answer, as it
/// does while it is busy with another.
async fn serve(
    peer: Peer,
    mut carrier: Carrier,
    first: Option<Vec<u8>>,
    upload: Option<Upload>,
) -> Option<SessionId> {
    let (out, mut outgoing) = mpsc::unbounded_channel();
    let mailbox = matches!(carrier, Carrier::Mailbox(_));
    let mut route = Some(Route { out, mailbox });
    let mut lost = Lost(peer.clone(), None);
    let mut next = first;
    let mut linger = false;
    let mut turned_away = None;
    loop {
        if let Some(bytes) = next.take() {
            lost.1 = lost.1.or_else(|| session_of(&bytes));
            // The engine keeps the only sender from here on: when it drops it,
            // the session is over.
            let route = route.take();
            peer.post(move |engine| engine.join_message(&bytes, route));
        }
        tokio::select! {
            message = carrier.recv() => match message {
                Some(bytes) => next = Some(bytes),
                None => break,
            },
            reply = outgoing.recv() => match reply {
                Some(Outgoing::Message(message)) => {
                    linger = true;
                    if !carrier.send(&message).await {
                        break;
                    }
                }
                Some(Outgoing::AfterUpload(message)) => {
                    if let Some(upload) = &upload
                        && !upload.run(&peer).await
                    {
                        break;
                    }
                    linger = true;
                    if !carrier.send(&message).await {
                        break;
                    }
                }
                None => {
                    turned_away = lost.1.take().filter(|_| !linger);
                    break;
                }
            },
        }
    }
    drop(lost);
    // Over the mailbox the other side has yet to read what was just sent. Waited
    // for apart, so that the next computer is not kept waiting.
    tokio::spawn(async move {
        if mailbox && linger {
            sleep(LINGER).await;
        }
        carrier.close().await;
    });
    turned_away
}

/// What it takes to put the log into the mailbox.
struct Upload {
    mailbox: Arc<AnyMailbox>,
    peers: watch::Receiver<Peers>,
}

impl Upload {
    /// Repeats rounds until the mailbox holds every frame there is here. Without
    /// that the new computer would get half a log, so nothing is sent.
    async fn run(&self, peer: &Peer) -> bool {
        let Some(own) = self.peers.borrow().own.clone() else {
            return false;
        };
        let mut knowledge = Knowledge::default();
        let deadline = Instant::now() + UPLOAD_FOR;
        let mut failing = false;
        while Instant::now() < deadline {
            match mailbox::round(&*self.mailbox, peer, &own, &mut knowledge).await {
                Ok(outcome) if outcome.left == 0 => return true,
                // Frames of other computers go in the round after the one
                // that saw them missing.
                Ok(_) => sleep(Duration::from_millis(200)).await,
                Err(why) => {
                    if !std::mem::replace(&mut failing, true) {
                        LOG.warn(
                            format!("cannot upload for a new computer: {why}"),
                            Metadata::new(),
                        );
                    }
                    sleep(RETRY).await;
                }
            }
        }
        LOG.warn("gave up uploading for a new computer", Metadata::new());
        false
    }
}

/// The network's computers that are being answered. Kept apart from the
/// announcer: ending **Add on this network**, also by locking, must not cut off
/// a transfer the user allowed. The engine ends all others.
pub(super) type Serving = Arc<Mutex<JoinSet<Option<SessionId>>>>;

pub(super) async fn answer_network(
    peer: Peer,
    mut announcer: lan::join::Announcer,
    serving: Serving,
) {
    while let Some(channel) = announcer.accept().await {
        let Ok(mut serving) = serving.lock() else {
            break;
        };
        while serving.try_join_next().is_some() {}
        if serving.len() < AT_ONCE {
            serving.spawn(serve(peer.clone(), Carrier::Network(channel), None, None));
        }
    }
    peer.post(|engine| engine.report_joinable(None));
}

/// Looks for join requests in the mailbox: each time `look` counts up, and at
/// the sync pace otherwise. The computers being answered end with this task.
pub(super) async fn answer_mailbox(
    peer: Peer,
    peers: watch::Receiver<Peers>,
    mailbox: Arc<AnyMailbox>,
    answered: Arc<Mutex<HashSet<mailbox::join::Session>>>,
    mut look: watch::Receiver<u64>,
) {
    let mut serving: JoinSet<Option<SessionId>> = JoinSet::new();
    // Looked at again once another one has ended: the user of a new computer
    // that stopped and asked a second time must not wait for nothing.
    let mut turned_away = Vec::new();
    let look_again = |turned_away: &mut Vec<SessionId>| {
        if let Ok(mut answered) = answered.lock() {
            for session in turned_away.drain(..) {
                answered.remove(&session);
            }
        }
    };
    loop {
        while let Some(ended) = serving.try_join_next() {
            match ended {
                Ok(Some(session)) => turned_away.push(session),
                _ => look_again(&mut turned_away),
            }
        }
        let tag = peers.borrow().own.as_ref().map(|o| o.vault_tag.clone());
        // A request not looked at is not marked answered, and waits.
        if let Some(tag) = tag.filter(|_| serving.len() < AT_ONCE) {
            let mut seen = answered.lock().map(|a| a.clone()).unwrap_or_default();
            match mailbox::join::answer(mailbox.clone(), &tag, &mut seen).await {
                Ok(found) => {
                    if let Ok(mut answered) = answered.lock() {
                        answered.extend(seen);
                    }
                    if let Some((hello, channel)) = found {
                        let upload = Upload {
                            mailbox: mailbox.clone(),
                            peers: peers.clone(),
                        };
                        let carrier = Carrier::Mailbox(Box::new(channel));
                        serving.spawn(serve(peer.clone(), carrier, Some(hello), Some(upload)));
                        continue;
                    }
                }
                Err(why) => LOG.debug(
                    format!("cannot look for join requests: {why}"),
                    Metadata::new(),
                ),
            }
        }
        tokio::select! {
            changed = look.changed() => if changed.is_err() {
                return;
            },
            Some(ended) = serving.join_next() => match ended {
                Ok(Some(session)) => turned_away.push(session),
                _ => look_again(&mut turned_away),
            },
            () = sleep(POLL) => look_again(&mut turned_away),
        }
    }
}

// -- the new computer

pub(super) enum Source {
    /// Whether the local network may be used at all.
    Network(bool),
    Mailbox(Arc<AnyMailbox>),
}

/// Runs one attempt to join. It is cancelled by dropping the sender of
/// `cancelled`; the carrier is then closed, so that the other computer notices
/// at once and does not wait for silence.
pub(super) async fn request(
    peer: Peer,
    attempt: u64,
    device: DeviceKeys,
    name: String,
    source: Option<Source>,
    confirmed: watch::Receiver<bool>,
    cancelled: oneshot::Receiver<()>,
) {
    let mut carrier = None;
    let asked = async {
        match source {
            Some(source) => ask(
                &peer,
                attempt,
                device,
                &name,
                source,
                confirmed,
                &mut carrier,
            )
            .await
            .err(),
            None => Some(JoinFailure::Offline),
        }
    };
    let reason = tokio::select! {
        reason = asked => reason,
        _ = cancelled => None,
    };
    if let Some(carrier) = carrier {
        carrier.close().await;
    }
    if let Some(reason) = reason {
        peer.post(move |engine| engine.joining_failed(attempt, reason));
    }
}

fn mailbox_failure(error: &mailbox::join::JoinError) -> JoinFailure {
    use mailbox::join::JoinError as E;
    match error {
        E::NoVault => JoinFailure::NoVaultFound,
        E::Expired => JoinFailure::Expired,
        E::TooManyVaults => JoinFailure::Mismatch,
        E::Mailbox(MailboxError::Offline | MailboxError::SignIn) => JoinFailure::Offline,
        E::Mailbox(_) => JoinFailure::Offline,
    }
}

async fn ask(
    peer: &Peer,
    attempt: u64,
    device: DeviceKeys,
    name: &str,
    source: Source,
    mut confirmed: watch::Receiver<bool>,
    // The open carrier, for the caller to close, however this ends.
    slot: &mut Option<Carrier>,
) -> Result<(), JoinFailure> {
    let deadline = Instant::now() + LIFETIME;
    let mut finder = match &source {
        Source::Network(allowed) => {
            let interfaces = if *allowed {
                lan::interfaces().await
            } else {
                Vec::new()
            };
            let finder = lan::join::find(interfaces).await;
            Some(finder.map_err(|_| JoinFailure::Offline)?)
        }
        Source::Mailbox(_) => None,
    };
    let mut starts = Starts::pressed();
    loop {
        let session: SessionId = ItemId::random().0;
        let found = match (&source, &mut finder) {
            (Source::Mailbox(mailbox), _) => Carrier::Mailbox(Box::new(
                mailbox::join::start(mailbox.clone(), session)
                    .await
                    .map_err(|e| mailbox_failure(&e))?,
            )),
            (_, Some(finder)) => Carrier::Network(
                timeout_at(deadline, finder.next())
                    .await
                    .ok()
                    .flatten()
                    .ok_or(JoinFailure::NoVaultFound)?,
            ),
            (_, None) => return Err(JoinFailure::Offline),
        };
        let carrier = slot.insert(found);
        let network = finder.is_some();
        let (mut joiner, hello) = starts
            .start(
                device.clone(),
                name,
                session,
                *Key::random().expose(),
                now_ms(),
            )
            .ok_or(JoinFailure::NoVaultFound)?;
        if !carrier.send(&hello).await {
            if network {
                continue;
            }
            return Err(JoinFailure::Offline);
        }
        let pubs = device.pubs();
        let session = run_session(
            peer,
            attempt,
            &pubs,
            &mut joiner,
            carrier,
            deadline,
            &mut confirmed,
        );
        match session.await {
            Ok(true) => return Ok(()),
            // Closed before answering: busy, or not really there.
            Ok(false) if network => {
                LOG.log(
                    "a computer did not answer the join request",
                    metadata! { "attempt" => attempt },
                );
            }
            Ok(false) => return Err(JoinFailure::Expired),
            Err(reason) => return Err(reason),
        }
    }
}

/// `frames` if they hold the change that adds `device`, and everything it is
/// built on: the log as the other computer had it. `None` if part is missing.
fn whole(frames: Vec<Vec<u8>>, device: &DevicePubs) -> Option<Vec<Vec<u8>>> {
    let frames: HashMap<FrameHash, Frame> = frames
        .into_iter()
        .filter_map(|bytes| Frame::parse(bytes).ok())
        .map(|frame| (frame.hash(), frame))
        .collect();
    let adds = |frame: &&Frame| {
        frame.header().kind == FrameKind::Member
            && matches!(
                MemberOp::decode(frame.body()),
                Some(MemberOp::Add { device: added, .. }) if added == *device
            )
    };
    let mut wanted = vec![frames.values().find(adds)?.hash()];
    let mut seen = HashSet::new();
    while let Some(hash) = wanted.pop() {
        if seen.insert(hash) {
            wanted.extend(&frames.get(&hash)?.header().parents);
        }
    }
    Some(frames.into_values().map(Frame::into_bytes).collect())
}

/// `true` once the vault arrived; `false` if the other side went before a
/// number was shown.
async fn run_session(
    peer: &Peer,
    attempt: u64,
    device: &DevicePubs,
    joiner: &mut Joiner,
    carrier: &mut Carrier,
    deadline: Instant,
    confirmed: &mut watch::Receiver<bool>,
) -> Result<bool, JoinFailure> {
    let (mut shown, mut said_yes, mut gone) = (false, false, false);
    loop {
        // The other side closes once it has sent everything, maybe before the
        // user here has compared the numbers.
        if gone && said_yes {
            return Err(JoinFailure::Expired);
        }
        let out = tokio::select! {
            bytes = timeout_at(deadline, carrier.recv()), if !gone => match bytes {
                Err(_) => return Err(JoinFailure::Expired),
                Ok(None) if !shown => return Ok(false),
                Ok(None) => {
                    gone = true;
                    continue;
                }
                Ok(Some(bytes)) => {
                    // Over the mailbox the log travels as packs, ahead of the
                    // Welcome.
                    let mut out = Output::default();
                    // The only message that needs the packs.
                    if shown
                        && is_welcome(&bytes)
                        && let Carrier::Mailbox(channel) = carrier
                    {
                        let (mut left, mut partial) = (TRIES, 0);
                        let frames = loop {
                            match channel.frames().await {
                                // A pack that did not download was left out.
                                // Each was tried several times already.
                                Ok(frames) => match whole(frames, device) {
                                    Some(frames) => break frames,
                                    None if partial == 0 => partial += 1,
                                    None => {
                                        LOG.warn(
                                            "could not read the whole vault from the mailbox",
                                            Metadata::new(),
                                        );
                                        return Err(JoinFailure::Offline);
                                    }
                                },
                                Err(why) if again(&why, &mut left) => {}
                                Err(why) => return Err(mailbox_failure(&why)),
                            }
                            sleep(RETRY).await;
                        };
                        out = joiner.add_frames(frames, now_ms());
                    }
                    let received = joiner.receive(&bytes, now_ms());
                    out.events.extend(received.events);
                    out.send.extend(received.send);
                    out
                }
            },
            yes = async { confirmed.wait_for(|yes| *yes).await.map(drop) }, if shown && !said_yes => {
                if yes.is_err() {
                    return Err(JoinFailure::Expired);
                }
                said_yes = true;
                joiner.confirm(now_ms())
            }
            () = tokio::time::sleep_until(deadline) => return Err(JoinFailure::Expired),
        };
        for event in out.events {
            match event {
                JoinerEvent::Compare { number } => {
                    shown = true;
                    peer.post(move |engine| engine.joining_compare(attempt, number));
                }
                JoinerEvent::Welcomed(vault) => {
                    peer.post(move |engine| engine.joining_welcomed(attempt, vault));
                    return Ok(true);
                }
                JoinerEvent::Failed(failure) => {
                    return Err(match failure {
                        Failure::Refused => JoinFailure::Refused,
                        Failure::Expired => JoinFailure::Expired,
                        Failure::Mismatch => JoinFailure::Mismatch,
                    });
                }
            }
        }
        for message in out.send {
            if !carrier.send(&message).await {
                return Err(JoinFailure::Offline);
            }
        }
    }
}
