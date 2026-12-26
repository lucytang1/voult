//! Adding a computer (DESIGN section 4): the state machines of the existing
//! computer, [`Inviter`] (E), and the new one, [`Joiner`] (N).
//!
//! They do no I/O. A carrier hands in the bytes it received, the time in
//! milliseconds (one clock throughout) and fresh random bytes, and sends what
//! comes back. Everything received is hostile; what does not fit is ignored.

use std::collections::{HashSet, VecDeque};

use logger::{Logger, Metadata, VoultContext, VoultLogger};
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use voult_core::crypto::{DeviceKeys, DevicePubs};
use voult_core::frame::{Frame, FrameKind};
use voult_core::graph::Graph;
use voult_core::items::normalize_name;
use voult_core::member::MemberOp;
use voult_core::pack::MAX_PACK;
use voult_core::vault::{Vault, receive_into};
use voult_core::{FrameHash, VaultId};

const LOG: VoultLogger = Logger::create(VoultContext::Join);

pub const VERSION: u8 = 1;
/// How long a session lives, and how long E stays silent after three failures.
pub const SESSION_MS: u64 = 10 * 60 * 1000;
pub const PAUSE_MS: u64 = 10 * 60 * 1000;
const MAX_FAILURES: u8 = 3;
/// Hello and Reveal, the only messages E reads, are far smaller.
const MAX_REQUEST: usize = 1024;
/// The largest message a carrier has to accept.
pub const MAX_MESSAGE: usize = MAX_PACK + 1024;
/// What N buffers of a log before giving up.
const MAX_WELCOME_BYTES: usize = 128 * 1024 * 1024;
const MAX_WELCOME_FRAMES: usize = 200_000;
/// Old session ids E remembers, so that replayed Hellos are not answered.
const REMEMBERED: usize = 64;

pub type SessionId = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    Declined,
    Expired,
}

/// The variant order is part of the wire format.
#[derive(Serialize, Deserialize)]
enum Message {
    Hello {
        version: u8,
        session: SessionId,
        commitment: [u8; 32],
    },
    Reply {
        session: SessionId,
        vault_id: VaultId,
        e_pubs: DevicePubs,
        r_e: [u8; 32],
    },
    Reveal {
        session: SessionId,
        n_pubs: DevicePubs,
        n_name: String,
        r_n: [u8; 32],
    },
    Welcome {
        session: SessionId,
        #[serde(deserialize_with = "bounded")]
        frames: Vec<Vec<u8>>,
        last: bool,
    },
    Refused {
        session: SessionId,
        reason: Reason,
    },
}

/// At most [`MAX_WELCOME_FRAMES`] frames: millions of empty ones fit into one
/// message and would take many times its size once decoded.
fn bounded<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error> {
    struct Frames;
    impl<'de> Visitor<'de> for Frames {
        type Value = Vec<Vec<u8>>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a list of frames")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut frames = Vec::new();
            while let Some(frame) = seq.next_element()? {
                if frames.len() == MAX_WELCOME_FRAMES {
                    return Err(A::Error::custom("too many frames"));
                }
                frames.push(frame);
            }
            Ok(frames)
        }
    }
    deserializer.deserialize_seq(Frames)
}

impl Message {
    fn session(&self) -> SessionId {
        match self {
            Self::Hello { session, .. }
            | Self::Reply { session, .. }
            | Self::Reveal { session, .. }
            | Self::Welcome { session, .. }
            | Self::Refused { session, .. } => *session,
        }
    }

    fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("join messages always serialise")
    }

    /// Reads only what [`Self::encode`] writes. postcard also takes longer
    /// forms of a number, and the join number covers the bytes while the
    /// commitment covers the values: with a choice of forms, whoever holds the
    /// Reply could pick a Reveal that gives the number they need.
    fn decode(bytes: &[u8], max: usize) -> Option<Self> {
        if bytes.len() > max {
            return None;
        }
        let message: Self = postcard::from_bytes(bytes).ok()?;
        (message.encode() == bytes).then_some(message)
    }
}

/// The session a message belongs to, for carriers that route or name files by it.
pub fn session_of(bytes: &[u8]) -> Option<SessionId> {
    Message::decode(bytes, MAX_MESSAGE).map(|m| m.session())
}

/// Whether this is a `Welcome`. Over the mailbox the log comes apart from it, as
/// packs, and has to be handed over first.
pub fn is_welcome(bytes: &[u8]) -> bool {
    matches!(
        Message::decode(bytes, MAX_MESSAGE),
        Some(Message::Welcome { .. })
    )
}

fn commitment(session: &SessionId, pubs: &DevicePubs, name: &str, r_n: &[u8; 32]) -> [u8; 32] {
    Sha256::new_with_prefix("voult/1/join-commit")
        .chain_update(session)
        .chain_update(pubs.sign)
        .chain_update(pubs.kem)
        .chain_update(pubs.net)
        .chain_update((name.len() as u32).to_le_bytes())
        .chain_update(name)
        .chain_update(r_n)
        .finalize()
        .into()
}

/// Six digits over the three messages exactly as they were sent.
fn number(hello: &[u8], reply: &[u8], reveal: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::new_with_prefix("voult/1/join-number")
        .chain_update(hello)
        .chain_update(reply)
        .chain_update(reveal)
        .finalize()
        .into();
    let mut first = [0; 8];
    first.copy_from_slice(&digest[..8]);
    format!("{:06}", u64::from_be_bytes(first) % 1_000_000)
}

/// Messages to send, then events for the caller.
pub struct Output<E> {
    pub send: Vec<Vec<u8>>,
    pub events: Vec<E>,
}

impl<E> Default for Output<E> {
    fn default() -> Self {
        Self {
            send: Vec::new(),
            events: Vec::new(),
        }
    }
}

// -- E, the existing computer -----------------------------------------------

/// What E says about itself. Only an unlocked computer passes it in.
#[derive(Clone, Copy)]
pub struct Identity {
    pub vault_id: VaultId,
    pub pubs: DevicePubs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InviterEvent {
    /// A computer asked while this one is locked. Notify the user once.
    Locked,
    /// Ask the user whether the other computer shows this number.
    Compare {
        session: SessionId,
        device_name: String,
        number: String,
        expires_ms: u64,
    },
    /// Withdraw any prompt or notification for this session.
    Gone { session: SessionId },
}

/// The computer to add once the user allowed it.
#[derive(Debug, PartialEq, Eq)]
pub struct NewDevice {
    pub pubs: DevicePubs,
    pub name: String,
}

enum Stage {
    /// A Hello that arrived while locked.
    Locked {
        hello: Vec<u8>,
        commitment: [u8; 32],
    },
    Replied {
        hello: Vec<u8>,
        reply: Vec<u8>,
        commitment: [u8; 32],
    },
    Asking(NewDevice),
    Allowed,
}

struct Session {
    id: SessionId,
    expires: u64,
    /// The user was told about it while locked.
    notified: bool,
    stage: Stage,
}

/// Keep one for as long as the process runs: it counts the failed attempts.
/// It serves one session at a time.
#[derive(Default)]
pub struct Inviter {
    session: Option<Session>,
    failures: u8,
    paused_until: u64,
    notify_after: u64,
    answered: VecDeque<SessionId>,
}

type EOut = Output<InviterEvent>;

impl Inviter {
    pub fn new() -> Self {
        Self::default()
    }

    /// `me` is `None` while locked. `r_e` must be fresh random bytes each call.
    pub fn receive(
        &mut self,
        bytes: &[u8],
        me: Option<&Identity>,
        r_e: [u8; 32],
        now: u64,
    ) -> EOut {
        let mut out = self.tick(now);
        match Message::decode(bytes, MAX_REQUEST) {
            Some(Message::Hello {
                version: VERSION,
                session: id,
                commitment,
            }) => {
                if self.session.is_some() || now < self.paused_until || self.answered.contains(&id)
                {
                    return out;
                }
                self.session = Some(Session {
                    id,
                    expires: now.saturating_add(SESSION_MS),
                    notified: false,
                    stage: Stage::Locked {
                        hello: bytes.to_vec(),
                        commitment,
                    },
                });
                if let Some(me) = me {
                    self.reply(me, r_e, &mut out);
                } else if now >= self.notify_after {
                    // Dropping and re-sending must not flood the user.
                    self.notify_after = now.saturating_add(SESSION_MS);
                    if let Some(session) = self.session.as_mut() {
                        session.notified = true;
                    }
                    out.events.push(InviterEvent::Locked);
                }
            }
            Some(Message::Reveal {
                session: id,
                n_pubs,
                n_name,
                r_n,
            }) => {
                let Some(session) = self.session.as_mut().filter(|s| s.id == id) else {
                    return out;
                };
                let Stage::Replied {
                    hello,
                    reply,
                    commitment: promised,
                } = &session.stage
                else {
                    return out;
                };
                // A name that would be shown differently from how it was sent is
                // not one our own code sends.
                let name = normalize_name(&n_name).filter(|name| {
                    *name == n_name && commitment(&id, &n_pubs, &n_name, &r_n) == *promised
                });
                let Some(name) = name else {
                    LOG.warn(
                        "join request does not match its commitment",
                        Metadata::new(),
                    );
                    self.end(now, &mut out);
                    return out;
                };
                out.events.push(InviterEvent::Compare {
                    session: id,
                    device_name: name.clone(),
                    number: number(hello, reply, bytes),
                    expires_ms: session.expires,
                });
                session.stage = Stage::Asking(NewDevice { pubs: n_pubs, name });
            }
            _ => {}
        }
        out
    }

    /// Answers a Hello that waited for the unlock.
    pub fn unlocked(&mut self, me: &Identity, r_e: [u8; 32], now: u64) -> EOut {
        let mut out = self.tick(now);
        self.reply(me, r_e, &mut out);
        out
    }

    /// Locking ends a session that has been answered; a waiting one stays.
    pub fn locked(&mut self, now: u64) -> EOut {
        let mut out = self.tick(now);
        if !matches!(self.stage(), Some(Stage::Locked { .. })) {
            self.end(now, &mut out);
        }
        out
    }

    /// The user pressed Allow. Write the `Add` for this computer, then call
    /// [`Self::welcome`]. `None` if that prompt is no longer open.
    pub fn allow(&mut self, session: SessionId, now: u64) -> Option<NewDevice> {
        // An expired prompt is withdrawn by the next `tick`.
        let current = self
            .session
            .as_mut()
            .filter(|s| s.id == session && now < s.expires)?;
        match std::mem::replace(&mut current.stage, Stage::Allowed) {
            Stage::Asking(device) => {
                LOG.log("new computer allowed", Metadata::new());
                Some(device)
            }
            other => {
                current.stage = other;
                None
            }
        }
    }

    /// The user pressed Don't allow.
    pub fn refuse(&mut self, session: SessionId, now: u64) -> EOut {
        let mut out = self.tick(now);
        let open = self.session.as_ref().is_some_and(|s| s.id == session);
        if open && matches!(self.stage(), Some(Stage::Asking(_))) {
            LOG.log("new computer refused", Metadata::new());
            let reason = Reason::Declined;
            out.send.push(Message::Refused { session, reason }.encode());
            self.end(now, &mut out);
        }
        out
    }

    /// Packages the whole log, the new `Add` included, and ends the session.
    /// Every frame must be an admitted one: N refuses a Welcome with any other.
    /// The mailbox carrier uploads packs instead and passes no frames.
    pub fn welcome(&mut self, session: SessionId, frames: Vec<Vec<u8>>, now: u64) -> Vec<Vec<u8>> {
        let allowed = self.session.as_ref().is_some_and(|s| {
            s.id == session && now < s.expires && matches!(s.stage, Stage::Allowed)
        });
        if !allowed {
            return Vec::new();
        }
        self.session = None;
        let mut chunks = vec![Vec::new()];
        let mut size = 0;
        for frame in frames {
            // Three bytes cover the length in front of a frame.
            let len = frame.len() + 3;
            if size + len > MAX_PACK && size > 0 {
                chunks.push(Vec::new());
                size = 0;
            }
            size += len;
            if let Some(chunk) = chunks.last_mut() {
                chunk.push(frame);
            }
        }
        let count = chunks.len();
        let message = |(i, frames)| {
            let last = i + 1 == count;
            Message::Welcome {
                session,
                frames,
                last,
            }
            .encode()
        };
        chunks.into_iter().enumerate().map(message).collect()
    }

    /// The carrier lost the other side of `session`.
    pub fn dropped(&mut self, session: SessionId, now: u64) -> EOut {
        let mut out = self.tick(now);
        if self.session.as_ref().is_some_and(|s| s.id == session) {
            self.end(now, &mut out);
        }
        out
    }

    /// Expires the session. Call at least once a second while one is open.
    pub fn tick(&mut self, now: u64) -> EOut {
        let mut out = Output::default();
        if self.session.as_ref().is_some_and(|s| now >= s.expires) {
            self.end(now, &mut out);
        }
        out
    }

    fn stage(&self) -> Option<&Stage> {
        self.session.as_ref().map(|s| &s.stage)
    }

    fn reply(&mut self, me: &Identity, r_e: [u8; 32], out: &mut EOut) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        let Stage::Locked { hello, commitment } = &mut session.stage else {
            return;
        };
        let reply = Message::Reply {
            session: session.id,
            vault_id: me.vault_id,
            e_pubs: me.pubs,
            r_e,
        }
        .encode();
        out.send.push(reply.clone());
        session.stage = Stage::Replied {
            hello: std::mem::take(hello),
            commitment: *commitment,
            reply,
        };
        if self.answered.len() == REMEMBERED {
            self.answered.pop_front();
        }
        self.answered.push_back(session.id);
    }

    /// Ends the session without Allow. Once a Reply is out that is a failure,
    /// shown to the user or not: whoever holds the Reply can work out the number
    /// and walk away if it does not suit them.
    fn end(&mut self, now: u64, out: &mut EOut) {
        let Some(session) = self.session.take() else {
            return;
        };
        if session.notified || matches!(session.stage, Stage::Locked { .. } | Stage::Asking(_)) {
            out.events.push(InviterEvent::Gone {
                session: session.id,
            });
        }
        if matches!(session.stage, Stage::Replied { .. } | Stage::Asking(_)) {
            self.failures += 1;
            if self.failures >= MAX_FAILURES {
                self.failures = 0;
                self.paused_until = now.saturating_add(PAUSE_MS);
                LOG.warn(
                    "three join attempts failed; pausing join requests",
                    Metadata::new(),
                );
            }
        }
    }
}

// -- N, the new computer ----------------------------------------------------

/// The sessions N may still start since the user last pressed the button.
pub struct Starts(u8);

impl Starts {
    pub fn pressed() -> Self {
        Self(MAX_FAILURES)
    }

    /// The new session and its Hello. `session` and `r_n` must be fresh random
    /// bytes. `None` once the presses are used up.
    pub fn start(
        &mut self,
        device: DeviceKeys,
        device_name: &str,
        session: SessionId,
        r_n: [u8; 32],
        now: u64,
    ) -> Option<(Joiner, Vec<u8>)> {
        self.0 = self.0.checked_sub(1)?;
        let name = normalize_name(device_name).unwrap_or_else(|| "Computer".to_owned());
        let hello = Message::Hello {
            version: VERSION,
            session,
            commitment: commitment(&session, &device.pubs(), &name, &r_n),
        }
        .encode();
        let joiner = Joiner {
            session,
            expires: now.saturating_add(SESSION_MS),
            name,
            r_n,
            hello: hello.clone(),
            step: Step::Sent(device),
        };
        Some((joiner, hello))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Refused,
    Expired,
    /// The other side's messages did not add up. Possibly tampering.
    Mismatch,
}

pub enum JoinerEvent {
    /// Show this number, and call [`Joiner::confirm`] once the user says the
    /// other computer shows the same.
    Compare {
        number: String,
    },
    /// The log checks out and this computer is in it. Nothing is on disk yet:
    /// check the master password against `state().password`, then store
    /// `graph().ordered()` and `device()`.
    Welcomed(Box<Vault>),
    Failed(Failure),
}

struct Received {
    device: DeviceKeys,
    vault_id: VaultId,
    e_pubs: DevicePubs,
    /// Frames from Welcome messages: all must be admitted.
    welcome: Vec<Vec<u8>>,
    /// Frames of this vault from mailbox packs, each once: others may have
    /// put anything there.
    packs: Vec<Frame>,
    packed: HashSet<FrameHash>,
    held: usize,
    bytes: usize,
    /// The user said that both computers show the same number.
    confirmed: bool,
    /// The last Welcome is here.
    complete: bool,
}

impl Received {
    /// Counts one more frame; false once there is too much to hold.
    fn count(&mut self, len: usize) -> bool {
        self.bytes = self.bytes.saturating_add(len);
        self.held += 1;
        self.bytes <= MAX_WELCOME_BYTES && self.held <= MAX_WELCOME_FRAMES
    }

    /// Keeps the frames of this vault not held yet. Repeats and other vaults'
    /// frames are normal in a mailbox and must not use up the room.
    fn add_packs(&mut self, frames: Vec<Vec<u8>>) -> bool {
        for frame in frames.into_iter().filter_map(parse) {
            let ours =
                frame.header().vault_id == self.vault_id || frame.hash().0 == self.vault_id.0;
            if ours && self.packed.insert(frame.hash()) {
                if !self.count(frame.bytes().len()) {
                    return false;
                }
                self.packs.push(frame);
            }
        }
        true
    }
}

enum Step {
    Sent(DeviceKeys),
    Revealed(Box<Received>),
    Done,
}

/// One session of the new computer. Made by [`Starts::start`].
pub struct Joiner {
    session: SessionId,
    expires: u64,
    name: String,
    r_n: [u8; 32],
    hello: Vec<u8>,
    step: Step,
}

type NOut = Output<JoinerEvent>;

impl Joiner {
    pub fn session(&self) -> SessionId {
        self.session
    }

    pub fn receive(&mut self, bytes: &[u8], now: u64) -> NOut {
        let mut out = self.tick(now);
        let Some(message) =
            Message::decode(bytes, MAX_MESSAGE).filter(|m| m.session() == self.session)
        else {
            return out;
        };
        // Every arm that goes on puts the step back.
        match (std::mem::replace(&mut self.step, Step::Done), message) {
            (
                Step::Sent(device),
                Message::Reply {
                    vault_id, e_pubs, ..
                },
            ) => {
                let reveal = Message::Reveal {
                    session: self.session,
                    n_pubs: device.pubs(),
                    n_name: self.name.clone(),
                    r_n: self.r_n,
                }
                .encode();
                out.events.push(JoinerEvent::Compare {
                    number: number(&self.hello, bytes, &reveal),
                });
                out.send.push(reveal);
                self.step = Step::Revealed(Box::new(Received {
                    device,
                    vault_id,
                    e_pubs,
                    welcome: Vec::new(),
                    packs: Vec::new(),
                    packed: HashSet::new(),
                    held: 0,
                    bytes: 0,
                    confirmed: false,
                    complete: false,
                }));
            }
            (Step::Revealed(mut got), Message::Welcome { frames, last, .. }) if !got.complete => {
                if !frames.iter().all(|f| got.count(f.len())) {
                    self.fail(Failure::Mismatch, &mut out);
                    return out;
                }
                got.welcome.extend(frames);
                got.complete = last;
                self.finish(got, &mut out);
            }
            (Step::Sent(_) | Step::Revealed(_), Message::Refused { reason, .. }) => {
                let failure = match reason {
                    Reason::Declined => Failure::Refused,
                    Reason::Expired => Failure::Expired,
                };
                self.fail(failure, &mut out);
            }
            (step, _) => self.step = step,
        }
        out
    }

    /// The user says the other computer shows this number. Until then nothing
    /// received is looked at: whoever answered the Hello first may not be the
    /// user's other computer, and this number is what tells them apart.
    pub fn confirm(&mut self, now: u64) -> NOut {
        let mut out = self.tick(now);
        match std::mem::replace(&mut self.step, Step::Done) {
            Step::Revealed(mut got) => {
                got.confirmed = true;
                self.finish(got, &mut out);
            }
            step => self.step = step,
        }
        out
    }

    /// Checks what was received, once all of it is here and the user confirmed.
    fn finish(&mut self, got: Box<Received>, out: &mut NOut) {
        if !got.complete || !got.confirmed {
            self.step = Step::Revealed(got);
        } else if let Some(vault) = verify(*got) {
            LOG.log("joined: the received vault checks out", Metadata::new());
            out.events.push(JoinerEvent::Welcomed(Box::new(vault)));
        } else {
            self.fail(Failure::Mismatch, out);
        }
    }

    /// Frames from mailbox packs, where Welcome carries none. Hand in all of
    /// them before the last Welcome, which triggers the check.
    pub fn add_frames(&mut self, frames: Vec<Vec<u8>>, now: u64) -> NOut {
        let mut out = self.tick(now);
        if let Step::Revealed(got) = &mut self.step
            && !got.add_packs(frames)
        {
            self.fail(Failure::Mismatch, &mut out);
        }
        out
    }

    pub fn tick(&mut self, now: u64) -> NOut {
        let mut out = Output::default();
        if now >= self.expires && !matches!(self.step, Step::Done) {
            self.fail(Failure::Expired, &mut out);
        }
        out
    }

    fn fail(&mut self, failure: Failure, out: &mut NOut) {
        LOG.warn(format_args!("joining failed: {failure:?}"), Metadata::new());
        self.step = Step::Done;
        out.events.push(JoinerEvent::Failed(failure));
    }
}

fn parse(bytes: Vec<u8>) -> Option<Frame> {
    Frame::parse(bytes).ok()
}

/// The final check of DESIGN section 4, in memory only.
fn verify(got: Received) -> Option<Vault> {
    let mut frames: Vec<Frame> = got.welcome.into_iter().map(parse).collect::<Option<_>>()?;
    let expected: Vec<_> = frames.iter().map(Frame::hash).collect();
    frames.extend(got.packs);

    let genesis = frames
        .iter()
        .find(|f| f.hash().0 == got.vault_id.0)?
        .clone();
    let mut graph = Graph::new(genesis).ok()?;
    receive_into(&mut graph, frames);
    if !expected.iter().all(|hash| graph.contains(hash)) {
        return None;
    }

    let (own, theirs) = (got.device.pubs(), got.e_pubs);
    let members = &graph.membership().members;
    if members.get(&theirs.id()) != Some(&theirs) || members.get(&own.id()) != Some(&own) {
        return None;
    }
    let added_by_them = graph.ordered().iter().any(|hash| {
        graph.get(hash).is_some_and(|frame| {
            frame.header().kind == FrameKind::Member
                && frame.header().author == theirs.id()
                && matches!(
                    MemberOp::decode(frame.body()),
                    Some(MemberOp::Add { device, .. }) if device == own
                )
        })
    });
    if !added_by_them {
        return None;
    }
    let vault = Vault::open(graph, got.device);
    (vault.unreadable() == 0 && vault.state().password.is_some()).then_some(vault)
}

#[cfg(test)]
#[path = "join_tests.rs"]
mod tests;
