use voult_core::crypto::Principal;
use voult_core::frame::{Header, VERSION as FRAME_VERSION};
use voult_core::testkit::{Rng, identity, password, recovery_secret};

use super::*;

const SESSION: SessionId = [0x11; 16];
const R_E: [u8; 32] = [8; 32];
const R_N: [u8; 32] = [9; 32];

/// The existing computer: its vault, the log as raw frames, and its Inviter.
struct Existing {
    vault: Vault,
    log: Vec<Vec<u8>>,
    inviter: Inviter,
}

impl Existing {
    fn new(computer: u32) -> Self {
        let (vault, frames) = Vault::create(
            "Test",
            "E",
            password(0),
            &recovery_secret(computer),
            identity(computer),
            1,
        )
        .expect("create");
        Self {
            vault,
            log: raw(&frames),
            inviter: Inviter::new(),
        }
    }

    fn me(&self) -> Identity {
        Identity {
            vault_id: self.vault.id(),
            pubs: self.vault.device().pubs(),
        }
    }

    fn receive(&mut self, bytes: &[u8], now: u64) -> EOut {
        let me = self.me();
        self.inviter.receive(bytes, Some(&me), R_E, now)
    }

    /// Does what the engine does after Allow.
    fn add(&mut self, device: &NewDevice) -> Vec<Vec<u8>> {
        let frames = self
            .vault
            .add_device(device.pubs, &device.name, 2)
            .expect("add");
        self.log.extend(raw(&frames));
        self.log.clone()
    }

    fn allow_and_welcome(&mut self, session: SessionId, now: u64) -> Vec<Vec<u8>> {
        let device = self.inviter.allow(session, now).expect("a prompt is open");
        let log = self.add(&device);
        self.inviter.welcome(session, log, now)
    }
}

fn raw(frames: &[Frame]) -> Vec<Vec<u8>> {
    frames.iter().map(|f| f.bytes().to_vec()).collect()
}

fn joiner(computer: u32, session: SessionId) -> (Joiner, Vec<u8>) {
    Starts::pressed()
        .start(identity(computer), "New laptop", session, R_N, 0)
        .expect("first start")
}

fn shown<E>(out: &Output<E>, number: impl Fn(&E) -> Option<&String>) -> Option<String> {
    out.events.iter().find_map(|e| number(e).cloned())
}

fn e_number(out: &EOut) -> Option<String> {
    shown(out, |e| match e {
        InviterEvent::Compare { number, .. } => Some(number),
        _ => None,
    })
}

fn n_number(out: &NOut) -> Option<String> {
    shown(out, |e| match e {
        JoinerEvent::Compare { number } => Some(number),
        _ => None,
    })
}

fn joined(out: &NOut) -> Option<&Vault> {
    out.events.iter().find_map(|e| match e {
        JoinerEvent::Welcomed(vault) => Some(&**vault),
        _ => None,
    })
}

fn failure(out: &NOut) -> Option<Failure> {
    out.events.iter().find_map(|e| match e {
        JoinerEvent::Failed(f) => Some(*f),
        _ => None,
    })
}

/// Runs up to the two numbers being shown, and confirms on N.
fn exchange(e: &mut Existing, computer: u32, session: SessionId, now: u64) -> (Joiner, String) {
    let (mut n, hello) = joiner(computer, session);
    let reply = e.receive(&hello, now).send.remove(0);
    let mut out = n.receive(&reply, now);
    let number = n_number(&out).expect("N shows a number");
    let asked = e.receive(&out.send.remove(0), now);
    assert_eq!(e_number(&asked), Some(number.clone()));
    assert!(n.confirm(now).events.is_empty());
    (n, number)
}

#[test]
fn happy_path() {
    let mut e = Existing::new(0);
    let (mut n, number) = exchange(&mut e, 1, SESSION, 0);
    assert_eq!(number.len(), 6);
    let welcome = e.allow_and_welcome(SESSION, 0);
    assert_eq!(welcome.len(), 1);
    let out = n.receive(&welcome[0], 0);
    let vault = joined(&out).expect("welcomed");
    assert_eq!(vault.id(), e.vault.id());
    assert_eq!(vault.graph().ordered(), e.vault.graph().ordered());
    assert!(vault.state().password.is_some());
    assert_eq!(e.inviter.failures, 0);
    // Finished: nothing more happens.
    assert!(n.receive(&welcome[0], 0).events.is_empty());
    assert!(n.tick(SESSION_MS).events.is_empty());
}

#[test]
fn a_welcome_waits_for_the_user_to_confirm_the_number() {
    let mut e = Existing::new(0);
    let (mut n, hello) = joiner(1, SESSION);
    // Too early: there is no number to confirm yet.
    assert!(n.confirm(0).events.is_empty());
    let reply = e.receive(&hello, 0).send.remove(0);
    let reveal = n.receive(&reply, 0).send.remove(0);
    e.receive(&reveal, 0);
    let welcome = e.allow_and_welcome(SESSION, 0).remove(0);
    assert!(n.receive(&welcome, 0).events.is_empty());
    // A second one adds nothing.
    assert!(n.receive(&welcome, 0).events.is_empty());
    assert!(joined(&n.confirm(1)).is_some());

    // Never confirmed: nothing is accepted.
    let mut e = Existing::new(0);
    let (mut n, hello) = joiner(1, SESSION);
    let reply = e.receive(&hello, 0).send.remove(0);
    e.receive(&n.receive(&reply, 0).send.remove(0), 0);
    n.receive(&e.allow_and_welcome(SESSION, 0).remove(0), 0);
    assert_eq!(failure(&n.confirm(SESSION_MS)), Some(Failure::Expired));
}

#[test]
fn a_locked_computer_notifies_once_and_answers_after_unlock() {
    let mut e = Existing::new(0);
    let (mut n, hello) = joiner(1, SESSION);
    let out = e.inviter.receive(&hello, None, R_E, 0);
    assert!(out.send.is_empty());
    assert_eq!(out.events, [InviterEvent::Locked]);
    assert!(e.inviter.locked(1).events.is_empty());
    let me = e.me();
    let reply = e.inviter.unlocked(&me, R_E, 2).send.remove(0);
    assert!(n_number(&n.receive(&reply, 2)).is_some());

    // Dropping and asking again does not notify again for a while.
    let mut inviter = Inviter::new();
    assert_eq!(inviter.receive(&hello, None, R_E, 0).events.len(), 1);
    inviter.dropped(SESSION, 1);
    let (_, again) = joiner(1, [2; 16]);
    assert!(inviter.receive(&again, None, R_E, 2).events.is_empty());
    assert_eq!(inviter.failures, 0, "nothing was answered");
}

#[test]
fn locking_ends_an_answered_session() {
    let mut e = Existing::new(0);
    let (mut n, _) = exchange(&mut e, 1, SESSION, 0);
    let out = e.inviter.locked(1);
    assert_eq!(out.events, [InviterEvent::Gone { session: SESSION }]);
    assert_eq!(e.inviter.allow(SESSION, 1), None);
    assert_eq!(e.inviter.failures, 1);
    assert!(n.tick(1).events.is_empty());
}

#[test]
fn refusing_tells_the_other_side() {
    let mut e = Existing::new(0);
    let (mut n, _) = exchange(&mut e, 1, SESSION, 0);
    assert!(e.inviter.refuse([0; 16], 0).send.is_empty());
    let out = e.inviter.refuse(SESSION, 0);
    assert_eq!(out.events, [InviterEvent::Gone { session: SESSION }]);
    assert_eq!(failure(&n.receive(&out.send[0], 0)), Some(Failure::Refused));
    assert_eq!(e.inviter.allow(SESSION, 0), None);
}

/// Flips one bit of Hello, Reply or Reveal on the way. Returns the number E and
/// N show, and how long the three messages are.
fn tampered(
    e: &mut Existing,
    which: usize,
    bit: usize,
) -> (Option<String>, Option<String>, [usize; 3]) {
    e.inviter = Inviter::new();
    let mut lengths = [0; 3];
    let mut carry = |mut bytes: Vec<u8>, at: usize| {
        lengths[at] = bytes.len();
        if at == which {
            bytes[bit / 8] ^= 1 << (bit % 8);
        }
        bytes
    };
    let (mut n, hello) = joiner(1, SESSION);
    let (mut on_e, mut on_n) = (None, None);
    if let Some(reply) = e.receive(&carry(hello, 0), 0).send.pop() {
        let mut out = n.receive(&carry(reply, 1), 0);
        on_n = n_number(&out);
        if let Some(reveal) = out.send.pop() {
            on_e = e_number(&e.receive(&carry(reveal, 2), 0));
        }
    }
    (on_e, on_n, lengths)
}

#[test]
fn no_bit_of_hello_reply_or_reveal_can_change_unnoticed() {
    let mut e = Existing::new(0);
    let (on_e, on_n, lengths) = tampered(&mut e, 3, 0);
    assert!(on_e.is_some() && on_e == on_n, "the control case");
    for (which, length) in lengths.into_iter().enumerate() {
        assert!(length >= 50);
        for bit in 0..length * 8 {
            let (on_e, on_n, _) = tampered(&mut e, which, bit);
            assert!(on_e.is_none() || on_e != on_n, "message {which} bit {bit}");
        }
    }
}

/// A new N at the point of waiting for Welcome; the same bytes every time.
fn waiting(e: &mut Existing) -> Joiner {
    e.inviter = Inviter::new();
    exchange(e, 1, SESSION, 0).0
}

/// What N makes of these messages.
fn outcome(e: &mut Existing, messages: &[Vec<u8>]) -> (bool, Option<Failure>) {
    let mut n = waiting(e);
    let mut failed = None;
    for message in messages {
        let out = n.receive(message, 0);
        if joined(&out).is_some() {
            return (true, None);
        }
        failed = failed.or(failure(&out));
    }
    (false, failed)
}

/// E's honest Welcome for computer 1, and the log in it.
fn honest_welcome() -> (Existing, Vec<u8>, Vec<Vec<u8>>) {
    let mut e = Existing::new(0);
    exchange(&mut e, 1, SESSION, 0);
    let mut welcome = e.allow_and_welcome(SESSION, 0);
    assert_eq!(welcome.len(), 1);
    let log = e.log.clone();
    (e, welcome.remove(0), log)
}

fn welcome_of(frames: Vec<Vec<u8>>, last: bool) -> Vec<u8> {
    Message::Welcome {
        session: SESSION,
        frames,
        last,
    }
    .encode()
}

#[test]
fn no_byte_of_a_welcome_can_change_unnoticed() {
    let (mut e, welcome, _) = honest_welcome();
    assert!(outcome(&mut e, std::slice::from_ref(&welcome)).0);
    for at in 0..welcome.len() {
        // A different bit each time; the `last` flag is the final byte.
        let mut bad = welcome.clone();
        bad[at] ^= 1 << (at % 8);
        assert!(!outcome(&mut e, &[bad]).0, "byte {at}");
    }
    let mut unfinished = welcome.clone();
    *unfinished.last_mut().expect("bytes") = 0;
    assert_eq!(outcome(&mut e, &[unfinished]), (false, None));
    for cut in [0, 1, welcome.len() / 2, welcome.len() - 1] {
        assert!(!outcome(&mut e, &[welcome[..cut].to_vec()]).0);
    }
}

#[test]
fn a_welcome_must_bring_the_whole_vault_with_our_add() {
    let (mut e, _, log) = honest_welcome();
    let mismatch = (false, Some(Failure::Mismatch));

    // Split anywhere and in any order of chunks, the honest log is accepted.
    let (first, second) = log.split_at(2);
    let split = [
        welcome_of(second.to_vec(), false),
        welcome_of(first.to_vec(), true),
    ];
    assert!(outcome(&mut e, &split).0);
    // Never finished.
    let open = welcome_of(log.clone(), false);
    assert_eq!(outcome(&mut e, &[open]), (false, None));
    // Nothing at all.
    assert_eq!(outcome(&mut e, &[welcome_of(Vec::new(), true)]), mismatch);
    // Another vault, alone and beside ours.
    let other = Existing::new(7).log;
    assert_eq!(
        outcome(&mut e, &[welcome_of(other.clone(), true)]),
        mismatch
    );
    let mixed = [log.clone(), other].concat();
    assert_eq!(outcome(&mut e, &[welcome_of(mixed, true)]), mismatch);
    // Without our Add: the log as it was before Allow.
    let before = log[..2].to_vec();
    assert_eq!(outcome(&mut e, &[welcome_of(before, true)]), mismatch);
    // Without any one frame: every frame but the trailing device name matters.
    for i in 0..log.len() - 1 {
        let mut short = log.clone();
        short.remove(i);
        let got = outcome(&mut e, &[welcome_of(short, true)]);
        assert_eq!(got, mismatch, "without frame {i}");
    }
}

/// A member frame on top of `vault`'s heads, signed by its computer.
fn member_frame(vault: &Vault, op: &MemberOp) -> Vec<u8> {
    let graph = vault.graph();
    let parents: Vec<_> = graph.heads().iter().copied().collect();
    let depth = parents
        .iter()
        .map(|h| graph.get(h).expect("head").header().depth)
        .max()
        .expect("heads");
    let header = Header {
        version: FRAME_VERSION,
        vault_id: vault.id(),
        kind: FrameKind::Member,
        author: vault.device().id(),
        parents,
        depth: depth + 1,
        epoch: None,
        created_ms: 3,
    };
    Frame::sign_member(header, &op.encode(), vault.device())
        .expect("sign")
        .into_bytes()
}

#[test]
fn a_welcome_with_missing_keys_or_an_add_by_somebody_else_is_refused() {
    let mismatch = (false, Some(Failure::Mismatch));
    let mut e = Existing::new(0);
    let add = member_frame(
        &e.vault,
        &MemberOp::Add {
            device: identity(1).pubs(),
            sealed: Vec::new(),
        },
    );
    let log = [e.log.clone(), vec![add]].concat();
    assert_eq!(outcome(&mut e, &[welcome_of(log, true)]), mismatch);

    // Another member adds N, and E only passes it on.
    let mut e = Existing::new(0);
    e.vault
        .add_device(identity(2).pubs(), "F", 2)
        .expect("add F");
    let graph = voult_core::testkit::copy_graph(e.vault.graph());
    let mut f = Vault::open(graph, identity(2));
    f.add_device(identity(1).pubs(), "N", 3).expect("add N");
    let graph = f.graph();
    let frames = graph.ordered().iter().filter_map(|h| graph.get(h));
    let log = frames.map(|f| f.bytes().to_vec()).collect();
    assert_eq!(outcome(&mut e, &[welcome_of(log, true)]), mismatch);
}

#[test]
fn mailbox_packs_bring_the_frames_and_junk_in_them_does_not_matter() {
    let (mut e, _, log) = honest_welcome();
    let mut n = waiting(&mut e);
    let junk = [vec![vec![1, 2, 3]], Existing::new(7).log].concat();
    assert!(n.add_frames(junk, 0).events.is_empty());
    n.add_frames(log, 0);
    assert!(joined(&n.receive(&welcome_of(Vec::new(), true), 0)).is_some());

    // More than N is willing to hold, over several messages.
    let mut n = waiting(&mut e);
    let full = welcome_of(vec![Vec::new(); MAX_WELCOME_FRAMES], false);
    assert!(n.receive(&full, 0).events.is_empty());
    let out = n.receive(&welcome_of(vec![Vec::new()], false), 0);
    assert_eq!(failure(&out), Some(Failure::Mismatch));
}

#[test]
fn a_large_log_is_sent_in_bounded_messages() {
    let mut e = Existing::new(0);
    exchange(&mut e, 1, SESSION, 0);
    e.inviter.allow(SESSION, 0).expect("prompt");
    let frames = vec![vec![0; 1024 * 1024]; 40];
    let messages = e.inviter.welcome(SESSION, frames, 0);
    assert_eq!(messages.len(), 3);
    assert!(messages.iter().all(|m| m.len() <= MAX_MESSAGE));
    let lasts: Vec<_> = messages
        .iter()
        .map(|m| match Message::decode(m, MAX_MESSAGE) {
            Some(Message::Welcome { last, frames, .. }) => (last, frames.len()),
            _ => panic!("not a welcome"),
        })
        .collect();
    assert_eq!(lasts.iter().map(|l| l.1).sum::<usize>(), 40);
    assert_eq!(
        lasts.iter().map(|l| l.0).collect::<Vec<_>>(),
        [false, false, true]
    );
}

/// Somebody in the middle with a vault of its own, towards N, and keys of its
/// own, towards E.
#[test]
fn swapped_keys_show_different_numbers() {
    let mut e = Existing::new(0);
    let mut middle = Existing::new(5);
    let (mut n, hello) = joiner(1, SESSION);
    let (mut fake_n, fake_hello) = joiner(6, SESSION);

    let reply_to_n = middle.receive(&hello, 0).send.remove(0);
    let reply_from_e = e.receive(&fake_hello, 0).send.remove(0);
    let n_out = n.receive(&reply_to_n, 0);
    let mut fake_out = fake_n.receive(&reply_from_e, 0);
    let e_out = e.receive(&fake_out.send.remove(0), 0);
    let (on_n, on_e) = (n_number(&n_out), e_number(&e_out));
    assert!(on_n.is_some() && on_e.is_some());
    // They agree by chance once in a million runs.
    assert_ne!(on_n, on_e);

    // Relaying what N said, under the middle's own vault id, fails as well.
    e.inviter = Inviter::new();
    let (mut n, hello) = joiner(1, SESSION);
    let reply = e.receive(&hello, 0).send.remove(0);
    let mut forged = Message::decode(&reply, MAX_MESSAGE).expect("reply");
    if let Message::Reply { vault_id, .. } = &mut forged {
        *vault_id = middle.vault.id();
    }
    let mut n_out = n.receive(&forged.encode(), 0);
    let e_out = e.receive(&n_out.send.remove(0), 0);
    assert_ne!(e_number(&e_out), n_number(&n_out));
}

/// Takes the Reply and walks away, as fast as E will let it.
#[test]
fn grinding_is_held_to_three_tries_in_ten_minutes() {
    let mut e = Existing::new(0);
    let second = 1000;
    let mut answered = Vec::new();
    for i in 0..3600u64 {
        let now = i * second;
        let mut session = [0; 16];
        session[..8].copy_from_slice(&i.to_le_bytes());
        let (_, hello) = joiner(1, session);
        if !e.receive(&hello, now).send.is_empty() {
            answered.push(now);
            let out = e.inviter.dropped(session, now);
            assert!(out.events.is_empty(), "no prompt was ever shown");
        }
    }
    assert!(answered.len() >= 3 && answered.len() <= 18, "{answered:?}");
    for window in answered.windows(4) {
        assert!(window[3] - window[0] >= PAUSE_MS, "{answered:?}");
    }
}

#[test]
fn a_session_that_is_never_dropped_blocks_others_and_counts() {
    let mut e = Existing::new(0);
    let mut answered = 0;
    for i in 0..60u64 {
        let (_, hello) = joiner(1, [i as u8 + 1; 16]);
        answered += e.receive(&hello, i * 60_000).send.len();
    }
    // Ten minutes per session, three sessions, then ten minutes of silence.
    assert_eq!(answered, 5);
}

#[test]
fn every_way_to_end_without_allow_counts_and_allow_does_not() {
    let mut e = Existing::new(0);
    for i in 1..=2u8 {
        exchange(&mut e, 1, [i; 16], 0);
        e.inviter.refuse([i; 16], 0);
    }
    exchange(&mut e, 1, [3; 16], 0);
    e.allow_and_welcome([3; 16], 0);
    assert_eq!(e.inviter.failures, 2);

    // A Reveal that does not match is the third.
    let (_, hello) = joiner(2, [4; 16]);
    assert_eq!(e.receive(&hello, 0).send.len(), 1);
    let wrong = Message::Reveal {
        session: [4; 16],
        n_pubs: identity(3).pubs(),
        n_name: "x".into(),
        r_n: R_N,
    };
    assert!(e.receive(&wrong.encode(), 0).events.is_empty());
    let (_, hello) = joiner(2, [5; 16]);
    assert!(e.receive(&hello, PAUSE_MS - 1).send.is_empty());
    assert_eq!(e.receive(&hello, PAUSE_MS).send.len(), 1);
}

#[test]
fn bad_hellos_and_names_are_not_shown() {
    let mut e = Existing::new(0);
    let hello = |version| {
        Message::Hello {
            version,
            session: SESSION,
            commitment: [0; 32],
        }
        .encode()
    };
    assert!(e.receive(&hello(2), 0).send.is_empty());
    let padded = [hello(1), vec![0]].concat();
    assert!(e.receive(&padded, 0).send.is_empty());

    // A commitment that is right for a name nobody may have, or that would be
    // shown differently.
    for name in ["", " \n ", &"n".repeat(61), " x", "a\u{202e}b"] {
        e.inviter = Inviter::new();
        let pubs = identity(1).pubs();
        let hello = Message::Hello {
            version: VERSION,
            session: SESSION,
            commitment: commitment(&SESSION, &pubs, name, &R_N),
        };
        e.receive(&hello.encode(), 0);
        let reveal = Message::Reveal {
            session: SESSION,
            n_pubs: pubs,
            n_name: name.to_owned(),
            r_n: R_N,
        };
        assert!(e.receive(&reveal.encode(), 0).events.is_empty(), "{name:?}");
    }
}

#[test]
fn the_new_computer_starts_three_sessions_per_press() {
    let mut starts = Starts::pressed();
    let start = |starts: &mut Starts| starts.start(identity(1), "N", SESSION, R_N, 0).map(|_| ());
    for _ in 0..3 {
        assert!(start(&mut starts).is_some());
    }
    assert!(start(&mut starts).is_none());
    assert!(start(&mut Starts::pressed()).is_some());
}

#[test]
fn replays_get_nothing() {
    let mut e = Existing::new(0);
    let (mut n, hello) = joiner(1, SESSION);
    let reply = e.receive(&hello, 0).send.remove(0);
    let reveal = n.receive(&reply, 0).send.remove(0);
    e.receive(&reveal, 0);
    assert!(e.receive(&reveal, 0).events.is_empty(), "no second prompt");
    let welcome = e.allow_and_welcome(SESSION, 0).remove(0);

    for message in [&hello, &reveal] {
        let out = e.receive(message, 1);
        assert!(out.send.is_empty() && out.events.is_empty());
    }
    assert_eq!(e.inviter.allow(SESSION, 1), None);
    assert!(e.inviter.welcome(SESSION, e.log.clone(), 1).is_empty());

    // Old answers mean nothing to a new session.
    let (mut later, _) = joiner(2, [2; 16]);
    for message in [&reply, &welcome] {
        let out = later.receive(message, 1);
        assert!(out.send.is_empty() && out.events.is_empty());
    }
    // Renamed to the new session, the old Welcome does not add the new computer.
    let renamed = |bytes: &[u8]| {
        let mut message = Message::decode(bytes, MAX_MESSAGE).expect("valid");
        match &mut message {
            Message::Reply { session, .. } | Message::Welcome { session, .. } => {
                *session = [2; 16];
            }
            _ => unreachable!(),
        }
        message.encode()
    };
    later.receive(&renamed(&reply), 1);
    later.confirm(1);
    let out = later.receive(&renamed(&welcome), 1);
    assert_eq!(failure(&out), Some(Failure::Mismatch));
}

#[test]
fn two_new_computers_at_once() {
    let mut e = Existing::new(0);
    let (mut first, hello_first) = joiner(1, [1; 16]);
    let (mut second, hello_second) = joiner(2, [2; 16]);
    let reply = e.receive(&hello_first, 0).send.remove(0);
    assert!(e.receive(&hello_second, 0).send.is_empty(), "ignored");
    assert!(second.receive(&reply, 0).send.is_empty());
    let reveal = first.receive(&reply, 0).send.remove(0);
    first.confirm(0);
    assert!(e_number(&e.receive(&reveal, 0)).is_some());
    let welcome = e.allow_and_welcome([1; 16], 0).remove(0);
    assert!(joined(&second.receive(&welcome, 0)).is_none());
    assert!(joined(&first.receive(&welcome, 0)).is_some());
    // The ignored one was not queued, but may ask again now.
    assert_eq!(e.receive(&hello_second, 1).send.len(), 1);
}

#[test]
fn sessions_expire_at_every_step() {
    let late = SESSION_MS;
    let expired = |out: NOut| assert_eq!(failure(&out), Some(Failure::Expired));
    let gone = [InviterEvent::Gone { session: SESSION }];
    let mut e = Existing::new(0);
    let me = e.me();

    // E locked, N waiting for Reply.
    let (mut n, hello) = joiner(1, SESSION);
    e.inviter.receive(&hello, None, R_E, 0);
    let out = e.inviter.unlocked(&me, R_E, late);
    assert!(out.send.is_empty());
    assert_eq!(out.events, gone);
    expired(n.tick(late));

    // Reply sent, Reveal late.
    e.inviter = Inviter::new();
    let (mut n, hello) = joiner(1, SESSION);
    let reply = e.receive(&hello, 0).send.remove(0);
    let reveal = n.receive(&reply, late - 1).send.remove(0);
    assert!(e.receive(&reveal, late).events.is_empty());
    assert_eq!(e.inviter.failures, 1);

    // Prompt open, Allow late.
    e.inviter = Inviter::new();
    exchange(&mut e, 1, SESSION, 0);
    assert_eq!(e.inviter.allow(SESSION, late), None);
    assert_eq!(e.inviter.tick(late).events, gone);

    // Allowed, Welcome late, on either side.
    e.inviter = Inviter::new();
    let (mut n, _) = exchange(&mut e, 1, SESSION, 0);
    e.inviter.allow(SESSION, 0).expect("prompt");
    assert!(e.inviter.welcome(SESSION, e.log.clone(), late).is_empty());
    expired(n.receive(&welcome_of(Vec::new(), true), late));
}

#[test]
fn matches_the_independent_python_vectors() {
    let pubs = |a, b, c| DevicePubs {
        sign: [a; 32],
        kem: [b; 32],
        net: [c; 32],
    };
    let name = "Zoë's laptop";
    let commit = commitment(&SESSION, &pubs(1, 2, 3), name, &R_N);
    assert_eq!(
        hex::encode(commit),
        "0179f7bccc6995e4f86e74b85031d5ae072a918b0fcfa05b603d71ebeb683273"
    );
    let hello = Message::Hello {
        version: VERSION,
        session: SESSION,
        commitment: commit,
    }
    .encode();
    let reply = |r_e| {
        Message::Reply {
            session: SESSION,
            vault_id: VaultId([7; 32]),
            e_pubs: pubs(4, 5, 6),
            r_e,
        }
        .encode()
    };
    let reveal = Message::Reveal {
        session: SESSION,
        n_pubs: pubs(1, 2, 3),
        n_name: name.to_owned(),
        r_n: R_N,
    }
    .encode();
    assert_eq!(number(&hello, &reply(R_E), &reveal), "793600");
    let mut r_e = [0; 32];
    r_e[..4].copy_from_slice(&114u32.to_le_bytes());
    assert_eq!(number(&hello, &reply(r_e), &reveal), "004494");
}

#[test]
fn numbers_are_six_digits_and_evenly_spread() {
    let mut first_digit = [0u32; 10];
    for i in 0..50_000u32 {
        let n = number(b"hello", &i.to_le_bytes(), b"reveal");
        assert!(n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()), "{n}");
        first_digit[usize::from(n.as_bytes()[0] - b'0')] += 1;
    }
    // 5,000 each, within about five standard deviations.
    assert!(
        first_digit.iter().all(|&c| c.abs_diff(5000) < 340),
        "{first_digit:?}"
    );
}

/// Messages of two new computers and one existing one, delivered in any order,
/// more than once, to the wrong party, changed or not at all. The user allows
/// only when the two screens show the same number.
#[test]
fn any_message_order_succeeds_only_with_matching_transcripts() {
    let mut successes = 0;
    for seed in 0..300 {
        let mut rng = Rng::new(seed);
        let mut e = Existing::new(0);
        let mut pool = Vec::new();
        let mut joiners: Vec<(Joiner, Option<String>)> = (1..=2)
            .map(|i| {
                let (n, hello) = joiner(i, [i as u8; 16]);
                pool.push(hello);
                (n, None)
            })
            .collect();
        let mut prompt: Option<(SessionId, String)> = None;
        let mut allowed: Option<(SessionId, String)> = None;
        let mut answered = 0;
        let mut now = 0;
        for _ in 0..80 {
            now += rng.below(2000) as u64;
            if rng.chance(20)
                && let Some((session, on_e)) = prompt.clone()
            {
                let screen = &joiners[usize::from(session[0] - 1) % 2].1;
                if screen.as_ref() == Some(&on_e)
                    && let Some(device) = e.inviter.allow(session, now)
                {
                    let log = e.add(&device);
                    pool.extend(e.inviter.welcome(session, log, now));
                    allowed = Some((session, on_e));
                }
                continue;
            }
            if pool.is_empty() {
                break;
            }
            let at = rng.below(pool.len());
            let mut message = pool[at].clone();
            if rng.chance(10) {
                pool.swap_remove(at);
            }
            if rng.chance(8) && !message.is_empty() {
                let bit = rng.below(message.len() * 8);
                message[bit / 8] ^= 1 << (bit % 8);
            }
            let to = rng.below(3);
            if to == 2 {
                let out = e.receive(&message, now);
                answered += out.send.len();
                pool.extend(out.send);
                for event in out.events {
                    if let InviterEvent::Compare {
                        session, number, ..
                    } = event
                    {
                        prompt = Some((session, number));
                    }
                }
            } else {
                let (n, screen) = &mut joiners[to];
                let out = n.receive(&message, now);
                if let Some(number) = n_number(&out) {
                    *screen = Some(number);
                    n.confirm(now);
                }
                if joined(&out).is_some() {
                    let (session, on_e) = allowed.clone().expect("success without Allow");
                    assert_eq!(session, n.session(), "seed {seed}");
                    assert_eq!(screen.as_ref(), Some(&on_e), "seed {seed}");
                    successes += 1;
                }
                pool.extend(out.send);
            }
        }
        assert!(answered <= 3, "seed {seed}");
    }
    assert!(successes > 30, "only {successes} runs got through");
}

/// `bytes` with the varint ending at `at` written one byte longer than needed.
fn padded(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] |= 0x80;
    out.insert(at + 1, 0);
    out
}

/// The number covers the bytes of Reveal, the commitment only its values. A
/// second encoding of the same values would let whoever holds the Reply choose
/// among many numbers, so only the canonical one is read.
#[test]
fn each_message_has_one_encoding() {
    let mut e = Existing::new(0);
    let (mut n, hello) = joiner(1, SESSION);
    assert!(e.receive(&padded(&hello, 0), 0).send.is_empty());
    let reply = e.receive(&hello, 0).send.remove(0);
    assert!(n.receive(&padded(&reply, 0), 0).events.is_empty());
    let reveal = n.receive(&reply, 0).send.remove(0);
    // The variant index, and the length of the name.
    let name_len = 1 + SESSION.len() + 96;
    assert_eq!(usize::from(reveal[name_len]), "New laptop".len());
    for at in [0, name_len] {
        let other = padded(&reveal, at);
        assert!(e.receive(&other, 0).events.is_empty(), "byte {at}");
    }
    assert!(e_number(&e.receive(&reveal, 0)).is_some());
}

/// A message of tiny frames would take many times its size in memory.
#[test]
fn a_welcome_with_too_many_frames_is_not_decoded() {
    let most = welcome_of(vec![Vec::new(); MAX_WELCOME_FRAMES], false);
    assert_eq!(session_of(&most), Some(SESSION));
    let over = welcome_of(vec![Vec::new(); MAX_WELCOME_FRAMES + 1], false);
    assert_eq!(session_of(&over), None);
}

/// Copies in several packs, and anybody's frames of other vaults, must not use
/// up what N is willing to hold.
#[test]
fn repeated_and_foreign_pack_frames_do_not_fill_the_buffer() {
    let (mut e, _, log) = honest_welcome();
    let mut n = waiting(&mut e);
    let foreign = Existing::new(7).log;
    let junk = [vec![1; 1024 * 1024], foreign[1].clone()];
    let times = MAX_WELCOME_BYTES / (1024 * 1024) + 1;
    for _ in 0..times {
        assert!(n.add_frames(junk.to_vec(), 0).events.is_empty());
    }
    for _ in 0..=MAX_WELCOME_FRAMES / log.len() {
        assert!(n.add_frames(log.clone(), 0).events.is_empty());
    }
    assert!(joined(&n.receive(&welcome_of(Vec::new(), true), 0)).is_some());
}

/// The notification raised while locked must go when its session does, also if
/// the session was answered in between.
#[test]
fn a_notification_is_withdrawn_when_its_session_ends() {
    let mut e = Existing::new(0);
    let me = e.me();
    let (_, hello) = joiner(1, SESSION);
    let out = e.inviter.receive(&hello, None, R_E, 0);
    assert_eq!(out.events, [InviterEvent::Locked]);
    assert_eq!(e.inviter.unlocked(&me, R_E, 1).send.len(), 1);
    let out = e.inviter.dropped(SESSION, 2);
    assert_eq!(out.events, [InviterEvent::Gone { session: SESSION }]);
}

// Known answers from voult-core's `tests/vectors.py`, computed without this code.

#[test]
fn the_commitment_and_the_hello_bytes_match_the_vectors() {
    let pubs = DeviceKeys::from_bytes([1; 32], [2; 32], [3; 32]).pubs();
    let commitment = commitment(&SESSION, &pubs, "Läptop", &R_N);
    assert_eq!(
        hex::encode(commitment),
        "5cc1116bcaffe6bebee2badcbb1e0f2f82be1ec52ef4af4f8fbbef6424f46378"
    );
    let hello = Message::Hello {
        version: VERSION,
        session: SESSION,
        commitment,
    };
    assert_eq!(
        hex::encode(hello.encode()),
        "0001111111111111111111111111111111115cc1116bcaffe6bebee2badcbb1e0f2f82be1ec52ef4af4f8fbbef6424f46378"
    );
}

#[test]
fn the_number_matches_the_vectors_and_keeps_its_leading_zero() {
    let hello = hex::decode("0001111111111111111111111111111111115cc1116bcaffe6bebee2badcbb1e0f2f82be1ec52ef4af4f8fbbef6424f46378")
    .unwrap();
    assert_eq!(number(&hello, b"reply", b"reveal"), "450746");
    assert_eq!(number(&hello, b"reply", b"reveal 0"), "048536");
}
