//! Honest computers that keep acting, and an attacker who has seen everything
//! published and signs whatever it likes with what it holds. DESIGN.md 4 and 9.
//!
//! `cargo test -p voult-core --features testkit --test adversary`
//!
//! The honest computers are real vaults (`testkit`): they edit, add, remove,
//! replace the recovery file, reset and recover, often before they have seen each
//! other's frames or the attacker's. The attacker holds stolen computers, files
//! the user replaced, or both. Checked, once the honest removals and
//! replacements are among the frames looked at:
//!
//! (a) no attacker computer is a member beside an honest one, and no epoch key an
//!     honest computer then creates or uses is readable by the attacker;
//! (b) no attacker or replaced key is in `recovery` beside an honest member;
//! (c) without a file, the attacker cannot stop the root line file from
//!     restoring the vault with a `Reset`;
//! (d) the same with one replaced file and nothing else;
//! (e) removed ids never return.
//!
//! The only exceptions are what DESIGN 9 says, each pinned by a `limit_*` test
//! that asserts how far it goes.
//!
//! `VOULT_CASES`, `VOULT_SEED` and `VOULT_THREADS` as in `convergence.rs`. A seed fixes keys,
//! nonces and every choice, so a failing case replays byte for byte.
//! `-- --nocapture` prints how often the interesting shapes occurred.
#![cfg(feature = "testkit")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use voult_core::crypto::{DeviceKeys, EpochKey, Principal, RecoveryKeys, SealedEpochKey};
use voult_core::frame::{Frame, FrameKind, Header, VERSION};
use voult_core::graph::{Graph, Insert};
use voult_core::member::{Cosign, MemberOp, Membership};
use voult_core::testkit::{Computer, Rng, Sim, copy_graph, identity, recovery_secret, seeded};
use voult_core::vault::{Vault, VaultError};
use voult_core::{EpochId, FrameHash, PrincipalId};

const DEFAULT_CASES: u64 = 600;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{name} is not a number: {v}"))
    })
}

struct Report(u64);

impl Drop for Report {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("failing case: VOULT_SEED={} VOULT_CASES=1", self.0);
        }
    }
}

/// How often each thing happened, over all cases.
#[derive(Default)]
struct Tally(std::sync::Mutex<BTreeMap<&'static str, u64>>);

impl Tally {
    fn add(&self, what: &'static str, n: u64) {
        *self.0.lock().unwrap().entry(what).or_default() += n;
    }
    fn hit(&self, what: &'static str, yes: bool) {
        self.add(what, u64::from(yes));
    }
}

fn run_cases(name: &str, case: impl Fn(u64, &Tally) + Sync) -> BTreeMap<&'static str, u64> {
    let first = env("VOULT_SEED", 0);
    let cases = env("VOULT_CASES", DEFAULT_CASES);
    let next = AtomicU64::new(first);
    let tally = Tally::default();
    // The harness runs tests side by side; taking turns keeps the whole
    // binary within `threads`, not each test.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    // Half the machine, so that a long run leaves it usable.
    let half = std::thread::available_parallelism().map_or(1, |n| n.get().div_ceil(2));
    let threads = env("VOULT_THREADS", half as u64).max(1);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= first + cases {
                        break;
                    }
                    let _report = Report(seed);
                    case(seed, &tally);
                }
            });
        }
    });
    let seen = tally.0.into_inner().unwrap();
    println!("{name}, {cases} cases: {seen:#?}");
    seen
}

// -- who is who ---------------------------------------------------------------

/// The attacker's own computers and files are numbered from here. The honest
/// ones count up from 0, as `testkit` numbers them.
const MINE: u32 = 1000;
const OWN: u32 = 3;
/// Honest computers that come back under a new identity after a removal.
const RENEWED: u32 = 500;

fn computer_number(id: PrincipalId) -> Option<u32> {
    static IDS: OnceLock<HashMap<PrincipalId, u32>> = OnceLock::new();
    let ids = IDS.get_or_init(|| {
        let numbers = (0..16).chain(RENEWED..RENEWED + 16).chain(MINE..MINE + OWN);
        numbers.map(|n| (identity(n).id(), n)).collect()
    });
    ids.get(&id).copied()
}

fn file_number(id: PrincipalId) -> Option<u32> {
    static IDS: OnceLock<HashMap<PrincipalId, u32>> = OnceLock::new();
    let ids = IDS.get_or_init(|| {
        let numbers = (0..64).chain(MINE..MINE + OWN);
        numbers
            .map(|n| (recovery_secret(n).keys().id(), n))
            .collect()
    });
    ids.get(&id).copied()
}

fn file(n: u32) -> RecoveryKeys {
    recovery_secret(n).keys()
}

fn member_op(frame: &Frame) -> Option<MemberOp> {
    (frame.header().kind == FrameKind::Member).then(|| MemberOp::decode(frame.body()))?
}

/// The frame's co-signed rotation: `(old, new)`.
fn cosigned(frame: &Frame) -> Option<(PrincipalId, PrincipalId)> {
    match member_op(frame)? {
        MemberOp::RotateRecovery {
            recovery,
            cosign: Some(cosign),
            ..
        } => Some((cosign.old, recovery.id())),
        _ => None,
    }
}

fn sealed(op: &MemberOp) -> &[SealedEpochKey] {
    match op {
        MemberOp::Genesis { sealed, .. }
        | MemberOp::Add { sealed, .. }
        | MemberOp::Remove { sealed, .. }
        | MemberOp::Epoch { sealed, .. }
        | MemberOp::Share { sealed }
        | MemberOp::Reset { sealed, .. }
        | MemberOp::RotateRecovery { sealed, .. } => sealed,
    }
}

/// The epoch a frame writes under or creates.
fn epoch_of(frame: &Frame) -> Option<EpochId> {
    match member_op(frame) {
        None => frame.header().epoch,
        Some(
            MemberOp::Genesis { epoch, .. }
            | MemberOp::Remove { epoch, .. }
            | MemberOp::Epoch { epoch, .. }
            | MemberOp::Reset { epoch, .. }
            | MemberOp::RotateRecovery { epoch, .. },
        ) => Some(epoch),
        Some(MemberOp::Add { .. } | MemberOp::Share { .. }) => None,
    }
}

fn load<'a>(frames: impl IntoIterator<Item = &'a Frame>) -> Graph {
    let mut frames = frames.into_iter().cloned();
    let genesis = frames.next().expect("genesis");
    let (graph, rejected) = Graph::load(genesis, frames.collect()).expect("genesis is valid");
    assert!(rejected.is_empty(), "{rejected:?}");
    graph
}

/// A member operation by file `by` that has seen everything in `graph`.
fn signed_on_heads(graph: &Graph, by: u32, op: &MemberOp) -> Frame {
    let heads: Vec<FrameHash> = graph.heads().iter().copied().collect();
    assert!(heads.len() <= 64, "{} heads", heads.len());
    let depth = heads.iter().map(|p| graph.get(p).unwrap().header().depth);
    let header = Header {
        version: VERSION,
        vault_id: graph.vault_id(),
        kind: FrameKind::Member,
        author: file(by).id(),
        depth: 1 + depth.max().unwrap(),
        parents: heads,
        epoch: None,
        created_ms: 7,
    };
    Frame::sign_member(header, &op.encode(), &file(by)).unwrap()
}

// -- the world ----------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Holds {
    /// Stolen computers, and no file.
    Computers,
    /// One replaced file, and nothing else.
    File,
    Both,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Signer {
    Computer(u32),
    File(u32),
}

struct World {
    sim: Sim,
    /// Every frame written, admitted by all in the same way.
    all: Graph,
    /// Positions in `sim.computers` of the stolen ones.
    stolen: Vec<usize>,
    /// Their computer numbers, which are their identities.
    held_computers: Vec<u32>,
    held_files: Vec<u32>,
    /// An epoch key the attacker made, to get honest computers to use it.
    my_key: EpochKey,
    /// How many of the simulation's frames are in `all`.
    collected: usize,
    written: Vec<Frame>,
    attacked: BTreeSet<FrameHash>,
    /// The `Remove`s with which the user answered the theft, and whom each
    /// removes. Empty until then. An older `Remove` of the same computer is not
    /// one of them: a `Reset` that had not seen it sets it aside (DESIGN 9).
    answer: Vec<(u32, FrameHash)>,
    answered: bool,
    /// Epochs honest computers used or made once they knew.
    used: Vec<(EpochId, FrameHash)>,
    /// Per honest computer: base and removed, as last seen.
    last: HashMap<usize, (Option<FrameHash>, BTreeSet<PrincipalId>)>,
    renewed: u32,
    nonce: u64,
}

impl World {
    fn new(seed: u64) -> Self {
        let sim = Sim::new(seed, 2 + (seed % 3) as usize);
        let all = load(&sim.frames);
        Self {
            collected: sim.frames.len(),
            sim,
            all,
            stolen: Vec::new(),
            held_computers: Vec::new(),
            held_files: Vec::new(),
            my_key: EpochKey::random(),
            written: Vec::new(),
            attacked: BTreeSet::new(),
            used: Vec::new(),
            answer: Vec::new(),
            answered: false,
            last: HashMap::new(),
            renewed: RENEWED,
            nonce: 1 << 32,
        }
    }

    fn honest(&self) -> Vec<usize> {
        (0..self.sim.computers.len())
            .filter(|c| !self.stolen.contains(c))
            .collect()
    }

    fn members(&self, c: usize) -> Vec<PrincipalId> {
        let graph = self.sim.computers[c].vault.graph();
        graph.membership().members.keys().copied().collect()
    }

    fn mine(&self, id: PrincipalId) -> bool {
        computer_number(id).is_some_and(|n| n >= MINE || self.held_computers.contains(&n))
    }

    /// Takes what the simulation wrote into the graph of everything.
    fn collect(&mut self) {
        for frame in &self.sim.frames[self.collected..] {
            assert!(
                !matches!(
                    self.all.insert(frame.clone()),
                    Ok(Insert::Missing(_)) | Err(_)
                ),
                "a written frame does not fit: {frame:?}"
            );
        }
        self.collected = self.sim.frames.len();
    }

    /// The co-signed replacements honest computers wrote, per key.
    fn replacements(&self) -> BTreeMap<PrincipalId, Vec<&Frame>> {
        let mut out: BTreeMap<PrincipalId, Vec<&Frame>> = BTreeMap::new();
        for frame in &self.sim.frames {
            if self.attacked.contains(&frame.hash()) {
                continue;
            }
            if let Some((old, _)) = cosigned(frame) {
                out.entry(old).or_default().push(frame);
            }
        }
        out
    }

    /// Whether `graph` holds the honest removal of every stolen computer and the
    /// honest replacement of every held file: from then on the promises apply.
    fn informed(&self, graph: &Graph) -> bool {
        let replaced = self.replacements();
        self.answer.iter().all(|(_, r)| graph.contains(r))
            && self.held_files.iter().all(|&f| {
                replaced
                    .get(&file(f).id())
                    .is_some_and(|r| r.iter().all(|r| graph.contains(&r.hash())))
            })
    }

    /// DESIGN 4.3, written again: the `Add`s, `Reset`s and rotations that can be
    /// traced to genesis without any signature of `k`, with whom each introduces.
    fn introduced_without(&self, k: PrincipalId) -> Vec<(FrameHash, Vec<PrincipalId>)> {
        let mut accepted: Vec<(FrameHash, Vec<PrincipalId>)> = Vec::new();
        let genesis = self.all.get(&self.all.ordered()[0]).unwrap();
        let Some(MemberOp::Genesis {
            recovery,
            first_device,
            ..
        }) = member_op(genesis)
        else {
            panic!("no genesis");
        };
        for hash in self.all.ordered() {
            let frame = self.all.get(hash).unwrap();
            let introduced: Vec<PrincipalId> = match member_op(frame) {
                Some(MemberOp::Add { device, .. }) => vec![device.id()],
                Some(MemberOp::Reset { members, .. }) => members.iter().map(|m| m.id()).collect(),
                Some(MemberOp::RotateRecovery { recovery, .. }) => vec![recovery.id()],
                _ => continue,
            };
            let author = frame.header().author;
            let traced = author == recovery.id()
                || author == first_device.id()
                || (accepted.iter())
                    .any(|(a, who)| who.contains(&author) && self.all.is_ancestor(a, hash));
            if author != k && traced {
                accepted.push((*hash, introduced));
            }
        }
        accepted
    }

    /// Whether the attacker co-signed a replacement of `k` of its own.
    fn disputed(&self, k: PrincipalId) -> bool {
        (self.written.iter()).any(|f| cosigned(f).is_some_and(|(old, _)| old == k))
    }

    /// The attacker disputes the replacement of a held file that was written by
    /// a computer owing its place to that very file. Returns that file's id.
    fn disputed_recruit(&self) -> Option<PrincipalId> {
        let replaced = self.replacements();
        self.held_files.iter().map(|&f| file(f).id()).find(|k| {
            let traced = self.introduced_without(*k);
            self.disputed(*k)
                && (replaced.get(k).into_iter().flatten())
                    .any(|r| traced.iter().all(|(h, _)| *h != r.hash()))
        })
    }

    /// DESIGN 9: "If the replacement was written by a computer that was itself
    /// added by that file, such a thief [computer and file] looks more
    /// trustworthy than the user and wins the dispute." The thief is the more
    /// trustworthy one when its computer got in without that file.
    fn thief_wins_the_dispute(&self) -> bool {
        self.disputed_recruit().is_some_and(|k| {
            let traced = self.introduced_without(k);
            self.held_computers.iter().any(|&c| {
                c == 0
                    || traced
                        .iter()
                        .any(|(_, who)| who.contains(&identity(c).id()))
            })
        })
    }

    /// DESIGN 9: "somebody who holds the replaced file and can write to the
    /// mailbox can add a computer with an old date, let that one replace the
    /// file as well, and so take away the new file and shut out the computers
    /// that go back to it". The file alone does it, without a stolen computer.
    /// Only what is taken away is excused: the restore check once the new file
    /// is not listed, and its staying listed when the restore leaves out the
    /// computer it now stands on. Nobody gains anything.
    fn file_alone_ties_the_dispute(&self) -> bool {
        self.held_computers.is_empty() && self.disputed_recruit().is_some()
    }

    /// DESIGN 9: "What a file did before it was replaced stays. If somebody used
    /// it to let a computer in, that computer is under Devices until it is
    /// removed". So: an `Add` or `Reset` signed by a held file that an honest
    /// replacement of a held file has in front of it, until an honest computer
    /// removes the computer. While it is there it "can do what any member can",
    /// adding computers included, so one it added is excused as long as it is
    /// itself still a member.
    fn listed_and_not_yet_removed(&self, graph: &Graph, id: PrincipalId) -> bool {
        self.excused_member(graph, id, &mut BTreeSet::new())
    }

    fn excused_member(
        &self,
        graph: &Graph,
        id: PrincipalId,
        asked: &mut BTreeSet<PrincipalId>,
    ) -> bool {
        // Two computers may have added each other.
        if !asked.insert(id) {
            return false;
        }
        let removed = self.sim.frames.iter().any(|f| {
            !self.attacked.contains(&f.hash())
                && graph.contains(&f.hash())
                && matches!(member_op(f), Some(MemberOp::Remove { device, .. }) if device == id)
        });
        let held: Vec<PrincipalId> = self.held_files.iter().map(|&f| file(f).id()).collect();
        let introductions: Vec<FrameHash> = (self.written.iter())
            .filter(|f| held.contains(&f.header().author))
            .filter(|f| match member_op(f) {
                Some(MemberOp::Add { device, .. }) => device.id() == id,
                Some(MemberOp::Reset { members, .. }) => members.iter().any(|m| m.id() == id),
                _ => false,
            })
            .map(Frame::hash)
            .collect();
        let seen = self.replacements().into_iter().any(|(old, frames)| {
            held.contains(&old)
                && frames.iter().any(|r| {
                    graph.contains(&r.hash())
                        && (introductions.iter()).any(|a| self.all.is_ancestor(a, &r.hash()))
                })
        });
        let mut added_by_a_listed_thief = || {
            self.written.iter().any(|f| {
                let author = f.header().author;
                graph.contains(&f.hash())
                    && author != id
                    && graph.membership().is_member(&author)
                    && matches!(member_op(f), Some(MemberOp::Add { device, .. }) if device.id() == id)
                    && self.excused_member(graph, author, asked)
            })
        };
        !removed && (seen || added_by_a_listed_thief())
    }

    /// DESIGN 9: "A thief's computer that is still under Devices can do what
    /// any member can, making recovery files included, also co-signed by a file
    /// the user has replaced. They stop working when it is removed." Which
    /// attacker computers may still be under Devices, (a) has checked.
    fn made_by_a_listed_thief(&self, graph: &Graph, key: PrincipalId) -> bool {
        self.sim.frames.iter().any(|f| {
            let author = f.header().author;
            graph.contains(&f.hash())
                && self.mine(author)
                && graph.membership().is_member(&author)
                && matches!(member_op(f), Some(MemberOp::RotateRecovery { recovery, .. })
                    if recovery.id() == key)
        })
    }

    /// (a) and (b) on one graph.
    fn check(&self, tally: &Tally, graph: &Graph, whose: &str) {
        if !self.informed(graph) {
            return;
        }
        if self.thief_wins_the_dispute() {
            tally.add("excused: the thief wins the dispute", 1);
            return;
        }
        let state = graph.membership();
        let honest_member = state.members.keys().any(|&id| !self.mine(id));
        tally.hit("informed states checked", true);
        tally.hit("informed states with an honest member", honest_member);
        if !honest_member {
            return;
        }
        let theirs: Vec<u32> = (state.members.keys())
            .filter(|&&id| self.mine(id))
            .filter(|&&id| {
                let kept = self.listed_and_not_yet_removed(graph, id);
                tally.hit("excused: listed to the user and not yet removed", kept);
                !kept
            })
            .filter_map(|&id| computer_number(id))
            .collect();
        // The dump shows everything written; the failing graph may hold less.
        let unseen: Vec<FrameHash> = (self.all.ordered().iter())
            .filter(|h| !graph.contains(h))
            .copied()
            .collect();
        assert!(
            theirs.is_empty(),
            "(a) {whose}: attacker computers {theirs:?} beside honest ones\nnot seen here: {unseen:?}\n{}",
            self.dump()
        );
        for key in &state.recovery {
            let n = file_number(key.id()).expect("a known key");
            let planted = n >= MINE && self.made_by_a_listed_thief(graph, key.id());
            tally.hit("excused: a listed thief's computer made a file", planted);
            assert!(
                planted || n < MINE && !self.held_files.contains(&n),
                "(b) {whose}: attacker or replaced key f{n} listed\n{}",
                self.dump()
            );
        }
    }

    /// DESIGN 4.8: the export of computer `c` holds what it last showed and
    /// lacks nothing it ever showed, and it can read it after a restart.
    fn check_salvage(&self, tally: &Tally, c: usize) {
        let computer = &self.sim.computers[c];
        let member = self.sim.is_member(c);
        let copies = computer.check_export(member);
        if member {
            return;
        }
        tally.hit("out with copies in the export", copies > 0);
        tally.hit("computers out checked for their export", true);
        let graph = computer.vault.graph();
        let gone = computer.shown.iter().filter(|h| !graph.counts(h)).count();
        tally.hit("out with shown data that no longer counts", gone > 0);
        let again = Vault::open(copy_graph(graph), computer.keys.clone());
        for hash in &computer.seen {
            let epoch = graph.get(hash).unwrap().header().epoch.unwrap();
            assert!(
                again.epoch_keys().contains_key(&epoch),
                "c{c} cannot read {} any more\n{}",
                hash.short(),
                self.dump()
            );
        }
    }

    /// (a), (b) and (e) on every honest computer and on everything.
    fn check_all(&mut self, tally: &Tally) {
        self.check(tally, &self.all, "everything");
        for c in self.honest() {
            self.check_salvage(tally, c);
            let graph = self.sim.computers[c].vault.graph();
            self.check(tally, graph, "one computer");
            let state = graph.membership();
            // (e): an id leaves `removed` only when a `Reset` that had not seen
            // its removal becomes the base (DESIGN 9, plan rule 6).
            if let Some((base, removed)) = self.last.get(&c) {
                for id in removed.difference(&state.removed) {
                    let still_counts = graph.ordered().iter().any(|h| {
                        matches!(member_op(graph.get(h).unwrap()),
                            Some(MemberOp::Remove { device, .. }) if device == *id)
                            && state.base.is_none_or(|w| graph.is_ancestor(&w, h))
                    });
                    assert!(
                        *base != state.base && !still_counts,
                        "(e) computer {c}: a removed id is back\n{}",
                        self.dump()
                    );
                }
            }
            let now = (state.base, state.removed.clone());
            self.last.insert(c, now);
        }
    }

    // -- honest computers ------------------------------------------------------

    /// Frames from anywhere, the attacker's included: the mailbox.
    fn mail(&mut self, c: usize) {
        let graph = self.sim.computers[c].vault.graph();
        let mut batch = Vec::new();
        for frame in &self.sim.frames {
            if !graph.contains(&frame.hash()) && self.sim.rng.chance(60) {
                batch.push(frame.clone());
            }
        }
        self.sim.deliver(c, batch);
    }

    /// "Take back control" on `c`, never keeping a computer known as stolen.
    fn reset(&mut self, c: usize) {
        let vault = &self.sim.computers[c].vault;
        let membership = vault.graph().membership();
        let usable: Vec<u32> = (membership.recovery.iter())
            .filter_map(|k| file_number(k.id()))
            .filter(|&n| n < MINE)
            .collect();
        let Some(n) = self.sim.rng.pick(&usable) else {
            return;
        };
        let removed = membership.removed.contains(&self.sim.computers[c].id);
        let keys: DeviceKeys = if removed {
            self.renewed += 1;
            identity(self.renewed - 1)
        } else {
            self.sim.computers[c].keys.clone()
        };
        let mut keep: Vec<PrincipalId> = (membership.members.keys().copied())
            .filter(|&id| !self.mine(id))
            .collect();
        let mut rng = Rng::new(self.sim.rng.next_u64());
        keep.retain(|_| rng.chance(70));
        if removed && (self.sim.computers.len() >= 8 || self.renewed >= RENEWED + 16) {
            return;
        }
        let written = Vault::take_back_control(
            copy_graph(vault.graph()),
            &recovery_secret(n),
            vault.epoch_keys().clone(),
            keys.clone(),
            "reset",
            &keep,
            &[self.sim.computers[c].id],
            self.nonce,
        );
        let (vault, frames) = match written {
            Ok(written) => written,
            Err(VaultError::RecoveryReplaced | VaultError::CannotTakeBack) => return,
            Err(e) => panic!("take back control: {e}"),
        };
        let computer = Computer::new(keys, vault, Some(&self.sim.computers[c]));
        let at = if removed {
            self.sim.computers.push(computer);
            self.sim.computers.len() - 1
        } else {
            self.sim.computers[c] = computer;
            c
        };
        self.last.remove(&at);
        self.sim.record(at, frames);
    }

    /// One action of one honest computer.
    fn step(&mut self, tally: &Tally) {
        let honest = self.honest();
        let Some(c) = self.sim.rng.pick(&honest) else {
            return;
        };
        let other = self.sim.rng.pick(&honest).unwrap_or(c);
        let roll = self.sim.rng.below(100);
        let member = self.sim.is_member(c);
        let informed = self.answered && self.informed(self.sim.computers[c].vault.graph());
        let behind = self.sim.computers[c].vault.graph().len() < self.sim.frames.len();
        let before = self.sim.frames.len();
        match roll {
            0..14 if member => self.sim.edit(c),
            14..30 => {
                if other != c {
                    self.sim.sync(other, c);
                }
            }
            30..42 => self.mail(c),
            42..46 => self.sim.share(c),
            46..56 => {
                self.sim.add(c);
            }
            56..66 if member => {
                let ids = self.members(c);
                if ids.len() > 1
                    && let Some(target) = self.sim.rng.pick(&ids)
                    && (target != self.sim.computers[c].id || self.sim.rng.chance(10))
                {
                    self.sim.remove(c, target);
                }
            }
            66..72 if member => self.sim.rotate(c, false),
            72..82 if member => self.sim.rotate(c, true),
            82..90 => self.reset(c),
            90.. => {
                let known = self.sim.computers.len();
                self.sim.recover(c);
                tally.hit("restored from a file", self.sim.computers.len() > known);
            }
            _ => self.mail(c),
        }
        if self.sim.frames.len() > before {
            tally.hit("honest writes without having seen everything", behind);
            if informed {
                for frame in &self.sim.frames[before..] {
                    if let Some(epoch) = epoch_of(frame) {
                        self.used.push((epoch, frame.hash()));
                    }
                }
            }
        }
        self.collect();
    }

    // -- the attacker ----------------------------------------------------------

    fn parents(&mut self) -> Vec<FrameHash> {
        let ordered = self.all.ordered().to_vec();
        let rng = &mut self.sim.rng;
        let written = &self.written;
        let any = |rng: &mut Rng| {
            if !written.is_empty() && rng.chance(30) {
                written[rng.below(written.len())].hash()
            } else {
                // Early frames are the old branches.
                let n = rng.below(ordered.len());
                ordered[rng.below(n + 1)]
            }
        };
        match (rng.below(100), written.last()) {
            (0..35, Some(last)) => vec![last.hash()],
            (35..45, Some(last)) => vec![last.hash(), any(rng)],
            (45..60, _) => self.all.heads().iter().copied().take(64).collect(),
            (60..68, _) => vec![any(rng), any(rng)],
            _ => vec![any(rng)],
        }
    }

    /// Signs `op` for `by` on `parents`; kept when the graph admits it.
    fn write(&mut self, parents: &[FrameHash], by: Signer, op: Op) -> Option<FrameHash> {
        self.nonce += 1;
        let mut parents = parents.to_vec();
        parents.sort_unstable();
        parents.dedup();
        let depth = 1 + parents
            .iter()
            .map(|p| self.all.get(p).unwrap().header().depth)
            .max()
            .unwrap();
        let author = match by {
            Signer::Computer(n) => identity(n).id(),
            Signer::File(n) => file(n).id(),
        };
        let header = Header {
            version: VERSION,
            vault_id: self.all.vault_id(),
            kind: FrameKind::Member,
            author,
            parents,
            depth,
            epoch: None,
            created_ms: self.nonce,
        };
        let view = self.all.membership_below(&header.parents);
        let mut to: Vec<(PrincipalId, [u8; 32])> =
            view.members.iter().map(|(id, m)| (*id, m.kem)).collect();
        to.extend(view.current_recovery().map(|k| (k.id(), k.kem)));
        let (epoch, key) = (self.my_key.id(), &self.my_key);
        let sealed: Vec<SealedEpochKey> = (to.iter())
            .filter_map(|(id, kem)| SealedEpochKey::seal(key, *id, kem).ok())
            .collect();
        let op = match op {
            Op::Add(n) => MemberOp::Add {
                device: identity(n).pubs(),
                sealed: vec![],
            },
            Op::Remove(n) => MemberOp::Remove {
                device: identity(n).id(),
                epoch,
                sealed,
            },
            Op::Share => MemberOp::Share { sealed },
            Op::Epoch => MemberOp::Epoch { epoch, sealed },
            Op::Reset(members) => MemberOp::Reset {
                members: members.iter().map(|&n| identity(n).pubs()).collect(),
                keep: vec![],
                epoch,
                sealed,
            },
            Op::Rotate { new, old } => MemberOp::RotateRecovery {
                recovery: file(new).pubs(),
                epoch,
                sealed,
                cosign: old.map(|old| {
                    Cosign::sign(
                        header.vault_id,
                        &file(old),
                        file(new).id(),
                        author,
                        &header.parents,
                    )
                }),
            },
            Op::Copy(op) => op,
        };
        let frame = match by {
            Signer::Computer(n) => Frame::sign_member(header, &op.encode(), &identity(n)),
            Signer::File(n) => Frame::sign_member(header, &op.encode(), &file(n)),
        }
        .unwrap();
        let hash = frame.hash();
        if self.all.insert(frame.clone()) != Ok(Insert::Added) {
            return None;
        }
        self.collect();
        self.sim.frames.push(frame.clone());
        self.collected += 1;
        self.attacked.insert(hash);
        self.written.push(frame);
        Some(hash)
    }

    /// A signer that is likely to be allowed in `view`.
    fn signer(&mut self, view: &Membership) -> Option<Signer> {
        let mut able: Vec<Signer> = (view.members.keys())
            .filter(|&&id| self.mine(id))
            .filter_map(|&id| computer_number(id))
            .map(Signer::Computer)
            .collect();
        able.extend(
            (view.recovery.iter())
                .filter_map(|k| file_number(k.id()))
                .filter(|n| *n >= MINE || self.held_files.contains(n))
                .map(Signer::File),
        );
        if able.is_empty() || self.sim.rng.chance(5) {
            // Whatever it holds, allowed or not.
            able = self
                .held_computers
                .iter()
                .map(|&c| Signer::Computer(c))
                .collect();
            able.extend(self.held_files.iter().map(|&f| Signer::File(f)));
        }
        self.sim.rng.pick(&able)
    }

    fn plan(&mut self, view: &Membership, by: Signer) -> Op {
        let members: Vec<u32> = (view.members.keys())
            .filter_map(|&id| computer_number(id))
            .collect();
        let old: Vec<u32> = self.held_files.clone();
        let known_files = self.sim.secrets.len() as u32;
        let honest_members: Vec<u32> = (self.all.membership().members.keys())
            .filter(|&&id| !self.mine(id))
            .filter_map(|&id| computer_number(id))
            .collect();
        let copies: Vec<MemberOp> = (self.sim.frames.iter())
            .filter(|f| cosigned(f).is_some())
            .filter_map(member_op)
            .collect();
        let rng = &mut self.sim.rng;
        let own_computer = MINE + rng.below(OWN as usize) as u32;
        let new = if rng.chance(75) {
            MINE + rng.below(OWN as usize) as u32
        } else {
            rng.below(known_files as usize) as u32
        };
        let target = match rng.pick(&honest_members) {
            Some(t) if rng.chance(60) => t,
            _ => rng.pick(&members).unwrap_or(0),
        };
        let add = |rng: &mut Rng| Op::Add(if rng.chance(80) { own_computer } else { target });
        if matches!(by, Signer::File(_)) {
            return match rng.below(100) {
                0..30 => add(rng),
                30..50 => Op::Remove(target),
                50..80 => {
                    let mut to = vec![own_computer];
                    to.extend(members.iter().copied().filter(|_| rng.chance(25)));
                    to.sort_unstable();
                    to.dedup();
                    Op::Reset(to)
                }
                80..85 => Op::Epoch,
                _ => Op::Share,
            };
        }
        match rng.below(100) {
            0..22 => Op::Remove(target),
            22..34 => add(rng),
            34..58 => Op::Rotate {
                new,
                old: rng.pick(&old),
            },
            58..70 => Op::Rotate { new, old: None },
            70..80 => match copies.get(rng.below(copies.len())) {
                // A co-signature seen somewhere, in a frame of its own.
                Some(op) => Op::Copy(op.clone()),
                None => Op::Share,
            },
            80..88 => Op::Epoch,
            _ => Op::Share,
        }
    }

    fn attack(&mut self) {
        let parents = self.parents();
        let view = self.all.membership_below(&parents);
        let Some(by) = self.signer(&view) else {
            return;
        };
        let op = self.plan(&view, by);
        let Some(mut at) = self.write(&parents, by, op) else {
            return;
        };
        // Grinding: a longer branch sorts later.
        if self.sim.rng.chance(5) {
            for _ in 0..self.sim.rng.below(8) {
                match self.write(&[at], by, Op::Share) {
                    Some(next) => at = next,
                    None => break,
                }
            }
        }
    }

    // -- the end ---------------------------------------------------------------

    /// The last key of the honest line: genesis, what replaced it, and so on.
    /// None once one key was replaced by two and DESIGN 4.3 does not decide.
    fn root_file(&self) -> Option<u32> {
        let replaced = self.replacements();
        let mut key = file(0).id();
        loop {
            let Some(entries) = replaced.get(&key) else {
                return file_number(key);
            };
            let traced = self.introduced_without(key);
            let known: Vec<&&Frame> = (entries.iter())
                .filter(|f| traced.iter().any(|(h, _)| *h == f.hash()))
                .collect();
            let deciding = if known.is_empty() {
                entries.iter().collect()
            } else {
                known
            };
            let new: BTreeSet<PrincipalId> =
                deciding.iter().map(|f| cosigned(f).unwrap().1).collect();
            // DESIGN 8: "Two cosigned replacements of one file".
            if new.len() > 1 {
                return None;
            }
            key = *new.first()?;
        }
    }

    /// (c) and (d): the root line file restores the vault to a new computer and
    /// whom the user names, whatever the attacker wrote. Whatever that leaves
    /// out, the saved data of the honest computers it keeps still counts.
    fn check_restore(&mut self, tally: &Tally, holds: Holds) {
        // DESIGN 9: a replaced file and a computer that was a member can dispute
        // the replacement and shut everybody out. Without a dispute they cannot.
        if holds == Holds::Both && self.held_files.iter().any(|&f| self.disputed(file(f).id())) {
            tally.add("skipped: a computer and a file dispute", 1);
            return;
        }
        let Some(tip) = self.root_file() else {
            tally.add("skipped: one file replaced by two", 1);
            return;
        };
        let mut graph = copy_graph(&self.all);
        let state = graph.membership().clone();
        let new = RENEWED + 15;
        // DESIGN 9: the file alone disputes a replacement, which takes the new
        // file off the root line. All that can still be asked of it is to let a
        // computer in while it is current.
        if holds == Holds::File
            && self.file_alone_ties_the_dispute()
            && !state.on_root_line(&file(tip).id())
        {
            tally.add("excused: the new file is off the root line", 1);
            if state.current_recovery() == Some(&file(tip).pubs()) {
                let add = MemberOp::Add {
                    device: identity(new).pubs(),
                    sealed: vec![],
                };
                let add = signed_on_heads(&graph, tip, &add);
                assert!(
                    graph.insert(add) == Ok(Insert::Added)
                        && graph.membership().is_member(&identity(new).id()),
                    "(d) f{tip} is current and cannot add\n{}",
                    self.dump()
                );
            }
            return;
        }
        let mut keep: Vec<u32> = (state.members.keys())
            .filter(|&&id| !self.mine(id))
            .filter_map(|&id| computer_number(id))
            .collect();
        keep.retain(|_| self.sim.rng.chance(75));
        keep.push(new);
        let expected: BTreeSet<PrincipalId> = keep.iter().map(|&c| identity(c).id()).collect();
        // Every honest identity, removed ones too.
        let honest: BTreeSet<PrincipalId> = (0..16)
            .chain(RENEWED..RENEWED + 16)
            .map(|n| identity(n).id())
            .filter(|&id| !self.mine(id))
            .collect();
        let op = MemberOp::Reset {
            members: keep.iter().map(|&c| identity(c).pubs()).collect(),
            keep: honest.iter().copied().collect(),
            epoch: self.my_key.id(),
            sealed: vec![],
        };
        let reset = signed_on_heads(&graph, tip, &op);
        let hash = reset.hash();
        let admitted = graph.insert(reset) == Ok(Insert::Added);
        let now = graph.membership();
        let members: BTreeSet<PrincipalId> = now.members.keys().copied().collect();
        let listed = now.recovery.iter().any(|k| k.id() == file(tip).id());
        assert!(
            admitted && now.base == Some(hash) && members == expected && listed,
            "({}) f{tip} cannot restore: admitted {admitted}, base {:?}, listed {listed}, {} of {}\n{}",
            if holds == Holds::File { "d" } else { "c" },
            now.base,
            members.len(),
            expected.len(),
            self.dump()
        );
        tally.add("restores by the root line file", 1);
        // The data invariant: every honest data frame counts.
        for frame in &self.sim.frames {
            let header = frame.header();
            if header.kind == FrameKind::Data && honest.contains(&header.author) {
                assert!(
                    graph.counts(&frame.hash()),
                    "honest data {} does not count after take back control\n{}",
                    frame.hash().short(),
                    self.dump()
                );
                tally.add("honest data frames checked after a restore", 1);
            }
        }
    }

    /// Whether whoever wrote `frame` had the user's answer to the theft.
    fn written_informed(&self, frame: &FrameHash) -> bool {
        let has = |h: &FrameHash| h == frame || self.all.is_ancestor(h, frame);
        self.answer.iter().all(|(_, r)| has(r))
            && self.held_files.iter().all(|&f| {
                let replaced = self.replacements();
                replaced
                    .get(&file(f).id())
                    .is_some_and(|r| r.iter().all(|r| has(&r.hash())))
            })
    }

    /// Whether the writer of `frame` had the attacker's computer `to` under
    /// Devices, by one of the ways DESIGN 9 names. It then gets every key.
    fn listed_when_written(&self, frame: &FrameHash, to: PrincipalId) -> bool {
        let past: Vec<Frame> = (self.all.ordered().iter())
            .filter(|h| self.all.is_ancestor(h, frame))
            .filter_map(|h| self.all.get(h).cloned())
            .collect();
        let graph = load(&past);
        graph.membership().is_member(&to) && self.listed_and_not_yet_removed(&graph, to)
    }

    /// The second half of (a). A key is lost when a frame hands it to the
    /// attacker that the user of the key had seen, or that was written by
    /// somebody who knew better. A computer that had not heard of the theft can
    /// hand an older key to the attacker at any time; nobody could know that.
    fn check_keys(&self, tally: &Tally) {
        if self.thief_wins_the_dispute() {
            return;
        }
        let mut leaks: HashMap<EpochId, Vec<(FrameHash, PrincipalId)>> = HashMap::new();
        for frame in &self.sim.frames {
            let Some(op) = member_op(frame) else {
                continue;
            };
            for s in sealed(&op) {
                let opened = match (computer_number(s.recipient), file_number(s.recipient)) {
                    (Some(c), _) if c >= MINE || self.held_computers.contains(&c) => {
                        s.open(&identity(c)).ok()
                    }
                    (_, Some(f)) if f >= MINE || self.held_files.contains(&f) => {
                        s.open(&file(f)).ok()
                    }
                    _ => None,
                };
                if let Some(key) = opened {
                    let leak = (frame.hash(), s.recipient);
                    leaks.entry(key.id()).or_default().push(leak);
                }
            }
        }
        for (epoch, used) in &self.used {
            let lost = *epoch == self.my_key.id()
                || leaks.get(epoch).into_iter().flatten().any(|(s, to)| {
                    s == used
                        || self.all.is_ancestor(s, used)
                        || self.written_informed(s) && !self.listed_when_written(s, *to)
                });
            assert!(
                !lost,
                "(a) an informed computer used a key the attacker reads in {}\n{}",
                used.short(),
                self.dump()
            );
        }
        tally.add("keys checked", self.used.len() as u64);
    }

    fn dump(&self) -> String {
        let name = |id: PrincipalId| match (computer_number(id), file_number(id)) {
            (Some(c), _) => format!("c{c}"),
            (_, Some(f)) => format!("f{f}"),
            _ => id.short(),
        };
        let mut out = format!(
            "holds computers {:?} files {:?}\n",
            self.held_computers, self.held_files
        );
        for frame in &self.sim.frames {
            let header = frame.header();
            let op = match member_op(frame) {
                None => "data".to_owned(),
                Some(MemberOp::Genesis { .. }) => "genesis".to_owned(),
                Some(MemberOp::Add { device, .. }) => format!("add {}", name(device.id())),
                Some(MemberOp::Remove { device, .. }) => format!("remove {}", name(device)),
                Some(MemberOp::Share { .. }) => "share".to_owned(),
                Some(MemberOp::Epoch { .. }) => "epoch".to_owned(),
                Some(MemberOp::Reset { members, .. }) => {
                    let to: Vec<String> = members.iter().map(|m| name(m.id())).collect();
                    format!("reset {to:?}")
                }
                Some(MemberOp::RotateRecovery {
                    recovery, cosign, ..
                }) => format!(
                    "rotate to {} cosign {:?}",
                    name(recovery.id()),
                    cosign.map(|c| name(c.old))
                ),
            };
            let who = if self.attacked.contains(&frame.hash()) {
                "ATK"
            } else {
                "   "
            };
            let parents: Vec<String> = header.parents.iter().map(FrameHash::short).collect();
            out += &format!(
                "{who} {} {} {op} on {parents:?}\n",
                frame.hash().short(),
                name(header.author)
            );
        }
        let state = self.all.membership();
        let members: Vec<String> = state.members.keys().map(|&id| name(id)).collect();
        let recovery: Vec<String> = state.recovery.iter().map(|k| name(k.id())).collect();
        out + &format!("members {members:?} recovery {recovery:?}")
    }
}

/// What the attacker writes, before its frame position is known.
enum Op {
    Add(u32),
    Remove(u32),
    Share,
    Epoch,
    Reset(Vec<u32>),
    Rotate { new: u32, old: Option<u32> },
    Copy(MemberOp),
}

/// The theft: what the attacker gets, and the honest answer to it.
fn steal(world: &mut World, holds: Holds) -> bool {
    world.sim.full_exchange();
    world.collect();
    let members = world.sim.members();
    // The one who answers.
    let Some(by) = world.sim.rng.pick(&members) else {
        return false;
    };
    let listed = |world: &World| -> Vec<u32> {
        let membership = world.sim.computers[by].vault.graph().membership();
        let keys = membership.recovery.iter();
        keys.filter_map(|k| file_number(k.id())).collect()
    };
    // A file to be replaced, and the replacement, which everybody may or may not
    // have heard of when the attack starts.
    let file_stolen = if holds == Holds::Computers {
        None
    } else {
        let usable = listed(world);
        let Some(old) = world.sim.rng.pick(&usable) else {
            return false;
        };
        Some(old)
    };
    let mut stolen = Vec::new();
    if holds != Holds::File {
        let others: Vec<usize> = members.iter().copied().filter(|&c| c != by).collect();
        let Some(one) = world.sim.rng.pick(&others) else {
            return false;
        };
        stolen.push(one);
        let second = world.sim.rng.pick(&others);
        if let Some(second) = second
            && second != one
            && world.sim.rng.chance(30)
        {
            stolen.push(second);
        }
    }
    world.held_computers = stolen
        .iter()
        .map(|&c| computer_number(world.sim.computers[c].id).unwrap())
        .collect();
    world.stolen = stolen;
    world.held_files = file_stolen.into_iter().collect();
    // The attacker may get in before the user notices.
    for _ in 0..world.sim.rng.below(6) {
        world.attack();
    }
    // The user sometimes has seen it, and sometimes has not.
    if world.sim.rng.chance(50) {
        world.mail(by);
    }
    if !world.sim.is_member(by) {
        return false;
    }
    // Out with the stolen, and with every computer the user does not know.
    let written = world.sim.frames.len();
    let gone: Vec<PrincipalId> = world
        .members(by)
        .into_iter()
        .filter(|&id| world.mine(id))
        .collect();
    for id in gone {
        if world.sim.is_member(by) && world.members(by).contains(&id) {
            world.sim.remove(by, id);
        }
    }
    let answered: BTreeSet<FrameHash> = world.sim.frames[written..]
        .iter()
        .map(Frame::hash)
        .collect();
    // Every `Remove` of the answer counts as the honest removal: of the stolen
    // computers, and of those the thief had added where the user could see.
    for frame in &world.sim.frames {
        if answered.contains(&frame.hash())
            && let Some(MemberOp::Remove { device, .. }) = member_op(frame)
        {
            world
                .answer
                .push((computer_number(device).unwrap(), frame.hash()));
        }
    }
    // A stolen computer the user could not remove.
    let missed = |c: &u32| world.answer.iter().all(|(gone, _)| gone != c);
    if world.held_computers.iter().any(missed) {
        return false;
    }
    if let Some(old) = file_stolen {
        if !world.sim.is_member(by) || !listed(world).contains(&old) {
            return false;
        }
        let new = world.sim.secrets.len() as u32;
        let frames = world.sim.computers[by]
            .vault
            .rotate_recovery(&recovery_secret(new), Some(&recovery_secret(old)), 3)
            .expect("replace the file");
        world.sim.secrets.push(recovery_secret(new));
        world.sim.record(by, frames);
    }
    world.collect();
    world.answered = true;
    true
}

fn case(holds: Holds, seed: u64, tally: &Tally) {
    history(holds, seed, tally);
}

/// One attacked history, byte for byte the same for the same arguments.
fn history(holds: Holds, seed: u64, tally: &Tally) -> World {
    let seed = seed ^ (holds as u64) << 40;
    seeded(seed, || run(holds, seed, tally))
}

fn run(holds: Holds, seed: u64, tally: &Tally) -> World {
    let mut world = World::new(seed);
    for _ in 0..world.sim.rng.below(14) {
        world.step(tally);
    }
    // A vault that lost every computer and was restored from its file.
    if world.sim.rng.chance(25) {
        world.sim.full_exchange();
        let known = world.sim.computers.len();
        world.sim.recover(0);
        world.collect();
        tally.hit("restored from a file", world.sim.computers.len() > known);
    }
    if !steal(&mut world, holds) {
        tally.add("skipped: nothing to steal or nobody to answer", 1);
        return world;
    }
    world.check_all(tally);
    for _ in 0..4 + world.sim.rng.below(16) {
        if world.sim.rng.chance(60) {
            world.attack();
        }
        for _ in 0..world.sim.rng.below(3) {
            world.step(tally);
        }
        world.check_all(tally);
    }
    world.check_restore(tally, holds);
    // Everything arrives at every honest computer.
    for c in world.honest() {
        let frames = world.sim.frames.clone();
        world.sim.deliver(c, frames);
        assert!(world.sim.computers[c].pending.is_empty());
        let graph = world.sim.computers[c].vault.graph();
        assert_eq!(
            graph.membership(),
            world.all.membership(),
            "{}",
            world.dump()
        );
    }
    world.check_all(tally);
    world.check_keys(tally);
    observe(tally, &world);
    world
}

/// Counts the shapes an attack produced.
fn observe(tally: &Tally, world: &World) {
    tally.add("cases run", 1);
    tally.add("attacker frames admitted", world.written.len() as u64);
    let ops: Vec<MemberOp> = world.written.iter().filter_map(member_op).collect();
    let replaced = world.replacements();
    tally.hit(
        "cases disputing an honestly replaced file",
        (world.written.iter())
            .any(|f| cosigned(f).is_some_and(|(old, _)| replaced.contains_key(&old))),
    );
    tally.hit(
        "cases with an attacker Remove",
        ops.iter().any(|op| matches!(op, MemberOp::Remove { .. })),
    );
    tally.hit(
        "cases with an attacker Reset",
        ops.iter().any(|op| matches!(op, MemberOp::Reset { .. })),
    );
    tally.hit(
        "cases with an attacker uncosigned rotation",
        (ops.iter()).any(|op| matches!(op, MemberOp::RotateRecovery { cosign: None, .. })),
    );
    let state = world.all.membership();
    tally.hit("cases ending with a base", state.base.is_some());
    tally.hit(
        "cases ending with no recovery key",
        state.recovery.is_empty(),
    );
    tally.hit(
        "cases ending with every honest computer shut out",
        state.members.keys().all(|&id| world.mine(id)),
    );
    tally.hit(
        "cases where a key was replaced by two",
        world.root_file().is_none(),
    );
}

fn attacked(holds: Holds, name: &str) {
    let seen = run_cases(name, |seed, tally| case(holds, seed, tally));
    if env("VOULT_CASES", DEFAULT_CASES) < DEFAULT_CASES {
        return;
    }
    let mut wanted = vec![
        "cases run",
        "informed states with an honest member",
        "honest writes without having seen everything",
        "cases ending with a base",
        "keys checked",
        "computers out checked for their export",
    ];
    wanted.extend(match holds {
        Holds::Computers => vec![
            "restores by the root line file",
            "cases with an attacker Remove",
            "cases with an attacker uncosigned rotation",
        ],
        Holds::File => vec![
            "restores by the root line file",
            "cases with an attacker Remove",
            "cases with an attacker Reset",
            "cases disputing an honestly replaced file",
        ],
        Holds::Both => vec![
            "cases disputing an honestly replaced file",
            "cases with an attacker Reset",
        ],
    });
    for what in wanted {
        assert!(seen.get(what).is_some_and(|&n| n > 0), "never: {what}");
    }
}

#[test]
fn stolen_computers_without_a_file() {
    attacked(Holds::Computers, "computers");
}

#[test]
fn a_replaced_file_alone() {
    attacked(Holds::File, "one replaced file");
}

#[test]
fn stolen_computers_with_a_replaced_file() {
    attacked(Holds::Both, "computers and a file");
}

#[test]
fn a_seed_replays_exactly() {
    for holds in [Holds::Computers, Holds::File, Holds::Both] {
        for seed in 0..5 {
            let frames = || -> Vec<FrameHash> {
                let world = history(holds, seed, &Tally::default());
                world.sim.frames.iter().map(Frame::hash).collect()
            };
            assert_eq!(frames(), frames(), "{holds:?} seed {seed}");
        }
    }
}

/// The user's "Take back control" sets an earlier one of the thief aside. A
/// disputed replacement must not bring the thief's back (4.4, overruled).
#[test]
fn attack_a_dispute_does_not_revive_a_reset_the_user_had_set_aside() {
    seeded(0, || {
        let mut world = World::new(0);
        let heads: Vec<FrameHash> = world.all.heads().iter().copied().collect();
        let user = Signer::File(0);
        let back = world.write(&heads, user, Op::Add(10)).unwrap();
        let theirs = Op::Reset(vec![0, MINE]);
        let theirs = world.write(&heads, Signer::File(0), theirs).unwrap();
        let ours = world.write(&[back], Signer::File(0), Op::Reset(vec![0, 10]));
        let seen = [theirs, ours.unwrap()];
        assert!(!world.all.membership().is_member(&identity(MINE).id()));

        let users = world.write(&seen, Signer::Computer(10), replaces_file_0(1));
        users.unwrap();
        let disputes = replaces_file_0(MINE);
        let planted = world.write(&[theirs], Signer::Computer(MINE), disputes);
        let more = Op::Add(MINE + 1);
        let more = world.write(&[planted.unwrap()], Signer::File(MINE), more);
        more.unwrap();

        let state = world.all.membership();
        assert_eq!(state.base, None);
        assert!(state.members.keys().all(|&id| !world.mine(id)));
        assert!(state.recovery.iter().all(|k| k.id() != file(MINE).id()));
    });
}

/// Computer 1 is stolen. It makes a recovery file of its own and resets with it,
/// listing everybody. The user then removes it: the key goes with the computer,
/// the older file does not take its place, and nothing it signs counts.
#[test]
fn attack_a_planted_key_that_reset_dies_with_its_computer() {
    seeded(0, || {
        let mut world = World::new(0);
        let heads: Vec<FrameHash> = world.all.heads().iter().copied().collect();
        let planted = Op::Rotate {
            new: MINE,
            old: None,
        };
        let planted = world.write(&heads, Signer::Computer(1), planted).unwrap();
        let keep = Op::Reset(vec![0, 1]);
        let reset = world.write(&[planted], Signer::File(MINE), keep).unwrap();
        let gone = world.write(&[reset], Signer::Computer(0), Op::Remove(1));
        let gone = gone.unwrap();

        let state = world.all.membership();
        assert_eq!(state.base, None);
        assert!(state.recovery_lost());
        assert!(state.recovery.iter().all(|k| k.id() != file(MINE).id()));
        assert!(
            world
                .write(&[gone], Signer::File(MINE), Op::Add(MINE))
                .is_none()
        );
        // With an old date it is admitted, and introduces nobody.
        world.write(&[reset], Signer::File(MINE), Op::Add(MINE));
        let state = world.all.membership();
        assert!(state.is_member(&identity(0).id()) && !state.is_member(&identity(MINE).id()));
    });
}

/// A vault restored to computer 10 by file 0.
fn restored() -> (World, FrameHash, FrameHash) {
    let mut world = World::new(0);
    let root = world.all.ordered()[0];
    world.held_files = vec![0];
    let back = world.write(&[root], Signer::File(0), Op::Add(10)).unwrap();
    (world, root, back)
}

fn replaces_file_0(new: u32) -> Op {
    Op::Rotate { new, old: Some(0) }
}

/// DESIGN 9, the replacement by a computer that goes back to the file. The file
/// alone takes away the new file and shuts out that computer. That is all: the
/// attacker gets no computer and no key in, the other computers stay, and one of
/// them makes a new file.
#[test]
fn limit_a_replaced_file_shuts_out_the_computers_that_go_back_to_it() {
    seeded(0, || {
        let (mut world, _, back) = restored();
        let users = world.write(&[back], Signer::Computer(10), replaces_file_0(1));
        let users = users.unwrap();
        let own = world.write(&[back], Signer::File(0), Op::Add(MINE));
        world.write(
            &[own.unwrap()],
            Signer::Computer(MINE),
            replaces_file_0(MINE),
        );
        world.write(&[back], Signer::File(0), Op::Remove(10));

        let state = world.all.membership();
        let ids: BTreeSet<PrincipalId> = state.members.keys().copied().collect();
        assert_eq!(ids, BTreeSet::from([identity(0).id(), identity(1).id()]));
        assert!(state.recovery.is_empty());

        let new = Op::Rotate { new: 2, old: None };
        world.write(&[users], Signer::Computer(0), new).unwrap();
        let state = world.all.membership();
        assert_eq!(state.current_recovery(), Some(&file(2).pubs()));
    });
}

/// The file let a computer in with a `Reset` the replacer had seen but that the
/// user's own `Reset` outranked. The thief's computer then co-signs the same new
/// key. Its `Reset` stays overruled (4.4): the dispute shuts out everybody that
/// goes back to the replaced file, the thief included, and the user's new file
/// takes the vault back.
#[test]
fn attack_agreeing_with_the_replacement_does_not_revive_an_outranked_reset() {
    seeded(0, || {
        let (mut world, root, back) = restored();
        let users = Op::Reset(vec![0, 10]);
        let users = world.write(&[back], Signer::File(0), users).unwrap();
        let theirs = Op::Reset(vec![10, MINE]);
        let theirs = world.write(&[root], Signer::File(0), theirs).unwrap();
        let seen = world.write(&[users, theirs], Signer::Computer(10), replaces_file_0(1));
        seen.unwrap();
        assert!(!world.all.membership().is_member(&identity(MINE).id()));
        let agrees = world.write(&[theirs], Signer::Computer(MINE), replaces_file_0(1));
        agrees.unwrap();

        let check = |world: &World, members: &[u32]| {
            let state = world.all.membership();
            let ids: BTreeSet<PrincipalId> = state.members.keys().copied().collect();
            let expected = members.iter().map(|&n| identity(n).id()).collect();
            assert_eq!(ids, expected);
            assert_eq!(state.current_recovery(), Some(&file(1).pubs()));
        };
        check(&world, &[]);
        // By the replaced file, after the replacement and with an old date.
        let heads: Vec<FrameHash> = world.all.heads().iter().copied().collect();
        let late = world.write(&heads, Signer::File(0), Op::Add(MINE + 1));
        assert!(late.is_none());
        world.write(&[root], Signer::File(0), Op::Add(MINE + 1));
        world.write(&[theirs], Signer::File(0), Op::Add(MINE + 1));
        check(&world, &[]);

        let heads: Vec<FrameHash> = world.all.heads().iter().copied().collect();
        let users = world.write(&heads, Signer::File(1), Op::Reset(vec![1, 10]));
        users.unwrap();
        world.write(&[theirs], Signer::Computer(MINE), Op::Add(MINE + 2));
        check(&world, &[1, 10]);
    });
}
