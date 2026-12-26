//! Random histories on several simulated computers (`testkit`).
//!
//! `cargo test -p voult-core --features testkit --test convergence`
//!
//! `VOULT_CASES` is the number of cases per test and `VOULT_SEED` the first
//! seed. Cases run on half the cores, or on `VOULT_THREADS`. The nightly run is
//! `VOULT_CASES=100000 cargo test --release ...`; to spread it over machines,
//! give each its own range of seeds.
#![cfg(feature = "testkit")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use voult_core::crypto::{Principal, SealedEpochKey};
use voult_core::frame::{Frame, FrameKind};
use voult_core::graph::Graph;
use voult_core::member::{MemberOp, Membership};
use voult_core::ops::{self, Op, Value};
use voult_core::testkit::{Mix, Sim, copy_graph, seeded};
use voult_core::vault::Vault;
use voult_core::{EpochId, FrameHash, PrincipalId};

/// About twenty seconds for the whole file in a debug build.
const DEFAULT_CASES: u64 = 800;
const STEPS: usize = 30;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{name} is not a number: {v}"))
    })
}

/// Prints the seed of a case that panics.
struct Report(u64);

impl Drop for Report {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("failing case: VOULT_SEED={} VOULT_CASES=1", self.0);
        }
    }
}

fn run_cases(case: impl Fn(u64) + Sync) {
    let first = env("VOULT_SEED", 0);
    let end = first + env("VOULT_CASES", DEFAULT_CASES);
    let next = AtomicU64::new(first);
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
                    if seed >= end {
                        break;
                    }
                    let _report = Report(seed);
                    seeded(seed, || case(seed));
                }
            });
        }
    });
}

/// A history of `STEPS` actions on two to five computers, then a full exchange.
fn history(seed: u64, mix: Mix) -> Sim {
    let mut sim = Sim::new(seed, 2 + (seed % 4) as usize);
    sim.run(STEPS, mix);
    sim.full_exchange();
    // 4.8: the export holds the last view shown, and nothing ever shown is lost.
    for (c, computer) in sim.computers.iter().enumerate() {
        computer.check_export(sim.is_member(c));
    }
    sim
}

/// The same membership everywhere, and the same state on every member. A fresh
/// load of the frames, which admits them in another order, agrees.
fn assert_converged(sim: &Sim) {
    let first = &sim.computers[0].vault;
    let membership = first.graph().membership();
    for computer in &sim.computers {
        let graph = computer.vault.graph();
        assert_eq!(graph.len(), sim.frames.len());
        assert_eq!(graph.membership(), membership);
    }
    let members = sim.members();
    let Some(&one) = members.first() else {
        return;
    };
    let state = sim.computers[one].vault.state();
    for &c in &members {
        let vault = &sim.computers[c].vault;
        assert!(vault.state() == state, "computer {c} differs");
        let reopened = Vault::open(copy_graph(vault.graph()), sim.computers[c].keys.clone());
        assert_eq!(reopened.graph().membership(), membership);
        assert!(reopened.state() == state, "computer {c} differs on reload");
    }
}

// -- DESIGN section 6 again, the slow and obvious way ------------------------

/// `(depth, frame, index in the frame)`: canonical order of operations.
type Pos = (u64, FrameHash, usize);

/// Every frame's ancestors, from the parent lists alone.
fn ancestors(graph: &Graph) -> HashMap<FrameHash, BTreeSet<FrameHash>> {
    let mut all: HashMap<FrameHash, BTreeSet<FrameHash>> = HashMap::new();
    for hash in graph.ordered() {
        let mut set = BTreeSet::new();
        for parent in &graph.get(hash).unwrap().header().parents {
            set.insert(*parent);
            set.extend(all[parent].iter().copied());
        }
        all.insert(*hash, set);
    }
    all
}

struct Past(HashMap<FrameHash, BTreeSet<FrameHash>>);

impl Past {
    fn supersedes(&self, a: Pos, b: Pos) -> bool {
        if a.1 == b.1 {
            a.2 > b.2
        } else {
            self.0[&a.1].contains(&b.1)
        }
    }

    /// Every write is superseded by one of `removers`, and there is one.
    fn covered(&self, writes: &[Pos], removers: &[Pos]) -> bool {
        !removers.is_empty()
            && writes
                .iter()
                .all(|&w| removers.iter().any(|&r| self.supersedes(r, w)))
    }
}

#[derive(Default)]
struct RefItem {
    fields: BTreeMap<String, Vec<(Pos, Value, u64)>>,
    writes: Vec<(Pos, u64)>,
    trashes: Vec<Pos>,
    purges: Vec<Pos>,
}

/// No lost or invented write, and "two versions" exactly when DESIGN 6 says so.
/// Returns (items flagged, items trashed, items purged).
fn assert_state_matches_reference(sim: &Sim, c: usize) -> [u64; 3] {
    let vault = &sim.computers[c].vault;
    let (graph, state) = (vault.graph(), vault.state());
    let past = Past(ancestors(graph));
    let mut items: BTreeMap<_, RefItem> = BTreeMap::new();
    let mut folders: BTreeMap<_, (Vec<Pos>, Vec<Pos>, String)> = BTreeMap::new();
    let mut settings = BTreeMap::new();
    let mut password = None;
    for hash in graph.ordered() {
        let frame = graph.get(hash).unwrap();
        let header = frame.header();
        let Some(key) = header.epoch.and_then(|e| vault.epoch_keys().get(&e)) else {
            continue;
        };
        if !graph.counts(hash) {
            continue;
        }
        let plain = frame.open(key).expect("opens");
        for (index, op) in ops::decode(&plain)
            .expect("decodes")
            .into_iter()
            .enumerate()
        {
            let pos = (header.depth, *hash, index);
            let at = header.created_ms;
            match op {
                Op::Set { item, field, value } => {
                    let log = items.entry(item).or_default();
                    log.writes.push((pos, at));
                    log.fields.entry(field).or_default().push((pos, value, at));
                }
                Op::Restore { item } => items.entry(item).or_default().writes.push((pos, at)),
                Op::Trash { item } => items.entry(item).or_default().trashes.push(pos),
                Op::Purge { item } => items.entry(item).or_default().purges.push(pos),
                Op::FolderSet { folder, name } => {
                    let log = folders.entry(folder).or_default();
                    log.0.push(pos);
                    log.2 = name;
                }
                Op::FolderTrash { folder } => folders.entry(folder).or_default().1.push(pos),
                Op::VaultSet { key, value } => {
                    settings.insert(key, value);
                }
                Op::PasswordSet(_) => password = Some(*hash),
                Op::Unknown { .. } => {}
            }
        }
    }

    let [mut flagged, mut trashed, mut purged] = [0; 3];
    let mut expected = BTreeSet::new();
    for (id, log) in &items {
        if log.fields.is_empty() {
            continue;
        }
        let writes: Vec<Pos> = log.writes.iter().map(|w| w.0).collect();
        if past.covered(&writes, &log.purges) {
            purged += 1;
            continue;
        }
        expected.insert(*id);
        let item = state.items.get(id).expect("an item was lost");
        assert_eq!(item.trashed, past.covered(&writes, &log.trashes));
        trashed += u64::from(item.trashed);
        assert_eq!(
            item.created_ms,
            log.writes.iter().map(|w| w.1).min().unwrap()
        );
        assert!(item.fields.keys().eq(log.fields.keys()), "a field was lost");
        let mut modified = 0;
        let mut two_versions = false;
        for (name, writes) in &log.fields {
            let field = &item.fields[name];
            // All writes were pushed in canonical order.
            let newest = writes.iter().rev();
            assert!(
                field
                    .writes
                    .iter()
                    .map(|w| (w.frame, &w.value))
                    .eq(newest.clone().map(|w| (w.0.1, &w.1))),
                "history of {name}"
            );
            let (_, winner, at) = writes.last().unwrap();
            modified = modified.max(*at);
            let rivals: Vec<usize> = newest
                .enumerate()
                .filter(|(_, w)| {
                    w.1 != *winner && !writes.iter().any(|o| past.supersedes(o.0, w.0))
                })
                .map(|(i, _)| i)
                .collect();
            let mut found = field.rivals.clone();
            found.sort_unstable();
            assert_eq!(found, rivals, "rivals of {name}");
            two_versions |= name == "password" && !rivals.is_empty();
        }
        assert_eq!(item.modified_ms, modified);
        assert_eq!(item.two_versions, two_versions);
        flagged += u64::from(two_versions);
    }
    assert!(state.items.keys().eq(expected.iter()), "an item too many");
    let folders: BTreeMap<_, _> = folders
        .into_iter()
        .filter(|(_, (writes, trashes, _))| !writes.is_empty() && !past.covered(writes, trashes))
        .map(|(id, log)| (id, log.2))
        .collect();
    assert_eq!(state.folders, folders);
    assert_eq!(state.settings, settings);
    assert_eq!(state.password.as_ref().map(|p| p.0), password);
    [flagged, trashed, purged]
}

fn member_op(frame: &Frame) -> Option<MemberOp> {
    (frame.header().kind == FrameKind::Member).then(|| MemberOp::decode(frame.body()))?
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

fn created_epoch(op: &MemberOp) -> Option<EpochId> {
    match op {
        MemberOp::Genesis { epoch, .. }
        | MemberOp::Remove { epoch, .. }
        | MemberOp::Epoch { epoch, .. }
        | MemberOp::Reset { epoch, .. }
        | MemberOp::RotateRecovery { epoch, .. } => Some(*epoch),
        MemberOp::Add { .. } | MemberOp::Share { .. } => None,
    }
}

/// The epochs `who` can actually open from everything ever written.
fn openable(sim: &Sim, who: &impl Principal) -> BTreeSet<EpochId> {
    let id = who.id();
    sim.frames
        .iter()
        .filter_map(member_op)
        .flat_map(|op| sealed(&op).to_vec())
        .filter(|s| s.recipient == id)
        .filter_map(|s| s.open(who).ok().map(|key| key.id()))
        .collect()
}

/// The membership of `frame`'s ancestors: what its writer worked from.
fn own_view(sim: &Sim, frame: &Frame) -> Membership {
    let graph = sim.computers[0].vault.graph();
    let mut below: BTreeSet<FrameHash> = frame.header().parents.iter().copied().collect();
    let mut queue: Vec<FrameHash> = below.iter().copied().collect();
    while let Some(hash) = queue.pop() {
        for parent in &graph.get(&hash).unwrap().header().parents {
            if below.insert(*parent) {
                queue.push(*parent);
            }
        }
    }
    let mut frames = graph
        .ordered()
        .iter()
        .filter(|h| below.contains(h))
        .map(|h| graph.get(h).unwrap().clone());
    let genesis = frames.next().expect("genesis is below every frame");
    let (own, _) = Graph::load(genesis, frames.collect()).expect("genesis is valid");
    own.membership().clone()
}

/// A member or the current recovery key.
fn current_in(view: &Membership, id: &PrincipalId) -> bool {
    view.is_member(id) || view.current_recovery().is_some_and(|key| key.id() == *id)
}

/// Nobody who knows a computer is out hands it a key, or writes under one it
/// holds. Returns how many (removed computer, later epoch) pairs were checked.
fn assert_removed_are_shut_out(sim: &Sim) -> u64 {
    // At the time of writing: keys only to current principals, data only under
    // epochs that nobody else holds. A frame can itself change who is current (a
    // removal can decide a dispute over a recovery file the other way), so what
    // its writer saw before writing it counts too.
    for frame in &sim.frames {
        let view = &sim.views[&frame.hash()];
        if let Some(op) = member_op(frame) {
            // A rotation seals to the key it names, listed last or not.
            let new = match &op {
                MemberOp::RotateRecovery { recovery, .. } => Some(recovery.id()),
                _ => None,
            };
            let mut own = None;
            for s in sealed(&op) {
                let id = &s.recipient;
                if !current_in(view, id) && Some(*id) != new {
                    let own = own.get_or_insert_with(|| own_view(sim, frame));
                    assert!(current_in(own, id), "sealed to an outsider: {frame:?}");
                }
            }
        } else {
            let epoch = frame.header().epoch.expect("data has an epoch");
            if !view.holders[&epoch].iter().all(|id| current_in(view, id)) {
                let own = own_view(sim, frame);
                let clean = own.holders[&epoch].iter().all(|id| current_in(&own, id));
                assert!(clean, "unclean epoch: {frame:?}");
            }
        }
    }

    // And in the end: what a removed computer can open.
    let graph = sim.computers[0].vault.graph();
    let removed = &graph.membership().removed;
    let mut checked = 0;
    for computer in sim.computers.iter().filter(|c| removed.contains(&c.id)) {
        let opens = openable(sim, &computer.keys);
        for frame in &sim.frames {
            let Some(epoch) = member_op(frame).as_ref().and_then(created_epoch) else {
                continue;
            };
            let gone = |f: &Frame| sim.views[&f.hash()].removed.contains(&computer.id);
            // A removal can put its own author out; it did not know that then.
            if !gone(frame) || !own_view(sim, frame).removed.contains(&computer.id) {
                continue;
            }
            // A later Reset, or the removal of whoever added the remover, can
            // void a removal for a while; then the computer is a member again.
            let voided = sim
                .frames
                .iter()
                .any(|f| graph.is_ancestor(&frame.hash(), &f.hash()) && !gone(f));
            if !voided {
                checked += 1;
                assert!(
                    !opens.contains(&epoch),
                    "{:?} reads past removal",
                    computer.id
                );
            }
        }
    }
    checked
}

/// Every current member, and the current recovery file, reads every counted frame
/// whose key some current member holds.
///
/// The exception no code can close: a key no current member was ever given. Its
/// holders wrote data and were removed (or left out by a Reset) before they saw
/// the computers that stayed. A recovery file made or used on the same side of
/// the split may lack it too, but the file that was current where the key was
/// made never does. Returns how many such keys counted data is under.
fn assert_current_read_everything(sim: &Sim) -> u64 {
    let members = sim.members();
    let graph = sim.computers[0].vault.graph();
    // No file when concurrent rotations have left the vault without one.
    let file = sim.current_secret(0).map(|s| openable(sim, &s.keys()));
    let all_files: BTreeSet<EpochId> = sim
        .secrets
        .iter()
        .flat_map(|s| openable(sim, &s.keys()))
        .collect();
    let held: BTreeSet<EpochId> = members
        .iter()
        .flat_map(|&c| openable(sim, &sim.computers[c].keys))
        .collect();
    let mut orphaned = BTreeSet::new();
    let mut unread = 0;
    for frame in sim.data_frames().filter(|f| graph.counts(&f.hash())) {
        let epoch = frame.header().epoch.expect("data has an epoch");
        // An epoch made while the vault had no recovery key, and never shared
        // with one, is for computers only (DESIGN 4.1).
        if !all_files.contains(&epoch) {
            let made = sim
                .frames
                .iter()
                .find(|f| member_op(f).as_ref().and_then(created_epoch) == Some(epoch))
                .expect("every epoch has a frame");
            assert!(
                own_view(sim, made).current_recovery().is_none(),
                "key lost for good: {frame:?}"
            );
        }
        if held.contains(&epoch) {
            if let Some(file) = &file {
                assert!(file.contains(&epoch), "recovery file cannot read {frame:?}");
            }
        } else {
            orphaned.insert(epoch);
            unread += 1;
        }
    }
    for &c in &members {
        let vault = &sim.computers[c].vault;
        // Exactly the frames whose key no member has, and no other.
        assert_eq!(vault.unreadable(), unread, "computer {c}");
        for epoch in &held {
            assert!(vault.epoch_keys().contains_key(epoch), "computer {c}");
        }
    }
    orphaned.len() as u64
}

#[test]
fn edits_delivered_in_any_order_converge() {
    let seen: [AtomicU64; 3] = Default::default();
    run_cases(|seed| {
        let sim = history(seed, Mix::Edits);
        assert_converged(&sim);
        for (total, n) in seen.iter().zip(assert_state_matches_reference(&sim, 0)) {
            total.fetch_add(n, Ordering::Relaxed);
        }
        // Nobody was removed, so there is nothing to lose a key with.
        assert_eq!(assert_current_read_everything(&sim), 0);
    });
    // The generator must reach two versions, trash and purge.
    if env("VOULT_CASES", DEFAULT_CASES) >= DEFAULT_CASES {
        let seen = seen.map(AtomicU64::into_inner);
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
    }
}

#[test]
fn membership_changes_converge_and_keys_reach_exactly_the_right_principals() {
    let checked = AtomicU64::new(0);
    run_cases(|seed| {
        let sim = history(seed, Mix::Membership);
        assert_converged(&sim);
        if let Some(&one) = sim.members().first() {
            assert_state_matches_reference(&sim, one);
        }
        checked.fetch_add(assert_removed_are_shut_out(&sim), Ordering::Relaxed);
        assert_current_read_everything(&sim);
    });
    if env("VOULT_CASES", DEFAULT_CASES) >= DEFAULT_CASES {
        assert!(
            checked.load(Ordering::Relaxed) > 0,
            "no removal was checked"
        );
    }
}
