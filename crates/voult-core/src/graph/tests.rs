//! Admission, ancestry and order independence with real signatures.

use std::time::Instant;

use proptest::prelude::*;

use super::*;
use crate::crypto::{
    DeviceKeys, EpochKey, Key, Principal, RecoveryKeys, RecoveryPubs, RecoverySecret,
    SealedEpochKey,
};
use crate::frame::{Header, VERSION};
use crate::ids::EpochId;

fn device(n: u8) -> DeviceKeys {
    DeviceKeys {
        sign: [n; 32],
        kem: [n; 32],
        net: [n; 32],
    }
}
fn recovery(n: u8) -> RecoveryKeys {
    RecoverySecret::from_bytes([n; 20]).keys()
}
fn epoch_key() -> EpochKey {
    EpochKey(Key::from_bytes([4; 32]))
}

fn genesis() -> Frame {
    let op = MemberOp::Genesis {
        recovery: recovery(0).pubs(),
        first_device: device(1).pubs(),
        epoch: epoch_key().id(),
        sealed: vec![],
    };
    let header = Header {
        version: VERSION,
        vault_id: VaultId::ZERO,
        kind: FrameKind::Member,
        author: recovery(0).id(),
        parents: vec![],
        depth: 0,
        epoch: None,
        created_ms: 0,
    };
    Frame::sign_member(header, &op.encode(), &recovery(0)).unwrap()
}

/// A graph plus every frame put into it, genesis first.
struct Sim {
    graph: Graph,
    frames: Vec<Frame>,
}

impl Sim {
    fn new() -> Self {
        let genesis = genesis();
        Self {
            graph: Graph::new(genesis.clone()).unwrap(),
            frames: vec![genesis],
        }
    }

    fn root(&self) -> FrameHash {
        self.frames[0].hash()
    }

    fn header(&self, parents: &[FrameHash], author: PrincipalId, kind: FrameKind) -> Header {
        let mut parents = parents.to_vec();
        parents.sort();
        parents.dedup();
        let depth = 1 + parents
            .iter()
            .map(|p| self.graph.get(p).unwrap().header().depth)
            .max()
            .unwrap();
        Header {
            version: VERSION,
            vault_id: self.graph.vault_id(),
            kind,
            author,
            parents,
            depth,
            epoch: (kind == FrameKind::Data).then(|| epoch_key().id()),
            created_ms: 0,
        }
    }

    fn member_frame(&self, parents: &[FrameHash], by: &impl Principal, op: &MemberOp) -> Frame {
        let header = self.header(parents, by.id(), FrameKind::Member);
        Frame::sign_member(header, &op.encode(), by).unwrap()
    }

    fn data_frame(&self, parents: &[FrameHash], by: &impl Principal, text: &[u8]) -> Frame {
        let header = self.header(parents, by.id(), FrameKind::Data);
        Frame::sign_data(header, text, &epoch_key(), by).unwrap()
    }

    fn put(&mut self, frame: Frame) -> Result<FrameHash, Reject> {
        let hash = frame.hash();
        assert_eq!(self.graph.insert(frame.clone())?, Insert::Added);
        self.frames.push(frame);
        Ok(hash)
    }

    #[track_caller]
    fn op(&mut self, parents: &[FrameHash], by: &impl Principal, op: MemberOp) -> FrameHash {
        let frame = self.member_frame(parents, by, &op);
        self.put(frame).expect("admitted")
    }

    #[track_caller]
    fn data(&mut self, parents: &[FrameHash], by: &impl Principal) -> FrameHash {
        // The frame count keeps otherwise identical frames apart.
        let frame = self.data_frame(parents, by, &self.frames.len().to_le_bytes());
        self.put(frame).expect("admitted")
    }
}

fn add(n: u8) -> MemberOp {
    MemberOp::Add {
        device: device(n).pubs(),
        sealed: vec![],
    }
}
fn remove(n: u8) -> MemberOp {
    MemberOp::Remove {
        device: device(n).id(),
        epoch: EpochId([n; 32]),
        sealed: vec![],
    }
}
fn reset(members: &[u8]) -> MemberOp {
    MemberOp::Reset {
        members: members.iter().map(|&n| device(n).pubs()).collect(),
        epoch: EpochId([250; 32]),
        sealed: vec![],
    }
}
fn rotate(vault: VaultId, new: u8, old: Option<u8>) -> MemberOp {
    let recovery_pubs = recovery(new).pubs();
    MemberOp::RotateRecovery {
        recovery: recovery_pubs,
        epoch: EpochId([200; 32]),
        sealed: vec![],
        cosign: old.map(|old| Cosign::sign(vault, &recovery(old), recovery_pubs.id())),
    }
}
fn ids(graph: &Graph) -> Vec<PrincipalId> {
    graph.membership().members.keys().copied().collect()
}
fn sorted(ns: &[u8]) -> Vec<PrincipalId> {
    let mut out: Vec<_> = ns.iter().map(|&n| device(n).id()).collect();
    out.sort();
    out
}
fn current(graph: &Graph) -> RecoveryPubs {
    *graph.membership().current_recovery()
}

// -- section 3: admission ----------------------------------------------------

#[test]
fn genesis_must_be_signed_by_the_recovery_key_it_names() {
    let good = genesis();
    let op = MemberOp::decode(good.body()).unwrap();
    let header = good.header().clone();
    let forged = Frame::sign_member(header.clone(), &op.encode(), &recovery(1)).unwrap();
    assert_eq!(Graph::new(forged).err(), Some(Reject::BadSignature));
    let other_author = Header {
        author: recovery(1).id(),
        ..header.clone()
    };
    let frame = Frame::sign_member(other_author, &op.encode(), &recovery(1)).unwrap();
    assert_eq!(Graph::new(frame).err(), Some(Reject::NotAuthorised));
    let frame = Frame::sign_member(header, &add(2).encode(), &recovery(0)).unwrap();
    assert_eq!(Graph::new(frame).err(), Some(Reject::NotAuthorised));
    let sim = Sim::new();
    let child = sim.member_frame(&[sim.root()], &device(1), &add(2));
    assert_eq!(Graph::new(child).err(), Some(Reject::WrongVault));
}

#[test]
fn admission_refuses_in_the_order_of_section_3() {
    let mut sim = Sim::new();
    let root = sim.root();
    let header = sim.header(&[root], device(1).id(), FrameKind::Member);
    let body = add(2).encode();
    let signed =
        |header: Header, body: &[u8]| Frame::sign_member(header, body, &device(1)).unwrap();

    let wrong_vault = signed(
        Header {
            vault_id: VaultId([9; 32]),
            ..header.clone()
        },
        &body,
    );
    assert_eq!(sim.graph.insert(wrong_vault), Err(Reject::WrongVault));
    let deep = signed(
        Header {
            depth: 2,
            ..header.clone()
        },
        &body,
    );
    assert_eq!(sim.graph.insert(deep), Err(Reject::WrongDepth));
    let stranger = sim.member_frame(&[root], &device(7), &add(2));
    assert_eq!(sim.graph.insert(stranger), Err(Reject::NotAuthorised));
    let data = sim.data_frame(&[root], &device(7), b"x");
    assert_eq!(sim.graph.insert(data), Err(Reject::NotAuthorised));
    // The recovery key may not write data.
    let data = sim.data_frame(&[root], &recovery(0), b"x");
    assert_eq!(sim.graph.insert(data), Err(Reject::NotAuthorised));
    let forged = Frame::sign_member(header.clone(), &body, &device(7)).unwrap();
    assert_eq!(sim.graph.insert(forged), Err(Reject::BadSignature));
    let trailing = signed(header.clone(), &[body.as_slice(), &[0]].concat());
    assert!(matches!(
        sim.graph.insert(trailing),
        Err(Reject::BadMemberOp(_))
    ));
    let other_genesis = {
        let g = genesis();
        let header = Header {
            created_ms: 5,
            ..g.header().clone()
        };
        Frame::sign_member(header, g.body(), &recovery(0)).unwrap()
    };
    assert_eq!(sim.graph.insert(other_genesis), Err(Reject::WrongVault));
    assert_eq!(sim.graph.insert(genesis()), Ok(Insert::Duplicate));
    assert_eq!(sim.graph.len(), 1);
}

#[test]
fn a_frame_waits_for_its_parents_and_descendants_of_a_rejected_frame_stay_out() {
    let mut sim = Sim::new();
    let root = sim.root();
    let mut full = Sim::new();
    let added = full.op(&[root], &device(1), add(2));
    let data = full.data(&[added], &device(2));
    let child = full.graph.get(&data).unwrap().clone();
    assert_eq!(
        sim.graph.insert(child.clone()),
        Ok(Insert::Missing(vec![added]))
    );
    assert!(!sim.graph.contains(&data));
    sim.put(full.graph.get(&added).unwrap().clone()).unwrap();
    assert_eq!(sim.graph.insert(child), Ok(Insert::Added));
}

#[test]
fn a_cosign_must_be_signed_by_the_old_key_over_this_vault_and_new_key() {
    let mut sim = Sim::new();
    let root = sim.root();
    let vault = sim.graph.vault_id();
    let new = recovery(1).pubs();
    for cosign in [
        Cosign::sign(VaultId([9; 32]), &recovery(0), new.id()),
        Cosign::sign(vault, &recovery(0), recovery(2).id()),
        Cosign {
            old: recovery(0).id(),
            ..Cosign::sign(vault, &recovery(2), new.id())
        },
    ] {
        let op = MemberOp::RotateRecovery {
            recovery: new,
            epoch: EpochId([1; 32]),
            sealed: vec![],
            cosign: Some(cosign),
        };
        let frame = sim.member_frame(&[root], &device(1), &op);
        assert!(matches!(
            sim.graph.insert(frame),
            Err(Reject::BadMemberOp(_))
        ));
    }
    sim.op(&[root], &device(1), rotate(vault, 1, Some(0)));
    assert_eq!(current(&sim.graph), new);
}

#[test]
fn a_view_is_the_member_ancestors_and_is_shared_between_data_frames() {
    let mut sim = Sim::new();
    let mut at = sim.root();
    for _ in 0..50 {
        at = sim.data(&[at], &device(1));
    }
    // Empty, and "genesis only".
    assert_eq!(sim.graph.views.len(), 2);
    let resolved = sim
        .graph
        .views
        .iter()
        .filter(|v| v.resolution.get().is_some())
        .count();
    assert_eq!(resolved, 1);
}

#[test]
fn a_rejected_frame_leaves_no_view_behind() {
    // Anyone who can write to the mailbox can name any two frames as parents.
    let mut sim = Sim::new();
    let root = sim.root();
    let a = sim.op(&[root], &device(1), add(2));
    // A third branch in between: otherwise the graph has seen `a` and `b`
    // together already, as the set of everything.
    sim.op(&[root], &device(1), add(4));
    let b = sim.op(&[root], &device(1), add(3));
    let views = sim.graph.views.len();
    let stranger = sim.data_frame(&[a, b], &device(7), b"x");
    assert_eq!(sim.graph.insert(stranger), Err(Reject::NotAuthorised));
    let header = sim.header(&[a, b], device(1).id(), FrameKind::Data);
    let forged = Frame::sign_data(header, b"x", &epoch_key(), &device(7)).unwrap();
    assert_eq!(sim.graph.insert(forged), Err(Reject::BadSignature));
    assert_eq!(sim.graph.views.len(), views);
    assert_eq!(sim.graph.view_ids.len(), views);
    // The same union is still usable afterwards.
    let data = sim.data(&[a, b], &device(1));
    assert!(sim.graph.counts(&data));
}

// -- heads, order, missing ----------------------------------------------------

#[test]
fn heads_order_and_missing_from() {
    let mut sim = Sim::new();
    let root = sim.root();
    let a = sim.data(&[root], &device(1));
    let b = sim.data(&[root], &device(1));
    let a2 = sim.data(&[a], &device(1));
    assert_eq!(sim.graph.heads(), &BTreeSet::from([a2, b]));
    let mut first = [a, b];
    first.sort();
    assert_eq!(sim.graph.ordered(), [root, first[0], first[1], a2]);
    assert_eq!(sim.graph.missing_from(&[]), sim.graph.ordered());
    assert_eq!(sim.graph.missing_from(&[a2]), [b]);
    assert_eq!(sim.graph.missing_from(&[b, FrameHash([3; 32])]), [a, a2]);
    assert!(sim.graph.is_ancestor(&a, &a2) && !sim.graph.is_ancestor(&b, &a2));
    assert!(!sim.graph.is_ancestor(&a, &a));
}

#[test]
fn load_reports_what_it_could_not_add() {
    let mut sim = Sim::new();
    let root = sim.root();
    let ok = sim.data(&[root], &device(1));
    let stranger = sim.data_frame(&[root], &device(7), b"x");
    let lying = {
        let header = Header {
            depth: 0,
            parents: vec![ok],
            ..sim.header(&[ok], device(1).id(), FrameKind::Data)
        };
        Frame::sign_data(header, b"x", &epoch_key(), &device(1)).unwrap()
    };
    let forged = {
        let header = sim.header(&[ok], device(1).id(), FrameKind::Data);
        Frame::sign_data(header, b"x", &epoch_key(), &device(7)).unwrap()
    };
    let orphan = {
        let header = Header {
            parents: vec![stranger.hash()],
            depth: 2,
            ..sim.header(&[root], device(1).id(), FrameKind::Data)
        };
        Frame::sign_data(header, b"x", &epoch_key(), &device(1)).unwrap()
    };
    // Another vault's frame is refused outright, even with its parents unknown.
    let foreign = {
        let header = Header {
            vault_id: VaultId([9; 32]),
            parents: vec![FrameHash([9; 32])],
            ..sim.header(&[root], device(1).id(), FrameKind::Data)
        };
        Frame::sign_data(header, b"x", &epoch_key(), &device(1)).unwrap()
    };
    let frames = vec![
        foreign.clone(),
        orphan.clone(),
        lying.clone(),
        forged.clone(),
        stranger.clone(),
        sim.frames[1].clone(),
        sim.frames[1].clone(),
        genesis(),
    ];
    let (graph, mut rejected) = Graph::load(genesis(), frames).unwrap();
    assert_eq!(graph.len(), 2);
    rejected.sort_by_key(|(h, _)| *h);
    let mut expected = vec![
        (foreign.hash(), Reject::WrongVault),
        (orphan.hash(), Reject::Orphaned),
        (lying.hash(), Reject::WrongDepth),
        (forged.hash(), Reject::BadSignature),
        (stranger.hash(), Reject::NotAuthorised),
    ];
    expected.sort_by_key(|(h, _)| *h);
    assert_eq!(rejected, expected);
}

/// Parent choices for a random DAG of data frames.
fn dag() -> impl Strategy<Value = Vec<(u8, u8, bool)>> {
    proptest::collection::vec((0u8..6, any::<u8>(), any::<bool>()), 1..40)
}

/// `cases` per commit; `PROPTEST_CASES` overrides it for the nightly run.
fn config(cases: u32) -> ProptestConfig {
    let mut config = ProptestConfig::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = cases;
    }
    config
}

proptest! {
    #![proptest_config(config(64))]

    #[test]
    fn is_ancestor_agrees_with_a_breadth_first_search(steps in dag()) {
        let mut sim = Sim::new();
        let mut all = vec![sim.root()];
        for (near, far, merge) in steps {
            // Mostly near the tip, sometimes anywhere, sometimes a merge of both.
            let tip = all[all.len() - 1 - usize::from(near) % all.len().min(3)];
            let other = all[usize::from(far) % all.len()];
            let parents = match (merge, near) {
                (true, _) => vec![tip, other],
                (false, 5) => vec![other],
                _ => vec![tip],
            };
            all.push(sim.data(&parents, &device(1)));
            // Checked while the graph grows, as cuts change on every insert.
            for b in &all {
                let mut below = HashSet::new();
                let mut queue = vec![*b];
                while let Some(h) = queue.pop() {
                    for p in &sim.graph.get(&h).unwrap().header().parents {
                        if below.insert(*p) {
                            queue.push(*p);
                        }
                    }
                }
                for a in &all {
                    prop_assert_eq!(sim.graph.is_ancestor(a, b), below.contains(a));
                }
            }
        }
    }
}

// -- order independence -------------------------------------------------------

type Step = (u8, u8, u8, u8, u8);

/// Turns random bytes into a graph of operations that are all admitted.
fn generate(steps: &[Step]) -> Sim {
    let mut sim = Sim::new();
    let devices: Vec<DeviceKeys> = (1..=6).map(device).collect();
    let recoveries: Vec<RecoveryKeys> = (0..5).map(recovery).collect();
    let vault = sim.graph.vault_id();
    for &(p1, p2, kind, who, what) in steps {
        let hashes: Vec<FrameHash> = sim.frames.iter().map(Frame::hash).collect();
        let near = hashes[hashes.len() - 1 - usize::from(p1) % hashes.len().min(4)];
        let mut parents = vec![near];
        if p2 % 3 == 0 {
            parents.push(hashes[usize::from(p2 / 3) % hashes.len()]);
        }
        let indexes: Vec<usize> = parents.iter().map(|p| sim.graph.index[p]).collect();
        let own = sim.graph.union_of(&indexes);
        let view = sim.graph.resolution(own).membership.clone();

        let members: Vec<&DeviceKeys> =
            devices.iter().filter(|d| view.is_member(&d.id())).collect();
        let stack: Vec<&RecoveryKeys> = view
            .recovery
            .iter()
            .filter_map(|k| recoveries.iter().find(|r| r.pubs() == *k))
            .collect();
        let pick = |n: u8, len: usize| usize::from(n) % len.max(1);
        let target = 1 + what % 6;
        let fresh = what % 5;
        // A member, or now and then the current recovery key.
        let by_member = members.get(pick(who, members.len())).copied();
        let use_recovery = who >= 220 || by_member.is_none();
        let current = stack.last().copied().unwrap();
        let sealed = vec![SealedEpochKey {
            epoch: EpochId([what % 7; 32]),
            recipient: device(target).id(),
            sealed: vec![],
        }];
        let op = match kind % 8 {
            0 | 1 => {
                if let Some(by) = by_member {
                    sim.data(&parents, by);
                }
                continue;
            }
            2 => add(target),
            3 => remove(target),
            4 => MemberOp::Share { sealed },
            5 => rotate(vault, fresh, None),
            6 => {
                let old = stack[pick(what / 5, stack.len())].id();
                let old = (0..5u8).find(|&n| recovery(n).id() == old).unwrap();
                rotate(vault, fresh, Some(old))
            }
            _ => reset(&[target, 1 + (what / 6) % 6]),
        };
        let frame = match op {
            MemberOp::Reset { .. } => {
                sim.member_frame(&parents, stack[pick(who, stack.len())], &op)
            }
            MemberOp::RotateRecovery { .. } => match by_member {
                Some(by) => sim.member_frame(&parents, by, &op),
                None => continue,
            },
            _ if use_recovery => sim.member_frame(&parents, current, &op),
            _ => sim.member_frame(&parents, by_member.unwrap(), &op),
        };
        // Not every choice is allowed; those are simply not part of the graph.
        if !sim.graph.contains(&frame.hash()) {
            let _ = sim.put(frame);
        }
    }
    sim
}

fn assert_same(a: &Graph, b: &Graph) {
    assert_eq!(a.len(), b.len());
    assert_eq!(a.ordered(), b.ordered());
    assert_eq!(a.heads(), b.heads());
    assert_eq!(a.membership(), b.membership());
    for hash in a.ordered() {
        assert_eq!(a.counts(hash), b.counts(hash), "{hash:?}");
    }
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn any_arrival_order_and_load_give_the_same_result(
        steps in proptest::collection::vec(any::<Step>(), 1..40),
        order in any::<proptest::sample::Index>(),
        shuffle in proptest::collection::vec(any::<u32>(), 40),
    ) {
        let sim = generate(&steps);
        let mut rest = sim.frames[1..].to_vec();
        if !rest.is_empty() {
            let at = order.index(rest.len());
            rest.rotate_left(at);
        }
        let mut keyed: Vec<_> = rest.into_iter().zip(shuffle).collect();
        keyed.sort_by_key(|(_, k)| *k);
        let shuffled: Vec<Frame> = keyed.into_iter().map(|(f, _)| f).collect();

        let mut one_by_one = Graph::new(genesis()).unwrap();
        let mut pending = shuffled.clone();
        while !pending.is_empty() {
            let before = pending.len();
            pending.retain(|f| {
                matches!(one_by_one.insert(f.clone()), Ok(Insert::Missing(_)))
            });
            // Looked at between inserts, so a stale cached view would show.
            let _ = one_by_one.membership();
            prop_assert!(pending.len() < before);
        }
        assert_same(&sim.graph, &one_by_one);

        let (loaded, rejected) = Graph::load(genesis(), shuffled).unwrap();
        prop_assert!(rejected.is_empty());
        assert_same(&sim.graph, &loaded);

        // What the specification promises of every result.
        let state = loaded.membership();
        prop_assert!(!state.recovery.is_empty());
        prop_assert!(state.members.keys().all(|id| !state.removed.contains(id)));
    }
}

/// The generator above is only worth something if it reaches the hard cases.
#[test]
fn the_generator_produces_removals_rotations_and_resets() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 24) as u8
    };
    let (mut removed, mut based, mut rotated, mut uncounted) = (0, 0, 0, 0);
    for _ in 0..100 {
        let steps: Vec<Step> = (0..40)
            .map(|_| (next(), next(), next(), next(), next()))
            .collect();
        let sim = generate(&steps);
        let state = sim.graph.membership();
        removed += usize::from(!state.removed.is_empty());
        based += usize::from(state.base.is_some());
        rotated += usize::from(*state.current_recovery() != recovery(0).pubs());
        uncounted += sim
            .frames
            .iter()
            .filter(|f| f.header().kind == FrameKind::Data && !sim.graph.counts(&f.hash()))
            .count();
    }
    println!("removed {removed}, based {based}, rotated {rotated}, uncounted {uncounted}");
    assert!(removed > 20 && based > 10 && rotated > 10 && uncounted > 10);
}

// -- holes in DESIGN.md -------------------------------------------------------
// These pass today and describe what the rules allow. Fixing them needs a
// change to the design; see the notes on each.

/// The cosign signs only `vault || old || new`, so anyone who has seen one can
/// put it into another frame. A copy on an old branch makes every Reset by the
/// old key that it has not seen dead, including one that removed the thief.
#[test]
fn known_gap_a_replayed_cosign_kills_an_earlier_reset_and_revives_the_thief() {
    let mut sim = Sim::new();
    let root = sim.root();
    let vault = sim.graph.vault_id();
    let stolen = sim.op(&[root], &device(1), add(9));
    let taken_back = sim.op(&[stolen], &recovery(0), reset(&[1]));
    let rotation = rotate(vault, 1, Some(0));
    sim.op(&[taken_back], &device(1), rotation.clone());
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    // The thief has no recovery file at all.
    sim.op(&[stolen], &device(9), rotation);
    assert_eq!(ids(&sim.graph), sorted(&[1, 9]));
}

/// A retired file can still cosign a rotation on an old branch. Cosigned
/// rotations are never stopped, and with a longer branch it sorts last, so the
/// thief's key becomes the current one: new epochs would be sealed to it.
#[test]
fn known_gap_a_retired_file_can_cosign_its_way_back_to_current() {
    let mut sim = Sim::new();
    let root = sim.root();
    let vault = sim.graph.vault_id();
    sim.op(&[root], &device(1), rotate(vault, 1, Some(0)));
    assert_eq!(current(&sim.graph), recovery(1).pubs());
    let mut at = sim.op(&[root], &recovery(0), add(9));
    for _ in 0..3 {
        at = sim.op(&[at], &device(9), MemberOp::Share { sealed: vec![] });
    }
    sim.op(&[at], &device(9), rotate(vault, 2, Some(0)));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    assert_eq!(current(&sim.graph), recovery(2).pubs());

    // It goes on to take the vault over. Both Resets are by a key at index 0 of
    // their own view, so the longer branch wins.
    let thief = sim.op(&[at], &recovery(0), add(8));
    let thief = sim.op(&[thief], &device(8), rotate(vault, 2, Some(0)));
    let users: Vec<FrameHash> = vec![sim.frames[1].hash()];
    sim.op(&users, &recovery(1), reset(&[1]));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    sim.op(&[thief], &recovery(2), reset(&[9]));
    assert_eq!(ids(&sim.graph), sorted(&[9]));
}

/// Cosigned rotations also retire every key above `old` in their own view, and
/// whoever writes the frame chooses that view. A copied cosign on a branch where
/// the user's current (public) key was pushed first disables Reset by it.
#[test]
fn known_gap_a_replayed_cosign_can_disable_reset_by_the_current_file() {
    let mut sim = Sim::new();
    let root = sim.root();
    let vault = sim.graph.vault_id();
    let stolen = sim.op(&[root], &device(1), add(9));
    let rotation = rotate(vault, 1, Some(0));
    let first = sim.op(&[stolen], &device(1), rotation.clone());
    let second = sim.op(&[first], &device(1), rotate(vault, 2, None));
    let pushed = sim.op(&[stolen], &device(9), rotate(vault, 2, None));
    sim.op(&[pushed], &device(9), rotation);
    // The user takes back control with the newest file, having seen everything
    // but the copy. It is admitted and has no effect.
    sim.op(&[second], &recovery(2), reset(&[1]));
    assert_eq!(sim.graph.membership().base, None);
    assert_eq!(ids(&sim.graph), sorted(&[1, 9]));
}

/// Worse than the replay above: no recovery file and no old cosign is needed.
/// The thief puts the user's current public key above a key of its own and has
/// its own key cosign, which retires both. The file the user replaced is already
/// retired, so no Reset is left alive.
#[test]
fn known_gap_a_member_alone_can_disable_reset_by_a_rotated_file() {
    let mut sim = Sim::new();
    let root = sim.root();
    let vault = sim.graph.vault_id();
    let stolen = sim.op(&[root], &device(1), add(9));
    let rotated = sim.op(&[stolen], &device(1), rotate(vault, 1, Some(0)));
    let taken_back = sim.op(&[rotated], &recovery(1), reset(&[1]));
    assert_eq!(ids(&sim.graph), sorted(&[1]));

    let own = sim.op(&[stolen], &device(9), rotate(vault, 3, None));
    let above = sim.op(&[own], &device(9), rotate(vault, 1, None));
    sim.op(&[above], &device(9), rotate(vault, 4, Some(3)));
    // The Reset that removed the thief is dead, after the fact.
    assert_eq!(sim.graph.membership().base, None);
    assert_eq!(ids(&sim.graph), sorted(&[1, 9]));
    // Neither file can make a new one that the thief's frames do not outlive.
    sim.op(&[taken_back], &recovery(1), reset(&[1]));
    assert_eq!(sim.graph.membership().base, None);
}

// -- size ---------------------------------------------------------------------

#[test]
fn twenty_thousand_data_frames_in_a_chain_load() {
    const COUNT: u64 = 20_000;
    let sim = Sim::new();
    let author = device(1);
    let mut parent = sim.root();
    let mut frames = Vec::new();
    for depth in 1..=COUNT {
        let header = Header {
            version: VERSION,
            vault_id: sim.graph.vault_id(),
            kind: FrameKind::Data,
            author: author.id(),
            parents: vec![parent],
            depth,
            epoch: Some(epoch_key().id()),
            created_ms: 0,
        };
        let frame = Frame::sign_data(header, b"one field", &epoch_key(), &author).unwrap();
        parent = frame.hash();
        frames.push(frame);
    }
    let start = Instant::now();
    let (graph, rejected) = Graph::load(genesis(), frames).unwrap();
    println!("loaded {COUNT} frames in {:?}", start.elapsed());
    let start = Instant::now();
    assert!(graph.ordered().iter().skip(1).all(|h| graph.counts(h)));
    assert!(graph.is_ancestor(&graph.ordered()[1], &parent));
    println!("counted them in {:?}", start.elapsed());
    assert!(rejected.is_empty());
    assert_eq!(graph.len() as u64, COUNT + 1);
    assert_eq!(graph.heads(), &BTreeSet::from([parent]));
}
