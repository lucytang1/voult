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
use crate::member::{BitSet, Node, Resolution, hits};
use crate::testkit::{Rng, flood};

fn device(n: u8) -> DeviceKeys {
    DeviceKeys::from_bytes([n; 32], [n; 32], [n; 32])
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

    /// A rotation to `new` co-signed by `old`, for `by` to write on `parents`.
    fn cosigned_op(
        &self,
        parents: &[FrameHash],
        by: &impl Principal,
        new: u8,
        old: u8,
    ) -> MemberOp {
        let header = self.header(parents, by.id(), FrameKind::Member);
        let to = recovery(new).id();
        let cosign = Cosign::sign(
            header.vault_id,
            &recovery(old),
            to,
            by.id(),
            &header.parents,
        );
        let MemberOp::RotateRecovery {
            recovery,
            epoch,
            sealed,
            ..
        } = rotate(new)
        else {
            unreachable!()
        };
        MemberOp::RotateRecovery {
            recovery,
            epoch,
            sealed,
            cosign: Some(cosign),
        }
    }

    #[track_caller]
    fn cosigned(
        &mut self,
        parents: &[FrameHash],
        by: &impl Principal,
        new: u8,
        old: u8,
    ) -> FrameHash {
        let op = self.cosigned_op(parents, by, new, old);
        self.op(parents, by, op)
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
        keep: vec![],
        epoch: EpochId([250; 32]),
        sealed: vec![],
    }
}
fn rotate(new: u8) -> MemberOp {
    MemberOp::RotateRecovery {
        recovery: recovery(new).pubs(),
        epoch: EpochId([200; 32]),
        sealed: vec![],
        cosign: None,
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
    *graph.membership().current_recovery().unwrap()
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
fn a_cosign_must_be_signed_by_the_old_key_for_exactly_this_frame() {
    let mut sim = Sim::new();
    let root = sim.root();
    let vault = sim.graph.vault_id();
    let other = sim.data(&[root], &device(1));
    let new = recovery(1).pubs();
    let author = device(1).id();
    let good = |v, old: u8, to, by, parents: &[FrameHash]| {
        Cosign::sign(v, &recovery(old), to, by, parents)
    };
    for cosign in [
        good(VaultId([9; 32]), 0, new.id(), author, &[root]),
        good(vault, 0, recovery(2).id(), author, &[root]),
        good(vault, 0, new.id(), device(2).id(), &[root]),
        good(vault, 0, new.id(), author, &[other]),
        good(vault, 0, new.id(), author, &[]),
        Cosign {
            old: recovery(0).id(),
            ..good(vault, 2, new.id(), author, &[root])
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
    sim.cosigned(&[root], &device(1), 1, 0);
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
    // Data frames cost no resolution beyond the first.
    assert!(sim.graph.recent.is_empty());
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
    generate_as(steps, false)
}

/// `long`: mostly one chain, as the shortcut of the resolver needs, with more
/// recovery files, `keep` and larger member lists.
fn generate_as(steps: &[Step], long: bool) -> Sim {
    let mut sim = Sim::new();
    let devices: Vec<DeviceKeys> = (1..=6).map(device).collect();
    let files: u8 = if long { 16 } else { 5 };
    let recoveries: Vec<RecoveryKeys> = (0..files).map(recovery).collect();
    for &(p1, p2, kind, who, what) in steps {
        let hashes: Vec<FrameHash> = sim.frames.iter().map(Frame::hash).collect();
        let back = match long {
            true if p1 < 224 => 0,
            _ => usize::from(p1) % hashes.len().min(4),
        };
        let mut parents = vec![hashes[hashes.len() - 1 - back]];
        if p2 % if long { 16 } else { 3 } == 0 {
            parents.push(hashes[usize::from(p2 / 3) % hashes.len()]);
        }
        let indexes: Vec<usize> = parents.iter().map(|p| sim.graph.index[p]).collect();
        let own = sim.graph.union_of(&indexes);
        let view = sim.graph.resolve_view(own).membership.clone();

        let members: Vec<&DeviceKeys> =
            devices.iter().filter(|d| view.is_member(&d.id())).collect();
        let stack: Vec<&RecoveryKeys> = view
            .recovery
            .iter()
            .filter_map(|k| recoveries.iter().find(|r| r.pubs() == *k))
            .collect();
        let pick = |n: u8, len: usize| usize::from(n) % len.max(1);
        let target = 1 + what % 6;
        let fresh = match long {
            true => (sim.graph.len() % usize::from(files)) as u8,
            false => what % 5,
        };
        // A member, or now and then the current recovery key.
        let by_member = members.get(pick(who, members.len())).copied();
        let current = view.current_recovery().map(|k| k.id());
        let current = recoveries.iter().find(|r| Some(r.id()) == current);
        let use_recovery = current.is_some() && (who >= 220 || by_member.is_none());
        if !use_recovery && by_member.is_none() {
            continue;
        }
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
            5 => rotate(fresh),
            6 => {
                let (Some(by), false) = (by_member, stack.is_empty()) else {
                    continue;
                };
                let old = stack[pick(what / 5, stack.len())].id();
                let old = (0..files).find(|&n| recovery(n).id() == old).unwrap();
                sim.cosigned_op(&parents, by, fresh, old)
            }
            _ => {
                let mut listed = vec![target, 1 + (what / 6) % 6];
                if long && what >= 128 {
                    listed.extend((1..=6).filter(|n| what & (1 << (n % 6)) != 0));
                }
                listed.sort_unstable();
                listed.dedup();
                let mut op = reset(&listed);
                if let MemberOp::Reset { keep, .. } = &mut op
                    && long
                    && what % 4 == 0
                {
                    keep.push(device(1 + what / 4 % 6).id());
                }
                op
            }
        };
        let frame = match op {
            MemberOp::Reset { .. } => match stack.get(pick(who, stack.len())) {
                Some(&key) => sim.member_frame(&parents, key, &op),
                None => continue,
            },
            MemberOp::RotateRecovery { .. } => match by_member {
                Some(by) => sim.member_frame(&parents, by, &op),
                None => continue,
            },
            _ if use_recovery => sim.member_frame(&parents, current.unwrap(), &op),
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
        // Keeping no resolutions must change nothing.
        one_by_one.recent_limit = 0;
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
        rotated += usize::from(state.current_recovery() != Some(&recovery(0).pubs()));
        uncounted += sim
            .frames
            .iter()
            .filter(|f| f.header().kind == FrameKind::Data && !sim.graph.counts(&f.hash()))
            .count();
    }
    println!("removed {removed}, based {based}, rotated {rotated}, uncounted {uncounted}");
    assert!(removed > 20 && based > 10 && rotated > 10 && uncounted > 10);
}

// -- attacks ------------------------------------------------------------------

/// Whether a frame is refused and leaves the graph as it was.
#[track_caller]
fn refused(sim: &mut Sim, frame: Frame, why: Reject) {
    let before = sim.graph.membership().clone();
    assert_eq!(sim.graph.insert(frame), Err(why));
    assert_eq!(sim.graph.membership(), &before);
}

#[test]
fn attack_a_replayed_cosign_cannot_kill_a_reset_or_revive_the_thief() {
    let mut sim = Sim::new();
    let root = sim.root();
    let stolen = sim.op(&[root], &device(1), add(9));
    let taken_back = sim.op(&[stolen], &recovery(0), reset(&[1]));
    let rotation = sim.cosigned_op(&[taken_back], &device(1), 1, 0);
    sim.op(&[taken_back], &device(1), rotation.clone());
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    // The thief has no recovery file; the copy does not verify anywhere else.
    let copy = sim.member_frame(&[stolen], &device(9), &rotation);
    refused(&mut sim, copy, Reject::BadMemberOp("cosign signature"));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
}

#[test]
fn attack_a_retired_file_cannot_cosign_its_way_back_to_current() {
    let mut sim = Sim::new();
    let root = sim.root();
    let first = sim.cosigned(&[root], &device(1), 1, 0);
    let mut at = sim.op(&[root], &recovery(0), add(9));
    for _ in 0..3 {
        at = sim.op(&[at], &device(9), MemberOp::Share { sealed: vec![] });
    }
    // A long branch, so it sorts last.
    sim.cosigned(&[at], &device(9), 2, 0);
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    assert_eq!(current(&sim.graph), recovery(1).pubs());

    let thief = sim.op(&[at], &recovery(0), add(8));
    let thief = sim.cosigned(&[thief], &device(8), 2, 0);
    sim.op(&[first], &recovery(1), reset(&[1]));
    // The key the thief's rotation named may sign nothing that counts.
    sim.op(&[thief], &recovery(2), reset(&[9]));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    assert_eq!(sim.graph.membership().recovery, [recovery(1).pubs()]);
}

#[test]
fn attack_a_replayed_cosign_cannot_disable_reset_by_the_current_file() {
    let mut sim = Sim::new();
    let root = sim.root();
    let stolen = sim.op(&[root], &device(1), add(9));
    let rotation = sim.cosigned_op(&[stolen], &device(1), 1, 0);
    let first = sim.op(&[stolen], &device(1), rotation.clone());
    let second = sim.cosigned(&[first], &device(1), 2, 1);
    let pushed = sim.op(&[stolen], &device(9), rotate(2));
    let copy = sim.member_frame(&[pushed], &device(9), &rotation);
    refused(&mut sim, copy, Reject::BadMemberOp("cosign signature"));
    let back = sim.op(&[second], &recovery(2), reset(&[1]));
    assert_eq!(sim.graph.membership().base, Some(back));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
}

#[test]
fn attack_a_member_alone_cannot_disable_reset_by_a_rotated_file() {
    let mut sim = Sim::new();
    let root = sim.root();
    let stolen = sim.op(&[root], &device(1), add(9));
    let rotated = sim.cosigned(&[stolen], &device(1), 1, 0);
    let taken_back = sim.op(&[rotated], &recovery(1), reset(&[1]));
    assert_eq!(ids(&sim.graph), sorted(&[1]));

    let own = sim.op(&[stolen], &device(9), rotate(3));
    let above = sim.op(&[own], &device(9), rotate(1));
    sim.cosigned(&[above], &device(9), 4, 3);
    assert_eq!(sim.graph.membership().base, Some(taken_back));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    let again = sim.op(&[taken_back], &recovery(1), reset(&[1]));
    assert_eq!(sim.graph.membership().base, Some(again));
    assert_eq!(current(&sim.graph), recovery(1).pubs());
}

// -- the six holes an earlier section 4 had ------------------------------------

#[test]
fn attack_a_second_copy_of_a_cosigned_rotation_does_not_disable_the_new_file() {
    let mut sim = Sim::new();
    let root = sim.root();
    let added = sim.op(&[root], &device(1), add(9));
    let rotation = sim.cosigned_op(&[added], &device(9), 1, 0);
    let rotated = sim.op(&[added], &device(9), rotation.clone());
    let gone = sim.op(&[rotated], &device(1), remove(9));
    // The removed computer signs the same operation on the same parents again.
    let mut copy = rotation;
    if let MemberOp::RotateRecovery { epoch, .. } = &mut copy {
        *epoch = EpochId([1; 32]);
    }
    sim.op(&[added], &device(9), copy);
    assert_eq!(sim.graph.membership().recovery, [recovery(1).pubs()]);
    let back = sim.op(&[gone], &recovery(1), reset(&[1]));
    assert_eq!(sim.graph.membership().base, Some(back));
    assert_eq!(ids(&sim.graph), sorted(&[1]));
}

#[test]
fn attack_a_removed_computer_that_removes_the_rotator_revives_no_old_line() {
    let mut sim = Sim::new();
    let root = sim.root();
    let added = sim.op(&[root], &device(1), add(9));
    let pushed = sim.op(&[added], &device(1), rotate(3));
    let rotated = sim.cosigned(&[pushed], &device(1), 1, 0);
    sim.op(&[rotated], &device(1), remove(9));

    // Thief: computer 9, the replaced file 0 and the older file 3.
    let kill = sim.op(&[pushed], &device(9), remove(1));
    sim.cosigned(&[kill], &device(9), 7, 0);
    // The dispute is undecided: nobody gains, and file 3 stays retired.
    assert!(sim.graph.membership().recovery.is_empty());
    let frame = sim.member_frame(&[pushed], &recovery(3), &reset(&[8]));
    refused(&mut sim, frame, Reject::NotAuthorised);
    assert_eq!(sim.graph.membership().base, None);
    assert_eq!(ids(&sim.graph), sorted(&[]));
}

#[test]
fn attack_a_rotator_whose_add_is_stopped_still_beats_the_old_file_alone() {
    let mut sim = Sim::new();
    let root = sim.root();
    let b = sim.op(&[root], &device(1), add(2));
    let c = sim.op(&[b], &device(1), add(3));
    // Honest: 2 removes 1 while 3 replaces the file, so 3 was never added.
    sim.op(&[b], &device(2), remove(1));
    sim.cosigned(&[c], &device(3), 1, 0);
    let x = sim.op(&[root], &recovery(0), add(9));
    sim.cosigned(&[x], &device(9), 7, 0);
    assert_eq!(sim.graph.membership().recovery, [recovery(1).pubs()]);
    assert_eq!(ids(&sim.graph), sorted(&[2]));
}

#[test]
fn attack_a_computer_dropped_by_reset_cannot_contest_or_undo_the_reset() {
    let mut sim = Sim::new();
    let root = sim.root();
    let added = sim.op(&[root], &device(1), add(9));
    let taken_back = sim.op(&[added], &recovery(0), reset(&[1]));
    sim.cosigned(&[taken_back], &device(1), 1, 0);
    sim.cosigned(&[added], &device(9), 7, 0);
    // The drop stands. Both replacements decide and neither goes on the root
    // line, so each new file stands on its author: only the user's does.
    assert_eq!(ids(&sim.graph), sorted(&[1]));
    assert_eq!(sim.graph.membership().recovery, [recovery(1).pubs()]);
}

#[test]
fn attack_another_retired_file_cannot_enrol_a_computer_that_contests() {
    let mut sim = Sim::new();
    let root = sim.root();
    let pushed = sim.op(&[root], &device(1), rotate(3));
    sim.cosigned(&[pushed], &device(1), 1, 0);
    // Files 0 and 3 are both retired.
    let x = sim.op(&[pushed], &recovery(3), add(9));
    let x = sim.op(&[x], &device(9), MemberOp::Share { sealed: vec![] });
    sim.cosigned(&[x], &device(9), 7, 0);
    assert_eq!(sim.graph.membership().recovery, [recovery(1).pubs()]);
    assert_eq!(ids(&sim.graph), sorted(&[1]));
}

#[test]
fn attack_removing_the_removers_adder_does_not_bring_the_thief_back() {
    let mut sim = Sim::new();
    let root = sim.root();
    let b = sim.op(&[root], &device(1), add(2));
    let t = sim.op(&[b], &device(2), add(9));
    let c = sim.op(&[t], &device(2), add(3));
    let a = sim.op(&[c], &device(2), add(4));
    // Computer 4 removes the thief and replaces the file.
    let gone = sim.op(&[a], &device(4), remove(9));
    sim.cosigned(&[gone], &device(4), 1, 0);
    // The thief removes computer 2 from before it added computer 4.
    let kill = sim.op(&[c], &device(9), remove(2));
    // Without the file: 4 was never added, yet what it removed stays removed.
    assert_eq!(ids(&sim.graph), sorted(&[1, 3]));
    assert_eq!(sim.graph.membership().recovery, [recovery(1).pubs()]);
    // With it, the replacement is disputed and neither side gets the root line.
    sim.cosigned(&[kill], &device(9), 7, 0);
    assert_eq!(ids(&sim.graph), sorted(&[1, 3]));
    assert!(sim.graph.membership().recovery.is_empty());
}

// -- size ---------------------------------------------------------------------

#[test]
fn four_thousand_adds_in_a_chain_load() {
    const COUNT: u64 = if cfg!(debug_assertions) { 400 } else { 4_000 };
    let sim = Sim::new();
    let author = device(1);
    let mut parent = sim.root();
    let mut frames = Vec::new();
    for depth in 1..=COUNT {
        let mut keys = [7; 32];
        keys[..8].copy_from_slice(&depth.to_le_bytes());
        let device = crate::crypto::DevicePubs {
            sign: keys,
            kem: keys,
            net: keys,
        };
        let op = MemberOp::Add {
            device,
            sealed: vec![SealedEpochKey {
                epoch: epoch_key().id(),
                recipient: device.id(),
                sealed: vec![0; 80],
            }],
        };
        let header = Header {
            version: VERSION,
            vault_id: sim.graph.vault_id(),
            kind: FrameKind::Member,
            author: author.id(),
            parents: vec![parent],
            depth,
            epoch: None,
            created_ms: 0,
        };
        let frame = Frame::sign_member(header, &op.encode(), &author).unwrap();
        parent = frame.hash();
        frames.push(frame);
    }
    let start = Instant::now();
    let (graph, rejected) = Graph::load(genesis(), frames).unwrap();
    assert_eq!(graph.membership().members.len() as u64, COUNT + 1);
    println!("loaded {COUNT} Adds in {:?}", start.elapsed());
    assert!(rejected.is_empty());
    assert!(graph.recent.len() <= RECENT_VIEWS);
}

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

// -- the cached resolver against one that starts over every time --------------

/// The frames in `set`, resolved with nothing kept: every member frame is a
/// node, `Epoch` and `Share` too, ancestors are found by walking, and each
/// `Reset` resolves its own view again.
struct Scratch<'a> {
    graph: &'a Graph,
    nodes: Vec<Node>,
    frames: Vec<FrameHash>,
}

impl<'a> Scratch<'a> {
    fn new(graph: &'a Graph, set: &HashSet<FrameHash>) -> Self {
        let mut scratch = Self {
            graph,
            nodes: Vec::new(),
            frames: Vec::new(),
        };
        for hash in graph.ordered().iter().filter(|h| set.contains(h)) {
            let frame = graph.get(hash).unwrap();
            let header = frame.header();
            if header.kind != FrameKind::Member {
                continue;
            }
            let op = MemberOp::decode(frame.body()).unwrap();
            let past = scratch.past(&scratch.below(hash));
            let seen = matches!(op, MemberOp::Reset { .. })
                .then(|| member::resolve(&scratch.nodes, &past).seen());
            let past = Arc::new(past);
            let node = Node::new(*hash, header.depth, header.author, op, past, seen);
            scratch.nodes.push(node);
            scratch.frames.push(*hash);
        }
        scratch
    }

    /// The strict ancestors of `hash`.
    fn below(&self, hash: &FrameHash) -> HashSet<FrameHash> {
        let mut below = HashSet::new();
        let mut queue = vec![*hash];
        while let Some(h) = queue.pop() {
            for p in &self.graph.get(&h).unwrap().header().parents {
                if below.insert(*p) {
                    queue.push(*p);
                }
            }
        }
        below
    }

    fn past(&self, below: &HashSet<FrameHash>) -> BitSet {
        let mut past = BitSet::default();
        for (i, frame) in self.frames.iter().enumerate() {
            if below.contains(frame) {
                past.insert(i);
            }
        }
        past
    }

    fn resolve(&self) -> Resolution {
        let mut all = BitSet::default();
        (0..self.nodes.len()).for_each(|i| {
            all.insert(i);
        });
        member::resolve(&self.nodes, &all)
    }
}

/// Every cached resolution against [`member::decide`] of its view.
fn check_cached(graph: &Graph, seed: u64) {
    let all = graph.all_resolution.get().map(|r| (graph.all, r));
    for (view, cached) in graph.recent.iter().map(|(v, r)| (*v, r)).chain(all) {
        let full = member::decide(&graph.nodes, &graph.views[view].set);
        assert_eq!(cached.fingerprint(), full.fingerprint(), "seed {seed}");
    }
}

/// Runs `check` for every seed, on `VOULT_THREADS` threads or half the cores,
/// and gathers the ways through the shortcut that were taken.
fn for_seeds(cases: u64, check: impl Fn(u64) + Sync) -> BTreeSet<&'static str> {
    let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
    let threads = std::env::var("VOULT_THREADS")
        .map_or(cores / 2, |v| v.parse().expect("a number"))
        .max(1) as u64;
    // To compare on histories nobody has run yet.
    let start: u64 = std::env::var("VOULT_SEED").map_or(0, |v| v.parse().expect("a number"));
    let check = &check;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|first| {
                scope.spawn(move || {
                    let seeds = (first..cases).step_by(threads as usize);
                    seeds.for_each(|seed| check(start + seed));
                    hits::SEEN.take()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("a case failed"))
            .collect()
    })
}

/// Feeds `frames` (genesis first) to a fresh graph in the order given and checks
/// after every step what it caches against [`Scratch`].
fn check_against_scratch(frames: &[Frame], seed: u64, me: PrincipalId) {
    let mut rng = Rng::new(seed);
    let mut graph = Graph::new(frames[0].clone()).unwrap();
    graph.recent_limit = [0, 1, 2, RECENT_VIEWS][rng.below(4)];
    let mut noted: HashSet<FrameHash> = HashSet::new();
    let mut shown: HashSet<FrameHash> = HashSet::new();
    let mut pending: Vec<Frame> = frames[1..].to_vec();
    let mut checked: Option<(Vec<FrameHash>, Resolution)> = None;
    while !pending.is_empty() {
        let mut added = Vec::new();
        for _ in 0..=rng.below(3) {
            let ready: Vec<usize> = (0..pending.len())
                .filter(|&i| graph.first_missing(&pending[i]).is_none())
                .collect();
            let Some(at) = rng.pick(&ready) else { break };
            let frame = pending.remove(at);
            added.push(frame.hash());
            assert_eq!(graph.insert(frame), Ok(Insert::Added), "seed {seed}");

            // What is cached equals a full resolution in every part.
            check_cached(&graph, seed);
            let have: HashSet<FrameHash> = graph.ordered().iter().copied().collect();
            let scratch = Scratch::new(&graph, &have);
            let resolution = scratch.resolve();
            assert_eq!(*graph.membership(), resolution.membership, "seed {seed}");
            checked = Some((scratch.frames, resolution));
        }
        match graph.to_note(me, &added) {
            Some(Counting::Added(new)) => {
                noted.extend(&new);
                shown.extend(new);
            }
            Some(Counting::All(all)) => {
                noted.extend(&all);
                shown = all.into_iter().collect();
            }
            None => {}
        }

        let Some((frames, resolution)) = checked.take() else {
            continue;
        };
        let scratch = Scratch {
            graph: &graph,
            nodes: Vec::new(),
            frames,
        };
        for hash in graph.ordered() {
            let header = graph.get(hash).unwrap().header();
            if header.kind != FrameKind::Data {
                continue;
            }
            let below = scratch.below(hash);
            let past = scratch.past(&below);
            let counts = resolution.counts(
                header.author,
                |n| past.contains(n),
                |n| scratch.below(&scratch.frames[n]).contains(hash),
            );
            assert_eq!(graph.counts(hash), counts, "seed {seed} {hash:?}");
            if resolution.membership.is_member(&me) {
                assert!(
                    shown.contains(hash) == counts,
                    "seed {seed}: {hash:?} shown"
                );
                assert!(
                    !counts || noted.contains(hash),
                    "seed {seed}: {hash:?} noted"
                );
            }
        }

        // Some older view, as a frame on these parents would be judged in it.
        let order = graph.ordered().to_vec();
        let heads = [order[rng.below(order.len())], order[rng.below(order.len())]];
        let mut below: HashSet<FrameHash> = heads.into_iter().collect();
        for head in heads {
            below.extend(Scratch::new(&graph, &HashSet::new()).below(&head));
        }
        let expected = Scratch::new(&graph, &below).resolve().membership;
        assert_eq!(graph.membership_below(&heads), expected, "seed {seed}");

        // A refused frame on random parents leaves nothing that matters.
        let mut parents = heads.to_vec();
        parents.sort_unstable();
        parents.dedup();
        let depth = parents.iter().map(|p| graph.get(p).unwrap().header().depth);
        let header = Header {
            version: VERSION,
            vault_id: graph.vault_id(),
            kind: FrameKind::Data,
            author: device(99).id(),
            depth: 1 + depth.max().unwrap(),
            parents,
            epoch: Some(epoch_key().id()),
            created_ms: 0,
        };
        let stranger = Frame::sign_data(header, b"x", &epoch_key(), &device(99)).unwrap();
        assert_eq!(graph.insert(stranger), Err(Reject::NotAuthorised));
    }
}

fn scratch_cases(default: u64) -> u64 {
    std::env::var("VOULT_CASES").map_or(default, |v| v.parse().expect("a number"))
}

#[test]
fn cached_resolution_equals_resolving_from_scratch_on_random_histories() {
    for_seeds(scratch_cases(60), |seed| {
        let mut sim = crate::testkit::Sim::new(seed, 2 + (seed % 3) as usize);
        sim.run(30, crate::testkit::Mix::Membership);
        let me = sim.computers[seed as usize % sim.computers.len()].id;
        check_against_scratch(&sim.frames, seed, me);
    });
}

fn hostile(seed: u64, long: bool) {
    let mut rng = Rng::new(seed ^ 0x5eed);
    let steps: Vec<Step> = (0..40)
        .map(|_| {
            let n = rng.next_u64().to_le_bytes();
            (n[0], n[1], n[2], n[3], n[4])
        })
        .collect();
    let sim = generate_as(&steps, long);
    let me = device(1 + (seed % 6) as u8).id();
    check_against_scratch(&sim.frames, seed, me);
}

#[test]
fn cached_resolution_equals_resolving_from_scratch_on_hostile_histories() {
    for_seeds(scratch_cases(100), |seed| hostile(seed, false));
}

/// Also the proof that the histories above reach every way through the shortcut.
#[test]
fn cached_resolution_equals_resolving_from_scratch_on_long_hostile_histories() {
    let taken = for_seeds(scratch_cases(200), |seed| hostile(seed, true));
    let missed: Vec<_> = hits::ALL.iter().filter(|h| !taken.contains(*h)).collect();
    assert!(missed.is_empty(), "not reached: {missed:?}");
}

#[test]
fn cached_resolution_equals_resolving_from_scratch_on_every_flood_shape() {
    for shape in flood::SHAPES {
        for branches in [1, 3] {
            let frames = flood::frames(shape, 60, branches);
            // Branches of replacements refuse each other's cosignatures.
            let (graph, _) = Graph::load(frames[0].clone(), frames[1..].to_vec()).unwrap();
            let admitted: Vec<Frame> = (graph.ordered().iter())
                .map(|h| graph.get(h).unwrap().clone())
                .collect();
            let me = *graph.membership().members.keys().next().unwrap();
            check_against_scratch(&admitted, branches as u64, me);
        }
    }
}
