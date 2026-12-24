//! The resolver on hand-made graphs, without signatures. One test per rule.

use super::*;

/// Ids of the recovery keys and computers used here.
fn rec(n: u8) -> RecoveryPubs {
    RecoveryPubs {
        sign: [n; 32],
        kem: [n; 32],
    }
}
fn dev(n: u8) -> DevicePubs {
    DevicePubs {
        sign: [n; 32],
        kem: [n; 32],
        net: [n; 32],
    }
}
fn k(n: u8) -> PrincipalId {
    rec(n).id()
}
fn d(n: u8) -> PrincipalId {
    dev(n).id()
}
fn epoch(n: u8) -> EpochId {
    EpochId([n; 32])
}
fn sealed(e: u8, to: PrincipalId) -> SealedEpochKey {
    SealedEpochKey {
        epoch: epoch(e),
        recipient: to,
        sealed: vec![],
    }
}

/// The computer in the genesis frame.
const A: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;
/// The thief's computer.
const T: u8 = 9;
/// Index of the genesis frame.
const G: usize = 0;

struct H {
    nodes: Vec<Node>,
}

impl H {
    fn new() -> Self {
        let op = MemberOp::Genesis {
            recovery: rec(0),
            first_device: dev(A),
            epoch: epoch(0),
            sealed: vec![sealed(0, d(A)), sealed(0, k(0))],
        };
        Self {
            nodes: vec![Node {
                hash: FrameHash([0; 32]),
                depth: 0,
                author: k(0),
                op,
                past: BitSet::default(),
                own: None,
            }],
        }
    }

    fn below(&self, parents: &[usize]) -> BitSet {
        let mut set = BitSet::default();
        for &p in parents {
            set.union(&self.nodes[p].past);
            set.insert(p);
        }
        set
    }

    fn try_op(
        &mut self,
        parents: &[usize],
        author: PrincipalId,
        op: MemberOp,
    ) -> Result<usize, Reject> {
        let past = self.below(parents);
        let own = Arc::new(resolve(&self.nodes, &past));
        authorise(&own.membership, author, &op)?;
        let i = self.nodes.len();
        let mut hash = [0xff; 32];
        hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
        self.nodes.push(Node {
            hash: FrameHash(hash),
            depth: 1 + parents.iter().map(|&p| self.nodes[p].depth).max().unwrap(),
            author,
            op,
            past,
            own: Some(own),
        });
        Ok(i)
    }

    #[track_caller]
    fn op(&mut self, parents: &[usize], author: PrincipalId, op: MemberOp) -> usize {
        self.try_op(parents, author, op).expect("admitted")
    }
    #[track_caller]
    fn add(&mut self, parents: &[usize], by: PrincipalId, new: u8) -> usize {
        self.op(parents, by, add(new))
    }
    #[track_caller]
    fn remove(&mut self, parents: &[usize], by: PrincipalId, target: u8) -> usize {
        self.op(parents, by, remove(target))
    }
    #[track_caller]
    fn rotate(&mut self, parents: &[usize], by: PrincipalId, new: u8) -> usize {
        self.op(parents, by, rotate(new, None))
    }
    #[track_caller]
    fn cosigned(&mut self, parents: &[usize], by: PrincipalId, old: u8, new: u8) -> usize {
        self.op(parents, by, rotate(new, Some(old)))
    }
    #[track_caller]
    fn reset(&mut self, parents: &[usize], by: PrincipalId, members: &[u8]) -> usize {
        self.op(parents, by, reset(members))
    }
    /// A data frame: a node that hands out nothing and changes nothing.
    #[track_caller]
    fn data(&mut self, parents: &[usize], by: u8) -> usize {
        self.op(parents, d(by), MemberOp::Share { sealed: vec![] })
    }
    /// Stretches a branch so that it sorts later in canonical order.
    fn pad(&mut self, mut at: usize, by: PrincipalId, n: usize) -> usize {
        for _ in 0..n {
            at = self.op(&[at], by, MemberOp::Share { sealed: vec![] });
        }
        at
    }

    fn all(&self) -> Resolution {
        let mut set = BitSet::default();
        (0..self.nodes.len()).for_each(|i| {
            set.insert(i);
        });
        resolve(&self.nodes, &set)
    }
    fn state(&self) -> Membership {
        self.all().membership
    }
    fn counts(&self, data: usize) -> bool {
        let author = self.nodes[data].author;
        self.all().counts(
            author,
            |n| self.nodes[data].past.contains(n),
            |n| self.nodes[n].past.contains(data),
        )
    }
    fn members(&self) -> Vec<u8> {
        let state = self.state();
        (0..=20).filter(|&n| state.is_member(&d(n))).collect()
    }
    fn stack(&self) -> Vec<PrincipalId> {
        self.state().recovery.iter().map(RecoveryPubs::id).collect()
    }
}

fn add(new: u8) -> MemberOp {
    MemberOp::Add {
        device: dev(new),
        sealed: vec![],
    }
}
fn remove(target: u8) -> MemberOp {
    MemberOp::Remove {
        device: d(target),
        epoch: epoch(100 + target),
        sealed: vec![],
    }
}
fn rotate(new: u8, old: Option<u8>) -> MemberOp {
    MemberOp::RotateRecovery {
        recovery: rec(new),
        epoch: epoch(200 + new),
        sealed: vec![],
        cosign: old.map(|old| Cosign {
            old: k(old),
            signature: vec![0; 64],
        }),
    }
}
fn reset(members: &[u8]) -> MemberOp {
    MemberOp::Reset {
        members: members.iter().map(|&n| dev(n)).collect(),
        epoch: epoch(250),
        sealed: vec![],
    }
}

/// A vault with computers A, B and the thief's T.
fn three() -> (H, usize) {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let t = h.add(&[b], d(A), T);
    (h, t)
}

// -- plan 7.2 ---------------------------------------------------------------

#[test]
fn rule_1_signer_must_be_a_member_in_its_own_ancestors_or_the_current_recovery_key() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    // B was not yet a member on a branch from genesis.
    assert_eq!(h.try_op(&[G], d(B), add(C)), Err(Reject::NotAuthorised));
    h.add(&[b], d(B), C);
    h.add(&[b], k(0), T);
    assert_eq!(h.members(), [A, B, C, T]);
}

#[test]
fn rule_1_exception_a_key_replaced_without_cosign_may_still_reset() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    assert_eq!(h.try_op(&[r], k(0), add(C)), Err(Reject::NotAuthorised));
    h.reset(&[r], k(0), &[B]);
    assert_eq!(h.members(), [B]);
}

#[test]
fn rule_2_removal_wins_over_a_concurrent_add_and_everything_the_added_device_did() {
    let (mut h, t) = three();
    let added = h.add(&[t], d(T), C);
    let by_c = h.add(&[added], d(C), 4);
    let data = h.data(&[by_c], C);
    h.remove(&[t], d(A), T);
    assert_eq!(h.members(), [A, B]);
    assert!(!h.counts(data));
}

#[test]
fn rule_3_data_from_a_removed_device_counts_only_if_it_precedes_the_removal() {
    let (mut h, t) = three();
    let before = h.data(&[t], T);
    let concurrent = h.data(&[before], T);
    let gone = h.remove(&[before], d(A), T);
    // T was not a member after the removal, so it cannot write there at all.
    assert_eq!(
        h.try_op(&[gone], d(T), MemberOp::Share { sealed: vec![] }),
        Err(Reject::NotAuthorised)
    );
    assert!(h.counts(before));
    assert!(!h.counts(concurrent));
    // Built on top of the removal by merging: still refused.
    assert_eq!(
        h.try_op(&[gone, concurrent], d(T), add(C)),
        Err(Reject::NotAuthorised)
    );
}

#[test]
fn rule_4_a_removed_id_can_never_return() {
    let (mut h, t) = three();
    let gone = h.remove(&[t], d(A), T);
    assert_eq!(h.try_op(&[gone], d(A), add(T)), Err(Reject::NotAuthorised));
    // Not even through an Add made at the same time as the removal.
    let again = h.add(&[t], d(B), T);
    assert_eq!(h.members(), [A, B]);
    assert!(h.state().removed.contains(&d(T)));
    let data = h.data(&[again], T);
    assert!(!h.counts(data));
}

#[test]
fn rule_5_two_devices_that_remove_each_other_are_both_out() {
    let (mut h, t) = three();
    h.remove(&[t], d(A), T);
    h.remove(&[t], d(T), A);
    assert_eq!(h.members(), [B]);
    assert!(h.state().removed.contains(&d(A)) && h.state().removed.contains(&d(T)));
}

#[test]
fn rule_6_reset_overrides_every_operation_it_has_not_seen() {
    let (mut h, t) = three();
    let x = h.add(&[t], d(T), C);
    h.remove(&[x], d(T), A);
    h.rotate(&[x], d(T), 7);
    h.reset(&[t], k(0), &[A, B]);
    assert_eq!(h.members(), [A, B]);
    assert_eq!(h.stack(), [k(0)]);
    assert!(!h.state().removed.contains(&d(A)));
}

#[test]
fn rule_7_clean_epochs_have_only_current_holders_lowest_id_first() {
    let (mut h, t) = three();
    let share = |to: &[PrincipalId], e| MemberOp::Epoch {
        epoch: epoch(e),
        sealed: to.iter().map(|&p| sealed(e, p)).collect(),
    };
    let e5 = h.op(&[t], d(A), share(&[d(A), d(B), k(0)], 5));
    let e3 = h.op(&[e5], d(A), share(&[d(A), d(T), k(0)], 3));
    assert_eq!(h.state().clean_epochs(), [epoch(0), epoch(3), epoch(5)]);
    h.remove(&[e3], d(A), T);
    // 3 was sealed to T. The removal's own epoch (109) was written by A.
    assert_eq!(h.state().clean_epochs(), [epoch(0), epoch(5), epoch(109)]);
}

// -- DESIGN 4.2 -------------------------------------------------------------

#[test]
fn row_genesis_is_allowed_only_as_the_root() {
    let mut h = H::new();
    let genesis = h.nodes[G].op.clone();
    for author in [k(0), d(A)] {
        assert_eq!(
            h.try_op(&[G], author, genesis.clone()),
            Err(Reject::NotAuthorised)
        );
    }
}

#[test]
fn row_add_remove_epoch_share_need_a_member_or_the_current_recovery_key() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let r = h.rotate(&[b], d(A), 1);
    let ops = || {
        [
            add(C),
            remove(B),
            MemberOp::Epoch {
                epoch: epoch(1),
                sealed: vec![],
            },
            MemberOp::Share { sealed: vec![] },
        ]
    };
    for op in ops() {
        h.op(&[r], d(A), op.clone());
        h.op(&[r], k(1), op.clone());
        for outsider in [d(C), k(0), k(5)] {
            assert_eq!(
                h.try_op(&[r], outsider, op.clone()),
                Err(Reject::NotAuthorised)
            );
        }
    }
    // Remove: the target must be a member.
    assert_eq!(h.try_op(&[r], d(A), remove(C)), Err(Reject::NotAuthorised));
}

#[test]
fn row_rotate_recovery_needs_a_member_a_new_key_and_an_old_key_in_the_stack() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.cosigned(&[r], d(A), 1, 2);
    h.cosigned(&[r], d(A), 0, 2);
    for (by, op) in [
        (k(1), rotate(2, None)),
        (d(C), rotate(2, None)),
        (d(A), rotate(0, None)),
        (d(A), rotate(1, Some(0))),
        (d(A), rotate(2, Some(5))),
    ] {
        assert_eq!(h.try_op(&[r], by, op), Err(Reject::NotAuthorised));
    }
    let mut short = rotate(2, Some(0));
    if let MemberOp::RotateRecovery {
        cosign: Some(c), ..
    } = &mut short
    {
        c.signature.pop();
    }
    assert!(matches!(
        h.try_op(&[r], d(A), short),
        Err(Reject::BadMemberOp(_))
    ));
}

#[test]
fn row_reset_needs_any_key_in_the_stack_and_distinct_members() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.reset(&[r], k(0), &[B]);
    h.reset(&[r], k(1), &[B]);
    for by in [d(A), k(2)] {
        assert_eq!(h.try_op(&[r], by, reset(&[B])), Err(Reject::NotAuthorised));
    }
    for members in [&[][..], &[B, B]] {
        assert!(matches!(
            h.try_op(&[r], k(1), reset(members)),
            Err(Reject::BadMemberOp(_))
        ));
    }
}

// -- DESIGN 4.3 -------------------------------------------------------------

#[test]
fn base_a_reset_is_dead_if_a_cosigned_rotation_retires_its_signer_unseen() {
    let mut h = H::new();
    h.cosigned(&[G], d(A), 0, 1);
    h.reset(&[G], k(0), &[T]);
    assert_eq!(h.members(), [A]);
    assert_eq!(h.state().base, None);
}

#[test]
fn base_a_reset_the_cosigned_rotation_has_seen_stays_alive() {
    let mut h = H::new();
    let x = h.reset(&[G], k(0), &[A, B]);
    h.cosigned(&[x], d(A), 0, 1);
    assert_eq!(h.members(), [A, B]);
    assert_eq!(h.state().base, Some(h.nodes[x].hash));
    assert_eq!(h.stack(), [k(1)]);
}

#[test]
fn base_a_cosigned_rotation_also_retires_every_key_above_old() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.cosigned(&[r], d(A), 0, 2);
    h.reset(&[r], k(1), &[T]);
    assert_eq!(h.state().base, None);
}

#[test]
fn base_a_reset_preceding_another_live_reset_is_dropped() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    let first = h.reset(&[r], k(0), &[A, B]);
    // By a lower-ranked key, but it has seen the first.
    let after = h.rotate(&[first], d(B), 2);
    let second = h.reset(&[after], k(2), &[B]);
    assert_eq!(h.state().base, Some(h.nodes[second].hash));
    assert_eq!(h.members(), [B]);
}

#[test]
fn base_lowest_signer_index_then_depth_then_hash_wins() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    let low = h.reset(&[r], k(0), &[B]);
    let deep = h.pad(r, d(A), 3);
    h.reset(&[deep], k(1), &[C]);
    assert_eq!(h.state().base, Some(h.nodes[low].hash));

    let deeper = h.pad(r, d(A), 1);
    let winner = h.reset(&[deeper], k(0), &[T]);
    assert_eq!(h.state().base, Some(h.nodes[winner].hash));

    // Same index and depth: the greater hash.
    let tie = h.reset(&[deeper], k(0), &[C]);
    assert_eq!(h.state().base, Some(h.nodes[tie].hash));
}

#[test]
fn base_members_removed_and_stack_come_from_the_resets_own_view() {
    let (mut h, t) = three();
    let c = h.add(&[t], d(A), C);
    let gone = h.remove(&[c], d(A), C);
    let r1 = h.rotate(&[gone], d(A), 1);
    let r2 = h.rotate(&[r1], d(A), 2);
    // C is listed although it was removed before; T is dropped.
    h.reset(&[r2], k(1), &[A, B, C]);
    let state = h.state();
    assert_eq!(h.members(), [A, B]);
    assert_eq!(state.removed, BTreeSet::from([d(C), d(T)]));
    assert_eq!(h.stack(), [k(0), k(1)]);
}

#[test]
fn base_operations_the_reset_does_not_precede_are_void_and_later_ones_count() {
    let (mut h, t) = three();
    let x = h.reset(&[t], k(0), &[A]);
    h.add(&[t], d(T), C);
    h.add(&[x], d(A), 4);
    assert_eq!(h.members(), [A, 4]);
}

// -- DESIGN 4.4 -------------------------------------------------------------

#[test]
fn kill_uncosigned_rotation_stops_the_previous_keys_concurrent_work() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    h.rotate(&[b], d(A), 1);
    h.add(&[b], k(0), C);
    assert_eq!(h.members(), [A, B]);
    // Work the rotation has seen stays.
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let before = h.add(&[b], k(0), 4);
    h.rotate(&[before], d(A), 2);
    assert_eq!(h.members(), [A, B, 4]);
}

#[test]
fn kill_cosigned_rotation_stops_old_and_every_key_above_it() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.cosigned(&[r], d(A), 0, 2);
    h.add(&[r], k(1), C);
    assert_eq!(h.members(), [A]);
}

#[test]
fn stopped_a_remove_survives_the_removal_of_its_signer() {
    let (mut h, t) = three();
    h.remove(&[t], d(A), T);
    h.remove(&[t], d(T), B);
    assert_eq!(h.members(), [A]);
}

#[test]
fn stopped_a_remove_by_a_retired_key_falls_to_a_cosigned_rotation_only() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    h.remove(&[b], k(0), B);
    h.rotate(&[b], d(A), 1);
    assert_eq!(h.members(), [A]);

    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    h.remove(&[b], k(0), B);
    h.cosigned(&[b], d(A), 0, 1);
    assert_eq!(h.members(), [A, B]);
}

#[test]
fn stopped_a_cosigned_rotation_counts_even_from_a_removed_computer() {
    let (mut h, t) = three();
    h.cosigned(&[t], d(B), 0, 1);
    h.remove(&[t], d(A), B);
    assert_eq!(h.stack(), [k(1)]);
    // An uncosigned one from it does not.
    let (mut h, t) = three();
    h.rotate(&[t], d(B), 1);
    h.remove(&[t], d(A), B);
    assert_eq!(h.stack(), [k(0)]);
}

#[test]
fn stopped_add_epoch_share_and_rotation_of_a_removed_computer() {
    let (mut h, t) = three();
    h.add(&[t], d(T), C);
    h.rotate(&[t], d(T), 1);
    h.remove(&[t], d(A), T);
    assert_eq!(h.members(), [A, B]);
    assert_eq!(h.stack(), [k(0)]);
}

#[test]
fn introduced_a_chain_of_adds_stands_or_falls_together() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let c = h.add(&[b], d(B), C);
    h.add(&[c], d(C), 4);
    assert_eq!(h.members(), [A, B, C, 4]);
    // B's Add of C happens unseen by B's removal, so C and its Add go too.
    h.remove(&[b], d(A), B);
    assert_eq!(h.members(), [A]);
}

#[test]
fn circle_everyone_in_it_is_out() {
    let mut h = H::new();
    let u = h.add(&[G], d(A), 5);
    let base = h.add(&[u], d(A), T);
    // T adds X, 5 adds Y; X removes 5 and Y removes T.
    let (x, y) = (6, 7);
    let added_x = h.add(&[base], d(T), x);
    let added_y = h.add(&[base], d(5), y);
    h.remove(&[added_x], d(x), 5);
    h.remove(&[added_y], d(y), T);
    let state = h.state();
    assert_eq!(h.members(), [A]);
    assert!(state.removed.contains(&d(5)) && state.removed.contains(&d(T)));
}

// -- DESIGN 4.5 -------------------------------------------------------------

#[test]
fn result_stack_follows_canonical_order() {
    let mut h = H::new();
    // Cosigned after an uncosigned one: cuts before old.
    let r1 = h.rotate(&[G], d(A), 1);
    let r2 = h.cosigned(&[r1], d(A), 1, 2);
    assert_eq!(h.stack(), [k(0), k(2)]);
    // Not cosigned: push.
    h.rotate(&[r2], d(A), 3);
    assert_eq!(h.stack(), [k(0), k(2), k(3)]);

    // Two cosigned rotations of one key: the second finds old gone and pushes.
    let mut h = H::new();
    h.cosigned(&[G], d(A), 0, 1);
    h.cosigned(&[G], d(A), 0, 2);
    assert_eq!(h.stack(), [k(1), k(2)]);
}

#[test]
fn result_a_replayed_rotation_never_brings_back_a_retired_key() {
    let mut h = H::new();
    let first = h.cosigned(&[G], d(A), 0, 1);
    h.cosigned(&[first], d(A), 1, 2);
    // The first cosign again, on an old branch made to sort last.
    let late = h.pad(G, d(A), 5);
    h.cosigned(&[late], d(A), 0, 1);
    assert_eq!(h.stack(), [k(2)]);
}

#[test]
fn result_a_replayed_rotation_does_not_move_its_key_back_to_the_top() {
    let mut h = H::new();
    let first = h.cosigned(&[G], d(A), 0, 1);
    h.rotate(&[first], d(A), 2);
    let late = h.pad(G, d(A), 5);
    h.cosigned(&[late], d(A), 0, 1);
    assert_eq!(h.stack(), [k(1), k(2)]);
}

#[test]
fn result_keys_that_retired_each_other_do_not_empty_the_stack() {
    let mut h = H::new();
    let one = h.cosigned(&[G], d(A), 0, 1);
    h.cosigned(&[one], d(A), 1, 0);
    assert!(!h.stack().is_empty());
}

#[test]
fn result_holders_and_recipients_include_void_frames_and_authors() {
    let (mut h, t) = three();
    let e = MemberOp::Epoch {
        epoch: epoch(7),
        sealed: vec![sealed(7, d(B))],
    };
    h.op(&[t], d(T), e);
    h.remove(&[t], d(A), T);
    let state = h.state();
    assert_eq!(state.recipients[&epoch(7)], BTreeSet::from([d(B)]));
    assert_eq!(state.holders[&epoch(7)], BTreeSet::from([d(B), d(T)]));
    assert!(!state.clean_epochs().contains(&epoch(7)));
    assert!(state.missing_shares().contains(&(epoch(7), d(A))));
    assert!(state.missing_shares().contains(&(epoch(7), k(0))));
    assert!(!state.missing_shares().contains(&(epoch(7), d(B))));
}

// -- DESIGN 4.6 -------------------------------------------------------------

#[test]
fn counts_data_before_the_base_is_judged_as_the_base_saw_it() {
    let (mut h, t) = three();
    let by_t = h.data(&[t], T);
    let x = h.reset(&[by_t], k(0), &[A]);
    // T is dropped by the Reset, but wrote this before it.
    assert!(h.counts(by_t));
    // Through two Resets.
    let y = h.data(&[x], A);
    let z = h.reset(&[y], k(0), &[B]);
    assert!(h.counts(by_t) && h.counts(y));
    // Written after the first Reset but unseen by the second, which drops A.
    let unseen = h.data(&[y], A);
    assert!(!h.counts(unseen));
    assert_eq!(h.state().base, Some(h.nodes[z].hash));
}

#[test]
fn counts_needs_membership_or_a_preceding_add_and_precedence_over_removals() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let by_b = h.data(&[b], B);
    let by_a = h.data(&[G], A);
    assert!(h.counts(by_b) && h.counts(by_a));
    h.remove(&[by_b], d(A), B);
    assert!(h.counts(by_b));
}

#[test]
fn counts_data_must_precede_every_effective_removal_not_just_one() {
    let (mut h, t) = three();
    let data = h.data(&[t], T);
    h.remove(&[data], d(A), T);
    h.remove(&[t], d(B), T);
    assert!(!h.counts(data));
}

#[test]
fn counts_and_introduced_need_an_add_that_precedes_not_one_made_elsewhere() {
    let (mut h, t) = three();
    // The thief adds C, and so does B without seeing it. Only B's Add is valid.
    let by_thief = h.add(&[t], d(T), C);
    h.remove(&[t], d(A), T);
    h.add(&[t], d(B), C);
    // What C does on the thief's branch has no valid Add behind it.
    let data = h.data(&[by_thief], C);
    h.remove(&[by_thief], d(C), A);
    assert_eq!(h.members(), [A, B, C]);
    assert!(!h.counts(data));
}

#[test]
fn result_holders_include_the_author_of_a_share() {
    let (mut h, t) = three();
    h.op(
        &[t],
        d(T),
        MemberOp::Share {
            sealed: vec![sealed(0, d(B))],
        },
    );
    h.remove(&[t], d(A), T);
    assert!(h.state().holders[&epoch(0)].contains(&d(T)));
    assert!(!h.state().clean_epochs().contains(&epoch(0)));
}

#[test]
fn result_a_cosigned_rotation_cuts_the_keys_above_old_from_the_stack() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.cosigned(&[r], d(A), 0, 2);
    assert_eq!(h.stack(), [k(2)]);
}

#[test]
fn base_a_removed_computer_listed_by_the_reset_stays_out_of_its_data_too() {
    let (mut h, t) = three();
    let concurrent = h.data(&[t], T);
    let gone = h.remove(&[t], d(A), T);
    h.reset(&[gone], k(0), &[A, B, T]);
    assert_eq!(h.members(), [A, B]);
    assert!(!h.counts(concurrent));
}

#[test]
fn attack_a_removed_id_re_added_in_a_view_with_another_base_introduces_nothing() {
    let (mut h, t) = three();
    let r = h.rotate(&[t], d(A), 1);
    // W drops T. The other Reset keeps it and outranks W while it is alive.
    let w = h.reset(&[r], k(1), &[A, B]);
    let other = h.reset(&[r], k(0), &[A, B, T]);
    // A cosigned rotation that saw only W kills the other Reset.
    h.cosigned(&[w], d(A), 0, 2);
    // Where that rotation is unseen, adding T again is allowed.
    let again = h.add(&[w, other], d(B), T);
    h.add(&[again], d(T), C);
    assert_eq!(h.state().base, Some(h.nodes[w].hash));
    assert_eq!(h.members(), [A, B]);
}

// -- attacks ----------------------------------------------------------------

#[test]
fn attack_thief_removed_while_adding_an_accomplice_that_removes_the_remover() {
    let (mut h, t) = three();
    h.remove(&[t], d(A), T);
    let x = h.add(&[t], d(T), C);
    let data = h.data(&[x], C);
    h.remove(&[x], d(C), A);
    // The Add falls, so X was never there to remove A.
    assert_eq!(h.members(), [A, B]);
    assert!(!h.counts(data));
}

#[test]
fn attack_thief_rotates_and_resets_with_the_new_file_while_the_user_resets_with_the_old() {
    let (mut h, t) = three();
    let stolen = h.rotate(&[t], d(T), 7);
    let long = h.pad(stolen, d(T), 20);
    h.reset(&[long], k(7), &[T]);
    let x = h.reset(&[t], k(0), &[A, B]);
    assert_eq!(h.members(), [A, B]);
    assert_eq!(h.state().base, Some(h.nodes[x].hash));
    assert_eq!(h.stack(), [k(0)]);
    // The thief cannot build on the user's Reset either.
    assert_eq!(
        h.try_op(&[x, long], k(7), reset(&[T])),
        Err(Reject::NotAuthorised)
    );
}

#[test]
fn attack_stolen_old_file_after_a_cosigned_rotation_cannot_reset_remove_or_add() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    h.cosigned(&[b], d(A), 0, 1);
    // Old branches, made long to win any tie.
    let long = h.pad(b, d(A), 20);
    h.reset(&[long], k(0), &[T]);
    h.remove(&[long], k(0), B);
    let added = h.add(&[long], k(0), T);
    let data = h.data(&[added], T);
    assert_eq!(h.members(), [A, B]);
    assert_eq!(h.stack(), [k(1)]);
    assert!(!h.counts(data));
}

#[test]
fn attack_thief_in_a_mutual_removal_followed_by_a_reset() {
    let (mut h, t) = three();
    let a = h.remove(&[t], d(A), T);
    let back = h.remove(&[t], d(T), A);
    assert_eq!(h.members(), [B]);
    // The user takes back control with a new identity for computer A.
    h.reset(&[a, back], k(0), &[4, B]);
    assert_eq!(h.members(), [B, 4]);
    assert!(h.state().removed.contains(&d(A)) && h.state().removed.contains(&d(T)));
    // The thief carries on from its old branch: void.
    h.add(&[back], d(T), C);
    h.remove(&[back], d(T), B);
    assert_eq!(h.members(), [B, 4]);
}

#[test]
fn attack_add_of_a_removed_id_concurrent_with_its_removal() {
    let (mut h, t) = three();
    let gone = h.remove(&[t], d(A), B);
    let again = h.add(&[t], d(T), B);
    let merged = h.op(&[gone, again], d(A), MemberOp::Share { sealed: vec![] });
    assert_eq!(h.members(), [A, T]);
    assert_eq!(
        h.try_op(&[merged], d(B), MemberOp::Share { sealed: vec![] }),
        Err(Reject::NotAuthorised)
    );
}

#[test]
fn attack_data_of_a_removed_computer_before_concurrent_and_after_the_removal() {
    let (mut h, t) = three();
    let before = h.data(&[t], T);
    let gone = h.remove(&[before], d(A), T);
    let concurrent = h.data(&[before], T);
    assert!(h.counts(before));
    assert!(!h.counts(concurrent));
    // "After" cannot be written at all.
    assert_eq!(
        h.try_op(&[gone], d(T), MemberOp::Share { sealed: vec![] }),
        Err(Reject::NotAuthorised)
    );
}

#[test]
fn attack_data_of_a_computer_dropped_by_a_reset() {
    let (mut h, t) = three();
    let before = h.data(&[t], T);
    let x = h.reset(&[before], k(0), &[A, B]);
    let concurrent = h.data(&[before], T);
    // A computer the Reset keeps loses nothing.
    let kept = h.data(&[before], B);
    assert!(h.counts(before) && h.counts(kept));
    assert!(!h.counts(concurrent));
    assert_eq!(
        h.try_op(&[x], d(T), MemberOp::Share { sealed: vec![] }),
        Err(Reject::NotAuthorised)
    );
    // A computer added at the same time as the Reset was never added.
    let added = h.add(&[before], d(B), C);
    let by_c = h.data(&[added], C);
    assert!(!h.counts(by_c));
}

#[test]
fn attack_unclean_epochs_through_recipients_and_through_authors() {
    let (mut h, t) = three();
    // Through recipients: A seals epoch 1 to T.
    let one = h.op(
        &[t],
        d(A),
        MemberOp::Epoch {
            epoch: epoch(1),
            sealed: vec![sealed(1, d(A)), sealed(1, d(T))],
        },
    );
    // Through authors: T makes epoch 2 and seals it only to honest principals.
    let two = h.op(
        &[one],
        d(T),
        MemberOp::Epoch {
            epoch: epoch(2),
            sealed: vec![sealed(2, d(A)), sealed(2, d(B)), sealed(2, k(0))],
        },
    );
    h.remove(&[two], d(A), T);
    let clean = h.state().clean_epochs();
    assert!(!clean.contains(&epoch(1)) && !clean.contains(&epoch(2)));
    assert!(clean.contains(&epoch(0)));
}

#[test]
fn bit_sets_that_hold_the_same_are_equal() {
    let mut a = BitSet::default();
    assert!(a.insert(200) && a.insert(3) && !a.insert(3));
    let mut b = BitSet::default();
    b.insert(3);
    b.union(&a);
    assert_eq!(a, b);
    assert_eq!(a.iter().collect::<Vec<_>>(), [3, 200]);
}
