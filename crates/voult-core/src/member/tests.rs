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
            nodes: vec![Node::new(
                FrameHash([0; 32]),
                0,
                k(0),
                op,
                Arc::default(),
                None,
            )],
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
        let own = resolve(&self.nodes, &past);
        authorise(&own.membership, author, &op)?;
        let seen = matches!(op, MemberOp::Reset { .. }).then(|| own.seen());
        let i = self.nodes.len();
        let mut hash = [0xff; 32];
        hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
        self.nodes.push(Node::new(
            FrameHash(hash),
            1 + parents.iter().map(|&p| self.nodes[p].depth).max().unwrap(),
            author,
            op,
            Arc::new(past),
            seen,
        ));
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
    keeping(members, vec![])
}
fn keeping(members: &[u8], keep: Vec<PrincipalId>) -> MemberOp {
    MemberOp::Reset {
        members: members.iter().map(|&n| dev(n)).collect(),
        keep,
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

// -- DESIGN 4.2: allowed in the own view ------------------------------------

fn plain_ops() -> [MemberOp; 4] {
    [
        add(C),
        remove(B),
        MemberOp::Epoch {
            epoch: epoch(1),
            sealed: vec![],
        },
        MemberOp::Share { sealed: vec![] },
    ]
}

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
    for op in plain_ops() {
        h.op(&[r], d(A), op.clone());
        h.op(&[r], k(1), op.clone());
        // Not even the key that is listed but not current.
        for outsider in [d(C), k(0), k(5)] {
            assert_eq!(
                h.try_op(&[r], outsider, op.clone()),
                Err(Reject::NotAuthorised)
            );
        }
    }
}

#[test]
fn row_add_refuses_a_removed_device_and_remove_needs_a_member() {
    let (mut h, t) = three();
    let gone = h.remove(&[t], d(A), T);
    assert_eq!(h.try_op(&[gone], d(A), add(T)), Err(Reject::NotAuthorised));
    assert_eq!(h.try_op(&[gone], k(0), add(T)), Err(Reject::NotAuthorised));
    assert_eq!(
        h.try_op(&[gone], d(A), remove(T)),
        Err(Reject::NotAuthorised)
    );
    h.add(&[gone], d(A), C);
    h.remove(&[gone], d(A), B);
}

#[test]
fn row_rotate_recovery_needs_a_member() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    for by in [k(0), k(1), d(C)] {
        assert_eq!(
            h.try_op(&[r], by, rotate(2, None)),
            Err(Reject::NotAuthorised)
        );
    }
    h.rotate(&[r], d(A), 2);
}

#[test]
fn row_rotate_recovery_never_names_a_key_twice() {
    let mut h = H::new();
    let one = h.cosigned(&[G], d(A), 0, 1);
    let two = h.rotate(&[one], d(A), 2);
    // Genesis, a cosigned and an uncosigned rotation have named these.
    for named in [0, 1, 2] {
        assert_eq!(
            h.try_op(&[two], d(A), rotate(named, None)),
            Err(Reject::NotAuthorised)
        );
    }
    // On a branch that has not seen the naming it is allowed.
    h.rotate(&[G], d(A), 2);
}

#[test]
fn row_rotate_recovery_cosign_needs_an_old_key_that_may_sign() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.cosigned(&[r], d(A), 0, 2);
    h.cosigned(&[r], d(A), 1, 2);
    for old in [5, 2] {
        assert_eq!(
            h.try_op(&[r], d(A), rotate(3, Some(old))),
            Err(Reject::NotAuthorised)
        );
    }
    // A retired key is no longer in the list.
    let gone = h.cosigned(&[r], d(A), 0, 2);
    assert_eq!(
        h.try_op(&[gone], d(A), rotate(3, Some(0))),
        Err(Reject::NotAuthorised)
    );
    let mut short = rotate(3, Some(2));
    if let MemberOp::RotateRecovery {
        cosign: Some(c), ..
    } = &mut short
    {
        c.signature.pop();
    }
    assert!(matches!(
        h.try_op(&[gone], d(A), short),
        Err(Reject::BadMemberOp(_))
    ));
}

#[test]
fn row_reset_needs_any_listed_key_and_distinct_members() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    h.reset(&[r], k(0), &[B]);
    h.reset(&[r], k(1), &[A]);
    for by in [d(A), k(2)] {
        assert_eq!(h.try_op(&[r], by, reset(&[A])), Err(Reject::NotAuthorised));
    }
    for members in [&[][..], &[A, A]] {
        assert!(matches!(
            h.try_op(&[r], k(1), reset(members)),
            Err(Reject::BadMemberOp(_))
        ));
    }
}

#[test]
fn row_reset_off_the_root_line_lists_members_only_and_keeps_nothing() {
    let mut h = H::new();
    let r = h.rotate(&[G], d(A), 1);
    for op in [reset(&[B]), reset(&[A, B]), keeping(&[A], vec![d(B)])] {
        assert_eq!(h.try_op(&[r], k(1), op.clone()), Err(Reject::NotAuthorised));
        // The genesis key, which nothing replaced, is on the line.
        h.op(&[r], k(0), op);
    }
}

#[test]
fn row_reset_keep_is_sorted_without_duplicates() {
    let mut h = H::new();
    let mut two = vec![d(B), d(C)];
    two.sort_unstable();
    h.op(&[G], k(0), keeping(&[A], two.clone()));
    let backwards = vec![two[1], two[0]];
    let many = vec![two[0]; MAX_KEEP + 1];
    for keep in [backwards, vec![two[0], two[0]], many] {
        assert!(matches!(
            h.try_op(&[G], k(0), keeping(&[A], keep)),
            Err(Reject::BadMemberOp(_))
        ));
    }
}
#[test]
fn row_with_no_recovery_key_only_members_may_act() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let c = h.add(&[b], d(A), C);
    let one = h.cosigned(&[c], d(A), 0, 1);
    let two = h.cosigned(&[c], d(B), 0, 2);
    // Both new files stand on their authors, and the old one is retired.
    let gone = h.remove(&[one, two], d(C), A);
    let gone = h.remove(&[gone], d(C), B);
    assert_eq!(h.state().current_recovery(), None);
    for by in [k(0), k(1), k(2)] {
        assert_eq!(h.try_op(&[gone], by, add(4)), Err(Reject::NotAuthorised));
        assert_eq!(
            h.try_op(&[gone], by, reset(&[C])),
            Err(Reject::NotAuthorised)
        );
    }
    // The members carry on, and can make a new file without the old one.
    let new = h.rotate(&[gone], d(C), 3);
    h.add(&[new], d(C), 4);
    assert_eq!(h.stack(), [k(3)]);
}

// -- DESIGN 4.3: replaced recovery keys -------------------------------------

#[test]
fn replacements_are_computed_over_all_frames_not_only_those_the_base_precedes() {
    let (mut h, t) = three();
    let w = h.reset(&[t], k(0), &[A, B]);
    assert_eq!(h.stack(), [k(0)]);
    // A replacement the base has not seen retires its key all the same.
    h.cosigned(&[t], d(A), 0, 1);
    assert_eq!(h.stack(), [k(1)]);
    assert_eq!(h.state().base, None);
    assert_eq!(
        h.try_op(&[w, h.nodes.len() - 1], k(0), reset(&[A])),
        Err(Reject::NotAuthorised)
    );
}

#[test]
fn deciding_replacements_are_those_whose_author_was_introduced_without_the_key() {
    // C was added by the genesis file itself, so A's replacement decides.
    let (mut h, t) = three();
    let by_file = h.add(&[t], k(0), C);
    h.cosigned(&[by_file], d(A), 0, 1);
    h.cosigned(&[by_file], d(C), 0, 2);
    // C's key is not on the root line; it still stands on C.
    assert_eq!(h.stack(), [k(1), k(2)]);
    h.remove(&[by_file], d(A), C);
    assert_eq!(h.stack(), [k(1)]);
}

#[test]
fn deciding_replacements_are_all_of_them_when_no_author_was_introduced_without_the_key() {
    let mut h = H::new();
    let b = h.add(&[G], k(0), B);
    let c = h.add(&[b], k(0), C);
    h.cosigned(&[c], d(B), 0, 1);
    h.cosigned(&[c], d(C), 0, 2);
    // Neither decides: no line goes on, and both keys stand on their authors.
    assert_eq!(h.stack(), [k(1), k(2)]);
    h.remove(&[c], d(B), B);
    assert_eq!(h.stack(), [k(2)]);
}

#[test]
fn introduced_without_accepts_computers_an_accepted_add_or_reset_precedes() {
    // While 1 is on the root line it stands without A; once a second replacement
    // decides too, it stands on A only.
    let after_removing_a = |h: &mut H, t: usize| {
        h.remove(&[t], d(B), A);
        h.stack().contains(&k(1))
    };
    // Through an Add by the genesis computer.
    let (mut h, t) = three();
    h.cosigned(&[t], d(A), 0, 1);
    h.cosigned(&[t], d(T), 0, 2);
    assert!(!after_removing_a(&mut h, t));
    // Through a Reset signed by a key an accepted rotation had named, which
    // lists a computer the replaced file itself had added.
    let (mut h, t) = three();
    let c = h.add(&[t], k(0), C);
    let other = h.rotate(&[c], d(T), 3);
    let listed = h.reset(&[other], k(3), &[A, C]);
    h.remove(&[t], d(A), T);
    h.cosigned(&[t], d(A), 0, 1);
    h.cosigned(&[listed], d(C), 0, 2);
    assert_eq!(h.state().base, None);
    assert!(!after_removing_a(&mut h, t));
    // Through a Reset signed by the replaced key itself: not traced.
    let (mut h, t) = three();
    let listed = h.reset(&[t], k(0), &[A, C]);
    h.cosigned(&[t], d(A), 0, 1);
    h.cosigned(&[listed], d(C), 0, 2);
    assert!(after_removing_a(&mut h, t));
}

#[test]
fn introduced_without_refuses_what_the_key_signed_or_introduced() {
    // Added by the replaced key: A alone decides, so 1 stays without A.
    let (mut h, t) = three();
    let c = h.add(&[t], k(0), C);
    h.cosigned(&[c], d(A), 0, 1);
    h.cosigned(&[c], d(C), 0, 2);
    h.remove(&[c], d(B), A);
    assert_eq!(h.stack(), [k(1), k(2)]);
    // Added by a computer the replaced key added: the same.
    let (mut h, t) = three();
    let c = h.add(&[t], k(0), C);
    let further = h.add(&[c], d(C), 4);
    h.cosigned(&[further], d(A), 0, 1);
    h.cosigned(&[further], d(4), 0, 2);
    h.remove(&[further], d(B), A);
    assert_eq!(h.stack(), [k(1), k(2)]);
}

#[test]
fn introduced_without_needs_the_introduction_to_precede() {
    let (mut h, t) = three();
    let by_file = h.add(&[t], k(0), C);
    // B adds C too, but C's replacement has not seen that.
    h.add(&[t], d(B), C);
    h.cosigned(&[t], d(A), 0, 1);
    h.cosigned(&[by_file], d(C), 0, 2);
    h.remove(&[t], d(B), A);
    assert_eq!(h.stack(), [k(1)]);
}

#[test]
fn anchored_line_goes_on_while_the_deciding_entries_name_one_new_key() {
    let (mut h, t) = three();
    h.cosigned(&[t], d(A), 0, 1);
    let same = h.cosigned(&[t], d(B), 0, 1);
    h.cosigned(&[same], d(B), 1, 2);
    // Removing every author leaves the root line's tip in place.
    let gone = h.remove(&[same], d(B), A);
    h.remove(&[gone], d(B), B);
    assert_eq!(h.stack(), [k(2)]);
}

#[test]
fn anchored_line_ends_where_the_deciding_entries_name_several_keys_or_one_on_it() {
    let (mut h, t) = three();
    let one = h.cosigned(&[t], d(A), 0, 1);
    let two = h.cosigned(&[t], d(B), 0, 2);
    assert_eq!(h.stack(), [k(1), k(2)]);
    // Named keys stand on their authors like any other.
    h.remove(&[one], d(A), A);
    assert_eq!(h.stack(), [k(2)]);
    h.remove(&[two], d(B), B);
    assert_eq!(h.stack(), []);

    // 1 and 2 replace each other: both are retired, the line stops.
    let (mut h, t) = three();
    let one = h.rotate(&[t], d(A), 1);
    let two = h.rotate(&[t], d(B), 2);
    h.cosigned(&[one], d(A), 1, 2);
    h.cosigned(&[two], d(B), 2, 1);
    assert_eq!(h.stack(), [k(0)]);
}

#[test]
fn retired_keys_sign_only_what_precedes_every_deciding_replacement() {
    let (mut h, t) = three();
    let by_file = h.add(&[t], k(0), C);
    h.cosigned(&[by_file], d(A), 0, 1);
    // Preceding every entry: the Add counts. Beside one: it introduces nobody.
    h.add(&[t], k(0), 4);
    assert_eq!(h.members(), [A, B, C, T]);
    // Preceding one entry is not enough when two decide.
    h.cosigned(&[t], d(B), 0, 2);
    assert_eq!(h.members(), [A, B, T]);
}

#[test]
fn retired_at_the_end_only_with_a_replacement_a_rotation_without_cosign_is_none() {
    let mut h = H::new();
    h.rotate(&[G], d(A), 1);
    assert_eq!(h.stack(), [k(0), k(1)]);
    h.cosigned(&[G], d(A), 0, 2);
    assert_eq!(h.stack(), [k(1), k(2)]);
}

#[test]
fn outlived_rotations_are_those_a_root_replacement_follows() {
    let mut h = H::new();
    let s = h.rotate(&[G], d(A), 5);
    let b = h.add(&[s], k(5), B);
    let r = h.cosigned(&[b], d(A), 0, 1);
    // The replacement followed the rotation: the key is outlived.
    assert_eq!(h.stack(), [k(1)]);
    assert_eq!(h.try_op(&[r], k(5), add(C)), Err(Reject::NotAuthorised));
    // What it signed before the replacement, X preceding r, stays.
    assert_eq!(h.members(), [A, B]);
    h.add(&[r], d(A), C);
    // Signed beside the replacement: outlived at X, introduces nobody.
    h.add(&[h.nodes.len() - 1], d(C), 4);
    h.add(&[s], k(5), T);
    assert_eq!(h.members(), [A, B, C, 4]);
}

#[test]
fn outlived_does_not_touch_rotations_a_root_replacement_does_not_follow() {
    let mut h = H::new();
    let s = h.rotate(&[G], d(A), 5);
    h.cosigned(&[G], d(A), 0, 1);
    // Made at the same time as the replacement.
    assert_eq!(h.stack(), [k(5), k(1)]);
    h.add(&[s], k(5), B);
    assert_eq!(h.members(), [A, B]);
}

// -- DESIGN 4.4: the base ---------------------------------------------------

#[test]
fn base_sets_aside_every_operation_that_does_not_come_after_it() {
    let (mut h, t) = three();
    h.add(&[t], d(T), C);
    let w = h.reset(&[t], k(0), &[A, T]);
    assert_eq!(h.members(), [A, T]);
    h.add(&[w], d(T), 4);
    assert_eq!(h.members(), [A, 4, T]);
    assert_eq!(h.state().base, Some(h.nodes[w].hash));
}

#[test]
fn base_needs_a_reset_whose_signer_stands() {
    let (mut h, t) = three();
    h.cosigned(&[t], d(A), 0, 1);
    h.reset(&[t], k(0), &[A, B, T]);
    assert_eq!(h.state().base, None);
    // The key of a removed computer's rotation does not stand either.
    let mine = h.rotate(&[t], d(T), 7);
    h.remove(&[mine], d(A), T);
    h.reset(&[mine], k(7), &[T]);
    assert_eq!(h.state().base, None);
}

#[test]
fn base_is_the_last_reset_whose_signer_stands() {
    let (mut h, t) = three();
    let first = h.reset(&[t], k(0), &[A, B]);
    let second = h.reset(&[first], k(0), &[A]);
    assert_eq!(h.state().base, Some(h.nodes[second].hash));
    assert_eq!(h.members(), [A]);
}

#[test]
fn base_is_only_ever_a_reset_of_the_root_line() {
    let (mut h, t) = three();
    let r = h.rotate(&[t], d(A), 1);
    let long = h.pad(r, d(A), 5);
    let by_new = h.reset(&[long], k(1), &[B]);
    let by_root = h.reset(&[r], k(0), &[A]);
    assert_eq!(h.state().base, Some(h.nodes[by_root].hash));
    assert!(h.nodes[by_root].depth < h.nodes[by_new].depth);
}

#[test]
fn base_among_equals_is_the_deepest_then_the_greatest_hash() {
    let (mut h, t) = three();
    let pad = h.pad(t, d(A), 2);
    let deep = h.reset(&[pad], k(0), &[A]);
    h.reset(&[t], k(0), &[B]);
    assert_eq!(h.state().base, Some(h.nodes[deep].hash));
    let (mut h, t) = three();
    h.reset(&[t], k(0), &[A]);
    let later = h.reset(&[t], k(0), &[B]);
    assert_eq!(h.state().base, Some(h.nodes[later].hash));
}

#[test]
fn base_members_are_those_listed_less_the_removed_of_its_own_view() {
    let (mut h, t) = three();
    let gone = h.remove(&[t], d(A), T);
    h.reset(&[gone], k(0), &[A, T, C]);
    assert_eq!(h.members(), [A, C]);
    let state = h.state();
    // The view's removed, and its members the base does not list.
    assert_eq!(state.removed, BTreeSet::from([d(T), d(B)]));
}

#[test]
fn a_reset_off_the_root_line_is_no_base_and_its_signer_starts_no_line() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let one = h.rotate(&[b], d(A), 1);
    let w = h.reset(&[one], k(1), &[A, B]);
    assert_eq!(h.state().base, None);
    // B replaces 1: the new key stands on B, not on a line of the base signer.
    let next = h.cosigned(&[w], d(B), 1, 2);
    assert_eq!(h.stack(), [k(0), k(2)]);
    h.remove(&[next], d(A), B);
    assert_eq!(h.stack(), [k(0)]);
}

#[test]
fn current_is_the_last_of_recovery_unless_a_newer_file_no_longer_stands() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let newer = h.rotate(&[b], d(B), 7);
    assert_eq!(h.state().current_recovery().map(|p| p.id()), Some(k(7)));
    // The newer file dies with its computer: the older one is listed, and not
    // current, so it may not add and nothing is sealed to it.
    let gone = h.remove(&[newer], d(A), B);
    assert_eq!(h.stack(), [k(0)]);
    assert_eq!(h.state().current_recovery(), None);
    assert_eq!(h.try_op(&[gone], k(0), add(C)), Err(Reject::NotAuthorised));
    // A base it signs afterwards gives it a place after that rotation.
    h.reset(&[gone], k(0), &[A]);
    assert_eq!(h.state().current_recovery().map(|p| p.id()), Some(k(0)));
}

#[test]
fn base_keys_that_stood_on_a_base_member_keep_standing_on_it() {
    let (mut h, t) = three();
    let mine = h.rotate(&[t], d(T), 7);
    let w = h.reset(&[mine], k(0), &[A, T]);
    // k0 signed the base, so its place is the base, after the rotation.
    assert_eq!(h.stack(), [k(7), k(0)]);
    // Removing the computer takes the key with it, as before.
    h.remove(&[w], d(A), T);
    assert_eq!(h.stack(), [k(0)]);
    // A base that does not list the computer drops its key.
    h.reset(&[w], k(0), &[A]);
    assert_eq!(h.stack(), [k(0)]);
}

#[test]
fn base_a_reset_that_is_not_the_base_introduces_nobody_but_removes() {
    let (mut h, t) = three();
    let w = h.reset(&[t], k(0), &[A, B]);
    let c = h.add(&[w], d(A), C);
    let r = h.cosigned(&[c], d(A), 0, 1);
    // By the retired file, without having seen C: it introduces nobody, and
    // removes C all the same.
    h.reset(&[w], k(0), &[A, B, 4]);
    assert_eq!(h.state().base, Some(h.nodes[w].hash));
    assert_eq!(h.members(), [A, B]);
    // C was not in that Reset's own view, so its id is not gone for good.
    assert!(!h.state().removed.contains(&d(C)));
    h.add(&[r, h.nodes.len() - 1], d(A), C);
    assert_eq!(h.members(), [A, B, C]);
}

// -- DESIGN 4.5: who stands -------------------------------------------------

#[test]
fn every_remove_counts_whatever_later_turns_out_about_its_signer() {
    let (mut h, t) = three();
    let x = h.add(&[t], d(T), C);
    h.remove(&[x], d(C), A);
    // C never joins: T's Add falls. What C removed stays removed.
    h.remove(&[t], d(B), T);
    assert_eq!(h.members(), [B]);
}

#[test]
fn a_reset_is_a_removal_seen_from_an_introduction_unless_it_precedes_it() {
    // Added after a Reset that did not list it: that Reset is no removal.
    let (mut h, t) = three();
    let w = h.reset(&[t], k(0), &[A]);
    h.add(&[w], d(A), C);
    assert_eq!(h.members(), [A, C]);
    // Added beside it: that Reset removes it.
    let (mut h, t) = three();
    h.reset(&[t], k(0), &[A]);
    h.add(&[t], d(A), C);
    assert_eq!(h.members(), [A]);
}

#[test]
fn a_computer_stands_when_an_introduction_precedes_and_it_precedes_every_removal() {
    let (mut h, t) = three();
    let before = h.data(&[t], T);
    h.remove(&[before], d(A), T);
    assert!(h.counts(before));
    // One removal it does not precede is enough.
    h.remove(&[t], d(B), T);
    assert!(!h.counts(before));
    // An introduction that does not precede X is none.
    let (mut h, t) = three();
    let other = h.pad(t, d(A), 1);
    h.add(&[t], d(B), C);
    assert_eq!(h.try_op(&[other], d(C), add(4)), Err(Reject::NotAuthorised));
}

#[test]
fn the_genesis_key_stands_by_itself_and_a_key_off_the_root_line_does_not() {
    let mut h = H::new();
    let gone = h.remove(&[G], d(A), A);
    h.add(&[gone], k(0), B);
    assert_eq!((h.members(), h.stack()), (vec![B], vec![k(0)]));
    // The file's `Reset` drops the computer that made it, and it stops with it.
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let one = h.rotate(&[b], d(A), 1);
    let w = h.reset(&[one], k(1), &[B]);
    assert_eq!(h.state().base, None);
    assert_eq!((h.members(), h.stack()), (vec![B], vec![k(0)]));
    assert!(h.state().recovery_lost());
    assert_eq!(h.try_op(&[w], k(1), add(C)), Err(Reject::NotAuthorised));
}
#[test]
fn an_anchored_key_stands_only_after_an_entry_naming_it() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let r = h.cosigned(&[b], d(A), 0, 1);
    h.remove(&[r], d(B), A);
    // After the entry: 1 stands, without its author.
    h.add(&[r], k(1), C);
    assert_eq!(h.members(), [B, C]);
    // A node that claims 1 without having seen the entry introduces nobody.
    let past = h.below(&[b]);
    h.nodes.push(Node::new(
        FrameHash([0xee; 32]),
        2,
        k(1),
        add(T),
        Arc::new(past),
        None,
    ));
    assert_eq!(h.members(), [B, C]);
}

#[test]
fn a_rotations_key_stands_only_on_its_author() {
    let (mut h, t) = three();
    let mine = h.rotate(&[t], d(T), 7);
    h.add(&[mine], k(7), C);
    assert_eq!(
        (h.members(), h.stack()),
        (vec![A, B, C, T], vec![k(0), k(7)])
    );
    // The author's removal stops whatever does not precede it.
    let gone = h.remove(&[mine], d(A), T);
    assert_eq!(h.stack(), [k(0)]);
    assert_eq!(h.try_op(&[gone], k(7), add(4)), Err(Reject::NotAuthorised));
}

#[test]
fn valid_introductions_and_rotations_need_a_signer_standing_at_them() {
    let (mut h, t) = three();
    let gone = h.remove(&[t], d(A), T);
    h.add(&[t], d(T), C);
    h.rotate(&[t], d(T), 7);
    assert_eq!((h.members(), h.stack()), (vec![A, B], vec![k(0)]));
    let w = h.reset(&[gone], k(0), &[A]);
    // An id removed before the base is not introduced by an Add after it.
    let past = h.below(&[w]);
    h.nodes.push(Node::new(
        FrameHash([0xee; 32]),
        9,
        d(A),
        add(T),
        Arc::new(past),
        None,
    ));
    assert_eq!(h.members(), [A]);
}

#[test]
fn result_removed_is_the_bases_the_removed_targets_and_the_dropped_of_every_reset() {
    let (mut h, t) = three();
    let w = h.reset(&[t], k(0), &[A, B, T]);
    let c = h.add(&[w], d(A), C);
    let gone = h.remove(&[c], d(A), C);
    let r = h.cosigned(&[gone], d(A), 0, 1);
    // Signed by the retired file: never the base, yet it drops T.
    h.reset(&[w], k(0), &[A, B]);
    h.remove(&[r], d(A), B);
    assert_eq!(h.state().removed, BTreeSet::from([d(B), d(C), d(T)]));
}

#[test]
fn result_members_have_an_introduction_no_removal_is_seen_from() {
    let (mut h, t) = three();
    assert_eq!(h.members(), [A, B, T]);
    // An Add by somebody who does not stand introduces nobody.
    h.remove(&[t], d(A), T);
    h.add(&[t], d(T), C);
    assert_eq!(h.members(), [A, B]);
}

#[test]
fn result_recovery_is_ordered_by_the_operation_naming_each_key() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let five = h.rotate(&[b], d(B), 5);
    let six = h.rotate(&[five], d(A), 6);
    h.cosigned(&[six], d(A), 0, 1);
    // Root line or not, the naming operation gives the place; 0 is retired.
    assert_eq!(h.stack(), [k(1)]);
    h.rotate(&[h.nodes.len() - 1], d(A), 2);
    h.rotate(&[b], d(B), 3);
    assert_eq!(h.stack(), [k(3), k(1), k(2)]);
    // Named twice: the first in canonical order counts.
    h.rotate(&[b], d(A), 2);
    assert_eq!(h.stack(), [k(3), k(2), k(1)]);
}

#[test]
fn result_recovery_gives_the_base_signer_the_bases_place() {
    let mut h = H::new();
    let two = h.cosigned(&[G], d(A), 0, 2);
    let one = h.rotate(&[two], d(A), 1);
    assert_eq!(h.stack(), [k(2), k(1)]);
    h.reset(&[one], k(2), &[A]);
    assert_eq!(h.stack(), [k(1), k(2)]);
}
#[test]
fn result_recovery_leaves_out_retired_keys_and_keys_of_removed_authors() {
    let (mut h, t) = three();
    let mine = h.rotate(&[t], d(T), 7);
    h.cosigned(&[mine], d(A), 7, 8);
    assert_eq!(h.stack(), [k(0), k(8)]);
    h.remove(&[t], d(B), A);
    assert_eq!(h.stack(), [k(0)]);
}

// -- recipients and holders ------------------------------------------------

#[test]
fn result_holders_and_recipients_include_frames_that_count_for_nothing() {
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

#[test]
fn result_holders_include_the_author_of_a_share() {
    let (mut h, t) = three();
    let share = MemberOp::Share {
        sealed: vec![sealed(0, d(B))],
    };
    h.op(&[t], d(T), share);
    h.remove(&[t], d(A), T);
    assert!(h.state().holders[&epoch(0)].contains(&d(T)));
    assert!(!h.state().clean_epochs().contains(&epoch(0)));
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
fn counts_data_beside_the_base_needs_an_author_standing_at_it() {
    let (mut h, t) = three();
    let by_b = h.data(&[t], B);
    let by_t = h.data(&[t], T);
    h.reset(&[t], k(0), &[A, B]);
    // A base member's introduction need not precede the data.
    assert!(h.counts(by_b));
    assert!(!h.counts(by_t));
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
    // An Add made elsewhere does not precede it.
    let (mut h, t) = three();
    let by_thief = h.add(&[t], d(T), C);
    h.remove(&[t], d(A), T);
    h.add(&[t], d(B), C);
    let data = h.data(&[by_thief], C);
    assert_eq!(h.members(), [A, B, C]);
    assert!(!h.counts(data));
}

#[test]
fn counts_a_computer_the_base_lists_but_had_removed_stays_out() {
    let (mut h, t) = three();
    let concurrent = h.data(&[t], T);
    let gone = h.remove(&[t], d(A), T);
    h.reset(&[gone], k(0), &[A, B, T]);
    assert_eq!(h.members(), [A, B]);
    assert!(!h.counts(concurrent));
}

// -- the histories of the paper attack on the previous rules ----------------
//
// A is the user's first computer, B a second one, T a computer later stolen;
// file 0 the genesis file, 1 and 2 files the user makes, 7 the thief's.

/// A vault with T, whose file 0 was then replaced by 1.
fn replaced() -> (H, usize, usize) {
    let mut h = H::new();
    let a = h.add(&[G], d(A), T);
    let r = h.cosigned(&[a], d(A), 0, 1);
    (h, a, r)
}

fn result(h: &H) -> (Vec<u8>, Vec<u8>, Vec<PrincipalId>, Option<FrameHash>) {
    let state = h.state();
    let removed = (0..=20)
        .filter(|&n| state.removed.contains(&d(n)))
        .collect();
    (h.members(), removed, h.stack(), state.base)
}

#[test]
fn attack_dispute_after_a_removal_changes_nothing() {
    let (mut h, a, r) = replaced();
    h.remove(&[r], d(A), T);
    h.cosigned(&[a], d(T), 0, 7);
    assert_eq!(result(&h), (vec![A], vec![T], vec![k(1)], None));
}

#[test]
fn attack_dispute_after_take_back_control_does_not_undo_it() {
    let (mut h, a, r) = replaced();
    let w = h.reset(&[r], k(1), &[A]);
    assert_eq!(h.state().base, Some(h.nodes[w].hash));
    // The dispute takes the new file off the root line: the `Reset` is no base
    // any more, and what it removed stays removed.
    let dispute = h.cosigned(&[a], d(T), 0, 7);
    assert_eq!(result(&h), (vec![A], vec![T], vec![k(1)], None));
    // And the user's computer goes on: it writes data and replaces the file.
    let data = h.data(&[w, dispute], A);
    assert!(h.counts(data));
    h.rotate(&[w, dispute], d(A), 2);
}
#[test]
fn attack_stolen_computer_without_a_file_cannot_undo_a_reset_by_it() {
    let mut h = H::new();
    let a = h.add(&[G], d(A), T);
    let w = h.reset(&[a], k(0), &[A]);
    let base = Some(h.nodes[w].hash);
    assert_eq!(result(&h), (vec![A], vec![T], vec![k(0)], base));
    let mine = h.rotate(&[a], d(T), 7);
    h.add(&[mine], d(T), C);
    assert_eq!(result(&h), (vec![A], vec![T], vec![k(0)], base));
}

#[test]
fn attack_removed_computer_that_adds_and_removes_with_an_old_date_gains_nothing() {
    let mut h = H::new();
    let a = h.add(&[G], d(A), T);
    h.remove(&[a], d(A), T);
    h.add(&[a], d(T), C);
    h.remove(&[a], d(T), A);
    assert_eq!(result(&h), (vec![], vec![A, T], vec![k(0)], None));
}

#[test]
fn attack_planted_key_does_not_survive_the_removal_of_its_computer() {
    let mut h = H::new();
    let a = h.add(&[G], d(A), T);
    let p = h.rotate(&[a], d(T), 7);
    let gone = h.remove(&[p], d(A), T);
    assert_eq!(result(&h), (vec![A], vec![T], vec![k(0)], None));
    assert_eq!(h.try_op(&[gone], k(7), add(C)), Err(Reject::NotAuthorised));
    // It can still sign from before the removal: it shuts out, nobody gets in.
    assert_eq!(
        h.try_op(&[p], k(7), reset(&[C])),
        Err(Reject::NotAuthorised)
    );
    h.reset(&[p], k(7), &[T]);
    assert_eq!(result(&h), (vec![], vec![A, T], vec![k(0)], None));
}
#[test]
fn attack_replaced_file_and_a_computer_dropped_by_reset_shut_out_but_take_nothing() {
    let (mut h, a, r) = replaced();
    let w = h.reset(&[r], k(1), &[A]);
    let dispute = h.cosigned(&[a], d(T), 0, 7);
    let kill = h.remove(&[a], d(T), A);
    assert_eq!(result(&h), (vec![], vec![A, T], vec![], None));
    let heads = [w, dispute, kill];
    for by in [k(1), k(7)] {
        assert_eq!(
            h.try_op(&heads, by, reset(&[C])),
            Err(Reject::NotAuthorised)
        );
    }
}

#[test]
fn attack_the_same_when_the_new_file_had_removed_the_computer() {
    let (mut h, a, r) = replaced();
    h.remove(&[r], k(1), T);
    h.cosigned(&[a], d(T), 0, 7);
    h.remove(&[a], d(T), A);
    assert_eq!(result(&h), (vec![], vec![A, T], vec![], None));
}

#[test]
fn honest_reset_beside_a_replacement_keeps_both_computers_and_the_new_file() {
    let mut h = H::new();
    let a = h.add(&[G], d(A), T);
    let b = h.add(&[a], d(A), B);
    h.reset(&[b], k(0), &[A, B]);
    h.cosigned(&[b], d(B), 0, 1);
    assert_eq!(result(&h), (vec![A, B], vec![T], vec![k(1)], None));
}

#[test]
fn honest_concurrent_replacements_keep_the_files_the_text_says() {
    let both = |first: Option<u8>, second: Option<u8>| {
        let mut h = H::new();
        let b = h.add(&[G], d(A), B);
        h.op(&[b], d(A), rotate(1, first));
        h.op(&[b], d(B), rotate(2, second));
        assert_eq!(h.members(), [A, B]);
        h.stack()
    };
    // One cosigned, one made without the old file.
    assert_eq!(both(Some(0), None), [k(1), k(2)]);
    // Both cosigned.
    assert_eq!(both(Some(0), Some(0)), [k(1), k(2)]);
    // Neither.
    assert_eq!(both(None, None), [k(0), k(1), k(2)]);
}

#[test]
fn honest_removal_by_the_file_beside_its_replacement_stands() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let a = h.add(&[b], d(A), T);
    h.remove(&[a], k(0), T);
    h.cosigned(&[a], d(B), 0, 1);
    assert_eq!(result(&h), (vec![A, B], vec![T], vec![k(1)], None));
}

#[test]
fn honest_removal_a_reset_has_not_seen_is_set_aside() {
    let mut h = H::new();
    let b = h.add(&[G], d(A), B);
    let a = h.add(&[b], d(A), T);
    h.remove(&[a], d(B), T);
    let w = h.reset(&[a], k(0), &[A, B, T]);
    let base = Some(h.nodes[w].hash);
    assert_eq!(result(&h), (vec![A, B, T], vec![], vec![k(0)], base));
}

// -- attacks ----------------------------------------------------------------

#[test]
fn attack_a_removed_id_re_added_in_a_view_with_another_base_introduces_nothing() {
    let (mut h, t) = three();
    let r = h.cosigned(&[t], d(A), 0, 1);
    // W drops T. A deeper Reset keeps it and outranks W while it is a candidate.
    let w = h.reset(&[r], k(1), &[A, B]);
    let longer = h.pad(r, d(A), 2);
    let other = h.reset(&[longer], k(1), &[A, B, T]);
    // A replacement that saw only W takes that away.
    h.cosigned(&[w], d(A), 1, 2);
    // Where it is unseen, adding T again is allowed.
    let again = h.add(&[w, other], d(B), T);
    h.add(&[again], d(T), C);
    assert_eq!(h.state().base, Some(h.nodes[w].hash));
    assert_eq!(h.members(), [A, B]);
}

#[test]
fn attack_thief_removed_while_adding_an_accomplice_that_removes_the_remover() {
    let (mut h, t) = three();
    h.remove(&[t], d(A), T);
    let x = h.add(&[t], d(T), C);
    let data = h.data(&[x], C);
    h.remove(&[x], d(C), A);
    // The Add falls, so C never joins, though what it removed stays removed.
    assert_eq!(h.members(), [B]);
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
    let new = h.cosigned(&[b], d(A), 0, 1);
    // Old branches, made long to win any tie.
    let long = h.pad(b, d(A), 20);
    h.reset(&[long], k(0), &[T]);
    let added = h.add(&[long], k(0), C);
    let data = h.data(&[added], C);
    // It shuts computers out (DESIGN 9), but brings nobody in and gets no key.
    assert_eq!(h.members(), [] as [u8; 0]);
    assert_eq!(h.stack(), [k(1)]);
    assert_eq!(h.state().base, None);
    assert!(!h.counts(data));
    // The new file takes control back, under new identities.
    h.reset(&[new], k(1), &[4]);
    assert_eq!((h.members(), h.stack()), (vec![4], vec![k(1)]));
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

/// Every `Reset` of a chain of bases holds the judge of the one before. A thief
/// with a file can make that chain long, and dropping it must not overflow a
/// daemon thread's stack.
#[test]
fn a_long_chain_of_bases_drops_without_recursion() {
    let mut judge = Arc::new(Judge::default());
    for _ in 0..100_000 {
        let mut next = Judge::default();
        next.base = Some(Base {
            node: 0,
            keep: BTreeSet::new(),
            judge,
        });
        judge = Arc::new(next);
    }
    let small = std::thread::Builder::new().stack_size(128 * 1024);
    let dropped = small.spawn(move || drop(judge)).expect("a thread");
    dropped.join().expect("dropped");
}

/// A computer the honest removal of its adder had taken along came back when one
/// more removal changed which `Reset` was the base. A file off the root line is
/// no base, so nothing changes.
#[test]
fn attack_a_hidden_computer_does_not_come_back_with_another_removal() {
    let mut h = H::new();
    let m = h.add(&[G], d(A), T);
    let planted = h.rotate(&[m], d(T), 7);
    let f = h.add(&[planted], d(T), C);
    let long = h.pad(f, d(A), 1);
    let small = h.reset(&[long], k(7), &[A, T]);
    let large = h.reset(&[f], k(7), &[A, T, C]);
    h.remove(&[small, large], d(A), T);
    let after = (vec![A], vec![C, T], vec![k(0)], None);
    assert_eq!(result(&h), after);
    h.remove(&[large], k(7), T);
    assert_eq!(result(&h), after);
}
