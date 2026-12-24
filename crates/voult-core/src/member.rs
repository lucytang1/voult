//! Who is in the vault, as a pure function of the member frames.
//! `DESIGN.md` section 4 is normative; every rule there has a named test.
//!
//! Nothing here touches keys or signatures. `Graph` verifies frames and feeds
//! [`resolve`] with [`Node`]s; section numbers in comments refer to `DESIGN.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::crypto::{DevicePubs, Principal, RecoveryPubs, SealedEpochKey};
use crate::graph::Reject;
use crate::ids::{EpochId, FrameHash, PrincipalId, VaultId};

/// Every operation carries the epoch keys it hands out in `sealed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberOp {
    /// Signed by the recovery key.
    Genesis {
        recovery: RecoveryPubs,
        first_device: DevicePubs,
        epoch: EpochId,
        sealed: Vec<SealedEpochKey>,
    },
    /// `sealed` holds every epoch key the signer has, sealed to the new device.
    Add {
        device: DevicePubs,
        sealed: Vec<SealedEpochKey>,
    },
    Remove {
        device: PrincipalId,
        epoch: EpochId,
        sealed: Vec<SealedEpochKey>,
    },
    Epoch {
        epoch: EpochId,
        sealed: Vec<SealedEpochKey>,
    },
    /// Hands keys that already exist to principals that lack them.
    Share { sealed: Vec<SealedEpochKey> },
    /// Recovery key only. `sealed` holds the new epoch for every member and the
    /// signer, plus every older key for members that may lack it.
    Reset {
        members: Vec<DevicePubs>,
        epoch: EpochId,
        sealed: Vec<SealedEpochKey>,
    },
    /// `sealed` holds the new epoch for everyone and every older epoch for the
    /// new recovery key. `cosign` is made by the recovery key being retired.
    RotateRecovery {
        recovery: RecoveryPubs,
        epoch: EpochId,
        sealed: Vec<SealedEpochKey>,
        cosign: Option<Cosign>,
    },
}

const COSIGN_CONTEXT: &str = "voult/1/cosign";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosign {
    pub old: PrincipalId,
    /// Ed25519 `[u8; 64]`; a `Vec` because serde has no 64-byte arrays.
    pub signature: Vec<u8>,
}

impl Cosign {
    /// The context the signature is made under.
    pub const CONTEXT: &'static str = COSIGN_CONTEXT;

    /// Section 1: `vault_id || old principal id || new principal id`.
    pub fn message(vault: VaultId, old: PrincipalId, new: PrincipalId) -> [u8; 96] {
        let mut out = [0; 96];
        for (slot, part) in out
            .as_chunks_mut::<32>()
            .0
            .iter_mut()
            .zip([vault.0, old.0, new.0])
        {
            slot.copy_from_slice(&part);
        }
        out
    }

    /// Made by the recovery key being retired, in favour of `new`.
    pub fn sign(vault: VaultId, old: &impl Principal, new: PrincipalId) -> Self {
        let message = Self::message(vault, old.id(), new);
        Self {
            old: old.id(),
            signature: old.sign(COSIGN_CONTEXT, &message).to_vec(),
        }
    }
}

impl MemberOp {
    /// The body of a member frame.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("member operations serialise")
    }

    /// Section 2: postcard with no trailing bytes.
    pub fn decode(body: &[u8]) -> Option<Self> {
        match postcard::take_from_bytes(body) {
            Ok((op, [])) => Some(op),
            _ => None,
        }
    }

    fn sealed(&self) -> &[SealedEpochKey] {
        match self {
            Self::Genesis { sealed, .. }
            | Self::Add { sealed, .. }
            | Self::Remove { sealed, .. }
            | Self::Epoch { sealed, .. }
            | Self::Share { sealed }
            | Self::Reset { sealed, .. }
            | Self::RotateRecovery { sealed, .. } => sealed,
        }
    }

    /// The epoch this operation creates, if it creates one.
    fn new_epoch(&self) -> Option<EpochId> {
        match self {
            Self::Genesis { epoch, .. }
            | Self::Remove { epoch, .. }
            | Self::Epoch { epoch, .. }
            | Self::Reset { epoch, .. }
            | Self::RotateRecovery { epoch, .. } => Some(*epoch),
            Self::Add { .. } | Self::Share { .. } => None,
        }
    }
}

/// The resolved result for one set of member frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// Current computers.
    pub members: BTreeMap<PrincipalId, DevicePubs>,
    /// Ids that can never return.
    pub removed: BTreeSet<PrincipalId>,
    /// Recovery keys that may still sign `Reset`; the last one is current.
    pub recovery: Vec<RecoveryPubs>,
    /// Who can know each epoch key: all recipients and authors, valid or not.
    pub holders: BTreeMap<EpochId, BTreeSet<PrincipalId>>,
    /// Who each epoch key was sealed to.
    pub recipients: BTreeMap<EpochId, BTreeSet<PrincipalId>>,
    /// The Reset this state is based on, if any.
    pub base: Option<FrameHash>,
}

impl Membership {
    pub fn is_member(&self, id: &PrincipalId) -> bool {
        self.members.contains_key(id)
    }
    /// The recovery key that new epochs are sealed to.
    pub fn current_recovery(&self) -> &RecoveryPubs {
        self.recovery
            .last()
            .expect("the genesis recovery key is never dropped")
    }
    /// Rule 7: epochs whose holders are all current, lowest id first.
    pub fn clean_epochs(&self) -> Vec<EpochId> {
        let current = self.current_recovery().id();
        self.holders
            .iter()
            .filter(|(_, holders)| {
                holders
                    .iter()
                    .all(|who| *who == current || self.is_member(who))
            })
            .map(|(epoch, _)| *epoch)
            .collect()
    }
    /// Epoch keys never sealed to some current member or the current recovery key.
    pub fn missing_shares(&self) -> Vec<(EpochId, PrincipalId)> {
        let current = self.current_recovery().id();
        let mut missing = Vec::new();
        for epoch in self.holders.keys() {
            let sealed_to = self.recipients.get(epoch);
            for who in self.members.keys().chain([&current]) {
                if !sealed_to.is_some_and(|to| to.contains(who)) {
                    missing.push((*epoch, *who));
                }
            }
        }
        missing
    }

    fn stack_position(&self, id: PrincipalId) -> Option<usize> {
        self.recovery.iter().position(|key| key.id() == id)
    }
}

// -- admission, section 4.2 -------------------------------------------------

/// Checks that `author` may sign `op` in the operation's own view and returns
/// the key its frame signature must verify under. The frame signature and the
/// cosign signature are left to the caller.
///
/// `Genesis` is refused here: it is allowed only as the root, which `Graph::new`
/// checks itself.
pub(crate) fn authorise(
    view: &Membership,
    author: PrincipalId,
    op: &MemberOp,
) -> Result<[u8; 32], Reject> {
    use Reject::{BadMemberOp, NotAuthorised};

    let device = view.members.get(&author).map(|d| d.sign);
    // Only the current recovery key may sign anything but `Reset`.
    let current = view.current_recovery();
    let member_or_current = device.or((current.id() == author).then_some(current.sign));

    match op {
        MemberOp::Genesis { .. } => Err(NotAuthorised),
        MemberOp::Add { device: new, .. } => {
            if view.removed.contains(&new.id()) {
                return Err(NotAuthorised);
            }
            member_or_current.ok_or(NotAuthorised)
        }
        MemberOp::Remove { device: target, .. } => {
            if !view.is_member(target) {
                return Err(NotAuthorised);
            }
            member_or_current.ok_or(NotAuthorised)
        }
        MemberOp::Epoch { .. } | MemberOp::Share { .. } => member_or_current.ok_or(NotAuthorised),
        MemberOp::RotateRecovery {
            recovery, cosign, ..
        } => {
            let key = device.ok_or(NotAuthorised)?;
            if view.stack_position(recovery.id()).is_some() {
                return Err(NotAuthorised);
            }
            if let Some(cosign) = cosign {
                if view.stack_position(cosign.old).is_none() {
                    return Err(NotAuthorised);
                }
                if cosign.signature.len() != 64 {
                    return Err(BadMemberOp("cosign signature"));
                }
            }
            Ok(key)
        }
        MemberOp::Reset { members, .. } => {
            let signer = view
                .recovery
                .iter()
                .find(|key| key.id() == author)
                .ok_or(NotAuthorised)?;
            if members.is_empty() {
                return Err(BadMemberOp("reset without members"));
            }
            let mut ids = BTreeSet::new();
            if !members.iter().all(|m| ids.insert(m.id())) {
                return Err(BadMemberOp("reset lists a computer twice"));
            }
            Ok(signer.sign)
        }
    }
}

// -- the resolver's input ---------------------------------------------------

/// A set of small integers. Never has trailing zero words, so equal sets
/// compare and hash equal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct BitSet(Vec<u64>);

impl BitSet {
    pub(crate) fn contains(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|w| w & (1 << (i % 64)) != 0)
    }
    /// True when `i` was not there yet.
    pub(crate) fn insert(&mut self, i: usize) -> bool {
        if self.contains(i) {
            return false;
        }
        if self.0.len() <= i / 64 {
            self.0.resize(i / 64 + 1, 0);
        }
        if let Some(word) = self.0.get_mut(i / 64) {
            *word |= 1 << (i % 64);
        }
        true
    }
    pub(crate) fn union(&mut self, other: &Self) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a |= b;
        }
    }
    pub(crate) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(i, &word)| {
            (0..64)
                .filter(move |bit| word & (1 << bit) != 0)
                .map(move |bit| i * 64 + bit)
        })
    }
}

/// One admitted member frame. Nodes are numbered by their place in the slice
/// given to [`resolve`]; those numbers never influence a result. Node 0 is
/// genesis.
pub(crate) struct Node {
    pub hash: FrameHash,
    pub depth: u64,
    pub author: PrincipalId,
    pub op: MemberOp,
    /// The member frames that are ancestors of this one. `a` precedes `b`
    /// exactly when `b.past` contains `a`.
    pub past: BitSet,
    /// The resolution of `past`: this frame's own view. `None` for genesis only.
    pub own: Option<Arc<Resolution>>,
}

impl Node {
    /// The recovery keys a rotation ends the authority of (sections 4.3, 4.4):
    /// cosigned, `old` and every key above it in its own view's stack; otherwise
    /// the key that was current there. Empty for other operations.
    fn kills(&self) -> Vec<PrincipalId> {
        match (&self.op, &self.own) {
            (MemberOp::Remove { device, .. }, _) => vec![*device],
            (MemberOp::RotateRecovery { cosign, .. }, Some(own)) => {
                let stack = &own.membership.recovery;
                let from = match cosign {
                    Some(c) => own.membership.stack_position(c.old),
                    None => stack.len().checked_sub(1),
                };
                from.and_then(|i| stack.get(i..))
                    .unwrap_or_default()
                    .iter()
                    .map(RecoveryPubs::id)
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    fn cosign(&self) -> Option<&Cosign> {
        match &self.op {
            MemberOp::RotateRecovery { cosign, .. } => cosign.as_ref(),
            _ => None,
        }
    }
}

// -- the resolver's output --------------------------------------------------

/// A [`Membership`] plus what section 4.6 needs to judge data frames.
pub(crate) struct Resolution {
    pub membership: Membership,
    /// The base Reset's node and the resolution of its own view.
    base: Option<(usize, Arc<Resolution>)>,
    base_members: BTreeSet<PrincipalId>,
    /// Valid `Add` nodes by target.
    adds: BTreeMap<PrincipalId, Vec<usize>>,
    /// Effective `Remove` nodes by target.
    removes: BTreeMap<PrincipalId, Vec<usize>>,
}

impl Resolution {
    /// Section 4.6 for a data frame F by computer `author`. `after(n)`: member
    /// node n precedes F. `before(n)`: F precedes member node n.
    pub(crate) fn counts(
        &self,
        author: PrincipalId,
        after: impl Fn(usize) -> bool,
        before: impl Fn(usize) -> bool,
    ) -> bool {
        // 1. Data older than the base is judged as the base saw it. A loop, not
        //    recursion: each earlier view may have a base of its own.
        let mut view = self;
        while let Some((base, earlier)) = &view.base {
            if !before(*base) {
                break;
            }
            view = earlier;
        }
        // 2. A member, or added before F; and F precedes every removal.
        let introduced = view.base_members.contains(&author)
            || view
                .adds
                .get(&author)
                .is_some_and(|adds| adds.iter().any(|&n| after(n)));
        introduced
            && view
                .removes
                .get(&author)
                .is_none_or(|removes| removes.iter().all(|&n| before(n)))
    }
}

/// Section 4.3 step 1 to 3: the `Reset` this set of frames is based on, with
/// its signer's place in its own view's stack.
fn choose_base(nodes: &[Node], ordered: &[usize]) -> Option<(usize, usize)> {
    let node = |i: usize| nodes.get(i);
    // 1. A Reset is dead if a cosigned rotation retires its signer and the
    //    Reset does not precede that rotation.
    let retirements: Vec<(&Node, Vec<PrincipalId>)> = ordered
        .iter()
        .filter_map(|&i| node(i))
        .filter(|n| n.cosign().is_some())
        .map(|n| (n, n.kills()))
        .collect();
    let live: Vec<(usize, &Node)> = ordered
        .iter()
        .filter_map(|&i| node(i).map(|n| (i, n)))
        .filter(|(_, n)| matches!(n.op, MemberOp::Reset { .. }))
        .filter(|(i, reset)| {
            !retirements.iter().any(|(rotation, retired)| {
                retired.contains(&reset.author) && !rotation.past.contains(*i)
            })
        })
        .collect();
    // 2. and 3.
    live.iter()
        .filter(|(i, _)| !live.iter().any(|(_, later)| later.past.contains(*i)))
        .filter_map(|&(i, reset)| {
            let signer = reset
                .own
                .as_ref()?
                .membership
                .stack_position(reset.author)?;
            Some((signer, reset.depth, reset.hash, i))
        })
        // Lowest signer index, then greatest depth, then greatest hash.
        .max_by(|a, b| b.0.cmp(&a.0).then((a.1, a.2).cmp(&(b.1, b.2))))
        .map(|(signer, _, _, i)| (i, signer))
}

/// A considered operation that introduces or ends authority.
struct Candidate<'a> {
    index: usize,
    node: &'a Node,
    kills: Vec<PrincipalId>,
}

/// The starting point of section 4.3, before any considered operation.
struct Start {
    members: BTreeMap<PrincipalId, DevicePubs>,
    removed: BTreeSet<PrincipalId>,
    stack: Vec<RecoveryPubs>,
}

/// Which candidates are valid given the effective kills `s` (section 4.4).
/// `candidates` is in canonical order, so whatever introduces a signer is
/// decided before the operations it precedes.
fn valid_given(start: &Start, candidates: &[Candidate], s: &BTreeSet<usize>) -> BTreeSet<usize> {
    // Kills in `s` by the principal they end, with whether they are cosigned.
    let mut killed: BTreeMap<PrincipalId, Vec<(&Candidate, bool)>> = BTreeMap::new();
    for kill in candidates.iter().filter(|c| s.contains(&c.index)) {
        for &target in &kill.kills {
            killed
                .entry(target)
                .or_default()
                .push((kill, kill.node.cosign().is_some()));
        }
    }

    let mut valid = BTreeSet::new();
    // Who each valid operation so far introduced, and where.
    let mut introduced_by: BTreeMap<PrincipalId, Vec<usize>> = BTreeMap::new();
    for candidate in candidates {
        let Candidate { index, node, .. } = candidate;
        // For a cosigned rotation only `old` has to be introduced.
        let signer = node.cosign().map_or(node.author, |c| c.old);
        let introduced = start.members.contains_key(&signer)
            || start.stack.iter().any(|key| key.id() == signer)
            || introduced_by
                .get(&signer)
                .is_some_and(|ops| ops.iter().any(|&op| node.past.contains(op)));
        // Stopped: a kill of the signer that this operation does not precede.
        // A cosigned rotation is never stopped; a Remove only by a cosigned one.
        let stopped = node.cosign().is_none()
            && killed.get(&signer).is_some_and(|kills| {
                kills.iter().any(|(kill, cosigned)| {
                    kill.index != *index
                        && !kill.node.past.contains(*index)
                        && (*cosigned || !matches!(node.op, MemberOp::Remove { .. }))
                })
            });
        if !introduced || stopped {
            continue;
        }
        let new = match &node.op {
            // An id removed before the base never returns, so it is not added.
            MemberOp::Add { device, .. } => {
                let id = device.id();
                if start.removed.contains(&id) {
                    continue;
                }
                Some(id)
            }
            MemberOp::RotateRecovery { recovery, .. } => Some(recovery.id()),
            _ => None,
        };
        valid.insert(*index);
        if let Some(id) = new {
            introduced_by.entry(id).or_default().push(*index);
        }
    }
    valid
}

/// Section 4: membership for `set`, which must be closed under ancestors and
/// contain genesis (node 0).
pub(crate) fn resolve(nodes: &[Node], set: &BitSet) -> Resolution {
    // Canonical order: (depth, hash).
    let mut ordered: Vec<usize> = set.iter().filter(|&i| i < nodes.len()).collect();
    ordered.sort_unstable_by_key(|&i| nodes.get(i).map(|n| (n.depth, n.hash)));

    // 4.5: recipients and holders come from every frame, void or not.
    let mut recipients: BTreeMap<EpochId, BTreeSet<PrincipalId>> = BTreeMap::new();
    let mut holders: BTreeMap<EpochId, BTreeSet<PrincipalId>> = BTreeMap::new();
    for node in ordered.iter().filter_map(|&i| nodes.get(i)) {
        if let Some(epoch) = node.op.new_epoch() {
            holders.entry(epoch).or_default().insert(node.author);
        }
        for sealed in node.op.sealed() {
            recipients
                .entry(sealed.epoch)
                .or_default()
                .insert(sealed.recipient);
            let who = holders.entry(sealed.epoch).or_default();
            who.insert(sealed.recipient);
            who.insert(node.author);
        }
    }

    // 4.3: the base.
    let base = choose_base(nodes, &ordered).and_then(|(i, signer)| {
        let node = nodes.get(i)?;
        let own = node.own.clone()?;
        Some((i, signer, node, own))
    });
    let start = match &base {
        Some((_, signer, node, own)) => {
            let seen = &own.membership;
            let listed: BTreeMap<PrincipalId, DevicePubs> = match &node.op {
                MemberOp::Reset { members, .. } => members.iter().map(|m| (m.id(), *m)).collect(),
                _ => BTreeMap::new(),
            };
            let mut removed = seen.removed.clone();
            removed.extend(seen.members.keys().filter(|id| !listed.contains_key(id)));
            Start {
                members: listed
                    .into_iter()
                    .filter(|(id, _)| !seen.removed.contains(id))
                    .collect(),
                removed,
                stack: seen.recovery.iter().take(signer + 1).copied().collect(),
            }
        }
        None => {
            let mut start = Start {
                members: BTreeMap::new(),
                removed: BTreeSet::new(),
                stack: Vec::new(),
            };
            if let Some(MemberOp::Genesis {
                recovery,
                first_device,
                ..
            }) = nodes.first().map(|n| &n.op)
            {
                start.members.insert(first_device.id(), *first_device);
                start.stack.push(*recovery);
            }
            start
        }
    };

    // Only operations the base precedes are considered; the rest are void.
    let candidates: Vec<Candidate> = ordered
        .iter()
        .filter_map(|&index| nodes.get(index).map(|node| (index, node)))
        .filter(|(_, node)| base.as_ref().is_none_or(|b| node.past.contains(b.0)))
        .filter(|(_, node)| {
            matches!(
                node.op,
                MemberOp::Add { .. } | MemberOp::Remove { .. } | MemberOp::RotateRecovery { .. }
            )
        })
        .map(|(index, node)| Candidate {
            index,
            node,
            kills: node.kills(),
        })
        .collect();

    // 4.4: the alternating fixpoint over kills.
    let gamma = |s: &BTreeSet<usize>| -> BTreeSet<usize> {
        let mut kills = valid_given(&start, &candidates, s);
        kills.retain(|&i| {
            nodes.get(i).is_some_and(|n| {
                matches!(
                    n.op,
                    MemberOp::Remove { .. } | MemberOp::RotateRecovery { .. }
                )
            })
        });
        kills
    };
    let mut low = BTreeSet::new();
    let mut high = gamma(&low);
    loop {
        let next_low = gamma(&high);
        let next_high = gamma(&next_low);
        let done = next_low == low && next_high == high;
        (low, high) = (next_low, next_high);
        if done {
            break;
        }
    }
    let effective = high;
    let valid = valid_given(&start, &candidates, &effective);

    // 4.5: the result.
    let mut removed = start.removed.clone();
    let mut removes: BTreeMap<PrincipalId, Vec<usize>> = BTreeMap::new();
    let mut adds: BTreeMap<PrincipalId, Vec<usize>> = BTreeMap::new();
    let base_members: BTreeSet<PrincipalId> = start.members.keys().copied().collect();
    let mut members = start.members;
    let mut stack = start.stack;
    for c in &candidates {
        match &c.node.op {
            MemberOp::Remove { device, .. } if effective.contains(&c.index) => {
                removed.insert(*device);
                removes.entry(*device).or_default().push(c.index);
            }
            MemberOp::Add { device, .. } if valid.contains(&c.index) => {
                members.insert(device.id(), *device);
                adds.entry(device.id()).or_default().push(c.index);
            }
            MemberOp::RotateRecovery {
                recovery, cosign, ..
            } if valid.contains(&c.index) => {
                let old = cosign
                    .as_ref()
                    .and_then(|c| stack.iter().position(|key| key.id() == c.old));
                if let Some(old) = old {
                    stack.truncate(old);
                }
                // A key is in the stack once: a second copy of a rotation must
                // not move its key back to the top.
                if !stack.iter().any(|key| key.id() == recovery.id()) {
                    stack.push(*recovery);
                }
            }
            _ => {}
        }
    }
    members.retain(|id, _| !removed.contains(id));
    // A key that cosigned its own retirement never comes back, even if a copy of
    // the rotation that first brought it in is ordered after the retirement.
    let retired: BTreeSet<PrincipalId> = ordered
        .iter()
        .filter_map(|&i| nodes.get(i)?.cosign().map(|c| c.old))
        .collect();
    // Only keys that retired each other in a ring could empty the stack.
    if stack.iter().any(|key| !retired.contains(&key.id())) {
        stack.retain(|key| !retired.contains(&key.id()));
    }

    let membership = Membership {
        members,
        removed,
        recovery: stack,
        holders,
        recipients,
        base: base.as_ref().map(|b| b.2.hash),
    };
    Resolution {
        membership,
        base: base.map(|(i, _, _, own)| (i, own)),
        base_members,
        adds,
        removes,
    }
}

#[cfg(test)]
mod tests;
