//! Who is in the vault, as a pure function of the member frames.
//! `DESIGN.md` section 4 is normative; every rule there has a named test.
//!
//! Nothing here touches keys or signatures. `Graph` verifies frames and feeds
//! [`resolve`] with [`Node`]s; section numbers in comments refer to `DESIGN.md`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
        /// 4.6: computers whose history the user vouches for, also under an
        /// identity `members` does not list. Sorted, no duplicates.
        keep: Vec<PrincipalId>,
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

/// More computers than this do not fit into the `members` of one frame.
pub const MAX_KEEP: usize = crate::frame::MAX_FRAME / 96;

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

    /// Section 1: `vault || old || new || author || SHA-256(parents)`. It names
    /// one frame position, so a copy in another frame does not verify.
    /// `parents` are in the order the frame header lists them.
    pub fn message(
        vault: VaultId,
        old: PrincipalId,
        new: PrincipalId,
        author: PrincipalId,
        parents: &[FrameHash],
    ) -> [u8; 160] {
        let mut hasher = Sha256::new();
        parents.iter().for_each(|parent| hasher.update(parent.0));
        let mut out = [0; 160];
        for (slot, part) in out.as_chunks_mut::<32>().0.iter_mut().zip([
            vault.0,
            old.0,
            new.0,
            author.0,
            hasher.finalize().into(),
        ]) {
            slot.copy_from_slice(&part);
        }
        out
    }

    /// Made by the recovery key being retired, in favour of `new`, for the frame
    /// that `author` writes on `parents`.
    pub fn sign(
        vault: VaultId,
        old: &impl Principal,
        new: PrincipalId,
        author: PrincipalId,
        parents: &[FrameHash],
    ) -> Self {
        let message = Self::message(vault, old.id(), new, author, parents);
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
    /// Recovery keys that may sign `Reset`, in the order of the operations that
    /// name them (the base's signer: the base). The last is current, unless
    /// `newer_lost`. Empty when the user has to make a new recovery file.
    pub recovery: Vec<RecoveryPubs>,
    /// The ids of `recovery`, so that admission does not hash them again.
    pub(crate) recovery_ids: Vec<PrincipalId>,
    /// 4.5: a file newer than the last of `recovery` existed and no longer
    /// stands, so there is no current key until a new file is made.
    pub(crate) newer_lost: bool,
    /// The root line (4.3): the genesis key and the keys that replaced it.
    pub(crate) root: Vec<PrincipalId>,
    /// Every recovery key genesis or a rotation has named; none is named twice.
    pub(crate) named: BTreeSet<PrincipalId>,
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
    /// Whether `key` is on the root line: only its `Reset` can be a base, and
    /// so undo removals.
    pub fn on_root_line(&self, key: &PrincipalId) -> bool {
        self.root.contains(key)
    }
    /// The recovery key that new epochs are sealed to, if there is one.
    pub fn current_recovery(&self) -> Option<&RecoveryPubs> {
        self.recovery.last().filter(|_| !self.newer_lost)
    }
    fn current_id(&self) -> Option<PrincipalId> {
        let last = self.recovery_ids.last().copied();
        last.filter(|_| !self.newer_lost)
    }
    /// The key `id` of the recovery stack.
    pub(crate) fn recovery_key(&self, id: &PrincipalId) -> Option<&RecoveryPubs> {
        let at = self.recovery_ids.iter().position(|k| k == id)?;
        self.recovery.get(at)
    }
    /// No recovery file works for new data: the user has to make a new one.
    pub fn recovery_lost(&self) -> bool {
        self.current_recovery().is_none()
    }
    /// Rule 7: epochs whose holders are all current, lowest id first.
    pub fn clean_epochs(&self) -> Vec<EpochId> {
        let current = self.current_id();
        self.holders
            .iter()
            .filter(|(_, holders)| {
                holders
                    .iter()
                    .all(|who| Some(*who) == current || self.is_member(who))
            })
            .map(|(epoch, _)| *epoch)
            .collect()
    }
    /// Epoch keys never sealed to some current member or the current recovery key.
    pub fn missing_shares(&self) -> Vec<(EpochId, PrincipalId)> {
        let current = self.current_id();
        let mut missing = Vec::new();
        for epoch in self.holders.keys() {
            let sealed_to = self.recipients.get(epoch);
            for who in self.members.keys().chain(&current) {
                if !sealed_to.is_some_and(|to| to.contains(who)) {
                    missing.push((*epoch, *who));
                }
            }
        }
        missing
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
    let current = current.filter(|_| view.current_id() == Some(author));
    let member_or_current = device.or(current.map(|key| key.sign));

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
            if view.named.contains(&recovery.id()) {
                return Err(NotAuthorised);
            }
            if let Some(cosign) = cosign {
                if view.recovery_key(&cosign.old).is_none() {
                    return Err(NotAuthorised);
                }
                if cosign.signature.len() != 64 {
                    return Err(BadMemberOp("cosign signature"));
                }
            }
            Ok(key)
        }
        MemberOp::Reset { members, keep, .. } => {
            let signer = view.recovery_key(&author).ok_or(NotAuthorised)?;
            if members.is_empty() {
                return Err(BadMemberOp("reset without members"));
            }
            let mut ids = BTreeSet::new();
            if !members.iter().all(|m| ids.insert(m.id())) {
                return Err(BadMemberOp("reset lists a computer twice"));
            }
            if keep.len() > MAX_KEEP || !keep.is_sorted_by(|a, b| a < b) {
                return Err(BadMemberOp("reset keeps too many or out of order"));
            }
            // A file off the root line can remove, and nothing else (4.4).
            if !view.on_root_line(&author)
                && !(keep.is_empty() && ids.iter().all(|id| view.is_member(id)))
            {
                return Err(NotAuthorised);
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
/// genesis. An id is a hash of public keys and every resolution asks for them
/// again, so they are made once, here.
pub(crate) struct Node {
    pub hash: FrameHash,
    pub depth: u64,
    pub author: PrincipalId,
    pub op: MemberOp,
    /// The member frames that are ancestors of this one, `Epoch` and `Share`
    /// aside: they change nothing, so no rule asks about them. For two others,
    /// `a` precedes `b` exactly when `b.past` contains `a`.
    pub past: Arc<BitSet>,
    /// For a `Reset`, what it needs of its own view. Kept here so that no other
    /// resolution has to stay in memory.
    pub seen: Option<Arc<Seen>>,
    /// The recovery key that genesis or a rotation names.
    named: Option<PrincipalId>,
    /// The computers or the recovery key an `Add`, `Reset` or rotation brings
    /// in; for genesis the first computer.
    introduces: Arc<BTreeSet<PrincipalId>>,
}

impl Node {
    /// Whether this operation brings in the computer or recovery key `id`.
    pub(crate) fn brings_in(&self, id: &PrincipalId) -> bool {
        self.introduces.contains(id)
    }

    /// Whether it can change who is in: all but `Epoch` and `Share`.
    pub(crate) fn decides(&self) -> bool {
        !matches!(self.op, MemberOp::Epoch { .. } | MemberOp::Share { .. })
    }

    pub(crate) fn new(
        hash: FrameHash,
        depth: u64,
        author: PrincipalId,
        op: MemberOp,
        past: Arc<BitSet>,
        seen: Option<Arc<Seen>>,
    ) -> Self {
        let one = |id| BTreeSet::from([id]);
        let (named, introduces) = match &op {
            MemberOp::Genesis {
                recovery,
                first_device,
                ..
            } => (Some(recovery.id()), one(first_device.id())),
            MemberOp::Add { device, .. } => (None, one(device.id())),
            MemberOp::Reset { members, .. } => (None, members.iter().map(DevicePubs::id).collect()),
            MemberOp::RotateRecovery { recovery, .. } => {
                let id = recovery.id();
                (Some(id), one(id))
            }
            MemberOp::Remove { .. } | MemberOp::Epoch { .. } | MemberOp::Share { .. } => {
                (None, BTreeSet::new())
            }
        };
        Self {
            hash,
            depth,
            author,
            op,
            past,
            seen,
            named,
            introduces: Arc::new(introduces),
        }
    }
}

/// The parts of a `Reset`'s own view that sections 4.4 and 4.6 use.
pub(crate) struct Seen {
    members: BTreeSet<PrincipalId>,
    removed: BTreeSet<PrincipalId>,
    /// The recovery keys that stood there on a computer.
    stood: Vec<(PrincipalId, Rotation)>,
    judge: Arc<Judge>,
}

/// A `RotateRecovery` node and the computer that wrote it.
#[derive(Clone, Copy)]
struct Rotation {
    node: usize,
    author: PrincipalId,
}

// -- standing computers, sections 4.5 and 4.6 -------------------------------

/// A list that shares its tail with its copies: a `Seen` keeps the judge of
/// every `Reset`, and a long log of them must not copy the list each time.
#[derive(Clone)]
struct List<T>(Option<Arc<(T, List<T>)>>);

impl<T> Default for List<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> List<T> {
    fn push(&mut self, item: T) {
        let rest = Self(self.0.take());
        self.0 = Some(Arc::new((item, rest)));
    }
    /// Newest first.
    fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::successors(self.0.as_deref(), |n| n.1.0.as_deref()).map(|n| &n.0)
    }
}

/// The derived drop would recurse once per item.
impl<T> Drop for List<T> {
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(node) = next {
            next = Arc::into_inner(node).and_then(|mut n| n.1.0.take());
        }
    }
}

/// The base `Reset`, as data frames need it (4.6).
#[derive(Clone)]
struct Base {
    node: usize,
    keep: BTreeSet<PrincipalId>,
    /// The judge of the `Reset`'s own view.
    judge: Arc<Judge>,
}

/// The introductions and removals of computers among the considered operations.
#[derive(Clone, Default)]
struct Judge {
    base: Option<Base>,
    /// Introduced by the base, or by genesis when there is none.
    base_members: BTreeMap<PrincipalId, DevicePubs>,
    /// Valid `Add`s by target: the node and its past.
    adds: HashMap<PrincipalId, Vec<(usize, Arc<BitSet>)>>,
    /// Considered `Remove`s by target.
    removes: BTreeMap<PrincipalId, Vec<usize>>,
    /// Considered `Reset`s and whom each lists.
    resets: List<(usize, Arc<BTreeSet<PrincipalId>>)>,
    /// For signers, the `resets` that do not list them.
    left_out: HashMap<PrincipalId, List<usize>>,
}

/// The derived drop would recurse once per base, and a hostile history can chain
/// enough `Reset`s to overflow a thread's stack.
impl Drop for Judge {
    fn drop(&mut self) {
        let mut next = self.base.take();
        while let Some(base) = next {
            // Only the last owner unlinks; a shared judge stays as it is.
            next = Arc::into_inner(base.judge).and_then(|mut judge| judge.base.take());
        }
    }
}

impl Judge {
    /// Notes the `resets` that leave `signer` out, once per signer: they are
    /// asked about per operation, and a hostile log may hold thousands.
    fn note_signer(&mut self, signer: PrincipalId) {
        let resets = &self.resets;
        self.left_out.entry(signer).or_insert_with(|| {
            let mut out = List::default();
            for (r, _) in resets.iter().filter(|(_, l)| !l.contains(&signer)) {
                out.push(*r);
            }
            out
        });
    }

    /// Whether computer `d` stands at some point X. `follows(a)`: X comes after
    /// node a. `precedes(r)`: X precedes node r. Some introduction of
    /// d must precede X, and X every removal of d seen from that introduction.
    fn stands(
        &self,
        d: &PrincipalId,
        follows: impl Fn(usize) -> bool,
        precedes: impl Fn(usize) -> bool,
    ) -> bool {
        // A `Reset` the introduction follows is no removal seen from it. The
        // base precedes everything considered, so none precedes it.
        let outlasts = |past: Option<&BitSet>| {
            let mut removes = self.removes.get(d).into_iter().flatten();
            let no_removal = |r: usize| past.is_some_and(|p| p.contains(r)) || precedes(r);
            removes.all(|&r| precedes(r))
                && match self.left_out.get(d) {
                    Some(out) => out.iter().all(|&r| no_removal(r)),
                    None => {
                        (self.resets.iter()).all(|(r, listed)| listed.contains(d) || no_removal(*r))
                    }
                }
        };
        (self.base_members.contains_key(d) && outlasts(None))
            || self.adds.get(d).is_some_and(|adds| {
                adds.iter()
                    .any(|(a, past)| follows(*a) && outlasts(Some(past)))
            })
    }
}

// -- the resolver's output --------------------------------------------------

/// A [`Membership`], and what a later `Reset` or data frame asks of it.
pub(crate) struct Resolution {
    pub membership: Membership,
    stood: Vec<(PrincipalId, Rotation)>,
    judge: Arc<Judge>,
    /// The nodes that give `membership.recovery` their places, in its order.
    places: Vec<usize>,
    /// What [`Resolution::follow`] needs besides.
    carry: Carry,
}

/// The working state of a resolution, kept so that the next operation can be
/// added to it (`member/follow.rs`).
struct Carry {
    /// Every key genesis or a rotation names, valid or not.
    keys: BTreeMap<PrincipalId, RecoveryPubs>,
    /// The nodes that name them.
    naming: Vec<usize>,
    root: Line,
    /// `T(k)`.
    deciding: BTreeMap<PrincipalId, Vec<usize>>,
    /// Keys stand on these.
    rotations: BTreeMap<PrincipalId, Vec<Rotation>>,
}

impl Resolution {
    /// What a `Reset` written in this view keeps of it.
    pub(crate) fn seen(&self) -> Arc<Seen> {
        Arc::new(Seen {
            members: self.membership.members.keys().copied().collect(),
            removed: self.membership.removed.clone(),
            stood: self.stood.clone(),
            judge: Arc::clone(&self.judge),
        })
    }

    /// Section 4.6 for a data frame F by computer `author`. `after(n)`: member
    /// node n precedes F. `before(n)`: F precedes member node n.
    pub(crate) fn counts(
        &self,
        author: PrincipalId,
        after: impl Fn(usize) -> bool,
        before: impl Fn(usize) -> bool,
    ) -> bool {
        // A loop, not recursion: each earlier view may have a base of its own.
        let mut judge = &*self.judge;
        while let Some(base) = &judge.base {
            if !before(base.node) {
                break;
            }
            // 1. Kept history: only what the base's author had.
            if base.keep.contains(&author) {
                return true;
            }
            // 2. Other data older than the base is judged as the base saw it.
            judge = &base.judge;
        }
        // 3. The author stands at F.
        judge.stands(&author, after, before)
    }
}

// -- replaced recovery keys, section 4.3 ------------------------------------

/// A key and the successors the deciding replacements name after it.
#[derive(Default)]
struct Line {
    keys: Vec<PrincipalId>,
    /// The same keys. A line can be long, and the rules ask about it per operation.
    on: BTreeSet<PrincipalId>,
    /// `T(k)` of every key on the line.
    entries: Vec<usize>,
}

/// The member frames of one input, and what section 4.3 takes from all of them.
struct Input<'a> {
    nodes: &'a [Node],
    /// The input in canonical order: (depth, hash).
    ordered: Vec<usize>,
    /// `T(k)`: the deciding replacements of each key that has any.
    deciding: BTreeMap<PrincipalId, Vec<usize>>,
}

impl<'a> Input<'a> {
    fn new(nodes: &'a [Node], set: &BitSet) -> Self {
        let mut ordered: Vec<usize> = set.iter().filter(|&i| i < nodes.len()).collect();
        ordered.sort_unstable_by_key(|&i| nodes.get(i).map(|n| (n.depth, n.hash)));
        // First `C(k)`, every cosigned rotation naming k as `old`.
        let mut deciding: BTreeMap<PrincipalId, Vec<usize>> = BTreeMap::new();
        for &i in &ordered {
            if let Some(MemberOp::RotateRecovery {
                cosign: Some(c), ..
            }) = nodes.get(i).map(|n| &n.op)
            {
                deciding.entry(c.old).or_default().push(i);
            }
        }
        let mut input = Self {
            nodes,
            ordered,
            deciding: BTreeMap::new(),
        };
        // Of several, those whose author was introduced without k decide.
        for (key, entries) in &mut deciding {
            if entries.len() > 1 {
                let accepted = input.introduced_without(*key);
                if entries.iter().any(|&e| accepted.contains(e)) {
                    entries.retain(|&e| accepted.contains(e));
                }
            }
        }
        input.deciding = deciding;
        input
    }

    /// The `Add`s, `Reset`s and rotations that can be traced back to genesis
    /// without any signature of `k`.
    fn introduced_without(&self, k: PrincipalId) -> BitSet {
        let mut accepted = BitSet::default();
        // The nodes introducing each computer or recovery key.
        let mut introducing: HashMap<PrincipalId, Vec<usize>> = HashMap::new();
        for &x in &self.ordered {
            let Some(node) = self.nodes.get(x) else {
                continue;
            };
            if !matches!(
                node.op,
                MemberOp::Add { .. } | MemberOp::Reset { .. } | MemberOp::RotateRecovery { .. }
            ) {
                continue;
            }
            let traced = self
                .genesis()
                .is_some_and(|(key, device)| node.author == key || node.author == device)
                || introducing
                    .get(&node.author)
                    .is_some_and(|by| by.iter().any(|&a| node.past.contains(a)));
            if node.author != k && traced {
                accepted.insert(x);
                for &id in node.introduces.iter() {
                    introducing.entry(id).or_default().push(x);
                }
            }
        }
        accepted
    }

    /// The ids of the genesis recovery key and the first computer.
    fn genesis(&self) -> Option<(PrincipalId, PrincipalId)> {
        let node = self.nodes.first()?;
        Some((node.named?, *node.introduces.first()?))
    }

    fn first_device(&self) -> Option<&'a DevicePubs> {
        match &self.nodes.first()?.op {
            MemberOp::Genesis { first_device, .. } => Some(first_device),
            _ => None,
        }
    }

    /// The id of the key a genesis or rotation node names.
    fn named_id(&self, i: usize) -> Option<PrincipalId> {
        self.nodes.get(i)?.named
    }

    /// `T(k)`, empty for a key nothing replaced.
    fn t(&self, key: &PrincipalId) -> &[usize] {
        self.deciding.get(key).map_or(&[], Vec::as_slice)
    }

    /// The root line from the genesis key `key`: it goes on as long as `T` of its
    /// last key names a single key that is not on it yet.
    fn line(&self, mut key: PrincipalId) -> Line {
        let mut line = Line {
            keys: vec![key],
            on: BTreeSet::from([key]),
            entries: Vec::new(),
        };
        loop {
            let t = self.t(&key);
            line.entries.extend(t);
            let mut names = t.iter().map(|&e| self.named_id(e));
            let Some(Some(next)) = names.next() else {
                return line;
            };
            if names.any(|n| n != Some(next)) || !line.on.insert(next) {
                return line;
            }
            line.keys.push(next);
            key = next;
        }
    }

    /// The entries that name `k` on the root line.
    fn naming<'b>(&'b self, line: &'b Line, k: PrincipalId) -> impl Iterator<Item = usize> + 'b {
        let on = line.on.contains(&k);
        let entries = line.entries.iter().copied().filter(move |_| on);
        entries.filter(move |&e| self.named_id(e) == Some(k))
    }

    /// Retired at X: X does not precede every deciding replacement of `k`.
    fn retired(&self, k: &PrincipalId, precedes: impl Fn(usize) -> bool) -> bool {
        !self.t(k).iter().all(|&e| precedes(e))
    }

    /// Whether `k` stands at X as a key of the root line, without any computer.
    /// `follows` and `precedes` as in [`Judge::stands`].
    fn root_stands(
        &self,
        line: &Line,
        k: PrincipalId,
        follows: impl Fn(usize) -> bool,
        precedes: impl Fn(usize) -> bool,
    ) -> bool {
        let genesis = self.genesis().is_some_and(|(key, _)| key == k);
        !self.retired(&k, precedes) && (genesis || self.naming(line, k).any(follows))
    }

    /// Whom the `Reset` at node `w` lists.
    fn listed(&self, w: usize) -> Arc<BTreeSet<PrincipalId>> {
        let node = self.nodes.get(w);
        node.map(|n| Arc::clone(&n.introduces)).unwrap_or_default()
    }

    /// Whether node `x` precedes node `r`.
    fn precedes(&self, x: usize, r: usize) -> bool {
        self.nodes.get(r).is_some_and(|r| r.past.contains(x))
    }

    /// 4.4: the last `Reset` in canonical order whose signer stands at it as a
    /// key of the root line and which overrules no later one that a side of a
    /// dispute had seen. This depends on 4.3 alone.
    fn base(&self, line: &Line) -> Option<usize> {
        // Of each signer, the later `Reset`s that precede an entry of its `T`.
        let mut seen: HashMap<PrincipalId, Vec<&Node>> = HashMap::new();
        for &x in self.ordered.iter().rev() {
            let Some(node) = self.nodes.get(x) else {
                continue;
            };
            let k = node.author;
            if !matches!(node.op, MemberOp::Reset { .. }) || !line.on.contains(&k) {
                continue;
            }
            let later = seen.entry(k).or_default();
            if later.iter().all(|r| r.past.contains(x))
                && self.root_stands(line, k, |a| node.past.contains(a), |r| self.precedes(x, r))
            {
                return Some(x);
            }
            if self.t(&k).iter().any(|&e| self.precedes(x, e)) {
                later.push(node);
            }
        }
        None
    }
}

// -- standing, sections 4.4 and 4.5 -----------------------------------------

/// What decides whether a signer stands at an operation.
struct Standing<'a, 'b> {
    input: &'b Input<'a>,
    root: &'b Line,
    judge: &'b Judge,
    rotations: &'b BTreeMap<PrincipalId, Vec<Rotation>>,
}

impl Standing<'_, '_> {
    /// Whether `signer`, a computer or a recovery key, stands at operation X.
    fn stands(&self, signer: PrincipalId, x: usize, node: &Node) -> bool {
        let follows = |a: usize| node.past.contains(a);
        let precedes = |r: usize| self.input.precedes(x, r);
        self.judge.stands(&signer, follows, precedes) || self.key_stands(signer, follows, precedes)
    }

    /// Whether recovery key `k` stands at X, described as in [`Judge::stands`].
    fn key_stands(
        &self,
        k: PrincipalId,
        follows: impl Fn(usize) -> bool,
        precedes: impl Fn(usize) -> bool,
    ) -> bool {
        self.input.root_stands(self.root, k, &follows, &precedes)
            || !self.input.retired(&k, &precedes)
                && self
                    .rotations
                    .get(&k)
                    .into_iter()
                    .flatten()
                    .any(|s| follows(s.node) && self.holds(s, &precedes))
    }

    /// Whether a key still stands on rotation `s` at X: s is not outlived by a
    /// replacement on the root line, and X precedes every removal of its author
    /// seen from an introduction that precedes s.
    fn holds(&self, s: &Rotation, precedes: &impl Fn(usize) -> bool) -> bool {
        let Some(node) = self.input.nodes.get(s.node) else {
            return false;
        };
        let outlived = self.root.entries.iter().any(|&r| {
            let replacement = self.input.nodes.get(r);
            replacement.is_some_and(|n| n.past.contains(s.node)) && !precedes(r)
        });
        !outlived
            && self
                .judge
                .stands(&s.author, |a| node.past.contains(a), precedes)
    }
}

/// The recovery list of 4.5.
struct Recovery {
    keys: Vec<RecoveryPubs>,
    ids: Vec<PrincipalId>,
    places: Vec<usize>,
    stood: Vec<(PrincipalId, Rotation)>,
    newer_lost: bool,
}

/// The keys that stand after the last operation. `keys` and `naming` as in
/// [`Carry`].
fn recovery_list(
    at_end: &Standing,
    keys: &BTreeMap<PrincipalId, RecoveryPubs>,
    naming: &[usize],
    members: &BTreeMap<PrincipalId, DevicePubs>,
) -> Recovery {
    let (input, root) = (at_end.input, at_end.root);
    let nodes = input.nodes;
    // Each with its place (4.5): the operation as (canonical order, node).
    let place = |i: usize| nodes.get(i).map(|n| ((n.depth, n.hash), i));
    let candidates: BTreeSet<PrincipalId> = (root.keys.iter())
        .chain(at_end.rotations.keys())
        .copied()
        .collect();
    let mut found = Vec::new();
    let mut stood = Vec::new();
    for k in candidates {
        let Some(key) = keys.get(&k) else {
            continue;
        };
        if !input.t(&k).is_empty() {
            continue;
        }
        let on: Vec<Rotation> = at_end
            .rotations
            .get(&k)
            .into_iter()
            .flatten()
            .filter(|s| members.contains_key(&s.author) && at_end.holds(s, &|_| false))
            .copied()
            .collect();
        if !root.on.contains(&k) && on.is_empty() {
            continue;
        }
        let at = match &at_end.judge.base {
            // Whoever signed the base has that file, whenever it was made.
            Some(b) if nodes.get(b.node).is_some_and(|w| w.author == k) => place(b.node),
            _ => (input.naming(root, k).filter_map(place).min())
                // The genesis key, which no `T` names: node 0.
                .or_else(|| place(0).filter(|_| root.keys.first() == Some(&k)))
                .or_else(|| on.iter().filter_map(|s| place(s.node)).min()),
        };
        found.push((at, k, *key));
        stood.extend(on.into_iter().map(|s| (k, s)));
    }
    found.sort_by_key(|(at, ..)| *at);
    let ids: Vec<PrincipalId> = found.iter().map(|(_, id, _)| *id).collect();
    let places: Vec<usize> = found
        .iter()
        .filter_map(|(at, ..)| at.map(|a| a.1))
        .collect();
    // A rotation after the last key's place that names a key no longer listed.
    let listed: BTreeSet<PrincipalId> = ids.iter().copied().collect();
    let newer_lost = places.last().is_some_and(|&at| {
        naming.iter().any(|&i| {
            let after = nodes.get(i).is_some_and(|n| i != at && n.past.contains(at));
            after && input.named_id(i).is_some_and(|k| !listed.contains(&k))
        })
    });
    Recovery {
        keys: found.into_iter().map(|(.., key)| key).collect(),
        ids,
        places,
        stood,
        newer_lost,
    }
}

/// What the base `Reset` at node `w` starts from (4.4).
struct Start {
    removed: BTreeSet<PrincipalId>,
    base: Base,
    members: BTreeMap<PrincipalId, DevicePubs>,
    rotations: BTreeMap<PrincipalId, Vec<Rotation>>,
}

fn start(nodes: &[Node], w: usize) -> Option<Start> {
    let node = nodes.get(w)?;
    let (MemberOp::Reset { members, keep, .. }, Some(seen)) = (&node.op, &node.seen) else {
        return None;
    };
    // The listed computers, less the ids removed before.
    let mut removed = seen.removed.clone();
    let dropped = seen.members.difference(&node.introduces);
    removed.extend(dropped.copied());
    let members: BTreeMap<_, _> = members
        .iter()
        .map(|m| (m.id(), *m))
        .filter(|(id, _)| !seen.removed.contains(id))
        .collect();
    let mut rotations: BTreeMap<PrincipalId, Vec<Rotation>> = BTreeMap::new();
    for &(key, rotation) in &seen.stood {
        if members.contains_key(&rotation.author) {
            rotations.entry(key).or_default().push(rotation);
        }
    }
    Some(Start {
        removed,
        base: Base {
            node: w,
            keep: keep.iter().copied().collect(),
            judge: Arc::clone(&seen.judge),
        },
        members,
        rotations,
    })
}

/// The considered operations, decided with the base.
struct Pass<'a, 'b> {
    input: &'b Input<'a>,
    root: &'b Line,
    /// The ids already gone before any considered operation.
    removed: BTreeSet<PrincipalId>,
    judge: Judge,
    /// Keys stand on these: valid rotations, and those kept from the base.
    rotations: BTreeMap<PrincipalId, Vec<Rotation>>,
    added: Vec<(PrincipalId, DevicePubs)>,
}

impl<'a, 'b> Pass<'a, 'b> {
    fn new(input: &'b Input<'a>, root: &'b Line, base: Option<usize>) -> Self {
        let mut pass = Self {
            input,
            root,
            removed: BTreeSet::new(),
            judge: Judge::default(),
            rotations: BTreeMap::new(),
            added: Vec::new(),
        };
        if let Some(start) = base.and_then(|w| start(input.nodes, w)) {
            pass.removed = start.removed;
            pass.judge.base = Some(start.base);
            pass.judge.base_members = start.members;
            pass.rotations = start.rotations;
        } else if let Some(device) = input.first_device() {
            pass.judge.base_members.insert(device.id(), *device);
        }
        pass.decide(base);
        pass
    }

    fn standing(&self) -> Standing<'a, '_> {
        Standing {
            input: self.input,
            root: self.root,
            judge: &self.judge,
            rotations: &self.rotations,
        }
    }

    /// One pass in canonical order, so that all an operation depends on is
    /// decided before it. Removals are known in advance: every one counts.
    fn decide(&mut self, base: Option<usize>) {
        let nodes = self.input.nodes;
        let considered: Vec<(usize, &'a Node)> = self
            .input
            .ordered
            .iter()
            .filter_map(|&x| Some((x, nodes.get(x)?)))
            .filter(|(_, n)| base.is_none_or(|w| n.past.contains(w)))
            .collect();
        for &(x, node) in &considered {
            match &node.op {
                MemberOp::Remove { device, .. } => {
                    self.judge.removes.entry(*device).or_default().push(x);
                }
                MemberOp::Reset { .. } => {
                    self.judge.resets.push((x, self.input.listed(x)));
                }
                _ => {}
            }
        }
        for &(_, node) in &considered {
            if matches!(
                node.op,
                MemberOp::Add { .. } | MemberOp::RotateRecovery { .. }
            ) {
                self.judge.note_signer(node.author);
            }
        }
        // A `Reset` other than the base introduces nobody.
        for &(x, node) in &considered {
            match &node.op {
                MemberOp::Add { device, .. } if self.standing().stands(node.author, x, node) => {
                    let id = device.id();
                    // An id removed before the base never returns.
                    if !self.removed.contains(&id) {
                        let adds = self.judge.adds.entry(id).or_default();
                        adds.push((x, Arc::clone(&node.past)));
                        self.added.push((id, *device));
                    }
                }
                MemberOp::RotateRecovery { recovery, .. }
                    if self.standing().stands(node.author, x, node) =>
                {
                    let rotation = Rotation {
                        node: x,
                        author: node.author,
                    };
                    let on = self.rotations.entry(recovery.id()).or_default();
                    on.push(rotation);
                }
                _ => {}
            }
        }
    }
}

/// Who each epoch key was sealed to, and who can know it.
pub(crate) type KnownKeys = [BTreeMap<EpochId, BTreeSet<PrincipalId>>; 2];

/// 4.5: recipients and holders come from every frame, valid or not. Returns
/// `[recipients, holders]`.
pub(crate) fn known_keys<'a>(nodes: impl Iterator<Item = &'a Node>) -> KnownKeys {
    // Gathered into lists first: building each set in one go is much cheaper.
    let mut sealed_to: BTreeMap<EpochId, Vec<PrincipalId>> = BTreeMap::new();
    let mut known_to: BTreeMap<EpochId, Vec<PrincipalId>> = BTreeMap::new();
    for node in nodes {
        if let Some(epoch) = node.op.new_epoch() {
            known_to.entry(epoch).or_default().push(node.author);
        }
        for sealed in node.op.sealed() {
            sealed_to
                .entry(sealed.epoch)
                .or_default()
                .push(sealed.recipient);
            let who = known_to.entry(sealed.epoch).or_default();
            who.extend([sealed.recipient, node.author]);
        }
    }
    [sealed_to, known_to].map(|lists| {
        let sets = lists.into_iter().map(|(epoch, mut who)| {
            who.sort_unstable();
            who.dedup();
            (epoch, who.into_iter().collect::<BTreeSet<_>>())
        });
        sets.collect()
    })
}

/// Section 4: membership for `set`, which must be closed under ancestors and
/// contain genesis (node 0).
#[cfg(test)]
pub(crate) fn resolve(nodes: &[Node], set: &BitSet) -> Resolution {
    let mut resolution = decide(nodes, set);
    let of_set = set.iter().filter_map(|i| nodes.get(i));
    let [recipients, holders] = known_keys(of_set);
    resolution.membership.recipients = recipients;
    resolution.membership.holders = holders;
    resolution
}

/// [`resolve`] without `recipients` and `holders`, which admission never asks
/// for. `Epoch` and `Share` nodes change nothing here and may be left out.
pub(crate) fn decide(nodes: &[Node], set: &BitSet) -> Resolution {
    let input = Input::new(nodes, set);

    // Every key genesis or a rotation names, valid or not.
    let mut keys: BTreeMap<PrincipalId, RecoveryPubs> = BTreeMap::new();
    let mut naming = Vec::new();
    for &i in &input.ordered {
        let Some(node) = input.nodes.get(i) else {
            continue;
        };
        if let (
            Some(id),
            MemberOp::Genesis { recovery, .. } | MemberOp::RotateRecovery { recovery, .. },
        ) = (node.named, &node.op)
        {
            keys.insert(id, *recovery);
            naming.push(i);
        }
    }

    let root = input
        .genesis()
        .map_or_else(Line::default, |(key, _)| input.line(key));
    let mut pass = Pass::new(&input, &root, input.base(&root));

    // -- the result (4.5) ----------------------------------------------------
    let mut removed = pass.removed.clone();
    removed.extend(pass.judge.removes.keys().copied());
    for (reset, listed) in pass.judge.resets.iter() {
        if let Some(seen) = nodes.get(*reset).and_then(|n| n.seen.as_ref()) {
            removed.extend(seen.members.difference(listed).copied());
        }
    }
    // After the last operation nothing follows and nothing is preceded.
    let stands = |d: &PrincipalId| pass.judge.stands(d, |_| true, |_| false);
    // A later `Add` of the same id carries the same keys: the id is their hash.
    let mut members: BTreeMap<_, _> = std::mem::take(&mut pass.added).into_iter().collect();
    members.extend(pass.judge.base_members.iter().map(|(id, m)| (*id, *m)));
    members.retain(|id, _| !removed.contains(id) && stands(id));

    let found = recovery_list(&pass.standing(), &keys, &naming, &members);
    let base = pass.judge.base.as_ref().and_then(|b| nodes.get(b.node));
    let membership = Membership {
        members,
        removed,
        recovery: found.keys,
        recovery_ids: found.ids,
        newer_lost: found.newer_lost,
        root: root.keys.clone(),
        named: keys.keys().copied().collect(),
        holders: BTreeMap::new(),
        recipients: BTreeMap::new(),
        base: base.map(|n| n.hash),
    };
    let Pass {
        judge, rotations, ..
    } = pass;
    Resolution {
        membership,
        stood: found.stood,
        judge: Arc::new(judge),
        places: found.places,
        carry: Carry {
            keys,
            naming,
            root,
            deciding: input.deciding,
            rotations,
        },
    }
}

mod follow;
#[cfg(test)]
pub(crate) use follow::hits;
#[cfg(test)]
mod tests;
