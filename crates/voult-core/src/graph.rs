//! The set of admitted frames. `DESIGN.md` section 3.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use crate::frame::{Frame, FrameKind, Header};
use crate::ids::{FrameHash, PrincipalId, VaultId};
use crate::member::{self, BitSet, Cosign, MemberOp, Membership, Node, Resolution, Seen};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Insert {
    Added,
    Duplicate,
    /// These parents are not here yet. The caller keeps the bytes as pending.
    Missing(Vec<FrameHash>),
}

/// Why a frame can never be admitted, whatever arrives later.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    #[error("belongs to another vault")]
    WrongVault,
    #[error("depth does not match its parents")]
    WrongDepth,
    #[error("author was not allowed to sign this at that point")]
    NotAuthorised,
    #[error("signature does not verify")]
    BadSignature,
    #[error("member operation is malformed: {0}")]
    BadMemberOp(&'static str),
    /// Only from [`Graph::load`], the one case that may resolve itself later: a
    /// parent is not among the frames given, or was itself rejected.
    #[error("a parent is missing or was rejected")]
    Orphaned,
}

/// What a member frame contributes to the resolver.
struct Judged {
    op: MemberOp,
    seen: Option<Arc<Seen>>,
}

struct Entry {
    frame: Frame,
    parents: Vec<usize>,
    /// The view this frame was judged in: its member ancestors.
    own: usize,
    /// `own`, plus this frame if it is a member frame.
    after: usize,
}

/// A distinct set of member frames.
struct View {
    set: Arc<BitSet>,
    /// Per data author already asked about: its signing key, if it is a member
    /// here. So that data frames of old views cost no second resolution.
    authors: HashMap<PrincipalId, Option<[u8; 32]>>,
}

/// Resolutions kept besides the one for everything. A resolution is large and
/// cheap to make again, and new frames nearly always build on recent views.
const RECENT_VIEWS: usize = 16;

/// The data frames that count, as far as a change to the log can have changed
/// the answer ([`Graph::to_note`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Counting {
    /// Those of the new frames that count. No older answer changed.
    Added(Vec<FrameHash>),
    /// Every data frame that counts now.
    All(Vec<FrameHash>),
}

/// Append-only. Every admitted frame's ancestors are admitted too.
pub struct Graph {
    vault_id: VaultId,
    /// In order of arrival. Positions never influence a result.
    entries: Vec<Entry>,
    index: HashMap<FrameHash, usize>,
    /// Member frames; node 0 is genesis.
    nodes: Vec<Node>,
    /// Per node, its frame and (on demand) all the frames below it.
    node_entry: Vec<usize>,
    node_below: Vec<OnceLock<BitSet>>,
    views: Vec<View>,
    view_ids: HashMap<Arc<BitSet>, usize>,
    /// The view holding every member frame, and its resolution once asked for.
    all: usize,
    all_resolution: OnceLock<Arc<Resolution>>,
    /// The membership of that resolution with `recipients` and `holders`.
    full_membership: OnceLock<Membership>,
    /// Least recently used first.
    recent: Vec<(usize, Arc<Resolution>)>,
    /// `RECENT_VIEWS`, smaller in tests.
    recent_limit: usize,
    heads: BTreeSet<FrameHash>,
    ordered: Vec<FrameHash>,
    /// Frames that every other frame is an ancestor or a descendant of, lowest
    /// depth first.
    cuts: Vec<usize>,
}

impl Graph {
    /// Starts from a genesis frame and checks its self-signature.
    pub fn new(genesis: Frame) -> Result<Self, Reject> {
        let header = genesis.header();
        // `Frame::parse` ties a zero vault id to "no parents, depth 0, member".
        if header.vault_id != VaultId::ZERO {
            return Err(Reject::WrongVault);
        }
        let op = MemberOp::decode(genesis.body()).ok_or(Reject::BadMemberOp("encoding"))?;
        let MemberOp::Genesis { recovery, .. } = &op else {
            return Err(Reject::NotAuthorised);
        };
        if recovery.id() != header.author {
            return Err(Reject::NotAuthorised);
        }
        genesis
            .verify_signature(&recovery.sign)
            .map_err(|_| Reject::BadSignature)?;

        let hash = genesis.hash();
        let mut graph = Self {
            vault_id: hash.into(),
            entries: Vec::new(),
            index: HashMap::new(),
            nodes: Vec::new(),
            node_entry: Vec::new(),
            node_below: Vec::new(),
            views: Vec::new(),
            view_ids: HashMap::new(),
            all: 0,
            all_resolution: OnceLock::new(),
            full_membership: OnceLock::new(),
            recent: Vec::new(),
            recent_limit: RECENT_VIEWS,
            heads: BTreeSet::new(),
            ordered: Vec::new(),
            cuts: Vec::new(),
        };
        let empty = graph.intern(BitSet::default());
        let judged = Judged { op, seen: None };
        graph.push(genesis, Vec::new(), empty, Some(judged));
        Ok(graph)
    }

    /// Bulk load of frames this computer stored earlier, in any order.
    /// Same result as inserting one by one, with signatures checked in parallel.
    /// Returns frames that could not be added, for the caller to log and keep.
    pub fn load(
        genesis: Frame,
        mut rest: Vec<Frame>,
    ) -> Result<(Self, Vec<(FrameHash, Reject)>), Reject> {
        let mut graph = Self::new(genesis)?;
        let verified = verify_signatures(&graph, &rest);
        // Parents have a lower depth, so this order admits almost everything at
        // once. A frame that lies about its depth waits for its parent.
        rest.sort_by_cached_key(|f| (f.header().depth, f.hash()));

        let mut rejected = Vec::new();
        let mut waiting: HashMap<FrameHash, Vec<Frame>> = HashMap::new();
        for frame in rest {
            let mut queue = vec![frame];
            while let Some(frame) = queue.pop() {
                let hash = frame.hash();
                if let Some(parent) = graph.first_missing(&frame) {
                    // Another vault's frame is refused even without its parents.
                    if frame.header().vault_id == graph.vault_id {
                        waiting.entry(parent).or_default().push(frame);
                        continue;
                    }
                }
                match graph.admit(frame, verified.contains(&hash)) {
                    Ok(Insert::Added) => queue.extend(waiting.remove(&hash).unwrap_or_default()),
                    Ok(_) => {}
                    Err(why) => rejected.push((hash, why)),
                }
            }
        }
        let mut orphans: Vec<FrameHash> = waiting.values().flatten().map(Frame::hash).collect();
        orphans.sort_unstable();
        orphans.dedup();
        rejected.extend(orphans.into_iter().map(|hash| (hash, Reject::Orphaned)));
        Ok((graph, rejected))
    }

    pub fn insert(&mut self, frame: Frame) -> Result<Insert, Reject> {
        self.admit(frame, false)
    }

    fn first_missing(&self, frame: &Frame) -> Option<FrameHash> {
        let parents = &frame.header().parents;
        parents.iter().find(|p| !self.contains(p)).copied()
    }

    /// Section 3, the checks in order. `verified` says the frame signature was
    /// already checked against the key its author id commits to.
    fn admit(&mut self, frame: Frame, verified: bool) -> Result<Insert, Reject> {
        if self.contains(&frame.hash()) {
            return Ok(Insert::Duplicate);
        }
        let header = frame.header();
        if header.vault_id != self.vault_id {
            return Err(Reject::WrongVault);
        }
        let mut parents = Vec::with_capacity(header.parents.len());
        let mut missing = Vec::new();
        for parent in &header.parents {
            match self.index.get(parent) {
                Some(&i) => parents.push(i),
                None => missing.push(*parent),
            }
        }
        if !missing.is_empty() {
            return Ok(Insert::Missing(missing));
        }
        let deepest = parents.iter().map(|&i| self.depth(i)).max();
        if deepest.and_then(|d| d.checked_add(1)) != Some(header.depth) {
            return Err(Reject::WrongDepth);
        }

        let known = self.views.len();
        let own = self.union_of(&parents);
        match self.judge(&frame, own, verified) {
            Ok(member) => {
                self.push(frame, parents, own, member);
                Ok(Insert::Added)
            }
            Err(why) => {
                // Anyone can name any parents, so a refused frame must not
                // leave the view it asked for behind.
                self.forget_views(known);
                Err(why)
            }
        }
    }

    /// The checks that need the frame's own view (sections 3 and 4.2). Returns
    /// what to remember about a member frame.
    fn judge(
        &mut self,
        frame: &Frame,
        own: usize,
        verified: bool,
    ) -> Result<Option<Judged>, Reject> {
        let header = frame.header();
        let author: PrincipalId = header.author;
        let (member, key) = match header.kind {
            FrameKind::Data => {
                let key = self.data_author(own, author);
                (None, key.ok_or(Reject::NotAuthorised)?)
            }
            FrameKind::Member => {
                let op = MemberOp::decode(frame.body()).ok_or(Reject::BadMemberOp("encoding"))?;
                let resolution = self.resolve_view(own);
                let view = &resolution.membership;
                let key = member::authorise(view, author, &op)?;
                (Some((op, resolution)), key)
            }
        };
        if !verified {
            frame
                .verify_signature(&key)
                .map_err(|_| Reject::BadSignature)?;
        }
        let Some((op, resolution)) = member else {
            return Ok(None);
        };
        let view = &resolution.membership;
        if let MemberOp::RotateRecovery {
            recovery,
            cosign: Some(cosign),
            ..
        } = &op
        {
            self.check_cosign(view, cosign, recovery.id(), header)?;
        }
        Ok(Some(Judged {
            seen: matches!(op, MemberOp::Reset { .. }).then(|| resolution.seen()),
            op,
        }))
    }

    /// The signing key of `author` if it is a member in this view.
    fn data_author(&mut self, view: usize, author: PrincipalId) -> Option<[u8; 32]> {
        if let Some(known) = self.views.get(view).and_then(|v| v.authors.get(&author)) {
            return *known;
        }
        let resolution = self.resolve_view(view);
        let key = resolution.membership.members.get(&author).map(|d| d.sign);
        // Only members are remembered: a stranger's frame must leave nothing.
        if key.is_some()
            && let Some(v) = self.views.get_mut(view)
        {
            v.authors.insert(author, key);
        }
        key
    }

    /// The resolution of a view, from the recent ones or made afresh. It never
    /// recurses: nodes carry what they need of their own views.
    fn resolve_view(&mut self, view: usize) -> Arc<Resolution> {
        if view == self.all {
            return Arc::clone(self.everything());
        }
        let found = self.recent.iter().position(|r| r.0 == view);
        let resolution = match found {
            Some(at) => self.recent.remove(at).1,
            None => {
                let set = self.views.get(view).expect("view ids come from `intern`");
                Arc::new(member::decide(&self.nodes, &set.set))
            }
        };
        self.remember(view, Arc::clone(&resolution));
        resolution
    }

    fn remember(&mut self, view: usize, resolution: Arc<Resolution>) {
        self.recent.push((view, resolution));
        let extra = self.recent.len().saturating_sub(self.recent_limit);
        self.recent.drain(..extra);
    }

    /// Takes the resolution of `view` out of the cache, if it is there.
    fn take_resolution(&mut self, view: usize) -> Option<Arc<Resolution>> {
        if view == self.all {
            return self.all_resolution.take();
        }
        let at = self.recent.iter().position(|r| r.0 == view)?;
        Some(self.recent.remove(at).1)
    }

    /// `held` resolves the view of node `node`'s past, `view` adds the node. Long
    /// chains of member frames would otherwise resolve everything at every step.
    fn carry_over(&mut self, held: Arc<Resolution>, view: usize, node: usize) {
        // Nothing else keeps a resolution, so this does not fail.
        let Some(mut resolution) = Arc::into_inner(held) else {
            return;
        };
        resolution.follow(&self.nodes, node);
        if view == self.all {
            self.all_resolution = OnceLock::from(Arc::new(resolution));
        } else {
            self.remember(view, Arc::new(resolution));
        }
    }

    fn everything(&self) -> &Arc<Resolution> {
        self.all_resolution.get_or_init(|| {
            let set = self
                .views
                .get(self.all)
                .expect("view ids come from `intern`");
            Arc::new(member::decide(&self.nodes, &set.set))
        })
    }

    /// Drops the views interned since there were `known` of them.
    fn forget_views(&mut self, known: usize) {
        for view in self.views.drain(known..) {
            self.view_ids.remove(&view.set);
        }
        self.recent.retain(|r| r.0 < known);
    }

    fn check_cosign(
        &self,
        view: &Membership,
        cosign: &Cosign,
        new: PrincipalId,
        header: &Header,
    ) -> Result<(), Reject> {
        let bad = Reject::BadMemberOp("cosign signature");
        let old = view.recovery_key(&cosign.old);
        let old = old.ok_or(Reject::NotAuthorised)?;
        let signature: &[u8; 64] = cosign
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| bad.clone())?;
        let message = Cosign::message(
            self.vault_id,
            cosign.old,
            new,
            header.author,
            &header.parents,
        );
        crate::crypto::verify(&old.sign, Cosign::CONTEXT, &message, signature).map_err(|_| bad)
    }

    /// Records an admitted frame. `member` is its operation and own view.
    fn push(&mut self, frame: Frame, parents: Vec<usize>, own: usize, member: Option<Judged>) {
        let i = self.entries.len();
        let hash = frame.hash();
        let depth = frame.header().depth;

        // Cuts above every parent are now beside the new frame, not below it.
        let below = parents.iter().map(|&p| self.segment(p)).max().unwrap_or(0);
        self.cuts.truncate(below);
        // The new frame is a cut when it follows every head.
        let parent_hashes = &frame.header().parents;
        let covers_all = self.heads.len() <= parent_hashes.len()
            && self
                .heads
                .iter()
                .all(|h| parent_hashes.binary_search(h).is_ok());
        if covers_all {
            self.cuts.push(i);
        }
        for parent in parent_hashes {
            self.heads.remove(parent);
        }
        self.heads.insert(hash);

        let at = self.ordered.partition_point(|h| {
            self.index
                .get(h)
                .is_some_and(|&j| (self.depth(j), *h) < (depth, hash))
        });
        self.ordered.insert(at, hash);

        let after = match member {
            None => own,
            Some(judged) => {
                let node = self.nodes.len();
                let past = self.set_of(own);
                let new = Node::new(
                    hash,
                    depth,
                    frame.header().author,
                    judged.op,
                    Arc::clone(&past),
                    judged.seen,
                );
                // `Epoch` and `Share` change nobody's place, so views leave
                // them out: a view is the set of operations that do.
                let decides = new.decides();
                self.nodes.push(new);
                self.node_entry.push(i);
                self.node_below.push(OnceLock::new());
                // Who knows which key can change with any member frame.
                self.full_membership.take();
                if decides {
                    // The own view's resolution, to carry over to the new one.
                    let held = self.take_resolution(own);
                    let mut set = BitSet::clone(&past);
                    set.insert(node);
                    let mut all = BitSet::clone(&self.set_of(self.all));
                    all.insert(node);
                    // The view that was everything is likely to be built on again.
                    if let Some(previous) = self.all_resolution.take() {
                        self.remember(self.all, previous);
                    }
                    self.all = self.intern(all);
                    let view = self.intern(set);
                    if let Some(held) = held {
                        self.carry_over(held, view, node);
                    }
                    view
                } else {
                    own
                }
            }
        };
        self.index.insert(hash, i);
        self.entries.push(Entry {
            frame,
            parents,
            own,
            after,
        });
    }

    // -- views --------------------------------------------------------------

    fn set_of(&self, view: usize) -> Arc<BitSet> {
        self.views
            .get(view)
            .map(|v| Arc::clone(&v.set))
            .unwrap_or_default()
    }

    fn intern(&mut self, set: BitSet) -> usize {
        if let Some(&id) = self.view_ids.get(&set) {
            return id;
        }
        let id = self.views.len();
        let set = Arc::new(set);
        self.view_ids.insert(Arc::clone(&set), id);
        self.views.push(View {
            set,
            authors: HashMap::new(),
        });
        id
    }

    /// The member frames below a frame with these parents.
    fn union_of(&mut self, parents: &[usize]) -> usize {
        let mut after = parents
            .iter()
            .filter_map(|&p| self.entries.get(p).map(|e| e.after));
        let Some(first) = after.next() else { return 0 };
        let others: Vec<usize> = after.filter(|&v| v != first).collect();
        if others.is_empty() {
            return first;
        }
        let mut set = BitSet::clone(&self.set_of(first));
        for view in others {
            if let Some(v) = self.views.get(view) {
                set.union(&v.set);
            }
        }
        self.intern(set)
    }

    // -- order --------------------------------------------------------------

    fn depth(&self, i: usize) -> u64 {
        self.entries.get(i).map_or(0, |e| e.frame.header().depth)
    }

    /// How many cuts are at or below frame `i`. A cut is comparable with every
    /// frame, so depth alone decides.
    fn segment(&self, i: usize) -> usize {
        let depth = self.depth(i);
        self.cuts.partition_point(|&c| self.depth(c) <= depth)
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, hash: &FrameHash) -> Option<&Frame> {
        let &i = self.index.get(hash)?;
        self.entries.get(i).map(|e| &e.frame)
    }
    pub fn contains(&self, hash: &FrameHash) -> bool {
        self.index.contains_key(hash)
    }
    /// Frames no other frame has as a parent, sorted.
    pub fn heads(&self) -> &BTreeSet<FrameHash> {
        &self.heads
    }
    /// All frames in canonical order: (depth, hash). Parents come before children.
    pub fn ordered(&self) -> &[FrameHash] {
        &self.ordered
    }
    /// True when `a` is a strict ancestor of `b`.
    pub fn is_ancestor(&self, a: &FrameHash, b: &FrameHash) -> bool {
        let (Some(&a), Some(&b)) = (self.index.get(a), self.index.get(b)) else {
            return false;
        };
        let depth = self.depth(a);
        if depth >= self.depth(b) {
            return false;
        }
        // A cut at or below `b` and above `a`, or `a` being a cut, settles it.
        let segment = self.segment(a);
        let a_is_cut = segment.checked_sub(1).and_then(|s| self.cuts.get(s)) == Some(&a);
        if a_is_cut || segment < self.segment(b) {
            return true;
        }
        // Same segment: walk down from `b`, no lower than `a`.
        let mut seen = HashSet::new();
        let mut stack = vec![b];
        while let Some(i) = stack.pop() {
            for &parent in self.entries.get(i).map_or(&[][..], |e| &e.parents) {
                if parent == a {
                    return true;
                }
                if self.depth(parent) > depth && seen.insert(parent) {
                    stack.push(parent);
                }
            }
        }
        false
    }

    /// Puts first those of the `heads` that between them follow the member
    /// frames that decide membership, the ones bringing in `signer` before all,
    /// then the newest. A merge frame is judged by what its parents have seen,
    /// and the signer may be unknown to heads written on a stale branch. One
    /// naming the first of these sees what this computer sees, as far as one
    /// frame can.
    pub(crate) fn cover_members_first(&self, heads: &mut [(FrameHash, u64)], signer: PrincipalId) {
        // For every frame, one head that follows it. Parents arrive first.
        let mut under: Vec<Option<usize>> = vec![None; self.entries.len()];
        for (at, head) in heads.iter().enumerate() {
            if let Some(slot) = self.index.get(&head.0).and_then(|&i| under.get_mut(i)) {
                *slot = Some(at);
            }
        }
        for (i, entry) in self.entries.iter().enumerate().rev() {
            let head = under.get(i).copied().flatten();
            for &parent in &entry.parents {
                if let Some(slot) = under.get_mut(parent) {
                    *slot = slot.or(head);
                }
            }
        }

        let mut targets: Vec<(bool, u64, FrameHash, usize)> = (self.nodes.iter())
            .zip(&self.node_entry)
            .filter(|(node, _)| node.decides())
            .map(|(node, &i)| (node.brings_in(&signer), node.depth, node.hash, i))
            .collect();
        targets.sort_unstable_by(|a, b| b.cmp(a));

        let mut covered = BitSet::default();
        let mut chosen = Vec::new();
        for (.., target) in targets {
            if covered.contains(target) {
                continue;
            }
            let Some(at) = under.get(target).copied().flatten() else {
                continue;
            };
            chosen.push(at);
            let head = heads.get(at).and_then(|h| self.index.get(&h.0));
            let mut stack: Vec<usize> = head.copied().into_iter().collect();
            while let Some(i) = stack.pop() {
                if covered.insert(i) {
                    stack.extend(self.entries.get(i).map_or(&[][..], |e| &e.parents));
                }
            }
        }
        let mut order: Vec<usize> = (0..heads.len()).collect();
        let mut rank = vec![usize::MAX; heads.len()];
        for (place, &at) in chosen.iter().enumerate() {
            if let Some(slot) = rank.get_mut(at) {
                *slot = place;
            }
        }
        order.sort_by_key(|&at| rank.get(at).copied());
        let old = heads.to_vec();
        for (slot, at) in heads.iter_mut().zip(order) {
            if let Some(&head) = old.get(at) {
                *slot = head;
            }
        }
    }

    /// Everything that is neither in `known` nor an ancestor of it, parents first.
    /// Unknown hashes in `known` are ignored.
    pub fn missing_from(&self, known: &[FrameHash]) -> Vec<FrameHash> {
        let have = self.closure(known.iter().filter_map(|h| self.index.get(h).copied()));
        self.ordered
            .iter()
            .filter(|h| self.index.get(h).is_some_and(|&i| !have.contains(i)))
            .copied()
            .collect()
    }

    /// The given frames and all their ancestors.
    fn closure(&self, from: impl Iterator<Item = usize>) -> BitSet {
        let mut set = BitSet::default();
        let mut stack: Vec<usize> = from.collect();
        stack.retain(|&i| set.insert(i));
        while let Some(i) = stack.pop() {
            for &parent in self.entries.get(i).map_or(&[][..], |e| &e.parents) {
                if set.insert(parent) {
                    stack.push(parent);
                }
            }
        }
        set
    }

    /// Membership as of all admitted frames.
    pub fn membership(&self) -> &Membership {
        self.full_membership.get_or_init(|| {
            let mut membership = self.everything().membership.clone();
            let [recipients, holders] = member::known_keys(self.nodes.iter());
            membership.recipients = recipients;
            membership.holders = holders;
            membership
        })
    }

    /// The membership of these admitted frames and all their ancestors, without
    /// loading them into a second graph. For test harnesses.
    #[cfg(any(test, feature = "testkit"))]
    pub fn membership_below(&mut self, heads: &[FrameHash]) -> Membership {
        let heads: Vec<usize> = (heads.iter())
            .filter_map(|h| self.index.get(h).copied())
            .collect();
        let view = self.union_of(&heads);
        let mut membership = self.resolve_view(view).membership.clone();
        let below = self.closure(heads.into_iter());
        let nodes = self.nodes.iter().zip(&self.node_entry);
        let nodes = nodes.filter(|(_, entry)| below.contains(**entry));
        let [recipients, holders] = member::known_keys(nodes.map(|(node, _)| node));
        membership.recipients = recipients;
        membership.holders = holders;
        membership
    }

    /// 4.8: what the frames `added` since the last call do to the notes of
    /// computer `me`. Call after every change to the log and store the answer
    /// with the frames. `None` when `me` is not a member: its notes stay as
    /// they are.
    pub fn to_note(&self, me: PrincipalId, added: &[FrameHash]) -> Option<Counting> {
        if !self.everything().membership.is_member(&me) {
            return None;
        }
        // Only a member frame can change whether an older data frame counts.
        let member_frame = |hash: &FrameHash| {
            let frame = self.get(hash);
            frame.is_some_and(|f| f.header().kind == FrameKind::Member)
        };
        let counting = |from: &[FrameHash]| {
            let counting = from.iter().filter(|h| self.counts(h));
            counting.copied().collect()
        };
        Some(if added.iter().any(member_frame) {
            Counting::All(counting(&self.ordered))
        } else {
            Counting::Added(counting(added))
        })
    }

    /// Whether a data frame's content counts (plan 7.2 rule 3, DESIGN 4.6).
    pub fn counts(&self, hash: &FrameHash) -> bool {
        let Some(&i) = self.index.get(hash) else {
            return false;
        };
        let Some(entry) = self.entries.get(i) else {
            return false;
        };
        let header = entry.frame.header();
        if header.kind != FrameKind::Data {
            return false;
        }
        let Some(past) = self.views.get(entry.own).map(|v| &v.set) else {
            return false;
        };
        self.everything().counts(
            header.author,
            |node| past.contains(node),
            // Kept per member frame: many data frames ask about the same few.
            |node| {
                self.node_below.get(node).is_some_and(|below| {
                    below
                        .get_or_init(|| {
                            self.closure(self.node_entry.get(node).copied().into_iter())
                        })
                        .contains(i)
                })
            },
        )
    }
}

/// Below this many frames, starting threads costs more than it saves.
const PARALLEL_FROM: usize = 64;

/// The hashes of the frames whose signature verifies under the key their author
/// id stands for, checked on all cores. An id is a hash of the public keys, so
/// any member operation that names them gives the one key that can be right.
/// Frames left out are checked again, and refused, during admission.
fn verify_signatures(graph: &Graph, frames: &[Frame]) -> HashSet<FrameHash> {
    if frames.len() < PARALLEL_FROM {
        // Admission checks them one by one.
        return HashSet::new();
    }
    let mut keys: HashMap<PrincipalId, [u8; 32]> = HashMap::new();
    let start = &graph.everything().membership;
    keys.extend(start.members.iter().map(|(id, m)| (*id, m.sign)));
    keys.extend(start.recovery.iter().map(|k| (k.id(), k.sign)));
    for frame in frames
        .iter()
        .filter(|f| f.header().kind == FrameKind::Member)
    {
        match MemberOp::decode(frame.body()) {
            Some(MemberOp::Add { device, .. }) => {
                keys.insert(device.id(), device.sign);
            }
            Some(MemberOp::Reset { members, .. }) => {
                keys.extend(members.iter().map(|m| (m.id(), m.sign)));
            }
            Some(MemberOp::RotateRecovery { recovery, .. }) => {
                keys.insert(recovery.id(), recovery.sign);
            }
            _ => {}
        }
    }
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let chunk = frames.len().div_ceil(cores).max(1);
    let keys = &keys;
    std::thread::scope(|scope| {
        let workers: Vec<_> = frames
            .chunks(chunk)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .filter(|f| {
                            keys.get(&f.header().author)
                                .is_some_and(|key| f.verify_signature(key).is_ok())
                        })
                        .map(Frame::hash)
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap_or_default())
            .collect()
    })
}

#[cfg(test)]
#[path = "graph_tests.rs"]
mod tests;
