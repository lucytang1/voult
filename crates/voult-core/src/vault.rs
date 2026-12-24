//! The unlocked vault: everything that needs keys, still without I/O.
//!
//! Methods that write return the new frames. The caller must store them before
//! telling anyone the change succeeded, and reload from storage if that fails.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::crypto::{
    CryptoError, DeviceKeys, DevicePubs, EpochKey, PasswordRecord, Principal, RecoveryKeys,
    RecoverySecret, SealedEpochKey,
};
use crate::fold::{Opened, State};
use crate::frame::{Frame, FrameError, FrameKind, Header, MAX_PARENTS, VERSION};
use crate::graph::{Graph, Insert, Reject};
use crate::ids::{EpochId, FolderId, FrameHash, PrincipalId, VaultId};
use crate::items::{DEFAULT_FOLDER_NAME, DEFAULT_VAULT_NAME, normalize_name};
use crate::member::{Cosign, MemberOp, Membership};
use crate::ops::{self, Op, Value};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("this computer is not a member of the vault")]
    NotMember,
    #[error("that recovery file belongs to another vault")]
    WrongVault,
    #[error("that recovery file has been replaced by a newer one")]
    RecoveryReplaced,
    #[error("no key for the current data is available on this computer")]
    NoEpochKey,
    #[error("one change is too large to save")]
    TooLarge,
    #[error("that computer is not in the vault")]
    UnknownDevice,
    #[error("that computer was removed and cannot come back under the same identity")]
    DeviceRemoved,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl From<FrameError> for VaultError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Crypto(e) => Self::Crypto(e),
            // Writers build well-formed headers, so size is what is left.
            FrameError::TooLarge | FrameError::Malformed(_) => Self::TooLarge,
        }
    }
}

pub struct Vault {
    graph: Graph,
    device: DeviceKeys,
    epochs: BTreeMap<EpochId, EpochKey>,
    opened: Opened,
    state: State,
}

/// What `receive` did with a batch of frames.
#[derive(Default, Debug)]
pub struct Received {
    pub added: Vec<FrameHash>,
    /// Frames to keep as pending, with the parents they wait for.
    pub waiting: Vec<(Frame, Vec<FrameHash>)>,
    pub rejected: Vec<(FrameHash, Reject)>,
}

/// Inserts frames into a graph in any order. Also used while locked, with no keys.
/// Retries frames whose parents arrive later in the same batch.
pub fn receive_into(graph: &mut Graph, frames: Vec<Frame>) -> Received {
    let mut received = Received::default();
    let mut seen = HashSet::new();
    // Frames blocked on one of their missing parents.
    let mut blocked: HashMap<FrameHash, Vec<Frame>> = HashMap::new();
    for frame in frames {
        if !seen.insert(frame.hash()) {
            continue;
        }
        let mut queue = vec![frame];
        while let Some(frame) = queue.pop() {
            let hash = frame.hash();
            // Another vault's frame is refused even without its parents.
            if frame.header().vault_id == graph.vault_id()
                && let Some(parent) = frame.header().parents.iter().find(|p| !graph.contains(p))
            {
                blocked.entry(*parent).or_default().push(frame);
                continue;
            }
            match graph.insert(frame) {
                Ok(Insert::Added) => {
                    received.added.push(hash);
                    queue.extend(blocked.remove(&hash).unwrap_or_default());
                }
                Ok(Insert::Duplicate | Insert::Missing(_)) => {}
                Err(why) => received.rejected.push((hash, why)),
            }
        }
    }
    received.waiting = blocked
        .into_values()
        .flatten()
        .map(|frame| {
            let parents = &frame.header().parents;
            let missing = parents
                .iter()
                .filter(|p| !graph.contains(p))
                .copied()
                .collect();
            (frame, missing)
        })
        .collect();
    received.waiting.sort_by_key(|(f, _)| f.hash());
    received
}

/// Sealed keys per member frame, far enough below the 1 MiB limit.
const SEALED_PER_FRAME: usize = 4000;

/// Frames being written. Nothing touches the graph until `commit`, so a failure
/// on the way leaves the vault as it was.
struct Draft {
    vault_id: VaultId,
    /// What the next frame builds on, with each parent's depth.
    parents: Vec<(FrameHash, u64)>,
    now_ms: u64,
    frames: Vec<Frame>,
}

impl Draft {
    /// Builds on every head, so the new frames have seen everything here.
    /// `signer` writes merge frames if there are more heads than one frame takes.
    fn new(graph: &Graph, signer: &impl Principal, now_ms: u64) -> Result<Self, VaultError> {
        let mut parents: Vec<(FrameHash, u64)> = graph
            .heads()
            .iter()
            .filter_map(|h| Some((*h, graph.get(h)?.header().depth)))
            .collect();
        parents.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if parents.len() > MAX_PARENTS {
            cover_members_first(graph, &mut parents);
        }
        let mut draft = Self {
            vault_id: graph.vault_id(),
            parents,
            now_ms,
            frames: Vec::new(),
        };
        while draft.parents.len() > MAX_PARENTS {
            let rest = draft.parents.split_off(MAX_PARENTS);
            // An empty `Share` is the one frame that needs no key and says nothing.
            draft.member(&MemberOp::Share { sealed: Vec::new() }, signer)?;
            draft.parents.extend(rest);
        }
        Ok(draft)
    }

    fn header(&self, kind: FrameKind, author: PrincipalId, epoch: Option<EpochId>) -> Header {
        let mut parents: Vec<FrameHash> = self.parents.iter().map(|p| p.0).collect();
        parents.sort_unstable();
        Header {
            version: VERSION,
            vault_id: self.vault_id,
            kind,
            author,
            parents,
            depth: self.next_depth(),
            epoch,
            created_ms: self.now_ms,
        }
    }

    fn next_depth(&self) -> u64 {
        let deepest = self.parents.iter().map(|p| p.1).max().unwrap_or(0);
        deepest.saturating_add(1)
    }

    fn push(&mut self, frame: Frame) {
        self.parents = vec![(frame.hash(), frame.header().depth)];
        self.frames.push(frame);
    }

    fn member(&mut self, op: &MemberOp, signer: &impl Principal) -> Result<(), VaultError> {
        let header = self.header(FrameKind::Member, signer.id(), None);
        self.push(Frame::sign_member(header, &op.encode(), signer)?);
        Ok(())
    }

    /// `Share` frames for keys that did not fit into the operation before them.
    fn shares(
        &mut self,
        sealed: &[SealedEpochKey],
        signer: &impl Principal,
    ) -> Result<(), VaultError> {
        for chunk in sealed.chunks(SEALED_PER_FRAME) {
            let op = MemberOp::Share {
                sealed: chunk.to_vec(),
            };
            self.member(&op, signer)?;
        }
        Ok(())
    }

    /// One data frame.
    fn data(
        &mut self,
        ops: &[Op],
        key: &EpochKey,
        signer: &impl Principal,
    ) -> Result<(), VaultError> {
        let header = self.header(FrameKind::Data, signer.id(), Some(key.id()));
        self.push(Frame::sign_data(header, &ops::encode(ops), key, signer)?);
        Ok(())
    }

    /// Data frames holding `ops` in order, split only between operations.
    fn data_split(
        &mut self,
        ops: &[Op],
        key: &EpochKey,
        signer: &impl Principal,
    ) -> Result<(), VaultError> {
        if ops.is_empty() {
            return Ok(());
        }
        // The first frame has the most parents, hence the least room. Three bytes
        // are kept for the operation count.
        let header = self.header(FrameKind::Data, signer.id(), Some(key.id()));
        let room = Frame::max_plain_len(&Header {
            depth: u64::MAX,
            ..header
        })?
        .saturating_sub(3);
        let (mut start, mut used) = (0, 0);
        for (i, op) in ops.iter().enumerate() {
            // A list of one is a one byte count and the operation.
            let size = ops::encode(std::slice::from_ref(op))
                .len()
                .saturating_sub(1);
            if size > room {
                return Err(VaultError::TooLarge);
            }
            if used + size > room {
                self.data(ops.get(start..i).unwrap_or_default(), key, signer)?;
                (start, used) = (i, 0);
            }
            used += size;
        }
        self.data(ops.get(start..).unwrap_or_default(), key, signer)
    }

    fn commit(self, graph: &mut Graph) -> Result<Vec<Frame>, VaultError> {
        for frame in &self.frames {
            // Callers check what admission checks before drafting, so this does
            // not fail; if it did, the first frame would be the one refused.
            graph
                .insert(frame.clone())
                .map_err(|_| VaultError::NotMember)?;
        }
        Ok(self.frames)
    }
}

/// A merge frame is judged by what its parents have seen, and the signer may be
/// unknown to heads written on a stale branch. So the heads that between them
/// follow every member frame go first: a merge frame naming those has the same
/// view as this computer.
fn cover_members_first(graph: &Graph, heads: &mut [(FrameHash, u64)]) {
    let is_member = |hash: &&FrameHash| {
        let frame = graph.get(hash);
        frame.is_some_and(|f| f.header().kind == FrameKind::Member)
    };
    let follows =
        |head: FrameHash, member: &FrameHash| head == *member || graph.is_ancestor(member, &head);
    let mut chosen = 0;
    // Newest first: a head that follows one member frame follows its ancestors.
    for member in graph.ordered().iter().rev().filter(is_member) {
        let (first, rest) = heads.split_at_mut(chosen);
        if first.iter().any(|h| follows(h.0, member)) {
            continue;
        }
        if let Some(at) = rest.iter().position(|h| follows(h.0, member)) {
            heads.swap(chosen, chosen + at);
            chosen += 1;
        }
    }
}

/// The sealed keys a member operation carries.
fn sealed_keys(op: &MemberOp) -> &[SealedEpochKey] {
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

fn member_ops<'a>(
    graph: &'a Graph,
    hashes: &'a [FrameHash],
) -> impl Iterator<Item = MemberOp> + 'a {
    hashes
        .iter()
        .filter_map(|h| graph.get(h))
        .filter(|f| f.header().kind == FrameKind::Member)
        .filter_map(|f| MemberOp::decode(f.body()))
}

/// Opens every key in these frames that is sealed to `who`.
fn harvest(
    graph: &Graph,
    hashes: &[FrameHash],
    who: &impl Principal,
    into: &mut BTreeMap<EpochId, EpochKey>,
) {
    let id = who.id();
    for op in member_ops(graph, hashes) {
        for sealed in sealed_keys(&op) {
            if sealed.recipient == id
                && !into.contains_key(&sealed.epoch)
                && let Ok(key) = sealed.open(who)
            {
                into.insert(sealed.epoch, key);
            }
        }
    }
}

/// Why this recovery key, which is not usable, is refused.
fn refused_recovery(graph: &Graph, id: PrincipalId) -> VaultError {
    let was_ours = member_ops(graph, graph.ordered()).any(|op| match op {
        MemberOp::Genesis { recovery, .. } | MemberOp::RotateRecovery { recovery, .. } => {
            recovery.id() == id
        }
        _ => false,
    });
    if was_ours {
        VaultError::RecoveryReplaced
    } else {
        VaultError::WrongVault
    }
}

/// The members and the current recovery key, as `(id, kem public key)`.
fn audience(membership: &Membership) -> Vec<(PrincipalId, [u8; 32])> {
    let recovery = membership.current_recovery();
    membership
        .members
        .iter()
        .map(|(id, device)| (*id, device.kem))
        .chain([(recovery.id(), recovery.kem)])
        .collect()
}

/// A fresh epoch key sealed to all of `to`. A computer with an unusable public
/// key is left out, or one bad entry would stop everybody from writing; a bad
/// `recovery` key is an error.
fn new_epoch(
    to: &[(PrincipalId, [u8; 32])],
    recovery: PrincipalId,
) -> Result<(EpochKey, Vec<SealedEpochKey>), VaultError> {
    let key = EpochKey::random();
    let mut sealed = Vec::with_capacity(to.len());
    for (id, kem) in to {
        match SealedEpochKey::seal(&key, *id, kem) {
            Ok(entry) => sealed.push(entry),
            Err(e) if *id == recovery => return Err(e.into()),
            Err(_) => {}
        }
    }
    Ok((key, sealed))
}

fn seal_all<'a>(
    keys: impl Iterator<Item = &'a EpochKey>,
    to: PrincipalId,
    kem: &[u8; 32],
) -> Result<Vec<SealedEpochKey>, VaultError> {
    keys.map(|key| SealedEpochKey::seal(key, to, kem).map_err(Into::into))
        .collect()
}

/// Rule 7: the lowest clean epoch whose key we have.
fn usable_epoch(membership: &Membership, keys: &BTreeMap<EpochId, EpochKey>) -> Option<EpochKey> {
    let mut clean = membership.clean_epochs().into_iter();
    clean.find_map(|epoch| keys.get(&epoch).cloned())
}

/// Writes a `Reset` to `members`, signed by a key in the recovery stack, and
/// returns the epoch it starts. `keys` are older epoch keys to hand on.
///
/// Fails with `RecoveryReplaced` when the log would ignore the `Reset`: a key can
/// still be listed although a co-signed rotation has retired it.
fn write_reset(
    graph: &mut Graph,
    recovery: &RecoveryKeys,
    members: BTreeMap<PrincipalId, DevicePubs>,
    keys: &BTreeMap<EpochId, EpochKey>,
    now_ms: u64,
) -> Result<(Vec<Frame>, EpochKey), VaultError> {
    let signer = recovery.id();
    let mut to: Vec<(PrincipalId, [u8; 32])> = members.iter().map(|(id, m)| (*id, m.kem)).collect();
    to.push((signer, recovery.kem_pub()));
    let (key, mut sealed) = new_epoch(&to, signer)?;
    // Older keys for whoever may lack them: a new computer, or the signer when
    // its file is older than the key.
    let membership = graph.membership();
    for (epoch, old) in keys {
        let has = membership.recipients.get(epoch);
        for (who, kem) in &to {
            if !has.is_some_and(|has| has.contains(who))
                && let Ok(entry) = SealedEpochKey::seal(old, *who, kem)
            {
                sealed.push(entry);
            }
        }
    }
    let rest = sealed.split_off(sealed.len().min(SEALED_PER_FRAME));

    let mut draft = Draft::new(graph, recovery, now_ms)?;
    let reset = MemberOp::Reset {
        members: members.into_values().collect(),
        epoch: key.id(),
        sealed,
    };
    draft.member(&reset, recovery)?;
    let hash = draft.frames.last().map(Frame::hash);
    draft.shares(&rest, recovery)?;
    let frames = draft.commit(graph)?;
    if graph.membership().base != hash {
        return Err(VaultError::RecoveryReplaced);
    }
    Ok((frames, key))
}

fn device_name_op(id: PrincipalId, name: &str) -> Op {
    let name = normalize_name(name).unwrap_or_else(|| "Computer".to_owned());
    Op::VaultSet {
        key: format!("device/{id}"),
        value: Value::Text(name),
    }
}

impl Vault {
    /// A new vault: genesis, then one data frame with `PasswordSet`, the vault
    /// name, this computer's name and the default folder.
    pub fn create(
        name: &str,
        device_name: &str,
        password: PasswordRecord,
        recovery: &RecoverySecret,
        device: DeviceKeys,
        now_ms: u64,
    ) -> Result<(Self, Vec<Frame>), VaultError> {
        let recovery = recovery.keys();
        let pubs = device.pubs();
        let key = EpochKey::random();
        let op = MemberOp::Genesis {
            recovery: recovery.pubs(),
            first_device: pubs,
            epoch: key.id(),
            sealed: vec![
                SealedEpochKey::seal(&key, pubs.id(), &pubs.kem)?,
                SealedEpochKey::seal(&key, recovery.id(), &recovery.kem_pub())?,
            ],
        };
        let header = Header {
            version: VERSION,
            vault_id: VaultId::ZERO,
            kind: FrameKind::Member,
            author: recovery.id(),
            parents: Vec::new(),
            depth: 0,
            epoch: None,
            created_ms: now_ms,
        };
        let genesis = Frame::sign_member(header, &op.encode(), &recovery)?;
        let graph = Graph::new(genesis.clone()).map_err(|_| VaultError::NotMember)?;

        let mut vault = Self::open(graph, device);
        let name = normalize_name(name).unwrap_or_else(|| DEFAULT_VAULT_NAME.to_owned());
        let data = vault.apply(
            vec![
                Op::PasswordSet(password),
                Op::VaultSet {
                    key: "name".to_owned(),
                    value: Value::Text(name),
                },
                device_name_op(pubs.id(), device_name),
                Op::FolderSet {
                    folder: FolderId::random(),
                    name: DEFAULT_FOLDER_NAME.to_owned(),
                },
            ],
            now_ms,
        )?;
        let mut frames = vec![genesis];
        frames.extend(data);
        Ok((vault, frames))
    }

    /// Opens every epoch key sealed to this computer, decrypts and folds.
    pub fn open(graph: Graph, device: DeviceKeys) -> Self {
        let mut epochs = BTreeMap::new();
        harvest(&graph, graph.ordered(), &device, &mut epochs);
        let mut opened = Opened::default();
        opened.update(&graph, &epochs);
        let state = State::fold(&graph, &opened);
        Self {
            graph,
            device,
            epochs,
            opened,
            state,
        }
    }

    /// Drops all keys and plaintext, keeping the graph for sync while locked.
    pub fn lock(self) -> Graph {
        self.graph
    }

    pub fn id(&self) -> VaultId {
        self.graph.vault_id()
    }
    pub fn graph(&self) -> &Graph {
        &self.graph
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn device(&self) -> &DeviceKeys {
        &self.device
    }
    /// Data frames that count but cannot be read yet (waiting for a `Share`).
    pub fn unreadable(&self) -> usize {
        let waiting = self.opened.unreadable.keys();
        waiting.filter(|hash| self.graph.counts(hash)).count()
    }

    /// Picks up keys in the new frames, decrypts and folds.
    fn refresh(&mut self, added: &[FrameHash]) {
        harvest(&self.graph, added, &self.device, &mut self.epochs);
        self.opened.update(&self.graph, &self.epochs);
        self.state = State::fold(&self.graph, &self.opened);
    }

    /// Stores drafted frames and the new epoch key they introduced.
    fn commit(
        &mut self,
        draft: Draft,
        new_key: Option<EpochKey>,
    ) -> Result<Vec<Frame>, VaultError> {
        let frames = draft.commit(&mut self.graph)?;
        if let Some(key) = new_key {
            self.epochs.insert(key.id(), key);
        }
        let added: Vec<FrameHash> = frames.iter().map(Frame::hash).collect();
        self.refresh(&added);
        Ok(frames)
    }

    /// This computer's id, if it is still a member.
    fn member_id(&self) -> Result<PrincipalId, VaultError> {
        let id = self.device.id();
        let is_member = self.graph.membership().is_member(&id);
        is_member.then_some(id).ok_or(VaultError::NotMember)
    }

    /// Writes one or more data frames holding `ops` in order. Operations that must
    /// stay together (one folder deletion) are passed in one call and stay in one
    /// frame when they fit. Creates a clean epoch first when none is usable.
    pub fn apply(&mut self, ops: Vec<Op>, now_ms: u64) -> Result<Vec<Frame>, VaultError> {
        self.member_id()?;
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let mut draft = Draft::new(&self.graph, &self.device, now_ms)?;
        let membership = self.graph.membership();
        let mut created = None;
        let key = match usable_epoch(membership, &self.epochs) {
            Some(key) => key,
            None => {
                let recovery = membership.current_recovery().id();
                let (key, sealed) = new_epoch(&audience(membership), recovery)?;
                let op = MemberOp::Epoch {
                    epoch: key.id(),
                    sealed,
                };
                draft.member(&op, &self.device)?;
                created = Some(key.clone());
                key
            }
        };
        draft.data_split(&ops, &key, &self.device)?;
        self.commit(draft, created)
    }

    /// Adds received frames, picks up new epoch keys and refolds.
    pub fn receive(&mut self, frames: Vec<Frame>) -> Received {
        let received = receive_into(&mut self.graph, frames);
        if !received.added.is_empty() {
            self.refresh(&received.added);
        }
        received
    }

    /// Hands out epoch keys that current computers or the recovery file lack.
    /// Empty when there is nothing to do.
    pub fn share_missing(&mut self, now_ms: u64) -> Result<Vec<Frame>, VaultError> {
        if self.member_id().is_err() {
            return Ok(Vec::new());
        }
        let membership = self.graph.membership();
        let to: BTreeMap<PrincipalId, [u8; 32]> = audience(membership).into_iter().collect();
        let sealed: Vec<SealedEpochKey> = membership
            .missing_shares()
            .into_iter()
            .filter_map(|(epoch, who)| {
                let key = self.epochs.get(&epoch)?;
                SealedEpochKey::seal(key, who, to.get(&who)?).ok()
            })
            .collect();
        if sealed.is_empty() {
            return Ok(Vec::new());
        }
        let mut draft = Draft::new(&self.graph, &self.device, now_ms)?;
        draft.shares(&sealed, &self.device)?;
        self.commit(draft, None)
    }

    /// `Add` for a new computer, then a data frame with its name.
    pub fn add_device(
        &mut self,
        pubs: DevicePubs,
        name: &str,
        now_ms: u64,
    ) -> Result<Vec<Frame>, VaultError> {
        self.member_id()?;
        let id = pubs.id();
        let membership = self.graph.membership();
        if membership.removed.contains(&id) {
            return Err(VaultError::DeviceRemoved);
        }
        let mut sealed = seal_all(self.epochs.values(), id, &pubs.kem)?;
        let rest = sealed.split_off(sealed.len().min(SEALED_PER_FRAME));
        let mut draft = Draft::new(&self.graph, &self.device, now_ms)?;
        let add = MemberOp::Add {
            device: pubs,
            sealed,
        };
        draft.member(&add, &self.device)?;
        draft.shares(&rest, &self.device)?;

        // A clean epoch stays clean when its holders gain a member.
        let mut created = None;
        let key = match usable_epoch(membership, &self.epochs) {
            Some(key) => key,
            None => {
                let mut to = audience(membership);
                to.push((id, pubs.kem));
                let recovery = membership.current_recovery().id();
                let (key, sealed) = new_epoch(&to, recovery)?;
                let op = MemberOp::Epoch {
                    epoch: key.id(),
                    sealed,
                };
                draft.member(&op, &self.device)?;
                created = Some(key.clone());
                key
            }
        };
        draft.data(&[device_name_op(id, name)], &key, &self.device)?;
        self.commit(draft, created)
    }

    pub fn remove_device(
        &mut self,
        id: PrincipalId,
        now_ms: u64,
    ) -> Result<Vec<Frame>, VaultError> {
        let own = self.member_id()?;
        let membership = self.graph.membership();
        if !membership.is_member(&id) {
            return Err(VaultError::UnknownDevice);
        }
        let mut to = audience(membership);
        to.retain(|(who, _)| *who != id);
        let (key, sealed) = new_epoch(&to, membership.current_recovery().id())?;
        let mut draft = Draft::new(&self.graph, &self.device, now_ms)?;
        let op = MemberOp::Remove {
            device: id,
            epoch: key.id(),
            sealed,
        };
        draft.member(&op, &self.device)?;
        // Removing itself, this computer keeps no key to what comes after.
        self.commit(draft, (id != own).then_some(key))
    }

    /// Replaces the recovery file. With `old`, the old file is retired fully.
    pub fn rotate_recovery(
        &mut self,
        new: &RecoverySecret,
        old: Option<&RecoverySecret>,
        now_ms: u64,
    ) -> Result<Vec<Frame>, VaultError> {
        self.member_id()?;
        let new = new.keys();
        let new_id = new.id();
        let membership = self.graph.membership();
        let in_stack = |id| membership.recovery.iter().any(|k| k.id() == id);
        // A secret that co-signed its own retirement never counts again, so a
        // file holding it would be useless.
        let retired = member_ops(&self.graph, self.graph.ordered()).any(
            |op| matches!(op, MemberOp::RotateRecovery { cosign: Some(c), .. } if c.old == new_id),
        );
        if in_stack(new_id) || retired {
            return Err(VaultError::RecoveryReplaced);
        }
        let cosign = match old {
            Some(old) => {
                let old = old.keys();
                if !in_stack(old.id()) {
                    return Err(refused_recovery(&self.graph, old.id()));
                }
                Some(Cosign::sign(self.graph.vault_id(), &old, new_id))
            }
            None => None,
        };
        let mut to: Vec<(PrincipalId, [u8; 32])> = membership
            .members
            .iter()
            .map(|(id, device)| (*id, device.kem))
            .collect();
        to.push((new_id, new.kem_pub()));
        let (key, mut sealed) = new_epoch(&to, new_id)?;
        // The new file must read everything saved before it, too.
        sealed.extend(seal_all(self.epochs.values(), new_id, &new.kem_pub())?);
        let rest = sealed.split_off(sealed.len().min(SEALED_PER_FRAME));

        let mut draft = Draft::new(&self.graph, &self.device, now_ms)?;
        let op = MemberOp::RotateRecovery {
            recovery: new.pubs(),
            epoch: key.id(),
            sealed,
            cosign,
        };
        draft.member(&op, &self.device)?;
        draft.shares(&rest, &self.device)?;
        self.commit(draft, Some(key))
    }

    /// Lost every computer: the recovery file signs `Add` for this new computer.
    /// Fails with `RecoveryReplaced` when the file is no longer current.
    ///
    /// Computers that removed each other at the same time can leave the current
    /// file unable to add anything. A `Reset` to the same members and this one
    /// then follows the `Add`.
    pub fn recover(
        mut graph: Graph,
        recovery: &RecoverySecret,
        device: DeviceKeys,
        device_name: &str,
        now_ms: u64,
    ) -> Result<(Self, Vec<Frame>), VaultError> {
        let recovery = recovery.keys();
        let membership = graph.membership();
        if membership.current_recovery().id() != recovery.id() {
            return Err(refused_recovery(&graph, recovery.id()));
        }
        let pubs = device.pubs();
        let id = pubs.id();
        if membership.removed.contains(&id) {
            return Err(VaultError::DeviceRemoved);
        }
        let mut keys = BTreeMap::new();
        harvest(&graph, graph.ordered(), &recovery, &mut keys);

        let mut sealed = seal_all(keys.values(), id, &pubs.kem)?;
        let rest = sealed.split_off(sealed.len().min(SEALED_PER_FRAME));
        let mut draft = Draft::new(&graph, &recovery, now_ms)?;
        let add = MemberOp::Add {
            device: pubs,
            sealed,
        };
        draft.member(&add, &recovery)?;
        draft.shares(&rest, &recovery)?;
        let mut frames = draft.commit(&mut graph)?;

        let membership = graph.membership();
        let usable = if membership.is_member(&id) {
            usable_epoch(membership, &keys)
        } else {
            let mut members = membership.members.clone();
            members.insert(id, pubs);
            let (reset, key) = write_reset(&mut graph, &recovery, members, &keys, now_ms)?;
            frames.extend(reset);
            Some(key)
        };
        let mut draft = Draft::new(&graph, &device, now_ms)?;
        let key = match usable {
            Some(key) => key,
            None => {
                let membership = graph.membership();
                let recovery = membership.current_recovery().id();
                let (key, sealed) = new_epoch(&audience(membership), recovery)?;
                let op = MemberOp::Epoch {
                    epoch: key.id(),
                    sealed,
                };
                draft.member(&op, &device)?;
                key
            }
        };
        draft.data(&[device_name_op(id, device_name)], &key, &device)?;
        frames.extend(draft.commit(&mut graph)?);
        Ok((Self::open(graph, device), frames))
    }

    /// "Take back control": the recovery file signs `Reset` with this computer and
    /// `keep` as the only members. `known` are epoch keys this computer already
    /// has, needed when the file is an older one. `device` must be a new identity
    /// if this computer was removed.
    pub fn take_back_control(
        mut graph: Graph,
        recovery: &RecoverySecret,
        known: BTreeMap<EpochId, EpochKey>,
        device: DeviceKeys,
        device_name: &str,
        keep: &[PrincipalId],
        now_ms: u64,
    ) -> Result<(Self, Vec<Frame>), VaultError> {
        let recovery = recovery.keys();
        let signer = recovery.id();
        let membership = graph.membership();
        if !membership.recovery.iter().any(|k| k.id() == signer) {
            return Err(refused_recovery(&graph, signer));
        }
        let pubs = device.pubs();
        let id = pubs.id();
        if membership.removed.contains(&id) {
            return Err(VaultError::DeviceRemoved);
        }
        let mut members = BTreeMap::from([(id, pubs)]);
        for who in keep {
            if *who != id {
                let device = membership.members.get(who);
                members.insert(*who, *device.ok_or(VaultError::UnknownDevice)?);
            }
        }

        let mut keys = known;
        harvest(&graph, graph.ordered(), &recovery, &mut keys);
        harvest(&graph, graph.ordered(), &device, &mut keys);

        let (mut frames, key) = write_reset(&mut graph, &recovery, members, &keys, now_ms)?;
        let mut draft = Draft::new(&graph, &device, now_ms)?;
        draft.data(&[device_name_op(id, device_name)], &key, &device)?;
        frames.extend(draft.commit(&mut graph)?);

        let mut vault = Self::open(graph, device);
        vault.keep_keys(keys.into_values());
        Ok((vault, frames))
    }

    /// Adds keys known from elsewhere that no frame seals to this computer.
    fn keep_keys(&mut self, keys: impl IntoIterator<Item = EpochKey>) {
        for key in keys {
            self.epochs.entry(key.id()).or_insert(key);
        }
        self.refresh(&[]);
    }

    /// The epoch keys this computer holds, for `take_back_control`.
    pub fn epoch_keys(&self) -> &BTreeMap<EpochId, EpochKey> {
        &self.epochs
    }
}

#[cfg(test)]
mod tests;
