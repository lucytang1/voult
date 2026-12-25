//! Simulated computers for property tests, here and in other crates.
//!
//! Each computer is a real [`Vault`] with its own graph and keys. [`Sim`] makes
//! them edit, change the membership and exchange frames in any order. Panics on
//! anything that must not happen, since it only runs in tests.
//!
//! A seed fixes every choice made here. Under [`seeded`] it fixes keys and
//! nonces too, so a failing case replays byte for byte.

pub mod flood;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use crate::crypto::{DeviceKeys, PasswordRecord, Principal, RecoverySecret};
use crate::fold::{COPY_MARK, copy_id};
use crate::frame::{Frame, FrameKind};
use crate::graph::{Counting, Graph};
use crate::ids::{FolderId, FrameHash, ItemId, PrincipalId};
use crate::items;
use crate::member::Membership;
use crate::ops::{self, Op, Secret, Value};
use crate::vault::{Vault, VaultError};

/// SplitMix64. Good enough to choose test actions.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Below `n`; zero when `n` is zero.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
    /// True `percent` times in a hundred.
    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    pub fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        from.get(self.below(from.len())).copied()
    }
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

thread_local! {
    static RANDOMNESS: RefCell<Option<Rng>> = const { RefCell::new(None) };
}

/// Runs `work` with every random byte this thread draws in this crate taken from
/// `seed`. For tests: keys made this way are no secret.
pub fn seeded<T>(seed: u64, work: impl FnOnce() -> T) -> T {
    /// Puts the previous source back, also when `work` panics.
    struct Restore(Option<Rng>);
    impl Drop for Restore {
        fn drop(&mut self) {
            RANDOMNESS.set(self.0.take());
        }
    }
    let _restore = Restore(RANDOMNESS.replace(Some(Rng::new(seed))));
    work()
}

/// Fills `out` when this thread is [`seeded`].
pub(crate) fn fill_seeded(out: &mut [u8]) -> bool {
    RANDOMNESS.with_borrow_mut(|source| {
        let Some(rng) = source else { return false };
        for chunk in out.chunks_mut(8) {
            let bytes = rng.next_u64().to_le_bytes();
            chunk.iter_mut().zip(bytes).for_each(|(out, b)| *out = b);
        }
        true
    })
}

/// The `n`th computer identity. The same number gives the same keys.
pub fn identity(n: u32) -> DeviceKeys {
    let key = |role: u8| {
        let mut out = [role; 32];
        out[..4].copy_from_slice(&n.to_le_bytes());
        out
    };
    DeviceKeys::from_bytes(key(1), key(2), key(3))
}

/// The `n`th recovery secret.
pub fn recovery_secret(n: u32) -> RecoverySecret {
    let mut out = [0x5a; 20];
    out[..4].copy_from_slice(&n.to_le_bytes());
    RecoverySecret::from_bytes(out)
}

/// A password record that costs nothing to make; one of two different ones.
pub fn password(n: usize) -> PasswordRecord {
    static RECORDS: OnceLock<[PasswordRecord; 2]> = OnceLock::new();
    // Seeded on their own: whichever case comes first makes them for all.
    let records = RECORDS.get_or_init(|| {
        seeded(0, || {
            [
                PasswordRecord::cheap("first"),
                PasswordRecord::cheap("second"),
            ]
        })
    });
    records[n % 2].clone()
}

/// A second graph holding the same frames.
pub fn copy_graph(graph: &Graph) -> Graph {
    let mut frames = graph.ordered().iter().filter_map(|h| graph.get(h)).cloned();
    let genesis = frames.next().expect("a graph has a genesis frame");
    let (copy, rejected) = Graph::load(genesis, frames.collect()).expect("genesis stays valid");
    assert!(rejected.is_empty(), "rejected on reload: {rejected:?}");
    copy
}

/// What [`Sim::step`] may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mix {
    /// Edits, delivery and key sharing.
    Edits,
    /// Also adding, removing, rotating the recovery file, resetting and recovering.
    Membership,
}

pub struct Computer {
    pub keys: DeviceKeys,
    pub id: PrincipalId,
    pub vault: Vault,
    /// Received frames that wait for their parents.
    pub pending: Vec<Frame>,
    /// The notes of 4.8, kept as the store keeps them: from
    /// [`Graph::to_note`] after every change.
    pub noted: HashSet<FrameHash>,
    pub shown: HashSet<FrameHash>,
    /// To check the export against, the obvious way: every data frame this
    /// computer ever counted and could read while it was a member, and every
    /// one that counted in the last view it held as one.
    pub seen: HashSet<FrameHash>,
    pub last: HashSet<FrameHash>,
}

impl Computer {
    /// A computer that starts with what `vault` holds. `disk` is the computer
    /// whose storage it takes over, if any ("Take back control").
    pub fn new(keys: DeviceKeys, vault: Vault, disk: Option<&Computer>) -> Self {
        let mut computer = Self {
            id: keys.id(),
            keys,
            vault,
            pending: Vec::new(),
            noted: disk.map(|d| d.noted.clone()).unwrap_or_default(),
            shown: disk.map(|d| d.shown.clone()).unwrap_or_default(),
            seen: disk.map(|d| d.seen.clone()).unwrap_or_default(),
            last: disk.map(|d| d.last.clone()).unwrap_or_default(),
        };
        let all = computer.vault.graph().ordered().to_vec();
        computer.note(&all);
        computer
    }

    /// Call after the log gained the frames `added`.
    pub fn note(&mut self, added: &[FrameHash]) {
        let graph = self.vault.graph();
        let Some(counting) = graph.to_note(self.id, added) else {
            return;
        };
        match counting {
            Counting::Added(hashes) => {
                self.noted.extend(&hashes);
                self.shown.extend(hashes);
            }
            Counting::All(hashes) => {
                self.noted.extend(&hashes);
                self.shown = hashes.into_iter().collect();
            }
        }
        let keys = self.vault.epoch_keys();
        let readable = |hash: &&FrameHash| {
            let epoch = graph.get(hash).and_then(|f| f.header().epoch);
            epoch.is_some_and(|e| keys.contains_key(&e))
        };
        let counts = graph.ordered().iter().filter(|h| graph.counts(h));
        self.last = counts.copied().collect();
        self.seen.extend(self.last.iter().filter(readable));
    }

    /// Checks what this computer would export (4.8). Everything in the last
    /// view it showed as a member is there unchanged, the rest is marked as a
    /// copy, and no value it ever showed is missing unless a noted write
    /// replaced or purged it. Returns the number of copies.
    pub fn check_export(&self, member: bool) -> usize {
        let export = self.vault.salvage(&self.noted, &self.shown);
        // The last view, folded with the keys held now: what was unreadable
        // then counted all the same.
        let view = self.vault.salvage(&self.last, &self.last);
        if member {
            assert!(view == *self.vault.state(), "the view is stale");
        }
        assert!(self.seen.is_subset(&self.noted), "shown but not noted");
        assert!(export.settings == view.settings, "settings changed");
        assert!(export.password.as_ref().map(|p| p.0) == view.password.as_ref().map(|p| p.0));
        for (id, name) in &view.folders {
            assert_eq!(export.folders.get(id), Some(name), "folder changed");
        }
        for (id, item) in &view.items {
            assert!(export.items.get(id) == Some(item), "changed: {id:?}");
        }
        let extra = || (export.items.iter()).filter(|(id, _)| !view.items.contains_key(id));
        for (id, item) in extra() {
            let title = item.text(items::TITLE);
            assert!(title.ends_with(COPY_MARK), "an unmarked copy: {id:?}");
        }

        // Every write of every noted frame that can be read.
        let graph = self.vault.graph();
        let mut writes: Vec<Written> = Vec::new();
        for hash in graph.ordered().iter().filter(|h| self.noted.contains(h)) {
            let frame = graph.get(hash).expect("ordered");
            let epoch = frame.header().epoch.expect("a data frame");
            let Some(key) = self.vault.epoch_keys().get(&epoch) else {
                continue;
            };
            let plain = frame.open(key).expect("open");
            let ops = ops::decode(&plain).expect("decode");
            for (index, op) in ops.into_iter().enumerate() {
                match op {
                    Op::Set { item, field, value } => {
                        writes.push((*hash, index, item, Some((field, value))));
                    }
                    Op::Purge { item } => writes.push((*hash, index, item, None)),
                    _ => {}
                }
            }
        }
        let after = |b: &(FrameHash, usize), a: &(FrameHash, usize)| {
            if a.0 == b.0 {
                b.1 > a.1
            } else {
                graph.is_ancestor(&a.0, &b.0)
            }
        };
        for (frame, index, item, write) in &writes {
            let Some((field, value)) = write else {
                continue;
            };
            let empty = matches!(value, Value::Empty);
            if empty || !self.seen.contains(frame) {
                continue;
            }
            // In the item itself or in one of its copies.
            let held = std::iter::once(*item)
                .chain((0..self.noted.len()).map_while(|n| {
                    let id = copy_id(*item, n);
                    export.items.contains_key(&id).then_some(id)
                }))
                .filter_map(|id| export.items.get(&id)?.fields.get(field))
                .any(|f| {
                    let rivals = f.rivals.iter().map(|&r| &f.writes[r]);
                    (f.writes[..1].iter().chain(rivals))
                        .any(|w| w.value == *value || marked(&w.value, value))
                });
            let replaced = writes.iter().any(|(f, i, other, w)| {
                let same = w.as_ref().is_none_or(|(name, _)| name == field);
                other == item && same && after(&(*f, *i), &(*frame, *index))
            });
            assert!(held || replaced, "lost {field} of {item:?}");
        }
        extra().count()
    }
}

/// Whether `held` is the title `value` as a copy shows it.
fn marked(held: &Value, value: &Value) -> bool {
    matches!((held, value), (Value::Text(held), Value::Text(title))
        if *held == format!("{title} {COPY_MARK}"))
}

/// A `Set` (with field and value) or a `Purge`, and where it is.
type Written = (FrameHash, usize, ItemId, Option<(String, Value)>);

/// Most computers a run ever creates.
const MAX_COMPUTERS: usize = 8;
const ITEMS: usize = 4;
const FOLDERS: usize = 2;

pub struct Sim {
    pub rng: Rng,
    pub computers: Vec<Computer>,
    /// Every frame ever written, in the order written.
    pub frames: Vec<Frame>,
    /// The membership its writer saw once a frame was written. For every frame
    /// but the middle of a batch this is the view of its ancestors and itself.
    pub views: HashMap<FrameHash, Arc<Membership>>,
    /// Every recovery file made, oldest first.
    pub secrets: Vec<RecoverySecret>,
    clock: u64,
    identities: u32,
}

impl Sim {
    /// A vault on `computers` computers that have all seen the same frames.
    pub fn new(seed: u64, computers: usize) -> Self {
        let keys = identity(0);
        let secret = recovery_secret(0);
        let (vault, frames) =
            Vault::create("Test", "c0", password(0), &secret, keys.clone(), 1).expect("create");
        let mut sim = Self {
            rng: Rng::new(seed),
            computers: vec![Computer::new(keys, vault, None)],
            frames: Vec::new(),
            views: HashMap::new(),
            secrets: vec![secret],
            clock: 1,
            identities: 1,
        };
        sim.record(0, frames);
        for _ in 1..computers {
            sim.add(0).expect("adding to a fresh vault");
        }
        sim.full_exchange();
        sim
    }

    fn now(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    fn next_identity(&mut self) -> DeviceKeys {
        let keys = identity(self.identities);
        self.identities += 1;
        keys
    }

    /// Notes the frames computer `by` just wrote.
    pub fn record(&mut self, by: usize, frames: Vec<Frame>) {
        let written: Vec<FrameHash> = frames.iter().map(Frame::hash).collect();
        self.computers[by].note(&written);
        let view = Arc::new(self.computers[by].vault.graph().membership().clone());
        for frame in frames {
            self.views.insert(frame.hash(), Arc::clone(&view));
            self.frames.push(frame);
        }
    }

    pub fn is_member(&self, c: usize) -> bool {
        let computer = &self.computers[c];
        computer.vault.graph().membership().is_member(&computer.id)
    }

    /// Computers that believe they are members.
    pub fn members(&self) -> Vec<usize> {
        (0..self.computers.len())
            .filter(|&c| self.is_member(c))
            .collect()
    }

    /// Writes `ops` on computer `c`.
    pub fn apply(&mut self, c: usize, ops: Vec<Op>) {
        let now = self.now();
        let frames = self.computers[c].vault.apply(ops, now).expect("apply");
        self.record(c, frames);
    }

    pub fn item(&self, n: usize) -> ItemId {
        ItemId([n as u8 + 1; 16])
    }

    pub fn folder(&self, n: usize) -> FolderId {
        FolderId([n as u8 + 1; 16])
    }

    /// One random local change on computer `c`, a member.
    pub fn edit(&mut self, c: usize) {
        let item = self.rng.below(ITEMS);
        let item = self.item(item);
        let folder = self.rng.below(FOLDERS);
        let folder = self.folder(folder);
        let few = self.rng.below(3);
        let set = |field: &str, value: Value| Op::Set {
            item,
            field: field.to_owned(),
            value,
        };
        let ops = match self.rng.below(14) {
            0 | 1 => vec![set(items::TITLE, Value::Text(format!("title {few}")))],
            2 | 3 => vec![set(
                items::PASSWORD,
                Value::Secret(Secret::new(format!("pw {few}"))),
            )],
            4 => vec![set(items::FOLDER, Value::Text(folder.to_string()))],
            5 => vec![
                set(items::TITLE, Value::Text("new".to_owned())),
                set(items::PASSWORD, Value::Secret(Secret::new("new"))),
                set(items::PASSWORD, Value::Secret(Secret::new("newer"))),
            ],
            6 => vec![Op::Trash { item }],
            7 => vec![Op::Restore { item }],
            8 => vec![Op::Purge { item }],
            9 => vec![Op::FolderSet {
                folder,
                name: format!("folder {few}"),
            }],
            10 => {
                // As the app deletes a folder: its items go in the same frame.
                let state = self.computers[c].vault.state();
                let mut ops = vec![Op::FolderTrash { folder }];
                ops.extend(
                    state
                        .items
                        .iter()
                        .filter(|(_, i)| state.folder_of(i) == Some(folder))
                        .map(|(id, _)| Op::Trash { item: *id }),
                );
                ops
            }
            11 => vec![Op::VaultSet {
                key: "name".to_owned(),
                value: Value::Text(format!("vault {few}")),
            }],
            12 => vec![Op::PasswordSet(password(few))],
            _ => vec![set(items::NOTES, Value::Empty)],
        };
        self.apply(c, ops);
    }

    /// Gives computer `c` these frames, together with those it still waits with.
    pub fn deliver(&mut self, c: usize, mut frames: Vec<Frame>) {
        let computer = &mut self.computers[c];
        frames.append(&mut computer.pending);
        let received = computer.vault.receive(frames);
        assert!(
            received.rejected.is_empty(),
            "rejected: {:?}",
            received.rejected
        );
        computer.pending = received.waiting.into_iter().map(|(f, _)| f).collect();
        computer.note(&received.added);
    }

    /// An unreliable link: some of what `to` lacks arrives, shuffled, some twice.
    pub fn sync(&mut self, from: usize, to: usize) {
        let mut batch = Vec::new();
        let source = self.computers[from].vault.graph();
        let target = self.computers[to].vault.graph();
        for hash in source.ordered() {
            let new = !target.contains(hash);
            let Some(frame) = source.get(hash) else {
                continue;
            };
            if self.rng.chance(if new { 85 } else { 5 }) {
                batch.push(frame.clone());
                if self.rng.chance(10) {
                    batch.push(frame.clone());
                }
            }
        }
        self.rng.shuffle(&mut batch);
        self.deliver(to, batch);
    }

    /// Everything reaches everybody, in any order, and missing keys are shared
    /// until there is nothing left to do.
    pub fn full_exchange(&mut self) {
        loop {
            for c in 0..self.computers.len() {
                let graph = self.computers[c].vault.graph();
                let mut batch = Vec::new();
                for frame in &self.frames {
                    if !graph.contains(&frame.hash()) || self.rng.chance(3) {
                        batch.push(frame.clone());
                    }
                }
                self.rng.shuffle(&mut batch);
                self.deliver(c, batch);
                assert!(self.computers[c].pending.is_empty(), "frames left waiting");
            }
            let before = self.frames.len();
            for c in 0..self.computers.len() {
                self.share(c);
            }
            if self.frames.len() == before {
                break;
            }
        }
    }

    pub fn share(&mut self, c: usize) {
        let now = self.now();
        let frames = self.computers[c].vault.share_missing(now).expect("share");
        self.record(c, frames);
    }

    /// Member `c` adds a new computer, which starts with a copy of `c`'s frames.
    pub fn add(&mut self, c: usize) -> Option<usize> {
        if self.computers.len() >= MAX_COMPUTERS || !self.is_member(c) {
            return None;
        }
        let keys = self.next_identity();
        let now = self.now();
        let name = format!("c{}", self.computers.len());
        let by = &mut self.computers[c].vault;
        let frames = by.add_device(keys.pubs(), &name, now).expect("add");
        let graph = copy_graph(by.graph());
        self.record(c, frames);
        let vault = Vault::open(graph, keys.clone());
        self.computers.push(Computer::new(keys, vault, None));
        Some(self.computers.len() - 1)
    }

    /// Member `c` removes a computer it lists as a member (possibly itself).
    pub fn remove(&mut self, c: usize, target: PrincipalId) {
        let now = self.now();
        let frames = self.computers[c]
            .vault
            .remove_device(target, now)
            .expect("remove");
        self.record(c, frames);
    }

    /// The recovery files that may sign for computer `c`'s view, oldest first.
    fn usable_secrets(&self, c: usize) -> Vec<usize> {
        let stack = &self.computers[c].vault.graph().membership().recovery;
        let ids: HashSet<PrincipalId> = stack.iter().map(|k| k.id()).collect();
        (0..self.secrets.len())
            .filter(|&i| ids.contains(&self.secrets[i].keys().id()))
            .collect()
    }

    /// The recovery file that is current once everything has arrived at `c`.
    pub fn current_secret(&self, c: usize) -> Option<&RecoverySecret> {
        let current = self.computers[c]
            .vault
            .graph()
            .membership()
            .current_recovery()?;
        let current = current.id();
        self.secrets.iter().find(|s| s.keys().id() == current)
    }

    /// Member `c` makes a new recovery file, co-signed by a usable old one or not.
    pub fn rotate(&mut self, c: usize, cosign: bool) {
        let old = if cosign {
            let usable = self.usable_secrets(c);
            self.rng.pick(&usable).map(|i| self.secrets[i].clone())
        } else {
            None
        };
        let new = recovery_secret(self.secrets.len() as u32);
        let now = self.now();
        let frames = self.computers[c]
            .vault
            .rotate_recovery(&new, old.as_ref(), now)
            .expect("rotate");
        self.secrets.push(new);
        self.record(c, frames);
    }

    /// "Take back control" on computer `c` with any file that may still sign. A
    /// removed computer comes back under a new identity. A file that concurrent
    /// rotations have retired is refused, and nothing happens.
    pub fn reset(&mut self, c: usize) {
        let usable = self.usable_secrets(c);
        let Some(secret) = self.rng.pick(&usable) else {
            return;
        };
        let secret = self.secrets[secret].clone();
        let vault = &self.computers[c].vault;
        let membership = vault.graph().membership();
        let removed = membership.removed.contains(&self.computers[c].id);
        if removed && self.computers.len() >= MAX_COMPUTERS {
            return;
        }
        let keep: Vec<PrincipalId> = membership
            .members
            .keys()
            .copied()
            .filter(|_| self.rng.chance(60))
            .collect();
        // This computer's old identity, and some removed ones.
        let history: Vec<PrincipalId> = (membership.removed.iter().copied())
            .filter(|_| self.rng.chance(30))
            .chain([self.computers[c].id])
            .collect();
        let keys = if removed {
            self.next_identity()
        } else {
            self.computers[c].keys.clone()
        };
        let now = self.now();
        let vault = &self.computers[c].vault;
        let written = Vault::take_back_control(
            copy_graph(vault.graph()),
            &secret,
            vault.epoch_keys().clone(),
            keys.clone(),
            "reset",
            &keep,
            &history,
            now,
        );
        let (vault, frames) = match written {
            Ok(written) => written,
            Err(VaultError::RecoveryReplaced | VaultError::CannotTakeBack) => return,
            Err(e) => panic!("take back control: {e}"),
        };
        let computer = Computer::new(keys, vault, Some(&self.computers[c]));
        let at = if removed {
            self.computers.push(computer);
            self.computers.len() - 1
        } else {
            self.computers[c] = computer;
            c
        };
        self.record(at, frames);
    }

    /// A new computer recovers from what computer `c` holds, as from a mailbox.
    pub fn recover(&mut self, c: usize) {
        if self.computers.len() >= MAX_COMPUTERS {
            return;
        }
        let Some(secret) = self.current_secret(c).cloned() else {
            return;
        };
        let keys = self.next_identity();
        let now = self.now();
        let graph = copy_graph(self.computers[c].vault.graph());
        let written = Vault::recover(graph, &secret, keys.clone(), "recovered", now);
        let (vault, frames) = match written {
            Ok(written) => written,
            Err(VaultError::RecoveryReplaced) => return,
            Err(e) => panic!("recover: {e}"),
        };
        self.computers.push(Computer::new(keys, vault, None));
        self.record(self.computers.len() - 1, frames);
    }

    /// One random action on a random computer.
    pub fn step(&mut self, mix: Mix) {
        let c = self.rng.below(self.computers.len());
        let other = self.rng.below(self.computers.len());
        let roll = self.rng.below(match mix {
            Mix::Edits => 70,
            Mix::Membership => 100,
        });
        let member = self.is_member(c);
        match roll {
            0..40 if member => self.edit(c),
            0..65 => self.sync(other, c),
            65..70 => self.share(c),
            70..78 => {
                self.add(c);
            }
            78..86 if member => {
                let membership = self.computers[c].vault.graph().membership();
                let ids: Vec<PrincipalId> = membership.members.keys().copied().collect();
                // Keeping at least one computer keeps the run going.
                if ids.len() > 1
                    && let Some(target) = self.rng.pick(&ids)
                {
                    self.remove(c, target);
                }
            }
            86..90 if member => self.rotate(c, false),
            90..94 if member => self.rotate(c, true),
            94..98 => self.reset(c),
            98.. => self.recover(c),
            // A computer that knows it was removed only listens.
            _ => self.sync(other, c),
        }
    }

    pub fn run(&mut self, steps: usize, mix: Mix) {
        for _ in 0..steps {
            self.step(mix);
        }
    }

    /// The data frames written so far.
    pub fn data_frames(&self) -> impl Iterator<Item = &Frame> {
        self.frames
            .iter()
            .filter(|f| f.header().kind == FrameKind::Data)
    }
}
