//! Turns counted data frames into the current vault. `DESIGN.md` section 6.

use std::collections::{BTreeMap, HashMap};

use crate::crypto::{EpochKey, PasswordRecord};
use crate::frame::{Frame, FrameKind};
use crate::graph::Graph;
use crate::ids::{EpochId, FolderId, FrameHash, ItemId, PrincipalId};
use crate::items::{FOLDER, PASSWORD};
use crate::ops::{self, Op, Value};

/// Decrypted operations by frame. Kept while unlocked, dropped (and wiped) on lock.
#[derive(Default)]
pub struct Opened {
    pub ops: HashMap<FrameHash, Vec<Op>>,
    /// Data frames that could not be read, with the epoch they need.
    pub unreadable: HashMap<FrameHash, EpochId>,
}

/// Below this many frames per core, threads cost more than they save.
const FRAMES_PER_THREAD: usize = 256;

impl Opened {
    /// Decrypts every data frame not opened yet, in parallel. Call again after new
    /// frames or new epoch keys arrive; only the missing ones are processed.
    pub fn update(&mut self, graph: &Graph, keys: &BTreeMap<EpochId, EpochKey>) {
        let mut jobs: Vec<(FrameHash, &Frame, &EpochKey)> = Vec::new();
        for hash in graph.ordered() {
            if self.ops.contains_key(hash) {
                continue;
            }
            let Some(frame) = graph.get(hash) else {
                continue;
            };
            let header = frame.header();
            let (FrameKind::Data, Some(epoch)) = (header.kind, header.epoch) else {
                continue;
            };
            match keys.get(&epoch) {
                Some(key) => jobs.push((*hash, frame, key)),
                None => {
                    self.unreadable.insert(*hash, epoch);
                }
            }
        }

        let threads = if jobs.len() < 2 * FRAMES_PER_THREAD {
            1
        } else {
            std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(jobs.len() / FRAMES_PER_THREAD)
        };
        let opened: Vec<(FrameHash, Vec<Op>)> = if threads <= 1 {
            jobs.iter().map(open_one).collect()
        } else {
            std::thread::scope(|scope| {
                let workers: Vec<_> = jobs
                    .chunks(jobs.len().div_ceil(threads))
                    .map(|chunk| {
                        scope.spawn(move || chunk.iter().map(open_one).collect::<Vec<_>>())
                    })
                    .collect();
                workers
                    .into_iter()
                    // A panic in a worker is a bug; do not fold a partial vault.
                    .flat_map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        };
        for (hash, ops) in opened {
            self.unreadable.remove(&hash);
            self.ops.insert(hash, ops);
        }
    }
}

/// A frame that the right key cannot open, or whose plaintext is not an operation
/// list, is broken for everybody who holds the key. It counts as empty rather
/// than as waiting for a key.
fn open_one((hash, frame, key): &(FrameHash, &Frame, &EpochKey)) -> (FrameHash, Vec<Op>) {
    let ops = frame
        .open(key)
        .ok()
        .and_then(|plain| ops::decode(&plain).ok())
        .unwrap_or_default();
    (*hash, ops)
}

/// One write to a field, as shown in history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub value: Value,
    pub frame: FrameHash,
    pub author: PrincipalId,
    pub created_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The current value, first; then older or losing ones in canonical order, newest first.
    pub writes: Vec<Write>,
    /// Concurrent values that differ from the current one (indexes into `writes`).
    pub rivals: Vec<usize>,
}

impl Field {
    pub fn value(&self) -> &Value {
        &self.writes[0].value
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub fields: BTreeMap<String, Field>,
    pub trashed: bool,
    pub created_ms: u64,
    pub modified_ms: u64,
    /// "Two versions": the password was changed differently at the same time.
    pub two_versions: bool,
}

/// The current vault. Equal frame sets give equal states.
#[derive(Clone, Default)]
pub struct State {
    pub items: BTreeMap<ItemId, Item>,
    pub folders: BTreeMap<FolderId, String>,
    pub settings: BTreeMap<String, Value>,
    pub password: Option<(FrameHash, PasswordRecord)>,
}

impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        // The frame hash commits to the password record it carries.
        self.items == other.items
            && self.folders == other.folders
            && self.settings == other.settings
            && self.password.as_ref().map(|p| p.0) == other.password.as_ref().map(|p| p.0)
    }
}

impl Eq for State {}

/// Where an operation sits: its frame and its index in the frame.
#[derive(Clone, Copy)]
struct Pos {
    frame: FrameHash,
    index: usize,
}

/// `a` supersedes `b`: `b`'s frame precedes `a`'s, or both are in one frame and
/// `a` comes later.
fn supersedes(graph: &Graph, a: Pos, b: Pos) -> bool {
    if a.frame == b.frame {
        a.index > b.index
    } else {
        graph.is_ancestor(&b.frame, &a.frame)
    }
}

/// The indexes of the entries that nothing in `list` supersedes, newest first.
/// `list` is in canonical order. Superseding is transitive, so comparing with the
/// tips found so far is enough.
fn tips<T>(graph: &Graph, list: &[T], pos: impl Fn(&T) -> Pos) -> Vec<usize> {
    let mut found: Vec<(usize, Pos)> = Vec::new();
    for (i, entry) in list.iter().enumerate().rev() {
        let p = pos(entry);
        if !found.iter().any(|&(_, tip)| supersedes(graph, tip, p)) {
            found.push((i, p));
        }
    }
    found.into_iter().map(|(i, _)| i).collect()
}

/// There is a remover, and every write tip is superseded by one.
fn covered(graph: &Graph, write_tips: &[Pos], removers: &[Pos]) -> bool {
    !removers.is_empty()
        && write_tips
            .iter()
            .all(|&w| removers.iter().any(|&r| supersedes(graph, r, w)))
}

fn tip_positions(graph: &Graph, writes: &[Pos]) -> Vec<Pos> {
    tips(graph, writes, |p| *p)
        .into_iter()
        .filter_map(|i| writes.get(i).copied())
        .collect()
}

struct FieldWrite<'a> {
    pos: Pos,
    value: &'a Value,
    author: PrincipalId,
    created_ms: u64,
}

#[derive(Default)]
struct ItemLog<'a> {
    fields: BTreeMap<&'a str, Vec<FieldWrite<'a>>>,
    /// Every `Set` and `Restore`.
    writes: Vec<Pos>,
    created_ms: Option<u64>,
    trashes: Vec<Pos>,
    purges: Vec<Pos>,
}

impl ItemLog<'_> {
    fn wrote(&mut self, pos: Pos, created_ms: u64) {
        self.writes.push(pos);
        self.created_ms = Some(self.created_ms.map_or(created_ms, |c| c.min(created_ms)));
    }

    fn finish(self, graph: &Graph) -> Option<Item> {
        // An item with no `Set` at all does not exist.
        if self.fields.is_empty() {
            return None;
        }
        let mut trashed = false;
        if !self.trashes.is_empty() || !self.purges.is_empty() {
            let write_tips = tip_positions(graph, &self.writes);
            if covered(graph, &write_tips, &self.purges) {
                return None;
            }
            trashed = covered(graph, &write_tips, &self.trashes);
        }
        let fields: BTreeMap<String, Field> = self
            .fields
            .into_iter()
            .map(|(name, writes)| (name.to_owned(), field(graph, &writes)))
            .collect();
        let modified_ms = fields
            .values()
            .filter_map(|f| f.writes.first().map(|w| w.created_ms))
            .max()
            .unwrap_or(0);
        let two_versions = fields.get(PASSWORD).is_some_and(|f| !f.rivals.is_empty());
        Some(Item {
            fields,
            trashed,
            created_ms: self.created_ms.unwrap_or(0),
            modified_ms,
            two_versions,
        })
    }
}

/// `writes` is in canonical order, so the last one is the current value.
fn field(graph: &Graph, writes: &[FieldWrite]) -> Field {
    let mut rivals = Vec::new();
    if let (Some(winner), true) = (writes.last(), writes.len() > 1) {
        let last = writes.len() - 1;
        rivals = tips(graph, writes, |w| w.pos)
            .into_iter()
            .filter(|&i| writes.get(i).is_some_and(|w| w.value != winner.value))
            // Positions in the newest-first list.
            .map(|i| last - i)
            .collect();
    }
    Field {
        writes: writes
            .iter()
            .rev()
            .map(|w| Write {
                value: w.value.clone(),
                frame: w.pos.frame,
                author: w.author,
                created_ms: w.created_ms,
            })
            .collect(),
        rivals,
    }
}

#[derive(Default)]
struct FolderLog<'a> {
    name: Option<&'a str>,
    writes: Vec<Pos>,
    trashes: Vec<Pos>,
}

impl State {
    pub fn fold(graph: &Graph, opened: &Opened) -> Self {
        let mut state = Self::default();
        let mut items: BTreeMap<ItemId, ItemLog> = BTreeMap::new();
        let mut folders: BTreeMap<FolderId, FolderLog> = BTreeMap::new();

        // Canonical order: whatever is seen last for a register is its value.
        for hash in graph.ordered() {
            let (Some(ops), Some(frame)) = (opened.ops.get(hash), graph.get(hash)) else {
                continue;
            };
            if !graph.counts(hash) {
                continue;
            }
            let header = frame.header();
            let created_ms = header.created_ms;
            for (index, op) in ops.iter().enumerate() {
                let pos = Pos {
                    frame: *hash,
                    index,
                };
                match op {
                    Op::Set { item, field, value } => {
                        let log = items.entry(*item).or_default();
                        log.wrote(pos, created_ms);
                        log.fields.entry(field).or_default().push(FieldWrite {
                            pos,
                            value,
                            author: header.author,
                            created_ms,
                        });
                    }
                    Op::Restore { item } => items.entry(*item).or_default().wrote(pos, created_ms),
                    Op::Trash { item } => items.entry(*item).or_default().trashes.push(pos),
                    Op::Purge { item } => items.entry(*item).or_default().purges.push(pos),
                    Op::FolderSet { folder, name } => {
                        let log = folders.entry(*folder).or_default();
                        log.name = Some(name);
                        log.writes.push(pos);
                    }
                    Op::FolderTrash { folder } => {
                        folders.entry(*folder).or_default().trashes.push(pos);
                    }
                    Op::VaultSet { key, value } => {
                        state.settings.insert(key.clone(), value.clone());
                    }
                    Op::PasswordSet(record) => state.password = Some((*hash, record.clone())),
                    Op::Unknown { .. } => {}
                }
            }
        }

        state.items = items
            .into_iter()
            .filter_map(|(id, log)| Some((id, log.finish(graph)?)))
            .collect();
        state.folders = folders
            .into_iter()
            .filter_map(|(id, log)| {
                let name = log.name?;
                let trashed = !log.trashes.is_empty()
                    && covered(graph, &tip_positions(graph, &log.writes), &log.trashes);
                (!trashed).then(|| (id, name.to_owned()))
            })
            .collect();
        state
    }

    /// The item's folder, or `None` (Unfiled) when it has none or it was deleted.
    pub fn folder_of(&self, item: &Item) -> Option<FolderId> {
        FolderId::from_hex(item.text(FOLDER)).filter(|id| self.folders.contains_key(id))
    }
}

#[cfg(test)]
mod tests;
