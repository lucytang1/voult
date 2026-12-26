//! The pure half of a round (DESIGN section 5): from the listing, what is known
//! about each pack and the frames held, what to fetch, upload and merge.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use voult_core::FrameHash;
use voult_core::frame::Frame;
use voult_core::pack::MAX_PACK;

use super::{RemoteFile, pack_name};

/// Packs read in one round. The rest wait for the next one: a pack is never
/// passed over for good, or a flood could hide every newer one.
pub(super) const MAX_PACKS: usize = 10_000;
/// More packs of our own than this and they are merged.
pub(super) const MERGE_ABOVE: usize = 50;
/// How often a pack is read again because the engine did not keep its frames.
const MAX_READS: u8 = 8;
const MAX_STATE: usize = 64 * 1024 * 1024;
/// Hashes remembered before copies of what is already listed are left out.
const MAX_HASHES: usize = 1 << 18;
/// Missing parents remembered per pack.
const MAX_WANTS: usize = 8;
/// Waits between tries of a file that keeps failing to download.
pub(super) const RETRY_FIRST: Duration = Duration::from_secs(5);
pub(super) const RETRY_MAX: Duration = Duration::from_secs(900);

/// What is remembered between rounds. Losing it costs downloads, nothing else.
/// Holds only hashes: of file ids and of frames.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Knowledge {
    packs: BTreeMap<[u8; 32], Pack>,
    /// Frames that no pack had in the previous round and that we left to their
    /// author to upload.
    missed: BTreeSet<FrameHash>,
    #[serde(skip)]
    warned: bool,
    /// Entries in all `frames`, and all of them once that is too many.
    #[serde(skip)]
    total: usize,
    #[serde(skip)]
    index: Option<HashSet<FrameHash>>,
    /// Listed files that did not download: how often in a row, and when to
    /// try again. Not kept across a restart, which is a fair time to retry.
    #[serde(skip)]
    failing: BTreeMap<[u8; 32], (u8, Instant)>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Pack {
    /// Only frames the engine held: what it refuses must not take memory.
    frames: Vec<FrameHash>,
    /// The engine did not keep them all.
    dropped: bool,
    /// Parents of those that nothing held yet.
    wants: Vec<FrameHash>,
    reads: u8,
    stale: bool,
    /// Size and time of the file as first listed after it was read or written.
    stamp: Option<(u64, Option<u64>)>,
}

fn key(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

pub(super) struct Seen {
    /// The packs of this vault that count.
    pub packs: Vec<RemoteFile>,
    pub fetch: Vec<RemoteFile>,
    /// More to read than one round takes.
    pub more: bool,
    /// To be warned about, the first time only.
    pub ignored: usize,
}

/// A frame found in a pack.
pub(super) struct Found {
    pub hash: FrameHash,
    pub parents: Vec<FrameHash>,
}

impl From<&Frame> for Found {
    fn from(frame: &Frame) -> Self {
        Self {
            hash: frame.hash(),
            parents: frame.header().parents.clone(),
        }
    }
}

impl Knowledge {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    pub fn decode(bytes: &[u8]) -> Self {
        (bytes.len() <= MAX_STATE)
            .then(|| postcard::from_bytes(bytes).ok())
            .flatten()
            .unwrap_or_default()
    }

    /// Forgets packs that are gone and says what to read.
    pub(super) fn see(&mut self, listing: &[RemoteFile], vault_tag: &str) -> Seen {
        let mut packs = Vec::new();
        let mut fetch = Vec::new();
        // Unread packs, by device.
        let mut unread: BTreeMap<&str, VecDeque<&RemoteFile>> = BTreeMap::new();
        let mut oversized = 0;
        let now_here = Instant::now();
        for file in listing {
            let Some((vault, device)) = pack_name(&file.name) else {
                continue;
            };
            if vault != vault_tag {
                continue;
            }
            if file.size > MAX_PACK as u64 {
                oversized += 1;
                continue;
            }
            packs.push(file.clone());
            let deferred = self
                .failing
                .get(&key(&file.id))
                .is_some_and(|(_, at)| *at > now_here);
            let now = (file.size, file.modified);
            match self.packs.get_mut(&key(&file.id)) {
                // Written over under the same id: what we knew of it is void.
                Some(pack) if pack.stamp.is_some_and(|then| then != now) => {
                    *pack = Pack {
                        stale: true,
                        stamp: Some(now),
                        ..Pack::default()
                    };
                    if !deferred {
                        fetch.push(file.clone());
                    }
                }
                Some(pack) => {
                    pack.stamp = Some(now);
                    if pack.stale && !deferred {
                        fetch.push(file.clone());
                    }
                }
                None if !deferred => unread.entry(device).or_default().push_back(file),
                None => {}
            }
        }
        // Devices take turns, so one that floods cannot hold up the others.
        while !unread.is_empty() {
            unread.retain(|_, files| {
                fetch.extend(files.pop_front().cloned());
                !files.is_empty()
            });
        }
        let more = fetch.len() > MAX_PACKS;
        fetch.truncate(MAX_PACKS);

        let listed: HashSet<_> = packs.iter().map(|f| key(&f.id)).collect();
        self.packs.retain(|id, _| listed.contains(id));
        self.failing.retain(|id, _| listed.contains(id));
        self.total = self.packs.values().map(|p| p.frames.len()).sum();
        self.index = None;

        let surplus = oversized + packs.len().saturating_sub(MAX_PACKS);
        let ignored = if self.warned { 0 } else { surplus };
        self.warned = surplus > 0;
        Seen {
            packs,
            fetch,
            more,
            ignored,
        }
    }

    /// Remembers a pack that was read, given what the engine holds afterwards.
    /// One that does not decode has no frames.
    pub(super) fn read(&mut self, id: &str, found: &[Found], held: &HashSet<FrameHash>) {
        self.failing.remove(&key(id));
        let inside: HashSet<FrameHash> = found.iter().map(|f| f.hash).collect();
        let mut frames: Vec<FrameHash> = inside
            .iter()
            .filter(|h| held.contains(h))
            .copied()
            .collect();
        let dropped = frames.len() < inside.len();
        let mut wants: Vec<FrameHash> = found
            .iter()
            .filter(|f| !held.contains(&f.hash))
            .flat_map(|f| &f.parents)
            .filter(|p| !held.contains(p) && !inside.contains(p))
            .copied()
            .collect();
        wants.sort_unstable();
        wants.dedup();
        wants.truncate(MAX_WANTS);
        // Copies of a large pack must not take memory without end. Forgetting
        // that one holds a frame costs at most an upload of it.
        if self.total + frames.len() > MAX_HASHES {
            let index = self.index.get_or_insert_with(|| {
                self.packs
                    .values()
                    .flat_map(|p| &p.frames)
                    .copied()
                    .collect()
            });
            frames.retain(|h| index.insert(*h));
        }
        self.store(id, frames, dropped, wants);
    }

    /// Remembers a pack we wrote: all of it, whatever else holds the same.
    pub(super) fn wrote(&mut self, id: &str, frames: Vec<FrameHash>) {
        self.store(id, frames, false, Vec::new());
    }

    fn store(&mut self, id: &str, frames: Vec<FrameHash>, dropped: bool, wants: Vec<FrameHash>) {
        self.total += frames.len();
        let pack = self.packs.entry(key(id)).or_default();
        pack.frames = frames;
        pack.dropped = dropped;
        pack.wants = wants;
        pack.reads = pack.reads.saturating_add(1);
        pack.stale = false;
        pack.stamp = None;
    }

    /// A listed file did not download. The first time it is tried again at
    /// once, since a merge or a passing fault looks like this too, and then
    /// ever more rarely. Says whether it has now failed twice.
    pub(super) fn failed(&mut self, id: &str) -> bool {
        let entry = self.failing.entry(key(id)).or_insert((0, Instant::now()));
        entry.0 = entry.0.saturating_add(1);
        let wait = match entry.0 {
            1 => Duration::ZERO,
            n => RETRY_FIRST
                .saturating_mul(1 << (n - 2).min(16))
                .min(RETRY_MAX),
        };
        entry.1 = Instant::now() + wait;
        entry.0 == 2
    }

    /// How many listed files could not be downloaded, and in how long the
    /// first of them is due again.
    pub(super) fn failing(&self) -> (usize, Option<Duration>) {
        let now = Instant::now();
        let next = self.failing.values().map(|(_, at)| *at).min();
        (
            self.failing.len(),
            next.map(|at| at.saturating_duration_since(now)),
        )
    }

    pub(super) fn forget(&mut self, id: &str) {
        self.packs.remove(&key(id));
    }

    pub(super) fn frames(&self, id: &str) -> Option<&[FrameHash]> {
        self.packs.get(&key(id)).map(|p| p.frames.as_slice())
    }

    /// Frames held that no listed pack contains.
    pub(super) fn unlisted(&self, held: &HashSet<FrameHash>) -> Vec<FrameHash> {
        let listed: HashSet<&FrameHash> = self.packs.values().flat_map(|p| &p.frames).collect();
        held.iter()
            .filter(|h| !listed.contains(h))
            .copied()
            .collect()
    }

    /// Of the unlisted frames, says which to upload now: our own at once, other
    /// computers' only if they were missing last time as well.
    pub(super) fn choose(&mut self, unlisted: &[(FrameHash, bool)]) -> HashSet<FrameHash> {
        let now: HashSet<FrameHash> = unlisted
            .iter()
            .filter(|(hash, own)| *own || self.missed.contains(hash))
            .map(|(hash, _)| *hash)
            .collect();
        self.missed = unlisted
            .iter()
            .filter(|(hash, _)| !now.contains(hash))
            .map(|(hash, _)| *hash)
            .collect();
        now
    }

    /// Our packs to replace with a merged set, if there are too many. Only small
    /// ones read as they are now, with all frames held: full packs would not get
    /// fewer, and what we have not read or cannot write again we must not delete.
    pub(super) fn merge(
        &self,
        packs: &[RemoteFile],
        device_tag: &str,
        held: &HashSet<FrameHash>,
    ) -> Vec<RemoteFile> {
        let own: Vec<_> = packs
            .iter()
            .filter(|f| pack_name(&f.name).is_some_and(|(_, d)| d == device_tag))
            .collect();
        if own.len() <= MERGE_ABOVE {
            return Vec::new();
        }
        let mergeable: Vec<RemoteFile> = own
            .into_iter()
            .filter(|f| f.size < MAX_PACK as u64 / 2)
            .filter(|f| {
                self.packs.get(&key(&f.id)).is_some_and(|p| {
                    !p.stale && !p.dropped && p.frames.iter().all(|h| held.contains(h))
                })
            })
            .cloned()
            .collect();
        if mergeable.len() < 2 {
            Vec::new()
        } else {
            mergeable
        }
    }

    /// Says which packs, holding frames the engine did not keep (too many
    /// waiting for parents), to read again, and whether there are any. A few
    /// times after news, and always once a parent they lacked is here: each
    /// such read uses one up, so junk cannot make this go on.
    pub(super) fn retry(&mut self, held: &HashSet<FrameHash>, news: bool) -> bool {
        let mut any = false;
        for pack in self.packs.values_mut() {
            if pack.dropped
                && ((news && pack.reads < MAX_READS) || pack.wants.iter().any(|h| held.contains(h)))
            {
                pack.stale = true;
                any = true;
            }
        }
        any
    }
}
