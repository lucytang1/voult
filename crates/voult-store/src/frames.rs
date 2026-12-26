//! Stored frames and the ones still waiting for their parents.

use std::collections::HashSet;

use rusqlite::{Connection, TransactionBehavior};
use voult_core::frame::Frame;
use voult_core::graph::Counting;
use voult_core::{FrameHash, VaultId};

use crate::{MAX_PENDING_BYTES_PER_PEER, MAX_PENDING_PER_PEER, Store, StoreError};

/// Adds frames inside the caller's transaction. Ones already stored are ignored;
/// all of them leave `pending`.
pub(crate) fn insert(db: &Connection, frames: &[Frame]) -> Result<(), StoreError> {
    let mut add = db.prepare("INSERT OR IGNORE INTO frames (hash, bytes) VALUES (?1, ?2)")?;
    let mut unpend = db.prepare("DELETE FROM pending WHERE hash = ?1")?;
    for frame in frames {
        add.execute((frame.hash().0, frame.bytes()))?;
        unpend.execute([frame.hash().0])?;
    }
    Ok(())
}

/// The notes of core DESIGN 4.8, as they are on disk.
#[derive(Default)]
pub(crate) struct Notes {
    pub(crate) noted: HashSet<FrameHash>,
    pub(crate) shown: HashSet<FrameHash>,
}

/// What a write changes in [`Notes`], to remember once it is committed.
#[derive(Default)]
pub(crate) struct Marked {
    marked: Vec<FrameHash>,
    cleared: Vec<FrameHash>,
}

impl Notes {
    pub(crate) fn read(db: &Connection) -> Result<Self, StoreError> {
        let read = |sql: &str| -> Result<HashSet<FrameHash>, StoreError> {
            let mut statement = db.prepare(sql)?;
            let rows = statement.query_map([], |row| row.get(0).map(FrameHash))?;
            Ok(rows.collect::<Result<_, _>>()?)
        };
        Ok(Self {
            noted: read("SELECT hash FROM frames WHERE noted")?,
            shown: read("SELECT hash FROM frames WHERE shown")?,
        })
    }

    /// Writes `counting` inside the caller's transaction, only the rows that
    /// change. Frames that are not stored are ignored.
    pub(crate) fn write(
        &self,
        db: &Connection,
        counting: Option<&Counting>,
    ) -> Result<Marked, StoreError> {
        let mut change = Marked::default();
        let hashes = match counting {
            None => return Ok(change),
            Some(Counting::Added(hashes)) => hashes,
            Some(Counting::All(hashes)) => {
                let now: HashSet<&FrameHash> = hashes.iter().collect();
                let gone = self.shown.iter().filter(|h| !now.contains(h));
                change.cleared = gone.copied().collect();
                hashes
            }
        };
        let mut mark = db.prepare("UPDATE frames SET noted = 1, shown = 1 WHERE hash = ?1")?;
        for hash in hashes {
            if !self.shown.contains(hash) && mark.execute([hash.0])? == 1 {
                change.marked.push(*hash);
            }
        }
        let mut clear = db.prepare("UPDATE frames SET shown = 0 WHERE hash = ?1")?;
        for hash in &change.cleared {
            clear.execute([hash.0])?;
        }
        Ok(change)
    }

    pub(crate) fn apply(&mut self, change: Marked) {
        for hash in change.cleared {
            self.shown.remove(&hash);
        }
        self.noted.extend(&change.marked);
        self.shown.extend(change.marked);
    }
}

/// Structure only: signatures and authors are for `Graph::load` to check.
fn parse_all(db: &Connection, sql: &str) -> Result<Vec<Frame>, StoreError> {
    let mut statement = db.prepare(sql)?;
    let mut rows = statement.query([])?;
    let mut frames = Vec::new();
    while let Some(row) = rows.next()? {
        let frame = Frame::parse(row.get(0)?)
            .map_err(|_| StoreError::Damaged("a stored frame cannot be read"))?;
        frames.push(frame);
    }
    Ok(frames)
}

impl Store {
    /// Genesis, then the rest in stored order.
    pub fn frames(&self) -> Result<(Frame, Vec<Frame>), StoreError> {
        let mut frames = parse_all(&self.db, "SELECT bytes FROM frames ORDER BY seq")?.into_iter();
        let vault_id = self.vault_id()?;
        let genesis = frames
            .next()
            .filter(|f| VaultId::from(f.hash()) == vault_id)
            .ok_or(StoreError::Damaged("the genesis frame is missing"))?;
        Ok((genesis, frames.collect()))
    }

    /// Ignores frames already stored, and removes them from `pending`.
    pub fn append(&mut self, frames: &[Frame]) -> Result<(), StoreError> {
        let staged = std::mem::take(&mut self.staged);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert(&tx, frames)?;
        let change = self.notes.write(&tx, staged.as_ref())?;
        tx.commit()?;
        self.notes.apply(change);
        Ok(())
    }

    /// Keeps the newest from each peer, up to the two limits. A frame already
    /// stored or already waiting is left as it is.
    pub fn put_pending(&mut self, peer: &str, frames: &[Frame]) -> Result<(), StoreError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut add = tx.prepare(
                "INSERT OR IGNORE INTO pending (hash, peer, bytes)
                 SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM frames WHERE hash = ?1)",
            )?;
            for frame in frames {
                add.execute((frame.hash().0, peer, frame.bytes()))?;
            }
        }
        // Rows are numbered in the order they arrive, so the lowest are oldest.
        tx.execute(
            "DELETE FROM pending WHERE rowid IN
             (SELECT rowid FROM
              (SELECT rowid, count(*) OVER newer AS n, sum(length(bytes)) OVER newer AS size
               FROM pending WHERE peer = ?1 WINDOW newer AS (ORDER BY rowid DESC))
              WHERE n > ?2 OR size > ?3)",
            (
                peer,
                MAX_PENDING_PER_PEER as i64,
                MAX_PENDING_BYTES_PER_PEER as i64,
            ),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Oldest first.
    pub fn pending(&self) -> Result<Vec<Frame>, StoreError> {
        parse_all(&self.db, "SELECT bytes FROM pending ORDER BY rowid")
    }

    pub fn drop_pending(&mut self, hashes: &[FrameHash]) -> Result<(), StoreError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut delete = tx.prepare("DELETE FROM pending WHERE hash = ?1")?;
            for hash in hashes {
                delete.execute([hash.0])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}
