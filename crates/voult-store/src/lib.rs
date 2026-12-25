//! On-disk storage. One SQLite file per computer, holding encrypted frames and
//! this computer's sealed keys. See `crates/voultd/DESIGN.md` sections 1 to 3.
//!
//! Every method that writes returns only after the data is durable.

#![forbid(unsafe_code)]

mod browsers;
mod db;
mod frames;
mod keys;
mod local;

use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use logger::{Logger, Metadata, VoultContext, VoultLogger};
use voult_core::crypto::{DeviceKeys, Key, PasswordRecord, RecoveryPubs};
use voult_core::frame::Frame;
use voult_core::graph::{Counting, Graph};
use voult_core::{FrameHash, VaultId};

pub const MAX_PENDING_PER_PEER: usize = 10_000;
/// And their size. All of them are loaded with every change that arrives.
pub const MAX_PENDING_BYTES_PER_PEER: usize = 32 * 1024 * 1024;

const LOG: VoultLogger = Logger::create(VoultContext::Store);

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The password or recovery file does not open this computer's keys.
    #[error("wrong password or recovery file")]
    WrongKey,
    #[error("the vault file is damaged: {0}")]
    Damaged(&'static str),
    #[error("storage failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("storage failed: {0}")]
    Io(#[from] std::io::Error),
}

/// The local root and what it opens. Exists only while unlocked.
pub struct LocalKeys {
    pub root: Key,
    pub device: DeviceKeys,
}

/// Everything needed to write a new vault file in one go.
pub struct NewVault<'a> {
    pub vault_id: VaultId,
    pub keys: &'a LocalKeys,
    pub password: &'a PasswordRecord,
    pub recovery: &'a RecoveryPubs,
    /// Genesis first.
    pub frames: &'a [Frame],
}

pub struct ApprovedBrowser {
    pub id: String,
    pub secret_hash: [u8; 32],
    pub name: String,
    pub approved_ms: u64,
}

pub struct Store {
    db: rusqlite::Connection,
    path: PathBuf,
    /// What is noted on disk (core DESIGN 4.8).
    notes: frames::Notes,
    /// For the next write of frames, set by [`Store::noting`].
    staged: Option<Counting>,
}

impl Store {
    /// `Ok(None)` when there is no vault. Deletes a leftover temporary file.
    pub fn open(dir: &Path) -> Result<Option<Self>, StoreError> {
        let _lock = match db::lock(dir) {
            Ok(lock) => lock,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        db::remove_leftovers(dir)?;
        let path = dir.join(db::DB_FILE);
        if !path.try_exists()? {
            return Ok(None);
        }
        db::restrict(dir, &path)?;
        let db = db::connect(&path)?;
        let mut store = Self {
            notes: Default::default(),
            staged: None,
            db,
            path,
        };
        // An empty or foreign file must fail here, not at the first unlock.
        store.vault_id()?;
        store.notes = frames::Notes::read(&store.db)?;
        // A crash may have come between replacing a key slot and the checkpoint
        // that removes the old one from the write-ahead log.
        store.checkpoint();
        Ok(Some(store))
    }

    /// Writes a complete vault under a temporary name, then renames it into place.
    /// Fails if a vault exists. The frames that count for this computer are
    /// noted as such (core DESIGN 4.8).
    pub fn create(dir: &Path, new: &NewVault<'_>) -> Result<Self, StoreError> {
        // The vault id is the hash of the genesis frame.
        if new.frames.first().map(|f| VaultId::from(f.hash())) != Some(new.vault_id) {
            return Err(StoreError::Damaged("the first frame is not the genesis"));
        }
        let counting = counting(new)?;
        db::prepare_dir(dir)?;
        let _lock = db::lock(dir)?;
        let path = dir.join(db::DB_FILE);
        if path.try_exists()? {
            return Err(std::io::Error::from(ErrorKind::AlreadyExists).into());
        }
        db::remove_leftovers(dir)?;

        // Dropped on every early return, taking the half-made files with it.
        let mut cleanup = db::Cleanup::new(dir.join(db::TMP_FILE));
        db::create_private(cleanup.path())?;
        let mut db = db::connect_new(cleanup.path())?;
        let tx = db.transaction()?;
        tx.execute_batch(db::SCHEMA)?;
        local::put(&tx, keys::VAULT_ID, &new.vault_id.0)?;
        keys::write_identity(&tx, new.vault_id, new.keys)?;
        keys::write_password_slot(&tx, &new.keys.root, new.password)?;
        keys::write_recovery_slot(&tx, new.keys, new.recovery)?;
        for frame in new.frames {
            // No `OR IGNORE`: a new vault naming a frame twice is a caller error.
            tx.execute(
                "INSERT INTO frames (hash, bytes) VALUES (?1, ?2)",
                (frame.hash().0, frame.bytes()),
            )?;
        }
        let mut notes = frames::Notes::default();
        let change = notes.write(&tx, counting.as_ref())?;
        notes.apply(change);
        tx.commit()?;
        db.close().map_err(|(_, e)| e)?;

        db::sync(cleanup.path())?;
        // A write-ahead log left by an earlier database of the same name would
        // be replayed onto this one.
        db::remove_sidecars(&path)?;
        std::fs::rename(cleanup.path(), &path)?;
        cleanup.renamed_to(path.clone());
        db::sync(dir)?;

        let store = Self {
            db: db::connect(&path)?,
            path,
            notes,
            staged: None,
        };
        cleanup.keep();
        LOG.log("vault file created", Metadata::new());
        Ok(store)
    }

    /// The data frames that counted at some time while this computer was a
    /// member.
    pub fn noted(&self) -> &HashSet<FrameHash> {
        &self.notes.noted
    }

    /// The data frames that counted in the last view this computer held as a
    /// member. With [`Store::noted`], what `Vault::salvage` folds.
    pub fn shown(&self) -> &HashSet<FrameHash> {
        &self.notes.shown
    }

    /// Notes for the next write of frames, in its transaction: what
    /// [`Graph::to_note`] returned for the log that write leaves behind. Every
    /// method that writes frames uses them up, also when it fails; to write
    /// notes alone, `append` no frames.
    pub fn noting(&mut self, counting: Option<Counting>) -> &mut Self {
        self.staged = counting;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Moves the write-ahead log into the database and empties it, so replaced
    /// key slots do not linger on disk. The change itself is already committed,
    /// so a failure here is only logged.
    fn checkpoint(&self) {
        let busy = self
            .db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            });
        match busy {
            Ok(0) => {}
            Ok(_) => LOG.warn("checkpoint was blocked by another reader", Metadata::new()),
            Err(e) => LOG.warn(
                "checkpoint failed",
                logger::metadata! { "error" => e.to_string() },
            ),
        }
    }
}

/// What a new vault file notes. It can hold frames that do not count, such as
/// what a restore or a join brought along, so the log is resolved once.
fn counting(new: &NewVault<'_>) -> Result<Option<Counting>, StoreError> {
    let mut frames = new.frames.iter().cloned();
    let graph = frames.next().and_then(|genesis| {
        let (graph, _) = Graph::load(genesis, frames.collect()).ok()?;
        Some(graph)
    });
    let graph = graph.ok_or(StoreError::Damaged("the new log cannot be read"))?;
    let me = new.keys.device.pubs().id();
    Ok(graph.to_note(me, graph.ordered()))
}
