//! The database file: where it is, who may read it, and how it is opened.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use logger::Metadata;
use rusqlite::{Connection, OpenFlags};

use crate::{LOG, StoreError};

pub(crate) const DB_FILE: &str = "vault.db";
pub(crate) const TMP_FILE: &str = "vault.db.tmp";

pub(crate) const SCHEMA: &str = "
    CREATE TABLE frames (
        seq INTEGER PRIMARY KEY,
        hash BLOB NOT NULL UNIQUE,
        bytes BLOB NOT NULL,
        -- core DESIGN 4.8: counted once while this computer was a member.
        noted INTEGER NOT NULL DEFAULT 0,
        -- and: counted in the last view it held as a member.
        shown INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE pending (hash BLOB NOT NULL PRIMARY KEY, peer TEXT NOT NULL, bytes BLOB NOT NULL);
    CREATE INDEX pending_peer ON pending (peer);
    CREATE TABLE local (key TEXT NOT NULL PRIMARY KEY, value BLOB NOT NULL);
    CREATE TABLE browsers (
        id TEXT NOT NULL PRIMARY KEY,
        secret_hash BLOB NOT NULL,
        name TEXT NOT NULL,
        approved_ms INTEGER NOT NULL
    );
";

/// Settings that belong to a connection, not to the file, so they are set on
/// every open.
fn configure(db: &Connection) -> Result<(), StoreError> {
    // FULL: a commit returns only once it is on disk. `fullfsync` makes that
    // true on macOS too. `secure_delete` zeroes replaced key slots.
    db.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

/// Opens the vault file. Never creates it.
pub(crate) fn connect(path: &Path) -> Result<Connection, StoreError> {
    let db = open_existing(path)?;
    let mode: String = db.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if mode != "wal" {
        return Err(StoreError::Damaged("write-ahead logging is not available"));
    }
    configure(&db)?;
    Ok(db)
}

/// Opens the temporary file of a vault being made. It keeps the rollback
/// journal, so that after closing everything is in the one file that is renamed.
pub(crate) fn connect_new(path: &Path) -> Result<Connection, StoreError> {
    let db = open_existing(path)?;
    configure(&db)?;
    Ok(db)
}

fn open_existing(path: &Path) -> Result<Connection, StoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// Makes the data directory, readable by this user only.
pub(crate) fn prepare_dir(dir: &Path) -> io::Result<()> {
    let missing = dir
        .ancestors()
        .take_while(|p| !p.as_os_str().is_empty() && !p.exists())
        .count();
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    // Each new directory's entry has to survive a power cut too. The last one
    // is synced even if it was already there: whoever made it may not have.
    for parent in dir.ancestors().skip(1).take(missing.max(1)) {
        sync(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?;
    }
    Ok(())
}

/// Held while a vault file is being made or first opened, so that neither can
/// delete or replace the files the other is working on.
pub(crate) fn lock(dir: &Path) -> io::Result<File> {
    let dir = File::open(dir)?;
    dir.lock()?;
    Ok(dir)
}

/// Puts the modes back if something loosened them. SQLite gives new `-wal` and
/// `-shm` files the mode of the database, but leaves existing ones as they are.
pub(crate) fn restrict(dir: &Path, db: &Path) -> io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let owner_only = fs::Permissions::from_mode(0o600);
    fs::set_permissions(db, owner_only.clone())?;
    for sidecar in sidecars(db) {
        match fs::set_permissions(sidecar, owner_only.clone()) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// An empty file only this user can read, for SQLite to fill.
pub(crate) fn create_private(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The mode above is reduced by the umask; this one is exact.
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

/// `fsync` of a file or a directory.
pub(crate) fn sync(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Returns whether there was something to remove.
fn remove(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The files SQLite keeps next to a database.
fn sidecars(db: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        name.into()
    })
}

pub(crate) fn remove_sidecars(db: &Path) -> io::Result<()> {
    for sidecar in sidecars(db) {
        remove(&sidecar)?;
    }
    Ok(())
}

/// Deletes what an interrupted creation left behind.
pub(crate) fn remove_leftovers(dir: &Path) -> io::Result<()> {
    let tmp = dir.join(TMP_FILE);
    if remove(&tmp)? {
        LOG.warn("removed an unfinished vault file", Metadata::new());
    }
    remove_sidecars(&tmp)
}

/// Removes a half-made database unless `keep` is called.
pub(crate) struct Cleanup(Option<PathBuf>);

impl Cleanup {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    pub(crate) fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }
    pub(crate) fn renamed_to(&mut self, path: PathBuf) {
        self.0 = Some(path);
    }
    pub(crate) fn keep(&mut self) {
        self.0 = None;
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            // Best effort: the caller already has the error that matters, and
            // a leftover temporary file is removed at the next start.
            if let Err(e) = remove(path).and_then(|_| remove_sidecars(path)) {
                LOG.warn(
                    "could not remove an unfinished vault file",
                    logger::metadata! { "error" => e.to_string() },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // These are per connection, so they cannot be read from outside the store.
    #[test]
    fn every_connection_is_durable_and_wipes_what_it_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DB_FILE);
        create_private(&path).unwrap();
        for db in [connect_new(&path).unwrap(), connect(&path).unwrap()] {
            for (pragma, expected) in [
                ("synchronous", 2), // FULL
                ("fullfsync", 1),
                ("secure_delete", 1),
                ("foreign_keys", 1),
                ("temp_store", 2), // MEMORY
            ] {
                let value: i64 = db
                    .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
                    .unwrap();
                assert_eq!(value, expected, "{pragma}");
            }
        }
    }
}
