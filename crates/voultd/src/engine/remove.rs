//! Deleting the vault from this computer. The mailbox and the other computers
//! are not touched.
//!
//! The order makes a crash harmless. The database goes first, in one step:
//! before it the old vault opens as it was, after it there is no vault. What
//! SQLite keeps beside it holds only what was encrypted, is never read without
//! the database, and is cleared at the next start at the latest.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::Path;

use logger::{Metadata, metadata};
use voult_core::VaultId;
use voult_proto::{Code, Error, Event};

use super::{Effect, Engine, LOG, LockReason, Phase, fail, invalid, no_vault, storage};

/// The store's file, and what it may keep beside it.
const VAULT_FILE: &str = "vault.db";
const BESIDE: [&str; 7] = [
    "-wal",
    "-shm",
    "-journal",
    ".tmp",
    ".tmp-wal",
    ".tmp-shm",
    ".tmp-journal",
];

/// Deletes what belongs to a vault file that is not there. A failure is only
/// logged: without the database none of it is a vault.
pub(super) fn clear_beside(dir: &Path) {
    for suffix in BESIDE {
        let mut name = OsString::from(VAULT_FILE);
        name.push(suffix);
        match fs::remove_file(dir.join(name)) {
            Ok(()) => LOG.log(
                "deleted a file of a vault that is gone",
                metadata! { "part" => suffix },
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => LOG.error(
                format!("cannot delete a file of the old vault: {error}"),
                metadata! { "part" => suffix },
            ),
        }
    }
}

/// `fsync` of the directory, so that a power cut cannot bring a file back.
fn settle(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

impl Engine {
    /// Only on a removed computer: deletes its vault and every trace of it.
    pub(super) fn start_over(&mut self) -> Result<(), Error> {
        match self.disk.as_ref().map(|d| &d.phase) {
            Some(Phase::Removed(_)) => self.remove_vault(),
            None => Err(no_vault()),
            Some(_) => Err(invalid("This computer was not removed.")),
        }
    }

    /// Locked or not: whoever can ask for this could delete the file anyway.
    pub(super) fn remove_vault_here(&mut self, vault: VaultId) -> Result<(), Error> {
        let here = self.disk()?.store.vault_id().map_err(|e| storage(&e))?;
        if here != vault {
            return Err(fail(
                Code::NotFound,
                "That vault is not on this computer any more.",
            ));
        }
        self.remove_vault()
    }

    fn remove_vault(&mut self) -> Result<(), Error> {
        // Wipes the keys, and ends prompts, imports and requests to join.
        self.lock(LockReason::Manual);
        self.end_prompt();
        self.end_inviting();
        let path = self.disk()?.store.path().to_owned();
        if let Err(error) = fs::remove_file(&path)
            && error.kind() != ErrorKind::NotFound
        {
            // Nothing was deleted: the vault stays, locked.
            return Err(storage(&error.into()));
        }
        // Closed only now: closing moves the log into the file that is gone.
        self.disk = None;
        if let Some(dir) = path.parent() {
            if let Err(error) = settle(dir) {
                LOG.error(
                    format!("cannot make the removal durable: {error}"),
                    Metadata::new(),
                );
            }
            clear_beside(dir);
        }
        // With the store gone, this only stops things; nothing is written.
        self.forget_sync();
        self.net.unsealed = false;
        self.cancel_join();
        self.refusals.clear();
        for (_, reply) in self.unlocking.drain(..) {
            let _ = reply.send(Err(no_vault()));
        }
        LOG.log("vault removed from this computer", Metadata::new());
        self.emit(Event::Locked);
        self.effect(Effect::ClearClipboard);
        Ok(())
    }
}
