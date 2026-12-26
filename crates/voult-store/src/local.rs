//! The `local` table: key slots, sealed secrets and plain state.

use rusqlite::{Connection, OptionalExtension};
use serde::{Serialize, de::DeserializeOwned};

use crate::{Store, StoreError};

pub(crate) fn put(db: &Connection, key: &str, value: &[u8]) -> Result<(), StoreError> {
    db.execute(
        "INSERT INTO local (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, value),
    )?;
    Ok(())
}

pub(crate) fn get(db: &Connection, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(db
        .query_row("SELECT value FROM local WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?)
}

/// For entries every vault file has.
pub(crate) fn require(db: &Connection, key: &str) -> Result<Vec<u8>, StoreError> {
    get(db, key)?.ok_or(StoreError::Damaged("a required entry is missing"))
}

impl Store {
    // -- plain local state: settings, sync bookkeeping. Never vault content.

    pub fn put_state<T: Serialize>(&mut self, name: &str, value: &T) -> Result<(), StoreError> {
        let bytes = postcard::to_allocvec(value)
            .map_err(|_| StoreError::Damaged("a setting could not be encoded"))?;
        put(&self.db, &format!("state/{name}"), &bytes)
    }

    pub fn state<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, StoreError> {
        get(&self.db, &format!("state/{name}"))?
            .map(|bytes| {
                postcard::from_bytes(&bytes)
                    .map_err(|_| StoreError::Damaged("a setting could not be read"))
            })
            .transpose()
    }
}
