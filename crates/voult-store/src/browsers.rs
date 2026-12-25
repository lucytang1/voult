//! Browsers the user has approved.

use crate::{ApprovedBrowser, Store, StoreError};

impl Store {
    /// Oldest approval first.
    pub fn browsers(&self) -> Result<Vec<ApprovedBrowser>, StoreError> {
        let mut statement = self.db.prepare(
            "SELECT id, secret_hash, name, approved_ms FROM browsers ORDER BY approved_ms, id",
        )?;
        let mut rows = statement.query([])?;
        let mut browsers = Vec::new();
        while let Some(row) = rows.next()? {
            let hash: Vec<u8> = row.get(1)?;
            browsers.push(ApprovedBrowser {
                id: row.get(0)?,
                secret_hash: hash
                    .try_into()
                    .map_err(|_| StoreError::Damaged("a browser entry cannot be read"))?,
                name: row.get(2)?,
                approved_ms: u64::try_from(row.get::<_, i64>(3)?)
                    .map_err(|_| StoreError::Damaged("a browser entry cannot be read"))?,
            });
        }
        Ok(browsers)
    }

    /// Adds the browser, or replaces the one with the same id.
    pub fn approve_browser(&mut self, browser: &ApprovedBrowser) -> Result<(), StoreError> {
        self.db.execute(
            "INSERT INTO browsers (id, secret_hash, name, approved_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (id) DO UPDATE SET secret_hash = excluded.secret_hash,
                 name = excluded.name, approved_ms = excluded.approved_ms",
            (
                &browser.id,
                browser.secret_hash,
                &browser.name,
                i64::try_from(browser.approved_ms).unwrap_or(i64::MAX),
            ),
        )?;
        Ok(())
    }

    /// Removing one that is not there is not an error.
    pub fn remove_browser(&mut self, id: &str) -> Result<(), StoreError> {
        self.db
            .execute("DELETE FROM browsers WHERE id = ?1", [id])?;
        Ok(())
    }
}
