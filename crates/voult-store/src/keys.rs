//! The local root, the slots that open it and everything sealed under it.
//! `crates/voultd/DESIGN.md` section 2.

use logger::Metadata;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use voult_core::VaultId;
use voult_core::crypto::{
    self, DeviceKeys, DevicePubs, KdfParams, Key, PasswordRecord, Principal, RecoveryKeys,
    RecoveryPubs,
};
use voult_core::frame::Frame;
use zeroize::Zeroizing;

use crate::{LOG, LocalKeys, Store, StoreError, frames, local};

pub(crate) const VAULT_ID: &str = "vault_id";
const DEVICE_PUBS: &str = "device_pubs";
const DEVICE_KEYS: &str = "device_keys";
const PASSWORD_SLOT: &str = "password_slot";
const RECOVERY_SLOT: &str = "recovery_slot";
const SECRET_PREFIX: &str = "secret/";

const PASSWORD_AAD: &[u8] = b"voult/1/password-slot";
const RECOVERY_INFO: &str = "voult/1/recovery-slot";

#[derive(Serialize, Deserialize)]
struct PasswordSlot {
    salt: [u8; 16],
    params: KdfParams,
    sealed: Vec<u8>,
}

/// Binds the sealed root to the salt and settings stored next to it.
fn password_aad(salt: &[u8; 16], params: KdfParams) -> Vec<u8> {
    let mut aad = [PASSWORD_AAD, salt].concat();
    for n in [params.memory_kib, params.passes, params.lanes] {
        aad.extend_from_slice(&n.to_le_bytes());
    }
    aad
}

fn device_key(root: &Key) -> Key {
    root.derive("device-keys")
}

fn secret_key(root: &Key) -> Key {
    root.derive("local-secret")
}

fn to_key(plain: &[u8]) -> Result<Key, StoreError> {
    Key::from_slice(plain).ok_or(StoreError::Damaged("a key slot holds the wrong amount"))
}

fn read_vault_id(db: &Connection) -> Result<VaultId, StoreError> {
    local::require(db, VAULT_ID)?
        .try_into()
        .map(VaultId)
        .map_err(|_| StoreError::Damaged("the vault id has the wrong length"))
}

fn read_device_pubs(db: &Connection) -> Result<DevicePubs, StoreError> {
    postcard::from_bytes(&local::require(db, DEVICE_PUBS)?)
        .map_err(|_| StoreError::Damaged("this computer's public keys cannot be read"))
}

/// Writes this computer's public keys and, sealed under the root, its private ones.
pub(crate) fn write_identity(
    db: &Connection,
    vault_id: VaultId,
    keys: &LocalKeys,
) -> Result<(), StoreError> {
    let pubs = postcard::to_allocvec(&keys.device.pubs())
        .map_err(|_| StoreError::Damaged("public keys could not be encoded"))?;
    // A fixed buffer: a growing one would leave copies of the private keys.
    let mut buffer = Zeroizing::new([0; 128]);
    let plain = postcard::to_slice(&keys.device, buffer.as_mut_slice())
        .map_err(|_| StoreError::Damaged("device keys could not be encoded"))?;
    let sealed = crypto::seal(&device_key(&keys.root), &vault_id.0, plain);
    local::put(db, DEVICE_PUBS, &pubs)?;
    local::put(db, DEVICE_KEYS, &sealed)
}

pub(crate) fn write_password_slot(
    db: &Connection,
    root: &Key,
    password: &PasswordRecord,
) -> Result<(), StoreError> {
    // `unlock` refuses these, so writing them would lock the user out.
    if !password.params.accepted() {
        return Err(StoreError::Damaged("the password settings are not usable"));
    }
    let slot = PasswordSlot {
        salt: password.salt,
        params: password.params,
        sealed: crypto::seal(
            &password.password_key,
            &password_aad(&password.salt, password.params),
            root.expose(),
        ),
    };
    let bytes = postcard::to_allocvec(&slot)
        .map_err(|_| StoreError::Damaged("the password slot could not be encoded"))?;
    local::put(db, PASSWORD_SLOT, &bytes)
}

fn read_password_slot(db: &Connection) -> Result<PasswordSlot, StoreError> {
    postcard::from_bytes(&local::require(db, PASSWORD_SLOT)?)
        .map_err(|_| StoreError::Damaged("the password slot cannot be read"))
}

/// Needs only the recovery public key. Bound to this computer's identity.
pub(crate) fn write_recovery_slot(
    db: &Connection,
    keys: &LocalKeys,
    recovery: &RecoveryPubs,
) -> Result<(), StoreError> {
    let id = keys.device.pubs().id();
    let sealed = crypto::hpke_seal(&recovery.kem, RECOVERY_INFO, &id.0, keys.root.expose())
        .map_err(|_| StoreError::Damaged("the recovery public key is not usable"))?;
    local::put(db, RECOVERY_SLOT, &sealed)
}

/// Opens the device keys with a root that a slot just gave, or a caller holds.
fn open_device(db: &Connection, root: &Key) -> Result<Option<DeviceKeys>, StoreError> {
    let vault_id = read_vault_id(db)?;
    let sealed = local::require(db, DEVICE_KEYS)?;
    let Ok(plain) = crypto::open(&device_key(root), &vault_id.0, &sealed) else {
        return Ok(None);
    };
    postcard::from_bytes(&plain)
        .map(Some)
        .map_err(|_| StoreError::Damaged("this computer's keys cannot be read"))
}

/// Refuses a root that is not the current one, such as one kept from before a
/// password change: what it sealed could never be opened again.
fn check_root(db: &Connection, root: &Key) -> Result<(), StoreError> {
    open_device(db, root)?.map(drop).ok_or(StoreError::WrongKey)
}

/// The keys behind a root that a slot gave up.
fn local_keys(db: &Connection, root: Key) -> Result<LocalKeys, StoreError> {
    let device = open_device(db, &root)?.ok_or(StoreError::Damaged(
        "this computer's keys do not open with its root",
    ))?;
    if device.pubs() != read_device_pubs(db)? {
        return Err(StoreError::Damaged("this computer's keys do not match"));
    }
    Ok(LocalKeys { root, device })
}

fn write_transaction(db: &mut Connection) -> Result<Transaction<'_>, StoreError> {
    Ok(db.transaction_with_behavior(TransactionBehavior::Immediate)?)
}

impl Store {
    pub fn vault_id(&self) -> Result<VaultId, StoreError> {
        read_vault_id(&self.db)
    }

    pub fn device_pubs(&self) -> Result<DevicePubs, StoreError> {
        read_device_pubs(&self.db)
    }

    // -- unlocking and sealed keys

    pub fn unlock(&self, password: &str) -> Result<LocalKeys, StoreError> {
        let slot = read_password_slot(&self.db)?;
        // Refuses weakened settings before any work is done with them.
        let key = crypto::password_key(password, &slot.salt, slot.params)
            .map_err(|_| StoreError::Damaged("the password settings are not usable"))?;
        let aad = password_aad(&slot.salt, slot.params);
        let root = crypto::open(&key, &aad, &slot.sealed).map_err(|_| StoreError::WrongKey)?;
        local_keys(&self.db, to_key(&root)?)
    }

    pub fn unlock_with_recovery(&self, recovery: &RecoveryKeys) -> Result<LocalKeys, StoreError> {
        let id = read_device_pubs(&self.db)?.id();
        let sealed = local::require(&self.db, RECOVERY_SLOT)?;
        let root = recovery
            .hpke_open(RECOVERY_INFO, &id.0, &sealed)
            .map_err(|_| StoreError::WrongKey)?;
        local_keys(&self.db, to_key(&root)?)
    }

    /// A password change made here: new root, everything resealed, and the frames
    /// that announce it, in one transaction.
    pub fn change_password(
        &mut self,
        keys: &LocalKeys,
        password: &PasswordRecord,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<LocalKeys, StoreError> {
        let staged = std::mem::take(&mut self.staged);
        let new = LocalKeys {
            root: Key::random(),
            device: keys.device.clone(),
        };
        let tx = write_transaction(&mut self.db)?;
        check_root(&tx, &keys.root)?;
        reseal_secrets(&tx, &keys.root, &new.root)?;
        write_identity(&tx, read_vault_id(&tx)?, &new)?;
        write_password_slot(&tx, &new.root, password)?;
        write_recovery_slot(&tx, &new, recovery)?;
        frames::insert(&tx, frames)?;
        let change = self.notes.write(&tx, staged.as_ref())?;
        tx.commit()?;
        self.notes.apply(change);
        self.checkpoint();
        LOG.log("password changed and local keys replaced", Metadata::new());
        Ok(new)
    }

    /// A password change made elsewhere: same root, new password slot.
    pub fn adopt_password(
        &mut self,
        keys: &LocalKeys,
        password: &PasswordRecord,
    ) -> Result<(), StoreError> {
        let tx = write_transaction(&mut self.db)?;
        check_root(&tx, &keys.root)?;
        write_password_slot(&tx, &keys.root, password)?;
        tx.commit()?;
        self.checkpoint();
        LOG.log(
            "adopted a password changed on another computer",
            Metadata::new(),
        );
        Ok(())
    }

    /// Whether the password slot already belongs to this record.
    pub fn password_is(&self, password: &PasswordRecord) -> Result<bool, StoreError> {
        let slot = read_password_slot(&self.db)?;
        let aad = password_aad(&password.salt, password.params);
        Ok(slot.salt == password.salt
            && slot.params == password.params
            && crypto::open(&password.password_key, &aad, &slot.sealed).is_ok())
    }

    /// Seals the root to a new recovery key, together with the frames that
    /// announce it when there are any.
    pub fn set_recovery(
        &mut self,
        keys: &LocalKeys,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<(), StoreError> {
        let staged = std::mem::take(&mut self.staged);
        let tx = write_transaction(&mut self.db)?;
        check_root(&tx, &keys.root)?;
        write_recovery_slot(&tx, keys, recovery)?;
        frames::insert(&tx, frames)?;
        let change = self.notes.write(&tx, staged.as_ref())?;
        tx.commit()?;
        self.notes.apply(change);
        self.checkpoint();
        LOG.log("recovery slot replaced", Metadata::new());
        Ok(())
    }

    /// This computer starts again with a new identity ("Take back control").
    ///
    /// `keys.root` is the current root; `keys.device` is the new identity. Sealed
    /// secrets stay as they are, since the root does not change.
    pub fn replace_device(
        &mut self,
        keys: &LocalKeys,
        password: &PasswordRecord,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<(), StoreError> {
        let staged = std::mem::take(&mut self.staged);
        let tx = write_transaction(&mut self.db)?;
        // The stored device keys are still the old ones; only the root matters.
        check_root(&tx, &keys.root)?;
        write_identity(&tx, read_vault_id(&tx)?, keys)?;
        write_password_slot(&tx, &keys.root, password)?;
        write_recovery_slot(&tx, keys, recovery)?;
        frames::insert(&tx, frames)?;
        let change = self.notes.write(&tx, staged.as_ref())?;
        tx.commit()?;
        self.notes.apply(change);
        self.checkpoint();
        LOG.log("this computer's identity was replaced", Metadata::new());
        Ok(())
    }

    /// Small secrets such as cloud tokens, sealed under the local root.
    pub fn put_secret(
        &mut self,
        keys: &LocalKeys,
        name: &str,
        value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let tx = write_transaction(&mut self.db)?;
        check_root(&tx, &keys.root)?;
        let entry = format!("{SECRET_PREFIX}{name}");
        match value {
            Some(value) => {
                let sealed = crypto::seal(&secret_key(&keys.root), name.as_bytes(), value);
                local::put(&tx, &entry, &sealed)?;
            }
            None => {
                tx.execute("DELETE FROM local WHERE key = ?1", [&entry])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes a saved secret. It needs no keys, so that a computer removed
    /// while locked can still be made to forget what it had.
    pub fn forget_secret(&mut self, name: &str) -> Result<(), StoreError> {
        let entry = format!("{SECRET_PREFIX}{name}");
        self.db
            .execute("DELETE FROM local WHERE key = ?1", [entry])?;
        self.checkpoint();
        Ok(())
    }

    pub fn secret(
        &self,
        keys: &LocalKeys,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        check_root(&self.db, &keys.root)?;
        local::get(&self.db, &format!("{SECRET_PREFIX}{name}"))?
            .map(|sealed| {
                crypto::open(&secret_key(&keys.root), name.as_bytes(), &sealed)
                    .map_err(|_| StoreError::Damaged("a saved secret cannot be opened"))
            })
            .transpose()
    }
}

/// Moves every `secret/*` entry from one root to another.
fn reseal_secrets(db: &Connection, old: &Key, new: &Key) -> Result<(), StoreError> {
    let entries = db
        .prepare("SELECT key, value FROM local WHERE substr(key, 1, ?1) = ?2")?
        .query_map((SECRET_PREFIX.len() as i64, SECRET_PREFIX), |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (entry, sealed) in entries {
        let name = entry.strip_prefix(SECRET_PREFIX).unwrap_or(&entry);
        let plain = crypto::open(&secret_key(old), name.as_bytes(), &sealed)
            .map_err(|_| StoreError::Damaged("a saved secret cannot be opened"))?;
        let resealed = crypto::seal(&secret_key(new), name.as_bytes(), &plain);
        local::put(db, &entry, &resealed)?;
    }
    Ok(())
}
