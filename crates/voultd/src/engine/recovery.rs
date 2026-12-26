//! Everything that needs a recovery file: creating a vault, rotating the file
//! and taking back control.

use std::collections::BTreeMap;

use logger::{Metadata, metadata};
use voult_core::crypto::{
    DeviceKeys, Key, PasswordRecord, Principal, RecoveryPubs, RecoverySecret,
};
use voult_core::frame::Frame;
use voult_core::graph::Graph;
use voult_core::items::{DEFAULT_VAULT_NAME, normalize_name};
use voult_core::ops::Op;
use voult_core::recovery::{self, FILE_NAME, RecoveryFile};
use voult_core::vault::{Vault, VaultError, receive_into};
use voult_core::{PrincipalId, VaultId};
use voult_proto::app::Reply;
use voult_proto::{Bytes, Code, Error, Event};
use voult_store::{LocalKeys, NewVault, Store};

use super::app::{check_new_password, wrong_password};
use super::ledger::Ledger;
use super::link::Restore;
use super::sync::device_name;
use super::{
    ConnId, Disk, Effect, Engine, LOG, Open, Phase, fail, invalid, load_graph, no_vault, not_found,
    now_ms, password_record, storage, vault_error,
};

/// A vault that exists only in memory until its recovery file has been saved.
pub(super) struct Setup {
    pub conn: ConnId,
    vault: Vault,
    frames: Vec<Frame>,
    keys: LocalKeys,
    password: PasswordRecord,
    recovery: RecoveryPubs,
}

/// Part of a log is no vault to take for whole: an older member list, or a
/// replaced recovery file that counts again, would look like the truth. Yet it
/// may be all there will ever be, if the last computer died between two uploads,
/// so the user may go ahead once told.
pub(crate) fn incomplete() -> Error {
    fail(
        Code::Incomplete,
        "Part of your vault is missing from this account, or could not be read.",
    )
}

/// The vault those frames make, if the file of `secret` can open it, and
/// whether it is the current file. With `partial`, also where changes are missing.
pub(super) fn opens(
    vault_id: VaultId,
    secret: &RecoverySecret,
    frames: Vec<Frame>,
    partial: bool,
) -> Result<(Graph, bool), Error> {
    let damaged = || fail(Code::NotFound, "The vault in this account is not complete.");
    let genesis = frames
        .iter()
        .find(|f| f.hash().0 == vault_id.0)
        .ok_or_else(damaged)?
        .clone();
    let mut graph = Graph::new(genesis).map_err(|_| damaged())?;
    let received = receive_into(&mut graph, frames);
    let id = secret.keys().id();
    let membership = graph.membership();
    // A change of a computer that still belongs, without what it builds on,
    // means that the account does not hold the whole log. Signed frames only:
    // anyone who can write there could leave one that names parents at will.
    let gap = received.waiting.iter().any(|(frame, _)| {
        let author = membership.members.get(&frame.header().author);
        author.is_some_and(|member| frame.verify_signature(&member.sign).is_ok())
    });
    if gap && !partial {
        return Err(incomplete());
    }
    let current = membership.current_recovery().map(|k| k.id()) == Some(id);
    if !current && !membership.recovery.iter().any(|k| k.id() == id) {
        return Err(fail(
            Code::RecoveryFile,
            "That recovery file has been replaced. Use your newest recovery file.",
        ));
    }
    // An older file that can only remove computers cannot put a new one in.
    if !current && !membership.on_root_line(&id) {
        return Err(fail(
            Code::RecoveryFile,
            "That older recovery file can no longer restore this vault. Use your newest one; \
             without it, export from a computer that still has the vault and start a new one.",
        ));
    }
    Ok((graph, current))
}

/// A new recovery file that the log does not name yet.
pub(super) struct Rotation {
    pub conn: ConnId,
    new: RecoverySecret,
    old: Option<RecoverySecret>,
}

/// The secret in a recovery file that belongs to this vault.
pub(super) fn read_file(file: &[u8], vault: VaultId) -> Result<RecoverySecret, Error> {
    let read =
        recovery::parse(file).map_err(|error| fail(Code::RecoveryFile, error.to_string()))?;
    if read.vault_id != vault {
        return Err(fail(
            Code::RecoveryFile,
            "That recovery file belongs to another vault.",
        ));
    }
    Ok(read.secret)
}

fn recovery_reply(vault_id: VaultId, secret: &RecoverySecret, name: &str) -> Reply {
    let file = RecoveryFile {
        vault_id,
        secret: secret.clone(),
    };
    Reply::RecoveryFile {
        file: Bytes::new(recovery::build(&file, Some(name), now_ms()).to_vec()),
        name: FILE_NAME.to_owned(),
    }
}

impl Engine {
    pub(super) fn prepare_vault(
        &mut self,
        conn: ConnId,
        name: &str,
        device: &str,
        password: &str,
    ) -> Result<Reply, Error> {
        if self.disk.is_some() {
            return Err(fail(
                Code::VaultExists,
                "This computer already has a vault.",
            ));
        }
        check_new_password(password)?;
        let record = password_record(password)?;
        let secret = RecoverySecret::generate();
        let device_keys = DeviceKeys::generate();
        let name = normalize_name(name).unwrap_or_else(|| DEFAULT_VAULT_NAME.to_owned());
        let (vault, frames) = Vault::create(
            &name,
            device,
            record.clone(),
            &secret,
            device_keys.clone(),
            now_ms(),
        )
        .map_err(vault_error)?;
        let reply = recovery_reply(vault.id(), &secret, &name);
        self.setup = Some(Setup {
            conn,
            vault,
            frames,
            keys: LocalKeys {
                root: Key::random(),
                device: device_keys,
            },
            password: record,
            recovery: secret.keys().pubs(),
        });
        Ok(reply)
    }

    pub(super) fn commit_setup(&mut self, conn: ConnId) -> Result<(), Error> {
        // Kept until the store has it: a retry must write the same vault.
        let setup = self
            .setup
            .as_ref()
            .filter(|s| s.conn == conn)
            .ok_or_else(|| invalid("There is nothing to finish."))?;
        let store = Store::create(
            &self.dir,
            &NewVault {
                vault_id: setup.vault.id(),
                keys: &setup.keys,
                password: &setup.password,
                recovery: &setup.recovery,
                frames: &setup.frames,
            },
        )
        .map_err(|e| storage(&e))?;
        let Some(setup) = self.setup.take() else {
            return Ok(());
        };
        let store = Ledger::new(store, setup.vault.graph());
        self.disk = Some(Disk {
            store,
            phase: Phase::Locked(None),
        });
        LOG.log("vault created", Metadata::new());
        self.cancel_join();
        self.enter(Open::new(setup.vault, setup.keys))
    }

    pub(super) fn prepare_recovery_file(
        &mut self,
        conn: ConnId,
        old: Option<&[u8]>,
    ) -> Result<Reply, Error> {
        let (_, open) = self.open()?;
        let vault = open.vault.id();
        let old = old.map(|file| read_file(file, vault)).transpose()?;
        if let Some(old) = &old {
            let id = old.keys().id();
            let membership = open.vault.graph().membership();
            if !membership.recovery.iter().any(|k| k.id() == id) {
                return Err(fail(
                    Code::RecoveryFile,
                    "That recovery file has been replaced by a newer one.",
                ));
            }
        }
        let new = RecoverySecret::generate();
        let name = super::items::vault_name(open.vault.state());
        let reply = recovery_reply(vault, &new, &name);
        open.rotation = Some(Rotation { conn, new, old });
        Ok(reply)
    }

    pub(super) fn commit_recovery_file(&mut self, conn: ConnId) -> Result<(), Error> {
        let (store, open) = self.open()?;
        let rotation = open
            .rotation
            .as_ref()
            .filter(|r| r.conn == conn)
            .ok_or_else(|| invalid("There is nothing to finish."))?;
        let frames = open
            .vault
            .rotate_recovery(&rotation.new, rotation.old.as_ref(), now_ms())
            .map_err(vault_error)?;
        let stored = match open.vault.graph().membership().current_recovery() {
            Some(current) => {
                let id = current.id();
                store
                    .set_recovery(open.vault.graph(), &open.keys, current, &frames)
                    .map(|()| open.slot_recovery = Some(id))
            }
            None => store.append(open.vault.graph(), &frames),
        };
        if let Err(error) = stored {
            return Err(self.write_failed(&error));
        }
        open.rotation = None;
        LOG.log("recovery file replaced", Metadata::new());
        self.emit(Event::VaultChanged);
        self.reconcile(false);
        Ok(())
    }

    /// Opens a vault from the mailbox's frames with the recovery file and a new
    /// password. Written at `CommitSetup`, like a new vault.
    pub(crate) fn restore(
        &mut self,
        conn: ConnId,
        wanted: &Restore,
        frames: Vec<Frame>,
    ) -> Result<(), Error> {
        if self.disk.is_some() {
            return Err(fail(
                Code::VaultExists,
                "This computer already has a vault.",
            ));
        }
        let secret = &wanted.file.secret;
        let device_name = &wanted.device_name;
        let (graph, current) = opens(wanted.file.vault_id, secret, frames, wanted.partial)?;
        let record = password_record(wanted.password.expose())?;
        let device = DeviceKeys::generate();
        let (mut vault, _) = if current {
            Vault::recover(graph, secret, device.clone(), device_name, now_ms())
        } else {
            // An older file that may still reset: only this computer stays.
            Vault::take_back_control(
                graph,
                secret,
                BTreeMap::new(),
                device.clone(),
                device_name,
                &[],
                &[],
                now_ms(),
            )
        }
        .map_err(vault_error)?;
        vault
            .apply(vec![Op::PasswordSet(record.clone())], now_ms())
            .map_err(vault_error)?;
        let recovery = vault.graph().membership().current_recovery().copied();
        let recovery = recovery.ok_or_else(|| {
            fail(
                Code::RecoveryFile,
                "That recovery file cannot open this vault any more.",
            )
        })?;
        let graph = vault.graph();
        let frames = graph
            .ordered()
            .iter()
            .filter_map(|h| graph.get(h))
            .cloned()
            .collect();
        self.setup = Some(Setup {
            conn,
            vault,
            frames,
            keys: LocalKeys {
                root: Key::random(),
                device,
            },
            password: record,
            recovery,
        });
        LOG.log(
            "vault restored in memory",
            metadata! { "partial" => wanted.partial },
        );
        Ok(())
    }

    /// Signs a `Reset` with the recovery file: this computer and `keep` become
    /// the only members. Works when removed, under a new identity.
    pub(super) fn take_back_control(
        &mut self,
        file: &[u8],
        keep: &[PrincipalId],
        history: &[PrincipalId],
        password: &str,
    ) -> Result<(), Error> {
        let disk = self.disk.as_mut().ok_or_else(no_vault)?;
        let keys = disk
            .store
            .unlock(password)
            .map_err(|e| wrong_password(&e))?;
        let vault_id = disk.store.vault_id().map_err(|e| storage(&e))?;
        let secret = read_file(file, vault_id)?;

        let graph = load_graph(&disk.store).map_err(|e| storage(&e))?;
        let old = keys.device.pubs().id();
        let was_removed = graph.membership().removed.contains(&old);
        // The epoch keys this computer holds, needed when the file is older.
        let opened = Vault::open(graph, keys.device.clone());
        let known = opened.epoch_keys().clone();
        let name = device_name(opened.state(), old);
        let device = if was_removed {
            DeviceKeys::generate()
        } else {
            keys.device.clone()
        };
        if keep
            .iter()
            .any(|who| *who != old && !opened.graph().membership().is_member(who))
        {
            return Err(not_found());
        }
        let keep: Vec<PrincipalId> = keep.iter().copied().filter(|who| *who != old).collect();
        let membership = opened.graph().membership();
        if history.iter().any(|who| !membership.removed.contains(who)) {
            return Err(not_found());
        }
        let signer = secret.keys().id();
        let root = membership.on_root_line(&signer);
        if !root && !history.is_empty() {
            return Err(fail(
                Code::RecoveryFile,
                "This recovery file cannot bring back what removed computers saved. \
                 Untick them.",
            ));
        }
        let remove_only = !root && keep.is_empty() && !membership.is_member(&old);
        let current_file = membership.current_recovery().map(|k| k.id()) == Some(signer);
        // Its own earlier identity is always vouched for.
        let history: Vec<PrincipalId> = [old].iter().chain(history).copied().collect();
        let (mut vault, mut frames) = Vault::take_back_control(
            opened.lock(),
            &secret,
            known,
            device.clone(),
            &name,
            &keep,
            &history,
            now_ms(),
        )
        .map_err(|error| match error {
            VaultError::CannotTakeBack if remove_only && current_file => fail(
                Code::RecoveryFile,
                "This recovery file can only remove computers. Tick at least one to keep.",
            ),
            VaultError::CannotTakeBack => fail(
                Code::RecoveryFile,
                "That older recovery file cannot let this computer back in. Use your newest one.",
            ),
            other => vault_error(other),
        })?;

        // The password just given stays the password of this computer.
        let record = match &vault.state().password {
            Some((_, record)) if record.matches(password).unwrap_or(false) => record.clone(),
            _ => {
                let record = password_record(password)?;
                let set = vault.apply(vec![Op::PasswordSet(record.clone())], now_ms());
                frames.extend(set.map_err(vault_error)?);
                record
            }
        };
        let membership = vault.graph().membership();
        let current = *membership.current_recovery().ok_or_else(|| {
            fail(
                Code::RecoveryFile,
                "That recovery file cannot take back control.",
            )
        })?;
        let keys = LocalKeys {
            root: keys.root,
            device,
        };
        let graph = vault.graph();
        if let Err(error) = disk
            .store
            .replace_device(graph, &keys, &record, &current, &frames)
        {
            // Nothing was written: an open vault is unchanged.
            return Err(storage(&error));
        }
        // Stale after the reset; `enter` loads them again.
        disk.phase = Phase::Locked(None);
        LOG.log("took back control", Metadata::new());
        if let Err(error) = disk.store.clear_undone() {
            LOG.error(&error, Metadata::new());
        }
        // This computer made these changes: none of them is news here.
        if let Err(error) = disk.store.put_secret(&keys, super::sync::SEEN, None) {
            LOG.error(&error, Metadata::new());
        }
        self.effect(Effect::ClearClipboard);
        let mut open = Open::new(vault, keys);
        open.slot_recovery = Some(current.id());
        self.enter(open)?;
        self.emit(Event::VaultChanged);
        Ok(())
    }
}
