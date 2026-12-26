//! The app role: routing, the lock, passwords, settings and computers.

use std::collections::BTreeMap;

use logger::{Metadata, metadata};
use sha2::{Digest, Sha256};
use voult_core::PrincipalId;
use voult_core::crypto::{PasswordRecord, RecoverySecret};
use voult_core::frame::FrameKind;
use voult_core::generator;
use voult_core::graph::Graph;
use voult_core::items::normalize_name;
use voult_core::member::MemberOp;
use voult_core::ops::Op;
use voult_core::vault::Vault;
use voult_proto::app::{Device, MIN_PASSWORD, Reply, Request, Settings, Status, VaultState};
use voult_proto::{Code, Error, Event};
use voult_store::{LocalKeys, StoreError};

use super::sync::device_name;
use super::{
    ConnId, Disk, Effect, Engine, LOG, LockReason, NetCommand, Open, Phase, fail, invalid,
    load_graph, not_found, password_record, removed, storage,
};

const MAX_PASSWORD: usize = 10_000;

/// For a password being set. One that exists already is only compared.
pub(super) fn check_new_password(password: &str) -> Result<(), Error> {
    match password.chars().count() {
        0..MIN_PASSWORD => Err(invalid(format!(
            "Use at least {MIN_PASSWORD} characters for the password."
        ))),
        MIN_PASSWORD..=MAX_PASSWORD => Ok(()),
        _ => Err(invalid("That password is too long.")),
    }
}

pub(super) fn wrong_password(error: &StoreError) -> Error {
    match error {
        StoreError::WrongKey => fail(Code::WrongPassword, "Wrong password."),
        other => storage(other),
    }
}

/// This computer's keys, opened with its recovery file. Changes nothing.
pub(super) fn open_with_recovery(disk: &Disk, file: &[u8]) -> Result<LocalKeys, Error> {
    let vault_id = disk.store.vault_id().map_err(|e| storage(&e))?;
    let secret = super::recovery::read_file(file, vault_id)?;
    disk.store
        .unlock_with_recovery(&secret.keys())
        .map_err(|error| match error {
            StoreError::WrongKey => fail(
                Code::RecoveryFile,
                "That recovery file does not open this computer. If you made a newer one, use that.",
            ),
            other => storage(&other),
        })
}

impl Engine {
    pub(super) fn app(&mut self, conn: ConnId, request: Request) -> Result<Reply, Error> {
        use Request as R;
        match request {
            // The server answers `Subscribe`; activity is its business too.
            R::Subscribe => {}
            R::Activity => self.net.send(NetCommand::Focus),
            R::PromptSeen => self.effect(Effect::PromptSeen),
            R::Status => return Ok(Reply::Status(self.status())),
            R::Quit => {
                self.lock(LockReason::Quit);
                self.effect(Effect::Quit);
            }
            R::DismissNotice { notice } => self.dismiss(&notice)?,
            R::PrepareVault {
                name,
                device_name,
                password,
            } => return self.prepare_vault(conn, &name, &device_name, password.expose()),
            R::CommitSetup => self.commit_setup(conn)?,
            R::CancelSetup => {
                self.setup.take_if(|s| s.conn == conn);
            }
            R::Unlock { password } => self.unlock(password.expose())?,
            R::Lock => self.lock(LockReason::Manual),
            R::ChangePassword { current, new } => {
                self.change_password(current.expose(), new.expose())?;
            }
            R::ResetPassword { file, new } => self.reset_password(file.expose(), new.expose())?,

            R::List => return Ok(Reply::List(self.list()?)),
            R::Item { item } => return Ok(Reply::Item(Box::new(self.item(item)?))),
            R::Reveal {
                item,
                field,
                version,
            } => return Ok(Reply::Secret(self.reveal(item, &field, version)?)),
            R::Save { item, fields } => return Ok(Reply::Id(self.save(item, fields)?)),
            R::Trash { items } => self.bin(&items, |item| Op::Trash { item })?,
            R::Restore { items } => self.bin(&items, |item| Op::Restore { item })?,
            R::Purge { items } => self.bin(&items, |item| Op::Purge { item })?,
            R::UseVersion {
                item,
                field,
                version,
            } => self.use_version(item, field, version)?,
            R::Merge { into, from } => self.merge(into, from)?,
            R::SaveFolder { folder, name } => {
                return Ok(Reply::Folder(self.save_folder(folder, &name)?));
            }
            R::TrashFolder { folder } => self.trash_folder(folder)?,
            R::RenameVault { name } => {
                let name = normalize_name(&name)
                    .ok_or_else(|| invalid("A vault name has 1 to 48 characters."))?;
                self.set_value("name".to_owned(), name)?;
            }
            R::Copied { text } => self.copied(text.expose())?,
            R::Generate { options } => {
                let password = generator::generate(options);
                return Ok(Reply::Password(voult_proto::Text::new(password.expose())));
            }
            R::Strength { password, context } => {
                let context: Vec<&str> = context.iter().map(String::as_str).collect();
                let strength = generator::strength(password.expose(), &context);
                return Ok(Reply::Strength(strength));
            }

            R::Devices => return Ok(Reply::Devices(self.devices()?)),
            R::RenameDevice { device, name } => {
                let (_, open) = self.open()?;
                if !open.vault.graph().membership().is_member(&device) {
                    return Err(not_found());
                }
                let name = normalize_name(&name)
                    .ok_or_else(|| invalid("A computer name has 1 to 48 characters."))?;
                self.set_value(format!("device/{device}"), name)?;
            }
            R::RemoveDevice { device } => self.remove_device(device)?,

            // Answered by `Engine::request`, not here.
            R::PrepareRestore { .. }
            | R::CheckRecoveryFile { .. }
            | R::AllowNearby { .. }
            | R::ConnectMailbox { .. }
            | R::MailboxCode { .. } => return Err(invalid("Voult cannot do that here.")),

            R::AnswerJoin { session, allow } => self.answer_join(&session, allow)?,
            R::StartJoin {
                device_name,
                mailbox,
            } => self.start_join(device_name, mailbox)?,
            R::ConfirmJoin => self.confirm_join()?,
            R::CancelJoin => self.cancel_join(),
            R::FinishJoin { password } => self.finish_join(password.expose())?,
            R::DisconnectMailbox => self.disconnect_mailbox()?,
            R::CancelSignIn => self.cancel_sign_in()?,
            R::SyncNow => self.net.send(NetCommand::SyncNow),
            R::MoveItems { items, folder } => self.move_items(&items, folder)?,
            R::StartOver => self.start_over()?,
            R::RemoveVaultHere { vault } => self.remove_vault_here(vault)?,
            R::NeverSites => return Ok(Reply::NeverSites(self.never_sites()?)),
            R::ForgetNeverSite { origin } => self.forget_never(&origin)?,

            R::PrepareRecoveryFile { old } => {
                return self.prepare_recovery_file(conn, old.as_ref().map(|b| b.expose()));
            }
            R::CommitRecoveryFile => self.commit_recovery_file(conn)?,
            R::CancelRecoveryFile => {
                let (_, open) = self.open()?;
                open.rotation.take_if(|r| r.conn == conn);
            }
            R::TakeBackControl {
                file,
                keep,
                history,
                password,
            } => self.take_back_control(file.expose(), &keep, &history, password.expose())?,
            R::TakeBackChoices { password } => {
                return self.take_back_choices(password.as_ref().map(|p| p.expose()));
            }
            R::DismissTakeBackUndone => self.dismiss_undone()?,

            R::Settings => {
                self.open()?;
                return Ok(Reply::Settings(self.settings()));
            }
            R::SetSettings { settings } => self.set_settings(settings)?,
            R::Browsers => {
                // The user may have installed a browser since the daemon started.
                crate::manifests::refresh();
                return Ok(Reply::Browsers(self.browser_list()?));
            }
            R::AnswerBrowser { browser, allow } => self.answer_browser(&browser, allow)?,
            R::RemoveBrowser { browser } => {
                let (store, _) = self.open()?;
                store.remove_browser(&browser).map_err(|e| storage(&e))?;
                LOG.log("browser removed", Metadata::new());
            }

            R::PreviewImport { path, recovery } => {
                let recovery = recovery.as_ref().map(|file| file.expose());
                return self.preview_import(conn, &path, recovery);
            }
            R::CommitImport { include_duplicates } => {
                self.commit_import(conn, include_duplicates)?;
            }
            R::CancelImport => {
                let (_, open) = self.open()?;
                open.import.take_if(|i| i.conn == conn);
            }
            R::Export {
                path,
                kind,
                password,
                overwrite,
            } => self.export(&path, kind, password.expose(), overwrite)?,
        }
        Ok(Reply::Done)
    }

    /// Who a "Take back control" can keep, and whose saved data it can bring
    /// back. A removed computer has no open vault and needs the password.
    fn take_back_choices(&mut self, password: Option<&str>) -> Result<Reply, Error> {
        let nearby = self.net.nearby.clone();
        let disk = self.disk()?;
        let this = disk.store.device_pubs().map_err(|e| storage(&e))?.id();
        let opened;
        let vault = match &disk.phase {
            Phase::Unlocked(open) => &open.vault,
            Phase::Locked(_) => return Err(super::locked()),
            Phase::Removed(_) => {
                let Some(password) = password else {
                    return Err(fail(Code::WrongPassword, "Enter your master password."));
                };
                let keys = disk
                    .store
                    .unlock(password)
                    .map_err(|e| wrong_password(&e))?;
                let graph = load_graph(&disk.store).map_err(|e| storage(&e))?;
                opened = Vault::open(graph, keys.device.clone());
                &opened
            }
        };
        let membership = vault.graph().membership();
        let choice = describe(vault, this, &nearby);
        let others = |id: &&PrincipalId| **id != this;
        Ok(Reply::TakeBackChoices {
            members: (membership.members.keys().filter(others))
                .map(|id| choice(*id))
                .collect(),
            removed: (membership.removed.iter().filter(others))
                .map(|id| choice(*id))
                .collect(),
        })
    }

    fn dismiss_undone(&mut self) -> Result<(), Error> {
        let disk = self.disk()?;
        disk.store.clear_undone().map_err(|e| storage(&e))
    }

    fn status(&self) -> Status {
        let (mut vault_id, mut this_device, mut vault_name) = (None, None, None);
        let mut notices = Vec::new();
        if let Some(disk) = &self.disk {
            vault_id = disk.store.vault_id().ok();
            this_device = disk.store.device_pubs().ok().map(|d| d.id());
            match &disk.phase {
                Phase::Unlocked(open) => {
                    vault_name = Some(super::items::vault_name(open.vault.state()));
                    notices.clone_from(&open.notices);
                }
                Phase::Removed(_) => notices.push(voult_proto::app::Notice::RemovedHere),
                Phase::Locked(_) => {}
            }
        }
        let recovery_made_ms = self.graph().and_then(|graph| {
            let key = graph.membership().current_recovery()?.id();
            first_named(graph).get(&key).copied()
        });
        Status {
            state: self.vault_state(),
            vault_id,
            vault_name,
            this_device,
            recovery_file_lost: self.recovery_file_lost().unwrap_or(false),
            recovery_made_ms,
            sync: self.sync_status(),
            join: self.inviting.prompt.as_ref().map(|p| p.1.clone()),
            joining: self.joining.as_ref().map(|j| j.progress.clone()),
            browser: self.prompt.as_ref().map(|p| p.shown()),
            notices,
            locked_by: (self.locked_by).filter(|_| self.vault_state() == VaultState::Locked),
            take_back_undone: self.disk.as_ref().is_some_and(|d| d.store.undone()),
        }
    }

    /// The log of the vault here, unless this computer was removed from it.
    fn graph(&self) -> Option<&Graph> {
        match &self.disk.as_ref()?.phase {
            Phase::Unlocked(open) => Some(open.vault.graph()),
            Phase::Locked(graph) => graph.as_deref(),
            Phase::Removed(_) => None,
        }
    }

    /// `None` while the log is not at hand to tell.
    pub(super) fn recovery_file_lost(&self) -> Option<bool> {
        match &self.disk {
            Some(Disk {
                phase: Phase::Locked(None),
                ..
            }) => None,
            _ => Some(
                self.graph()
                    .is_some_and(|g| g.membership().current_recovery().is_none()),
            ),
        }
    }

    fn unlock(&mut self, password: &str) -> Result<(), Error> {
        let disk = self.disk()?;
        let keys = disk.store.unlock(password).map_err(|error| {
            let mut refused = wrong_password(&error);
            let graph = match &disk.phase {
                Phase::Locked(Some(graph)) => Some(graph),
                _ => None,
            };
            if refused.code == Code::WrongPassword
                && graph.is_some_and(|g| g.membership().members.len() > 1)
            {
                refused.message = "Wrong password. If you changed your password on another \
                                   computer, use the old one here once."
                    .to_owned();
            }
            refused
        })?;
        let graph = match &mut disk.phase {
            Phase::Unlocked(_) => return Ok(()),
            Phase::Removed(_) => {
                // The first chance to delete the sealed sign-in.
                if let Err(error) = disk.store.put_secret(&keys, "mailbox", None) {
                    LOG.error(&error, Metadata::new());
                }
                return Err(removed());
            }
            Phase::Locked(graph) => graph.take(),
        };
        let graph = match graph {
            Some(graph) => *graph,
            None => load_graph(&disk.store).map_err(|e| storage(&e))?,
        };
        let vault = Vault::open(graph, keys.device.clone());
        self.enter(Open::new(vault, keys))
    }

    /// Makes an opened vault the current one.
    pub(super) fn enter(&mut self, open: Box<Open>) -> Result<(), Error> {
        let disk = self.disk()?;
        let member = open
            .vault
            .graph()
            .membership()
            .is_member(&open.keys.device.pubs().id());
        if !member {
            disk.phase = Phase::Removed(Some(Box::new(open.vault.lock())));
            self.forget_sync();
            self.emit(Event::Locked);
            return Err(removed());
        }
        disk.phase = Phase::Unlocked(open);
        self.locked_by = None;
        // Whatever this replaced has just unlocked its pages.
        if let Ok((_, open)) = self.open() {
            open.repin();
        }
        self.load_notices();
        LOG.log("unlocked", Metadata::new());
        self.emit(Event::Unlocked);
        self.effect(Effect::IdleLimit(self.settings().idle_minutes));
        // Frames that waited, keys to hand on, a password changed elsewhere.
        if let Err(error) = self.ingest(Vec::new(), "") {
            LOG.warn(
                format!("cannot apply waiting changes: {error}"),
                Metadata::new(),
            );
        }
        self.reconcile(true);
        self.save_link();
        self.join_unlocked();
        for (_, reply) in self.unlocking.drain(..) {
            let _ = reply.send(Ok(voult_proto::browser::Reply::Done));
        }
        Ok(())
    }

    fn change_password(&mut self, current: &str, new: &str) -> Result<(), Error> {
        check_new_password(new)?;
        let (store, _) = self.open()?;
        store.unlock(current).map_err(|e| wrong_password(&e))?;
        let record = password_record(new)?;
        self.rekey(record)
    }

    /// A password change made here: new local root and the frame announcing it,
    /// in one transaction.
    pub(super) fn rekey(&mut self, record: PasswordRecord) -> Result<(), Error> {
        let (store, open) = self.open()?;
        let frames = open
            .vault
            .apply(vec![Op::PasswordSet(record.clone())], super::now_ms())
            .map_err(super::vault_error)?;
        let current = open.vault.graph().membership().current_recovery();
        // Without a current recovery key the slot is sealed to one nobody holds.
        let pubs = current
            .copied()
            .unwrap_or_else(|| recovery_throwaway().keys().pubs());
        let id = current.map(|k| k.id());
        match store.change_password(open.vault.graph(), &open.keys, &record, &pubs, &frames) {
            Ok(keys) => {
                #[cfg(debug_assertions)]
                pause_after_password_commit();
                open.set_keys(keys);
                open.slot_recovery = id;
            }
            Err(error) => return Err(self.write_failed(&error)),
        }
        // The notices are sealed under the new root already.
        self.made_password_change(&frames);
        self.emit(Event::VaultChanged);
        self.reconcile(false);
        Ok(())
    }

    fn reset_password(&mut self, file: &[u8], new: &str) -> Result<(), Error> {
        check_new_password(new)?;
        let disk = self.disk()?;
        if matches!(disk.phase, Phase::Removed(_)) {
            return Err(removed());
        }
        let keys = open_with_recovery(disk, file)?;
        let record = password_record(new)?;
        // Unlocked, it is an ordinary change: the root is the same.
        if matches!(disk.phase, Phase::Unlocked(_)) {
            return self.rekey(record);
        }
        let graph = load_graph(&disk.store).map_err(|e| storage(&e))?;
        let mut open = Open::new(Vault::open(graph, keys.device.clone()), keys);
        // Change the password before anything reports the vault as unlocked.
        let frames = open
            .vault
            .apply(vec![Op::PasswordSet(record.clone())], super::now_ms())
            .map_err(super::vault_error)?;
        let pubs = open.vault.graph().membership().current_recovery();
        let pubs = pubs
            .copied()
            .unwrap_or_else(|| recovery_throwaway().keys().pubs());
        let keys = disk
            .store
            .change_password(open.vault.graph(), &open.keys, &record, &pubs, &frames)
            .map_err(|e| storage(&e))?;
        open.set_keys(keys);
        self.enter(open)
    }

    fn set_settings(&mut self, settings: Settings) -> Result<(), Error> {
        let (store, _) = self.open()?;
        if settings
            .idle_minutes
            .is_some_and(|m| !(1..=240).contains(&m))
        {
            return Err(invalid("Choose between 1 minute and 4 hours, or never."));
        }
        if !(1..=3600).contains(&settings.clear_clipboard_seconds) {
            return Err(invalid("Choose between 1 second and 1 hour."));
        }
        store
            .put_state("settings", &settings)
            .map_err(|e| storage(&e))?;
        self.effect(Effect::IdleLimit(settings.idle_minutes));
        Ok(())
    }

    /// The secret is on the clipboard already. If a lock overtook this message,
    /// its clearing is over, so the secret is cleared now.
    pub(super) fn copied(&mut self, text: &str) -> Result<(), Error> {
        self.effect(Effect::WatchClipboard {
            sha256: Sha256::digest(text.as_bytes()).into(),
            seconds: self.settings().clear_clipboard_seconds,
        });
        let open = self.open().map(drop);
        if open.is_err() {
            self.effect(Effect::ClearClipboard);
        }
        open
    }

    fn devices(&mut self) -> Result<Vec<Device>, Error> {
        let nearby = self.net.nearby.clone();
        let (_, open) = self.open()?;
        let this = open.keys.device.pubs().id();
        let device = describe(&open.vault, this, &nearby);
        let members = open.vault.graph().membership().members.keys();
        Ok(members.map(|id| device(*id)).collect())
    }

    fn remove_device(&mut self, device: PrincipalId) -> Result<(), Error> {
        let (_, open) = self.open()?;
        if device == open.keys.device.pubs().id() {
            return Err(invalid("You cannot remove the computer you are using."));
        }
        self.change(|vault, now| vault.remove_device(device, now))?;
        LOG.log(
            "computer removed",
            metadata! { "device" => voult_core::crypto::device_tag(device) },
        );
        Ok(())
    }

    pub(super) fn is_removed(&self) -> bool {
        self.vault_state() == VaultState::Removed
    }

    /// `Status.state`, for the browser role.
    pub(super) fn is_unlocked(&self) -> bool {
        self.vault_state() == VaultState::Unlocked
    }
}

/// What is shown of a computer, a removed one too.
fn describe<'a>(
    vault: &'a Vault,
    this: PrincipalId,
    nearby: &'a [[u8; 32]],
) -> impl Fn(PrincipalId) -> Device + 'a {
    let graph = vault.graph();
    let mut seen: BTreeMap<PrincipalId, u64> = BTreeMap::new();
    for frame in graph.ordered().iter().filter_map(|h| graph.get(h)) {
        let header = frame.header();
        let last = seen.entry(header.author).or_default();
        *last = (*last).max(header.created_ms);
    }
    let added = first_named(graph);
    move |id| Device {
        id,
        name: device_name(vault.state(), id),
        this: id == this,
        added_ms: added.get(&id).copied().unwrap_or_default(),
        last_seen_ms: seen.get(&id).copied(),
        nearby: (graph.membership().members.get(&id))
            .is_some_and(|member| nearby.contains(&member.net)),
    }
}

/// When the log first names each computer and each recovery key, by the clock
/// of the computer that wrote it.
fn first_named(graph: &Graph) -> BTreeMap<PrincipalId, u64> {
    let mut named = BTreeMap::new();
    for frame in graph.ordered().iter().filter_map(|h| graph.get(h)) {
        let header = frame.header();
        if header.kind != FrameKind::Member {
            continue;
        }
        let ids: Vec<PrincipalId> = match MemberOp::decode(frame.body()) {
            Some(MemberOp::Genesis {
                recovery,
                first_device,
                ..
            }) => vec![recovery.id(), first_device.id()],
            Some(MemberOp::Add { device, .. }) => vec![device.id()],
            Some(MemberOp::Reset { members, .. }) => members.iter().map(|d| d.id()).collect(),
            Some(MemberOp::RotateRecovery { recovery, .. }) => vec![recovery.id()],
            _ => Vec::new(),
        };
        for id in ids {
            named.entry(id).or_insert(header.created_ms);
        }
    }
    named
}

/// For `scripts/test-daemon/kill.py`, debug builds only: holds the reply back
/// after a password change is committed, so that a kill can land in between.
#[cfg(debug_assertions)]
fn pause_after_password_commit() {
    let wait = std::env::var("VOULT_PAUSE_AFTER_PASSWORD_COMMIT_MS");
    if let Some(ms) = wait.ok().and_then(|ms| ms.parse().ok()) {
        LOG.log("paused after committing a password change", Metadata::new());
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// A recovery key that nobody will ever hold.
fn recovery_throwaway() -> RecoverySecret {
    RecoverySecret::generate()
}
