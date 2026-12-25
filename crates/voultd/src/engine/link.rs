//! What the engine and the sync runtime (`crate::sync`) tell each other. The
//! engine publishes what may run ([`Peers`], [`Wanted`]) and sends commands;
//! the runtime does the I/O and reports back through [`Peer`] jobs.

use logger::{Metadata, metadata};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use voult_core::VaultId;
use voult_core::crypto::{DeviceKeys, RecoverySecret};
use voult_core::recovery::{self, RecoveryFile};
use voult_proto::app::Reply;
use voult_proto::app::{Provider, SigningIn, SyncState, SyncStatus};
use voult_proto::{Code, Error, Event, Text};
use voult_sync::mailbox::State as MailboxState;
use voult_sync::signin::Secret;
use voult_sync::{Own, Peers};

use super::{
    AppReply, ConnId, Disk, Engine, LOG, Peer, Phase, fail, invalid, locked, no_vault, removed,
    storage,
};

/// The name the mailbox connection is sealed under.
const SECRET: &str = "mailbox";
/// What the mailbox loop knows of each pack (not secret).
pub(super) const PACKS: &str = "mailbox";

/// Work the runtime does for the engine.
pub(crate) enum NetCommand {
    Connect {
        provider: Provider,
        reply: AppReply,
    },
    /// The pasted code, or the folder path for [`Provider::Folder`].
    Code {
        code: Text,
        reply: AppReply,
    },
    /// Ends a sign-in in progress. The mailbox itself follows `Wanted`.
    CancelSignIn,
    SyncNow,
    /// The app is in front: look at the mailbox soon.
    Focus,
    Nearby {
        on: bool,
        reply: AppReply,
    },
    Join {
        device: DeviceKeys,
        name: String,
        mailbox: bool,
        attempt: u64,
    },
    /// The user says the other computer shows the same number.
    ConfirmJoin,
    CancelJoin,
    /// Downloads and checks as `Restore` does, and keeps nothing.
    CheckRestore {
        vault_id: VaultId,
        secret: RecoverySecret,
        reply: AppReply,
    },
    Restore {
        conn: ConnId,
        vault_id: VaultId,
        secret: RecoverySecret,
        device_name: String,
        password: Text,
        reply: AppReply,
    },
}

/// A connected mailbox. Kept in memory while locked.
#[derive(Clone)]
pub(crate) struct Link {
    pub provider: Provider,
    /// The refresh token, or the folder path.
    pub secret: Secret,
    /// A new connection gets a new number; the runtime restarts on it.
    pub generation: u64,
    /// What the mailbox loop saved last time.
    pub saved: Vec<u8>,
}

impl PartialEq for Link {
    fn eq(&self, other: &Self) -> bool {
        self.generation == other.generation
    }
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    provider: Provider,
    secret: String,
}

/// What should be running.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Wanted {
    pub unlocked: bool,
    pub sync_nearby: bool,
    pub link: Option<Link>,
    /// Removed from the vault, or quitting: everything stops.
    pub stopped: bool,
}

/// The runtime's ends of the channels.
pub(crate) struct NetLink {
    pub peer: Peer,
    pub commands: mpsc::UnboundedReceiver<NetCommand>,
    pub peers: watch::Receiver<Peers>,
    pub wanted: watch::Receiver<Wanted>,
}

/// The engine's ends, and what it keeps of the sync state.
pub(super) struct Net {
    pub commands: mpsc::UnboundedSender<NetCommand>,
    pub peers: watch::Sender<Peers>,
    pub wanted: watch::Sender<Wanted>,
    pub link: Option<Link>,
    /// The disk does not have `link` yet: sealed or deleted at the next chance.
    pub unsealed: bool,
    generations: u64,
    mailbox: MailboxState,
    last_ms: Option<u64>,
    /// `net` ids of the members connected over the local network.
    pub nearby: Vec<[u8; 32]>,
    signing_in: Option<SigningIn>,
    pub joinable_until_ms: Option<u64>,
    /// The last status told to clients.
    told: SyncStatus,
    pub quitting: bool,
}

impl Net {
    pub(super) fn new(
        commands: mpsc::UnboundedSender<NetCommand>,
        peers: watch::Sender<Peers>,
        wanted: watch::Sender<Wanted>,
    ) -> Self {
        Self {
            commands,
            peers,
            wanted,
            link: None,
            unsealed: false,
            generations: 0,
            mailbox: MailboxState::Starting,
            last_ms: None,
            nearby: Vec::new(),
            signing_in: None,
            joinable_until_ms: None,
            told: SyncStatus::default(),
            quitting: false,
        }
    }

    pub(super) fn send(&self, command: NetCommand) {
        // Without a runtime (tests of the engine alone) nothing happens.
        let _ = self.commands.send(command);
    }
}

impl Engine {
    pub(crate) fn sync_status(&self) -> SyncStatus {
        let net = &self.net;
        let provider = net.link.as_ref().map(|l| l.provider);
        let others = !net.peers.borrow().members.is_empty();
        let nearby = u32::try_from(net.nearby.len()).unwrap_or(u32::MAX);
        let state = match provider {
            Some(_) => match net.mailbox {
                MailboxState::SignIn => SyncState::SignInNeeded,
                MailboxState::Synced => SyncState::Synced,
                MailboxState::Starting | MailboxState::Syncing => SyncState::Syncing,
                MailboxState::Offline | MailboxState::Waiting | MailboxState::Full => {
                    SyncState::Waiting
                }
            },
            None if nearby > 0 => SyncState::Synced,
            None if others => SyncState::Waiting,
            None => SyncState::NotBackedUp,
        };
        SyncStatus {
            mailbox: provider,
            state,
            last_ms: net.last_ms,
            nearby,
            signing_in: net.signing_in,
            joinable_until_ms: net.joinable_until_ms,
        }
    }

    /// Run after every command and job: tells the runtime and the clients what
    /// changed. Cheap when nothing did.
    #[inline(never)]
    pub(super) fn publish(&mut self) {
        let mut own = self.net.peers.borrow().own.clone();
        let mut members = self.net.peers.borrow().members.clone();
        let mut grown = self.net.peers.borrow().grown;
        let mut unlocked = false;
        let mut removed = false;
        match &self.disk {
            None => own = None,
            Some(disk) => {
                let graph = match &disk.phase {
                    Phase::Unlocked(open) => {
                        unlocked = true;
                        let vault = open.vault.id();
                        let device = open.keys.device.pubs().id();
                        own = Some(Own {
                            vault_tag: voult_sync::vault_tag(&vault),
                            device_tag: voult_sync::device_tag(&vault, &device),
                            net: zeroize::Zeroizing::new(*open.keys.device.net_secret().expose()),
                        });
                        Some(open.vault.graph())
                    }
                    Phase::Locked(graph) => graph.as_deref(),
                    Phase::Removed(_) => {
                        removed = true;
                        own = None;
                        None
                    }
                };
                if let Some(graph) = graph {
                    let mine = disk.store.device_pubs().map(|d| d.net).ok();
                    members = graph
                        .membership()
                        .members
                        .values()
                        .map(|d| d.net)
                        .filter(|net| Some(*net) != mine)
                        .collect();
                    grown = graph.len() as u64;
                }
            }
        }
        if own.is_none() || self.net.quitting {
            own = None;
            members.clear();
        }
        self.net.peers.send_if_modified(|peers| {
            let same = match (&peers.own, &own) {
                (Some(a), Some(b)) => a.device_tag == b.device_tag && *a.net == *b.net,
                (a, b) => a.is_none() && b.is_none(),
            };
            let changed = !same || peers.members != members || peers.grown != grown;
            *peers = Peers {
                own,
                members,
                grown,
            };
            changed
        });
        let wanted = Wanted {
            unlocked,
            sync_nearby: self.settings().sync_nearby,
            link: self.net.link.clone(),
            stopped: removed || self.net.quitting,
        };
        self.net.wanted.send_if_modified(|current| {
            let changed = *current != wanted;
            *current = wanted;
            changed
        });
        if self.disk.as_mut().is_some_and(|d| d.store.take_news()) {
            self.emit(Event::TakeBackUndone);
        }
        if let Some(lost) = self.recovery_file_lost()
            && lost != self.told_lost
        {
            self.told_lost = lost;
            self.emit(Event::RecoveryFileLost { lost });
        }
        let status = self.sync_status();
        if status != self.net.told {
            self.net.told = status.clone();
            self.emit(Event::SyncStatus(status));
        }
    }

    /// A mailbox is connected: from a sign-in, or a folder.
    pub(crate) fn linked(&mut self, provider: Provider, secret: Secret) {
        self.net.generations += 1;
        self.net.link = Some(Link {
            provider,
            secret,
            generation: self.net.generations,
            saved: Vec::new(),
        });
        self.net.mailbox = MailboxState::Starting;
        self.net.signing_in = None;
        self.net.last_ms = None;
        self.net.unsealed = true;
        LOG.log("mailbox connected", Metadata::new());
        self.save_link();
    }

    /// Seals or deletes the connection, or loads it after a restart. Does nothing
    /// while there is no open vault.
    pub(super) fn save_link(&mut self) {
        let Some(Disk {
            store,
            phase: Phase::Unlocked(open),
        }) = &mut self.disk
        else {
            return;
        };
        let keys = &open.keys;
        if !self.net.unsealed {
            if self.net.link.is_some() {
                return;
            }
            let sealed = match store.secret(keys, SECRET) {
                Ok(Some(bytes)) => serde_json::from_slice::<Sealed>(&bytes).ok(),
                Ok(None) => None,
                Err(error) => return LOG.error(&error, Metadata::new()),
            };
            let Some(sealed) = sealed else { return };
            let saved = store.state(PACKS).ok().flatten().unwrap_or_default();
            self.net.generations += 1;
            self.net.link = Some(Link {
                provider: sealed.provider,
                secret: Secret::new(sealed.secret),
                generation: self.net.generations,
                saved,
            });
            return;
        }
        let bytes = self.net.link.as_ref().map(|link| {
            let sealed = Sealed {
                provider: link.provider,
                secret: link.secret.expose().to_owned(),
            };
            zeroize::Zeroizing::new(serde_json::to_vec(&sealed).unwrap_or_default())
        });
        let done = store
            .put_secret(keys, SECRET, bytes.as_ref().map(|b| b.as_slice()))
            // What was known of the old account's files says nothing about this one.
            .and_then(|()| store.put_state(PACKS, &Vec::<u8>::new()));
        match done {
            Ok(()) => self.net.unsealed = false,
            Err(error) => LOG.error(&error, Metadata::new()),
        }
    }

    pub(super) fn disconnect_mailbox(&mut self) -> Result<(), Error> {
        match self.disk.as_ref().map(|d| &d.phase) {
            Some(Phase::Locked(_)) => return Err(locked()),
            Some(Phase::Removed(_)) => return Err(removed()),
            _ => {}
        }
        self.net.send(NetCommand::CancelSignIn);
        self.net.signing_in = None;
        if self.net.link.take().is_some() {
            self.net.unsealed = true;
            LOG.log("mailbox disconnected", Metadata::new());
        }
        self.save_link();
        Ok(())
    }

    /// The connected account, if any, is not touched.
    pub(super) fn cancel_sign_in(&mut self) -> Result<(), Error> {
        self.may_connect()?;
        self.net.send(NetCommand::CancelSignIn);
        self.net.signing_in = None;
        Ok(())
    }

    /// Signing in works without a vault (joining, restoring) and when unlocked.
    fn may_connect(&self) -> Result<(), Error> {
        match self.disk.as_ref().map(|d| &d.phase) {
            Some(Phase::Locked(_)) => Err(locked()),
            Some(Phase::Removed(_)) => Err(removed()),
            _ => Ok(()),
        }
    }

    pub(super) fn connect_mailbox(&mut self, provider: Provider, reply: AppReply) {
        match self.may_connect() {
            Ok(()) => self.net.send(NetCommand::Connect { provider, reply }),
            Err(error) => drop(reply.send(Err(error))),
        }
    }

    pub(super) fn mailbox_code(&mut self, code: Text, reply: AppReply) {
        match self.may_connect() {
            Ok(()) => self.net.send(NetCommand::Code { code, reply }),
            Err(error) => drop(reply.send(Err(error))),
        }
    }

    /// The checks that need no new password, so that a wrong file is refused
    /// before one is typed.
    pub(super) fn check_recovery_file(&mut self, file: &[u8], reply: AppReply) {
        let checked = match &self.disk {
            Some(disk) if matches!(disk.phase, Phase::Removed(_)) => Err(removed()),
            Some(disk) => super::app::open_with_recovery(disk, file).map(|_| None),
            None => self.restorable(file).map(Some),
        };
        match checked {
            Ok(None) => drop(reply.send(Ok(Reply::Done))),
            Ok(Some(file)) => self.net.send(NetCommand::CheckRestore {
                vault_id: file.vault_id,
                secret: file.secret,
                reply,
            }),
            Err(error) => drop(reply.send(Err(error))),
        }
    }

    /// A recovery file and a mailbox to look for its vault in.
    fn restorable(&self, file: &[u8]) -> Result<RecoveryFile, Error> {
        if self.net.link.is_none() {
            return Err(fail(Code::SignIn, "Connect Drive or Dropbox first."));
        }
        recovery::parse(file).map_err(|error| fail(Code::RecoveryFile, error.to_string()))
    }

    pub(super) fn prepare_restore(
        &mut self,
        conn: ConnId,
        file: &[u8],
        device_name: String,
        password: Text,
        reply: AppReply,
    ) {
        let checked = (|| {
            if self.disk.is_some() {
                return Err(fail(
                    Code::VaultExists,
                    "This computer already has a vault.",
                ));
            }
            super::app::check_new_password(password.expose())?;
            self.restorable(file)
        })();
        match checked {
            Ok(file) => self.net.send(NetCommand::Restore {
                conn,
                vault_id: file.vault_id,
                secret: file.secret,
                device_name,
                password,
                reply,
            }),
            Err(error) => drop(reply.send(Err(error))),
        }
    }

    pub(crate) fn report_joinable(&mut self, until_ms: Option<u64>) {
        self.net.joinable_until_ms = until_ms;
    }

    pub(crate) fn report_signing_in(&mut self, state: Option<SigningIn>) {
        self.net.signing_in = state;
    }

    pub(crate) fn report_mailbox(&mut self, state: MailboxState, synced: Option<u64>) {
        self.net.mailbox = state;
        if let Some(synced) = synced {
            self.net.last_ms = Some(synced.saturating_mul(1000));
        }
    }

    pub(crate) fn report_nearby(&mut self, ids: Vec<[u8; 32]>) {
        if ids.len() > self.net.nearby.len() && self.net.link.is_none() {
            self.net.last_ms = Some(super::now_ms());
        }
        // One computer gone and another come leaves the status as it was, but
        // whoever shows Devices has to ask again.
        let swapped = ids.len() == self.net.nearby.len() && ids != self.net.nearby;
        self.net.nearby = ids;
        if swapped {
            self.emit(Event::SyncStatus(self.sync_status()));
        }
    }

    pub(crate) fn save_mailbox_state(&mut self, generation: u64, bytes: Vec<u8>) {
        let Some(link) = &mut self.net.link else {
            return;
        };
        if link.generation != generation {
            return;
        }
        link.saved.clone_from(&bytes);
        if let Some(disk) = &mut self.disk
            && let Err(error) = disk.store.put_state(PACKS, &bytes)
        {
            LOG.warn(format!("cannot save sync state: {error}"), Metadata::new());
        }
    }

    /// This computer was removed: nothing of the sync runs on, and the cloud
    /// sign-in is forgotten, also while locked.
    pub(super) fn forget_sync(&mut self) {
        self.net.send(NetCommand::CancelSignIn);
        self.net.link = None;
        // If it cannot be deleted now, at the next chance.
        self.net.unsealed = match self.disk.as_mut().map(|d| d.store.forget_secret(SECRET)) {
            Some(Err(error)) => {
                LOG.error(&error, Metadata::new());
                true
            }
            _ => false,
        };
        self.net.signing_in = None;
        self.net.joinable_until_ms = None;
        self.net.nearby.clear();
        self.net.last_ms = None;
        self.net.mailbox = MailboxState::Starting;
        self.end_inviting();
    }

    /// Only on a removed computer: deletes its vault and every trace of it.
    pub(super) fn start_over(&mut self) -> Result<(), Error> {
        match self.disk.as_ref().map(|d| &d.phase) {
            Some(Phase::Removed(_)) => {}
            None => return Err(no_vault()),
            Some(_) => return Err(invalid("This computer was not removed.")),
        }
        let path = self
            .disk
            .as_ref()
            .map(|d: &Disk| d.store.path().to_owned())
            .ok_or_else(no_vault)?;
        self.forget_sync();
        self.net.unsealed = false;
        // Closed before the files go.
        self.disk = None;
        let name = path.file_name().unwrap_or_default().to_os_string();
        // The database first: without it nothing of the rest is read again.
        for suffix in ["", "-wal", "-shm", ".tmp"] {
            let mut file = name.clone();
            file.push(suffix);
            match std::fs::remove_file(path.with_file_name(file)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    LOG.error(
                        format!("cannot delete the old vault: {error}"),
                        metadata! { "part" => suffix },
                    );
                    return Err(storage(&error.into()));
                }
                _ => {}
            }
        }
        LOG.log("removed vault deleted", Metadata::new());
        self.emit(Event::Locked);
        Ok(())
    }
}
