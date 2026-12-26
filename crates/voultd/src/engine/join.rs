//! Joining (voult-sync DESIGN section 4), the engine's half of both sides. The
//! runtime carries the bytes; everything that decides is here.

use std::collections::HashMap;

use logger::{Metadata, metadata};
use tokio::sync::mpsc;
use voult_core::crypto::{DeviceKeys, Key, PasswordRecord};
use voult_core::vault::Vault;
use voult_proto::app::{JoinFailure, JoinPrompt, Joining};
use voult_proto::{Code, Error, Event};
use voult_store::{LocalKeys, NewVault, Store};
use voult_sync::join::{Identity, Inviter, InviterEvent, Output, SessionId, session_of};

use super::{
    Disk, Effect, Engine, LOG, NetCommand, Open, Phase, Window, fail, invalid, now_ms, storage,
};

/// Join carriers talking to the [`Inviter`] at once. One session is served. The
/// carrier of a request it did not take on is dropped, which ends it: at once
/// when unlocked, at the unlock otherwise, as only then is it known which.
const MAX_CARRIERS: usize = 8;

/// What a carrier has to send.
pub(crate) enum Outgoing {
    Message(Vec<u8>),
    /// Over the mailbox the log travels as packs: upload it first.
    AfterUpload(Vec<u8>),
}

/// The way back to one computer that asks to join.
pub(crate) struct Carrier {
    pub out: mpsc::UnboundedSender<Outgoing>,
    pub mailbox: bool,
}

/// The inviting side.
#[derive(Default)]
pub(super) struct Inviting {
    inviter: Inviter,
    carriers: HashMap<SessionId, Carrier>,
    pub prompt: Option<(SessionId, JoinPrompt)>,
}

impl Inviting {
    /// Whether the clock has to be watched.
    pub fn busy(&self) -> bool {
        self.prompt.is_some() || !self.carriers.is_empty()
    }
}

/// The new computer.
pub(super) struct NewJoin {
    /// Tells stale reports of an earlier attempt apart.
    attempt: u64,
    pub progress: Joining,
    device: DeviceKeys,
    /// The received log, held in memory until the password is checked.
    vault: Option<Box<Vault>>,
}

fn fresh() -> [u8; 32] {
    voult_core::crypto::random()
}

impl Engine {
    // -- the existing computer

    fn identity(&mut self) -> Option<Identity> {
        let (_, open) = self.open().ok()?;
        Some(Identity {
            vault_id: open.vault.id(),
            pubs: open.keys.device.pubs(),
        })
    }

    /// A message from a computer that asks to join. `carrier` comes with the
    /// first one.
    pub(crate) fn join_message(&mut self, bytes: &[u8], carrier: Option<Carrier>) {
        if !matches!(
            self.disk.as_ref().map(|d| &d.phase),
            Some(Phase::Locked(_) | Phase::Unlocked(_))
        ) {
            return;
        }
        let me = self.identity();
        let mut newcomer = None;
        if let (Some(carrier), Some(session)) = (carrier, session_of(bytes)) {
            let carriers = &mut self.inviting.carriers;
            carriers.retain(|_, c| !c.out.is_closed());
            // Without a way back the inviter must not take it on.
            if carriers.len() >= MAX_CARRIERS || carriers.contains_key(&session) {
                return;
            }
            carriers.insert(session, carrier);
            newcomer = Some(session);
        }
        let out = self
            .inviting
            .inviter
            .receive(bytes, me.as_ref(), fresh(), now_ms());
        // Unlocked, a request that is taken on is answered at once. One that was
        // not would keep its carrier, and the mailbox's others, waiting.
        if let Some(session) = newcomer
            && me.is_some()
            && !out.send.iter().any(|m| session_of(m) == Some(session))
        {
            self.inviting.carriers.remove(&session);
        }
        self.invited(out);
    }

    /// The carrier lost the other side.
    pub(crate) fn join_dropped(&mut self, session: SessionId) {
        self.inviting.carriers.remove(&session);
        let out = self.inviting.inviter.dropped(session, now_ms());
        self.invited(out);
    }

    #[inline(never)]
    pub(super) fn join_tick(&mut self) {
        let out = self.inviting.inviter.tick(now_ms());
        self.invited(out);
    }

    /// A Hello that waited for the unlock is answered now.
    pub(super) fn join_unlocked(&mut self) {
        if let Some(me) = self.identity() {
            let out = self.inviting.inviter.unlocked(&me, fresh(), now_ms());
            let taken: Vec<SessionId> = out.send.iter().filter_map(|m| session_of(m)).collect();
            self.inviting.carriers.retain(|s, _| taken.contains(s));
            self.invited(out);
        }
    }

    /// Locking ends every session: one that waits for an unlock can only start
    /// while already locked.
    pub(super) fn join_locked(&mut self) {
        let out = self.inviting.inviter.locked(now_ms());
        self.invited(out);
        self.inviting.carriers.clear();
    }

    /// **Add on this network** ended: whoever has not been allowed yet is let
    /// go. A vault already on its way is not cut off.
    pub(crate) fn close_network_joining(&mut self) {
        let network = self.inviting.carriers.iter().filter(|(_, c)| !c.mailbox);
        for session in network.map(|(s, _)| *s).collect::<Vec<_>>() {
            self.join_dropped(session);
        }
    }

    pub(super) fn end_inviting(&mut self) {
        if self.inviting.prompt.take().is_some() {
            self.emit(Event::JoinRequestGone);
        }
        // Dropping the senders ends the carriers. The failure count stays.
        let sessions: Vec<SessionId> = self.inviting.carriers.drain().map(|(s, _)| s).collect();
        for session in sessions {
            let _ = self.inviting.inviter.dropped(session, now_ms());
        }
    }

    fn invited(&mut self, out: Output<InviterEvent>) {
        for message in out.send {
            if let Some(carrier) = session_of(&message).and_then(|s| self.inviting.carriers.get(&s))
            {
                let _ = carrier.out.send(Outgoing::Message(message));
            }
        }
        for event in out.events {
            match event {
                // Whoever can write to the mailbox can ask, so no password
                // window opens by itself.
                InviterEvent::Locked => self.effect(Effect::JoinWaiting),
                InviterEvent::Compare {
                    session,
                    device_name,
                    number,
                    expires_ms,
                } => {
                    let prompt = JoinPrompt {
                        session: hex::encode(session),
                        device_name,
                        number,
                        expires_ms,
                    };
                    self.inviting.prompt = Some((session, prompt.clone()));
                    self.emit(Event::JoinRequest(prompt));
                    self.effect(Effect::OpenWindow(Window::Prompt));
                }
                InviterEvent::Gone { session } => {
                    self.inviting.carriers.remove(&session);
                    if self.inviting.prompt.take_if(|p| p.0 == session).is_some() {
                        self.emit(Event::JoinRequestGone);
                    } else {
                        self.effect(Effect::JoinGone);
                    }
                }
            }
        }
    }

    pub(super) fn answer_join(&mut self, session: &str, allow: bool) -> Result<(), Error> {
        self.open()?;
        let session = self
            .inviting
            .prompt
            .as_ref()
            .filter(|(_, p)| p.session == session)
            .map(|(id, _)| *id)
            .ok_or_else(|| invalid("That request is no longer open."))?;
        if !allow {
            let out = self.inviting.inviter.refuse(session, now_ms());
            self.invited(out);
            return Ok(());
        }
        let Some(device) = self.inviting.inviter.allow(session, now_ms()) else {
            return Err(invalid("That request is no longer open."));
        };
        self.inviting.prompt = None;
        self.emit(Event::JoinRequestGone);
        let carrier = self.inviting.carriers.remove(&session);
        // Stored before anything is told to the new computer.
        let added = self.change(|vault, now| vault.add_device(device.pubs, &device.name, now));
        let (Ok(()), Some(carrier)) = (&added, carrier) else {
            // Nothing will be sent: the inviter is free for the next request.
            let _ = self.inviting.inviter.dropped(session, now_ms());
            return added;
        };
        let (_, open) = self.open()?;
        let graph = open.vault.graph();
        let frames = match carrier.mailbox {
            true => Vec::new(),
            false => graph
                .ordered()
                .iter()
                .filter_map(|h| graph.get(h))
                .map(|f| f.bytes().to_vec())
                .collect(),
        };
        for message in self.inviting.inviter.welcome(session, frames, now_ms()) {
            let _ = carrier.out.send(match carrier.mailbox {
                true => Outgoing::AfterUpload(message),
                false => Outgoing::Message(message),
            });
        }
        LOG.log("new computer added", Metadata::new());
        Ok(())
    }

    // -- the new computer

    pub(super) fn start_join(&mut self, device_name: String, mailbox: bool) -> Result<(), Error> {
        if self.disk.is_some() {
            return Err(fail(
                Code::VaultExists,
                "This computer already has a vault.",
            ));
        }
        if mailbox && self.net.link.is_none() {
            return Err(fail(Code::SignIn, "Connect Drive or Dropbox first."));
        }
        self.join_attempts += 1;
        let device = DeviceKeys::generate();
        self.joining = Some(NewJoin {
            attempt: self.join_attempts,
            progress: Joining::Searching,
            device: device.clone(),
            vault: None,
        });
        self.net.send(NetCommand::Join {
            device,
            name: device_name,
            mailbox,
            attempt: self.join_attempts,
        });
        self.tell_joining();
        Ok(())
    }

    fn tell_joining(&self) {
        self.emit(Event::Joining {
            progress: self.joining.as_ref().map(|j| j.progress.clone()),
        });
    }

    fn join_of(&mut self, attempt: u64) -> Option<&mut NewJoin> {
        self.joining.as_mut().filter(|j| j.attempt == attempt)
    }

    pub(crate) fn joining_compare(&mut self, attempt: u64, number: String) {
        let Some(join) = self.join_of(attempt) else {
            return;
        };
        join.progress = Joining::Compare {
            number,
            confirmed: false,
        };
        self.tell_joining();
    }

    /// The log arrived, the numbers were confirmed and it checks out.
    pub(crate) fn joining_welcomed(&mut self, attempt: u64, vault: Box<Vault>) {
        let Some(join) = self.join_of(attempt) else {
            return;
        };
        join.vault = Some(vault);
        join.progress = Joining::Password;
        self.tell_joining();
    }

    pub(crate) fn joining_failed(&mut self, attempt: u64, reason: JoinFailure) {
        let Some(join) = self.join_of(attempt) else {
            return;
        };
        join.vault = None;
        join.progress = Joining::Failed { reason };
        LOG.warn(
            "joining did not finish",
            metadata! { "reason" => format!("{reason:?}") },
        );
        self.tell_joining();
    }

    pub(super) fn confirm_join(&mut self) -> Result<(), Error> {
        let Some(join) = &mut self.joining else {
            return Err(invalid("There is nothing to confirm."));
        };
        let Joining::Compare { confirmed, .. } = &mut join.progress else {
            return Err(invalid("There is nothing to confirm."));
        };
        *confirmed = true;
        self.tell_joining();
        self.net.send(NetCommand::ConfirmJoin);
        Ok(())
    }

    pub(super) fn cancel_join(&mut self) {
        if self.joining.take().is_some() {
            self.net.send(NetCommand::CancelJoin);
            self.tell_joining();
        }
    }

    pub(super) fn finish_join(&mut self, password: &str) -> Result<(), Error> {
        if self.disk.is_some() {
            return Err(fail(
                Code::VaultExists,
                "This computer already has a vault.",
            ));
        }
        let not_ready = || invalid("There is nothing to finish.");
        let join = self
            .joining
            .as_ref()
            .filter(|j| j.progress == Joining::Password)
            .ok_or_else(not_ready)?;
        let vault = join.vault.as_deref().ok_or_else(not_ready)?;
        let (_, record) = vault.state().password.as_ref().ok_or_else(not_ready)?;
        let record: PasswordRecord = record.clone();
        // Tests derive passwords cheaply.
        if !record.params.accepted() && !cfg!(test) {
            return Err(fail(
                Code::Internal,
                "The vault's password settings are not usable.",
            ));
        }
        if !record.matches(password).unwrap_or(false) {
            return Err(fail(Code::WrongPassword, "Wrong password."));
        }
        let keys = LocalKeys {
            root: Key::random(),
            device: join.device.clone(),
        };
        let graph = vault.graph();
        let current = graph.membership().current_recovery().copied();
        // Without a current recovery key the slot is sealed to one nobody holds.
        let recovery =
            current.unwrap_or_else(|| voult_core::crypto::RecoverySecret::generate().keys().pubs());
        let frames: Vec<_> = graph
            .ordered()
            .iter()
            .filter_map(|h| graph.get(h))
            .cloned()
            .collect();
        // One rename puts the whole vault in place, or nothing.
        let store = Store::create(
            &self.dir,
            &NewVault {
                vault_id: vault.id(),
                keys: &keys,
                password: &record,
                recovery: &recovery,
                frames: &frames,
            },
        )
        .map_err(|e| storage(&e))?;
        let Some(vault) = self.joining.take().and_then(|j| j.vault) else {
            return Err(not_ready());
        };
        // A vault being created meanwhile cannot be written any more.
        self.setup = None;
        let store = super::ledger::Ledger::new(store, vault.graph());
        self.disk = Some(Disk {
            store,
            phase: Phase::Locked(None),
        });
        LOG.log("joined a vault", Metadata::new());
        self.tell_joining();
        let mut open = Open::new(*vault, keys);
        open.slot_recovery = current.map(|k| k.id());
        self.enter(open)
    }
}
