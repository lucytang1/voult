//! Frames from other computers, and what an open vault does about them.

use std::collections::{BTreeSet, HashSet};

use logger::{Metadata, metadata};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use voult_core::fold::State;
use voult_core::frame::{Frame, FrameKind};
use voult_core::graph::Graph;
use voult_core::member::MemberOp;
use voult_core::ops::{self, Op, Value};
use voult_core::vault::receive_into;
use voult_core::{FrameHash, PrincipalId};
use voult_proto::app::Notice;
use voult_proto::{Code, Error, Event};
use voult_store::StoreError;
use voult_sync::{Log, Received};

use super::{Effect, Engine, LOG, Phase, fail, load_graph, now_ms, removed, storage, vault_error};

pub(super) type Job = Box<dyn FnOnce(&mut Engine) + Send>;

/// The way in for whatever exchanges frames with other computers.
#[derive(Clone)]
pub(crate) struct Peer {
    pub(super) jobs: mpsc::UnboundedSender<Job>,
}

impl Peer {
    /// Runs `job` on the engine thread. `None` once the engine is gone.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Engine) -> T + Send + 'static,
    ) -> Option<T> {
        let (done, result) = tokio::sync::oneshot::channel();
        self.post(move |engine| {
            let _ = done.send(job(engine));
        });
        result.await.ok()
    }

    /// As [`Peer::run`], without waiting.
    pub(crate) fn post(&self, job: impl FnOnce(&mut Engine) + Send + 'static) {
        let _ = self.jobs.send(Box::new(job));
    }

    /// Stores frames received from `peer`, in any order, locked or not.
    #[cfg(test)]
    pub(crate) async fn take(&self, peer: String, frames: Vec<Frame>) -> Option<Result<(), Error>> {
        self.run(move |engine| engine.ingest(frames, &peer).map(drop))
            .await
    }

    /// The heads here, and every frame that a computer with `known` lacks.
    #[cfg(test)]
    pub(crate) async fn frames(
        &self,
        known: Vec<FrameHash>,
    ) -> Option<Result<(Vec<FrameHash>, Vec<Vec<u8>>), Error>> {
        self.run(move |engine| {
            let missing = engine.with_graph(|g| {
                (
                    g.heads().iter().copied().collect(),
                    bytes_of(g, &g.missing_from(&known)),
                )
            });
            missing.ok_or_else(super::no_vault)
        })
        .await
    }
}

/// Heads a `Have` names; a graph with more is far from honest use.
const MAX_HEADS: usize = 1000;

fn bytes_of(graph: &Graph, hashes: &[FrameHash]) -> Vec<Vec<u8>> {
    hashes
        .iter()
        .filter_map(|h| graph.get(h))
        .map(|f| f.bytes().to_vec())
        .collect()
}

impl Log for Peer {
    async fn have(&self) -> Vec<FrameHash> {
        self.run(|engine| {
            engine.with_graph(|graph| {
                let mut have: Vec<FrameHash> =
                    graph.heads().iter().copied().take(MAX_HEADS).collect();
                let ordered = graph.ordered();
                let mut back = 1;
                while back <= ordered.len() {
                    have.push(ordered[ordered.len() - back]);
                    back *= 2;
                }
                have
            })
        })
        .await
        .flatten()
        .unwrap_or_default()
    }

    async fn missing(&self, known: Vec<FrameHash>) -> Vec<Vec<u8>> {
        self.run(move |engine| engine.with_graph(|g| bytes_of(g, &g.missing_from(&known))))
            .await
            .flatten()
            .unwrap_or_default()
    }

    async fn all(&self) -> HashSet<FrameHash> {
        self.run(|engine| {
            let pending = engine.pending();
            let mut all = engine
                .with_graph(|g| g.ordered().iter().copied().collect::<HashSet<_>>())
                .unwrap_or_default();
            all.extend(pending.iter().map(Frame::hash));
            all
        })
        .await
        .unwrap_or_default()
    }

    async fn get(&self, hashes: Vec<FrameHash>) -> Vec<Vec<u8>> {
        self.run(move |engine| {
            let pending = engine.pending();
            engine.with_graph(|graph| {
                let mut frames: Vec<&Frame> = hashes
                    .iter()
                    .filter_map(|h| {
                        graph
                            .get(h)
                            .or_else(|| pending.iter().find(|f| f.hash() == *h))
                    })
                    .collect();
                frames.sort_by_key(|f| (f.header().depth, f.hash()));
                frames.iter().map(|f| f.bytes().to_vec()).collect()
            })
        })
        .await
        .flatten()
        .unwrap_or_default()
    }

    async fn receive(&self, from: String, frames: Vec<Vec<u8>>) -> Received {
        // Parsed here, so that rubbish costs the engine nothing.
        let frames: Vec<Frame> = frames
            .into_iter()
            .filter_map(|bytes| Frame::parse(bytes).ok())
            .collect();
        let failed = Received {
            failed: true,
            ..Received::default()
        };
        self.run(move |engine| engine.ingest(frames, &from).unwrap_or(failed))
            .await
            .unwrap_or(failed)
    }
}

/// What was already there the last time anyone looked, so that only news is
/// announced, also after being locked. Sealed, like the notices.
#[derive(Default, PartialEq, Serialize, Deserialize)]
struct Seen {
    members: BTreeSet<PrincipalId>,
    recovery: Option<PrincipalId>,
}

/// The frame of the last password change made on this computer.
const MY_PASSWORD: &str = "password/mine";
/// The name [`Seen`] is sealed under.
pub(super) const SEEN: &str = "seen";

pub(super) fn device_name(state: &State, id: PrincipalId) -> String {
    match state.settings.get(&format!("device/{id}")) {
        Some(Value::Text(name)) => name.clone(),
        _ => "Computer".to_owned(),
    }
}

impl Engine {
    /// Calls `look` with the log, locked or not.
    fn with_graph<T>(&mut self, look: impl FnOnce(&Graph) -> T) -> Option<T> {
        let disk = self.disk.as_ref()?;
        let loaded;
        let graph = match &disk.phase {
            Phase::Unlocked(open) => open.vault.graph(),
            Phase::Locked(Some(graph)) | Phase::Removed(Some(graph)) => graph,
            Phase::Locked(None) | Phase::Removed(None) => {
                loaded = load_graph(&disk.store)
                    .map_err(|error| LOG.error(&error, Metadata::new()))
                    .ok()?;
                &loaded
            }
        };
        Some(look(graph))
    }

    fn pending(&self) -> Vec<Frame> {
        let pending = self.disk.as_ref().map(|d| d.store.pending());
        pending.and_then(Result::ok).unwrap_or_default()
    }

    pub(crate) fn ingest(&mut self, mut frames: Vec<Frame>, peer: &str) -> Result<Received, Error> {
        let refuse = self.refuses_writes();
        let disk = self.disk()?;
        let waiting = disk.store.pending().map_err(|e| storage(&e))?;
        if frames.is_empty() && waiting.is_empty() {
            return Ok(Received::default());
        }
        frames.extend(waiting);
        let (received, added) = match &mut disk.phase {
            Phase::Unlocked(open) => {
                let received = open.vault.receive(frames);
                let graph = open.vault.graph();
                let added: Vec<Frame> = received
                    .added
                    .iter()
                    .filter_map(|h| graph.get(h).cloned())
                    .collect();
                (received, added)
            }
            Phase::Locked(graph) | Phase::Removed(graph) => {
                let mut loaded = match graph.take() {
                    Some(graph) => graph,
                    None => Box::new(load_graph(&disk.store).map_err(|e| storage(&e))?),
                };
                let received = receive_into(&mut loaded, frames);
                let added: Vec<Frame> = received
                    .added
                    .iter()
                    .filter_map(|h| loaded.get(h).cloned())
                    .collect();
                *graph = Some(loaded);
                (received, added)
            }
        };
        let rejected: Vec<FrameHash> = received.rejected.iter().map(|r| r.0).collect();
        let waiting: Vec<Frame> = received.waiting.into_iter().map(|w| w.0).collect();
        if !rejected.is_empty() {
            LOG.warn(
                "some received changes were refused",
                metadata! { "count" => rejected.len() },
            );
        }
        let graph = match &disk.phase {
            Phase::Unlocked(open) => Some(open.vault.graph()),
            Phase::Locked(graph) | Phase::Removed(graph) => graph.as_deref(),
        };
        let stored = match graph {
            Some(graph) => disk.store.append(graph, &added),
            // Both arms above leave a graph.
            None => Err(StoreError::Damaged("the log is not at hand")),
        };
        if let Err(error) = stored {
            // Memory must not run ahead of the disk.
            match &mut disk.phase {
                Phase::Unlocked(_) => self.reload(),
                Phase::Locked(graph) | Phase::Removed(graph) => *graph = None,
            }
            return Err(storage(&error));
        }
        let counts = Received {
            added: added.len(),
            waiting: waiting.len(),
            failed: false,
        };
        // What was added is on disk and takes effect even if this fails.
        let kept = disk
            .store
            .put_pending(peer, &waiting)
            .and_then(|()| match refuse {
                true => Err(StoreError::Damaged("refused by the test")),
                false => disk.store.drop_pending(&rejected),
            })
            .map_err(|e| storage(&e));
        if !added.is_empty() {
            self.took_effect()?;
        }
        kept.map(|()| counts)
    }

    /// Frames were added: whether this computer is still, or again, a member.
    fn took_effect(&mut self) -> Result<(), Error> {
        let disk = self.disk()?;
        let id = disk.store.device_pubs().map_err(|e| storage(&e))?.id();
        let member =
            |graph: &Option<Box<Graph>>| graph.as_ref().map(|g| g.membership().is_member(&id));
        match &mut disk.phase {
            Phase::Unlocked(_) => {
                self.emit(Event::VaultChanged);
                self.reconcile(true);
            }
            Phase::Locked(graph) if member(graph) == Some(false) => {
                disk.phase = Phase::Removed(graph.take());
                self.removed_here();
            }
            // A removal can be overridden by frames that arrive after it.
            Phase::Removed(graph) if member(graph) == Some(true) => {
                disk.phase = Phase::Locked(graph.take());
                LOG.log("this computer is a member again", Metadata::new());
                self.emit(Event::Locked);
            }
            Phase::Locked(_) | Phase::Removed(_) => {}
        }
        Ok(())
    }

    /// Whatever was waiting for this vault to open ends.
    fn removed_here(&mut self) {
        LOG.warn("this computer was removed", Metadata::new());
        self.forget_sync();
        self.end_prompt();
        for (_, reply) in self.unlocking.drain(..) {
            let _ = reply.send(Err(removed()));
        }
        self.emit(Event::Notice(Notice::RemovedHere));
    }

    /// Brings this computer in line with the open vault after it changed:
    /// removal, missing key copies, the password, the recovery slot and notices.
    /// `announce` is false for changes made here.
    pub(super) fn reconcile(&mut self, announce: bool) {
        let Ok((_, open)) = self.open() else { return };
        let id = open.keys.device.pubs().id();
        if !open.vault.graph().membership().is_member(&id) {
            return self.become_removed();
        }
        match open.vault.share_missing(now_ms()) {
            Ok(shares) if !shares.is_empty() => {
                if self.append(&shares).is_err() {
                    return;
                }
            }
            Ok(_) => {}
            Err(error) => {
                LOG.warn(
                    format!("cannot hand on keys: {}", vault_error(error)),
                    Metadata::new(),
                );
            }
        }
        self.adopt_password();
        self.notice_rival_passwords();
        let Ok((store, open)) = self.open() else {
            return;
        };
        let current = open.vault.graph().membership().current_recovery();
        if let Some(current) = current
            && open.slot_recovery != Some(current.id())
        {
            match store.set_recovery(open.vault.graph(), &open.keys, current, &[]) {
                Ok(()) => open.slot_recovery = Some(current.id()),
                Err(error) => LOG.error(&error, Metadata::new()),
            }
        }
        self.notice_news(announce);
    }

    fn adopt_password(&mut self) {
        let Ok((store, open)) = self.open() else {
            return;
        };
        let Some((frame, record)) = &open.vault.state().password else {
            return;
        };
        match store.password_is(record) {
            Ok(false) => {}
            Ok(true) => return,
            Err(error) => return LOG.error(&error, Metadata::new()),
        }
        if !record.params.accepted() {
            return LOG.warn(
                "ignored a password change with unacceptable settings",
                Metadata::new(),
            );
        }
        if let Err(error) = store.adopt_password(&open.keys, record) {
            return LOG.error(&error, Metadata::new());
        }
        let author = open.vault.graph().get(frame).map(|f| f.header().author);
        let device_name = author.map_or_else(
            || "another computer".to_owned(),
            |id| device_name(open.vault.state(), id),
        );
        self.notify(Notice::PasswordChangedElsewhere { device_name });
    }

    /// Two computers changed the password at the same time: the one whose change
    /// won has nothing to adopt, so it looks for the other change (plan 5.2).
    fn notice_rival_passwords(&mut self) {
        let Some(mine) = self.sealed::<FrameHash>(MY_PASSWORD) else {
            return;
        };
        let mut noticed: BTreeSet<FrameHash> = self.sealed("password/noticed").unwrap_or_default();
        let Ok((_, open)) = self.open() else { return };
        let graph = open.vault.graph();
        let this = open.keys.device.pubs().id();
        let mut rivals = Vec::new();
        for hash in graph.ordered() {
            if *hash == mine
                || noticed.contains(hash)
                || graph.is_ancestor(hash, &mine)
                || graph.is_ancestor(&mine, hash)
                || !graph.counts(hash)
            {
                continue;
            }
            let Some(frame) = graph.get(hash) else {
                continue;
            };
            let header = frame.header();
            let key = header.epoch.and_then(|e| open.vault.epoch_keys().get(&e));
            let ops = key
                .and_then(|key| frame.open(key).ok())
                .and_then(|plain| ops::decode(&plain).ok())
                .unwrap_or_default();
            if header.author != this && ops.iter().any(|op| matches!(op, Op::PasswordSet(_))) {
                noticed.insert(*hash);
                rivals.push(device_name(open.vault.state(), header.author));
            }
        }
        if rivals.is_empty() {
            return;
        }
        for device_name in rivals {
            self.notify(Notice::PasswordChangedElsewhere { device_name });
        }
        let _ = self.put_sealed("password/noticed", &noticed);
    }

    /// Remembers the password change made here.
    pub(super) fn made_password_change(&mut self, frames: &[Frame]) {
        if let Some(frame) = frames.last() {
            // Without it, only the other computer says the password changed.
            let _ = self.put_sealed(MY_PASSWORD, &frame.hash());
        }
    }

    fn current_seen(&mut self) -> Option<Seen> {
        let (_, open) = self.open().ok()?;
        let membership = open.vault.graph().membership();
        Some(Seen {
            members: membership.members.keys().copied().collect(),
            recovery: membership.current_recovery().map(|k| k.id()),
        })
    }

    fn notice_news(&mut self, announce: bool) {
        let before: Option<Seen> = self.sealed(SEEN);
        let Some(now) = self.current_seen() else {
            return;
        };
        if before.as_ref() == Some(&now) {
            return;
        }
        if let (true, Some(before)) = (announce, before) {
            let Ok((_, open)) = self.open() else { return };
            let state = open.vault.state();
            let this = open.keys.device.pubs().id();
            let mut news: Vec<Notice> = now
                .members
                .difference(&before.members)
                .filter(|id| **id != this)
                .map(|id| Notice::DeviceAdded {
                    device_name: device_name(state, *id),
                })
                .collect();
            if now.recovery != before.recovery {
                // The rotation that named the key that is current now.
                let graph = open.vault.graph();
                let rotation = graph
                    .ordered()
                    .iter()
                    .filter_map(|h| graph.get(h))
                    .filter(|f| f.header().kind == FrameKind::Member)
                    .find(|f| match MemberOp::decode(f.body()) {
                        Some(MemberOp::RotateRecovery { recovery, .. }) => {
                            Some(recovery.id()) == now.recovery
                        }
                        _ => false,
                    })
                    .map(Frame::header);
                if let Some(header) = rotation.filter(|h| h.author != this) {
                    news.push(Notice::RecoveryFileReplaced {
                        device_name: device_name(state, header.author),
                        at_ms: header.created_ms,
                    });
                }
            }
            news.into_iter().for_each(|notice| self.notify(notice));
        }
        // Unsaved, the same news is announced again, which does no harm.
        let _ = self.put_sealed(SEEN, &now);
    }

    fn become_removed(&mut self) {
        let Some(disk) = &mut self.disk else { return };
        if !matches!(disk.phase, Phase::Unlocked(_)) {
            return;
        }
        let Phase::Unlocked(open) = std::mem::replace(&mut disk.phase, Phase::Removed(None)) else {
            return;
        };
        disk.phase = Phase::Removed(Some(Box::new(open.vault.lock())));
        self.emit(Event::Locked);
        self.effect(Effect::ClearClipboard);
        self.removed_here();
    }

    /// A value sealed under the local root.
    fn sealed<T: serde::de::DeserializeOwned>(&mut self, name: &str) -> Option<T> {
        let (store, open) = self.open().ok()?;
        match store.secret(&open.keys, name) {
            Ok(bytes) => serde_json::from_slice(&bytes?).ok(),
            Err(error) => {
                LOG.error(&error, Metadata::new());
                None
            }
        }
    }

    fn put_sealed<T: Serialize>(&mut self, name: &str, value: &T) -> Result<(), Error> {
        let refused = self.refuses_writes();
        let (store, open) = self.open()?;
        let bytes = serde_json::to_vec(value)
            .map_err(|_| fail(Code::Internal, "Voult could not save that."))?;
        if refused {
            return Err(storage(&StoreError::Damaged("write refused by the test")));
        }
        store
            .put_secret(&open.keys, name, Some(&bytes))
            .map_err(|e| storage(&e))
    }

    pub(super) fn load_notices(&mut self) {
        let notices = self.sealed("notices").unwrap_or_default();
        if let Ok((_, open)) = self.open() {
            open.notices = notices;
        }
    }

    fn notify(&mut self, notice: Notice) {
        let Ok((_, open)) = self.open() else { return };
        if !open.notices.contains(&notice) {
            open.notices.push(notice.clone());
            let notices = open.notices.clone();
            // Shown now either way; `put_sealed` logged the failure.
            let _ = self.put_sealed("notices", &notices);
        }
        self.emit(Event::Notice(notice));
    }

    pub(super) fn dismiss(&mut self, notice: &Notice) -> Result<(), Error> {
        let (_, open) = self.open()?;
        let mut notices = open.notices.clone();
        notices.retain(|n| n != notice);
        self.put_sealed("notices", &notices)?;
        self.open()?.1.notices = notices;
        Ok(())
    }
}
