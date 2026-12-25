//! The store, behind the one way to write frames to it.
//!
//! Every write of frames must note what counted (core DESIGN 4.8) and look
//! whether it undid a "Take back control". The [`Store`] is private here and
//! handed out read-only, so no writer can go around that.

use std::ops::Deref;

use logger::{Metadata, metadata};
use serde::{Deserialize, Serialize};
use voult_core::crypto::{PasswordRecord, RecoveryPubs};
use voult_core::frame::Frame;
use voult_core::graph::Graph;
use voult_core::{FrameHash, PrincipalId};
use voult_store::{ApprovedBrowser, LocalKeys, Store, StoreError};

use super::LOG;

/// What was seen of the log at the last write. Plain state: it has to be read
/// and written while locked and on a removed computer, and holds nothing of the
/// vault.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Standing {
    /// The "Take back control" the membership was based on.
    base: Option<[u8; 32]>,
    member: bool,
    /// A "Take back control" stopped counting, and the user has not seen it.
    undone: bool,
}

const STANDING: &str = "standing";

pub(super) struct Ledger {
    store: Store,
    /// A write failed and took its notes along: the next one notes everything.
    renote: bool,
    /// `undone` became true and no event has said so yet.
    news: bool,
}

impl Deref for Ledger {
    type Target = Store;

    fn deref(&self) -> &Store {
        &self.store
    }
}

impl Ledger {
    /// `graph` is the log as stored. Looked at right away, in case the last run
    /// stopped between a write and the look that follows it.
    pub fn new(store: Store, graph: &Graph) -> Self {
        let mut this = Self {
            store,
            renote: false,
            news: false,
        };
        match this.store.device_pubs() {
            Ok(pubs) => this.look(graph, pubs.id()),
            Err(error) => LOG.error(&error, Metadata::new()),
        }
        this
    }

    /// `graph` is the log as it is once `added` is written: everything new in
    /// it, frames that were waiting included. `me` is this computer's identity
    /// after the write.
    fn write<T>(
        &mut self,
        graph: &Graph,
        me: PrincipalId,
        added: &[Frame],
        write: impl FnOnce(&mut Store) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let hashes: Vec<FrameHash>;
        let added = if self.renote {
            graph.ordered()
        } else {
            hashes = added.iter().map(Frame::hash).collect();
            &hashes
        };
        self.store.noting(graph.to_note(me, added));
        let done = write(&mut self.store);
        self.renote = done.is_err();
        if done.is_ok() {
            self.look(graph, me);
        }
        done
    }

    pub fn append(&mut self, graph: &Graph, added: &[Frame]) -> Result<(), StoreError> {
        let me = self.store.device_pubs()?.id();
        self.write(graph, me, added, |store| store.append(added))
    }

    pub fn change_password(
        &mut self,
        graph: &Graph,
        keys: &LocalKeys,
        password: &PasswordRecord,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<LocalKeys, StoreError> {
        let me = keys.device.pubs().id();
        self.write(graph, me, frames, |store| {
            store.change_password(keys, password, recovery, frames)
        })
    }

    pub fn set_recovery(
        &mut self,
        graph: &Graph,
        keys: &LocalKeys,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<(), StoreError> {
        let me = keys.device.pubs().id();
        self.write(graph, me, frames, |store| {
            store.set_recovery(keys, recovery, frames)
        })
    }

    pub fn replace_device(
        &mut self,
        graph: &Graph,
        keys: &LocalKeys,
        password: &PasswordRecord,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<(), StoreError> {
        let me = keys.device.pubs().id();
        self.write(graph, me, frames, |store| {
            store.replace_device(keys, password, recovery, frames)
        })
    }

    fn standing(&self) -> Standing {
        match self.store.state(STANDING) {
            Ok(standing) => standing.unwrap_or_default(),
            Err(error) => {
                LOG.error(&error, Metadata::new());
                Standing::default()
            }
        }
    }

    fn put_standing(&mut self, standing: &Standing) {
        if let Err(error) = self.store.put_state(STANDING, standing) {
            LOG.error(&error, Metadata::new());
        }
    }

    /// A "Take back control" is undone when the one the log was based on no
    /// longer is and the new base does not follow it, or, for a file that could
    /// only remove, when this computer is neither in the vault nor removed.
    fn look(&mut self, graph: &Graph, me: PrincipalId) {
        let before = self.standing();
        let membership = graph.membership();
        let base = membership.base;
        let member = membership.is_member(&me);
        let lost_base = before.base.map(FrameHash).is_some_and(|old| {
            base != Some(old) && !base.is_some_and(|new| graph.is_ancestor(&old, &new))
        });
        let dropped = before.member && !member && !membership.removed.contains(&me);
        let now = Standing {
            base: base.map(|hash| hash.0),
            member,
            undone: before.undone || lost_base || dropped,
        };
        if lost_base || dropped {
            LOG.warn(
                "a take back of control was undone",
                metadata! { "base" => lost_base, "dropped" => dropped },
            );
            self.news = true;
        }
        if now != before {
            self.put_standing(&now);
        }
    }

    pub fn undone(&self) -> bool {
        self.standing().undone
    }

    /// The user has seen it, or has just taken back control again.
    pub fn clear_undone(&mut self) -> Result<(), StoreError> {
        let mut standing = self.standing();
        standing.undone = false;
        self.news = false;
        self.store.put_state(STANDING, &standing)
    }

    /// True once per time it was found undone.
    pub fn take_news(&mut self) -> bool {
        std::mem::take(&mut self.news)
    }

    // -- writes that add no frames

    pub fn put_pending(&mut self, peer: &str, frames: &[Frame]) -> Result<(), StoreError> {
        self.store.put_pending(peer, frames)
    }

    pub fn drop_pending(&mut self, hashes: &[FrameHash]) -> Result<(), StoreError> {
        self.store.drop_pending(hashes)
    }

    pub fn adopt_password(
        &mut self,
        keys: &LocalKeys,
        password: &PasswordRecord,
    ) -> Result<(), StoreError> {
        self.store.adopt_password(keys, password)
    }

    pub fn put_secret(
        &mut self,
        keys: &LocalKeys,
        name: &str,
        value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        self.store.put_secret(keys, name, value)
    }

    pub fn forget_secret(&mut self, name: &str) -> Result<(), StoreError> {
        self.store.forget_secret(name)
    }

    pub fn put_state<T: Serialize>(&mut self, name: &str, value: &T) -> Result<(), StoreError> {
        self.store.put_state(name, value)
    }

    pub fn approve_browser(&mut self, browser: &ApprovedBrowser) -> Result<(), StoreError> {
        self.store.approve_browser(browser)
    }

    pub fn remove_browser(&mut self, id: &str) -> Result<(), StoreError> {
        self.store.remove_browser(id)
    }
}
