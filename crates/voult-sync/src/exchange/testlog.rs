//! An in-memory engine over a real `Vault`, for tests and `examples/peer.rs`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;
use voult_core::frame::Frame;
use voult_core::testkit::{Sim, copy_graph, identity};
use voult_core::vault::Vault;
use voult_core::{FrameHash, pack};

use crate::{Log, Own, Peers, Received};

pub struct State {
    pub vault: Vault,
    pub pending: HashMap<FrameHash, Frame>,
    /// Frames handed to `receive`, duplicates included.
    pub arrived: usize,
    /// `receive` stores nothing, as with a full disk.
    pub broken: bool,
}

#[derive(Clone)]
pub struct MemLog {
    state: Arc<Mutex<State>>,
    pub peers: watch::Sender<Peers>,
}

/// What computer `n` of the testkit knows of this vault once unlocked.
fn peers_of(n: u32, vault: &Vault) -> Peers {
    let keys = identity(n);
    let membership = vault.graph().membership();
    Peers {
        own: Some(Own {
            vault_tag: "tag".to_owned(),
            device_tag: format!("c{n}"),
            net: zeroize::Zeroizing::new(*keys.net_secret().expose()),
        }),
        members: membership
            .members
            .values()
            .map(|pubs| pubs.net)
            .filter(|net| *net != keys.pubs().net)
            .collect(),
        grown: 0,
    }
}

impl MemLog {
    pub fn new(n: u32, vault: Vault) -> Self {
        let peers = watch::Sender::new(peers_of(n, &vault));
        Self {
            state: Arc::new(Mutex::new(State {
                vault,
                pending: HashMap::new(),
                arrived: 0,
                broken: false,
            })),
            peers,
        }
    }

    /// Computer `c` of a simulation.
    pub fn of(sim: &Sim, c: usize) -> Self {
        let graph = copy_graph(sim.computers[c].vault.graph());
        let keys = sim.computers[c].keys.clone();
        Self::new(c as u32, Vault::open(graph, keys))
    }

    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes the vault as the engine would, then publishes the result.
    pub fn change(&self, by: impl FnOnce(&mut Vault)) {
        let (members, more) = {
            let mut state = self.lock();
            let before = state.vault.graph().len();
            by(&mut state.vault);
            let graph = state.vault.graph();
            (graph.membership().members.clone(), graph.len() > before)
        };
        self.peers.send_modify(|peers| {
            peers
                .members
                .retain(|net| members.values().any(|p| p.net == *net));
            let own = peers.own.as_ref().map(|o| o.net.clone());
            for pubs in members.values() {
                if own.as_ref().is_some_and(|o| public(o) != pubs.net) {
                    peers.members.insert(pubs.net);
                }
            }
            peers.grown += u64::from(more);
        });
    }

    pub fn frames(&self) -> usize {
        self.lock().vault.graph().len()
    }

    pub fn hashes(&self) -> Vec<FrameHash> {
        self.lock().vault.graph().ordered().to_vec()
    }

    /// The whole log as one pack per 16 MiB.
    pub fn packs(&self) -> Vec<Vec<u8>> {
        let state = self.lock();
        let graph = state.vault.graph();
        pack::encode(
            graph
                .ordered()
                .iter()
                .filter_map(|h| graph.get(h))
                .map(Frame::bytes),
        )
    }
}

fn public(secret: &[u8; 32]) -> [u8; 32] {
    iroh::SecretKey::from_bytes(secret)
        .public()
        .as_bytes()
        .to_owned()
}

impl Log for MemLog {
    async fn have(&self) -> Vec<FrameHash> {
        let state = self.lock();
        let graph = state.vault.graph();
        let mut have: Vec<FrameHash> = graph.heads().iter().take(1000).copied().collect();
        let ordered = graph.ordered();
        let mut back = 1;
        while back <= ordered.len() {
            have.push(ordered[ordered.len() - back]);
            back *= 2;
        }
        have
    }

    async fn missing(&self, known: Vec<FrameHash>) -> Vec<Vec<u8>> {
        let state = self.lock();
        let graph = state.vault.graph();
        let missing = graph.missing_from(&known);
        missing
            .iter()
            .filter_map(|h| graph.get(h))
            .map(|f| f.bytes().to_vec())
            .collect()
    }

    async fn all(&self) -> HashSet<FrameHash> {
        let state = self.lock();
        let admitted = state.vault.graph().ordered().iter();
        admitted.chain(state.pending.keys()).copied().collect()
    }

    async fn get(&self, hashes: Vec<FrameHash>) -> Vec<Vec<u8>> {
        let state = self.lock();
        let graph = state.vault.graph();
        let mut frames: Vec<&Frame> = hashes
            .iter()
            .filter_map(|h| graph.get(h).or_else(|| state.pending.get(h)))
            .collect();
        frames.sort_by_key(|f| (f.header().depth, f.hash()));
        frames.iter().map(|f| f.bytes().to_vec()).collect()
    }

    async fn receive(&self, _from: String, frames: Vec<Vec<u8>>) -> Received {
        let mut received = Received::default();
        if self.lock().broken {
            received.failed = true;
            return received;
        }
        let mut waiting = std::mem::take(&mut self.lock().pending);
        self.lock().arrived += frames.len();
        let mut batch: Vec<Frame> = frames
            .into_iter()
            .filter_map(|f| Frame::parse(f).ok())
            .collect();
        batch.extend(waiting.drain().map(|(_, frame)| frame));
        let mut pending = HashMap::new();
        self.change(|vault| {
            let outcome = vault.receive(batch);
            received.added = outcome.added.len();
            pending.extend(
                outcome
                    .waiting
                    .into_iter()
                    .take(10_000)
                    .map(|(frame, _)| (frame.hash(), frame)),
            );
        });
        received.waiting = pending.len();
        self.lock().pending = pending;
        received
    }
}
