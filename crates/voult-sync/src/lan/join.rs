//! The network carrier for joining (DESIGN section 4), ALPN `voult/join/1`: a
//! duplex channel of byte messages. It authenticates nothing; the state
//! machines in `crate::join` and the number the user compares do.
//!
//! Both sides use throwaway keys. The interfaces are read once: a join lasts at
//! most ten minutes, and pressing the button again picks up a change.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use logger::{Logger, Metadata, VoultContext, VoultLogger};
use swarm_discovery::Peer;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use zeroize::Zeroizing;

use super::{CONNECT, Discovery, Interface, Places, builder, discover, on_link, short_name};
use crate::exchange::Messages;
use crate::join::MAX_MESSAGE;

const LOG: VoultLogger = Logger::create(VoultContext::Join);

const ALPN: &[u8] = b"voult/join/1";
const SERVICE: &str = "voult-join";
/// How long **Add on this network** stays open.
const OPEN_FOR: Duration = Duration::from_secs(10 * 60);
/// Announcing computers `Finder` keeps track of.
const MAX_FOUND: usize = 16;

/// One stream to the other computer. Dropping it closes the connection; call
/// [`Channel::finish`] after the last message so that it arrives.
pub struct Channel {
    connection: Connection,
    send: SendStream,
    messages: Messages<RecvStream>,
    /// Read before the channel was handed over, not yet received.
    first: Option<Vec<u8>>,
    /// Keeps the endpoint of the connecting side alive.
    _endpoint: Endpoint,
}

impl Channel {
    fn new(connection: Connection, send: SendStream, recv: RecvStream, endpoint: Endpoint) -> Self {
        Self {
            connection,
            send,
            messages: Messages::new(recv, MAX_MESSAGE),
            first: None,
            _endpoint: endpoint,
        }
    }

    /// Not cancel-safe: a cancelled send leaves the stream unusable.
    pub async fn send(&mut self, message: &[u8]) -> io::Result<()> {
        if message.len() > MAX_MESSAGE {
            return Err(io::Error::other("message too long"));
        }
        self.send
            .write_all(&(message.len() as u32).to_le_bytes())
            .await?;
        self.send.write_all(message).await?;
        self.send.flush().await
    }

    /// Cancel-safe. `None` when the other side has finished.
    pub async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.first.take() {
            Some(first) => Ok(Some(first)),
            None => self.messages.next().await.map_err(io::Error::other),
        }
    }

    /// Waits, at most ten seconds, until everything sent has arrived.
    pub async fn finish(mut self) {
        if self.send.finish().is_ok() {
            let _ = timeout(CONNECT, self.send.stopped()).await;
        }
        self.connection.close(VarInt::from_u32(0), b"");
    }
}

/// An endpoint with a throwaway key.
async fn endpoint(interfaces: &[Interface]) -> io::Result<Endpoint> {
    if interfaces.is_empty() {
        return Err(io::Error::other("not on a local network"));
    }
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(io::Error::other)?;
    builder(SecretKey::from_bytes(&seed), interfaces, ALPN)?
        .bind()
        .await
        .map_err(io::Error::other)
}

/// The existing computer: announced until dropped or ten minutes have passed.
pub struct Announcer {
    endpoint: Endpoint,
    _discovery: Discovery,
    until: Instant,
    places: Places,
    handshakes: JoinSet<Option<Channel>>,
}

pub async fn announce(interfaces: Vec<Interface>) -> io::Result<Announcer> {
    announce_for(interfaces, OPEN_FOR).await
}

async fn announce_for(interfaces: Vec<Interface>, open_for: Duration) -> io::Result<Announcer> {
    let endpoint = endpoint(&interfaces).await?;
    let until = Instant::now() + open_for;
    let discovery = discover(
        SERVICE,
        short_name(endpoint.id().as_bytes()),
        &interfaces,
        &endpoint.bound_sockets(),
        // The whole id, which the other side needs to connect.
        Some(("id", endpoint.id().to_string())),
        |_, _| {},
        Some(until),
    )?;
    LOG.log("joining is open on this network", Metadata::new());
    Ok(Announcer {
        endpoint,
        _discovery: discovery,
        until,
        places: Places::default(),
        handshakes: JoinSet::new(),
    })
}

impl Announcer {
    /// The next computer that connects and sends a whole message. `None` once the ten
    /// minutes are over. Cancel-safe.
    pub async fn accept(&mut self) -> Option<Channel> {
        loop {
            tokio::select! {
                () = sleep_until(self.until) => return None,
                incoming = self.endpoint.accept() => {
                    let incoming = incoming?;
                    let Some((incoming, place)) = self.places.admit(incoming) else { continue };
                    let endpoint = self.endpoint.clone();
                    self.handshakes.spawn(async move {
                        let _place = place;
                        let accept = async {
                            let connection = incoming.accept().ok()?.await.ok()?;
                            let (send, recv) = connection.accept_bi().await.ok()?;
                            let mut channel = Channel::new(connection, send, recv, endpoint);
                            channel.first = Some(channel.recv().await.ok()??);
                            Some(channel)
                        };
                        timeout(CONNECT, accept).await.ok().flatten()
                    });
                }
                Some(done) = self.handshakes.join_next() => {
                    if let Ok(Some(channel)) = done {
                        return Some(channel);
                    }
                }
            }
        }
    }
}

/// When each announcer was last heard, and where it is.
type Found = BTreeMap<EndpointId, (Instant, BTreeSet<SocketAddr>)>;

/// The new computer: looks for announcers without announcing itself.
pub struct Finder {
    endpoint: Endpoint,
    _discovery: Discovery,
    found: watch::Receiver<Found>,
    tried: BTreeSet<(EndpointId, BTreeSet<SocketAddr>)>,
}

pub async fn find(interfaces: Vec<Interface>) -> io::Result<Finder> {
    let endpoint = endpoint(&interfaces).await?;
    let (tx, found) = watch::channel(Found::new());
    let on = interfaces.clone();
    let seen = move |_: &str, peer: &Peer| {
        let id = peer
            .txt_attributes()
            .find(|(key, _)| *key == "id")
            .and_then(|(_, value)| value?.parse::<EndpointId>().ok());
        let Some(id) = id else { return };
        let addresses = on_link(peer, &on);
        if addresses.is_empty() {
            return;
        }
        tx.send_if_modified(|found| {
            // The one not heard from for longest makes room: invented names
            // must not keep a real announcer out.
            if found.len() >= MAX_FOUND && !found.contains_key(&id) {
                let oldest = found.iter().min_by_key(|(_, (at, _))| *at);
                if let Some(oldest) = oldest.map(|(id, _)| *id) {
                    found.remove(&oldest);
                }
            }
            let old = found.insert(id, (Instant::now(), addresses.clone()));
            old.is_none_or(|(_, old)| old != addresses)
        });
    };
    let discovery = discover(
        SERVICE,
        short_name(endpoint.id().as_bytes()),
        &interfaces,
        &[],
        None,
        seen,
        None,
    )?;
    Ok(Finder {
        endpoint,
        _discovery: discovery,
        found,
        tried: BTreeSet::new(),
    })
}

impl Finder {
    /// Connects to the next announcer not tried yet. The caller sends first:
    /// the other side sees the stream only then. Waits for as long as nothing
    /// turns up.
    pub async fn next(&mut self) -> Option<Channel> {
        loop {
            // The most recently heard first: a computer that is really there
            // keeps announcing.
            let untried = self
                .found
                .borrow_and_update()
                .iter()
                .map(|(id, (at, addresses))| (*at, (*id, addresses.clone())))
                .filter(|(_, entry)| !self.tried.contains(entry))
                .max_by_key(|(at, _)| *at)
                .map(|(_, entry)| entry);
            let Some((id, addresses)) = untried else {
                self.found.changed().await.ok()?;
                continue;
            };
            let address =
                EndpointAddr::from_parts(id, addresses.iter().copied().map(TransportAddr::Ip));
            let connect = async {
                let connection = self.endpoint.connect(address, ALPN).await.ok()?;
                let (send, recv) = connection.open_bi().await.ok()?;
                Some((connection, send, recv))
            };
            let connected = timeout(CONNECT, connect).await.ok().flatten();
            // Bounded: `found` holds at most 16 ids, and their addresses change
            // rarely.
            if self.tried.len() >= 4 * MAX_FOUND {
                self.tried.clear();
            }
            self.tried.insert((id, addresses));
            if let Some((connection, send, recv)) = connected {
                return Some(Channel::new(connection, send, recv, self.endpoint.clone()));
            }
        }
    }
}

#[cfg(test)]
#[path = "join_tests.rs"]
mod tests;
