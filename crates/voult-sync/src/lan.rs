//! The local network (DESIGN section 3): one endpoint bound to the addresses of
//! real local interfaces, our own mDNS discovery, and one `voult/sync/1`
//! connection to every other member that is in sight.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, BindOpts, Connection, EndpointHooks, Incoming,
    IncomingAddr, NetReportConfig, PortmapperConfig, QuicTransportConfig, RecvStream, SendStream,
    VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, TransportAddr};
use logger::{Logger, Metadata, VoultContext, VoultLogger};
use netwatch::interfaces::{IpNet, State};
use swarm_discovery::{Discoverer, DropGuard, IpClass, Peer};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::{Instant, sleep_until, timeout};
use zeroize::Zeroizing;

use crate::{Log, Peers, exchange};

pub mod join;
#[cfg(test)]
#[path = "lan_tests.rs"]
mod tests;

const LOG: VoultLogger = Logger::create(VoultContext::Sync);

const ALPN: &[u8] = b"voult/sync/1";
const SERVICE: &str = "voult";
/// How long connecting and opening the stream may take.
const CONNECT: Duration = Duration::from_secs(10);
/// A silent peer (killed, cable pulled) is given up after this.
const IDLE: Duration = Duration::from_secs(10);
const INTERFACE_POLL: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const MAX_HANDSHAKES: usize = 16;
/// Of those, how many one source address may hold.
const MAX_PER_SOURCE: usize = 2;
/// Names one discovery collects before it is started afresh. Its table of peers
/// has no bound of its own, and the more it holds the slower it answers.
const MAX_NAMES: usize = 128;
const RESTART_EVERY: Duration = Duration::from_secs(1);
const MAX_INTERFACES: usize = 8;
/// Addresses kept per peer from its announcement.
const MAX_ADDRESSES: usize = 8;

/// An address to bind to and announce on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interface {
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

impl Interface {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix.min(32)))
            .unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.ip) & mask
    }
}

/// The IPv4 addresses of this computer's real local-network interfaces.
pub async fn interfaces() -> Vec<Interface> {
    let state = State::new().await;
    let mut found: Vec<Interface> = state
        .interfaces
        .values()
        .filter(|interface| is_local_network(interface.name()))
        .flat_map(|interface| interface.addrs())
        .filter_map(|net| match net {
            IpNet::V4(net) if !net.addr().is_loopback() && !net.addr().is_unspecified() => {
                Some(Interface {
                    ip: net.addr(),
                    prefix: net.prefix_len(),
                })
            }
            _ => None,
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    found.truncate(MAX_INTERFACES);
    found
}

/// Reads what Linux says about an interface. Elsewhere nothing qualifies.
fn is_local_network(name: &str) -> bool {
    let root = Path::new("/sys/class/net");
    let dir = root.join(name);
    let read = |file: &str| {
        std::fs::read_to_string(dir.join(file))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let flags = u32::from_str_radix(read("flags").trim_start_matches("0x"), 16).unwrap_or(0);
    wanted(name, &read("type"), flags, dir.join("tun_flags").exists())
        && !virtual_bridge(root, name)
}

/// A bridge with no hardware under it joins containers or virtual machines,
/// whatever it is called.
fn virtual_bridge(root: &Path, name: &str) -> bool {
    root.join(name).join("bridge").exists() && !has_hardware(root, name, 4)
}

/// Whether the interface is a device, or sits on one.
fn has_hardware(root: &Path, name: &str, depth: u8) -> bool {
    let dir = root.join(name);
    if dir.join("device").exists() {
        return true;
    }
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter_map(|entry| {
            let file = entry.file_name();
            file.to_str()?.strip_prefix("lower_").map(str::to_owned)
        })
        .any(|lower| has_hardware(root, &lower, depth))
}

/// Ethernet-like, up, multicasting, and neither a tunnel nor a virtual network
/// of containers, virtual machines or a VPN.
fn wanted(name: &str, kind: &str, flags: u32, tun: bool) -> bool {
    const UP: u32 = 0x1;
    const LOOPBACK: u32 = 0x8;
    const POINT_TO_POINT: u32 = 0x10;
    const MULTICAST: u32 = 0x1000;
    const VIRTUAL: [&str; 17] = [
        "docker",
        "br-",
        "veth",
        "virbr",
        "vnet",
        "vmnet",
        "vboxnet",
        "cni",
        "flannel",
        "cali",
        "podman",
        "lxc",
        "lxd",
        "tun",
        "tap",
        "tailscale",
        "zt",
    ];
    // ARPHRD_ETHER; WireGuard and other tunnels have other types.
    kind == "1"
        && !tun
        && flags & (UP | MULTICAST) == UP | MULTICAST
        && flags & (LOOPBACK | POINT_TO_POINT) == 0
        && !VIRTUAL.iter().any(|prefix| name.starts_with(prefix))
}

/// An endpoint that binds the given addresses only and talks to nobody else.
/// Without a default route, datagrams for other subnets are dropped.
fn builder(
    key: SecretKey,
    interfaces: &[Interface],
    alpn: &[u8],
) -> std::io::Result<iroh::endpoint::Builder> {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_idle_timeout(IDLE.try_into().ok())
        .build();
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![alpn.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .transport_config(transport)
        .clear_ip_transports();
    for interface in interfaces {
        let options = BindOpts::default()
            .set_prefix_len(interface.prefix)
            .set_is_default_route(false)
            .set_is_required(false);
        builder = builder
            .bind_addr_with_opts(SocketAddrV4::new(interface.ip, 0), options)
            .map_err(std::io::Error::other)?;
    }
    Ok(builder)
}

/// The discovery name: a DNS label cannot hold a whole id.
fn short_name(id: &[u8]) -> String {
    hex::encode(id.get(..16).unwrap_or(id))
}

/// Stops announcing and looking when dropped.
struct Discovery(JoinHandle<()>);

impl Drop for Discovery {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// mDNS on every given interface, IPv4 only. `announce` lists the sockets to
/// publish; with none we only look. Ends by itself at `until`.
fn discover(
    service: &'static str,
    name: String,
    interfaces: &[Interface],
    announce: &[SocketAddr],
    txt: Option<(&'static str, String)>,
    seen: impl FnMut(&str, &Peer) + Send + 'static,
    until: Option<Instant>,
) -> std::io::Result<Discovery> {
    let ips: Vec<Ipv4Addr> = interfaces.iter().map(|i| i.ip).collect();
    let announce = announce.to_vec();
    let seen = Arc::new(Mutex::new(seen));
    let spawn = move || -> std::io::Result<(DropGuard, Arc<Notify>)> {
        // Without a single usable address the crate would send on whatever
        // interface holds the default route.
        let usable: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|ip| std::net::UdpSocket::bind((*ip, 0)).is_ok())
            .collect();
        if usable.is_empty() {
            return Err(std::io::Error::other("no address to announce on"));
        }
        let full = Arc::new(Notify::new());
        let (notify, seen) = (full.clone(), seen.clone());
        let mut names = BTreeSet::new();
        let callback = move |peer_name: &str, peer: &Peer| {
            if names.len() <= MAX_NAMES
                && names.insert(peer_name.to_owned())
                && names.len() > MAX_NAMES
            {
                notify.notify_one();
            }
            (seen.lock().unwrap_or_else(|e| e.into_inner()))(peer_name, peer);
        };
        let mut discoverer = Discoverer::new_interactive(service.to_owned(), name.clone())
            .with_ip_class(IpClass::V4Only)
            .with_multicast_interfaces_v4(usable)
            .with_callback(callback);
        for socket in &announce {
            discoverer = discoverer.with_addrs(socket.port(), [socket.ip()]);
        }
        if let Some((key, value)) = &txt {
            discoverer = discoverer
                .with_txt_attributes([((*key).to_owned(), Some(value.clone()))])
                .map_err(std::io::Error::other)?;
        }
        let guard = discoverer
            .spawn(&tokio::runtime::Handle::current())
            .map_err(std::io::Error::other)?;
        Ok((guard, full))
    };
    let (mut guard, mut full) = spawn()?;
    Ok(Discovery(tokio::spawn(async move {
        let over = async move {
            match until {
                Some(until) => sleep_until(until).await,
                None => std::future::pending().await,
            }
        };
        let renew = async move {
            loop {
                let started = Instant::now();
                full.notified().await;
                LOG.debug("too many names announced, looking again", Metadata::new());
                drop(guard);
                sleep_until(started + RESTART_EVERY).await;
                (guard, full) = loop {
                    match spawn() {
                        Ok(new) => break new,
                        Err(_) => tokio::time::sleep(RESTART_EVERY).await,
                    }
                };
            }
        };
        tokio::select! {
            () = over => {}
            () = renew => {}
        }
    })))
}

/// The announced addresses that are on one of our own links. Anything else in
/// an announcement would make us send off the local network.
fn on_link(peer: &Peer, interfaces: &[Interface]) -> BTreeSet<SocketAddr> {
    peer.addrs()
        .iter()
        .filter(|(ip, port)| {
            let IpAddr::V4(ip) = ip else { return false };
            *port != 0 && interfaces.iter().any(|i| i.contains(*ip))
        })
        .take(MAX_ADDRESSES)
        .map(|(ip, port)| SocketAddr::new(*ip, *port))
        .collect()
}

/// The incoming handshakes under way, by source address. Anybody can start one
/// and never finish it.
#[derive(Clone, Default)]
struct Places(Arc<Mutex<BTreeMap<IpAddr, usize>>>);

/// Given back when dropped.
struct Place(Places, IpAddr);

impl Places {
    fn admit(&self, incoming: Incoming) -> Option<(Incoming, Place)> {
        // A forged source address never sees the retry, so it takes no place.
        if !incoming.remote_addr_validated() {
            let _ = incoming.retry();
            return None;
        }
        let IncomingAddr::Ip(from) = incoming.remote_addr() else {
            incoming.refuse();
            return None;
        };
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let total: usize = held.values().sum();
        let of_source = held.get(&from.ip()).copied().unwrap_or(0);
        if total >= MAX_HANDSHAKES || of_source >= MAX_PER_SOURCE {
            drop(held);
            incoming.refuse();
            return None;
        }
        held.insert(from.ip(), of_source + 1);
        Some((incoming, Place(self.clone(), from.ip())))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = (self.0.0.lock()).unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.1);
            }
        }
    }
}

/// Lets only members connect, either way.
struct Members(watch::Receiver<Peers>);

impl std::fmt::Debug for Members {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Members")
    }
}

impl Members {
    fn has(&self, id: EndpointId) -> bool {
        self.0.borrow().members.contains(id.as_bytes())
    }
}

impl EndpointHooks for Members {
    async fn before_connect<'a>(
        &'a self,
        remote: &'a EndpointAddr,
        _alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        match self.has(remote.id) {
            true => BeforeConnectOutcome::Accept,
            false => BeforeConnectOutcome::Reject,
        }
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        match self.has(conn.remote_id()) {
            true => AfterHandshakeOutcome::accept(),
            false => AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(1),
                reason: b"not a member".to_vec(),
            },
        }
    }
}

/// The local network carrier. Dropping it closes every connection and stops
/// announcing.
pub struct Lan {
    nearby: watch::Receiver<BTreeMap<[u8; 32], u64>>,
    _stop: mpsc::Sender<()>,
}

impl Lan {
    /// `enabled` is **Sync on local networks**. `interfaces` is asked every few
    /// seconds; the daemon passes [`interfaces`], tests their own.
    pub fn start<L, F, Fut>(
        log: L,
        peers: watch::Receiver<Peers>,
        enabled: watch::Receiver<bool>,
        interfaces: F,
    ) -> Self
    where
        L: Log,
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Vec<Interface>> + Send + 'static,
    {
        let (near, nearby) = watch::channel(BTreeMap::new());
        let (stop, stopped) = mpsc::channel(1);
        tokio::spawn(run(log, peers, enabled, interfaces, near, stopped));
        Self {
            nearby,
            _stop: stop,
        }
    }

    /// Members that are connected and have completed the exchange of `Have`.
    pub fn nearby(&self) -> Nearby {
        Nearby(self.nearby.clone())
    }
}

pub struct Nearby(watch::Receiver<BTreeMap<[u8; 32], u64>>);

impl Nearby {
    pub fn count(&self) -> usize {
        self.0.borrow().len()
    }

    /// The `net` ids of those members, ascending.
    pub fn ids(&self) -> Vec<[u8; 32]> {
        self.0.borrow().keys().copied().collect()
    }

    /// Waits for a change. `false` once the carrier has stopped.
    pub async fn changed(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }
}

async fn run<L, F, Fut>(
    log: L,
    mut peers: watch::Receiver<Peers>,
    mut enabled: watch::Receiver<bool>,
    interfaces: F,
    nearby: watch::Sender<BTreeMap<[u8; 32], u64>>,
    mut stopped: mpsc::Receiver<()>,
) where
    L: Log,
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Vec<Interface>> + Send + 'static,
{
    let mut online: Option<Online> = None;
    let mut enabled_alive = true;
    let mut bound = Vec::new();
    let mut poll_at = Instant::now();
    // A second view for the tasks, while `peers` itself is waited on.
    let view = peers.clone();
    loop {
        if Instant::now() >= poll_at {
            bound = interfaces().await;
            poll_at = Instant::now() + INTERFACE_POLL;
        }
        let on = *enabled.borrow_and_update();
        let current = peers.borrow_and_update().clone();
        let wanted = current
            .own
            .as_ref()
            .filter(|_| on && !bound.is_empty())
            .map(|own| own.net.clone());
        let stale = online
            .as_ref()
            .is_some_and(|o| wanted.as_ref() != Some(&o.net) || o.interfaces != bound);
        if stale && let Some(old) = online.take() {
            old.close().await;
        }
        if online.is_none()
            && let Some(net) = wanted
        {
            match Online::open(net, bound.clone(), view.clone()).await {
                Ok(new) => online = Some(new),
                // Tried again at the next poll.
                Err(error) => {
                    let mut data = Metadata::new();
                    data.insert("error", error.to_string());
                    LOG.warn("cannot use the local network", data);
                }
            }
        }
        if let Some(online) = &mut online {
            online.members(&current.members, &view);
            online.dial_due();
        }
        let dial_at = online.as_ref().and_then(Online::next_dial);

        tokio::select! {
            _ = stopped.recv() => break,
            changed = peers.changed() => if changed.is_err() { break },
            changed = enabled.changed(), if enabled_alive => enabled_alive = changed.is_ok(),
            () = sleep_until(poll_at) => {}
            () = sleep_until(dial_at.unwrap_or(poll_at)), if dial_at.is_some() => {}
            () = drive(&mut online, &log, &view, &nearby) => {}
        }
    }
    if let Some(online) = online {
        online.close().await;
    }
}

/// Handles the next network event; never returns while offline.
async fn drive<L: Log>(
    online: &mut Option<Online>,
    log: &L,
    peers: &watch::Receiver<Peers>,
    nearby: &watch::Sender<BTreeMap<[u8; 32], u64>>,
) {
    match online {
        Some(online) => online.next(log, peers, nearby).await,
        None => std::future::pending().await,
    }
}

struct Link {
    id: [u8; 32],
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
}

/// What we know of one other member.
struct Dial {
    addresses: BTreeSet<SocketAddr>,
    delay: Duration,
    at: Instant,
    dialing: bool,
    /// The running connection and its number.
    session: Option<(u64, AbortHandle)>,
}

impl Dial {
    fn new() -> Self {
        Self {
            addresses: BTreeSet::new(),
            delay: Duration::from_secs(1),
            at: Instant::now(),
            dialing: false,
            session: None,
        }
    }

    /// Waits 1, 2, 4, … 60 s before the next attempt.
    fn back_off(&mut self) {
        self.at = Instant::now() + self.delay;
        self.delay = (self.delay * 2).min(MAX_BACKOFF);
    }
}

type Found = BTreeMap<[u8; 32], BTreeSet<SocketAddr>>;

/// Everything that exists only while we are on the network. Dropping it aborts
/// every task.
struct Online {
    endpoint: Endpoint,
    net: Zeroizing<[u8; 32]>,
    own: [u8; 32],
    interfaces: Vec<Interface>,
    members: BTreeMap<[u8; 32], Dial>,
    discovery: Option<Discovery>,
    places: Places,
    found: watch::Receiver<Found>,
    /// Incoming handshakes (`None` id) and dials.
    handshakes: JoinSet<(Option<[u8; 32]>, Option<Link>)>,
    /// Each ends with whether it got as far as `ready`.
    sessions: JoinSet<([u8; 32], u64, bool)>,
    number: u64,
}

impl Online {
    async fn open(
        net: Zeroizing<[u8; 32]>,
        interfaces: Vec<Interface>,
        peers: watch::Receiver<Peers>,
    ) -> std::io::Result<Self> {
        let key = SecretKey::from_bytes(&net);
        let endpoint = builder(key, &interfaces, ALPN)?
            .hooks(Members(peers))
            .bind()
            .await
            .map_err(std::io::Error::other)?;
        if endpoint.bound_sockets().is_empty() {
            return Err(std::io::Error::other("no address could be bound"));
        }
        let mut data = Metadata::new();
        data.insert("interfaces", interfaces.len());
        LOG.log("on the local network", data);
        Ok(Self {
            own: *endpoint.id().as_bytes(),
            endpoint,
            net,
            interfaces,
            members: BTreeMap::new(),
            discovery: None,
            places: Places::default(),
            found: watch::channel(Found::new()).1,
            handshakes: JoinSet::new(),
            sessions: JoinSet::new(),
            number: 0,
        })
    }

    async fn close(mut self) {
        self.discovery = None;
        self.handshakes.shutdown().await;
        self.sessions.shutdown().await;
        self.endpoint.close().await;
        LOG.log("left the local network", Metadata::new());
    }

    /// Follows the member list: connections to ids that left are closed by
    /// their own tasks; here they are forgotten and discovery is renewed.
    fn members(&mut self, current: &BTreeSet<[u8; 32]>, peers: &watch::Receiver<Peers>) {
        self.members.retain(|id, _| current.contains(id));
        let mut added = false;
        for id in current {
            if *id != self.own && !self.members.contains_key(id) {
                self.members.insert(*id, Dial::new());
                added = true;
            }
        }
        // Discovery only keeps members, so a new one needs a fresh look.
        if added || self.discovery.is_none() {
            self.discovery = None;
            let (tx, rx) = watch::channel(Found::new());
            let (members, interfaces) = (peers.clone(), self.interfaces.clone());
            let seen = move |name: &str, peer: &Peer| {
                let current = members.borrow();
                let Some(id) = current.members.iter().find(|id| short_name(*id) == name) else {
                    return;
                };
                let addresses = on_link(peer, &interfaces);
                tx.send_modify(|found| match addresses.is_empty() {
                    true => drop(found.remove(id)),
                    false => drop(found.insert(*id, addresses)),
                });
            };
            match discover(
                SERVICE,
                short_name(&self.own),
                &self.interfaces,
                &self.endpoint.bound_sockets(),
                None,
                seen,
                None,
            ) {
                Ok(guard) => {
                    self.discovery = Some(guard);
                    self.found = rx;
                }
                Err(error) => {
                    let mut data = Metadata::new();
                    data.insert("error", error.to_string());
                    LOG.warn("discovery did not start", data);
                }
            }
        }
    }

    fn waiting_to_dial(&self) -> impl Iterator<Item = (&[u8; 32], &Dial)> {
        // Of two computers that see each other, the smaller id dials.
        self.members.iter().filter(|(id, dial)| {
            self.own < **id && !dial.dialing && dial.session.is_none() && !dial.addresses.is_empty()
        })
    }

    fn next_dial(&self) -> Option<Instant> {
        self.waiting_to_dial().map(|(_, dial)| dial.at).min()
    }

    fn dial_due(&mut self) {
        let now = Instant::now();
        let due: Vec<[u8; 32]> = self
            .waiting_to_dial()
            .filter(|(_, dial)| dial.at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            let Some(dial) = self.members.get_mut(&id) else {
                continue;
            };
            let Ok(remote) = EndpointId::from_bytes(&id) else {
                dial.addresses.clear();
                continue;
            };
            dial.dialing = true;
            let addresses = dial.addresses.iter().copied().map(TransportAddr::Ip);
            let address = EndpointAddr::from_parts(remote, addresses);
            let endpoint = self.endpoint.clone();
            self.handshakes.spawn(async move {
                let connect = async {
                    let connection = endpoint.connect(address, ALPN).await.ok()?;
                    let (send, recv) = connection.open_bi().await.ok()?;
                    Some(Link {
                        id,
                        connection,
                        send,
                        recv,
                    })
                };
                (Some(id), timeout(CONNECT, connect).await.ok().flatten())
            });
        }
    }

    async fn next<L: Log>(
        &mut self,
        log: &L,
        peers: &watch::Receiver<Peers>,
        nearby: &watch::Sender<BTreeMap<[u8; 32], u64>>,
    ) {
        tokio::select! {
            Some(incoming) = self.endpoint.accept() => {
                let Some((incoming, place)) = self.places.admit(incoming) else { return };
                self.handshakes.spawn(async move {
                    let _place = place;
                    let accept = async {
                        let connection = incoming.accept().ok()?.await.ok()?;
                        let (send, recv) = connection.accept_bi().await.ok()?;
                        let id = *connection.remote_id().as_bytes();
                        Some(Link { id, connection, send, recv })
                    };
                    (None, timeout(CONNECT, accept).await.ok().flatten())
                });
            }
            Some(done) = self.handshakes.join_next() => {
                let Ok((dialed, link)) = done else { return };
                if let Some(dial) = dialed.and_then(|id| self.members.get_mut(&id)) {
                    dial.dialing = false;
                    if link.is_none() {
                        dial.back_off();
                    }
                }
                if let Some(link) = link {
                    self.start(link, log, peers, nearby);
                }
            }
            Some(done) = self.sessions.join_next() => {
                let Ok((id, number, ready)) = done else { return };
                let Some(dial) = self.members.get_mut(&id) else { return };
                if dial.session.as_ref().is_some_and(|(n, _)| *n == number) {
                    dial.session = None;
                    if ready {
                        dial.delay = Duration::from_secs(1);
                    }
                    dial.back_off();
                }
            }
            Ok(()) = self.found.changed() => {
                let found = self.found.borrow_and_update().clone();
                for (id, dial) in &mut self.members {
                    let addresses = found.get(id).cloned().unwrap_or_default();
                    // Reported anew: try at once.
                    if addresses != dial.addresses {
                        if !addresses.is_empty() {
                            dial.delay = Duration::from_secs(1);
                            dial.at = Instant::now();
                        }
                        dial.addresses = addresses;
                    }
                }
            }
            // The endpoint closed by itself; the other events still arrive.
            else => std::future::pending().await,
        }
    }

    /// Runs the exchange over an established connection, replacing an older one.
    fn start<L: Log>(
        &mut self,
        link: Link,
        log: &L,
        peers: &watch::Receiver<Peers>,
        nearby: &watch::Sender<BTreeMap<[u8; 32], u64>>,
    ) {
        let Some(dial) = self.members.get_mut(&link.id) else {
            link.connection.close(VarInt::from_u32(1), b"not a member");
            return;
        };
        if let Some((_, old)) = dial.session.take() {
            old.abort();
        }
        self.number += 1;
        let number = self.number;
        let session = session(
            log.clone(),
            link,
            number,
            peers.clone(),
            nearby.clone(),
            self.net.clone(),
        );
        let id = session.0;
        dial.session = Some((number, self.sessions.spawn(session.1)));
        let mut data = Metadata::new();
        data.insert("peer", hex::encode(&id[..4]));
        LOG.log("connected", data);
    }
}

/// Takes a computer out of `nearby` however its connection ends.
struct Near {
    nearby: watch::Sender<BTreeMap<[u8; 32], u64>>,
    id: [u8; 32],
    number: u64,
}

impl Drop for Near {
    fn drop(&mut self) {
        self.nearby.send_if_modified(|near| {
            let ours = near.get(&self.id) == Some(&self.number);
            if ours {
                near.remove(&self.id);
            }
            ours
        });
    }
}

fn session<L: Log>(
    log: L,
    link: Link,
    number: u64,
    peers: watch::Receiver<Peers>,
    nearby: watch::Sender<BTreeMap<[u8; 32], u64>>,
    net: Zeroizing<[u8; 32]>,
) -> ([u8; 32], impl Future<Output = ([u8; 32], u64, bool)> + Send) {
    let Link {
        id,
        connection,
        send,
        recv,
    } = link;
    let future = async move {
        let near = Near { nearby, id, number };
        let mut ready = false;
        let allowed = move |p: &Peers| {
            p.members.contains(&id) && p.own.as_ref().is_some_and(|own| own.net == net)
        };
        let mut watching = peers.clone();
        let from = hex::encode(&id[..8]);
        let exchange = exchange::run(
            &log,
            &from,
            recv,
            send,
            peers.clone(),
            allowed.clone(),
            || {
                ready = true;
                near.nearby
                    .send_modify(|set| _ = set.insert(near.id, near.number));
            },
        );
        tokio::select! {
            // Checked first, so that a removal cuts the connection at once.
            biased;
            // `Err` means the engine is gone, which ends the connection too.
            _ = watching.wait_for(|p| !allowed(p)) => {
                connection.close(VarInt::from_u32(1), b"not a member");
            }
            result = exchange => {
                if let Err(error) = result {
                    let mut data = Metadata::new();
                    data.insert("peer", hex::encode(&id[..4]))
                        .insert("error", error.to_string());
                    LOG.debug("connection ended", data);
                }
                connection.close(VarInt::from_u32(0), b"");
            }
        }
        drop(near);
        (id, number, ready)
    };
    (id, future)
}
