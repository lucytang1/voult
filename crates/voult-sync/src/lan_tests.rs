//! Real endpoints on loopback, through the replaceable interface list.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::EndpointAddr;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use voult_core::testkit::{Sim, identity};

use super::*;
use crate::exchange::testlog::MemLog;

/// The testkit's identities are fixed, so two of these tests at once would see
/// each other.
pub(super) static NETWORK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type Card = Arc<Mutex<Vec<Interface>>>;

pub(super) fn loopback(last: u8) -> Interface {
    Interface {
        ip: Ipv4Addr::new(127, 0, 0, last),
        prefix: 8,
    }
}

struct Computer {
    log: MemLog,
    card: Card,
    enabled: watch::Sender<bool>,
    lan: Lan,
}

fn start(log: MemLog) -> Computer {
    let card: Card = Arc::new(Mutex::new(vec![loopback(1)]));
    let (enabled, on) = watch::channel(true);
    let list = card.clone();
    let lan = Lan::start(log.clone(), log.peers.subscribe(), on, move || {
        let list = list.lock().expect("card").clone();
        async move { list }
    });
    Computer {
        log,
        card,
        enabled,
        lan,
    }
}

async fn until(what: &str, seconds: u64, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            sleep(Duration::from_millis(20)).await;
        }
    };
    let result = timeout(Duration::from_secs(seconds), wait).await;
    assert!(result.is_ok(), "{what}");
}

fn same(a: &Computer, b: &Computer) -> bool {
    a.log.hashes() == b.log.hashes()
}

fn both_near(a: &Computer, b: &Computer) -> bool {
    a.lan.nearby().count() == 1 && b.lan.nearby().count() == 1
}

/// Edits on `c` of the simulation, handed to its computer.
fn edit(sim: &mut Sim, c: usize, on: &Computer) {
    sim.edit(c);
    let frames = sim.frames.split_off(sim.frames.len() - 1);
    on.log.change(|vault| drop(vault.receive(frames)));
}

#[tokio::test(flavor = "multi_thread")]
async fn members_find_each_other_and_stay_in_step() {
    let _network = NETWORK.lock().await;
    let mut sim = Sim::new(2, 2);
    let a = start(MemLog::of(&sim, 0));
    edit(&mut sim, 0, &a);
    let mut b = start(MemLog::of(&sim, 1));
    until("first sync", 20, || same(&a, &b) && both_near(&a, &b)).await;
    assert_eq!(a.lan.nearby().ids(), [identity(1).pubs().net]);

    edit(&mut sim, 1, &b);
    until("a live edit", 2, || same(&a, &b)).await;

    // Sync on local networks, off and on again.
    a.enabled.send_replace(false);
    until("switched off", 10, || {
        a.lan.nearby().count() == 0 && b.lan.nearby().count() == 0
    })
    .await;
    edit(&mut sim, 0, &a);
    a.enabled.send_replace(true);
    until("switched on", 20, || same(&a, &b)).await;

    // The address changes under a running computer.
    *b.card.lock().expect("card") = vec![loopback(2)];
    // Long enough for the next look at the interfaces to rebuild the endpoint.
    sleep(INTERFACE_POLL + Duration::from_secs(1)).await;
    edit(&mut sim, 0, &a);
    until("a new address", 30, || same(&a, &b) && both_near(&a, &b)).await;

    // Restart: the carrier is dropped and started again over the same log.
    let log = b.log.clone();
    drop(b);
    until("gone", 10, || a.lan.nearby().count() == 0).await;
    edit(&mut sim, 0, &a);
    b = start(log);
    until("a restart", 30, || same(&a, &b) && both_near(&a, &b)).await;

    // Removal cuts the connection at once, and nothing new arrives after it.
    let other = identity(1).pubs();
    let before = b.log.frames();
    a.log.change(|vault| {
        vault.remove_device(other.id(), 9).expect("remove");
    });
    until("cut off", 2, || a.lan.nearby().count() == 0).await;
    edit(&mut sim, 0, &a);
    sleep(Duration::from_secs(3)).await;
    assert_eq!(b.log.frames(), before);
    assert_eq!(a.lan.nearby().count() + b.lan.nearby().count(), 0);
}

/// Opens an endpoint for computer `n` that admits the given members.
async fn raw(n: u32, members: &[u32]) -> (Endpoint, watch::Sender<Peers>) {
    let key = |n| SecretKey::from_bytes(identity(n).net_secret().expose());
    let peers = watch::Sender::new(Peers {
        members: members
            .iter()
            .map(|m| *key(*m).public().as_bytes())
            .collect(),
        ..Peers::default()
    });
    let endpoint = builder(key(n), &[loopback(1)], ALPN)
        .expect("builder")
        .hooks(Members(peers.subscribe()))
        .bind()
        .await
        .expect("bind");
    (endpoint, peers)
}

/// Whether a connection from `from` to `to` carries a byte there.
async fn reaches(from: &Endpoint, to: &Endpoint) -> bool {
    let accept = async {
        let connection = to.accept().await?.accept().ok()?.await.ok()?;
        let (_, mut recv) = connection.accept_bi().await.ok()?;
        recv.read_exact(&mut [0; 1]).await.ok()
    };
    let address = EndpointAddr::from_parts(
        to.id(),
        to.bound_sockets().into_iter().map(TransportAddr::Ip),
    );
    let connect = async {
        let connection = from.connect(address, ALPN).await.ok()?;
        let (mut send, _recv) = connection.open_bi().await.ok()?;
        send.write_all(&[1]).await.ok()?;
        sleep(Duration::from_secs(3)).await;
        Some(())
    };
    let wait = Duration::from_secs(2);
    let (accepted, _) = tokio::join!(timeout(wait, accept), timeout(wait, connect));
    matches!(accepted, Ok(Some(())))
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_refused_both_ways() {
    let _network = NETWORK.lock().await;
    let (a, _a) = raw(0, &[1]).await;
    let (b, _b) = raw(1, &[0]).await;
    // Believes it may talk to `a`; `a` does not agree.
    let (stranger, _s) = raw(2, &[0]).await;
    assert!(reaches(&a, &b).await, "members connect");
    assert!(!reaches(&stranger, &a).await, "a stranger dialing");
    assert!(!reaches(&a, &stranger).await, "dialing a stranger");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_smaller_id_dials() {
    let _network = NETWORK.lock().await;
    let sim = Sim::new(3, 2);
    let logs = [MemLog::of(&sim, 0), MemLog::of(&sim, 1)];
    let net = |n| identity(n).pubs().net;
    let (small, large) = if net(0) < net(1) { (0, 1) } else { (1, 0) };

    // The larger id alone, facing an endpoint that only listens: no dial.
    let (listener, _peers) = raw(small as u32, &[large as u32]).await;
    let _discovery = discover(
        SERVICE,
        short_name(&net(small as u32)),
        &[loopback(1)],
        &listener.bound_sockets(),
        None,
        |_, _| {},
        None,
    )
    .expect("announce");
    let b = start(logs[large].clone());
    let quiet = timeout(Duration::from_secs(4), listener.accept()).await;
    assert!(quiet.is_err(), "the larger id dialed");
    drop(b);
    listener.close().await;

    // The smaller one does dial such a listener.
    let (listener, _peers) = raw(large as u32, &[small as u32]).await;
    let _discovery = discover(
        SERVICE,
        short_name(&net(large as u32)),
        &[loopback(1)],
        &listener.bound_sockets(),
        None,
        |_, _| {},
        None,
    )
    .expect("announce");
    let _a = start(logs[small].clone());
    let dialed = timeout(Duration::from_secs(10), listener.accept()).await;
    assert!(dialed.is_ok(), "the smaller id did not dial");
}

#[tokio::test(flavor = "multi_thread")]
async fn join_channel_carries_messages() {
    let _network = NETWORK.lock().await;
    let mut announcer = join::announce(vec![loopback(1)]).await.expect("announce");
    let mut finder = join::find(vec![loopback(1)]).await.expect("find");
    let hello = async {
        let mut channel = finder.next().await.expect("found");
        channel.send(b"hello").await.expect("send");
        assert_eq!(channel.recv().await.expect("recv"), Some(vec![7; 3 << 20]));
        assert_eq!(channel.recv().await.expect("recv"), None);
    };
    let reply = async {
        let mut channel = announcer.accept().await.expect("accepted");
        assert_eq!(channel.recv().await.expect("recv"), Some(b"hello".to_vec()));
        channel.send(&vec![7; 3 << 20]).await.expect("send");
        channel.finish().await;
    };
    let both = async { tokio::join!(hello, reply) };
    timeout(Duration::from_secs(30), both)
        .await
        .expect("in time");
}

#[test]
fn only_real_local_networks_are_used() {
    let up = 0x1 | 0x2 | 0x1000;
    assert!(wanted("eth0", "1", up, false));
    assert!(wanted("wlp2s0", "1", up, false));
    assert!(wanted("br0", "1", up, false));
    assert!(!wanted("eth0", "1", up & !0x1, false), "down");
    assert!(!wanted("lo", "772", 0x1 | 0x8, false));
    assert!(!wanted("ppp0", "512", up | 0x10, false));
    assert!(!wanted("wg0", "65534", up | 0x10, false));
    assert!(!wanted("vpn0", "1", up, true), "a TAP device");
    for name in ["docker0", "br-1a2b", "veth12", "virbr0", "tailscale0"] {
        assert!(!wanted(name, "1", up, false), "{name}");
    }
    assert!(
        Interface {
            ip: Ipv4Addr::new(10, 1, 2, 3),
            prefix: 24
        }
        .contains(Ipv4Addr::new(10, 1, 2, 9))
    );
    assert!(!loopback(1).contains(Ipv4Addr::new(192, 168, 0, 1)));
}

/// A DNS name in wire form.
fn dns_name(labels: &[&str]) -> Vec<u8> {
    let mut name = Vec::new();
    for label in labels {
        name.push(label.len() as u8);
        name.extend_from_slice(label.as_bytes());
    }
    name.push(0);
    name
}

fn record(name: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
    let mut record = name.to_vec();
    for half in [kind, 1, 0, 120, data.len() as u16] {
        record.extend_from_slice(&half.to_be_bytes());
    }
    record.extend_from_slice(data);
    record
}

/// What anybody on the network can send: an mDNS answer for a computer that
/// does not exist, at 127.0.0.1 port 9.
pub(super) fn fake_announcement(service: &str, name: &str, id: Option<&str>) -> Vec<u8> {
    let service = format!("_{service}");
    let instance = dns_name(&[name, &service, "_udp", "local"]);
    let host = dns_name(&[&format!("{name}-9"), "local"]);
    let srv = [&[0, 0, 0, 0, 0, 9][..], &host].concat();
    let answers = 1 + u8::from(id.is_some());
    let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, answers, 0, 0, 0, 1];
    packet.extend(record(&instance, 33, &srv));
    if let Some(id) = id {
        let text = format!("id={id}");
        let data = [&[text.len() as u8][..], text.as_bytes()].concat();
        packet.extend(record(&instance, 16, &data));
    }
    packet.extend(record(&host, 1, &[127, 0, 0, 1]));
    packet
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_names_does_not_stop_members_finding_each_other() {
    let _network = NETWORK.lock().await;
    let sim = Sim::new(4, 2);
    let net = |n| identity(n).pubs().net;
    let (small, large) = if net(0) < net(1) { (0, 1) } else { (1, 0) };
    // The one that only answers is flooded.
    let listening = start(MemLog::of(&sim, large));
    *listening.card.lock().expect("card") = vec![loopback(7)];
    sleep(INTERFACE_POLL + Duration::from_secs(1)).await;

    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    for n in 0..3000 {
        let packet = fake_announcement(SERVICE, &format!("fake{n}"), None);
        socket
            .send_to(&packet, (Ipv4Addr::new(127, 0, 0, 7), 5353))
            .await
            .expect("send");
        if n % 20 == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    }
    sleep(Duration::from_secs(3)).await;

    let dialing = start(MemLog::of(&sim, small));
    until("found despite the flood", 30, || {
        both_near(&listening, &dialing)
    })
    .await;
}

#[tokio::test]
async fn discovery_never_falls_back_to_the_default_route() {
    // An address this computer does not have, as after a cable was pulled.
    let gone = Interface {
        ip: Ipv4Addr::new(192, 0, 2, 1),
        prefix: 24,
    };
    let started = discover(
        "voult-test",
        "gone".to_owned(),
        &[gone],
        &[],
        None,
        |_, _| {},
        None,
    );
    assert!(started.is_err());
}

#[test]
fn a_bridge_without_hardware_is_not_a_local_network() {
    let root = tempfile::tempdir().expect("dir");
    let make = |path: &str| std::fs::create_dir_all(root.path().join(path)).expect("mkdir");
    make("eth0/device");
    make("br0/bridge");
    make("br0/lower_bond0");
    make("bond0/lower_eth0");
    make("waydroid0/bridge");
    make("waydroid0/lower_veth1");
    make("veth1");
    make("incusbr0/bridge");
    assert!(!virtual_bridge(root.path(), "eth0"));
    assert!(!virtual_bridge(root.path(), "br0"));
    assert!(virtual_bridge(root.path(), "waydroid0"));
    assert!(virtual_bridge(root.path(), "incusbr0"));
}
