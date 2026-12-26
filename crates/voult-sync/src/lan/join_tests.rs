use std::net::Ipv4Addr;

use tokio::net::UdpSocket;
use tokio::time::sleep;

use super::*;
use crate::lan::tests::{NETWORK, fake_announcement, loopback};

/// A finder and an announcer must get to each other despite what `spoil` does.
async fn joins(finder: &mut Finder, announcer: &mut Announcer, seconds: u64) -> bool {
    let hello = async {
        let mut channel = finder.next().await.expect("found");
        channel.send(b"hello").await.expect("send");
        channel.finish().await;
    };
    let reply = async {
        loop {
            let mut channel = announcer.accept().await.expect("accepted");
            if channel.recv().await.ok().flatten() == Some(b"hello".to_vec()) {
                break;
            }
        }
    };
    let both = async { tokio::join!(hello, reply) };
    timeout(Duration::from_secs(seconds), both).await.is_ok()
}

fn address(announcer: &Announcer, at: Option<SocketAddr>) -> EndpointAddr {
    let sockets = match at {
        Some(at) => vec![at],
        None => announcer.endpoint.bound_sockets(),
    };
    EndpointAddr::from_parts(
        announcer.endpoint.id(),
        sockets.into_iter().map(TransportAddr::Ip),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn one_computer_cannot_take_every_place() {
    let _network = NETWORK.lock().await;
    let mut announcer = announce(vec![loopback(1)]).await.expect("announce");
    let target = address(&announcer, None);
    let stranger = endpoint(&[loopback(3)]).await.expect("stranger");
    // Connects, and never says anything.
    let stall = async {
        let mut held = Vec::new();
        for _ in 0..8 {
            let connect = stranger.connect(target.clone(), ALPN);
            held.extend(timeout(Duration::from_secs(1), connect).await);
        }
        held
    };
    let _held = tokio::select! {
        held = stall => held,
        _ = announcer.accept() => panic!("nothing was said"),
    };
    let mut finder = find(vec![loopback(1)]).await.expect("find");
    assert!(joins(&mut finder, &mut announcer, 6).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_cannot_be_reached_takes_no_place() {
    let _network = NETWORK.lock().await;
    let mut announcer = announce(vec![loopback(1)]).await.expect("announce");
    let server = announcer.endpoint.bound_sockets()[0];
    let stranger = endpoint(&[loopback(3)]).await.expect("stranger");
    let mut tasks = JoinSet::new();
    // What a forged source address looks like: datagrams arrive, no answer is
    // ever seen by whoever sent them.
    for n in 0..16u8 {
        let near = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind");
        let far = UdpSocket::bind((Ipv4Addr::new(127, 0, 1, n), 0))
            .await
            .expect("bind");
        let target = address(&announcer, Some(near.local_addr().expect("address")));
        tasks.spawn(async move {
            let mut datagram = [0; 2000];
            while let Ok(length) = near.recv(&mut datagram).await {
                let _ = far.send_to(&datagram[..length], server).await;
            }
        });
        let stranger = stranger.clone();
        tasks.spawn(async move {
            let _ = stranger.connect(target, ALPN).await;
        });
    }
    tokio::select! {
        () = sleep(Duration::from_secs(1)) => {}
        _ = announcer.accept() => panic!("nothing was said"),
    }
    assert!(announcer.handshakes.is_empty(), "places are taken");
}

#[tokio::test(flavor = "multi_thread")]
async fn invented_announcers_do_not_shut_out_the_real_one() {
    let _network = NETWORK.lock().await;
    let mut finder = find(vec![loopback(7)]).await.expect("find");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    for n in 0..100u32 {
        let mut seed = [9; 32];
        seed[..4].copy_from_slice(&n.to_le_bytes());
        let id = SecretKey::from_bytes(&seed).public().to_string();
        let packet = fake_announcement(SERVICE, &format!("fake{n}"), Some(&id));
        socket
            .send_to(&packet, (Ipv4Addr::new(127, 0, 0, 7), 5353))
            .await
            .expect("send");
        sleep(Duration::from_millis(2)).await;
    }
    sleep(Duration::from_millis(500)).await;
    let mut announcer = announce(vec![loopback(1)]).await.expect("announce");
    assert!(joins(&mut finder, &mut announcer, 40).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_announcement_ends_without_being_asked() {
    let _network = NETWORK.lock().await;
    let interfaces = vec![loopback(1)];
    let open = Duration::from_secs(1);
    let _announcer = announce_for(interfaces.clone(), open).await.expect("open");
    sleep(Duration::from_secs(3)).await;
    let mut finder = find(interfaces).await.expect("find");
    let found = timeout(Duration::from_secs(4), finder.found.changed()).await;
    assert!(found.is_err(), "still announced");
}

/// Locking closes joining on the network; a log already on its way still goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_outlives_its_announcer() {
    let _network = NETWORK.lock().await;
    let mut announcer = announce(vec![loopback(1)]).await.expect("announce");
    let mut finder = find(vec![loopback(7)]).await.expect("find");
    let both = async {
        let (new, existing) = tokio::join!(
            async {
                let mut new = finder.next().await.expect("found");
                new.send(b"hello").await.expect("send");
                new
            },
            async {
                let mut existing = announcer.accept().await.expect("accepted");
                existing.recv().await.expect("hello");
                existing
            }
        );
        let (mut new, mut existing) = (new, existing);
        drop(announcer);
        let log = vec![7; 8 << 20];
        let send = async {
            existing.send(&log).await.expect("send");
            existing.finish().await;
        };
        let (got, ()) = tokio::join!(new.recv(), send);
        assert_eq!(got.expect("recv"), Some(log.clone()));
    };
    timeout(Duration::from_secs(30), both)
        .await
        .expect("in time");
}

/// Whoever answers computers holds one of few places for each, with no clock of
/// its own: a channel is only handed over once something whole was said.
#[tokio::test(flavor = "multi_thread")]
async fn half_a_message_is_not_a_computer_that_asks() {
    let _network = NETWORK.lock().await;
    let mut announcer = announce(vec![loopback(1)]).await.expect("announce");
    let target = address(&announcer, None);
    let stranger = endpoint(&[loopback(3)]).await.expect("stranger");
    let stall = async {
        let connection = stranger.connect(target, ALPN).await.expect("connect");
        let (mut send, recv) = connection.open_bi().await.expect("stream");
        send.write_all(&[9]).await.expect("write");
        (connection, send, recv)
    };
    let accepted = timeout(Duration::from_secs(3), announcer.accept());
    let (_held, accepted) = tokio::join!(stall, accepted);
    assert!(accepted.is_err(), "handed over");
}
