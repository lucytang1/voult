use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use voult_core::testkit::Sim;

use super::testlog::MemLog;
use super::*;

/// Both ends of one connection, over streams far smaller than the traffic.
struct Pair(JoinHandle<Result<(), Error>>, JoinHandle<Result<(), Error>>);

impl Drop for Pair {
    fn drop(&mut self) {
        self.0.abort();
        self.1.abort();
    }
}

fn side(log: &MemLog, stream: DuplexStream) -> JoinHandle<Result<(), Error>> {
    let log = log.clone();
    tokio::spawn(async move {
        let (reader, writer) = split(stream);
        let peers = log.peers.subscribe();
        run(&log, "peer", reader, writer, peers, |_| true, || ()).await
    })
}

fn connect(a: &MemLog, b: &MemLog) -> Pair {
    let (one, two) = duplex(512);
    Pair(side(a, one), side(b, two))
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            sleep(Duration::from_millis(10)).await;
        }
    };
    let result = timeout(Duration::from_secs(240), wait).await;
    assert!(result.is_ok(), "{what}");
}

fn same(a: &MemLog, b: &MemLog) -> bool {
    a.hashes() == b.hashes()
}

/// Two computers that share a start, then `edits` changes each on their own.
fn diverged(edits: usize) -> Sim {
    let mut sim = Sim::new(1, 2);
    for c in 0..2 {
        for _ in 0..edits {
            sim.edit(c);
        }
    }
    sim
}

#[tokio::test(flavor = "multi_thread")]
async fn diverged_logs_of_five_thousand_frames_converge() {
    let sim = diverged(2500);
    let (a, b) = (MemLog::of(&sim, 0), MemLog::of(&sim, 1));
    let mut union = [a.hashes(), b.hashes()].concat();
    union.sort_unstable();
    union.dedup();
    let total = union.len();
    assert!(total >= 5000);
    let started = std::time::Instant::now();
    eprintln!("built {total}");
    let _pair = connect(&a, &b);
    until("converge", || same(&a, &b) && a.frames() == total).await;
    eprintln!("converged in {:?}", started.elapsed());
    // The samples in `Have` must keep this far below "everything, twice".
    sleep(Duration::from_millis(200)).await;
    let arrived = a.lock().arrived + b.lock().arrived;
    assert!(arrived < total + total / 2, "{arrived} frames sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn both_logs_grow_during_the_exchange() {
    let mut sim = diverged(300);
    let (a, b) = (MemLog::of(&sim, 0), MemLog::of(&sim, 1));
    let _pair = connect(&a, &b);
    for _ in 0..100 {
        for (c, log) in [&a, &b].into_iter().enumerate() {
            sim.edit(c);
            let frames = sim.frames.split_off(sim.frames.len() - 1);
            // Written by the same computer, without what the log has received
            // since the start: a concurrent branch, as two edits would be.
            log.change(|vault| drop(vault.receive(frames)));
        }
        sleep(Duration::from_millis(2)).await;
    }
    let total = 2 + 400 * 2;
    until("converge", || same(&a, &b) && a.frames() >= total).await;
}

/// Reads one message from a raw peer.
async fn message(stream: &mut DuplexStream) -> Vec<u8> {
    let length = stream.read_u32_le().await.expect("length");
    let mut body = vec![0; length as usize];
    stream.read_exact(&mut body).await.expect("body");
    body
}

async fn write(stream: &mut DuplexStream, body: &[u8]) {
    stream.write_u32_le(body.len() as u32).await.expect("write");
    stream.write_all(body).await.expect("write");
}

#[tokio::test(start_paused = true)]
async fn unknown_parents_bring_another_have() {
    let sim = diverged(3);
    let log = MemLog::of(&sim, 0);
    let other = MemLog::of(&sim, 1);
    let (mine, mut peer) = duplex(1 << 20);
    let _side = side(&log, mine);
    let first = message(&mut peer).await;
    assert_eq!(first[0], 0, "Have");

    // Only the newest frame: its parents are missing on the other side.
    let tip = *other.hashes().last().expect("tip");
    let frames = other.get(vec![tip]).await;
    let pack = pack::encode(frames.iter().map(Vec::as_slice)).remove(0);
    let body = postcard::to_stdvec(&Message::Frames(&pack)).expect("encode");
    let before = Instant::now();
    write(&mut peer, &body).await;
    assert_eq!(message(&mut peer).await[0], 0, "Have again");
    assert!(before.elapsed() >= Duration::from_millis(900));
    assert_eq!(log.lock().pending.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn endless_haves_are_answered_slowly() {
    let sim = diverged(3);
    let log = MemLog::of(&sim, 0);
    let (mine, mut peer) = duplex(1 << 20);
    let _side = side(&log, mine);
    message(&mut peer).await;
    let have = postcard::to_stdvec(&Message::Have(Vec::new())).expect("encode");
    let before = Instant::now();
    for _ in 0..200 {
        write(&mut peer, &have).await;
        sleep(Duration::from_millis(10)).await;
    }
    let mut answers = 0;
    while timeout(Duration::from_secs(1), message(&mut peer))
        .await
        .is_ok()
    {
        answers += 1;
    }
    let most = before.elapsed().as_millis() / ANSWER_EVERY.as_millis() + 1;
    assert!((2..=most).contains(&answers), "{answers} answers");
}

#[tokio::test]
async fn hostile_input_ends_the_connection() {
    let sim = diverged(1);
    let too_many = postcard::to_stdvec(&Message::Have(vec![FrameHash([0; 32]); MAX_HAVE + 1]))
        .expect("encode");
    let mut trailing = postcard::to_stdvec(&Message::Have(Vec::new())).expect("encode");
    trailing.push(0);
    let bad_pack = postcard::to_stdvec(&Message::Frames(b"nonsense")).expect("encode");
    let framed = |body: &[u8]| [&(body.len() as u32).to_le_bytes()[..], body].concat();
    let cases = [
        ("unknown variant", framed(&[9, 9, 9])),
        ("empty", framed(&[])),
        ("huge length", u32::MAX.to_le_bytes().to_vec()),
        (
            "just too long",
            (MAX_MESSAGE as u32 + 1).to_le_bytes().to_vec(),
        ),
        ("too many hashes", framed(&too_many)),
        ("trailing bytes", framed(&trailing)),
        ("bad pack", framed(&bad_pack)),
        ("cut short", vec![5, 0, 0, 0, 1]),
    ];
    for (name, bytes) in cases {
        let log = MemLog::of(&sim, 0);
        let (mine, mut peer) = duplex(1 << 20);
        let ended = side(&log, mine);
        peer.write_all(&bytes).await.expect("write");
        peer.shutdown().await.expect("shutdown");
        let result = timeout(Duration::from_secs(5), ended).await;
        assert!(result.expect(name).expect("no panic").is_err(), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_never_reads_holds_up_only_itself() {
    let sim = diverged(200);
    let log = MemLog::of(&sim, 0);
    let (mine, mut peer) = duplex(64);
    let ended = side(&log, mine);
    let have = postcard::to_stdvec(&Message::Have(Vec::new())).expect("encode");
    for _ in 0..100 {
        write(&mut peer, &have).await;
    }
    // Its frames are still read and stored while our side cannot write.
    let other = MemLog::of(&sim, 1);
    for pack in other.packs() {
        let body = postcard::to_stdvec(&Message::Frames(&pack)).expect("encode");
        write(&mut peer, &body).await;
    }
    sleep(Duration::from_secs(1)).await;
    let mut all = log.lock().vault.graph().ordered().to_vec();
    all.extend(other.hashes());
    all.sort_unstable();
    all.dedup();
    assert_eq!(log.frames(), all.len());
    assert!(all.len() > 400);
    // Whether the reader sees the end or the writer the broken pipe first, the
    // connection is over.
    drop(peer);
    let ended = timeout(Duration::from_secs(5), ended).await;
    let _either = ended.expect("ends").expect("no panic");
}

#[tokio::test]
async fn nothing_is_sent_once_the_peer_is_not_allowed() {
    let sim = diverged(3);
    let log = MemLog::of(&sim, 0);
    let (mine, mut peer) = duplex(1 << 20);
    let (reader, writer) = split(mine);
    let peers = log.peers.subscribe();
    let task = {
        let log = log.clone();
        tokio::spawn(async move {
            let allowed = |p: &Peers| !p.members.is_empty();
            run(&log, "peer", reader, writer, peers, allowed, || ()).await
        })
    };
    message(&mut peer).await;
    log.peers.send_modify(|p| {
        p.members.clear();
        p.grown += 1;
    });
    let ended = timeout(Duration::from_secs(5), task).await.expect("ends");
    ended.expect("no panic").expect("clean end");
    assert_eq!(peer.read(&mut [0; 1]).await.expect("read"), 0);
}

/// A frame held without its parent has not been sent to anyone, so it must go
/// out once the parent arrives from elsewhere and it is admitted.
#[tokio::test(flavor = "multi_thread")]
async fn a_frame_admitted_after_the_first_answer_is_still_sent() {
    let mut sim = Sim::new(1, 2);
    let (a, b) = (MemLog::of(&sim, 0), MemLog::of(&sim, 1));
    let before = sim.frames.len();
    sim.edit(0);
    sim.edit(0);
    let new = sim.frames.split_off(before);
    let [parent, child] = &new[..] else {
        panic!("two frames")
    };
    let bytes = |f: &voult_core::frame::Frame| vec![f.bytes().to_vec()];
    assert_eq!(a.receive(String::new(), bytes(child)).await.waiting, 1);
    let _pair = connect(&a, &b);
    until("start", || same(&a, &b)).await;
    sleep(Duration::from_millis(200)).await;
    a.receive(String::new(), bytes(parent)).await;
    let total = a.frames();
    let wait = async {
        while b.frames() != total {
            sleep(Duration::from_millis(10)).await;
        }
    };
    let result = timeout(Duration::from_secs(10), wait).await;
    assert!(result.is_ok(), "{} of {total}", b.frames());
}

/// A peer whose bytes are always there, so reading never has to wait.
struct Flood {
    sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    peers: tokio::sync::watch::Sender<Peers>,
}

impl tokio::io::AsyncRead for Flood {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let n = self.sent.fetch_add(1, Ordering::SeqCst);
        // The member is removed while the flood goes on.
        if n == 10 {
            self.peers.send_modify(|p| p.members.clear());
        }
        if n < 20_000 {
            // An empty `Have`.
            buffer.put_slice(&[2, 0, 0, 0, 0, 0]);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_flood_does_not_keep_a_removal_from_being_seen() {
    let sim = diverged(1);
    let log = MemLog::of(&sim, 0);
    let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flood = Flood {
        sent: sent.clone(),
        peers: log.peers.clone(),
    };
    let task = tokio::spawn(async move {
        let peers = log.peers.subscribe();
        let allowed = |p: &Peers| !p.members.is_empty();
        let sink = tokio::io::sink();
        run(&log, "peer", flood, sink, peers, allowed, || ()).await
    });
    task.await.expect("no panic").expect("clean end");
    let read = sent.load(Ordering::SeqCst);
    assert!(read < 1000, "still reading after the removal: {read}");
}

/// The same frame again is no reason to ask again, or two computers could keep
/// each other busy for ever over a frame whose parent neither can give.
#[tokio::test(start_paused = true)]
async fn a_repeated_waiting_frame_does_not_ask_for_ever() {
    let sim = diverged(3);
    let log = MemLog::of(&sim, 0);
    let other = MemLog::of(&sim, 1);
    let (mine, mut peer) = duplex(1 << 20);
    let _side = side(&log, mine);
    message(&mut peer).await;
    let tip = *other.hashes().last().expect("tip");
    let frames = other.get(vec![tip]).await;
    let pack = pack::encode(frames.iter().map(Vec::as_slice)).remove(0);
    let body = postcard::to_stdvec(&Message::Frames(&pack)).expect("encode");
    write(&mut peer, &body).await;
    assert_eq!(message(&mut peer).await[0], 0, "Have again");
    write(&mut peer, &body).await;
    let more = timeout(Duration::from_secs(10), message(&mut peer)).await;
    assert!(more.is_err(), "asked again for the same frame");
}

#[tokio::test]
async fn a_peer_that_is_not_allowed_gets_nothing_at_all() {
    let sim = diverged(1);
    let log = MemLog::of(&sim, 0);
    let (mine, mut peer) = duplex(1 << 20);
    let (reader, writer) = split(mine);
    let peers = log.peers.subscribe();
    run(&log, "peer", reader, writer, peers, |_| false, || ())
        .await
        .expect("clean end");
    let mut got = Vec::new();
    peer.read_to_end(&mut got).await.expect("read");
    assert!(got.is_empty(), "{} bytes", got.len());
}

/// Takes `left` writes, then fails as a network that has gone away.
struct Breaks<W> {
    inner: W,
    left: std::sync::Arc<std::sync::atomic::AtomicIsize>,
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Breaks<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.left.load(Relaxed) <= 0 {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let written = std::pin::Pin::new(&mut self.inner).poll_write(context, bytes);
        if written.is_ready() {
            self.left.fetch_sub(1, Relaxed);
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[tokio::test]
async fn a_connection_broken_at_each_write_is_made_up_by_the_next() {
    let sim = diverged(20);
    for writes in 0.. {
        let (a, b) = (MemLog::of(&sim, 0), MemLog::of(&sim, 1));
        let left = std::sync::Arc::new(std::sync::atomic::AtomicIsize::new(writes));
        let broken = |log: &MemLog, stream: DuplexStream| {
            let (log, left) = (log.clone(), left.clone());
            tokio::spawn(async move {
                let (reader, inner) = split(stream);
                let writer = Breaks { inner, left };
                let peers = log.peers.subscribe();
                run(&log, "peer", reader, writer, peers, |_| true, || ()).await
            })
        };
        let (one, two) = duplex(512);
        let mut pair = Pair(broken(&a, one), broken(&b, two));
        let ended = async {
            tokio::select! {
                _ = &mut pair.0 => {}
                _ = &mut pair.1 => {}
                () = async { while !same(&a, &b) { sleep(Duration::from_millis(5)).await } } => {}
            }
        };
        timeout(Duration::from_secs(20), ended).await.expect("over");
        let complete = same(&a, &b);
        drop(pair);
        let _pair = connect(&a, &b);
        until("converge", || same(&a, &b)).await;
        if complete {
            break;
        }
    }
}

/// The peer takes these for delivered, so the connection has to end.
#[tokio::test(start_paused = true)]
async fn frames_that_cannot_be_stored_end_the_connection() {
    let sim = diverged(3);
    let log = MemLog::of(&sim, 0);
    log.lock().broken = true;
    let other = MemLog::of(&sim, 1);
    let (mine, mut peer) = duplex(1 << 20);
    let mut side = side(&log, mine);
    message(&mut peer).await;
    let pack = other.packs().remove(0);
    let body = postcard::to_stdvec(&Message::Frames(&pack)).expect("encode");
    write(&mut peer, &body).await;
    let ended = timeout(Duration::from_secs(5), &mut side).await;
    assert!(matches!(ended, Ok(Ok(Err(Error::Store)))), "{ended:?}");
}
