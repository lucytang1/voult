//! A network that fails at every call, computers that give up joining, and what
//! `Synced` promises a restore.

use voult_core::graph::Graph;
use voult_core::testkit::{Sim, copy_graph, recovery_secret};
use voult_core::vault::{Vault, receive_into};

use super::*;
use crate::exchange::testlog::MemLog as VaultLog;

/// Fails the call `at` once, in a way that varies with `at`.
fn fault(mailbox: &Mem, at: usize, applied: bool) {
    let error = match at % 3 {
        0 => MailboxError::Offline,
        1 => MailboxError::Other("server error".into()),
        _ => MailboxError::RateLimited(None),
    };
    mailbox.0.lock().unwrap().fault = Some((at, applied, error));
}

/// Whether the fault is still to come: the run made fewer calls.
fn unused(mailbox: &Mem) -> bool {
    mailbox.0.lock().unwrap().fault.take().is_some()
}

#[test]
fn a_failure_at_each_call_of_upload_download_and_merge_loses_nothing() {
    let mut base = World::new(2, 1000);
    for _ in 0..=MERGE_ABOVE {
        base.edit(0);
        base.sync(0);
    }
    // The next round of computer 1 reads, and that of computer 0 merges.
    base.edit(1);
    base.edit(0);
    let start = base.mailbox.0.lock().unwrap().files.clone();
    for c in [0, 1] {
        for at in 0.. {
            let mut done = false;
            for applied in [false, true] {
                let mut world = World {
                    vault: base.vault,
                    mailbox: Mem::default(),
                    computers: base.computers.clone(),
                    made: base.made,
                };
                {
                    let mut remote = world.mailbox.0.lock().unwrap();
                    remote.files = start.clone();
                    remote.next = 1000;
                }
                fault(&world.mailbox, at, applied);
                let out = world.try_sync(c).expect("no crash");
                done = unused(&world.mailbox);
                // Nothing is called complete that is not.
                if out.is_ok_and(|o| o.left == 0) {
                    let held = world.computers[c].log.hashes();
                    assert!(world.mailbox.contents().is_superset(&held), "call {at}");
                }
                world.settle();
                world.assert_calm();
            }
            if done {
                break;
            }
        }
    }
}

/// A call of a carrier, made again as the daemon does.
async fn send(channel: &mut join::Channel<Mem>, message: &[u8]) {
    for _ in 0..3 {
        if channel.send(message).await.is_ok() {
            return;
        }
    }
    panic!("never sent");
}

#[tokio::test(start_paused = true)]
async fn a_join_outlasts_a_failure_at_each_call() {
    for at in 0.. {
        let mut done = false;
        for applied in [false, true] {
            let mailbox = Arc::new(Mem::default());
            let world = World::new(1, 10);
            let tag = vault_tag(&world.vault);
            let real = frame(world.vault, 0, vec![FrameHash(world.vault.0)], 1, 1);
            let (name, bytes) = pack_of(&world, 0, 0, &[&real]);
            mailbox.add(&name, bytes);
            fault(&mailbox, at, applied);

            let mut new = join::start(mailbox.clone(), [5; 16]).await.unwrap();
            send(&mut new, &said([5; 16], "hello")).await;
            let mut answered = HashSet::new();
            let (hello, mut existing) = loop {
                if let Ok(Some(found)) = join::answer(mailbox.clone(), &tag, &mut answered).await {
                    break found;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            };
            assert_eq!(hello, said([5; 16], "hello"));
            send(&mut existing, &said([5; 16], "reply")).await;
            // Long enough for the new computer's signs of life to take part.
            let (reply, ()) = tokio::join!(new.recv(), async {
                tokio::time::sleep(Duration::from_secs(1)).await;
            });
            assert_eq!(reply.unwrap(), said([5; 16], "reply"), "call {at}");
            tokio::select! {
                out = new.recv() => panic!("nothing was sent: {out:?}"),
                () = tokio::time::sleep(Duration::from_secs(25)) => {}
            }
            send(&mut new, &said([5; 16], "reveal")).await;
            assert_eq!(
                existing.recv().await.unwrap(),
                said([5; 16], "reveal"),
                "call {at}"
            );
            send(&mut existing, &said([5; 16], "welcome")).await;
            assert_eq!(
                new.recv().await.unwrap(),
                said([5; 16], "welcome"),
                "call {at}"
            );
            assert_eq!(new.frames().await.unwrap(), vec![real.bytes().to_vec()]);
            new.close().await;
            existing.close().await;
            done = unused(&mailbox);
            // One failed call leaves at most one file, for the sweep.
            assert!(
                mailbox.names().len() <= 2,
                "call {at}: {:?}",
                mailbox.names()
            );
        }
        if done {
            break;
        }
    }
}

/// A request and its two ends, the first reply already read.
async fn joining(mailbox: &Arc<Mem>, session: u8) -> (join::Channel<Mem>, join::Channel<Mem>) {
    let tag = "0".repeat(16);
    mailbox.add(&format!("v1.{tag}.{:016x}.{:032x}.pack", 1, 1), Vec::new());
    let mut new = join::start(mailbox.clone(), [session; 16]).await.unwrap();
    new.send(&said([session; 16], "hello")).await.unwrap();
    let (_, existing) = join::answer(mailbox.clone(), &tag, &mut HashSet::new())
        .await
        .unwrap()
        .unwrap();
    (new, existing)
}

#[tokio::test(start_paused = true)]
async fn a_computer_that_gives_up_is_noticed_at_the_next_look() {
    let mailbox = Arc::new(Mem::default());
    let (new, mut existing) = joining(&mailbox, 1).await;
    let start = Instant::now();
    let gone = tokio::join!(existing.recv(), async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        new.close().await;
    });
    assert_eq!(gone.0, Err(join::JoinError::Expired));
    assert!(
        start.elapsed() <= Duration::from_secs(9),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn a_computer_that_stops_is_given_up_and_one_that_waits_is_not() {
    let mailbox = Arc::new(Mem::default());
    let (mut new, mut existing) = joining(&mailbox, 2).await;
    // Waiting, however long the user takes.
    tokio::select! {
        out = new.recv() => panic!("{out:?}"),
        out = existing.recv() => panic!("{out:?}"),
        () = tokio::time::sleep(Duration::from_secs(300)) => {}
    }
    // Switched off: its files stay, and nothing new comes.
    let start = Instant::now();
    assert_eq!(existing.recv().await, Err(join::JoinError::Expired));
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "{:?}",
        start.elapsed()
    );
    new.close().await;
    existing.close().await;
    assert_eq!(mailbox.names().len(), 1);
}

#[tokio::test]
async fn dead_and_unreadable_requests_do_not_stand_before_a_live_one() {
    let dir = tempfile::tempdir().unwrap();
    let tag = "0".repeat(16);
    let file = |name: String, bytes: &[u8], age: u64| {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let at = std::time::SystemTime::now() - Duration::from_secs(age);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(at).unwrap();
    };
    let request = |session: u8| format!("v1.{tag}.join.{session:032x}.n0");
    // Silent for five minutes; then one that began before that and still shows
    // signs of life.
    file(request(1), &said(1u128.to_be_bytes(), "dead"), 300);
    file(request(2), &said(2u128.to_be_bytes(), "live"), 400);
    file(format!("v1.{tag}.join.{:032x}.a40", 2), b"", 0);
    let mailbox = Arc::new(Folder(dir.path().to_owned()));
    let mut answered = HashSet::new();
    let found = join::answer(mailbox.clone(), &tag, &mut answered).await;
    assert_eq!(found.unwrap().unwrap().0, said(2u128.to_be_bytes(), "live"));
    let found = join::answer(mailbox.clone(), &tag, &mut answered).await;
    assert!(found.unwrap().is_none(), "the dead one is not answered");

    let mailbox = Arc::new(Mem::default());
    for session in [3, 4] {
        let hello = said(u128::from(session).to_be_bytes(), "hello");
        mailbox.add(&request(session), hello);
    }
    let error = MailboxError::Other("cannot read".into());
    mailbox.0.lock().unwrap().fault = Some((1, false, error));
    let found = join::answer(mailbox, &tag, &mut HashSet::new()).await;
    // The second read fails: whichever that is, the other one is answered.
    assert!(found.unwrap().is_some());
}

#[test]
fn a_pack_written_over_is_not_counted_any_more() {
    let mut world = World::new(1, 10);
    world.edit(0);
    world.sync(0);
    world.sync(0);
    for (_, bytes) in world.mailbox.0.lock().unwrap().files.values_mut() {
        *bytes = b"overwritten".to_vec();
    }
    world.sync(0);
    world.sync(0);
    assert!(
        world
            .mailbox
            .contents()
            .is_superset(&world.computers[0].log.hashes())
    );
}

/// Starts the loop for a real vault.
fn running(mailbox: &Mem, log: &VaultLog) -> Handle {
    let vault = VaultId::from(log.hashes()[0]);
    log.peers.send_modify(|peers| {
        let own = peers.own.as_mut().unwrap();
        let device = own.device_tag.clone();
        let n: u32 = device.trim_start_matches('c').parse().unwrap();
        own.vault_tag = vault_tag(&vault);
        own.device_tag = device_tag(&vault, &identity(n).id());
    });
    spawn(
        Arc::new(mailbox.clone()),
        log.clone(),
        log.peers.subscribe(),
        &[],
        |_| (),
    )
}

/// Waits for `Synced` and then restores from what the mailbox holds, at once.
async fn restored(handle: &Handle, mailbox: &Mem, log: &VaultLog) -> Graph {
    let mut status = handle.status();
    status.wait_for(|s| s.state == State::Synced).await.unwrap();
    let frames: Vec<Frame> = {
        let remote = mailbox.0.lock().unwrap();
        remote
            .files
            .values()
            .flat_map(|(_, bytes)| pack::decode(bytes).unwrap())
            .map(|bytes| Frame::parse(bytes).unwrap())
            .collect()
    };
    let genesis = log.hashes()[0];
    let first = frames.iter().find(|f| f.hash() == genesis);
    let mut graph = Graph::new(first.expect("genesis").clone()).unwrap();
    receive_into(&mut graph, frames);
    for hash in log.hashes() {
        assert!(graph.contains(&hash), "a frame is missing");
    }
    graph
}

/// After a change, `Synced` is taken back before anybody could rely on it.
async fn changed(handle: &Handle) {
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(handle.status().borrow().state, State::Syncing);
}

#[tokio::test(start_paused = true)]
async fn a_restore_right_after_synced_finds_everything() {
    let sim = Sim::new(1, 1);
    let mailbox = Mem::default();
    let log = VaultLog::of(&sim, 0);
    let handle = running(&mailbox, &log);
    let graph = restored(&handle, &mailbox, &log).await;

    let (new, old) = (recovery_secret(1), recovery_secret(0));
    assert!(Vault::recover(graph, &old, identity(5), "restored", 9).is_ok());
    log.change(|vault| {
        vault.rotate_recovery(&new, Some(&old), 10).unwrap();
    });
    changed(&handle).await;
    let graph = restored(&handle, &mailbox, &log).await;
    drop(handle);

    // Every computer is lost: the file signs `Add` for a new one.
    let (vault, _) = Vault::recover(graph, &new, identity(5), "restored", 11).unwrap();
    let log = VaultLog::new(5, vault);
    let handle = running(&mailbox, &log);
    let graph = restored(&handle, &mailbox, &log).await;
    drop(handle);

    // And "take back control", which the file signs too.
    let (vault, _) = Vault::take_back_control(
        copy_graph(&graph),
        &new,
        Default::default(),
        identity(6),
        "back",
        &[],
        &[],
        12,
    )
    .unwrap();
    let log = VaultLog::new(6, vault);
    let handle = running(&mailbox, &log);
    let graph = restored(&handle, &mailbox, &log).await;
    assert!(Vault::recover(graph, &new, identity(7), "again", 13).is_ok());
}
