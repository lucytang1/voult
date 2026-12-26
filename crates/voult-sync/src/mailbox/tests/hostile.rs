//! Files that cannot be downloaded, and somebody who writes to the mailbox to
//! keep a computer from joining.

use super::*;

const TRY_FOREVER: [Option<MailboxError>; 3] = [
    Some(MailboxError::Offline),
    Some(MailboxError::Gone),
    // Cut short.
    None,
];

fn other() -> Option<MailboxError> {
    Some(MailboxError::Other("server error".into()))
}

/// Two computers; a pack of a third cannot be downloaded.
fn with_a_bad_file(how: Option<MailboxError>) -> (World, String) {
    let mut world = World::new(2, 1000);
    let lost = frame(world.vault, 2, vec![FrameHash(world.vault.0)], 1, 77);
    let (name, bytes) = pack_of(&world, 2, 0, &[&lost]);
    let id = world.mailbox.add(&name, bytes);
    world.mailbox.0.lock().unwrap().bad.insert(id.clone(), how);
    world.edit(0);
    (world, id)
}

#[test]
fn a_file_that_cannot_be_downloaded_does_not_hold_up_the_others() {
    for how in TRY_FOREVER.into_iter().chain([other()]) {
        let (mut world, _) = with_a_bad_file(how.clone());
        // What `Upload` for a joining computer and a restore rely on: the
        // round succeeds and says that the mailbox has all we hold.
        for _ in 0..3 {
            let out = world.sync(0);
            assert_eq!((out.left, out.unread), (0, 1), "{how:?}");
        }
        assert_eq!(world.sync(1).unread, 1);
        assert_eq!(
            world.computers[1].log.hashes(),
            world.computers[0].log.hashes(),
            "{how:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_file_that_cannot_be_downloaded_is_not_synced_and_is_retried_ever_more_rarely() {
    for how in TRY_FOREVER.into_iter().chain([other()]) {
        let (world, id) = with_a_bad_file(how.clone());
        let (peers, seen) = watch::channel(Peers {
            own: Some(world.computers[0].own.clone()),
            ..Peers::default()
        });
        let handle = spawn(
            Arc::new(world.mailbox.clone()),
            world.computers[0].log.clone(),
            seen,
            &[],
            |_| (),
        );
        handle.set_unlocked(true);
        let status = handle.status();
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(status.borrow().state, State::Waiting, "{how:?}");
        assert_eq!(status.borrow().synced, None);
        // Only that one file is ever asked for.
        let gets = world.mailbox.0.lock().unwrap().gets;
        assert!((5..=15).contains(&gets), "{how:?}: {gets} tries in an hour");
        // Growth does not fetch it early either.
        peers.send_modify(|p| p.grown += 1);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(world.mailbox.0.lock().unwrap().gets, gets);

        world.mailbox.0.lock().unwrap().bad.remove(&id);
        tokio::time::sleep(Duration::from_secs(1000)).await;
        assert_eq!(status.borrow().state, State::Synced, "{how:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_network_that_drops_while_reading_is_not_asked_for_every_file() {
    let mut world = World::new(2, 1000);
    for n in 0..100 {
        let (name, bytes) = pack_of(&world, 2, n, &[&refused(n as u64)]);
        let id = world.mailbox.add(&name, bytes);
        let mut remote = world.mailbox.0.lock().unwrap();
        remote.bad.insert(id, Some(MailboxError::Offline));
    }
    assert_eq!(world.try_sync(1), Some(Err(MailboxError::Offline)));
    assert!(world.mailbox.0.lock().unwrap().gets <= 12);
}

/// The new computer, and the existing one's answer to it.
async fn answered(mailbox: &Arc<Mem>, world: &World) -> (join::Channel<Mem>, join::Channel<Mem>) {
    let mut new = join::start(mailbox.clone(), [6; 16]).await.unwrap();
    new.send(&said([6; 16], "hello")).await.unwrap();
    let tag = vault_tag(&world.vault);
    let (_, existing) = join::answer(mailbox.clone(), &tag, &mut HashSet::new())
        .await
        .unwrap()
        .unwrap();
    (new, existing)
}

#[tokio::test(start_paused = true)]
async fn a_pack_that_cannot_be_read_does_not_stop_a_new_computer() {
    for how in TRY_FOREVER.into_iter().skip(1).chain([other()]) {
        let world = World::new(1, 10);
        let mailbox = Arc::new(Mem::default());
        let real = frame(world.vault, 0, vec![FrameHash(world.vault.0)], 1, 1);
        // Several, so that looking again for merged ones is not enough.
        for n in 0..4 {
            let (name, bytes) = pack_of(&world, 2, n, &[&refused(n as u64)]);
            let id = mailbox.add(&name, bytes);
            mailbox.0.lock().unwrap().bad.insert(id, how.clone());
        }
        let (name, bytes) = pack_of(&world, 0, 9, &[&real]);
        mailbox.add(&name, bytes);
        let (mut new, mut existing) = answered(&mailbox, &world).await;
        existing.send(&said([6; 16], "reply")).await.unwrap();
        new.recv().await.unwrap();
        assert_eq!(
            new.frames().await.unwrap(),
            vec![real.bytes().to_vec()],
            "{how:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn junk_requests_do_not_crowd_out_the_real_one() {
    let world = World::new(1, 10);
    let mailbox = Arc::new(Mem::default());
    let tag = vault_tag(&world.vault);
    for n in 0..40u128 {
        let name = format!("v1.{tag}.join.{:032x}.n0", n);
        // Wrong size, no message at all, or the message of another session.
        let junk = match n % 3 {
            0 => vec![0; 2000],
            1 => b"junk".to_vec(),
            _ => said([1; 16], "other"),
        };
        mailbox.add(&name, junk);
    }
    let hello = said([0xab; 16], "hello");
    let name = format!("v1.{tag}.join.{}.n0", "ab".repeat(16));
    mailbox.add(&name, hello.clone());
    let found = join::answer(mailbox.clone(), &tag, &mut HashSet::new()).await;
    assert_eq!(found.unwrap().unwrap().0, hello);
    // Junk is read at most once each, and the oversized not at all.
    assert!(mailbox.0.lock().unwrap().gets <= 28);
}

#[tokio::test(start_paused = true)]
async fn junk_under_the_expected_name_does_not_replace_the_reply() {
    let world = World::new(1, 10);
    let mailbox = Arc::new(Mem::default());
    let (name, bytes) = pack_of(&world, 0, 0, &[&refused(0)]);
    mailbox.add(&name, bytes);
    let (mut new, mut existing) = answered(&mailbox, &world).await;
    let tag = vault_tag(&world.vault);
    let name = format!("v1.{tag}.join.{}.e0", "06".repeat(16));
    // Listed before the real one.
    for _ in 0..30 {
        mailbox.add(&name, b"junk".to_vec());
    }
    mailbox.add(&name, said([1; 16], "other session"));
    existing.send(&said([6; 16], "reply")).await.unwrap();
    let before = mailbox.0.lock().unwrap().gets;
    assert_eq!(new.recv().await.unwrap(), said([6; 16], "reply"));
    assert!(mailbox.0.lock().unwrap().gets - before <= 32);
}

#[tokio::test]
async fn the_folder_never_hands_out_what_a_link_or_a_pipe_leads_to() {
    let dir = tempfile::tempdir().unwrap();
    let inside = dir.path().join("mailbox");
    std::fs::create_dir(&inside).unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, b"secret").unwrap();
    let at = inside.join("a.pack");
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());

    // Somebody swaps the file for a link to another, and for a pipe, while it
    // is being read.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swapper = {
        let (stop, at, secret, pipe) = (stop.clone(), at.clone(), secret.clone(), pipe.clone());
        let next = inside.join(".next");
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let put = |how: &dyn Fn() -> std::io::Result<()>| {
                    how().unwrap();
                    std::fs::rename(&next, &at).unwrap();
                };
                put(&|| std::fs::write(&next, b"honest"));
                put(&|| std::os::unix::fs::symlink(&secret, &next));
                put(&|| std::fs::write(&next, b"honest"));
                put(&|| std::fs::hard_link(&pipe, &next));
            }
        })
    };
    let folder = Folder(inside.clone());
    let until = std::time::Instant::now() + Duration::from_secs(2);
    let mut wrong = None;
    while std::time::Instant::now() < until && wrong.is_none() {
        match tokio::time::timeout(Duration::from_secs(1), folder.get("a.pack")).await {
            Ok(Ok(bytes)) if bytes != b"honest" => wrong = Some(format!("read {bytes:?}")),
            Ok(_) => {}
            Err(_) => wrong = Some("hung on a pipe".to_owned()),
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    swapper.join().unwrap();
    // Let go of whatever still waits for the pipe to be written to.
    let _ = std::fs::File::options().read(true).write(true).open(&pipe);
    assert_eq!(wrong, None);
}

#[tokio::test(start_paused = true)]
async fn junk_under_a_request_s_own_session_does_not_hide_it() {
    let world = World::new(1, 10);
    let mailbox = Arc::new(Mem::default());
    let tag = vault_tag(&world.vault);
    // Session ids are in the file names, and Drive allows one name twice.
    let name = format!("v1.{tag}.join.{}.n0", "ab".repeat(16));
    for _ in 0..70 {
        mailbox.add(&name, b"junk".to_vec());
    }
    let hello = said([0xab; 16], "hello");
    mailbox.add(&name, hello.clone());
    let mut answered = HashSet::new();
    // More junk than one look reads: the next look gets past it.
    let first = join::answer(mailbox.clone(), &tag, &mut answered).await;
    let found = match first.unwrap() {
        Some(found) => Some(found),
        None => join::answer(mailbox.clone(), &tag, &mut answered)
            .await
            .unwrap(),
    };
    assert_eq!(found.map(|f| f.0), Some(hello));
    // Each file once.
    assert!(mailbox.0.lock().unwrap().gets <= 71);
}

#[test]
fn a_merge_never_deletes_a_pack_it_has_not_read() {
    for how in TRY_FOREVER {
        let mut world = World::new(1, 1000);
        for _ in 0..=MERGE_ABOVE {
            world.edit(0);
            world.sync(0);
        }
        // One of our packs is written over, with a frame we do not hold (we
        // were restored from a backup, say), and does not download.
        let lost = frame(world.vault, 0, vec![FrameHash(world.vault.0)], 1, 77);
        let (_, bytes) = pack_of(&world, 0, 0, &[&lost, &refused(1), &refused(2)]);
        let id = {
            let mut remote = world.mailbox.0.lock().unwrap();
            let id = remote.files.keys().next().unwrap().clone();
            remote.files.get_mut(&id).unwrap().1 = bytes;
            remote.bad.insert(id.clone(), how.clone());
            id
        };
        world.edit(0);
        for _ in 0..3 {
            world.sync(0);
        }
        let remote = world.mailbox.0.lock().unwrap();
        assert!(remote.files.contains_key(&id), "{how:?}");
        // The others were merged all the same.
        assert!(remote.files.len() < 10, "{}", remote.files.len());
    }
}
