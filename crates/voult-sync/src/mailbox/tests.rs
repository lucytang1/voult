//! Rounds and the loop against a mailbox and a log in memory.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::FutureExt;
use tokio::sync::watch;
use tokio::time::Instant;
use voult_core::crypto::Principal;
use voult_core::frame::{Frame, FrameKind, Header};
use voult_core::testkit::{Rng, identity};
use voult_core::{FrameHash, VaultId, pack};

use super::plan::{MAX_PACKS, MERGE_ABOVE};
use super::*;
use crate::{Log, Own, Peers, Received, device_tag, vault_tag};

#[derive(Default)]
struct Remote {
    files: BTreeMap<String, (String, Vec<u8>)>,
    next: u64,
    /// Operations until the computer dies, and whether the fatal one took effect.
    fuse: Option<(usize, bool)>,
    /// Operations until one call fails, whether it took effect all the same,
    /// and the error: the network, not the computer, gives way.
    fault: Option<(usize, bool, MailboxError)>,
    /// Errors the next operations answer with.
    errors: VecDeque<MailboxError>,
    /// Files that are listed and cannot be downloaded: the error, or `None`
    /// for one that arrives cut short.
    bad: BTreeMap<String, Option<MailboxError>>,
    gets: usize,
    puts: usize,
    deletes: usize,
    lists: Vec<Instant>,
}

#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Remote>>);

impl Mem {
    /// Runs an operation, or dies on it: the future then never finishes.
    async fn op<T>(
        &self,
        run: impl FnOnce(&mut Remote) -> Result<T, MailboxError>,
    ) -> Result<T, MailboxError> {
        let out = {
            let mut remote = self.0.lock().unwrap();
            match remote.fuse {
                Some((0, applied)) => {
                    if applied {
                        let _ = run(&mut remote);
                    }
                    remote.fuse = Some((0, false));
                    None
                }
                fuse => {
                    remote.fuse = fuse.map(|(n, applied)| (n - 1, applied));
                    let fault = match remote.fault.take() {
                        Some((0, applied, error)) => Some((applied, error)),
                        other => {
                            remote.fault = other.map(|(n, applied, e)| (n - 1, applied, e));
                            remote.errors.pop_front().map(|error| (false, error))
                        }
                    };
                    Some(match fault {
                        Some((applied, error)) => {
                            if applied {
                                let _ = run(&mut remote);
                            }
                            Err(error)
                        }
                        None => run(&mut remote),
                    })
                }
            }
        };
        match out {
            Some(out) => out,
            None => std::future::pending().await,
        }
    }

    fn add(&self, name: &str, bytes: Vec<u8>) -> String {
        let mut remote = self.0.lock().unwrap();
        remote.next += 1;
        let id = format!("id{}", remote.next);
        remote.files.insert(id.clone(), (name.to_owned(), bytes));
        id
    }

    fn names(&self) -> Vec<String> {
        let remote = self.0.lock().unwrap();
        remote.files.values().map(|(n, _)| n.clone()).collect()
    }

    fn contents(&self) -> HashSet<FrameHash> {
        let remote = self.0.lock().unwrap();
        remote
            .files
            .values()
            .flat_map(|(_, bytes)| pack::decode(bytes).unwrap_or_default())
            .filter_map(|frame| Frame::parse(frame).ok())
            .map(|frame| frame.hash())
            .collect()
    }
}

impl Mailbox for Mem {
    async fn list(&self) -> Result<Vec<RemoteFile>, MailboxError> {
        self.op(|r| {
            r.lists.push(Instant::now());
            let file = |(id, (name, bytes)): (&String, &(String, Vec<u8>))| RemoteFile {
                id: id.clone(),
                name: name.clone(),
                size: bytes.len() as u64,
                modified: None,
            };
            Ok(r.files.iter().map(file).collect())
        })
        .await
    }
    async fn get(&self, id: &str) -> Result<Vec<u8>, MailboxError> {
        self.op(|r| {
            r.gets += 1;
            match r.bad.get(id) {
                Some(Some(error)) => return Err(error.clone()),
                Some(None) => return Ok(Vec::new()),
                None => {}
            }
            r.files
                .get(id)
                .map(|f| f.1.clone())
                .ok_or(MailboxError::Gone)
        })
        .await
    }
    async fn put(&self, name: &str, bytes: Vec<u8>) -> Result<String, MailboxError> {
        self.op(|r| {
            r.puts += 1;
            r.next += 1;
            let id = format!("id{}", r.next);
            r.files.insert(id.clone(), (name.to_owned(), bytes));
            Ok(id)
        })
        .await
    }
    async fn delete(&self, id: &str) -> Result<(), MailboxError> {
        self.op(|r| {
            r.deletes += 1;
            r.files.remove(id);
            Ok(())
        })
        .await
    }
}

#[derive(Default)]
struct Frames {
    held: BTreeMap<FrameHash, Frame>,
    waiting: BTreeMap<FrameHash, Frame>,
}

/// Keeps frames as the engine does: those with parents missing wait, and only
/// `limit` of them.
#[derive(Clone)]
struct MemLog {
    frames: Arc<Mutex<Frames>>,
    limit: usize,
    /// Calls to `receive` that cannot store anything, as with a full disk.
    broken: Arc<Mutex<usize>>,
}

impl MemLog {
    fn new(limit: usize) -> Self {
        Self {
            frames: Arc::default(),
            limit,
            broken: Arc::default(),
        }
    }

    fn insert(&self, incoming: Vec<Frame>) -> Received {
        let mut frames = self.frames.lock().unwrap();
        let mut new = BTreeSet::new();
        for frame in incoming {
            let hash = frame.hash();
            if frame.header().vault_id == stranger() {
                continue;
            }
            if !frames.held.contains_key(&hash) && frames.waiting.insert(hash, frame).is_none() {
                new.insert(hash);
            }
        }
        while let Some(ready) = frames
            .waiting
            .values()
            .find(|f| {
                f.header()
                    .parents
                    .iter()
                    .all(|p| frames.held.contains_key(p))
            })
            .map(Frame::hash)
        {
            let frame = frames.waiting.remove(&ready).unwrap();
            frames.held.insert(ready, frame);
        }
        while frames.waiting.len() > self.limit {
            let (hash, _) = frames.waiting.pop_last().unwrap();
            new.remove(&hash);
        }
        Received {
            added: new.len(),
            waiting: frames.waiting.len(),
            failed: false,
        }
    }

    fn hashes(&self) -> HashSet<FrameHash> {
        let frames = self.frames.lock().unwrap();
        frames
            .held
            .keys()
            .chain(frames.waiting.keys())
            .copied()
            .collect()
    }
}

impl Log for MemLog {
    async fn have(&self) -> Vec<FrameHash> {
        Vec::new()
    }
    async fn missing(&self, _: Vec<FrameHash>) -> Vec<Vec<u8>> {
        Vec::new()
    }
    async fn all(&self) -> HashSet<FrameHash> {
        self.hashes()
    }
    async fn get(&self, hashes: Vec<FrameHash>) -> Vec<Vec<u8>> {
        let frames = self.frames.lock().unwrap();
        hashes
            .iter()
            .filter_map(|h| frames.held.get(h).or_else(|| frames.waiting.get(h)))
            .map(|f| f.bytes().to_vec())
            .collect()
    }
    async fn receive(&self, _: String, raw: Vec<Vec<u8>>) -> Received {
        let mut broken = self.broken.lock().unwrap();
        if *broken > 0 {
            *broken -= 1;
            return Received {
                failed: true,
                ..Received::default()
            };
        }
        self.insert(
            raw.into_iter()
                .filter_map(|b| Frame::parse(b).ok())
                .collect(),
        )
    }
}

fn frame(vault: VaultId, author: u32, parents: Vec<FrameHash>, depth: u64, body: u64) -> Frame {
    let signer = identity(author);
    let header = Header {
        version: 1,
        vault_id: vault,
        kind: FrameKind::Member,
        author: signer.id(),
        parents,
        depth,
        epoch: None,
        created_ms: body,
    };
    Frame::sign_member(header, &body.to_le_bytes(), &signer).unwrap()
}

#[derive(Clone)]
struct Computer {
    index: u32,
    own: Own,
    log: MemLog,
    knowledge: Knowledge,
    /// As last written to disk.
    saved: Vec<u8>,
}

struct World {
    vault: VaultId,
    mailbox: Mem,
    computers: Vec<Computer>,
    made: u64,
}

impl World {
    fn new(computers: u32, limit: usize) -> Self {
        let genesis = frame(VaultId::ZERO, 0, Vec::new(), 0, 0);
        let vault = VaultId::from(genesis.hash());
        let computers = (0..computers)
            .map(|index| Computer {
                index,
                own: Own {
                    vault_tag: vault_tag(&vault),
                    device_tag: device_tag(&vault, &identity(index).id()),
                    net: Default::default(),
                },
                log: MemLog::new(limit),
                knowledge: Knowledge::default(),
                saved: Vec::new(),
            })
            .collect::<Vec<_>>();
        for c in &computers {
            c.log.insert(vec![genesis.clone()]);
        }
        Self {
            vault,
            mailbox: Mem::default(),
            computers,
            made: 0,
        }
    }

    fn edit(&mut self, c: usize) {
        self.made += 1;
        let computer = &self.computers[c];
        let (parents, depth) = {
            let frames = computer.log.frames.lock().unwrap();
            let used: HashSet<_> = frames
                .held
                .values()
                .flat_map(|f| f.header().parents.clone())
                .collect();
            let heads: Vec<_> = frames
                .held
                .values()
                .filter(|f| !used.contains(&f.hash()))
                .take(64)
                .collect();
            let depth = heads.iter().map(|f| f.header().depth).max().unwrap_or(0) + 1;
            (heads.iter().map(|f| f.hash()).collect(), depth)
        };
        let new = frame(self.vault, computer.index, parents, depth, self.made);
        computer.log.insert(vec![new]);
    }

    /// A round that must finish.
    fn sync(&mut self, c: usize) -> Outcome {
        self.try_sync(c).expect("no crash").expect("no error")
    }

    fn try_sync(&mut self, c: usize) -> Option<Result<Outcome, MailboxError>> {
        let computer = &mut self.computers[c];
        let out = round(
            &self.mailbox,
            &computer.log,
            &computer.own,
            &mut computer.knowledge,
        )
        .now_or_never();
        if out.is_some() {
            computer.saved = computer.knowledge.encode();
        }
        out
    }

    /// A round during which the computer dies after `ops` mailbox operations.
    fn crash(&mut self, c: usize, ops: usize, applied: bool, keeps_state: bool) {
        self.mailbox.0.lock().unwrap().fuse = Some((ops, applied));
        let _ = self.try_sync(c);
        self.mailbox.0.lock().unwrap().fuse = None;
        let computer = &mut self.computers[c];
        computer.knowledge = if keeps_state {
            Knowledge::decode(&computer.saved)
        } else {
            Knowledge::default()
        };
    }

    fn settle(&mut self) {
        for _ in 0..30 {
            for c in 0..self.computers.len() {
                self.sync(c);
            }
        }
    }

    fn assert_calm(&mut self) {
        let everything: HashSet<FrameHash> =
            self.computers.iter().flat_map(|c| c.log.hashes()).collect();
        for c in &self.computers {
            assert_eq!(c.log.hashes(), everything, "computer {}", c.index);
        }
        assert!(self.mailbox.contents().is_superset(&everything));
        for c in &self.computers {
            let tag = format!(".{}.", c.own.device_tag);
            let own = self
                .mailbox
                .names()
                .iter()
                .filter(|n| n.contains(&tag))
                .count();
            assert!(own <= MERGE_ABOVE, "{own} packs");
        }
        let count = || {
            let r = self.mailbox.0.lock().unwrap();
            (r.gets, r.puts, r.deletes)
        };
        let before = count();
        for _ in 0..3 {
            for c in 0..self.computers.len() {
                let computer = &mut self.computers[c];
                let out = round(
                    &self.mailbox,
                    &computer.log,
                    &computer.own,
                    &mut computer.knowledge,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
                assert_eq!(out, Outcome::default());
            }
        }
        let r = self.mailbox.0.lock().unwrap();
        assert_eq!(
            (r.gets, r.puts, r.deletes),
            before,
            "quiet state moved data"
        );
    }

    fn mischief(&mut self, rng: &mut Rng) {
        let ids: Vec<String> = self
            .mailbox
            .0
            .lock()
            .unwrap()
            .files
            .keys()
            .cloned()
            .collect();
        let tag = vault_tag(&self.vault);
        match rng.below(8) {
            0 => self.mailbox.0.lock().unwrap().files.clear(),
            1 => {
                let name = format!(
                    "v1.{tag}.{:016x}.{:032x}.pack",
                    rng.below(3),
                    rng.next_u64()
                );
                let junk = [b"".as_slice(), b"nonsense", b"VLTP\x01\x03\0\0\0abc"];
                self.mailbox.add(&name, junk[rng.below(3)].to_vec());
            }
            _ => {
                if !ids.is_empty() {
                    let id = &ids[rng.below(ids.len())];
                    self.mailbox.0.lock().unwrap().files.remove(id);
                }
            }
        }
    }
}

#[test]
fn any_interleaving_with_crashes_and_deletions_converges() {
    for seed in 0..200 {
        let mut rng = Rng::new(seed);
        let limit = if seed % 3 == 0 { 5 } else { 1000 };
        let mut world = World::new(2 + rng.below(3) as u32, limit);
        // Some histories are long enough for packs to be merged.
        let steps = if seed % 20 == 0 { 700 } else { 60 };
        for _ in 0..steps {
            let c = rng.below(world.computers.len());
            match rng.below(100) {
                0..40 => world.edit(c),
                40..70 => {
                    world.sync(c);
                }
                70..92 => {
                    let ops = if rng.chance(50) {
                        rng.below(5)
                    } else {
                        rng.below(70)
                    };
                    world.crash(c, ops, rng.chance(50), rng.chance(70));
                }
                _ => {
                    if steps == 60 || rng.chance(10) {
                        world.mischief(&mut rng);
                    }
                }
            }
        }
        world.settle();
        world.assert_calm();
    }
}

#[test]
fn a_crash_after_every_step_of_upload_and_merge_loses_nothing() {
    let mut base = World::new(2, 1000);
    for _ in 0..=MERGE_ABOVE {
        base.edit(0);
        // One pack per edit, without reaching the merge yet.
        base.sync(0);
    }
    assert_eq!(base.mailbox.names().len(), MERGE_ABOVE + 2 - 1);
    base.edit(0);
    let start = base.mailbox.0.lock().unwrap().files.clone();
    let everything = base.computers[0].log.hashes();
    let mut finished = false;
    for ops in 0.. {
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
                remote.fuse = Some((ops, applied));
            }
            finished = world.try_sync(0).is_some();
            // Whatever happened, a fresh reader still finds every old frame.
            let mut held = world.mailbox.contents();
            held.extend(world.computers[0].log.hashes());
            assert!(held.is_superset(&everything), "crash at {ops}");
            world.mailbox.0.lock().unwrap().fuse = None;
            world.computers[0].knowledge = Knowledge::default();
            world.settle();
            world.assert_calm();
        }
        if finished {
            assert!(ops > MERGE_ABOVE, "the merge never ran");
            break;
        }
    }
}

#[test]
fn a_wiped_folder_heals_and_others_news_waits_one_round() {
    let mut world = World::new(2, 1000);
    world.edit(0);
    world.sync(0);
    world.sync(1);
    world.mailbox.0.lock().unwrap().files.clear();
    // Computer 1 holds only frames that computer 0 wrote.
    assert_eq!(world.sync(1).uploaded, 0);
    assert_eq!(world.sync(1).uploaded, 2);
    world.settle();
    world.assert_calm();
}

#[test]
fn frames_read_out_of_order_arrive_parents_first() {
    let mut world = World::new(2, 0);
    for _ in 0..30 {
        world.edit(0);
        world.sync(0);
    }
    // No frame may wait at all, so one round must deliver them in order.
    world.sync(1);
    assert_eq!(world.computers[1].log.hashes().len(), 31);
}

#[test]
fn hostile_files_count_for_nothing_and_are_read_once() {
    let mut world = World::new(2, 1000);
    let tag = vault_tag(&world.vault);
    let name = |n: u8| format!("v1.{tag}.{:016x}.{n:032x}.pack", 9);
    world.mailbox.add(&name(1), b"garbage".to_vec());
    world
        .mailbox
        .add(&name(2), b"VLTP\x01\xff\xff\xff\xff".to_vec());
    world.mailbox.add(&name(3), vec![0; pack::MAX_PACK + 1]);
    world.mailbox.add(
        &name(4),
        pack::encode([b"not a frame".as_slice()]).remove(0),
    );
    for other in ["notes.txt", "v1.x.pack", "v1.zz.join.00.n0"] {
        world.mailbox.add(other, b"left alone".to_vec());
    }
    let other_vault = format!("v1.{:016x}.{:016x}.{:032x}.pack", 1, 2, 3);
    world.mailbox.add(&other_vault, b"not ours".to_vec());
    world.edit(0);
    world.sync(0);
    world.sync(1);
    assert_eq!(world.computers[1].log.hashes().len(), 2);
    let gets = world.mailbox.0.lock().unwrap().gets;
    world.sync(0);
    world.sync(1);
    // The oversized one is never fetched; the rest only once each.
    assert_eq!(world.mailbox.0.lock().unwrap().gets, gets);
    assert_eq!(world.mailbox.names().len(), 9);
}

#[test]
fn a_flood_cannot_hide_packs_already_read() {
    let mut world = World::new(2, 1000);
    world.edit(0);
    world.sync(0);
    let tag = vault_tag(&world.vault);
    for n in 0..MAX_PACKS + 50 {
        let name = format!("v1.{tag}.{:016x}.{n:032x}.pack", 0);
        world.mailbox.add(&name, b"junk".to_vec());
    }
    // Ours is known and stays in view, so it is not uploaded again.
    assert_eq!(world.sync(0).uploaded, 0);
    assert_eq!(world.sync(0).uploaded, 0);
    world.sync(1);
    world.sync(1);
    assert_eq!(
        world.computers[1].log.hashes(),
        world.computers[0].log.hashes()
    );
}

#[tokio::test(start_paused = true)]
async fn errors_back_off_and_rate_limits_are_obeyed() {
    let world = World::new(1, 10);
    let mailbox = world.mailbox.clone();
    mailbox.0.lock().unwrap().errors.extend([
        MailboxError::Offline,
        MailboxError::Offline,
        MailboxError::RateLimited(Some(Duration::from_secs(100))),
        MailboxError::RateLimited(None),
    ]);
    let (peers, seen) = watch::channel(Peers {
        own: Some(world.computers[0].own.clone()),
        ..Peers::default()
    });
    let handle = spawn(
        Arc::new(mailbox.clone()),
        world.computers[0].log.clone(),
        seen,
        &[],
        |_| (),
    );
    let mut status = handle.status();
    let start = Instant::now();
    tokio::time::sleep(Duration::from_secs(16)).await;
    // 0, then 5 s, then 10 s; then told to wait 100 s.
    let at = || -> Vec<u64> {
        let remote = mailbox.0.lock().unwrap();
        remote
            .lists
            .iter()
            .map(|t| (*t - start).as_secs())
            .collect()
    };
    assert_eq!(mailbox.0.lock().unwrap().errors.len(), 1);
    assert_eq!(status.borrow().state, State::Waiting);
    // Neither focus nor new frames may shorten a wait that was asked for.
    handle.now();
    peers.send_modify(|p| p.grown += 1);
    tokio::time::sleep(Duration::from_secs(98)).await;
    assert_eq!(mailbox.0.lock().unwrap().errors.len(), 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(mailbox.0.lock().unwrap().errors.is_empty());
    // Without a hint the back-off goes on: 5, 10, 20, then 40 s.
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_eq!(status.borrow_and_update().state, State::Synced);
    assert!(status.borrow().synced.is_some());
    // Locked: every 5 minutes. Unlocking checks at once, then every minute.
    let before = at().len();
    tokio::time::sleep(Duration::from_secs(601)).await;
    assert_eq!(at().len(), before + 2);
    handle.set_unlocked(true);
    tokio::time::sleep(Duration::from_secs(121)).await;
    assert_eq!(at().len(), before + 5);
    // New frames go up after 2 seconds.
    world.computers[0].log.insert(vec![frame(
        world.vault,
        0,
        vec![FrameHash(world.vault.0)],
        1,
        1,
    )]);
    let lists = at().len();
    peers.send_modify(|p| p.grown += 1);
    tokio::time::sleep(Duration::from_millis(1900)).await;
    assert_eq!(at().len(), lists);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(at().len(), lists + 1);
    drop(handle);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(at().len(), lists + 1, "dropping the handle stops the loop");
}

#[tokio::test]
async fn join_messages_travel_and_are_cleaned_up() {
    let mailbox = Arc::new(Mem::default());
    let session = [7; 16];
    assert_eq!(
        join::start(mailbox.clone(), session).await.err(),
        Some(join::JoinError::NoVault)
    );
    let pack = |vault: u8| format!("v1.{vault:016x}.{:016x}.{:032x}.pack", 1, 1);
    let tag = format!("{:016x}", 2);
    for vault in [1, 2, 3] {
        mailbox.add(&pack(vault), pack::encode([refused(0).bytes()]).remove(0));
    }
    let mut new = join::start(mailbox.clone(), session).await.unwrap();
    new.send(&said(session, "hello")).await.unwrap();
    assert_eq!(
        mailbox
            .names()
            .iter()
            .filter(|n| n.contains(".join."))
            .count(),
        3
    );

    let mut answered = HashSet::new();
    let (hello, mut existing) = join::answer(mailbox.clone(), &tag, &mut answered)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hello, said(session, "hello"));
    assert!(
        join::answer(mailbox.clone(), &tag, &mut answered)
            .await
            .unwrap()
            .is_none()
    );
    existing.send(&said(session, "reply")).await.unwrap();
    assert_eq!(new.recv().await.unwrap(), said(session, "reply"));
    assert_eq!(
        new.frames().await.unwrap(),
        vec![refused(0).bytes().to_vec()]
    );
    new.send(&said(session, "reveal")).await.unwrap();
    assert_eq!(existing.recv().await.unwrap(), said(session, "reveal"));
    // Only the vault that answered hears more.
    assert!(
        mailbox
            .names()
            .iter()
            .any(|n| n.starts_with(&format!("v1.{tag}.join.")) && n.ends_with("n1"))
    );
    assert_eq!(
        mailbox.names().iter().filter(|n| n.ends_with("n1")).count(),
        1
    );
    new.close().await;
    existing.close().await;
    assert_eq!(mailbox.names().len(), 3);

    mailbox.add(&pack(4), Vec::new());
    assert_eq!(
        join::start(mailbox.clone(), session).await.err(),
        Some(join::JoinError::TooManyVaults)
    );
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_join_expires() {
    let mailbox = Arc::new(Mem::default());
    mailbox.add(
        &format!("v1.{:016x}.{:016x}.{:032x}.pack", 1, 1, 1),
        Vec::new(),
    );
    let mut new = join::start(mailbox, [1; 16]).await.unwrap();
    new.send(b"hello").await.unwrap();
    let start = Instant::now();
    assert_eq!(new.recv().await, Err(join::JoinError::Expired));
    assert_eq!(start.elapsed().as_secs(), 600);
}

#[tokio::test]
async fn folder_stays_inside_its_directory() {
    let dir = tempfile::tempdir().unwrap();
    let inside = dir.path().join("box");
    std::fs::create_dir(&inside).unwrap();
    std::fs::write(dir.path().join("secret"), b"secret").unwrap();
    std::os::unix::fs::symlink(dir.path().join("secret"), inside.join("link")).unwrap();
    std::fs::write(inside.join(".partial"), b"half").unwrap();
    let folder = Folder(inside);
    for id in ["../secret", "link", ".partial", "", "a/b"] {
        assert_eq!(folder.get(id).await, Err(MailboxError::Gone), "{id}");
    }
    assert!(folder.put("../x", Vec::new()).await.is_err());
    let id = folder.put("name", b"bytes".to_vec()).await.unwrap();
    assert_eq!(folder.get(&id).await.unwrap(), b"bytes");
    let listed = folder.list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].name.as_str(), listed[0].size), ("name", 5));
    folder.delete(&id).await.unwrap();
    folder.delete(&id).await.unwrap();
    assert_eq!(folder.get(&id).await, Err(MailboxError::Gone));
}

#[tokio::test]
async fn stale_join_files_are_deleted_and_old_requests_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let tag = "0".repeat(16);
    let file = |session: u8, age: u64| {
        let name = format!("v1.{tag}.join.{:032x}.n0", session);
        let path = dir.path().join(name);
        std::fs::write(&path, b"hello").unwrap();
        let at = std::time::SystemTime::now() - Duration::from_secs(age);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(at).unwrap();
        path
    };
    let (stale, expired) = (file(1, 4000), file(2, 700));
    // Something new: the provider's clock stands at now.
    std::fs::write(dir.path().join("fresh"), b"").unwrap();
    let mailbox = Arc::new(Folder(dir.path().to_owned()));
    let found = join::answer(mailbox, &tag, &mut HashSet::new())
        .await
        .unwrap();
    assert!(found.is_none());
    assert!(!stale.exists() && expired.exists());
}

#[tokio::test(start_paused = true)]
async fn the_first_unlock_starts_the_loop() {
    let world = World::new(1, 10);
    let (peers, seen) = watch::channel(Peers::default());
    let handle = spawn(
        Arc::new(world.mailbox.clone()),
        world.computers[0].log.clone(),
        seen,
        &[],
        |_| (),
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(world.mailbox.names().is_empty());
    handle.set_unlocked(true);
    tokio::time::sleep(Duration::from_secs(1)).await;
    peers.send_modify(|p| p.own = Some(world.computers[0].own.clone()));
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(world.mailbox.names().len(), 1);
}

/// The vault of frames that `MemLog` refuses, as the engine would.
fn stranger() -> VaultId {
    VaultId([0xee; 32])
}

/// A well formed frame that no log keeps.
fn refused(n: u64) -> Frame {
    frame(stranger(), 9, vec![FrameHash([1; 32])], 1, n)
}

fn pack_of(world: &World, device: u64, random: usize, frames: &[&Frame]) -> (String, Vec<u8>) {
    let tag = vault_tag(&world.vault);
    let name = format!("v1.{tag}.{device:016x}.{random:032x}.pack");
    (
        name,
        pack::encode(frames.iter().map(|f| f.bytes())).remove(0),
    )
}

#[test]
fn a_flood_of_well_formed_frames_cannot_stop_newer_packs() {
    let mut world = World::new(2, 1000);
    let junk = refused(0);
    for n in 0..MAX_PACKS + 50 {
        let (name, bytes) = pack_of(&world, 0, n, &[&junk]);
        world.mailbox.add(&name, bytes);
    }
    world.sync(0);
    world.sync(0);
    world.sync(1);
    world.sync(1);
    world.edit(0);
    assert_eq!(world.sync(0).uploaded, 1);
    assert_eq!(world.sync(0).uploaded, 0, "our own pack was forgotten");
    world.sync(1);
    assert_eq!(
        world.computers[1].log.hashes(),
        world.computers[0].log.hashes()
    );
}

#[test]
fn a_flood_of_twice_the_limit_is_read_through() {
    let mut world = World::new(2, 1000);
    // Device tags that all come before any honest one.
    for n in 0..2 * MAX_PACKS + 50 {
        let tag = vault_tag(&world.vault);
        let name = format!("v1.{tag}.{n:016x}.{n:032x}.pack");
        world.mailbox.add(&name, b"junk".to_vec());
    }
    world.edit(0);
    world.sync(0);
    for _ in 0..4 {
        world.sync(1);
    }
    assert_eq!(world.computers[1].log.hashes().len(), 2);
    let gets = world.mailbox.0.lock().unwrap().gets;
    world.sync(1);
    assert_eq!(
        world.mailbox.0.lock().unwrap().gets,
        gets,
        "junk read again"
    );
}

#[test]
fn what_is_remembered_stays_small_under_junk_and_copies() {
    let mut world = World::new(2, 1000);
    for _ in 0..1000 {
        world.edit(0);
    }
    world.sync(0);
    let junk: Vec<Frame> = (0..1000).map(refused).collect();
    let junk: Vec<&Frame> = junk.iter().collect();
    for n in 0..50 {
        let (name, bytes) = pack_of(&world, 7, n, &junk);
        world.mailbox.add(&name, bytes);
    }
    world.sync(1);
    let small = world.computers[1].knowledge.encode().len();
    assert!(small < 100_000, "refused frames remembered: {small}");

    let honest = world
        .mailbox
        .0
        .lock()
        .unwrap()
        .files
        .values()
        .next()
        .cloned();
    let (_, bytes) = honest.unwrap();
    for n in 0..600 {
        let tag = vault_tag(&world.vault);
        let name = format!("v1.{tag}.{:016x}.{n:032x}.pack", 8);
        world.mailbox.add(&name, bytes.clone());
    }
    world.sync(1);
    let size = world.computers[1].knowledge.encode().len();
    assert!(size < 10_000_000, "copies remembered: {size}");
    assert_eq!(world.sync(1), Outcome::default());
}

#[test]
fn a_frame_that_could_not_wait_arrives_after_its_parent() {
    let mut world = World::new(2, 0);
    let genesis = FrameHash(world.vault.0);
    let parent = frame(world.vault, 0, vec![genesis], 1, 1);
    let child = frame(world.vault, 0, vec![parent.hash()], 2, 2);
    let (name, bytes) = pack_of(&world, 0, 0, &[&child]);
    world.mailbox.add(&name, bytes);
    world.sync(1);
    // Far more unrelated news than a pack is read again for.
    for n in 0..12 {
        let other = frame(world.vault, 2, vec![genesis], 1, 100 + n);
        let (name, bytes) = pack_of(&world, 2, n as usize + 1, &[&other]);
        world.mailbox.add(&name, bytes);
        world.sync(1);
    }
    // The parent comes by another way, such as the local network.
    world.computers[1].log.insert(vec![parent]);
    world.sync(1);
    world.sync(1);
    assert!(world.computers[1].log.hashes().contains(&child.hash()));
}

#[tokio::test]
async fn an_oversized_join_request_is_passed_over() {
    let mailbox = Arc::new(Mem::default());
    let tag = "0".repeat(16);
    mailbox.add(&format!("v1.{tag}.join.{:032x}.n0", 1), vec![0; 65 * 1024]);
    let hello = said(2u128.to_be_bytes(), "hello");
    mailbox.add(&format!("v1.{tag}.join.{:032x}.n0", 2), hello.clone());
    let found = join::answer(mailbox, &tag, &mut HashSet::new()).await;
    assert_eq!(found.unwrap().unwrap().0, hello);
}

#[tokio::test]
async fn a_joining_computer_is_given_each_frame_once_and_no_junk() {
    let mailbox = Arc::new(Mem::default());
    let world = World::new(1, 10);
    let real = frame(world.vault, 0, vec![FrameHash(world.vault.0)], 1, 1);
    let junk = pack::encode(std::iter::repeat_n(b"x".as_slice(), 1000)).remove(0);
    for n in 0..3 {
        let (name, bytes) = pack_of(&world, 0, n, &[&real]);
        mailbox.add(&name, bytes);
        mailbox.add(&pack_of(&world, 1, n, &[&real]).0, junk.clone());
    }
    let mut new = join::start(mailbox.clone(), [3; 16]).await.unwrap();
    new.send(&said([3; 16], "hello")).await.unwrap();
    let (_, mut existing) = join::answer(mailbox, &vault_tag(&world.vault), &mut HashSet::new())
        .await
        .unwrap()
        .unwrap();
    existing.send(&said([3; 16], "reply")).await.unwrap();
    new.recv().await.unwrap();
    assert_eq!(new.frames().await.unwrap(), vec![real.bytes().to_vec()]);
}

#[tokio::test(start_paused = true)]
async fn a_passing_server_error_does_not_end_a_join() {
    let mailbox = Arc::new(Mem::default());
    let world = World::new(1, 10);
    let (name, bytes) = pack_of(&world, 0, 0, &[&refused(0)]);
    mailbox.add(&name, bytes);
    let mut new = join::start(mailbox.clone(), [4; 16]).await.unwrap();
    new.send(&said([4; 16], "hello")).await.unwrap();
    let (_, mut existing) = join::answer(
        mailbox.clone(),
        &vault_tag(&world.vault),
        &mut HashSet::new(),
    )
    .await
    .unwrap()
    .unwrap();
    existing.send(&said([4; 16], "reply")).await.unwrap();
    let error = MailboxError::Other("Drive: 500".into());
    mailbox.0.lock().unwrap().errors.push_back(error);
    assert_eq!(new.recv().await.unwrap(), said([4; 16], "reply"));
}

mod hostile;
mod network;

/// A join message of `session`, told apart by `text`: the encoding of a
/// `Welcome` holding it.
fn said(session: [u8; 16], text: &str) -> Vec<u8> {
    let mut message = vec![3];
    message.extend(session);
    message.extend([1, text.len() as u8]);
    message.extend(text.bytes());
    message.push(1);
    assert_eq!(crate::join::session_of(&message), Some(session));
    message
}

#[test]
fn a_pack_that_could_not_be_stored_is_read_again() {
    let mut world = World::new(2, 10);
    world.edit(0);
    world.sync(0);
    *world.computers[1].log.broken.lock().unwrap() = 1;
    let _ = world.try_sync(1).expect("no crash");
    world.sync(1);
    assert_eq!(
        world.computers[1].log.hashes(),
        world.computers[0].log.hashes()
    );
}

#[tokio::test(start_paused = true)]
async fn a_change_during_a_slow_round_takes_synced_back() {
    let world = World::new(1, 10);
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
    let status = handle.status();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(status.borrow().state, State::Synced);
    // The next routine round hangs on the network.
    world.mailbox.0.lock().unwrap().fuse = Some((0, false));
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(status.borrow().state, State::Synced);
    world.computers[0].log.insert(vec![frame(
        world.vault,
        0,
        vec![FrameHash(world.vault.0)],
        1,
        1,
    )]);
    peers.send_modify(|p| p.grown += 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(status.borrow().state, State::Syncing);
}
