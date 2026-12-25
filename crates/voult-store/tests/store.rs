use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rusqlite::Connection;
use tempfile::TempDir;
use voult_core::crypto::{PasswordRecord, Principal, RecoveryPubs};
use voult_core::frame::{Frame, FrameKind, Header, VERSION};
use voult_core::graph::Counting;
use voult_core::graph::Graph;
use voult_core::ops::{Op, Value};
use voult_core::testkit::{identity, recovery_secret};
use voult_core::vault::Vault;
use voult_core::{FrameHash, VaultId};
use voult_store::{
    ApprovedBrowser, LocalKeys, MAX_PENDING_BYTES_PER_PEER, MAX_PENDING_PER_PEER, NewVault, Store,
    StoreError,
};

const PASSWORD: &str = "correct horse";

struct Fixture {
    dir: TempDir,
    vault: Vault,
    frames: Vec<Frame>,
    keys: LocalKeys,
    password: PasswordRecord,
    recovery: RecoveryPubs,
}

impl Fixture {
    fn new() -> Self {
        let password = PasswordRecord::cheap(PASSWORD);
        let secret = recovery_secret(0);
        let device = identity(0);
        let (vault, frames) = Vault::create(
            "Test",
            "this one",
            password.clone(),
            &secret,
            device.clone(),
            1,
        )
        .unwrap();
        Self {
            dir: tempfile::tempdir().unwrap(),
            vault,
            frames,
            keys: LocalKeys {
                root: voult_core::crypto::Key::random(),
                device,
            },
            password,
            recovery: secret.keys().pubs(),
        }
    }

    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("voult")
    }

    fn create(&self) -> Result<Store, StoreError> {
        self.create_parts().create(&self.data())
    }

    /// What `create` needs, without the vault, which cannot cross threads.
    fn create_parts(&self) -> Parts<'_> {
        Parts(NewVault {
            vault_id: self.vault.id(),
            keys: &self.keys,
            password: &self.password,
            recovery: &self.recovery,
            frames: &self.frames,
        })
    }

    fn reopen(&self) -> Store {
        Store::open(&self.data()).unwrap().expect("a vault")
    }

    /// Frames that are not stored yet.
    fn more(&mut self, n: usize) -> Vec<Frame> {
        (0..n)
            .flat_map(|i| {
                let op = Op::VaultSet {
                    key: "name".to_owned(),
                    value: Value::Text(format!("name {i}")),
                };
                self.vault.apply(vec![op], 2 + i as u64).unwrap()
            })
            .collect()
    }

    /// A second connection, to damage the file or inspect it.
    fn raw(&self) -> Connection {
        Connection::open(self.data().join("vault.db")).unwrap()
    }

    fn entry(&self, key: &str) -> Vec<u8> {
        self.raw()
            .query_row("SELECT value FROM local WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .unwrap()
    }

    fn set_entry(&self, key: &str, value: &[u8]) {
        let n = self
            .raw()
            .execute("UPDATE local SET value = ?2 WHERE key = ?1", (key, value))
            .unwrap();
        assert_eq!(n, 1);
    }

    /// Makes every later insert of this frame fail.
    fn poison(&self, frame: &Frame) {
        self.raw()
            .execute_batch(&format!(
                "CREATE TRIGGER poison BEFORE INSERT ON frames WHEN NEW.hash = x'{}'
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
                frame.hash()
            ))
            .unwrap();
    }

    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let db = self.raw();
        let mut statement = db
            .prepare(
                "SELECT key, value FROM local UNION ALL
                 SELECT 'frame/' || hex(hash), bytes FROM frames ORDER BY 1",
            )
            .unwrap();
        statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
}

struct Parts<'a>(NewVault<'a>);

impl Parts<'_> {
    fn create(&self, dir: &Path) -> Result<Store, StoreError> {
        Store::create(dir, &self.0)
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn hashes(frames: &[Frame]) -> Vec<FrameHash> {
    frames.iter().map(Frame::hash).collect()
}

fn all_frames(store: &Store) -> Vec<FrameHash> {
    let (genesis, rest) = store.frames().unwrap();
    let mut out = vec![genesis.hash()];
    out.extend(hashes(&rest));
    out
}

fn assert_wrong<T>(result: Result<T, StoreError>) {
    assert!(matches!(result, Err(StoreError::WrongKey)));
}

fn assert_damaged<T>(result: Result<T, StoreError>) {
    assert!(matches!(result, Err(StoreError::Damaged(_))));
}

#[test]
fn open_without_a_vault() {
    let f = Fixture::new();
    assert!(Store::open(&f.data()).unwrap().is_none());
    assert!(!f.data().exists());
}

#[test]
fn create_then_reopen() {
    let f = Fixture::new();
    let store = f.create().unwrap();
    assert_eq!(store.path(), f.data().join("vault.db"));
    drop(store);
    let store = f.reopen();
    assert_eq!(store.vault_id().unwrap(), f.vault.id());
    assert_eq!(store.device_pubs().unwrap(), f.keys.device.pubs());
    assert_eq!(all_frames(&store), hashes(&f.frames));

    let (genesis, rest) = store.frames().unwrap();
    let (graph, rejected) = Graph::load(genesis, rest).unwrap();
    assert!(rejected.is_empty());
    assert_eq!(graph.vault_id(), f.vault.id());
}

#[test]
fn modes_and_durability_settings() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    store.append(&f.more(1)).unwrap();
    assert_eq!(mode(&f.data()), 0o700);
    for name in ["vault.db", "vault.db-wal", "vault.db-shm"] {
        assert_eq!(mode(&f.data().join(name)), 0o600, "{name}");
    }
    assert!(!f.data().join("vault.db.tmp").exists());
    // WAL is recorded in the file.
    let journal: String = f
        .raw()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal, "wal");

    drop(store);
    fs::set_permissions(f.data(), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(f.data().join("vault.db"), fs::Permissions::from_mode(0o644)).unwrap();
    f.reopen();
    assert_eq!(mode(&f.data()), 0o700);
    assert_eq!(mode(&f.data().join("vault.db")), 0o600);
}

#[test]
fn create_tightens_an_existing_directory() {
    let f = Fixture::new();
    fs::create_dir(f.data()).unwrap();
    fs::set_permissions(f.data(), fs::Permissions::from_mode(0o755)).unwrap();
    f.create().unwrap();
    assert_eq!(mode(&f.data()), 0o700);
}

#[test]
fn open_and_create_wait_for_each_other() {
    let f = Fixture::new();
    let dir = f.data();
    fs::create_dir(&dir).unwrap();
    let held = fs::File::open(&dir).unwrap();
    held.lock().unwrap();
    let leftover = dir.join("vault.db.tmp");
    fs::write(&leftover, b"being written by the holder").unwrap();
    let parts = f.create_parts();
    std::thread::scope(|s| {
        let opener = s.spawn(|| Store::open(&dir).map(drop));
        let creator = s.spawn(|| parts.create(&dir).map(drop));
        std::thread::sleep(Duration::from_millis(200));
        assert!(!opener.is_finished() && !creator.is_finished());
        assert!(leftover.exists());
        drop(held);
        opener.join().unwrap().unwrap();
        creator.join().unwrap().unwrap();
    });
}

#[test]
fn a_log_left_by_another_vault_is_not_replayed() {
    let old = Fixture::new();
    // Left open, so its log stays on disk.
    let mut open = old.create().unwrap();
    open.put_state("old", &1u8).unwrap();
    let new = Fixture::new();
    fs::create_dir(new.data()).unwrap();
    // The database was deleted, but its log was not.
    for name in ["vault.db-wal", "vault.db-shm"] {
        fs::copy(old.data().join(name), new.data().join(name)).unwrap();
    }
    drop(new.create().unwrap());
    let store = new.reopen();
    assert_eq!(store.vault_id().unwrap(), new.vault.id());
    assert_eq!(store.state::<u8>("old").unwrap(), None);
    store.unlock(PASSWORD).unwrap();
}

#[test]
fn password_slot_is_sealed_as_designed() {
    let f = Fixture::new();
    f.create().unwrap();
    let slot = f.entry("password_slot");
    // postcard: salt, then the three settings, then the sealed root with its length.
    let (salt, rest) = slot.split_at(16);
    let mut aad = [b"voult/1/password-slot".as_slice(), salt].concat();
    for n in [64u32, 1, 1] {
        aad.extend_from_slice(&n.to_le_bytes());
    }
    let root = voult_core::crypto::open(&f.password.password_key, &aad, &rest[4..]).unwrap();
    assert_eq!(*root, f.keys.root.expose());
}

#[test]
fn create_refuses_an_existing_vault() {
    let f = Fixture::new();
    drop(f.create().unwrap());
    let before = f.snapshot();
    assert!(matches!(f.create(), Err(StoreError::Io(e))
        if e.kind() == std::io::ErrorKind::AlreadyExists));
    assert_eq!(f.snapshot(), before);
}

#[test]
fn failed_create_leaves_nothing() {
    let mut f = Fixture::new();
    // Stored twice: the unique constraint fails inside the transaction.
    f.frames.push(f.frames[1].clone());
    assert!(matches!(f.create(), Err(StoreError::Sqlite(_))));
    assert_eq!(fs::read_dir(f.data()).unwrap().count(), 0);
    assert!(Store::open(&f.data()).unwrap().is_none());

    f.frames = f.frames.split_off(1);
    assert_damaged(f.create());
}

#[test]
fn interrupted_create_is_cleaned_up() {
    let f = Fixture::new();
    fs::create_dir_all(f.data()).unwrap();
    let leftovers = ["vault.db.tmp", "vault.db.tmp-journal"];
    for name in leftovers {
        fs::write(f.data().join(name), b"half made").unwrap();
    }
    assert!(Store::open(&f.data()).unwrap().is_none());
    assert_eq!(fs::read_dir(f.data()).unwrap().count(), 0);

    // Creating over leftovers, including a log of a database that is gone.
    for name in ["vault.db.tmp", "vault.db-wal", "vault.db-shm"] {
        fs::write(f.data().join(name), b"stale").unwrap();
    }
    drop(f.create().unwrap());
    assert_eq!(all_frames(&f.reopen()), hashes(&f.frames));
}

#[test]
fn append_ignores_duplicates_and_clears_pending() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let new = f.more(3);
    store.put_pending("a", &new).unwrap();
    store.append(&new[..2]).unwrap();
    store.append(&new[..2]).unwrap();
    store.append(&f.frames).unwrap();
    assert_eq!(hashes(&store.pending().unwrap()), hashes(&new[2..]));
    let mut expected = hashes(&f.frames);
    expected.extend(hashes(&new[..2]));
    assert_eq!(all_frames(&store), expected);

    // Already stored frames are not parked.
    store.put_pending("b", &new[..2]).unwrap();
    assert_eq!(store.pending().unwrap().len(), 1);
    store.drop_pending(&hashes(&new)).unwrap();
    assert!(store.pending().unwrap().is_empty());
}

#[test]
fn append_is_all_or_nothing() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let new = f.more(3);
    store.put_pending("a", &new).unwrap();
    f.poison(&new[1]);
    assert!(matches!(store.append(&new), Err(StoreError::Sqlite(_))));
    assert_eq!(all_frames(&store), hashes(&f.frames));
    assert_eq!(store.pending().unwrap().len(), 3);
}

#[test]
fn pending_is_limited_per_peer() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    let new = unrelated(MAX_PENDING_PER_PEER + 8);
    store.put_pending("other", &new[..3]).unwrap();
    store.put_pending("a", &new[3..6]).unwrap();
    store.put_pending("a", &new[6..]).unwrap();
    let waiting = hashes(&store.pending().unwrap());
    assert_eq!(waiting.len(), MAX_PENDING_PER_PEER + 3);
    // The other peer keeps its frames; this one lost its two oldest.
    assert_eq!(waiting[..3], hashes(&new[..3]));
    assert_eq!(waiting[3..], hashes(&new[8..]));
}

#[test]
fn pending_is_limited_in_size_too() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    let signer = identity(0);
    let body = vec![0; 1_000_000];
    let large: Vec<Frame> = (0..MAX_PENDING_BYTES_PER_PEER as u64 / 1_000_000 + 3)
        .map(|created_ms| {
            let header = Header {
                version: VERSION,
                vault_id: VaultId([1; 32]),
                kind: FrameKind::Member,
                author: signer.id(),
                parents: vec![FrameHash([2; 32])],
                depth: 1,
                epoch: None,
                created_ms,
            };
            Frame::sign_member(header, &body, &signer).unwrap()
        })
        .collect();
    store.put_pending("other", &unrelated(1)).unwrap();
    store.put_pending("a", &large).unwrap();
    let waiting = store.pending().unwrap();
    let size: usize = waiting[1..].iter().map(|f| f.bytes().len()).sum();
    assert!(size <= MAX_PENDING_BYTES_PER_PEER && size > MAX_PENDING_BYTES_PER_PEER - (2 << 20));
    assert_eq!(waiting.last().unwrap().hash(), large.last().unwrap().hash());
}

#[test]
fn unlock_and_wrong_password() {
    let f = Fixture::new();
    let store = f.create().unwrap();
    let keys = store.unlock(PASSWORD).unwrap();
    assert_eq!(keys.root.expose(), f.keys.root.expose());
    assert_eq!(keys.device.pubs(), f.keys.device.pubs());
    assert_wrong(store.unlock("correct horse "));
    assert_wrong(store.unlock(""));
}

#[test]
fn unlock_with_recovery() {
    let f = Fixture::new();
    let store = f.create().unwrap();
    let keys = store
        .unlock_with_recovery(&recovery_secret(0).keys())
        .unwrap();
    assert_eq!(keys.root.expose(), f.keys.root.expose());
    assert_wrong(store.unlock_with_recovery(&recovery_secret(1).keys()));
}

#[test]
fn password_slot_tampering() {
    let f = Fixture::new();
    let store = f.create().unwrap();
    let slot = f.entry("password_slot");
    // postcard: 16 salt bytes, then memory_kib = 64, passes = 1, lanes = 1.
    assert_eq!(slot[16..19], [64, 1, 1]);
    let with = |at: usize, value: u8| {
        let mut changed = slot.clone();
        changed[at] = value;
        f.set_entry("password_slot", &changed);
    };

    // Below the accepted minimum: refused before deriving anything.
    with(16, 32);
    assert_damaged(store.unlock(PASSWORD));
    with(0, slot[0] ^ 1); // salt
    assert_wrong(store.unlock(PASSWORD));
    assert!(!store.password_is(&f.password).unwrap());
    with(slot.len() - 1, slot[slot.len() - 1] ^ 1);
    assert_wrong(store.unlock(PASSWORD));
    f.set_entry("password_slot", &slot[..10]);
    assert_damaged(store.unlock(PASSWORD));

    // Slots put in each other's place open nothing.
    let recovery = f.entry("recovery_slot");
    f.set_entry("password_slot", &recovery);
    f.set_entry("recovery_slot", &slot);
    assert!(store.unlock(PASSWORD).is_err());
    assert_wrong(store.unlock_with_recovery(&recovery_secret(0).keys()));

    f.set_entry("password_slot", &slot);
    f.set_entry("recovery_slot", &recovery);
    store.unlock(PASSWORD).unwrap();
}

#[test]
fn other_entries_tampered() {
    let f = Fixture::new();
    let store = f.create().unwrap();
    for key in ["device_keys", "device_pubs", "vault_id"] {
        let good = f.entry(key);
        let mut bad = good.clone();
        bad[0] ^= 1;
        f.set_entry(key, &bad);
        assert_damaged(store.unlock(PASSWORD));
        f.set_entry(key, &good);
    }
    store.unlock(PASSWORD).unwrap();
}

#[test]
fn change_password_reseals_everything() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    store
        .put_secret(&f.keys, "drive", Some(b"a token"))
        .unwrap();
    store
        .put_secret(&f.keys, "dropbox", Some(b"another"))
        .unwrap();
    let new_frames = f.more(2);
    let record = PasswordRecord::cheap("second");
    let recovery = recovery_secret(1).keys();
    let new = store
        .change_password(&f.keys, &record, &recovery.pubs(), &new_frames)
        .unwrap();
    assert_ne!(new.root.expose(), f.keys.root.expose());
    drop(store);
    let mut store = f.reopen();

    assert_wrong(store.unlock(PASSWORD));
    assert_wrong(store.unlock_with_recovery(&recovery_secret(0).keys()));
    assert_eq!(
        store.unlock("second").unwrap().root.expose(),
        new.root.expose()
    );
    store.unlock_with_recovery(&recovery).unwrap();
    assert!(store.password_is(&record).unwrap());
    assert!(!store.password_is(&f.password).unwrap());
    assert_eq!(all_frames(&store).len(), f.frames.len() + 2);
    assert_eq!(&**store.secret(&new, "drive").unwrap().unwrap(), b"a token");
    assert_eq!(
        &**store.secret(&new, "dropbox").unwrap().unwrap(),
        b"another"
    );

    // The old root is good for nothing.
    assert_wrong(store.secret(&f.keys, "drive"));
    assert_wrong(store.put_secret(&f.keys, "drive", Some(b"x")));
    assert_wrong(store.adopt_password(&f.keys, &record));
    assert_wrong(store.set_recovery(&f.keys, &recovery.pubs(), &[]));
    assert_wrong(store.replace_device(&f.keys, &record, &recovery.pubs(), &[]));
    assert_wrong(store.change_password(&f.keys, &record, &recovery.pubs(), &[]));
}

#[test]
fn failed_writes_change_nothing() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    store
        .put_secret(&f.keys, "drive", Some(b"a token"))
        .unwrap();
    let new_frames = f.more(3);
    f.poison(&new_frames[1]);
    let before = f.snapshot();
    let record = PasswordRecord::cheap("second");
    let recovery = recovery_secret(1).keys().pubs();

    let failed = store.change_password(&f.keys, &record, &recovery, &new_frames);
    assert!(matches!(failed, Err(StoreError::Sqlite(_))));
    assert_eq!(f.snapshot(), before);
    assert!(store.set_recovery(&f.keys, &recovery, &new_frames).is_err());
    assert_eq!(f.snapshot(), before);
    let next = LocalKeys {
        root: f.keys.root.clone(),
        device: identity(7),
    };
    assert!(
        store
            .replace_device(&next, &record, &recovery, &new_frames)
            .is_err()
    );
    assert_eq!(f.snapshot(), before);

    store.unlock(PASSWORD).unwrap();
    assert_eq!(
        &**store.secret(&f.keys, "drive").unwrap().unwrap(),
        b"a token"
    );
}

#[test]
fn damaged_secret_stops_a_password_change() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    store
        .put_secret(&f.keys, "drive", Some(b"a token"))
        .unwrap();
    f.set_entry("secret/drive", b"junk");
    let before = f.snapshot();
    assert_damaged(store.secret(&f.keys, "drive"));
    assert_damaged(store.change_password(&f.keys, &f.password, &f.recovery, &[]));
    assert_eq!(f.snapshot(), before);
}

/// Well-formed frames that are not part of any history, quickly made.
fn unrelated(n: usize) -> Vec<Frame> {
    let signer = identity(0);
    (0..n)
        .map(|i| {
            let header = Header {
                version: VERSION,
                vault_id: VaultId([1; 32]),
                kind: FrameKind::Member,
                author: signer.id(),
                parents: vec![FrameHash([2; 32])],
                depth: 1,
                epoch: None,
                created_ms: i as u64,
            };
            Frame::sign_member(header, &[], &signer).unwrap()
        })
        .collect()
}

/// Everything on disk, to look for bytes that should be gone.
fn disk(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        out.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Pieces long enough to be unique, so a value split across pages is still found.
fn pieces(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.as_chunks::<16>().0.iter().map(|c| c.as_slice())
}

fn assert_gone(f: &Fixture, old: &[Vec<u8>]) {
    let disk = disk(&f.data());
    for value in old {
        for piece in pieces(value) {
            assert!(!contains(&disk, piece), "old key material is still on disk");
        }
    }
}

#[test]
fn replaced_slots_leave_no_trace() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    store
        .put_secret(&f.keys, "drive", Some(b"a token"))
        .unwrap();
    for i in 0..200 {
        store.put_state(&format!("s{i}"), &[7u8; 32]).unwrap();
    }
    store.append(&f.more(50)).unwrap();
    let slots = [
        "password_slot",
        "recovery_slot",
        "device_keys",
        "secret/drive",
    ];

    let old: Vec<_> = slots.iter().map(|k| f.entry(k)).collect();
    assert!(contains(&disk(&f.data()), &old[0][..16]));
    let record = PasswordRecord::cheap("second");
    let announce = f.more(1);
    let new = store
        .change_password(&f.keys, &record, &f.recovery, &announce)
        .unwrap();
    assert_gone(&f, &old);

    let old = vec![f.entry("password_slot")];
    store
        .adopt_password(&new, &PasswordRecord::cheap("third"))
        .unwrap();
    assert_gone(&f, &old);

    let old = vec![f.entry("recovery_slot")];
    store
        .set_recovery(&new, &recovery_secret(2).keys().pubs(), &[])
        .unwrap();
    assert_gone(&f, &old);

    let old: Vec<_> = slots[..3].iter().map(|k| f.entry(k)).collect();
    let next = LocalKeys {
        root: new.root.clone(),
        device: identity(7),
    };
    store
        .replace_device(&next, &record, &f.recovery, &[])
        .unwrap();
    assert_gone(&f, &old);
}

#[test]
fn adopt_password_and_password_is() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    assert!(store.password_is(&f.password).unwrap());
    // The same password with another salt is another record.
    let record = PasswordRecord::cheap(PASSWORD);
    assert!(!store.password_is(&record).unwrap());
    let record = PasswordRecord::cheap("elsewhere");
    store.adopt_password(&f.keys, &record).unwrap();
    assert!(store.password_is(&record).unwrap());
    assert_wrong(store.unlock(PASSWORD));
    assert_eq!(
        store.unlock("elsewhere").unwrap().root.expose(),
        f.keys.root.expose()
    );
}

#[test]
fn set_recovery_with_and_without_frames() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let next = recovery_secret(1).keys();
    store.set_recovery(&f.keys, &next.pubs(), &[]).unwrap();
    assert_wrong(store.unlock_with_recovery(&recovery_secret(0).keys()));
    store.unlock_with_recovery(&next).unwrap();
    let new = f.more(1);
    store.set_recovery(&f.keys, &next.pubs(), &new).unwrap();
    assert_eq!(all_frames(&store).len(), f.frames.len() + 1);
}

#[test]
fn replace_device() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    store
        .put_secret(&f.keys, "drive", Some(b"a token"))
        .unwrap();
    let next = LocalKeys {
        root: f.keys.root.clone(),
        device: identity(7),
    };
    let record = PasswordRecord::cheap("second");
    let recovery = recovery_secret(1).keys();
    store
        .replace_device(&next, &record, &recovery.pubs(), &f.more(1))
        .unwrap();
    assert_eq!(store.device_pubs().unwrap(), next.device.pubs());
    for keys in [
        store.unlock("second").unwrap(),
        store.unlock_with_recovery(&recovery).unwrap(),
    ] {
        assert_eq!(keys.device.pubs(), next.device.pubs());
        assert_eq!(
            &**store.secret(&keys, "drive").unwrap().unwrap(),
            b"a token"
        );
    }
}

#[test]
fn secrets() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    assert!(store.secret(&f.keys, "drive").unwrap().is_none());
    store.put_secret(&f.keys, "drive", Some(b"one")).unwrap();
    store.put_secret(&f.keys, "drive", Some(b"two")).unwrap();
    assert_eq!(&**store.secret(&f.keys, "drive").unwrap().unwrap(), b"two");
    // Sealed to its name: it cannot be moved to another.
    let sealed = f.entry("secret/drive");
    f.raw()
        .execute("INSERT INTO local VALUES ('secret/dropbox', ?1)", [&sealed])
        .unwrap();
    assert_damaged(store.secret(&f.keys, "dropbox"));
    assert!(!contains(&disk(&f.data()), b"two-token"));
    store.put_secret(&f.keys, "drive", None).unwrap();
    store.put_secret(&f.keys, "drive", None).unwrap();
    assert!(store.secret(&f.keys, "drive").unwrap().is_none());
}

#[test]
fn state() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    assert_eq!(store.state::<u32>("idle").unwrap(), None);
    store.put_state("idle", &15u32).unwrap();
    store.put_state("idle", &30u32).unwrap();
    drop(store);
    let store = f.reopen();
    assert_eq!(store.state::<u32>("idle").unwrap(), Some(30));
    assert_damaged(store.state::<(u64, String)>("idle"));
}

#[test]
fn browsers() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    assert!(store.browsers().unwrap().is_empty());
    let browser = |id: &str, name: &str, at| ApprovedBrowser {
        id: id.to_owned(),
        secret_hash: [3; 32],
        name: name.to_owned(),
        approved_ms: at,
    };
    store.approve_browser(&browser("b", "Brave", 2)).unwrap();
    store.approve_browser(&browser("a", "Chrome", 4)).unwrap();
    store.approve_browser(&browser("b", "Chromium", 3)).unwrap();
    let listed = store.browsers().unwrap();
    let names: Vec<&str> = listed.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["Chromium", "Chrome"]); // oldest approval first
    assert_eq!(listed[0].secret_hash, [3; 32]);
    store.remove_browser("a").unwrap();
    store.remove_browser("missing").unwrap();
    assert_eq!(store.browsers().unwrap().len(), 1);
    f.raw()
        .execute("UPDATE browsers SET secret_hash = x'00'", [])
        .unwrap();
    assert_damaged(store.browsers());
}

#[test]
fn damaged_frames() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let waiting = f.more(1);
    store.put_pending("a", &waiting).unwrap();
    // A history that has lost its first frame.
    let other = Fixture::new();
    let headless = other.create().unwrap();
    other
        .raw()
        .execute("DELETE FROM frames WHERE seq = 1", [])
        .unwrap();
    assert_damaged(headless.frames());
    f.raw()
        .execute("UPDATE pending SET bytes = x'0102'", [])
        .unwrap();
    assert_damaged(store.pending());
    f.raw()
        .execute("UPDATE frames SET bytes = x'ff' WHERE seq = 2", [])
        .unwrap();
    assert_damaged(store.frames());
    f.raw()
        .execute("DELETE FROM frames WHERE seq <= 2", [])
        .unwrap();
    assert_damaged(store.frames());
    f.set_entry("vault_id", &VaultId::ZERO.0[..5]);
    assert_damaged(store.vault_id());
}

#[test]
fn damaged_file_is_an_error() {
    let f = Fixture::new();
    drop(f.create().unwrap());
    let path = f.data().join("vault.db");
    let good = fs::read(&path).unwrap();

    let check = |bytes: &[u8]| {
        for name in ["vault.db-wal", "vault.db-shm"] {
            let _ = fs::remove_file(f.data().join(name));
        }
        fs::write(&path, bytes).unwrap();
        // Any error or even success will do; what matters is no panic.
        if let Ok(Some(store)) = Store::open(&f.data()) {
            let _ = store.frames();
            let _ = store.unlock(PASSWORD);
            let _ = store.pending();
            let _ = store.browsers();
        }
    };

    for bytes in [
        &b""[..],
        b"not a database at all, but long enough to be one",
    ] {
        check(bytes);
        assert!(Store::open(&f.data()).is_err());
    }
    for length in [1, 99, 100, 512, 4096, good.len() / 2, good.len() - 1] {
        check(&good[..length]);
    }
    // Flip bytes throughout, a different spread each round.
    for start in 0..40 {
        let mut bad = good.clone();
        for byte in bad.iter_mut().skip(start * 7).step_by(211) {
            *byte ^= 0x5a;
        }
        check(&bad);
    }
    let mut zeroed = good.clone();
    zeroed[4096..].fill(0);
    check(&zeroed);
}

#[test]
fn open_restores_the_modes_of_the_log_files() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    store.append(&f.more(1)).unwrap();
    // Still open, as after a crash: the log and its index stay on disk.
    let names = ["vault.db", "vault.db-wal", "vault.db-shm"];
    for name in names {
        fs::set_permissions(f.data().join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let _again = f.reopen();
    for name in names {
        assert_eq!(mode(&f.data().join(name)), 0o600, "{name}");
    }
}

#[test]
fn concurrent_creates_leave_exactly_one_whole_vault() {
    for _ in 0..40 {
        let a = Fixture::new();
        let mut b = Fixture::new();
        // Both aim at the same directory.
        b.dir = tempfile::tempdir().unwrap();
        let dir = a.data();
        let start = Barrier::new(2);
        let results: Vec<_> = std::thread::scope(|s| {
            [a.create_parts(), b.create_parts()]
                .map(|parts| {
                    let (start, dir) = (&start, &dir);
                    s.spawn(move || {
                        start.wait();
                        parts.create(dir).map(|store| store.vault_id().unwrap())
                    })
                })
                .map(|t| t.join().unwrap())
                .into_iter()
                .collect()
        });
        let made: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(
            made.len(),
            1,
            "{:?}",
            results.iter().map(|r| r.as_ref().err()).collect::<Vec<_>>()
        );
        let store = Store::open(&dir).unwrap().expect("a vault");
        assert_eq!(store.vault_id().unwrap(), *made[0]);
        store.unlock(PASSWORD).unwrap();
    }
}

#[test]
fn open_does_not_disturb_a_create() {
    for _ in 0..40 {
        let f = Fixture::new();
        let dir = f.data();
        fs::create_dir_all(&dir).unwrap();
        let done = AtomicBool::new(false);
        let parts = f.create_parts();
        std::thread::scope(|s| {
            let opener = s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let _ = Store::open(&dir);
                }
            });
            let made = parts.create(&dir).map(drop);
            done.store(true, Ordering::Relaxed);
            opener.join().unwrap();
            made.unwrap();
        });
        f.reopen().unlock(PASSWORD).unwrap();
    }
}

#[test]
fn unusable_password_settings_are_never_written() {
    let f = Fixture::new();
    let mut store = f.create().unwrap();
    let before = f.snapshot();
    let mut weak = PasswordRecord::cheap("weak");
    weak.params.memory_kib = 32;
    assert_damaged(store.adopt_password(&f.keys, &weak));
    assert_damaged(store.change_password(&f.keys, &weak, &f.recovery, &[]));
    assert_damaged(store.replace_device(&f.keys, &weak, &f.recovery, &[]));
    assert_eq!(f.snapshot(), before);
    store.unlock(PASSWORD).unwrap();
}

#[test]
fn open_finishes_an_interrupted_checkpoint() {
    let f = Fixture::new();
    drop(f.create().unwrap());
    let old = f.entry("password_slot");
    let other = TempDir::new().unwrap();
    let writer = f.raw();
    writer.execute_batch("PRAGMA secure_delete = ON").unwrap();
    writer
        .execute(
            "UPDATE local SET value = zeroblob(length(value)) WHERE key = 'password_slot'",
            [],
        )
        .unwrap();
    // As after a crash: the change is in the log, the old slot in the database.
    for name in ["vault.db", "vault.db-wal"] {
        fs::copy(f.data().join(name), other.path().join(name)).unwrap();
    }
    assert!(contains(&disk(other.path()), &old[..16]));
    let _store = Store::open(other.path()).unwrap().expect("a vault");
    assert!(!contains(&disk(other.path()), &old[..16]));
}

// -- notes (core DESIGN 4.8) -------------------------------------------------

fn added(hashes: Vec<FrameHash>) -> Option<Counting> {
    Some(Counting::Added(hashes))
}

fn data_hashes(frames: &[Frame]) -> HashSet<FrameHash> {
    let data = frames.iter().filter(|f| f.header().kind == FrameKind::Data);
    data.map(Frame::hash).collect()
}

#[test]
fn create_notes_what_counts_and_reopening_keeps_it() {
    let f = Fixture::new();
    let store = f.create().unwrap();
    assert!(!store.noted().is_empty());
    assert_eq!(*store.noted(), data_hashes(&f.frames));
    assert_eq!(*f.reopen().noted(), data_hashes(&f.frames));
    assert_eq!(*f.reopen().shown(), data_hashes(&f.frames));
}

#[test]
fn a_computer_that_is_not_a_member_notes_nothing() {
    let mut f = Fixture::new();
    f.keys.device = identity(9);
    assert!(f.create().unwrap().noted().is_empty());
}

#[test]
fn notes_are_written_with_the_frames_and_alone() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let before = store.noted().len();
    let more = f.more(2);
    // Stored without a note first, then noted on its own.
    store.append(&more[..1]).unwrap();
    assert_eq!(store.noted().len(), before);
    let noted = vec![more[0].hash(), more[1].hash()];
    store
        .noting(added(noted.clone()))
        .append(&more[1..])
        .unwrap();
    let all = f.reopen();
    assert!(noted.iter().all(|hash| all.noted().contains(hash)));
    assert_eq!(all.noted().len(), before + 2);
    // A frame that is not stored is not remembered as noted.
    let absent = f.more(1)[0].hash();
    store.noting(added(vec![absent])).append(&[]).unwrap();
    assert!(!store.noted().contains(&absent));
}

#[test]
fn a_new_view_replaces_what_is_shown_and_keeps_what_was_noted() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let more = f.more(2);
    store
        .noting(added(vec![more[0].hash()]))
        .append(&more[..1])
        .unwrap();
    let noted = store.noted().clone();
    let shown = [more[1].hash()];
    store
        .noting(Some(Counting::All(shown.to_vec())))
        .append(&more[1..])
        .unwrap();
    for store in [&store, &f.reopen()] {
        assert_eq!(*store.shown(), HashSet::from(shown));
        assert!(noted.is_subset(store.noted()) && store.noted().contains(&shown[0]));
    }
    // Out of the vault there is nothing to note, and the view stays.
    store.noting(None).append(&[]).unwrap();
    assert_eq!(*f.reopen().shown(), HashSet::from(shown));
    // A frame noted before is shown again.
    store
        .noting(Some(Counting::All(vec![more[0].hash()])))
        .append(&[])
        .unwrap();
    assert_eq!(*f.reopen().shown(), HashSet::from([more[0].hash()]));
}

#[test]
fn a_failed_write_notes_nothing_and_drops_the_notes() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let before = store.noted().clone();
    let more = f.more(2);
    store.append(&more[..1]).unwrap();
    f.poison(&more[1]);
    assert!(
        store
            .noting(added(vec![more[0].hash()]))
            .append(&more[1..])
            .is_err()
    );
    assert_eq!(*store.noted(), before);
    assert_eq!(*f.reopen().noted(), before);
    // The next write does not pick them up.
    store.append(&[]).unwrap();
    assert_eq!(*store.noted(), before);
}

#[test]
fn every_write_of_frames_takes_the_notes() {
    let mut f = Fixture::new();
    let mut store = f.create().unwrap();
    let more = f.more(3);
    let keys = store
        .noting(added(vec![more[0].hash()]))
        .change_password(&f.keys, &f.password, &f.recovery, &more[..1])
        .unwrap();
    store
        .noting(added(vec![more[1].hash()]))
        .set_recovery(&keys, &f.recovery, &more[1..2])
        .unwrap();
    store
        .noting(added(vec![more[2].hash()]))
        .replace_device(&keys, &f.password, &f.recovery, &more[2..])
        .unwrap();
    let reopened = f.reopen();
    assert!(more.iter().all(|m| reopened.noted().contains(&m.hash())));
}
