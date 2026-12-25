//! Two and three engines with their sync runtimes, through a folder mailbox.
//! The local network is left alone.

use std::path::Path;
use std::time::Instant;

use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::mpsc::error::TryRecvError;
use voult_proto::app::{Joining, Provider, SyncState};

use super::*;

impl T {
    /// Starts the sync runtime on its own thread, as `main` does.
    fn online(mut self) -> Self {
        let link = self.link.take().unwrap();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(crate::sync::run(
                    link,
                    crate::sync::Options {
                        lan: false,
                        cloud: None,
                    },
                ));
        });
        self
    }

    fn connect_folder(&self, folder: &Path) {
        self.done(R::ConnectMailbox {
            provider: Provider::Folder,
        });
        self.done(R::MailboxCode {
            code: Text::new(folder.to_str().unwrap()),
        });
        wait("the folder is connected", || {
            self.status().sync.mailbox == Some(Provider::Folder)
        });
    }

    fn joining(&self) -> Option<Joining> {
        self.status().joining
    }

    fn join_request(&self, peer: &T) -> String {
        wait("both show a number", || {
            peer.done(R::SyncNow);
            peer.status().join.is_some() && matches!(self.joining(), Some(Joining::Compare { .. }))
        });
        let prompt = peer.status().join.unwrap();
        match self.joining() {
            Some(Joining::Compare { number, confirmed }) => {
                assert_eq!(number, prompt.number);
                assert_eq!(number.len(), 6);
                assert!(!confirmed);
            }
            other => panic!("{other:?}"),
        }
        prompt.session
    }
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(40);
    while !done() {
        assert!(Instant::now() < until, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Lets `computers` check the mailbox until `done`.
fn settle(what: &str, computers: &[&T], mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(40);
    let mut asked = Instant::now() - Duration::from_secs(1);
    while !done() {
        assert!(Instant::now() < until, "timed out: {what}");
        if asked.elapsed() >= Duration::from_millis(400) {
            computers.iter().for_each(|t| t.done(R::SyncNow));
            asked = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn start_join(folder: &Path) -> T {
    let b = fresh().online();
    b.connect_folder(folder);
    b.done(R::StartJoin {
        device_name: "Desk".into(),
        mailbox: true,
    });
    b
}

/// Joins a new computer to `a` through the folder.
fn joined(a: &T, folder: &Path) -> T {
    let b = start_join(folder);
    let session = b.join_request(a);
    b.done(R::ConfirmJoin);
    a.done(R::AnswerJoin {
        session,
        allow: true,
    });
    wait("the password is asked", || {
        b.joining() == Some(Joining::Password)
    });
    // Nothing on disk before the password was checked.
    assert_eq!(b.state(), VaultState::None);
    assert!(!b.dir.join("vault.db").exists());
    let finish = |password: &str| R::FinishJoin {
        password: Text::new(password),
    };
    assert_eq!(b.code(finish("wrong")), Code::WrongPassword);
    assert!(!b.dir.join("vault.db").exists());
    b.done(finish(PASSWORD));
    assert_eq!(b.state(), VaultState::Unlocked);
    assert_eq!(b.joining(), None);
    b
}

fn count(t: &T) -> usize {
    t.list().items.len()
}

fn password_notice(t: &T) -> bool {
    t.status()
        .notices
        .iter()
        .any(|n| matches!(n, Notice::PasswordChangedElsewhere { .. }))
}

#[test]
fn three_computers_through_a_folder() {
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path();
    let (a, _file) = T::created();
    let a = a.online();
    assert_eq!(a.status().sync.state, SyncState::NotBackedUp);
    let id = a.login("A", "u", "pw", "https://a.example");
    a.connect_folder(folder);
    wait("backed up", || a.status().sync.state == SyncState::Synced);

    let b = joined(&a, folder);
    assert_eq!(b.reveal(id, "password", 0), "pw");
    assert_eq!(a.status().join, None);
    assert_eq!(a.list().items.len(), 1);
    let c = joined(&a, folder);
    settle("all three are members everywhere", &[&a, &b, &c], || {
        [&a, &b, &c]
            .iter()
            .all(|t| matches!(t.app(R::Devices), Ok(Reply::Devices(devices)) if devices.len() == 3))
    });

    // An edit made while another computer is locked is there after the unlock.
    c.lock();
    a.login("B", "u", "pw2", "https://b.example");
    settle("b has the edit", &[&a, &b, &c], || count(&b) == 2);
    std::thread::sleep(Duration::from_secs(1));
    c.unlock(PASSWORD).unwrap();
    settle("c has the edit", &[&a, &c], || count(&c) == 2);

    // Changed on two computers before they saw each other.
    let edit = |t: &T, password: &str| {
        t.save(Some(id), &[("password", text(password))]).unwrap();
    };
    a.done(R::DisconnectMailbox);
    b.done(R::DisconnectMailbox);
    edit(&a, "from a");
    edit(&b, "from b");
    for (t, new) in [(&a, "second a"), (&b, "second b")] {
        t.done(R::ChangePassword {
            current: Text::new(PASSWORD),
            new: Text::new(new),
        });
    }
    a.connect_folder(folder);
    b.connect_folder(folder);
    settle("two versions on both, and both are told", &[&a, &b], || {
        a.view(id).password_rivals.len() == 1
            && b.view(id).password_rivals.len() == 1
            && password_notice(&a)
            && password_notice(&b)
    });
    assert_eq!(
        a.reveal(id, "password", 0),
        b.reveal(id, "password", 0),
        "both settle on the same value"
    );
    a.done(R::UseVersion {
        item: id,
        field: "password".into(),
        version: 0,
    });
    // `c` too: a change that arrives together with a removal is not adopted.
    settle("settled", &[&a, &b, &c], || {
        b.view(id).password_rivals.is_empty()
            && c.view(id).password_rivals.is_empty()
            && c.reveal(id, "password", 0) == a.reveal(id, "password", 0)
    });

    // Removal: the removed computer stops and forgets its sign-in.
    let device = c.status().this_device.unwrap();
    a.done(R::RemoveDevice { device });
    settle("c learns it was removed", &[&a, &c], || {
        c.state() == VaultState::Removed
    });
    let sync = c.status().sync;
    assert_eq!((sync.mailbox, sync.nearby), (None, 0));
    assert!(matches!(
        c.connect(CHROME, SECRET),
        Ok(b::Reply::State {
            state: b::State::Removed,
            ..
        })
    ));
    assert_eq!(c.code(R::List), Code::NotMember);
    // c was unlocked while the password changed, so it has the newer one.
    let c = c.restart();
    let code = |password| c.unlock(password).unwrap_err().code;
    assert!(
        [code("second a"), code("second b")].contains(&Code::NotMember),
        "the right password says removed"
    );
    c.done(R::StartOver);
    assert_eq!(c.state(), VaultState::None);
    assert!(!c.dir.join("vault.db").exists());
    assert_eq!(c.code(R::StartOver), Code::NoVault);
    assert_eq!(a.code(R::StartOver), Code::Invalid);

    // The mailbox is emptied: the next check fills it again.
    for file in std::fs::read_dir(folder).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    settle("healed", &[&a], || {
        std::fs::read_dir(folder).unwrap().count() > 0
    });

    // After a restart, sync resumes at the first unlock.
    let a = a.restart().online();
    assert_eq!(a.status().sync.mailbox, None);
    if a.unlock("second a").is_err() {
        a.unlock("second b").unwrap();
    }
    wait("reconnected by itself", || {
        a.status().sync.mailbox == Some(Provider::Folder)
    });
}

#[test]
fn a_computer_that_asks_while_another_does_gets_its_turn() {
    let shared = tempfile::tempdir().unwrap();
    let (a, _file) = T::created();
    let a = a.online();
    a.connect_folder(shared.path());
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    let b = start_join(shared.path());
    let first = b.join_request(&a);
    // Asks, is seen and turned away.
    let c = start_join(shared.path());
    for _ in 0..20 {
        a.done(R::SyncNow);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!matches!(c.joining(), Some(Joining::Compare { .. })));
    b.done(R::CancelJoin);
    // No help from `SyncNow` here: the end of the first is what counts.
    wait("the second is asked about", || {
        a.status().join.is_some_and(|p| p.session != first)
    });
    c.join_request(&a);
}

#[test]
fn a_refused_join_and_one_cancelled() {
    let shared = tempfile::tempdir().unwrap();
    let (a, _file) = T::created();
    let mut a = a.online();
    a.connect_folder(shared.path());
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    a.events();
    let b = start_join(shared.path());
    let session = b.join_request(&a);
    assert_eq!(
        a.code(R::AnswerJoin {
            session: "00".into(),
            allow: true
        }),
        Code::Invalid
    );
    a.done(R::AnswerJoin {
        session,
        allow: false,
    });
    wait("refused", || {
        b.joining()
            == Some(Joining::Failed {
                reason: voult_proto::app::JoinFailure::Refused,
            })
    });
    let events = a.events();
    assert!(events.iter().any(|e| matches!(e, Event::JoinRequest(_))));
    assert!(events.contains(&Event::JoinRequestGone));
    assert_eq!(b.code(R::ConfirmJoin), Code::Invalid);
    b.done(R::CancelJoin);
    assert_eq!(b.joining(), None);
    assert!(!b.dir.join("vault.db").exists());

    // An empty account holds no vault.
    let empty = tempfile::tempdir().unwrap();
    let c = start_join(empty.path());
    wait("nothing found", || {
        c.joining()
            == Some(Joining::Failed {
                reason: voult_proto::app::JoinFailure::NoVaultFound,
            })
    });
}

#[test]
fn a_request_while_locked_waits_for_the_unlock() {
    let shared = tempfile::tempdir().unwrap();
    let (a, _file) = T::created();
    let mut a = a.online();
    a.connect_folder(shared.path());
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    a.lock();
    a.effects();
    let b = start_join(shared.path());
    let mut said = Vec::new();
    let until = Instant::now() + Duration::from_secs(40);
    while said.is_empty() {
        assert!(Instant::now() < until, "nothing was said");
        a.done(R::SyncNow);
        std::thread::sleep(Duration::from_millis(400));
        said.extend(a.effects());
    }
    // A notification, not a password window: anybody who can write to the
    // mailbox can ask.
    assert!(matches!(said[..], [Effect::JoinWaiting]), "{said:?}");
    assert_eq!(a.status().join, None);
    a.unlock(PASSWORD).unwrap();
    b.join_request(&a);
}

#[test]
fn restore_from_the_mailbox() {
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path();
    let (a, old) = T::created();
    let a = a.online();
    let id = a.login("A", "u", "pw", "https://a.example");
    a.connect_folder(folder);
    // Own frames go in the first pack, the first frame of the log in the second.
    wait("all of it is backed up", || {
        std::fs::read_dir(folder).unwrap().count() >= 2
    });

    let restore = |file: &[u8]| R::PrepareRestore {
        file: Bytes::new(file.to_vec()),
        device_name: "New".into(),
        password: Text::new("a new password"),
        partial: false,
    };
    let check = |file: &[u8]| R::CheckRecoveryFile {
        file: Bytes::new(file.to_vec()),
    };
    let b = fresh().online();
    assert_eq!(b.code(restore(&old)), Code::SignIn);
    assert_eq!(b.code(check(&old)), Code::SignIn);
    let empty = tempfile::tempdir().unwrap();
    b.connect_folder(empty.path());
    assert_eq!(b.code(restore(&old)), Code::NotFound);
    b.connect_folder(folder);
    assert_eq!(b.code(restore(b"nonsense")), Code::RecoveryFile);
    let (_, other) = T::created();
    assert_eq!(b.code(restore(&other)), Code::RecoveryFile);
    // Asked when the file is chosen, before any password: the same answers.
    assert_eq!(b.code(check(b"nonsense")), Code::RecoveryFile);
    assert_eq!(b.code(check(&other)), Code::RecoveryFile);
    b.done(check(&old));
    assert_eq!(b.code(R::CommitSetup), Code::Invalid);
    b.done(restore(&old));
    assert_eq!(b.state(), VaultState::None);
    assert!(!b.dir.join("vault.db").exists());
    b.done(R::CommitSetup);
    assert_eq!(b.state(), VaultState::Unlocked);
    assert_eq!(b.reveal(id, "password", 0), "pw");
    b.lock();
    b.unlock("a new password").unwrap();
    settle(
        "the first computer hears of it",
        &[&a, &b],
        || matches!(a.app(R::Devices), Ok(Reply::Devices(d)) if d.len() == 2),
    );
    assert_eq!(a.reveal(id, "password", 0), "pw");

    // A file replaced without the old one still takes back control.
    assert!(matches!(
        a.app(R::PrepareRecoveryFile { old: None }),
        Ok(Reply::RecoveryFile { .. })
    ));
    a.done(R::CommitRecoveryFile);
    a.login("after", "u", "x", "https://c.example");
    std::thread::sleep(Duration::from_secs(3));
    let c = fresh().online();
    c.connect_folder(folder);
    c.done(restore(&old));
    c.done(R::CommitSetup);
    assert_eq!(c.reveal(id, "password", 0), "pw");
    settle("the others are out", &[&a, &c], || {
        a.state() == VaultState::Removed
    });

    // Two more files, each made without the one before. The middle one can no
    // longer restore anything, and says so before a password is typed.
    let file_on = |t: &T| {
        let file = match t.app(R::PrepareRecoveryFile { old: None }) {
            Ok(Reply::RecoveryFile { file, .. }) => file.expose().to_vec(),
            other => panic!("{other:?}"),
        };
        t.done(R::CommitRecoveryFile);
        file
    };
    let weak = file_on(&c);
    file_on(&c);
    std::thread::sleep(Duration::from_secs(3));
    let d = fresh().online();
    d.connect_folder(folder);
    for request in [check(&weak), restore(&weak)] {
        let refused = d.app(request).unwrap_err();
        assert_eq!(refused.code, Code::RecoveryFile);
        assert!(refused.message.contains("newest"), "{}", refused.message);
    }
}

#[test]
fn a_restore_writes_part_of_the_log_only_when_told_to() {
    use std::os::unix::fs::PermissionsExt;
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path();
    let (a, file) = T::created();
    let a = a.online();
    let packs = || -> Vec<String> {
        let entries = std::fs::read_dir(folder).unwrap();
        let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
        names.filter(|n| n.ends_with(".pack")).collect()
    };
    a.connect_folder(folder);
    wait("all of it is backed up", || packs().len() >= 2);
    // One pack for each of two later changes.
    let mut added = Vec::new();
    for title in ["B", "C"] {
        let before = packs();
        a.login(title, "u", "pw", "https://a.example");
        wait("the change is uploaded", || packs().len() > before.len());
        added.push(packs().into_iter().find(|n| !before.contains(n)).unwrap());
    }
    // `a` keeps its own folder; the restores read copies that are damaged.
    let copy = || {
        let copy = tempfile::tempdir().unwrap();
        for name in packs() {
            std::fs::copy(folder.join(&name), copy.path().join(&name)).unwrap();
        }
        copy
    };
    let restore = |partial| R::PrepareRestore {
        file: Bytes::new(file.clone()),
        device_name: "New".into(),
        password: Text::new("a new password"),
        partial,
    };
    let refused = |from: &Path| {
        let b = fresh().online();
        b.connect_folder(from);
        let check = R::CheckRecoveryFile {
            file: Bytes::new(file.clone()),
        };
        for request in [check, restore(false)] {
            let error = b.app(request).unwrap_err();
            assert_eq!(error.code, Code::Incomplete, "{}", error.message);
        }
        assert_eq!(b.code(R::CommitSetup), Code::Invalid);
        assert!(!b.dir.join("vault.db").exists());
        b
    };

    // A file that does not download, the newest one: nothing else would tell.
    let unreadable = copy();
    let pack = unreadable.path().join(&added[1]);
    let mode =
        |mode| std::fs::set_permissions(&pack, std::fs::Permissions::from_mode(mode)).unwrap();
    mode(0o000);
    let b = refused(unreadable.path());
    mode(0o600);
    b.done(restore(false));
    b.done(R::CommitSetup);
    assert_eq!(count(&b), 2);
    // It may never become readable: what is there can still be had. (A new
    // copy, as `b` has uploaded the whole log to the last one.)
    let unreadable = copy();
    let pack = unreadable.path().join(&added[1]);
    std::fs::set_permissions(&pack, std::fs::Permissions::from_mode(0o000)).unwrap();
    let c = fresh().online();
    c.connect_folder(unreadable.path());
    c.done(restore(true));
    c.done(R::CommitSetup);
    assert_eq!(count(&c), 1);

    // A file that is gone while later changes build on it.
    let gap = copy();
    std::fs::remove_file(gap.path().join(&added[0])).unwrap();
    let d = refused(gap.path());
    d.done(restore(true));
    d.done(R::CommitSetup);
    // `C` builds on the missing `B`, so neither is there.
    assert_eq!(count(&d), 0);
    // Should the missing change turn up after all, both are.
    std::fs::copy(folder.join(&added[0]), gap.path().join(&added[0])).unwrap();
    wait("the missing part arrives", || {
        d.done(R::SyncNow);
        count(&d) == 2
    });
}

#[test]
fn a_join_that_cannot_read_everything_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path();
    let (a, _) = T::created();
    let a = a.online();
    a.connect_folder(folder);
    let files = || {
        std::fs::read_dir(folder)
            .unwrap()
            .map(|e| e.unwrap().path())
    };
    wait("all of it is backed up", || files().count() >= 2);
    let b = start_join(folder);
    let session = b.join_request(&a);
    b.done(R::ConfirmJoin);
    // What the first computer uploads for the new one does not download.
    let before: Vec<_> = files().collect();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let new = files().filter(|f| f.extension().is_some_and(|x| x == "pack"));
                for pack in new.filter(|f| !before.contains(f)) {
                    let none = std::fs::Permissions::from_mode(0o000);
                    let _ = std::fs::set_permissions(&pack, none);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        a.done(R::AnswerJoin {
            session,
            allow: true,
        });
        wait("the new computer gives up", || {
            matches!(b.joining(), Some(Joining::Failed { .. }))
        });
        done.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    let reason = voult_proto::app::JoinFailure::Offline;
    assert_eq!(b.joining(), Some(Joining::Failed { reason }));
    assert!(!b.dir.join("vault.db").exists());
}

#[test]
fn a_build_without_a_sign_in_says_so_before_any_browser() {
    use voult_sync::signin::{App, Provider as Cloud};
    let t = fresh().online();
    let providers = [
        (Provider::Drive, Cloud::Drive, "Google Drive"),
        (Provider::Dropbox, Cloud::Dropbox, "Dropbox"),
    ];
    for (provider, cloud, name) in providers {
        // Built with an id, or run with one: the sign-in starts instead.
        if App::configured(cloud).is_some() {
            continue;
        }
        let error = t.app(R::ConnectMailbox { provider }).unwrap_err();
        let said = format!("{name} is not available in this build of Voult.");
        assert_eq!(error.message, said);
        assert_eq!(t.status().sync.signing_in, None);
    }
}

#[test]
fn sync_status_is_told_only_when_it_changes() {
    let shared = tempfile::tempdir().unwrap();
    let (a, _file) = T::created();
    let mut a = a.online();
    a.events();
    for _ in 0..3 {
        a.status();
        a.login("A", "u", "pw", "https://a.example");
    }
    assert!(!a.events().iter().any(|e| matches!(e, Event::SyncStatus(_))));
    a.connect_folder(shared.path());
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    std::thread::sleep(Duration::from_secs(3));
    let told: Vec<_> = a
        .events()
        .into_iter()
        .filter_map(|e| match e {
            Event::SyncStatus(status) => Some(status),
            _ => None,
        })
        .collect();
    assert!(told.windows(2).all(|pair| pair[0] != pair[1]), "{told:?}");
    assert_eq!(told.last().unwrap().state, SyncState::Synced);
    a.done(R::DisconnectMailbox);
    assert_eq!(a.status().sync.state, SyncState::NotBackedUp);
}

/// Turning the mailbox off cuts the carrier, so nothing could be sent after an
/// Allow: the question is withdrawn.
#[test]
fn a_dropped_mailbox_withdraws_the_open_request() {
    let shared = tempfile::tempdir().unwrap();
    let (a, _file) = T::created();
    let a = a.online();
    a.connect_folder(shared.path());
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    let b = start_join(shared.path());
    let session = b.join_request(&a);
    a.done(R::DisconnectMailbox);
    wait("withdrawn", || a.status().join.is_none());
    assert_eq!(
        a.code(R::AnswerJoin {
            session,
            allow: true
        }),
        Code::Invalid
    );
}

/// The inviter serves one request; the carrier of any other one ends, or the
/// mailbox would not look at a further one for ten minutes.
#[test]
fn a_second_request_is_let_go_at_once() {
    let (a, _file) = T::created();
    let mut first = ask(&a);
    let mut second = ask(&a);
    a.status();
    assert!(first.try_recv().is_ok(), "the first is answered");
    assert!(matches!(second.try_recv(), Err(TryRecvError::Disconnected)));
}

/// Locked, the inviter does not say which request it kept: all wait, and the
/// unlock lets go of the others.
#[test]
fn requests_that_wait_for_the_unlock_are_sorted_out_by_it() {
    let (a, _file) = T::created();
    a.lock();
    let mut first = ask(&a);
    let mut second = ask(&a);
    a.status();
    assert!(matches!(second.try_recv(), Err(TryRecvError::Empty)));
    a.unlock(PASSWORD).unwrap();
    a.status();
    assert!(first.try_recv().is_ok(), "the first is answered");
    assert!(matches!(second.try_recv(), Err(TryRecvError::Disconnected)));
}

/// A computer on the network asks to join.
fn ask(a: &T) -> UnboundedReceiver<Outgoing> {
    use voult_sync::join::Starts;
    let peer = &a.link.as_ref().unwrap().peer;
    let (_, hello) = Starts::pressed()
        .start(
            voult_core::crypto::DeviceKeys::generate(),
            "Desk",
            voult_core::ItemId::random().0,
            [7; 32],
            0,
        )
        .unwrap();
    let (out, replies) = tokio::sync::mpsc::unbounded_channel();
    peer.post(move |engine| {
        let carrier = Carrier {
            out,
            mailbox: false,
        };
        engine.join_message(&hello, Some(carrier));
    });
    replies
}

/// A sign-in that could not start must not leave the old one "waiting".
#[test]
fn a_failed_connect_ends_the_earlier_sign_in() {
    let t = fresh().online();
    t.done(R::ConnectMailbox {
        provider: Provider::Folder,
    });
    wait("waiting", || t.status().sync.signing_in.is_some());
    // Test builds have no client ids.
    assert!(
        t.app(R::ConnectMailbox {
            provider: Provider::Drive
        })
        .is_err()
    );
    wait("over", || t.status().sync.signing_in.is_none());
}

/// Creating a vault instead of joining one ends the attempt.
#[test]
fn creating_a_vault_ends_an_attempt_to_join() {
    let shared = tempfile::tempdir().unwrap();
    let b = start_join(shared.path());
    b.app(R::PrepareVault {
        name: "Mine".into(),
        device_name: "Desk".into(),
        password: Text::new(PASSWORD),
    })
    .unwrap();
    b.done(R::CommitSetup);
    assert_eq!(b.joining(), None);
}

/// A mailbox call that fails once in the middle of a join is made again.
#[test]
fn a_join_outlasts_a_failed_mailbox_write() {
    use std::os::unix::fs::PermissionsExt;
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path();
    let (a, _file) = T::created();
    let a = a.online();
    a.connect_folder(folder);
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    a.done(R::DisconnectMailbox);
    let mode = |mode| {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let b = fresh().online();
    b.connect_folder(folder);
    mode(0o500);
    b.done(R::StartJoin {
        device_name: "Desk".into(),
        mailbox: true,
    });
    std::thread::sleep(Duration::from_secs(1));
    mode(0o700);
    assert_eq!(b.joining(), Some(Joining::Searching));
    a.connect_folder(folder);
    b.join_request(&a);
}

#[test]
fn giving_up_withdraws_the_question_at_once() {
    let shared = tempfile::tempdir().unwrap();
    let (a, _file) = T::created();
    let a = a.online();
    a.connect_folder(shared.path());
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    let b = start_join(shared.path());
    b.join_request(&a);
    let cancelled = Instant::now();
    b.done(R::CancelJoin);
    wait("withdrawn", || a.status().join.is_none());
    // Silence alone would take 40 s.
    assert!(cancelled.elapsed() < Duration::from_secs(20));
}

/// Locking after **Allow** does not cut off the vault on its way.
#[test]
fn an_allowed_transfer_goes_on_after_a_lock() {
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path().join("mailbox");
    let aside = shared.path().join("aside");
    std::fs::create_dir(&folder).unwrap();
    let (a, _file) = T::created();
    let a = a.online();
    a.connect_folder(&folder);
    wait("backed up", || a.status().sync.state == SyncState::Synced);
    let b = start_join(&folder);
    let session = b.join_request(&a);
    b.done(R::ConfirmJoin);
    // A file where the folder was: the upload cannot finish before the lock.
    std::fs::rename(&folder, &aside).unwrap();
    std::fs::write(&folder, b"").unwrap();
    a.done(R::AnswerJoin {
        session,
        allow: true,
    });
    a.lock();
    std::thread::sleep(Duration::from_secs(4));
    assert!(matches!(b.joining(), Some(Joining::Compare { .. })));
    std::fs::remove_file(&folder).unwrap();
    std::fs::rename(&aside, &folder).unwrap();
    wait("the password is asked", || {
        b.joining() == Some(Joining::Password)
    });
    b.done(R::FinishJoin {
        password: Text::new(PASSWORD),
    });
    assert_eq!(a.state(), VaultState::Locked);
}

#[test]
fn devices_show_who_is_nearby() {
    let (a, file) = T::created();
    let b = second(&a, &file);
    b.unlock(PASSWORD).unwrap();
    a.receive_from(&b);
    let near = |a: &T| match a.app(R::Devices).unwrap() {
        Reply::Devices(devices) => devices
            .iter()
            .map(|d| (d.this, d.nearby))
            .collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert!(near(&a).iter().all(|d| !d.1));
    let other = *a
        .link
        .as_ref()
        .unwrap()
        .peers
        .borrow()
        .members
        .first()
        .unwrap();
    a.job(move |engine| engine.report_nearby(vec![other]));
    let mut seen = near(&a);
    seen.sort_unstable();
    assert_eq!(seen, [(false, true), (true, false)]);
    assert_eq!(a.status().sync.nearby, 1);
}
