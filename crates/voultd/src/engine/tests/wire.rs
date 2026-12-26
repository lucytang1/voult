//! What a computer that is out keeps, undone "Take back control", who it can
//! vouch for, and who replaced the recovery file.

use voult_core::frame::FrameKind;

use super::*;

/// Two computers in step and unlocked, and the recovery file.
fn pair() -> (T, T, Vec<u8>) {
    let (a, file) = T::created();
    let b = second(&a, &file);
    a.receive_from(&b);
    b.unlock(PASSWORD).unwrap();
    b.receive_from(&a);
    (a, b, file)
}

fn id_of(t: &T) -> voult_core::PrincipalId {
    t.status().this_device.unwrap()
}

fn take_back(file: &[u8], keep: &[&T], history: &[voult_core::PrincipalId]) -> R {
    R::TakeBackControl {
        file: Bytes::new(file.to_vec()),
        keep: keep.iter().map(|t| id_of(t)).collect(),
        history: history.to_vec(),
        password: Text::new(PASSWORD),
    }
}

/// A new recovery file made on `t`, with the old one when given.
fn rotate(t: &T, old: Option<&[u8]>) -> Vec<u8> {
    let old = old.map(|f| Bytes::new(f.to_vec()));
    let file = match t.app(R::PrepareRecoveryFile { old }).unwrap() {
        Reply::RecoveryFile { file, .. } => file.expose().to_vec(),
        other => panic!("{other:?}"),
    };
    t.done(R::CommitRecoveryFile);
    file
}

fn titles(t: &T) -> Vec<String> {
    let mut titles: Vec<String> = t.list().items.into_iter().map(|r| r.title).collect();
    titles.sort();
    titles
}

fn export(path: &std::path::Path, kind: ExportKind) -> R {
    R::Export {
        path: path.to_str().unwrap().into(),
        kind,
        password: Text::new(PASSWORD),
        overwrite: false,
    }
}

/// The CSV rows of `t` as (title, password, folder), sorted.
fn exported(t: &T, name: &str) -> Vec<(String, String, String)> {
    let path = t.dir.join(name);
    t.done(export(&path, ExportKind::Csv));
    let csv = std::fs::read_to_string(path).unwrap();
    let mut rows: Vec<_> = csv
        .lines()
        .skip(1)
        .map(|line| {
            let inner = &line[1..line.len() - 1];
            let fields: Vec<&str> = inner.split("\",\"").collect();
            (fields[0].into(), fields[3].into(), fields[6].into())
        })
        .collect();
    rows.sort();
    rows
}

fn row(title: &str, password: &str, folder: &str) -> (String, String, String) {
    (title.into(), password.into(), folder.into())
}

/// Every data frame that counts in the stored log is noted and shown.
fn assert_noted(t: &T) {
    t.job(|engine| {
        let store = &engine.disk.as_ref().unwrap().store;
        let graph = load_graph(store).unwrap();
        let data = graph
            .ordered()
            .iter()
            .filter(|h| graph.get(h).unwrap().header().kind == FrameKind::Data && graph.counts(h));
        let mut counted = 0;
        for hash in data {
            assert!(store.shown().contains(hash), "not shown");
            assert!(store.noted().contains(hash), "not noted");
            counted += 1;
        }
        assert!(counted > 0);
    });
}

#[test]
fn every_write_of_frames_keeps_the_notes() {
    let (a, b, file) = pair();
    a.login("one", "u", "p1", "https://one.example");
    assert_noted(&a);
    // Received while locked.
    b.lock();
    b.receive_from(&a);
    assert_noted(&b);
    a.done(R::ChangePassword {
        current: Text::new(PASSWORD),
        new: Text::new("second one"),
    });
    assert_noted(&a);
    rotate(&a, Some(&file));
    assert_noted(&a);
}

#[test]
fn a_computer_that_is_out_exports_what_it_showed() {
    let (a, b, file) = pair();
    let kept = b.login("Kept", "u", "old", "https://kept.example");
    let binned = b.login("Binned", "u", "bin", "https://binned.example");
    b.done(R::Trash {
        items: vec![binned],
    });
    a.receive_from(&b);
    // Changed on both without seeing each other.
    a.save(Some(kept), &[("password", text("from-a"))]).unwrap();
    b.save(Some(kept), &[("password", text("from-b"))]).unwrap();
    // Never reaches A before the removal, so it stops counting there.
    b.login("Late", "u", "late", "https://late.example");
    b.receive_from(&a);
    let both = exported(&b, "member.csv");
    let kept_rows: Vec<_> = both.iter().filter(|r| r.0.starts_with("Kept")).collect();
    assert_eq!(kept_rows.len(), 2, "{both:?}");
    assert_eq!(kept_rows[0].0, "Kept");
    assert_eq!(kept_rows[1].0, "Kept (recovered copy)");
    assert_ne!(kept_rows[0].1, kept_rows[1].1);
    // A member's export leaves the trash out.
    assert!(!both.iter().any(|r| r.0 == "Binned"));

    a.done(R::RemoveDevice { device: id_of(&b) });
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Removed);
    let b = b.restart();
    let rows = exported(&b, "out.csv");
    assert!(
        rows.iter().any(|r| r.0 == "Late" && r.1 == "late"),
        "{rows:?}"
    );
    assert!(
        rows.contains(&row("Binned", "bin", "Trash (recovered)")),
        "{rows:?}"
    );
    assert_eq!(
        rows.iter().filter(|r| r.0.starts_with("Kept")).count(),
        2,
        "{rows:?}"
    );

    let sealed = b.dir.join("out.voult");
    b.done(export(&sealed, ExportKind::Voult));
    let opened = voult_core::import::open_export(&std::fs::read(sealed).unwrap(), &file).unwrap();
    assert_eq!(opened.items.len(), rows.len());
    assert!(opened.folders.iter().any(|f| f.1 == "Trash (recovered)"));
}

#[test]
fn an_encrypted_export_needs_a_current_recovery_file() {
    let (a, b, _) = pair();
    // Made without the old file, it goes with the computer that made it.
    rotate(&b, None);
    a.receive_from(&b);
    a.done(R::RemoveDevice { device: id_of(&b) });
    let out = a.dir.join("x.voult");
    let refused = a.app(export(&out, ExportKind::Voult)).unwrap_err();
    assert_eq!(refused.code, Code::RecoveryFile);
    assert!(refused.message.contains("CSV"), "{}", refused.message);
    assert!(!out.exists());
}

/// Each takes back control without seeing the other: one of the two loses.
#[test]
fn taking_back_control_that_is_undone_is_told_until_seen() {
    let (a, mut b, file) = pair();
    a.done(take_back(&file, &[&b], &[]));
    b.done(take_back(&file, &[&a], &[]));
    assert!(!a.status().take_back_undone && !b.status().take_back_undone);
    let (from_a, from_b) = (a.frames(), b.frames());
    block(a.peer.take("b".into(), from_b)).unwrap().unwrap();
    b.events();
    block(b.peer.take("a".into(), from_a)).unwrap().unwrap();
    let undone = [a.status().take_back_undone, b.status().take_back_undone];
    assert_eq!(undone.iter().filter(|u| **u).count(), 1, "{undone:?}");
    let loser = if undone[0] { a } else { b };
    let loser = loser.restart();
    assert_eq!(loser.state(), VaultState::Locked);
    assert!(loser.status().take_back_undone);
    loser.done(R::DismissTakeBackUndone);
    assert!(!loser.status().take_back_undone);
    assert!(!loser.restart().status().take_back_undone);
}

/// Let back in by a file that is replaced at the same time: this computer is
/// neither a member nor removed.
#[test]
fn a_computer_let_in_by_a_replaced_file_is_told() {
    let (a, mut b, _) = pair();
    let weak = rotate(&a, None);
    b.receive_from(&a);
    a.done(R::RemoveDevice { device: id_of(&b) });
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Removed);
    // Nobody kept, that file could only remove.
    let refused = b.app(take_back(&weak, &[], &[])).unwrap_err();
    assert!(refused.message.contains("Tick"), "{}", refused.message);
    b.done(take_back(&weak, &[&a], &[]));
    rotate(&a, Some(&weak));
    b.events();
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Removed);
    assert!(b.status().take_back_undone);
    assert!(b.events().contains(&Event::TakeBackUndone));
}

#[test]
fn removed_computers_can_be_vouched_for() {
    let (a, b, file) = pair();
    // Written before B hears that it is out, and A has not seen it.
    b.login("Theirs", "u", "pw", "https://theirs.example");
    let gone = id_of(&b);
    a.done(R::RemoveDevice { device: gone });
    a.receive_from(&b);
    assert_eq!(titles(&a), Vec::<String>::new());

    let choices = |t: &T| match t.app(R::TakeBackChoices { password: None }).unwrap() {
        Reply::TakeBackChoices { members, removed } => (members, removed),
        other => panic!("{other:?}"),
    };
    let (members, removed) = choices(&a);
    assert!(members.is_empty());
    assert_eq!(removed.len(), 1);
    assert_eq!((removed[0].id, removed[0].name.as_str()), (gone, "Desk"));
    assert!(removed[0].last_seen_ms.is_some());

    // Only a computer that was removed can be ticked.
    let own = id_of(&a);
    assert_eq!(a.code(take_back(&file, &[], &[own])), Code::NotFound);
    a.done(take_back(&file, &[], &[gone]));
    assert_eq!(titles(&a), ["Theirs"]);
}

#[test]
fn a_removed_computer_sees_the_choices_with_its_password() {
    let (a, b, _) = pair();
    a.done(R::RemoveDevice { device: id_of(&b) });
    b.receive_from(&a);
    let ask = |password: Option<&str>| R::TakeBackChoices {
        password: password.map(Text::new),
    };
    assert_eq!(b.code(ask(None)), Code::WrongPassword);
    assert_eq!(b.code(ask(Some("wrong"))), Code::WrongPassword);
    match b.app(ask(Some(PASSWORD))).unwrap() {
        Reply::TakeBackChoices { members, removed } => {
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].name, "Laptop");
            assert!(removed.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_computer_that_replaced_the_file_is_named_with_the_time() {
    let (a, b, file) = pair();
    let before = now_ms();
    let newer = rotate(&b, Some(&file));
    a.receive_from(&b);
    let replaced = |t: &T| {
        t.status().notices.into_iter().find_map(|n| match n {
            Notice::RecoveryFileReplaced { device_name, at_ms } => Some((device_name, at_ms)),
            _ => None,
        })
    };
    let (name, at) = replaced(&a).unwrap();
    assert_eq!(name, "Desk");
    assert!(at >= before && at <= now_ms());
    a.done(R::DismissNotice {
        notice: Notice::RecoveryFileReplaced {
            device_name: name,
            at_ms: at,
        },
    });
    // Its own replacement is no news.
    rotate(&a, Some(&newer));
    assert_eq!(replaced(&a), None);
}
