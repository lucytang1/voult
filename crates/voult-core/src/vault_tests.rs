//! What the vault writes, and what it refuses.

use super::*;
use crate::graph::Counting;
use crate::ids::ItemId;
use crate::items::{NOTES, TITLE};
use crate::member::MemberOp;
use crate::ops::Secret;
use crate::testkit::{Computer, Sim, copy_graph, identity, password, recovery_secret};
use std::collections::{BTreeSet, HashSet};

fn title(n: u8, text: &str) -> Op {
    Op::Set {
        item: ItemId([n; 16]),
        field: TITLE.to_owned(),
        value: Value::Text(text.to_owned()),
    }
}

fn note(n: u8, len: usize) -> Op {
    Op::Set {
        item: ItemId([n; 16]),
        field: NOTES.to_owned(),
        value: Value::Note(Secret::new("x".repeat(len))),
    }
}

fn graph_of(sim: &Sim, c: usize) -> Graph {
    copy_graph(sim.computers[c].vault.graph())
}

#[test]
fn create_writes_genesis_and_the_first_settings() {
    let recovery = recovery_secret(0);
    let (vault, frames) = Vault::create(
        " My  vault ",
        "Laptop",
        password(0),
        &recovery,
        identity(0),
        5,
    )
    .expect("create");
    assert_eq!(frames.len(), 2);
    let state = vault.state();
    assert_eq!(state.settings["name"], Value::Text("My vault".to_owned()));
    let device = format!("device/{}", identity(0).id());
    assert_eq!(state.settings[&device], Value::Text("Laptop".to_owned()));
    assert_eq!(state.folders.values().collect::<Vec<_>>(), ["Personal"]);
    assert!(state.password.is_some());
    assert_eq!(vault.id(), VaultId::from(frames[0].hash()));

    let reopened = Vault::open(copy_graph(vault.graph()), identity(0));
    assert!(reopened.state() == vault.state());
}

#[test]
fn apply_splits_only_between_operations() {
    let mut sim = Sim::new(1, 1);
    let vault = &mut sim.computers[0].vault;
    let ops = vec![note(1, 400_000), note(2, 400_000), note(3, 400_000)];
    let frames = vault.apply(ops, 2).expect("apply");
    assert_eq!(frames.len(), 2);
    assert_eq!(vault.state().items.len(), 3);
    for item in vault.state().items.values() {
        assert_eq!(item.text(NOTES).len(), 400_000);
    }
}

#[test]
fn an_oversize_operation_leaves_the_vault_unchanged() {
    let mut sim = Sim::new(1, 1);
    let vault = &mut sim.computers[0].vault;
    let before = vault.graph().len();
    let ops = vec![title(1, "small"), note(2, 1024 * 1024)];
    assert_eq!(vault.apply(ops, 2).err(), Some(VaultError::TooLarge));
    assert_eq!(vault.graph().len(), before);
    assert!(vault.state().items.is_empty());
}

#[test]
fn a_removed_computer_cannot_write_or_be_added_again() {
    let mut sim = Sim::new(1, 2);
    let other = sim.computers[1].id;
    let pubs = sim.computers[1].keys.pubs();
    sim.remove(0, other);
    sim.full_exchange();
    let removed = &mut sim.computers[1].vault;
    assert_eq!(
        removed.apply(vec![title(1, "no")], 9).err(),
        Some(VaultError::NotMember)
    );
    assert_eq!(removed.share_missing(9).expect("share"), []);
    let vault = &mut sim.computers[0].vault;
    assert_eq!(
        vault.add_device(pubs, "again", 9).err(),
        Some(VaultError::DeviceRemoved)
    );
    assert_eq!(
        vault.remove_device(other, 9).err(),
        Some(VaultError::UnknownDevice)
    );
}

#[test]
fn a_removed_computer_gets_no_key_to_later_data() {
    let mut sim = Sim::new(1, 2);
    let other = sim.computers[1].id;
    sim.remove(0, other);
    sim.apply(0, vec![title(1, "after")]);
    sim.full_exchange();
    assert!(sim.computers[1].vault.state().items.is_empty());
    assert!(
        sim.computers[1]
            .vault
            .graph()
            .counts(&sim.frames.last().unwrap().hash())
    );
    assert_eq!(sim.computers[1].vault.unreadable(), 1);
}

#[test]
fn an_added_computer_reads_older_data() {
    let mut sim = Sim::new(1, 1);
    let other = sim.computers[0].id;
    sim.apply(0, vec![title(1, "old")]);
    let added = sim.add(0).expect("add");
    let state = sim.computers[added].vault.state();
    assert_eq!(state.items[&ItemId([1; 16])].text(TITLE), "old");
    assert_eq!(sim.computers[added].vault.unreadable(), 0);
    assert!(
        sim.computers[added]
            .vault
            .graph()
            .membership()
            .is_member(&other)
    );
}

#[test]
fn a_new_recovery_file_reads_older_data_and_recovers() {
    let mut sim = Sim::new(1, 2);
    sim.apply(0, vec![title(1, "before any removal")]);
    let other = sim.computers[1].id;
    sim.remove(0, other);
    sim.rotate(0, true);
    let secret = sim.secrets[1].clone();
    let (vault, frames) =
        Vault::recover(graph_of(&sim, 0), &secret, identity(50), "new", 9).expect("recover");
    assert_eq!(frames.len(), 2);
    assert_eq!(vault.unreadable(), 0);
    assert_eq!(
        vault.state().items[&ItemId([1; 16])].text(TITLE),
        "before any removal"
    );
}

#[test]
fn recovery_files_that_are_replaced_or_foreign_are_refused() {
    let mut sim = Sim::new(1, 1);
    sim.rotate(0, false);
    let recover = |secret: &RecoverySecret| {
        Vault::recover(graph_of(&sim, 0), secret, identity(50), "new", 9).err()
    };
    assert_eq!(recover(&sim.secrets[0]), Some(VaultError::RecoveryReplaced));
    assert_eq!(recover(&recovery_secret(99)), Some(VaultError::WrongVault));
    let reset = |secret: &RecoverySecret| {
        let known = sim.computers[0].vault.epoch_keys().clone();
        Vault::take_back_control(
            graph_of(&sim, 0),
            secret,
            known,
            identity(0),
            "a",
            &[],
            &[],
            9,
        )
        .err()
    };
    assert_eq!(reset(&recovery_secret(99)), Some(VaultError::WrongVault));
    // Replaced without its own signature, the old file may still take over.
    assert_eq!(reset(&sim.secrets[0]), None);
}

#[test]
fn a_cosigned_rotation_retires_the_old_file_fully() {
    let mut sim = Sim::new(1, 1);
    sim.rotate(0, true);
    let known = sim.computers[0].vault.epoch_keys().clone();
    let old = &sim.secrets[0];
    assert_eq!(
        Vault::take_back_control(graph_of(&sim, 0), old, known, identity(0), "a", &[], &[], 9)
            .err(),
        Some(VaultError::RecoveryReplaced)
    );
}

#[test]
fn take_back_control_with_an_older_file_keeps_data_readable() {
    let mut sim = Sim::new(1, 3);
    let other = sim.computers[1].id;
    sim.rotate(0, false);
    sim.apply(0, vec![title(1, "new epoch")]);
    sim.full_exchange();
    let known = sim.computers[0].vault.epoch_keys().clone();
    let (vault, frames) = Vault::take_back_control(
        graph_of(&sim, 0),
        &sim.secrets[0],
        known,
        identity(0),
        "a",
        &[other],
        &[],
        9,
    )
    .expect("take back control");
    let membership = vault.graph().membership();
    assert_eq!(membership.base, Some(frames[0].hash()));
    assert_eq!(membership.members.len(), 2);
    assert_eq!(membership.removed.len(), 1);
    // The file that signed the base has its place there, so it is current again.
    // The newer file is still listed, its computer being kept.
    let (old, new) = (sim.secrets[0].keys().id(), sim.secrets[1].keys().id());
    let listed: Vec<_> = membership.recovery.iter().map(|k| k.id()).collect();
    assert_eq!(listed, [new, old]);
    assert!(membership.missing_shares().is_empty());
    // The older file holds the `Reset`'s key, so nothing is written under it.
    let clean = membership.clean_epochs();
    for epoch in frames.iter().filter_map(|f| f.header().epoch) {
        assert!(clean.contains(&epoch), "data under an unclean epoch");
    }
    let graph = || copy_graph(vault.graph());
    let refused = Vault::recover(graph(), &sim.secrets[1], identity(50), "n", 10);
    assert_eq!(refused.err(), Some(VaultError::RecoveryReplaced));
    let (recovered, _) =
        Vault::recover(graph(), &sim.secrets[0], identity(50), "n", 10).expect("recover");
    assert_eq!(recovered.unreadable(), 0);
    assert_eq!(
        recovered.state().items[&ItemId([1; 16])].text(TITLE),
        "new epoch"
    );
}

#[test]
fn a_reset_that_drops_the_computer_its_file_stands_on_leaves_no_current_key() {
    let mut sim = Sim::new(1, 2);
    // Computer 1 makes a file without the old one, so the file stands on it.
    sim.rotate(1, false);
    sim.apply(1, vec![title(1, "before")]);
    sim.full_exchange();
    let file = sim.secrets[1].clone();
    let known = sim.computers[0].vault.epoch_keys().clone();
    // "Take back control" with that file, keeping nobody. It is off the root
    // line, so under a new identity there is nobody to list.
    let graph = graph_of(&sim, 0);
    let lost =
        Vault::take_back_control(graph, &file, known.clone(), identity(60), "a", &[], &[], 9);
    assert_eq!(lost.err(), Some(VaultError::CannotTakeBack));
    let (mut vault, _) = Vault::take_back_control(
        graph_of(&sim, 0),
        &file,
        known,
        identity(0),
        "a",
        &[],
        &[],
        9,
    )
    .expect("take back control");
    let membership = vault.graph().membership();
    assert_eq!(membership.base, None);
    assert!(membership.recovery_lost());
    assert!(vault.state().items[&ItemId([1; 16])].text(TITLE) == "before");

    // Writing, adding, sharing and removing go on.
    vault.apply(vec![title(2, "after")], 10).expect("apply");
    let added = identity(61).pubs();
    vault.add_device(added, "b", 11).expect("add");
    assert!(vault.share_missing(12).expect("share").is_empty());
    vault.remove_device(added.id(), 13).expect("remove");
    vault.apply(vec![title(3, "clean")], 14).expect("apply");
    assert!(vault.graph().membership().recovery_lost());

    // The dead file neither resets nor recovers.
    let graph = || copy_graph(vault.graph());
    let keys = vault.epoch_keys().clone();
    let reset = Vault::take_back_control(graph(), &file, keys, identity(60), "a", &[], &[], 15);
    assert_eq!(reset.err(), Some(VaultError::RecoveryReplaced));
    let recovered = Vault::recover(graph(), &file, identity(62), "n", 15);
    assert_eq!(recovered.err(), Some(VaultError::RecoveryReplaced));
    // A new file ends the state and reads everything.
    let new = recovery_secret(9);
    vault.rotate_recovery(&new, None, 16).expect("rotate");
    assert!(!vault.graph().membership().recovery_lost());
    let (recovered, _) =
        Vault::recover(copy_graph(vault.graph()), &new, identity(62), "n", 17).expect("recover");
    assert_eq!(recovered.unreadable(), 0);
    assert_eq!(recovered.state().items.len(), 3);
}

/// A computer may receive only the start of what "Take back control" wrote.
/// Whatever data is in it must already be readable with the recovery file.
#[test]
fn take_back_control_hands_the_file_its_keys_before_any_data() {
    let mut sim = Sim::new(1, 2);
    sim.apply(0, vec![title(1, "before")]);
    sim.full_exchange();
    let file = sim.secrets[0].clone();
    let known = sim.computers[0].vault.epoch_keys().clone();
    let (vault, frames) = Vault::take_back_control(
        graph_of(&sim, 0),
        &file,
        known,
        identity(0),
        "a",
        &[],
        &[],
        9,
    )
    .expect("take back control");
    let data = frames
        .iter()
        .position(|f| f.header().kind == FrameKind::Data);
    let data = data.expect("this computer's name");
    let mut graph = graph_of(&sim, 0);
    for frame in &frames[..=data] {
        graph.insert(frame.clone()).expect("in order");
    }
    let epoch = frames[data].header().epoch.expect("data has an epoch");
    let current = vault.graph().membership().current_recovery().expect("kept");
    assert!(graph.membership().recipients[&epoch].contains(&current.id()));
}

#[test]
fn frames_arriving_before_their_parents_wait_for_them() {
    let mut sim = Sim::new(1, 2);
    sim.apply(0, vec![title(1, "one")]);
    sim.apply(0, vec![title(2, "two")]);
    let [first, second] =
        <[Frame; 2]>::try_from(sim.frames[sim.frames.len() - 2..].to_vec()).expect("two frames");
    let other = &mut sim.computers[1].vault;

    let early = other.receive(vec![second.clone(), second.clone()]);
    assert!(early.added.is_empty());
    assert_eq!(early.waiting, [(second.clone(), vec![first.hash()])]);

    let both = other.receive(vec![second.clone(), first.clone()]);
    assert_eq!(both.added, [first.hash(), second.hash()]);
    assert!(both.waiting.is_empty() && both.rejected.is_empty());
    assert_eq!(other.state().items.len(), 2);
}

/// The one gap in "every member reads everything": see the property tests.
#[test]
fn a_key_no_remaining_computer_was_given_is_left_to_the_recovery_file() {
    let mut sim = Sim::new(1, 3);
    let [first, second] = [sim.computers[0].id, sim.computers[1].id];
    let third = sim.computers[2].id;
    // The first computer adds a fourth while the second, not knowing, starts a
    // new epoch, without the first hearing of it either.
    let added = sim.add(0).expect("add");
    sim.remove(1, third);
    sim.apply(1, vec![title(1, "under the new key")]);
    let frames = sim.frames.clone();
    sim.deliver(added, frames);
    assert!(sim.computers[added].pending.is_empty());
    sim.remove(added, second);
    sim.remove(added, first);
    sim.full_exchange();

    let vault = &sim.computers[added].vault;
    assert_eq!(vault.unreadable(), 1);
    assert!(vault.state().items.is_empty());
    let (recovered, _) =
        Vault::recover(graph_of(&sim, added), &sim.secrets[0], identity(50), "n", 9)
            .expect("recover");
    assert_eq!(recovered.unreadable(), 0);
}

#[test]
fn a_file_older_than_a_dead_one_takes_back_control_but_does_not_recover() {
    let mut sim = Sim::new(1, 3);
    let [second, third] = [sim.computers[1].id, sim.computers[2].id];
    // The file adds a fourth computer, which removes the third, while the third
    // removes the second and replaces the file. The newer file dies with it.
    sim.recover(0);
    sim.remove(2, second);
    sim.rotate(2, false);
    sim.remove(3, third);
    sim.full_exchange();
    assert!(sim.current_secret(0).is_none());
    let old = &sim.secrets[0];
    let refused = Vault::recover(graph_of(&sim, 0), old, identity(50), "n", 9);
    assert_eq!(refused.err(), Some(VaultError::RecoveryReplaced));

    let known = sim.computers[0].vault.epoch_keys().clone();
    let (vault, _) =
        Vault::take_back_control(graph_of(&sim, 0), old, known, identity(0), "a", &[], &[], 9)
            .expect("take back control");
    let current = vault.graph().membership().current_recovery();
    assert_eq!(current.map(|k| k.id()), Some(old.keys().id()));
}

#[test]
fn two_replacements_of_one_file_last_as_long_as_their_authors_and_then_none_is_left() {
    let mut sim = Sim::new(1, 3);
    let rotate = |sim: &mut Sim, c: usize, new: u32| {
        let old = recovery_secret(0);
        let frames = sim.computers[c]
            .vault
            .rotate_recovery(&recovery_secret(new), Some(&old), 9)
            .expect("rotate");
        sim.record(c, frames);
    };
    rotate(&mut sim, 0, 1);
    rotate(&mut sim, 1, 2);
    sim.full_exchange();
    let listed = |sim: &Sim, c: usize| sim.computers[c].vault.graph().membership().recovery.len();
    assert_eq!(listed(&sim, 0), 2);
    let [first, second] = [sim.computers[0].id, sim.computers[1].id];
    sim.remove(2, first);
    sim.remove(2, second);
    sim.full_exchange();
    assert_eq!(listed(&sim, 2), 0);

    for n in [0, 1, 2] {
        let secret = recovery_secret(n);
        let known = sim.computers[2].vault.epoch_keys().clone();
        let reset = Vault::take_back_control(
            graph_of(&sim, 2),
            &secret,
            known,
            identity(60),
            "a",
            &[],
            &[],
            9,
        );
        assert_eq!(reset.err(), Some(VaultError::RecoveryReplaced));
        let recovered = Vault::recover(graph_of(&sim, 2), &secret, identity(50), "n", 9);
        assert_eq!(recovered.err(), Some(VaultError::RecoveryReplaced));
    }

    // Writing, adding and removing go on without any recovery key.
    sim.apply(2, vec![title(1, "no file")]);
    let added = sim.add(2).expect("add");
    sim.full_exchange();
    let added = sim.computers[added].id;
    sim.remove(2, added);
    sim.apply(2, vec![title(2, "a new epoch for computers only")]);
    let new = recovery_secret(3);
    let vault = &mut sim.computers[2].vault;
    vault.rotate_recovery(&new, None, 10).expect("rotate");
    let membership = vault.graph().membership();
    assert_eq!(membership.current_recovery(), Some(&new.keys().pubs()));
    // The new file reads everything, including what had no recovery key.
    let (recovered, _) =
        Vault::recover(copy_graph(vault.graph()), &new, identity(50), "n", 11).expect("recover");
    assert_eq!(recovered.unreadable(), 0);
    assert_eq!(recovered.state().items.len(), 2);
}

/// A removed or stale computer can leave more heads than one frame may name,
/// all deeper than the branch that made this computer a member.
#[test]
fn many_deep_heads_that_predate_this_computer_do_not_stop_it_writing() {
    let mut sim = Sim::new(1, 2);
    let stale = &sim.computers[1];
    let (stale_keys, mut parent) = (stale.keys.clone(), sim.frames.last().unwrap().clone());
    let mut key = None;
    for epoch in stale.vault.epoch_keys().values() {
        key = Some(epoch.clone());
    }
    let key = key.expect("an epoch key");
    let frame = |parent: &Frame, n: u64| {
        let header = Header {
            version: VERSION,
            vault_id: sim.computers[0].vault.id(),
            kind: FrameKind::Data,
            author: stale_keys.id(),
            parents: vec![parent.hash()],
            depth: parent.header().depth + 1,
            epoch: Some(key.id()),
            created_ms: n,
        };
        Frame::sign_data(header, &ops::encode(&[]), &key, &stale_keys).expect("frame")
    };
    // A long chain, then more forks at its end than a frame has parents.
    let mut frames = Vec::new();
    for n in 0..10 {
        parent = frame(&parent, n);
        frames.push(parent.clone());
    }
    frames.extend((0..MAX_PARENTS as u64 + 6).map(|n| frame(&parent, 100 + n)));

    let added = sim.add(0).expect("add");
    for c in [0, added] {
        let vault = &mut sim.computers[c].vault;
        let received = vault.receive(frames.clone());
        assert!(received.rejected.is_empty() && received.waiting.is_empty());
    }
    let vault = &mut sim.computers[added].vault;
    let written = vault
        .apply(vec![title(1, "still writes")], 9)
        .expect("apply");
    assert_eq!(vault.graph().heads().len(), 1);
    assert_eq!(written.last().unwrap().header().kind, FrameKind::Data);
    assert!(vault.graph().counts(&written.last().unwrap().hash()));
}

#[test]
fn a_retired_recovery_secret_cannot_be_issued_again() {
    let mut sim = Sim::new(1, 1);
    sim.rotate(0, true);
    let old = sim.secrets[0].clone();
    let current = sim.secrets[1].clone();
    let vault = &mut sim.computers[0].vault;
    let before = vault.graph().len();
    for secret in [&old, &current] {
        assert_eq!(
            vault.rotate_recovery(secret, None, 9).err(),
            Some(VaultError::RecoveryReplaced)
        );
    }
    assert_eq!(vault.graph().len(), before);
}

// -- DESIGN 4.7, conventions for writers ------------------------------------

/// Who `frame` seals the key of `epoch` to.
fn sealed_to(frame: &Frame, epoch: EpochId) -> std::collections::BTreeSet<PrincipalId> {
    let op = MemberOp::decode(frame.body()).expect("a member frame");
    let sealed = sealed_keys(&op).iter();
    sealed
        .filter(|s| s.epoch == epoch)
        .map(|s| s.recipient)
        .collect()
}

#[test]
fn a_new_epoch_key_is_sealed_to_the_remaining_members_and_the_recovery_key() {
    let mut sim = Sim::new(1, 3);
    let [first, second, third] = [0, 1, 2].map(|c| sim.computers[c].id);
    let recovery = sim.secrets[0].keys().id();
    let vault = &mut sim.computers[0].vault;
    let frames = vault.remove_device(third, 9).expect("remove");
    let Some(MemberOp::Remove { epoch, .. }) = MemberOp::decode(frames[0].body()) else {
        panic!("not a Remove");
    };
    assert_eq!(
        sealed_to(&frames[0], epoch),
        [first, second, recovery].into()
    );
}

#[test]
fn a_computer_that_removes_itself_keeps_no_key_to_what_comes_after() {
    let mut sim = Sim::new(1, 2);
    let own = sim.computers[0].id;
    let vault = &mut sim.computers[0].vault;
    let before: Vec<EpochId> = vault.epoch_keys().keys().copied().collect();
    vault.remove_device(own, 9).expect("remove");
    assert!(vault.epoch_keys().keys().eq(before.iter()));
}

#[test]
fn add_and_rotate_recovery_seal_every_epoch_key_the_signer_has() {
    let mut sim = Sim::new(1, 2);
    let other = sim.computers[1].id;
    sim.remove(0, other);
    let vault = &mut sim.computers[0].vault;
    let held: Vec<EpochId> = vault.epoch_keys().keys().copied().collect();
    assert_eq!(held.len(), 2);
    let new = identity(60).pubs();
    let add = vault.add_device(new, "n", 9).expect("add");
    let secret = recovery_secret(1);
    let rotate = vault.rotate_recovery(&secret, None, 10).expect("rotate");
    for epoch in held {
        assert!(sealed_to(&add[0], epoch).contains(&new.id()));
        assert!(sealed_to(&rotate[0], epoch).contains(&secret.keys().id()));
    }
}

#[test]
fn the_lowest_clean_epoch_is_used() {
    let mut sim = Sim::new(1, 3);
    let third = sim.computers[2].id;
    // Two removals at the same time leave two clean epochs.
    sim.remove(0, third);
    sim.remove(1, third);
    sim.full_exchange();
    let clean = sim.computers[0].vault.graph().membership().clean_epochs();
    assert_eq!(clean.len(), 2);
    for c in [0, 1] {
        let vault = &mut sim.computers[c].vault;
        let frames = vault.apply(vec![title(1, "x")], 9).expect("apply");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].header().epoch, clean.iter().min().copied());
    }
}

#[test]
fn a_share_makes_the_waiting_data_readable() {
    let mut sim = Sim::new(1, 3);
    let third = sim.computers[2].id;
    // One computer starts a new epoch while the other adds one.
    let added = sim.add(0).expect("add");
    sim.remove(1, third);
    sim.apply(1, vec![title(1, "new key")]);
    sim.sync(1, 0);
    let frames = sim.frames.clone();
    sim.deliver(added, frames.clone());
    assert!(sim.computers[added].pending.is_empty());
    assert_eq!(sim.computers[added].vault.unreadable(), 1);

    // The first computer never had that key either; its writer does.
    sim.deliver(1, frames);
    sim.share(1);
    let frames = sim.frames.clone();
    sim.deliver(added, frames);
    let vault = &sim.computers[added].vault;
    assert_eq!(vault.unreadable(), 0);
    assert_eq!(vault.state().items.len(), 1);
}

#[test]
fn an_older_file_and_a_new_identity_keep_the_keys_this_computer_had() {
    let mut sim = Sim::new(1, 2);
    let [first, second] = [sim.computers[0].id, sim.computers[1].id];
    // A new file, data under the new epoch, then this computer is removed.
    sim.rotate(1, false);
    sim.apply(1, vec![title(1, "after the new file")]);
    sim.full_exchange();
    sim.remove(1, first);
    sim.full_exchange();
    let known = sim.computers[0].vault.epoch_keys().clone();
    let (vault, _) = Vault::take_back_control(
        graph_of(&sim, 0),
        &sim.secrets[0],
        known,
        identity(50),
        "again",
        &[second],
        &[],
        9,
    )
    .expect("take back control");
    assert_eq!(vault.unreadable(), 0);
    assert_eq!(vault.state().items.len(), 1);
}

/// Computer `c` receives everything written so far.
fn mail(sim: &mut Sim, c: usize) {
    let frames = sim.frames.clone();
    sim.deliver(c, frames);
}

fn titles(state: &State) -> Vec<u8> {
    state.items.keys().map(|id| id.0[0]).collect()
}

/// A thief's computer, before its own removal reaches it, removes the user's two computers with a
/// date from before their saved data, and goes on writing itself. The removed
/// computer can export everything; "Take back control" with `keep` brings it
/// back, and the thief's late data stays out.
#[test]
fn attack_data_wiped_by_an_old_dated_remove_comes_back_with_keep() {
    let mut sim = Sim::new(1, 3);
    let [a, b] = [sim.computers[0].id, sim.computers[1].id];
    sim.apply(0, vec![title(1, "a's")]);
    sim.apply(1, vec![title(2, "b's")]);
    for c in [0, 1] {
        mail(&mut sim, c);
    }
    // The user removes the thief's computer, which has heard of neither.
    let thief = sim.computers[2].id;
    sim.remove(0, thief);
    sim.remove(2, a);
    sim.remove(2, b);
    sim.apply(2, vec![title(3, "thief's, late")]);
    for c in 0..3 {
        mail(&mut sim, c);
    }
    let removed = &sim.computers[0].vault;
    // It cannot read what the thief wrote for itself, and its own is gone.
    assert_eq!(titles(removed.state()), [] as [u8; 0]);
    assert_eq!(
        titles(&removed.salvage(&sim.computers[0].noted, &sim.computers[0].shown)),
        [1, 2]
    );
    let late = sim.data_frames().last().expect("the thief's").hash();

    let take_back = |history: &[PrincipalId]| {
        let known = sim.computers[0].vault.epoch_keys().clone();
        Vault::take_back_control(
            graph_of(&sim, 0),
            &sim.secrets[0],
            known,
            identity(60),
            "a, again",
            &[],
            history,
            99,
        )
        .expect("take back control")
        .0
    };
    let back = take_back(&[a, b]);
    assert_eq!(titles(back.state()), [1, 2]);
    assert!(back.graph().contains(&late) && !back.graph().counts(&late));
    assert_eq!(titles(take_back(&[a]).state()), [1]);
    assert_eq!(titles(take_back(&[]).state()), [] as [u8; 0]);
}

/// A file off the root line: the `Reset` lists only computers that are members,
/// and the removed computer comes back by the file's `Add`.
#[test]
fn take_back_control_off_the_root_line_adds_the_new_identity() {
    let mut sim = Sim::new(1, 3);
    let [a, b, c] = [0, 1, 2].map(|i| sim.computers[i].id);
    sim.rotate(0, false);
    sim.apply(1, vec![title(1, "x")]);
    sim.full_exchange();
    sim.remove(0, c);
    sim.full_exchange();
    let known = sim.computers[2].vault.epoch_keys().clone();
    let take = |file: usize, stay: &[PrincipalId]| {
        Vault::take_back_control(
            graph_of(&sim, 2),
            &sim.secrets[file],
            known.clone(),
            identity(60),
            "c, again",
            stay,
            &[c],
            99,
        )
    };
    // The file stands on computer a, which therefore has to stay.
    let (vault, _) = take(1, &[a]).expect("take back control");
    let membership = vault.graph().membership();
    let members: BTreeSet<_> = membership.members.keys().copied().collect();
    assert_eq!(members, BTreeSet::from([a, identity(60).id()]));
    assert_eq!(membership.base, None);
    assert!(membership.removed.contains(&b) && membership.removed.contains(&c));
    assert_eq!(vault.unreadable(), 0);
    assert_eq!(titles(vault.state()), [1]);
    // Without a the file falls with the `Reset`, and nobody can be listed
    // without b.
    for stay in [&[b][..], &[]] {
        assert_eq!(take(1, stay).err(), Some(VaultError::CannotTakeBack));
    }
}

// -- 4.8, what a computer that is out can export ------------------------------

/// What computer `c` exports, and that it is not a member any more.
fn export(sim: &Sim, c: usize) -> Vec<u8> {
    assert!(!sim.is_member(c), "c{c} is a member");
    titles(
        &sim.computers[c]
            .vault
            .salvage(&sim.computers[c].noted, &sim.computers[c].shown),
    )
}

/// The paper attack (4.8): a computer that is removed replaces or purges what
/// came back. The export holds what was last shown, and the rest as a copy.
#[test]
fn attack_export_after_a_retracted_write() {
    use crate::items::PASSWORD;
    let item = ItemId([1; 16]);
    let pw = |v: &str| Op::Set {
        item,
        field: PASSWORD.to_owned(),
        value: Value::Secret(Secret::new(v)),
    };
    for purge in [false, true] {
        let mut sim = Sim::new(1, 3);
        let [b, c] = [sim.computers[1].id, sim.computers[2].id];
        sim.apply(0, vec![pw("mine")]);
        mail(&mut sim, 1);
        mail(&mut sim, 2);
        let junk = if purge {
            Op::Purge { item }
        } else {
            pw("junk")
        };
        sim.apply(2, vec![junk]);
        mail(&mut sim, 1);
        sim.remove(0, c);
        mail(&mut sim, 1);
        sim.remove(0, b);
        mail(&mut sim, 1);
        assert!(!sim.is_member(1));

        let out = exported(&sim, 1);
        assert_eq!(out.items[&item].text(PASSWORD), "mine", "purge={purge}");
        let copies: Vec<_> = (out.items.iter())
            .filter(|(id, _)| **id != item)
            .map(|(_, i)| (i.text(PASSWORD), i.text(crate::items::TITLE)))
            .collect();
        let expected: &[_] = match purge {
            true => &[],
            false => &[("junk", "(recovered copy)")],
        };
        assert_eq!(copies, expected, "purge={purge}");
    }
}

fn exported(sim: &Sim, c: usize) -> State {
    sim.computers[c]
        .vault
        .salvage(&sim.computers[c].noted, &sim.computers[c].shown)
}

/// Anybody who was a member can make an item under the id a copy would get.
/// Neither may take the place of the other in the export.
#[test]
fn attack_an_item_under_the_id_of_a_copy_loses_nothing() {
    use crate::items::TITLE;
    let item = ItemId([1; 16]);
    let mut sim = Sim::new(1, 3);
    let [b, c] = [sim.computers[1].id, sim.computers[2].id];
    let in_the_way = Op::Set {
        item: crate::fold::copy_id(item, 0),
        field: TITLE.to_owned(),
        value: Value::Text("in the way".to_owned()),
    };
    sim.apply(0, vec![title(1, "mine"), in_the_way]);
    mail(&mut sim, 1);
    mail(&mut sim, 2);
    sim.apply(2, vec![title(1, "junk")]);
    mail(&mut sim, 1);
    sim.remove(0, c);
    mail(&mut sim, 1);
    sim.remove(0, b);
    mail(&mut sim, 1);

    let out = exported(&sim, 1);
    let mut titles: Vec<&str> = out.items.values().map(|i| i.text(TITLE)).collect();
    titles.sort_unstable();
    assert_eq!(titles, ["in the way", "junk (recovered copy)", "mine"]);
}

#[test]
fn salvage_folds_exactly_the_noted_frames() {
    let mut sim = Sim::new(1, 2);
    sim.apply(1, vec![title(1, "x")]);
    let vault = &sim.computers[1].vault;
    assert!(vault.salvage(&sim.computers[1].noted, &sim.computers[1].shown) == *vault.state());
    assert!(titles(&vault.salvage(&HashSet::new(), &HashSet::new())).is_empty());
    // A computer that removed itself still exports what it wrote.
    let id = sim.computers[1].id;
    sim.remove(1, id);
    assert_eq!(export(&sim, 1), [1]);
}

/// Without a member frame only the new frames are looked at; with one, all.
#[test]
fn to_note_looks_again_at_older_frames_after_a_member_frame() {
    let mut sim = Sim::new(1, 2);
    sim.apply(0, vec![title(1, "x")]);
    let data = sim.data_frames().last().expect("a's").hash();
    let written = sim.frames.len();
    let added = sim.add(0).expect("add");
    let add: Vec<FrameHash> = sim.frames[written..].iter().map(Frame::hash).collect();
    let graph = sim.computers[added].vault.graph();
    let me = sim.computers[added].id;
    let new = |hashes: &[FrameHash]| graph.to_note(me, hashes);
    assert_eq!(new(&[]), Some(Counting::Added(vec![])));
    assert_eq!(new(&[data]), Some(Counting::Added(vec![data])));
    let Some(Counting::All(all)) = new(&add) else {
        panic!("a member frame")
    };
    assert!(all.contains(&data) && all.len() > 1);
    // Nothing is noted by a computer that is not a member.
    assert_eq!(graph.to_note(identity(70).id(), &[data]), None);
}

/// b saw the removal of c and what a saved after it, but wrote nothing since.
#[test]
fn attack_export_after_two_removals_by_the_same_computer() {
    let mut sim = Sim::new(1, 3);
    let [b, c] = [sim.computers[1].id, sim.computers[2].id];
    sim.remove(0, c);
    sim.apply(0, vec![title(1, "saved")]);
    mail(&mut sim, 1);
    assert_eq!(titles(sim.computers[1].vault.state()), [1]);
    sim.remove(0, b);
    mail(&mut sim, 1);
    assert_eq!(export(&sim, 1), [1]);
}

/// One stolen computer removes b, another, with an old date, the computer whose
/// data b was showing: it does not count any more, and is in the export.
#[test]
fn attack_export_when_another_removal_wipes_what_was_shown() {
    let mut sim = Sim::new(1, 4);
    let [a, b] = [sim.computers[0].id, sim.computers[1].id];
    sim.apply(0, vec![title(1, "saved")]);
    mail(&mut sim, 1);
    sim.remove(2, b);
    sim.remove(3, a);
    mail(&mut sim, 1);
    assert!(titles(sim.computers[1].vault.state()).is_empty());
    assert_eq!(export(&sim, 1), [1]);
}

/// A computer being restored from the file while another replaces that file is
/// neither a member nor removed, and has shown its data to itself.
#[test]
fn attack_export_after_a_cancelled_introduction() {
    let mut sim = Sim::new(1, 2);
    sim.recover(0);
    sim.apply(2, vec![title(1, "saved")]);
    sim.rotate(1, true);
    mail(&mut sim, 2);
    let restored = &sim.computers[2];
    let membership = restored.vault.graph().membership();
    assert!(!membership.removed.contains(&restored.id));
    assert_eq!(export(&sim, 2), [1]);
}

/// The paper attack: the thief removes, with an old date, whoever added b. b is
/// neither a member nor removed, and before 4.8 noted frames exported nothing.
/// With and without data of a from before the `Add`.
#[test]
fn attack_export_when_the_adder_is_removed_with_an_old_date() {
    for before in [false, true] {
        let mut sim = Sim::new(1, 2);
        let a = sim.computers[0].id;
        if before {
            sim.apply(0, vec![title(2, "before")]);
        }
        let b = sim.add(0).expect("add");
        sim.apply(b, vec![title(1, "saved")]);
        sim.remove(1, a);
        mail(&mut sim, b);
        mail(&mut sim, 0);
        let expected: &[u8] = if before { &[1, 2] } else { &[1] };
        assert_eq!(export(&sim, b), expected);
        // a showed only its own data: it never heard from b.
        assert_eq!(export(&sim, 0), if before { &[2][..] } else { &[] });
    }
}

/// The paper attack: a computer that "Take back control" let in, and the file
/// replaced elsewhere at the same time. The `Reset` stops counting and the
/// computer is out; it exports what it showed.
#[test]
fn attack_export_when_take_back_control_is_undone() {
    let mut sim = Sim::new(1, 2);
    let a = sim.computers[0].id;
    let (vault, frames) = Vault::take_back_control(
        graph_of(&sim, 0),
        &sim.secrets[0],
        sim.computers[0].vault.epoch_keys().clone(),
        identity(60),
        "new",
        &[a],
        &[],
        9,
    )
    .expect("take back control");
    let graph = copy_graph(vault.graph());
    sim.computers.push(Computer::new(identity(60), vault, None));
    sim.record(2, frames);
    sim.apply(2, vec![title(1, "new's")]);
    assert_eq!(titles(sim.computers[2].vault.state()), [1]);
    let base = graph.membership().base;
    sim.rotate(1, true);
    mail(&mut sim, 2);
    assert!(base.is_some());
    assert_eq!(sim.computers[2].vault.graph().membership().base, None);
    assert_eq!(export(&sim, 2), [1]);
}

// -- 4.6, what `keep` covers ---------------------------------------------------

/// The paper attack, first variant: a kept computer that is removed after the
/// `Reset` goes on writing as if it had not seen it. Only what the author of the
/// `Reset` had counts.
#[test]
fn attack_keep_does_not_let_a_removed_computer_write_from_before_the_reset() {
    let mut sim = Sim::new(1, 2);
    let [a, b] = [sim.computers[0].id, sim.computers[1].id];
    sim.apply(1, vec![title(1, "had")]);
    mail(&mut sim, 0);
    let (vault, frames) = Vault::take_back_control(
        graph_of(&sim, 0),
        &sim.secrets[0],
        sim.computers[0].vault.epoch_keys().clone(),
        sim.computers[0].keys.clone(),
        "a",
        &[b],
        &[a, b],
        9,
    )
    .expect("take back control");
    sim.computers[0].vault = vault;
    sim.record(0, frames);
    sim.remove(0, b);
    // b has seen neither.
    sim.apply(1, vec![title(2, "late")]);
    mail(&mut sim, 0);
    let graph = sim.computers[0].vault.graph();
    let late = sim.data_frames().last().expect("b's").hash();
    assert!(graph.contains(&late) && !graph.counts(&late));
    assert_eq!(titles(sim.computers[0].vault.state()), [1]);
}

/// Second variant: a thief with the file lets X in by a `Reset` that keeps it,
/// before the user replaces the file and removes X. What X writes from a frame
/// before the `Reset` does not count.
#[test]
fn attack_keep_of_a_file_replaced_afterwards_covers_only_what_it_had() {
    let mut sim = Sim::new(1, 2);
    let [a, x] = [sim.computers[0].id, sim.computers[1].id];
    let (_, reset) = Vault::take_back_control(
        graph_of(&sim, 0),
        &sim.secrets[0],
        sim.computers[0].vault.epoch_keys().clone(),
        sim.computers[0].keys.clone(),
        "a",
        &[x],
        &[x],
        9,
    )
    .expect("take back control");
    mail(&mut sim, 0);
    let written: Vec<FrameHash> = reset.iter().map(Frame::hash).collect();
    sim.computers[0].vault.receive(reset.clone());
    sim.computers[0].note(&written);
    sim.frames.extend(reset);
    sim.rotate(0, true);
    sim.remove(0, x);
    sim.apply(1, vec![title(2, "late")]);
    mail(&mut sim, 0);
    let graph = sim.computers[0].vault.graph();
    let late = sim.data_frames().last().expect("x's").hash();
    assert!(graph.membership().base.is_some() && graph.membership().removed.contains(&x));
    assert!(graph.contains(&late) && !graph.counts(&late));
    assert!(graph.membership().is_member(&a));
}

/// A thief's computer makes a newer file, so the user's is no longer the current
/// one, and leaves more heads than one frame names. The user's file still resets:
/// its merge frames may not rest on being current.
#[test]
fn attack_many_heads_do_not_stop_an_older_file_from_taking_back_control() {
    let mut sim = Sim::new(1, 2);
    sim.rotate(1, false);
    mail(&mut sim, 0);
    let flood = siblings(&sim, 1, MAX_PARENTS + 6);
    sim.computers[0].vault.receive(flood.clone());
    let own = sim.computers[0].id;
    // Once as a member, once as a removed computer under a new identity.
    for removed in [false, true] {
        if removed {
            sim.remove(1, own);
            mail(&mut sim, 0);
        }
        let c0 = &sim.computers[0];
        let device = if removed {
            identity(60)
        } else {
            c0.keys.clone()
        };
        let (vault, _) = Vault::take_back_control(
            graph_of(&sim, 0),
            &sim.secrets[0],
            c0.vault.epoch_keys().clone(),
            device.clone(),
            "a",
            &[],
            &[],
            99,
        )
        .expect("take back control");
        let membership = vault.graph().membership();
        assert_eq!(
            membership.members.keys().collect::<Vec<_>>(),
            [&device.id()]
        );
        assert_eq!(membership.removed.contains(&own), removed);
        assert!(flood.iter().all(|f| vault.graph().contains(&f.hash())));
    }
}

/// `count` data frames by computer `c`, side by side on its one head.
fn siblings(sim: &Sim, c: usize, count: usize) -> Vec<Frame> {
    let computer = &sim.computers[c];
    let graph = computer.vault.graph();
    let parent = *graph.heads().first().expect("a head");
    let depth = graph.get(&parent).expect("it").header().depth + 1;
    let membership = graph.membership();
    let key = usable_epoch(membership, computer.vault.epoch_keys()).expect("an epoch key");
    let frame = |n: usize| {
        let header = Header {
            version: VERSION,
            vault_id: graph.vault_id(),
            kind: FrameKind::Data,
            author: computer.id,
            parents: vec![parent],
            depth,
            epoch: Some(key.id()),
            created_ms: 1000 + n as u64,
        };
        Frame::sign_data(header, &ops::encode(&[]), &key, &computer.keys).expect("frame")
    };
    (0..count).map(frame).collect()
}

/// The file signing a `Reset` stands on a computer the `Reset` leaves out, so it
/// is not current afterwards. With more older keys than one frame takes, the rest
/// must not go into frames that file signs.
#[test]
fn attack_many_epochs_do_not_stop_a_file_that_the_reset_retires() {
    let mut sim = Sim::new(1, 2);
    sim.rotate(1, false);
    mail(&mut sim, 0);
    let (now, own) = (50, sim.computers[0].id);
    let vault = &mut sim.computers[1].vault;
    let mut flood = Vec::new();
    for _ in 0..SEALED_PER_FRAME + 10 {
        let mut draft = Draft::new(&vault.graph, &vault.device, now).expect("draft");
        // Sealed to the file and not to the other computer.
        let mut to = audience(vault.graph.membership());
        to.retain(|(who, _)| *who != own);
        let (key, sealed) = new_epoch(&to, None).expect("epoch");
        let op = MemberOp::Epoch {
            epoch: key.id(),
            sealed,
        };
        draft.member(&op, &vault.device).expect("sign");
        flood.extend(draft.commit(&mut vault.graph).expect("commit"));
        vault.epochs.insert(key.id(), key);
    }
    let mut graph = graph_of(&sim, 0);
    receive_into(&mut graph, flood);
    let (vault, _) = Vault::take_back_control(
        graph,
        &sim.secrets[1],
        BTreeMap::new(),
        sim.computers[0].keys.clone(),
        "a",
        &[],
        &[],
        99,
    )
    .expect("take back control");
    assert!(vault.graph().membership().is_member(&own));
    assert!(vault.graph().membership().recovery_lost());
}

/// More concurrent member frames than a frame has parents, all deeper than the
/// rotation that made the user's file current: the merge frames still build on
/// that rotation first, or the file could not restore.
#[test]
fn attack_many_member_branches_do_not_stop_the_current_file_from_restoring() {
    let mut sim = Sim::new(1, 2);
    let stale = graph_of(&sim, 1);
    sim.rotate(0, true);
    sim.apply(1, vec![title(1, "deeper")]);
    sim.apply(1, vec![title(1, "deeper still")]);
    let thief = &sim.computers[1];
    let head = *thief.vault.graph().heads().first().expect("a head");
    let depth = thief.vault.graph().get(&head).expect("it").header().depth + 1;
    let branches = (0..MAX_PARENTS as u64 + 6).map(|n| {
        let header = Header {
            version: VERSION,
            vault_id: stale.vault_id(),
            kind: FrameKind::Member,
            author: thief.id,
            parents: vec![head],
            depth,
            epoch: None,
            created_ms: 1000 + n,
        };
        let op = MemberOp::Add {
            device: identity(80 + n as u32).pubs(),
            sealed: Vec::new(),
        };
        Frame::sign_member(header, &op.encode(), &thief.keys).expect("frame")
    });
    let branches: Vec<Frame> = branches.collect();
    let mut frames = sim.frames.clone();
    frames.extend(branches);
    let mut graph = stale;
    let received = receive_into(&mut graph, frames);
    assert!(received.rejected.is_empty() && received.waiting.is_empty());
    let (vault, _) =
        Vault::recover(graph, &sim.secrets[1], identity(60), "new", 99).expect("recover");
    assert!(vault.graph().membership().is_member(&identity(60).id()));
}
