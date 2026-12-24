//! What the vault writes, and what it refuses.

use super::*;
use crate::ids::ItemId;
use crate::items::{NOTES, TITLE};
use crate::member::MemberOp;
use crate::ops::Secret;
use crate::testkit::{Sim, copy_graph, identity, password, recovery_secret};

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
        Vault::take_back_control(graph_of(&sim, 0), secret, known, identity(0), "a", &[], 9).err()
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
        Vault::take_back_control(graph_of(&sim, 0), old, known, identity(0), "a", &[], 9).err(),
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
        9,
    )
    .expect("take back control");
    let membership = vault.graph().membership();
    assert_eq!(membership.base, Some(frames[0].hash()));
    assert_eq!(membership.members.len(), 2);
    assert_eq!(membership.removed.len(), 1);
    // The old file is current again and can read everything.
    assert_eq!(
        membership.current_recovery().id(),
        sim.secrets[0].keys().id()
    );
    let (recovered, _) = Vault::recover(
        copy_graph(vault.graph()),
        &sim.secrets[0],
        identity(50),
        "n",
        10,
    )
    .expect("recover");
    assert_eq!(recovered.unreadable(), 0);
    assert_eq!(
        recovered.state().items[&ItemId([1; 16])].text(TITLE),
        "new epoch"
    );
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
fn recovery_still_works_after_removals_that_void_what_the_file_adds() {
    let mut sim = Sim::new(1, 3);
    let [second, third] = [sim.computers[1].id, sim.computers[2].id];
    // The file adds a fourth computer, which removes the third, while the third
    // removes the second and replaces the file. Nothing settles who came first.
    sim.recover(0);
    sim.remove(2, second);
    sim.rotate(2, false);
    sim.remove(3, third);
    sim.full_exchange();
    let secret = sim.current_secret(0).expect("current").clone();
    assert_eq!(secret.keys().id(), sim.secrets[0].keys().id());

    let (vault, _) =
        Vault::recover(graph_of(&sim, 0), &secret, identity(50), "n", 9).expect("recover");
    assert!(vault.graph().membership().is_member(&identity(50).id()));
    assert!(vault.graph().membership().base.is_some());
}

#[test]
fn a_reset_the_log_would_ignore_is_refused() {
    let mut sim = Sim::new(1, 2);
    let rotate = |sim: &mut Sim, c: usize, new: u32, old: Option<u32>| {
        let old = old.map(recovery_secret);
        let frames = sim.computers[c]
            .vault
            .rotate_recovery(&recovery_secret(new), old.as_ref(), 9)
            .expect("rotate");
        sim.record(c, frames);
    };
    // One computer retires the first file; the other, not knowing, replaces it
    // and then retires it too, together with the replacement.
    rotate(&mut sim, 0, 3, Some(0));
    sim.apply(1, vec![title(1, "deeper")]);
    rotate(&mut sim, 1, 1, None);
    rotate(&mut sim, 1, 2, Some(0));
    sim.full_exchange();

    let reset = |n: u32| {
        let known = sim.computers[0].vault.epoch_keys().clone();
        let secret = recovery_secret(n);
        Vault::take_back_control(graph_of(&sim, 0), &secret, known, identity(0), "a", &[], 9).err()
    };
    assert_eq!(reset(1), Some(VaultError::RecoveryReplaced));
    assert_eq!(reset(2), None);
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
        9,
    )
    .expect("take back control");
    assert_eq!(vault.unreadable(), 0);
    assert_eq!(vault.state().items.len(), 1);
}
