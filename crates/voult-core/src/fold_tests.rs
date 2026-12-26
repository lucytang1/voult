//! Every row of plan 6.3 and the rules of `DESIGN.md` section 6, on real vaults.

use super::*;
use crate::items::{TITLE, USERNAME};
use crate::ops::Secret;
use crate::testkit::{Mix, Sim, copy_graph, password};

fn pair() -> Sim {
    Sim::new(1, 2)
}

fn item() -> ItemId {
    ItemId([9; 16])
}

fn folder() -> FolderId {
    FolderId([7; 16])
}

fn set(field: &str, text: &str) -> Op {
    let value = match field {
        PASSWORD => Value::Secret(Secret::new(text)),
        _ => Value::Text(text.to_owned()),
    };
    Op::Set {
        item: item(),
        field: field.to_owned(),
        value,
    }
}

fn state(sim: &Sim, c: usize) -> &State {
    sim.computers[c].vault.state()
}

/// Exchanges everything and returns the state, which both computers must share.
fn merged(sim: &mut Sim) -> State {
    sim.full_exchange();
    assert!(state(sim, 0) == state(sim, 1), "computers disagree");
    state(sim, 0).clone()
}

fn text(state: &State, field: &str) -> String {
    state.items[&item()].text(field).to_owned()
}

#[test]
fn different_fields_changed_at_the_same_time_are_both_kept() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "t")]);
    sim.full_exchange();
    sim.apply(0, vec![set(TITLE, "from a")]);
    sim.apply(1, vec![set(USERNAME, "from b")]);
    let state = merged(&mut sim);
    assert_eq!(text(&state, TITLE), "from a");
    assert_eq!(text(&state, USERNAME), "from b");
    assert!(state.items[&item()].fields[USERNAME].rivals.is_empty());
}

#[test]
fn same_field_greater_depth_wins_and_the_loser_stays_in_history() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "start")]);
    sim.full_exchange();
    sim.apply(0, vec![set(USERNAME, "deeper")]);
    sim.apply(0, vec![set(TITLE, "from a")]);
    sim.apply(1, vec![set(TITLE, "from b")]);
    let state = merged(&mut sim);
    let title = &state.items[&item()].fields[TITLE];
    let history: Vec<&Value> = title.writes.iter().map(|w| &w.value).collect();
    let as_text = |t: &str| Value::Text(t.to_owned());
    assert_eq!(
        history,
        [&as_text("from a"), &as_text("from b"), &as_text("start")]
    );
    assert_eq!(title.rivals, [1]);
}

#[test]
fn same_field_at_equal_depth_greater_frame_hash_wins() {
    for seed in 0..8 {
        let mut sim = Sim::new(seed, 2);
        sim.apply(0, vec![set(TITLE, "from a")]);
        sim.apply(1, vec![set(TITLE, "from b")]);
        let state = merged(&mut sim);
        let writes = &state.items[&item()].fields[TITLE].writes;
        assert!(writes[0].frame > writes[1].frame);
    }
}

#[test]
fn password_changed_at_the_same_time_is_flagged_until_the_next_write() {
    let mut sim = pair();
    sim.apply(0, vec![set(PASSWORD, "start")]);
    sim.full_exchange();
    sim.apply(0, vec![set(PASSWORD, "from a")]);
    sim.apply(1, vec![set(PASSWORD, "from b")]);
    let state = merged(&mut sim);
    assert!(state.items[&item()].two_versions);
    assert_eq!(state.items[&item()].fields[PASSWORD].rivals, [1]);

    sim.apply(1, vec![set(PASSWORD, "settled")]);
    let state = merged(&mut sim);
    assert!(!state.items[&item()].two_versions);
    assert_eq!(text(&state, PASSWORD), "settled");
}

#[test]
fn the_same_password_set_on_both_sides_is_not_two_versions() {
    let mut sim = pair();
    sim.apply(0, vec![set(PASSWORD, "same")]);
    sim.apply(1, vec![set(PASSWORD, "same")]);
    assert!(!merged(&mut sim).items[&item()].two_versions);
}

#[test]
fn an_edit_concurrent_with_trash_brings_the_item_back() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "start")]);
    sim.full_exchange();
    sim.apply(0, vec![Op::Trash { item: item() }]);
    assert!(state(&sim, 0).items[&item()].trashed);
    sim.apply(1, vec![set(USERNAME, "edited")]);
    let back = merged(&mut sim);
    assert!(!back.items[&item()].trashed);

    // A trash that has seen every write sticks.
    sim.apply(1, vec![Op::Trash { item: item() }]);
    assert!(merged(&mut sim).items[&item()].trashed);
    sim.apply(0, vec![Op::Restore { item: item() }]);
    assert!(!merged(&mut sim).items[&item()].trashed);
}

#[test]
fn one_concurrent_write_a_trash_has_not_seen_keeps_the_item() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "a"), Op::Trash { item: item() }]);
    sim.apply(1, vec![set(TITLE, "b")]);
    assert!(!merged(&mut sim).items[&item()].trashed);
}

#[test]
fn writes_covered_by_different_trashes_are_all_trashed() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "start")]);
    sim.full_exchange();
    sim.apply(0, vec![set(TITLE, "a"), Op::Trash { item: item() }]);
    sim.apply(1, vec![set(TITLE, "b"), Op::Trash { item: item() }]);
    assert!(merged(&mut sim).items[&item()].trashed);
}

#[test]
fn purge_follows_the_same_rule_as_trash() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "start")]);
    sim.full_exchange();
    sim.apply(0, vec![Op::Purge { item: item() }]);
    assert!(!state(&sim, 0).items.contains_key(&item()));
    sim.apply(1, vec![set(USERNAME, "edited")]);
    let back = merged(&mut sim);
    assert_eq!(text(&back, USERNAME), "edited");

    sim.apply(0, vec![Op::Purge { item: item() }]);
    assert!(!merged(&mut sim).items.contains_key(&item()));
}

#[test]
fn the_same_login_saved_twice_keeps_both() {
    let mut sim = pair();
    let save = |id: u8| Op::Set {
        item: ItemId([id; 16]),
        field: TITLE.to_owned(),
        value: Value::Text("Example".to_owned()),
    };
    sim.apply(0, vec![save(1)]);
    sim.apply(1, vec![save(2)]);
    assert_eq!(merged(&mut sim).items.len(), 2);
}

#[test]
fn an_item_moved_into_a_deleted_folder_survives_as_unfiled() {
    let mut sim = pair();
    let name = Op::FolderSet {
        folder: folder(),
        name: "Work".to_owned(),
    };
    let moved = ItemId([3; 16]);
    let into = |item| Op::Set {
        item,
        field: FOLDER.to_owned(),
        value: Value::Text(folder().to_string()),
    };
    sim.apply(
        0,
        vec![
            name,
            into(item()),
            Op::Set {
                item: moved,
                field: TITLE.to_owned(),
                value: Value::Text("moved".to_owned()),
            },
        ],
    );
    sim.full_exchange();
    assert_eq!(
        state(&sim, 0).folder_of(&state(&sim, 0).items[&item()]),
        Some(folder())
    );

    sim.apply(
        0,
        vec![
            Op::FolderTrash { folder: folder() },
            Op::Trash { item: item() },
        ],
    );
    sim.apply(1, vec![into(moved)]);
    let state = merged(&mut sim);
    assert!(!state.folders.contains_key(&folder()));
    assert!(state.items[&item()].trashed);
    assert!(!state.items[&moved].trashed);
    assert_eq!(state.folder_of(&state.items[&moved]), None);
}

#[test]
fn a_folder_renamed_while_deleted_comes_back() {
    let mut sim = pair();
    let name = |n: &str| Op::FolderSet {
        folder: folder(),
        name: n.to_owned(),
    };
    sim.apply(0, vec![name("Work")]);
    sim.full_exchange();
    sim.apply(0, vec![Op::FolderTrash { folder: folder() }]);
    sim.apply(1, vec![name("Office")]);
    assert_eq!(merged(&mut sim).folders[&folder()], "Office");
}

#[test]
fn a_later_operation_in_one_frame_supersedes_an_earlier_one() {
    let mut sim = pair();
    sim.apply(0, vec![set(PASSWORD, "one"), set(PASSWORD, "two")]);
    let state = merged(&mut sim);
    let password = &state.items[&item()].fields[PASSWORD];
    assert_eq!(password.writes.len(), 2);
    assert!(password.rivals.is_empty());
    assert_eq!(text(&state, PASSWORD), "two");

    sim.apply(0, vec![Op::Trash { item: item() }, set(TITLE, "after")]);
    assert!(!merged(&mut sim).items[&item()].trashed);
}

#[test]
fn an_item_without_any_set_does_not_exist() {
    let mut sim = pair();
    sim.apply(
        0,
        vec![Op::Restore { item: item() }, Op::Trash { item: item() }],
    );
    assert!(!merged(&mut sim).items.contains_key(&item()));
}

#[test]
fn times_come_from_the_frames() {
    let mut sim = pair();
    sim.apply(0, vec![set(TITLE, "a")]);
    let created = state(&sim, 0).items[&item()].created_ms;
    sim.apply(0, vec![set(USERNAME, "b")]);
    let item = &state(&sim, 0).items[&item()];
    assert_eq!(item.created_ms, created);
    assert_eq!(item.modified_ms, item.fields[USERNAME].writes[0].created_ms);
    assert!(item.modified_ms > created);
}

#[test]
fn settings_and_password_record_take_the_winning_write() {
    let mut sim = pair();
    sim.apply(0, vec![Op::PasswordSet(password(1))]);
    let state = merged(&mut sim);
    let (frame, record) = state.password.expect("password record");
    assert_eq!(record.salt, password(1).salt);
    assert_eq!(frame, sim.frames.last().expect("frames").hash());
    assert_eq!(state.settings["name"], Value::Text("Test".to_owned()));
}

#[test]
fn data_from_a_removed_computer_does_not_take_part() {
    let mut sim = pair();
    let other = sim.computers[1].id;
    sim.remove(0, other);
    sim.apply(1, vec![set(TITLE, "unseen")]);
    sim.full_exchange();
    assert!(!state(&sim, 0).items.contains_key(&item()));
    assert!(state(&sim, 0) == state(&sim, 1));
}

#[test]
fn equal_frame_sets_give_equal_states_whatever_order_they_arrived_in() {
    for seed in 0..5 {
        let mut sim = Sim::new(seed, 3);
        sim.run(30, Mix::Edits);
        sim.full_exchange();
        let vault = &sim.computers[0].vault;
        let graph = copy_graph(vault.graph());
        let mut opened = Opened::default();
        opened.update(&graph, vault.epoch_keys());
        let folded = State::fold(&graph, &opened);
        for computer in &sim.computers {
            assert!(computer.vault.state() == &folded, "seed {seed}");
        }
    }
}

/// Known answers from `tests/vectors.py`: two computers must name a copy alike.
#[test]
fn copy_ids_match_the_vectors() {
    let id = |n| hex::encode(copy_id(item(), n).0);
    assert_eq!(id(0), "da7be419f54a23a5fe5d2f1e9313c2a9");
    assert_eq!(id(258), "1b0a5b271b4324894558631ab9126909");
}
