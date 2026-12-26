use proptest::prelude::*;

use super::*;
use crate::crypto::{KdfParams, Key};
use crate::items::{SsoProvider, SsoSignIn};

const ITEM: ItemId = ItemId([1; 16]);
const FOLDER: FolderId = FolderId([2; 16]);

/// A data plaintext from raw (type, payload) pairs.
fn list(ops: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = vec![ops.len() as u8];
    for (kind, payload) in ops {
        out.extend(kind.to_le_bytes());
        out.push(payload.len() as u8);
        out.extend_from_slice(payload);
    }
    out
}

fn set(value: Value) -> Op {
    Op::Set {
        item: ITEM,
        field: "f".into(),
        value,
    }
}

fn values() -> Vec<Value> {
    vec![
        Value::Empty,
        Value::Text("title".into()),
        Value::Secret(Secret::new("hunter2")),
        Value::UrlList(vec!["https://a.example".into(), String::new()]),
        Value::Note(Secret::new("a\nnote \u{e9}")),
        Value::SsoList(vec![SsoSignIn {
            provider: SsoProvider::Github,
            account: "me".into(),
        }]),
        Value::Unknown {
            kind: 900,
            bytes: vec![0, 255, 3],
        },
    ]
}

fn every_op() -> Vec<Op> {
    let record = PasswordRecord {
        salt: [3; 16],
        params: KdfParams::DEFAULT,
        password_key: Key::from_bytes([4; 32]),
    };
    let mut ops: Vec<Op> = values().into_iter().map(set).collect();
    ops.extend([
        Op::Trash { item: ITEM },
        Op::Restore { item: ITEM },
        Op::Purge { item: ITEM },
        Op::FolderSet {
            folder: FOLDER,
            name: "Work".into(),
        },
        Op::FolderTrash { folder: FOLDER },
        Op::VaultSet {
            key: "name".into(),
            value: Value::Text("Mine".into()),
        },
        Op::PasswordSet(record),
        Op::Unknown {
            kind: 4000,
            bytes: vec![9; 200],
        },
    ]);
    ops
}

#[test]
fn every_operation_survives_a_round_trip() {
    let ops = every_op();
    let bytes = encode(&ops);
    let back = decode(&bytes).unwrap();
    assert_eq!(back.len(), ops.len());
    // `Op` has no equality, so compare what was read back field by field.
    for (op, original) in back.iter().zip(&ops) {
        match (op, original) {
            (
                Op::Set { item, field, value },
                Op::Set {
                    item: i,
                    field: f,
                    value: v,
                },
            ) => assert_eq!((item, field, value), (i, f, v)),
            (Op::Trash { item }, Op::Trash { item: i })
            | (Op::Restore { item }, Op::Restore { item: i })
            | (Op::Purge { item }, Op::Purge { item: i }) => assert_eq!(item, i),
            (Op::FolderSet { folder, name }, Op::FolderSet { folder: f, name: n }) => {
                assert_eq!((folder, name), (f, n))
            }
            (Op::FolderTrash { folder }, Op::FolderTrash { folder: f }) => assert_eq!(folder, f),
            (Op::VaultSet { key, value }, Op::VaultSet { key: k, value: v }) => {
                assert_eq!((key, value), (k, v))
            }
            (Op::PasswordSet(record), Op::PasswordSet(r)) => {
                assert_eq!((record.salt, record.params), (r.salt, r.params));
                assert_eq!(record.password_key.expose(), r.password_key.expose());
            }
            (Op::Unknown { kind, bytes }, Op::Unknown { kind: k, bytes: b }) => {
                assert_eq!((kind, bytes), (k, b))
            }
            _ => panic!("an operation changed its type"),
        }
    }
    assert_eq!(*encode(&back), *bytes);
}

#[test]
fn layout_is_count_then_type_length_payload() {
    let ops = [Op::Trash { item: ITEM }, set(Value::Text("hi".into()))];
    let trash: &[u8] = &[1; 16];
    // item, field (length prefixed), value (length prefixed: u16 kind, bytes).
    let write = [&[1u8; 16][..], &[1, b'f'], &[4, 1, 0, b'h', b'i']].concat();
    assert_eq!(*encode(&ops), list(&[(2, trash), (1, &write)]));
    assert_eq!(*encode(&[]), vec![0]);
}

#[test]
fn unknown_types_round_trip_byte_for_byte() {
    let bytes = list(&[(0, b""), (9, b"future"), (u16::MAX, &[0x80; 3])]);
    let ops = decode(&bytes).unwrap();
    assert!(ops.iter().all(|op| matches!(op, Op::Unknown { .. })));
    assert_eq!(*encode(&ops), bytes);
}

#[test]
fn a_known_type_with_an_unparsable_payload_is_kept() {
    let extended_trash = [1u8; 17];
    for kind in 1..=8u16 {
        // Too short for every type, and a Trash with a field a newer app added.
        for payload in [&b"\x01"[..], &extended_trash] {
            if payload.len() == 17 && !(2..=4).contains(&kind) && kind != 6 {
                continue;
            }
            let bytes = list(&[(kind, payload)]);
            let ops = decode(&bytes).unwrap();
            assert!(
                matches!(&ops[..], [Op::Unknown { kind: k, .. }] if *k == kind),
                "type {kind}"
            );
            assert_eq!(*encode(&ops), bytes);
        }
    }
}

#[test]
fn unknown_and_unparsable_value_kinds_are_kept() {
    for (kind, data) in [
        (900u16, &b"later"[..]),
        (EMPTY, b"x"),
        (TEXT, b"\xff"),
        (SECRET, b"\xc3"),
        (URL_LIST, b"\x05"),
        (NOTE, b"\x80"),
        // One entry with a provider this version does not have.
        (SSO_LIST, b"\x01\x63\x00"),
    ] {
        let value = [&kind.to_le_bytes()[..], data].concat();
        let payload = [&[1u8; 16][..], &[1, b'f', value.len() as u8], &value].concat();
        let bytes = list(&[(SET, &payload)]);
        let ops = decode(&bytes).unwrap();
        let [
            Op::Set {
                value: Value::Unknown { kind: k, bytes: b },
                ..
            },
        ] = &ops[..]
        else {
            panic!("kind {kind} was not kept as unknown");
        };
        assert_eq!((*k, b.as_slice()), (kind, data));
        assert_eq!(*encode(&ops), bytes);
    }
}

#[test]
fn only_broken_framing_is_an_error() {
    let good = list(&[(TRASH, &[1; 16])]);
    for len in 0..good.len() {
        assert!(decode(&good[..len]).is_err(), "truncated to {len}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(decode(&trailing).is_err());
    // A huge count must not be believed.
    assert!(decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err());
    // A huge operation length.
    assert!(decode(&[1, 2, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0]).is_err());
}

#[test]
fn long_lists_and_payloads_use_longer_varints() {
    let ops: Vec<Op> = (0..200)
        .map(|_| set(Value::Text("x".repeat(20_000))))
        .collect();
    let bytes = encode(&ops);
    assert_eq!(bytes[..2], [0xc8, 0x01]);
    assert_eq!(decode(&bytes).unwrap().len(), 200);
}

#[test]
fn debug_output_hides_secrets() {
    let secrets = [
        Value::Secret(Secret::new("hunter2")),
        Value::Note(Secret::new("hunter2")),
        Value::Unknown {
            kind: 9,
            bytes: b"hunter2".to_vec(),
        },
    ];
    for value in secrets {
        let printed = format!("{value:?}");
        assert!(
            !printed.contains("hunter2") && !printed.contains("104"),
            "{printed}"
        );
    }
}

proptest! {
    #[test]
    fn decode_never_panics_and_what_it_accepts_is_stable(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        kind in 1..=8u16,
        payload in proptest::collection::vec(any::<u8>(), 0..100),
    ) {
        for input in [bytes, list(&[(kind, &payload)])] {
            if let Ok(ops) = decode(&input) {
                let once = encode(&ops);
                prop_assert_eq!(&*encode(&decode(&once).unwrap()), &*once);
            }
        }
    }
}

/// Round trips cannot notice a renumbered type or a reordered payload, so every
/// layout of DESIGN section 5 is written out by hand here.
#[test]
fn every_type_number_value_kind_and_payload_layout_is_fixed() {
    let item = &[1u8; 16][..];
    let folder = &[2u8; 16][..];
    let set_bytes = |value: &[u8]| [item, &[1, b'f', value.len() as u8], value].concat();
    let cases: Vec<(Op, u16, Vec<u8>)> = vec![
        (set(Value::Empty), 1, set_bytes(&[0, 0])),
        (set(Value::Text("t".into())), 1, set_bytes(&[1, 0, b't'])),
        (
            set(Value::Secret(Secret::new("s"))),
            1,
            set_bytes(&[2, 0, b's']),
        ),
        (
            set(Value::UrlList(vec!["u".into()])),
            1,
            set_bytes(&[3, 0, 1, 1, b'u']),
        ),
        (
            set(Value::Note(Secret::new("n"))),
            1,
            set_bytes(&[4, 0, b'n']),
        ),
        (
            set(Value::SsoList(vec![SsoSignIn {
                provider: SsoProvider::Apple,
                account: "a".into(),
            }])),
            1,
            set_bytes(&[5, 0, 1, 2, 1, b'a']),
        ),
        (Op::Trash { item: ITEM }, 2, item.to_vec()),
        (Op::Restore { item: ITEM }, 3, item.to_vec()),
        (Op::Purge { item: ITEM }, 4, item.to_vec()),
        (
            Op::FolderSet {
                folder: FOLDER,
                name: "W".into(),
            },
            5,
            [folder, &[1, b'W']].concat(),
        ),
        (Op::FolderTrash { folder: FOLDER }, 6, folder.to_vec()),
        (
            Op::VaultSet {
                key: "k".into(),
                value: Value::Text("v".into()),
            },
            7,
            vec![1, b'k', 3, 1, 0, b'v'],
        ),
        (
            Op::PasswordSet(PasswordRecord {
                salt: [3; 16],
                params: KdfParams::DEFAULT,
                password_key: Key::from_bytes([4; 32]),
            }),
            8,
            // salt, varint 262144, passes, lanes, key.
            [&[3u8; 16][..], &[0x80, 0x80, 0x10, 3, 4], &[4; 32]].concat(),
        ),
    ];
    for (op, kind, payload) in cases {
        let expected = list(&[(kind, &payload)]);
        assert_eq!(*encode(&[op]), expected, "type {kind}");
        let back = decode(&expected).unwrap();
        assert!(!matches!(back[..], [Op::Unknown { .. }]), "type {kind}");
        assert_eq!(*encode(&back), expected, "type {kind}");
    }
}
