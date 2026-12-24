//! The performance budget of plan 6.4: 20,000 frames load, decrypt and fold in
//! under 500 ms. Builds a vault of 2,000 items written by 3 computers and times
//! opening it.
//!
//! `cargo run --release -p voult-core --example budget`; exits 1 over budget.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use voult_core::crypto::{DeviceKeys, KdfParams, Key, PasswordRecord, Principal, RecoverySecret};
use voult_core::fold::{Opened, State};
use voult_core::frame::{Frame, FrameKind, Header, VERSION};
use voult_core::graph::Graph;
use voult_core::ops::{self, Op, Secret, Value};
use voult_core::vault::Vault;
use voult_core::{FrameHash, ItemId};

const FRAMES: usize = 20_000;
const ITEMS: usize = 2_000;
const BUDGET: Duration = Duration::from_millis(500);
/// Frames between two exchanges among the computers.
const SYNC_EVERY: usize = 30;

fn item(n: usize) -> ItemId {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&(n as u64).to_le_bytes());
    ItemId(id)
}

fn set(n: usize, field: &str, value: Value) -> Op {
    Op::Set {
        item: item(n),
        field: field.to_owned(),
        value,
    }
}

/// An item when `i` is new, otherwise an edit of one.
fn operations(i: usize) -> Vec<Op> {
    let secret = |s: String| Value::Secret(Secret::new(s));
    if i < ITEMS {
        return vec![
            set(i, "type", Value::Text("login".to_owned())),
            set(i, "title", Value::Text(format!("Item {i}"))),
            set(i, "username", Value::Text(format!("user{i}@example.com"))),
            set(i, "password", secret(format!("password-{i}-abcdefgh"))),
            set(
                i,
                "urls",
                Value::UrlList(vec![format!("https://site{i}.example.com")]),
            ),
        ];
    }
    // Spread over the items, the same for every run.
    let n = i.wrapping_mul(7919) % ITEMS;
    match i % 20 {
        0 => vec![Op::Trash { item: item(n) }],
        1 => vec![Op::Restore { item: item(n) }],
        2..8 => vec![set(n, "password", secret(format!("changed-{i}")))],
        _ => vec![set(n, "title", Value::Text(format!("Item {n} v{i}")))],
    }
}

struct Built {
    frames: Vec<Vec<u8>>,
    device: DeviceKeys,
}

fn build() -> Built {
    let device = DeviceKeys::generate();
    let others = [DeviceKeys::generate(), DeviceKeys::generate()];
    let password = PasswordRecord {
        salt: [0; 16],
        params: KdfParams::DEFAULT,
        password_key: Key::random(),
    };
    let recovery = RecoverySecret::generate();
    let (mut vault, mut frames) =
        Vault::create("Budget", "one", password, &recovery, device.clone(), 1).expect("create");
    for other in &others {
        frames.extend(vault.add_device(other.pubs(), "more", 2).expect("add"));
    }
    let epoch = vault
        .epoch_keys()
        .values()
        .next()
        .expect("the first epoch")
        .clone();
    let writers = [&device, &others[0], &others[1]];
    let start: Vec<(FrameHash, u64)> = vault
        .graph()
        .heads()
        .iter()
        .map(|h| (*h, vault.graph().get(h).expect("head").header().depth))
        .collect();
    // Each computer's own head, and the depth it is at.
    let mut heads = [start[0]; 3];

    for i in 0..FRAMES - frames.len() {
        let c = i % writers.len();
        // Now and then a computer has received what the others wrote.
        let mut parents = vec![heads[c]];
        if i % SYNC_EVERY < writers.len() {
            parents = heads.to_vec();
        }
        parents.sort();
        parents.dedup();
        let depth = 1 + parents.iter().map(|p| p.1).max().expect("a parent");
        let header = Header {
            version: VERSION,
            vault_id: vault.id(),
            kind: FrameKind::Data,
            author: writers[c].id(),
            parents: parents.iter().map(|p| p.0).collect(),
            depth,
            epoch: Some(epoch.id()),
            created_ms: 3 + i as u64,
        };
        let plain = ops::encode(&operations(i));
        let frame = Frame::sign_data(header, &plain, &epoch, writers[c]).expect("sign");
        heads[c] = (frame.hash(), depth);
        frames.push(frame);
    }
    Built {
        frames: frames.into_iter().map(Frame::into_bytes).collect(),
        device,
    }
}

fn main() -> ExitCode {
    let built = build();
    let bytes: usize = built.frames.iter().map(Vec::len).sum();
    println!(
        "{} frames, {:.1} MiB, {ITEMS} items",
        built.frames.len(),
        bytes as f64 / (1024.0 * 1024.0)
    );
    // The epoch keys, opened outside the timings (a handful of HPKE opens).
    let keys = {
        let mut frames = built
            .frames
            .iter()
            .take(8)
            .map(|b| Frame::parse(b.clone()).expect("parse"));
        let genesis = frames.next().expect("genesis");
        let (graph, _) = Graph::load(genesis, frames.collect()).expect("load");
        Vault::open(graph, built.device.clone())
            .epoch_keys()
            .clone()
    };

    let start = Instant::now();
    let mut frames = built
        .frames
        .into_iter()
        .map(|b| Frame::parse(b).expect("parse"));
    let genesis = frames.next().expect("genesis");
    let (graph, rejected) = Graph::load(genesis, frames.collect()).expect("load");
    let load = start.elapsed();
    assert!(rejected.is_empty(), "{} frames rejected", rejected.len());

    let start = Instant::now();
    let mut opened = Opened::default();
    opened.update(&graph, &keys);
    let decrypt = start.elapsed();

    let start = Instant::now();
    let state = State::fold(&graph, &opened);
    let fold = start.elapsed();
    assert_eq!(state.items.len(), ITEMS);

    let total = load + decrypt + fold;
    println!("load    {load:>10.1?}");
    println!("decrypt {decrypt:>10.1?}");
    println!("fold    {fold:>10.1?}");
    println!("total   {total:>10.1?}  (budget {BUDGET:?})");
    if total < BUDGET {
        ExitCode::SUCCESS
    } else {
        eprintln!("over budget");
        ExitCode::FAILURE
    }
}
