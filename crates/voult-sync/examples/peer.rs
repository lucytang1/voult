//! One computer on the local network, for `scripts/test-lan/test_sync.py`.
//!
//!     peer init LOG                write a vault of two computers
//!     peer run N LOG CONTROL       be computer N (0 or 1) of it
//!
//! `run` uses the system's interfaces and obeys lines appended to CONTROL:
//! `edit`, `on`, `off`. It prints `state frames=F nearby=K digest=D` whenever
//! one of them changes.

use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::watch;
use voult_core::frame::Frame;
use voult_core::graph::Graph;
use voult_core::ops::{Op, Value};
use voult_core::testkit::{Sim, identity};
use voult_core::vault::Vault;
use voult_core::{ItemId, pack};
use voult_sync::lan::{self, Lan};
use voult_sync::{Log, Own, Peers, Received};

#[path = "../src/exchange/testlog.rs"]
mod testlog;
use testlog::MemLog;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    logger::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["init", path] => {
            let sim = Sim::new(1, 2);
            let packs = MemLog::of(&sim, 0).packs();
            std::fs::write(path, packs.concat())?;
            Ok(())
        }
        ["run", n, log, control] => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(run(n.parse()?, log, control))
        }
        _ => Err("usage: peer init LOG | peer run N LOG CONTROL".into()),
    }
}

fn load(n: u32, path: &str) -> Result<MemLog, Box<dyn std::error::Error>> {
    let mut frames = pack::decode(&std::fs::read(path)?)?
        .into_iter()
        .map(Frame::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let genesis = frames
        .iter()
        .position(|f| f.header().parents.is_empty())
        .ok_or("no genesis")?;
    let genesis = frames.remove(genesis);
    let (graph, _) = Graph::load(genesis, frames)?;
    Ok(MemLog::new(n, Vault::open(graph, identity(n))))
}

async fn run(n: u32, log: &str, control: &str) -> Result<(), Box<dyn std::error::Error>> {
    let log = load(n, log)?;
    let (enabled, on) = watch::channel(true);
    let lan = Lan::start(log.clone(), log.peers.subscribe(), on, lan::interfaces);
    let (mut done, mut edits, mut last) = (0, 0u32, String::new());
    loop {
        let commands = std::fs::read_to_string(control).unwrap_or_default();
        for command in commands.lines().skip(done) {
            done += 1;
            match command {
                "on" => _ = enabled.send_replace(true),
                "off" => _ = enabled.send_replace(false),
                "edit" => {
                    edits += 1;
                    let op = Op::Set {
                        item: ItemId([n as u8 + 1; 16]),
                        field: "title".to_owned(),
                        value: Value::Text(format!("edit {edits}")),
                    };
                    log.change(|vault| drop(vault.apply(vec![op], u64::from(edits))));
                }
                _ => {}
            }
        }
        let mut digest = Sha256::new();
        log.hashes().iter().for_each(|h| digest.update(h.0));
        let digest: [u8; 32] = digest.finalize().into();
        let state = format!(
            "state frames={} nearby={} digest={}",
            log.frames(),
            lan.nearby().count(),
            hex::encode(&digest[..8])
        );
        if state != last {
            println!("{state}");
            last = state;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
