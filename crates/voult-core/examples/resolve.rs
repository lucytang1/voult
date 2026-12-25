//! Resolves hand-written histories with real signed frames, to compare the
//! membership rules (DESIGN 4) with an independent model of them.
//!
//! `cargo run -p voult-core --features testkit --example resolve < histories`
//!
//! Input: one history per line, a JSON array of frames in creation order:
//!
//! ```text
//! {"parents": [0, 2], "op": "add", "signer": "H1", "arg": "M"}
//! ```
//!
//! A `reset` may have `"keep": [computers]` besides `arg`.
//!
//! `parents` are positions in the array. A principal is a name; names starting
//! with `k` are recovery keys, all others computers. The first frame is the
//! genesis. `op` and `arg`:
//!
//! | op | signer | arg |
//! |---|---|---|
//! | `genesis` | the first recovery key | the first computer |
//! | `add` | any | a computer |
//! | `rm` | any | a computer |
//! | `rot` | any | `[new key, old key or null]`; with an old key, cosigned by it |
//! | `reset` | any | the computers listed |
//! | `epoch`, `data` | any | none |
//!
//! Output, one JSON line per history: `members` and `removed` (sorted names),
//! `recovery` (names in order), `current` (the last of them, or null), `base` (position of the
//! base `Reset`, or null), `admitted` (per frame), `counts` (position and
//! answer of every admitted data frame) and `hashes` (per frame, hex). Frames
//! with equal depth are ordered by hash, so a model has to break ties with
//! these. A frame with a parent that was not admitted is not admitted, and has
//! an empty hash.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use serde_json::{Value, json};
use voult_core::crypto::{
    DeviceKeys, DevicePubs, EpochKey, Principal, RecoveryKeys, RecoveryPubs, RecoverySecret,
};
use voult_core::frame::{Frame, FrameKind, Header, VERSION};
use voult_core::graph::{Graph, Insert};
use voult_core::member::{Cosign, MemberOp};
use voult_core::{EpochId, FrameHash, PrincipalId, VaultId};

/// The keys behind the names of one history, made as the names appear.
#[derive(Default)]
struct Names {
    computers: BTreeMap<String, DeviceKeys>,
    files: BTreeMap<String, u32>,
    ids: BTreeMap<PrincipalId, String>,
}

enum Who {
    Computer(DeviceKeys),
    File(RecoveryKeys),
}

impl Names {
    fn who(&mut self, name: &str) -> Who {
        // A name keeps its keys. Computer keys are random, so hashes and with
        // them ties differ from run to run; the output carries the hashes.
        let who = if name.starts_with('k') {
            let next = self.files.len() as u32;
            let n = *self.files.entry(name.to_owned()).or_insert(next);
            let mut secret = [0x5a; 20];
            secret[..4].copy_from_slice(&n.to_le_bytes());
            Who::File(RecoverySecret::from_bytes(secret).keys())
        } else {
            let keys = self.computers.entry(name.to_owned());
            Who::Computer(keys.or_insert_with(DeviceKeys::generate).clone())
        };
        let id = match &who {
            Who::Computer(keys) => keys.id(),
            Who::File(keys) => keys.id(),
        };
        self.ids.insert(id, name.to_owned());
        who
    }
    fn computer(&mut self, name: &str) -> Result<DevicePubs, String> {
        match self.who(name) {
            Who::Computer(keys) => Ok(keys.pubs()),
            Who::File(_) => Err(format!("{name} is not a computer")),
        }
    }
    fn file(&mut self, name: &str) -> Result<RecoveryPubs, String> {
        match self.who(name) {
            Who::File(keys) => Ok(keys.pubs()),
            Who::Computer(_) => Err(format!("{name} is not a recovery key")),
        }
    }
    fn name(&self, id: &PrincipalId) -> &str {
        self.ids.get(id).map_or("?", String::as_str)
    }
}

fn text(value: &Value) -> Result<&str, String> {
    value.as_str().ok_or_else(|| format!("not a name: {value}"))
}

/// The frame a description stands for, on parents that are all admitted.
fn frame(
    names: &mut Names,
    vault: VaultId,
    at: usize,
    spec: &Value,
    parents: &[(FrameHash, u64)],
) -> Result<Frame, String> {
    let (op, arg) = (text(&spec["op"])?, &spec["arg"]);
    let signer = text(&spec["signer"])?;
    let who = names.who(signer);
    let author = match &who {
        Who::Computer(keys) => keys.id(),
        Who::File(keys) => keys.id(),
    };
    let mut hashes: Vec<FrameHash> = parents.iter().map(|p| p.0).collect();
    hashes.sort_unstable();
    hashes.dedup();
    let epoch = EpochId([at as u8; 32]);
    let sealed = Vec::new();
    let member = match op {
        "genesis" => Some(MemberOp::Genesis {
            recovery: names.file(signer)?,
            first_device: names.computer(text(arg)?)?,
            epoch,
            sealed,
        }),
        "add" => Some(MemberOp::Add {
            device: names.computer(text(arg)?)?,
            sealed,
        }),
        "rm" => Some(MemberOp::Remove {
            device: names.computer(text(arg)?)?.id(),
            epoch,
            sealed,
        }),
        "reset" => Some(MemberOp::Reset {
            members: arg
                .as_array()
                .ok_or("reset takes a list")?
                .iter()
                .map(|name| names.computer(text(name)?))
                .collect::<Result<_, _>>()?,
            keep: {
                let kept = spec["keep"].as_array().map_or(&[][..], Vec::as_slice);
                let mut ids = kept
                    .iter()
                    .map(|name| Ok(names.computer(text(name)?)?.id()))
                    .collect::<Result<Vec<_>, String>>()?;
                ids.sort_unstable();
                ids.dedup();
                ids
            },
            epoch,
            sealed,
        }),
        "rot" => {
            let new = names.file(text(&arg[0])?)?;
            let cosign = match arg[1].as_str() {
                None => None,
                Some(old) => match names.who(old) {
                    Who::File(old) => Some(Cosign::sign(vault, &old, new.id(), author, &hashes)),
                    Who::Computer(_) => return Err(format!("{old} cannot co-sign")),
                },
            };
            Some(MemberOp::RotateRecovery {
                recovery: new,
                epoch,
                sealed,
                cosign,
            })
        }
        "epoch" => Some(MemberOp::Epoch { epoch, sealed }),
        "data" => None,
        other => return Err(format!("unknown op {other}")),
    };
    let data_key = EpochKey::random();
    let header = Header {
        version: VERSION,
        vault_id: vault,
        kind: match member {
            Some(_) => FrameKind::Member,
            None => FrameKind::Data,
        },
        author,
        parents: hashes,
        depth: parents.iter().map(|p| p.1 + 1).max().unwrap_or(0),
        epoch: member.is_none().then(|| data_key.id()),
        // Tells apart frames that say the same.
        created_ms: at as u64,
    };
    let signed = match (&who, member) {
        (Who::Computer(keys), Some(op)) => Frame::sign_member(header, &op.encode(), keys),
        (Who::File(keys), Some(op)) => Frame::sign_member(header, &op.encode(), keys),
        (Who::Computer(keys), None) => Frame::sign_data(header, b"x", &data_key, keys),
        (Who::File(keys), None) => Frame::sign_data(header, b"x", &data_key, keys),
    };
    signed.map_err(|e| e.to_string())
}

fn resolve(line: &str) -> Result<Value, String> {
    let specs: Vec<Value> = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let mut names = Names::default();
    let first = specs.first().ok_or("empty history")?;
    let genesis = frame(&mut names, VaultId::ZERO, 0, first, &[])?;
    // Hash and depth of every admitted frame.
    let mut admitted = vec![Some((genesis.hash(), 0))];
    let mut hashes = vec![hex::encode(genesis.hash().0)];
    let mut graph = Graph::new(genesis).map_err(|e| e.to_string())?;
    for (at, spec) in specs.iter().enumerate().skip(1) {
        let parents: Option<Vec<(FrameHash, u64)>> = spec["parents"]
            .as_array()
            .ok_or("parents must be a list")?
            .iter()
            .map(|p| admitted.get(p.as_u64()? as usize).copied().flatten())
            .collect();
        let Some(parents) = parents.filter(|p| !p.is_empty()) else {
            admitted.push(None);
            hashes.push(String::new());
            continue;
        };
        let frame = frame(&mut names, graph.vault_id(), at, spec, &parents)?;
        let (hash, depth) = (frame.hash(), frame.header().depth);
        hashes.push(hex::encode(hash.0));
        let added = matches!(graph.insert(frame), Ok(Insert::Added));
        admitted.push(added.then_some((hash, depth)));
    }

    let state = graph.membership();
    let sorted = |ids: Vec<&PrincipalId>| {
        let mut out: Vec<&str> = ids.into_iter().map(|id| names.name(id)).collect();
        out.sort_unstable();
        out
    };
    let position = |hash: FrameHash| admitted.iter().position(|a| a.is_some_and(|a| a.0 == hash));
    let counts: Vec<Value> = specs
        .iter()
        .zip(&admitted)
        .enumerate()
        .filter(|(_, (spec, _))| spec["op"] == "data")
        .filter_map(|(at, (_, a))| Some(json!([at, graph.counts(&(*a)?.0)])))
        .collect();
    Ok(json!({
        "members": sorted(state.members.keys().collect()),
        "removed": sorted(state.removed.iter().collect()),
        "recovery": state.recovery.iter().map(|k| names.name(&k.id())).collect::<Vec<_>>(),
        "current": state.current_recovery().map(|k| names.name(&k.id())),
        "base": state.base.and_then(position),
        "admitted": admitted.iter().map(Option::is_some).collect::<Vec<_>>(),
        "counts": counts,
        "hashes": hashes,
    }))
}

fn main() -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let answer = resolve(&line)?;
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
