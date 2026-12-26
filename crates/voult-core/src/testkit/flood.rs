//! 20,000 member frames that a hostile member wrote, per shape of the log. For
//! `examples/flood.rs`, and in small for the tests of the resolver.

use crate::crypto::{DeviceKeys, Principal, RecoveryKeys};
use crate::frame::{Frame, FrameKind, Header, VERSION};
use crate::ids::{EpochId, FrameHash, PrincipalId, VaultId};
use crate::member::{Cosign, MemberOp};

use super::{identity, recovery_secret, seeded};

pub const SHAPES: [&str; 11] = [
    "shares",
    "epochs",
    "adds",
    "removes",
    "rotations",
    "resets",
    "mixed",
    "rebases",
    "replaced",
    "cosigned",
    "revoked",
];

/// Genesis first, then about `count` frames of `shape` on `branches` chains. The
/// same arguments give the same bytes.
pub fn frames(shape: &str, count: usize, branches: usize) -> Vec<Frame> {
    seeded(1, || Log::flood(shape, count, branches)).frames
}

/// A frame nobody has checked yet, and where the next one can go.
#[derive(Clone, Copy)]
struct Tip {
    hash: FrameHash,
    depth: u64,
    /// The number of the recovery secret the next cosigned rotation retires.
    file: u32,
}

struct Log {
    vault: VaultId,
    frames: Vec<Frame>,
    /// The honest computer and the thief's, both members from the start.
    honest: DeviceKeys,
    thief: DeviceKeys,
    base: Tip,
    next: u32,
}

impl Log {
    fn new() -> Self {
        let file = recovery_secret(0).keys();
        let (honest, thief) = (identity(0), identity(1));
        let op = MemberOp::Genesis {
            recovery: file.pubs(),
            first_device: honest.pubs(),
            epoch: EpochId([0; 32]),
            sealed: Vec::new(),
        };
        let header = header(VaultId::ZERO, file.id(), Vec::new(), 0);
        let genesis = Frame::sign_member(header, &op.encode(), &file).expect("genesis");
        let base = Tip {
            hash: genesis.hash(),
            depth: 0,
            file: 0,
        };
        let mut log = Self {
            vault: base.hash.into(),
            frames: vec![genesis],
            honest: honest.clone(),
            thief: thief.clone(),
            base,
            next: 2,
        };
        let add = MemberOp::Add {
            device: thief.pubs(),
            sealed: Vec::new(),
        };
        log.base = log.write(base, &honest, &add);
        log
    }

    fn write(&mut self, on: Tip, by: &impl Principal, op: &MemberOp) -> Tip {
        let depth = on.depth + 1;
        let header = header(self.vault, by.id(), vec![on.hash], depth);
        let header = Header {
            created_ms: self.frames.len() as u64,
            ..header
        };
        let frame = Frame::sign_member(header, &op.encode(), by).expect("sign");
        let hash = frame.hash();
        self.frames.push(frame);
        Tip { hash, depth, ..on }
    }

    fn number(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    fn step(&mut self, shape: &str, at: Tip, i: usize, file: &RecoveryKeys) -> Tip {
        let thief = self.thief.clone();
        let epoch = EpochId([(i % 251) as u8; 32]);
        let sealed = Vec::new();
        match shape {
            "shares" => self.write(at, &thief, &MemberOp::Share { sealed }),
            "epochs" => self.write(at, &thief, &MemberOp::Epoch { epoch, sealed }),
            "adds" => {
                let device = identity(self.number()).pubs();
                self.write(at, &thief, &MemberOp::Add { device, sealed })
            }
            "removes" => {
                let device = identity(self.number()).pubs();
                let id = device.id();
                let at = self.write(at, &thief, &MemberOp::Add { device, sealed });
                let remove = MemberOp::Remove {
                    device: id,
                    epoch,
                    sealed: Vec::new(),
                };
                self.write(at, &thief, &remove)
            }
            "rotations" => {
                let recovery = recovery_secret(self.number()).keys().pubs();
                let op = MemberOp::RotateRecovery {
                    recovery,
                    epoch,
                    sealed,
                    cosign: None,
                };
                self.write(at, &thief, &op)
            }
            "resets" => {
                let op = MemberOp::Reset {
                    members: vec![self.honest.pubs(), thief.pubs()],
                    keep: Vec::new(),
                    epoch,
                    sealed,
                };
                self.write(at, file, &op)
            }
            // The user's own file, again and again: each one is the new base.
            "rebases" => {
                let op = MemberOp::Reset {
                    members: vec![self.honest.pubs(), thief.pubs()],
                    keep: Vec::new(),
                    epoch,
                    sealed,
                };
                self.write(at, &recovery_secret(0).keys(), &op)
            }
            // Each file replaces the one before with its cosignature, on the
            // root line ("replaced") or off it ("cosigned").
            "replaced" | "cosigned" => {
                let file = self.number();
                let recovery = recovery_secret(file).keys().pubs();
                let cosign = Cosign::sign(
                    self.vault,
                    &recovery_secret(at.file).keys(),
                    recovery.id(),
                    thief.id(),
                    &[at.hash],
                );
                let op = MemberOp::RotateRecovery {
                    recovery,
                    epoch,
                    sealed,
                    cosign: Some(cosign),
                };
                Tip {
                    file,
                    ..self.write(at, &thief, &op)
                }
            }
            // A computer that made a file is removed again.
            "revoked" => {
                let keys = identity(self.number());
                let id = keys.pubs().id();
                let add = MemberOp::Add {
                    device: keys.pubs(),
                    sealed,
                };
                let at = self.write(at, &thief, &add);
                let rotate = MemberOp::RotateRecovery {
                    recovery: recovery_secret(self.number()).keys().pubs(),
                    epoch,
                    sealed: Vec::new(),
                    cosign: None,
                };
                let at = self.write(at, &keys, &rotate);
                let remove = MemberOp::Remove {
                    device: id,
                    epoch,
                    sealed: Vec::new(),
                };
                self.write(at, &thief, &remove)
            }
            _ => panic!("no such shape"),
        }
    }

    /// `frames` member frames of one shape, on `branches` chains.
    fn flood(shape: &str, frames: usize, branches: usize) -> Self {
        let mut log = Self::new();
        // The thief's own file, made without the old one.
        let file = recovery_secret(1).keys();
        let rotate = MemberOp::RotateRecovery {
            recovery: file.pubs(),
            epoch: EpochId([9; 32]),
            sealed: Vec::new(),
            cosign: None,
        };
        let thief = log.thief.clone();
        // "replaced" keeps the genesis file current; "cosigned" starts off it.
        if shape != "replaced" {
            log.base = log.write(log.base, &thief, &rotate);
        }
        if shape == "cosigned" {
            log.base.file = 1;
        }
        let kinds = ["shares", "epochs", "adds", "removes", "rotations", "resets"];
        let mut tips = vec![log.base; branches];
        let mut i = 0;
        while log.frames.len() < frames {
            let branch = i % branches;
            let kind = match shape {
                "mixed" => kinds[(i / branches + branch) % kinds.len()],
                one => one,
            };
            tips[branch] = log.step(kind, tips[branch], i, &file);
            i += 1;
        }
        log
    }
}

fn header(vault: VaultId, author: PrincipalId, parents: Vec<FrameHash>, depth: u64) -> Header {
    Header {
        version: VERSION,
        vault_id: vault,
        kind: FrameKind::Member,
        author,
        parents,
        depth,
        epoch: None,
        created_ms: 0,
    }
}
