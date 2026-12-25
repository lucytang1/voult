//! Fixtures shared by the targets and the seed generator. Everything here is
//! deterministic, so a saved input replays the same way in another process.

use std::io::Write;

use voult_core::crypto::{DeviceKeys, Principal, RecoveryKeys, SealedEpochKey};
use voult_core::frame::{Frame, FrameKind, Header, VERSION};
use voult_core::graph::{Counting, Graph, Insert};
use voult_core::member::{Cosign, MemberOp};
use voult_core::testkit::{identity, recovery_secret};
use voult_core::{EpochId, FrameHash, PrincipalId, VaultId};

pub const EPOCH: EpochId = EpochId([7; 32]);

pub enum Signer {
    Recovery(RecoveryKeys),
    Device(DeviceKeys),
}

/// Signer bytes 0 and 1 are recovery keys (0 is the vault's), 2 to 5 devices
/// (2 is the genesis device).
pub fn signer(n: u8) -> Signer {
    match n % 6 {
        r @ (0 | 1) => Signer::Recovery(recovery_secret(r.into()).keys()),
        d => Signer::Device(identity(d.into())),
    }
}

/// Encodes and signs a frame by hand. `Frame::sign_data` needs a real epoch
/// key, which cannot be made deterministically from outside the crate.
fn raw_frame<P: Principal>(mut header: Header, body: &[u8], who: &P, bad_sig: bool) -> Vec<u8> {
    header.author = who.id();
    let mut bytes = postcard::to_allocvec(&header).expect("header");
    bytes.extend(postcard::to_allocvec(&(body.len() as u64)).expect("length"));
    bytes.extend_from_slice(body);
    let mut sig = who.sign("voult/1/frame", &bytes);
    sig[0] ^= u8::from(bad_sig);
    bytes.extend_from_slice(&sig);
    bytes
}

impl Signer {
    fn id(&self) -> PrincipalId {
        match self {
            Self::Recovery(k) => k.id(),
            Self::Device(k) => k.id(),
        }
    }
}

pub fn frame(header: Header, body: &[u8], who: &Signer, bad_sig: bool) -> Vec<u8> {
    match who {
        Signer::Recovery(k) => raw_frame(header, body, k, bad_sig),
        Signer::Device(k) => raw_frame(header, body, k, bad_sig),
    }
}

fn header(vault_id: VaultId, kind: FrameKind, parents: Vec<FrameHash>, depth: u64) -> Header {
    Header {
        version: VERSION,
        vault_id,
        kind,
        author: recovery_secret(0).keys().id(),
        parents,
        depth,
        epoch: (kind == FrameKind::Data).then_some(EPOCH),
        created_ms: 1,
    }
}

pub fn genesis() -> Frame {
    let recovery = recovery_secret(0).keys();
    let device = identity(2).pubs();
    // The graph never opens sealed keys, so fixed dummy ciphertext will do.
    let sealed = |recipient| SealedEpochKey {
        epoch: EPOCH,
        recipient,
        sealed: vec![0; 80],
    };
    let op = MemberOp::Genesis {
        recovery: recovery.pubs(),
        first_device: device,
        epoch: EPOCH,
        sealed: vec![sealed(device.id()), sealed(recovery.id())],
    };
    let h = header(VaultId::ZERO, FrameKind::Member, Vec::new(), 0);
    Frame::parse(frame(h, &op.encode(), &signer(0), false)).expect("genesis parses")
}

/// A co-signature covers the frame that carries it, which mutation cannot
/// compute. So an all-zero one by a recovery key of the script is made here.
fn cosigned(body: &[u8], header: &Header, author: PrincipalId) -> Vec<u8> {
    let Some(mut op) = MemberOp::decode(body) else {
        return body.to_vec();
    };
    if let MemberOp::RotateRecovery {
        recovery,
        cosign: Some(cosign),
        ..
    } = &mut op
        && cosign.signature.iter().all(|&b| b == 0)
        && let Some(old) = (0..2)
            .map(|n| recovery_secret(n).keys())
            .find(|k| k.id() == cosign.old)
    {
        let new = recovery.id();
        *cosign = Cosign::sign(header.vault_id, &old, new, author, &header.parents);
        return op.encode();
    }
    body.to_vec()
}

pub const DATA: u8 = 1;
pub const TWO_PARENTS: u8 = 2;
pub const BAD_DEPTH: u8 = 4;
pub const BAD_SIG: u8 = 8;
const MAX_STEPS: usize = 32;

/// One step of a member-op script: `flags, signer, parent, parent, u16 LE len,
/// body`. Parents index the admitted frames, newest first (0 is the tip).
pub fn step(flags: u8, who: u8, p1: u8, p2: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, who, p1, p2];
    out.extend((body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Plays a script into a graph, then checks that a bulk load of the same frames
/// gives the same result, as `Graph::load` promises. Returns how many were added.
pub fn run_member_script(mut script: &[u8]) -> usize {
    let first = genesis();
    let mut graph = Graph::new(first.clone()).expect("genesis is valid");
    // (hash, depth) of admitted frames, oldest first.
    let mut admitted = vec![(first.hash(), 0u64)];
    let mut offered = Vec::new();
    for _ in 0..MAX_STEPS {
        let Some((&[flags, who, p1, p2, l0, l1], rest)) = script.split_first_chunk::<6>() else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([l0, l1])).min(rest.len());
        let (body, rest) = rest.split_at(len);
        script = rest;

        let pick = |p: u8| admitted[admitted.len() - 1 - usize::from(p) % admitted.len()];
        let mut parents = vec![pick(p1)];
        if flags & TWO_PARENTS != 0 {
            parents.push(pick(p2));
        }
        let deepest = parents.iter().map(|p| p.1).max().unwrap_or(0);
        let mut hashes: Vec<FrameHash> = parents.iter().map(|p| p.0).collect();
        hashes.sort_unstable();
        hashes.dedup();
        let kind = if flags & DATA != 0 {
            FrameKind::Data
        } else {
            FrameKind::Member
        };
        let depth = deepest + 1 + u64::from(flags & BAD_DEPTH != 0);
        let h = header(graph.vault_id(), kind, hashes, depth);
        let who = signer(who);
        let body = match kind {
            FrameKind::Data => body.to_vec(),
            FrameKind::Member => cosigned(body, &h, who.id()),
        };
        let bytes = frame(h, &body, &who, flags & BAD_SIG != 0);
        let Ok(frame) = Frame::parse(bytes) else {
            continue;
        };
        let hash = frame.hash();
        offered.push(frame.clone());
        if let Ok(outcome) = graph.insert(frame) {
            assert!(
                !matches!(outcome, Insert::Missing(_)),
                "parents were admitted"
            );
            if outcome == Insert::Added {
                assert!(graph.contains(&hash));
                admitted.push((hash, depth));
            }
        }
        let membership = graph.membership();
        for gone in &membership.removed {
            assert!(!membership.is_member(gone), "a removed device is a member");
        }
        let _ = (membership.clean_epochs(), membership.missing_shares());
    }
    for (hash, _) in &admitted {
        let _ = graph.counts(hash);
    }
    // 4.8: only data frames that count are noted, and only by a member.
    let all = graph.ordered().to_vec();
    let membership = graph.membership();
    let anybody = membership.members.keys().chain(&membership.removed);
    for &who in anybody.take(4) {
        let noted = graph.to_note(who, &all);
        assert_eq!(noted.is_some(), membership.is_member(&who));
        let noted = match noted {
            Some(Counting::Added(hashes) | Counting::All(hashes)) => hashes,
            None => Vec::new(),
        };
        assert!(noted.iter().all(|hash| graph.counts(hash)));
    }

    let (loaded, _rejected) = Graph::load(first, offered).expect("genesis is valid");
    assert_eq!(loaded.len(), graph.len(), "load admits a different set");
    assert_eq!(loaded.ordered(), graph.ordered(), "load orders differently");
    assert_eq!(loaded.heads(), graph.heads());
    assert_eq!(
        loaded.membership(),
        graph.membership(),
        "load resolves differently"
    );
    for (hash, _) in &admitted {
        assert_eq!(loaded.counts(hash), graph.counts(hash));
    }
    admitted.len() - 1
}

/// `data` as the `export.data` of a 1pux, so mutation reaches past the zip.
pub fn zip_export(data: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("export.data", stored).expect("zip entry");
    zip.write_all(data).expect("zip write");
    zip.finish().expect("zip finish").into_inner()
}

/// `data` as a compressed PDF stream, so mutation reaches the inflated scan.
pub fn pdf_stream(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(
        b"%PDF-1.4\nstream\n".to_vec(),
        flate2::Compression::fast(),
    );
    z.write_all(data).expect("deflate");
    let mut out = z.finish().expect("deflate");
    out.extend_from_slice(b"\nendstream\n");
    out
}
