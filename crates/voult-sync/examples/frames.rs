//! Says what anybody holding these packs can read of them without a key: each
//! frame's header and, for member frames, to whom epoch keys are sealed. For
//! `scripts/test-sync`, which checks that a removed computer is handed no key.
//!
//!     frames PACK...        one JSON object per frame

use voult_core::frame::{Frame, FrameKind};
use voult_core::member::MemberOp;
use voult_core::pack;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for path in std::env::args().skip(1) {
        for bytes in pack::decode(&std::fs::read(path)?)? {
            let frame = Frame::parse(bytes)?;
            let header = frame.header();
            let mut sealed = Vec::new();
            if header.kind == FrameKind::Member {
                let op = MemberOp::decode(frame.body()).ok_or("unreadable member frame")?;
                let keys = match &op {
                    MemberOp::Genesis { sealed, .. }
                    | MemberOp::Add { sealed, .. }
                    | MemberOp::Remove { sealed, .. }
                    | MemberOp::Epoch { sealed, .. }
                    | MemberOp::Share { sealed }
                    | MemberOp::Reset { sealed, .. }
                    | MemberOp::RotateRecovery { sealed, .. } => sealed,
                };
                sealed = keys
                    .iter()
                    .map(|k| [hex::encode(k.epoch.0), hex::encode(k.recipient.0)])
                    .collect();
            }
            println!(
                "{}",
                serde_json::json!({
                    "hash": hex::encode(frame.hash().0),
                    "data": header.kind == FrameKind::Data,
                    "epoch": header.epoch.map(|e| hex::encode(e.0)),
                    "sealed": sealed,
                })
            );
        }
    }
    Ok(())
}
