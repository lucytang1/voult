//! `pack::decode` behind a bound on how many pieces it may allocate: a 16 MiB
//! pack of one-byte frames would otherwise become millions of small buffers.

use voult_core::pack::{self, MAX_PACK, PackError};

/// No frame is this small (header and signature alone are longer), so no pack
/// that [`pack::encode`] makes of real frames holds more pieces than this.
const MAX_PIECES: usize = MAX_PACK / 128;
/// Magic and version.
const HEADER: usize = 5;

pub fn unpack(bytes: &[u8]) -> Result<Vec<Vec<u8>>, PackError> {
    let mut rest = bytes.get(HEADER..).unwrap_or_default();
    let mut pieces = 0;
    // Only counts. Whether the layout is right is for `pack::decode`.
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        pieces += 1;
        if pieces > MAX_PIECES {
            return Err(PackError("too many frames"));
        }
        rest = tail
            .get(u32::from_le_bytes(*len) as usize..)
            .unwrap_or_default();
    }
    pack::decode(bytes)
}
