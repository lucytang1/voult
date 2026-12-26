//! Mailbox files: several frames in one blob. `DESIGN.md` section 7.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a Voult pack: {0}")]
pub struct PackError(pub &'static str);

pub const MAX_PACK: usize = 16 * 1024 * 1024;

use crate::frame::MAX_FRAME;

const MAGIC: &[u8; 5] = b"VLTP\x01";

/// Splits frames into packs no larger than `MAX_PACK`, keeping their order.
/// An empty or oversized slice is not a frame and is left out, since a reader
/// would reject the whole pack. No frames give no packs.
pub fn encode<'a>(frames: impl IntoIterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
    let mut packs: Vec<Vec<u8>> = Vec::new();
    for frame in frames {
        if frame.is_empty() || frame.len() > MAX_FRAME {
            continue;
        }
        if packs
            .last()
            .is_none_or(|pack| pack.len() + 4 + frame.len() > MAX_PACK)
        {
            packs.push(MAGIC.to_vec());
        }
        if let Some(pack) = packs.last_mut() {
            pack.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            pack.extend_from_slice(frame);
        }
    }
    packs
}

/// Returns raw frame bytes. Each still has to go through `Frame::parse`.
pub fn decode(bytes: &[u8]) -> Result<Vec<Vec<u8>>, PackError> {
    if bytes.len() > MAX_PACK {
        return Err(PackError("too large"));
    }
    let mut rest = bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or(PackError("wrong header"))?;
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let (len, tail) = rest
            .split_first_chunk::<4>()
            .ok_or(PackError("truncated"))?;
        let len = u32::from_le_bytes(*len) as usize;
        if len == 0 || len > MAX_FRAME {
            return Err(PackError("bad frame length"));
        }
        let (frame, tail) = tail.split_at_checked(len).ok_or(PackError("truncated"))?;
        frames.push(frame.to_vec());
        rest = tail;
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(body: &[u8]) -> Vec<u8> {
        [b"VLTP\x01".as_slice(), body].concat()
    }

    #[test]
    fn layout_is_magic_version_then_length_prefixed_frames() {
        let packs = encode([b"ab".as_slice(), b"c".as_slice()]);
        assert_eq!(packs, vec![b"VLTP\x01\x02\0\0\0ab\x01\0\0\0c".to_vec()]);
        assert_eq!(
            decode(&packs[0]).unwrap(),
            vec![b"ab".to_vec(), b"c".to_vec()]
        );
    }

    #[test]
    fn no_frames_give_no_packs_and_a_bare_header_is_empty() {
        assert!(encode([]).is_empty());
        assert_eq!(decode(&pack(&[])).unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn splits_at_sixteen_mib_and_keeps_order() {
        let frames: Vec<Vec<u8>> = (0..17u8).map(|i| vec![i; MAX_FRAME]).collect();
        let packs = encode(frames.iter().map(Vec::as_slice));
        assert_eq!(packs.len(), 2);
        assert!(packs.iter().all(|p| p.len() <= MAX_PACK));
        let back: Vec<_> = packs.iter().flat_map(|p| decode(p).unwrap()).collect();
        assert_eq!(back, frames);
    }

    #[test]
    fn a_pack_of_exactly_the_maximum_is_accepted_and_one_more_byte_is_not() {
        // 15 full frames and one that fills the pack to the byte.
        let last = MAX_PACK - 5 - 15 * (MAX_FRAME + 4) - 4;
        let mut frames = vec![vec![1; MAX_FRAME]; 15];
        frames.push(vec![2; last]);
        let mut packs = encode(frames.iter().map(Vec::as_slice));
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].len(), MAX_PACK);
        assert_eq!(decode(&packs[0]).unwrap().len(), 16);
        packs[0].push(0);
        assert_eq!(decode(&packs[0]), Err(PackError("too large")));
    }

    #[test]
    fn encode_leaves_out_what_no_reader_would_accept() {
        let big = vec![0; MAX_FRAME + 1];
        let packs = encode([b"".as_slice(), &big, b"x"]);
        assert_eq!(decode(&packs[0]).unwrap(), vec![b"x".to_vec()]);
    }

    #[test]
    fn rejects_wrong_magic_and_version() {
        for bad in [b"".as_slice(), b"VLTP", b"VLTP\x02", b"XLTP\x01"] {
            assert!(decode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_lengths_outside_the_range_or_the_input() {
        let over = (MAX_FRAME as u32 + 1).to_le_bytes();
        let mut oversize = pack(&over);
        oversize.resize(oversize.len() + MAX_FRAME + 1, 0);
        for bad in [
            pack(&[0, 0, 0, 0]),
            oversize,
            pack(&[2, 0, 0, 0, b'a']),
            pack(&[0xff; 4]),
            pack(&[1, 0, 0]),
        ] {
            assert!(decode(&bad).is_err(), "{:?}", &bad[..bad.len().min(16)]);
        }
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(tail in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let _ = decode(&tail);
            let _ = decode(&pack(&tail));
        }
    }
}
