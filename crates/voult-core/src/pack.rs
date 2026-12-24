//! Mailbox files: several frames in one blob. `DESIGN.md` section 7.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a Voult pack: {0}")]
pub struct PackError(pub &'static str);

pub const MAX_PACK: usize = 16 * 1024 * 1024;

/// Splits frames into packs no larger than `MAX_PACK`.
pub fn encode<'a>(frames: impl IntoIterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
    let _ = frames.into_iter();
    todo!()
}

/// Returns raw frame bytes. Each still has to go through `Frame::parse`.
pub fn decode(bytes: &[u8]) -> Result<Vec<Vec<u8>>, PackError> {
    let _ = bytes;
    todo!()
}
