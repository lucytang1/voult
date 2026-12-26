//! Reading and writing `u32 LE length || JSON` on blocking streams.

use std::io::{self, Read, Write};

use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

pub const MAX_APP: usize = 32 * 1024 * 1024;
pub const MAX_BROWSER: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("message is too large")]
    TooLarge,
    #[error("message is malformed")]
    Malformed,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Reads one message; `None` when the other side closed between messages.
pub fn read<T: DeserializeOwned>(
    from: &mut impl Read,
    max: usize,
) -> Result<Option<T>, FrameError> {
    let mut len = [0; 4];
    match from.read_exact(&mut len) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(FrameError::TooLarge);
    }
    let mut body = Zeroizing::new(vec![0; len]);
    from.read_exact(&mut body)?;
    // The parser's own error can quote input, so it is dropped.
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|_| FrameError::Malformed)
}

pub fn write<T: Serialize>(to: &mut impl Write, message: &T) -> Result<(), FrameError> {
    let mut out = Zeroizing::new(vec![0; 4]);
    serde_json::to_writer(&mut *out, message).map_err(|_| FrameError::Malformed)?;
    let len = u32::try_from(out.len() - 4).map_err(|_| FrameError::TooLarge)?;
    out[..4].copy_from_slice(&len.to_le_bytes());
    to.write_all(&out)?;
    Ok(to.flush()?)
}

/// Blocking client used by the app, tray, host and developer tool.
pub mod client {
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::{Hello, HelloReply, PROTOCOL, Role};

    /// `$XDG_RUNTIME_DIR/voult/daemon.sock`
    pub fn socket_path() -> Option<PathBuf> {
        // A relative or empty one would lead to a socket in the working
        // directory, which gets the master password.
        let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
        dir.is_absolute().then(|| dir.join("voult/daemon.sock"))
    }

    /// Connects and says hello. A different protocol number is `Malformed`.
    pub fn connect(role: Role) -> Result<UnixStream, FrameError> {
        let path = socket_path().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let mut stream = UnixStream::connect(path)?;
        // A daemon that hangs must not hang its clients too.
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        write(
            &mut stream,
            &Hello {
                protocol: PROTOCOL,
                role,
            },
        )?;
        match read::<HelloReply>(&mut stream, MAX_BROWSER)? {
            Some(hello) if hello.protocol == PROTOCOL => {
                stream.set_read_timeout(None)?;
                Ok(stream)
            }
            _ => Err(FrameError::Malformed),
        }
    }
}
