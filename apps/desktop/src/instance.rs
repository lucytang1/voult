//! One main window: the first `voult-app` holds a lock and listens on
//! `$XDG_RUNTIME_DIR/voult/app.sock`; a second one sends its activation token
//! there and exits. The socket carries nothing else.

use std::fs::{DirBuilder, File, Permissions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use futures::channel::mpsc::{UnboundedReceiver, unbounded};
use logger::Metadata;

use crate::LOG;

pub enum Claim {
    /// This is the one instance; an item arrives for each later launch.
    Mine(UnboundedReceiver<()>),
    /// Another instance was told.
    Forwarded,
    /// No runtime directory or socket: run alone.
    Unavailable,
}

pub fn claim() -> Claim {
    match try_claim() {
        Ok(claim) => claim,
        Err(error) => {
            LOG.warn(
                format_args!("single-instance socket unavailable: {error}"),
                Metadata::new(),
            );
            Claim::Unavailable
        }
    }
}

fn try_claim() -> std::io::Result<Claim> {
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") else {
        return Ok(Claim::Unavailable);
    };
    let dir = PathBuf::from(runtime).join("voult");
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let path = dir.join("app.sock");
    let lock = File::create(dir.join("app.lock"))?;
    if lock.try_lock().is_err() {
        // The holder may still be binding.
        for _ in 0..50 {
            if let Ok(mut other) = UnixStream::connect(&path) {
                let token = std::env::var("XDG_ACTIVATION_TOKEN").unwrap_or_default();
                other.write_all(token.as_bytes())?;
                return Ok(Claim::Forwarded);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        return Ok(Claim::Unavailable);
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let (tx, rx) = unbounded();
    std::thread::spawn(move || {
        // Held for as long as we listen.
        let _lock = lock;
        for stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let mut token = Vec::new();
            let _ = stream.take(4096).read_to_end(&mut token);
            if tx.unbounded_send(()).is_err() {
                return;
            }
        }
    });
    Ok(Claim::Mine(rx))
}
