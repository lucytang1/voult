//! Chrome native messaging host: a dumb pipe between Chrome's stdio and the
//! daemon socket. Both sides use the same framing (4-byte native-endian length
//! followed by JSON), so frames pass through untouched.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::{Context, Result, ensure};

/// Returns false on a clean end of stream.
fn forward(from: &mut impl Read, to: &mut impl Write) -> Result<bool> {
    let mut len = [0; 4];
    if from.read_exact(&mut len).is_err() {
        return Ok(false);
    }
    let n = u32::from_ne_bytes(len) as usize;
    ensure!(n <= 1024 * 1024, "frame of {n} bytes exceeds Chrome's limit");
    let mut body = vec![0; n];
    from.read_exact(&mut body)?;
    to.write_all(&len)?;
    to.write_all(&body)?;
    // Chrome waits for the whole frame; stdout would otherwise hold it back.
    to.flush()?;
    Ok(true)
}

fn main() -> Result<()> {
    // Lands in Chrome's stderr. Records what Chrome hands a host: names only,
    // plus the few non-secret values the daemon lookup depends on.
    let mut names: Vec<_> = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
    names.sort();
    eprintln!("spike-host env names: {}", names.join(" "));
    for key in ["XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_ACTIVATION_TOKEN"] {
        eprintln!("spike-host {key}={:?}", std::env::var(key).ok());
    }
    eprintln!("spike-host args: {:?}", std::env::args().skip(1).collect::<Vec<_>>());

    let dir = std::env::var("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    let daemon = UnixStream::connect(format!("{dir}/voult-spike.sock")).context("daemon is not running")?;
    let (mut reader, mut writer) = (daemon.try_clone()?, daemon);
    std::thread::spawn(move || {
        while let Ok(true) = forward(&mut reader, &mut std::io::stdout().lock()) {}
        std::process::exit(0);
    });
    while forward(&mut std::io::stdin().lock(), &mut writer)? {}
    Ok(())
}
