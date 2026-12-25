//! The per-user native host manifests (plan M8): the package covers Chrome and
//! Chromium, the daemon every other browser it finds. The writing itself is the
//! helper's (`voult-browser-host --refresh`).

use std::path::Path;
use std::process::{Command, Stdio};

use logger::{Logger, Metadata, VoultContext, VoultLogger};

use crate::server::HELPER;

const LOG: VoultLogger = Logger::create(VoultContext::Daemon);

/// Does nothing in a build run from where cargo put it: a development daemon
/// never changes the user's browsers.
pub(crate) fn refresh() {
    let Ok(daemon) = std::env::current_exe() else {
        return;
    };
    let helper = daemon.with_file_name(HELPER);
    if !installed(&daemon) || !helper.is_file() {
        return;
    }
    // Waited for on a thread of its own, so nothing is held up and no zombie stays.
    std::thread::spawn(move || {
        let run = Command::new(helper)
            .arg("--refresh")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match run {
            Ok(done) if done.status.success() => {}
            Ok(done) => LOG.warn(
                format!(
                    "could not set up every browser: {}",
                    String::from_utf8_lossy(&done.stderr).trim()
                ),
                Metadata::new(),
            ),
            Err(error) => LOG.warn(
                format!("could not set up the browsers: {error}"),
                Metadata::new(),
            ),
        }
    });
}

/// Not under a `target/` directory, whatever it is called: cargo marks it with
/// `CACHEDIR.TAG`.
fn installed(daemon: &Path) -> bool {
    !daemon
        .ancestors()
        .skip(1)
        .any(|dir| dir.ends_with("target") || dir.join("CACHEDIR.TAG").exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_directory_is_not_an_installation() {
        assert!(installed(Path::new("/usr/bin/voultd")));
        assert!(!installed(Path::new("/src/voult/target/debug/voultd")));
        let custom = tempfile::tempdir().unwrap();
        let daemon = custom.path().join("release/voultd");
        assert!(installed(&daemon));
        std::fs::write(custom.path().join("CACHEDIR.TAG"), "").unwrap();
        assert!(!installed(&daemon));
        assert!(!installed(&std::env::current_exe().unwrap()));
    }
}
