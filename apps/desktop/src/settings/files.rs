//! Choosing, reading and saving files: the desktop's chooser, and the recovery
//! file written so that "saved" means it is really there.

use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use gpui::*;
use logger::Metadata;
use voult_proto::Bytes;
use zeroize::Zeroizing;

use crate::LOG;

/// A recovery file is under 2 KiB; re-saved by other software, still small.
pub const MAX_RECOVERY: u64 = 1024 * 1024;

fn chooser_failed(error: impl std::fmt::Display) -> SharedString {
    LOG.warn(format_args!("file chooser: {error}"), Metadata::new());
    "The file chooser did not open. Try again.".into()
}

/// A press this soon after asking is one too many, not a second try.
const AGAIN: Duration = Duration::from_millis(800);
/// When the chooser still unanswered was asked for.
static ASKED: Mutex<Option<Instant>> = Mutex::new(None);

fn asked() -> MutexGuard<'static, Option<Instant>> {
    ASKED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A chooser takes a moment to appear: a double press must not open two.
pub fn just_asked() -> bool {
    asked().is_some_and(|at| at.elapsed() < AGAIN)
}

/// The desktop's file chooser. `None` if the user closed it.
pub fn pick_file(
    prompt: &'static str,
    cx: &mut App,
) -> Task<Result<Option<PathBuf>, SharedString>> {
    let paths = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some(prompt.into()),
    });
    *asked() = Some(Instant::now());
    cx.spawn(
        async move |_| match paths.await.inspect(|_| *asked() = None) {
            Ok(Ok(paths)) => Ok(paths.and_then(|p| p.into_iter().next())),
            Ok(Err(e)) => Err(chooser_failed(e)),
            Err(e) => Err(chooser_failed(e)),
        },
    )
}

/// Asks where to save, starting in the home directory.
pub fn pick_new_file(name: &str, cx: &mut App) -> Task<Result<Option<PathBuf>, SharedString>> {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    let path = cx.prompt_for_new_path(&home, Some(name));
    *asked() = Some(Instant::now());
    cx.spawn(
        async move |_| match path.await.inspect(|_| *asked() = None) {
            Ok(Ok(path)) => Ok(path),
            Ok(Err(e)) => Err(chooser_failed(e)),
            Err(e) => Err(chooser_failed(e)),
        },
    )
}

/// Reads a chosen or dropped recovery file off the UI thread.
pub fn read_recovery(path: PathBuf, cx: &mut App) -> Task<Result<Bytes, SharedString>> {
    cx.background_spawn(async move {
        let read = || -> io::Result<Bytes> {
            if std::fs::metadata(&path)?.len() > MAX_RECOVERY {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            Ok(Bytes::new(std::fs::read(&path)?))
        };
        read().map_err(|_| "That file could not be read as a recovery file.".into())
    })
}

/// Writes for the owner only, then reads it back: the file is the only way in
/// after a forgotten password, so "saved" has to mean it is really there.
///
/// The bytes go to a file beside the chosen one, which then takes its place: the
/// user may be saving over the recovery file that still works, and a full disk
/// or an unplugged stick must not leave them without it.
fn write_verified(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let part = path.with_file_name(format!(".voult-recovery-{}.part", std::process::id()));
    let _ = std::fs::remove_file(&part);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)?;
        // USB sticks may have no modes to set.
        if let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            LOG.warn(
                format_args!("cannot restrict the recovery file: {}", error.kind()),
                Metadata::new(),
            );
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&part, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    written?;
    // Makes the new name durable; not every file system allows it.
    if let Some(dir) = path.parent() {
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    let mut back = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    std::fs::File::open(path)?.read_to_end(&mut back)?;
    if back.as_slice() != bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// Lets the user choose a place and saves the recovery file there. `None` if
/// the chooser was closed, or if the asking view is gone by then: after a lock
/// the file would never be taken into use, and must not replace one that works.
///
/// The chooser may never answer, so the view must stay usable while it is open:
/// it keeps the task, and dropping it abandons this chooser. `chosen` runs once
/// there is a path, before the writing, from where on it must not be abandoned.
pub fn save_recovery<V: 'static>(
    file: Bytes,
    name: String,
    chosen: fn(&mut V, &mut Context<V>),
    cx: &mut Context<V>,
) -> Task<Result<Option<PathBuf>, SharedString>> {
    let view = cx.weak_entity();
    let path = pick_new_file(&name, cx);
    cx.spawn(async move |_, cx| {
        let Some(path) = path.await? else {
            return Ok(None);
        };
        if view.update(cx, chosen).is_err() {
            return Ok(None);
        }
        cx.background_spawn(async move {
            match write_verified(&path, file.expose()) {
                Ok(()) => Ok(Some(path)),
                Err(error) => {
                    LOG.warn(
                        format_args!("recovery file not saved: {}", error.kind()),
                        Metadata::new(),
                    );
                    Err("The file could not be saved there. Choose another place.".into())
                }
            }
        })
        .await
    })
}

#[cfg(test)]
mod tests {
    // Not `super::*`: `gpui::*` brings in a `test` macro that shadows the built-in one.
    use std::os::unix::fs::PermissionsExt as _;

    use super::write_verified;

    #[test]
    fn a_saved_file_is_private_and_complete() {
        let dir = std::env::temp_dir().join(format!("voult-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recovery.pdf");
        std::fs::write(&path, b"an older, longer file").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut old = std::fs::File::open(&path).unwrap();
        write_verified(&path, b"new").unwrap();
        // Replaced, not written into: a failure half way would have lost it.
        let mut kept = String::new();
        std::io::Read::read_to_string(&mut old, &mut kept).unwrap();
        assert_eq!(kept, "an older, longer file");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(write_verified(&dir.join("no/such"), b"x").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
