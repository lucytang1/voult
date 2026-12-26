//! A directory as a mailbox, for tests and development.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use tokio::io::AsyncReadExt;
use voult_core::pack::MAX_PACK;

use super::{MAX_LISTING, Mailbox, MailboxError, RemoteFile, random};

pub struct Folder(pub PathBuf);

/// `O_NOFOLLOW | O_NONBLOCK`: a link is not followed, and opening a pipe does
/// not wait for a writer. The standard library does not name them.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const OPEN_FLAGS: i32 = 0o400000 | 0o4000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const OPEN_FLAGS: i32 = 0o100000 | 0o4000;
#[cfg(target_os = "macos")]
const OPEN_FLAGS: i32 = 0x100 | 0x4;

fn failed(error: std::io::Error) -> MailboxError {
    match error.kind() {
        ErrorKind::NotFound => MailboxError::Gone,
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => MailboxError::Full,
        kind => MailboxError::Other(format!("folder: {kind}")),
    }
}

impl Folder {
    /// Ids are file names. Nothing that could leave the directory, and nothing
    /// hidden: that is where unfinished uploads live.
    fn path(&self, id: &str) -> Result<PathBuf, MailboxError> {
        if id.is_empty() || id.starts_with('.') || id.contains(['/', '\\', '\0']) {
            return Err(MailboxError::Gone);
        }
        Ok(self.0.join(id))
    }
}

impl Mailbox for Folder {
    async fn list(&self) -> Result<Vec<RemoteFile>, MailboxError> {
        let mut entries = tokio::fs::read_dir(&self.0).await.map_err(failed)?;
        let mut files = Vec::new();
        while let Some(entry) = entries.next_entry().await.map_err(failed)? {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            // Does not follow symlinks. Deleted meanwhile is simply not listed.
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            if !meta.is_file() || name.starts_with('.') {
                continue;
            }
            if files.len() >= MAX_LISTING {
                return Err(MailboxError::Other("folder: too many files".into()));
            }
            let modified = meta.modified().ok();
            files.push(RemoteFile {
                id: name.clone(),
                name,
                size: meta.len(),
                modified: modified
                    .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
                    .map(|age| age.as_secs()),
            });
        }
        Ok(files)
    }

    async fn get(&self, id: &str) -> Result<Vec<u8>, MailboxError> {
        let path = self.path(id)?;
        // Opened once and judged by what was opened, so that nothing swapped in
        // between matters.
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true).custom_flags(OPEN_FLAGS);
        let file = match options.open(&path).await {
            Ok(file) => file,
            Err(error) => {
                // A link, which was not followed, is no file of ours.
                let meta = tokio::fs::symlink_metadata(&path).await;
                return Err(match meta {
                    Ok(meta) if !meta.is_file() => MailboxError::Gone,
                    _ => failed(error),
                });
            }
        };
        let meta = file.metadata().await.map_err(failed)?;
        if !meta.is_file() {
            return Err(MailboxError::Gone);
        }
        if meta.len() > MAX_PACK as u64 {
            return Err(MailboxError::Other("file too large".into()));
        }
        let mut bytes = Vec::new();
        file.take(MAX_PACK as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(failed)?;
        if bytes.len() > MAX_PACK {
            return Err(MailboxError::Other("file too large".into()));
        }
        Ok(bytes)
    }

    async fn put(&self, name: &str, bytes: Vec<u8>) -> Result<String, MailboxError> {
        let target = self.path(name)?;
        let partial = self.0.join(format!(".{}", hex::encode(random::<12>()?)));
        // Renamed into place, so a reader never sees half a file.
        let done = match tokio::fs::write(&partial, bytes).await {
            Ok(()) => tokio::fs::rename(&partial, target).await,
            error => error,
        };
        if let Err(error) = done {
            let _ = tokio::fs::remove_file(&partial).await;
            return Err(failed(error));
        }
        Ok(name.to_owned())
    }

    async fn delete(&self, id: &str) -> Result<(), MailboxError> {
        match tokio::fs::remove_file(self.path(id)?).await {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(failed(error)),
            _ => Ok(()),
        }
    }
}
