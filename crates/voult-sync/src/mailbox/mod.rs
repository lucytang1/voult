//! A folder at a cloud provider that computers leave packs of frames in
//! (DESIGN section 5). The provider is as untrusted as any peer.

mod drive;
mod dropbox;
mod folder;
mod http;
pub mod join;
mod plan;
mod run;

use std::future::Future;
use std::time::Duration;

pub use drive::Drive;
pub use dropbox::Dropbox;
pub use folder::Folder;
pub use plan::Knowledge;
pub use run::{Handle, Outcome, State, Status, round, spawn};

use logger::{Logger, VoultContext, VoultLogger};

const LOG: VoultLogger = Logger::create(VoultContext::Mailbox);

/// Most entries a listing may have. Far above any honest folder.
const MAX_LISTING: usize = 100_000;
/// Longer names are not ours and are not worth holding on to.
const MAX_NAME: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteFile {
    pub id: String,
    pub name: String,
    pub size: u64,
    /// Seconds since 1970, by the provider's clock. Only ages join files.
    pub modified: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailboxError {
    #[error("sign in again")]
    SignIn,
    #[error("offline")]
    Offline,
    #[error("rate limited")]
    RateLimited(Option<Duration>),
    #[error("the file is gone")]
    Gone,
    #[error("the storage is full")]
    Full,
    /// Never holds ids, names, URLs or response bodies.
    #[error("{0}")]
    Other(String),
}

pub trait Mailbox: Send + Sync {
    fn list(&self) -> impl Future<Output = Result<Vec<RemoteFile>, MailboxError>> + Send;
    /// At most `MAX_PACK` bytes.
    fn get(&self, id: &str) -> impl Future<Output = Result<Vec<u8>, MailboxError>> + Send;
    fn put(
        &self,
        name: &str,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<String, MailboxError>> + Send;
    /// Deleting what is already gone succeeds.
    fn delete(&self, id: &str) -> impl Future<Output = Result<(), MailboxError>> + Send;
}

pub enum AnyMailbox {
    Folder(Folder),
    Drive(Drive),
    Dropbox(Dropbox),
}

macro_rules! dispatch {
    ($any:expr, $m:ident => $call:expr) => {
        match $any {
            AnyMailbox::Folder($m) => $call.await,
            AnyMailbox::Drive($m) => $call.await,
            AnyMailbox::Dropbox($m) => $call.await,
        }
    };
}

impl Mailbox for AnyMailbox {
    async fn list(&self) -> Result<Vec<RemoteFile>, MailboxError> {
        dispatch!(self, m => m.list())
    }
    async fn get(&self, id: &str) -> Result<Vec<u8>, MailboxError> {
        dispatch!(self, m => m.get(id))
    }
    async fn put(&self, name: &str, bytes: Vec<u8>) -> Result<String, MailboxError> {
        dispatch!(self, m => m.put(name, bytes))
    }
    async fn delete(&self, id: &str) -> Result<(), MailboxError> {
        dispatch!(self, m => m.delete(id))
    }
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `v1.<vault tag>.<device tag>.<32 hex>.pack`, as (vault tag, device tag).
fn pack_name(name: &str) -> Option<(&str, &str)> {
    let mut parts = name.strip_prefix("v1.")?.strip_suffix(".pack")?.split('.');
    let (vault, device, random) = (parts.next()?, parts.next()?, parts.next()?);
    (parts.next().is_none() && is_hex(vault, 16) && is_hex(device, 16) && is_hex(random, 32))
        .then_some((vault, device))
}

fn random<const N: usize>() -> Result<[u8; N], MailboxError> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|_| MailboxError::Other("no randomness".into()))?;
    Ok(out)
}

#[cfg(test)]
mod tests;
