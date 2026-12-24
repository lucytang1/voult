//! Voult's pure logic. No I/O: callers store and move the bytes.
//!
//! Read `DESIGN.md` next to this crate first. It fixes the byte formats and the
//! membership and merge algorithms that every computer must agree on.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod fold;
pub mod frame;
pub mod generator;
pub mod graph;
pub mod ids;
pub mod import;
pub mod items;
pub mod matching;
pub mod member;
pub mod ops;
pub mod pack;
pub mod recovery;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod vault;

pub use ids::{EpochId, FolderId, FrameHash, ItemId, PrincipalId, VaultId};
