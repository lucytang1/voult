//! Turns counted data frames into the current vault. `DESIGN.md` section 6.

use std::collections::{BTreeMap, HashMap};

use crate::crypto::{EpochKey, PasswordRecord};
use crate::graph::Graph;
use crate::ids::{EpochId, FolderId, FrameHash, ItemId, PrincipalId};
use crate::ops::{Op, Value};

/// Decrypted operations by frame. Kept while unlocked, dropped (and wiped) on lock.
#[derive(Default)]
pub struct Opened {
    pub ops: HashMap<FrameHash, Vec<Op>>,
    /// Data frames that could not be read, with the epoch they need.
    pub unreadable: HashMap<FrameHash, EpochId>,
}

impl Opened {
    /// Decrypts every data frame not opened yet, in parallel. Call again after new
    /// frames or new epoch keys arrive; only the missing ones are processed.
    pub fn update(&mut self, graph: &Graph, keys: &BTreeMap<EpochId, EpochKey>) {
        let _ = (graph, keys);
        todo!()
    }
}

/// One write to a field, as shown in history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub value: Value,
    pub frame: FrameHash,
    pub author: PrincipalId,
    pub created_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The current value, first; then older or losing ones in canonical order, newest first.
    pub writes: Vec<Write>,
    /// Concurrent values that differ from the current one (indexes into `writes`).
    pub rivals: Vec<usize>,
}

impl Field {
    pub fn value(&self) -> &Value {
        &self.writes[0].value
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub fields: BTreeMap<String, Field>,
    pub trashed: bool,
    pub created_ms: u64,
    pub modified_ms: u64,
    /// "Two versions": the password was changed differently at the same time.
    pub two_versions: bool,
}

/// The current vault. Equal frame sets give equal states.
#[derive(Clone, Default)]
pub struct State {
    pub items: BTreeMap<ItemId, Item>,
    pub folders: BTreeMap<FolderId, String>,
    pub settings: BTreeMap<String, Value>,
    pub password: Option<(FrameHash, PasswordRecord)>,
}

impl State {
    pub fn fold(graph: &Graph, opened: &Opened) -> Self {
        let _ = (graph, opened);
        todo!()
    }
    /// The item's folder, or `None` (Unfiled) when it has none or it was deleted.
    pub fn folder_of(&self, item: &Item) -> Option<FolderId> {
        let _ = item;
        todo!()
    }
}
