//! Who is in the vault, as a pure function of the member frames.
//! `DESIGN.md` section 4 is normative; every rule there has a named test.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{DevicePubs, RecoveryPubs, SealedEpochKey};
use crate::ids::{EpochId, FrameHash, PrincipalId};

/// Every operation carries the epoch keys it hands out in `sealed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberOp {
    /// Signed by the recovery key.
    Genesis { recovery: RecoveryPubs, first_device: DevicePubs, epoch: EpochId, sealed: Vec<SealedEpochKey> },
    /// `sealed` holds every epoch key the signer has, sealed to the new device.
    Add { device: DevicePubs, sealed: Vec<SealedEpochKey> },
    Remove { device: PrincipalId, epoch: EpochId, sealed: Vec<SealedEpochKey> },
    Epoch { epoch: EpochId, sealed: Vec<SealedEpochKey> },
    /// Hands keys that already exist to principals that lack them.
    Share { sealed: Vec<SealedEpochKey> },
    /// Recovery key only. `sealed` holds the new epoch for every member and the
    /// signer, plus every older key for members that may lack it.
    Reset { members: Vec<DevicePubs>, epoch: EpochId, sealed: Vec<SealedEpochKey> },
    /// `sealed` holds the new epoch for everyone and every older epoch for the
    /// new recovery key. `cosign` is made by the recovery key being retired.
    RotateRecovery { recovery: RecoveryPubs, epoch: EpochId, sealed: Vec<SealedEpochKey>, cosign: Option<Cosign> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosign {
    pub old: PrincipalId,
    /// Ed25519 `[u8; 64]`; a `Vec` because serde has no 64-byte arrays.
    pub signature: Vec<u8>,
}

/// The resolved result for one set of member frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// Current computers.
    pub members: BTreeMap<PrincipalId, DevicePubs>,
    /// Ids that can never return.
    pub removed: BTreeSet<PrincipalId>,
    /// Recovery keys that may still sign `Reset`; the last one is current.
    pub recovery: Vec<RecoveryPubs>,
    /// Who can know each epoch key: all recipients and authors, valid or not.
    pub holders: BTreeMap<EpochId, BTreeSet<PrincipalId>>,
    /// Who each epoch key was sealed to.
    pub recipients: BTreeMap<EpochId, BTreeSet<PrincipalId>>,
    /// The Reset this state is based on, if any.
    pub base: Option<FrameHash>,
}

impl Membership {
    pub fn is_member(&self, id: &PrincipalId) -> bool {
        self.members.contains_key(id)
    }
    /// The recovery key that new epochs are sealed to.
    pub fn current_recovery(&self) -> &RecoveryPubs {
        self.recovery.last().expect("the genesis recovery key is never dropped")
    }
    /// Rule 7: epochs whose holders are all current, lowest id first.
    pub fn clean_epochs(&self) -> Vec<EpochId> {
        todo!()
    }
    /// Epoch keys never sealed to some current member or the current recovery key.
    pub fn missing_shares(&self) -> Vec<(EpochId, PrincipalId)> {
        todo!()
    }
}
