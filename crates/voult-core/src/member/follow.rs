//! One operation added to a resolution, without resolving everything again.
//!
//! X is admitted and its past is exactly the resolved set: it follows all of
//! it, so it is also last in canonical order, and the resolution is its own
//! view. What section 4 decided about the earlier operations then stays as it
//! was, because each asks only about
//!
//! - introductions and rotations that precede it, which X does not;
//! - removals it does not precede: it precedes X, so a `Remove` or `Reset` at X
//!   takes nothing from it;
//! - `T(k)` and the root line: a new replacement of a key that had none retires
//!   and outlives only what does not precede it;
//! - the base, which changes only when X is a `Reset` that becomes it: a new
//!   replacement of a key that had none follows every `Reset` of that key.
//!
//! So only X itself and the result "after the last operation" are left to do.
//!
//! X itself is decided by admission (4.2). Its signer is a member or the current
//! key in this very resolution, so it stands at X: an `Add` or rotation at X is
//! valid. An `Add` does not bring back a removed id, a rotation names a key
//! nothing named before, and a cosignature is by a listed key, which has no
//! replacement yet.

use super::*;

impl Resolution {
    /// Every part of it, in an order that does not depend on how it was made.
    #[cfg(test)]
    pub(crate) fn fingerprint(&self) -> String {
        let (judge, carry) = (&*self.judge, &self.carry);
        let mut stood: Vec<_> = self
            .stood
            .iter()
            .map(|(k, s)| (*k, s.node, s.author))
            .collect();
        stood.sort_unstable();
        let mut naming = carry.naming.clone();
        naming.sort_unstable();
        let base = judge.base.as_ref().map(|b| (b.node, &b.keep));
        let adds: BTreeMap<_, Vec<usize>> = judge
            .adds
            .iter()
            .map(|(id, a)| (*id, a.iter().map(|a| a.0).collect()))
            .collect();
        let mut resets: Vec<_> = judge.resets.iter().collect();
        resets.sort_unstable();
        let left_out: BTreeMap<_, Vec<usize>> = judge
            .left_out
            .iter()
            .map(|(id, out)| (*id, out.iter().copied().collect()))
            .map(|(id, mut out): (_, Vec<usize>)| {
                out.sort_unstable();
                (id, out)
            })
            .collect();
        let rotations: BTreeMap<_, Vec<_>> = carry
            .rotations
            .iter()
            .map(|(k, s)| (*k, s.iter().map(|s| (s.node, s.author)).collect()))
            .collect();
        format!(
            "{:?}\n{stood:?} {:?}\nbase {base:?} {:?} {adds:?} {:?} {resets:?} {left_out:?}\n\
             {:?} {naming:?} {:?} {:?} {:?} {rotations:?}",
            self.membership,
            self.places,
            judge.base_members.keys(),
            judge.removes,
            carry.keys.keys(),
            carry.root.keys,
            carry.root.entries,
            carry.deciding,
        )
    }
}

macro_rules! hit {
    ($name:literal) => {
        #[cfg(test)]
        hits::SEEN.with_borrow_mut(|s| s.insert($name));
    };
}

impl Resolution {
    /// Turns the resolution of the set `nodes[x].past` into that of the set with
    /// `x`, equal in every part to [`decide`]. `x` is admitted, not genesis,
    /// and its past is the set this resolution was made of.
    pub(crate) fn follow(&mut self, nodes: &[Node], x: usize) {
        let Some(node) = nodes.get(x) else {
            return;
        };
        let mut input = Input {
            nodes,
            ordered: Vec::new(),
            deciding: std::mem::take(&mut self.carry.deciding),
        };
        match &node.op {
            MemberOp::Add { device, .. } => self.follow_add(x, node, *device),
            MemberOp::Remove { device, .. } => {
                hit!("remove");
                let judge = Arc::make_mut(&mut self.judge);
                judge.removes.entry(*device).or_default().push(x);
                self.shut_out(&input, &BTreeSet::from([*device]));
            }
            MemberOp::Reset { .. } if self.becomes_base(&input, node) => {
                self.follow_base(&input, x);
            }
            MemberOp::Reset { .. } => self.follow_reset(&input, x, node),
            MemberOp::RotateRecovery {
                recovery, cosign, ..
            } => self.follow_rotation(&mut input, x, node, *recovery, cosign.as_ref()),
            MemberOp::Genesis { .. } | MemberOp::Epoch { .. } | MemberOp::Share { .. } => {}
        }
        self.carry.deciding = input.deciding;
    }

    fn follow_add(&mut self, x: usize, node: &Node, device: DevicePubs) {
        let id = device.id();
        hit!("add");
        if self.membership.recovery_ids.contains(&node.author) {
            hit!("add by a file");
        }
        let judge = Arc::make_mut(&mut self.judge);
        judge.note_signer(node.author);
        let adds = judge.adds.entry(id).or_default();
        adds.push((x, Arc::clone(&node.past)));
        // The id is not in `removed` (4.2), so no `Remove` names it and every
        // `Reset` that left it out precedes X: it stands. No rotation changes: one
        // that holds already has an author that stands.
        self.membership.members.insert(id, device);
    }

    /// `gone` leave: they join `removed`, and keys that stood on them fall.
    fn shut_out(&mut self, input: &Input, gone: &BTreeSet<PrincipalId>) {
        for id in gone {
            self.membership.removed.insert(*id);
            self.membership.members.remove(id);
        }
        if self.stood.iter().any(|(_, s)| gone.contains(&s.author)) {
            hit!("remove of a rotator");
            self.list_recovery(input);
        }
    }

    fn list_recovery(&mut self, input: &Input) {
        let standing = Standing {
            input,
            root: &self.carry.root,
            judge: &self.judge,
            rotations: &self.carry.rotations,
        };
        let found = recovery_list(
            &standing,
            &self.carry.keys,
            &self.carry.naming,
            &self.membership.members,
        );
        self.membership.recovery = found.keys;
        self.membership.recovery_ids = found.ids;
        self.membership.newer_lost = found.newer_lost;
        self.places = found.places;
        self.stood = found.stood;
    }

    /// 4.4: X is last, so it is the base if it is a candidate at all.
    fn becomes_base(&self, input: &Input, node: &Node) -> bool {
        let line = &self.carry.root;
        line.on.contains(&node.author)
            && input.root_stands(line, node.author, |a| node.past.contains(a), |_| false)
    }

    /// Nothing follows the new base, so the result is what it starts from.
    fn follow_base(&mut self, input: &Input, x: usize) {
        let Some(start) = start(input.nodes, x) else {
            return;
        };
        hit!("base");
        let mut judge = Judge::default();
        judge.base = Some(start.base);
        judge.base_members = start.members;
        let mut members = judge.base_members.clone();
        members
            .retain(|id, _| !start.removed.contains(id) && judge.stands(id, |_| true, |_| false));
        self.judge = Arc::new(judge);
        self.membership.members = members;
        self.membership.removed.clone_from(&start.removed);
        self.membership.base = input.nodes.get(x).map(|n| n.hash);
        self.carry.rotations = start.rotations;
        self.list_recovery(input);
    }

    /// A `Reset` that is not the base removes whom it does not list.
    fn follow_reset(&mut self, input: &Input, x: usize, node: &Node) {
        hit!("reset");
        let listed = &node.introduces;
        let judge = Arc::make_mut(&mut self.judge);
        judge.resets.push((x, Arc::clone(listed)));
        for (signer, out) in &mut judge.left_out {
            if !listed.contains(signer) {
                out.push(x);
            }
        }
        if let Some(seen) = &node.seen {
            let gone: BTreeSet<_> = seen.members.difference(listed).copied().collect();
            if !gone.is_empty() {
                hit!("reset that shuts out");
            }
            self.shut_out(input, &gone);
        }
    }

    fn follow_rotation(
        &mut self,
        input: &mut Input,
        x: usize,
        node: &Node,
        recovery: RecoveryPubs,
        cosign: Option<&Cosign>,
    ) {
        let Some(new) = node.named else {
            return;
        };
        hit!("rotation");
        self.carry.keys.insert(new, recovery);
        self.carry.naming.push(x);
        self.membership.named.insert(new);

        if let Some(old) = cosign.map(|c| c.old) {
            // `T(old)` was empty: from here on `old` is retired.
            input.deciding.insert(old, vec![x]);
            if self.carry.root.on.contains(&old) {
                hit!("rotation on the root line");
                // The line goes on: every earlier key has a replacement, and
                // every earlier rotation is outlived by this one.
                self.carry.root.keys.push(new);
                self.carry.root.on.insert(new);
                self.carry.root.entries.push(x);
                self.membership.root.push(new);
                self.membership.recovery.clear();
                self.membership.recovery_ids.clear();
                self.places.clear();
                self.stood.clear();
            } else if let Some(at) = self.membership.recovery_ids.iter().position(|k| *k == old) {
                hit!("rotation off the root line");
                self.membership.recovery.remove(at);
                self.membership.recovery_ids.remove(at);
                self.places.remove(at);
                self.stood.retain(|(k, _)| *k != old);
            }
        }

        // The author is a member and nothing outlives X: the key stands on it,
        // and X is the newest operation, so its place is the last.
        Arc::make_mut(&mut self.judge).note_signer(node.author);
        let rotation = Rotation {
            node: x,
            author: node.author,
        };
        self.carry.rotations.entry(new).or_default().push(rotation);
        self.membership.recovery.push(recovery);
        self.membership.recovery_ids.push(new);
        self.membership.newer_lost = false;
        self.places.push(x);
        self.stood.push((new, rotation));
    }
}

/// Which ways through [`Resolution::follow`] this thread has taken, so that the
/// tests can show they reach every one.
#[cfg(test)]
pub(crate) mod hits {
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    thread_local!(pub(crate) static SEEN: RefCell<BTreeSet<&'static str>> = RefCell::default());

    pub(crate) const ALL: [&str; 10] = [
        "add",
        "add by a file",
        "remove",
        "remove of a rotator",
        "base",
        "reset",
        "reset that shuts out",
        "rotation",
        "rotation on the root line",
        "rotation off the root line",
    ];
}
