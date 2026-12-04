//! Cluster membership (voters + learners) and single-step membership changes.
//!
//! Changes are **single-server** steps (Raft dissertation §4.1): at most one change is
//! in flight (the leader refuses a second one until the first is applied) and the
//! leader must have committed an entry of its own term first, which closes the known
//! single-server-change hazard. A change takes effect **immediately when appended to the
//! log** (and rolls back cleanly if an uncommitted suffix is truncated), while snapshots
//! persist the membership at their applied index.
//!
//! Every membership-change log entry also carries the **complete** membership it
//! produces ([`Membership::reflects`] ties the two together), so a replica that joins
//! with no configuration and catches up purely by log replay from index 1 adopts the
//! exact cluster voter + learner set at every change instead of deriving one from the
//! empty set it booted with (which would make a promoted joiner a sole voter).

use crate::codec::CodecError;
use crate::ha::wire::{Rd, put_u32, put_u64};

/// Replica identifier (`0` is reserved: "none").
pub type NodeId = u64;

/// Largest accepted membership (voters + learners) on the wire.
pub const MAX_MEMBERS: usize = 64;

/// The voting and non-voting members of a cluster at one log index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    voters: Vec<NodeId>,
    learners: Vec<NodeId>,
}

/// One single-step membership change (a replicated log entry).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfChange {
    /// Add a non-voting learner (receives the log / snapshots, never counted in quorums).
    AddLearner(NodeId),
    /// Promote a caught-up learner to voter.
    PromoteLearner(NodeId),
    /// Remove a voter or learner.
    RemoveMember(NodeId),
}

impl ConfChange {
    /// The member the change is about.
    #[must_use]
    pub const fn node(self) -> NodeId {
        match self {
            Self::AddLearner(n) | Self::PromoteLearner(n) | Self::RemoveMember(n) => n,
        }
    }

    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::AddLearner(_) => 1,
            Self::PromoteLearner(_) => 2,
            Self::RemoveMember(_) => 3,
        }
    }

    pub(crate) fn from_tag(tag: u8, node: NodeId) -> Result<Self, CodecError> {
        if node == 0 {
            return Err(CodecError::Invalid("member id 0"));
        }
        match tag {
            1 => Ok(Self::AddLearner(node)),
            2 => Ok(Self::PromoteLearner(node)),
            3 => Ok(Self::RemoveMember(node)),
            t => Err(CodecError::BadTag(t)),
        }
    }
}

impl Membership {
    /// A membership of `voters` (deduplicated, sorted) and no learners.
    #[must_use]
    pub fn with_voters(voters: &[NodeId]) -> Self {
        let mut v: Vec<NodeId> = voters.iter().copied().filter(|&n| n != 0).collect();
        v.sort_unstable();
        v.dedup();
        Membership {
            voters: v,
            learners: Vec::new(),
        }
    }

    /// Validates and builds a bootstrap membership from `voters` (deduplicated, sorted,
    /// `0` ignored), rejecting configurations exceeding [`MAX_MEMBERS`].
    pub fn bootstrap(voters: &[NodeId]) -> Result<Self, &'static str> {
        let m = Self::with_voters(voters);
        if m.voters.len() > MAX_MEMBERS {
            return Err("initial_voters exceeds MAX_MEMBERS");
        }
        Ok(m)
    }

    /// Voting members (ascending).
    #[must_use]
    pub fn voters(&self) -> &[NodeId] {
        &self.voters
    }

    /// Learners (ascending).
    #[must_use]
    pub fn learners(&self) -> &[NodeId] {
        &self.learners
    }

    /// `true` when `id` votes.
    #[must_use]
    pub fn is_voter(&self, id: NodeId) -> bool {
        self.voters.binary_search(&id).is_ok()
    }

    /// `true` when `id` is a learner.
    #[must_use]
    pub fn is_learner(&self, id: NodeId) -> bool {
        self.learners.binary_search(&id).is_ok()
    }

    /// `true` when `id` is a voter or a learner.
    #[must_use]
    pub fn contains(&self, id: NodeId) -> bool {
        self.is_voter(id) || self.is_learner(id)
    }

    /// Every member (voters then learners).
    pub fn members(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.voters.iter().chain(&self.learners).copied()
    }

    /// Votes needed for a majority (`0` for an empty voter set).
    #[must_use]
    pub fn quorum(&self) -> usize {
        if self.voters.is_empty() {
            0
        } else {
            self.voters.len() / 2 + 1
        }
    }

    /// The membership after `change`, or why the change is impossible.
    pub fn apply(&self, change: ConfChange) -> Result<Membership, &'static str> {
        let mut next = self.clone();
        match change {
            ConfChange::AddLearner(n) => {
                if n == 0 {
                    return Err("invalid node id 0");
                }
                if self.contains(n) {
                    return Err("node is already a member");
                }
                if self.members().count() >= MAX_MEMBERS {
                    return Err("membership is full");
                }
                insert_sorted(&mut next.learners, n);
            }
            ConfChange::PromoteLearner(n) => {
                if !self.is_learner(n) {
                    return Err("only a learner can be promoted");
                }
                next.learners.retain(|&x| x != n);
                insert_sorted(&mut next.voters, n);
            }
            ConfChange::RemoveMember(n) => {
                if !self.contains(n) {
                    return Err("node is not a member");
                }
                if self.is_voter(n) && self.voters.len() == 1 {
                    return Err("cannot remove the last voter");
                }
                next.voters.retain(|&x| x != n);
                next.learners.retain(|&x| x != n);
            }
        }
        Ok(next)
    }

    /// `true` when this membership is a possible result of `change`: the member it is
    /// about ended up where the change puts it, and at least one voter remains.
    #[must_use]
    pub fn reflects(&self, change: ConfChange) -> bool {
        let placed = match change {
            ConfChange::AddLearner(n) => self.is_learner(n),
            ConfChange::PromoteLearner(n) => self.is_voter(n),
            ConfChange::RemoveMember(n) => !self.contains(n),
        };
        placed && !self.voters.is_empty()
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        put_u32(out, u32::try_from(self.voters.len()).unwrap_or(u32::MAX));
        put_u32(out, u32::try_from(self.learners.len()).unwrap_or(u32::MAX));
        for &v in self.voters.iter().chain(&self.learners) {
            put_u64(out, v);
        }
    }

    pub(crate) fn decode(r: &mut Rd<'_>) -> Result<Self, CodecError> {
        let nv = usize::try_from(r.u32()?).map_err(|_big| CodecError::TooLarge)?;
        let nl = usize::try_from(r.u32()?).map_err(|_big| CodecError::TooLarge)?;
        if nv.saturating_add(nl) > MAX_MEMBERS {
            return Err(CodecError::Invalid("membership too large"));
        }
        let mut voters = Vec::with_capacity(nv);
        for _ in 0..nv {
            voters.push(r.u64()?);
        }
        let mut learners = Vec::with_capacity(nl);
        for _ in 0..nl {
            learners.push(r.u64()?);
        }
        let sorted = |v: &[NodeId]| v.windows(2).all(|w| matches!(w, [a, b] if a < b));
        if !sorted(&voters) || !sorted(&learners) || voters.iter().chain(&learners).any(|&n| n == 0)
        {
            return Err(CodecError::Invalid("membership not sorted / has id 0"));
        }
        if voters.iter().any(|v| learners.binary_search(v).is_ok()) {
            return Err(CodecError::Invalid("member is both voter and learner"));
        }
        Ok(Membership { voters, learners })
    }
}

fn insert_sorted(v: &mut Vec<NodeId>, n: NodeId) {
    if let Err(at) = v.binary_search(&n) {
        v.insert(at, n);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn single_step_changes() {
        let m = Membership::with_voters(&[3, 1, 2, 2]);
        assert_eq!(m.voters(), &[1, 2, 3]);
        assert_eq!(m.quorum(), 2);
        let m = m.apply(ConfChange::AddLearner(4)).unwrap();
        assert!(m.is_learner(4) && !m.is_voter(4));
        assert!(m.apply(ConfChange::AddLearner(4)).is_err());
        assert!(m.apply(ConfChange::PromoteLearner(1)).is_err());
        assert!(
            m.reflects(ConfChange::AddLearner(4)) && !m.reflects(ConfChange::PromoteLearner(4))
        );
        let m = m.apply(ConfChange::PromoteLearner(4)).unwrap();
        assert_eq!(m.voters(), &[1, 2, 3, 4]);
        assert!(m.reflects(ConfChange::PromoteLearner(4)));
        assert_eq!(m.quorum(), 3);
        let m = m.apply(ConfChange::RemoveMember(2)).unwrap();
        assert_eq!(m.voters(), &[1, 3, 4]);
        // An empty membership cannot reflect a change until at least one voter exists.
        let empty = Membership::default();
        let joined = empty.apply(ConfChange::AddLearner(4)).unwrap();
        assert!(!joined.reflects(ConfChange::AddLearner(4)));
        let joined = joined.apply(ConfChange::PromoteLearner(4)).unwrap();
        assert!(joined.reflects(ConfChange::PromoteLearner(4)));
        let one = Membership::with_voters(&[7]);
        assert!(one.apply(ConfChange::RemoveMember(7)).is_err());
        let mut buf = Vec::new();
        m.encode(&mut buf);
        let back = Membership::decode(&mut Rd::new(&buf)).unwrap();
        assert_eq!(back, m);
    }
}
