//! Cluster lineage: a durable, wire-carried `u64` naming the history a replica belongs to.
//!
//! Two replicas sharing a `cluster_id` may still belong to *different* Raft histories
//! (e.g. a single-node founder upgraded in place with `[1]` while fresh nodes 2 and 3 were
//! bootstrapped with `[1, 2, 3]`). Their logs disagree at the same indexes, so a replica
//! must never step a term, grant a vote, accept an `Append` / `InstallSnapshot` or answer
//! a read on behalf of another history. Every [`crate::ha::msg::Message`] carries its
//! sender's lineage; [`crate::ha::node::RaftNode::step`] drops a message whose nonzero
//! lineage differs from its own nonzero lineage before anything else happens.
//!
//! Assignment (strictly nonzero once established, persisted in the hard-state sidecar
//! and every snapshot this replica publishes):
//!
//! * **fresh bootstrap** (`self.id ∈ initial_voters`, empty store): [`fresh`] of
//!   `(cluster_id, sorted initial_voters)` — every founding member computes the same id;
//! * **single-node legacy upgrade** (`initial_voters == [self.id]` over a pre-HA WAL or
//!   raw checkpoint): [`upgrade`] of `(cluster_id, self.id, upgrade commit index)`;
//! * **offline seed** (`rustkube ctl snapshot restore --ha-seed`, F-060): [`seeded`] of
//!   `(cluster_id, sorted voters, archive SHA-256)`, so voters seeded independently
//!   (one host each) from the same archive and token agree, and two seeds of different
//!   archives fence each other;
//! * **joining learner** (`self.id ∉ initial_voters`): `0` (unassigned) until the first
//!   `Append` / `InstallSnapshot` of a leader carrying a nonzero lineage is adopted.
//!   Adoption is strictly limited to that case
//!   ([`crate::ha::node::RaftNode::may_adopt_lineage`]: no lineage, not a voter, nothing
//!   committed, no snapshot): an established voter never adopts a foreign lineage, and no
//!   HA artifact (sidecar, authoritative snapshot, wire snapshot) without one is ever
//!   accepted as proof of an established history.
//!
//! The two derivations use distinct domain tags *and* disjoint ranges (bit 63 clear for
//! [`fresh`], set for [`upgrade`]), so an upgraded founder never shares a lineage with a
//! fresh quorum bootstrapped over the same `cluster_id`, whatever the hash values.

use crate::ha::conf::NodeId;

/// Unassigned lineage (joining learner; fences nothing).
pub const UNASSIGNED: u64 = 0;

/// Bit 63: set on every [`upgrade`] lineage, clear on every [`fresh`] lineage.
pub const UPGRADE_BIT: u64 = 1 << 63;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// splitmix64 finalizer: spreads FNV's weak high bits.
const fn mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Lineage of a cluster freshly bootstrapped with `voters` (order and duplicates do not
/// matter). Never `0`, never has [`UPGRADE_BIT`].
#[must_use]
pub fn fresh(cluster_id: u64, voters: &[NodeId]) -> u64 {
    let mut v = voters.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut h = fnv(FNV_OFFSET, b"rk-ha-lineage/fresh");
    h = fnv(h, &cluster_id.to_le_bytes());
    h = fnv(h, &u64::try_from(v.len()).unwrap_or(u64::MAX).to_le_bytes());
    for id in v {
        h = fnv(h, &id.to_le_bytes());
    }
    (mix(h) & !UPGRADE_BIT) | 1
}

/// Lineage of the 1-voter cluster founded by upgrading replica `id`'s pre-HA store in
/// place at `commit` (the upgrade snapshot's index). Never `0`, always has
/// [`UPGRADE_BIT`].
#[must_use]
pub fn upgrade(cluster_id: u64, id: NodeId, commit: u64) -> u64 {
    let mut h = fnv(FNV_OFFSET, b"rk-ha-lineage/legacy-upgrade");
    h = fnv(h, &cluster_id.to_le_bytes());
    h = fnv(h, &id.to_le_bytes());
    h = fnv(h, &commit.to_le_bytes());
    mix(h) | UPGRADE_BIT | 1
}

/// Lineage of a cluster seeded offline from the archive with SHA-256 `archive` (F-060):
/// the same for every voter seeded from that archive with the same `cluster_id` and
/// voter set (order and duplicates do not matter). Never `0`, never has [`UPGRADE_BIT`];
/// a domain tag distinct from [`fresh`].
#[must_use]
pub fn seeded(cluster_id: u64, voters: &[NodeId], archive: &[u8; 32]) -> u64 {
    let mut v = voters.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut h = fnv(FNV_OFFSET, b"rk-ha-lineage/seeded");
    h = fnv(h, &cluster_id.to_le_bytes());
    h = fnv(h, archive);
    h = fnv(h, &u64::try_from(v.len()).unwrap_or(u64::MAX).to_le_bytes());
    for id in v {
        h = fnv(h, &id.to_le_bytes());
    }
    (mix(h) & !UPGRADE_BIT) | 1
}

/// `true` when two lineages fence each other: both assigned and different.
#[must_use]
pub const fn conflicts(a: u64, b: u64) -> bool {
    a != UNASSIGNED && b != UNASSIGNED && a != b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_is_order_free_and_distinct_per_archive_and_from_fresh() {
        let a = seeded(7, &[1, 2, 3], &[1; 32]);
        assert_eq!(a, seeded(7, &[3, 2, 1, 1], &[1; 32]));
        assert_ne!(a, seeded(7, &[1, 2, 3], &[2; 32]));
        assert_ne!(a, seeded(8, &[1, 2, 3], &[1; 32]));
        assert_ne!(a, fresh(7, &[1, 2, 3]));
        assert!(a != UNASSIGNED && a & UPGRADE_BIT == 0);
    }

    #[test]
    fn fresh_is_order_free_nonzero_and_disjoint_from_upgrade() {
        let a = fresh(7, &[1, 2, 3]);
        assert_eq!(a, fresh(7, &[3, 1, 2, 2]));
        assert_ne!(a, fresh(8, &[1, 2, 3]));
        assert_ne!(a, fresh(7, &[1, 2]));
        assert_ne!(a, 0);
        assert_eq!(a & UPGRADE_BIT, 0);
        for commit in 0..64 {
            let u = upgrade(7, 1, commit);
            assert_ne!(u, 0);
            assert_ne!(u & UPGRADE_BIT, 0);
            assert_ne!(u, a);
            assert_ne!(u, fresh(7, &[1]));
        }
        assert_ne!(upgrade(7, 1, 5), upgrade(7, 2, 5));
        assert!(conflicts(a, upgrade(7, 1, 5)));
        assert!(!conflicts(a, 0) && !conflicts(0, a) && !conflicts(a, a));
    }
}
