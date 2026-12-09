//! Cold-path consensus observability: role / term / leader transitions, failed
//! linearizable read barriers, slow WAL batches and event-loop stalls.
//!
//! [`crate::ha::node::RaftNode`] records one [`RoleTransition`] (in a bounded queue,
//! [`MAX_PENDING_TRANSITIONS`]) on every role, term or known-leader change and on every
//! campaign it starts; [`crate::ha::HaRaftStore`] drains them after each poll and hands
//! every [`RaftObservation`] to the optional [`RaftObserver`] of its
//! [`crate::ha::HaStoreConfig`]. This crate carries no logging framework: the embedding
//! binary formats [`RaftObservation::event`] plus the `key=value` [`core::fmt::Display`]
//! detail into its own structured log line.
//!
//! Everything here is a rare event (elections, step-downs, failures): nothing on the
//! per-entry replication / apply path allocates or formats.

use core::fmt;
use std::sync::Arc;

use crate::ha::conf::NodeId;
use crate::ha::node::Role;

/// Transitions a [`crate::ha::node::RaftNode`] keeps while nobody drains them (the
/// oldest is dropped first): a simulation that never observes stays bounded.
pub const MAX_PENDING_TRANSITIONS: usize = 64;

/// A WAL batch (entries + hard-state sidecar + watermark) slower than this is reported
/// as [`RaftObservation::SlowPersist`].
pub const SLOW_PERSIST_MS: u64 = 200;

/// Failed read barriers are reported at most once per this many milliseconds (the
/// count of the interval is aggregated into one [`RaftObservation::ReadsFailed`]).
pub const READ_FAILURE_REPORT_MS: u64 = 1_000;

/// Peer traffic dropped for a foreign cluster ID or lineage is reported at most once per
/// this many milliseconds per source (transport, node), the interval's drops aggregated
/// into one [`RaftObservation::ForeignPeer`].
pub const FOREIGN_PEER_REPORT_MS: u64 = 10_000;

/// Which identity of a peer's traffic differs from this replica's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ForeignMismatch {
    /// The frame's cluster ID (the servers' `--cluster-id` token): rejected by the
    /// peer transport, which closes the connection.
    ClusterId,
    /// The message's cluster lineage ([`crate::ha::lineage`]: another bootstrap,
    /// upgrade or seed): dropped by [`crate::ha::node::RaftNode::step`].
    Lineage,
}

impl ForeignMismatch {
    /// `mismatch=<name>` of the log line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClusterId => "cluster_id",
            Self::Lineage => "lineage",
        }
    }

    const fn hint(self) -> &'static str {
        match self {
            Self::ClusterId => "the peer runs with another --cluster-id token",
            Self::Lineage => {
                "the peer holds another cluster history (bootstrap, upgrade or seed archive / voter set)"
            }
        }
    }
}

/// Why a replica's role, term or known leader changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransitionReason {
    /// The randomized election timer fired without leader contact: a (pre-)campaign.
    ElectionTimeout,
    /// An unanswered pre-vote round is retried
    /// ([`crate::ha::node::RaftNode::pre_vote_retry_ticks`], F-053).
    PreVoteRetry,
    /// A quorum granted the pre-vote: the real election starts (term + 1).
    PreVoteWon,
    /// The leader handed over leadership (`TimeoutNow`): a forced campaign.
    TransferTimeoutNow,
    /// Sole voter of its membership: campaigns at once.
    SoleVoter,
    /// A quorum granted the vote: elected leader.
    QuorumWon,
    /// A quorum rejected the (pre-)vote: back to follower.
    VoteRejected,
    /// A leader without a quorum of recent contact for an election timeout steps down.
    CheckQuorumLost,
    /// A (non-pre) vote request of a higher term.
    HigherTermVote,
    /// `Append` / `Heartbeat` / `InstallSnapshot` from the leader of a higher term.
    HigherTermLeader,
    /// Any other message of a higher term (a response, a read request, ...).
    HigherTermRpc,
    /// Leader traffic of the current term: the leader became known (or changed).
    LeaderDiscovered,
    /// A committed membership change removed this leader (Raft §4.2.2).
    RemovedFromConfig,
}

impl TransitionReason {
    /// Stable `snake_case` label emitted as `reason=<label>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElectionTimeout => "election_timeout",
            Self::PreVoteRetry => "pre_vote_retry",
            Self::PreVoteWon => "pre_vote_won",
            Self::TransferTimeoutNow => "transfer_timeout_now",
            Self::SoleVoter => "sole_voter",
            Self::QuorumWon => "quorum_won",
            Self::VoteRejected => "vote_rejected",
            Self::CheckQuorumLost => "check_quorum_lost",
            Self::HigherTermVote => "higher_term_vote",
            Self::HigherTermLeader => "higher_term_leader",
            Self::HigherTermRpc => "higher_term_rpc",
            Self::LeaderDiscovered => "discovered_leader",
            Self::RemovedFromConfig => "removed_from_config",
        }
    }
}

/// One role / term / known-leader change (or a campaign start) of a replica.
///
/// Durations are logical Raft ticks; [`TransitionLog`] scales them by the tick period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleTransition {
    /// The replica.
    pub node_id: NodeId,
    /// Role before.
    pub old_role: Role,
    /// Role after.
    pub new_role: Role,
    /// Term before.
    pub old_term: u64,
    /// Term after.
    pub new_term: u64,
    /// Known leader before (`0`: none).
    pub old_leader: NodeId,
    /// Known leader after (`0`: none).
    pub new_leader: NodeId,
    /// Why.
    pub reason: TransitionReason,
    /// Ticks spent in the previous `(role, term, leader)` state.
    pub elapsed_ticks: u64,
    /// Ticks since the last leader contact: for a follower / candidate the last
    /// `Append` / `Heartbeat` / snapshot of a leader; for a leader the last check-quorum
    /// window that found a quorum of voters active.
    pub idle_ticks: u64,
    /// Votes granted (a (pre-)candidate's tally) or voters recently active (a leader
    /// stepping down) — meaningful only when [`Self::quorum`] is nonzero.
    pub votes: u32,
    /// Quorum size the [`Self::votes`] are measured against (`0`: not applicable).
    pub quorum: u32,
    /// Last log index at the transition.
    pub last_index: u64,
    /// Commit index at the transition.
    pub commit: u64,
}

// Cold event, copied once per transition: keep it a few cache lines at most.
const _: () = assert!(core::mem::size_of::<RoleTransition>() <= 128);

impl RoleTransition {
    /// Event name of the transition (the `event=<name>` of a log line).
    #[must_use]
    pub const fn event(&self) -> &'static str {
        match (self.old_role, self.new_role) {
            (_, Role::Leader) => "leader_elected",
            (_, Role::PreCandidate) => "pre_vote_started",
            (_, Role::Candidate) => "election_started",
            (Role::Leader, Role::Follower) => "leader_stepped_down",
            (_, Role::Follower) => "leader_changed",
        }
    }
}

/// [`RoleTransition`] rendered with a tick period: `key=value` pairs, durations in ms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionLog {
    /// The transition.
    pub transition: RoleTransition,
    /// Tick period (ms) the logical durations are scaled by.
    pub tick_ms: u64,
}

impl fmt::Display for TransitionLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = &self.transition;
        write!(
            f,
            "node_id={} old_role={} new_role={} old_term={} new_term={} old_leader={} \
             new_leader={} reason={} elapsed_ms={} idle_ms={}",
            t.node_id,
            t.old_role.as_str(),
            t.new_role.as_str(),
            t.old_term,
            t.new_term,
            t.old_leader,
            t.new_leader,
            t.reason.as_str(),
            t.elapsed_ticks.saturating_mul(self.tick_ms),
            t.idle_ticks.saturating_mul(self.tick_ms)
        )?;
        if t.quorum > 0 {
            write!(f, " votes={}/{}", t.votes, t.quorum)?;
        }
        write!(f, " last_index={} commit={}", t.last_index, t.commit)
    }
}

/// A rare consensus event worth an operational log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaftObservation {
    /// A role / term / leader change or a campaign start (`INFO`).
    Transition(TransitionLog),
    /// Linearizable read barriers that failed since the last report (`WARN`; at most one
    /// report per [`READ_FAILURE_REPORT_MS`]).
    ReadsFailed {
        /// The replica.
        node_id: NodeId,
        /// Barriers failed since the previous report.
        count: u64,
        /// Current term.
        term: u64,
        /// Current role.
        role: Role,
        /// Known leader (`0`: none).
        leader: NodeId,
    },
    /// One WAL writer batch took at least [`SLOW_PERSIST_MS`] (`WARN`).
    SlowPersist {
        /// The replica.
        node_id: NodeId,
        /// Wall time of the batch (writes, fsyncs, sidecar publish).
        fsync_ms: u64,
        /// Persist jobs in the batch.
        jobs: usize,
        /// The batch also made a new `(term, vote)` durable (an election's sidecar write).
        hard_state: bool,
    },
    /// The consensus event loop went this long between two polls (`WARN`): ticks, votes
    /// and heartbeats were all delayed (CPU starvation, a blocked WAL hand-off, ...).
    LoopStall {
        /// The replica.
        node_id: NodeId,
        /// Wall time since the previous poll started.
        gap_ms: u64,
        /// Current term.
        term: u64,
        /// Current role.
        role: Role,
        /// Known leader (`0`: none).
        leader: NodeId,
    },
    /// Peer traffic of another cluster was rejected (`WARN`; at most one report per
    /// [`FOREIGN_PEER_REPORT_MS`] per source): such a peer can never vote with, replicate
    /// to or lead this replica.
    ForeignPeer {
        /// The replica.
        node_id: NodeId,
        /// The sender the last rejected message claimed (not authenticated yet for a
        /// [`ForeignMismatch::ClusterId`] frame).
        from: NodeId,
        /// What differs.
        mismatch: ForeignMismatch,
        /// This replica's value.
        ours: u64,
        /// The last rejected message's value.
        theirs: u64,
        /// Messages rejected since the previous report.
        count: u64,
    },
}

impl RaftObservation {
    /// Event name (the `event=<name>` of a log line).
    #[must_use]
    pub const fn event(&self) -> &'static str {
        match self {
            Self::Transition(t) => t.transition.event(),
            Self::ReadsFailed { .. } => "read_barrier_failed",
            Self::SlowPersist { .. } => "wal_slow_persist",
            Self::LoopStall { .. } => "event_loop_stalled",
            Self::ForeignPeer { .. } => "foreign_peer_rejected",
        }
    }

    /// `true` for a degraded condition (`WARN`), `false` for a lifecycle event (`INFO`).
    #[must_use]
    pub const fn is_warning(&self) -> bool {
        !matches!(self, Self::Transition(_))
    }
}

impl fmt::Display for RaftObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transition(t) => fmt::Display::fmt(t, f),
            Self::ReadsFailed {
                node_id,
                count,
                term,
                role,
                leader,
            } => write!(
                f,
                "node_id={node_id} count={count} term={term} role={} leader={leader}",
                role.as_str()
            ),
            Self::SlowPersist {
                node_id,
                fsync_ms,
                jobs,
                hard_state,
            } => write!(
                f,
                "node_id={node_id} fsync_ms={fsync_ms} jobs={jobs} hard_state={hard_state}"
            ),
            Self::LoopStall {
                node_id,
                gap_ms,
                term,
                role,
                leader,
            } => write!(
                f,
                "node_id={node_id} gap_ms={gap_ms} term={term} role={} leader={leader}",
                role.as_str()
            ),
            Self::ForeignPeer {
                node_id,
                from,
                mismatch,
                ours,
                theirs,
                count,
            } => write!(
                f,
                "node_id={node_id} from={from} mismatch={} ours={ours:016x} theirs={theirs:016x} dropped={count} hint=\"{}\"",
                mismatch.as_str(),
                mismatch.hint()
            ),
        }
    }
}

type ObserverFn = dyn Fn(&RaftObservation) + Send + Sync;

/// Callback receiving every [`RaftObservation`] of a [`crate::ha::HaRaftStore`]. It runs
/// on the store's own threads (event loop, WAL writer): keep it short and non-blocking
/// (format + write one log line).
#[derive(Clone)]
pub struct RaftObserver(Arc<ObserverFn>);

impl RaftObserver {
    /// Wraps `f`.
    pub fn new(f: impl Fn(&RaftObservation) + Send + Sync + 'static) -> Self {
        RaftObserver(Arc::new(f))
    }

    /// Delivers one observation.
    pub fn emit(&self, o: &RaftObservation) {
        (self.0)(o);
    }
}

impl fmt::Debug for RaftObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RaftObserver(..)")
    }
}

/// Milliseconds of `d`, saturating.
pub(crate) fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RoleTransition {
        RoleTransition {
            node_id: 2,
            old_role: Role::Follower,
            new_role: Role::PreCandidate,
            old_term: 5,
            new_term: 5,
            old_leader: 1,
            new_leader: 0,
            reason: TransitionReason::ElectionTimeout,
            elapsed_ticks: 40,
            idle_ticks: 13,
            votes: 0,
            quorum: 0,
            last_index: 99,
            commit: 98,
        }
    }

    #[test]
    fn transition_line_scales_ticks_to_ms() {
        let o = RaftObservation::Transition(TransitionLog {
            transition: sample(),
            tick_ms: 100,
        });
        assert_eq!(o.event(), "pre_vote_started");
        assert!(!o.is_warning());
        assert_eq!(
            o.to_string(),
            "node_id=2 old_role=follower new_role=pre_candidate old_term=5 new_term=5 \
             old_leader=1 new_leader=0 reason=election_timeout elapsed_ms=4000 idle_ms=1300 \
             last_index=99 commit=98"
        );
        let won = RoleTransition {
            old_role: Role::Candidate,
            new_role: Role::Leader,
            new_term: 6,
            new_leader: 2,
            reason: TransitionReason::QuorumWon,
            votes: 2,
            quorum: 2,
            ..sample()
        };
        let line = TransitionLog {
            transition: won,
            tick_ms: 100,
        }
        .to_string();
        assert!(line.contains("reason=quorum_won"), "{line}");
        assert!(line.contains(" votes=2/2 "), "{line}");
        assert_eq!(won.event(), "leader_elected");
    }

    #[test]
    fn warnings_render_their_fields() {
        let o = RaftObservation::SlowPersist {
            node_id: 3,
            fsync_ms: 450,
            jobs: 2,
            hard_state: true,
        };
        assert!(o.is_warning());
        assert_eq!(o.event(), "wal_slow_persist");
        assert_eq!(
            o.to_string(),
            "node_id=3 fsync_ms=450 jobs=2 hard_state=true"
        );
        let r = RaftObservation::ReadsFailed {
            node_id: 1,
            count: 4,
            term: 7,
            role: Role::Candidate,
            leader: 0,
        };
        assert_eq!(r.event(), "read_barrier_failed");
        assert_eq!(
            r.to_string(),
            "node_id=1 count=4 term=7 role=candidate leader=0"
        );
        let p = RaftObservation::ForeignPeer {
            node_id: 2,
            from: 1,
            mismatch: ForeignMismatch::ClusterId,
            ours: 0xab,
            theirs: 0xcd,
            count: 9,
        };
        assert!(p.is_warning());
        assert_eq!(p.event(), "foreign_peer_rejected");
        assert_eq!(
            p.to_string(),
            "node_id=2 from=1 mismatch=cluster_id ours=00000000000000ab \
             theirs=00000000000000cd dropped=9 hint=\"the peer runs with another --cluster-id token\""
        );
    }
}
