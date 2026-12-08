//! Election / leader-change observability ([`rk_raft_store::ha::observe`]): every role,
//! term or leader transition of the Sans-I/O core is recorded with its reason, the old
//! and new `(role, term, leader)`, and the elapsed / idle ticks; the threaded store
//! hands them (scaled to ms) to its [`RaftObserver`].

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rk_raft_store::MemCheckpointStore;
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{NodeState, RaftNode, Role};
use rk_raft_store::ha::observe::{MAX_PENDING_TRANSITIONS, RoleTransition, TransitionReason};
use rk_raft_store::ha::{
    HaConfig, HaRaftStore, HaStoreConfig, Membership, NodeConfig, RaftObservation, RaftObserver,
    RaftTransport,
};

use crate::sim::{CLUSTER, Disk};

fn node() -> RaftNode {
    RaftNode::new(
        NodeConfig::new(CLUSTER, 1),
        NodeState {
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    )
}

fn msg(from: u64, term: u64, body: MsgBody) -> Message {
    Message {
        cluster_id: CLUSTER,
        from,
        to: 1,
        term,
        lineage_id: 0,
        body,
    }
}

fn pop(n: &mut RaftNode) -> RoleTransition {
    n.pop_transition().expect("a recorded transition")
}

/// Node 1 follows leader 2 of term 1, times out, wins the pre-vote and the election.
/// Returns the leader and the ticks it waited for the election timeout.
fn elect() -> (RaftNode, u64) {
    let mut n = node();
    n.step(msg(2, 1, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    let t = pop(&mut n);
    assert_eq!(t.reason, TransitionReason::HigherTermLeader);
    assert_eq!(
        (t.old_term, t.new_term, t.old_leader, t.new_leader),
        (0, 1, 0, 2)
    );
    assert_eq!(t.event(), "leader_changed");
    assert!(
        n.pop_transition().is_none(),
        "same-term leader contact is no transition"
    );

    let mut waited = 0;
    while n.role() == Role::Follower {
        n.tick();
        waited += 1;
        assert!(waited < 100, "no election timeout");
    }
    let t = pop(&mut n);
    assert_eq!(t.event(), "pre_vote_started");
    assert_eq!(t.reason, TransitionReason::ElectionTimeout);
    assert_eq!(
        (t.old_role, t.new_role),
        (Role::Follower, Role::PreCandidate)
    );
    assert_eq!(
        (t.old_term, t.new_term),
        (1, 1),
        "a pre-vote never bumps the term"
    );
    assert_eq!((t.old_leader, t.new_leader), (2, 0));
    assert_eq!(t.elapsed_ticks, waited, "time spent following leader 2");
    assert_eq!(t.idle_ticks, waited, "time since leader 2's last heartbeat");
    assert_eq!(t.quorum, 0);

    n.step(msg(
        2,
        2,
        MsgBody::VoteResp {
            pre: true,
            granted: true,
        },
    ));
    let t = pop(&mut n);
    assert_eq!(t.event(), "election_started");
    assert_eq!(t.reason, TransitionReason::PreVoteWon);
    assert_eq!(
        (t.old_role, t.new_role),
        (Role::PreCandidate, Role::Candidate)
    );
    assert_eq!((t.old_term, t.new_term), (1, 2));
    assert_eq!((t.votes, t.quorum), (2, 2));
    assert_eq!(t.elapsed_ticks, 0);

    n.step(msg(
        3,
        2,
        MsgBody::VoteResp {
            pre: false,
            granted: true,
        },
    ));
    let t = pop(&mut n);
    assert_eq!(t.event(), "leader_elected");
    assert_eq!(t.reason, TransitionReason::QuorumWon);
    assert_eq!((t.old_role, t.new_role), (Role::Candidate, Role::Leader));
    assert_eq!((t.old_term, t.new_term, t.new_leader), (2, 2, 1));
    assert_eq!((t.votes, t.quorum), (2, 2));
    assert_eq!(
        t.idle_ticks, waited,
        "no leader contact since leader 2's heartbeat"
    );
    assert!(n.is_leader());
    assert!(n.pop_transition().is_none());
    (n, waited)
}

#[test]
fn election_timeout_pre_vote_and_quorum_win_are_recorded() {
    let _ = elect();
}

#[test]
fn check_quorum_loss_records_the_step_down_with_active_voters() {
    let (mut n, _) = elect();
    let window = u64::from(n.config().election_ticks);
    // Window 1 passes on the peers' election-time activity; window 2 finds no contact.
    let mut ticks = 0;
    while n.is_leader() {
        n.tick();
        ticks += 1;
        assert!(ticks <= 3 * window, "leader never checked its quorum");
    }
    let t = pop(&mut n);
    assert_eq!(t.event(), "leader_stepped_down");
    assert_eq!(t.reason, TransitionReason::CheckQuorumLost);
    assert_eq!((t.old_role, t.new_role), (Role::Leader, Role::Follower));
    assert_eq!((t.old_term, t.new_term), (2, 2));
    assert_eq!((t.old_leader, t.new_leader), (1, 0));
    assert_eq!(t.elapsed_ticks, ticks, "time as leader");
    assert_eq!(ticks, 2 * window);
    assert_eq!(
        t.idle_ticks, window,
        "since the last window that saw a quorum"
    );
    assert_eq!(
        (t.votes, t.quorum),
        (1, 2),
        "only the leader itself was active"
    );
}

#[test]
fn higher_term_rpc_and_new_leader_discovery_are_recorded() {
    let (mut n, _) = elect();
    for _ in 0..3 {
        n.tick();
    }
    n.step(msg(2, 7, MsgBody::HeartbeatResp { ctx: 0 }));
    let t = pop(&mut n);
    assert_eq!(t.event(), "leader_stepped_down");
    assert_eq!(t.reason, TransitionReason::HigherTermRpc);
    assert_eq!((t.old_role, t.new_role), (Role::Leader, Role::Follower));
    assert_eq!((t.old_term, t.new_term), (2, 7));
    assert_eq!((t.old_leader, t.new_leader), (1, 0));
    assert_eq!(t.elapsed_ticks, 3);

    n.step(msg(3, 7, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    let t = pop(&mut n);
    assert_eq!(t.event(), "leader_changed");
    assert_eq!(t.reason, TransitionReason::LeaderDiscovered);
    assert_eq!(
        (t.old_term, t.new_term, t.old_leader, t.new_leader),
        (7, 7, 0, 3)
    );

    n.step(msg(2, 9, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    let t = pop(&mut n);
    assert_eq!(t.reason, TransitionReason::HigherTermLeader);
    assert_eq!(
        (t.old_term, t.new_term, t.old_leader, t.new_leader),
        (7, 9, 3, 2)
    );
    assert!(n.pop_transition().is_none());
}

#[test]
fn undrained_transitions_stay_bounded() {
    let mut n = node();
    for term in 1..=200u64 {
        n.step(msg(2, term, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    }
    let mut kept = Vec::new();
    while let Some(t) = n.pop_transition() {
        kept.push(t);
    }
    assert_eq!(kept.len(), MAX_PENDING_TRANSITIONS);
    assert_eq!(
        kept.last().map(|t| t.new_term),
        Some(200),
        "the newest are kept"
    );
}

struct NoPeers;

impl RaftTransport for NoPeers {
    fn send(&self, _msg: Message) {}
}

/// The threaded store hands every transition (ticks scaled to ms) to its observer.
#[test]
fn store_observer_sees_the_sole_voter_election() {
    let seen: Arc<Mutex<Vec<RaftObservation>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let mut cfg = HaStoreConfig::new(HaConfig::new(CLUSTER, 1, &[1]));
    cfg.tick = Duration::from_millis(5);
    cfg.observer = Some(RaftObserver::new(move |o| sink.lock().unwrap().push(*o)));
    let store = HaRaftStore::open(
        cfg,
        Disk::new(256 << 10, 4),
        MemCheckpointStore::default(),
        |_| Ok(NoPeers),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let elected = loop {
        let got = seen.lock().unwrap().iter().find_map(|o| match o {
            RaftObservation::Transition(t) if t.transition.new_role == Role::Leader => Some(*t),
            _ => None,
        });
        if let Some(t) = got {
            break t;
        }
        assert!(Instant::now() < deadline, "no leader_elected observation");
        thread::sleep(Duration::from_millis(5));
    };
    store.shutdown();
    assert_eq!(elected.tick_ms, 5);
    assert_eq!(elected.transition.reason, TransitionReason::QuorumWon);
    assert_eq!(
        (elected.transition.votes, elected.transition.quorum),
        (1, 1)
    );
    let line = RaftObservation::Transition(elected).to_string();
    assert!(
        line.starts_with("node_id=1 old_role=candidate new_role=leader "),
        "{line}"
    );
    assert!(line.contains(" reason=quorum_won elapsed_ms="), "{line}");
    let sole = |o: &RaftObservation| match o {
        RaftObservation::Transition(t) => t.transition.reason == TransitionReason::SoleVoter,
        _ => false,
    };
    let all = seen.lock().unwrap();
    assert!(all.iter().any(sole), "{all:?}");
}
