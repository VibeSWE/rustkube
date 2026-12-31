//! F-053 (P1): leader-crash failover within the `three-node-ha` budget (5 s = 50 ticks
//! of the production 100 ms tick) at the production HA election timing
//! (`--raft-election-ticks 20`, heartbeat 2 ticks: the F-027 "Option A" window).
//!
//! Every seed elects a leader in a 3-voter simulated cluster, lets it serve for a
//! seed-dependent phase, crashes it and times the next leader of a higher term among
//! the two survivors. The simulated replicas share one clock, so their election timers
//! tick in lockstep: equal randomized timeouts make both survivors pre-vote in the same
//! tick, the worst case for split (pre-)votes.
//!
//! Root causes (each pinned below or in `mtls`):
//! * transport (`mtls::mtls_first_frame_after_peer_restart_reaches_the_new_process`):
//!   the first frame on a dialed connection whose peer restarted since was silently
//!   lost, so the first (pre-)vote or grant between two survivors vanished;
//! * split pre-votes: a pre-vote records nothing, so two survivors whose timers fired
//!   in the same tick granted each other's pre-vote and split the real election of the
//!   same term (`RaftNode::yields_pre_vote` tie-break);
//! * an unanswered pre-vote round (e.g. dropped by a voter whose lagging clock is still
//!   inside its leader lease) waited a whole re-randomized election timeout (2-4 s)
//!   for its retry (`RaftNode::pre_vote_retry_ticks`).
//!
//! Each cost one extra election timeout on top of the first (2-4 s): past the budget.

use std::collections::BTreeMap;

use rk_raft_store::EntryKind;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{NodeState, RaftNode, Role};
use rk_raft_store::ha::observe::TransitionReason;
use rk_raft_store::ha::{HaConfig, Membership, NodeConfig};

use crate::sim::{CLUSTER, Cluster, ClusterSpec, TICK_MS};

/// `rustkube-server-single`'s `DEFAULT_HA_ELECTION_TICKS` (F-027 Option A).
const ELECTION_TICKS: u32 = 20;
/// `rustkube-server-single`'s `HA_HEARTBEAT_TICKS`.
const HEARTBEAT_TICKS: u32 = 2;
/// The release gate's `FAILOVER_BUDGET_S` (5 s) in production ticks (100 ms).
const BUDGET_TICKS: u64 = 50;
/// Leader crashes measured.
const KILLS: u64 = 200;

fn production_timing(c: &mut HaConfig) {
    c.node.election_ticks = ELECTION_TICKS;
    c.node.heartbeat_ticks = HEARTBEAT_TICKS;
    c.node.read_timeout_ticks = c.node.read_timeout_ticks.max(2 * ELECTION_TICKS);
}

/// Ticks from crashing the leader to a new leader of a higher term (`None`: none
/// within 10 budgets).
fn failover_ticks(seed: u64) -> Option<u64> {
    let mut spec = ClusterSpec::new(&[1, 2, 3], seed);
    spec.tune = production_timing;
    let mut c = Cluster::new(&spec);
    c.wait_leader(200 * ELECTION_TICKS as u64 * TICK_MS);
    // Vary the crash's phase against the heartbeat and election clocks.
    c.run(1_000 + (seed * 7_919) % (ELECTION_TICKS as u64 * TICK_MS));
    let old = c.leader().expect("a leader before the crash");
    let old_term = c.replica(old).unwrap().node().term();
    c.crash(old);
    let t0 = c.now;
    let elected = c.run_until(10 * BUDGET_TICKS * TICK_MS, |c| {
        c.leader()
            .and_then(|l| c.replica(l))
            .is_some_and(|r| r.node().term() > old_term)
    });
    assert!(c.violations.is_empty(), "seed {seed}: {:?}", c.violations);
    elected.then(|| (c.now - t0).div_ceil(TICK_MS))
}

fn nearest_rank(sorted: &[u64], q_permille: u64) -> u64 {
    let n = sorted.len() as u64;
    let rank = (q_permille * n).div_ceil(1_000).max(1);
    sorted[usize::try_from(rank - 1).unwrap()]
}

/// p99 leader-crash failover of the production timing stays below the release gate's
/// budget, and no crash ever needs more than one budget.
#[test]
fn leader_crash_failover_p99_within_budget_at_production_timing() {
    let mut ticks: Vec<u64> = Vec::new();
    let mut stuck = Vec::new();
    for seed in 0..KILLS {
        match failover_ticks(0xF053_0000 + seed) {
            Some(t) => ticks.push(t),
            None => stuck.push(seed),
        }
    }
    ticks.sort_unstable();
    let (p50, p99, max) = (
        nearest_rank(&ticks, 500),
        nearest_rank(&ticks, 990),
        *ticks.last().unwrap(),
    );
    eprintln!("F-053 sim failover ticks over {KILLS} crashes: p50={p50} p99={p99} max={max}");
    assert!(
        stuck.is_empty(),
        "no new leader within 10 budgets: {stuck:?}"
    );
    assert!(
        p99 < BUDGET_TICKS,
        "p99 failover {p99} ticks >= budget {BUDGET_TICKS} (p50 {p50}, max {max}): {ticks:?}"
    );
    assert!(max < BUDGET_TICKS, "max failover {max} ticks: {ticks:?}");
}

// ------------------------------------------------------------------ node level

/// Voter `id` of `{1, 2, 3}` at the production timing. Every replica gets the SAME
/// effective jitter stream (`RaftNode` XORs `id * 0x9E37_79B9_7F4A_7C15` into the
/// seed). Staggered first-round windows can still differ despite equal jitter.
fn twin(id: u64) -> RaftNode {
    twin_of(id, &[1, 2, 3])
}

/// [`twin`] of an arbitrary voter set.
fn twin_of(id: u64, voters: &[u64]) -> RaftNode {
    let mut cfg = NodeConfig::new(CLUSTER, id);
    cfg.election_ticks = ELECTION_TICKS;
    cfg.heartbeat_ticks = HEARTBEAT_TICKS;
    cfg.seed = 0x5eed ^ id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    RaftNode::new(
        cfg,
        NodeState {
            membership: Membership::with_voters(voters),
            ..NodeState::default()
        },
    )
}

fn from_leader(to: u64, body: MsgBody) -> Message {
    Message {
        cluster_id: CLUSTER,
        from: 1,
        to,
        term: 1,
        lineage_id: 0,
        body,
    }
}

/// Delivers messages (in `order` of senders per round) and completes persist jobs at
/// once until quiescent; traffic to the crashed leader `1` is dropped. No tick runs.
fn pump(nodes: &mut BTreeMap<u64, RaftNode>, order: &[u64]) {
    pump_lossy(nodes, order, &|_, _| false);
}

/// Directed link-loss predicate: `lost(from, to)` drops every message `from -> to`.
type Lost<'a> = &'a dyn Fn(u64, u64) -> bool;

/// [`pump`] that also drops every message `from -> to` for which `lost` holds.
fn pump_lossy(nodes: &mut BTreeMap<u64, RaftNode>, order: &[u64], lost: Lost<'_>) {
    for _ in 0..64 {
        let mut moved = false;
        for id in order {
            let (msgs, jobs) = nodes.get_mut(id).unwrap().take_ready();
            for j in jobs {
                nodes.get_mut(id).unwrap().on_persisted(j.seq, j.last());
                moved = true;
            }
            for m in msgs {
                moved = true;
                if lost(m.from, m.to) {
                    continue;
                }
                if let Some(n) = nodes.get_mut(&m.to) {
                    n.step(m);
                }
            }
        }
        if !moved {
            return;
        }
    }
    panic!("no quiescence");
}

/// Survivors 2 and 3 of leader 1 (term 1), node 3 optionally one entry ahead; both
/// reach their first timeout before either receives a pre-vote.
fn survivors(three_ahead: bool) -> BTreeMap<u64, RaftNode> {
    let mut nodes: BTreeMap<u64, RaftNode> = [(2, twin(2)), (3, twin(3))].into();
    for (&id, n) in &mut nodes {
        n.step(from_leader(id, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    }
    if three_ahead {
        let e = HaEntry::store(1, 1, EntryKind::Noop).unwrap();
        nodes.get_mut(&3).unwrap().step(from_leader(
            3,
            MsgBody::Append {
                prev_index: 0,
                prev_term: 0,
                commit: 0,
                entries: vec![e],
            },
        ));
    }
    pump(&mut nodes, &[2, 3]);
    // Model skewed last-heartbeat times. Advance each clock exactly to
    // its first campaign, holding all traffic until both pre-votes exist.
    for (id, n) in &mut nodes {
        let mut ticks = 0;
        while n.role() == Role::Follower {
            n.tick();
            ticks += 1;
            assert!(ticks < 2 * ELECTION_TICKS, "no election timeout");
        }
        assert!(ticks >= ELECTION_TICKS, "timed out after {ticks} ticks");
        assert_eq!(
            n.role(),
            Role::PreCandidate,
            "replica {id}: concurrent pre-votes"
        );
        assert_eq!(n.term(), 1);
    }
    nodes
}

/// Two survivors pre-voting in the same tick with equal logs elect exactly one leader
/// (the lower ID) in the next term from that single round, whichever replica's
/// messages are delivered first; no second election timeout is needed.
#[test]
fn concurrent_pre_votes_with_equal_logs_elect_the_lower_id_without_a_split() {
    for order in [[2, 3], [3, 2]] {
        let mut nodes = survivors(false);
        pump(&mut nodes, &order);
        let (two, three) = (&nodes[&2], &nodes[&3]);
        assert_eq!(
            (two.role(), two.term()),
            (Role::Leader, 2),
            "order {order:?}: the lower ID wins the single round (no split vote)"
        );
        assert_eq!(
            (three.role(), three.term(), three.leader()),
            (Role::Follower, 2, 2),
            "order {order:?}"
        );
    }
}

/// The tie-break never overrides the log rule: a strictly more up-to-date higher ID is
/// granted by the concurrent lower-ID pre-candidate and wins.
#[test]
fn concurrent_pre_vote_yields_to_a_more_up_to_date_higher_id() {
    for order in [[2, 3], [3, 2]] {
        let mut nodes = survivors(true);
        pump(&mut nodes, &order);
        assert_eq!(
            (nodes[&3].role(), nodes[&3].term()),
            (Role::Leader, 2),
            "order {order:?}"
        );
        assert_eq!(
            (nodes[&2].role(), nodes[&2].term(), nodes[&2].leader()),
            (Role::Follower, 2, 3),
            "order {order:?}"
        );
    }
}

/// A replica that is not pre-campaigning grants a pre-vote from a higher ID with an
/// equal log as before: the tie-break is scoped to concurrent pre-candidates.
#[test]
fn a_follower_without_a_leader_still_grants_a_higher_id_pre_vote() {
    let mut nodes: BTreeMap<u64, RaftNode> = [(2, twin(2)), (3, twin(3))].into();
    // Replica 3 followed leader 1; replica 2 never heard of it (no lease to honour).
    nodes
        .get_mut(&3)
        .unwrap()
        .step(from_leader(3, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    pump(&mut nodes, &[2, 3]);
    let n3 = nodes.get_mut(&3).unwrap();
    let mut ticks = 0;
    while n3.role() == Role::Follower {
        n3.tick();
        ticks += 1;
        assert!(ticks < 2 * ELECTION_TICKS, "no election timeout");
    }
    assert_eq!(n3.role(), Role::PreCandidate);
    assert_eq!(nodes[&2].role(), Role::Follower);
    pump(&mut nodes, &[3, 2]);
    assert_eq!((nodes[&3].role(), nodes[&3].term()), (Role::Leader, 2));
    assert_eq!((nodes[&2].term(), nodes[&2].leader()), (2, 3));
}

/// Ticks until `n` starts its next timer-driven campaign (draining older transitions
/// first): the first one is an `ElectionTimeout`, a pre-candidate's next one a
/// `PreVoteRetry`.
fn ticks_to_next_campaign(n: &mut RaftNode) -> u32 {
    let retry = n.role() == Role::PreCandidate;
    while n.pop_transition().is_some() {}
    let mut t = 0;
    loop {
        n.tick();
        t += 1;
        if n.pop_transition().is_some_and(|tr| {
            tr.reason
                == if retry {
                    TransitionReason::PreVoteRetry
                } else {
                    TransitionReason::ElectionTimeout
                }
        }) {
            return t;
        }
        assert!(t < 4 * ELECTION_TICKS, "no campaign");
    }
}

/// The first campaign keeps the F-027 window (`>= election_ticks` of silence); an
/// unanswered pre-vote round is retried within `[r, 2r)` ticks (`r` = 5 at the HA
/// defaults: 0.5-1 s); a real, term-bumping election keeps the full window.
#[test]
fn unanswered_pre_vote_retries_quickly_but_real_elections_keep_the_full_window() {
    let mut n = twin(2);
    n.step(from_leader(2, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    let r = n.pre_vote_retry_ticks();
    assert_eq!(r, 5, "max(2 * heartbeat, election / 4)");
    assert_eq!(TransitionReason::PreVoteRetry.as_str(), "pre_vote_retry");
    let first = ticks_to_next_campaign(&mut n);
    assert!(
        first >= ELECTION_TICKS,
        "first campaign after {first} ticks"
    );
    assert_eq!(n.role(), Role::PreCandidate);
    for _ in 0..16 {
        let retry = ticks_to_next_campaign(&mut n);
        assert_eq!((n.role(), n.term()), (Role::PreCandidate, 1));
        assert!(
            (r..2 * r).contains(&retry),
            "pre-vote retry after {retry} ticks"
        );
    }
    let term = n.term();
    n.step(Message {
        cluster_id: CLUSTER,
        from: 3,
        to: 2,
        term: term + 1,
        lineage_id: 0,
        body: MsgBody::VoteResp {
            pre: true,
            granted: true,
        },
    });
    assert_eq!((n.role(), n.term()), (Role::Candidate, term + 1));
    // Time an unanswered election from the point at which the durable
    // self-vote actually lets both requests go out on the wire.
    let (_, jobs) = n.take_ready();
    for job in jobs {
        n.on_persisted(job.seq, job.last());
    }
    let (requests, _) = n.take_ready();
    assert_eq!(
        requests
            .iter()
            .filter(|m| matches!(m.body, MsgBody::Vote { pre: false, .. }))
            .count(),
        2
    );
    let retry = ticks_to_next_campaign(&mut n);
    assert!(
        retry >= ELECTION_TICKS,
        "a real election retried after {retry} ticks"
    );
}

/// The rc1 shape: survivor 2 times out while survivor 3's clock lags, so 3 is still in
/// its leader lease and drops 2's pre-vote; 3 then times out and is denied by the lower
/// ID's concurrent round. Survivor 2's retry, not a whole election timeout later, elects
/// it as soon as 3's lease is over.
#[test]
fn a_lease_dropped_first_pre_vote_is_retried_within_the_short_window() {
    let r2 = {
        let mut dry = twin(2);
        dry.step(from_leader(2, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
        ticks_to_next_campaign(&mut dry)
    };
    let mut nodes: BTreeMap<u64, RaftNode> = [(2, twin(2)), (3, twin(3))].into();
    for (&id, n) in &mut nodes {
        n.step(from_leader(id, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    }
    pump(&mut nodes, &[2, 3]);
    // Survivor 3's clock lags so that at survivor 2's timeout (tick `r2`) it has been
    // `ELECTION_TICKS - 1` ticks without leader contact: one tick inside its lease.
    let lag = r2 + 2 - ELECTION_TICKS;
    let retry = nodes[&2].pre_vote_retry_ticks();
    let mut elected = None;
    for t in 1..=r2 + 2 * ELECTION_TICKS {
        if t == lag {
            // Survivor 3 heard the (now dead) leader `lag` ticks after survivor 2.
            nodes
                .get_mut(&3)
                .unwrap()
                .step(from_leader(3, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
        }
        for n in nodes.values_mut() {
            n.tick();
        }
        pump(&mut nodes, &[2, 3]);
        if t == r2 {
            assert_eq!(nodes[&2].role(), Role::PreCandidate);
            assert_eq!(nodes[&3].leader(), 1, "survivor 3 still inside its lease");
        }
        if let Some((&id, _)) = nodes.iter().find(|(_, n)| n.is_leader()) {
            elected = Some((id, t));
            break;
        }
    }
    let (leader, t) = elected.expect("a leader");
    assert_eq!(leader, 2);
    assert!(
        t < r2 + 2 * retry,
        "elected {} ticks after the dropped pre-vote (retry window {retry}..{})",
        t - r2,
        2 * retry
    );
}

// ------------------------------------------------------------------ F-076

/// Live voters `alive` of `voters` (leader 1 crashed): all followed leader 1 of term 1
/// with equal (empty) logs and identical jitter streams.
fn lockstep_survivors(voters: &[u64], alive: &[u64]) -> BTreeMap<u64, RaftNode> {
    let mut nodes: BTreeMap<u64, RaftNode> =
        alive.iter().map(|&id| (id, twin_of(id, voters))).collect();
    for (&id, n) in &mut nodes {
        n.step(from_leader(id, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    }
    pump(&mut nodes, alive);
    nodes
}

/// Ticks every replica in lockstep for up to `ticks`, delivering all traffic except
/// `lost` links after each tick; the first `(leader, tick)`.
fn run_lossy(
    nodes: &mut BTreeMap<u64, RaftNode>,
    ticks: u32,
    lost: Lost<'_>,
) -> Option<(u64, u32)> {
    let order: Vec<u64> = nodes.keys().copied().collect();
    for t in 1..=ticks {
        for n in nodes.values_mut() {
            n.tick();
        }
        pump_lossy(nodes, &order, lost);
        if let Some((&id, _)) = nodes.iter().find(|(_, n)| n.is_leader()) {
            return Some((id, t));
        }
    }
    None
}

/// F-076 (P2): with five voters, two dead and a broken 2 <-> 4 link, replica 3 can win
/// (it reaches both 2 and 4) but replica 2 cannot (it reaches only 3). The F-053
/// tie-break made 2 deny 3's pre-vote in every round (2 is pre-campaigning, 3 has the
/// higher ID): no leader, ever. The tie-break now applies only to a pre-candidate's
/// first round after an election timeout, so 3 wins one retry window later.
#[test]
fn tie_break_never_livelocks_an_electable_partial_partition() {
    let voters = [1, 2, 3, 4, 5];
    let cases: [(&str, Lost<'_>); 3] = [
        ("symmetric 2 <-> 4", &|f, t| {
            (f, t) == (2, 4) || (f, t) == (4, 2)
        }),
        ("one-way 4 -> 2", &|f, t| (f, t) == (4, 2)),
        ("one-way 2 -> 4", &|f, t| (f, t) == (2, 4)),
    ];
    for (name, lost) in cases {
        let mut nodes = lockstep_survivors(&voters, &[2, 3, 4]);
        let elected = run_lossy(&mut nodes, 10 * ELECTION_TICKS, lost);
        let (leader, t) = elected.unwrap_or_else(|| {
            panic!(
                "{name}: no leader within {} ticks: {:?}",
                10 * ELECTION_TICKS,
                nodes
                    .iter()
                    .map(|(id, n)| (*id, n.role(), n.term()))
                    .collect::<Vec<_>>()
            )
        });
        assert_eq!(leader, 3, "{name}: only 3 reaches a quorum both ways");
        assert!(
            t < 3 * ELECTION_TICKS,
            "{name}: elected after {t} ticks (one timeout + one retry window expected)"
        );
    }
}

/// The review's literal shape: two survivors of three voters with 2 -> 3 persistently
/// lost. No Raft can elect here (either winner needs a message over 2 -> 3: 3 needs 2's
/// grant, 2 needs its own (pre-)vote delivered), so the requirement is that both keep
/// retrying harmlessly (no term inflation: pre-votes only) and elect once the link
/// heals. The twins' retries can overlap despite staggered initial windows, so the
/// first healed retry round may split (retry rounds carry no tie-break); the split's
/// re-campaign is a first round again, which the tie-break resolves.
#[test]
fn one_way_loss_between_two_survivors_elects_promptly_once_healed() {
    let mut nodes = lockstep_survivors(&[1, 2, 3], &[2, 3]);
    let broken = |f: u64, t: u64| (f, t) == (2, 3);
    assert_eq!(run_lossy(&mut nodes, 10 * ELECTION_TICKS, &broken), None);
    for (id, n) in &nodes {
        assert_eq!(
            (n.role(), n.term()),
            (Role::PreCandidate, 1),
            "replica {id}: pre-votes only, no term inflation"
        );
    }
    let (_, t) =
        run_lossy(&mut nodes, 4 * ELECTION_TICKS, &|_, _| false).expect("a leader once healed");
    assert!(
        t < 3 * ELECTION_TICKS,
        "elected {t} ticks after the link healed"
    );
    assert!(nodes.values().all(|n| n.term() <= 3), "no term inflation");
}
