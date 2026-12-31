#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::ha::conf::ConfChange;

fn make_three_node_cluster(tick_ms: u64) -> [RaftNode; 3] {
    let m = Membership::bootstrap(&[1, 2, 3]).unwrap();
    [1u64, 2, 3].map(|id| {
        let mut cfg = NodeConfig::new(7, id);
        cfg.election_ticks = 10;
        cfg.heartbeat_ticks = 2;
        cfg.pre_vote = false;
        cfg.check_quorum = true;
        cfg.lease_read = true;
        let mut n = RaftNode::new(
            cfg,
            NodeState {
                hard_state: HardState::default(),
                log: RaftLog::new(0, 0),
                membership: m.clone(),
                pending_reset: None,
                watermark: LogMark::default(),
            },
        );
        n.set_tick_ms(tick_ms);
        n
    })
}

#[test]
fn established_pre_vote_followers_keep_minimum_silence_and_bound_jitter() {
    for leader in 1..=3 {
        let mut nodes = make_three_node_cluster(100);
        let mut full_range_seen = false;
        let mut first = None;
        for term in 1..=128 {
            let mut windows = Vec::new();
            for n in nodes.iter_mut().filter(|n| n.cfg.id != leader) {
                n.cfg.pre_vote = true;
                n.cfg.election_ticks = 20;
                n.become_follower(term, 0, TransitionReason::HigherTermVote);
                full_range_seen |= n.randomized >= 35;
                n.become_follower(term, leader, TransitionReason::LeaderDiscovered);
                windows.push((n.randomized, n.cfg.id));
            }
            windows.sort_unstable();
            let [(early, id), (late, _)] = windows.as_slice() else {
                panic!("expected two followers");
            };
            assert!((20..25).contains(early) && (30..35).contains(late));
            assert_ne!(first, Some(*id));
            first = Some(*id);
        }
        assert!(full_range_seen);
    }
}

#[test]
fn a_delayed_vote_gets_a_full_response_window_after_persistence() {
    let [mut node, _, _] = make_three_node_cluster(100);
    node.campaign(false, false, TransitionReason::ElectionTimeout);
    let term = node.term;
    let window = node.randomized;
    let (msgs, jobs) = node.take_ready();
    assert!(msgs.is_empty());
    assert!(!jobs.is_empty());
    for _ in 0..window * 3 {
        node.tick();
    }
    assert_eq!((node.role, node.term), (Role::Candidate, term));
    let (msgs, extra) = node.take_ready();
    assert!(msgs.is_empty() && extra.is_empty());
    for job in jobs {
        node.on_persisted(job.seq, job.last());
    }
    let (votes, _) = node.take_ready();
    assert_eq!(votes.len(), 2);
    assert!(
        votes
            .iter()
            .all(|m| { m.term == term && matches!(m.body, MsgBody::Vote { pre: false, .. }) })
    );
    for _ in 1..window {
        node.tick();
    }
    assert_eq!((node.role, node.term), (Role::Candidate, term));
    node.tick();
    assert_ne!((node.role, node.term), (Role::Candidate, term));
}

/// Delivers messages, persists all jobs immediately, and advances `applied` to `commit`.
fn settle(nodes: &mut [RaftNode; 3], now_ms: u64, apply: bool) {
    for n in nodes.iter_mut() {
        n.set_now_ms(now_ms);
    }
    for _ in 0..16 {
        let mut msgs = Vec::new();
        let mut any = false;
        for n in nodes.iter_mut() {
            let (m, jobs) = n.take_ready();
            if !m.is_empty() || !jobs.is_empty() {
                any = true;
            }
            for j in jobs {
                n.on_persisted(j.seq, j.last());
            }
            if apply && n.applied() < n.commit() {
                n.set_applied(n.commit());
            }
            msgs.extend(m);
        }
        for m in msgs {
            let idx = usize::try_from(m.to - 1).unwrap();
            if let Some(dst) = nodes.get_mut(idx) {
                dst.step(m);
            }
        }
        if !any {
            break;
        }
    }
}

fn elect_leader(nodes: &mut [RaftNode; 3], now_ms: u64) -> usize {
    for _ in 0..30 {
        nodes[0].tick();
        settle(nodes, now_ms, true);
        if let Some(i) = nodes.iter().position(RaftNode::is_leader) {
            return i;
        }
    }
    panic!("no leader elected");
}

#[test]
fn concurrent_read_index_coalesces_into_one_heartbeat_round() {
    // tick_ms = 0 disables LeaseRead so all reads go through ReadIndex.
    let mut nodes = make_three_node_cluster(0);
    let l = elect_leader(&mut nodes, 0);
    // Drain any events from election.
    let _ = nodes[l].take_events();

    // Issue 10 concurrent reads in the same tick before `take_ready()`.
    for ctx in 1..=10u64 {
        nodes[l].read_index(ctx);
    }
    let (msgs, _) = nodes[l].take_ready();
    let hbs: Vec<&Message> = msgs
        .iter()
        .filter(|m| matches!(m.body, MsgBody::Heartbeat { .. }))
        .collect();
    // Exactly ONE heartbeat per peer (2 peers), NOT 10 * 2 = 20!
    assert_eq!(hbs.len(), 2, "expected 1 coalesced heartbeat per peer");
    assert_eq!(nodes[l].stats().read_batches_sent, 1);

    // One follower replies -> quorum reached -> all 10 reads confirmed at once.
    let hb = hbs[0].clone();
    let peer_idx = usize::try_from(hb.to - 1).unwrap();
    nodes[peer_idx].step(hb);
    let (resp, _) = nodes[peer_idx].take_ready();
    for m in resp {
        nodes[l].step(m);
    }
    let events = nodes[l].take_events();
    let ready: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            NodeEvent::ReadReady { ctx, .. } => Some(*ctx),
            _ => None,
        })
        .collect();
    assert_eq!(ready, (1..=10).collect::<Vec<_>>());
    assert_eq!(nodes[l].stats().reads_confirmed, 10);
}

#[test]
fn leader_lease_read_serves_zero_rtt_and_invalidates_on_lag_expiry_conf_and_stepdown() {
    let tick_ms = 100u64;
    let mut nodes = make_three_node_cluster(tick_ms);
    let l = elect_leader(&mut nodes, 1_000);
    let _ = nodes[l].take_events();

    // Establish quorum contact via one heartbeat round at t = 1_000.
    for _ in 0..nodes[l].config().heartbeat_ticks {
        nodes[l].tick();
    }
    settle(&mut nodes, 1_000, true);
    assert!(
        nodes[l].has_valid_lease(),
        "lease must be active after quorum ack"
    );

    // 1. Valid lease -> 0 network RTTs, immediate ReadReady, zero Heartbeat messages.
    nodes[l].set_now_ms(1_200);
    nodes[l].read_index(42);
    let (msgs, _) = nodes[l].take_ready();
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m.body, MsgBody::Heartbeat { .. })),
        "LeaseRead must not send Heartbeat messages"
    );
    let evs = nodes[l].take_events();
    assert!(
        evs.iter()
            .any(|e| matches!(e, NodeEvent::ReadReady { ctx: 42, .. }))
    );
    assert_eq!(nodes[l].stats().lease_reads, 1);

    // 2. If `applied < commit`, LeaseRead MUST fall back to coalesced ReadIndex.
    let commit = nodes[l].commit();
    nodes[l].applied = commit.saturating_sub(1);
    assert!(!nodes[l].has_valid_lease());
    nodes[l].read_index(43);
    let (msgs, _) = nodes[l].take_ready();
    assert!(
        msgs.iter()
            .any(|m| matches!(m.body, MsgBody::Heartbeat { .. })),
        "lagging applied < commit must fall back to ReadIndex"
    );
    // Restore applied and settle the pending read.
    nodes[l].set_applied(commit);
    for m in msgs {
        let idx = usize::try_from(m.to - 1).unwrap();
        nodes[idx].step(m);
    }
    settle(&mut nodes, 1_200, true);
    let _ = nodes[l].take_events();

    // 3. Partition / clock expiry: once `now_ms >= lease_until_ms`, lease expires and
    // falls back to ReadIndex (which cannot confirm while partitioned).
    let dur = nodes[l].lease_duration_ms();
    assert!(dur > 0 && dur < 10 * tick_ms);
    nodes[l].set_now_ms(1_200 + dur + 1);
    assert!(
        !nodes[l].has_valid_lease(),
        "lease must expire after conservative window"
    );
    nodes[l].read_index(44);
    let (msgs, _) = nodes[l].take_ready();
    assert!(
        msgs.iter()
            .any(|m| matches!(m.body, MsgBody::Heartbeat { .. })),
        "expired lease must fall back to ReadIndex"
    );
    // Drop the heartbeats (partitioned) -> no ReadReady!
    assert!(nodes[l].take_events().is_empty());

    // Re-establish lease at t = 3_000.
    nodes[l].set_now_ms(3_000);
    for _ in 0..nodes[l].config().heartbeat_ticks {
        nodes[l].tick();
    }
    settle(&mut nodes, 3_000, true);
    assert!(nodes[l].has_valid_lease());

    // 4. Membership / config change immediately invalidates lease.
    let change = ConfChange::AddLearner(4);
    let next_m = nodes[l].membership().apply(change).unwrap();
    let (term, idx) = nodes[l].next_entry_pos();
    let conf_entry = HaEntry::conf(term, idx, change, &next_m);
    nodes[l].append(conf_entry).unwrap();
    assert!(
        !nodes[l].has_valid_lease(),
        "config change must invalidate leader lease immediately"
    );
    settle(&mut nodes, 3_100, true);
    // Re-establish lease after config change commits.
    nodes[l].set_now_ms(3_200);
    for _ in 0..nodes[l].config().heartbeat_ticks {
        nodes[l].tick();
    }
    settle(&mut nodes, 3_200, true);
    assert!(nodes[l].has_valid_lease());

    // 5. Leadership transfer (`TimeoutNow`) permanently bans lease for the rest of this term
    // even after transfer expires and heartbeats continue.
    let peer_id = if nodes[l].id() == 1 { 2 } else { 1 };
    nodes[l].transfer_leader(peer_id).unwrap();
    assert!(
        !nodes[l].has_valid_lease(),
        "leadership transfer must invalidate leader lease immediately"
    );
    let _ = nodes[l].take_ready();
    nodes[l].transfer = None;
    nodes[l].set_now_ms(3_300);
    for _ in 0..nodes[l].config().heartbeat_ticks {
        nodes[l].tick();
    }
    settle(&mut nodes, 3_300, true);
    assert!(
        !nodes[l].has_valid_lease(),
        "after TimeoutNow, leader lease must stay disabled for the remainder of the term"
    );

    // 6. Step-down (higher term) immediately invalidates lease.
    let higher_term = nodes[l].term() + 1;
    nodes[l].step(Message {
        cluster_id: 7,
        from: peer_id,
        to: nodes[l].id(),
        term: higher_term,
        lineage_id: 0,
        body: MsgBody::Heartbeat { commit: 0, ctx: 1 },
    });
    assert!(!nodes[l].is_leader());
    assert!(!nodes[l].has_valid_lease());
}
