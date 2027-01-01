//! Deterministic WAL backlog schedules for the slow-sidecar regression.
#![allow(clippy::unwrap_used)]

use super::*;

fn follower() -> RaftNode {
    RaftNode::new(
        NodeConfig::new(7, 1),
        NodeState {
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    )
}

fn append(index: u64) -> Message {
    Message {
        cluster_id: 7,
        from: 2,
        to: 1,
        term: 1,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: index - 1,
            prev_term: u64::from(index > 1),
            commit: 0,
            entries: vec![HaEntry::store(1, index, EntryKind::Noop).unwrap()],
        },
    }
}

#[test]
fn repeated_probes_share_one_pending_ack_but_a_later_retry_is_answered() {
    let mut n = follower();
    let probe = append(1);
    for _ in 0..128 {
        n.step(probe.clone());
    }
    let (msgs, jobs) = n.take_ready();
    assert!(msgs.is_empty());
    let [job] = jobs.as_slice() else {
        panic!("expected one WAL job")
    };
    for _ in 0..2048 {
        n.step(probe.clone());
        let (msgs, jobs) = n.take_ready();
        assert!(msgs.is_empty() && jobs.is_empty());
    }
    assert_eq!(n.deferred.len(), 1);
    n.on_persisted(job.seq, job.last());
    assert!(n.deferred.is_empty());
    assert!(!n.take_ready().0.is_empty());
    n.step(probe);
    let (msgs, jobs) = n.take_ready();
    assert!(jobs.is_empty());
    assert!(matches!(
        msgs.as_slice(),
        [Message {
            to: 2,
            body: MsgBody::AppendResp {
                reject: false,
                index: 1,
                ..
            },
            ..
        }]
    ));
}

#[test]
fn partial_completion_releases_only_the_durable_prefix_in_order() {
    let mut n = follower();
    n.cfg.max_persist_bytes = 0;
    for index in 1..=4096 {
        n.step(append(index));
    }
    let (msgs, first) = n.take_ready();
    assert!(msgs.is_empty());
    n.step(append(4097));
    let (msgs, second) = n.take_ready();
    assert!(msgs.is_empty());
    n.step(append(4098)); // Still uncut when the first WAL completion arrives.
    let first = first.last().unwrap();
    n.on_persisted(first.seq, first.last());
    assert_eq!(n.deferred.len(), 2);
    let (msgs, third) = n.take_ready();
    // The durable-prefix notification can repeat the final index.
    assert!(msgs.len() >= 4096);
    for (m, want) in msgs.iter().zip((1..=4096).chain(std::iter::repeat(4096))) {
        assert!(
            matches!(m.body, MsgBody::AppendResp { reject: false, index, .. } if index == want)
        );
    }
    for (job, remaining, want) in [
        (second.last().unwrap(), 1, 4097),
        (third.last().unwrap(), 0, 4098),
    ] {
        n.on_persisted(job.seq, job.last());
        assert_eq!(n.deferred.len(), remaining);
        let (msgs, jobs) = n.take_ready();
        assert!(jobs.is_empty() && !msgs.is_empty());
        assert!(msgs.iter().all(
            |m| matches!(m.body, MsgBody::AppendResp { reject: false, index, .. } if index == want)
        ));
    }
}

#[test]
fn snapshot_reset_rebinds_queued_replies_and_filters_stale_terms() {
    let mut n = follower();
    n.step(append(1));
    let (_, old) = n.take_ready();
    n.become_follower(2, 3, TransitionReason::HigherTermLeader);
    n.rebase_on_snapshot(1, 1);
    let reply = n.msg(
        3,
        2,
        MsgBody::SnapshotResp {
            index: 1,
            next_offset: 42,
            reject: false,
        },
    );
    n.send_after_persist(reply.clone());
    let (msgs, reset) = n.take_ready();
    assert!(msgs.is_empty());
    let old = old.last().unwrap();
    n.on_persisted(old.seq, old.last());
    assert!(n.take_ready().0.is_empty());
    assert_eq!(n.deferred.len(), 2);
    let reset = reset.last().unwrap();
    assert_eq!(reset.reset, Some((1, 1)));
    n.on_persisted(reset.seq, reset.last());
    assert!(n.take_ready().0 == [reply]);
    assert!(n.deferred.is_empty());
}

#[test]
fn fast_term_backtracking_skips_conflicting_term_in_one_rtt() {
    // Follower has committed index 1 (term 1) followed by 200 uncommitted conflicting
    // entries in term 2.
    let mut log = RaftLog::new(0, 0);
    log.push(HaEntry::store(1, 1, EntryKind::Noop).unwrap());
    for i in 2..=201u64 {
        log.push(HaEntry::store(2, i, EntryKind::Noop).unwrap());
    }
    let mut n = RaftNode::new(
        NodeConfig::new(1, 2),
        NodeState {
            hard_state: HardState {
                term: 2,
                vote: 0,
                commit: 1,
                lineage_id: 0,
            },
            log,
            membership: Membership::with_voters(&[1, 2, 3]),
            pending_reset: None,
            watermark: LogMark::default(),
        },
    );
    // Leader of term 3 probes at prev=201, prev_term=3.
    n.step(Message {
        cluster_id: 1,
        from: 1,
        to: 2,
        term: 3,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: 201,
            prev_term: 3,
            commit: 1,
            entries: Vec::new(),
        },
    });
    let (msgs, _) = n.take_ready();
    let reject = msgs
        .iter()
        .find_map(|m| match m.body {
            MsgBody::AppendResp {
                reject: true,
                index,
                hint,
            } => Some((index, hint)),
            _ => None,
        })
        .expect("expected AppendResp reject");
    assert_eq!(reject, (201, 1), "hint must skip all 200 term-2 entries");
}

#[test]
fn catchup_fills_append_pipeline_window() {
    let mut cfg = NodeConfig::new(1, 1);
    cfg.max_append_entries = 2;
    cfg.max_inflight = 8;
    let mut log = RaftLog::new(0, 0);
    for i in 1..=20u64 {
        log.push(HaEntry::store(1, i, EntryKind::Noop).unwrap());
    }
    let mut leader = RaftNode::new(
        cfg,
        NodeState {
            hard_state: HardState {
                term: 1,
                vote: 1,
                commit: 1,
                lineage_id: 0,
            },
            log,
            membership: Membership::with_voters(&[1, 2, 3]),
            pending_reset: None,
            watermark: LogMark::at(20, 1),
        },
    );
    leader.become_leader();
    // Drain initial term-start noop + probes.
    let _ = leader.take_ready();
    // Simulate follower 2 starting far behind: put it in Probe at next=2, then ack index=2.
    leader.progress.get_mut(&2).unwrap().matched = 0;
    leader.progress.get_mut(&2).unwrap().become_probe(2);
    leader.step(Message {
        cluster_id: 1,
        from: 2,
        to: 1,
        term: leader.term(),
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: false,
            index: 2,
            hint: 0,
        },
    });
    let (msgs, _) = leader.take_ready();
    let appends_to_2 = msgs
        .iter()
        .filter(|m| {
            m.to == 2
                && matches!(m.body, MsgBody::Append { ref entries, .. } if !entries.is_empty())
        })
        .count();
    assert_eq!(
        appends_to_2, 8,
        "transition to Replicate must fill max_inflight pipeline window"
    );
}
