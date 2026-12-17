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
