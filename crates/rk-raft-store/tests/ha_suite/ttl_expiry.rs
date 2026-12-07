//! LEAK-1 regression tests: leader-driven replicated TTL expiry in 3-voter HA
//! Raft clusters (leader + followers + persisted snapshots/checkpoints).

use std::collections::BTreeMap;

use bytes::Bytes;
use rk_raft_store::ha::log::HaPayload;
use rk_raft_store::ha::snapshot::decode_snapshot;
use rk_raft_store::ha::{Request, Response};
use rk_raft_store::{BatchMutation, EntryKind, Proposal, ProposalResult};
use rk_store_api::{ExpectRev, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp};

use crate::sim::{Cluster, ClusterSpec, call};

#[test]
fn ha_three_voter_ttl_key_expires_and_replicates_to_followers_and_checkpoints() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x1ea1_0001));
    let leader = c.wait_leader(2_000);
    let mut next_id = 0u64;

    let ev_key = Bytes::from_static(b"/registry/events/default/ha-ev-1");
    let cm_key = Bytes::from_static(b"/registry/configmaps/default/ha-cm-1");

    let put_ev = TxnRequest {
        key: ev_key.clone(),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from_static(b"ha-event-body"),
            ttl_secs: Some(2),
            rv_offset: None,
        },
        return_flags: TxnReturnFlags::default(),
    };
    let resp = call(
        &mut c,
        leader,
        Request::Propose(Proposal::Txn(put_ev)),
        &mut next_id,
        1_000,
    );
    assert!(resp.is_some(), "event put must commit");

    let put_cm = TxnRequest::put(cm_key.clone(), b"ha-cm-body".as_slice());
    let resp = call(
        &mut c,
        leader,
        Request::Propose(Proposal::Txn(put_cm)),
        &mut next_id,
        1_000,
    );
    assert!(resp.is_some(), "configmap put must commit");

    assert!(
        c.run_until(1_000, Cluster::converged),
        "cluster must converge"
    );
    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        assert!(mvcc.get_sync(&ev_key, None).unwrap().0.is_some());
        assert!(mvcc.get_sync(&cm_key, None).unwrap().0.is_some());
    }

    // Advance simulated clock past the 2s TTL (3s total).
    for _ in 0..3_000 {
        c.step();
    }
    assert!(
        c.run_until(1_000, Cluster::converged),
        "cluster must converge after TTL"
    );

    // Request a snapshot on every voter and wait for all 3 to publish.
    let mut target_snaps = [0u64; 3];
    for (idx, id) in [1u64, 2, 3].into_iter().enumerate() {
        let applied = c.replica(id).unwrap().applied();
        target_snaps[idx] = applied;
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(
        c.run_until(2_000, |cl| {
            [1u64, 2, 3].into_iter().enumerate().all(|(idx, id)| {
                cl.replica(id)
                    .and_then(|r| r.latest_snapshot())
                    .is_some_and(|b| b.index >= target_snaps[idx])
            })
        }),
        "all 3 voters must publish snapshots: {}",
        c.describe()
    );

    c.flush_history();
    assert!(
        c.history.disagreements.is_empty(),
        "replica disagreements: {:?}",
        c.history.disagreements
    );
    assert!(
        c.violations.is_empty(),
        "safety violations: {:?}",
        c.violations
    );

    for id in [1u64, 2, 3] {
        let r = c.replica(id).unwrap();
        let mvcc = r.mvcc();
        let got_ev = mvcc.get_sync(&ev_key, None).unwrap().0;
        let list_ev = mvcc
            .list_page_counted(b"/registry/events/", None, 100, None)
            .unwrap();
        assert!(
            got_ev.is_none(),
            "voter {id}: expired event must be gone from GET, still found {got_ev:?}"
        );
        assert!(
            list_ev.page.entries.is_empty(),
            "voter {id}: expired event must be gone from LIST, found {}",
            list_ev.page.entries.len()
        );
        assert!(
            mvcc.get_sync(&cm_key, None).unwrap().0.is_some(),
            "voter {id}: non-TTL key must remain"
        );

        let blob = r.latest_snapshot().expect("voter snapshot must exist");
        let (_, ck) = decode_snapshot(&blob.bytes, 1 << 30).unwrap();
        assert!(
            !ck.entries.iter().any(|e| e.key == ev_key),
            "voter {id}: expired event must be gone from persisted snapshot/checkpoint entry table (entries={})",
            ck.entries.len()
        );
        assert!(
            ck.entries.iter().any(|e| e.key == cm_key),
            "voter {id}: non-TTL key must remain in snapshot/checkpoint"
        );
    }
}

#[test]
fn ha_three_voter_ttl_survives_leader_failover_and_bounded_batch_sweep() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x1ea1_0002));
    let old_leader = c.wait_leader(2_000);
    let mut next_id = 0u64;

    let cm_key = Bytes::from_static(b"/registry/configmaps/default/ha-keep");
    assert!(
        call(
            &mut c,
            old_leader,
            Request::Propose(Proposal::Txn(TxnRequest::put(
                cm_key.clone(),
                b"keep".as_slice()
            ))),
            &mut next_id,
            1_000,
        )
        .is_some()
    );

    // Write 130 TTL keys (> MAX_TTL_EXPIRE_BATCH = 64) with ttl = 5s.
    for i in 0..130u32 {
        let req = TxnRequest {
            key: Bytes::from(format!("/registry/events/default/ha-ev-{i:04}")),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"ev"),
                ttl_secs: Some(5),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        };
        assert!(
            call(
                &mut c,
                old_leader,
                Request::Propose(Proposal::Txn(req)),
                &mut next_id,
                1_000,
            )
            .is_some(),
            "event {i} put must commit"
        );
    }
    assert!(c.run_until(2_000, Cluster::converged));

    // Crash the leader before the 5s TTL elapses; a follower takes over.
    c.crash(old_leader);
    let new_leader = c.wait_leader(3_000);
    assert_ne!(
        new_leader, old_leader,
        "a follower must become the new leader"
    );
    let rev_before = c
        .replica(new_leader)
        .unwrap()
        .mvcc()
        .current_revision()
        .get();

    // Advance clock past the 5s TTL and let the new leader sweep in bounded batches.
    for _ in 0..6_500 {
        c.step();
    }
    // Restart the crashed former leader so it catches up via Raft log/snapshot.
    c.start(old_leader);
    assert!(
        c.run_until(3_000, Cluster::converged),
        "restarted former leader must converge: {}",
        c.describe()
    );

    let rev_after = c
        .replica(new_leader)
        .unwrap()
        .mvcc()
        .current_revision()
        .get();
    // 130 expired keys with MAX_TTL_EXPIRE_BATCH = 64 must take at least 3 revisions.
    assert!(
        rev_after - rev_before >= 3,
        "expected >= 3 bounded expiry revisions for 130 keys, got {}",
        rev_after - rev_before
    );

    c.flush_history();
    assert!(
        c.history.disagreements.is_empty(),
        "replica disagreements: {:?}",
        c.history.disagreements
    );
    assert!(c.violations.is_empty(), "violations: {:?}", c.violations);

    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        let events = mvcc
            .list_page_counted(b"/registry/events/", None, 200, None)
            .unwrap();
        assert!(
            events.page.entries.is_empty(),
            "voter {id}: all 130 expired events must be deleted, {} remain",
            events.page.entries.len()
        );
        assert!(
            mvcc.get_sync(&cm_key, None).unwrap().0.is_some(),
            "voter {id}: non-TTL key must remain"
        );
    }
}

#[test]
fn ha_old_v2_snapshot_without_ttl_flag_seeds_legacy_events_and_sweeps() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x1ea1_0003));
    let leader = c.wait_leader(2_000);
    let mut next_id = 0u64;

    let ev_core = Bytes::from_static(b"/registry/events/default/legacy-ha-core");
    let ev_alias = Bytes::from_static(b"/registry/events.k8s.io/events/default/legacy-ha-v1");
    let cm_key = Bytes::from_static(b"/registry/configmaps/default/legacy-ha-cm");

    // Pre-upgrade cluster writes Events without ttl_secs (legacy_event_ttl_secs == 0).
    for (k, v) in [
        (&ev_core, b"ev1".as_slice()),
        (&ev_alias, b"ev2".as_slice()),
        (&cm_key, b"cm".as_slice()),
    ] {
        assert!(
            call(
                &mut c,
                leader,
                Request::Propose(Proposal::Txn(TxnRequest::put(k.clone(), v))),
                &mut next_id,
                1_000,
            )
            .is_some(),
            "pre-upgrade put must commit"
        );
    }
    assert!(c.run_until(1_000, Cluster::converged));

    // Force every voter to publish a v2 snapshot with flags == 0 (no CHECKPOINT_FLAG_TTLS).
    let mut targets = [0u64; 3];
    for (idx, id) in [1u64, 2, 3].into_iter().enumerate() {
        targets[idx] = c.replica(id).unwrap().applied();
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(c.run_until(2_000, |cl| {
        [1u64, 2, 3].into_iter().enumerate().all(|(idx, id)| {
            cl.replica(id)
                .and_then(|r| r.latest_snapshot())
                .is_some_and(|b| b.index >= targets[idx])
        })
    }));
    for id in [1u64, 2, 3] {
        let blob = c.replica(id).unwrap().latest_snapshot().unwrap();
        let (_, ck) = decode_snapshot(&blob.bytes, 1 << 30).unwrap();
        assert!(
            !ck.has_ttl_table(),
            "voter {id}: pre-upgrade snapshot must have flags == 0"
        );
        assert!(ck.ttls().is_empty());
    }

    // Upgrade all 3 voters to legacy_event_ttl_secs = 5 and restart them from disk.
    for id in [1u64, 2, 3] {
        c.crash(id);
        c.nodes.get_mut(&id).unwrap().cfg.legacy_event_ttl_secs = 5;
    }
    for id in [1u64, 2, 3] {
        c.start(id);
    }
    let _upgraded_leader = c.wait_leader(3_000);
    assert!(c.run_until(2_000, Cluster::converged));

    // Before 5s elapses, legacy Events are still present.
    for _ in 0..2_000 {
        c.step();
    }
    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        assert!(mvcc.get_sync(&ev_core, None).unwrap().0.is_some());
        assert!(mvcc.get_sync(&ev_alias, None).unwrap().0.is_some());
    }

    // Past 5s, the upgraded leader sweeps both legacy Event prefixes across all voters.
    for _ in 0..4_500 {
        c.step();
    }
    assert!(c.run_until(2_000, Cluster::converged));

    c.flush_history();
    assert!(
        c.history.disagreements.is_empty(),
        "disagreements: {:?}",
        c.history.disagreements
    );
    assert!(c.violations.is_empty(), "violations: {:?}", c.violations);

    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        assert!(
            mvcc.get_sync(&ev_core, None).unwrap().0.is_none(),
            "voter {id}: legacy /registry/events/ key must be swept"
        );
        assert!(
            mvcc.get_sync(&ev_alias, None).unwrap().0.is_none(),
            "voter {id}: legacy /registry/events.k8s.io/events/ key must be swept"
        );
        assert!(
            mvcc.get_sync(&cm_key, None).unwrap().0.is_some(),
            "voter {id}: ConfigMap must remain"
        );
    }
}

#[test]
fn ha_ttl_sweep_replicates_ordinary_delete_entries_and_guards_rewrites() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x1ea1_0004));
    let leader = c.wait_leader(2_000);
    let mut next_id = 0u64;

    // 1. Verify single-key expiry replicates as ordinary EntryKind::Delete.
    let single_key = Bytes::from_static(b"/registry/events/default/wire-single");
    assert!(
        call(
            &mut c,
            leader,
            Request::Propose(Proposal::Txn(TxnRequest {
                key: single_key.clone(),
                expect: ExpectRev::Absent,
                op: WriteOp::Put {
                    value: Bytes::from_static(b"one"),
                    ttl_secs: Some(2),
                    rv_offset: None,
                },
                return_flags: TxnReturnFlags::default(),
            })),
            &mut next_id,
            1_000,
        )
        .is_some()
    );
    let applied_before_single = c.replica(leader).unwrap().applied();
    for _ in 0..2_500 {
        c.step();
    }
    assert!(c.run_until(1_000, Cluster::converged));
    let applied_after_single = c.replica(leader).unwrap().applied();
    let mut saw_delete = false;
    for idx in (applied_before_single + 1)..=applied_after_single {
        if let Some(entry) = c.replica(leader).unwrap().node().committed_entry(idx) {
            if let Ok(HaPayload::Store(EntryKind::Delete { key, .. })) = entry.payload() {
                if key == single_key {
                    saw_delete = true;
                }
            }
        }
    }
    assert!(
        saw_delete,
        "single-key TTL expiry must replicate as ordinary EntryKind::Delete"
    );

    // 2. Verify multi-key expiry replicates as ordinary EntryKind::Batch of BatchMutation::Delete.
    let batch_keys: Vec<Bytes> = (0..3u32)
        .map(|i| Bytes::from(format!("/registry/events/default/wire-batch-{i}")))
        .collect();
    for k in &batch_keys {
        assert!(
            call(
                &mut c,
                leader,
                Request::Propose(Proposal::Txn(TxnRequest {
                    key: k.clone(),
                    expect: ExpectRev::Absent,
                    op: WriteOp::Put {
                        value: Bytes::from_static(b"b"),
                        ttl_secs: Some(2),
                        rv_offset: None,
                    },
                    return_flags: TxnReturnFlags::default(),
                })),
                &mut next_id,
                1_000,
            )
            .is_some()
        );
    }
    let applied_before_batch = c.replica(leader).unwrap().applied();
    for _ in 0..2_500 {
        c.step();
    }
    assert!(c.run_until(1_000, Cluster::converged));
    let applied_after_batch = c.replica(leader).unwrap().applied();
    let mut saw_batch_deletes = 0usize;
    for idx in (applied_before_batch + 1)..=applied_after_batch {
        if let Some(entry) = c.replica(leader).unwrap().node().committed_entry(idx) {
            match entry.payload() {
                Ok(HaPayload::Store(EntryKind::Delete { key, .. }))
                    if batch_keys.contains(&key) =>
                {
                    saw_batch_deletes += 1;
                }
                Ok(HaPayload::Store(EntryKind::Batch { ops, .. })) => {
                    assert!(
                        ops.iter()
                            .all(|op| matches!(op, BatchMutation::Delete { .. })),
                        "expiry batch must contain only ordinary BatchMutation::Delete ops"
                    );
                    saw_batch_deletes += ops.len();
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        saw_batch_deletes,
        batch_keys.len(),
        "all multi-key expiries must replicate as ordinary Delete/Batch-Delete entries"
    );

    // 3. RV-guarded rewrite race: key is ALREADY past its 2s expiry deadline when
    //    a rewrite arrives in the same advance() cycle as maybe_expire_ttls().
    //    The stale expiry must skip it because tentative mod_rev changed.
    let rw_key = Bytes::from_static(b"/registry/events/default/rw-race");
    let put_resp = call(
        &mut c,
        leader,
        Request::Propose(Proposal::Txn(TxnRequest {
            key: rw_key.clone(),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"v1"),
                ttl_secs: Some(2),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })),
        &mut next_id,
        1_000,
    )
    .expect("initial put must answer");
    let r1 = match put_resp {
        Response::Proposal(Ok(ProposalResult::Txn(TxnOutcome::Committed { rev, .. }))) => rev,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert!(c.run_until(1_000, Cluster::converged));

    // Advance normally to 1.95s (still before the 2s deadline; heartbeats stay
    // healthy), then jump 100ms across the 2s expiry boundary WITHOUT stepping
    // and submit the rewrite with ExpectRev::Exact(r1) + new 10s TTL so
    // process_waiting() and maybe_expire_ttls() run in the SAME advance() tick.
    for _ in 0..1_950 {
        c.step();
    }
    assert_eq!(
        c.replica(leader)
            .unwrap()
            .mvcc()
            .get_sync(&rw_key, None)
            .unwrap()
            .0
            .as_ref()
            .map(|e| e.mod_rev),
        Some(r1),
        "key must still be live at r1 before the 2s deadline"
    );
    c.clock.advance(100_000_000);
    next_id += 1;
    let rw_id = next_id;
    assert!(c.submit(
        leader,
        rw_id,
        Request::Propose(Proposal::Txn(TxnRequest {
            key: rw_key.clone(),
            expect: ExpectRev::Exact(r1),
            op: WriteOp::Put {
                value: Bytes::from_static(b"v2"),
                ttl_secs: Some(10),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })),
    ));
    let rw_resp = c
        .await_response(rw_id, 1_000)
        .expect("concurrent rewrite must answer");
    assert!(
        matches!(
            rw_resp,
            Response::Proposal(Ok(ProposalResult::Txn(TxnOutcome::Committed { .. })))
        ),
        "rewrite at expiry boundary must commit, got {rw_resp:?}"
    );
    assert!(c.run_until(1_000, Cluster::converged));

    // Advance 3s (well past the original 2s TTL, well before the new 10s TTL):
    // rewritten value "v2" must NOT have been deleted by the stale expiry.
    for _ in 0..3_000 {
        c.step();
    }
    assert!(c.run_until(1_000, Cluster::converged));
    for id in [1u64, 2, 3] {
        let got = c
            .replica(id)
            .unwrap()
            .mvcc()
            .get_sync(&rw_key, None)
            .unwrap()
            .0;
        assert_eq!(
            got.as_ref().map(|e| e.value.as_ref()),
            Some(b"v2".as_slice()),
            "voter {id}: rewritten key must not be deleted by stale expiry"
        );
    }

    // Advance past the new 10s TTL: now it expires cleanly everywhere.
    for _ in 0..8_000 {
        c.step();
    }
    assert!(c.run_until(1_000, Cluster::converged));
    for id in [1u64, 2, 3] {
        assert!(
            c.replica(id)
                .unwrap()
                .mvcc()
                .get_sync(&rw_key, None)
                .unwrap()
                .0
                .is_none(),
            "voter {id}: rewritten key must expire after its refreshed 10s TTL"
        );
    }

    c.flush_history();
    assert!(c.history.disagreements.is_empty());
    assert!(c.violations.is_empty());
}

#[test]
fn ha_leader_crash_mid_sweep_neither_loses_nor_double_applies_deletes() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x1ea1_0005));
    let old_leader = c.wait_leader(2_000);
    let mut next_id = 0u64;

    let cm_key = Bytes::from_static(b"/registry/configmaps/default/mid-keep");
    assert!(
        call(
            &mut c,
            old_leader,
            Request::Propose(Proposal::Txn(TxnRequest::put(
                cm_key.clone(),
                b"keep".as_slice()
            ))),
            &mut next_id,
            1_000,
        )
        .is_some()
    );

    const TOTAL: u32 = 190;
    for i in 0..TOTAL {
        let req = TxnRequest {
            key: Bytes::from(format!("/registry/events/default/mid-ev-{i:04}")),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"ev"),
                ttl_secs: Some(3),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        };
        assert!(
            call(
                &mut c,
                old_leader,
                Request::Propose(Proposal::Txn(req)),
                &mut next_id,
                1_000,
            )
            .is_some()
        );
    }
    assert!(c.run_until(2_000, Cluster::converged));

    // Step until the old leader has started sweeping (at least 1 batch applied,
    // remaining keys still due), then immediately crash the leader MID-SWEEP.
    let mid_sweep = c.run_until(6_000, |cl| {
        let Some(r) = cl.replica(old_leader) else {
            return false;
        };
        let left = r
            .mvcc()
            .list_page_counted(b"/registry/events/default/mid-ev-", None, 250, None)
            .unwrap()
            .page
            .entries
            .len();
        left > 0 && left < usize::try_from(TOTAL).unwrap()
    });
    assert!(
        mid_sweep,
        "leader must enter mid-sweep with partial progress before crash"
    );
    c.crash(old_leader);

    let new_leader = c.wait_leader(3_000);
    assert_ne!(new_leader, old_leader);

    // Let the new leader finish sweeping the remaining due keys.
    assert!(
        c.run_until(5_000, |cl| {
            cl.replica(new_leader).is_some_and(|r| {
                r.mvcc()
                    .list_page_counted(b"/registry/events/default/mid-ev-", None, 250, None)
                    .unwrap()
                    .page
                    .entries
                    .is_empty()
            })
        }),
        "new leader must finish sweeping remaining keys: {}",
        c.describe()
    );

    // Restart the crashed former leader and verify full cluster convergence.
    c.start(old_leader);
    assert!(
        c.run_until(3_000, Cluster::converged),
        "restarted former leader must converge: {}",
        c.describe()
    );

    c.flush_history();
    assert!(
        c.history.disagreements.is_empty(),
        "replica disagreements: {:?}",
        c.history.disagreements
    );
    assert!(c.violations.is_empty(), "violations: {:?}", c.violations);

    // Every one of the 190 keys must have been deleted EXACTLY ONCE in replicated history.
    let mut delete_counts: BTreeMap<Bytes, usize> = BTreeMap::new();
    for set in c.history.revs.values() {
        for (k, v) in set {
            if v.is_none() && k.starts_with(b"/registry/events/default/mid-ev-") {
                *delete_counts.entry(k.clone()).or_default() += 1;
            }
        }
    }
    assert_eq!(
        delete_counts.len(),
        usize::try_from(TOTAL).unwrap(),
        "every expired event must have a replicated delete (no lost deletes)"
    );
    for (k, count) in &delete_counts {
        assert_eq!(
            *count, 1,
            "key {k:?} deleted {count} times (must be exactly 1, no double-applied deletes)"
        );
    }

    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        assert!(
            mvcc.list_page_counted(b"/registry/events/default/mid-ev-", None, 250, None)
                .unwrap()
                .page
                .entries
                .is_empty(),
            "voter {id}: all 190 events must be gone"
        );
        assert!(
            mvcc.get_sync(&cm_key, None).unwrap().0.is_some(),
            "voter {id}: ConfigMap must remain"
        );
    }
}

#[test]
fn ha_zero_ttl_event_after_epoch_survives_failover_to_positive_ttl_voter() {
    // Mixed --event-ttl rollout: voter 1 runs with legacy_event_ttl_secs = 0
    // (--event-ttl=0) while voters 2 & 3 run with legacy_event_ttl_secs = 2
    // (--event-ttl=2s).
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x1ea1_0006);
    spec.tune = |cfg| {
        cfg.legacy_event_ttl_secs = if cfg.node.id == 1 { 0 } else { 2 };
    };
    let mut c = Cluster::new(&spec);
    let leader = c.wait_leader(2_000);
    let mut next_id = 0u64;

    // Commit EVENT_TTL_EPOCH_KEY once (as rustkube-server-single does before
    // serving writes), then write an Event with ttl_secs=None (--event-ttl=0).
    let epoch_resp = call(
        &mut c,
        leader,
        Request::Propose(Proposal::Txn(TxnRequest::put(
            rk_raft_store::EVENT_TTL_EPOCH_KEY,
            b"v1".as_slice(),
        ))),
        &mut next_id,
        1_000,
    );
    assert!(
        matches!(
            epoch_resp,
            Some(Response::Proposal(Ok(ProposalResult::Txn(
                TxnOutcome::Committed { .. }
            ))))
        ),
        "epoch marker must commit, got {epoch_resp:?}"
    );
    let zero_ev = Bytes::from_static(b"/registry/events/default/ha-zero-ttl-ev");
    let zero_resp = call(
        &mut c,
        leader,
        Request::Propose(Proposal::Txn(TxnRequest::put(
            zero_ev.clone(),
            b"permanent-event".as_slice(),
        ))),
        &mut next_id,
        1_000,
    );
    assert!(
        matches!(
            zero_resp,
            Some(Response::Proposal(Ok(ProposalResult::Txn(
                TxnOutcome::Committed { .. }
            ))))
        ),
        "zero-TTL event must commit, got {zero_resp:?}"
    );
    assert!(c.run_until(1_000, Cluster::converged));

    // Transfer leadership to a voter with legacy_event_ttl_secs == 2 (if the
    // initial leader was already 2 or 3, transfer to the other 2s voter).
    let target = if leader == 2 { 3 } else { 2 };
    let transfer_resp = call(
        &mut c,
        leader,
        Request::Transfer(target),
        &mut next_id,
        2_000,
    );
    assert!(
        matches!(transfer_resp, Some(Response::Transfer(Ok(id))) if id == target),
        "leadership transfer to voter {target} must succeed, got {transfer_resp:?}"
    );
    let new_leader = c.wait_leader(2_000);
    assert_eq!(new_leader, target);

    // Also write an explicitly 2s-leased Event on the new leader as a positive control.
    let leased_ev = Bytes::from_static(b"/registry/events/default/ha-leased-2s-ev");
    let leased_resp = call(
        &mut c,
        new_leader,
        Request::Propose(Proposal::Txn(TxnRequest {
            key: leased_ev.clone(),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"leased"),
                ttl_secs: Some(2),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })),
        &mut next_id,
        1_000,
    );
    assert!(
        matches!(
            leased_resp,
            Some(Response::Proposal(Ok(ProposalResult::Txn(
                TxnOutcome::Committed { .. }
            ))))
        ),
        "positive-control leased event must commit, got {leased_resp:?}"
    );
    assert!(c.run_until(1_000, Cluster::converged));
    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        assert!(
            mvcc.get_sync(&leased_ev, None).unwrap().0.is_some(),
            "voter {id}: positive-control leased event must exist before clock advance"
        );
    }

    // Advance 4s (well past 2s): the explicitly leased Event must expire, while
    // the post-epoch zero-TTL Event MUST survive on all 3 voters.
    for _ in 0..4_000 {
        c.step();
    }
    assert!(c.run_until(1_000, Cluster::converged));
    c.flush_history();
    assert!(c.history.disagreements.is_empty());
    assert!(c.violations.is_empty());

    for id in [1u64, 2, 3] {
        let mvcc = c.replica(id).unwrap().mvcc();
        assert!(
            mvcc.get_sync(&zero_ev, None).unwrap().0.is_some(),
            "voter {id}: post-epoch zero-TTL event must survive leadership transfer to positive-TTL voter"
        );
        assert!(
            mvcc.get_sync(&leased_ev, None).unwrap().0.is_none(),
            "voter {id}: explicitly leased event must still expire"
        );
    }
}
