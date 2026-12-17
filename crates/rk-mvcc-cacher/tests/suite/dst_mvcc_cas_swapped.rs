//! `dst_mvcc_cas` with the simulator swapped out for the real [`MvccCacher`].
//!
//! Identical scenario, actors and oracles to `crates/rk-dst/tests/dst_mvcc_cas.rs`
//! (seeded `TransientRead` / `WriteNotCommitted` / `CommittedThenError` faults,
//! `RetryOnConflict` CAS loops, ambiguous-write resolution by re-read). The store
//! under test is `MvccCacher` behind the fault-injecting [`crate::common::DstMvcc`] adapter;
//! the final watch replay from `INITIAL_REVISION` exercises `MvccCacher`'s
//! `DeltaRing` catch-up path.
//!
//! Original module docs follow.
//!
//! Concurrent Kubernetes-style read-modify-write CAS updates under ambiguous writes.
//!
//! 2–4 actors each apply 3–6 uniquely identified increments to two hot objects
//! using `GET` → mutate → `PUT` with a `resourceVersion` precondition, exactly like
//! client-go's `RetryOnConflict`. The store injects `TransientRead`,
//! `WriteNotCommitted` and `CommittedThenError` faults at seeded rates.
//!
//! Ambiguous (`UncertainWrite`) outcomes are never treated as acknowledgements;
//! actors resolve them by re-reading and checking whether their op id is present
//! (idempotent retry). Properties:
//! * zero lost updates and zero double applications;
//! * per-actor read revisions never go backwards; commit revisions are dense and
//!   strictly increasing; `version` counts updates exactly;
//! * a watch from `INITIAL_REVISION` replays to the final live state with a
//!   consistent `prev_kv` chain.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::panic, clippy::too_many_lines)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use crate::common::DstMvcc;
use rk_dst::{DstCtx, Fault, FaultPlan, Sweep, block_on, dst_always, dst_sometimes};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    Bytes, INITIAL_REVISION, KvEntry, KvStore, Revision, StoreError, TxnOutcome, TxnRequest,
    WatchCursor, WatchEvent,
};

const KEYS: [&str; 2] = [
    "/registry/configmaps/default/counter-a",
    "/registry/configmaps/default/counter-b",
];

fn ids(raw: &[u8]) -> Vec<String> {
    let s = std::str::from_utf8(raw).expect("utf8");
    if s.is_empty() {
        Vec::new()
    } else {
        s.split(',').map(str::to_owned).collect()
    }
}

async fn increment(
    store: DstMvcc,
    key: &'static str,
    op: String,
    acked: &RefCell<Vec<(String, &'static str)>>,
) {
    let mut last_read = Revision(0);
    let mut uncertain = false;
    loop {
        let (entry, read_rev) = match store.get(key.as_bytes(), None).await {
            Ok(v) => v,
            Err(StoreError::Transient(_)) => {
                dst_sometimes!(true, "transient read retried");
                continue;
            }
            Err(e) => panic!("unexpected read error {e}"),
        };
        dst_always!(
            read_rev >= last_read,
            "per-actor read revision is monotonic",
            "{read_rev} < {last_read}"
        );
        last_read = read_rev;
        let entry = entry.expect("counter objects are never deleted");
        let mut current = ids(&entry.value);
        if current.contains(&op) {
            // Only possible if our earlier ambiguous write actually committed.
            dst_always!(
                uncertain,
                "op present only after an ambiguous write",
                "{op} found without uncertainty"
            );
            dst_sometimes!(true, "ambiguous write resolved as committed by re-read");
            acked.borrow_mut().push((op, key));
            return;
        }
        dst_sometimes!(
            uncertain,
            "ambiguous write resolved as not committed by re-read"
        );
        current.push(op.clone());
        let req = TxnRequest::update(key, entry.mod_rev, current.join(","));
        match store.txn(req).await {
            Ok(TxnOutcome::Committed { rev, prev, .. }) => {
                dst_always!(
                    rev > entry.mod_rev,
                    "commit revision exceeds precondition revision"
                );
                dst_always!(
                    prev.as_ref().map(|p| p.mod_rev) == Some(entry.mod_rev),
                    "prev_kv is the CAS base"
                );
                acked.borrow_mut().push((op, key));
                return;
            }
            Ok(TxnOutcome::Conflict { current, .. }) => {
                let cur = current.expect("key exists");
                dst_always!(
                    cur.mod_rev > entry.mod_rev,
                    "409 implies a newer revision exists"
                );
                dst_sometimes!(true, "cas conflict (409) retried");
            }
            Err(StoreError::Transient(_)) => dst_sometimes!(true, "write_not_committed retried"),
            Err(StoreError::UncertainWrite) => uncertain = true,
            Err(e) => panic!("unexpected write error {e}"),
        }
    }
}

fn scenario(ctx: &mut DstCtx) -> Result<(), String> {
    let store = DstMvcc::new(
        MvccCacher::new(),
        ctx.fork_rng(1),
        ctx.trace.clone(),
        FaultPlan::none(),
    );
    for k in KEYS {
        block_on(store.txn(TxnRequest::create(k, ""))).map_err(|e| e.to_string())?;
    }
    store.set_faults(
        FaultPlan::none()
            .rate(Fault::TransientRead, 1, 8)
            .rate(Fault::WriteNotCommitted, 1, 12)
            .rate(Fault::CommittedThenError, 1, 6),
    );
    let actors = 2 + ctx.rng.gen_index(3);
    let mut plans = Vec::new();
    for a in 0..actors {
        let n = 3 + ctx.rng.gen_index(4);
        plans.push(
            (0..n)
                .map(|i| (KEYS[ctx.rng.gen_index(KEYS.len())], format!("a{a}.{i}")))
                .collect::<Vec<_>>(),
        );
    }
    let total: usize = plans.iter().map(Vec::len).sum();
    let acked = RefCell::new(Vec::new());
    let mut sched = ctx.scheduler().max_rounds(50_000);
    for (a, plan) in plans.into_iter().enumerate() {
        let (store, acked) = (store.clone(), &acked);
        sched.spawn(format!("actor{a}"), async move {
            for (key, op) in plan {
                increment(store.clone(), key, op, acked).await;
            }
        });
    }
    let stats = sched.run().map_err(|l| format!("livelock: {l:?}"))?;
    dst_sometimes!(
        stats.reordered_rounds > 0,
        "actors interleaved in non-identity order"
    );

    // --- Oracles -------------------------------------------------------------
    let acked = acked.into_inner();
    let live = store.snapshot_live();
    let mut seen = BTreeSet::new();
    let mut applied = 0;
    for k in KEYS {
        let entry = &live[&Bytes::from_static(k.as_bytes())];
        let list = ids(&entry.value);
        for id in &list {
            dst_always!(
                seen.insert(id.clone()),
                "no op applied twice",
                "{id} duplicated"
            );
        }
        dst_always!(
            entry.version == list.len() as u64 + 1,
            "version counts updates exactly",
            "{k}: version {} ids {}",
            entry.version,
            list.len()
        );
        applied += list.len();
    }
    dst_always!(acked.len() == total, "every op eventually acknowledged");
    for (op, key) in &acked {
        let list = ids(&live[&Bytes::from_static(key.as_bytes())].value);
        dst_always!(
            list.contains(op),
            "zero lost updates",
            "acknowledged {op} missing from {key}"
        );
    }
    dst_always!(
        applied == total,
        "applied ops equal acknowledged ops",
        "{applied} != {total}"
    );

    let audit = store.audit_log();
    for (i, ev) in audit.iter().enumerate() {
        dst_always!(
            ev.rev().get() == INITIAL_REVISION + 1 + i as u64,
            "commit revisions dense and strictly increasing"
        );
        dst_always!(
            ev.rev().is_fixed_width(),
            "revisions are 13-digit fixed width"
        );
    }

    let mut w = store
        .subscribe(b"/registry/configmaps/", Revision::INITIAL)
        .map_err(|e| e.to_string())?;
    let mut rebuilt: BTreeMap<Bytes, (Bytes, Revision)> = BTreeMap::new();
    while let Some(ev) = w.try_next().map_err(|e| e.to_string())? {
        match ev {
            WatchEvent::Added { entry } => {
                rebuilt.insert(entry.key, (entry.value, entry.mod_rev));
            }
            WatchEvent::Modified { entry, prev } => {
                let before = rebuilt.get(&entry.key).map(|v| v.1);
                dst_always!(
                    before == Some(prev.mod_rev),
                    "prev_kv chain consistent",
                    "{:?} vs {:?}",
                    before,
                    prev.mod_rev
                );
                rebuilt.insert(entry.key, (entry.value, entry.mod_rev));
            }
            other => return Err(format!("unexpected event {other:?}")),
        }
    }
    let expected: BTreeMap<Bytes, (Bytes, Revision)> = live
        .into_iter()
        .map(|(k, e)| (k, (e.value, e.mod_rev)))
        .collect();
    dst_always!(
        rebuilt == expected,
        "watch replay from INITIAL reconstructs live state"
    );

    // MvccCacher-specific: the independent audit log equals the store's own history,
    // historical reads agree with it, and pagination at every revision is exact.
    let mut replay = store
        .store
        .subscribe(b"", Revision::INITIAL)
        .map_err(|e| e.to_string())?;
    let mut from_store = Vec::new();
    while let Some(ev) = replay.try_next().map_err(|e| e.to_string())? {
        from_store.push(ev);
    }
    dst_always!(
        from_store == audit,
        "MvccCacher history equals the independently recorded commit log"
    );
    let mut state: BTreeMap<Bytes, KvEntry> = BTreeMap::new();
    for ev in &audit {
        match ev {
            WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                state.insert(entry.key.clone(), entry.clone());
            }
            WatchEvent::Deleted { prev, .. } => {
                state.remove(&prev.key);
            }
            WatchEvent::Bookmark { .. } => {}
        }
        let at = ev.rev();
        for k in KEYS {
            let got = store
                .store
                .get_sync(k.as_bytes(), Some(at))
                .map_err(|e| e.to_string())?
                .0;
            dst_always!(
                got.as_ref() == state.get(k.as_bytes()),
                "historical get equals replayed state",
                "{k}@{at}"
            );
        }
        let page = store
            .store
            .list_page_counted(b"/registry/configmaps/", None, 1, Some(at))
            .map_err(|e| e.to_string())?;
        dst_always!(
            page.page.entries.len() + page.remaining_item_count as usize == state.len(),
            "remaining_item_count exact at every revision"
        );
    }
    Ok(())
}

#[test]
fn mvcc_cacher_dst_mvcc_cas() {
    let report = Sweep::new("mvcc_cacher_dst_mvcc_cas")
        .expect_sometimes(&[
            "transient read retried",
            "write_not_committed retried",
            "cas conflict (409) retried",
            "ambiguous write resolved as committed by re-read",
            "ambiguous write resolved as not committed by re-read",
            "actors interleaved in non-identity order",
        ])
        .run(scenario);
    assert!(
        report
            .counters
            .get("committed_then_error")
            .copied()
            .unwrap_or(0)
            > 0
    );
}
