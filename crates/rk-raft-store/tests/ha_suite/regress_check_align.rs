//! `rk-crd` R3 review `P1-8`: [`Replica::submit`] answers a batch with one result per
//! input op — a compare-only `Check` (never in the durable entry) keeps its position —
//! for direct callers, not only through the `KvStore` wrapper.

use rk_raft_store::ha::Request;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::{Proposal, ProposalResult};
use rk_store_api::{
    BatchOp, BatchTxnRequest, BatchTxnResponse, ExpectRev, Revision, TxnOutcome, TxnRequest,
    TxnReturnFlags,
};

use crate::regress_r2::{Rig, rig_cfg};

/// [`Rig::pump`], collecting every client response.
fn pump_responses(f: &mut Rig) -> Vec<(ReqId, Response)> {
    let mut out = Vec::new();
    for _ in 0..64 {
        let ready = f.r.advance(&mut f.ck);
        let busy = !ready.messages.is_empty()
            || !ready.persist.is_empty()
            || !ready.responses.is_empty()
            || ready.snapshot.is_some();
        out.extend(ready.responses);
        f.sent.extend(ready.messages);
        if let Some(floor) = ready.wal_floor {
            f.wal.advance_floor(floor).unwrap();
        }
        f.queue.extend(ready.persist);
        if let Some(task) = ready.snapshot {
            let run = task.run(&mut f.ck);
            f.r.on_snapshot_done(run);
        }
        let wrote = f.write();
        if !busy && !wrote {
            break;
        }
    }
    out
}

fn answer(f: &mut Rig, id: ReqId, p: Proposal) -> ProposalResult {
    f.r.submit(id, Request::Propose(p));
    let out = pump_responses(f);
    match out.into_iter().find(|(i, _)| *i == id) {
        Some((_, Response::Proposal(Ok(r)))) => r,
        other => panic!("request {id}: {other:?}"),
    }
}

fn batch(f: &mut Rig, id: ReqId, ops: Vec<BatchOp>) -> BatchTxnResponse {
    let req = BatchTxnRequest::new(ops).with_return_flags(TxnReturnFlags {
        return_prev: false,
        return_current: true,
    });
    match answer(f, id, Proposal::Batch(req)) {
        ProposalResult::Batch(b) => b,
        other => panic!("{other:?}"),
    }
}

#[test]
fn p1_8_replica_submit_answers_check_ops_at_their_input_positions() {
    let mut f = Rig::new(rig_cfg(|c| c.initial_voters = vec![1]));
    f.pump();
    assert!(f.r.node().is_leader());
    let a: Revision = match answer(&mut f, 1, Proposal::Txn(TxnRequest::put("/c/a", "a"))) {
        ProposalResult::Txn(TxnOutcome::Committed { rev, .. }) => rev,
        other => panic!("{other:?}"),
    };

    let resp = batch(
        &mut f,
        2,
        vec![
            BatchOp::check("/c/a", ExpectRev::Exact(a)),
            BatchOp::put("/c/b", "b"),
        ],
    );
    assert_eq!(resp.results.len(), 2, "{resp:?}");
    assert!(!resp.results[0].mutated, "{resp:?}");
    assert!(resp.results[0].current.is_none(), "{resp:?}");
    assert!(resp.results[1].mutated, "{resp:?}");
    let b = resp.results[1].current.as_ref().unwrap();
    assert_eq!(b.key.as_ref(), b"/c/b");
    assert_eq!(b.mod_rev, resp.rev);

    // Trailing and repeated checks keep their positions too.
    let resp = batch(
        &mut f,
        3,
        vec![
            BatchOp::put("/c/b", "b2"),
            BatchOp::check("/c/a", ExpectRev::Exact(a)),
            BatchOp::check("/c/missing", ExpectRev::Absent),
        ],
    );
    let mutated: Vec<bool> = resp.results.iter().map(|r| r.mutated).collect();
    assert_eq!(mutated, [true, false, false], "{resp:?}");
}

/// R4 review `P1-8`: [`Replica::submit`] re-aligns a 16,384-op batch (1 put +
/// 16,383 checks, then interleaved) exactly, in one forward pass over the
/// sorted check positions — the apply path never stalls on an `O(N^2)` scan.
#[test]
fn p1_8_replica_submit_aligns_huge_check_batches_in_linear_time() {
    const N: usize = 16_384;
    let mut f = Rig::new(rig_cfg(|c| c.initial_voters = vec![1]));
    f.pump();
    assert!(f.r.node().is_leader());
    let a: Revision = match answer(&mut f, 1, Proposal::Txn(TxnRequest::put("/c/a", "a"))) {
        ProposalResult::Txn(TxnOutcome::Committed { rev, .. }) => rev,
        other => panic!("{other:?}"),
    };
    let started = std::time::Instant::now();
    let mut ops: Vec<BatchOp> = (0..N - 1)
        .map(|_| BatchOp::check("/c/a", ExpectRev::Exact(a)))
        .collect();
    ops.insert(7, BatchOp::put("/c/b", "b"));
    let resp = batch(&mut f, 2, ops);
    assert_eq!(resp.results.len(), N);
    for (i, r) in resp.results.iter().enumerate() {
        assert_eq!(r.mutated, i == 7, "slot {i}");
    }
    assert_eq!(
        resp.results[7].current.as_ref().unwrap().key.as_ref(),
        b"/c/b"
    );

    let ops: Vec<BatchOp> = (0..N)
        .map(|i| {
            if i % 512 == 1 {
                BatchOp::put(format!("/c/k{i}"), "v")
            } else {
                BatchOp::check("/c/a", ExpectRev::Exact(a))
            }
        })
        .collect();
    let resp = batch(&mut f, 3, ops);
    assert_eq!(resp.results.len(), N);
    assert!(
        resp.results
            .iter()
            .enumerate()
            .all(|(i, r)| r.mutated == (i % 512 == 1))
    );
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(10),
        "aligning {N}-op batches took {took:?}"
    );
}
