//! Lock-free 1-RTT HA fast paths for single-key `Put`, `DeleteRange`, and Kubernetes
//! CAS `Txn` operations, directly pipelining into `HaRaftStore::txn` / `batch_txn`
//! (with native binary Raft peer forwarding when `HaConfig::forward_writes = true`).
//!
//! Formally verified equivalent to 2-phase `EtcdBackend::txn_local` in
//! `RustKube.EtcdFastPath` (`fast_cas_txn_equiv_full`, `fast_put_equiv_full`,
//! `fast_delete_equiv_full`, `forwarded_fast_write_preserves_ryow_and_header`).

use bytes::Bytes;
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, KvStore, Revision, TxnOutcome, TxnRequest, TxnReturnFlags,
};
use tonic::Status;

use super::{EtcdBackend, LocalWriteErr, compare_target_i64, validate_put_request};
use crate::proto::etcdserverpb::{
    self, DeleteRangeResponse, PutRequest, PutResponse, RangeResponse, ResponseOp,
    TxnRequest as EtcdTxnRequest, TxnResponse,
};

pub(super) struct FastCasTxn {
    key: Bytes,
    expect: ExpectRev,
    op: FastTxnOp,
    failure: FastTxnFailure,
}

enum FastTxnOp {
    Put { value: Bytes, prev_kv: bool },
    Delete { prev_kv: bool },
}

enum FastTxnFailure {
    Empty,
    RangeSelf { keys_only: bool, count_only: bool },
}

/// Match single-key Kubernetes CAS `Txn` shapes that map 1-to-1 onto
/// `HaRaftStore::txn` (verified in `RustKube.EtcdFastPath.fast_cas_txn_equiv_full`):
///
/// * `If(ModRevision(K) == r | CreateRevision(K) == 0 | Version(K) == 0)`
/// * `Then(Put(K, v) | Delete(K))` (with `Delete` restricted to `r > 0` so absent
///   keys never hit `StoreError::NotFound`)
/// * `Else([] | [Range(K)])`
pub(super) fn match_fast_cas_txn(req: &EtcdTxnRequest) -> Option<FastCasTxn> {
    if req.compare.len() != 1 || req.success.len() != 1 || req.failure.len() > 1 {
        return None;
    }
    let cmp = req.compare.first()?;
    if cmp.key.is_empty() || !cmp.range_end.is_empty() {
        return None;
    }
    let result_op = etcdserverpb::compare::CompareResult::try_from(cmp.result).ok()?;
    if result_op != etcdserverpb::compare::CompareResult::Equal {
        return None;
    }
    let target_kind = etcdserverpb::compare::CompareTarget::try_from(cmp.target).ok()?;
    let want = compare_target_i64(cmp, target_kind);
    let expect = match (target_kind, want) {
        (
            etcdserverpb::compare::CompareTarget::Version
            | etcdserverpb::compare::CompareTarget::Create
            | etcdserverpb::compare::CompareTarget::Mod,
            0,
        ) => ExpectRev::Absent,
        (etcdserverpb::compare::CompareTarget::Mod, r) if r > 0 => {
            ExpectRev::Exact(Revision(r.cast_unsigned()))
        }
        _ => return None,
    };

    let op = match req.success.first()?.request.as_ref()? {
        etcdserverpb::request_op::Request::RequestPut(p) => {
            if p.key != cmp.key
                || p.ignore_value
                || p.ignore_lease
                || p.lease != 0
                || validate_put_request(p).is_err()
            {
                return None;
            }
            FastTxnOp::Put {
                value: Bytes::copy_from_slice(&p.value),
                prev_kv: p.prev_kv,
            }
        }
        etcdserverpb::request_op::Request::RequestDeleteRange(d) => {
            if d.key != cmp.key || !d.range_end.is_empty() || !matches!(expect, ExpectRev::Exact(_))
            {
                return None;
            }
            FastTxnOp::Delete { prev_kv: d.prev_kv }
        }
        _ => return None,
    };

    let failure = match req.failure.first() {
        None => FastTxnFailure::Empty,
        Some(fop) => match fop.request.as_ref()? {
            etcdserverpb::request_op::Request::RequestRange(r) => {
                if r.key != cmp.key
                    || !r.range_end.is_empty()
                    || r.revision > 0
                    || r.min_mod_revision != 0
                    || r.max_mod_revision != 0
                    || r.min_create_revision != 0
                    || r.max_create_revision != 0
                    || etcdserverpb::range_request::SortOrder::try_from(r.sort_order).is_err()
                    || etcdserverpb::range_request::SortTarget::try_from(r.sort_target).is_err()
                {
                    return None;
                }
                FastTxnFailure::RangeSelf {
                    keys_only: r.keys_only,
                    count_only: r.count_only,
                }
            }
            _ => return None,
        },
    };

    Some(FastCasTxn {
        key: Bytes::copy_from_slice(&cmp.key),
        expect,
        op,
        failure,
    })
}

impl<S: KvStore> EtcdBackend<S> {
    /// Lock-free 1-RTT HA fast path for unconditional single-key `Put` (with or without
    /// `prev_kv`): pipelines directly into `HaRaftStore::txn` with WAL group commit.
    pub(super) async fn put_local_fast(
        &self,
        req: &PutRequest,
    ) -> Result<PutResponse, LocalWriteErr> {
        let txn_req = TxnRequest::put(
            Bytes::copy_from_slice(&req.key),
            Bytes::copy_from_slice(&req.value),
        )
        .with_return_flags(TxnReturnFlags {
            return_prev: req.prev_kv,
            return_current: false,
        });
        match self.store.txn(txn_req).await {
            Ok(TxnOutcome::Committed { rev, prev, .. }) => Ok(PutResponse {
                header: Some(self.header(rev.get())),
                prev_kv: if req.prev_kv {
                    prev.as_ref().map(|e| self.entry_to_kv(e))
                } else {
                    None
                },
            }),
            Ok(TxnOutcome::Conflict { .. }) => Err(LocalWriteErr::Status(Box::new(
                Status::unavailable("etcdserver: unexpected unconditional put conflict"),
            ))),
            Err(e) => Err(LocalWriteErr::from_store(e)),
        }
    }

    /// Lock-free 1-RTT HA fast path for single-key `DeleteRange`: pipelines directly into
    /// `HaRaftStore::batch_txn`, leaving revision unchanged when the key is absent.
    pub(super) async fn delete_single_fast(
        &self,
        key: &[u8],
        return_prev: bool,
    ) -> Result<DeleteRangeResponse, LocalWriteErr> {
        let batch_req = BatchTxnRequest {
            ops: vec![BatchOp::delete(Bytes::copy_from_slice(key))],
            return_flags: TxnReturnFlags {
                return_prev,
                return_current: false,
            },
            expect_head: None,
        };
        let resp = self
            .store
            .batch_txn(batch_req)
            .await
            .map_err(LocalWriteErr::from_store)?;
        let rev = resp.rev.get();
        if !resp.mutated {
            return Ok(DeleteRangeResponse {
                header: Some(self.header(rev)),
                deleted: 0,
                prev_kvs: Vec::new(),
            });
        }
        let prev_kvs = if return_prev {
            resp.results
                .first()
                .and_then(|r| r.prev.as_deref())
                .map(|e| self.entry_to_kv(e))
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        Ok(DeleteRangeResponse {
            header: Some(self.header(rev)),
            deleted: 1,
            prev_kvs,
        })
    }

    /// Lock-free 1-RTT HA fast path for single-key Kubernetes CAS `Txn`s
    /// (`ModRevision == r`, `CreateRevision == 0`, `Version == 0` -> `Put` or `Delete`,
    /// `Else` empty or `Range(self)`). Formally proved equivalent to 2-phase `txn_local`
    /// in `RustKube.EtcdFastPath.fast_cas_txn_equiv_full`.
    pub(super) async fn exec_fast_cas_txn(
        &self,
        fast: FastCasTxn,
    ) -> Result<TxnResponse, LocalWriteErr> {
        let (txn_req, return_prev, is_put) = match fast.op {
            FastTxnOp::Put { value, prev_kv } => {
                let base = match fast.expect {
                    ExpectRev::Absent => TxnRequest::create(fast.key, value),
                    ExpectRev::Exact(rev) => TxnRequest::update(fast.key, rev, value),
                    ExpectRev::Any => TxnRequest::put(fast.key, value),
                };
                (
                    base.with_return_flags(TxnReturnFlags {
                        return_prev: prev_kv,
                        return_current: false,
                    }),
                    prev_kv,
                    true,
                )
            }
            FastTxnOp::Delete { prev_kv } => {
                let expect = match fast.expect {
                    ExpectRev::Exact(rev) => Some(rev),
                    _ => None,
                };
                (
                    TxnRequest::delete(fast.key, expect).with_return_flags(TxnReturnFlags {
                        return_prev: prev_kv,
                        return_current: false,
                    }),
                    prev_kv,
                    false,
                )
            }
        };

        match self.store.txn(txn_req).await {
            Ok(TxnOutcome::Committed { rev, prev, .. }) => {
                let header = self.header(rev.get());
                let op_resp = if is_put {
                    ResponseOp {
                        response: Some(etcdserverpb::response_op::Response::ResponsePut(
                            PutResponse {
                                header: Some(header),
                                prev_kv: if return_prev {
                                    prev.as_ref().map(|e| self.entry_to_kv(e))
                                } else {
                                    None
                                },
                            },
                        )),
                    }
                } else {
                    ResponseOp {
                        response: Some(etcdserverpb::response_op::Response::ResponseDeleteRange(
                            DeleteRangeResponse {
                                header: Some(header),
                                deleted: 1,
                                prev_kvs: if return_prev {
                                    prev.as_ref()
                                        .map(|e| self.entry_to_kv(e))
                                        .into_iter()
                                        .collect()
                                } else {
                                    Vec::new()
                                },
                            },
                        )),
                    }
                };
                Ok(TxnResponse {
                    header: Some(header),
                    succeeded: true,
                    responses: vec![op_resp],
                })
            }
            Ok(TxnOutcome::Conflict { rev, current }) => {
                let header = self.header(rev.get());
                let responses = match fast.failure {
                    FastTxnFailure::Empty => Vec::new(),
                    FastTxnFailure::RangeSelf {
                        keys_only,
                        count_only,
                    } => {
                        let (kvs, count) = match current.as_ref() {
                            None => (Vec::new(), 0i64),
                            Some(_) if count_only => (Vec::new(), 1i64),
                            Some(entry) => (vec![self.entry_to_kv_opts(entry, keys_only)], 1i64),
                        };
                        vec![ResponseOp {
                            response: Some(etcdserverpb::response_op::Response::ResponseRange(
                                RangeResponse {
                                    header: Some(header),
                                    kvs,
                                    more: false,
                                    count,
                                },
                            )),
                        }]
                    }
                };
                Ok(TxnResponse {
                    header: Some(header),
                    succeeded: false,
                    responses,
                })
            }
            Err(e) => Err(LocalWriteErr::from_store(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_mvcc_cacher::MvccCacher;

    use super::*;
    use crate::ShimConfig;
    use crate::proto::etcdserverpb::{
        Compare, DeleteRangeRequest, RangeRequest, RequestOp,
        compare::{CompareResult, CompareTarget, TargetUnion},
        request_op::Request as OpReq,
        response_op::Response as OpResp,
    };

    fn put_op(key: &str, value: &str) -> RequestOp {
        RequestOp {
            request: Some(OpReq::RequestPut(PutRequest {
                key: key.as_bytes().to_vec(),
                value: value.as_bytes().to_vec(),
                ..Default::default()
            })),
        }
    }

    #[tokio::test]
    async fn fast_cas_txn_matches_full_etcd_semantics() {
        let backend = EtcdBackend::new(Arc::new(MvccCacher::new()), ShimConfig::default());
        let key = b"/registry/pods/default/p0".to_vec();

        // 1. OptimisticPut create (ModRevision == 0)
        let create_req = EtcdTxnRequest {
            compare: vec![Compare {
                result: CompareResult::Equal as i32,
                target: CompareTarget::Mod as i32,
                key: key.clone(),
                target_union: Some(TargetUnion::ModRevision(0)),
                ..Default::default()
            }],
            success: vec![put_op("/registry/pods/default/p0", "v1")],
            failure: vec![RequestOp {
                request: Some(OpReq::RequestRange(RangeRequest {
                    key: key.clone(),
                    ..Default::default()
                })),
            }],
        };
        let fast = match_fast_cas_txn(&create_req).expect("create must match fast path");
        let r1 = backend.exec_fast_cas_txn(fast).await.unwrap();
        assert!(r1.succeeded);
        let rev1 = r1.header.as_ref().unwrap().revision;
        assert_eq!(rev1, 2);

        // 2. Duplicate create conflicts and returns current KV via Else(Range(K))
        let fast2 = match_fast_cas_txn(&create_req).expect("conflict create must match fast path");
        let r2 = backend.exec_fast_cas_txn(fast2).await.unwrap();
        assert!(!r2.succeeded);
        assert_eq!(r2.header.as_ref().unwrap().revision, rev1);
        let Some(OpResp::ResponseRange(rr)) =
            r2.responses.first().and_then(|r| r.response.as_ref())
        else {
            panic!("expected failure range response: {r2:?}");
        };
        assert_eq!(rr.count, 1);
        let first_kv = rr.kvs.first().expect("expected one kv on conflict");
        assert_eq!(first_kv.value, b"v1"[..]);
        assert_eq!(first_kv.mod_revision, rev1);

        // 3. OptimisticPut update (ModRevision == rev1) with prev_kv
        let update_req = EtcdTxnRequest {
            compare: vec![Compare {
                result: CompareResult::Equal as i32,
                target: CompareTarget::Mod as i32,
                key: key.clone(),
                target_union: Some(TargetUnion::ModRevision(rev1)),
                ..Default::default()
            }],
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: key.clone(),
                    value: b"v2".to_vec(),
                    prev_kv: true,
                    ..Default::default()
                })),
            }],
            failure: Vec::new(),
        };
        let fast3 = match_fast_cas_txn(&update_req).expect("update must match fast path");
        let r3 = backend.exec_fast_cas_txn(fast3).await.unwrap();
        assert!(r3.succeeded);
        let rev2 = r3.header.as_ref().unwrap().revision;
        assert_eq!(rev2, rev1 + 1);
        let Some(OpResp::ResponsePut(pr)) = r3.responses.first().and_then(|r| r.response.as_ref())
        else {
            panic!("expected put response: {r3:?}");
        };
        assert_eq!(pr.prev_kv.as_ref().unwrap().value, b"v1"[..]);

        // 4. OptimisticDelete (ModRevision == rev2) with prev_kv
        let del_req = EtcdTxnRequest {
            compare: vec![Compare {
                result: CompareResult::Equal as i32,
                target: CompareTarget::Mod as i32,
                key: key.clone(),
                target_union: Some(TargetUnion::ModRevision(rev2)),
                ..Default::default()
            }],
            success: vec![RequestOp {
                request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                    key: key.clone(),
                    prev_kv: true,
                    ..Default::default()
                })),
            }],
            failure: vec![RequestOp {
                request: Some(OpReq::RequestRange(RangeRequest {
                    key: key.clone(),
                    ..Default::default()
                })),
            }],
        };
        let fast4 = match_fast_cas_txn(&del_req).expect("delete(r>0) must match fast path");
        let r4 = backend.exec_fast_cas_txn(fast4).await.unwrap();
        assert!(r4.succeeded);
        let Some(OpResp::ResponseDeleteRange(dr)) =
            r4.responses.first().and_then(|r| r.response.as_ref())
        else {
            panic!("expected delete response: {r4:?}");
        };
        assert_eq!(dr.deleted, 1);
        let prev_del = dr.prev_kvs.first().expect("expected prev_kv on delete");
        assert_eq!(prev_del.value, b"v2"[..]);
    }

    #[tokio::test]
    async fn fast_cas_txn_guards_and_absent_delete() {
        let backend = EtcdBackend::new(Arc::new(MvccCacher::new()), ShimConfig::default());
        let key = b"/registry/pods/default/p0".to_vec();

        // 1. Delete with ModRevision == 0 must NOT match fast path (avoids NotFound)
        let del_zero = EtcdTxnRequest {
            compare: vec![Compare {
                result: CompareResult::Equal as i32,
                target: CompareTarget::Mod as i32,
                key: key.clone(),
                target_union: Some(TargetUnion::ModRevision(0)),
                ..Default::default()
            }],
            success: vec![RequestOp {
                request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                    key: key.clone(),
                    ..Default::default()
                })),
            }],
            failure: Vec::new(),
        };
        assert!(match_fast_cas_txn(&del_zero).is_none());

        // 2. Negative ModRevision must NOT match fast path
        let neg_req = EtcdTxnRequest {
            compare: vec![Compare {
                result: CompareResult::Equal as i32,
                target: CompareTarget::Mod as i32,
                key: key.clone(),
                target_union: Some(TargetUnion::ModRevision(-1)),
                ..Default::default()
            }],
            success: vec![put_op("/registry/pods/default/p0", "v3")],
            failure: Vec::new(),
        };
        assert!(match_fast_cas_txn(&neg_req).is_none());

        // 3. Single-key fast delete on absent key leaves revision untouched
        let rev_before = backend.store.current_revision().get();
        let d_absent = backend.delete_single_fast(&key, true).await.unwrap();
        assert_eq!(d_absent.deleted, 0);
        assert!(d_absent.prev_kvs.is_empty());
        assert_eq!(
            d_absent.header.as_ref().unwrap().revision,
            rev_before.cast_signed()
        );
    }
}
