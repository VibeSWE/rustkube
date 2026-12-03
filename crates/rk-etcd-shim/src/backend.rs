//! Core etcd v3 state machine over any [`KvStore`].

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use prost::Message;
use rk_store_api::{
    BatchOp, BatchTxnRequest, INITIAL_REVISION, KvEntry, KvStore, Revision, TxnReturnFlags,
};
use tokio::sync::RwLock;
use tokio::time::Instant;
use tonic::Status;

use crate::error::{self, ShimResult};
use crate::lease::{LeaseManager, StagedLeaseOp};
use crate::proto::etcdserverpb::{
    self, AlarmRequest, AlarmResponse, CompactionRequest, CompactionResponse, Compare,
    DefragmentRequest, DefragmentResponse, DeleteRangeRequest, DeleteRangeResponse, HashKvRequest,
    HashKvResponse, HashRequest, HashResponse, LeaseGrantRequest, LeaseGrantResponse,
    LeaseLeasesRequest, LeaseLeasesResponse, LeaseRevokeRequest, LeaseRevokeResponse, LeaseStatus,
    LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, Member, MemberListRequest, MemberListResponse,
    PutRequest, PutResponse, RangeRequest, RangeResponse, ResponseHeader, ResponseOp,
    StatusRequest, StatusResponse, TxnRequest as EtcdTxnRequest, TxnResponse,
};
use crate::proto::mvccpb::KeyValue;
use crate::range::{KeyRange, filter_by_revisions, sort_kvs};

/// Reported etcd server version string (matches pinned upstream etcd v3.7.3).
pub const ETCD_SERVER_VERSION: &str = "3.7.3";
/// Reported etcd cluster / storage schema version.
pub const ETCD_STORAGE_VERSION: &str = "3.7.0";
/// Default reported backend quota (2 GiB, matching etcd default).
pub const DEFAULT_DB_QUOTA_BYTES: i64 = 2 * 1024 * 1024 * 1024;
/// Default maximum operations per transaction (matching etcd `--max-txn-ops=128`).
pub const DEFAULT_MAX_TXN_OPS: usize = 128;
/// Default maximum request size in bytes (1.5 MiB, matching etcd `--max-request-bytes`).
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 1_572_864;

/// Configuration for [`EtcdBackend`] and the standalone `rk-etcd-shim` server.
#[derive(Clone, Debug)]
pub struct ShimConfig {
    /// Synthetic etcd cluster ID reported in [`ResponseHeader::cluster_id`].
    pub cluster_id: u64,
    /// Synthetic etcd member ID reported in [`ResponseHeader::member_id`] and `Status.leader`.
    pub member_id: u64,
    /// Synthetic Raft term reported in [`ResponseHeader::raft_term`].
    pub raft_term: u64,
    /// Member name reported by `Cluster.MemberList`.
    pub member_name: String,
    /// Advertised client URLs reported by `Cluster.MemberList`.
    /// Empty defaults to the actual bound listener URL.
    pub advertise_client_urls: Vec<String>,
    /// Advertised peer URLs reported by `Cluster.MemberList`.
    pub advertise_peer_urls: Vec<String>,
    /// Minimum lease TTL in seconds (clamped to `1..=MAX_LEASE_TTL`).
    pub min_lease_ttl_secs: i64,
    /// Interval for periodic watch `progress_notify` bookmarks.
    pub watch_progress_interval: Duration,
    /// Maximum operations permitted in a single `Txn` request (default 128).
    pub max_txn_ops: usize,
    /// Maximum encoded request size in bytes (default 1.5 MiB).
    pub max_request_bytes: usize,
}

impl Default for ShimConfig {
    fn default() -> Self {
        Self {
            cluster_id: 0x1000_0000_0000_0001,
            member_id: 0x2000_0000_0000_0001,
            raft_term: 1,
            member_name: "default".to_owned(),
            advertise_client_urls: Vec::new(),
            advertise_peer_urls: Vec::new(),
            min_lease_ttl_secs: 1,
            watch_progress_interval: Duration::from_secs(10),
            max_txn_ops: DEFAULT_MAX_TXN_OPS,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        }
    }
}

/// Generic etcd v3 backend over any [`KvStore`].
#[derive(Debug)]
pub struct EtcdBackend<S: KvStore> {
    store: Arc<S>,
    leases: Arc<LeaseManager>,
    config: ShimConfig,
    /// Async read-write lock guaranteeing strict serializability for multi-key
    /// `Txn`, `DeleteRange`, `LeaseRevoke`, and `Compact`, and ensuring watch
    /// progress barriers only observe revisions whose fan-out has completed.
    rw_lock: RwLock<()>,
    /// Highest revision explicitly requested via `KV.Compact`.
    explicit_compact_rev: AtomicU64,
}

/// Mutable state accumulated during Phase 1 (read-only pre-validation) of a `Txn`.
struct TxnPlan {
    snapshot_rev: u64,
    total_ops: usize,
    put_keys: HashSet<Bytes>,
    del_ranges: Vec<KeyRange>,
    deleted_keys: HashSet<Bytes>,
    batch_ops: Vec<BatchOp>,
    lease_ops: Vec<StagedLeaseOp>,
    /// Staged key overlay for any `Range(rev == 0)` occurring after writes in the
    /// same transaction (`Some(kv)` for staged puts, `None` for staged deletes).
    overlay: BTreeMap<Bytes, Option<KeyValue>>,
}

impl<S: KvStore> EtcdBackend<S> {
    /// Construct a new backend wrapping `store`.
    pub fn new(store: Arc<S>, config: ShimConfig) -> Self {
        let leases = Arc::new(LeaseManager::new(config.min_lease_ttl_secs));
        Self {
            store,
            leases,
            config,
            rw_lock: RwLock::new(()),
            explicit_compact_rev: AtomicU64::new(0),
        }
    }

    /// Underlying [`KvStore`].
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Lease manager shared with watch and lease RPC handlers.
    pub fn leases(&self) -> &Arc<LeaseManager> {
        &self.leases
    }

    /// Effective configuration.
    pub fn config(&self) -> &ShimConfig {
        &self.config
    }

    /// Highest explicitly compacted revision (`0` if `Compact` has not been called).
    pub fn explicit_compact_rev(&self) -> u64 {
        self.explicit_compact_rev.load(Ordering::Acquire)
    }

    /// Effective etcd compaction floor across explicit `Compact` and implicit
    /// store compaction (e.g. `DeltaRing` budget eviction).
    pub fn effective_compact_rev(&self) -> u64 {
        self.store
            .compacted_revision()
            .get()
            .max(self.explicit_compact_rev.load(Ordering::Acquire))
    }

    /// Prune historical lease metadata superseded below the underlying store's
    /// compaction floor. Safe to call periodically.
    pub fn prune_lease_history(&self) {
        self.leases
            .prune_below(self.store.compacted_revision().get());
    }

    /// Sample the current revision under the backend read barrier, guaranteeing
    /// every write at `<= returned_rev` has already completed watch fan-out.
    pub async fn read_barrier_revision(&self) -> u64 {
        let _guard = self.rw_lock.read().await;
        self.store.current_revision().get()
    }

    /// Build a [`ResponseHeader`] at `revision`.
    pub fn header(&self, revision: u64) -> ResponseHeader {
        ResponseHeader {
            cluster_id: self.config.cluster_id,
            member_id: self.config.member_id,
            revision: revision as i64,
            raft_term: self.config.raft_term,
        }
    }

    /// Build a [`ResponseHeader`] at the store's current revision.
    pub fn current_header(&self) -> ResponseHeader {
        self.header(self.store.current_revision().get())
    }

    /// Convert a [`KvEntry`] to an etcd [`KeyValue`], populating exact `(key, mod_rev)` lease.
    pub fn entry_to_kv(&self, entry: &KvEntry) -> KeyValue {
        self.entry_to_kv_opts(entry, false)
    }

    /// Convert a [`KvEntry`] to an etcd [`KeyValue`], omitting value bytes when `keys_only` is true.
    pub fn entry_to_kv_opts(&self, entry: &KvEntry, keys_only: bool) -> KeyValue {
        let lease = self
            .leases
            .lease_for_key_rev(&entry.key, entry.mod_rev.get());
        KeyValue {
            key: entry.key.to_vec(),
            create_revision: entry.create_rev.get() as i64,
            mod_revision: entry.mod_rev.get() as i64,
            version: entry.version as i64,
            value: if keys_only {
                Vec::new()
            } else {
                entry.value.to_vec()
            },
            lease,
        }
    }

    fn check_request_bytes(&self, msg: &impl Message) -> ShimResult<()> {
        if self.config.max_request_bytes > 0 && msg.encoded_len() > self.config.max_request_bytes {
            return Err(error::request_too_large());
        }
        Ok(())
    }

    // ------------------------------------------------------------------ KV RPC

    /// Handle `/etcdserverpb.KV/Range`.
    pub async fn range(&self, req: RangeRequest) -> ShimResult<RangeResponse> {
        let _guard = self.rw_lock.read().await;
        self.range_locked(&req, None).await
    }

    async fn range_locked(
        &self,
        req: &RangeRequest,
        staged_overlay: Option<&BTreeMap<Bytes, Option<KeyValue>>>,
    ) -> ShimResult<RangeResponse> {
        let range = KeyRange::classify(&req.key, &req.range_end)?;
        let sort_order = etcdserverpb::range_request::SortOrder::try_from(req.sort_order)
            .map_err(|_| error::invalid_sort_option())?;
        let sort_target = etcdserverpb::range_request::SortTarget::try_from(req.sort_target)
            .map_err(|_| error::invalid_sort_option())?;

        if !req.serializable && staged_overlay.is_none() {
            let _ = self
                .store
                .read_index()
                .await
                .map_err(error::map_store_error)?;
        }

        let current_rev = self.store.current_revision().get();
        let compacted_rev = self.effective_compact_rev();
        let at = if req.revision > 0 {
            let rev = req.revision as u64;
            if rev > current_rev {
                return Err(error::future_rev());
            }
            if rev < compacted_rev {
                return Err(error::compacted());
            }
            Some(Revision(rev))
        } else {
            None
        };

        let needs_sort = !(sort_target == etcdserverpb::range_request::SortTarget::Key
            && sort_order != etcdserverpb::range_request::SortOrder::Descend);
        // When sorting by VALUE, we must keep values until after sorting.
        let materialize_keys_only =
            req.keys_only && sort_target != etcdserverpb::range_request::SortTarget::Value;
        let limit = if req.limit > 0 {
            usize::try_from(req.limit).unwrap_or(usize::MAX)
        } else {
            usize::MAX
        };

        let active_overlay = if at.is_none() {
            staged_overlay.filter(|ov| !ov.is_empty())
        } else {
            None
        };

        let (mut kvs, total_count, read_rev) = if let Some(ov) = active_overlay {
            let (base_kvs, r) = match &range {
                KeyRange::Empty => (Vec::new(), current_rev),
                KeyRange::Single(key) => {
                    let (entry, r) = self
                        .store
                        .get(key, None)
                        .await
                        .map_err(error::map_store_error)?;
                    let v = entry
                        .map(|e| self.entry_to_kv_opts(&e, materialize_keys_only))
                        .into_iter()
                        .collect();
                    (v, r.get())
                }
                _ => {
                    let page = self
                        .store
                        .list_page(range.scan_prefix(), None, 0, None)
                        .await
                        .map_err(error::map_store_error)?;
                    let mut v = Vec::new();
                    for e in &page.entries {
                        if range.matches(&e.key) {
                            v.push(self.entry_to_kv_opts(e, materialize_keys_only));
                        }
                    }
                    (v, page.rev.get())
                }
            };
            let mut merged: BTreeMap<Vec<u8>, KeyValue> = base_kvs
                .into_iter()
                .map(|kv| (kv.key.clone(), kv))
                .collect();
            for (k, staged) in ov {
                if !range.matches(k) {
                    continue;
                }
                match staged {
                    Some(kv) => {
                        let mut kv = kv.clone();
                        if materialize_keys_only {
                            kv.value.clear();
                        }
                        merged.insert(k.to_vec(), kv);
                    }
                    None => {
                        merged.remove(k.as_ref());
                    }
                }
            }
            let total = merged.len() as i64;
            if req.count_only {
                (Vec::new(), total, r)
            } else {
                let mut v: Vec<KeyValue> = merged.into_values().collect();
                if !needs_sort && v.len() > limit {
                    v.truncate(limit);
                }
                (v, total, r)
            }
        } else {
            match &range {
                KeyRange::Empty => (Vec::new(), 0i64, at.map_or(current_rev, Revision::get)),
                KeyRange::Single(key) => {
                    let (entry, r) = self
                        .store
                        .get(key, at)
                        .await
                        .map_err(error::map_store_error)?;
                    match entry {
                        Some(e) => {
                            let v = if req.count_only {
                                Vec::new()
                            } else {
                                vec![self.entry_to_kv_opts(&e, materialize_keys_only)]
                            };
                            (v, 1i64, r.get())
                        }
                        None => (Vec::new(), 0i64, r.get()),
                    }
                }
                _ => {
                    let page = self
                        .store
                        .list_page(range.scan_prefix(), None, 0, at)
                        .await
                        .map_err(error::map_store_error)?;
                    if req.count_only {
                        let total = page
                            .entries
                            .iter()
                            .filter(|e| range.matches(&e.key))
                            .count() as i64;
                        (Vec::new(), total, page.rev.get())
                    } else if !needs_sort && limit < usize::MAX {
                        // Common paginated / keys_only scan in ascending key order:
                        // avoid cloning value bytes for rows past `limit`.
                        let mut total = 0i64;
                        let mut v = Vec::with_capacity(limit.min(page.entries.len()));
                        for e in &page.entries {
                            if range.matches(&e.key) {
                                total += 1;
                                if v.len() < limit {
                                    v.push(self.entry_to_kv_opts(e, materialize_keys_only));
                                }
                            }
                        }
                        (v, total, page.rev.get())
                    } else {
                        let mut v = Vec::new();
                        for e in &page.entries {
                            if range.matches(&e.key) {
                                v.push(self.entry_to_kv_opts(e, materialize_keys_only));
                            }
                        }
                        let total = v.len() as i64;
                        (v, total, page.rev.get())
                    }
                }
            }
        };

        // For historical reads, etcd reports the current store revision in header;
        // for latest reads (`at == None`), use the exact read snapshot revision so
        // list-then-watch is strictly linearizable.
        let header_rev = if at.is_some() {
            self.store.current_revision().get().max(read_rev)
        } else {
            read_rev
        };

        // Upstream etcd computes `count` BEFORE applying revision filters or limit.
        let count = total_count;
        if req.count_only {
            return Ok(RangeResponse {
                header: Some(self.header(header_rev)),
                kvs: Vec::new(),
                more: false,
                count,
            });
        }

        if needs_sort {
            sort_kvs(&mut kvs, req.sort_order, req.sort_target)?;
        }

        let more = if req.limit > 0 && count > req.limit {
            if kvs.len() > limit {
                kvs.truncate(limit);
            }
            true
        } else {
            false
        };

        filter_by_revisions(
            &mut kvs,
            req.min_mod_revision,
            req.max_mod_revision,
            req.min_create_revision,
            req.max_create_revision,
        );

        if req.keys_only && !materialize_keys_only {
            for kv in &mut kvs {
                kv.value.clear();
            }
        }

        Ok(RangeResponse {
            header: Some(self.header(header_rev)),
            kvs,
            more,
            count,
        })
    }

    /// Handle `/etcdserverpb.KV/Put`.
    pub async fn put(&self, req: PutRequest) -> ShimResult<PutResponse> {
        self.check_request_bytes(&req)?;
        validate_put_request(&req)?;
        let _guard = self.rw_lock.write().await;

        let existing = if req.ignore_value || req.ignore_lease || req.prev_kv {
            let (entry, _) = self
                .store
                .get(&req.key, None)
                .await
                .map_err(error::map_store_error)?;
            entry
        } else {
            None
        };

        let value: Bytes = if req.ignore_value {
            let Some(prev) = &existing else {
                return Err(error::key_not_found());
            };
            prev.value.clone()
        } else {
            Bytes::copy_from_slice(&req.value)
        };

        let lease_id = if req.ignore_lease {
            if existing.is_none() {
                return Err(error::key_not_found());
            }
            self.leases.lease_for_key(&req.key)
        } else {
            if req.lease != 0 && !self.leases.exists(req.lease) {
                return Err(error::lease_not_found());
            }
            req.lease
        };

        let prev_kv = if req.prev_kv {
            existing.as_ref().map(|e| self.entry_to_kv(e))
        } else {
            None
        };

        let key_bytes = Bytes::copy_from_slice(&req.key);
        let expected_rev = self.store.current_revision().get().saturating_add(1);
        let staged = [StagedLeaseOp::Put {
            key: key_bytes.clone(),
            lease_id,
        }];
        self.leases.stage_batch_history(expected_rev, &staged);

        let batch_req = BatchTxnRequest {
            ops: vec![BatchOp::put(key_bytes, value)],
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        };

        let resp = match self.store.batch_txn(batch_req).await {
            Ok(r) => r,
            Err(e) => {
                self.leases.rollback_batch_history(expected_rev, &staged);
                return Err(error::map_store_error(e));
            }
        };

        let rev = resp.rev.get();
        if resp.mutated {
            self.leases.commit_batch(expected_rev, rev, &staged);
        } else {
            self.leases.rollback_batch_history(expected_rev, &staged);
        }

        Ok(PutResponse {
            header: Some(self.header(rev)),
            prev_kv,
        })
    }

    /// Handle `/etcdserverpb.KV/DeleteRange`.
    pub async fn delete_range(&self, req: DeleteRangeRequest) -> ShimResult<DeleteRangeResponse> {
        self.check_request_bytes(&req)?;
        let _guard = self.rw_lock.write().await;

        let range = KeyRange::classify(&req.key, &req.range_end)?;
        let targets: Vec<KvEntry> = match &range {
            KeyRange::Empty => Vec::new(),
            KeyRange::Single(key) => {
                let (entry, _) = self
                    .store
                    .get(key, None)
                    .await
                    .map_err(error::map_store_error)?;
                entry.into_iter().collect()
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, None)
                    .await
                    .map_err(error::map_store_error)?;
                page.entries
                    .into_iter()
                    .filter(|e| range.matches(&e.key))
                    .collect()
            }
        };

        if targets.is_empty() {
            return Ok(DeleteRangeResponse {
                header: Some(self.current_header()),
                deleted: 0,
                prev_kvs: Vec::new(),
            });
        }

        let prev_kvs: Vec<KeyValue> = if req.prev_kv {
            targets.iter().map(|e| self.entry_to_kv(e)).collect()
        } else {
            Vec::new()
        };
        let keys: Vec<Bytes> = targets.iter().map(|e| e.key.clone()).collect();
        let ops: Vec<BatchOp> = keys.iter().cloned().map(BatchOp::delete).collect();

        let resp = self
            .store
            .batch_txn(BatchTxnRequest {
                ops,
                return_flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
            })
            .await
            .map_err(error::map_store_error)?;

        let rev = resp.rev.get();
        let deleted = resp.results.iter().filter(|r| r.mutated).count() as i64;
        if resp.mutated {
            self.leases.record_deletes(&keys, rev);
        }

        Ok(DeleteRangeResponse {
            header: Some(self.header(rev)),
            deleted,
            prev_kvs,
        })
    }

    /// Handle `/etcdserverpb.KV/Txn`.
    ///
    /// Executes in two atomic phases under the write lock:
    /// 1. Recursively pre-validate the entire TAKEN branch (evaluating all
    ///    nested compares against the pre-write snapshot, checking `maxTxnOps`,
    ///    lease existence, `ignore_value`/`ignore_lease`, empty `RequestOp`,
    ///    range revisions, and cross-branch duplicate keys).
    /// 2. Commit all staged mutations in ONE single `store.batch_txn` revision
    ///    with pre-staged lease history so watchers never observe `lease: 0`.
    pub async fn txn(&self, req: EtcdTxnRequest) -> ShimResult<TxnResponse> {
        self.check_request_bytes(&req)?;
        let _guard = self.rw_lock.write().await;

        let snapshot_rev = self.store.current_revision().get();
        let mut plan = TxnPlan {
            snapshot_rev,
            total_ops: 0,
            put_keys: HashSet::new(),
            del_ranges: Vec::new(),
            deleted_keys: HashSet::new(),
            batch_ops: Vec::new(),
            lease_ops: Vec::new(),
            overlay: BTreeMap::new(),
        };

        let mut resp = self.plan_txn_locked(&req, &mut plan).await?;

        let final_rev = if plan.batch_ops.is_empty() {
            snapshot_rev
        } else {
            let expected_rev = snapshot_rev.saturating_add(1);
            self.leases
                .stage_batch_history(expected_rev, &plan.lease_ops);

            let batch_req = BatchTxnRequest {
                ops: plan.batch_ops,
                return_flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
            };
            let commit_resp = match self.store.batch_txn(batch_req).await {
                Ok(r) => r,
                Err(e) => {
                    self.leases
                        .rollback_batch_history(expected_rev, &plan.lease_ops);
                    return Err(error::map_store_error(e));
                }
            };
            let rev = commit_resp.rev.get();
            if commit_resp.mutated {
                self.leases.commit_batch(expected_rev, rev, &plan.lease_ops);
            } else {
                self.leases
                    .rollback_batch_history(expected_rev, &plan.lease_ops);
            }
            rev
        };

        let final_header = self.header(final_rev);
        stamp_txn_header(&mut resp, final_header);
        Ok(resp)
    }

    fn plan_txn_locked<'a>(
        &'a self,
        req: &'a EtcdTxnRequest,
        plan: &'a mut TxnPlan,
    ) -> Pin<Box<dyn Future<Output = ShimResult<TxnResponse>> + Send + 'a>> {
        Box::pin(async move {
            let max_ops = self.config.max_txn_ops;
            if req.compare.len() > max_ops
                || req.success.len() > max_ops
                || req.failure.len() > max_ops
            {
                return Err(error::too_many_ops());
            }

            // Validate syntax of all compares in this Txn first, then evaluate
            // against the pre-write snapshot.
            for cmp in &req.compare {
                let _ = KeyRange::classify(&cmp.key, &cmp.range_end)?;
                let _ =
                    etcdserverpb::compare::CompareResult::try_from(cmp.result).map_err(|_| {
                        Box::new(Status::invalid_argument(
                            "etcdserver: invalid compare result",
                        ))
                    })?;
                let _ =
                    etcdserverpb::compare::CompareTarget::try_from(cmp.target).map_err(|_| {
                        Box::new(Status::invalid_argument(
                            "etcdserver: invalid compare target",
                        ))
                    })?;
            }

            let mut succeeded = true;
            for cmp in &req.compare {
                if !self.eval_compare_locked(cmp).await? {
                    succeeded = false;
                    break;
                }
            }

            // Only validate & plan the TAKEN branch (matching upstream etcd).
            let ops = if succeeded {
                &req.success
            } else {
                &req.failure
            };

            plan.total_ops = plan.total_ops.saturating_add(ops.len());
            if plan.total_ops > max_ops {
                return Err(error::too_many_ops());
            }

            let next_rev = plan.snapshot_rev.saturating_add(1);
            let mut responses = Vec::with_capacity(ops.len());

            for op in ops {
                let res = match &op.request {
                    Some(etcdserverpb::request_op::Request::RequestRange(r)) => {
                        let range_resp = self.range_locked(r, Some(&plan.overlay)).await?;
                        ResponseOp {
                            response: Some(etcdserverpb::response_op::Response::ResponseRange(
                                range_resp,
                            )),
                        }
                    }
                    Some(etcdserverpb::request_op::Request::RequestPut(p)) => {
                        validate_put_request(p)?;
                        let key_bytes = Bytes::copy_from_slice(&p.key);
                        if !plan.put_keys.insert(key_bytes.clone()) {
                            return Err(error::duplicate_key());
                        }
                        if plan.del_ranges.iter().any(|r| r.matches(&key_bytes)) {
                            return Err(error::duplicate_key());
                        }

                        let (existing, _) = self
                            .store
                            .get(&p.key, None)
                            .await
                            .map_err(error::map_store_error)?;

                        let value: Bytes = if p.ignore_value {
                            let Some(prev) = &existing else {
                                return Err(error::key_not_found());
                            };
                            prev.value.clone()
                        } else {
                            Bytes::copy_from_slice(&p.value)
                        };

                        let lease_id = if p.ignore_lease {
                            if existing.is_none() {
                                return Err(error::key_not_found());
                            }
                            self.leases.lease_for_key(&p.key)
                        } else {
                            if p.lease != 0 && !self.leases.exists(p.lease) {
                                return Err(error::lease_not_found());
                            }
                            p.lease
                        };

                        let prev_kv = if p.prev_kv {
                            existing.as_ref().map(|e| self.entry_to_kv(e))
                        } else {
                            None
                        };

                        let predicted_kv = KeyValue {
                            key: p.key.clone(),
                            create_revision: existing
                                .as_ref()
                                .map_or(next_rev as i64, |e| e.create_rev.get() as i64),
                            mod_revision: next_rev as i64,
                            version: existing.as_ref().map_or(1, |e| e.version as i64 + 1),
                            value: value.to_vec(),
                            lease: lease_id,
                        };
                        plan.overlay.insert(key_bytes.clone(), Some(predicted_kv));
                        plan.batch_ops.push(BatchOp::put(key_bytes.clone(), value));
                        plan.lease_ops.push(StagedLeaseOp::Put {
                            key: key_bytes,
                            lease_id,
                        });

                        ResponseOp {
                            response: Some(etcdserverpb::response_op::Response::ResponsePut(
                                PutResponse {
                                    header: None,
                                    prev_kv,
                                },
                            )),
                        }
                    }
                    Some(etcdserverpb::request_op::Request::RequestDeleteRange(d)) => {
                        let range = KeyRange::classify(&d.key, &d.range_end)?;
                        if plan.put_keys.iter().any(|k| range.matches(k)) {
                            return Err(error::duplicate_key());
                        }

                        let live_targets: Vec<KvEntry> = match &range {
                            KeyRange::Empty => Vec::new(),
                            KeyRange::Single(key) => {
                                let (entry, _) = self
                                    .store
                                    .get(key, None)
                                    .await
                                    .map_err(error::map_store_error)?;
                                entry.into_iter().collect()
                            }
                            _ => {
                                let page = self
                                    .store
                                    .list_page(range.scan_prefix(), None, 0, None)
                                    .await
                                    .map_err(error::map_store_error)?;
                                page.entries
                                    .into_iter()
                                    .filter(|e| range.matches(&e.key))
                                    .collect()
                            }
                        };

                        let mut deleted = 0i64;
                        let mut prev_kvs = Vec::new();
                        for entry in live_targets {
                            if !plan.deleted_keys.insert(entry.key.clone()) {
                                // Already deleted by an earlier DeleteRange in this Txn.
                                continue;
                            }
                            deleted += 1;
                            if d.prev_kv {
                                prev_kvs.push(self.entry_to_kv(&entry));
                            }
                            plan.overlay.insert(entry.key.clone(), None);
                            plan.batch_ops.push(BatchOp::delete(entry.key.clone()));
                            plan.lease_ops
                                .push(StagedLeaseOp::Delete { key: entry.key });
                        }
                        plan.del_ranges.push(range);

                        ResponseOp {
                            response: Some(
                                etcdserverpb::response_op::Response::ResponseDeleteRange(
                                    DeleteRangeResponse {
                                        header: None,
                                        deleted,
                                        prev_kvs,
                                    },
                                ),
                            ),
                        }
                    }
                    Some(etcdserverpb::request_op::Request::RequestTxn(nested)) => {
                        let nested_resp = self.plan_txn_locked(nested, plan).await?;
                        ResponseOp {
                            response: Some(etcdserverpb::response_op::Response::ResponseTxn(
                                Box::new(nested_resp),
                            )),
                        }
                    }
                    None => {
                        return Err(error::key_not_found());
                    }
                };
                responses.push(res);
            }

            Ok(TxnResponse {
                header: None,
                succeeded,
                responses,
            })
        })
    }

    async fn eval_compare_locked(&self, cmp: &Compare) -> ShimResult<bool> {
        let range = KeyRange::classify(&cmp.key, &cmp.range_end)?;
        let result_op =
            etcdserverpb::compare::CompareResult::try_from(cmp.result).map_err(|_| {
                Box::new(Status::invalid_argument(
                    "etcdserver: invalid compare result",
                ))
            })?;
        let target_kind =
            etcdserverpb::compare::CompareTarget::try_from(cmp.target).map_err(|_| {
                Box::new(Status::invalid_argument(
                    "etcdserver: invalid compare target",
                ))
            })?;

        let kvs: Vec<KeyValue> = match &range {
            KeyRange::Empty => Vec::new(),
            KeyRange::Single(key) => {
                let (entry, _) = self
                    .store
                    .get(key, None)
                    .await
                    .map_err(error::map_store_error)?;
                entry.map(|e| self.entry_to_kv(&e)).into_iter().collect()
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, None)
                    .await
                    .map_err(error::map_store_error)?;
                page.entries
                    .iter()
                    .filter(|e| range.matches(&e.key))
                    .map(|e| self.entry_to_kv(e))
                    .collect()
            }
        };

        if kvs.is_empty() {
            // Exact etcd semantics: missing key always fails Compare_VALUE;
            // numeric targets (VERSION/CREATE/MOD/LEASE) compare 0 against target.
            if target_kind == etcdserverpb::compare::CompareTarget::Value {
                return Ok(false);
            }
            let target_num = compare_target_i64(cmp, target_kind);
            return Ok(eval_ord(0i64.cmp(&target_num), result_op));
        }

        // For non-empty ranges (and single existing key), every key must match.
        for kv in &kvs {
            let ord = match target_kind {
                etcdserverpb::compare::CompareTarget::Version => {
                    kv.version.cmp(&compare_target_i64(cmp, target_kind))
                }
                etcdserverpb::compare::CompareTarget::Create => kv
                    .create_revision
                    .cmp(&compare_target_i64(cmp, target_kind)),
                etcdserverpb::compare::CompareTarget::Mod => {
                    kv.mod_revision.cmp(&compare_target_i64(cmp, target_kind))
                }
                etcdserverpb::compare::CompareTarget::Lease => {
                    kv.lease.cmp(&compare_target_i64(cmp, target_kind))
                }
                etcdserverpb::compare::CompareTarget::Value => {
                    let expected = match &cmp.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Value(v)) => v.as_slice(),
                        _ => b"",
                    };
                    kv.value.as_slice().cmp(expected)
                }
            };
            if !eval_ord(ord, result_op) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Handle `/etcdserverpb.KV/Compact`.
    pub async fn compact(&self, req: CompactionRequest) -> ShimResult<CompactionResponse> {
        let _guard = self.rw_lock.write().await;
        if req.revision <= 0 {
            return Err(error::compacted());
        }
        let target = req.revision as u64;
        let head = self.store.current_revision().get();
        let floor = self.effective_compact_rev();

        if target > head {
            return Err(error::future_rev());
        }
        if target <= floor {
            return Err(error::compacted());
        }

        // Compact the underlying store to `target - 1` (clamped at INITIAL_REVISION)
        // so the delta at `target` remains replayable for `Watch(start_revision == target)`
        // (matching stock etcd v3.7 compaction boundary semantics), while `effective_compact_rev`
        // enforces `target` as the etcd compaction floor for reads, watches, and re-compaction.
        let store_target = target.saturating_sub(1).max(INITIAL_REVISION);
        let _ = self
            .store
            .compact(Revision(store_target))
            .await
            .map_err(error::map_store_error)?;
        self.explicit_compact_rev.store(target, Ordering::Release);
        self.leases
            .prune_below(self.store.compacted_revision().get());

        Ok(CompactionResponse {
            header: Some(self.current_header()),
        })
    }

    // --------------------------------------------------------------- Lease RPC

    /// Handle `/etcdserverpb.Lease/LeaseGrant`.
    pub async fn lease_grant(&self, req: LeaseGrantRequest) -> ShimResult<LeaseGrantResponse> {
        let (id, ttl) = self.leases.grant(req.id, req.ttl)?;
        Ok(LeaseGrantResponse {
            header: Some(self.current_header()),
            id,
            ttl,
            error: String::new(),
        })
    }

    /// Handle `/etcdserverpb.Lease/LeaseRevoke`.
    ///
    /// Atomically deletes all attached keys in ONE revision FIRST while holding
    /// the write lock, and ONLY removes the lease from [`LeaseManager`] if the
    /// store commit succeeds.
    pub async fn lease_revoke(&self, req: LeaseRevokeRequest) -> ShimResult<LeaseRevokeResponse> {
        let _guard = self.rw_lock.write().await;
        let Some(keys) = self.leases.peek_lease_keys(req.id) else {
            return Err(error::lease_not_found());
        };
        let del_rev = self.delete_lease_keys_locked(&keys).await?;
        self.leases.remove_lease(req.id, del_rev);
        Ok(LeaseRevokeResponse {
            header: Some(self.current_header()),
        })
    }

    /// Handle `/etcdserverpb.Lease/LeaseTimeToLive`.
    pub async fn lease_time_to_live(
        &self,
        req: LeaseTimeToLiveRequest,
    ) -> ShimResult<LeaseTimeToLiveResponse> {
        let header = Some(self.current_header());
        match self.leases.time_to_live(req.id, req.keys) {
            Some((ttl, granted_ttl, keys)) => Ok(LeaseTimeToLiveResponse {
                header,
                id: req.id,
                ttl,
                granted_ttl,
                keys,
            }),
            None => Ok(LeaseTimeToLiveResponse {
                header,
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            }),
        }
    }

    /// Handle `/etcdserverpb.Lease/LeaseLeases`.
    pub async fn lease_leases(&self, _req: LeaseLeasesRequest) -> ShimResult<LeaseLeasesResponse> {
        let leases = self
            .leases
            .list_ids()
            .into_iter()
            .map(|id| LeaseStatus { id })
            .collect();
        Ok(LeaseLeasesResponse {
            header: Some(self.current_header()),
            leases,
        })
    }

    /// Expire any leases whose deadline `<= now`, atomically deleting each
    /// lease's attached keys in ONE revision before removing the lease.
    ///
    /// Returns `(expired_count, had_transient_error)`. On store error, the
    /// affected lease and its attachments remain intact for retry.
    pub async fn expire_due_leases(&self, now: Instant) -> (usize, bool) {
        let _guard = self.rw_lock.write().await;
        self.leases
            .prune_below(self.store.compacted_revision().get());

        let due = self.leases.peek_expired(now);
        if due.is_empty() {
            return (0, false);
        }
        let mut expired_count = 0usize;
        let mut had_error = false;
        for (id, keys) in due {
            match self.delete_lease_keys_locked(&keys).await {
                Ok(del_rev) => {
                    self.leases.remove_lease(id, del_rev);
                    expired_count += 1;
                }
                Err(_) => {
                    had_error = true;
                }
            }
        }
        (expired_count, had_error)
    }

    async fn delete_lease_keys_locked(&self, keys: &[Bytes]) -> ShimResult<Option<u64>> {
        if keys.is_empty() {
            return Ok(None);
        }
        let ops: Vec<BatchOp> = keys.iter().cloned().map(BatchOp::delete).collect();
        let resp = self
            .store
            .batch_txn(BatchTxnRequest {
                ops,
                return_flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
            })
            .await
            .map_err(error::map_store_error)?;
        Ok(resp.mutated.then_some(resp.rev.get()))
    }

    // --------------------------------------------------------- Maintenance RPC

    /// Handle `/etcdserverpb.Maintenance/Alarm`.
    pub async fn alarm(&self, _req: AlarmRequest) -> ShimResult<AlarmResponse> {
        Ok(AlarmResponse {
            header: Some(self.current_header()),
            alarms: Vec::new(),
        })
    }

    /// Handle `/etcdserverpb.Maintenance/Status`.
    pub async fn status(&self, _req: StatusRequest) -> ShimResult<StatusResponse> {
        let _guard = self.rw_lock.read().await;
        let page = self
            .store
            .list_page(b"", None, 0, None)
            .await
            .map_err(error::map_store_error)?;
        let rev = page.rev.get();
        let data_bytes: i64 = page
            .entries
            .iter()
            .map(|e| (e.key.len() + e.value.len() + 64) as i64)
            .sum();
        let db_size_in_use = data_bytes.max(4096);
        let db_size = db_size_in_use.max(16_384);

        Ok(StatusResponse {
            header: Some(self.header(rev)),
            version: ETCD_SERVER_VERSION.to_owned(),
            db_size,
            leader: self.config.member_id,
            raft_index: rev,
            raft_term: self.config.raft_term,
            raft_applied_index: rev,
            errors: Vec::new(),
            db_size_in_use,
            is_learner: false,
            storage_version: ETCD_STORAGE_VERSION.to_owned(),
            db_size_quota: DEFAULT_DB_QUOTA_BYTES,
        })
    }

    /// Handle `/etcdserverpb.Maintenance/Defragment`.
    pub async fn defragment(&self, _req: DefragmentRequest) -> ShimResult<DefragmentResponse> {
        Ok(DefragmentResponse {
            header: Some(self.current_header()),
        })
    }

    /// Handle `/etcdserverpb.Maintenance/Hash`.
    pub async fn hash(&self, _req: HashRequest) -> ShimResult<HashResponse> {
        let _guard = self.rw_lock.read().await;
        let page = self
            .store
            .list_page(b"", None, 0, None)
            .await
            .map_err(error::map_store_error)?;
        let hash = fnv1a_32_entries(&page.entries);
        Ok(HashResponse {
            header: Some(self.header(page.rev.get())),
            hash,
        })
    }

    /// Handle `/etcdserverpb.Maintenance/HashKV`.
    pub async fn hash_kv(&self, req: HashKvRequest) -> ShimResult<HashKvResponse> {
        let _guard = self.rw_lock.read().await;
        let current_rev = self.store.current_revision().get();
        let compacted_rev = self.effective_compact_rev();
        let at = if req.revision > 0 {
            let target = req.revision as u64;
            if target > current_rev {
                return Err(error::future_rev());
            }
            if target < compacted_rev {
                return Err(error::compacted());
            }
            Some(Revision(target))
        } else {
            None
        };
        let page = self
            .store
            .list_page(b"", None, 0, at)
            .await
            .map_err(error::map_store_error)?;
        let hash = fnv1a_32_entries(&page.entries);
        let header_rev = self.store.current_revision().get().max(page.rev.get());
        Ok(HashKvResponse {
            header: Some(self.header(header_rev)),
            hash,
            compact_revision: compacted_rev as i64,
            hash_revision: page.rev.get() as i64,
        })
    }

    // ------------------------------------------------------------- Cluster RPC

    /// Handle `/etcdserverpb.Cluster/MemberList`.
    pub async fn member_list(&self, req: MemberListRequest) -> ShimResult<MemberListResponse> {
        if req.linearizable {
            let _ = self
                .store
                .read_index()
                .await
                .map_err(error::map_store_error)?;
        }
        Ok(MemberListResponse {
            header: Some(self.current_header()),
            members: vec![Member {
                id: self.config.member_id,
                name: self.config.member_name.clone(),
                peer_urls: self.config.advertise_peer_urls.clone(),
                client_urls: self.config.advertise_client_urls.clone(),
                is_learner: false,
            }],
        })
    }
}

fn validate_put_request(req: &PutRequest) -> ShimResult<()> {
    if req.key.is_empty() {
        return Err(error::empty_key());
    }
    if req.ignore_value && !req.value.is_empty() {
        return Err(error::value_provided());
    }
    if req.ignore_lease && req.lease != 0 {
        return Err(error::lease_provided());
    }
    Ok(())
}

fn compare_target_i64(cmp: &Compare, target_kind: etcdserverpb::compare::CompareTarget) -> i64 {
    use etcdserverpb::compare::{CompareTarget, TargetUnion};
    match (&cmp.target_union, target_kind) {
        (Some(TargetUnion::Version(v)), CompareTarget::Version) => *v,
        (Some(TargetUnion::CreateRevision(v)), CompareTarget::Create) => *v,
        (Some(TargetUnion::ModRevision(v)), CompareTarget::Mod) => *v,
        (Some(TargetUnion::Lease(v)), CompareTarget::Lease) => *v,
        _ => 0,
    }
}

fn eval_ord(ord: std::cmp::Ordering, op: etcdserverpb::compare::CompareResult) -> bool {
    use etcdserverpb::compare::CompareResult;
    match op {
        CompareResult::Equal => ord == std::cmp::Ordering::Equal,
        CompareResult::Greater => ord == std::cmp::Ordering::Greater,
        CompareResult::Less => ord == std::cmp::Ordering::Less,
        CompareResult::NotEqual => ord != std::cmp::Ordering::Equal,
    }
}

fn stamp_txn_header(resp: &mut TxnResponse, header: ResponseHeader) {
    resp.header = Some(header);
    for op in &mut resp.responses {
        match &mut op.response {
            Some(etcdserverpb::response_op::Response::ResponseRange(r)) => {
                r.header = Some(header);
            }
            Some(etcdserverpb::response_op::Response::ResponsePut(p)) => {
                p.header = Some(header);
            }
            Some(etcdserverpb::response_op::Response::ResponseDeleteRange(d)) => {
                d.header = Some(header);
            }
            Some(etcdserverpb::response_op::Response::ResponseTxn(nested)) => {
                stamp_txn_header(nested, header);
            }
            None => {}
        }
    }
}

/// Deterministic FNV-1a 32-bit hash over key/value/revision state (for `Hash`/`HashKV`).
fn fnv1a_32_entries(entries: &[KvEntry]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    let feed = |h: &mut u32, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u32::from(b);
            *h = h.wrapping_mul(0x0100_0193);
        }
    };
    for e in entries {
        feed(&mut hash, &e.key);
        feed(&mut hash, &e.value);
        feed(&mut hash, &e.create_rev.get().to_le_bytes());
        feed(&mut hash, &e.mod_rev.get().to_le_bytes());
        feed(&mut hash, &e.version.to_le_bytes());
    }
    hash
}
