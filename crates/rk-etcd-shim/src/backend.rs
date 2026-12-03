//! Core etcd v3 state machine over any [`KvStore`].

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_store_api::{KvEntry, KvStore, Revision, StoreError, TxnOutcome, TxnRequest, WriteOp};
use tokio::sync::RwLock;
use tokio::time::Instant;
use tonic::Status;

use crate::error::{self, ShimResult};
use crate::lease::LeaseManager;
use crate::proto::etcdserverpb::{
    self, AlarmRequest, AlarmResponse, CompactionRequest, CompactionResponse, Compare,
    DefragmentRequest, DefragmentResponse, DeleteRangeRequest, DeleteRangeResponse, HashKvRequest,
    HashKvResponse, HashRequest, HashResponse, LeaseGrantRequest, LeaseGrantResponse,
    LeaseLeasesRequest, LeaseLeasesResponse, LeaseRevokeRequest, LeaseRevokeResponse, LeaseStatus,
    LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, Member, MemberListRequest, MemberListResponse,
    PutRequest, PutResponse, RangeRequest, RangeResponse, RequestOp, ResponseHeader, ResponseOp,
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
    pub advertise_client_urls: Vec<String>,
    /// Advertised peer URLs reported by `Cluster.MemberList`.
    pub advertise_peer_urls: Vec<String>,
    /// Minimum lease TTL in seconds (clamps smaller non-negative TTL requests).
    pub min_lease_ttl_secs: i64,
    /// Interval for periodic watch `progress_notify` bookmarks.
    pub watch_progress_interval: Duration,
}

impl Default for ShimConfig {
    fn default() -> Self {
        Self {
            cluster_id: 0x1000_0000_0000_0001,
            member_id: 0x2000_0000_0000_0001,
            raft_term: 1,
            member_name: "default".to_owned(),
            advertise_client_urls: vec!["http://127.0.0.1:2379".to_owned()],
            advertise_peer_urls: vec!["http://127.0.0.1:2380".to_owned()],
            min_lease_ttl_secs: 1,
            watch_progress_interval: Duration::from_secs(10),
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
    /// `Txn`, `DeleteRange`, `LeaseRevoke`, and `Compact` without blocking
    /// concurrent `Range` readers.
    rw_lock: RwLock<()>,
    /// Highest revision explicitly requested via `KV.Compact`.
    explicit_compact_rev: AtomicU64,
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

    /// Convert a [`KvEntry`] to an etcd [`KeyValue`], populating `lease`.
    pub fn entry_to_kv(&self, entry: &KvEntry) -> KeyValue {
        let lease = self.leases.lease_for_rev(entry.mod_rev.get());
        KeyValue {
            key: entry.key.to_vec(),
            create_revision: entry.create_rev.get() as i64,
            mod_revision: entry.mod_rev.get() as i64,
            version: entry.version as i64,
            value: entry.value.to_vec(),
            lease,
        }
    }

    // ------------------------------------------------------------------ KV RPC

    /// Handle `/etcdserverpb.KV/Range`.
    pub async fn range(&self, req: RangeRequest) -> ShimResult<RangeResponse> {
        let _guard = self.rw_lock.read().await;
        self.range_locked(&req).await
    }

    async fn range_locked(&self, req: &RangeRequest) -> ShimResult<RangeResponse> {
        let range = KeyRange::classify(&req.key, &req.range_end)?;
        // Validate sort options even if range is empty.
        let _ = etcdserverpb::range_request::SortOrder::try_from(req.sort_order)
            .map_err(|_| error::invalid_sort_option())?;
        let _ = etcdserverpb::range_request::SortTarget::try_from(req.sort_target)
            .map_err(|_| error::invalid_sort_option())?;

        if !req.serializable {
            let _ = self
                .store
                .read_index()
                .await
                .map_err(error::map_store_error)?;
        }

        let current_rev = self.store.current_revision().get();
        let compacted_rev = self.store.compacted_revision().get();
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

        let (mut kvs, read_rev) = match &range {
            KeyRange::Empty => (Vec::new(), at.map_or(current_rev, Revision::get)),
            KeyRange::Single(key) => {
                let (entry, r) = self
                    .store
                    .get(key, at)
                    .await
                    .map_err(error::map_store_error)?;
                let mut v = Vec::new();
                if let Some(e) = entry {
                    v.push(self.entry_to_kv(&e));
                }
                (v, r.get())
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, at)
                    .await
                    .map_err(error::map_store_error)?;
                let mut v = Vec::with_capacity(page.entries.len());
                for e in &page.entries {
                    if range.matches(&e.key) {
                        v.push(self.entry_to_kv(e));
                    }
                }
                (v, page.rev.get())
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

        filter_by_revisions(
            &mut kvs,
            req.min_mod_revision,
            req.max_mod_revision,
            req.min_create_revision,
            req.max_create_revision,
        );

        let count = kvs.len() as i64;
        if req.count_only {
            return Ok(RangeResponse {
                header: Some(self.header(header_rev)),
                kvs: Vec::new(),
                more: false,
                count,
            });
        }

        sort_kvs(&mut kvs, req.sort_order, req.sort_target)?;

        let more = if req.limit > 0 && count > req.limit {
            kvs.truncate(req.limit as usize);
            true
        } else {
            false
        };

        if req.keys_only {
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
        validate_put_request(&req)?;
        let _guard = self.rw_lock.write().await;
        self.put_locked(&req).await
    }

    async fn put_locked(&self, req: &PutRequest) -> ShimResult<PutResponse> {
        validate_put_request(req)?;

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

        let txn_req = TxnRequest {
            key: Bytes::copy_from_slice(&req.key),
            expect: rk_store_api::ExpectRev::Any,
            op: WriteOp::Put {
                value,
                ttl_secs: None,
                rv_offset: None,
            },
            return_flags: rk_store_api::TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        };

        let outcome = self
            .store
            .txn(txn_req)
            .await
            .map_err(error::map_store_error)?;
        let rev = match outcome {
            TxnOutcome::Committed { rev, .. } => rev.get(),
            TxnOutcome::Conflict { .. } => {
                return Err(Box::new(Status::internal(
                    "unconditional put unexpectedly conflicted",
                )));
            }
        };

        self.leases
            .record_put(Bytes::copy_from_slice(&req.key), lease_id, rev);

        Ok(PutResponse {
            header: Some(self.header(rev)),
            prev_kv,
        })
    }

    /// Handle `/etcdserverpb.KV/DeleteRange`.
    pub async fn delete_range(&self, req: DeleteRangeRequest) -> ShimResult<DeleteRangeResponse> {
        let _guard = self.rw_lock.write().await;
        self.delete_range_locked(&req).await
    }

    async fn delete_range_locked(
        &self,
        req: &DeleteRangeRequest,
    ) -> ShimResult<DeleteRangeResponse> {
        let range = KeyRange::classify(&req.key, &req.range_end)?;
        match &range {
            KeyRange::Empty => Ok(DeleteRangeResponse {
                header: Some(self.current_header()),
                deleted: 0,
                prev_kvs: Vec::new(),
            }),
            KeyRange::Single(key) => {
                let outcome = self.store.txn(TxnRequest::delete(key.clone(), None)).await;
                match outcome {
                    Ok(TxnOutcome::Committed { rev, prev, .. }) => {
                        self.leases.record_delete(key);
                        let mut prev_kvs = Vec::new();
                        if req.prev_kv {
                            if let Some(p) = prev {
                                prev_kvs.push(self.entry_to_kv(&p));
                            }
                        }
                        Ok(DeleteRangeResponse {
                            header: Some(self.header(rev.get())),
                            deleted: 1,
                            prev_kvs,
                        })
                    }
                    Err(StoreError::NotFound) => Ok(DeleteRangeResponse {
                        header: Some(self.current_header()),
                        deleted: 0,
                        prev_kvs: Vec::new(),
                    }),
                    Ok(TxnOutcome::Conflict { .. }) => Err(Box::new(Status::internal(
                        "unconditional delete conflicted",
                    ))),
                    Err(e) => Err(error::map_store_error(e)),
                }
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, None)
                    .await
                    .map_err(error::map_store_error)?;
                let targets: Vec<KvEntry> = page
                    .entries
                    .into_iter()
                    .filter(|e| range.matches(&e.key))
                    .collect();

                if targets.is_empty() {
                    return Ok(DeleteRangeResponse {
                        header: Some(self.current_header()),
                        deleted: 0,
                        prev_kvs: Vec::new(),
                    });
                }

                let mut deleted: i64 = 0;
                let mut prev_kvs = Vec::new();
                let mut last_rev = self.store.current_revision().get();

                for entry in targets {
                    match self
                        .store
                        .txn(TxnRequest::delete(entry.key.clone(), None))
                        .await
                    {
                        Ok(TxnOutcome::Committed { rev, prev, .. }) => {
                            self.leases.record_delete(&entry.key);
                            deleted += 1;
                            last_rev = rev.get();
                            if req.prev_kv {
                                if let Some(p) = prev {
                                    prev_kvs.push(self.entry_to_kv(&p));
                                }
                            }
                        }
                        Err(StoreError::NotFound) => {}
                        Ok(TxnOutcome::Conflict { .. }) => {
                            return Err(Box::new(Status::internal(
                                "unconditional range delete conflicted",
                            )));
                        }
                        Err(e) => return Err(error::map_store_error(e)),
                    }
                }

                Ok(DeleteRangeResponse {
                    header: Some(self.header(last_rev)),
                    deleted,
                    prev_kvs,
                })
            }
        }
    }

    /// Handle `/etcdserverpb.KV/Txn`.
    pub async fn txn(&self, req: EtcdTxnRequest) -> ShimResult<TxnResponse> {
        validate_txn_request(&req)?;
        let _guard = self.rw_lock.write().await;
        let mut resp = self.txn_locked(&req).await?;
        let final_header = self.current_header();
        stamp_txn_header(&mut resp, final_header);
        Ok(resp)
    }

    fn txn_locked<'a>(
        &'a self,
        req: &'a EtcdTxnRequest,
    ) -> Pin<Box<dyn Future<Output = ShimResult<TxnResponse>> + Send + 'a>> {
        Box::pin(async move {
            let mut succeeded = true;
            for cmp in &req.compare {
                if !self.eval_compare_locked(cmp).await? {
                    succeeded = false;
                    break;
                }
            }

            let ops = if succeeded {
                &req.success
            } else {
                &req.failure
            };

            let mut responses = Vec::with_capacity(ops.len());
            for op in ops {
                let res = match &op.request {
                    Some(etcdserverpb::request_op::Request::RequestRange(r)) => ResponseOp {
                        response: Some(etcdserverpb::response_op::Response::ResponseRange(
                            self.range_locked(r).await?,
                        )),
                    },
                    Some(etcdserverpb::request_op::Request::RequestPut(p)) => ResponseOp {
                        response: Some(etcdserverpb::response_op::Response::ResponsePut(
                            self.put_locked(p).await?,
                        )),
                    },
                    Some(etcdserverpb::request_op::Request::RequestDeleteRange(d)) => ResponseOp {
                        response: Some(etcdserverpb::response_op::Response::ResponseDeleteRange(
                            self.delete_range_locked(d).await?,
                        )),
                    },
                    Some(etcdserverpb::request_op::Request::RequestTxn(nested)) => ResponseOp {
                        response: Some(etcdserverpb::response_op::Response::ResponseTxn(Box::new(
                            self.txn_locked(nested).await?,
                        ))),
                    },
                    None => ResponseOp { response: None },
                };
                responses.push(res);
            }

            Ok(TxnResponse {
                header: Some(self.current_header()),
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
        let floor = self.store.compacted_revision().get();
        let explicit = self.explicit_compact_rev.load(Ordering::Acquire);

        if target > head {
            return Err(error::future_rev());
        }
        if target < floor || (explicit > 0 && target <= explicit) {
            return Err(error::compacted());
        }

        let new_floor = self
            .store
            .compact(Revision(target))
            .await
            .map_err(error::map_store_error)?;
        self.explicit_compact_rev.store(target, Ordering::Release);
        self.leases.prune_below(new_floor.get());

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
    pub async fn lease_revoke(&self, req: LeaseRevokeRequest) -> ShimResult<LeaseRevokeResponse> {
        let _guard = self.rw_lock.write().await;
        let Some(keys) = self.leases.take_lease(req.id) else {
            return Err(error::lease_not_found());
        };
        self.delete_lease_keys_locked(&keys).await?;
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

    /// Expire any leases whose deadline `<= now`, atomically deleting their keys.
    pub async fn expire_due_leases(&self, now: Instant) -> usize {
        let _guard = self.rw_lock.write().await;
        let expired = self.leases.take_expired(now);
        if expired.is_empty() {
            return 0;
        }
        let count = expired.len();
        for (_id, keys) in expired {
            let _ = self.delete_lease_keys_locked(&keys).await;
        }
        count
    }

    async fn delete_lease_keys_locked(&self, keys: &[Bytes]) -> ShimResult<()> {
        for key in keys {
            match self.store.txn(TxnRequest::delete(key.clone(), None)).await {
                Ok(_) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(error::map_store_error(e)),
            }
        }
        Ok(())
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
            errors: Vec::new(),
            db_size_in_use,
            is_learner: false,
            raft_applied_index: rev,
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
        let compacted_rev = self.store.compacted_revision().get();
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

fn validate_txn_request(req: &EtcdTxnRequest) -> ShimResult<()> {
    for cmp in &req.compare {
        let _ = KeyRange::classify(&cmp.key, &cmp.range_end)?;
        let _ = etcdserverpb::compare::CompareResult::try_from(cmp.result).map_err(|_| {
            Box::new(Status::invalid_argument(
                "etcdserver: invalid compare result",
            ))
        })?;
        let _ = etcdserverpb::compare::CompareTarget::try_from(cmp.target).map_err(|_| {
            Box::new(Status::invalid_argument(
                "etcdserver: invalid compare target",
            ))
        })?;
    }
    validate_txn_branch(&req.success)?;
    validate_txn_branch(&req.failure)?;
    Ok(())
}

fn validate_txn_branch(ops: &[RequestOp]) -> ShimResult<()> {
    let mut put_keys: HashSet<&[u8]> = HashSet::new();
    let mut del_ranges: Vec<KeyRange> = Vec::new();
    for op in ops {
        match &op.request {
            Some(etcdserverpb::request_op::Request::RequestRange(r)) => {
                let _ = KeyRange::classify(&r.key, &r.range_end)?;
            }
            Some(etcdserverpb::request_op::Request::RequestPut(p)) => {
                validate_put_request(p)?;
                if !put_keys.insert(p.key.as_slice()) {
                    return Err(error::duplicate_key());
                }
            }
            Some(etcdserverpb::request_op::Request::RequestDeleteRange(d)) => {
                let range = KeyRange::classify(&d.key, &d.range_end)?;
                del_ranges.push(range);
            }
            Some(etcdserverpb::request_op::Request::RequestTxn(nested)) => {
                validate_txn_request(nested)?;
            }
            None => {}
        }
    }
    // Check Put vs DeleteRange overlap within the same branch.
    for key in &put_keys {
        if del_ranges.iter().any(|r| r.matches(key)) {
            return Err(error::duplicate_key());
        }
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
