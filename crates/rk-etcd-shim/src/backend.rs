//! Core etcd v3 state machine over any [`KvStore`].

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use prost::Message;
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, KvEntry, KvStore, Revision, StoreError, TxnOutcome,
    TxnRequest, TxnReturnFlags, WatchCursor, WatchEvent,
};
use tokio::sync::{RwLock, watch};
use tokio::time::Instant;
use tonic::Status;

use crate::error::{self, ShimResult};
use crate::ha::HaClusterHook;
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
use crate::revision::{ETCD_INITIAL_REVISION, EtcdRevisions, to_etcd};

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
/// Attempts of a snapshot-fenced write (`Txn`, `DeleteRange`, read-modify `Put`)
/// before answering `Unavailable`: a fence conflict means another write was ordered
/// between the snapshot and the commit, so the request is re-evaluated from scratch.
const FENCED_WRITE_ATTEMPTS: u32 = 5;
/// `Unimplemented` message for lease RPCs in `raft-ha` mode (see [`EtcdBackend::lease_grant`]).
pub const MSG_HA_LEASES_UNSUPPORTED: &str =
    "etcdserver: leases are not replicated by rk-etcd-shim --backend=raft-ha";

/// Internal Raft KV prefix storing replicated HA lease records and key attachments.
const HA_LEASE_ROOT_PREFIX: &[u8] = b"/__rk_etcd_internal/leases/";
const HA_LEASE_META_PREFIX: &[u8] = b"/__rk_etcd_internal/leases/meta/";
const HA_LEASE_KEY_PREFIX: &[u8] = b"/__rk_etcd_internal/leases/keys/";

#[cfg(test)]
thread_local! {
    /// Test-only probe: per-element temporary ordered-map operations (each an
    /// `O(log n)` key search; inserts may allocate tree nodes) performed by
    /// `EtcdBackend::fetch_range_with_overlay` on this thread. Stays `0` since
    /// `merge_staged_overlay` replaced the map with a linear sorted merge.
    static OVERLAY_MAP_OPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
    /// When `true` in `raft-ha` mode, persist and replicate Leases through Raft
    /// KV instead of failing closed with [`MSG_HA_LEASES_UNSUPPORTED`].
    pub replicated_ha_leases: bool,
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
            replicated_ha_leases: false,
        }
    }
}

/// Tracks the minimum undelivered revision across active watchers so
/// lease-history pruning never erases `kv.lease` or `prev_kv.lease` metadata
/// needed by a registered watcher that has not yet drained its queue.
#[derive(Debug, Default)]
struct WatcherPinTable {
    next_id: u64,
    by_id: BTreeMap<u64, u64>,
    by_rev: BTreeMap<u64, usize>,
}

impl WatcherPinTable {
    fn insert(&mut self, rev: u64) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.by_id.insert(id, rev);
        *self.by_rev.entry(rev).or_insert(0) += 1;
        id
    }

    fn update(&mut self, id: u64, new_rev: u64) {
        let Some(old_rev) = self.by_id.get_mut(&id) else {
            return;
        };
        if new_rev <= *old_rev {
            return;
        }
        let prev = *old_rev;
        *old_rev = new_rev;
        self.decrement_rev(prev);
        *self.by_rev.entry(new_rev).or_insert(0) += 1;
    }

    fn remove(&mut self, id: u64) {
        if let Some(rev) = self.by_id.remove(&id) {
            self.decrement_rev(rev);
        }
    }

    fn decrement_rev(&mut self, rev: u64) {
        if let Some(cnt) = self.by_rev.get_mut(&rev) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.by_rev.remove(&rev);
            }
        }
    }

    fn min_rev(&self) -> Option<u64> {
        self.by_rev.keys().next().copied()
    }
}

/// RAII lease-history revision pin held by an active watcher cursor.
#[derive(Debug)]
pub(crate) struct WatcherPin {
    id: u64,
    rev: u64,
    table: Arc<Mutex<WatcherPinTable>>,
}

impl WatcherPin {
    pub(crate) fn advance(&mut self, new_rev: u64) {
        if new_rev > self.rev {
            self.rev = new_rev;
            let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            tbl.update(self.id, new_rev);
        }
    }
}

impl Drop for WatcherPin {
    fn drop(&mut self) {
        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.remove(self.id);
    }
}

/// Generic etcd v3 backend over any [`KvStore`].
///
/// The store is accessed through [`EtcdRevisions`], so every revision this backend
/// handles (headers, `create_revision` / `mod_revision`, compaction, watches) uses
/// etcd-native numbering: an empty store is revision `1`, its first write `2`.
#[derive(Debug)]
pub struct EtcdBackend<S: KvStore> {
    store: EtcdRevisions<S>,
    leases: Arc<LeaseManager>,
    config: ShimConfig,
    /// Optional 3-voter HA cluster metadata & follower-to-leader write forwarder.
    cluster: Option<Arc<HaClusterHook>>,
    /// Async read-write lock guaranteeing strict serializability for multi-key
    /// `Txn`, `DeleteRange`, `LeaseRevoke`, and `Compact`, and ensuring watch
    /// progress barriers only observe revisions whose fan-out has completed.
    rw_lock: RwLock<()>,
    /// Highest revision explicitly requested via `KV.Compact` (seeded at construction
    /// from a durable store's persisted floor, see [`durable_explicit_compact_rev`]).
    explicit_compact_rev: AtomicU64,
    /// Active watcher revision pins preventing premature lease-history pruning.
    watcher_pins: Arc<Mutex<WatcherPinTable>>,
    /// Server shutdown broadcast: long-lived streams (watch, lease keep-alive) end
    /// once it flips to `true` so connections drain promptly.
    shutdown: watch::Sender<bool>,
}

/// The etcd compaction floor a durable store persisted across restarts (`0` if none).
///
/// `Compact(target)` compacts the store to `target - 1` (see [`EtcdBackend::compact`]),
/// so whenever the store floor is above the empty-store revision the floor survives a
/// restart through [`EtcdBackend::effective_compact_rev`]'s implicit term. The one
/// ambiguous case is `Compact(2)` right after the first write: its store target is the
/// empty-store revision itself, which is also the floor of a never-compacted store.
/// [`rk_raft_store::RaftStore`] and [`rk_raft_store::ha::HaRaftStore`] tell the two apart
/// (`compacted_rev()` is [`rk_raft_store::NEVER_COMPACTED`] until a `Compact` entry commits,
/// and every acknowledged one is in the WAL), so for them the explicit floor is recovered here.
/// Any other store keeps state only in memory and has nothing to recover.
fn durable_explicit_compact_rev<S: KvStore>(store: &S) -> u64 {
    let any: &dyn std::any::Any = store;
    let floor = if let Some(raft) = any.downcast_ref::<rk_raft_store::RaftStore>() {
        raft.compacted_rev()
    } else if let Some(ha) = any.downcast_ref::<rk_raft_store::ha::HaRaftStore>() {
        ha.compacted_rev()
    } else {
        return 0;
    };
    if floor < Revision::INITIAL {
        return 0;
    }
    to_etcd(floor).get().saturating_add(1)
}

/// Mutable state accumulated during Phase 1 (read-only pre-validation) of a `Txn`.
struct TxnPlan {
    snapshot_rev: u64,
    /// When `Some`, pin every `rev == 0` read inside the `Txn` to this atomic
    /// linearizable snapshot revision (used in HA mode after `read_index()`).
    pinned_at: Option<Revision>,
    put_keys: HashSet<Bytes>,
    del_ranges: Vec<KeyRange>,
    deleted_keys: HashSet<Bytes>,
    batch_ops: Vec<BatchOp>,
    lease_ops: Vec<StagedLeaseOp>,
    /// Staged key overlay for any `Range(rev == 0)` occurring after writes in the
    /// same transaction (`Some(kv)` for staged puts, `None` for staged deletes).
    overlay: BTreeMap<Bytes, Option<KeyValue>>,
}

#[derive(Clone, Default)]
struct BranchWrites {
    put_keys: HashSet<Bytes>,
    del_ranges: Vec<KeyRange>,
}

impl BranchWrites {
    fn extend_from(&mut self, other: &BranchWrites) {
        self.put_keys.extend(other.put_keys.iter().cloned());
        self.del_ranges.extend(other.del_ranges.iter().cloned());
    }

    fn extend_owned(&mut self, other: BranchWrites) {
        self.put_keys.extend(other.put_keys);
        self.del_ranges.extend(other.del_ranges);
    }
}

#[derive(Copy, Clone)]
struct RangeScanOpts {
    count_only: bool,
    materialize_keys_only: bool,
    truncate_early: bool,
    limit: usize,
}

enum DeleteLeaseKeysOutcome {
    Committed(Option<u64>),
    Failed {
        err: Box<Status>,
        reconciled_del_rev: Option<u64>,
    },
}

impl<S: KvStore> EtcdBackend<S> {
    /// Construct a new backend wrapping `store`.
    pub fn new(store: Arc<S>, config: ShimConfig) -> Self {
        Self::new_inner(store, config, None)
    }

    /// Construct a new backend wrapping `store` with live HA cluster metadata and
    /// follower-to-leader write forwarding.
    pub fn with_cluster(store: Arc<S>, config: ShimConfig, cluster: Arc<HaClusterHook>) -> Self {
        Self::new_inner(store, config, Some(cluster))
    }

    fn new_inner(store: Arc<S>, config: ShimConfig, cluster: Option<Arc<HaClusterHook>>) -> Self {
        let leases = Arc::new(LeaseManager::new(config.min_lease_ttl_secs));
        let explicit = durable_explicit_compact_rev(store.as_ref());
        Self {
            store: EtcdRevisions::new(store),
            leases,
            config,
            cluster,
            rw_lock: RwLock::new(()),
            explicit_compact_rev: AtomicU64::new(explicit),
            watcher_pins: Arc::new(Mutex::new(WatcherPinTable::default())),
            shutdown: watch::Sender::new(false),
        }
    }

    /// Current Raft term (live from `HaClusterHook` in HA mode, else static config).
    #[must_use]
    pub fn raft_term(&self) -> u64 {
        self.cluster
            .as_ref()
            .map_or(self.config.raft_term, |c| c.raft_term())
    }

    /// `true` when this member knows a Raft leader (always `true` outside HA mode).
    #[must_use]
    pub fn has_leader(&self) -> bool {
        self.cluster.as_ref().is_none_or(|c| c.has_leader())
    }

    /// `true` when this server is healthy for `/grpc.health.v1.Health/Check`.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        !self.is_shutting_down() && self.cluster.as_ref().is_none_or(|c| c.is_healthy())
    }

    /// Optional HA cluster hook.
    #[must_use]
    pub fn cluster(&self) -> Option<&Arc<HaClusterHook>> {
        self.cluster.as_ref()
    }

    /// Broadcast server shutdown: every watch and lease keep-alive stream ends its
    /// response stream (clients reconnect elsewhere), so connections drain promptly.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// `true` once [`Self::begin_shutdown`] was called.
    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Resolves once [`Self::begin_shutdown`] is (or already was) called.
    pub fn shutdown_requested(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.shutdown.subscribe();
        async move {
            // `Err` only if the sender (the backend) is gone: shutting down as well.
            drop(rx.wait_for(|stop| *stop).await);
        }
    }

    /// Underlying [`KvStore`] in etcd revision numbering (see [`crate::revision`]).
    pub fn store(&self) -> &EtcdRevisions<S> {
        &self.store
    }

    pub(crate) fn cluster_hook(&self) -> Option<&Arc<HaClusterHook>> {
        self.cluster.as_ref()
    }

    pub(crate) fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub(crate) async fn snapshot_export_entries(
        &self,
    ) -> ShimResult<(
        Vec<rk_raft_store_snapshot::etcd_bolt::ExportKv>,
        Vec<rk_raft_store_snapshot::etcd_bolt::ExportLease>,
        u64,
        u64,
    )> {
        let (page, leases, valid, entry_leases, compact) = {
            let _guard = self.rw_lock.read().await;
            let page = self
                .store
                .list_page(b"", None, 0, None)
                .await
                .map_err(error::map_store_error)?;
            let (leases, valid) = crate::snapshot::collect_leases(&self.leases);
            let entry_leases = crate::snapshot::collect_entry_leases(&self.leases, &page.entries);
            let compact = self.effective_compact_rev();
            (page, leases, valid, entry_leases, compact)
        };
        let head = page.rev.get().max(1);
        let kvs = crate::snapshot::entries_from_page(&page.entries, &entry_leases, &valid, head);
        Ok((kvs, leases, head, compact.min(head)))
    }

    /// The wrapped [`KvStore`] with its native (RustKube) revision numbering.
    pub fn raw_store(&self) -> &Arc<S> {
        self.store.inner()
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
        if let Some(c) = &self.cluster {
            let floor = c.compacted_rev();
            if floor >= Revision::INITIAL {
                return to_etcd(floor).get().saturating_add(1);
            }
            return 0;
        }
        self.explicit_compact_rev
            .load(Ordering::Acquire)
            .max(durable_explicit_compact_rev(self.store.inner().as_ref()))
    }

    /// Effective etcd compaction floor across explicit `Compact` and implicit
    /// store compaction (e.g. `DeltaRing` budget eviction or snapshot install).
    /// While nothing was compacted it is the empty-store revision
    /// ([`ETCD_INITIAL_REVISION`]), so every committed revision `>= 1` stays
    /// readable, exactly like a fresh etcd.
    pub fn effective_compact_rev(&self) -> u64 {
        let store_floor = self.store.compacted_revision().get();
        let explicit = self.explicit_compact_rev();
        let implicit = if store_floor > ETCD_INITIAL_REVISION {
            store_floor.saturating_add(1)
        } else {
            ETCD_INITIAL_REVISION
        };
        implicit.max(explicit)
    }

    /// Register a lease-history revision pin for an active watcher starting at
    /// `from_rev` (call before `store.subscribe` so concurrent `Compact` never
    /// prunes lease history needed by the watcher).
    pub(crate) fn register_watcher_pin(&self, from_rev: u64) -> WatcherPin {
        let id = {
            let mut tbl = self
                .watcher_pins
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            tbl.insert(from_rev)
        };
        WatcherPin {
            id,
            rev: from_rev,
            table: Arc::clone(&self.watcher_pins),
        }
    }

    fn lease_prune_floor(&self) -> u64 {
        let store_floor = self.store.compacted_revision().get();
        let min_watcher = self
            .watcher_pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .min_rev();
        match min_watcher {
            Some(min_w) => store_floor.min(min_w),
            None => store_floor,
        }
    }

    /// Prune historical lease metadata superseded below both the underlying
    /// store's compaction floor and every active watcher's undelivered revision.
    /// Safe to call periodically.
    pub fn prune_lease_history(&self) {
        self.leases.prune_below(self.lease_prune_floor());
    }

    /// Sample the watch-progress revision under the backend read barrier,
    /// guaranteeing every write at `<= returned_rev` has already completed watch
    /// fan-out on this member ([`KvStore::watch_progress_revision`]): local writes
    /// hold the write lock until fan-out, and a replicated store (HA follower apply)
    /// publishes its fan-out watermark only after the events are queued.
    pub async fn read_barrier_revision(&self) -> u64 {
        let _guard = self.rw_lock.read().await;
        self.store.watch_progress_revision().get()
    }

    /// Build a [`ResponseHeader`] at `revision`.
    pub fn header(&self, revision: u64) -> ResponseHeader {
        ResponseHeader {
            cluster_id: self.config.cluster_id,
            member_id: self.config.member_id,
            revision: revision.cast_signed(),
            raft_term: self.raft_term(),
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
    ///
    /// The key and value share the entry's [`Bytes`] buffers (a reference-count
    /// bump, no copy).
    pub fn entry_to_kv_opts(&self, entry: &KvEntry, keys_only: bool) -> KeyValue {
        let lease = self
            .leases
            .lease_for_key_rev(&entry.key, entry.mod_rev.get());
        KeyValue {
            key: entry.key.clone(),
            create_revision: entry.create_rev.get().cast_signed(),
            mod_revision: entry.mod_rev.get().cast_signed(),
            version: entry.version.cast_signed(),
            value: if keys_only {
                Bytes::new()
            } else {
                entry.value.clone()
            },
            lease,
        }
    }

    /// Fail closed on every lease RPC in `raft-ha` mode.
    ///
    /// Leases live in the per-member [`LeaseManager`] and are not replicated through
    /// Raft, so a lease granted (or attached, renewed, revoked or expired) on one member
    /// would be invisible or diverge on the others. The upstream robustness
    /// `Kubernetes` / `KubernetesCreateDelete` traffic never uses leases, so `raft-ha`
    /// rejects them explicitly with `Unimplemented` instead of serving
    /// member-local, inconsistent lease state.
    pub fn reject_leases_in_ha(&self) -> ShimResult<()> {
        if self.cluster.is_some() && !self.config.replicated_ha_leases {
            return Err(Box::new(Status::unimplemented(MSG_HA_LEASES_UNSUPPORTED)));
        }
        Ok(())
    }

    fn use_replicated_ha_leases(&self) -> bool {
        self.cluster.is_some() && self.config.replicated_ha_leases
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
        let read_index_done = if !req.serializable && self.cluster.is_some() {
            let _ = self
                .store
                .read_index()
                .await
                .map_err(error::map_store_error)?;
            true
        } else {
            false
        };
        let _guard = self.rw_lock.read().await;
        self.range_locked_inner(&req, None, None, read_index_done)
            .await
    }

    async fn range_locked(
        &self,
        req: &RangeRequest,
        staged_overlay: Option<&BTreeMap<Bytes, Option<KeyValue>>>,
        pinned_at: Option<Revision>,
    ) -> ShimResult<RangeResponse> {
        self.range_locked_inner(req, staged_overlay, pinned_at, false)
            .await
    }

    async fn range_locked_inner(
        &self,
        req: &RangeRequest,
        staged_overlay: Option<&BTreeMap<Bytes, Option<KeyValue>>>,
        pinned_at: Option<Revision>,
        read_index_done: bool,
    ) -> ShimResult<RangeResponse> {
        let range = KeyRange::classify(&req.key, &req.range_end)?;
        let Ok(sort_order) = etcdserverpb::range_request::SortOrder::try_from(req.sort_order)
        else {
            return Err(error::invalid_sort_option());
        };
        let Ok(sort_target) = etcdserverpb::range_request::SortTarget::try_from(req.sort_target)
        else {
            return Err(error::invalid_sort_option());
        };

        if !req.serializable && !read_index_done && staged_overlay.is_none() && pinned_at.is_none()
        {
            let _ = self
                .store
                .read_index()
                .await
                .map_err(error::map_store_error)?;
        }

        let current_rev =
            pinned_at.map_or_else(|| self.store.current_revision().get(), Revision::get);
        let compacted_rev = self.effective_compact_rev();
        let at = if req.revision > 0 {
            let rev = req.revision.cast_unsigned();
            if rev > current_rev {
                return Err(error::future_rev());
            }
            if rev < compacted_rev && rev < current_rev {
                return Err(error::compacted());
            }
            Some(Revision(rev))
        } else {
            pinned_at
        };

        let has_rev_filter = req.min_mod_revision > 0
            || req.max_mod_revision != 0
            || req.min_create_revision > 0
            || req.max_create_revision != 0;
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
        let scan_opts = RangeScanOpts {
            count_only: req.count_only,
            materialize_keys_only,
            truncate_early: !needs_sort && !has_rev_filter,
            limit,
        };

        let active_overlay = if req.revision <= 0 {
            staged_overlay.filter(|ov| !ov.is_empty())
        } else {
            None
        };

        let (mut kvs, mut total_count, read_rev) = if let Some(ov) = active_overlay {
            self.fetch_range_with_overlay(&range, at, current_rev, ov, scan_opts)
                .await?
        } else {
            self.fetch_range_direct(&range, at, current_rev, scan_opts)
                .await?
        };
        if self.use_replicated_ha_leases() {
            let before = kvs.len();
            kvs.retain(|kv| !kv.key.starts_with(HA_LEASE_ROOT_PREFIX));
            let removed = i64::try_from(before.saturating_sub(kvs.len())).unwrap_or(0);
            total_count = total_count.saturating_sub(removed);
        }

        // For historical reads, etcd reports the current store revision in header;
        // for latest reads (`req.revision <= 0`), use the exact read snapshot revision so
        // list-then-watch is strictly linearizable.
        let header_rev = if req.revision > 0 {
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

        let more = finalize_range_kvs(
            &mut kvs,
            req,
            count,
            limit,
            has_rev_filter,
            needs_sort,
            materialize_keys_only,
        )?;

        Ok(RangeResponse {
            header: Some(self.header(header_rev)),
            kvs,
            more,
            count,
        })
    }

    async fn fetch_range_with_overlay(
        &self,
        range: &KeyRange,
        at: Option<Revision>,
        current_rev: u64,
        ov: &BTreeMap<Bytes, Option<KeyValue>>,
        opts: RangeScanOpts,
    ) -> ShimResult<(Vec<KeyValue>, i64, u64)> {
        let (base_kvs, r) = match range {
            KeyRange::Empty => (Vec::new(), at.map_or(current_rev, Revision::get)),
            KeyRange::Single(key) => {
                let (entry, r) = self
                    .store
                    .get(key, at)
                    .await
                    .map_err(error::map_store_error)?;
                let v = entry
                    .map(|e| self.entry_to_kv_opts(&e, opts.materialize_keys_only))
                    .into_iter()
                    .collect();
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
                        v.push(self.entry_to_kv_opts(e, opts.materialize_keys_only));
                    }
                }
                (v, page.rev.get())
            }
        };
        let (v, total) = merge_staged_overlay(base_kvs, ov, range, opts);
        Ok((v, total, r))
    }

    async fn fetch_range_direct(
        &self,
        range: &KeyRange,
        at: Option<Revision>,
        current_rev: u64,
        opts: RangeScanOpts,
    ) -> ShimResult<(Vec<KeyValue>, i64, u64)> {
        match range {
            KeyRange::Empty => Ok((Vec::new(), 0i64, at.map_or(current_rev, Revision::get))),
            KeyRange::Single(key) => {
                let (entry, r) = self
                    .store
                    .get(key, at)
                    .await
                    .map_err(error::map_store_error)?;
                match entry {
                    Some(e) => {
                        let v = if opts.count_only {
                            Vec::new()
                        } else {
                            vec![self.entry_to_kv_opts(&e, opts.materialize_keys_only)]
                        };
                        Ok((v, 1i64, r.get()))
                    }
                    None => Ok((Vec::new(), 0i64, r.get())),
                }
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, at)
                    .await
                    .map_err(error::map_store_error)?;
                if opts.count_only {
                    let total = i64::try_from(
                        page.entries
                            .iter()
                            .filter(|e| range.matches(&e.key))
                            .count(),
                    )
                    .unwrap_or(i64::MAX);
                    Ok((Vec::new(), total, page.rev.get()))
                } else if opts.truncate_early && opts.limit < usize::MAX {
                    let mut total = 0i64;
                    let mut v = Vec::with_capacity(opts.limit.min(page.entries.len()));
                    for e in &page.entries {
                        if range.matches(&e.key) {
                            total += 1;
                            if v.len() < opts.limit {
                                v.push(self.entry_to_kv_opts(e, opts.materialize_keys_only));
                            }
                        }
                    }
                    Ok((v, total, page.rev.get()))
                } else {
                    // Every matching entry is kept: reserve the page size once
                    // instead of growing through repeated reallocation.
                    let mut v = Vec::with_capacity(page.entries.len());
                    for e in &page.entries {
                        if range.matches(&e.key) {
                            v.push(self.entry_to_kv_opts(e, opts.materialize_keys_only));
                        }
                    }
                    let total = i64::try_from(v.len()).unwrap_or(i64::MAX);
                    Ok((v, total, page.rev.get()))
                }
            }
        }
    }

    fn is_not_leader_err(err: &StoreError) -> bool {
        matches!(err, StoreError::Transient(msg) if msg.contains("not the raft leader"))
    }

    /// Resolve a remote leader node to forward a write to, or `Ok(None)` if this
    /// member should execute the write locally.
    async fn resolve_forward_target(&self, forwarded: bool) -> ShimResult<Option<u64>> {
        let Some(cluster) = &self.cluster else {
            return Ok(None);
        };
        if cluster.is_leader() {
            return Ok(None);
        }
        if forwarded {
            return Err(Box::new(Status::unavailable("etcdserver: no leader")));
        }
        let Some(leader) = cluster
            .resolve_leader_node(Duration::from_millis(200))
            .await
        else {
            return Err(Box::new(Status::unavailable("etcdserver: no leader")));
        };
        if leader == cluster.store().id() {
            Ok(None)
        } else {
            Ok(Some(leader))
        }
    }

    fn rewrite_member_id(&self, header: &mut Option<ResponseHeader>) {
        if let Some(h) = header.as_mut() {
            h.member_id = self.config.member_id;
        }
    }

    /// Handle `/etcdserverpb.KV/Put`.
    pub async fn put(&self, req: PutRequest) -> ShimResult<PutResponse> {
        self.put_maybe_forwarded(req, false).await
    }

    /// Handle `/etcdserverpb.KV/Put`, optionally forwarding to the HA leader when
    /// `forwarded == false`.
    pub async fn put_maybe_forwarded(
        &self,
        req: PutRequest,
        forwarded: bool,
    ) -> ShimResult<PutResponse> {
        self.check_request_bytes(&req)?;
        validate_put_request(&req)?;
        if req.lease != 0 {
            self.reject_leases_in_ha()?;
        }
        if let Some(leader) = self.resolve_forward_target(forwarded).await? {
            return self.forward_put(leader, req).await;
        }
        match self.put_local(&req).await {
            Ok(resp) => Ok(resp),
            Err(LocalWriteErr::NotLeader) if !forwarded => {
                if let Some(leader) = self.resolve_forward_target(false).await? {
                    self.forward_put(leader, req).await
                } else {
                    Err(Box::new(Status::unavailable("etcdserver: no leader")))
                }
            }
            Err(LocalWriteErr::NotLeader) => {
                Err(Box::new(Status::unavailable("etcdserver: no leader")))
            }
            Err(LocalWriteErr::Status(s)) => Err(s),
        }
    }

    async fn forward_put(&self, leader: u64, req: PutRequest) -> ShimResult<PutResponse> {
        let Some(cluster) = &self.cluster else {
            return Err(Box::new(Status::unavailable("etcdserver: no leader")));
        };
        let mut client = cluster.peer_client(leader).await?;
        match client.put_forwarded(req).await {
            Ok(mut resp) => {
                self.rewrite_member_id(&mut resp.header);
                Ok(resp)
            }
            Err(e) => {
                cluster.evict_peer_client(leader).await;
                Err(e)
            }
        }
    }

    async fn put_local(&self, req: &PutRequest) -> Result<PutResponse, LocalWriteErr> {
        let _guard = self.rw_lock.write().await;
        let need_pre_read = req.ignore_value || req.ignore_lease || req.prev_kv;
        for attempt in 0..FENCED_WRITE_ATTEMPTS {
            let pinned_at = if self.cluster.is_some() && need_pre_read {
                let ri = self
                    .store
                    .read_index()
                    .await
                    .map_err(LocalWriteErr::from_store)?;
                Some(ri)
            } else {
                None
            };

            let existing = if need_pre_read {
                let (entry, _) = self
                    .store
                    .get(&req.key, pinned_at)
                    .await
                    .map_err(LocalWriteErr::from_store)?;
                entry
            } else {
                None
            };

            let value: Bytes = if req.ignore_value {
                let Some(prev) = &existing else {
                    return Err(LocalWriteErr::Status(error::key_not_found()));
                };
                prev.value.clone()
            } else {
                Bytes::copy_from_slice(&req.value)
            };

            let lease_id = if req.ignore_lease {
                if existing.is_none() {
                    return Err(LocalWriteErr::Status(error::key_not_found()));
                }
                self.leases.lease_for_key(&req.key)
            } else {
                if req.lease != 0 {
                    if self.use_replicated_ha_leases() {
                        let meta_key = ha_lease_meta_key(req.lease);
                        let (lease_entry, _) = self
                            .store
                            .get(&meta_key, pinned_at)
                            .await
                            .map_err(LocalWriteErr::from_store)?;
                        let Some(entry) = lease_entry else {
                            return Err(LocalWriteErr::Status(error::lease_not_found()));
                        };
                        if decode_ha_lease_meta(&entry.value)
                            .is_none_or(|(_, exp)| exp <= now_unix_ms())
                        {
                            return Err(LocalWriteErr::Status(error::lease_not_found()));
                        }
                    } else if !self.leases.exists(req.lease) {
                        return Err(LocalWriteErr::Status(error::lease_not_found()));
                    }
                }
                req.lease
            };

            let prev_kv = if req.prev_kv {
                existing.as_ref().map(|e| self.entry_to_kv(e))
            } else {
                None
            };

            let key_bytes = Bytes::copy_from_slice(&req.key);
            let pre_rev =
                pinned_at.map_or_else(|| self.store.current_revision().get(), Revision::get);
            let expected_rev = pre_rev.saturating_add(1);
            let staged = [StagedLeaseOp::Put {
                key: key_bytes.clone(),
                lease_id,
            }];
            self.leases.stage_batch_history(expected_rev, &staged);

            let mut ops = vec![BatchOp::put(key_bytes, value)];
            if self.use_replicated_ha_leases() && lease_id != 0 {
                ops.push(BatchOp::put(
                    Bytes::from(ha_lease_attach_key(lease_id, &req.key)),
                    Bytes::new(),
                ));
            }
            let batch_req = BatchTxnRequest {
                ops,
                return_flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
                // A read-modify put (`prev_kv` / `ignore_*`) commits right after the
                // snapshot it read, so its `prev_kv` and carried value/lease are exact.
                expect_head: need_pre_read.then_some(Revision(pre_rev)),
            };

            let resp = match self.store.batch_txn(batch_req).await {
                Ok(r) => r,
                Err(StoreError::Conflict { .. }) if attempt + 1 < FENCED_WRITE_ATTEMPTS => {
                    self.leases.rollback_batch_history(expected_rev, &staged);
                    continue;
                }
                Err(e) => {
                    if matches!(e, StoreError::UncertainWrite) {
                        self.reconcile_uncertain_batch(pre_rev, expected_rev, &staged)
                            .await;
                    } else {
                        self.leases.rollback_batch_history(expected_rev, &staged);
                    }
                    return Err(LocalWriteErr::from_store(e));
                }
            };

            let rev = resp.rev.get();
            if resp.mutated {
                self.leases.commit_batch(expected_rev, rev, &staged);
            } else {
                self.leases.rollback_batch_history(expected_rev, &staged);
            }

            return Ok(PutResponse {
                header: Some(self.header(rev)),
                prev_kv,
            });
        }
        Err(LocalWriteErr::Status(Box::new(Status::unavailable(
            "etcdserver: concurrent leader change conflict",
        ))))
    }

    /// Handle `/etcdserverpb.KV/DeleteRange`.
    pub async fn delete_range(&self, req: DeleteRangeRequest) -> ShimResult<DeleteRangeResponse> {
        self.delete_range_maybe_forwarded(req, false).await
    }

    /// Handle `/etcdserverpb.KV/DeleteRange`, optionally forwarding to the HA leader.
    pub async fn delete_range_maybe_forwarded(
        &self,
        req: DeleteRangeRequest,
        forwarded: bool,
    ) -> ShimResult<DeleteRangeResponse> {
        self.check_request_bytes(&req)?;
        let _ = KeyRange::classify(&req.key, &req.range_end)?;
        if let Some(leader) = self.resolve_forward_target(forwarded).await? {
            return self.forward_delete_range(leader, req).await;
        }
        match self.delete_range_local(&req).await {
            Ok(resp) => Ok(resp),
            Err(LocalWriteErr::NotLeader) if !forwarded => {
                if let Some(leader) = self.resolve_forward_target(false).await? {
                    self.forward_delete_range(leader, req).await
                } else {
                    Err(Box::new(Status::unavailable("etcdserver: no leader")))
                }
            }
            Err(LocalWriteErr::NotLeader) => {
                Err(Box::new(Status::unavailable("etcdserver: no leader")))
            }
            Err(LocalWriteErr::Status(s)) => Err(s),
        }
    }

    async fn forward_delete_range(
        &self,
        leader: u64,
        req: DeleteRangeRequest,
    ) -> ShimResult<DeleteRangeResponse> {
        let Some(cluster) = &self.cluster else {
            return Err(Box::new(Status::unavailable("etcdserver: no leader")));
        };
        let mut client = cluster.peer_client(leader).await?;
        match client.delete_range_forwarded(req).await {
            Ok(mut resp) => {
                self.rewrite_member_id(&mut resp.header);
                Ok(resp)
            }
            Err(e) => {
                cluster.evict_peer_client(leader).await;
                Err(e)
            }
        }
    }

    async fn delete_range_local(
        &self,
        req: &DeleteRangeRequest,
    ) -> Result<DeleteRangeResponse, LocalWriteErr> {
        let _guard = self.rw_lock.write().await;
        let range = KeyRange::classify(&req.key, &req.range_end).map_err(LocalWriteErr::Status)?;
        for attempt in 0..FENCED_WRITE_ATTEMPTS {
            let pinned_at = if self.cluster.is_some() {
                let ri = self
                    .store
                    .read_index()
                    .await
                    .map_err(LocalWriteErr::from_store)?;
                Some(ri)
            } else {
                None
            };

            let targets: Vec<KvEntry> = match &range {
                KeyRange::Empty => Vec::new(),
                KeyRange::Single(key) => {
                    let (entry, _) = self
                        .store
                        .get(key, pinned_at)
                        .await
                        .map_err(LocalWriteErr::from_store)?;
                    entry.into_iter().collect()
                }
                _ => {
                    let page = self
                        .store
                        .list_page(range.scan_prefix(), None, 0, pinned_at)
                        .await
                        .map_err(LocalWriteErr::from_store)?;
                    page.entries
                        .into_iter()
                        .filter(|e| range.matches(&e.key))
                        .collect()
                }
            };

            if targets.is_empty() {
                let header_rev =
                    pinned_at.map_or_else(|| self.store.current_revision().get(), Revision::get);
                return Ok(DeleteRangeResponse {
                    header: Some(self.header(header_rev)),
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
            let ops: Vec<BatchOp> = targets
                .iter()
                .map(|e| BatchOp::delete(e.key.clone()).with_expect(ExpectRev::Exact(e.mod_rev)))
                .collect();
            let pre_rev =
                pinned_at.map_or_else(|| self.store.current_revision().get(), Revision::get);

            // Fenced on the scan snapshot: a key inserted into the range (or any other
            // write) after the scan conflicts, and the range is re-scanned, so the
            // delete is atomic over the whole range exactly like etcd's.
            let resp = match self
                .store
                .batch_txn(BatchTxnRequest {
                    ops,
                    return_flags: TxnReturnFlags {
                        return_prev: false,
                        return_current: false,
                    },
                    expect_head: Some(Revision(pre_rev)),
                })
                .await
            {
                Ok(r) => r,
                Err(StoreError::Conflict { .. }) if attempt + 1 < FENCED_WRITE_ATTEMPTS => {
                    continue;
                }
                Err(e) => {
                    if matches!(e, StoreError::UncertainWrite) {
                        if let Some(post_rev) =
                            self.reconcile_uncertain_deletes(pre_rev, &keys).await
                        {
                            self.leases.record_deletes(&keys, post_rev);
                        }
                    }
                    return Err(LocalWriteErr::from_store(e));
                }
            };

            let rev = resp.rev.get();
            let deleted = i64::try_from(resp.results.iter().filter(|r| r.mutated).count())
                .unwrap_or(i64::MAX);
            if resp.mutated {
                self.leases.record_deletes(&keys, rev);
            }

            return Ok(DeleteRangeResponse {
                header: Some(self.header(rev)),
                deleted,
                prev_kvs,
            });
        }
        Err(LocalWriteErr::Status(Box::new(Status::unavailable(
            "etcdserver: concurrent leader change conflict",
        ))))
    }

    /// Handle `/etcdserverpb.KV/Txn`.
    ///
    /// Executes in two atomic phases under the write lock:
    /// 1. Statically validate BOTH `success` and `failure` branches up front
    ///    (empty keys, duplicate keys within a branch, `ignore_value`/`ignore_lease`
    ///    conflicts, empty `RequestOp`, and stock etcd `maxTxnOps`), then
    ///    recursively evaluate & plan the TAKEN branch against the pre-write
    ///    snapshot (dynamic lease existence, `ignore_*` key existence, range
    ///    revision bounds, and cross-nested duplicate keys).
    /// 2. Commit all staged mutations in ONE single `store.batch_txn` revision
    ///    with pre-staged lease history so watchers never observe `lease: 0`.
    pub async fn txn(&self, req: EtcdTxnRequest) -> ShimResult<TxnResponse> {
        self.txn_maybe_forwarded(req, false).await
    }

    /// Handle `/etcdserverpb.KV/Txn`, optionally forwarding to the HA leader.
    pub async fn txn_maybe_forwarded(
        &self,
        req: EtcdTxnRequest,
        forwarded: bool,
    ) -> ShimResult<TxnResponse> {
        self.check_request_bytes(&req)?;
        let _ = validate_txn_static(&req, self.config.max_txn_ops, &BranchWrites::default())?;
        if txn_attaches_lease(&req) {
            self.reject_leases_in_ha()?;
        }
        if let Some(leader) = self.resolve_forward_target(forwarded).await? {
            return self.forward_txn(leader, req).await;
        }
        match self.txn_local(&req).await {
            Ok(resp) => Ok(resp),
            Err(LocalWriteErr::NotLeader) if !forwarded => {
                if let Some(leader) = self.resolve_forward_target(false).await? {
                    self.forward_txn(leader, req).await
                } else {
                    Err(Box::new(Status::unavailable("etcdserver: no leader")))
                }
            }
            Err(LocalWriteErr::NotLeader) => {
                Err(Box::new(Status::unavailable("etcdserver: no leader")))
            }
            Err(LocalWriteErr::Status(s)) => Err(s),
        }
    }

    async fn forward_txn(&self, leader: u64, req: EtcdTxnRequest) -> ShimResult<TxnResponse> {
        let Some(cluster) = &self.cluster else {
            return Err(Box::new(Status::unavailable("etcdserver: no leader")));
        };
        let mut client = cluster.peer_client(leader).await?;
        match client.txn_forwarded(req).await {
            Ok(mut resp) => {
                if let Some(mut header) = resp.header {
                    header.member_id = self.config.member_id;
                    stamp_txn_header(&mut resp, header);
                }
                Ok(resp)
            }
            Err(e) => {
                cluster.evict_peer_client(leader).await;
                Err(e)
            }
        }
    }

    async fn txn_local(&self, req: &EtcdTxnRequest) -> Result<TxnResponse, LocalWriteErr> {
        let _guard = self.rw_lock.write().await;

        for attempt in 0..FENCED_WRITE_ATTEMPTS {
            let (snapshot_rev, pinned_at) = if self.cluster.is_some() {
                let ri = self
                    .store
                    .read_index()
                    .await
                    .map_err(LocalWriteErr::from_store)?;
                (ri.get(), Some(ri))
            } else {
                (self.store.current_revision().get(), None)
            };

            let mut plan = TxnPlan {
                snapshot_rev,
                pinned_at,
                put_keys: HashSet::new(),
                del_ranges: Vec::new(),
                deleted_keys: HashSet::new(),
                batch_ops: Vec::new(),
                lease_ops: Vec::new(),
                overlay: BTreeMap::new(),
            };

            let mut resp = self
                .plan_txn_locked(req, &mut plan)
                .await
                .map_err(LocalWriteErr::Status)?;

            let final_rev = if plan.batch_ops.is_empty() {
                snapshot_rev
            } else {
                let expected_rev = snapshot_rev.saturating_add(1);
                self.leases
                    .stage_batch_history(expected_rev, &plan.lease_ops);

                // Every compare, range and delete scan of the plan was evaluated at
                // `snapshot_rev`: fence the commit on it so no write the plan did
                // not observe (e.g. `x = 1` racing `if x = 0 then put y`, or a key
                // inserted into a deleted range) is ordered in between. A conflict
                // re-plans the whole `Txn` against a fresh snapshot.
                let batch_req = BatchTxnRequest {
                    ops: plan.batch_ops,
                    return_flags: TxnReturnFlags {
                        return_prev: false,
                        return_current: false,
                    },
                    expect_head: Some(Revision(snapshot_rev)),
                };
                let commit_resp = match self.store.batch_txn(batch_req).await {
                    Ok(r) => r,
                    Err(StoreError::Conflict { .. }) if attempt + 1 < FENCED_WRITE_ATTEMPTS => {
                        self.leases
                            .rollback_batch_history(expected_rev, &plan.lease_ops);
                        continue;
                    }
                    Err(e) => {
                        if matches!(e, StoreError::UncertainWrite) {
                            self.reconcile_uncertain_batch(
                                snapshot_rev,
                                expected_rev,
                                &plan.lease_ops,
                            )
                            .await;
                        } else {
                            self.leases
                                .rollback_batch_history(expected_rev, &plan.lease_ops);
                        }
                        return Err(LocalWriteErr::from_store(e));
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
            return Ok(resp);
        }
        Err(LocalWriteErr::Status(Box::new(Status::unavailable(
            "etcdserver: concurrent leader change conflict",
        ))))
    }

    fn plan_txn_locked<'a>(
        &'a self,
        req: &'a EtcdTxnRequest,
        plan: &'a mut TxnPlan,
    ) -> Pin<Box<dyn Future<Output = ShimResult<TxnResponse>> + Send + 'a>> {
        Box::pin(async move {
            let mut succeeded = true;
            for cmp in &req.compare {
                if !self.eval_compare_locked(cmp, plan.pinned_at).await? {
                    succeeded = false;
                    break;
                }
            }

            let ops = if succeeded {
                &req.success
            } else {
                &req.failure
            };

            let next_rev = plan.snapshot_rev.saturating_add(1);
            let mut responses = Vec::with_capacity(ops.len());

            for op in ops {
                let res = match &op.request {
                    Some(etcdserverpb::request_op::Request::RequestRange(r)) => {
                        let range_resp = self
                            .range_locked(r, Some(&plan.overlay), plan.pinned_at)
                            .await?;
                        ResponseOp {
                            response: Some(etcdserverpb::response_op::Response::ResponseRange(
                                range_resp,
                            )),
                        }
                    }
                    Some(etcdserverpb::request_op::Request::RequestPut(p)) => {
                        self.plan_put_op_locked(p, plan, next_rev).await?
                    }
                    Some(etcdserverpb::request_op::Request::RequestDeleteRange(d)) => {
                        self.plan_delete_range_op_locked(d, plan).await?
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

    async fn plan_put_op_locked(
        &self,
        p: &PutRequest,
        plan: &mut TxnPlan,
        next_rev: u64,
    ) -> ShimResult<ResponseOp> {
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
            .get(&p.key, plan.pinned_at)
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
            key: key_bytes.clone(),
            create_revision: existing
                .as_ref()
                .map_or(next_rev.cast_signed(), |e| e.create_rev.get().cast_signed()),
            mod_revision: next_rev.cast_signed(),
            version: existing.as_ref().map_or(1, |e| e.version.cast_signed() + 1),
            value: value.clone(),
            lease: lease_id,
        };
        plan.overlay.insert(key_bytes.clone(), Some(predicted_kv));
        let mut batch_op = BatchOp::put(key_bytes.clone(), value);
        if plan.pinned_at.is_some() {
            batch_op = batch_op.with_expect(
                existing
                    .as_ref()
                    .map_or(ExpectRev::Absent, |e| ExpectRev::Exact(e.mod_rev)),
            );
        }
        plan.batch_ops.push(batch_op);
        plan.lease_ops.push(StagedLeaseOp::Put {
            key: key_bytes,
            lease_id,
        });

        Ok(ResponseOp {
            response: Some(etcdserverpb::response_op::Response::ResponsePut(
                PutResponse {
                    header: None,
                    prev_kv,
                },
            )),
        })
    }

    async fn plan_delete_range_op_locked(
        &self,
        d: &DeleteRangeRequest,
        plan: &mut TxnPlan,
    ) -> ShimResult<ResponseOp> {
        let range = KeyRange::classify(&d.key, &d.range_end)?;
        if plan.put_keys.iter().any(|k| range.matches(k)) {
            return Err(error::duplicate_key());
        }

        let live_targets: Vec<KvEntry> = match &range {
            KeyRange::Empty => Vec::new(),
            KeyRange::Single(key) => {
                let (entry, _) = self
                    .store
                    .get(key, plan.pinned_at)
                    .await
                    .map_err(error::map_store_error)?;
                entry.into_iter().collect()
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, plan.pinned_at)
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
            let mut batch_op = BatchOp::delete(entry.key.clone());
            if plan.pinned_at.is_some() {
                batch_op = batch_op.with_expect(ExpectRev::Exact(entry.mod_rev));
            }
            plan.batch_ops.push(batch_op);
            plan.lease_ops
                .push(StagedLeaseOp::Delete { key: entry.key });
        }
        plan.del_ranges.push(range);

        Ok(ResponseOp {
            response: Some(etcdserverpb::response_op::Response::ResponseDeleteRange(
                DeleteRangeResponse {
                    header: None,
                    deleted,
                    prev_kvs,
                },
            )),
        })
    }

    async fn eval_compare_locked(
        &self,
        cmp: &Compare,
        pinned_at: Option<Revision>,
    ) -> ShimResult<bool> {
        let range = KeyRange::classify(&cmp.key, &cmp.range_end)?;
        let Ok(result_op) = etcdserverpb::compare::CompareResult::try_from(cmp.result) else {
            return Err(Box::new(Status::invalid_argument(
                "etcdserver: invalid compare result",
            )));
        };
        let Ok(target_kind) = etcdserverpb::compare::CompareTarget::try_from(cmp.target) else {
            return Err(Box::new(Status::invalid_argument(
                "etcdserver: invalid compare target",
            )));
        };

        let kvs: Vec<KeyValue> = match &range {
            KeyRange::Empty => Vec::new(),
            KeyRange::Single(key) => {
                let (entry, _) = self
                    .store
                    .get(key, pinned_at)
                    .await
                    .map_err(error::map_store_error)?;
                entry.map(|e| self.entry_to_kv(&e)).into_iter().collect()
            }
            _ => {
                let page = self
                    .store
                    .list_page(range.scan_prefix(), None, 0, pinned_at)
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
                    let actual: &[u8] = &kv.value;
                    actual.cmp(expected)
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
        self.compact_maybe_forwarded(req, false).await
    }

    /// Handle `/etcdserverpb.KV/Compact`, optionally forwarding to the HA leader.
    pub async fn compact_maybe_forwarded(
        &self,
        req: CompactionRequest,
        forwarded: bool,
    ) -> ShimResult<CompactionResponse> {
        if let Some(leader) = self.resolve_forward_target(forwarded).await? {
            return self.forward_compact(leader, req).await;
        }
        match self.compact_local(&req).await {
            Ok(resp) => Ok(resp),
            Err(LocalWriteErr::NotLeader) if !forwarded => {
                if let Some(leader) = self.resolve_forward_target(false).await? {
                    self.forward_compact(leader, req).await
                } else {
                    Err(Box::new(Status::unavailable("etcdserver: no leader")))
                }
            }
            Err(LocalWriteErr::NotLeader) => {
                Err(Box::new(Status::unavailable("etcdserver: no leader")))
            }
            Err(LocalWriteErr::Status(s)) => Err(s),
        }
    }

    async fn forward_compact(
        &self,
        leader: u64,
        req: CompactionRequest,
    ) -> ShimResult<CompactionResponse> {
        let Some(cluster) = &self.cluster else {
            return Err(Box::new(Status::unavailable("etcdserver: no leader")));
        };
        let mut client = cluster.peer_client(leader).await?;
        match client.compact_forwarded(req).await {
            Ok(mut resp) => {
                self.rewrite_member_id(&mut resp.header);
                Ok(resp)
            }
            Err(e) => {
                cluster.evict_peer_client(leader).await;
                Err(e)
            }
        }
    }

    async fn compact_local(
        &self,
        req: &CompactionRequest,
    ) -> Result<CompactionResponse, LocalWriteErr> {
        let _guard = self.rw_lock.write().await;
        if req.revision <= 0 {
            return Err(LocalWriteErr::Status(error::compacted()));
        }
        let target = req.revision.cast_unsigned();
        let head = if self.cluster.is_some() {
            self.store
                .read_index()
                .await
                .map_err(LocalWriteErr::from_store)?
                .get()
        } else {
            self.store.current_revision().get()
        };
        let floor = if self.cluster.is_some() {
            self.explicit_compact_rev().max(ETCD_INITIAL_REVISION)
        } else {
            self.effective_compact_rev()
        };

        if target > head {
            return Err(LocalWriteErr::Status(error::future_rev()));
        }
        if target <= floor {
            return Err(LocalWriteErr::Status(error::compacted()));
        }

        // Compact the underlying store to `target - 1` (clamped at the empty-store revision)
        // so the delta at `target` remains replayable for `Watch(start_revision == target)`
        // (matching stock etcd v3.7 compaction boundary semantics), while `effective_compact_rev`
        // enforces `target` as the etcd compaction floor for reads, watches, and re-compaction.
        let store_target = target.saturating_sub(1).max(ETCD_INITIAL_REVISION);
        let _ = self
            .store
            .compact(Revision(store_target))
            .await
            .map_err(LocalWriteErr::from_store)?;
        self.explicit_compact_rev.store(target, Ordering::Release);
        self.prune_lease_history();

        Ok(CompactionResponse {
            header: Some(self.current_header()),
        })
    }

    // --------------------------------------------------------------- Lease RPC

    /// Handle `/etcdserverpb.Lease/LeaseGrant`.
    pub async fn lease_grant(&self, req: LeaseGrantRequest) -> ShimResult<LeaseGrantResponse> {
        self.lease_grant_maybe_forwarded(req, false).await
    }

    /// Handle `/etcdserverpb.Lease/LeaseGrant` with optional single-hop HA forwarding.
    pub async fn lease_grant_maybe_forwarded(
        &self,
        req: LeaseGrantRequest,
        forwarded: bool,
    ) -> ShimResult<LeaseGrantResponse> {
        self.reject_leases_in_ha()?;
        if !self.use_replicated_ha_leases() {
            let (id, ttl) = self.leases.grant(req.id, req.ttl)?;
            return Ok(LeaseGrantResponse {
                header: Some(self.current_header()),
                id,
                ttl,
                error: String::new(),
            });
        }
        if let Some(leader) = self.resolve_forward_target(forwarded).await? {
            if let Some(cluster) = &self.cluster {
                let mut client = cluster.peer_client(leader).await?;
                match client.lease_grant_forwarded(req).await {
                    Ok(mut resp) => {
                        self.rewrite_member_id(&mut resp.header);
                        return Ok(resp);
                    }
                    Err(e) => {
                        cluster.evict_peer_client(leader).await;
                        return Err(e);
                    }
                }
            }
        }
        let ttl = req.ttl.max(self.config.min_lease_ttl_secs).max(1);
        let id = if req.id > 0 {
            req.id
        } else {
            let rev = self.store.current_revision().get().saturating_add(1);
            let raw = (self.config.member_id << 32) ^ now_unix_ms().cast_unsigned() ^ rev;
            let positive = (raw & (i64::MAX as u64)).max(1);
            positive.cast_signed()
        };
        let expires_ms = now_unix_ms().saturating_add(ttl.saturating_mul(1000));
        let meta_key = Bytes::from(ha_lease_meta_key(id));
        let meta_val = encode_ha_lease_meta(ttl, expires_ms);
        let txn = TxnRequest::put(meta_key, meta_val);
        let outcome = self.store.txn(txn).await.map_err(error::map_store_error)?;
        let rev = match outcome {
            TxnOutcome::Committed { rev, .. } | TxnOutcome::Conflict { rev, .. } => rev.get(),
        };
        Ok(LeaseGrantResponse {
            header: Some(self.header(rev)),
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
        self.lease_revoke_maybe_forwarded(req, false).await
    }

    /// Handle `/etcdserverpb.Lease/LeaseRevoke` with optional single-hop HA forwarding.
    pub async fn lease_revoke_maybe_forwarded(
        &self,
        req: LeaseRevokeRequest,
        forwarded: bool,
    ) -> ShimResult<LeaseRevokeResponse> {
        self.reject_leases_in_ha()?;
        if !self.use_replicated_ha_leases() {
            let _guard = self.rw_lock.write().await;
            let Some(keys) = self.leases.peek_lease_keys(req.id) else {
                return Err(error::lease_not_found());
            };
            return match self.delete_lease_keys_locked(&keys).await {
                DeleteLeaseKeysOutcome::Committed(del_rev) => {
                    self.leases.remove_lease(req.id, del_rev);
                    Ok(LeaseRevokeResponse {
                        header: Some(self.current_header()),
                    })
                }
                DeleteLeaseKeysOutcome::Failed {
                    err,
                    reconciled_del_rev,
                } => {
                    if let Some(del_rev) = reconciled_del_rev {
                        self.leases.remove_lease(req.id, Some(del_rev));
                    }
                    Err(err)
                }
            };
        }
        if let Some(leader) = self.resolve_forward_target(forwarded).await? {
            if let Some(cluster) = &self.cluster {
                let mut client = cluster.peer_client(leader).await?;
                match client.lease_revoke_forwarded(req).await {
                    Ok(mut resp) => {
                        self.rewrite_member_id(&mut resp.header);
                        return Ok(resp);
                    }
                    Err(e) => {
                        cluster.evict_peer_client(leader).await;
                        return Err(e);
                    }
                }
            }
        }
        let _guard = self.rw_lock.write().await;
        let ri = self
            .store
            .read_index()
            .await
            .map_err(error::map_store_error)?;
        let meta_key = ha_lease_meta_key(req.id);
        let (meta_entry, _) = self
            .store
            .get(&meta_key, Some(ri))
            .await
            .map_err(error::map_store_error)?;
        if meta_entry.is_none() {
            return Err(error::lease_not_found());
        }
        let key_prefix = ha_lease_attach_prefix(req.id);
        let attached = self.list_all_with_prefix(&key_prefix, Some(ri)).await?;
        let mut ops = Vec::with_capacity(1 + attached.len() * 2);
        ops.push(BatchOp::delete(Bytes::from(meta_key)));
        for entry in attached {
            if let Some(user_key) = entry.key.strip_prefix(key_prefix.as_slice()) {
                ops.push(BatchOp::delete(Bytes::copy_from_slice(user_key)));
            }
            ops.push(BatchOp::delete(entry.key));
        }
        let batch_req = BatchTxnRequest {
            ops,
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
            expect_head: None,
        };
        let resp = self
            .store
            .batch_txn(batch_req)
            .await
            .map_err(error::map_store_error)?;
        Ok(LeaseRevokeResponse {
            header: Some(self.header(resp.rev.get())),
        })
    }

    /// Renews a lease by one tick (local or Raft-KV replicated in HA mode).
    pub async fn lease_keep_alive_once(&self, id: i64) -> Option<i64> {
        if !self.use_replicated_ha_leases() {
            return self.leases.keep_alive(id);
        }
        let meta_key = ha_lease_meta_key(id);
        let (entry, _) = self.store.get(&meta_key, None).await.ok()?;
        let (granted_ttl, exp) = decode_ha_lease_meta(&entry?.value)?;
        if exp <= now_unix_ms() {
            return None;
        }
        let next_exp = now_unix_ms().saturating_add(granted_ttl.saturating_mul(1000));
        let _ = self
            .store
            .txn(TxnRequest::put(
                Bytes::from(meta_key),
                encode_ha_lease_meta(granted_ttl, next_exp),
            ))
            .await
            .ok()?;
        Some(granted_ttl)
    }

    /// Handle `/etcdserverpb.Lease/LeaseTimeToLive`.
    pub async fn lease_time_to_live(
        &self,
        req: LeaseTimeToLiveRequest,
    ) -> ShimResult<LeaseTimeToLiveResponse> {
        self.reject_leases_in_ha()?;
        if !self.use_replicated_ha_leases() {
            let header = Some(self.current_header());
            return match self.leases.time_to_live(req.id, req.keys) {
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
            };
        }
        let ri = self
            .store
            .read_index()
            .await
            .map_err(error::map_store_error)?;
        let header = Some(self.header(ri.get()));
        let (meta_entry, _) = self
            .store
            .get(&ha_lease_meta_key(req.id), Some(ri))
            .await
            .map_err(error::map_store_error)?;
        let Some((granted_ttl, exp_ms)) = meta_entry
            .as_ref()
            .and_then(|e| decode_ha_lease_meta(&e.value))
        else {
            return Ok(LeaseTimeToLiveResponse {
                header,
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            });
        };
        let remaining_ms = exp_ms.saturating_sub(now_unix_ms());
        if remaining_ms <= 0 {
            return Ok(LeaseTimeToLiveResponse {
                header,
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            });
        }
        let mut keys = Vec::new();
        if req.keys {
            let prefix = ha_lease_attach_prefix(req.id);
            for entry in self.list_all_with_prefix(&prefix, Some(ri)).await? {
                if let Some(user_key) = entry.key.strip_prefix(prefix.as_slice()) {
                    keys.push(user_key.to_vec());
                }
            }
        }
        Ok(LeaseTimeToLiveResponse {
            header,
            id: req.id,
            ttl: (remaining_ms + 999) / 1000,
            granted_ttl,
            keys,
        })
    }

    /// Handle `/etcdserverpb.Lease/LeaseLeases`.
    pub async fn lease_leases(&self, _req: LeaseLeasesRequest) -> ShimResult<LeaseLeasesResponse> {
        self.reject_leases_in_ha()?;
        if !self.use_replicated_ha_leases() {
            let leases = self
                .leases
                .list_ids()
                .into_iter()
                .map(|id| LeaseStatus { id })
                .collect();
            return Ok(LeaseLeasesResponse {
                header: Some(self.current_header()),
                leases,
            });
        }
        let ri = self
            .store
            .read_index()
            .await
            .map_err(error::map_store_error)?;
        let now = now_unix_ms();
        let entries = self
            .list_all_with_prefix(HA_LEASE_META_PREFIX, Some(ri))
            .await?;
        let mut leases = Vec::new();
        for entry in entries {
            if let Some((_, exp)) = decode_ha_lease_meta(&entry.value) {
                if exp > now {
                    if let Some(hex) = entry
                        .key
                        .strip_prefix(HA_LEASE_META_PREFIX)
                        .and_then(|b| core::str::from_utf8(b).ok())
                    {
                        if let Ok(id) = i64::from_str_radix(hex, 16) {
                            leases.push(LeaseStatus { id });
                        }
                    }
                }
            }
        }
        Ok(LeaseLeasesResponse {
            header: Some(self.header(ri.get())),
            leases,
        })
    }

    async fn list_all_with_prefix(
        &self,
        prefix: &[u8],
        at: Option<Revision>,
    ) -> ShimResult<Vec<KvEntry>> {
        let mut out = Vec::new();
        let mut after: Option<Bytes> = None;
        loop {
            let page = self
                .store
                .list_page(prefix, after.as_deref(), 1000, at)
                .await
                .map_err(error::map_store_error)?;
            out.extend(page.entries);
            match page.continue_after {
                Some(k) => after = Some(k),
                None => break,
            }
        }
        Ok(out)
    }

    /// Expire any leases whose deadline `<= now`, atomically deleting each
    /// lease's attached keys in ONE revision before removing the lease.
    ///
    /// Returns `(expired_count, had_transient_error)`. On store error, the
    /// affected lease and its attachments remain intact for retry.
    pub async fn expire_due_leases(&self, now: Instant) -> (usize, bool) {
        let _guard = self.rw_lock.write().await;
        self.prune_lease_history();

        let due = self.leases.peek_expired(now);
        if due.is_empty() {
            return (0, false);
        }
        let mut expired_count = 0usize;
        let mut had_error = false;
        for (id, keys) in due {
            match self.delete_lease_keys_locked(&keys).await {
                DeleteLeaseKeysOutcome::Committed(del_rev) => {
                    self.leases.remove_lease(id, del_rev);
                    expired_count += 1;
                }
                DeleteLeaseKeysOutcome::Failed {
                    reconciled_del_rev, ..
                } => {
                    if let Some(del_rev) = reconciled_del_rev {
                        self.leases.remove_lease(id, Some(del_rev));
                        expired_count += 1;
                    } else {
                        had_error = true;
                    }
                }
            }
        }
        (expired_count, had_error)
    }

    async fn delete_lease_keys_locked(&self, keys: &[Bytes]) -> DeleteLeaseKeysOutcome {
        if keys.is_empty() {
            return DeleteLeaseKeysOutcome::Committed(None);
        }
        let ops: Vec<BatchOp> = keys.iter().cloned().map(BatchOp::delete).collect();
        let pre_rev = self.store.current_revision().get();
        match self
            .store
            .batch_txn(BatchTxnRequest {
                ops,
                return_flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
                expect_head: None,
            })
            .await
        {
            Ok(resp) => DeleteLeaseKeysOutcome::Committed(resp.mutated.then_some(resp.rev.get())),
            Err(e) => {
                let reconciled_del_rev = if matches!(e, StoreError::UncertainWrite) {
                    self.reconcile_uncertain_deletes(pre_rev, keys).await
                } else {
                    None
                };
                DeleteLeaseKeysOutcome::Failed {
                    err: error::map_store_error(e),
                    reconciled_del_rev,
                }
            }
        }
    }

    /// Inspect store state under the exclusive write lock after
    /// `StoreError::UncertainWrite` (`CommittedThenError`): finalize staged
    /// lease metadata if the batch actually committed, else roll it back.
    async fn reconcile_uncertain_batch(
        &self,
        pre_rev: u64,
        expected_rev: u64,
        staged: &[StagedLeaseOp],
    ) {
        let post_rev = self.store.current_revision().get();
        if post_rev <= pre_rev {
            self.leases.rollback_batch_history(expected_rev, staged);
            return;
        }
        let committed = match staged.first() {
            Some(StagedLeaseOp::Put { key, .. }) => match self.store.get(key, None).await {
                Ok((Some(e), _)) => e.mod_rev.get() == post_rev,
                Ok((None, _)) => false,
                Err(_) => true,
            },
            Some(StagedLeaseOp::Delete { key }) => match self.store.get(key, None).await {
                Ok((Some(_), _)) => false,
                Ok((None, _)) | Err(_) => true,
            },
            None => false,
        };
        if committed {
            self.leases.commit_batch(expected_rev, post_rev, staged);
        } else {
            self.leases.rollback_batch_history(expected_rev, staged);
        }
    }

    /// Check whether a delete-only batch actually committed after
    /// `StoreError::UncertainWrite`, returning the committed revision if so.
    async fn reconcile_uncertain_deletes(&self, pre_rev: u64, keys: &[Bytes]) -> Option<u64> {
        let post_rev = self.store.current_revision().get();
        if post_rev <= pre_rev {
            return None;
        }
        let committed = match keys.first() {
            Some(key) => match self.store.get(key, None).await {
                Ok((Some(_), _)) => false,
                Ok((None, _)) | Err(_) => true,
            },
            None => false,
        };
        committed.then_some(post_rev)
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
            .map(|e| i64::try_from(e.key.len() + e.value.len() + 64).unwrap_or(i64::MAX))
            .sum();
        let db_size_in_use = data_bytes.max(4096);
        let db_size = db_size_in_use.max(16_384);

        let (leader, raft_term, raft_index, raft_applied_index) = match &self.cluster {
            Some(c) => {
                let (commit, applied) = c.raft_indices();
                (c.leader_member_id(), c.raft_term(), commit, applied)
            }
            None => (self.config.member_id, self.config.raft_term, rev, rev),
        };

        Ok(StatusResponse {
            header: Some(self.header(rev)),
            version: ETCD_SERVER_VERSION.to_owned(),
            db_size,
            leader,
            raft_index,
            raft_term,
            raft_applied_index,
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

    /// Handle `/etcdserverpb.Maintenance/Hash`: framed hash of the live keyspace.
    pub async fn hash(&self, _req: HashRequest) -> ShimResult<HashResponse> {
        let _guard = self.rw_lock.read().await;
        let page = self
            .store
            .list_page(b"", None, 0, None)
            .await
            .map_err(error::map_store_error)?;
        let mut h = FramedHash::new();
        for e in &page.entries {
            h.live(e);
        }
        Ok(HashResponse {
            header: Some(self.header(page.rev.get())),
            hash: h.finish(),
        })
    }

    /// Handle `/etcdserverpb.Maintenance/HashKV`.
    ///
    /// Mirrors upstream `server/storage/mvcc/hash.go`: the hash covers every MVCC
    /// record this member retains up to the target revision — the version of each
    /// live key as of the compaction floor `C` (upstream's `keep` set) plus **every**
    /// record in `(C, target]`, superseded puts and deletion tombstones included — so
    /// two members that agree on the latest values but diverged in history disagree.
    /// Records are framed unambiguously ([`FramedHash`]: tag + length-prefixed key and
    /// value), so `a=bc` never collides with `ab=c`.
    ///
    /// `compact_revision` is this member's **effective** history floor
    /// ([`Self::effective_compact_rev`]: the explicit `Compact` watermark or any higher
    /// floor the local store actually has, e.g. after a restart from a snapshot), i.e.
    /// exactly the `C` the hash starts from.
    pub async fn hash_kv(&self, req: HashKvRequest) -> ShimResult<HashKvResponse> {
        let _guard = self.rw_lock.read().await;
        if self.cluster.is_some() {
            let _ = self
                .store
                .read_index()
                .await
                .map_err(error::map_store_error)?;
        }
        let current_rev = self.store.current_revision().get();
        let floor = self.effective_compact_rev();
        let target = if req.revision > 0 {
            let target = req.revision.cast_unsigned();
            if target > current_rev {
                return Err(error::future_rev());
            }
            if target < floor && target < current_rev {
                return Err(error::compacted());
            }
            target
        } else {
            current_rev
        };
        let base = floor.min(target);
        let hash = self.hash_retained_history(base, target).await?;
        let header_rev = self.store.current_revision().get().max(target);
        Ok(HashKvResponse {
            header: Some(self.header(header_rev)),
            hash,
            compact_revision: base.cast_signed(),
            hash_revision: target.cast_signed(),
        })
    }

    /// Framed hash of the state at `base` plus every record in `(base, target]`.
    async fn hash_retained_history(&self, base: u64, target: u64) -> ShimResult<u32> {
        let mut h = FramedHash::new();
        h.u64(base);
        h.u64(target);
        let page = self
            .store
            .list_page(b"", None, 0, Some(Revision(base)))
            .await
            .map_err(error::map_store_error)?;
        for e in &page.entries {
            h.live(e);
        }
        if target <= base {
            return Ok(h.finish());
        }
        // `(base, target]` replays from the store's retained history (never counted
        // against the live queue); everything up to `target <= head` is ready now.
        let mut cursor = self
            .store
            .subscribe(b"", Revision(base))
            .map_err(error::map_store_error)?;
        let mut last = base;
        loop {
            let ev = match cursor.try_next() {
                Ok(Some(ev)) => ev,
                Ok(None) => break,
                Err(e) => return Err(error::map_store_error(e)),
            };
            let rev = ev.rev().get();
            if rev > target {
                break;
            }
            match ev {
                WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                    h.live(&entry);
                }
                WatchEvent::Deleted { prev, rev } => h.tombstone(rev.get(), &prev.key),
                WatchEvent::Bookmark { .. } => continue,
            }
            last = rev;
        }
        if last != target {
            // Every revision in `(base, target]` is a mutation: missing any of them
            // means the retained history is incomplete — never hash a partial view.
            return Err(Box::new(Status::unavailable(format!(
                "etcdserver: HashKV history incomplete: replayed up to {last}, target {target}"
            ))));
        }
        Ok(h.finish())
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
        let members = match &self.cluster {
            Some(c) => c.members(),
            None => vec![Member {
                id: self.config.member_id,
                name: self.config.member_name.clone(),
                peer_urls: self.config.advertise_peer_urls.clone(),
                client_urls: self.config.advertise_client_urls.clone(),
                is_learner: false,
            }],
        };
        Ok(MemberListResponse {
            header: Some(self.current_header()),
            members,
        })
    }
}

enum LocalWriteErr {
    NotLeader,
    Status(Box<Status>),
}

impl LocalWriteErr {
    fn from_store(err: StoreError) -> Self {
        if EtcdBackend::<rk_mvcc_cacher::MvccCacher>::is_not_leader_err(&err) {
            Self::NotLeader
        } else {
            Self::Status(error::map_store_error(err))
        }
    }
}

/// Merge a `Txn`'s staged overlay into a base range read.
///
/// `base` holds the store's in-range entries in strictly ascending key order (the
/// [`rk_store_api::ListPage::entries`] contract, or at most one entry from a point
/// `get`), and `ov` iterates in ascending key order, so one linear merge yields the
/// same result as collecting `base` into an ordered map and applying the overlay to
/// it, without the per-element map inserts. An in-range staged put (`Some`) replaces
/// or adds the same-key entry (its value cleared when `keys_only` is materialized);
/// a staged delete (`None`) drops it; out-of-range overlay keys are ignored.
///
/// Returns the merged entries in ascending key order (empty when `count_only`;
/// truncated to `limit` when `truncate_early`) and the merged count, which is taken
/// before truncation.
fn merge_staged_overlay(
    base: Vec<KeyValue>,
    ov: &BTreeMap<Bytes, Option<KeyValue>>,
    range: &KeyRange,
    opts: RangeScanOpts,
) -> (Vec<KeyValue>, i64) {
    let mut out = Vec::with_capacity(base.len().saturating_add(ov.len()));
    let mut base = base.into_iter().peekable();
    for (k, staged) in ov {
        if !range.matches(k) {
            continue;
        }
        while let Some(kv) = base.next_if(|kv| kv.key < *k) {
            out.push(kv);
        }
        // The staged put replaces, or the staged delete removes, the same-key base entry.
        drop(base.next_if(|kv| kv.key == *k));
        if let Some(kv) = staged {
            let mut kv = kv.clone();
            if opts.materialize_keys_only {
                kv.value.clear();
            }
            out.push(kv);
        }
    }
    out.extend(base);
    let total = i64::try_from(out.len()).unwrap_or(i64::MAX);
    if opts.count_only {
        return (Vec::new(), total);
    }
    if opts.truncate_early && out.len() > opts.limit {
        out.truncate(opts.limit);
    }
    (out, total)
}

fn finalize_range_kvs(
    kvs: &mut Vec<KeyValue>,
    req: &RangeRequest,
    count: i64,
    limit: usize,
    has_rev_filter: bool,
    needs_sort: bool,
    materialize_keys_only: bool,
) -> ShimResult<bool> {
    filter_by_revisions(
        kvs,
        req.min_mod_revision,
        req.max_mod_revision,
        req.min_create_revision,
        req.max_create_revision,
    );

    if needs_sort {
        sort_kvs(kvs, req.sort_order, req.sort_target)?;
    }

    let more = if req.limit > 0 {
        if has_rev_filter {
            if kvs.len() > limit {
                kvs.truncate(limit);
                true
            } else {
                false
            }
        } else if count > req.limit {
            if kvs.len() > limit {
                kvs.truncate(limit);
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    if req.keys_only && !materialize_keys_only {
        for kv in kvs {
            kv.value.clear();
        }
    }
    Ok(more)
}

fn validate_txn_static(
    req: &EtcdTxnRequest,
    max_ops: usize,
    inherited: &BranchWrites,
) -> ShimResult<BranchWrites> {
    let opc = req
        .compare
        .len()
        .max(req.success.len())
        .max(req.failure.len());
    if opc > max_ops {
        return Err(error::too_many_ops());
    }
    let child_budget = max_ops - opc;

    for cmp in &req.compare {
        let _ = KeyRange::classify(&cmp.key, &cmp.range_end)?;
        if etcdserverpb::compare::CompareResult::try_from(cmp.result).is_err() {
            return Err(Box::new(Status::invalid_argument(
                "etcdserver: invalid compare result",
            )));
        }
        if etcdserverpb::compare::CompareTarget::try_from(cmp.target).is_err() {
            return Err(Box::new(Status::invalid_argument(
                "etcdserver: invalid compare target",
            )));
        }
    }

    // Validate `success` and `failure` independently against `inherited`
    // (mutually exclusive branches may write the same key), then return the
    // union of both branches' writes to the enclosing branch so sibling nested
    // transactions cannot conflict on any key (matching stock etcd v3.7.3
    // `server/etcdserver/api/v3rpc/key.go:240-279`).
    let mut combined = validate_branch_static(&req.success, child_budget, inherited)?;
    let failure_writes = validate_branch_static(&req.failure, child_budget, inherited)?;
    combined.extend_owned(failure_writes);
    Ok(combined)
}

fn validate_branch_static(
    ops: &[etcdserverpb::RequestOp],
    child_budget: usize,
    inherited: &BranchWrites,
) -> ShimResult<BranchWrites> {
    let mut writes = inherited.clone();
    let mut local = BranchWrites::default();
    // First pass: validate all direct ops in this branch and collect all direct writes.
    for op in ops {
        match &op.request {
            Some(etcdserverpb::request_op::Request::RequestRange(r)) => {
                let _ = KeyRange::classify(&r.key, &r.range_end)?;
                if etcdserverpb::range_request::SortOrder::try_from(r.sort_order).is_err() {
                    return Err(error::invalid_sort_option());
                }
                if etcdserverpb::range_request::SortTarget::try_from(r.sort_target).is_err() {
                    return Err(error::invalid_sort_option());
                }
            }
            Some(etcdserverpb::request_op::Request::RequestPut(p)) => {
                validate_put_request(p)?;
                let key = Bytes::copy_from_slice(&p.key);
                if !writes.put_keys.insert(key.clone()) {
                    return Err(error::duplicate_key());
                }
                if writes.del_ranges.iter().any(|r| r.matches(&key)) {
                    return Err(error::duplicate_key());
                }
                local.put_keys.insert(key);
            }
            Some(etcdserverpb::request_op::Request::RequestDeleteRange(d)) => {
                let range = KeyRange::classify(&d.key, &d.range_end)?;
                if writes.put_keys.iter().any(|k| range.matches(k)) {
                    return Err(error::duplicate_key());
                }
                writes.del_ranges.push(range.clone());
                local.del_ranges.push(range);
            }
            Some(etcdserverpb::request_op::Request::RequestTxn(_)) => {}
            None => {
                return Err(error::key_not_found());
            }
        }
    }
    // Second pass: recursively validate nested TxnRequests independently against
    // `child_budget = max_ops - opc` (matching stock etcd `checkRequestTxn`) and
    // merge each nested txn's unioned write keys back into `writes` so sibling
    // nested transactions are checked against one another as well as enclosing ops.
    for op in ops {
        if let Some(etcdserverpb::request_op::Request::RequestTxn(nested)) = &op.request {
            let child_writes = validate_txn_static(nested, child_budget, &writes)?;
            writes.extend_from(&child_writes);
            local.extend_owned(child_writes);
        }
    }
    Ok(local)
}

/// `true` when any `Put` in either branch (recursively) attaches a lease.
fn txn_attaches_lease(req: &EtcdTxnRequest) -> bool {
    req.success
        .iter()
        .chain(&req.failure)
        .any(|op| match &op.request {
            Some(etcdserverpb::request_op::Request::RequestPut(p)) => p.lease != 0,
            Some(etcdserverpb::request_op::Request::RequestTxn(nested)) => {
                txn_attaches_lease(nested)
            }
            _ => false,
        })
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
        (Some(TargetUnion::Version(v)), CompareTarget::Version)
        | (Some(TargetUnion::CreateRevision(v)), CompareTarget::Create)
        | (Some(TargetUnion::ModRevision(v)), CompareTarget::Mod)
        | (Some(TargetUnion::Lease(v)), CompareTarget::Lease) => *v,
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

/// Deterministic, unambiguously framed FNV-1a 32-bit hasher for `Hash` / `HashKV`.
///
/// Every record is `tag, revision, len(key), key, ...` with fixed-width integers and
/// length-prefixed byte strings, so no two distinct record sequences feed the same
/// byte stream (e.g. key `a` + value `bc` vs key `ab` + value `c`).
#[derive(Clone, Copy, Debug)]
pub struct FramedHash(u32);

impl Default for FramedHash {
    fn default() -> Self {
        Self::new()
    }
}

impl FramedHash {
    const LIVE: u8 = b'P';
    const TOMBSTONE: u8 = b'D';

    /// Empty hash state.
    #[must_use]
    pub const fn new() -> Self {
        Self(0x811c_9dc5)
    }

    fn raw(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u32::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0193);
        }
    }

    /// Feed a fixed-width integer.
    pub fn u64(&mut self, v: u64) {
        self.raw(&v.to_le_bytes());
    }

    /// Feed a length-prefixed byte string.
    pub fn field(&mut self, bytes: &[u8]) {
        self.u64(bytes.len() as u64);
        self.raw(bytes);
    }

    /// Feed a put record (a key's version at `entry.mod_rev`).
    pub fn live(&mut self, entry: &KvEntry) {
        self.raw(&[Self::LIVE]);
        self.u64(entry.mod_rev.get());
        self.field(&entry.key);
        self.u64(entry.create_rev.get());
        self.u64(entry.version);
        self.field(&entry.value);
    }

    /// Feed a deletion tombstone of `key` at `rev`.
    pub fn tombstone(&mut self, rev: u64, key: &[u8]) {
        self.raw(&[Self::TOMBSTONE]);
        self.u64(rev);
        self.field(key);
    }

    /// The 32-bit digest.
    #[must_use]
    pub const fn finish(self) -> u32 {
        self.0
    }
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn ha_lease_meta_key(id: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(HA_LEASE_META_PREFIX.len() + 16);
    k.extend_from_slice(HA_LEASE_META_PREFIX);
    k.extend_from_slice(format!("{id:016x}").as_bytes());
    k
}

fn ha_lease_attach_prefix(id: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(HA_LEASE_KEY_PREFIX.len() + 17);
    k.extend_from_slice(HA_LEASE_KEY_PREFIX);
    k.extend_from_slice(format!("{id:016x}/").as_bytes());
    k
}

fn ha_lease_attach_key(id: i64, user_key: &[u8]) -> Vec<u8> {
    let mut k = ha_lease_attach_prefix(id);
    k.extend_from_slice(user_key);
    k
}

fn encode_ha_lease_meta(granted_ttl: i64, expires_unix_ms: i64) -> Bytes {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&granted_ttl.to_be_bytes());
    buf[8..].copy_from_slice(&expires_unix_ms.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

fn decode_ha_lease_meta(raw: &[u8]) -> Option<(i64, i64)> {
    let first: [u8; 8] = raw.get(..8)?.try_into().ok()?;
    let second: [u8; 8] = raw.get(8..16)?.try_into().ok()?;
    Some((i64::from_be_bytes(first), i64::from_be_bytes(second)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::etcdserverpb::{
        RequestOp, request_op::Request as OpReq, response_op::Response as OpResp,
    };
    use rk_mvcc_cacher::MvccCacher;

    fn put_op(key: &str, value: &str) -> RequestOp {
        RequestOp {
            request: Some(OpReq::RequestPut(PutRequest {
                key: key.as_bytes().to_vec(),
                value: value.as_bytes().to_vec(),
                ..Default::default()
            })),
        }
    }

    fn test_kv(key: &[u8], value: &[u8], rev: i64) -> KeyValue {
        KeyValue {
            key: Bytes::copy_from_slice(key),
            create_revision: rev,
            mod_revision: rev,
            version: 1,
            value: Bytes::copy_from_slice(value),
            lease: 0,
        }
    }

    /// Reference: the pre-merge implementation, which collected `base` into a
    /// `BTreeMap` keyed by key and applied the overlay to it.
    fn reference_btreemap_merge(
        base: Vec<KeyValue>,
        ov: &BTreeMap<Bytes, Option<KeyValue>>,
        range: &KeyRange,
        opts: RangeScanOpts,
    ) -> (Vec<KeyValue>, i64) {
        let mut merged: BTreeMap<Bytes, KeyValue> =
            base.into_iter().map(|kv| (kv.key.clone(), kv)).collect();
        for (k, staged) in ov {
            if !range.matches(k) {
                continue;
            }
            match staged {
                Some(kv) => {
                    let mut kv = kv.clone();
                    if opts.materialize_keys_only {
                        kv.value.clear();
                    }
                    merged.insert(k.clone(), kv);
                }
                None => {
                    merged.remove(k);
                }
            }
        }
        let total = i64::try_from(merged.len()).unwrap_or(i64::MAX);
        if opts.count_only {
            return (Vec::new(), total);
        }
        let mut v: Vec<KeyValue> = merged.into_values().collect();
        if opts.truncate_early && v.len() > opts.limit {
            v.truncate(opts.limit);
        }
        (v, total)
    }

    /// `merge_staged_overlay` equals the `BTreeMap` reference for every range
    /// form, random base subsets (sorted, in range) and random overlays of puts
    /// and deletes (in and out of range), across every `RangeScanOpts` shape.
    #[test]
    fn overlay_merge_matches_btreemap_reference() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let universe: Vec<Vec<u8>> = ["a", "b", "c"]
            .iter()
            .flat_map(|p| (0..10).map(move |i| format!("/{p}/{i:02}").into_bytes()))
            .collect();
        let ranges: [(&[u8], &[u8]); 6] = [
            (&b"/a/03"[..], &b""[..]),
            (&b"/a/"[..], &b"/a0"[..]),
            (&b"\0"[..], &b"\0"[..]),
            (&b"/b/05"[..], &b"\0"[..]),
            (&b"/a/05"[..], &b"/b/03"[..]),
            (&b"/c/"[..], &b"/b/"[..]),
        ];
        let limits = [usize::MAX, 0, 1, 3];
        let opts_grid: Vec<RangeScanOpts> = (0..32usize)
            .map(|bits| RangeScanOpts {
                count_only: bits & 1 != 0,
                materialize_keys_only: bits & 2 != 0,
                truncate_early: bits & 4 != 0,
                limit: limits[bits >> 3],
            })
            .collect();
        let mut cases = 0usize;
        for (key, end) in ranges {
            let range = KeyRange::classify(key, end).unwrap();
            for round in 0..64u32 {
                let base: Vec<KeyValue> = universe
                    .iter()
                    .filter(|k| next() % 2 == 0 && range.matches(k))
                    .map(|k| test_kv(k, b"base", 2))
                    .collect();
                let mut ov: BTreeMap<Bytes, Option<KeyValue>> = BTreeMap::new();
                let staged_value = format!("ov{round}");
                for k in &universe {
                    match next() % 4 {
                        0 => {
                            ov.insert(
                                Bytes::copy_from_slice(k),
                                Some(test_kv(k, staged_value.as_bytes(), 9)),
                            );
                        }
                        1 => {
                            ov.insert(Bytes::copy_from_slice(k), None);
                        }
                        _ => {}
                    }
                }
                for (i, opts) in opts_grid.iter().enumerate() {
                    let got = merge_staged_overlay(base.clone(), &ov, &range, *opts);
                    let want = reference_btreemap_merge(base.clone(), &ov, &range, *opts);
                    assert_eq!(got, want, "range {range:?} round {round} opts #{i}");
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 6 * 64 * 32);
    }

    /// Probe: temporary ordered-map operations made by one `Txn` `Range` over a
    /// 64-key prefix after staging an overwrite, a new key and a delete.
    #[tokio::test]
    async fn probe_overlay_range_map_ops() {
        let backend = EtcdBackend::new(Arc::new(MvccCacher::new()), ShimConfig::default());
        for i in 0..64u32 {
            backend
                .put(PutRequest {
                    key: format!("/ov/k{i:03}").into_bytes(),
                    value: b"base".to_vec(),
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        let before = OVERLAY_MAP_OPS.with(std::cell::Cell::get);
        let resp = backend
            .txn(EtcdTxnRequest {
                compare: Vec::new(),
                success: vec![
                    put_op("/ov/k010", "staged"),
                    put_op("/ov/k999", "new"),
                    RequestOp {
                        request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                            key: b"/ov/k020".to_vec(),
                            ..Default::default()
                        })),
                    },
                    RequestOp {
                        request: Some(OpReq::RequestRange(RangeRequest {
                            key: b"/ov/".to_vec(),
                            range_end: b"/ov0".to_vec(),
                            ..Default::default()
                        })),
                    },
                ],
                failure: Vec::new(),
            })
            .await
            .unwrap();
        let n = OVERLAY_MAP_OPS.with(std::cell::Cell::get) - before;

        let Some(OpResp::ResponseRange(range)) =
            resp.responses.get(3).and_then(|r| r.response.as_ref())
        else {
            panic!("expected a range response: {resp:?}");
        };
        assert_eq!(range.count, 64);
        assert_eq!(range.kvs.len(), 64);
        assert!(range.kvs.windows(2).all(|w| w[0].key < w[1].key));
        assert!(range.kvs.iter().all(|kv| kv.key != b"/ov/k020"[..]));
        assert!(range.kvs.iter().any(|kv| kv.key == b"/ov/k999"[..]));
        assert!(
            range
                .kvs
                .iter()
                .any(|kv| kv.key == b"/ov/k010"[..] && kv.value == b"staged"[..])
        );

        const OVERLAY_MAP_OPS_BUDGET: usize = 0;
        assert_eq!(n, OVERLAY_MAP_OPS_BUDGET, "OVERLAY_MAP_OPS measured {n}");
    }
}
