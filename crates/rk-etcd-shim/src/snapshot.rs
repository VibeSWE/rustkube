//! `/etcdserverpb.Maintenance/Snapshot` encoder and server-streaming response.
//!
//! Captures a point-in-time view of the store (via linearizable
//! [`rk_raft_store::ha::HaRaftStore::capture_with`] in HA mode, or a consistent
//! `list_page` + lease lookup under the backend's `rw_lock` read guard in
//! single-node/in-memory mode), encodes it into a raw etcd v3 bbolt database (pages
//! `0..pgid`, **without** the trailing 32-byte SHA-256, which `etcdctl snapshot save`
//! computes and appends itself) using the shared
//! [`rk_raft_store_snapshot::etcd_bolt::write_etcd_snapshot_db`] writer, and streams it
//! in 32 KiB chunks with exact `remaining_bytes`.

use std::collections::BTreeSet;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::Stream;
use rk_raft_store::ha::ReadConsistency;
use rk_raft_store_snapshot::etcd_bolt::{ExportKv, ExportLease, write_etcd_snapshot_db};
use rk_store_api::KvStore;
use tokio::sync::watch;
use tonic::Status;

use crate::backend::EtcdBackend;
use crate::error::ShimResult;
use crate::lease::LeaseManager;
use crate::proto::etcdserverpb::{ResponseHeader, SnapshotResponse};
use crate::revision::to_etcd;

/// Chunk size matching upstream `etcd/server/etcdserver/api/v3rpc/maintenance.go` (32 KiB).
pub const SNAPSHOT_CHUNK_BYTES: usize = 32 * 1024;

/// Collects active positive leases and builds a lookup set of valid IDs.
pub(crate) fn collect_leases(mgr: &LeaseManager) -> (Vec<ExportLease>, BTreeSet<i64>) {
    let ids = mgr.list_ids();
    let mut leases = Vec::with_capacity(ids.len());
    let mut valid = BTreeSet::new();
    for id in ids {
        if id <= 0 {
            continue;
        }
        if let Some((_rem, granted, _)) = mgr.time_to_live(id, false) {
            if granted > 0 {
                leases.push(ExportLease {
                    id,
                    ttl_secs: granted,
                });
                valid.insert(id);
            }
        }
    }
    (leases, valid)
}

/// Converts a raw HA capture into sorted-ready etcd v3 export entries (non-generic).
fn entries_from_ha_capture(
    cap: &rk_raft_store::ha::HaCapture,
) -> (Vec<ExportKv>, Vec<ExportLease>, u64, u64) {
    let head = to_etcd(cap.capture.snapshot.revision()).get().max(1);
    let compact = if cap.capture.compacted_rev.get() == 0 {
        0
    } else {
        to_etcd(cap.capture.compacted_rev).get().min(head)
    };
    let mut kvs = Vec::with_capacity(cap.capture.snapshot.len());
    for entry in cap.capture.snapshot.iter_prefix(b"") {
        let create_rev = to_etcd(entry.create_rev).get().max(1);
        let mod_rev = to_etcd(entry.mod_rev).get().max(create_rev);
        kvs.push(ExportKv {
            key: entry.key.to_vec(),
            value: entry.value.to_vec(),
            create_rev: create_rev.min(head),
            mod_rev: mod_rev.min(head),
            version: entry.version.max(1),
            lease: 0,
        });
    }
    (kvs, Vec::new(), head, compact)
}

/// Looks up active lease IDs for each entry in `entries`.
pub(crate) fn collect_entry_leases(
    mgr: &LeaseManager,
    entries: &[rk_store_api::KvEntry],
) -> Vec<i64> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        out.push(mgr.lease_for_key(&e.key));
    }
    out
}

/// Converts a single-node/in-memory `ListPage` + paired lease IDs into etcd v3 export
/// entries **after** the backend read lock has been dropped.
pub(crate) fn entries_from_page(
    entries: &[rk_store_api::KvEntry],
    entry_leases: &[i64],
    valid: &BTreeSet<i64>,
    head: u64,
) -> Vec<ExportKv> {
    let mut kvs = Vec::with_capacity(entries.len());
    for (entry, &l) in entries.iter().zip(entry_leases.iter()) {
        let cr = entry.create_rev.get().clamp(1, head);
        let mr = entry.mod_rev.get().clamp(cr, head);
        kvs.push(ExportKv {
            key: entry.key.to_vec(),
            value: entry.value.to_vec(),
            create_rev: cr,
            mod_rev: mr,
            version: entry.version.max(1),
            lease: if valid.contains(&l) { l } else { 0 },
        });
    }
    kvs
}

/// Encodes `kvs` into raw bbolt DB bytes on a blocking thread (non-generic).
async fn encode_bbolt_async(
    kvs: Vec<ExportKv>,
    leases: Vec<ExportLease>,
    head_rev: u64,
    compacted_rev: u64,
) -> ShimResult<Bytes> {
    tokio::task::spawn_blocking(move || {
        write_etcd_snapshot_db(&kvs, &leases, head_rev, compacted_rev)
            .map(|(bytes, _stats)| Bytes::from(bytes))
    })
    .await
    .map_err(|e| {
        Box::new(Status::internal(format!(
            "etcdserver: snapshot encoder task failed: {e}"
        )))
    })?
    .map_err(|e| Box::new(Status::internal(format!("etcdserver: {e}"))))
}

/// Captures a linearizable point-in-time etcd v3 snapshot (raw bbolt DB bytes) from
/// `backend`.
pub(crate) async fn capture_snapshot_db<S: KvStore>(
    backend: &EtcdBackend<S>,
) -> ShimResult<(ResponseHeader, Bytes)> {
    let (kvs, leases, head_rev, compacted_rev) = if let Some(cluster) = backend.cluster_hook() {
        let cap = cluster
            .store()
            .capture_with(ReadConsistency::Linearizable)
            .await
            .map_err(|e| {
                Box::new(Status::unavailable(format!(
                    "etcdserver: snapshot capture failed: {e}"
                )))
            })?;
        entries_from_ha_capture(&cap)
    } else {
        backend.snapshot_export_entries().await?
    };
    let header = backend.header(head_rev);
    let db = encode_bbolt_async(kvs, leases, head_rev, compacted_rev).await?;
    Ok((header, db))
}

/// Zero-copy server-streaming response yielding 32 KiB chunks of the raw bbolt DB.
#[derive(Debug)]
pub struct SnapshotResponseStream {
    header: Option<ResponseHeader>,
    data: Bytes,
    offset: usize,
    shutdown: watch::Receiver<bool>,
}

impl SnapshotResponseStream {
    /// Creates a new stream over raw bbolt database `data`.
    pub fn new(header: ResponseHeader, data: Bytes, shutdown: watch::Receiver<bool>) -> Self {
        Self {
            header: Some(header),
            data,
            offset: 0,
            shutdown,
        }
    }
}

impl Stream for SnapshotResponseStream {
    type Item = Result<SnapshotResponse, Status>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let total = this.data.len();
        if this.offset >= total {
            return Poll::Ready(None);
        }
        if *this.shutdown.borrow() {
            this.offset = total;
            return Poll::Ready(Some(Err(Status::unavailable(
                "etcdserver: server is shutting down",
            ))));
        }
        let end = this.offset.saturating_add(SNAPSHOT_CHUNK_BYTES).min(total);
        // PERF-ALLOW(bytes-slice-retention): transient 32 KiB chunk flushed immediately by tonic; `self.data` is dropped at EOF.
        let blob = this.data.slice(this.offset..end);
        this.offset = end;
        let remaining_bytes = u64::try_from(total.saturating_sub(end)).unwrap_or(0);
        Poll::Ready(Some(Ok(SnapshotResponse {
            header: this.header.take(),
            remaining_bytes,
            blob,
        })))
    }
}
