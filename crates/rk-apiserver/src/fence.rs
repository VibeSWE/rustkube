//! Storage-level leader-election fencing for in-process writers.
//!
//! A Lease-fenced controller (HA `kube-controller-manager` / `kube-scheduler`)
//! runs every mutation inside [`with_storage_fence`]. Every store write the
//! [`crate::ApiPipeline`] issues while that scope is active (create, update,
//! patch, delete, `status`, `binding`, custom resources) is committed as ONE
//! atomic `batch_txn` that ALSO carries a compare-only
//! [`BatchOp::check`]`(fence.key, ExpectRev::Exact(fence.mod_rev))`: the
//! replicated store evaluates `ModRevision(lease_key) == lease_mod_rev` in the
//! SAME Raft log entry as the mutation. A Lease renewed by another holder (or
//! taken over) between dispatch and commit therefore aborts the whole batch
//! with zero mutations, surfaced as HTTP `409 Conflict`.
//!
//! The fence is task-scoped (`tokio::task_local!`): the in-process
//! `LoopbackClient` runs the pipeline inline on the caller's task, so the
//! scope reaches every pipeline write; the pipeline builds each fenced request
//! on that task before any internal hand-off.

use core::future::Future;

use bytes::Bytes;
use rk_api_meta::GroupResource;
use rk_store_api::{BatchOp, ExpectRev, Revision};

use crate::error::ApiError;

/// Leader-election fence: the guarded write commits only while the Lease at
/// storage key `key` still has `metadata.resourceVersion` (`mod_rev`) equal
/// to `mod_rev`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageFence {
    /// Storage key of the fencing `Lease` (e.g.
    /// `/registry/leases/kube-system/kube-controller-manager`).
    pub key: Bytes,
    /// The Lease `mod_rev` observed by the active leadership term.
    pub mod_rev: Revision,
}

const _: () = assert!(core::mem::size_of::<StorageFence>() <= 64);

impl StorageFence {
    /// A fence on `key` at `mod_rev`.
    #[must_use]
    pub fn new(key: impl Into<Bytes>, mod_rev: Revision) -> Self {
        Self {
            key: key.into(),
            mod_rev,
        }
    }

    /// The compare-only batch op enforcing this fence.
    #[must_use]
    pub fn check_op(&self) -> BatchOp {
        BatchOp::check(self.key.clone(), ExpectRev::Exact(self.mod_rev))
    }
}

tokio::task_local! {
    static STORAGE_FENCE: StorageFence;
}

/// Runs `fut` with `fence` applied to every pipeline store write it issues on
/// this task (see the module docs).
pub async fn with_storage_fence<F: Future>(fence: StorageFence, fut: F) -> F::Output {
    STORAGE_FENCE.scope(fence, fut).await
}

/// The storage fence active on the current task, if any.
#[must_use]
pub fn current_storage_fence() -> Option<StorageFence> {
    STORAGE_FENCE.try_with(Clone::clone).ok()
}

/// `409 Conflict` for a write aborted by a lost [`StorageFence`].
#[cold]
#[inline(never)]
#[must_use]
pub(crate) fn fence_conflict(qr: GroupResource<'_>, name: &str) -> ApiError {
    ApiError::conflict(
        qr,
        name,
        "leader election Lease fence lost: the fencing Lease changed after this write was dispatched; the store aborted the mutation atomically",
    )
}
