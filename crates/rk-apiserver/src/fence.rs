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
//! **Expiry with an unchanged Lease revision.** The `mod_rev` check alone
//! cannot see a term that simply EXPIRED (no other holder wrote the Lease, so
//! its revision is unchanged). The fence therefore also carries the term's
//! [`FenceLiveness`] probe (the holder's monotonic deadline + revoked flag),
//! re-checked immediately before EVERY fenced `batch_txn` (the first attempt
//! and every CAS / CRD-race retry, see [`StorageFence::ensure_live`]) and
//! again when a fenced batch fails a precondition: an expired or revoked
//! term is `409 Conflict` with zero mutations even though `mod_rev` still
//! matches.
//!
//! A batch already handed to the replicated store before the deadline cannot
//! be recalled: Raft has no deterministic commit-time clock (an entry's
//! apply sees only its own term/index, never the term that committed it), so
//! no replica can reject it at apply time without diverging from replicas
//! that applied it earlier. It is still safe: the `ModRevision(lease)` check
//! is evaluated in the entry's log position, so such a write is serialized
//! strictly BEFORE any successor's Lease acquisition (that CAS advances the
//! Lease revision, and every later fenced entry of the old term aborts) —
//! exactly the client-go / etcd fencing-token guarantee. The HA store's
//! `check_quorum` step-down (1 s) and proposal timeout bound how long a
//! proposal can sit uncommitted; the pre-batch probe bounds everything the
//! apiserver itself still controls.
//!
//! The fence is task-scoped (`tokio::task_local!`): the in-process
//! `LoopbackClient` runs the pipeline inline on the caller's task, so the
//! scope reaches every pipeline write; the pipeline builds each fenced request
//! on that task before any internal hand-off.

use core::fmt;
use core::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use rk_api_meta::GroupResource;
use rk_store_api::{BatchOp, ExpectRev, Revision};

use crate::error::ApiError;

/// Live-term probe carried by a [`StorageFence`]: `Err(reason)` once the
/// leadership term behind the fence is revoked or its monotonic deadline has
/// passed (even when the Lease revision is unchanged).
pub trait FenceLiveness: Send + Sync + 'static {
    /// `Ok(())` while the term is still active.
    ///
    /// # Errors
    ///
    /// Why the term is no longer live (expired or revoked).
    fn check_live(&self) -> Result<(), String>;

    /// Returns the active term's current Lease `mod_rev` when this term is
    /// still live and has observed a newer self-renewal revision.
    fn current_mod_rev(&self) -> Option<Revision> {
        None
    }
}

/// Leader-election fence: the guarded write commits only while the Lease at
/// storage key `key` still has `metadata.resourceVersion` (`mod_rev`) equal
/// to `mod_rev` AND (when set) the term's [`FenceLiveness`] probe passes
/// right before the store batch is issued.
#[derive(Clone)]
pub struct StorageFence {
    /// Storage key of the fencing `Lease` (e.g.
    /// `/registry/leases/kube-system/kube-controller-manager`).
    pub key: Bytes,
    /// The Lease `mod_rev` observed by the active leadership term.
    pub mod_rev: Revision,
    /// The term's monotonic-deadline / revocation probe (`None`: revision
    /// fence only).
    live: Option<Arc<dyn FenceLiveness>>,
}

const _: () = assert!(core::mem::size_of::<StorageFence>() <= 64);

impl fmt::Debug for StorageFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageFence")
            .field("key", &String::from_utf8_lossy(&self.key))
            .field("mod_rev", &self.mod_rev)
            .field("liveness", &self.live.is_some())
            .finish()
    }
}

impl PartialEq for StorageFence {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
            && self.mod_rev == other.mod_rev
            && match (&self.live, &other.live) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for StorageFence {}

impl StorageFence {
    /// A fence on `key` at `mod_rev`.
    #[must_use]
    pub fn new(key: impl Into<Bytes>, mod_rev: Revision) -> Self {
        Self {
            key: key.into(),
            mod_rev,
            live: None,
        }
    }

    /// Also gates every fenced store batch on `live` (the term's monotonic
    /// deadline / revoked flag).
    #[must_use]
    pub fn with_liveness(mut self, live: Arc<dyn FenceLiveness>) -> Self {
        self.live = Some(live);
        self
    }

    /// The compare-only batch op enforcing this fence.
    #[must_use]
    pub fn check_op(&self) -> BatchOp {
        BatchOp::check(self.key.clone(), ExpectRev::Exact(self.mod_rev))
    }

    /// Runs the term's liveness probe (always `Ok` without one).
    ///
    /// # Errors
    ///
    /// The probe's reason once the term expired or was revoked, regardless
    /// of the Lease revision.
    pub fn live(&self) -> Result<(), String> {
        match &self.live {
            Some(l) => l.check_live(),
            None => Ok(()),
        }
    }

    /// Returns `true` when this fence carries a [`FenceLiveness`] probe.
    #[must_use]
    pub fn has_liveness(&self) -> bool {
        self.live.is_some()
    }

    /// Advances `self.mod_rev` if the live-term probe reports a strictly newer
    /// Lease revision (meaning this same live term self-renewed). Returns
    /// `true` when `self.mod_rev` was updated.
    pub fn refresh(&mut self) -> bool {
        if let Some(newer) = self.live.as_ref().and_then(|l| l.current_mod_rev()) {
            if newer > self.mod_rev {
                self.mod_rev = newer;
                return true;
            }
        }
        false
    }

    /// Re-checks the term immediately before a fenced store batch: `409
    /// Conflict` (nothing proposed) once the term expired or was revoked.
    pub(crate) fn ensure_live(&self, qr: GroupResource<'_>, name: &str) -> Result<(), ApiError> {
        self.live().map_err(|why| fence_expired(qr, name, &why))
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

/// `409 Conflict` for a fenced write refused because the term expired or was
/// revoked (the Lease revision may be unchanged).
#[cold]
#[inline(never)]
#[must_use]
pub(crate) fn fence_expired(qr: GroupResource<'_>, name: &str, why: &str) -> ApiError {
    ApiError::conflict(
        qr,
        name,
        &format!(
            "leader election Lease fence lost: the fencing term is no longer live ({why}); the mutation was not proposed to the store"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct FakeLiveness {
        live: AtomicBool,
        rev: AtomicU64,
    }

    impl FenceLiveness for FakeLiveness {
        fn check_live(&self) -> Result<(), String> {
            if self.live.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("revoked".to_owned())
            }
        }

        fn current_mod_rev(&self) -> Option<Revision> {
            self.live
                .load(Ordering::SeqCst)
                .then(|| Revision(self.rev.load(Ordering::SeqCst)))
        }
    }

    #[test]
    fn refresh_advances_only_on_strictly_newer_live_revision() {
        let probe = Arc::new(FakeLiveness {
            live: AtomicBool::new(true),
            rev: AtomicU64::new(10),
        });
        let mut fence =
            StorageFence::new(Bytes::from_static(b"/registry/leases/ns/l"), Revision(10))
                .with_liveness(Arc::clone(&probe) as Arc<dyn FenceLiveness>);
        assert!(fence.has_liveness());
        assert!(!fence.refresh());
        assert_eq!(fence.mod_rev, Revision(10));

        // Older revision is ignored.
        probe.rev.store(9, Ordering::SeqCst);
        assert!(!fence.refresh());
        assert_eq!(fence.mod_rev, Revision(10));

        // Strictly newer revision from same live term refreshes.
        probe.rev.store(11, Ordering::SeqCst);
        assert!(fence.refresh());
        assert_eq!(fence.mod_rev, Revision(11));

        // Revoked term never refreshes.
        probe.live.store(false, Ordering::SeqCst);
        probe.rev.store(12, Ordering::SeqCst);
        assert!(!fence.refresh());
        assert_eq!(fence.mod_rev, Revision(11));

        // Fence without liveness never refreshes.
        let mut bare =
            StorageFence::new(Bytes::from_static(b"/registry/leases/ns/l"), Revision(10));
        assert!(!bare.has_liveness());
        assert!(!bare.refresh());
    }
}
