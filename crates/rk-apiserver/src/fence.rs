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
use rk_store_api::{BatchOp, ExpectRev, KvStore, Revision, WriteOp};

use crate::error::{ApiError, ApiResult};
use crate::pipeline::{ApiPipeline, StorageCommit};
use crate::registry::ResourceDef;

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

    /// Returns the active term's latest committed Lease `mod_rev` while the
    /// term is still live, or `Ok(None)` when the probe does not track a
    /// live revision.
    ///
    /// Callers use this strictly to detect a **same-term** Lease self-renewal
    /// (same `uid`, `holderIdentity`, `leaseTransitions`, and `acquireTime`)
    /// after an atomic fence check aborted a write; a takeover, release, or
    /// reacquisition of a new term MUST NOT return a newer revision here.
    ///
    /// # Errors
    ///
    /// Why the term is no longer live (expired or revoked).
    fn current_mod_rev(&self) -> Result<Option<Revision>, String> {
        self.check_live()?;
        Ok(None)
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

    /// Re-checks the term immediately before a fenced store batch: `409
    /// Conflict` (nothing proposed) once the term expired or was revoked.
    pub(crate) fn ensure_live(&self, qr: GroupResource<'_>, name: &str) -> Result<(), ApiError> {
        self.live().map_err(|why| fence_expired(qr, name, &why))
    }

    /// Advances `self.mod_rev` when the underlying leadership term is still
    /// live and has already extended itself to a strictly newer Lease revision
    /// (a same-term self-renewal). Returns `Ok(true)` only when refreshed.
    pub(crate) async fn refresh_if_self_renewed(
        &mut self,
        qr: GroupResource<'_>,
        name: &str,
    ) -> Result<bool, ApiError> {
        if self.try_advance_mod_rev(qr, name)? {
            return Ok(true);
        }
        // A same-term renewal may have committed in the store on this tick
        // right before the elector task was polled to advance its `LeaseTerm`
        // revision; yield once before surfacing `409 Conflict`.
        tokio::task::yield_now().await;
        self.try_advance_mod_rev(qr, name)
    }

    fn try_advance_mod_rev(&mut self, qr: GroupResource<'_>, name: &str) -> Result<bool, ApiError> {
        let Some(live) = &self.live else {
            return Ok(false);
        };
        match live
            .current_mod_rev()
            .map_err(|why| fence_expired(qr, name, &why))?
        {
            Some(rev) if rev.get() > self.mod_rev.get() => {
                self.mod_rev = rev;
                Ok(true)
            }
            _ => Ok(false),
        }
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

/// Maximum number of atomic retries of one fenced write when the **same**
/// active leadership term renews its Lease mid-flight (e.g. during a slow WAL
/// fsync or restart burst). Takeovers, releases, and expiries never retry.
pub(crate) const MAX_FENCE_REFRESHES: usize = 3;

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

impl<S: KvStore> ApiPipeline<S> {
    /// `true` when the Lease behind `fence` no longer has the fenced
    /// `mod_rev` (renewed by another holder, taken over, or deleted).
    pub(crate) async fn fence_lost(&self, fence: &StorageFence) -> ApiResult<bool> {
        let (live, _) = self
            .store
            .get(&fence.key, None)
            .await
            .map_err(|e| ApiError::internal(format!("read leader-election fence: {e}")))?;
        Ok(live.is_none_or(|e| e.mod_rev != fence.mod_rev))
    }

    /// Handles a failed precondition when a [`StorageFence`] is active:
    /// returns `Ok(true)` if the same live term self-renewed (caller retries
    /// with the refreshed fence), `Ok(false)` if the fence still matches (so
    /// the conflict belongs to the target object), or `Err(409)` if the term
    /// expired, was revoked, or was overtaken.
    pub(crate) async fn check_or_refresh_fence(
        &self,
        fence: &mut StorageFence,
        gr_k: GroupResource<'_>,
        name: &str,
        allow_refresh: bool,
    ) -> ApiResult<bool> {
        fence.ensure_live(gr_k, name)?;
        if !self.fence_lost(fence).await? {
            return Ok(false);
        }
        if allow_refresh && fence.refresh_if_self_renewed(gr_k, name).await? {
            return Ok(true);
        }
        Err(fence_conflict(gr_k, name))
    }

    /// The batch body of `ApiPipeline::write_with_def` (optionally fenced),
    /// retrying atomically up to [`MAX_FENCE_REFRESHES`] times when the same
    /// active leadership term renews its Lease mid-flight.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_batch_def(
        &self,
        def: &'static ResourceDef,
        name: &str,
        key: &str,
        expect: ExpectRev,
        op: WriteOp,
        side: &[BatchOp],
        mut fence: Option<StorageFence>,
    ) -> ApiResult<Option<Revision>> {
        let kind = StorageCommit::of_txn(expect, &op);
        let gr_k = GroupResource::new(def.group, def.resource);
        let mut ops = Vec::with_capacity(side.len() + 2);
        ops.push(BatchOp {
            key: Bytes::copy_from_slice(key.as_bytes()),
            op,
            expect,
        });
        ops.extend_from_slice(side);
        if let Some(f) = &fence {
            ops.push(f.check_op());
        }
        let mut refreshes = 0usize;
        loop {
            if let Some(f) = &fence {
                f.ensure_live(gr_k, name)?;
            }
            let can_retry = fence.is_some() && refreshes < MAX_FENCE_REFRESHES;
            let attempt = if can_retry {
                ops.clone()
            } else {
                core::mem::take(&mut ops)
            };
            let res = self.commit_batch_def(def, name, kind, attempt).await?;
            if res.is_some() {
                return Ok(res);
            }
            let Some(f) = &mut fence else {
                return Ok(None);
            };
            if !self
                .check_or_refresh_fence(f, gr_k, name, can_retry)
                .await?
            {
                return Ok(None);
            }
            refreshes += 1;
            if let Some(last) = ops.last_mut() {
                *last = f.check_op();
            }
        }
    }
}
