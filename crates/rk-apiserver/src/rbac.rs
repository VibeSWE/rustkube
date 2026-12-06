//! RBAC `escalate` / `bind` storage checks (upstream
//! `pkg/registry/rbac/*/policybased`) on CREATE and UPDATE of `Role`,
//! `ClusterRole`, `RoleBinding` and `ClusterRoleBinding`.
//!
//! The RBAC snapshot the caller's own authority is measured against is
//! compiled from the RBAC objects currently in storage; the explicit
//! `escalate` / `bind` shortcuts consult the pipeline's configured
//! [`Authorizer`](crate::auth::Authorizer) with the full caller identity.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use rk_authz::RbacObjectCache;
use rk_authz::escalation::{
    ForbiddenError, RequestScope, check_cluster_role_binding_create,
    check_cluster_role_binding_update, check_cluster_role_create, check_cluster_role_update,
    check_role_binding_create, check_role_binding_update, check_role_create, check_role_update,
};
use rk_authz_eval::{EscalationErrorKind, RbacSnapshot};
use rk_client_api::Identity;
use rk_store_api::{KvStore, Revision, StoreError};

use crate::auth::AuthzBridge;
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::{ApiKind, RbacObject};
use crate::pipeline::{ApiPipeline, MAX_RETRIES};

/// Monotonic RBAC snapshot publication and dirty-retry state for an
/// [`ApiPipeline`].
///
/// * `refresh_lock` serializes async read-and-publish refreshes so concurrent
///   RBAC writes cannot race an older read past a newer revocation.
/// * `publish_lock` + `last_published_rv` enforce strictly monotonic
///   publication by source storage revision even if snapshots are published
///   outside `refresh_lock`.
/// * `required_rv` tracks the highest committed RBAC write revision; while
///   `required_rv > last_published_rv`, subsequent authorization checks retry
///   the refresh and fail closed (`503`) if the store cannot be read.
/// * `in_flight_writes` counts detached/spawned RBAC write transactions that
///   have not yet finished in storage. While `in_flight_writes > 0`,
///   [`ApiPipeline::ensure_rbac_fresh`] never takes the clean fast path and
///   [`ApiPipeline::refresh_rbac_snapshot`] never marks `dirty_gen` clean.
///   Each write's [`RbacWriteGuard`] lives inside the spawned task that awaits
///   `store.txn` / `store.batch_txn` so even if the HTTP caller drops its
///   future before commit, the task still completes, updates `required_rv` (or
///   bumps `dirty_gen` on error) strictly BEFORE decrementing
///   `in_flight_writes`, preventing any intervening refresh from clearing
///   dirty state before a queued revocation commits.
/// * `dirty_gen` / `cleaned_dirty_gen` track ambiguous storage errors or
///   aborted write tasks: `cleaned_dirty_gen` only advances after a fresh
///   pinned read + monotonic publish that started strictly after `dirty_gen`
///   was observed AND observed `in_flight_writes == 0` after reading storage.
#[derive(Debug, Default)]
pub(crate) struct RbacSyncState {
    refresh_lock: tokio::sync::Mutex<()>,
    publish_lock: Mutex<()>,
    last_published_rv: AtomicU64,
    required_rv: AtomicU64,
    in_flight_writes: AtomicUsize,
    dirty_gen: AtomicU64,
    cleaned_dirty_gen: AtomicU64,
    pub(crate) impersonation_modes: crate::auth::ImpersonationModeCache,
}

/// RAII guard armed BEFORE spawning any non-dry-run
/// `rbac.authorization.k8s.io` write transaction and moved into the spawned
/// task awaiting `store.txn` / `store.batch_txn`.
///
/// Guarantees a gap-free handoff:
/// * On commit: advances `required_rv` BEFORE decrementing `in_flight_writes`.
/// * On definitive CAS conflict: decrements `in_flight_writes`.
/// * On storage error or unwind (`Drop`): increments `dirty_gen` BEFORE
///   decrementing `in_flight_writes`.
pub(crate) struct RbacWriteGuard {
    sync: Option<Arc<RbacSyncState>>,
}

impl RbacWriteGuard {
    #[inline]
    pub(crate) fn armed(sync: Arc<RbacSyncState>) -> Self {
        sync.in_flight_writes.fetch_add(1, Ordering::AcqRel);
        Self { sync: Some(sync) }
    }

    /// Disarms the guard after a definitive commit at `rev`, recording
    /// `required_rv >= rev` strictly BEFORE decrementing `in_flight_writes`.
    #[inline]
    pub(crate) fn commit(mut self, rev: Revision) {
        if let Some(sync) = self.sync.take() {
            sync.required_rv.fetch_max(rev.get(), Ordering::AcqRel);
            sync.in_flight_writes.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Disarms the guard after a definitive non-commit (CAS precondition
    /// conflict) where nothing was written to storage.
    #[inline]
    pub(crate) fn disarm_conflict(mut self) {
        if let Some(sync) = self.sync.take() {
            sync.in_flight_writes.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for RbacWriteGuard {
    fn drop(&mut self) {
        if let Some(sync) = self.sync.take() {
            sync.dirty_gen.fetch_add(1, Ordering::AcqRel);
            sync.in_flight_writes.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[cold]
#[inline(never)]
fn forbidden(e: &ForbiddenError) -> ApiError {
    ApiError::forbidden(
        gr("rbac.authorization.k8s.io", e.resource()),
        e.name(),
        &e.escalation().to_string(),
    )
}

#[cold]
#[inline(never)]
fn rbac_write_error(
    e: &ForbiddenError,
    role_ref: Option<(&str, &str)>,
    identity: &Identity,
) -> ApiResult<()> {
    match e.kind() {
        // Upstream `pkg/registry/rbac/{rolebinding,clusterrolebinding}/policybased/storage.go:70-98`
        // + `pkg/registry/rbac/validation/rule.go:239-258`:
        // * Privileged callers (`system:masters`) skip escalation/resolution and
        //   go straight to strategy validation (`422 Invalid` with field causes).
        // * Non-privileged callers reach `DefaultRuleResolver.GetRoleReferenceRules`:
        //   an unsupported `roleRef.kind` (neither `"Role"` nor `"ClusterRole"`)
        //   returns `500 Internal Server Error` (`unsupported role reference kind: "<k>"`),
        //   while other malformed fields (`apiGroup`, `name`, or CRB `Role`) are
        //   deferred to strategy validation (`422 Invalid`).
        EscalationErrorKind::InvalidBinding => {
            let is_privileged = identity.groups.iter().any(|g| g == "system:masters");
            if !is_privileged {
                if let Some((kind, _)) = role_ref {
                    if !matches!(kind, "Role" | "ClusterRole") {
                        return Err(ApiError::internal(format!(
                            "unsupported role reference kind: {kind:?}"
                        )));
                    }
                }
            }
            Ok(())
        }
        // Upstream `pkg/registry/rbac/rolebinding/policybased/storage.go:92-95,137-140`
        // and `clusterrolebinding/policybased/storage.go:84-87,118-121`:
        // `GetRoleReferenceRules` errors are returned verbatim, and
        // `genericregistry.Store.Get` (`staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:926,936-939`)
        // formats NotFound with `qualifiedResourceFromContext(ctx)` (the
        // binding resource from `RequestInfo`) and the missing role's name.
        EscalationErrorKind::RoleRefUnresolved => Err(ApiError::not_found(
            gr("rbac.authorization.k8s.io", e.resource()),
            role_ref.map_or(e.name(), |(_, name)| name),
        )),
        EscalationErrorKind::PermissionsNotHeld
        | EscalationErrorKind::AggregationRuleRequiresClusterAdmin => Err(forbidden(e)),
    }
}

#[cold]
#[inline(never)]
fn rbac_refresh_unavailable() -> ApiError {
    ApiError::unavailable("RBAC authorization state is temporarily unavailable; refresh failed")
}

impl<S: KvStore> ApiPipeline<S> {
    /// Compiles the RBAC snapshot of every stored Role / ClusterRole /
    /// binding along with the single storage revision at which all four
    /// collections were read, so a concurrent role downgrade + new binding can
    /// never combine into a torn snapshot. A pinned read that hits compaction
    /// restarts from a fresh head; other storage errors propagate.
    pub(crate) async fn rbac_snapshot_with_rev(&self) -> ApiResult<(RbacSnapshot, Revision)> {
        let mut last = None;
        for _ in 0..MAX_RETRIES {
            match self.rbac_objects_at_one_revision().await {
                Ok(cache) => return cache.map(|(c, rev)| (c.compile(), rev)),
                Err(e @ StoreError::Compacted { .. }) => last = Some(e),
                Err(e) => return Err(ApiError::store(gr("rbac.authorization.k8s.io", ""), "", &e)),
            }
        }
        Err(last.map_or_else(
            || ApiError::internal("RBAC snapshot: retries exhausted"),
            |e| ApiError::store(gr("rbac.authorization.k8s.io", ""), "", &e),
        ))
    }

    /// Compiles the RBAC snapshot of every stored Role / ClusterRole /
    /// binding at one storage revision.
    pub(crate) async fn rbac_snapshot(&self) -> ApiResult<RbacSnapshot> {
        self.rbac_snapshot_with_rev().await.map(|(snap, _)| snap)
    }

    /// One pinned pass over the four RBAC collections (decode errors as
    /// `Ok(Err)`, storage errors raw for the compaction retry).
    async fn rbac_objects_at_one_revision(
        &self,
    ) -> Result<ApiResult<(RbacObjectCache, Revision)>, StoreError> {
        let mut cache = RbacObjectCache::new();
        let (crs, rev) = self.list_all_at::<ClusterRole>("", None).await?;
        let at = Some(rev);
        let (crbs, _) = self.list_all_at::<ClusterRoleBinding>("", at).await?;
        let (roles, _) = self.list_all_at::<Role>("", at).await?;
        let (rbs, _) = self.list_all_at::<RoleBinding>("", at).await?;
        let decoded = (|| -> ApiResult<()> {
            crs?.into_iter().for_each(|r| cache.upsert_cluster_role(r));
            crbs?
                .into_iter()
                .for_each(|r| cache.upsert_cluster_role_binding(r));
            roles?.into_iter().for_each(|r| cache.upsert_role(r));
            rbs?.into_iter().for_each(|r| cache.upsert_role_binding(r));
            Ok(())
        })();
        Ok(decoded.map(|()| (cache, rev)))
    }

    /// Arms a cancellation-safe [`RbacWriteGuard`] BEFORE spawning any
    /// non-dry-run `rbac.authorization.k8s.io` write transaction.
    #[inline]
    pub(crate) fn begin_rbac_write<K: ApiKind>(&self) -> Option<RbacWriteGuard> {
        if K::DEF.group == "rbac.authorization.k8s.io" && self.rbac_store.is_some() {
            Some(RbacWriteGuard::armed(Arc::clone(&self.rbac_sync)))
        } else {
            None
        }
    }

    /// `true` while an RBAC write is in flight or a committed / ambiguous RBAC
    /// write has not yet been published into the configured
    /// [`rk_authz::SnapshotStore`].
    #[must_use]
    pub(crate) fn rbac_is_dirty(&self) -> bool {
        self.rbac_store.is_some()
            && (self.rbac_sync.in_flight_writes.load(Ordering::Acquire) > 0
                || self.rbac_sync.required_rv.load(Ordering::Acquire)
                    > self.rbac_sync.last_published_rv.load(Ordering::Acquire)
                || self.rbac_sync.dirty_gen.load(Ordering::Acquire)
                    > self.rbac_sync.cleaned_dirty_gen.load(Ordering::Acquire))
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn rbac_in_flight_writes(&self) -> usize {
        self.rbac_sync.in_flight_writes.load(Ordering::Acquire)
    }

    /// Monotonically publishes `snap` compiled at `source_rev` into the
    /// configured [`rk_authz::SnapshotStore`]. Returns `false` (no-op) when no
    /// store is configured or when a strictly newer revision was already
    /// published so an older snapshot can never restore revoked permissions.
    pub(crate) fn publish_rbac_snapshot(&self, snap: RbacSnapshot, source_rev: Revision) -> bool {
        let Some(store) = &self.rbac_store else {
            return false;
        };
        let _publish_guard = self
            .rbac_sync
            .publish_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let rev = source_rev.get();
        let cur = self.rbac_sync.last_published_rv.load(Ordering::Acquire);
        if rev < cur {
            return false;
        }
        let _generation = store.store(snap);
        self.rbac_sync
            .last_published_rv
            .store(rev, Ordering::Release);
        true
    }

    /// Publishes a freshly compiled RBAC snapshot into the configured
    /// [`rk_authz::SnapshotStore`] (if any) from a single pinned storage
    /// revision. Serializes read-and-publish, gates publication monotonically
    /// by source storage revision, and advances `cleaned_dirty_gen` only for
    /// dirty generations observed before the pinned read started AND only when
    /// no RBAC write remains in flight after reading storage.
    pub async fn refresh_rbac_snapshot(&self) -> ApiResult<()> {
        if self.rbac_store.is_none() {
            return Ok(());
        }
        let _guard = self.rbac_sync.refresh_lock.lock().await;
        let observed_dirty_gen = self.rbac_sync.dirty_gen.load(Ordering::Acquire);
        let (snap, rev) = self.rbac_snapshot_with_rev().await?;
        let _published = self.publish_rbac_snapshot(snap, rev);
        if self.rbac_sync.in_flight_writes.load(Ordering::Acquire) == 0 {
            self.rbac_sync
                .cleaned_dirty_gen
                .fetch_max(observed_dirty_gen, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Ensures the live RBAC snapshot reflects every committed or in-flight /
    /// ambiguous RBAC write.
    ///
    /// Fast path (clean): atomic loads only, zero locks, zero storage reads
    /// (never taken while any RBAC write is in flight).
    /// Dirty path: refreshes from storage and fails closed with
    /// `503 ServiceUnavailable` if the store cannot be read or remains behind a
    /// committed RBAC revision / newly observed dirty generation.
    pub async fn ensure_rbac_fresh(&self) -> ApiResult<()> {
        if !self.rbac_is_dirty() {
            return Ok(());
        }
        for _ in 0..MAX_RETRIES {
            let observed_dirty = self.rbac_sync.dirty_gen.load(Ordering::Acquire);
            if self.refresh_rbac_snapshot().await.is_err() {
                return Err(rbac_refresh_unavailable());
            }
            let req = self.rbac_sync.required_rv.load(Ordering::Acquire);
            let pub_rv = self.rbac_sync.last_published_rv.load(Ordering::Acquire);
            let cur_dirty = self.rbac_sync.dirty_gen.load(Ordering::Acquire);
            if pub_rv >= req && cur_dirty <= observed_dirty {
                return Ok(());
            }
        }
        Err(rbac_refresh_unavailable())
    }

    /// Policy-based RBAC write check: `old = None` on CREATE (`url_name` is
    /// then ignored), the stored object on UPDATE / PATCH.
    pub(crate) async fn check_rbac_write<K: ApiKind>(
        &self,
        ns: &str,
        url_name: &str,
        old: Option<&K>,
        new: &K,
        identity: &Identity,
    ) -> ApiResult<()> {
        let Some(obj) = new.rbac() else {
            return Ok(());
        };
        self.ensure_rbac_fresh().await?;
        let snap = self.rbac_snapshot().await?;
        let authz = AuthzBridge(&*self.authz);
        let (create, update) = (RequestScope::create(ns), RequestScope::update(ns, url_name));
        let (r, role_ref) = match (obj, old.and_then(ApiKind::rbac)) {
            (RbacObject::Role(n), Some(RbacObject::Role(o))) => (
                check_role_update(&authz, &snap, identity, update, o, n),
                None,
            ),
            (RbacObject::Role(n), _) => {
                (check_role_create(&authz, &snap, identity, create, n), None)
            }
            (RbacObject::ClusterRole(n), Some(RbacObject::ClusterRole(o))) => (
                check_cluster_role_update(&authz, &snap, identity, update, o, n),
                None,
            ),
            (RbacObject::ClusterRole(n), _) => (
                check_cluster_role_create(&authz, &snap, identity, create, n),
                None,
            ),
            (RbacObject::RoleBinding(n), Some(RbacObject::RoleBinding(o))) => (
                check_role_binding_update(&authz, &snap, identity, update, o, n),
                Some((n.role_ref.kind.as_str(), n.role_ref.name.as_str())),
            ),
            (RbacObject::RoleBinding(n), _) => (
                check_role_binding_create(&authz, &snap, identity, create, n),
                Some((n.role_ref.kind.as_str(), n.role_ref.name.as_str())),
            ),
            (RbacObject::ClusterRoleBinding(n), Some(RbacObject::ClusterRoleBinding(o))) => (
                check_cluster_role_binding_update(&authz, &snap, identity, o, n),
                Some((n.role_ref.kind.as_str(), n.role_ref.name.as_str())),
            ),
            (RbacObject::ClusterRoleBinding(n), _) => (
                check_cluster_role_binding_create(&authz, &snap, identity, n),
                Some((n.role_ref.kind.as_str(), n.role_ref.name.as_str())),
            ),
        };
        match r {
            Ok(()) => Ok(()),
            Err(e) => rbac_write_error(&e, role_ref, identity),
        }
    }
}
