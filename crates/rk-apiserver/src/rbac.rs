//! RBAC `escalate` / `bind` storage checks (upstream
//! `pkg/registry/rbac/*/policybased`) on CREATE and UPDATE of `Role`,
//! `ClusterRole`, `RoleBinding` and `ClusterRoleBinding`.
//!
//! The RBAC snapshot the caller's own authority is measured against is
//! compiled from the RBAC objects currently in storage; the explicit
//! `escalate` / `bind` shortcuts consult the pipeline's configured
//! [`Authorizer`](crate::auth::Authorizer) with the full caller identity.

use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use rk_authz::RbacObjectCache;
use rk_authz::escalation::{
    ForbiddenError, RequestScope, check_cluster_role_binding_create,
    check_cluster_role_binding_update, check_cluster_role_create, check_cluster_role_update,
    check_role_binding_create, check_role_binding_update, check_role_create, check_role_update,
};
use rk_authz_eval::RbacSnapshot;
use rk_client_api::Identity;
use rk_store_api::{KvStore, StoreError};

use crate::auth::AuthzBridge;
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::{ApiKind, RbacObject};
use crate::pipeline::{ApiPipeline, MAX_RETRIES};

#[cold]
#[inline(never)]
fn forbidden(e: &ForbiddenError) -> ApiError {
    ApiError::forbidden(
        gr("rbac.authorization.k8s.io", e.resource()),
        e.name(),
        &e.escalation().to_string(),
    )
}

impl<S: KvStore> ApiPipeline<S> {
    /// Compiles the RBAC snapshot of every stored Role / ClusterRole /
    /// binding, all four collections read at **one** storage revision (the
    /// first read's), so a concurrent role downgrade + new binding can never
    /// combine into a torn snapshot. A pinned read that hits compaction
    /// restarts from a fresh head; other storage errors propagate.
    pub(crate) async fn rbac_snapshot(&self) -> ApiResult<RbacSnapshot> {
        let mut last = None;
        for _ in 0..MAX_RETRIES {
            match self.rbac_objects_at_one_revision().await {
                Ok(cache) => return cache.map(|c| c.compile()),
                Err(e @ StoreError::Compacted { .. }) => last = Some(e),
                Err(e) => return Err(ApiError::store(gr("rbac.authorization.k8s.io", ""), "", &e)),
            }
        }
        Err(last.map_or_else(
            || ApiError::internal("RBAC snapshot: retries exhausted"),
            |e| ApiError::store(gr("rbac.authorization.k8s.io", ""), "", &e),
        ))
    }

    /// One pinned pass over the four RBAC collections (decode errors as
    /// `Ok(Err)`, storage errors raw for the compaction retry).
    async fn rbac_objects_at_one_revision(&self) -> Result<ApiResult<RbacObjectCache>, StoreError> {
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
        Ok(decoded.map(|()| cache))
    }

    /// Publishes a freshly compiled RBAC snapshot into the configured
    /// [`rk_authz::SnapshotStore`] (if any) immediately after a committed
    /// `rbac.authorization.k8s.io` write.
    pub(crate) async fn refresh_rbac_snapshot(&self) -> ApiResult<()> {
        let Some(store) = &self.rbac_store else {
            return Ok(());
        };
        let snap = self.rbac_snapshot().await?;
        let _generation = store.store(snap);
        Ok(())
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
        let snap = self.rbac_snapshot().await?;
        let authz = AuthzBridge(&*self.authz);
        let (create, update) = (RequestScope::create(ns), RequestScope::update(ns, url_name));
        let r = match (obj, old.and_then(ApiKind::rbac)) {
            (RbacObject::Role(n), Some(RbacObject::Role(o))) => {
                check_role_update(&authz, &snap, identity, update, o, n)
            }
            (RbacObject::Role(n), _) => check_role_create(&authz, &snap, identity, create, n),
            (RbacObject::ClusterRole(n), Some(RbacObject::ClusterRole(o))) => {
                check_cluster_role_update(&authz, &snap, identity, update, o, n)
            }
            (RbacObject::ClusterRole(n), _) => {
                check_cluster_role_create(&authz, &snap, identity, create, n)
            }
            (RbacObject::RoleBinding(n), Some(RbacObject::RoleBinding(o))) => {
                check_role_binding_update(&authz, &snap, identity, update, o, n)
            }
            (RbacObject::RoleBinding(n), _) => {
                check_role_binding_create(&authz, &snap, identity, create, n)
            }
            (RbacObject::ClusterRoleBinding(n), Some(RbacObject::ClusterRoleBinding(o))) => {
                check_cluster_role_binding_update(&authz, &snap, identity, o, n)
            }
            (RbacObject::ClusterRoleBinding(n), _) => {
                check_cluster_role_binding_create(&authz, &snap, identity, n)
            }
        };
        r.map_err(|e| forbidden(&e))
    }
}
