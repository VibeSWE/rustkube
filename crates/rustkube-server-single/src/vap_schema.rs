//! The served-API view `validatingadmissionpolicy-status` type checks
//! policies against (RC16FB-03-A): a
//! [`PolicySchemaResolver`] over the API server's live catalog, so built-in
//! kinds, aggregated groups and custom resources resolve exactly as
//! discovery and `/openapi/v3` serve them.
//!
//! Every call reads one immutable catalog snapshot (the catalog's lock is
//! held only to clone its `Arc`) and awaits nothing. The resolver holds the
//! pipeline weakly: once the server is gone it resolves nothing. Resolution
//! is charged against the caller's per-policy work budget
//! ([`rk_controller_manager::vaptypecheck::TYPE_CHECK_BUDGET`]).

use std::sync::{Arc, Weak};

use rk_apiserver::ApiPipeline;
use rk_apiserver::openapi::decltype;
use rk_controller_manager::vaptypecheck::{
    BudgetExceeded, CelType, Gvk, PolicySchemaResolver, PolicySchemaSource,
};
use rk_store_api::KvStore;

/// A [`PolicySchemaResolver`] over `pipeline`'s served catalog.
struct CatalogSchemas<S: KvStore>(Weak<ApiPipeline<S>>);

impl<S> PolicySchemaResolver for CatalogSchemas<S>
where
    S: KvStore + 'static,
    ApiPipeline<S>: Send + Sync,
{
    fn kinds_for(&self, group: &str, version: &str, resource: &str) -> Vec<Gvk> {
        let Some(pipeline) = self.0.upgrade() else {
            return Vec::new();
        };
        let snap = pipeline.catalog().snapshot();
        decltype::kinds_for(&snap, group, version, resource)
            .into_iter()
            .map(|g| Gvk::new(&g.group, &g.version, &g.kind))
            .collect()
    }

    fn decl_type(&self, gvk: &Gvk, budget: &mut u64) -> Result<Option<CelType>, BudgetExceeded> {
        let Some(pipeline) = self.0.upgrade() else {
            return Ok(None);
        };
        let snap = pipeline.catalog().snapshot();
        let gvk = decltype::Gvk::new(&gvk.group, &gvk.version, &gvk.kind);
        match decltype::resolve_decl_type(&snap, &gvk, budget) {
            Ok(ty) => Ok(ty),
            Err(decltype::BudgetExceeded) => Err(BudgetExceeded),
        }
    }
}

// The policy status controller bounds its writes by the storage object
// limit, which it mirrors (it may not depend on storage crates).
const _: () =
    assert!(rk_controller_manager::vapstatus::MAX_OBJECT_BYTES == rk_store_api::MAX_OBJECT_BYTES);

/// The manager configuration's handle on `pipeline`'s served schemas.
pub(crate) fn policy_schema_source<S>(pipeline: &Arc<ApiPipeline<S>>) -> PolicySchemaSource
where
    S: KvStore + 'static,
    ApiPipeline<S>: Send + Sync,
{
    PolicySchemaSource(Arc::new(CatalogSchemas(Arc::downgrade(pipeline))))
}
