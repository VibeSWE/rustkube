//! The served-API view `validatingadmissionpolicy-status` type checks
//! policies against (RC16FB-03-A): a
//! [`PolicySchemaResolver`] over the API server's live catalog, so built-in
//! kinds, aggregated groups and custom resources resolve exactly as
//! discovery and `/openapi/v3` serve them.
//!
//! Every call reads one immutable catalog snapshot (the catalog's lock is
//! held only to clone its `Arc`) and awaits nothing. The resolver holds the
//! pipeline weakly: once the server is gone it resolves nothing.

use std::sync::{Arc, Weak};

use rk_apiserver::ApiPipeline;
use rk_apiserver::openapi::decltype;
use rk_controller_manager::vaptypecheck::{CelType, Gvk, PolicySchemaResolver, PolicySchemaSource};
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

    fn decl_type(&self, gvk: &Gvk) -> Option<CelType> {
        let pipeline = self.0.upgrade()?;
        let snap = pipeline.catalog().snapshot();
        let gvk = decltype::Gvk::new(&gvk.group, &gvk.version, &gvk.kind);
        let mut unbounded = u64::MAX;
        decltype::resolve_decl_type(&snap, &gvk, &mut unbounded)
            .ok()
            .flatten()
    }
}

/// The manager configuration's handle on `pipeline`'s served schemas.
pub(crate) fn policy_schema_source<S>(pipeline: &Arc<ApiPipeline<S>>) -> PolicySchemaSource
where
    S: KvStore + 'static,
    ApiPipeline<S>: Send + Sync,
{
    PolicySchemaSource(Arc::new(CatalogSchemas(Arc::downgrade(pipeline))))
}
