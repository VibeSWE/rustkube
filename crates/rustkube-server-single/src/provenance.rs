//! [`RkClient`] wrapper recording server-private rollback provenance
//! ([`rk_apiserver::rollback_provenance`]) for RustKube control-plane writes.
//!
//! Used by startup bootstrap, one-time RBAC migrations, steady-state
//! `system:node` reconciliation, and the HA add-on / `rustkube-node-config`
//! term publisher so every control-plane-created or -modified RBAC object,
//! StorageClass, CSIDriver, or `kube-system/rustkube-node-config` ConfigMap
//! records its exact provenance in the store. Untouched RustKube additions can
//! then be omitted and untouched RustKube modifications faithfully reverted
//! during `rustkube migrate export-snapshot`, while any operator edit or
//! user-created object is preserved verbatim.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rk_api_meta::PartialObjectMetadata;
use rk_apiserver::rollback_provenance::{read_raw_value, record_mutation};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions,
    GroupVersionResource, ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody,
    PatchOptions, RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
    WatchOptions,
};
use rk_store_api::KvStore;
use rk_wire::{DecodeOptions, FieldValidation};

/// [`RkClient`] decorator that records rollback provenance in `store` for
/// tracked control-plane writes performed through `inner`.
#[derive(Clone)]
pub(crate) struct ProvenanceTrackingClient<C, S> {
    inner: C,
    store: S,
    writer: &'static str,
    /// Pre-delete stored bytes stashed by `delete` so an immediate
    /// delete-and-recreate (e.g. reconciling an immutable `roleRef` on an
    /// imported `ClusterRoleBinding`) still records `Modified` with the
    /// original pre-RustKube bytes rather than `Created`.
    pre_delete: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl<C, S> ProvenanceTrackingClient<C, S> {
    /// Wraps `inner`, recording rollback provenance in `store` under `writer`.
    #[must_use]
    pub(crate) fn new(inner: C, store: S, writer: &'static str) -> Self {
        Self {
            inner,
            store,
            writer,
            pre_delete: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

/// Returns the storage key of a tracked control-plane resource, or `None` if
/// the resource is outside the rollback provenance scope.
fn tracked_storage_key(
    gvr: &GroupVersionResource,
    namespace: &NamespaceScope,
    name: &str,
) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let ns = match namespace {
        NamespaceScope::Cluster => "",
        NamespaceScope::Namespaced(n) => n.as_str(),
    };
    let tracked = match (gvr.group.as_str(), gvr.resource.as_str()) {
        (
            "rbac.authorization.k8s.io",
            "clusterroles" | "clusterrolebindings" | "roles" | "rolebindings",
        )
        | ("storage.k8s.io", "storageclasses" | "csidrivers") => true,
        ("", "configmaps") => {
            ns == crate::node_config::NAMESPACE && name == crate::node_config::NAME
        }
        _ => false,
    };
    if !tracked {
        return None;
    }
    let def = rk_apiserver::registry::lookup(&gvr.group, &gvr.version, &gvr.resource)?;
    if def.namespaced && ns.is_empty() {
        return None;
    }
    Some(def.key(ns, name))
}

/// Extracts `metadata.name` from a wire-encoded Kubernetes object (protobuf or
/// JSON).
fn extract_object_name(body: &EncodedBody) -> Option<String> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    };
    let name = if body.bytes.starts_with(b"k8s\0") {
        rk_wire::decode_protobuf_metadata_tag(&body.bytes, 1, &opts)
            .ok()?
            .name
    } else {
        let mut warnings = Vec::new();
        rk_wire::decode_json::<PartialObjectMetadata>(&body.bytes, &opts, &mut warnings)
            .ok()?
            .metadata
            .name
    };
    (!name.is_empty()).then_some(name)
}

impl<C, S> ProvenanceTrackingClient<C, S>
where
    S: KvStore,
{
    async fn record_after_write(&self, key: &str, before: Option<&[u8]>) {
        let Ok(Some(after)) = read_raw_value(&self.store, key).await else {
            return;
        };
        if before == Some(after.as_slice()) {
            return;
        }
        if let Err(e) = record_mutation(&self.store, key, self.writer, before, &after).await {
            crate::log::warn(
                "rollback-provenance",
                "record_failed",
                format!("key={key} writer={} error={e}", self.writer),
            );
        }
    }
}

impl<C, S> RkClient for ProvenanceTrackingClient<C, S>
where
    C: RkClient,
    S: KvStore + Send + Sync,
{
    type Watch = C::Watch;
    type TypedWatch<T: ResourceObject> = C::TypedWatch<T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn supports_watch_list(&self) -> bool {
        self.inner.supports_watch_list()
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.get(ctx, target, opts).await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.inner.list(ctx, collection, opts).await
    }

    async fn list_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.inner.list_metadata(ctx, collection, opts).await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        let raw = self.inner.create(ctx, collection, body, opts).await?;
        if opts.dry_run.is_empty() {
            if let Some(name) = extract_object_name(&raw.body) {
                if let Some(key) =
                    tracked_storage_key(&collection.gvr, &collection.namespace, &name)
                {
                    let before = self
                        .pre_delete
                        .lock()
                        .ok()
                        .and_then(|mut map| map.remove(&key));
                    self.record_after_write(&key, before.as_deref()).await;
                }
            }
        }
        Ok(raw)
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let key = if opts.dry_run.is_empty() {
            tracked_storage_key(&target.gvr, &target.namespace, &target.name)
        } else {
            None
        };
        let before = match key.as_deref() {
            Some(k) => read_raw_value(&self.store, k).await.ok().flatten(),
            None => None,
        };
        let raw = self.inner.update(ctx, target, body, opts).await?;
        if let Some(k) = key.as_deref() {
            self.record_after_write(k, before.as_deref()).await;
        }
        Ok(raw)
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        let key = if opts.dry_run.is_empty() {
            tracked_storage_key(&target.gvr, &target.namespace, &target.name)
        } else {
            None
        };
        let before = match key.as_deref() {
            Some(k) => read_raw_value(&self.store, k).await.ok().flatten(),
            None => None,
        };
        let raw = self.inner.patch(ctx, target, patch, opts).await?;
        if let Some(k) = key.as_deref() {
            self.record_after_write(k, before.as_deref()).await;
        }
        Ok(raw)
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let key = if opts.dry_run.is_empty() {
            tracked_storage_key(&target.gvr, &target.namespace, &target.name)
        } else {
            None
        };
        let before = match key.as_deref() {
            Some(k) => read_raw_value(&self.store, k).await.ok().flatten(),
            None => None,
        };
        let res = self.inner.delete(ctx, target, opts).await?;
        if let (Some(k), Some(orig)) = (key, before) {
            if let Ok(mut map) = self.pre_delete.lock() {
                map.insert(k, orig);
            }
        }
        Ok(res)
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.inner.delete_collection(ctx, collection, opts).await
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.inner.watch(ctx, collection, opts).await
    }

    async fn watch_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.inner.watch_metadata(ctx, collection, opts).await
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        sub: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.get_subresource(ctx, target, sub, opts).await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        sub: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .create_subresource(ctx, target, sub, body, opts)
            .await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        sub: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .update_subresource(ctx, target, sub, body, opts)
            .await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        sub: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .patch_subresource(ctx, target, sub, patch, opts)
            .await
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        scope: NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        self.inner.watch_typed(ctx, scope, opts).await
    }
}
