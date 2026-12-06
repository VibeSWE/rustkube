//! Lease-term-fenced [`RkClient`] for the HA controller-manager and scheduler.
//!
//! [`LeaseFencedClient`] wraps the HA voter's in-process loopback with the
//! active `coordination.k8s.io/v1` [`LeaseTerm`] and checks
//! [`LeaseTerm::check_write_gate`] IMMEDIATELY before every mutating verb
//! (`create`, `update`, `patch`, `delete`, `delete_collection`,
//! `update_subresource`, `patch_subresource`, `create_subresource` — which
//! covers Pod `binding`, `eviction`, and `token`). The instant the term is
//! revoked or its monotonic deadline passes, every further mutation — including
//! one issued by a reconciliation that was already mid-step when leadership was
//! lost — fails closed with `409 Conflict` BEFORE reaching the apiserver
//! pipeline or the replicated store. Reads, lists, and watches pass through.

use core::fmt;
use core::future::Future;

use rk_api_meta::Status;
use rk_api_meta::status::reason;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, ListOptions,
    ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext,
    ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_controller_runtime::LeaseTerm;

/// [`RkClient`] whose every mutation is gated on one active [`LeaseTerm`].
#[derive(Clone)]
pub(crate) struct LeaseFencedClient<C> {
    inner: C,
    term: LeaseTerm,
}

impl<C> fmt::Debug for LeaseFencedClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseFencedClient")
            .field("holder_identity", &self.term.holder_identity())
            .field("lease_transitions", &self.term.lease_transitions())
            .field("valid", &self.term.is_valid())
            .finish_non_exhaustive()
    }
}

impl<C> LeaseFencedClient<C> {
    /// Fences `inner` with `term`.
    pub(crate) const fn new(inner: C, term: LeaseTerm) -> Self {
        Self { inner, term }
    }

    /// Fails closed (`409 Conflict`) unless `term` is still the active,
    /// unexpired leadership term.
    fn gate(&self, verb: &str) -> Result<(), ClientError> {
        self.term
            .check_write_gate()
            .map(|_token| ())
            .map_err(|e| lease_lost_error(verb, self.term.holder_identity(), &e))
    }
}

#[cold]
#[inline(never)]
fn lease_lost_error(verb: &str, holder: &str, cause: &dyn fmt::Display) -> ClientError {
    ClientError::from(Status::failure(
        409,
        reason::CONFLICT,
        format!(
            "{verb} rejected: leader election Lease term of {holder:?} is no longer active ({cause}); \
             mutation fenced before reaching the store"
        ),
    ))
}

impl<C: RkClient> RkClient for LeaseFencedClient<C> {
    type Watch = C::Watch;
    type TypedWatch<T: ResourceObject> = C::TypedWatch<T>;

    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.gate("create")?;
        self.inner.create(ctx, collection, body, opts).await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.gate("update")?;
        self.inner.update(ctx, target, body, opts).await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.gate("patch")?;
        self.inner.patch(ctx, target, patch, opts).await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        self.gate("delete")?;
        self.inner.delete(ctx, target, opts).await
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.gate("deletecollection")?;
        self.inner.delete_collection(ctx, collection, opts).await
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.gate("update")?;
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
            .await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.gate("patch")?;
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
            .await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.gate("create")?;
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
            .await
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        self.inner.watch_typed::<T>(ctx, namespace, opts)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_api_core::Namespace;
    use rk_api_meta::ObjectMeta;
    use rk_apiserver::{ApiPipeline, LoopbackClient};
    use rk_client_api::{GroupVersionResource, Identity};
    use rk_controller_runtime::{ElectionStep, LeaderElectionConfig, LeaseElector};
    use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::bootstrap::NamespaceObj;

    fn namespace(name: &str) -> NamespaceObj {
        NamespaceObj(Namespace {
            type_meta: Namespace::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        })
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn revoked_term_fences_pending_mutation_before_it_reaches_the_store() {
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::kube_controller_manager());

        let elector = LeaseElector::new(
            client.clone(),
            LeaderElectionConfig::kube_system("kube-controller-manager", "node-1-test"),
        )
        .unwrap();
        let ElectionStep::Acquired(term) = elector.try_acquire_or_renew().await else {
            panic!("expected to acquire the controller-manager Lease");
        };
        let fenced = LeaseFencedClient::new(client.clone(), term.clone());

        // 1. While the term is active, mutations go through.
        fenced
            .create_typed(&ctx, &namespace("fenced-ok"), &CreateOptions::default())
            .await
            .unwrap();

        // 2. A reconciliation already in flight observes state, then leadership
        //    is revoked BEFORE its next mutation.
        let observed = fenced
            .get_typed::<NamespaceObj>(
                &ctx,
                NamespaceScope::Cluster,
                "fenced-ok",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        term.revoke();
        assert!(!term.is_valid());

        // 3. Every mutating verb now fails closed with 409 Conflict ...
        let err = fenced
            .create_typed(&ctx, &namespace("after-revoke"), &CreateOptions::default())
            .await
            .unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert!(err.to_string().contains("no longer active"), "{err}");
        assert!(
            fenced
                .update_typed(&ctx, &observed, &UpdateOptions::default())
                .await
                .unwrap_err()
                .is_conflict()
        );
        assert!(
            fenced
                .delete_typed::<NamespaceObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    "fenced-ok",
                    &DeleteOptions::default(),
                )
                .await
                .unwrap_err()
                .is_conflict()
        );
        let ns_target = ObjectRef::new(
            GroupVersionResource::core_v1("namespaces"),
            NamespaceScope::Cluster,
            "fenced-ok",
        );
        let body = observed.encode(fenced.preferred_format()).unwrap();
        assert!(
            fenced
                .update_subresource(
                    &ctx,
                    &ns_target,
                    &Subresource::Status,
                    body.clone(),
                    &UpdateOptions::default(),
                )
                .await
                .unwrap_err()
                .is_conflict()
        );
        assert!(
            fenced
                .create_subresource(
                    &ctx,
                    &ns_target,
                    &Subresource::Status,
                    body,
                    &CreateOptions::default(),
                )
                .await
                .unwrap_err()
                .is_conflict()
        );
        assert!(
            fenced
                .delete_collection(
                    &ctx,
                    &CollectionRef::new(
                        GroupVersionResource::core_v1("configmaps"),
                        NamespaceScope::Namespaced("default".to_owned()),
                    ),
                    &DeleteCollectionOptions::default(),
                )
                .await
                .unwrap_err()
                .is_conflict()
        );

        // 4. ... and NOTHING reached the store: the create was never applied and
        //    the existing object is untouched (reads still pass through).
        let missing = client
            .get_typed::<NamespaceObj>(
                &ctx,
                NamespaceScope::Cluster,
                "after-revoke",
                &GetOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(missing.is_not_found(), "{missing}");
        let still = fenced
            .get_typed::<NamespaceObj>(
                &ctx,
                NamespaceScope::Cluster,
                "fenced-ok",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert!(still.0.metadata.deletion_timestamp.is_none());
        assert_eq!(
            still.0.metadata.resource_version,
            observed.0.metadata.resource_version
        );
    }
}
