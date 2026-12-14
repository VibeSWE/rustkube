//! Lease-term-fenced [`RkClient`] for the HA controller-manager and scheduler.
//!
//! [`LeaseFencedClient`] wraps the HA voter's in-process loopback with the
//! active `coordination.k8s.io/v1` [`LeaseTerm`] and fences every mutating verb
//! (`create`, `update`, `patch`, `delete`, `delete_collection`,
//! `update_subresource`, `patch_subresource`, `create_subresource` — which
//! covers Pod `binding`, `eviction`, and `token`) TWICE:
//!
//! 1. **Dispatch gate.** [`LeaseTerm::check_write_gate`] runs immediately
//!    before dispatch: once the term is revoked or its monotonic deadline
//!    passed, the mutation fails closed with `409 Conflict` before reaching
//!    the apiserver pipeline.
//! 2. **Commit fence.** The gate's [`rk_controller_runtime::FencingToken`]
//!    carries the Lease `resourceVersion` (its store `mod_rev`) this term
//!    observed. The inner call runs inside
//!    [`rk_apiserver::with_storage_fence`], so the pipeline commits the
//!    mutation as ONE atomic `batch_txn` together with a compare-only check
//!    `ModRevision(lease_key) == lease_mod_rev`, evaluated in the SAME Raft
//!    log entry. A mutation delayed after dispatch (admission, a slow
//!    proposal) while another holder renewed / took over the Lease aborts
//!    with zero mutations and `409 Conflict`, even though the dispatch gate
//!    passed.
//!
//! 3. **Live-term re-check at every store batch.** The fence also carries
//!    the term's liveness probe (`TermLiveness`): the pipeline re-runs the monotonic
//!    deadline / revoked check right before EVERY fenced `batch_txn`
//!    (including CAS and CRD-race retries). A term that merely EXPIRED (no
//!    other holder wrote the Lease, so its `mod_rev` is unchanged) while the
//!    mutation sat in admission or a retry loop fails `409 Conflict` with
//!    nothing proposed.
//!
//! A renewal by THIS term between dispatch and commit also moves the Lease
//! `mod_rev`; the affected mutation then fails with `409` and the controller
//! retries it under the refreshed token (never a false commit). Reads, lists,
//! and watches pass through unfenced.

use core::fmt;
use core::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use rk_api_meta::Status;
use rk_api_meta::status::reason;
use rk_apiserver::{FenceLiveness, StorageFence, with_storage_fence};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, ListOptions,
    ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext,
    ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_controller_runtime::LeaseTerm;
use rk_store_api::Revision;

/// [`RkClient`] whose every mutation is gated on one active [`LeaseTerm`] and
/// fenced, at the store commit, on the term's `Lease` `mod_rev`.
#[derive(Clone)]
pub(crate) struct LeaseFencedClient<C> {
    inner: C,
    term: LeaseTerm,
    /// Storage key of the fencing `Lease` object.
    lease_key: Bytes,
    /// `term`'s liveness probe, shared by every fence this client issues.
    live: Arc<dyn FenceLiveness>,
}

/// [`FenceLiveness`] of one [`LeaseTerm`]: its monotonic write gate
/// ([`LeaseTerm::check_write_gate`], which also revokes an expired term).
struct TermLiveness(LeaseTerm);

impl FenceLiveness for TermLiveness {
    fn check_live(&self) -> Result<(), String> {
        self.0
            .check_write_gate()
            .map(drop)
            .map_err(|e| ToString::to_string(&e))
    }
}

impl<C> fmt::Debug for LeaseFencedClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseFencedClient")
            .field("holder_identity", &self.term.holder_identity())
            .field("lease_transitions", &self.term.lease_transitions())
            .field("lease_key", &String::from_utf8_lossy(&self.lease_key))
            .field("valid", &self.term.is_valid())
            .finish_non_exhaustive()
    }
}

impl<C> LeaseFencedClient<C> {
    /// Fences `inner` with `term`, the leadership term of
    /// `Lease/<lease_namespace>/<lease_name>`.
    pub(crate) fn new(inner: C, term: LeaseTerm, lease_namespace: &str, lease_name: &str) -> Self {
        let lease_key =
            Bytes::from(rk_apiserver::registry::LEASES.key(lease_namespace, lease_name));
        let live: Arc<dyn FenceLiveness> = Arc::new(TermLiveness(term.clone()));
        Self {
            inner,
            term,
            lease_key,
            live,
        }
    }

    /// Dispatch gate: fails closed (`409 Conflict`) unless `term` is still the
    /// active, unexpired leadership term; returns the commit-time
    /// [`StorageFence`] on the term's observed Lease `mod_rev`.
    fn gate(&self, verb: &str) -> Result<StorageFence, ClientError> {
        let token = self
            .term
            .check_write_gate()
            .map_err(|e| lease_lost_error(verb, self.term.holder_identity(), &e))?;
        let mod_rev = token.resource_version.parse::<u64>().map_err(|e| {
            lease_lost_error(
                verb,
                self.term.holder_identity(),
                &format!("the term's Lease resourceVersion is not a store revision: {e}"),
            )
        })?;
        Ok(StorageFence::new(self.lease_key.clone(), Revision(mod_rev))
            .with_liveness(Arc::clone(&self.live)))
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
        let fence = self.gate("create")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner.create(ctx, collection, body, opts),
        ))
        .await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let fence = self.gate("update")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner.update(ctx, target, body, opts),
        ))
        .await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        let fence = self.gate("patch")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner.patch(ctx, target, patch, opts),
        ))
        .await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let fence = self.gate("delete")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner.delete(ctx, target, opts),
        ))
        .await
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        let fence = self.gate("deletecollection")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner.delete_collection(ctx, collection, opts),
        ))
        .await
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
        let fence = self.gate("update")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner
                .update_subresource(ctx, target, subresource, body, opts),
        ))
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
        let fence = self.gate("patch")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner
                .patch_subresource(ctx, target, subresource, patch, opts),
        ))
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
        let fence = self.gate("create")?;
        Box::pin(with_storage_fence(
            fence,
            self.inner
                .create_subresource(ctx, target, subresource, body, opts),
        ))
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
    use std::sync::{Arc, Mutex as StdMutex};

    use rk_api_core::Namespace;
    use rk_api_meta::ObjectMeta;
    use rk_apiserver::{ApiPipeline, LoopbackClient};
    use rk_client_api::{GroupVersionResource, Identity};
    use rk_controller_runtime::{ElectionStep, LeaderElectionConfig, LeaseElector};
    use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, StoreError, TxnOutcome,
        TxnRequest,
    };
    use rk_wal::{Geometry, MemStore};
    use tokio::sync::oneshot;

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
        let fenced = LeaseFencedClient::new(
            client.clone(),
            term.clone(),
            "kube-system",
            "kube-controller-manager",
        );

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

    type PauseSlot = Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>;
    /// Pauses the next `get` of the given storage key.
    type GetPauseSlot = Option<(Vec<u8>, oneshot::Sender<()>, oneshot::Receiver<()>)>;

    /// [`RaftStore`] whose NEXT fenced `batch_txn` (one carrying a
    /// compare-only op) pauses right before the store executes it: the
    /// mutation has passed `LeaseFencedClient`'s dispatch gate and the whole
    /// apiserver pipeline, but nothing is committed yet.
    #[derive(Clone)]
    struct PausingStore {
        inner: RaftStore,
        pause: Arc<StdMutex<PauseSlot>>,
        get_pause: Arc<StdMutex<GetPauseSlot>>,
    }

    impl KvStore for PausingStore {
        type Watch = <RaftStore as KvStore>::Watch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }

        fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.read_index()
        }

        fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
            let this = self.clone();
            let key = key.to_vec();
            async move {
                let slot = {
                    let mut armed = this
                        .get_pause
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if armed.as_ref().is_some_and(|(k, ..)| *k == key) {
                        armed.take()
                    } else {
                        None
                    }
                };
                if let Some((_, reached, release)) = slot {
                    let _sent = reached.send(());
                    let _released = release.await;
                }
                this.inner.get(&key, at).await
            }
        }

        fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
            self.inner.list_page(prefix, start_after, limit, at)
        }

        fn txn(
            &self,
            req: TxnRequest,
        ) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
            self.inner.txn(req)
        }

        fn batch_txn(
            &self,
            req: BatchTxnRequest,
        ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
            let this = self.clone();
            async move {
                let fenced = req.ops.iter().any(|op| op.op.is_check());
                let slot = if fenced {
                    this.pause
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                } else {
                    None
                };
                if let Some((reached, release)) = slot {
                    let _sent = reached.send(());
                    let _released = release.await;
                }
                this.inner.batch_txn(req).await
            }
        }

        fn compact(
            &self,
            rev: Revision,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.compact(rev)
        }

        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }

        fn subscribe_prefixes(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe_prefixes(prefixes, from_rev)
        }

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    const FENCED_POD: &[u8] = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"fenced-pod","namespace":"default"},"spec":{"containers":[{"name":"c","image":"registry.k8s.io/pause:3.10"}]}}"#;

    /// Astra R2 P1 (Rule 1): a controller mutation that passed the dispatch
    /// gate but is delayed BEFORE its storage write while another holder takes
    /// over the Lease must NOT commit: the Lease `mod_rev` fence is evaluated
    /// atomically with the mutation in the store, so the resumed write fails
    /// `409 Conflict` and ZERO mutation is persisted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn delayed_mutation_after_lease_takeover_is_aborted_atomically_in_the_store() {
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (raft, _) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let pause: Arc<StdMutex<PauseSlot>> = Arc::new(StdMutex::new(None));
        let store = PausingStore {
            inner: raft,
            pause: Arc::clone(&pause),
            get_pause: Arc::default(),
        };
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        client
            .create_typed(&ctx, &namespace("default"), &CreateOptions::default())
            .await
            .unwrap();

        let elector = LeaseElector::new(
            client.clone(),
            LeaderElectionConfig::kube_system("kube-controller-manager", "node-1-test"),
        )
        .unwrap();
        let ElectionStep::Acquired(term) = elector.try_acquire_or_renew().await else {
            panic!("expected to acquire the controller-manager Lease");
        };
        let fenced = LeaseFencedClient::new(
            client.clone(),
            term.clone(),
            "kube-system",
            "kube-controller-manager",
        );
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );

        // 1. Pause the NEXT fenced store write, then dispatch a Pod create
        //    while the term is live (the dispatch gate passes).
        let (reached_tx, reached_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *pause.lock().unwrap() = Some((reached_tx, release_rx));
        let delayed = tokio::spawn({
            let fenced = fenced.clone();
            let ctx = ctx.clone();
            let pods = pods.clone();
            async move {
                fenced
                    .create(
                        &ctx,
                        &pods,
                        EncodedBody::new(ContentFormat::Json, Bytes::from_static(FENCED_POD)),
                        &CreateOptions::default(),
                    )
                    .await
            }
        });
        tokio::time::timeout(core::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the fenced write must reach the store")
            .unwrap();
        assert!(term.is_valid(), "dispatched while the term was live");

        // 2. Another holder takes over the Lease (its mod_rev advances).
        let lease = ObjectRef::new(
            GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "kube-controller-manager",
        );
        client
            .patch(
                &ctx,
                &lease,
                PatchBody::merge_patch(Bytes::from_static(
                    br#"{"spec":{"holderIdentity":"node-2-usurper"}}"#,
                )),
                &PatchOptions::default(),
            )
            .await
            .unwrap();

        // 3. Resume the delayed write: the store aborts it atomically.
        release_tx.send(()).unwrap();
        let err = delayed.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert!(err.to_string().contains("fence"), "{err}");

        // 4. ZERO mutation persisted.
        let pod = ObjectRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
            "fenced-pod",
        );
        let missing = client
            .get(&ctx, &pod, &GetOptions::default())
            .await
            .unwrap_err();
        assert!(missing.is_not_found(), "{missing}");

        // 5. Even without a pause, the stale term's token can no longer commit
        //    anything (the local deadline has not passed yet: only the store
        //    fence stops it).
        let err = fenced
            .create(
                &ctx,
                &pods,
                EncodedBody::new(ContentFormat::Json, Bytes::from_static(FENCED_POD)),
                &CreateOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert!(
            client
                .get(&ctx, &pod, &GetOptions::default())
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    /// F-326 (c): a leadership transfer between the old leader's occupancy
    /// snapshot and its pod-CIDR write. The old leader computed the lowest
    /// free block for `a-new` from a snapshot taken under its term; the new
    /// leader then hands that same block to `b-new`. The old leader's write
    /// carries the storage fence on its Lease revision, so it aborts
    /// (`409`) and no Node ever holds an overlapping block: the new leader
    /// later gives `a-new` the next free one from its own snapshot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn a_leadership_transfer_between_snapshot_and_write_never_double_assigns() {
        use rk_api_core::Node;
        use rk_kubelet::api::{NodeObj, Typed};

        use crate::node_ipam::{NodeCidrPolicy, SharedIpam};

        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (raft, _) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let pause: Arc<StdMutex<PauseSlot>> = Arc::new(StdMutex::new(None));
        let store = PausingStore {
            inner: raft,
            pause: Arc::clone(&pause),
            get_pause: Arc::default(),
        };
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        let create = |name: &'static str| {
            let client = client.clone();
            let ctx = ctx.clone();
            async move {
                let mut n = Node::default();
                n.metadata.name = name.to_owned();
                client
                    .create_typed(&ctx, &Typed(n), &CreateOptions::default())
                    .await
                    .unwrap();
            }
        };
        let spec = |name: &'static str| {
            let client = client.clone();
            let ctx = ctx.clone();
            async move {
                let n: NodeObj = client
                    .get_typed(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                    .await
                    .unwrap();
                (n.0.spec.pod_cidr.clone(), n.0.spec.pod_cidrs.clone())
            }
        };
        let policy = || NodeCidrPolicy::new("10.244.0.0/16".parse().unwrap(), 24).unwrap();
        Box::pin(create("a-new")).await;

        let elector = LeaseElector::new(
            client.clone(),
            LeaderElectionConfig::kube_system("kube-controller-manager", "node-1-test"),
        )
        .unwrap();
        let ElectionStep::Acquired(term) = elector.try_acquire_or_renew().await else {
            panic!("expected to acquire the controller-manager Lease");
        };
        let old_leader = LeaseFencedClient::new(
            client.clone(),
            term.clone(),
            "kube-system",
            "kube-controller-manager",
        );

        // 1. The old leader snapshots (only `a-new`: 10.244.0.0/24 is free)
        //    and its fenced Node write pauses before the store.
        let (reached_tx, reached_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *pause.lock().unwrap() = Some((reached_tx, release_rx));
        let old_ipam = SharedIpam::new(policy());
        let delayed = tokio::spawn({
            let old_ipam = old_ipam.clone();
            async move {
                crate::controllers::reconcile_spec_for_test(&old_leader, "a-new", &old_ipam).await
            }
        });
        tokio::time::timeout(core::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the old leader's Node write must reach the store")
            .unwrap();
        assert_eq!(
            old_ipam.with(|a| a.assigned("a-new").map(str::to_owned)),
            Some("10.244.0.0/24".to_owned()),
            "the old leader computed the lowest block from its snapshot"
        );

        // 2. Leadership moves; the new leader assigns that block to a Node
        //    that joined meanwhile.
        let lease = ObjectRef::new(
            GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "kube-controller-manager",
        );
        client
            .patch(
                &ctx,
                &lease,
                PatchBody::merge_patch(Bytes::from_static(
                    br#"{"spec":{"holderIdentity":"node-2-new-leader"}}"#,
                )),
                &PatchOptions::default(),
            )
            .await
            .unwrap();
        Box::pin(create("b-new")).await;
        let new_ipam = SharedIpam::new(policy());
        assert!(
            Box::pin(crate::controllers::reconcile_spec_for_test(
                &client, "b-new", &new_ipam
            ))
            .await
        );
        let b = Box::pin(spec("b-new")).await;
        assert_eq!(
            b,
            ("10.244.0.0/24".to_owned(), vec!["10.244.0.0/24".to_owned()])
        );

        // 3. The old leader's write resumes and is fenced: `a-new` keeps no
        //    range from it.
        release_tx.send(()).unwrap();
        let _old_result = delayed.await.unwrap();
        assert_eq!(Box::pin(spec("a-new")).await, (String::new(), Vec::new()));

        // 4. The new leader gives `a-new` the next block from a new snapshot.
        assert!(
            Box::pin(crate::controllers::reconcile_spec_for_test(
                &client, "a-new", &new_ipam
            ))
            .await
        );
        let a = Box::pin(spec("a-new")).await;
        assert_eq!(
            a,
            ("10.244.1.0/24".to_owned(), vec!["10.244.1.0/24".to_owned()])
        );
        assert_eq!(Box::pin(spec("b-new")).await, b);
    }

    /// Astra R3 P1 (Rule 1): the term EXPIRES while the Lease revision stays
    /// UNCHANGED (no other holder writes it, e.g. a quorum stall). The
    /// `mod_rev` fence alone would still match, so the live-term probe the
    /// fence carries must refuse the delayed write right before its store
    /// batch — both (A) on the first attempt (paused in the pipeline's read
    /// after the dispatch gate passed) and (B) on a CAS-conflict retry
    /// (paused inside the first batch while a concurrent writer bumps the
    /// object) — with `409 Conflict` and ZERO mutation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn delayed_mutation_after_term_expiry_with_unchanged_lease_revision_is_refused() {
        use core::time::Duration;

        const POD_KEY: &str = "/registry/pods/default/fenced-pod";
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (raft, _) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let pause: Arc<StdMutex<PauseSlot>> = Arc::new(StdMutex::new(None));
        let get_pause: Arc<StdMutex<GetPauseSlot>> = Arc::new(StdMutex::new(None));
        let store = PausingStore {
            inner: raft.clone(),
            pause: Arc::clone(&pause),
            get_pause: Arc::clone(&get_pause),
        };
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        client
            .create_typed(&ctx, &namespace("default"), &CreateOptions::default())
            .await
            .unwrap();
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        client
            .create(
                &ctx,
                &pods,
                EncodedBody::new(ContentFormat::Json, Bytes::from_static(FENCED_POD)),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let pod = ObjectRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
            "fenced-pod",
        );
        let mod_rev = |key: Vec<u8>| {
            let raft = raft.clone();
            async move {
                let (e, _) = raft.get(&key, None).await.unwrap();
                e.expect("key present").mod_rev
            }
        };
        let labels = |v: &'static [u8]| PatchBody::merge_patch(Bytes::from_static(v));
        // Short terms: the monotonic write gate closes ~500 ms after acquire.
        let acquire = |lease: &'static str| {
            let client = client.clone();
            async move {
                let elector = LeaseElector::new(
                    client.clone(),
                    LeaderElectionConfig::kube_system(lease, "node-1-test").with_timings(
                        Duration::from_secs(1),
                        Duration::from_millis(500),
                        Duration::from_millis(300),
                    ),
                )
                .unwrap();
                let ElectionStep::Acquired(term) = elector.try_acquire_or_renew().await else {
                    panic!("expected to acquire the {lease} Lease");
                };
                let fenced = LeaseFencedClient::new(client, term.clone(), "kube-system", lease);
                (
                    term,
                    fenced,
                    rk_apiserver::registry::LEASES.key("kube-system", lease),
                )
            }
        };

        // (A) First attempt: the dispatch gate passes, then the pipeline's
        //     read of the Pod stalls past the term deadline.
        let (term, fenced, lease_key) = acquire("kube-controller-manager").await;
        let lease_rev = mod_rev(lease_key.clone().into_bytes()).await;
        let pod_rev = mod_rev(POD_KEY.as_bytes().to_vec()).await;
        let (reached_tx, reached_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *get_pause.lock().unwrap() = Some((POD_KEY.as_bytes().to_vec(), reached_tx, release_rx));
        let delayed = tokio::spawn({
            let (fenced, ctx, pod) = (fenced.clone(), ctx.clone(), pod.clone());
            async move {
                fenced
                    .patch(
                        &ctx,
                        &pod,
                        labels(br#"{"metadata":{"labels":{"fenced":"a"}}}"#),
                        &PatchOptions::default(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(10), reached_rx)
            .await
            .expect("the fenced patch must reach the pipeline read")
            .unwrap();
        tokio::time::sleep(term.remaining() + Duration::from_millis(100)).await;
        assert!(!term.is_valid(), "the term expired");
        assert_eq!(
            mod_rev(lease_key.clone().into_bytes()).await,
            lease_rev,
            "no other holder touched the Lease: the revision fence alone still matches"
        );
        release_tx.send(()).unwrap();
        let err = delayed.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert!(err.to_string().contains("no longer live"), "{err}");
        assert_eq!(
            mod_rev(POD_KEY.as_bytes().to_vec()).await,
            pod_rev,
            "zero mutation"
        );
        assert_eq!(mod_rev(lease_key.into_bytes()).await, lease_rev);

        // (B) CAS retry: the first fenced batch is paused inside the store
        //     while a concurrent (unfenced) writer bumps the Pod and the term
        //     expires with the Lease untouched; the batch then fails its
        //     object precondition and the retry must NOT be proposed.
        let (term, fenced, lease_key) = acquire("kube-scheduler").await;
        let lease_rev = mod_rev(lease_key.clone().into_bytes()).await;
        let (reached_tx, reached_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *pause.lock().unwrap() = Some((reached_tx, release_rx));
        let delayed = tokio::spawn({
            let (fenced, ctx, pod) = (fenced.clone(), ctx.clone(), pod.clone());
            async move {
                fenced
                    .patch(
                        &ctx,
                        &pod,
                        labels(br#"{"metadata":{"labels":{"fenced":"b"}}}"#),
                        &PatchOptions::default(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(10), reached_rx)
            .await
            .expect("the fenced patch must reach the store")
            .unwrap();
        client
            .patch(
                &ctx,
                &pod,
                labels(br#"{"metadata":{"labels":{"other":"writer"}}}"#),
                &PatchOptions::default(),
            )
            .await
            .unwrap();
        let pod_rev = mod_rev(POD_KEY.as_bytes().to_vec()).await;
        tokio::time::sleep(term.remaining() + Duration::from_millis(100)).await;
        assert!(!term.is_valid(), "the term expired");
        release_tx.send(()).unwrap();
        let err = delayed.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert!(err.to_string().contains("no longer live"), "{err}");
        assert_eq!(
            mod_rev(POD_KEY.as_bytes().to_vec()).await,
            pod_rev,
            "zero mutation"
        );
        assert_eq!(mod_rev(lease_key.into_bytes()).await, lease_rev);
    }
}
