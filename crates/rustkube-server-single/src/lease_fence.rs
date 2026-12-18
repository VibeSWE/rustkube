//! Lease-term fencing state for the HA controller-manager and scheduler.
//!
//! [`crate::audit::AuditingLoopback::with_lease_fence`] binds an HA voter's
//! in-process loopback client to an active `coordination.k8s.io/v1`
//! [`LeaseTerm`] via [`LeaseFence`] and fences every mutating verb (`create`,
//! `update`, `patch`, `delete`, `delete_collection`, `update_subresource`,
//! `patch_subresource`, `create_subresource` — which covers Pod `binding`,
//! `eviction`, and `token`) TWICE:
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
//! `mod_rev`. When the same live term has already recorded the newer revision,
//! `ApiPipeline::write_batch_def` refreshes the fence (and retries the
//! atomically aborted batch once) so a self-renewal does not surface a
//! spurious `409`; otherwise the affected mutation fails with `409` and the
//! controller retries it under the refreshed token (never a false commit).
//! Reads, lists, and watches pass through unfenced.

use core::fmt;
use std::sync::Arc;

use bytes::Bytes;
use rk_api_meta::Status;
use rk_api_meta::status::reason;
use rk_apiserver::{FenceLiveness, StorageFence};
use rk_client_api::ClientError;
use rk_controller_runtime::LeaseTerm;
use rk_store_api::Revision;

/// Lease-term fencing state attached to
/// [`crate::audit::AuditingLoopback::with_lease_fence`].
#[derive(Clone)]
pub(crate) struct LeaseFence {
    term: LeaseTerm,
    /// Storage key of the fencing `Lease` object.
    lease_key: Bytes,
    /// `term`'s liveness probe, shared by every fence issued for this term.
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

    fn current_mod_rev(&self) -> Option<Revision> {
        let token = self.0.check_write_gate().ok()?;
        token.resource_version.parse::<u64>().ok().map(Revision)
    }
}

impl fmt::Debug for LeaseFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseFence")
            .field("holder_identity", &self.term.holder_identity())
            .field("lease_transitions", &self.term.lease_transitions())
            .field("lease_key", &String::from_utf8_lossy(&self.lease_key))
            .field("valid", &self.term.is_valid())
            .finish_non_exhaustive()
    }
}

impl LeaseFence {
    /// Creates fencing state bound to `term`, the leadership term of
    /// `Lease/<lease_namespace>/<lease_name>`.
    pub(crate) fn new(term: LeaseTerm, lease_namespace: &str, lease_name: &str) -> Self {
        let lease_key =
            Bytes::from(rk_apiserver::registry::LEASES.key(lease_namespace, lease_name));
        let live: Arc<dyn FenceLiveness> = Arc::new(TermLiveness(term.clone()));
        Self {
            term,
            lease_key,
            live,
        }
    }

    /// Dispatch gate: fails closed (`409 Conflict`) unless `term` is still the
    /// active, unexpired leadership term; returns the commit-time
    /// [`StorageFence`] on the term's observed Lease `mod_rev`.
    pub(crate) fn gate(&self, verb: &str) -> Result<StorageFence, ClientError> {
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

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex as StdMutex};

    use bytes::Bytes;
    use rk_api_core::Namespace;
    use rk_api_meta::ObjectMeta;
    use rk_apiserver::{ApiPipeline, LoopbackClient};
    use rk_client_api::{
        CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions, DeleteOptions,
        EncodedBody, GetOptions, GroupVersionResource, Identity, NamespaceScope, ObjectRef,
        PatchBody, PatchOptions, RequestContext, ResourceObject, RkClient, Subresource,
        UpdateOptions,
    };
    use rk_controller_runtime::{ElectionStep, LeaderElectionConfig, LeaseElector};
    use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision,
        StoreError, TxnOutcome, TxnRequest,
    };
    use rk_wal::{Geometry, MemStore};
    use tokio::sync::oneshot;

    use crate::audit::{AuditSink, AuditingLoopback};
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
        let sink = Arc::new(AuditSink::new(64, None).unwrap());
        let fenced = AuditingLoopback::new(client.clone(), Arc::clone(&sink)).with_lease_fence(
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
    /// mutation has passed [`AuditingLoopback`]'s lease-fence dispatch gate and
    /// the whole apiserver pipeline, but nothing is committed yet.
    type PauseGate = (oneshot::Sender<()>, oneshot::Receiver<()>);
    type RecordedBatch = Vec<(Bytes, ExpectRev, bool)>;

    #[derive(Clone)]
    struct PausingStore {
        inner: RaftStore,
        pause: Arc<StdMutex<PauseSlot>>,
        extra_pauses: Arc<StdMutex<VecDeque<PauseGate>>>,
        get_pause: Arc<StdMutex<GetPauseSlot>>,
        fenced_attempts: Arc<AtomicUsize>,
        recorded_batches: Arc<StdMutex<Vec<RecordedBatch>>>,
        next_err: Arc<StdMutex<Option<StoreError>>>,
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
                    this.fenced_attempts.fetch_add(1, Ordering::SeqCst);
                    let sig: Vec<(Bytes, ExpectRev, bool)> = req
                        .ops
                        .iter()
                        .map(|op| (op.key.clone(), op.expect, op.op.is_check()))
                        .collect();
                    this.recorded_batches
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(sig);
                    let first = this
                        .pause
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    first.or_else(|| {
                        this.extra_pauses
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .pop_front()
                    })
                } else {
                    None
                };
                if let Some((reached, release)) = slot {
                    let _sent = reached.send(());
                    let _released = release.await;
                }
                if fenced {
                    if let Some(err) = this
                        .next_err
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        return Err(err);
                    }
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
            extra_pauses: Arc::default(),
            get_pause: Arc::default(),
            fenced_attempts: Arc::default(),
            recorded_batches: Arc::default(),
            next_err: Arc::default(),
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
        let sink = Arc::new(AuditSink::new(64, None).unwrap());
        let fenced = AuditingLoopback::new(client.clone(), Arc::clone(&sink)).with_lease_fence(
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

        // 3. Resume the delayed write: the store aborts it atomically and the
        //    audit sink records the 409 Conflict outcome.
        release_tx.send(()).unwrap();
        let err = delayed.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert!(err.to_string().contains("fence"), "{err}");
        assert!(
            sink.any(|r| r.verb == "create" && r.resource == "pods" && r.status_code == 409),
            "rejected commit-fenced mutation must record a 409 audit event"
        );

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
            extra_pauses: Arc::default(),
            get_pause: Arc::clone(&get_pause),
            fenced_attempts: Arc::default(),
            recorded_batches: Arc::default(),
            next_err: Arc::default(),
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
                let sink = Arc::new(AuditSink::new(64, None).unwrap());
                let fenced = AuditingLoopback::new(client, sink).with_lease_fence(
                    term.clone(),
                    "kube-system",
                    lease,
                );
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

    #[tokio::test]
    async fn auditing_loopback_with_lease_fence_enforces_dispatch_and_format_preservation() {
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
        let raw = LoopbackClient::new(Arc::new(ApiPipeline::new(store)));
        let sink = Arc::new(crate::audit::AuditSink::new(16, None).unwrap());
        let auditing = crate::audit::AuditingLoopback::new(raw.clone(), sink);
        let ctx = RequestContext::new(Identity::kube_controller_manager());

        let elector = LeaseElector::new(
            raw.clone(),
            LeaderElectionConfig::kube_system("kube-controller-manager", "node-audit-fence"),
        )
        .unwrap();
        let ElectionStep::Acquired(term) = elector.try_acquire_or_renew().await else {
            panic!("expected to acquire Lease");
        };
        let fenced = auditing
            .with_lease_fence(term.clone(), "kube-system", "kube-controller-manager")
            .with_format(ContentFormat::Json);

        // Live term commits a create.
        let ns = namespace("audit-fenced-ok");
        fenced
            .create_typed(&ctx, &ns, &CreateOptions::default())
            .await
            .unwrap();
        // Reads succeed even after revocation.
        term.revoke();
        let got: NamespaceObj = fenced
            .get_typed(
                &ctx,
                NamespaceScope::Cluster,
                "audit-fenced-ok",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(got.0.metadata.name, "audit-fenced-ok");
        // Revoked term fails closed with 409 Conflict on mutating verbs (create, update, delete).
        let err = fenced
            .create_typed(
                &ctx,
                &namespace("audit-fenced-denied"),
                &CreateOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(err.is_conflict(), "create must fail closed: {err}");
        let err = fenced
            .update_typed(&ctx, &got, &UpdateOptions::default())
            .await
            .unwrap_err();
        assert!(err.is_conflict(), "update must fail closed: {err}");
        let err = fenced
            .delete_typed::<NamespaceObj>(
                &ctx,
                NamespaceScope::Cluster,
                "audit-fenced-ok",
                &DeleteOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(err.is_conflict(), "delete must fail closed: {err}");
    }

    struct RetryHarness {
        store: PausingStore,
        client: LoopbackClient<PausingStore>,
        ctx: RequestContext,
        elector: LeaseElector<LoopbackClient<PausingStore>>,
        sink: Arc<AuditSink>,
        fenced: AuditingLoopback<PausingStore>,
    }

    async fn retry_harness(
        lease_name: &'static str,
        renew_deadline: core::time::Duration,
    ) -> RetryHarness {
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
        let store = PausingStore {
            inner: raft,
            pause: Arc::default(),
            extra_pauses: Arc::default(),
            get_pause: Arc::default(),
            fenced_attempts: Arc::default(),
            recorded_batches: Arc::default(),
            next_err: Arc::default(),
        };
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store.clone())));
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        client
            .create_typed(&ctx, &namespace("default"), &CreateOptions::default())
            .await
            .unwrap();
        let cfg = LeaderElectionConfig::kube_system(lease_name, "node-1-test").with_timings(
            core::time::Duration::from_secs(15),
            renew_deadline,
            core::time::Duration::from_millis(50),
        );
        let elector = LeaseElector::new(client.clone(), cfg).unwrap();
        let ElectionStep::Acquired(term) = elector.try_acquire_or_renew().await else {
            panic!("expected to acquire {lease_name}");
        };
        let sink = Arc::new(AuditSink::new(64, None).unwrap());
        let fenced = AuditingLoopback::new(client.clone(), Arc::clone(&sink)).with_lease_fence(
            term,
            "kube-system",
            lease_name,
        );
        RetryHarness {
            store,
            client,
            ctx,
            elector,
            sink,
            fenced,
        }
    }

    impl RetryHarness {
        fn arm_pause(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (reached_tx, reached_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            self.store
                .extra_pauses
                .lock()
                .unwrap()
                .push_back((reached_tx, release_rx));
            (reached_rx, release_tx)
        }

        fn attempts(&self) -> usize {
            self.store.fenced_attempts.load(Ordering::SeqCst)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_renewal_during_fenced_write_retries_once_and_commits_once() {
        let h = retry_harness("kcm-self-renew", core::time::Duration::from_secs(10)).await;
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        let (reached, release) = h.arm_pause();
        let write = tokio::spawn({
            let fenced = h.fenced.clone();
            let ctx = h.ctx.clone();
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
        tokio::time::timeout(core::time::Duration::from_secs(5), reached)
            .await
            .unwrap()
            .unwrap();
        let step = h.elector.try_acquire_or_renew().await;
        assert!(matches!(step, ElectionStep::Renewed(_)), "{step:?}");
        release.send(()).unwrap();
        write
            .await
            .unwrap()
            .expect("self-renewed write must succeed");
        assert_eq!(h.attempts(), 2);
        // Verify primary mutation + all side-op keys/preconditions are identical
        // across attempts and only the trailing Lease fence revision advanced.
        let batches = h.store.recorded_batches.lock().unwrap().clone();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), batches[1].len());
        let fence_idx = batches[0].len() - 1;
        assert_eq!(&batches[0][..fence_idx], &batches[1][..fence_idx]);
        assert_eq!(batches[0][fence_idx].0, batches[1][fence_idx].0);
        assert!(batches[0][fence_idx].2 && batches[1][fence_idx].2);
        assert_ne!(batches[0][fence_idx].1, batches[1][fence_idx].1);
        let pod_ref = ObjectRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
            "fenced-pod",
        );
        assert!(
            h.client
                .get(&h.ctx, &pod_ref, &GetOptions::default())
                .await
                .is_ok()
        );
        assert_eq!(h.sink.total_events(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_renewal_with_simultaneous_object_conflict_fails_without_overwriting() {
        let h = retry_harness("kcm-obj-conflict", core::time::Duration::from_secs(10)).await;
        let cms = CollectionRef::new(
            GroupVersionResource::core_v1("configmaps"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        let created = h
            .client
            .create(
                &h.ctx,
                &cms,
                EncodedBody::new(
                    ContentFormat::Json,
                    Bytes::from_static(
                        br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1","namespace":"default"},"data":{"k":"v0"}}"#,
                    ),
                ),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let cm_ref = ObjectRef::new(
            GroupVersionResource::core_v1("configmaps"),
            NamespaceScope::Namespaced("default".to_owned()),
            "cm1",
        );
        let (reached, release) = h.arm_pause();
        let stale_body = format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm1","namespace":"default","resourceVersion":"{}"}},"data":{{"k":"stale"}}}}"#,
            created.resource_version
        );
        let write = tokio::spawn({
            let fenced = h.fenced.clone();
            let ctx = h.ctx.clone();
            let cm_ref = cm_ref.clone();
            async move {
                fenced
                    .update(
                        &ctx,
                        &cm_ref,
                        EncodedBody::new(ContentFormat::Json, Bytes::from(stale_body)),
                        &UpdateOptions::default(),
                    )
                    .await
            }
        });
        tokio::time::timeout(core::time::Duration::from_secs(5), reached)
            .await
            .unwrap()
            .unwrap();
        // Concurrent out-of-band object update AND same-term self-renewal.
        h.client
            .patch(
                &h.ctx,
                &cm_ref,
                PatchBody::merge_patch(Bytes::from_static(br#"{"data":{"k":"winner"}}"#)),
                &PatchOptions::default(),
            )
            .await
            .unwrap();
        assert!(matches!(
            h.elector.try_acquire_or_renew().await,
            ElectionStep::Renewed(_)
        ));
        release.send(()).unwrap();
        let err = write.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert_eq!(h.attempts(), 2);
        let live = h
            .client
            .get(&h.ctx, &cm_ref, &GetOptions::default())
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&live.body.bytes).contains("winner"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn takeover_between_retry_attempts_aborts_with_409() {
        let h = retry_harness("kcm-takeover", core::time::Duration::from_secs(10)).await;
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        let (r0, rel0) = h.arm_pause();
        let (r1, rel1) = h.arm_pause();
        let write = tokio::spawn({
            let fenced = h.fenced.clone();
            let ctx = h.ctx.clone();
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
        tokio::time::timeout(core::time::Duration::from_secs(5), r0)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            h.elector.try_acquire_or_renew().await,
            ElectionStep::Renewed(_)
        ));
        rel0.send(()).unwrap();
        tokio::time::timeout(core::time::Duration::from_secs(5), r1)
            .await
            .unwrap()
            .unwrap();
        let lease_ref = ObjectRef::new(
            GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "kcm-takeover",
        );
        h.client
            .patch(
                &h.ctx,
                &lease_ref,
                PatchBody::merge_patch(Bytes::from_static(
                    br#"{"spec":{"holderIdentity":"node-2-usurper"}}"#,
                )),
                &PatchOptions::default(),
            )
            .await
            .unwrap();
        rel1.send(()).unwrap();
        let err = write.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert_eq!(h.attempts(), 2);
        let pod_ref = ObjectRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
            "fenced-pod",
        );
        assert!(
            h.client
                .get(&h.ctx, &pod_ref, &GetOptions::default())
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expiry_before_retry_aborts_without_second_attempt() {
        let h = retry_harness("kcm-expiry", core::time::Duration::from_millis(150)).await;
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        let (r0, rel0) = h.arm_pause();
        let write = tokio::spawn({
            let fenced = h.fenced.clone();
            let ctx = h.ctx.clone();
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
        tokio::time::timeout(core::time::Duration::from_secs(5), r0)
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(core::time::Duration::from_millis(250)).await;
        let lease_ref = ObjectRef::new(
            GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "kcm-expiry",
        );
        h.client
            .patch(
                &h.ctx,
                &lease_ref,
                PatchBody::merge_patch(Bytes::from_static(br#"{"spec":{"leaseTransitions":2}}"#)),
                &PatchOptions::default(),
            )
            .await
            .unwrap();
        rel0.send(()).unwrap();
        let err = write.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert_eq!(h.attempts(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repeated_self_renewal_across_both_attempts_returns_409() {
        let h = retry_harness("kcm-repeat", core::time::Duration::from_secs(10)).await;
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        let (r0, rel0) = h.arm_pause();
        let (r1, rel1) = h.arm_pause();
        let write = tokio::spawn({
            let fenced = h.fenced.clone();
            let ctx = h.ctx.clone();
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
        tokio::time::timeout(core::time::Duration::from_secs(5), r0)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            h.elector.try_acquire_or_renew().await,
            ElectionStep::Renewed(_)
        ));
        rel0.send(()).unwrap();
        tokio::time::timeout(core::time::Duration::from_secs(5), r1)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            h.elector.try_acquire_or_renew().await,
            ElectionStep::Renewed(_)
        ));
        rel1.send(()).unwrap();
        let err = write.await.unwrap().unwrap_err();
        assert!(err.is_conflict(), "{err}");
        assert_eq!(h.attempts(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ambiguous_storage_error_never_retries() {
        let h = retry_harness("kcm-uncertain", core::time::Duration::from_secs(10)).await;
        let pods = CollectionRef::new(
            GroupVersionResource::core_v1("pods"),
            NamespaceScope::Namespaced("default".to_owned()),
        );
        let (r0, rel0) = h.arm_pause();
        let write = tokio::spawn({
            let fenced = h.fenced.clone();
            let ctx = h.ctx.clone();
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
        tokio::time::timeout(core::time::Duration::from_secs(5), r0)
            .await
            .unwrap()
            .unwrap();
        *h.store.next_err.lock().unwrap() = Some(StoreError::UncertainWrite);
        rel0.send(()).unwrap();
        let err = write.await.unwrap().unwrap_err();
        assert!(!err.is_conflict(), "must surface 504, not 409: {err}");
        assert_eq!(h.attempts(), 1);
    }
}
