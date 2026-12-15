//! F-252 tests: the single-node (standalone) clean-up of the per-port slices
//! an earlier HA voter set left (F-220) never waits for a restart — a failed
//! or skipped clean-up is retried by the standalone follow-up reconciler, a
//! precondition conflict re-lists, and a slice that is not owned is never
//! deleted.

use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, ListOptions, ListResult,
    ObjectRef, PatchBody, PatchOptions, RawObject, ResourceObject, Subresource, UpdateOptions,
    WatchOptions,
};

use super::*;
use crate::bootstrap::{
    BootstrapOutcome, KUBERNETES_OWNED_SLICES_SELECTOR, run_kubernetes_endpoint_slice_reconciler,
};

const MANAGED_BY: &str = "endpointslice.kubernetes.io/managed-by";

/// What [`Faulty`] does to a slice just before the first delete of it.
#[derive(Clone, Copy, Debug)]
enum Touch {
    /// Rewrites it (new `resourceVersion`), still apiserver-owned.
    KeepOwned,
    /// Relabels it to an administrator's `managed-by`.
    MakeForeign,
}

#[derive(Default)]
struct FaultState {
    /// Owned-slice lists still to fail.
    fail_lists: Mutex<usize>,
    /// Owned-slice lists failed so far.
    failed_lists: AtomicUsize,
    /// `(slice name, touch)` applied once before that slice's first delete.
    touch: Mutex<Option<(String, Touch)>>,
    touched: AtomicUsize,
}

/// Decrements `left` unless it is zero; returns whether it did.
fn take_one(left: &Mutex<usize>) -> bool {
    let mut left = left.lock().unwrap();
    let took = *left > 0;
    *left = left.saturating_sub(1);
    took
}

/// [`RkClient`] wrapper injecting the F-252 faults into `inner`: a transient
/// failure of the owned-slice `list`, and a concurrent write (through the
/// unrestricted `admin` client) between that list and a pinned delete.
#[derive(Clone)]
struct Faulty<C> {
    inner: C,
    admin: Client,
    state: Arc<FaultState>,
}

impl<C: RkClient> Faulty<C> {
    fn new(inner: C, admin: Client) -> Self {
        Self {
            inner,
            admin,
            state: Arc::new(FaultState::default()),
        }
    }

    fn fail_next_lists(&self, n: usize) {
        *self.state.fail_lists.lock().unwrap() = n;
    }

    fn touch_before_delete(&self, name: &str, touch: Touch) {
        *self.state.touch.lock().unwrap() = Some((name.to_owned(), touch));
    }

    fn failed_lists(&self) -> usize {
        self.state.failed_lists.load(Ordering::SeqCst)
    }

    fn touched(&self) -> usize {
        self.state.touched.load(Ordering::SeqCst)
    }

    fn take_touch(&self, target: &ObjectRef) -> Option<Touch> {
        if target.gvr.resource != "endpointslices" {
            return None;
        }
        let mut slot = self.state.touch.lock().unwrap();
        match slot.as_ref() {
            Some((name, _)) if *name == target.name => slot.take().map(|(_, t)| t),
            _ => None,
        }
    }

    async fn apply_touch(&self, name: &str, touch: Touch) {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let get = self
            .admin
            .get_typed::<EndpointSliceObj>(&ctx, ns, name, &get);
        let mut slice = get.await.unwrap();
        let labels = slice.0.metadata.labels.get_or_insert_with(BTreeMap::new);
        match touch {
            Touch::KeepOwned => labels.insert("touched".to_owned(), "true".to_owned()),
            Touch::MakeForeign => labels.insert(MANAGED_BY.to_owned(), "admin-tool".to_owned()),
        };
        let update = UpdateOptions::default();
        let update = self.admin.update_typed(&ctx, &slice, &update);
        update.await.unwrap();
        self.state.touched.fetch_add(1, Ordering::SeqCst);
    }
}

impl<C: RkClient> RkClient for Faulty<C> {
    type Watch = C::Watch;
    type TypedWatch<T: ResourceObject> = C::TypedWatch<T>;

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
        let fail = collection.gvr.resource == "endpointslices"
            && opts.label_selector == KUBERNETES_OWNED_SLICES_SELECTOR
            && take_one(&self.state.fail_lists);
        if fail {
            self.state.failed_lists.fetch_add(1, Ordering::SeqCst);
        }
        async move {
            if fail {
                return Err(ClientError::transport("injected transient failure (F-252)"));
            }
            self.inner.list(ctx, collection, opts).await
        }
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        let touch = self.take_touch(target);
        async move {
            if let Some(touch) = touch {
                self.apply_touch(&target.name, touch).await;
            }
            self.inner.delete(ctx, target, opts).await
        }
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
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

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        self.inner.watch_typed(ctx, namespace, opts)
    }
}

/// HA voters `.11`/`.12` on 6443 plus one voter per extra port in `extra`
/// (`.13`, `.14`, ...) publish, leaving owned `kubernetes-<port>` slices.
async fn ha_left_port_slices(store: &RaftStore, extra: &[u16]) {
    for (o, port) in [(11, 6443), (12, 6443)] {
        renew_and_reconcile(&mut voter_on(store, o, port)).await;
    }
    for (o, &port) in (13_u8..).zip(extra) {
        renew_and_reconcile(&mut voter_on(store, o, port)).await;
    }
}

/// The single-node startup bootstrap of voter `.11` (Steady plan) over `boot`.
async fn single_node_restart<C>(store: &RaftStore, boot: &C) -> BootstrapOutcome
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    Box::pin(bootstrap_cluster_with_outcome(
        boot,
        store,
        &voter_config(11),
        6443,
        BootstrapPlan::Steady,
    ))
    .await
    .unwrap()
}

/// Runs the standalone follow-up reconciler for `outcome` exactly as the
/// single-node server spawns it (its production private loopbacks and
/// authorizers) until it finishes.
async fn follow_up(store: RaftStore, outcome: BootstrapOutcome) {
    if !outcome.needs_slice_follow_up() {
        return;
    }
    let audit = Arc::new(crate::audit::AuditSink::new(64, None).unwrap());
    let slice = crate::server::kubernetes_slice_reconciler_loopback(&store, &audit);
    let alloc = voter_config(11).service_alloc_config();
    let cleanup = crate::server::kubernetes_service_endpoints_loopback(
        &store,
        alloc,
        &audit,
        crate::config::DEFAULT_EVENT_TTL,
    );
    let ctl = rk_informer::ShutdownController::new();
    let run = run_kubernetes_endpoint_slice_reconciler(
        store,
        slice,
        cleanup,
        outcome.pending_kubernetes_slice,
        ctl.signal(),
    );
    tokio::time::timeout(Duration::from_secs(20), Box::pin(run))
        .await
        .expect("the standalone follow-up never finished");
}

/// `managed-by` of slice `name`.
async fn manager_of(client: &Client, name: &str) -> Option<String> {
    let ctx = RequestContext::new(bootstrap_identity());
    let ns = NamespaceScope::Namespaced("default".to_owned());
    let get = GetOptions::default();
    let get = client.get_typed::<EndpointSliceObj>(&ctx, ns, name, &get);
    get.await
        .unwrap()
        .0
        .metadata
        .label(MANAGED_BY)
        .map(str::to_owned)
}

/// A transient failure of the first clean-up leaves the stale per-port
/// slice; the standalone follow-up reconciler later removes it, and only it.
#[tokio::test]
async fn a_failed_first_cleanup_is_retried_by_the_standalone_follow_up() {
    let (store, client, _clock) = cluster().await;
    ha_left_port_slices(&store, &[7443]).await;
    create_lookalike_slice(&client, "kubernetes-9443", "admin-tool").await;
    create_lookalike_slice(&client, "kubernetes-08443", "rustkube-apiserver").await;

    let boot = Faulty::new(client.clone(), client.clone());
    boot.fail_next_lists(1);
    let outcome = single_node_restart(&store, &boot).await;
    assert_eq!(boot.failed_lists(), 1, "the clean-up list never ran");
    let left = [
        "kubernetes",
        "kubernetes-08443",
        "kubernetes-7443",
        "kubernetes-9443",
    ];
    assert_eq!(slice_names(&client).await, left, "first clean-up must fail");

    follow_up(store.clone(), outcome).await;
    let after = ["kubernetes", "kubernetes-08443", "kubernetes-9443"];
    assert_eq!(
        slice_names(&client).await,
        after,
        "F-252: the stale kubernetes-7443 waits for a restart"
    );
    assert_eq!(
        manager_of(&client, "kubernetes-9443").await.as_deref(),
        Some("admin-tool")
    );
    let main = slice_groups(&client).await.into_iter().next().unwrap();
    assert_eq!(main, ("kubernetes".to_owned(), 6443, ips(&[11])));
}

/// A clean-up skipped because `kubernetes` was terminating on a finalizer
/// runs once the follow-up has recreated `kubernetes`.
#[tokio::test]
async fn a_cleanup_skipped_for_a_terminating_kubernetes_slice_runs_after_it_settles() {
    let (store, client, _clock) = cluster().await;
    ha_left_port_slices(&store, &[7443]).await;
    let ctx = RequestContext::new(bootstrap_identity());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    // Replace `kubernetes` with an owned IPv6 slice held by a finalizer.
    let del = DeleteOptions::default();
    let del = client.delete_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &del);
    del.await.unwrap();
    let mut v6 = crate::bootstrap::kubernetes_endpoint_slice_for(&[ip(11)], 6443);
    v6.0.address_type = "IPv6".to_owned();
    v6.0.metadata.finalizers = vec!["example.com/hold".to_owned()];
    v6.0.endpoints = Some(vec![rk_api_discovery::Endpoint {
        addresses: Some(vec!["2001:db8::9".to_owned()]),
        ..rk_api_discovery::Endpoint::default()
    }]);
    let create = CreateOptions::default();
    let create = client.create_typed(&ctx, &v6, &create);
    create.await.unwrap();

    let outcome = single_node_restart(&store, &client).await;
    assert!(outcome.pending_kubernetes_slice.is_some());
    assert!(
        slice_names(&client)
            .await
            .contains(&"kubernetes-7443".to_owned()),
        "the clean-up must wait for kubernetes"
    );

    let task = tokio::spawn(follow_up(store.clone(), outcome));
    let get = GetOptions::default();
    let get = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &get);
    let mut held = get.await.unwrap();
    assert!(held.0.metadata.deletion_timestamp.is_some());
    held.0.metadata.finalizers.clear();
    let release = UpdateOptions::default();
    let release = client.update_typed(&ctx, &held, &release);
    release.await.unwrap();
    task.await.unwrap();

    assert_eq!(
        slice_names(&client).await,
        ["kubernetes"],
        "F-252: the stale kubernetes-7443 waits for a restart"
    );
    let main = slice_groups(&client).await.into_iter().next().unwrap();
    assert_eq!(main, ("kubernetes".to_owned(), 6443, ips(&[11])));
}

/// The internal bootstrap chain (gate inactive until activated), as the
/// single-node startup runs it.
fn gated_boot(store: &RaftStore) -> (crate::authz::BootstrapPhaseGate, Client) {
    let set = crate::authz::build_authorizer_with(
        store.clone(),
        "single".to_owned(),
        Arc::new(core::sync::atomic::AtomicBool::new(false)),
        Arc::new(core::sync::atomic::AtomicBool::new(false)),
        false,
    )
    .unwrap();
    let pipeline = ApiPipeline::new(store.clone()).with_authorizer(set.internal_bootstrap);
    (set.bootstrap_gate, LoopbackClient::new(Arc::new(pipeline)))
}

/// A pinned delete that hits 409 (the slice was rewritten between the list
/// and the delete) re-lists and deletes the slice again while still owned.
#[tokio::test]
async fn a_pinned_delete_conflict_relists_and_removes_the_still_owned_slice() {
    let (store, client, _clock) = cluster().await;
    ha_left_port_slices(&store, &[7443]).await;
    let (gate, boot) = gated_boot(&store);
    let boot = Faulty::new(boot, client.clone());
    boot.touch_before_delete("kubernetes-7443", Touch::KeepOwned);
    let ctx = RequestContext::new(bootstrap_identity());
    {
        let _active = gate.activate();
        let publish = publish_boot_endpoints(&boot, &ctx, false, Some(ip(11)), 6443);
        Box::pin(publish).await.unwrap();
    }
    assert_eq!(boot.touched(), 1, "the conflict was never injected");
    assert_eq!(
        slice_names(&client).await,
        ["kubernetes"],
        "F-252: a 409 on the pinned delete is treated as done"
    );
}

/// A slice relabelled foreign between the list and the pinned delete, an
/// administrator's per-port slice, and an owned-label slice under a
/// non-canonical name are never deleted.
#[tokio::test]
async fn foreign_and_lookalike_slices_are_never_deleted() {
    let (store, client, _clock) = cluster().await;
    ha_left_port_slices(&store, &[7443, 8443]).await;
    create_lookalike_slice(&client, "kubernetes-9443", "admin-tool").await;
    create_lookalike_slice(&client, "kubernetes-08443", "rustkube-apiserver").await;
    let (gate, boot) = gated_boot(&store);
    let boot = Faulty::new(boot, client.clone());
    boot.touch_before_delete("kubernetes-8443", Touch::MakeForeign);
    let ctx = RequestContext::new(bootstrap_identity());
    {
        let _active = gate.activate();
        let publish = publish_boot_endpoints(&boot, &ctx, false, Some(ip(11)), 6443);
        Box::pin(publish).await.unwrap();
    }
    assert_eq!(boot.touched(), 1, "the relabel was never injected");
    let kept = [
        "kubernetes",
        "kubernetes-08443",
        "kubernetes-8443",
        "kubernetes-9443",
    ];
    assert_eq!(slice_names(&client).await, kept);
    for name in ["kubernetes-8443", "kubernetes-9443"] {
        assert_eq!(
            manager_of(&client, name).await.as_deref(),
            Some("admin-tool")
        );
    }
}
