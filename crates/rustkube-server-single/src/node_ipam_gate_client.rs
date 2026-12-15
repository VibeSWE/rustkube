//! Test-only [`RkClient`] over [`FakeApiServer`] that makes the Node IPAM
//! races of F-326 D8/D9 deterministic: it can hold a Node LIST's answer
//! (the snapshot is taken when the request is sent, as on a real server)
//! until the test releases it, and it can answer a Node update with a
//! `504` without applying it, keeping the request so the test applies it
//! late (a write whose outcome was ambiguous and that commits afterwards).
//! It can also answer a Node update like an API server that elides an
//! identical update (the stored object at its old `resourceVersion`, not
//! applied), fail the next updates of one named Node with a status code,
//! and count every Node's update attempts (F-326 D19/D21-D24) and GETs
//! (B5). A one-shot hook can run when a named Node's update is sent
//! (F-326 D28: a stall or a side effect at an exact point). It can fail
//! only the assignments of one Node (updates naming a `spec.podCIDR`),
//! forwarding its other writes, and count them (F-326 D32).

use core::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_meta::Status;
use rk_client_api::{
    ClientError, CollectionRef, CreateOptions, DeleteCollectionOptions, DeleteCollectionResult,
    DeleteOptions, DeleteResult, EncodedBody, GetOptions, ListOptions, ListResult,
    MappedWatchStream, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject,
    RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_kubelet::fake::{FakeApiServer, FakeWatch};
use tokio::sync::Notify;

/// A Node update answered `504` and not applied ([`GateClient::lose_next_update`]).
pub(crate) struct LostWrite {
    ctx: RequestContext,
    target: ObjectRef,
    body: EncodedBody,
    opts: UpdateOptions,
}

#[derive(Default)]
struct Gates {
    hold_list: Option<(Arc<Notify>, Arc<Notify>)>,
    lose_update: bool,
    elide_update: bool,
    /// Node name, updates left to fail, status code.
    fail_updates: Option<(String, u32, u16)>,
    /// Node name and status code: its assignments fail, nothing else.
    fail_assignments: Option<(String, u16)>,
    assignments: std::collections::BTreeMap<String, usize>,
    attempts: std::collections::BTreeMap<String, usize>,
    gets: std::collections::BTreeMap<String, usize>,
    on_update: std::collections::BTreeMap<String, UpdateHook>,
    lost: Vec<LostWrite>,
}

/// A hook run once, synchronously, when a Node update is sent
/// ([`GateClient::on_update_of`]).
type UpdateHook = Box<dyn FnOnce(&FakeApiServer) + Send>;

/// See the module docs.
#[derive(Clone)]
pub(crate) struct GateClient {
    inner: FakeApiServer,
    gates: Arc<Mutex<Gates>>,
}

/// A held Node LIST ([`GateClient::hold_next_list`]).
pub(crate) struct HeldList {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl HeldList {
    /// Waits until the held LIST has taken its snapshot.
    pub(crate) async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the held LIST answer (with its old snapshot).
    pub(crate) fn release(&self) {
        self.release.notify_one();
    }
}

impl GateClient {
    pub(crate) fn new(inner: FakeApiServer) -> Self {
        Self {
            inner,
            gates: Arc::new(Mutex::new(Gates::default())),
        }
    }

    fn gates(&self) -> std::sync::MutexGuard<'_, Gates> {
        self.gates.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next Node LIST takes its snapshot when sent, then waits for
    /// [`HeldList::release`] before it answers.
    pub(crate) fn hold_next_list(&self) -> HeldList {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.gates().hold_list = Some((Arc::clone(&entered), Arc::clone(&release)));
        HeldList { entered, release }
    }

    /// The next Node update is answered `504` and kept, not applied.
    pub(crate) fn lose_next_update(&self) {
        self.gates().lose_update = true;
    }

    /// F-326 D19: the next Node update is answered with the stored Node,
    /// unchanged and at its old `resourceVersion`, and not applied (what an
    /// API server that elides an identical update returns).
    pub(crate) fn elide_next_update(&self) {
        self.gates().elide_update = true;
    }

    /// F-326 D19: the next update of Node `name` is refused `422` (not
    /// applied).
    pub(crate) fn refuse_next_update_of(&self, name: &str) {
        self.fail_updates_of(name, 1, 422);
    }

    /// The next `n` updates of Node `name` fail with `code` (not applied).
    pub(crate) fn fail_updates_of(&self, name: &str, n: u32, code: u16) {
        self.gates().fail_updates = Some((name.to_owned(), n, code));
    }

    /// Updates fail no longer (ends [`Self::fail_updates_of`]).
    pub(crate) fn stop_failing_updates(&self) {
        let mut g = self.gates();
        g.fail_updates = None;
        g.fail_assignments = None;
    }

    /// Every assignment of Node `name` (an update naming a `spec.podCIDR`)
    /// fails with `code`, until [`Self::stop_failing_updates`]; its other
    /// updates (fences, taints) are applied.
    pub(crate) fn fail_assignments_of(&self, name: &str, code: u16) {
        self.gates().fail_assignments = Some((name.to_owned(), code));
    }

    /// Every assignment of Node `name` sent so far (failed ones included).
    pub(crate) fn assignments_of(&self, name: &str) -> usize {
        self.gates().assignments.get(name).copied().unwrap_or(0)
    }

    /// Every update of Node `name` sent so far (failed ones included).
    pub(crate) fn updates_of(&self, name: &str) -> usize {
        self.gates().attempts.get(name).copied().unwrap_or(0)
    }

    /// Every GET of Node `name` sent so far (`404`s included).
    pub(crate) fn gets_of(&self, name: &str) -> usize {
        self.gates().gets.get(name).copied().unwrap_or(0)
    }

    /// Runs `hook` once, on the caller's thread, when the next update of
    /// Node `name` is sent (before it is answered).
    pub(crate) fn on_update_of(
        &self,
        name: &str,
        hook: impl FnOnce(&FakeApiServer) + Send + 'static,
    ) {
        self.gates()
            .on_update
            .insert(name.to_owned(), Box::new(hook));
    }

    /// Applies every lost update now (each still preconditioned on the
    /// `resourceVersion` it carried).
    pub(crate) async fn apply_lost(&self) -> Vec<Result<RawObject, ClientError>> {
        let lost = core::mem::take(&mut self.gates().lost);
        let mut out = Vec::new();
        for w in lost {
            out.push(self.inner.update(&w.ctx, &w.target, w.body, &w.opts).await);
        }
        out
    }
}

impl RkClient for GateClient {
    type Watch = FakeWatch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<FakeWatch, T>;

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        if target.gvr.resource == "nodes" {
            *self.gates().gets.entry(target.name.clone()).or_default() += 1;
        }
        <FakeApiServer as RkClient>::get(&self.inner, ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let hold = if collection.gvr.resource == "nodes" {
            self.gates().hold_list.take()
        } else {
            None
        };
        // The fake answers from the state at the time of the call.
        let answer = <FakeApiServer as RkClient>::list(&self.inner, ctx, collection, opts);
        async move {
            let res = answer.await;
            if let Some((entered, release)) = hold {
                entered.notify_one();
                release.notified().await;
            }
            res
        }
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        <FakeApiServer as RkClient>::create(&self.inner, ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let nodes = target.gvr.resource == "nodes";
        let hook = if nodes {
            self.gates().on_update.remove(&target.name)
        } else {
            None
        };
        if let Some(hook) = hook {
            hook(&self.inner);
        }
        let assigning = nodes
            && rk_kubelet::api::decode_message::<rk_api_core::Node>(&body)
                .is_ok_and(|n| !n.spec.pod_cidr.is_empty());
        let (lose, elide, fail) = {
            let mut g = self.gates();
            if nodes {
                *g.attempts.entry(target.name.clone()).or_default() += 1;
            }
            if assigning {
                *g.assignments.entry(target.name.clone()).or_default() += 1;
            }
            let elide = nodes && core::mem::take(&mut g.elide_update);
            let mut fail = None;
            if let Some((name, left, code)) = g.fail_updates.as_mut() {
                if nodes && !elide && *name == target.name {
                    fail = Some(*code);
                    *left = left.saturating_sub(1);
                    if *left == 0 {
                        g.fail_updates = None;
                    }
                }
            }
            if let Some((name, code)) = &g.fail_assignments {
                if assigning && fail.is_none() && *name == target.name {
                    fail = Some(*code);
                }
            }
            (
                nodes && fail.is_none() && core::mem::take(&mut g.lose_update),
                elide,
                fail,
            )
        };
        let inner = self.inner.clone();
        let gates = Arc::clone(&self.gates);
        let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
        async move {
            if let Some(code) = fail {
                return Err(ClientError::from_status(Status::failure(
                    i32::from(code),
                    if code == 422 {
                        "Invalid"
                    } else {
                        "ServiceUnavailable"
                    },
                    "refused",
                )));
            }
            if elide {
                return <FakeApiServer as RkClient>::get(
                    &inner,
                    &ctx,
                    &target,
                    &GetOptions::default(),
                )
                .await;
            }
            if lose {
                gates
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .lost
                    .push(LostWrite {
                        ctx,
                        target,
                        body,
                        opts,
                    });
                return Err(ClientError::from_status(Status::failure(
                    504,
                    "Timeout",
                    "the write was accepted but its outcome is unknown",
                )));
            }
            inner.update(&ctx, &target, body, &opts).await
        }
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
        <FakeApiServer as RkClient>::delete(&self.inner, ctx, target, opts)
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

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        <FakeApiServer as RkClient>::watch_typed(&self.inner, ctx, namespace, opts)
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
}
