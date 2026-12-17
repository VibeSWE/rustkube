//! The ONE gate every target mutation passes (R16 P0-2).
//!
//! [`TargetGate`] privately owns the target [`RemoteClient`]. Reads are
//! passed through; every write verb (`POST`, `PUT`, subresource `PUT`,
//! `DELETE`) first asks the mirror's GVR filter and is refused with
//! [`MirrorErrorKind::ExcludedWrite`](crate::MirrorErrorKind::ExcludedWrite)
//! — before any byte is sent — when the request's GVR is excluded.
//!
//! No other module holds the target `RemoteClient`, so an engine path that
//! derives a collection on its own (a CRD teardown draining instances, the
//! missing-Namespace helper, an owner repair, a finalizer strip, a `/status`
//! or `/finalize` write, a prune) cannot bypass `--exclude-gvr`: the
//! exclusion is enforced structurally, the same way
//! [`ReadOnlySource`](crate::ReadOnlySource) enforces `GET`-only access.

use core::future::Future;
use core::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};

use bytes::Bytes;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GetOptions, GroupVersionResource, ListOptions, ListResult, ObjectRef, RawObject,
    RequestContext, RkClient as _, Subresource, UpdateOptions,
};
use rk_client_remote::RemoteClient;

use crate::discovery::DiscoveryFilter;
use crate::error::MirrorError;

/// Live source revalidation a target `POST` runs UNDER the dispatch fence's
/// read guard, after the guard is acquired and immediately before the permit
/// check and dispatch (R27 P1-1 / P1-2): a filter publication that holds the
/// `POST` up can no longer widen the window between the source check and the
/// write.
pub(crate) trait SourceRecheck: Send + Sync + core::fmt::Debug {
    /// `Ok(true)` while the source object the `POST` mirrors is still the
    /// expected incarnation. Must only read the SOURCE cluster (never this
    /// gate's fence).
    fn still_current(&self)
    -> Pin<Box<dyn Future<Output = Result<bool, MirrorError>> + Send + '_>>;
}

#[derive(Clone, Debug, Default)]
struct GateFilterState {
    filter: Option<DiscoveryFilter>,
    /// Monotonic global protection/filter epoch (R23 P0-4): incremented on
    /// every filter install, invalidation, refresh, or CRD protection change
    /// across ALL groups so an in-flight cascade scan cannot authorize a
    /// delete or terminating PUT under an obsolete filter snapshot.
    epoch: u64,
}

/// Filter-enforcing wrapper around the target client (see the module docs).
#[derive(Clone, Debug)]
pub(crate) struct TargetGate {
    // Private by design: the ONLY path to a target write verb is a method
    // of this type, and every one of them calls `permit` first.
    client: RemoteClient,
    ctx: RequestContext,
    /// GVRs the mirror must never mutate (`None`: nothing is excluded, e.g.
    /// a bare client used by tests or the read-only verifier) paired with the
    /// monotonic global protection epoch (R23 P0-4). Stored behind an
    /// `Arc<RwLock<_>>` so live filter re-resolution (e.g. a late CRD
    /// resolving a non-`vN` two-part rule, R20 P0-5) atomically updates every
    /// cloned handle of this engine's target client.
    filter: Arc<RwLock<GateFilterState>>,
    /// Async dispatch fence shared by every clone (R24 P0-4, R25 P0-4):
    /// EVERY write verb (`POST`, `PUT`, subresource `PUT`, `DELETE`) holds its
    /// READ guard from the epoch/permit check through the whole remote
    /// dispatch (credential loading included); every filter
    /// publication / epoch bump takes its WRITE guard only for the in-memory
    /// swap. `tokio::sync::RwLock` is write-preferring, so a pending filter
    /// expansion blocks every LATER destructive dispatch, which then observes
    /// the new epoch and fails closed. Lock order: the fence is always taken
    /// BEFORE the inner `std` lock, and a fence holder never awaits anything
    /// that needs the opposite fence mode (reads only send one HTTP request;
    /// writes never await I/O), so it cannot deadlock.
    fence: Arc<tokio::sync::RwLock<()>>,
}

impl TargetGate {
    pub(crate) fn new(client: RemoteClient, ctx: RequestContext) -> Self {
        Self {
            client,
            ctx,
            filter: Arc::new(RwLock::new(GateFilterState::default())),
            fence: Arc::new(tokio::sync::RwLock::new(())),
        }
    }

    /// Installs a fresh exclusion filter handle (detached from any earlier
    /// clone of this `TargetClient`) enforced on every mutation.
    pub(crate) fn set_filter(&mut self, filter: DiscoveryFilter) {
        self.filter = Arc::new(RwLock::new(GateFilterState {
            filter: Some(filter),
            epoch: 1,
        }));
    }

    /// Updates the installed exclusion filter in place across all shared
    /// clones of this gate (R20 P0-5) and advances the global protection
    /// epoch (R23 P0-4).
    ///
    /// R24 P0-4: publication waits for every in-flight destructive dispatch
    /// (which holds the fence's read guard) and is ordered strictly before
    /// every destructive dispatch that has not yet passed its epoch check.
    pub(crate) async fn update_filter(&self, filter: DiscoveryFilter) {
        let _fence = self.fence.write().await;
        let mut guard = self.filter.write().unwrap_or_else(PoisonError::into_inner);
        guard.filter = Some(filter);
        guard.epoch = guard.epoch.saturating_add(1);
    }

    /// Applies `edit` to the installed exclusion filter (if any) AND advances
    /// the global protection epoch as ONE publication under ONE fence write
    /// guard (R25 P0-3): no write dispatch can observe the epoch bump without
    /// the filter change or vice versa, and the edit is applied to the
    /// CURRENT filter (never a stale snapshot taken before an `.await`).
    pub(crate) async fn modify_filter(&self, edit: impl FnOnce(&mut DiscoveryFilter)) {
        let _fence = self.fence.write().await;
        let mut guard = self.filter.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(filter) = guard.filter.as_mut() {
            edit(filter);
        }
        guard.epoch = guard.epoch.saturating_add(1);
    }

    /// Advances the global protection epoch across all shared clones of this
    /// gate (e.g. on a CRD rule/protection change even without a two-part
    /// filter rewrite, R23 P0-4), fenced like [`Self::update_filter`]
    /// (R24 P0-4).
    pub(crate) async fn bump_epoch(&self) {
        let _fence = self.fence.write().await;
        let mut guard = self.filter.write().unwrap_or_else(PoisonError::into_inner);
        guard.epoch = guard.epoch.saturating_add(1);
    }

    /// Snapshot of the installed exclusion filter, if any.
    pub(crate) fn filter(&self) -> Option<DiscoveryFilter> {
        self.filter
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .filter
            .clone()
    }

    /// Atomically snapshots the installed exclusion filter and global
    /// protection epoch (R23 P0-4).
    pub(crate) fn filter_snapshot(&self) -> (Option<DiscoveryFilter>, u64) {
        let guard = self.filter.read().unwrap_or_else(PoisonError::into_inner);
        (guard.filter.clone(), guard.epoch)
    }

    /// Verifies that the global protection epoch has not advanced since
    /// `expected_epoch` was captured (R23 P0-4).
    pub(crate) fn verify_epoch(
        &self,
        verb: &str,
        gvr: &GroupVersionResource,
        what: &str,
        expected_epoch: u64,
    ) -> Result<(), MirrorError> {
        let current = self
            .filter
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .epoch;
        if current != expected_epoch {
            return Err(stale_filter_epoch(verb, gvr, what, expected_epoch, current));
        }
        Ok(())
    }

    /// `true` when the mirror may never mutate `gvr`.
    pub(crate) fn is_excluded(&self, gvr: &GroupVersionResource) -> bool {
        self.filter
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .filter
            .as_ref()
            .is_some_and(|f| f.is_excluded(gvr))
    }

    /// The gate itself: refuses `verb` on an excluded `gvr` or an unclassified
    /// GVR with an unresolved two-part rule before anything is sent.
    pub(crate) fn permit(
        &self,
        verb: &str,
        gvr: &GroupVersionResource,
        what: &str,
    ) -> Result<(), MirrorError> {
        self.permit_with_epoch(verb, gvr, what, None)
    }

    /// Epoch-checked gate (R23 P0-4): verifies that the global protection
    /// epoch has not advanced since `expected_epoch` (when provided) AND
    /// enforces GVR exclusion / unresolved two-part rules atomically under one
    /// read lock right before dispatching the write.
    pub(crate) fn permit_with_epoch(
        &self,
        verb: &str,
        gvr: &GroupVersionResource,
        what: &str,
        expected_epoch: Option<u64>,
    ) -> Result<(), MirrorError> {
        let guard = self.filter.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(expected) = expected_epoch {
            if guard.epoch != expected {
                return Err(stale_filter_epoch(verb, gvr, what, expected, guard.epoch));
            }
        }
        if let Some(filter) = guard.filter.as_ref() {
            if filter.is_excluded(gvr) {
                return Err(refused(verb, gvr, what));
            }
            if filter.has_unresolved_rule_for_gvr(gvr) {
                return Err(MirrorError::blocked(format!(
                    "target write gate refused {verb} of {gvr} ({what}): group {:?} has an unresolved two-part filter rule and cannot be classified safely",
                    gvr.group
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn server_url(&self) -> &str {
        self.client.server_url()
    }

    // -- reads (never gated) ------------------------------------------------

    pub(crate) async fn aggregated_root(
        &self,
        path: &str,
    ) -> Result<rk_client_remote::ConditionalResponse, ClientError> {
        self.client
            .get_aggregated_discovery(&self.ctx, path, None)
            .await
    }

    pub(crate) async fn get_path(&self, path: &str) -> Result<(ContentFormat, Bytes), ClientError> {
        self.client.get_path(&self.ctx, path).await
    }

    pub(crate) async fn get(&self, target: &ObjectRef) -> Result<RawObject, ClientError> {
        self.client
            .get(&self.ctx, target, &GetOptions::default())
            .await
    }

    pub(crate) async fn list(
        &self,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.client.list(&self.ctx, collection, opts).await
    }

    pub(crate) async fn list_metadata(
        &self,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.client.list_metadata(&self.ctx, collection, opts).await
    }

    // -- writes (always gated) ----------------------------------------------

    /// `POST` (also `dryRun=All` probes, which persist nothing but are
    /// gated all the same).
    ///
    /// R25 P0-4: like every other write verb, the permit check AND the whole
    /// remote dispatch (credential loading included) run under the fence's
    /// read guard, so a filter publication either waits for this in-flight
    /// `POST` or is observed by its permit check — a `POST` that passed the
    /// gate can never land after a publication excluding its GVR.
    pub(crate) async fn create(
        &self,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<Result<RawObject, ClientError>, MirrorError> {
        self.create_rechecked(collection, body, opts, None).await
    }

    /// [`Self::create`] that first runs `recheck` UNDER the fence's read
    /// guard (R27 P1-1 / P1-2): the source revalidation, the permit check and
    /// the dispatch are one fenced step, so no filter publication queued
    /// ahead of this `POST` can delay it past a source finalization the
    /// check would have seen. A failed re-check is
    /// [`MirrorErrorKind::SourceChanged`](crate::MirrorErrorKind::SourceChanged)
    /// and nothing is sent.
    pub(crate) async fn create_rechecked(
        &self,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
        recheck: Option<&dyn SourceRecheck>,
    ) -> Result<Result<RawObject, ClientError>, MirrorError> {
        let _fence = self.fence.read().await;
        if let Some(recheck) = recheck {
            if !recheck.still_current().await? {
                return Err(MirrorError::source_changed(format!(
                    "refused POST into {}: the mirrored source object is gone or was replaced (re-checked under the dispatch fence: {recheck:?})",
                    collection.gvr
                )));
            }
        }
        self.permit("POST", &collection.gvr, "a new object")?;
        Ok(self.client.create(&self.ctx, collection, body, opts).await)
    }

    /// Epoch-checked `PUT` of the main resource (R23 P0-4). The epoch and
    /// permit check AND the remote dispatch run under the fence's read guard
    /// (R24 P0-4).
    pub(crate) async fn update_with_epoch(
        &self,
        target: &ObjectRef,
        body: EncodedBody,
        expected_epoch: Option<u64>,
    ) -> Result<Result<RawObject, ClientError>, MirrorError> {
        let _fence = self.fence.read().await;
        self.permit_with_epoch("PUT", &target.gvr, &target.name, expected_epoch)?;
        Ok(self
            .client
            .update(&self.ctx, target, body, &UpdateOptions::default())
            .await)
    }

    /// Epoch-checked `PUT` of a subresource (`/status`, `/finalize`,
    /// `/ephemeralcontainers`; R23 P0-1, R23 P0-4), fenced like
    /// [`Self::update_with_epoch`] (R24 P0-4).
    pub(crate) async fn update_subresource_with_epoch(
        &self,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        expected_epoch: Option<u64>,
    ) -> Result<Result<RawObject, ClientError>, MirrorError> {
        let _fence = self.fence.read().await;
        self.permit_with_epoch("PUT", &target.gvr, &target.name, expected_epoch)?;
        Ok(self
            .client
            .update_subresource(
                &self.ctx,
                target,
                subresource,
                body,
                &UpdateOptions::default(),
            )
            .await)
    }

    /// Epoch-checked `DELETE` (R23 P0-4), fenced like
    /// [`Self::update_with_epoch`] (R24 P0-4).
    pub(crate) async fn delete_with_epoch(
        &self,
        target: &ObjectRef,
        opts: &DeleteOptions,
        expected_epoch: Option<u64>,
    ) -> Result<Result<(), ClientError>, MirrorError> {
        let _fence = self.fence.read().await;
        self.permit_with_epoch("DELETE", &target.gvr, &target.name, expected_epoch)?;
        Ok(self.client.delete(&self.ctx, target, opts).await.map(drop))
    }
}

#[cold]
#[inline(never)]
fn refused(verb: &str, gvr: &GroupVersionResource, what: &str) -> MirrorError {
    MirrorError::excluded_write(format!(
        "refused {verb} of {what:?} in {gvr}: the GVR is excluded (--exclude-gvr), so the mirror never writes to or deletes from it"
    ))
}

#[cold]
#[inline(never)]
fn stale_filter_epoch(
    verb: &str,
    gvr: &GroupVersionResource,
    what: &str,
    expected: u64,
    current: u64,
) -> MirrorError {
    MirrorError::exclusion_conflict(format!(
        "refused {verb} of {what:?} in {gvr}: global protection/filter epoch changed from {expected} to {current} during in-flight cascade guard scan; re-checking under the updated filter"
    ))
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use rk_client_api::NamespaceScope;
    use rk_client_remote::RemoteClientConfig;

    use super::*;
    use crate::error::MirrorErrorKind;

    /// R18 P1-15: every write verb — each subresource `PUT` included — is
    /// refused for an excluded GVR before anything is sent, in whichever
    /// version the request names the resource. The server URL is unroutable:
    /// a request that left the gate comes back as a transport error
    /// (`Ok(Err(_))`), never as `ExcludedWrite`.
    #[test]
    fn every_write_verb_and_subresource_is_refused_for_an_excluded_gvr() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let cfg = RemoteClientConfig::new("http://127.0.0.1:1").expect("client cfg");
        let client = RemoteClient::from_config(cfg).expect("client");
        let mut gate = TargetGate::new(client, RequestContext::default());
        let mut filter = DiscoveryFilter::default();
        filter.exclude("v1/pods");
        filter.exclude("autoscaling/v1/horizontalpodautoscalers");
        gate.set_filter(filter);
        let body = || EncodedBody::new(ContentFormat::Json, b"{}".to_vec());
        let refused_kind = |res: Result<(), MirrorError>, what: &str| {
            let err = res.expect_err(what);
            assert_eq!(err.kind(), MirrorErrorKind::ExcludedWrite, "{what}: {err}");
        };
        rt.block_on(async {
            for gvr in [
                GroupVersionResource::core_v1("pods"),
                GroupVersionResource::new("autoscaling", "v2", "horizontalpodautoscalers"),
            ] {
                let obj = ObjectRef::namespaced(gvr.clone(), "default", "x");
                let col = CollectionRef::new(gvr, NamespaceScope::Namespaced("default".to_owned()));
                refused_kind(
                    gate.create(&col, body(), &CreateOptions::default())
                        .await
                        .map(drop),
                    "POST",
                );
                refused_kind(
                    gate.update_with_epoch(&obj, body(), None).await.map(drop),
                    "PUT",
                );
                for sub in [
                    Subresource::Status,
                    Subresource::Finalize,
                    Subresource::EphemeralContainers,
                    Subresource::Scale,
                ] {
                    refused_kind(
                        gate.update_subresource_with_epoch(&obj, &sub, body(), None)
                            .await
                            .map(drop),
                        "subresource PUT",
                    );
                }
                refused_kind(
                    gate.delete_with_epoch(&obj, &DeleteOptions::default(), None)
                        .await
                        .map(drop),
                    "DELETE",
                );
            }
            // A GVR that is not excluded passes the gate (and only then
            // fails, on the unroutable transport).
            let open =
                ObjectRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default", "x");
            let (_, snap_epoch) = gate.filter_snapshot();
            let sent = gate
                .update_subresource_with_epoch(
                    &open,
                    &Subresource::Status,
                    body(),
                    Some(snap_epoch),
                )
                .await
                .expect("not excluded and epoch matches: the gate lets it through");
            assert!(sent.is_err(), "nothing listens on the test address");

            // R23 P0-4: once the global protection epoch advances, a stale
            // epoch is refused with `ExclusionConflict` BEFORE anything is sent.
            gate.bump_epoch().await;
            let stale = gate
                .delete_with_epoch(&open, &DeleteOptions::default(), Some(snap_epoch))
                .await
                .expect_err("stale epoch must be refused");
            assert_eq!(
                stale.kind(),
                MirrorErrorKind::ExclusionConflict,
                "stale epoch: {stale}"
            );
        });
    }

    /// Minimal HTTP/1.1 target stand-in for the R24 P0-4 fence test: logs
    /// every request line and holds the FIRST request's response until
    /// `release` fires (signalling `entered` once it arrived).
    async fn spawn_held_first_request_server(
        log: Arc<std::sync::Mutex<Vec<String>>>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fence test server");
        let addr = listener.local_addr().expect("server addr");
        drop(tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (log, entered, release) =
                    (Arc::clone(&log), Arc::clone(&entered), Arc::clone(&release));
                drop(tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    let head_end = loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(buf.get(..head_end).unwrap_or_default())
                        .into_owned();
                    let body_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + body_len {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                    }
                    let first = {
                        let mut guard = log.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.push(head.lines().next().unwrap_or_default().to_owned());
                        guard.len() == 1
                    };
                    if first {
                        entered.notify_one();
                        release.notified().await;
                    }
                    let body =
                        br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    if sock.write_all(resp.as_bytes()).await.is_ok()
                        && sock.write_all(body).await.is_ok()
                    {
                        drop(sock.shutdown().await);
                    }
                }));
            }
        }));
        format!("http://{addr}")
    }

    /// R24 P0-4: filter publication and destructive dispatch share ONE async
    /// synchronization boundary. While destructive `DELETE` #1 is in flight
    /// (it holds the fence's read guard across the whole remote dispatch), a
    /// protection expansion (`update_filter`) cannot commit; a destructive
    /// `DELETE` #2 issued AFTER the expansion started queues behind the
    /// pending (write-preferring) publication, observes the advanced epoch,
    /// and fails closed with `ExclusionConflict` WITHOUT sending a byte.
    #[test]
    fn r24_p0_04_pending_filter_expansion_blocks_later_destructive_dispatch() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let url = spawn_held_first_request_server(
                Arc::clone(&log),
                Arc::clone(&entered),
                Arc::clone(&release),
            )
            .await;
            let cfg = RemoteClientConfig::new(&url).expect("client cfg");
            let client = RemoteClient::from_config(cfg).expect("client");
            let mut gate = TargetGate::new(client, RequestContext::default());
            gate.set_filter(DiscoveryFilter::default());
            let (_, e0) = gate.filter_snapshot();
            let cms = GroupVersionResource::core_v1("configmaps");
            let first = ObjectRef::namespaced(cms.clone(), "default", "first");
            let second = ObjectRef::namespaced(cms, "default", "second");
            let sent = || log.lock().unwrap_or_else(PoisonError::into_inner).clone();

            // T1: destructive DELETE authorized under epoch e0, held in flight.
            let g1 = gate.clone();
            let t1 = tokio::spawn(async move {
                g1.delete_with_epoch(&first, &DeleteOptions::default(), Some(e0))
                    .await
            });
            tokio::time::timeout(Duration::from_secs(10), entered.notified())
                .await
                .expect("DELETE #1 reaches the target");

            // T2: another group's protection expands while #1 is in flight.
            let g2 = gate.clone();
            let t2 = tokio::spawn(async move {
                let mut expanded = DiscoveryFilter::default();
                expanded.exclude("r24p04.example.io");
                g2.update_filter(expanded).await;
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !t2.is_finished(),
                "filter publication must wait for the in-flight destructive dispatch"
            );
            assert_eq!(gate.filter_snapshot().1, e0, "epoch not yet advanced");

            // T3: destructive DELETE issued after the expansion started.
            let g3 = gate.clone();
            let t3 = tokio::spawn(async move {
                g3.delete_with_epoch(&second, &DeleteOptions::default(), Some(e0))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !t3.is_finished(),
                "a later destructive dispatch queues behind the pending publication"
            );
            assert_eq!(sent().len(), 1, "DELETE #2 never dispatched: {:?}", sent());

            release.notify_one();
            let done = tokio::time::timeout(Duration::from_secs(10), t1)
                .await
                .expect("DELETE #1 completes")
                .expect("join #1")
                .expect("DELETE #1 passed the gate under the unchanged epoch");
            assert!(done.is_ok(), "DELETE #1 response: {done:?}");
            tokio::time::timeout(Duration::from_secs(10), t2)
                .await
                .expect("publication commits once #1 finished")
                .expect("join publication");
            let refused = tokio::time::timeout(Duration::from_secs(10), t3)
                .await
                .expect("DELETE #2 resolves")
                .expect("join #2")
                .expect_err("DELETE #2 must fail closed under the advanced epoch");
            assert_eq!(
                refused.kind(),
                MirrorErrorKind::ExclusionConflict,
                "stale epoch after expansion: {refused}"
            );
            assert_eq!(gate.filter_snapshot().1, e0 + 1);
            let lines = sent();
            assert_eq!(lines.len(), 1, "only DELETE #1 was ever sent: {lines:?}");
            assert!(
                lines
                    .first()
                    .is_some_and(|l| l.starts_with("DELETE ") && l.contains("/first")),
                "{lines:?}"
            );
        });
    }

    /// R25 P0-4: `POST` holds the dispatch fence from its permit check through
    /// the whole remote dispatch (credential loading included), like every
    /// other write verb. While POST #1 (already past its permit) is in flight,
    /// a publication excluding its group cannot commit; POST #2 issued after
    /// the publication started queues behind it and is refused
    /// (`ExcludedWrite`) WITHOUT sending a byte — no POST passing the old
    /// filter can land after the publication.
    #[test]
    fn r25_p0_04_post_holds_the_fence_across_dispatch() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let url = spawn_held_first_request_server(
                Arc::clone(&log),
                Arc::clone(&entered),
                Arc::clone(&release),
            )
            .await;
            let cfg = RemoteClientConfig::new(&url).expect("client cfg");
            let client = RemoteClient::from_config(cfg).expect("client");
            let mut gate = TargetGate::new(client, RequestContext::default());
            gate.set_filter(DiscoveryFilter::default());
            let (_, e0) = gate.filter_snapshot();
            let widgets = GroupVersionResource::new("r25p04.example.io", "v1", "widgets");
            let col = CollectionRef::new(widgets, NamespaceScope::Namespaced("default".to_owned()));
            let body = || EncodedBody::new(ContentFormat::Json, b"{}".to_vec());
            let sent = || log.lock().unwrap_or_else(PoisonError::into_inner).clone();

            // T1: POST #1 passed its permit and is in flight.
            let (g1, c1) = (gate.clone(), col.clone());
            let t1 = tokio::spawn(async move {
                g1.create(&c1, body(), &CreateOptions::default())
                    .await
                    .map(drop)
            });
            tokio::time::timeout(Duration::from_secs(10), entered.notified())
                .await
                .expect("POST #1 reaches the target");

            // T2: the group becomes excluded while #1 is in flight.
            let g2 = gate.clone();
            let t2 = tokio::spawn(async move {
                g2.modify_filter(|f| f.exclude("r25p04.example.io")).await;
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !t2.is_finished(),
                "filter publication must wait for the in-flight POST"
            );
            assert_eq!(gate.filter_snapshot().1, e0, "epoch not yet advanced");

            // T3: POST #2 issued after the publication started.
            let (g3, c3) = (gate.clone(), col.clone());
            let t3 = tokio::spawn(async move {
                g3.create(&c3, body(), &CreateOptions::default())
                    .await
                    .map(drop)
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !t3.is_finished(),
                "a later POST queues behind the pending publication"
            );
            assert_eq!(sent().len(), 1, "POST #2 never dispatched: {:?}", sent());

            release.notify_one();
            tokio::time::timeout(Duration::from_secs(10), t1)
                .await
                .expect("POST #1 completes")
                .expect("join #1")
                .expect("POST #1 passed the gate before the publication");
            tokio::time::timeout(Duration::from_secs(10), t2)
                .await
                .expect("publication commits once #1 finished")
                .expect("join publication");
            let refused = tokio::time::timeout(Duration::from_secs(10), t3)
                .await
                .expect("POST #2 resolves")
                .expect("join #2")
                .expect_err("POST #2 must be refused under the published exclusion");
            assert_eq!(
                refused.kind(),
                MirrorErrorKind::ExcludedWrite,
                "POST after publication: {refused}"
            );
            assert_eq!(gate.filter_snapshot().1, e0 + 1);
            let lines = sent();
            assert_eq!(lines.len(), 1, "only POST #1 was ever sent: {lines:?}");
            assert!(
                lines.first().is_some_and(|l| l.starts_with("POST ")),
                "{lines:?}"
            );
        });
    }

    /// Source stand-in for the R27 P1-2 fence test: the re-check observes
    /// `current` and counts its calls.
    #[derive(Debug)]
    struct FlagRecheck {
        current: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl SourceRecheck for FlagRecheck {
        fn still_current(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<bool, MirrorError>> + Send + '_>> {
            Box::pin(async move {
                let _prev = self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.current.load(Ordering::SeqCst))
            })
        }
    }

    /// R27 P1-2: a `POST`'s source re-check runs UNDER the dispatch fence,
    /// after every filter publication queued ahead of it. POST #1 is in
    /// flight (holding the fence's read guard), a publication (an unrelated
    /// group's exclusion) queues behind it, and Pod POST #2 — re-check armed
    /// — queues behind the publication. The source Pod finalizes while POST
    /// #2 is paused. Once #1 completes and the publication commits, POST
    /// #2's re-check observes the finalized source: `SourceChanged`, and not
    /// a byte is sent. A re-check run before the fence wait would have passed
    /// and let the stale `POST` through.
    #[test]
    fn r27_p1_02_post_source_recheck_runs_under_the_fence() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let url = spawn_held_first_request_server(
                Arc::clone(&log),
                Arc::clone(&entered),
                Arc::clone(&release),
            )
            .await;
            let cfg = RemoteClientConfig::new(&url).expect("client cfg");
            let client = RemoteClient::from_config(cfg).expect("client");
            let mut gate = TargetGate::new(client, RequestContext::default());
            gate.set_filter(DiscoveryFilter::default());
            let (_, e0) = gate.filter_snapshot();
            let pods = GroupVersionResource::core_v1("pods");
            let col = CollectionRef::new(pods, NamespaceScope::Namespaced("default".to_owned()));
            let body = || EncodedBody::new(ContentFormat::Json, b"{}".to_vec());
            let sent = || log.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let source_current = Arc::new(AtomicBool::new(true));
            let rechecks = Arc::new(AtomicUsize::new(0));

            // T1: POST #1 passed its permit and is in flight.
            let (g1, c1) = (gate.clone(), col.clone());
            let t1 = tokio::spawn(async move {
                g1.create(&c1, body(), &CreateOptions::default())
                    .await
                    .map(drop)
            });
            tokio::time::timeout(Duration::from_secs(10), entered.notified())
                .await
                .expect("POST #1 reaches the target");

            // T2: a filter publication queues behind POST #1.
            let g2 = gate.clone();
            let t2 = tokio::spawn(async move {
                g2.modify_filter(|f| f.exclude("r27p12.example.io")).await;
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !t2.is_finished(),
                "the publication waits for the in-flight POST"
            );

            // T3: Pod POST #2 with an armed source re-check, paused behind
            // the pending publication.
            let (g3, c3) = (gate.clone(), col.clone());
            let recheck = FlagRecheck {
                current: Arc::clone(&source_current),
                calls: Arc::clone(&rechecks),
            };
            let t3 = tokio::spawn(async move {
                let armed: &dyn SourceRecheck = &recheck;
                g3.create_rechecked(&c3, body(), &CreateOptions::default(), Some(armed))
                    .await
                    .map(drop)
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !t3.is_finished(),
                "POST #2 is paused behind the publication"
            );
            assert_eq!(
                rechecks.load(Ordering::SeqCst),
                0,
                "the source re-check waits for the dispatch fence"
            );

            // The source Pod finalizes while POST #2 is paused.
            source_current.store(false, Ordering::SeqCst);
            release.notify_one();
            tokio::time::timeout(Duration::from_secs(10), t1)
                .await
                .expect("POST #1 completes")
                .expect("join #1")
                .expect("POST #1 passed the gate before the publication");
            tokio::time::timeout(Duration::from_secs(10), t2)
                .await
                .expect("publication commits once #1 finished")
                .expect("join publication");
            let refused = tokio::time::timeout(Duration::from_secs(10), t3)
                .await
                .expect("POST #2 resolves")
                .expect("join #2")
                .expect_err("POST #2 must re-check the finalized source and fail closed");
            assert_eq!(
                refused.kind(),
                MirrorErrorKind::SourceChanged,
                "POST after source finalization: {refused}"
            );
            assert_eq!(rechecks.load(Ordering::SeqCst), 1, "re-checked once");
            assert_eq!(gate.filter_snapshot().1, e0 + 1);
            let lines = sent();
            assert_eq!(lines.len(), 1, "only POST #1 was ever sent: {lines:?}");
        });
    }
}
