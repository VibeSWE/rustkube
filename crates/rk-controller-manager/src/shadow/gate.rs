//! Fail-closed client-side write-refusal gate ([`ReadOnlyClient`]).
//!
//! Every [`RkClient`] verb that maps to a mutating HTTP method (`POST`,
//! `PUT`, `PATCH`, `DELETE`, including `deletecollection` and every
//! subresource write) is refused **before** the inner transport is touched,
//! so no mutating request can reach the wire even when the bearer token is
//! (accidentally) over-privileged. Reads (`GET` / `LIST` / `WATCH`) are
//! forwarded unchanged. A request that asks for impersonation is refused as
//! well (`impersonate` is not a read verb), whatever its HTTP method.
//!
//! The typed verbs ([`RkClient::create_typed`], [`RkClient::update_status`],
//! [`RkClient::bind_pod`], …) are deliberately NOT forwarded: their default
//! implementations funnel through the dynamic verbs below, so they hit the
//! same gate. [`RkClient::watch_typed`] maps the gated dynamic watch.
//!
//! The single allow-listed exception is [`GateMode::AccessReviewPreflight`]:
//! a separately constructed gate that forwards ONLY cluster-scoped `POST
//! authorization.k8s.io/v1/selfsubjectaccessreviews` and
//! `.../selfsubjectrulesreviews` (virtual, never persisted reviews) so the
//! RBAC preflight can ask the API server what the identity may do. The
//! shadow controllers never run behind that gate.

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_meta::Status;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions,
    GroupVersionResource, ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef,
    PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject, RkClient, Subresource,
    UpdateOptions, WatchOptions, watch_typed_mapped,
};
use serde::Serialize;

/// Maximum number of [`BlockedRequest`]s kept verbatim (the counter keeps
/// counting past it).
pub const MAX_BLOCKED_LOG: usize = 256;

/// API group of the only allow-listed preflight writes.
pub const ACCESS_REVIEW_GROUP: &str = "authorization.k8s.io";
/// `SelfSubjectAccessReview` resource (allow-listed preflight write).
pub const ACCESS_REVIEW_RESOURCE: &str = "selfsubjectaccessreviews";
/// `SelfSubjectRulesReview` resource (allow-listed preflight write).
pub const RULES_REVIEW_RESOURCE: &str = "selfsubjectrulesreviews";

/// What a [`ReadOnlyClient`] lets through besides reads.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum GateMode {
    /// Reads only; every mutating verb is refused (the shadow-run gate).
    Strict,
    /// Reads plus `POST authorization.k8s.io/v1/selfsubjectaccessreviews`
    /// and `.../selfsubjectrulesreviews` (RBAC preflight only; never used
    /// to run controllers).
    AccessReviewPreflight,
}

/// One request refused by the gate before dispatch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BlockedRequest {
    /// HTTP method the request would have used (or `IMPERSONATE`).
    pub method: &'static str,
    /// `group/version/resource[/namespace]/name[/subresource]`.
    pub target: String,
}

/// Gate counters shared by every clone of a [`ReadOnlyClient`].
#[derive(Debug, Default)]
pub struct GateStats {
    reads: AtomicU64,
    blocked: AtomicU64,
    access_reviews: AtomicU64,
    log: Mutex<Vec<BlockedRequest>>,
}

/// Point-in-time copy of [`GateStats`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct GateSummary {
    /// Read requests forwarded (`GET` / `LIST` / `WATCH`).
    pub reads_forwarded: u64,
    /// Mutating (or impersonating) requests refused before dispatch.
    pub mutations_blocked: u64,
    /// Mutating requests forwarded to the wire. Always `0` for a
    /// [`GateMode::Strict`] gate (there is no code path that forwards one).
    pub mutations_forwarded: u64,
    /// `SelfSubjectAccessReview` + `SelfSubjectRulesReview` POSTs forwarded
    /// (preflight gate only).
    pub access_reviews_forwarded: u64,
    /// The first [`MAX_BLOCKED_LOG`] refused requests.
    pub blocked: Vec<BlockedRequest>,
}

impl GateStats {
    /// Snapshot of the counters.
    #[must_use]
    pub fn summary(&self) -> GateSummary {
        GateSummary {
            reads_forwarded: self.reads.load(Ordering::SeqCst),
            mutations_blocked: self.blocked.load(Ordering::SeqCst),
            mutations_forwarded: 0,
            access_reviews_forwarded: self.access_reviews.load(Ordering::SeqCst),
            blocked: self
                .log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }
}

/// Read-only [`RkClient`] wrapper (see the [module docs](self)).
#[derive(Clone)]
pub struct ReadOnlyClient<C> {
    inner: C,
    mode: GateMode,
    stats: Arc<GateStats>,
}

impl<C> fmt::Debug for ReadOnlyClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOnlyClient")
            .field("mode", &self.mode)
            .field("stats", &self.stats.summary())
            .finish_non_exhaustive()
    }
}

impl<C> ReadOnlyClient<C> {
    /// The strict shadow-run gate: reads only.
    #[must_use]
    pub fn new(inner: C) -> Self {
        Self {
            inner,
            mode: GateMode::Strict,
            stats: Arc::default(),
        }
    }

    /// The RBAC-preflight gate: reads plus self access / rules review POSTs.
    #[must_use]
    pub fn access_review_preflight(inner: C) -> Self {
        Self {
            inner,
            mode: GateMode::AccessReviewPreflight,
            stats: Arc::default(),
        }
    }

    /// The gate mode.
    #[must_use]
    pub const fn mode(&self) -> GateMode {
        self.mode
    }

    /// Shared counters.
    #[must_use]
    pub fn stats(&self) -> &Arc<GateStats> {
        &self.stats
    }

    /// Borrows the wrapped client (for diagnostics only; never write through it).
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    fn read(
        &self,
        ctx: &RequestContext,
        method: &'static str,
        target: impl FnOnce() -> String,
    ) -> Result<(), ClientError> {
        if ctx.requested_impersonation().is_some() {
            return Err(self.block("IMPERSONATE", format!("{method} {}", target())));
        }
        self.stats.reads.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn block(&self, method: &'static str, target: String) -> ClientError {
        self.stats.blocked.fetch_add(1, Ordering::SeqCst);
        let message = format!(
            "rustkube shadow read-only gate refused {method} {target} before dispatch (no mutating request is ever sent in shadow mode)"
        );
        {
            let mut log = self
                .stats
                .log
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if log.len() < MAX_BLOCKED_LOG {
                log.push(BlockedRequest { method, target });
            }
        }
        ClientError::from_status(Status {
            status: "Failure".to_owned(),
            message,
            reason: "Forbidden".to_owned(),
            code: 403,
            ..Status::default()
        })
    }
}

/// `true` for the allow-listed preflight collections
/// (`selfsubjectaccessreviews`, `selfsubjectrulesreviews`).
#[must_use]
pub fn is_access_review(gvr: &GroupVersionResource) -> bool {
    gvr.group == ACCESS_REVIEW_GROUP
        && gvr.version == "v1"
        && (gvr.resource == ACCESS_REVIEW_RESOURCE || gvr.resource == RULES_REVIEW_RESOURCE)
}

fn ns_part(ns: &NamespaceScope) -> String {
    ns.as_deref().map_or_else(String::new, |n| format!("/{n}"))
}

fn collection_target(c: &CollectionRef) -> String {
    format!("{}{}", c.gvr, ns_part(&c.namespace))
}

fn object_target(o: &ObjectRef) -> String {
    format!("{}{}/{}", o.gvr, ns_part(&o.namespace), o.name)
}

fn subresource_target(o: &ObjectRef, sub: &Subresource) -> String {
    format!("{}/{}", object_target(o), sub.as_str())
}

impl<C: RkClient> RkClient for ReadOnlyClient<C> {
    type Watch = C::Watch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<C::Watch, T>;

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
        self.read(ctx, "GET", || object_target(target))?;
        self.inner.get(ctx, target, opts).await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.read(ctx, "LIST", || collection_target(collection))?;
        self.inner.list(ctx, collection, opts).await
    }

    async fn list_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.read(ctx, "LIST", || collection_target(collection))?;
        self.inner.list_metadata(ctx, collection, opts).await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        if self.mode == GateMode::AccessReviewPreflight
            && is_access_review(&collection.gvr)
            && collection.namespace.is_cluster()
            && ctx.requested_impersonation().is_none()
        {
            self.stats.access_reviews.fetch_add(1, Ordering::SeqCst);
            return self.inner.create(ctx, collection, body, opts).await;
        }
        Err(self.block("POST", collection_target(collection)))
    }

    async fn update(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        Err(self.block("PUT", object_target(target)))
    }

    async fn patch(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        Err(self.block("PATCH", object_target(target)))
    }

    async fn delete(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        Err(self.block("DELETE", object_target(target)))
    }

    async fn delete_collection(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        Err(self.block("DELETE", collection_target(collection)))
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.read(ctx, "WATCH", || collection_target(collection))?;
        self.inner.watch(ctx, collection, opts).await
    }

    async fn watch_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.read(ctx, "WATCH", || collection_target(collection))?;
        self.inner.watch_metadata(ctx, collection, opts).await
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.read(ctx, "GET", || subresource_target(target, subresource))?;
        self.inner
            .get_subresource(ctx, target, subresource, opts)
            .await
    }

    async fn update_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        Err(self.block("PUT", subresource_target(target, subresource)))
    }

    async fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        Err(self.block("PATCH", subresource_target(target, subresource)))
    }

    async fn create_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        Err(self.block("POST", subresource_target(target, subresource)))
    }

    #[inline]
    fn watch_typed_uses_raw(&self) -> bool {
        self.inner.watch_typed_uses_raw()
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        watch_typed_mapped(self, ctx, namespace, opts).await
    }
}
