//! Core [`RkClient`] RPITIT contract and static-dispatch [`TransportClient`].
//!
//! Design rules (Track 10 §2.2 & ADR-005 / ADR-017):
//! * **Zero `#[async_trait]`, zero `Box<dyn Future>`.** Every verb returns a
//!   native RPITIT `impl Future<Output = Result<..., ClientError>> + Send`.
//! * **One operation pipeline, two transports.** [`TransportClient<L, R>`]
//!   selects `Loopback` or `Remote` by static enum dispatch with zero vtables,
//!   and forwards **all** dynamic and typed verbs directly to the active
//!   transport so a `Loopback` implementation can override typed verbs to skip
//!   wire encode/decode completely.
//! * **Both dynamic and typed verbs.** Implementations provide the 12 core
//!   dynamic verbs plus `watch_typed` (with [`watch_typed_mapped`] as a 1-line
//!   default for wire-backed transports); typed CRUD and subresource helpers
//!   (`/status`, `/scale`, `/binding`, `/eviction`, `/token`) are provided
//!   automatically and can be overridden for zero-serde loopback execution.

use core::future::Future;
use std::sync::Arc;

use rk_api_meta::Status;

use crate::error::ClientError;
use crate::identity::RequestContext;
use crate::options::{
    CreateOptions, DeleteCollectionOptions, DeleteOptions, GetOptions, ListOptions, PatchOptions,
    UpdateOptions, WatchOptions,
};
use crate::resource::{
    CollectionRef, ContentFormat, DeleteCollectionResult, DeleteResult, EncodedBody,
    GroupVersionResource, ListResult, NamespaceScope, ObjectRef, PatchBody, RawObject, Subresource,
};
use crate::typed::{
    ResourceObject, validate_collection_scope, validate_object_scope,
    validated_collection_ref_for_meta,
};
use crate::watch::{MappedWatchStream, TransportWatchStream, WatchStream};

/// Core Tier-0 Kubernetes client contract shared by all Tier-2 services
/// (`rk-scheduler`, `rk-controller-manager`, `rk-kubelet`, `rk-proxy`) and
/// Tier-1 libraries (`rk-informer`, `rk-controller-runtime`).
pub trait RkClient: Send + Sync {
    /// Concrete watch stream returned by [`Self::watch`] (static dispatch).
    type Watch: WatchStream<Item = RawObject> + Unpin;

    /// Concrete typed watch stream returned by [`Self::watch_typed`] (static
    /// dispatch).
    ///
    /// Wire-backed transports set this to `MappedWatchStream<Self::Watch, T>`,
    /// while in-process `Loopback` transports can supply a zero-serde typed
    /// stream directly without going through [`RawObject`] encode/decode.
    type TypedWatch<T: ResourceObject>: WatchStream<Item = T> + Send + Unpin;

    /// Preferred wire format when encoding typed payloads (defaults to
    /// [`ContentFormat::Protobuf`] per ADR-012).
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Protobuf
    }

    /// Reports whether this client transport supports KEP-3157 `WatchList`
    /// (`sendInitialEvents=true` + `k8s.io/initial-events-end` bookmark).
    ///
    /// Production transports (`RemoteClient`, `LoopbackClient`) return `true`
    /// so informers default to streaming `WatchList` (falling back to
    /// `ListWatch` if a remote apiserver rejects `sendInitialEvents=true`).
    /// Lightweight test mocks that only enqueue post-list watch streams inherit
    /// the default `false`.
    #[inline]
    fn supports_watch_list(&self) -> bool {
        false
    }

    // ------------------------------------------------------------------------
    // Core dynamic verbs (implemented by transports)
    // ------------------------------------------------------------------------

    /// Fetches a single object (`GET`).
    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Lists objects in a collection (`GET` collection).
    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send;

    /// Lists object metadata in a collection (`GET` collection requesting
    /// `PartialObjectMetadataList` when supported by the transport).
    ///
    /// Defaults to [`Self::list`] so existing mocks and custom transports remain
    /// compatible without overriding this verb.
    fn list_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.list(ctx, collection, opts)
    }

    /// Creates a new object in a collection (`POST`).
    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Replaces an existing object (`PUT`).
    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Applies a patch to an existing object (`PATCH`).
    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Deletes a single object (`DELETE`).
    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send;

    /// Deletes all objects matching selectors in a collection (`DELETE` collection).
    ///
    /// Preserves both upstream Kubernetes' `List` response (from the generic
    /// registry) and `meta/v1.Status` responses via [`DeleteCollectionResult`].
    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send;

    /// Opens a watch stream over a collection (`GET ?watch=true`).
    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send;

    /// Opens a metadata-only watch stream over a collection (`GET ?watch=true`
    /// requesting `PartialObjectMetadata` when supported by the transport).
    ///
    /// Defaults to [`Self::watch`] so existing mocks and custom transports remain
    /// compatible without overriding this verb.
    fn watch_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.watch(ctx, collection, opts)
    }

    /// Fetches a subresource (`GET .../<name>/<subresource>`).
    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Replaces a subresource (`PUT .../<name>/<subresource>`, e.g. `/status`, `/scale`, `/finalize`).
    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Patches a subresource (`PATCH .../<name>/<subresource>`, e.g. `/status`, `/scale`, `/resize`).
    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    /// Creates against a subresource (`POST .../<name>/<subresource>`, e.g. `/binding`, `/eviction`, `/token`).
    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send;

    // ------------------------------------------------------------------------
    // Typed convenience verbs (defaulting over the dynamic pipeline,
    // overridable for zero-serde in-process Loopback execution)
    // ------------------------------------------------------------------------

    /// Fetches and decodes a typed [`ResourceObject`].
    ///
    /// Enforces `T::is_namespaced()` against `namespace` (returning
    /// [`ClientErrorKind::InvalidArgument`](crate::ClientErrorKind::InvalidArgument)
    /// on scope mismatch).
    fn get_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let target = validate_object_scope(T::is_namespaced(), &namespace)
            .map(|()| ObjectRef::new(T::gvr(), namespace, name));
        async move {
            let target = target?;
            let raw = self.get(ctx, &target, opts).await?;
            T::decode(&raw.body)
        }
    }

    /// Lists and decodes a collection of typed [`ResourceObject`] items.
    ///
    /// Rejects [`NamespaceScope::Namespaced`] for cluster-scoped resources;
    /// accepts [`NamespaceScope::Cluster`] for namespaced resources (all-namespaces list).
    fn list_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<T>, ClientError>> + Send {
        let collection = validate_collection_scope(T::is_namespaced(), &namespace)
            .map(|()| CollectionRef::new(T::gvr(), namespace));
        async move {
            let collection = collection?;
            let raw = self.list(ctx, &collection, opts).await?;
            raw.try_map_items(|item| T::decode(&item.body))
        }
    }

    /// Encodes and creates a typed [`ResourceObject`].
    fn create_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let prepared =
            validated_collection_ref_for_meta(T::gvr(), T::is_namespaced(), obj.metadata())
                .and_then(|collection| Ok((collection, obj.encode(self.preferred_format())?)));
        async move {
            let (collection, encoded) = prepared?;
            let raw = self.create(ctx, &collection, encoded, opts).await?;
            T::decode(&raw.body)
        }
    }

    /// Encodes and replaces a typed [`ResourceObject`].
    fn update_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let prepared = obj
            .object_ref()
            .and_then(|target| Ok((target, obj.encode(self.preferred_format())?)));
        async move {
            let (target, encoded) = prepared?;
            let raw = self.update(ctx, &target, encoded, opts).await?;
            T::decode(&raw.body)
        }
    }

    /// Replaces the `/status` subresource of a typed [`ResourceObject`].
    fn update_status<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let prepared = obj
            .object_ref()
            .and_then(|target| Ok((target, obj.encode(self.preferred_format())?)));
        async move {
            let (target, encoded) = prepared?;
            let raw = self
                .update_subresource(ctx, &target, &Subresource::Status, encoded, opts)
                .await?;
            T::decode(&raw.body)
        }
    }

    /// Applies a patch to a typed [`ResourceObject`] and decodes the response.
    fn patch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let target = validate_object_scope(T::is_namespaced(), &namespace)
            .map(|()| ObjectRef::new(T::gvr(), namespace, name));
        async move {
            let target = target?;
            let raw = self.patch(ctx, &target, patch, opts).await?;
            T::decode(&raw.body)
        }
    }

    /// Applies a patch to the `/status` subresource of a typed [`ResourceObject`].
    fn patch_status<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let target = validate_object_scope(T::is_namespaced(), &namespace)
            .map(|()| ObjectRef::new(T::gvr(), namespace, name));
        async move {
            let target = target?;
            let raw = self
                .patch_subresource(ctx, &target, &Subresource::Status, patch, opts)
                .await?;
            T::decode(&raw.body)
        }
    }

    /// Deletes a typed [`ResourceObject`], decoding any returned terminating or
    /// already-deleted object snapshot.
    fn delete_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<T>, ClientError>> + Send {
        let target = validate_object_scope(T::is_namespaced(), &namespace)
            .map(|()| ObjectRef::new(T::gvr(), namespace, name));
        async move {
            let target = target?;
            let res = self.delete(ctx, &target, opts).await?;
            res.try_map_object(|raw| T::decode(&raw.body))
        }
    }

    /// Whether [`Self::watch_typed`] is strictly equivalent to [`Self::watch`]
    /// wrapped in [`MappedWatchStream`].
    ///
    /// Wire-backed and loopback transports that delegate `watch_typed` to
    /// [`watch_typed_mapped`] return `true` so shared informers can poll the
    /// raw [`Self::Watch`] stream directly in one non-generic driver and decode
    /// `T` only on object events (`Added`/`Modified`/`Deleted`).
    #[inline]
    fn watch_typed_uses_raw(&self) -> bool {
        false
    }

    /// Opens a typed watch stream yielding events carrying `T`.
    ///
    /// Wire-backed transports can delegate this in one line to
    /// [`watch_typed_mapped`]; in-process `Loopback` transports can return a
    /// zero-serde typed stream directly via [`Self::TypedWatch`].
    ///
    /// Rejects [`NamespaceScope::Namespaced`] for cluster-scoped resources;
    /// accepts [`NamespaceScope::Cluster`] for namespaced resources (all-namespaces watch).
    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send;

    /// Fetches and decodes a typed subresource payload (e.g. `Scale`).
    ///
    /// The parent `target` [`ObjectRef`] determines the URL scope; payload
    /// `T::is_namespaced()` is intentionally not enforced because shared
    /// subresource payloads such as `autoscaling/v1.Scale` apply to both
    /// namespaced and cluster-scoped parents.
    fn get_subresource_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        async move {
            let raw = self.get_subresource(ctx, target, subresource, opts).await?;
            T::decode(&raw.body)
        }
    }

    /// Encodes and replaces a typed subresource payload (e.g. `Scale`, `Finalize`).
    ///
    /// The parent `target` [`ObjectRef`] determines the URL scope.
    fn update_subresource_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        obj: &T,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        let encoded = obj.encode(self.preferred_format());
        async move {
            let raw = self
                .update_subresource(ctx, target, subresource, encoded?, opts)
                .await?;
            T::decode(&raw.body)
        }
    }

    /// Applies a patch to a subresource and decodes the typed response (e.g. `Scale`, `Resize`).
    ///
    /// The parent `target` [`ObjectRef`] determines the URL scope.
    fn patch_subresource_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<T, ClientError>> + Send {
        async move {
            let raw = self
                .patch_subresource(ctx, target, subresource, patch, opts)
                .await?;
            T::decode(&raw.body)
        }
    }

    /// Encodes a typed request and creates against a subresource, decoding the typed response.
    ///
    /// The parent `target` [`ObjectRef`] determines the URL scope.
    fn create_subresource_typed<Req: ResourceObject, Resp: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        req: &Req,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<Resp, ClientError>> + Send {
        let encoded = req.encode(self.preferred_format());
        async move {
            let raw = self
                .create_subresource(ctx, target, subresource, encoded?, opts)
                .await?;
            Resp::decode(&raw.body)
        }
    }

    /// Binds a Pod to a Node via `POST /api/v1/namespaces/<ns>/pods/<pod>/binding`,
    /// returning the server's [`Status`] response (matching Kubernetes
    /// `pkg/registry/core/pod/storage/storage.go`).
    fn bind_pod<B: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: &str,
        pod_name: &str,
        binding: &B,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<Status, ClientError>> + Send {
        let target =
            ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), namespace, pod_name);
        let encoded = binding.encode(self.preferred_format());
        async move {
            let raw = self
                .create_subresource(ctx, &target, &Subresource::Binding, encoded?, opts)
                .await?;
            raw.body.decode_status()
        }
    }

    /// Evicts a Pod via `POST /api/v1/namespaces/<ns>/pods/<pod>/eviction`,
    /// returning the server's [`Status`] response (matching Kubernetes
    /// `pkg/registry/core/pod/storage/eviction.go`).
    fn evict_pod<E: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: &str,
        pod_name: &str,
        eviction: &E,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<Status, ClientError>> + Send {
        let target =
            ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), namespace, pod_name);
        let encoded = eviction.encode(self.preferred_format());
        async move {
            let raw = self
                .create_subresource(ctx, &target, &Subresource::Eviction, encoded?, opts)
                .await?;
            raw.body.decode_status()
        }
    }

    /// Requests a bound ServiceAccount token via
    /// `POST /api/v1/namespaces/<ns>/serviceaccounts/<sa>/token`.
    fn create_token<Req: ResourceObject, Resp: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: &str,
        service_account: &str,
        request: &Req,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<Resp, ClientError>> + Send {
        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("serviceaccounts"),
            namespace,
            service_account,
        );
        let encoded = request.encode(self.preferred_format());
        async move {
            let raw = self
                .create_subresource(ctx, &target, &Subresource::Token, encoded?, opts)
                .await?;
            Resp::decode(&raw.body)
        }
    }
}

/// Default wire-backed implementation of [`RkClient::watch_typed`] for
/// transports whose [`RkClient::TypedWatch`] is `MappedWatchStream<Self::Watch, T>`.
///
/// Validates collection scope against `T::is_namespaced()` and validates
/// [`WatchOptions`] before opening the underlying dynamic [`RkClient::watch`]
/// stream and wrapping it in [`MappedWatchStream`].
pub fn watch_typed_mapped<C: RkClient + ?Sized, T: ResourceObject>(
    client: &C,
    ctx: &RequestContext,
    namespace: NamespaceScope,
    opts: &WatchOptions,
) -> impl Future<Output = Result<MappedWatchStream<C::Watch, T>, ClientError>> + Send {
    let collection = validate_collection_scope(T::is_namespaced(), &namespace)
        .and_then(|()| opts.validate())
        .map(|()| CollectionRef::new(T::gvr(), namespace));
    async move {
        let collection = collection?;
        let stream = client.watch(ctx, &collection, opts).await?;
        Ok(MappedWatchStream::new(stream))
    }
}

/// Static-dispatch closed transport enum selecting either the in-process
/// `Loopback` pipeline or the `Remote` HTTP/2 mTLS Protobuf client (ADR-005 /
/// ADR-017 / Track 10 §2.2).
#[derive(Clone, Debug)]
pub enum TransportClient<L, R> {
    /// Converged HA / single-binary in-process transport (zero TLS/HTTP/serde,
    /// still runs AuthN -> AuthZ -> Admission -> Validation -> Audit).
    Loopback(L),
    /// Split worker / external interop HTTP/2 mTLS + Protobuf transport.
    Remote(R),
}

impl<L, R> TransportClient<L, R> {
    /// Returns `true` when dispatching via [`Self::Loopback`].
    #[inline]
    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        matches!(self, Self::Loopback(_))
    }

    /// Returns `true` when dispatching via [`Self::Remote`].
    #[inline]
    #[must_use]
    pub const fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }

    /// Borrows the inner `Loopback` client when active.
    #[inline]
    #[must_use]
    pub const fn as_loopback(&self) -> Option<&L> {
        match self {
            Self::Loopback(l) => Some(l),
            Self::Remote(_) => None,
        }
    }

    /// Borrows the inner `Remote` client when active.
    #[inline]
    #[must_use]
    pub const fn as_remote(&self) -> Option<&R> {
        match self {
            Self::Loopback(_) => None,
            Self::Remote(r) => Some(r),
        }
    }
}

impl<L: RkClient, R: RkClient> RkClient for TransportClient<L, R> {
    type Watch = TransportWatchStream<L::Watch, R::Watch>;
    type TypedWatch<T: ResourceObject> = TransportWatchStream<L::TypedWatch<T>, R::TypedWatch<T>>;

    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        match self {
            Self::Loopback(l) => l.preferred_format(),
            Self::Remote(r) => r.preferred_format(),
        }
    }

    #[inline]
    fn supports_watch_list(&self) -> bool {
        match self {
            Self::Loopback(l) => l.supports_watch_list(),
            Self::Remote(r) => r.supports_watch_list(),
        }
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => l.get(ctx, target, opts).await,
            Self::Remote(r) => r.get(ctx, target, opts).await,
        }
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        match self {
            Self::Loopback(l) => l.list(ctx, collection, opts).await,
            Self::Remote(r) => r.list(ctx, collection, opts).await,
        }
    }

    async fn list_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        match self {
            Self::Loopback(l) => l.list_metadata(ctx, collection, opts).await,
            Self::Remote(r) => r.list_metadata(ctx, collection, opts).await,
        }
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => l.create(ctx, collection, body, opts).await,
            Self::Remote(r) => r.create(ctx, collection, body, opts).await,
        }
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => l.update(ctx, target, body, opts).await,
            Self::Remote(r) => r.update(ctx, target, body, opts).await,
        }
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => l.patch(ctx, target, patch, opts).await,
            Self::Remote(r) => r.patch(ctx, target, patch, opts).await,
        }
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        match self {
            Self::Loopback(l) => l.delete(ctx, target, opts).await,
            Self::Remote(r) => r.delete(ctx, target, opts).await,
        }
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        match self {
            Self::Loopback(l) => l.delete_collection(ctx, collection, opts).await,
            Self::Remote(r) => r.delete_collection(ctx, collection, opts).await,
        }
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        match self {
            Self::Loopback(l) => l
                .watch(ctx, collection, opts)
                .await
                .map(TransportWatchStream::Loopback),
            Self::Remote(r) => r
                .watch(ctx, collection, opts)
                .await
                .map(TransportWatchStream::Remote),
        }
    }

    async fn watch_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        match self {
            Self::Loopback(l) => l
                .watch_metadata(ctx, collection, opts)
                .await
                .map(TransportWatchStream::Loopback),
            Self::Remote(r) => r
                .watch_metadata(ctx, collection, opts)
                .await
                .map(TransportWatchStream::Remote),
        }
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => l.get_subresource(ctx, target, subresource, opts).await,
            Self::Remote(r) => r.get_subresource(ctx, target, subresource, opts).await,
        }
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.update_subresource(ctx, target, subresource, body, opts)
                    .await
            }
            Self::Remote(r) => {
                r.update_subresource(ctx, target, subresource, body, opts)
                    .await
            }
        }
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.patch_subresource(ctx, target, subresource, patch, opts)
                    .await
            }
            Self::Remote(r) => {
                r.patch_subresource(ctx, target, subresource, patch, opts)
                    .await
            }
        }
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.create_subresource(ctx, target, subresource, body, opts)
                    .await
            }
            Self::Remote(r) => {
                r.create_subresource(ctx, target, subresource, body, opts)
                    .await
            }
        }
    }

    // Typed verbs forwarded directly so Loopback overrides skip wire encode/decode.

    async fn get_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        opts: &GetOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => l.get_typed(ctx, namespace, name, opts).await,
            Self::Remote(r) => r.get_typed(ctx, namespace, name, opts).await,
        }
    }

    async fn list_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &ListOptions,
    ) -> Result<ListResult<T>, ClientError> {
        match self {
            Self::Loopback(l) => l.list_typed(ctx, namespace, opts).await,
            Self::Remote(r) => r.list_typed(ctx, namespace, opts).await,
        }
    }

    async fn create_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &CreateOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => l.create_typed(ctx, obj, opts).await,
            Self::Remote(r) => r.create_typed(ctx, obj, opts).await,
        }
    }

    async fn update_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &UpdateOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => l.update_typed(ctx, obj, opts).await,
            Self::Remote(r) => r.update_typed(ctx, obj, opts).await,
        }
    }

    async fn update_status<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &UpdateOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => l.update_status(ctx, obj, opts).await,
            Self::Remote(r) => r.update_status(ctx, obj, opts).await,
        }
    }

    async fn patch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => l.patch_typed(ctx, namespace, name, patch, opts).await,
            Self::Remote(r) => r.patch_typed(ctx, namespace, name, patch, opts).await,
        }
    }

    async fn patch_status<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => l.patch_status(ctx, namespace, name, patch, opts).await,
            Self::Remote(r) => r.patch_status(ctx, namespace, name, patch, opts).await,
        }
    }

    async fn delete_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<T>, ClientError> {
        match self {
            Self::Loopback(l) => l.delete_typed(ctx, namespace, name, opts).await,
            Self::Remote(r) => r.delete_typed(ctx, namespace, name, opts).await,
        }
    }

    #[inline]
    fn watch_typed_uses_raw(&self) -> bool {
        match self {
            Self::Loopback(l) => l.watch_typed_uses_raw(),
            Self::Remote(r) => r.watch_typed_uses_raw(),
        }
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        match self {
            Self::Loopback(l) => l
                .watch_typed::<T>(ctx, namespace, opts)
                .await
                .map(TransportWatchStream::Loopback),
            Self::Remote(r) => r
                .watch_typed::<T>(ctx, namespace, opts)
                .await
                .map(TransportWatchStream::Remote),
        }
    }

    async fn get_subresource_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.get_subresource_typed(ctx, target, subresource, opts)
                    .await
            }
            Self::Remote(r) => {
                r.get_subresource_typed(ctx, target, subresource, opts)
                    .await
            }
        }
    }

    async fn update_subresource_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        obj: &T,
        opts: &UpdateOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.update_subresource_typed(ctx, target, subresource, obj, opts)
                    .await
            }
            Self::Remote(r) => {
                r.update_subresource_typed(ctx, target, subresource, obj, opts)
                    .await
            }
        }
    }

    async fn patch_subresource_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<T, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.patch_subresource_typed(ctx, target, subresource, patch, opts)
                    .await
            }
            Self::Remote(r) => {
                r.patch_subresource_typed(ctx, target, subresource, patch, opts)
                    .await
            }
        }
    }

    async fn create_subresource_typed<Req: ResourceObject, Resp: ResourceObject>(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        req: &Req,
        opts: &CreateOptions,
    ) -> Result<Resp, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.create_subresource_typed(ctx, target, subresource, req, opts)
                    .await
            }
            Self::Remote(r) => {
                r.create_subresource_typed(ctx, target, subresource, req, opts)
                    .await
            }
        }
    }

    async fn bind_pod<B: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: &str,
        pod_name: &str,
        binding: &B,
        opts: &CreateOptions,
    ) -> Result<Status, ClientError> {
        match self {
            Self::Loopback(l) => l.bind_pod(ctx, namespace, pod_name, binding, opts).await,
            Self::Remote(r) => r.bind_pod(ctx, namespace, pod_name, binding, opts).await,
        }
    }

    async fn evict_pod<E: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: &str,
        pod_name: &str,
        eviction: &E,
        opts: &CreateOptions,
    ) -> Result<Status, ClientError> {
        match self {
            Self::Loopback(l) => l.evict_pod(ctx, namespace, pod_name, eviction, opts).await,
            Self::Remote(r) => r.evict_pod(ctx, namespace, pod_name, eviction, opts).await,
        }
    }

    async fn create_token<Req: ResourceObject, Resp: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: &str,
        service_account: &str,
        request: &Req,
        opts: &CreateOptions,
    ) -> Result<Resp, ClientError> {
        match self {
            Self::Loopback(l) => {
                l.create_token(ctx, namespace, service_account, request, opts)
                    .await
            }
            Self::Remote(r) => {
                r.create_token(ctx, namespace, service_account, request, opts)
                    .await
            }
        }
    }
}

macro_rules! impl_delegating_rk_client {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<C: RkClient + ?Sized> RkClient for $ty {
                type Watch = C::Watch;
                type TypedWatch<T: ResourceObject> = C::TypedWatch<T>;

                #[inline]
                fn preferred_format(&self) -> ContentFormat {
                    (**self).preferred_format()
                }

                #[inline]
                fn supports_watch_list(&self) -> bool {
                    (**self).supports_watch_list()
                }

                fn get(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).get(ctx, target, opts)
                }

                fn list(
                    &self,
                    ctx: &RequestContext,
                    collection: &CollectionRef,
                    opts: &ListOptions,
                ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
                    (**self).list(ctx, collection, opts)
                }

                fn list_metadata(
                    &self,
                    ctx: &RequestContext,
                    collection: &CollectionRef,
                    opts: &ListOptions,
                ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
                    (**self).list_metadata(ctx, collection, opts)
                }

                fn create(
                    &self,
                    ctx: &RequestContext,
                    collection: &CollectionRef,
                    body: EncodedBody,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).create(ctx, collection, body, opts)
                }

                fn update(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    body: EncodedBody,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).update(ctx, target, body, opts)
                }

                fn patch(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    patch: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).patch(ctx, target, patch, opts)
                }

                fn delete(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    opts: &DeleteOptions,
                ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
                    (**self).delete(ctx, target, opts)
                }

                fn delete_collection(
                    &self,
                    ctx: &RequestContext,
                    collection: &CollectionRef,
                    opts: &DeleteCollectionOptions,
                ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
                    (**self).delete_collection(ctx, collection, opts)
                }

                fn watch(
                    &self,
                    ctx: &RequestContext,
                    collection: &CollectionRef,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
                    (**self).watch(ctx, collection, opts)
                }

                fn watch_metadata(
                    &self,
                    ctx: &RequestContext,
                    collection: &CollectionRef,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
                    (**self).watch_metadata(ctx, collection, opts)
                }

                fn get_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).get_subresource(ctx, target, subresource, opts)
                }

                fn update_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    body: EncodedBody,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).update_subresource(ctx, target, subresource, body, opts)
                }

                fn patch_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    patch: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).patch_subresource(ctx, target, subresource, patch, opts)
                }

                fn create_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    body: EncodedBody,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    (**self).create_subresource(ctx, target, subresource, body, opts)
                }

                fn get_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: NamespaceScope,
                    name: &str,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).get_typed(ctx, namespace, name, opts)
                }

                fn list_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: NamespaceScope,
                    opts: &ListOptions,
                ) -> impl Future<Output = Result<ListResult<T>, ClientError>> + Send {
                    (**self).list_typed(ctx, namespace, opts)
                }

                fn create_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    obj: &T,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).create_typed(ctx, obj, opts)
                }

                fn update_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    obj: &T,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).update_typed(ctx, obj, opts)
                }

                fn update_status<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    obj: &T,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).update_status(ctx, obj, opts)
                }

                fn patch_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: NamespaceScope,
                    name: &str,
                    patch: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).patch_typed(ctx, namespace, name, patch, opts)
                }

                fn patch_status<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: NamespaceScope,
                    name: &str,
                    patch: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).patch_status(ctx, namespace, name, patch, opts)
                }

                fn delete_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: NamespaceScope,
                    name: &str,
                    opts: &DeleteOptions,
                ) -> impl Future<Output = Result<DeleteResult<T>, ClientError>> + Send {
                    (**self).delete_typed(ctx, namespace, name, opts)
                }

                #[inline]
                fn watch_typed_uses_raw(&self) -> bool {
                    (**self).watch_typed_uses_raw()
                }

                fn watch_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: NamespaceScope,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
                    (**self).watch_typed(ctx, namespace, opts)
                }

                fn get_subresource_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).get_subresource_typed(ctx, target, subresource, opts)
                }

                fn update_subresource_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    obj: &T,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).update_subresource_typed(ctx, target, subresource, obj, opts)
                }

                fn patch_subresource_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    patch: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<T, ClientError>> + Send {
                    (**self).patch_subresource_typed(ctx, target, subresource, patch, opts)
                }

                fn create_subresource_typed<Req: ResourceObject, Resp: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    subresource: &Subresource,
                    req: &Req,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<Resp, ClientError>> + Send {
                    (**self).create_subresource_typed(ctx, target, subresource, req, opts)
                }

                fn bind_pod<B: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: &str,
                    pod_name: &str,
                    binding: &B,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<Status, ClientError>> + Send {
                    (**self).bind_pod(ctx, namespace, pod_name, binding, opts)
                }

                fn evict_pod<E: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: &str,
                    pod_name: &str,
                    eviction: &E,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<Status, ClientError>> + Send {
                    (**self).evict_pod(ctx, namespace, pod_name, eviction, opts)
                }

                fn create_token<Req: ResourceObject, Resp: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    namespace: &str,
                    service_account: &str,
                    request: &Req,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<Resp, ClientError>> + Send {
                    (**self).create_token(ctx, namespace, service_account, request, opts)
                }
            }
        )+
    };
}

impl_delegating_rk_client!(&C, Arc<C>);
