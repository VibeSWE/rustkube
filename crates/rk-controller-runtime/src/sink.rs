//! Fenced controller write sink (`LiveWriteSink<C>`, `FencedWriteSink<C>`,
//! and `DryRunWriteSink`).
//!
//! Every mutation flows through [`WriteSink`] (and statically dispatched
//! [`ControllerWriteSink<C>`]):
//! * **[`LiveWriteSink<C>`]:** forwards mutations to a standard `C: RkClient`
//!   after enforcing a **pre-dispatch** local [`LeaseTerm`] monotonic write
//!   gate. Because upstream Kubernetes `RkClient` RPCs do not carry a fencing
//!   token on the wire, `LiveWriteSink` blocks writes after local gate expiry
//!   but cannot fence a request already stalled in flight across a pause.
//! * **[`FencedWriteSink<C>`]:** preserves the [`FencingToken`] returned by
//!   [`LeaseTerm::check_write_gate`] and forwards it end-to-end into a
//!   [`FencedWriteClient`] so the storage/server commit boundary rejects stale
//!   in-flight writes even after an arbitrary post-gate pause.
//! * **[`DryRunWriteSink`]:** records every create, update, patch, delete, and
//!   subresource/status mutation in memory without touching the API server—used
//!   for K3s shadow validation and unit tests.

use core::fmt;
use core::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_meta::Status;
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, DeleteResult, EncodedBody,
    Identity, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext,
    ResourceObject, RkClient, Subresource, UpdateOptions,
};

use crate::error::ControllerError;
use crate::leader::{FencingToken, LeaseTerm};

/// Mutation contract shared by [`LiveWriteSink`], [`DryRunWriteSink`], and
/// [`ControllerWriteSink`].
///
/// Uses native RPITIT `impl Future + Send` (zero `#[async_trait]`, zero boxed
/// futures) matching [`rk_client_api::RkClient`].
pub trait WriteSink: Send + Sync {
    /// Preferred wire format for typed mutations.
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Protobuf
    }

    /// Creates a new object in `collection`.
    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Replaces an existing object at `target`.
    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Applies a patch to `target`.
    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Deletes a single object at `target`.
    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ControllerError>> + Send;

    /// Creates against a subresource (`POST .../<name>/<subresource>`).
    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Replaces a subresource (`PUT .../<name>/<subresource>`, e.g. `/status`).
    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Patches a subresource (`PATCH .../<name>/<subresource>`, e.g. `/status`).
    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Typed `create` helper.
    fn create_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<T, ControllerError>> + Send {
        let prepared = obj
            .encode(self.preferred_format())
            .map(|body| (obj.collection_ref(), body))
            .map_err(ControllerError::from);
        async move {
            let (collection, body) = prepared?;
            let raw = self.create(ctx, &collection, body, opts).await?;
            T::decode(&raw.body).map_err(ControllerError::from)
        }
    }

    /// Typed `update` helper.
    fn update_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<T, ControllerError>> + Send {
        let prepared = obj
            .object_ref()
            .and_then(|target| Ok((target, obj.encode(self.preferred_format())?)))
            .map_err(ControllerError::from);
        async move {
            let (target, body) = prepared?;
            let raw = self.update(ctx, &target, body, opts).await?;
            T::decode(&raw.body).map_err(ControllerError::from)
        }
    }

    /// Typed `update_status` helper (`PUT .../status`).
    fn update_status<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        obj: &T,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<T, ControllerError>> + Send {
        let prepared = obj
            .object_ref()
            .and_then(|target| Ok((target, obj.encode(self.preferred_format())?)))
            .map_err(ControllerError::from);
        async move {
            let (target, body) = prepared?;
            let raw = self
                .update_subresource(ctx, &target, &Subresource::Status, body, opts)
                .await?;
            T::decode(&raw.body).map_err(ControllerError::from)
        }
    }

    /// Typed `patch` helper.
    fn patch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        let target = ObjectRef::new(T::gvr(), namespace, name);
        async move { self.patch(ctx, &target, patch, opts).await }
    }

    /// Typed `patch_status` helper (`PATCH .../status`).
    fn patch_status<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        let target = ObjectRef::new(T::gvr(), namespace, name);
        async move {
            self.patch_subresource(ctx, &target, &Subresource::Status, patch, opts)
                .await
        }
    }

    /// Typed `delete` helper.
    fn delete_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        name: &str,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ControllerError>> + Send {
        let target = ObjectRef::new(T::gvr(), namespace, name);
        async move { self.delete(ctx, &target, opts).await }
    }
}

/// Live [`WriteSink`] forwarding mutations to a standard [`RkClient`] behind
/// an optional **pre-dispatch** [`LeaseTerm`] monotonic write gate.
///
/// # Pre-dispatch gate vs. end-to-end commit-boundary fencing
///
/// Standard Kubernetes `RkClient` RPCs do not carry a lease fencing token on
/// the wire, so [`LiveWriteSink`] checks [`LeaseTerm::check_write_gate`]
/// immediately before dispatching each RPC. To also reject requests that passed
/// the pre-dispatch gate and then stalled in-flight across a stop-the-world
/// pause until after leadership takeover, use [`FencedWriteSink`] with a
/// [`FencedWriteClient`] that validates the [`FencingToken`] at the storage
/// commit boundary.
#[derive(Clone)]
pub struct LiveWriteSink<C> {
    client: C,
    lease_term: Option<LeaseTerm>,
}

impl<C> fmt::Debug for LiveWriteSink<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveWriteSink")
            .field("fenced", &self.lease_term.is_some())
            .finish_non_exhaustive()
    }
}

impl<C> LiveWriteSink<C> {
    /// Wraps `client` in an unfenced [`LiveWriteSink`].
    #[must_use]
    pub const fn new(client: C) -> Self {
        Self {
            client,
            lease_term: None,
        }
    }

    /// Attaches a [`LeaseTerm`] monotonic write gate; every mutation fails with
    /// [`ControllerErrorKind::LeaseLost`](crate::ControllerErrorKind::LeaseLost)
    /// once the term is revoked or passes `deadline`.
    #[must_use]
    pub fn with_lease_term(mut self, term: LeaseTerm) -> Self {
        self.lease_term = Some(term);
        self
    }

    /// Borrows the underlying [`RkClient`].
    #[inline]
    #[must_use]
    pub fn client(&self) -> &C {
        &self.client
    }

    fn check_gate(&self) -> Result<(), ControllerError> {
        if let Some(term) = &self.lease_term {
            let _token = term.check_write_gate()?;
        }
        Ok(())
    }
}

impl<C: RkClient> WriteSink for LiveWriteSink<C> {
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        self.client.preferred_format()
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_gate()?;
        self.client
            .create(ctx, collection, body, opts)
            .await
            .map_err(ControllerError::from)
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_gate()?;
        self.client
            .update(ctx, target, body, opts)
            .await
            .map_err(ControllerError::from)
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_gate()?;
        self.client
            .patch(ctx, target, patch, opts)
            .await
            .map_err(ControllerError::from)
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        self.check_gate()?;
        self.client
            .delete(ctx, target, opts)
            .await
            .map_err(ControllerError::from)
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_gate()?;
        self.client
            .create_subresource(ctx, target, subresource, body, opts)
            .await
            .map_err(ControllerError::from)
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_gate()?;
        self.client
            .update_subresource(ctx, target, subresource, body, opts)
            .await
            .map_err(ControllerError::from)
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_gate()?;
        self.client
            .patch_subresource(ctx, target, subresource, patch, opts)
            .await
            .map_err(ControllerError::from)
    }
}

/// Server/storage client accepting a monotonic [`FencingToken`] at the commit
/// boundary so stale in-flight mutations that passed a leader's local
/// pre-dispatch check before pausing are rejected with
/// [`ControllerErrorKind::FencingRejected`](crate::ControllerErrorKind::FencingRejected).
pub trait FencedWriteClient: Send + Sync {
    /// Preferred wire format for typed mutations.
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Protobuf
    }

    /// Creates an object in `collection`, validating `token` at commit time.
    fn create_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Replaces `target`, validating `token` at commit time.
    fn update_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Patches `target`, validating `token` at commit time.
    fn patch_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Deletes `target`, validating `token` at commit time.
    fn delete_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ControllerError>> + Send;

    /// Creates a subresource under `target`, validating `token` at commit time.
    fn create_subresource_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Replaces a subresource under `target`, validating `token` at commit time.
    fn update_subresource_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;

    /// Patches a subresource under `target`, validating `token` at commit time.
    fn patch_subresource_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send;
}

/// End-to-end fenced [`WriteSink`] preserving the [`FencingToken`] returned by
/// [`LeaseTerm::check_write_gate`] and forwarding it into a
/// [`FencedWriteClient`] for commit-boundary validation.
#[derive(Clone)]
pub struct FencedWriteSink<C> {
    client: C,
    lease_term: LeaseTerm,
}

impl<C> fmt::Debug for FencedWriteSink<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FencedWriteSink")
            .field("holder_identity", &self.lease_term.holder_identity())
            .field("lease_transitions", &self.lease_term.lease_transitions())
            .field("acquire_time", &self.lease_term.acquire_time())
            .finish_non_exhaustive()
    }
}

impl<C> FencedWriteSink<C> {
    /// Wraps `client` with a mandatory [`LeaseTerm`] whose [`FencingToken`] is
    /// checked locally and forwarded on every mutation to `client`.
    #[must_use]
    pub const fn new(client: C, lease_term: LeaseTerm) -> Self {
        Self { client, lease_term }
    }

    /// Replaces the bound [`LeaseTerm`].
    #[must_use]
    pub fn with_lease_term(mut self, term: LeaseTerm) -> Self {
        self.lease_term = term;
        self
    }

    /// Borrows the underlying [`FencedWriteClient`].
    #[inline]
    #[must_use]
    pub fn client(&self) -> &C {
        &self.client
    }

    /// Borrows the bound [`LeaseTerm`].
    #[inline]
    #[must_use]
    pub fn lease_term(&self) -> &LeaseTerm {
        &self.lease_term
    }
}

impl<C: FencedWriteClient> WriteSink for FencedWriteSink<C> {
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        self.client.preferred_format()
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client
            .create_fenced(ctx, &token, collection, body, opts)
            .await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client
            .update_fenced(ctx, &token, target, body, opts)
            .await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client
            .patch_fenced(ctx, &token, target, patch, opts)
            .await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client.delete_fenced(ctx, &token, target, opts).await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client
            .create_subresource_fenced(ctx, &token, target, subresource, body, opts)
            .await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client
            .update_subresource_fenced(ctx, &token, target, subresource, body, opts)
            .await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        let token = self.lease_term.check_write_gate()?;
        self.client
            .patch_subresource_fenced(ctx, &token, target, subresource, patch, opts)
            .await
    }
}

/// Mutation captured by [`DryRunWriteSink`].
#[derive(Clone, Debug, PartialEq)]
pub enum DryRunOp {
    /// `POST` collection create.
    Create {
        /// Target collection.
        collection: CollectionRef,
        /// Encoded payload body.
        body: EncodedBody,
        /// Create options.
        options: CreateOptions,
    },
    /// `PUT` full object update.
    Update {
        /// Target object.
        target: ObjectRef,
        /// Encoded payload body.
        body: EncodedBody,
        /// Update options.
        options: UpdateOptions,
    },
    /// `PATCH` object mutation.
    Patch {
        /// Target object.
        target: ObjectRef,
        /// Patch payload and strategy.
        patch: PatchBody,
        /// Patch options.
        options: PatchOptions,
    },
    /// `DELETE` single object.
    Delete {
        /// Target object.
        target: ObjectRef,
        /// Delete options.
        options: DeleteOptions,
    },
    /// `POST` subresource create (e.g. `/binding`, `/eviction`, `/token`).
    CreateSubresource {
        /// Parent object.
        target: ObjectRef,
        /// Subresource segment.
        subresource: Subresource,
        /// Encoded payload body.
        body: EncodedBody,
        /// Create options.
        options: CreateOptions,
    },
    /// `PUT` subresource update (e.g. `/status`, `/scale`, `/finalize`).
    UpdateSubresource {
        /// Parent object.
        target: ObjectRef,
        /// Subresource segment.
        subresource: Subresource,
        /// Encoded payload body.
        body: EncodedBody,
        /// Update options.
        options: UpdateOptions,
    },
    /// `PATCH` subresource patch (e.g. `/status`, `/scale`).
    PatchSubresource {
        /// Parent object.
        target: ObjectRef,
        /// Subresource segment.
        subresource: Subresource,
        /// Patch payload and strategy.
        patch: PatchBody,
        /// Patch options.
        options: PatchOptions,
    },
}

/// Single write recorded in memory by [`DryRunWriteSink`].
#[derive(Clone, Debug, PartialEq)]
pub struct RecordedWrite {
    /// 1-based monotonic sequence number within this sink.
    pub seq: u64,
    /// Caller identity from [`RequestContext`].
    pub identity: Identity,
    /// Active [`FencingToken`] if the sink was gated by a [`LeaseTerm`].
    // PERF-ALLOW(secret-derive-debug): FencingToken holds lease holder/UID/epoch metadata, not credential material.
    pub fencing_token: Option<FencingToken>,
    /// Recorded mutation details.
    pub op: DryRunOp,
}

#[derive(Default)]
struct DryRunState {
    next_seq: u64,
    writes: Vec<RecordedWrite>,
}

/// In-memory dry-run [`WriteSink`] that records every create, update, patch,
/// delete, and subresource/status write without touching any API server.
#[derive(Clone)]
pub struct DryRunWriteSink {
    preferred: ContentFormat,
    lease_term: Option<LeaseTerm>,
    state: Arc<Mutex<DryRunState>>,
}

impl Default for DryRunWriteSink {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DryRunWriteSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DryRunWriteSink")
            .field("preferred", &self.preferred)
            .field("fenced", &self.lease_term.is_some())
            .field("recorded_count", &self.write_count())
            .finish()
    }
}

impl DryRunWriteSink {
    /// Creates an empty [`DryRunWriteSink`] defaulting to [`ContentFormat::Protobuf`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_format(ContentFormat::Protobuf)
    }

    /// Creates an empty [`DryRunWriteSink`] with an explicit preferred [`ContentFormat`].
    #[must_use]
    pub fn with_format(preferred: ContentFormat) -> Self {
        Self {
            preferred,
            lease_term: None,
            state: Arc::new(Mutex::new(DryRunState::default())),
        }
    }

    /// Attaches a [`LeaseTerm`] monotonic write gate (also verified in dry-run mode).
    #[must_use]
    pub fn with_lease_term(mut self, term: LeaseTerm) -> Self {
        self.lease_term = Some(term);
        self
    }

    /// Returns a snapshot of all recorded mutations in strict monotonic `seq` order.
    #[must_use]
    pub fn recorded_writes(&self) -> Vec<RecordedWrite> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .writes
            .clone()
    }

    /// Total number of mutations recorded so far.
    #[must_use]
    pub fn write_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .writes
            .len()
    }

    /// Clears all recorded mutations.
    pub fn clear(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .writes
            .clear();
    }

    fn record(&self, ctx: &RequestContext, op: DryRunOp) -> Result<u64, ControllerError> {
        let fencing_token = match &self.lease_term {
            Some(term) => Some(term.check_write_gate()?),
            None => None,
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.next_seq = state.next_seq.saturating_add(1);
        let seq = state.next_seq;
        state.writes.push(RecordedWrite {
            seq,
            identity: ctx.caller_identity().clone(),
            fencing_token,
            op,
        });
        Ok(seq)
    }
}

impl WriteSink for DryRunWriteSink {
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        self.preferred
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        let echo = body.clone();
        let seq = self.record(
            ctx,
            DryRunOp::Create {
                collection: collection.clone(),
                body,
                options: opts.clone(),
            },
        )?;
        Ok(RawObject::from_body(echo).with_resource_version(seq.to_string()))
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        let echo = body.clone();
        let seq = self.record(
            ctx,
            DryRunOp::Update {
                target: target.clone(),
                body,
                options: opts.clone(),
            },
        )?;
        Ok(RawObject::from_body(echo).with_resource_version(seq.to_string()))
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        let body = EncodedBody::new(self.preferred, patch.bytes.clone());
        let seq = self.record(
            ctx,
            DryRunOp::Patch {
                target: target.clone(),
                patch,
                options: opts.clone(),
            },
        )?;
        Ok(RawObject::from_body(body).with_resource_version(seq.to_string()))
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        let _seq = self.record(
            ctx,
            DryRunOp::Delete {
                target: target.clone(),
                options: opts.clone(),
            },
        )?;
        Ok(DeleteResult::Status(Box::new(Status::ok())))
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        let echo = body.clone();
        let seq = self.record(
            ctx,
            DryRunOp::CreateSubresource {
                target: target.clone(),
                subresource: subresource.clone(),
                body,
                options: opts.clone(),
            },
        )?;
        Ok(RawObject::from_body(echo).with_resource_version(seq.to_string()))
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        let echo = body.clone();
        let seq = self.record(
            ctx,
            DryRunOp::UpdateSubresource {
                target: target.clone(),
                subresource: subresource.clone(),
                body,
                options: opts.clone(),
            },
        )?;
        Ok(RawObject::from_body(echo).with_resource_version(seq.to_string()))
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        let body = EncodedBody::new(self.preferred, patch.bytes.clone());
        let seq = self.record(
            ctx,
            DryRunOp::PatchSubresource {
                target: target.clone(),
                subresource: subresource.clone(),
                patch,
                options: opts.clone(),
            },
        )?;
        Ok(RawObject::from_body(body).with_resource_version(seq.to_string()))
    }
}

/// Static-dispatch write sink selecting between [`LiveWriteSink<C>`] and
/// [`DryRunWriteSink`] with zero dynamic dispatch.
#[derive(Clone, Debug)]
pub enum ControllerWriteSink<C> {
    /// Live API server writes via `RkClient`.
    Live(LiveWriteSink<C>),
    /// In-memory shadow dry-run recording.
    DryRun(DryRunWriteSink),
}

impl<C> ControllerWriteSink<C> {
    /// Constructs a live write sink.
    #[must_use]
    pub const fn live(client: C) -> Self {
        Self::Live(LiveWriteSink::new(client))
    }

    /// Constructs a dry-run shadow write sink.
    #[must_use]
    pub fn dry_run() -> Self {
        Self::DryRun(DryRunWriteSink::new())
    }

    /// Attaches a [`LeaseTerm`] monotonic write gate to whichever sink is active.
    #[must_use]
    pub fn with_lease_term(self, term: LeaseTerm) -> Self {
        match self {
            Self::Live(sink) => Self::Live(sink.with_lease_term(term)),
            Self::DryRun(sink) => Self::DryRun(sink.with_lease_term(term)),
        }
    }

    /// Returns `true` when operating in dry-run shadow mode.
    #[inline]
    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        matches!(self, Self::DryRun(_))
    }
}

impl<C: RkClient> WriteSink for ControllerWriteSink<C> {
    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        match self {
            Self::Live(sink) => sink.preferred_format(),
            Self::DryRun(sink) => sink.preferred_format(),
        }
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        match self {
            Self::Live(sink) => sink.create(ctx, collection, body, opts).await,
            Self::DryRun(sink) => sink.create(ctx, collection, body, opts).await,
        }
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        match self {
            Self::Live(sink) => sink.update(ctx, target, body, opts).await,
            Self::DryRun(sink) => sink.update(ctx, target, body, opts).await,
        }
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        match self {
            Self::Live(sink) => sink.patch(ctx, target, patch, opts).await,
            Self::DryRun(sink) => sink.patch(ctx, target, patch, opts).await,
        }
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        match self {
            Self::Live(sink) => sink.delete(ctx, target, opts).await,
            Self::DryRun(sink) => sink.delete(ctx, target, opts).await,
        }
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        match self {
            Self::Live(sink) => {
                sink.create_subresource(ctx, target, subresource, body, opts)
                    .await
            }
            Self::DryRun(sink) => {
                sink.create_subresource(ctx, target, subresource, body, opts)
                    .await
            }
        }
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        match self {
            Self::Live(sink) => {
                sink.update_subresource(ctx, target, subresource, body, opts)
                    .await
            }
            Self::DryRun(sink) => {
                sink.update_subresource(ctx, target, subresource, body, opts)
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
    ) -> Result<RawObject, ControllerError> {
        match self {
            Self::Live(sink) => {
                sink.patch_subresource(ctx, target, subresource, patch, opts)
                    .await
            }
            Self::DryRun(sink) => {
                sink.patch_subresource(ctx, target, subresource, patch, opts)
                    .await
            }
        }
    }
}
