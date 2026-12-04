//! Manager-level static-dispatch write sink selecting live, lease-gated,
//! end-to-end fenced, or dry-run mutations with zero dynamic dispatch.
//!
//! Controllers are built once and re-run on every leadership term; the
//! current [`LeaseTerm`] lives in a shared [`TermSlot`] that the leased /
//! fenced variants read on every mutation, so a write issued after the term
//! is revoked (or before one is acquired) fails closed with `LeaseLost`.
//!
//! The two elected variants differ in WHERE the term is enforced:
//! [`ManagerWriteSink::Leased`] only gates writes *before dispatch* (a write
//! already in flight when the term ends can still commit), whereas
//! [`ManagerWriteSink::Fenced`] carries the full [`FencingToken`] to the API
//! server, which validates it atomically with the mutation (commit-boundary
//! fencing). Managers built with `ControllerManager::new_fenced` (or
//! `with_fencing`) use the fenced variant by default.
//!
//! Collection deletes (`deletecollection`, [`DeleteCollectionSink`]) follow
//! the same split: [`ManagerWriteSink::Leased`] gates them pre-dispatch only,
//! while [`ManagerWriteSink::Fenced`] sends them through
//! [`FencedCollectionWriteClient::delete_collection_fenced`] with the current
//! term's [`FencingToken`], so a collection `DELETE` delayed past a
//! leadership transfer is rejected at the commit boundary exactly like every
//! other fenced mutation. The Namespace controller uses them solely for
//! resources that cannot be listed (and so cannot be deleted item by item).

use core::fmt;
use core::future::Future;
use std::sync::{Arc, PoisonError, RwLock};

use rk_api_meta::Status;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, ObjectRef, PatchBody,
    PatchOptions, RawObject, RequestContext, RkClient, Subresource, UpdateOptions,
};
use rk_controller_runtime::{
    ControllerError, DryRunWriteSink, FencedWriteClient, FencedWriteSink, FencingToken, LeaseTerm,
    LiveWriteSink, WriteSink,
};

/// Placeholder [`FencedWriteClient`] used when no commit-boundary fencing
/// client is configured; every call is rejected.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoFencing;

#[cold]
#[inline(never)]
fn no_fencing() -> ControllerError {
    ControllerError::fencing_rejected("no FencedWriteClient configured for this controller manager")
}

impl FencedWriteClient for NoFencing {
    async fn create_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _collection: &CollectionRef,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        Err(no_fencing())
    }

    async fn update_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _target: &ObjectRef,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        Err(no_fencing())
    }

    async fn patch_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _target: &ObjectRef,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        Err(no_fencing())
    }

    async fn delete_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        Err(no_fencing())
    }

    async fn create_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        Err(no_fencing())
    }

    async fn update_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        Err(no_fencing())
    }

    async fn patch_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        Err(no_fencing())
    }
}

/// [`FencedWriteClient`] that can also delete a collection with the
/// [`FencingToken`] validated at the commit boundary (atomically with the
/// deletion of every matched object).
///
/// [`ManagerWriteSink::Fenced`] routes EVERY `deletecollection` through this
/// verb, never through the plain API client, so a collection delete that
/// passed the deposed leader's local write gate before stalling can not
/// commit after leadership moved.
pub trait FencedCollectionWriteClient: FencedWriteClient {
    /// Deletes every object of `collection` matching `opts`, validating
    /// `token` at commit time. Returns the server's `List` (or `Status`)
    /// response unchanged.
    fn delete_collection_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ControllerError>> + Send;
}

impl FencedCollectionWriteClient for NoFencing {
    async fn delete_collection_fenced(
        &self,
        _ctx: &RequestContext,
        _token: &FencingToken,
        _collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ControllerError> {
        Err(no_fencing())
    }
}

/// Shared slot holding the current leadership [`LeaseTerm`].
#[derive(Clone, Default)]
pub struct TermSlot(Arc<RwLock<Option<LeaseTerm>>>);

impl fmt::Debug for TermSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TermSlot")
            .field("leading", &self.current().is_ok())
            .finish()
    }
}

impl TermSlot {
    /// Installs (or clears) the current term.
    pub fn set(&self, term: Option<LeaseTerm>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = term;
    }

    /// The current, still-valid term.
    pub fn current(&self) -> Result<LeaseTerm, ControllerError> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|t| t.is_valid())
            .cloned()
            .ok_or_else(not_leading)
    }
}

#[cold]
#[inline(never)]
fn not_leading() -> ControllerError {
    ControllerError::lease_lost("controller manager does not currently hold the leader lease")
}

/// Static-dispatch write sink used by every controller in the manager.
#[derive(Clone)]
pub enum ManagerWriteSink<C, F = NoFencing> {
    /// Unfenced live `RkClient` writes (leader election disabled).
    Live(LiveWriteSink<C>),
    /// Live writes behind the current term's pre-dispatch write gate only
    /// (no commit-boundary validation; prefer [`Self::Fenced`]).
    Leased {
        /// Write client.
        client: C,
        /// Current leadership term.
        slot: TermSlot,
    },
    /// End-to-end fenced writes validated at the commit boundary.
    Fenced {
        /// Commit-boundary fencing client.
        client: F,
        /// Plain API client (kept for diagnostics; every mutation, including
        /// collection deletes, goes through the fenced `client`).
        api: C,
        /// Current leadership term.
        slot: TermSlot,
    },
    /// In-memory shadow recording (`--dry-run`).
    DryRun(DryRunWriteSink),
}

impl<C, F> fmt::Debug for ManagerWriteSink<C, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Live(s) => f.debug_tuple("Live").field(s).finish(),
            Self::Leased { slot, .. } => f.debug_tuple("Leased").field(slot).finish(),
            Self::Fenced { slot, .. } => f.debug_tuple("Fenced").field(slot).finish(),
            Self::DryRun(s) => f.debug_tuple("DryRun").field(s).finish(),
        }
    }
}

impl<C, F> ManagerWriteSink<C, F> {
    /// Borrows the dry-run recorder when in dry-run mode.
    #[must_use]
    pub const fn as_dry_run(&self) -> Option<&DryRunWriteSink> {
        match self {
            Self::DryRun(s) => Some(s),
            Self::Live(_) | Self::Leased { .. } | Self::Fenced { .. } => None,
        }
    }

    /// `true` for [`Self::DryRun`].
    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        matches!(self, Self::DryRun(_))
    }
}

macro_rules! dispatch {
    ($self:ident, $s:ident => $call:expr) => {
        match $self {
            Self::Live($s) => $call.await,
            Self::Leased { client, slot } => {
                let $s = &LiveWriteSink::new(client.clone()).with_lease_term(slot.current()?);
                $call.await
            }
            Self::Fenced { client, slot, .. } => {
                let $s = &FencedWriteSink::new(client.clone(), slot.current()?);
                $call.await
            }
            Self::DryRun($s) => $call.await,
        }
    };
}

impl<C, F> WriteSink for ManagerWriteSink<C, F>
where
    C: RkClient + Clone,
    F: FencedWriteClient + Clone,
{
    fn preferred_format(&self) -> ContentFormat {
        match self {
            Self::Live(s) => s.preferred_format(),
            Self::Leased { client, .. } => client.preferred_format(),
            Self::Fenced { client, .. } => client.preferred_format(),
            Self::DryRun(s) => s.preferred_format(),
        }
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        dispatch!(self, s => s.create(ctx, collection, body, opts))
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        dispatch!(self, s => s.update(ctx, target, body, opts))
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        dispatch!(self, s => s.patch(ctx, target, patch, opts))
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        dispatch!(self, s => s.delete(ctx, target, opts))
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        dispatch!(self, s => s.create_subresource(ctx, target, subresource, body, opts))
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        dispatch!(self, s => s.update_subresource(ctx, target, subresource, body, opts))
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        dispatch!(self, s => s.patch_subresource(ctx, target, subresource, patch, opts))
    }
}

/// `deletecollection` through the manager's write path (upstream
/// `NamespacedResourcesDeleter.deleteCollection`).
pub trait DeleteCollectionSink: WriteSink {
    /// Deletes every object of `collection` matching `opts` and returns the
    /// server's response: a `List` of the matched (deleted or still
    /// terminating) objects, or a `Status`. Only an EMPTY `List` proves that
    /// nothing remains in the collection.
    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ControllerError>> + Send;
}

#[cold]
#[inline(never)]
fn dry_run_no_collection_delete() -> ControllerError {
    ControllerError::from(ClientError::from_status(Status {
        status: "Failure".to_owned(),
        message: "deletecollection is not recorded in dry-run mode; delete items individually"
            .to_owned(),
        reason: "MethodNotAllowed".to_owned(),
        code: 405,
        ..Status::default()
    }))
}

impl<C, F> DeleteCollectionSink for ManagerWriteSink<C, F>
where
    C: RkClient + Clone,
    F: FencedCollectionWriteClient + Clone,
{
    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ControllerError> {
        let client = match self {
            Self::Live(s) => s.client(),
            Self::Leased { client, slot } => {
                slot.current()?.check_write_gate()?;
                client
            }
            Self::Fenced { client, slot, .. } => {
                // Same seam as every other fenced verb: the token from the
                // term's write gate travels with the request and is checked
                // by the server atomically with the deletion.
                let token = slot.current()?.check_write_gate()?;
                return client
                    .delete_collection_fenced(ctx, &token, collection, opts)
                    .await;
            }
            // Dry-run answers "not supported" so callers fall back to
            // per-item deletes, which ARE recorded.
            Self::DryRun(_) => return Err(dry_run_no_collection_delete()),
        };
        client
            .delete_collection(ctx, collection, opts)
            .await
            .map_err(ControllerError::from)
    }
}
