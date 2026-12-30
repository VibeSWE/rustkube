//! In-memory [`MockClient`] and [`MockWatchStream`] for testing [`crate::RkClient`]
//! callers and [`crate::TransportClient`] dispatch without any async runtime or network I/O.

use core::fmt;
use core::future::{Future, ready};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_meta::{ListMeta, Status};

use crate::client::{RkClient, watch_typed_mapped};
use crate::error::ClientError;
use crate::identity::{Identity, RequestContext};
use crate::options::{
    CreateOptions, DeleteCollectionOptions, DeleteOptions, GetOptions, ListOptions, PatchOptions,
    UpdateOptions, WatchOptions,
};
use crate::resource::{
    CollectionRef, ContentFormat, DeleteCollectionResult, DeleteResult, EncodedBody,
    GroupVersionResource, ListResult, NamespaceScope, ObjectRef, PatchBody, PatchType, RawObject,
    Subresource, validate_path_segment,
};
use crate::status_codec::extract_json_metadata_name;
use crate::typed::ResourceObject;
use crate::watch::{ClientWatchEvent, MappedWatchStream, WatchStream};

/// Recorded verb dispatched against a [`MockClient`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum MockVerb {
    /// `get`
    Get,
    /// `list`
    List,
    /// `create`
    Create,
    /// `update`
    Update,
    /// `patch`
    Patch,
    /// `delete`
    Delete,
    /// `delete_collection`
    DeleteCollection,
    /// `watch`
    Watch,
    /// `get_subresource`
    GetSubresource,
    /// `update_subresource`
    UpdateSubresource,
    /// `patch_subresource`
    PatchSubresource,
    /// `create_subresource`
    CreateSubresource,
}

/// Audit log entry recorded for every call received by a [`MockClient`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedCall {
    /// Verb invoked.
    pub verb: MockVerb,
    /// Canonical API path targeted.
    pub path: String,
    /// Optional subresource targeted.
    pub subresource: Option<Subresource>,
    /// Authenticated caller identity (`ctx.caller_identity()`).
    pub identity: Identity,
    /// Unverified impersonation target requested by the caller, if any.
    pub requested_impersonation: Option<Identity>,
    /// Wire content format, when a body was sent.
    pub format: Option<ContentFormat>,
    /// Patch strategy, when a patch was sent.
    pub patch_type: Option<PatchType>,
}

#[derive(Default)]
struct WatchQueue {
    events: VecDeque<Result<ClientWatchEvent<RawObject>, ClientError>>,
    closed: bool,
    waker: Option<Waker>,
}

/// Producer handle for pushing events or errors into a [`MockWatchStream`].
#[derive(Clone, Default)]
pub struct MockWatchHandle {
    queue: Arc<Mutex<WatchQueue>>,
}

impl MockWatchHandle {
    /// Enqueues a watch event and wakes any parked consumer.
    ///
    /// Returns `false` and ignores the event if [`Self::close`] has already been called.
    pub fn push_event(&self, event: ClientWatchEvent<RawObject>) -> bool {
        let (pushed, waker) = {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.closed {
                (false, None)
            } else {
                guard.events.push_back(Ok(event));
                (true, guard.waker.take())
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
        pushed
    }

    /// Enqueues a watch error and wakes any parked consumer.
    ///
    /// Returns `false` and ignores the error if [`Self::close`] has already been called.
    pub fn push_error(&self, err: ClientError) -> bool {
        let (pushed, waker) = {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.closed {
                (false, None)
            } else {
                guard.events.push_back(Err(err));
                (true, guard.waker.take())
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
        pushed
    }

    /// Closes the watch stream cleanly after all previously queued items are drained.
    ///
    /// Once closed, subsequent calls to [`Self::push_event`] and [`Self::push_error`]
    /// are ignored and [`MockWatchStream`] is strictly fused to `Poll::Ready(None)`.
    pub fn close(&self) {
        let waker = {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            guard.closed = true;
            guard.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl fmt::Debug for MockWatchHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockWatchHandle").finish_non_exhaustive()
    }
}

/// Single-consumer, runtime-agnostic pull-based mock watch stream backed by a
/// [`VecDeque`].
///
/// Intentionally not [`Clone`]: a single consumer owns the stream's waker slot
/// so wakeups cannot be stolen or lost across concurrent pollers.
pub struct MockWatchStream {
    queue: Arc<Mutex<WatchQueue>>,
}

impl fmt::Debug for MockWatchStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockWatchStream").finish_non_exhaustive()
    }
}

impl MockWatchStream {
    /// Creates a connected `(MockWatchHandle, MockWatchStream)` pair.
    #[must_use]
    pub fn pair() -> (MockWatchHandle, Self) {
        let queue = Arc::new(Mutex::new(WatchQueue::default()));
        (
            MockWatchHandle {
                queue: Arc::clone(&queue),
            },
            Self { queue },
        )
    }
}

impl WatchStream for MockWatchStream {
    type Item = RawObject;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<RawObject>, ClientError>>> {
        let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(item) = guard.events.pop_front() {
            return Poll::Ready(Some(item));
        }
        if guard.closed {
            return Poll::Ready(None);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct ObjectKey {
    gvr: GroupVersionResource,
    namespace: Option<String>,
    name: String,
}

impl ObjectKey {
    fn from_ref(target: &ObjectRef) -> Self {
        Self {
            gvr: target.gvr.clone(),
            namespace: target.namespace.as_deref().map(str::to_owned),
            name: target.name.clone(),
        }
    }

    fn matches_collection(&self, collection: &CollectionRef) -> bool {
        if self.gvr != collection.gvr {
            return false;
        }
        match &collection.namespace {
            NamespaceScope::Cluster => true,
            NamespaceScope::Namespaced(ns) => self.namespace.as_deref() == Some(ns.as_str()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct SubresourceKey {
    object: ObjectKey,
    subresource: Subresource,
}

#[derive(Default)]
struct MockState {
    rev: u64,
    objects: BTreeMap<ObjectKey, RawObject>,
    subresources: BTreeMap<SubresourceKey, RawObject>,
    delete_returns_object: BTreeMap<ObjectKey, bool>,
    delete_collection_returns_list: bool,
    next_create_names: VecDeque<String>,
    injected_errors: BTreeMap<String, ClientError>,
    watches: VecDeque<MockWatchStream>,
    calls: Vec<RecordedCall>,
}

/// In-memory [`RkClient`] test double supporting CRUD, subresources, watches,
/// error injection, and call recording.
#[derive(Clone)]
pub struct MockClient {
    preferred: ContentFormat,
    state: Arc<Mutex<MockState>>,
}

impl Default for MockClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MockClient {
    /// Creates a new [`MockClient`] with [`ContentFormat::Protobuf`] preferred.
    #[must_use]
    pub fn new() -> Self {
        Self::with_format(ContentFormat::Protobuf)
    }

    /// Creates a new [`MockClient`] advertising `preferred` format.
    #[must_use]
    pub fn with_format(preferred: ContentFormat) -> Self {
        Self {
            preferred,
            state: Arc::new(Mutex::new(MockState::default())),
        }
    }

    /// Pre-populates an object at `target` and bumps the mock revision counter.
    pub fn seed_object(&self, target: &ObjectRef, obj: RawObject) -> Result<(), ClientError> {
        let _ = target.api_path()?;
        let rev = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.rev += 1;
            guard.rev
        };
        let obj = if obj.resource_version.is_empty() {
            obj.with_resource_version(rev.to_string())
        } else {
            obj
        };
        let key = ObjectKey::from_ref(target);
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.objects.insert(key, obj);
        }
        Ok(())
    }

    /// Pre-populates a subresource at `(target, subresource)` and bumps the mock revision counter.
    pub fn seed_subresource(
        &self,
        target: &ObjectRef,
        subresource: &Subresource,
        obj: RawObject,
    ) -> Result<(), ClientError> {
        let _ = target.subresource_path(subresource)?;
        let canonical = Subresource::parse(subresource.as_str())?;
        let rev = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.rev += 1;
            guard.rev
        };
        let obj = if obj.resource_version.is_empty() {
            obj.with_resource_version(rev.to_string())
        } else {
            obj
        };
        let key = SubresourceKey {
            object: ObjectKey::from_ref(target),
            subresource: canonical,
        };
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.subresources.insert(key, obj);
        }
        Ok(())
    }

    /// Queues an object name for the next [`RkClient::create`] call (useful for
    /// non-JSON opaque payloads where `metadata.name` cannot be parsed from JSON).
    pub fn enqueue_create_name(&self, name: impl Into<String>) -> Result<(), ClientError> {
        let name = name.into();
        validate_path_segment("name", &name)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.next_create_names.push_back(name);
        Ok(())
    }

    /// Configures the next [`RkClient::delete`] on `target` to return
    /// [`DeleteResult::Object`] instead of [`DeleteResult::Status`].
    ///
    /// * `keep_object == true`: keeps the object in storage (simulating a
    ///   still-terminating object with finalizers / `deletionTimestamp`).
    /// * `keep_object == false`: removes the object from storage while still
    ///   returning its deleted snapshot in [`DeleteResult::Object`].
    pub fn set_delete_returns_object(
        &self,
        target: &ObjectRef,
        keep_object: bool,
    ) -> Result<(), ClientError> {
        let _ = target.api_path()?;
        let key = ObjectKey::from_ref(target);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.delete_returns_object.insert(key, keep_object);
        Ok(())
    }

    /// Configures whether [`RkClient::delete_collection`] returns
    /// [`DeleteCollectionResult::List`] (`true`, matching Kubernetes generic
    /// registry) or [`DeleteCollectionResult::Status`] (`false`, default).
    pub fn set_delete_collection_returns_list(&self, returns_list: bool) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.delete_collection_returns_list = returns_list;
    }

    /// Injects a one-shot error returned on the next call targeting `path`.
    pub fn inject_error(&self, path: impl Into<String>, err: ClientError) {
        let key = path.into();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.injected_errors.insert(key, err);
    }

    /// Queues a [`MockWatchStream`] to be returned by the next [`RkClient::watch`] call.
    pub fn enqueue_watch(&self, stream: MockWatchStream) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.watches.push_back(stream);
    }

    /// Returns a snapshot of all calls recorded by this mock.
    #[must_use]
    pub fn recorded_calls(&self) -> Vec<RecordedCall> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.calls.clone()
    }

    /// Current monotonically increasing mock revision counter.
    #[must_use]
    pub fn current_revision(&self) -> u64 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.rev
    }

    fn record_and_check_injected(&self, call: RecordedCall) -> Result<u64, ClientError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let injected = guard.injected_errors.remove(&call.path);
        guard.calls.push(call);
        if let Some(err) = injected {
            return Err(err);
        }
        guard.rev += 1;
        Ok(guard.rev)
    }
}

fn make_call(
    verb: MockVerb,
    path: String,
    subresource: Option<Subresource>,
    ctx: &RequestContext,
    format: Option<ContentFormat>,
    patch_type: Option<PatchType>,
) -> RecordedCall {
    RecordedCall {
        verb,
        path,
        subresource,
        identity: ctx.caller_identity().clone(),
        requested_impersonation: ctx.requested_impersonation().cloned(),
        format,
        patch_type,
    }
}

impl RkClient for MockClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.preferred
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.api_path()?;
            let call = make_call(MockVerb::Get, path, None, ctx, None, None);
            let _ = self.record_and_check_injected(call)?;
            let key = ObjectKey::from_ref(target);
            let found = {
                let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.objects.get(&key).cloned()
            };
            found.ok_or_else(|| {
                ClientError::from_status(Status::not_found(
                    target.gvr.group_resource(),
                    &target.name,
                ))
            })
        })();
        ready(res)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        _opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let res = (|| {
            let path = collection.api_path()?;
            let call = make_call(MockVerb::List, path, None, ctx, None, None);
            let rev = self.record_and_check_injected(call)?;
            let items = {
                let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .objects
                    .iter()
                    .filter(|(k, _)| k.matches_collection(collection))
                    .map(|(_, v)| v.clone())
                    .collect::<Vec<_>>()
            };
            let meta = ListMeta {
                resource_version: rev.to_string(),
                ..ListMeta::default()
            };
            Ok(ListResult::new(meta, items))
        })();
        ready(res)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = collection.api_path()?;
            let call = make_call(MockVerb::Create, path, None, ctx, Some(body.format), None);
            let rev = self.record_and_check_injected(call)?;
            let queued_name = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.next_create_names.pop_front()
            };
            let name = match queued_name {
                Some(n) => n,
                None => {
                    let parsed = (body.format == ContentFormat::Json)
                        .then(|| extract_json_metadata_name(body.as_slice()))
                        .flatten()
                        .filter(|n| validate_path_segment("name", n).is_ok());
                    parsed.unwrap_or_else(|| format!("created-{rev}"))
                }
            };
            let key = ObjectKey {
                gvr: collection.gvr.clone(),
                namespace: collection.namespace.as_deref().map(str::to_owned),
                name,
            };
            let raw = RawObject::from_body(body).with_resource_version(rev.to_string());
            let stored = raw.clone();
            let existed = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.objects.contains_key(&key) {
                    true
                } else {
                    guard.objects.insert(key.clone(), stored);
                    false
                }
            };
            if existed {
                return Err(ClientError::from_status(Status::already_exists(
                    collection.gvr.group_resource(),
                    &key.name,
                )));
            }
            Ok(raw)
        })();
        ready(res)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.api_path()?;
            let call = make_call(MockVerb::Update, path, None, ctx, Some(body.format), None);
            let rev = self.record_and_check_injected(call)?;
            let raw = RawObject::from_body(body).with_resource_version(rev.to_string());
            let stored = raw.clone();
            let key = ObjectKey::from_ref(target);
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.objects.insert(key, stored);
            }
            Ok(raw)
        })();
        ready(res)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.api_path()?;
            let call = make_call(
                MockVerb::Patch,
                path,
                None,
                ctx,
                None,
                Some(patch.patch_type),
            );
            let rev = self.record_and_check_injected(call)?;
            let raw =
                RawObject::new(self.preferred, patch.bytes).with_resource_version(rev.to_string());
            let stored = raw.clone();
            let key = ObjectKey::from_ref(target);
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.objects.insert(key, stored);
            }
            Ok(raw)
        })();
        ready(res)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        let res = (|| {
            let path = target.api_path()?;
            let call = make_call(MockVerb::Delete, path, None, ctx, None, None);
            let _ = self.record_and_check_injected(call)?;
            let key = ObjectKey::from_ref(target);
            let outcome = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                match guard.delete_returns_object.remove(&key) {
                    Some(true) => guard.objects.get(&key).cloned().map(DeleteResult::Object),
                    Some(false) => guard.objects.remove(&key).map(DeleteResult::Object),
                    None => guard
                        .objects
                        .remove(&key)
                        .map(|_| DeleteResult::status(Status::ok())),
                }
            };
            outcome.ok_or_else(|| {
                ClientError::from_status(Status::not_found(
                    target.gvr.group_resource(),
                    &target.name,
                ))
            })
        })();
        ready(res)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        let res = (|| {
            let path = collection.api_path()?;
            let call = make_call(MockVerb::DeleteCollection, path, None, ctx, None, None);
            let rev = self.record_and_check_injected(call)?;
            let (returns_list, removed) = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let mut removed = Vec::new();
                guard.objects.retain(|k, v| {
                    if k.matches_collection(collection) {
                        removed.push(v.clone());
                        false
                    } else {
                        true
                    }
                });
                guard
                    .subresources
                    .retain(|sk, _| !sk.object.matches_collection(collection));
                (guard.delete_collection_returns_list, removed)
            };
            if returns_list {
                let meta = ListMeta {
                    resource_version: rev.to_string(),
                    ..ListMeta::default()
                };
                Ok(DeleteCollectionResult::list(ListResult::new(meta, removed)))
            } else {
                Ok(DeleteCollectionResult::status(Status::ok()))
            }
        })();
        ready(res)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        let res = (|| {
            opts.validate()?;
            let path = collection.api_path()?;
            let call = make_call(MockVerb::Watch, path, None, ctx, None, None);
            let _ = self.record_and_check_injected(call)?;
            let queued = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.watches.pop_front()
            };
            queued.ok_or_else(|| {
                ClientError::transport("no mock watch stream enqueued on MockClient")
            })
        })();
        ready(res)
    }

    #[inline]
    fn watch_typed_uses_raw(&self) -> bool {
        true
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.subresource_path(subresource)?;
            let canonical = Subresource::parse(subresource.as_str())?;
            let call = make_call(
                MockVerb::GetSubresource,
                path,
                Some(canonical.clone()),
                ctx,
                None,
                None,
            );
            let _ = self.record_and_check_injected(call)?;
            let key = SubresourceKey {
                object: ObjectKey::from_ref(target),
                subresource: canonical,
            };
            let found = {
                let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.subresources.get(&key).cloned()
            };
            found.ok_or_else(|| {
                ClientError::from_status(Status::not_found(
                    target.gvr.group_resource(),
                    &target.name,
                ))
            })
        })();
        ready(res)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.subresource_path(subresource)?;
            let canonical = Subresource::parse(subresource.as_str())?;
            let call = make_call(
                MockVerb::UpdateSubresource,
                path,
                Some(canonical.clone()),
                ctx,
                Some(body.format),
                None,
            );
            let rev = self.record_and_check_injected(call)?;
            let raw = RawObject::from_body(body).with_resource_version(rev.to_string());
            let stored = raw.clone();
            let key = SubresourceKey {
                object: ObjectKey::from_ref(target),
                subresource: canonical,
            };
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.subresources.insert(key, stored);
            }
            Ok(raw)
        })();
        ready(res)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.subresource_path(subresource)?;
            let canonical = Subresource::parse(subresource.as_str())?;
            let call = make_call(
                MockVerb::PatchSubresource,
                path,
                Some(canonical.clone()),
                ctx,
                None,
                Some(patch.patch_type),
            );
            let rev = self.record_and_check_injected(call)?;
            let raw =
                RawObject::new(self.preferred, patch.bytes).with_resource_version(rev.to_string());
            let stored = raw.clone();
            let key = SubresourceKey {
                object: ObjectKey::from_ref(target),
                subresource: canonical,
            };
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.subresources.insert(key, stored);
            }
            Ok(raw)
        })();
        ready(res)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = (|| {
            let path = target.subresource_path(subresource)?;
            let canonical = Subresource::parse(subresource.as_str())?;
            let body_format = body.format;
            let call = make_call(
                MockVerb::CreateSubresource,
                path,
                Some(canonical.clone()),
                ctx,
                Some(body_format),
                None,
            );
            let rev = self.record_and_check_injected(call)?;
            let rev_str = rev.to_string();
            let stored = RawObject::from_body(body).with_resource_version(rev_str.clone());
            let key = SubresourceKey {
                object: ObjectKey::from_ref(target),
                subresource: canonical.clone(),
            };
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.subresources.insert(key, stored.clone());
            }
            if matches!(canonical, Subresource::Binding | Subresource::Eviction) {
                let status_body = EncodedBody::from_status(&Status::ok(), body_format)?;
                return Ok(RawObject::from_body(status_body).with_resource_version(rev_str));
            }
            Ok(stored)
        })();
        ready(res)
    }
}
