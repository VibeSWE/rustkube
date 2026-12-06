//! In-process `Loopback` [`RkClient`] transport (ADR-005).
//!
//! Every verb is routed through the exact same [`ApiPipeline::handle`] REST
//! layer as the hyper ingress — routing, authorization, admission,
//! validation, defaulting, content negotiation — with zero sockets, TLS or
//! HTTP framing. Requests run as the [`RequestContext`] identity; a
//! `RequestContext::impersonate` target is honoured only after the original
//! identity passes the same `impersonate` authorization checks as the HTTP
//! `Impersonate-*` headers ([`crate::auth::impersonate`]). Watches honour
//! `timeoutSeconds` (the stream ends cleanly at the deadline, waking an idle
//! task through a tokio timer or, on any other executor, a parked helper
//! thread).

use core::future::Future as _;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Instant;

use rk_api_meta::{ListMeta, Status};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, Identity, ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef,
    PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject, RkClient, Subresource,
    UpdateOptions, WatchOptions, WatchStream, watch_typed_mapped,
};
use rk_store_api::KvStore;
use rk_wire::{EventType, Method, WireFormat};

use crate::auth::ImpersonationRequest;
use crate::pipeline::ApiPipeline;
use crate::rest::{
    RawList, RestReply, RestRequest, RestResponse, RestWatch, encode_msg, error_response,
};

/// The in-process client.
pub struct LoopbackClient<S: KvStore> {
    pipeline: Arc<ApiPipeline<S>>,
    format: ContentFormat,
}

impl<S: KvStore> Clone for LoopbackClient<S> {
    fn clone(&self) -> Self {
        Self {
            pipeline: Arc::clone(&self.pipeline),
            format: self.format,
        }
    }
}

impl<S: KvStore> core::fmt::Debug for LoopbackClient<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoopbackClient")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl<S: KvStore> LoopbackClient<S> {
    /// Protobuf loopback client over `pipeline`.
    #[must_use]
    pub fn new(pipeline: Arc<ApiPipeline<S>>) -> Self {
        Self {
            pipeline,
            format: ContentFormat::Protobuf,
        }
    }

    /// Overrides the wire format (`Cbor` falls back to protobuf).
    #[must_use]
    pub fn with_format(mut self, format: ContentFormat) -> Self {
        self.format = if format == ContentFormat::Cbor {
            ContentFormat::Protobuf
        } else {
            format
        };
        self
    }

    /// The shared pipeline.
    #[must_use]
    pub fn pipeline(&self) -> &Arc<ApiPipeline<S>> {
        &self.pipeline
    }

    fn wire(&self) -> WireFormat {
        if self.format == ContentFormat::Json {
            WireFormat::Json
        } else {
            WireFormat::Protobuf
        }
    }
}

/// Minimal RFC 3986 query-component escaping.
fn escape(out: &mut String, v: &str) {
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(
                HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
            ));
            out.push(char::from(
                HEX.get(usize::from(b & 0xf)).copied().unwrap_or(b'0'),
            ));
        }
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Query-string builder.
#[derive(Default)]
struct Query(String);

impl Query {
    fn put(&mut self, k: &str, v: &str) -> &mut Self {
        if !v.is_empty() {
            self.0.push(if self.0.is_empty() { '?' } else { '&' });
            self.0.push_str(k);
            self.0.push('=');
            escape(&mut self.0, v);
        }
        self
    }

    fn opt<T: ToString>(&mut self, k: &str, v: Option<T>) -> &mut Self {
        if let Some(v) = v {
            self.put(k, &v.to_string());
        }
        self
    }

    fn flag(&mut self, k: &str, v: bool) -> &mut Self {
        if v {
            self.put(k, "true");
        }
        self
    }

    fn dry_run(&mut self, d: &[String]) -> &mut Self {
        for v in d {
            self.put("dryRun", v);
        }
        self
    }

    fn list(&mut self, o: &ListOptions) -> &mut Self {
        self.put("labelSelector", &o.label_selector)
            .put("fieldSelector", &o.field_selector)
            .put("resourceVersion", &o.resource_version)
            .put("resourceVersionMatch", &o.resource_version_match)
            .put("continue", &o.continue_)
            .opt("limit", (o.limit > 0).then_some(o.limit))
            .opt("timeoutSeconds", o.timeout_seconds)
            .flag("allowWatchBookmarks", o.allow_watch_bookmarks)
            .opt("sendInitialEvents", o.send_initial_events)
    }

    fn finish(&mut self, path: String) -> String {
        let mut p = path;
        p.push_str(&self.0);
        p
    }
}

impl<S: KvStore> LoopbackClient<S>
where
    S::Watch: 'static,
{
    async fn call(
        &self,
        ctx: &RequestContext,
        method: Method,
        target: &str,
        body: &[u8],
        content_type: &str,
        raw_items: bool,
    ) -> RestReply {
        // Prefer `self.format`, falling back to JSON for JSON-only resources
        // (custom resources, metrics, aggregated APIs) like upstream client-go.
        let accept = match self.format {
            ContentFormat::Protobuf => {
                "application/vnd.kubernetes.protobuf, application/json;q=0.9"
            }
            ContentFormat::Cbor => "application/cbor, application/json;q=0.9",
            ContentFormat::Json => "application/json",
        };
        let impersonated: Identity;
        let identity = match ctx.impersonate.as_ref() {
            None => &ctx.identity,
            Some(target) => {
                let req = ImpersonationRequest::from_identity(target);
                match self.pipeline.impersonate_fresh(&ctx.identity, &req).await {
                    Ok(i) => {
                        impersonated = i;
                        &impersonated
                    }
                    Err(e) => return RestReply::Response(error_response(accept, &e)),
                }
            }
        };
        let req = RestRequest {
            method,
            target,
            accept,
            content_type,
            body,
            identity,
            user_agent: &ctx.user_agent,
            raw_items,
            if_none_match: "",
            accept_encoding: "",
        };
        self.pipeline.handle(&req).await
    }

    fn status_error(&self, r: &RestResponse) -> ClientError {
        let fmt = if r.content_type.starts_with("application/json") {
            WireFormat::Json
        } else {
            self.wire()
        };
        let mut w = Vec::new();
        match rk_wire::decode::<Status>(&r.body, fmt, &rk_wire::DecodeOptions::default(), &mut w) {
            Ok(s) => ClientError::from_status(s),
            Err(e) => ClientError::codec(format!("undecodable error status ({}): {e}", r.code)),
        }
    }

    fn format_for(content_type: &str, fallback: ContentFormat) -> ContentFormat {
        if content_type.starts_with("application/json") {
            ContentFormat::Json
        } else if content_type.starts_with("application/vnd.kubernetes.protobuf") {
            ContentFormat::Protobuf
        } else {
            fallback
        }
    }

    fn content_format(wf: WireFormat) -> ContentFormat {
        match wf {
            WireFormat::Protobuf => ContentFormat::Protobuf,
            WireFormat::Cbor => ContentFormat::Cbor,
            WireFormat::Json | WireFormat::Yaml => ContentFormat::Json,
        }
    }

    fn object(&self, reply: RestReply) -> Result<RawObject, ClientError> {
        match reply {
            RestReply::Response(r) if r.code < 300 => Ok(RawObject {
                body: EncodedBody::new(Self::format_for(r.content_type, self.format), r.body),
                resource_version: r.resource_version,
            }),
            RestReply::Response(r) => Err(self.status_error(&r)),
            RestReply::List(_) | RestReply::Watch(_) => {
                Err(ClientError::codec("unexpected stream reply"))
            }
        }
    }

    fn raw_list(&self, reply: RestReply) -> Result<ListResult<RawObject>, ClientError> {
        match reply {
            RestReply::List(RawList {
                format,
                meta,
                items,
            }) => {
                let fmt = Self::content_format(format);
                Ok(ListResult::new(
                    meta,
                    items
                        .into_iter()
                        .map(|i| RawObject {
                            body: EncodedBody::new(fmt, i.body),
                            resource_version: i.resource_version,
                        })
                        .collect(),
                ))
            }
            RestReply::Response(r) if r.code >= 300 => Err(self.status_error(&r)),
            RestReply::Response(_) | RestReply::Watch(_) => {
                Ok(ListResult::new(ListMeta::default(), Vec::new()))
            }
        }
    }

    async fn write(
        &self,
        ctx: &RequestContext,
        method: Method,
        target: Result<String, ClientError>,
        body: &EncodedBody,
        ct: &str,
    ) -> Result<RawObject, ClientError> {
        let target = target?;
        let reply = self
            .call(ctx, method, &target, &body.bytes, ct, false)
            .await;
        self.object(reply)
    }
}

fn write_query(dry_run: &[String], field_manager: &str, field_validation: &str) -> Query {
    let mut q = Query::default();
    q.dry_run(dry_run)
        .put("fieldManager", field_manager)
        .put("fieldValidation", field_validation);
    q
}

fn delete_body(o: &DeleteOptions) -> Vec<u8> {
    encode_msg(o, WireFormat::Json, false).unwrap_or_default()
}

/// [`WatchStream`] over an encoded [`RestWatch`], ended at the
/// `timeoutSeconds` deadline.
pub struct LoopbackWatch {
    stream: Box<dyn RestWatch>,
    format: ContentFormat,
    done: bool,
    deadline: Option<Instant>,
    /// Lazily armed timer (inside a tokio runtime) that wakes the task at
    /// the deadline even when no event arrives.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The same wake-up on any other executor (no tokio timer available).
    deadline_waker: Option<DeadlineWaker>,
}

impl LoopbackWatch {
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(deadline) = self.deadline else {
            return false;
        };
        if Instant::now() >= deadline {
            return true;
        }
        if self.timer.is_none()
            && self.deadline_waker.is_none()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            self.timer = Some(Box::pin(tokio::time::sleep_until(deadline.into())));
        }
        if let Some(t) = self.timer.as_mut() {
            return t.as_mut().poll(cx).is_ready();
        }
        match &self.deadline_waker {
            // The helper already fired (and exited) between the clock check
            // above and this registration: nobody would wake the new waker.
            Some(d) => d.register(cx.waker()) == Registration::AlreadyExpired,
            None => {
                self.deadline_waker = DeadlineWaker::spawn(deadline, cx.waker());
                false
            }
        }
    }
}

/// Outcome of [`DeadlineWaker::register`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Registration {
    /// The waker is stored and will be woken at the deadline.
    Armed,
    /// The deadline already fired: the watch must end now.
    AlreadyExpired,
}

/// State shared with a [`DeadlineWaker`] thread.
#[derive(Debug, Default)]
struct DeadlineState {
    waker: Option<Waker>,
    cancelled: bool,
    /// Set by the helper (under the lock) when the deadline fired; a later
    /// [`DeadlineWaker::register`] then reports `AlreadyExpired` instead of
    /// storing a waker nobody will wake.
    expired: bool,
}

/// Executor-agnostic deadline wake-up: one parked helper thread per watch
/// wakes the most recently registered [`Waker`] at the deadline, and exits
/// early once the watch is dropped.
#[derive(Debug)]
struct DeadlineWaker {
    shared: Arc<(Mutex<DeadlineState>, Condvar)>,
}

impl DeadlineWaker {
    /// Starts the helper; `None` when no thread could be spawned (the watch
    /// then still ends at the deadline on its next poll).
    fn spawn(deadline: Instant, waker: &Waker) -> Option<Self> {
        let shared = Arc::new((
            Mutex::new(DeadlineState {
                waker: Some(waker.clone()),
                cancelled: false,
                expired: false,
            }),
            Condvar::new(),
        ));
        let theirs = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("rk-watch-deadline".to_owned())
            .spawn(move || {
                let (lock, cv) = &*theirs;
                let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if st.cancelled {
                        return;
                    }
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    st = match cv.wait_timeout(st, left) {
                        Ok((g, _)) => g,
                        Err(p) => p.into_inner().0,
                    };
                }
                st.expired = true;
                let w = st.waker.take();
                drop(st);
                cv.notify_all();
                if let Some(w) = w {
                    w.wake();
                }
            })
            .ok()?;
        Some(Self { shared })
    }

    /// Re-registers the task's current waker; the `expired` check and the
    /// store happen under the same lock the helper sets `expired` under, so
    /// a registration can never slip in after the helper's final wake.
    fn register(&self, waker: &Waker) -> Registration {
        let mut st = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
        if st.expired {
            return Registration::AlreadyExpired;
        }
        if !st.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            st.waker = Some(waker.clone());
        }
        Registration::Armed
    }
}

impl Drop for DeadlineWaker {
    fn drop(&mut self) {
        let (lock, cv) = &*self.shared;
        lock.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cancelled = true;
        cv.notify_all();
    }
}

impl core::fmt::Debug for LoopbackWatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoopbackWatch")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl WatchStream for LoopbackWatch {
    type Item = RawObject;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<RawObject>, ClientError>>> {
        let this = self.get_mut();
        if this.done || this.expired(cx) {
            this.done = true;
            return Poll::Ready(None);
        }
        let out = match this.stream.poll_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                this.done = true;
                return Poll::Ready(None);
            }
            Poll::Ready(Some(out)) => out,
        };
        let raw = RawObject {
            body: EncodedBody::new(this.format, out.body),
            resource_version: out.resource_version,
        };
        Poll::Ready(Some(Ok(match out.event {
            EventType::Added => ClientWatchEvent::Added(raw),
            EventType::Modified => ClientWatchEvent::Modified(raw),
            EventType::Deleted => ClientWatchEvent::Deleted(raw),
            EventType::Bookmark => ClientWatchEvent::Bookmark {
                resource_version: raw.resource_version,
                initial_events_end: out.initial_events_end,
            },
            EventType::Error => match raw.body.decode_status() {
                Ok(s) => ClientWatchEvent::Error(Box::new(s)),
                Err(e) => return Poll::Ready(Some(Err(e))),
            },
        })))
    }
}

fn patch_ct(p: &PatchBody) -> &'static str {
    p.patch_type.content_type()
}

impl<S: KvStore> RkClient for LoopbackClient<S>
where
    S::Watch: 'static,
{
    type Watch = LoopbackWatch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<LoopbackWatch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.format
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        let mut q = Query::default();
        q.put("resourceVersion", &opts.resource_version);
        let t = q.finish(target.api_path()?);
        let reply = self.call(ctx, Method::Get, &t, &[], "", false).await;
        self.object(reply)
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        let t = Query::default().list(opts).finish(collection.api_path()?);
        let reply = self.call(ctx, Method::Get, &t, &[], "", true).await;
        self.raw_list(reply)
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        let target = collection.api_path().map(|p| {
            write_query(&opts.dry_run, &opts.field_manager, &opts.field_validation).finish(p)
        });
        self.write(ctx, Method::Post, target, &body, body.format.content_type())
            .await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let t = target.api_path().map(|p| {
            write_query(&opts.dry_run, &opts.field_manager, &opts.field_validation).finish(p)
        });
        self.write(ctx, Method::Put, t, &body, body.format.content_type())
            .await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        let t = target.api_path().map(|p| {
            let mut q = write_query(&opts.dry_run, &opts.field_manager, &opts.field_validation);
            q.opt("force", opts.force).finish(p)
        });
        let body = EncodedBody::json(patch.bytes.clone());
        self.write(ctx, Method::Patch, t, &body, patch_ct(&patch))
            .await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let t = target.api_path()?;
        let body = delete_body(opts);
        match self
            .call(ctx, Method::Delete, &t, &body, "application/json", false)
            .await
        {
            RestReply::Response(r) if r.code < 300 && r.is_status => {
                let b = EncodedBody::new(Self::format_for(r.content_type, self.format), r.body);
                Ok(DeleteResult::Status(Box::new(b.decode_status()?)))
            }
            other => self.object(other).map(DeleteResult::Object),
        }
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        let t = Query::default()
            .list(&opts.list)
            .finish(collection.api_path()?);
        let body = delete_body(&opts.delete);
        let reply = self
            .call(ctx, Method::Delete, &t, &body, "application/json", true)
            .await;
        self.raw_list(reply).map(DeleteCollectionResult::List)
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        opts.validate()?;
        let mut q = Query::default();
        q.put("watch", "true")
            .put("labelSelector", &opts.label_selector)
            .put("fieldSelector", &opts.field_selector)
            .put("resourceVersion", &opts.resource_version)
            .opt(
                "resourceVersionMatch",
                opts.resource_version_match
                    .map(rk_client_api::ResourceVersionMatch::as_str),
            )
            .opt("timeoutSeconds", opts.timeout_seconds)
            .flag("allowWatchBookmarks", opts.allow_watch_bookmarks)
            .opt("sendInitialEvents", opts.send_initial_events);
        let t = q.finish(collection.api_path()?);
        match self.call(ctx, Method::Get, &t, &[], "", false).await {
            RestReply::Watch(w) => Ok(LoopbackWatch {
                deadline: w.timeout.map(|t| Instant::now() + t),
                stream: w.stream,
                format: Self::content_format(w.format),
                done: false,
                timer: None,
                deadline_waker: None,
            }),
            RestReply::Response(r) if r.code >= 300 => Err(self.status_error(&r)),
            RestReply::Response(_) | RestReply::List(_) => {
                Err(ClientError::codec("watch did not stream"))
            }
        }
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl core::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        let mut q = Query::default();
        q.put("resourceVersion", &opts.resource_version);
        let t = q.finish(target.subresource_path(subresource)?);
        let reply = self.call(ctx, Method::Get, &t, &[], "", false).await;
        self.object(reply)
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let t = target.subresource_path(subresource).map(|p| {
            write_query(&opts.dry_run, &opts.field_manager, &opts.field_validation).finish(p)
        });
        self.write(ctx, Method::Put, t, &body, body.format.content_type())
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
        let t = target.subresource_path(subresource).map(|p| {
            write_query(&opts.dry_run, &opts.field_manager, &opts.field_validation).finish(p)
        });
        let body = EncodedBody::json(patch.bytes.clone());
        self.write(ctx, Method::Patch, t, &body, patch_ct(&patch))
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
        let t = target.subresource_path(subresource).map(|p| {
            write_query(&opts.dry_run, &opts.field_manager, &opts.field_validation).finish(p)
        });
        self.write(ctx, Method::Post, t, &body, body.format.content_type())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// R4: once the helper thread fired the deadline (and exited), a late
    /// `register` must report `AlreadyExpired` instead of parking a waker
    /// nobody will ever wake.
    #[test]
    fn register_after_the_helper_fired_reports_already_expired() {
        let d = DeadlineWaker::spawn(Instant::now(), Waker::noop()).unwrap();
        {
            let (lock, cv) = &*d.shared;
            let st = lock.lock().unwrap();
            let (st, timeout) = cv
                .wait_timeout_while(st, Duration::from_secs(10), |s| !s.expired)
                .unwrap();
            assert!(!timeout.timed_out() && st.expired && st.waker.is_none());
        }
        assert_eq!(d.register(Waker::noop()), Registration::AlreadyExpired);
        assert!(d.shared.0.lock().unwrap().waker.is_none());
        // Before the deadline the waker is armed.
        let far = DeadlineWaker::spawn(Instant::now() + Duration::from_secs(3600), Waker::noop())
            .unwrap();
        assert_eq!(far.register(Waker::noop()), Registration::Armed);
    }
}
