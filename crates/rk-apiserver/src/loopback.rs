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
//! task through the shared executor-independent timer thread, deferred until
//! any initial WatchList `WaitFresh` wait resolves).

use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_api_meta::{ListMeta, Status};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, Identity, ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef,
    PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject, RkClient, Subresource,
    UpdateOptions, WatchOptions, WatchStream, watch_typed_mapped,
};
use rk_store_api::{KvStore, Revision};
use rk_wire::{EventType, Method, WireFormat};

use crate::auth::ImpersonationRequest;
use crate::pipeline::ApiPipeline;
use crate::rest::{
    RawList, RestReply, RestRequest, RestResponse, RestWatch, WatchOut, encode_msg, error_response,
};
use crate::server::{
    BOOKMARK_INTERVAL, DEFAULT_WATCH_TIMEOUT, next_bookmark_std, std_watch_deadline,
};
use crate::watch::ThreadAlarm;

/// The in-process client.
pub struct LoopbackClient<S: KvStore> {
    pipeline: Arc<ApiPipeline<S>>,
    format: ContentFormat,
    /// Periodic progress-bookmark interval in milliseconds (fits in the
    /// trailing padding after `format`, keeping `LoopbackClient` at 16 B so
    /// enclosing server/shutdown futures stay within the 4 KiB budget).
    bookmark_interval_ms: u32,
}

impl<S: KvStore> Clone for LoopbackClient<S> {
    fn clone(&self) -> Self {
        Self {
            pipeline: Arc::clone(&self.pipeline),
            format: self.format,
            bookmark_interval_ms: self.bookmark_interval_ms,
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
            bookmark_interval_ms: Self::encode_bookmark_ms(BOOKMARK_INTERVAL),
        }
    }

    fn encode_bookmark_ms(interval: Duration) -> u32 {
        if interval.is_zero() {
            0
        } else {
            u32::try_from(interval.as_millis())
                .unwrap_or(u32::MAX)
                .max(1)
        }
    }

    /// Overrides the periodic progress-bookmark interval for loopback watches
    /// (defaults to [`BOOKMARK_INTERVAL`], 60 s).
    #[must_use]
    pub fn with_bookmark_interval(mut self, interval: Duration) -> Self {
        self.bookmark_interval_ms = Self::encode_bookmark_ms(interval);
        self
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
            Some(target_id) => {
                let req = ImpersonationRequest::from_identity(target_id);
                match self
                    .pipeline
                    .impersonate_for_request(&ctx.identity, &req, method, target)
                    .await
                {
                    Ok(o) => {
                        impersonated = o.identity;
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
        Box::pin(self.pipeline.handle(&req)).await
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
/// `timeoutSeconds` deadline and emitting periodic + pre-deadline (`deadline -
/// 2s`) progress bookmarks with the same semantics as the HTTP/HTTPS pumps
/// (upstream `cache_watcher.go:233-269`, `get.go:281`).
///
/// The watch deadline is captured once at start (keeping the original timeout
/// budget across any WatchList `WaitFresh` wait) and armed once freshness
/// resolves so a short `timeoutSeconds` does not discard the `504
/// ResourceVersionTooLarge` frame. Wake-ups use the shared executor-independent
/// [`ThreadAlarm`] so `LoopbackWatch` never panics on Tokio runtimes built
/// without a time driver or on non-Tokio executors.
pub struct LoopbackWatch {
    stream: Box<dyn RestWatch>,
    progress: Box<dyn Fn() -> Revision + Send>,
    format: ContentFormat,
    done: bool,
    deadline: Option<Instant>,
    bookmark_interval: Duration,
    next_bookmark: Option<Instant>,
    timer_armed: bool,
    alarm: Option<ThreadAlarm>,
}

impl LoopbackWatch {
    fn new(
        stream: Box<dyn RestWatch>,
        progress: Box<dyn Fn() -> Revision + Send>,
        format: ContentFormat,
        timeout: Option<Duration>,
        bookmark_interval: Duration,
    ) -> Self {
        let now = Instant::now();
        let waiting_fresh = stream.is_waiting_fresh();
        let deadline = std_watch_deadline(now, timeout.unwrap_or(DEFAULT_WATCH_TIMEOUT));
        let next_bookmark = if waiting_fresh {
            None
        } else {
            next_bookmark_std(now, deadline, bookmark_interval)
        };
        Self {
            stream,
            progress,
            format,
            done: false,
            deadline,
            bookmark_interval,
            next_bookmark,
            timer_armed: !waiting_fresh,
            alarm: None,
        }
    }

    fn arm_timers(&mut self) {
        if !self.timer_armed {
            self.timer_armed = true;
            self.next_bookmark =
                next_bookmark_std(Instant::now(), self.deadline, self.bookmark_interval);
        }
    }

    fn arm_alarm(&mut self, at: Instant, cx: &mut Context<'_>) {
        if self.alarm.is_none() {
            self.alarm = ThreadAlarm::spawn().ok();
        }
        if let Some(alarm) = &self.alarm {
            alarm.arm(at, cx.waker());
        }
    }

    fn next_wakeup(&self) -> Option<Instant> {
        match (self.deadline, self.next_bookmark) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn map_out(
        &self,
        out: WatchOut,
    ) -> Poll<Option<Result<ClientWatchEvent<RawObject>, ClientError>>> {
        let raw = RawObject {
            body: EncodedBody::new(self.format, out.body),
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
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            if this.timer_armed {
                let now = Instant::now();
                if this.deadline.is_some_and(|dl| now >= dl) {
                    this.done = true;
                    this.alarm = None;
                    return Poll::Ready(None);
                }
                if let Some(at) = this.next_bookmark {
                    if now >= at {
                        this.next_bookmark =
                            next_bookmark_std(now.max(at), this.deadline, this.bookmark_interval);
                        if let Some(out) = this.stream.progress_bookmark_at((this.progress)()) {
                            return this.map_out(out);
                        }
                    }
                }
            }
            match this.stream.poll_out(cx) {
                Poll::Pending => {
                    if !this.timer_armed && !this.stream.is_waiting_fresh() {
                        this.arm_timers();
                        continue;
                    }
                    if this.timer_armed {
                        let now = Instant::now();
                        if this.deadline.is_some_and(|dl| now >= dl)
                            || this.next_bookmark.is_some_and(|at| now >= at)
                        {
                            continue;
                        }
                        if let Some(wake_at) = this.next_wakeup() {
                            this.arm_alarm(wake_at, cx);
                        }
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    this.done = true;
                    this.alarm = None;
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(out)) => {
                    if !this.timer_armed
                        && !this.stream.is_waiting_fresh()
                        && out.event != EventType::Error
                    {
                        this.arm_timers();
                    }
                    if out.event == EventType::Error {
                        this.done = true;
                        this.alarm = None;
                    }
                    return this.map_out(out);
                }
            }
        }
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

    fn supports_watch_list(&self) -> bool {
        true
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
            RestReply::Watch(w) => {
                let pipeline = Arc::clone(&self.pipeline);
                Ok(LoopbackWatch::new(
                    w.stream,
                    Box::new(move || pipeline.store().watch_progress_revision()),
                    Self::content_format(w.format),
                    w.timeout,
                    Duration::from_millis(u64::from(self.bookmark_interval_ms)),
                ))
            }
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
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::Waker;
    use std::sync::{Condvar, Mutex};

    struct FlagWaker {
        woke: AtomicBool,
        mu: Mutex<bool>,
        cv: Condvar,
    }

    impl FlagWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                woke: AtomicBool::new(false),
                mu: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn wait(&self, timeout: Duration) -> bool {
            let g = self.mu.lock().unwrap();
            let (g, _) = self.cv.wait_timeout_while(g, timeout, |w| !*w).unwrap();
            *g
        }
    }

    impl std::task::Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.woke.store(true, Ordering::SeqCst);
            *self.mu.lock().unwrap() = true;
            self.cv.notify_all();
        }
    }

    /// Re-arming the shared `ThreadAlarm` after an earlier deadline already
    /// fired wakes the newly registered waker without hanging.
    #[test]
    fn shared_alarm_wakes_immediately_past_deadline_and_can_rearm() {
        let a = ThreadAlarm::spawn().unwrap();
        let f1 = FlagWaker::new();
        let w1 = Waker::from(Arc::clone(&f1));
        a.arm(Instant::now(), &w1);
        assert!(f1.wait(Duration::from_secs(2)));
        assert!(f1.woke.load(Ordering::SeqCst));

        // Re-arming the same handle for a later deadline wakes cleanly too.
        let f2 = FlagWaker::new();
        let w2 = Waker::from(Arc::clone(&f2));
        a.arm(Instant::now() + Duration::from_millis(20), &w2);
        assert!(f2.wait(Duration::from_secs(2)));
        assert!(f2.woke.load(Ordering::SeqCst));
    }
}
