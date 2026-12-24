//! Transport-neutral REST layer shared by the hyper ingress and the
//! in-process Loopback client: URL routing (`rk_wire::parse_request`),
//! authorization, content negotiation (JSON / protobuf / Table /
//! `PartialObjectMetadata[List]`), body decoding with `fieldValidation`, and
//! per-verb dispatch onto the typed [`ApiPipeline`].
//!
//! Routing mirrors the upstream installer: a POST on a named main-resource
//! path and a DELETECOLLECTION on a namespaced kind without a namespace are
//! `405 MethodNotAllowed`; a named watch (`/watch/.../{name}` or
//! `.../{name}?watch=true`) is authorized as `watch` on that name and
//! filtered by `metadata.name=<name>` (a conflicting `fieldSelector` is a
//! `400`), so a `resourceNames`-restricted watcher never observes other
//! objects.

use core::task::{Context, Poll};
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use rk_api_core::Binding;
use rk_api_meta::schema::Message;
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};
use rk_api_meta::{DeleteOptions, ListMeta, Preconditions, Status, StatusDetails, TypeMeta};
use rk_api_policy::Eviction;
use rk_client_api::Identity;
use rk_store_api::{KvStore, Revision, WatchCursor};
use rk_wire::{
    DecodeOptions, EndpointKind, EventType, FieldValidation, IncludeObject, Method, Negotiated,
    NegotiationContext, NonResourcePath, PropagationPolicy, QueryOptions, RequestInfo, RequestKind,
    ResourceVersionMatch, ScratchBuf, ServedFormats, TableOptions, Target, UrlScratch, Verb,
    WireError, WireFormat,
};

use crate::aggregated::{self, Root, RootChoice};
use crate::auth::{AuthzAttributes, check};
use crate::discovery::{self, Health};
use crate::erased::{DynApiObj, ErasedObj, ErasedVec, KindOps, kind_ops};
use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::patch::{self, PatchKind};
use crate::pipeline::{
    ApiPipeline, ClientOptions, Clock, DeleteOutcome, ListParams, PatchRetry, UpdateMode,
    WriteOpts, check_cluster_scope_def, qr, rv_string, scope_ns, scope_ns_def,
    unconditional_update_invalid_def, validate_delete_options, validate_list_params,
};
use crate::registry::{self, ResourceDef, ResourceId};
use crate::ssa::{
    ApplyRequest, Tracking, check_patch_options, check_write_options, manager_or_user_agent,
};
use crate::watch::{KindWatch, WatchItem, WatchParams, bookmark_object};

/// Served wire formats (JSON + protobuf + YAML, matching upstream `kube-apiserver`).
pub const SERVED: ServedFormats = ServedFormats::DEFAULT.with(WireFormat::Yaml);

/// One transport-neutral request.
#[derive(Clone, Copy, Debug)]
pub struct RestRequest<'a> {
    /// HTTP method.
    pub method: Method,
    /// Request target (`/path?query`).
    pub target: &'a str,
    /// `Accept`.
    pub accept: &'a str,
    /// `Content-Type`.
    pub content_type: &'a str,
    /// Body.
    pub body: &'a [u8],
    /// Authenticated caller.
    pub identity: &'a Identity,
    /// `User-Agent` (the default field manager is its prefix up to `/`).
    pub user_agent: &'a str,
    /// Return LIST / DELETECOLLECTION results as individually encoded items
    /// ([`RestReply::List`]) instead of one `<Kind>List` (Loopback).
    pub raw_items: bool,
    /// `If-None-Match` (`""` = absent): conditional GET of discovery and
    /// OpenAPI documents.
    pub if_none_match: &'a str,
    /// `Accept-Encoding` (`""` = absent): gzip content-coding of large
    /// discovery / OpenAPI documents.
    pub accept_encoding: &'a str,
}

/// A complete (non-streaming) response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestResponse {
    /// HTTP status.
    pub code: u16,
    /// `Content-Type`.
    pub content_type: &'static str,
    /// Owned body buffer (populated by dynamic encoders and legacy callers).
    pub body: Vec<u8>,
    /// Zero-copy shared body (populated by [`crate::httpcache::serve`] and
    /// cached discovery endpoints via `Bytes::clone()`). Prefer
    /// [`Self::body_bytes`] / [`Self::into_bytes`] when reading the body.
    pub shared_body: Option<bytes::Bytes>,
    /// `Warning` header payloads.
    pub warnings: Vec<String>,
    /// `metadata.resourceVersion` of a returned object (`""` otherwise).
    pub resource_version: String,
    /// The body is a `metav1.Status`.
    pub is_status: bool,
    /// Extra response headers (`ETag`, `Vary`, `Cache-Control`,
    /// `Content-Encoding`, `Location`, `Expires`).
    pub headers: Vec<(&'static str, String)>,
}

impl RestResponse {
    /// The response payload bytes, preferring [`Self::shared_body`] when set.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        self.shared_body.as_deref().unwrap_or(&self.body)
    }

    /// Byte length of the response payload.
    #[must_use]
    pub fn body_len(&self) -> usize {
        self.body_bytes().len()
    }

    /// Consumes the response body into [`bytes::Bytes`] without copying.
    #[must_use]
    pub fn into_bytes(self) -> bytes::Bytes {
        self.shared_body
            .unwrap_or_else(|| bytes::Bytes::from(self.body))
    }

    /// Takes the response body into [`bytes::Bytes`] without copying, leaving
    /// `self` empty (so headers/warnings remain readable).
    #[must_use]
    pub fn take_bytes(&mut self) -> bytes::Bytes {
        self.shared_body
            .take()
            .unwrap_or_else(|| bytes::Bytes::from(core::mem::take(&mut self.body)))
    }

    /// Materializes [`Self::shared_body`] into [`Self::body`] for legacy
    /// callers that read `resp.body` directly.
    pub(crate) fn materialize_body(&mut self) {
        if let Some(shared) = self.shared_body.take() {
            self.body = shared.to_vec();
        }
    }
}

/// One individually encoded list item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawItem {
    /// Encoded object (with `apiVersion` / `kind`).
    pub body: Vec<u8>,
    /// Its `resourceVersion`.
    pub resource_version: String,
}

/// LIST result in [`RestRequest::raw_items`] mode.
#[derive(Clone, Debug, PartialEq)]
pub struct RawList {
    /// Wire format of each item's body (JSON for JSON-only resources such as
    /// custom resources even when the caller prefers Protobuf).
    pub format: WireFormat,
    /// List metadata.
    pub meta: ListMeta,
    /// Items.
    pub items: Vec<RawItem>,
}

/// One encoded watch event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchOut {
    /// Event type.
    pub event: EventType,
    /// Encoded object (`Status` for `ERROR`), a zero-copy subslice of
    /// [`Self::framed`] when pre-framed.
    pub body: Bytes,
    /// Pre-framed wire `WatchEvent` (JSON `{"type":…,"object":…}\n` or 4-byte
    /// length-prefixed protobuf `WatchEvent`), built in one pass via `STAGE`
    /// and shared across concurrent watchers via O(1) `Bytes::clone()`.
    pub framed: Bytes,
    /// Object `resourceVersion`.
    pub resource_version: String,
    /// `k8s.io/initial-events-end` bookmark.
    pub initial_events_end: bool,
}

/// Type-erased, encoded watch stream (one allocation per watch).
pub trait RestWatch: Send {
    /// Polls the next encoded event; `Ready(None)` when terminated.
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>>;
    /// A progress `BOOKMARK` at the last delivered revision (when
    /// `allowWatchBookmarks=true`).
    fn progress_bookmark(&mut self) -> Option<WatchOut>;
    /// The frame for a periodic progress tick, given the store's
    /// [`KvStore::watch_progress_revision`] `progress` sampled by the caller
    /// **before** this call: an event that is already queued (it may be at or
    /// below `progress`) is returned first; once the stream is drained the
    /// `BOOKMARK` advances at most to the revision the underlying cursor
    /// explicitly confirms drained via [`WatchCursor::confirmed_progress`]
    /// (etcd `progress_notify` / watch-cache bookmark semantics: an idle
    /// collection's bookmark keeps up with the store head, so a resume after
    /// compaction does not `410`, while buffering cursors that cannot confirm
    /// progress retain event-only bookmarks).
    ///
    /// When `allowWatchBookmarks=false` or the initial snapshot is still in
    /// progress, returns `None` without consuming queued events.
    ///
    /// The default ignores `progress` (event-only progress).
    fn progress_bookmark_at(&mut self, progress: Revision) -> Option<WatchOut> {
        let _ = progress;
        self.progress_bookmark()
    }
    /// Whether the initial snapshot (if any) has been fully delivered.
    fn initial_events_done(&self) -> bool {
        true
    }
    /// Whether the watch is waiting for the store to reach a requested future
    /// `resourceVersion` (`WaitFresh`) before opening its WatchList snapshot.
    fn is_waiting_fresh(&self) -> bool {
        false
    }
}

/// A streaming watch response.
pub struct WatchResponse {
    /// `Content-Type`.
    pub content_type: &'static str,
    /// Event framing.
    pub format: WireFormat,
    /// Events.
    pub stream: Box<dyn RestWatch>,
    /// `timeoutSeconds`.
    pub timeout: Option<Duration>,
    /// `Warning` headers of the response.
    pub warnings: Vec<String>,
}

impl core::fmt::Debug for WatchResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WatchResponse")
            .field("content_type", &self.content_type)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Streaming HTTP response returned for large `LIST` replies on HTTP ingress.
pub use crate::list_stream::StreamResponse;

/// REST layer output.
#[derive(Debug)]
pub enum RestReply {
    /// Complete response.
    Response(RestResponse),
    /// Raw-items list.
    List(RawList),
    /// Watch stream.
    Watch(WatchResponse),
    /// Chunked HTTP response body (e.g. streamed large `LIST`).
    Stream(StreamResponse),
}

impl RestReply {
    /// The complete response (watch / raw list / stream → `None`).
    pub fn into_response(self) -> Option<RestResponse> {
        match self {
            Self::Response(r) => Some(r),
            Self::List(_) | Self::Watch(_) | Self::Stream(_) => None,
        }
    }
}

thread_local! {
    /// Per-thread encoder scratch, reused across requests and shrunk by
    /// [`ScratchBuf::reset`] once it grows past 64 KiB.
    static SCRATCH: core::cell::RefCell<ScratchBuf> = const { core::cell::RefCell::new(ScratchBuf::new()) };
    /// Per-thread staging buffer every body is encoded into first, so it
    /// grows once per thread instead of reallocating while each body grows
    /// (see [`encode_msg`]); never kept above [`STAGE_KEEP_BYTES`].
    static STAGE: core::cell::Cell<Vec<u8>> = const { core::cell::Cell::new(Vec::new()) };
    /// Small 4 KiB per-thread `BytesMut` slab for small watch frames (`<= 2 KiB`),
    /// amortizing `malloc` and eliminating the `Vec -> Shared` promotion
    /// allocation when frames are cloned into [`WatchFrameCache`].
    static WATCH_SLAB: core::cell::RefCell<Option<bytes::BytesMut>> =
        const { core::cell::RefCell::new(None) };
    /// Encoded bytes per item of this thread's last list body that needed
    /// a staging buffer above [`STAGE_KEEP_BYTES`] (`0`: none yet); see
    /// [`encode_list_msg`].
    static LIST_ITEM_BYTES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Largest body copied out of the staging buffer, and largest staging
/// capacity a thread keeps between bodies (template 4: 64 KiB).
const STAGE_KEEP_BYTES: usize = 64 * 1024;

/// Largest up-front staging reservation [`encode_list_msg`] makes from its
/// size estimate (larger bodies grow past it as before).
const STAGE_HINT_MAX: usize = 64 << 20;

/// Encodes any message in `format`.
///
/// The body is staged in this thread's reusable buffer and then copied out
/// at its exact size (one allocation instead of the `256 B -> 512 B -> ...`
/// growth chain of a fresh buffer). A body larger than
/// [`STAGE_KEEP_BYTES`] keeps the staging allocation itself (no copy). The
/// bytes are exactly what [`rk_wire::encode`] writes.
pub(crate) fn encode_msg<M: Message>(
    m: &M,
    format: WireFormat,
    pretty: bool,
) -> ApiResult<Vec<u8>> {
    encode_msg_with(format, pretty, 0, |wf, wp, staged, tmp| {
        rk_wire::encode(m, wf, wp, staged, tmp)
    })
}

pub(crate) fn encode_erased_msg(
    m: &dyn DynApiObj,
    format: WireFormat,
    pretty: bool,
) -> ApiResult<Vec<u8>> {
    encode_msg_with(format, pretty, 0, |wf, wp, staged, tmp| {
        m.encode_wire(wf, wp, staged, tmp)
    })
}

/// [`encode_msg`] for a list body of `items` items.
///
/// A body above [`STAGE_KEEP_BYTES`] leaves with the staging buffer, so the
/// next large list would otherwise regrow a fresh one by doubling (a 1 MiB
/// body: ~12 reallocations copying ~2x its size). This thread remembers the
/// bytes per item of its last large list and reserves `items` times that
/// (+1/8) up front, capped at [`STAGE_HINT_MAX`]. The kept capacity cap is
/// unchanged: an over-estimate for a small body is dropped by [`restage`].
/// The bytes are exactly what [`encode_msg`] writes.
pub(crate) fn encode_list_msg<M: Message>(
    m: &M,
    items: usize,
    format: WireFormat,
    pretty: bool,
) -> ApiResult<Vec<u8>> {
    let per_item = LIST_ITEM_BYTES.with(core::cell::Cell::get);
    let hint = per_item.saturating_mul(items).min(STAGE_HINT_MAX);
    let hint = if hint > STAGE_KEEP_BYTES { hint } else { 0 };
    let body = encode_msg_with(format, pretty, hint, |wf, wp, staged, tmp| {
        rk_wire::encode(m, wf, wp, staged, tmp)
    })?;
    if items > 0 && (hint > 0 || body.len() > STAGE_KEEP_BYTES) {
        // Learn (or correct an over-estimate) from this body.
        let per = body.len().div_ceil(items);
        LIST_ITEM_BYTES.with(|c| c.set(per.saturating_add(per / 8)));
    }
    Ok(body)
}

/// Stages an encoded message into this thread's buffer, reserving `hint` bytes
/// up front when it is non-zero (else the usual 256).
fn encode_msg_with(
    format: WireFormat,
    pretty: bool,
    hint: usize,
    f: impl FnOnce(WireFormat, bool, &mut Vec<u8>, &mut ScratchBuf) -> Result<(), WireError>,
) -> ApiResult<Vec<u8>> {
    // Re-entrant use (never expected) finds the slot empty and stages into
    // a fresh buffer.
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    if hint > 0 {
        staged.reserve_exact(hint);
    } else {
        staged.reserve(256);
    }
    let (wire_fmt, wire_pretty) = if format == WireFormat::Yaml {
        (WireFormat::Json, false)
    } else {
        (format, pretty)
    };
    let r = SCRATCH.with(|cell| {
        let mut fresh = ScratchBuf::new();
        // Re-entrant use (never expected) falls back to a fresh buffer.
        let mut guard = cell.try_borrow_mut();
        let tmp = guard.as_deref_mut().unwrap_or(&mut fresh);
        let r = f(wire_fmt, wire_pretty, &mut staged, tmp);
        tmp.reset();
        r
    });
    if let Err(e) = r {
        restage(staged);
        return Err(ApiError::wire(&e));
    }
    if format == WireFormat::Yaml {
        return finish_yaml_staged(staged);
    }
    if staged.len() > STAGE_KEEP_BYTES {
        // The next body on this thread stages into a new buffer.
        return Ok(staged);
    }
    let out = staged.as_slice().to_vec();
    restage(staged);
    Ok(out)
}

#[cold]
#[inline(never)]
fn finish_yaml_staged(staged: Vec<u8>) -> ApiResult<Vec<u8>> {
    let mut yaml = Vec::with_capacity(staged.len());
    let res = crate::yaml_wire::json_to_yaml(&staged, &mut yaml);
    restage(staged);
    res?;
    Ok(yaml)
}

#[cold]
#[inline(never)]
fn finish_partial_yaml(json_bytes: &[u8]) -> ApiResult<Vec<u8>> {
    let mut yaml = Vec::with_capacity(json_bytes.len());
    crate::yaml_wire::json_to_yaml(json_bytes, &mut yaml)?;
    Ok(yaml)
}

fn finish_partial_bytes(format: WireFormat, out: Vec<u8>) -> ApiResult<Vec<u8>> {
    if format == WireFormat::Yaml {
        finish_partial_yaml(&out)
    } else {
        Ok(out)
    }
}

/// Zero-allocation RFC 8259 JSON + UTF-8 syntax pre-check for PATCH bodies so a
/// malformed PATCH on a missing resource returns `400 Bad Request` before
/// hitting storage (`404 NotFound`), without building a throwaway DOM.
#[inline(never)]
fn finish_rest_reply(
    req: &RestRequest<'_>,
    res: ApiResult<RestReply>,
    zero_copy_body: bool,
) -> RestReply {
    let mut reply = res.unwrap_or_else(|e| {
        RestReply::Response(error_response_for_request(
            req.accept,
            req.target,
            req.user_agent,
            &e,
        ))
    });
    if !req.raw_items {
        if let RestReply::Response(resp) = &mut reply {
            maybe_compress_response(resp, req.accept_encoding, req.accept);
            if !zero_copy_body {
                resp.materialize_body();
            }
        }
    }
    reply
}

pub(crate) fn validate_json_patch_syntax(body: &[u8]) -> ApiResult<()> {
    if core::str::from_utf8(body).is_err() {
        return Err(ApiError::bad_request("invalid JSON patch: invalid UTF-8"));
    }
    let Some(end) = rk_wire::json::value_end(body) else {
        return Err(ApiError::bad_request("invalid JSON patch"));
    };
    let tail = body.get(end..).unwrap_or(&[]);
    if !tail
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err(ApiError::bad_request("invalid JSON patch: trailing tokens"));
    }
    Ok(())
}

/// Takes this thread's reusable staging buffer (possibly empty).
pub(crate) fn take_stage() -> Vec<u8> {
    STAGE.with(core::cell::Cell::take)
}

/// Returns the (emptied) staging buffer to this thread, dropping it once its
/// capacity exceeds [`STAGE_KEEP_BYTES`].
pub(crate) fn restage(mut staged: Vec<u8>) {
    staged.clear();
    if staged.capacity() > STAGE_KEEP_BYTES {
        staged = Vec::new();
    }
    STAGE.with(|s| s.set(staged));
}

/// Capacity of this thread's encoder scratch (≤ 64 KiB between requests).
#[must_use]
pub fn scratch_capacity() -> usize {
    SCRATCH.with(|c| c.try_borrow().map_or(0, |b| b.capacity()))
}

pub(crate) fn negotiate_for_review(accept: &str, endpoint: EndpointKind) -> ApiResult<Negotiated> {
    negotiate(accept, endpoint)
}

pub(crate) fn negotiate(accept: &str, endpoint: EndpointKind) -> ApiResult<Negotiated> {
    // Upstream `codec_factory.go`: `application/yaml` has no StreamSerializer,
    // so watch streams only serve JSON and Protobuf.
    let served = if endpoint == EndpointKind::Watch {
        ServedFormats::DEFAULT
    } else {
        SERVED
    };
    rk_wire::negotiate_output(
        accept,
        &NegotiationContext {
            served,
            endpoint,
            tables: true,
        },
    )
    .map_err(|e| ApiError::wire(&e))
}

/// Returns `true` when `User-Agent` matches upstream Kubernetes's human-client
/// heuristic (`negotiation.isPrettyPrint`: `curl`, `Wget`, `Mozilla/5.0`).
#[must_use]
pub(crate) fn user_agent_wants_pretty(user_agent: &str) -> bool {
    user_agent.starts_with("curl")
        || user_agent.starts_with("Wget")
        || user_agent.starts_with("Mozilla/5.0")
}

/// Upstream `negotiation.NegotiateOutputMediaType` pretty-print decision:
/// `Accept: ...;pretty=1` wins unconditionally; otherwise a non-empty
/// `?pretty=` query parameter (`strconv.ParseBool`) overrides the `User-Agent`
/// heuristic (`curl` / `Wget` / `Mozilla/5.0`).
#[must_use]
pub(crate) fn wants_pretty(n: Negotiated, q: &QueryOptions<'_>, user_agent: &str) -> bool {
    if n.pretty() {
        return true;
    }
    match q.pretty_param() {
        Some(v) => v,
        None => user_agent_wants_pretty(user_agent),
    }
}

/// Encodes `err` as a `Status` response honoring `Accept` (JSON fallback).
#[must_use]
pub fn error_response(accept: &str, err: &ApiError) -> RestResponse {
    error_response_for_request(accept, "", "", err)
}

/// Encodes `err` as a `Status` response honoring both `Accept` and `?pretty=`
/// on the request target (upstream `R2-EK14-pretty-print-errors`).
#[must_use]
pub fn error_response_for(accept: &str, target: &str, err: &ApiError) -> RestResponse {
    error_response_for_request(accept, target, "", err)
}

/// Encodes `err` as a `Status` response honoring `Accept`, `?pretty=`, and the
/// upstream `User-Agent` pretty-print heuristic (`curl` / `Wget` / `Mozilla/5.0`).
#[must_use]
pub fn error_response_for_request(
    accept: &str,
    target: &str,
    user_agent: &str,
    err: &ApiError,
) -> RestResponse {
    let n = negotiate(accept, EndpointKind::Other).unwrap_or_default();
    let (format, ct) = if matches!(
        n.format,
        WireFormat::Protobuf | WireFormat::Json | WireFormat::Yaml
    ) {
        (n.format, n.content_type())
    } else {
        (WireFormat::Json, "application/json")
    };
    let pretty = n.pretty()
        || target_pretty_param(target).unwrap_or_else(|| user_agent_wants_pretty(user_agent));
    let body = encode_msg(err.status(), format, pretty).unwrap_or_default();
    let mut headers = vec![("Cache-Control", "no-cache, private".to_owned())];
    if let Some(secs) = err
        .status()
        .details
        .as_ref()
        .map(|d| d.retry_after_seconds)
        .filter(|&s| s > 0)
    {
        headers.push(("Retry-After", secs.to_string()));
    } else if err.code() == 503 {
        headers.push(("Retry-After", "1".to_owned()));
    }
    RestResponse {
        code: err.code(),
        content_type: ct,
        body,
        is_status: true,
        headers,
        ..RestResponse::default()
    }
}

/// Zero-alloc extraction of the first `?pretty=` query parameter in a request
/// target, matching upstream `negotiation.isPrettyPrint`: `None` when absent
/// or empty, `Some(b)` (`strconv.ParseBool`) when a non-empty value is given.
fn target_pretty_param(target: &str) -> Option<bool> {
    let (_, q) = target.split_once('?')?;
    let q = q.split_once('#').map_or(q, |(q, _)| q);
    for part in q.split('&') {
        if let Some(v) = part.strip_prefix("pretty=") {
            return if v.is_empty() {
                None
            } else {
                Some(matches!(v, "1" | "t" | "T" | "true" | "TRUE" | "True"))
            };
        } else if part == "pretty" {
            return None;
        }
    }
    None
}

pub(crate) fn text(code: u16, body: impl Into<Vec<u8>>, ct: &'static str) -> RestReply {
    RestReply::Response(RestResponse {
        code,
        content_type: ct,
        body: body.into(),
        ..RestResponse::default()
    })
}

pub(crate) fn message_reply_for_review<M: Message>(
    n: Negotiated,
    pretty: bool,
    code: u16,
    m: &M,
) -> ApiResult<RestReply> {
    message_reply(n, pretty, code, m)
}

fn message_reply<M: Message>(
    n: Negotiated,
    pretty: bool,
    code: u16,
    m: &M,
) -> ApiResult<RestReply> {
    Ok(RestReply::Response(RestResponse {
        code,
        content_type: n.content_type(),
        body: encode_msg(m, n.format, pretty)?,
        headers: vec![("Cache-Control", "no-cache, private".to_owned())],
        ..RestResponse::default()
    }))
}

pub(crate) fn status_reply(
    n: Negotiated,
    pretty: bool,
    code: u16,
    s: &Status,
) -> ApiResult<RestReply> {
    let mut r = message_reply(n, pretty, code, s)?;
    if let RestReply::Response(resp) = &mut r {
        resp.is_status = true;
    }
    Ok(r)
}

/// `Status{status: Success}` returned by `pods/binding` / `pods/eviction`,
/// at the revision of the Pod write (`pkg/registry/core/pod/storage/storage.go:214-219`,
/// `eviction.go:321-326`).
pub(crate) fn created_status(resource_version: String) -> Status {
    Status {
        type_meta: TypeMeta::new("v1", "Status"),
        metadata: ListMeta {
            resource_version,
            ..ListMeta::default()
        },
        status: "Success".to_owned(),
        code: 201,
        ..Status::default()
    }
}

pub(crate) fn decode_body_for_review<M: Message>(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(M, Vec<String>)> {
    decode_body(req, q)
}

pub(crate) fn decode_body<M: Message>(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(M, Vec<String>)> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let format =
        rk_wire::negotiate_input(req.content_type, SERVED).map_err(|e| ApiError::wire(&e))?;
    let mut warnings = Vec::new();
    let opts = DecodeOptions::with_validation(q.field_validation);
    let m = if format == WireFormat::Yaml {
        let json = crate::yaml_wire::yaml_to_json(req.body, q.field_validation, &mut warnings)?;
        rk_wire::decode::<M>(&json, WireFormat::Json, &opts, &mut warnings)
            .map_err(|e| ApiError::wire(&e))?
    } else {
        rk_wire::decode::<M>(req.body, format, &opts, &mut warnings)
            .map_err(|e| ApiError::wire(&e))?
    };
    Ok((m, warnings))
}

/// Decodes a kind body and applies scheme defaulting (upstream defaults on
/// decode).
fn decode_object_erased(
    ops: &KindOps,
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(ErasedObj, Vec<String>)> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let format =
        rk_wire::negotiate_input(req.content_type, SERVED).map_err(|e| ApiError::wire(&e))?;
    let mut warnings = Vec::new();
    let opts = DecodeOptions::with_validation(q.field_validation);
    let yaml_json = if format == WireFormat::Yaml {
        Some(crate::yaml_wire::yaml_to_json(
            req.body,
            q.field_validation,
            &mut warnings,
        )?)
    } else {
        None
    };
    let (decode_bytes, decode_fmt) = match yaml_json.as_deref() {
        Some(j) => (j, WireFormat::Json),
        None => (req.body, format),
    };
    let mut obj = (ops.decode_wire)(decode_bytes, decode_fmt, &opts, &mut warnings)
        .map_err(|e| transform_decode_error(ops.def.kind, decode_bytes, decode_fmt, &e))?;
    obj.check_incoming().map_err(|e| {
        let (kind, version) = (ops.def.kind, ops.def.version);
        ApiError::bad_request(format!(
            "{kind} in version \"{version}\" cannot be handled as a {kind}: {e}"
        ))
    })?;
    obj.apply_defaults();
    mark_managed_fields_reset_erased(&mut *obj, decode_bytes);
    Ok((obj, warnings))
}

/// Upstream `transformDecodeError` (`apiserver/pkg/endpoints/handlers/rest.go`) for a create /
/// update body that does not decode as `into_kind` (400 `BadRequest`): when the body names its
/// kind, `<Kind> in version "<v>" cannot be handled as a <into_kind>: <err>`; when even
/// `apiVersion` / `kind` cannot be read (`json.SimpleMetaFactory.Interpret` fails, e.g. a YAML
/// body sent without a YAML content type, as `kubectl create --raw -f x.yaml` does),
/// `the object provided is unrecognized (must be of type <into_kind>): couldn't get
/// version/kind; json parse error: <err> (<summary>)`. Only JSON-body decode failures are
/// rewritten; size, depth, strict-field and protobuf errors keep their own status and text.
#[cold]
#[inline(never)]
fn transform_decode_error(
    into_kind: &str,
    body: &[u8],
    format: WireFormat,
    e: &WireError,
) -> ApiError {
    if format != WireFormat::Json || e.kind() != rk_wire::WireErrorKind::Json {
        return ApiError::wire(e);
    }
    let peek_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
    let mut ignored = Vec::new();
    match rk_wire::decode_json::<TypeMeta>(body, &peek_opts, &mut ignored) {
        Ok(tm) if !tm.kind.is_empty() => {
            let version = tm.api_version.rsplit('/').next().unwrap_or_default();
            ApiError::bad_request(format!(
                "{} in version {version:?} cannot be handled as a {into_kind}: {}",
                tm.kind,
                e.detail()
            ))
        }
        Ok(_) => ApiError::wire(e),
        Err(peek) => {
            let detail = go_json_start_error(body).unwrap_or_else(|| peek.detail().to_owned());
            ApiError::bad_request(format!(
                "the object provided is unrecognized (must be of type {into_kind}): couldn't get \
                 version/kind; json parse error: {detail} ({})",
                summarize_data(body, 30)
            ))
        }
    }
}

/// Go `encoding/json`'s error for a document whose first non-blank byte cannot start a JSON
/// value (`invalid character 'a' looking for beginning of value`); `None` when it can.
fn go_json_start_error(body: &[u8]) -> Option<String> {
    let first = *body
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))?;
    if matches!(
        first,
        b'{' | b'[' | b'"' | b't' | b'f' | b'n' | b'-' | b'0'..=b'9'
    ) {
        return None;
    }
    Some(match first {
        b'\'' => "invalid character '\\'' looking for beginning of value".to_owned(),
        0x20..=0x7e => format!(
            "invalid character '{}' looking for beginning of value",
            char::from(first)
        ),
        b => format!("invalid character '\\x{b:02x}' looking for beginning of value"),
    })
}

/// Upstream `summarizeData`: `<empty>`, a JSON-looking body's first `max` bytes as text, any
/// other body's first `max` bytes in hex; ` ...` when cut.
fn summarize_data(data: &[u8], max: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let Some(&first) = data.first() else {
        return "<empty>".to_owned();
    };
    let head = data.get(..max).unwrap_or(data);
    let mut out = if first == b'{' {
        String::from_utf8_lossy(head).into_owned()
    } else {
        let mut h = String::with_capacity(head.len() * 2);
        for &b in head {
            h.push(char::from(
                HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
            ));
            h.push(char::from(
                HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
            ));
        }
        h
    };
    if data.len() > max {
        out.push_str(" ...");
    }
    out
}

/// An explicit `metadata.managedFields: []` in a JSON body resets field
/// ownership like `[{}]` (`isResetManagedFields`: a non-nil empty slice),
/// but decodes to the same empty list as an omitted field: substitute the
/// `[{}]` marker the field manager recognizes. (A protobuf body cannot
/// express an empty-but-present repeated field.)
fn mark_managed_fields_reset_erased(obj: &mut dyn DynApiObj, json: &[u8]) {
    if obj.meta().managed_fields.is_empty() && rk_ssa::smd::explicit_empty_managed_fields(json) {
        obj.meta_mut().managed_fields = rk_ssa::smd::reset_marker();
    }
}

fn mark_managed_fields_reset_doc_erased(obj: &mut dyn DynApiObj, doc: &rk_dyndoc::DynDoc) {
    if obj.meta().managed_fields.is_empty()
        && doc
            .root_ref()
            .field("metadata")
            .and_then(|m| m.field("managedFields"))
            .is_some_and(|mf| {
                matches!(mf.raw(), rk_dyndoc::DynNode::Array(_)) && mf.array_iter().next().is_none()
            })
    {
        obj.meta_mut().managed_fields = rk_ssa::smd::reset_marker();
    }
}

/// Kinds whose `convert_incoming` / `default_incoming` hooks may mutate fields
/// after decoding, preventing direct reuse of the pre-decode `patched_doc` for
/// SSA tracking.
const fn kind_mutates_incoming(id: ResourceId) -> bool {
    matches!(
        id,
        ResourceId::Secrets
            | ResourceId::DaemonSets
            | ResourceId::HorizontalPodAutoscalers
            | ResourceId::DeviceTaintRules
            | ResourceId::ResourceClaims
            | ResourceId::ResourceClaimTemplates
            | ResourceId::ResourceSlices
    )
}

/// Returns `true` when `patched_doc` is provably canonical and identical to
/// `to_value_erased(&new)` (modulo `metadata.managedFields` and
/// `metadata.resourceVersion`), so SSA tracking can reuse `patched_doc` without
/// re-encoding and re-parsing `new`.
fn can_reuse_patched_doc(
    ops: &KindOps,
    kind: PatchKind,
    mode: UpdateMode,
    fv: FieldValidation,
    decode_had_warnings: bool,
    patch_body: &[u8],
    patched_doc: &rk_dyndoc::DynDoc,
) -> bool {
    if mode != UpdateMode::Main
        || fv == FieldValidation::Ignore
        || decode_had_warnings
        || !matches!(kind, PatchKind::Strategic | PatchKind::Merge)
        || kind_mutates_incoming(ops.def.id)
    {
        return false;
    }
    let Ok(patch_doc) = crate::ssa::parse_dyndoc_with_scratch(patch_body) else {
        return false;
    };
    let root = patch_doc.root_ref();
    if !matches!(root.raw(), rk_dyndoc::DynNode::Object(_)) {
        return false;
    }
    let mut saw_meta = false;
    for (k, v) in root.object_entries() {
        if k != "metadata" || !matches!(v.raw(), rk_dyndoc::DynNode::Object(_)) {
            return false;
        }
        saw_meta = true;
        for (mk, mv) in v.object_entries() {
            if (mk != "labels" && mk != "annotations")
                || !matches!(mv.raw(), rk_dyndoc::DynNode::Object(_))
            {
                return false;
            }
            for (_, val) in mv.object_entries() {
                if !matches!(
                    val.raw(),
                    rk_dyndoc::DynNode::String(_) | rk_dyndoc::DynNode::Null
                ) {
                    return false;
                }
            }
        }
    }
    if !saw_meta {
        return false;
    }
    // `encode_json` omits empty `{}` maps under `omitempty`, so only reuse
    // `patched_doc` when `metadata.labels` / `metadata.annotations` are absent
    // or non-empty maps.
    if let Some(meta) = patched_doc.root_ref().field("metadata") {
        for field in ["labels", "annotations"] {
            if let Some(m) = meta.field(field) {
                match m.raw() {
                    rk_dyndoc::DynNode::Object(_) => {
                        if m.object_entries().next().is_none() {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }
    }
    true
}

fn check_type_meta(tm: &TypeMeta, def: &ResourceDef) -> ApiResult<()> {
    if !tm.api_version.is_empty() && tm.api_version != def.api_version() {
        return Err(ApiError::bad_request(format!(
            "the API version in the data ({}) does not match the expected API version ({})",
            tm.api_version,
            def.api_version()
        )));
    }
    if !tm.kind.is_empty() && tm.kind != def.kind {
        return Err(ApiError::bad_request(format!(
            "the kind in the data ({}) does not match the expected kind ({})",
            tm.kind, def.kind
        )));
    }
    Ok(())
}

/// `errors.NewInvalid(schema.GroupKind{}, "", field.ErrorList{field.Invalid("patch", submitted, detail)})`
/// (upstream `patch.go`: cite only the submitted patch bytes, never the merged
/// stored object, so unrelated stored fields such as Secret `data` cannot leak
/// in `422` diagnostics).
#[cold]
#[inline(never)]
pub(crate) fn patch_decode_invalid(submitted_patch: &[u8], detail: impl Into<String>) -> ApiError {
    let mut errs = ErrorList::new();
    errs.push(FieldError::invalid(
        &FieldPath::new("patch"),
        String::from_utf8_lossy(submitted_patch).into_owned(),
        detail,
    ));
    ApiError::invalid("", "", "", &errs)
}

/// How [`decode_patched_typed`] handles a missing/empty `apiVersion` in the
/// patched document for JSON and merge patches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MissingApiVersionPolicy {
    /// Built-in typed resource endpoints (including built-in `/scale`):
    /// missing/empty/null `apiVersion` returns `422 Invalid` under
    /// `fieldValidation=Strict` and `400 BadRequest` under `Warn` / `Ignore`.
    Reject,
    /// Custom-resource `/scale` endpoints: missing/empty/null `apiVersion`
    /// is accepted and stamped with canonical `autoscaling/v1`.
    StampCanonical,
}

/// Maps a wire-decode failure on a merged/patched JSON document to an
/// [`ApiError`] without echoing merged-document field values or keys
/// (`TooLarge` stays `413`; all other decode errors become `422 Invalid`
/// citing only `submitted_patch`).
#[cold]
#[inline(never)]
fn map_wire_patch_err(submitted_patch: &[u8], err: &rk_wire::WireError) -> ApiError {
    match err.kind() {
        rk_wire::WireErrorKind::TooLarge => ApiError::wire(err),
        rk_wire::WireErrorKind::StrictDecoding => {
            patch_decode_invalid(submitted_patch, "strict decoding error in patched object")
        }
        rk_wire::WireErrorKind::TooDeep => patch_decode_invalid(
            submitted_patch,
            "patched object exceeds maximum JSON nesting depth",
        ),
        _ => patch_decode_invalid(submitted_patch, "failed to decode patched object"),
    }
}

/// Go types `FromUnstructured` hands to their `json.Unmarshaler` (a JSON
/// decode error, not a `cannot restore struct` one).
const SMP_JSON_UNMARSHALERS: &[&str] = &[
    "Time",
    "MicroTime",
    "Duration",
    "Quantity",
    "IntOrString",
    "RawExtension",
    "FieldsV1",
    "JSON",
];

/// The shape error upstream's strategic merge patch reports for a patched
/// document that does not fit the typed object: `smpPatcher` converts the
/// merged map with `runtime.DefaultUnstructuredConverter.FromUnstructured`
/// (`apimachinery/pkg/runtime/converter.go`), whose errors read `cannot
/// restore map from string`, `cannot restore slice from bool` or `cannot
/// restore struct from: string` (kubectl's `test/cmd` matches the first).
/// `None` for every other decode failure, which keeps
/// [`map_wire_patch_err`]'s text. The detail names Go reflect kinds only,
/// never a merged value, so it cannot leak stored fields.
#[cold]
#[inline(never)]
fn smp_restore_detail(patch_kind: PatchKind, err: &rk_wire::WireError) -> Option<String> {
    if patch_kind != PatchKind::Strategic || err.kind() != rk_wire::WireErrorKind::Json {
        return None;
    }
    // rk-wire `type_error`: `json: cannot unmarshal <found> into Go struct
    // field <path> of type <expected>`.
    let rest = err.detail().strip_prefix("json: cannot unmarshal ")?;
    let (found, rest) = rest.split_once(" into Go struct field ")?;
    let (_, expected) = rest.rsplit_once(" of type ")?;
    // The reflect kind of the unstructured value (`null` decodes to the zero
    // value upstream and numbers are int64 or float64: neither is mapped).
    let from = match found {
        "object" => "map",
        "array" => "slice",
        "string" => "string",
        "bool" => "bool",
        _ => return None,
    };
    match expected {
        "map" => Some(format!("cannot restore map from {from}")),
        "array" => Some(format!("cannot restore slice from {from}")),
        // A nested schema (`ObjectMeta`, `PodSpec`, ...) is a Go struct,
        // except the types upstream decodes with their own JSON unmarshaler.
        s if s.starts_with(|c: char| c.is_ascii_uppercase())
            && s.chars().all(|c| c.is_ascii_alphanumeric())
            && !SMP_JSON_UNMARSHALERS.contains(&s) =>
        {
            Some(format!("cannot restore struct from: {from}"))
        }
        _ => None,
    }
}

/// Decodes the JSON document produced by applying a JSON / merge / strategic
/// merge patch, validates `apiVersion` / `kind` for JSON and merge patches
/// (upstream `jsonPatcher.applyPatchToCurrentObject` in `patch.go:349`:
/// missing/empty/null `apiVersion` -> `422 Invalid` under `Strict` or
/// `400 BadRequest` under `Warn`/`Ignore`, or stamped on CR `/scale`;
/// missing/empty/null `kind` -> `200 OK`; non-empty mismatch -> `422 Invalid`
/// without echoing merged field values), ignores top-level `TypeMeta`
/// mismatches on strategic merge patches (upstream
/// `smpPatcher.applyPatchToCurrentObject` in `patch.go:457`), stamps the
/// canonical target GVK, and maps patched-object decode failures to
/// `422 Invalid` citing only `submitted_patch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_patched_typed<M: Message>(
    patch_kind: PatchKind,
    patched: &[u8],
    submitted_patch: &[u8],
    opts: &DecodeOptions,
    warnings: &mut Vec<String>,
    type_meta_mut: impl FnOnce(&mut M) -> &mut TypeMeta,
    expected_gvk: (&str, &str),
    missing_api_version: MissingApiVersionPolicy,
) -> ApiResult<M> {
    let (expected_api_version, expected_kind) = expected_gvk;
    let mut obj: M = rk_wire::decode_json(patched, opts, warnings).map_err(|e| {
        match smp_restore_detail(patch_kind, &e) {
            Some(detail) => patch_decode_invalid(submitted_patch, detail),
            None => map_wire_patch_err(submitted_patch, &e),
        }
    })?;
    let tm = type_meta_mut(&mut obj);
    if patch_kind != PatchKind::Strategic {
        if !tm.api_version.is_empty() && tm.api_version != expected_api_version {
            return Err(patch_decode_invalid(
                submitted_patch,
                format!(
                    "patched object apiVersion does not match expected \"{expected_api_version}\""
                ),
            ));
        }
        if !tm.kind.is_empty() && tm.kind != expected_kind {
            return Err(patch_decode_invalid(
                submitted_patch,
                format!("patched object kind does not match expected \"{expected_kind}\""),
            ));
        }
        if tm.api_version.is_empty() && missing_api_version == MissingApiVersionPolicy::Reject {
            if opts.validation == rk_wire::FieldValidation::Strict {
                return Err(patch_decode_invalid(
                    submitted_patch,
                    "Object 'apiVersion' is missing in patch",
                ));
            }
            return Err(ApiError::bad_request(
                "Object 'apiVersion' is missing in patch",
            ));
        }
    }
    if tm.api_version != expected_api_version {
        expected_api_version.clone_into(&mut tm.api_version);
    }
    if tm.kind != expected_kind {
        expected_kind.clone_into(&mut tm.kind);
    }
    Ok(obj)
}

/// Decodes a patched document for a served [`ApiKind`], honouring supported
/// cohabiting cross-version conversions (such as `events.k8s.io/v1` `Event`
/// at the core `v1` Events endpoint) before falling back to
/// [`decode_patched_typed`].
fn decode_patched_kind_erased(
    ops: &KindOps,
    patch_kind: PatchKind,
    patched: &[u8],
    submitted_patch: &[u8],
    opts: &DecodeOptions,
    warnings: &mut Vec<String>,
) -> ApiResult<ErasedObj> {
    if patch_kind != PatchKind::Strategic && ops.supports_alternate_json {
        let peek_opts = DecodeOptions {
            validation: rk_wire::FieldValidation::Ignore,
            ..*opts
        };
        let mut ignored = Vec::new();
        if let Ok(peek_tm) = rk_wire::decode_json::<TypeMeta>(patched, &peek_opts, &mut ignored) {
            if !peek_tm.api_version.is_empty() && peek_tm.api_version != ops.def.api_version() {
                if let Some(res) = (ops.decode_alternate_json)(
                    &peek_tm.api_version,
                    &peek_tm.kind,
                    patched,
                    opts,
                    warnings,
                ) {
                    let mut obj = res.map_err(|e| match smp_restore_detail(patch_kind, &e) {
                        Some(detail) => patch_decode_invalid(submitted_patch, detail),
                        None => map_wire_patch_err(submitted_patch, &e),
                    })?;
                    obj.stamp_type_meta();
                    return Ok(obj);
                }
            }
        }
    }
    let (expected_api_version, expected_kind) = (ops.def.api_version(), ops.def.kind);
    let mut obj =
        (ops.decode_json)(patched, opts, warnings).map_err(|e| {
            match smp_restore_detail(patch_kind, &e) {
                Some(detail) => patch_decode_invalid(submitted_patch, detail),
                None => map_wire_patch_err(submitted_patch, &e),
            }
        })?;
    let tm = obj.type_meta_mut();
    if patch_kind != PatchKind::Strategic {
        if !tm.api_version.is_empty() && tm.api_version != expected_api_version {
            return Err(patch_decode_invalid(
                submitted_patch,
                format!(
                    "patched object apiVersion does not match expected \"{expected_api_version}\""
                ),
            ));
        }
        if !tm.kind.is_empty() && tm.kind != expected_kind {
            return Err(patch_decode_invalid(
                submitted_patch,
                format!("patched object kind does not match expected \"{expected_kind}\""),
            ));
        }
        if tm.api_version.is_empty() {
            if opts.validation == rk_wire::FieldValidation::Strict {
                return Err(patch_decode_invalid(
                    submitted_patch,
                    "Object 'apiVersion' is missing in patch",
                ));
            }
            return Err(ApiError::bad_request(
                "Object 'apiVersion' is missing in patch",
            ));
        }
    }
    if tm.api_version != expected_api_version {
        expected_api_version.clone_into(&mut tm.api_version);
    }
    if tm.kind != expected_kind {
        expected_kind.clone_into(&mut tm.kind);
    }
    Ok(obj)
}

pub(crate) fn list_params(q: &QueryOptions<'_>) -> ListParams {
    ListParams {
        label_selector: q.label_selector.to_owned(),
        field_selector: q.field_selector.to_owned(),
        shard_selector: q.shard_selector.to_owned(),
        resource_version: q.resource_version.to_owned(),
        resource_version_match: q.resource_version_match,
        resource_version_match_raw: q.resource_version_match_raw().to_owned(),
        limit: q.limit.max(0),
        continue_token: q.continue_token.to_owned(),
        send_initial_events: q.send_initial_events(),
        watch: q.watch(),
    }
}

pub(crate) fn list_options_invalid(errs: &ErrorList) -> ApiError {
    ApiError::invalid("meta.k8s.io", "ListOptions", "", errs)
}

/// `ValidateListOptions` for watches (KEP-3157 constraints, matching upstream
/// `apimachinery/pkg/apis/meta/internalversion/validation/validation.go`):
/// `sendInitialEvents` requires `resourceVersionMatch=NotOlderThan` (while
/// `allowWatchBookmarks=false` is permitted and simply omits the synthetic
/// `k8s.io/initial-events-end` bookmark), and `resourceVersionMatch` is
/// forbidden without `sendInitialEvents` or together with `continue`.
pub(crate) fn validate_watch(q: &QueryOptions<'_>) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    let path = FieldPath::new("resourceVersionMatch");
    let raw_match = q.resource_version_match_raw();
    let has_match =
        q.resource_version_match != ResourceVersionMatch::Unset || !raw_match.is_empty();
    if q.send_initial_events().is_some()
        && q.resource_version_match != ResourceVersionMatch::NotOlderThan
    {
        errs.push(FieldError::forbidden(
            &path,
            "sendInitialEvents requires setting resourceVersionMatch to NotOlderThan",
        ));
    }
    if has_match {
        if q.send_initial_events().is_none() {
            errs.push(FieldError::forbidden(
                &path,
                "resourceVersionMatch is forbidden for watch unless sendInitialEvents is provided",
            ));
        }
        if q.resource_version_match != ResourceVersionMatch::NotOlderThan {
            let bad = if !raw_match.is_empty() {
                raw_match
            } else {
                "Exact"
            };
            errs.push(FieldError::not_supported(&path, bad, &["NotOlderThan"]));
        }
        if !q.continue_token.is_empty() {
            errs.push(FieldError::forbidden(
                &path,
                "resourceVersionMatch is forbidden when continue is provided",
            ));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(list_options_invalid(&errs))
    }
}

/// Whether `info` / `req` asks for a dry run: `?dryRun=All`, **or** — for
/// DELETE / deletecollection with a non-empty body — `dryRun` in the body
/// `DeleteOptions` only (upstream ignores all `DeleteOptions` query params
/// when a body is present:
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:95-126,272-301`).
/// Decides whether a request may run the writing CRD controllers; a body that
/// does not decode counts as a dry run (read-only: the request fails anyway).
pub(crate) fn request_dry_run(info: &RequestInfo<'_>, req: &RestRequest<'_>) -> bool {
    if matches!(info.verb, Verb::Delete | Verb::DeleteCollection) && !req.body.is_empty() {
        return body_dry_run(req, &info.query);
    }
    info.query.dry_run()
}

#[cold]
#[inline(never)]
fn body_dry_run(req: &RestRequest<'_>, q: &QueryOptions<'_>) -> bool {
    match decode_delete_options_body(req, q) {
        Ok(o) => !o.dry_run.is_empty(),
        Err(_) => true,
    }
}

/// Validates `TypeMeta` (`apiVersion` / `kind`) on a decoded `DeleteOptions`
/// body, matching upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:95-114,272-291`,
/// `staging/src/k8s.io/apimachinery/pkg/apis/meta/internalversion/register.go:52-77`,
/// and `staging/src/k8s.io/apimachinery/pkg/runtime/scheme.go:306-315`.
///
/// Upstream decodes into `*metav1.DeleteOptions` with `defaultGVK = v1,
/// Kind=DeleteOptions` against `meta/internalversion/scheme`. Because
/// `DeleteOptions` is registered as an unversioned type in that scheme, any
/// valid `apiVersion` with a non-empty version (e.g. `""`, `"v1"`,
/// `"meta.k8s.io/v1"`, `"apps/v1"`) is accepted when `kind` is `""` or
/// `"DeleteOptions"`. Any other `kind` is rejected with `400 BadRequest`:
/// registered meta kinds yield `"decoded object cannot be converted to
/// DeleteOptions"`, and all other kinds (e.g. `"Pod"`, `"ConfigMap"`) yield
/// `no kind "<K>" is registered for version "<V>" in scheme ...`.
fn validate_delete_options_type_meta(o: &DeleteOptions, raw_body: &[u8]) -> ApiResult<()> {
    let api_version = o.type_meta.api_version.as_str();
    let display_gv = if api_version.is_empty() {
        "v1"
    } else {
        match api_version.split_once('/') {
            Some((_, v)) if v.contains('/') => {
                return Err(ApiError::bad_request(format!(
                    "unexpected GroupVersion string: {api_version}"
                )));
            }
            Some((_, "")) => {
                return Err(ApiError::bad_request(format!(
                    "Object 'Version' is missing in '{}'",
                    String::from_utf8_lossy(raw_body)
                )));
            }
            None | Some(_) => api_version,
        }
    };
    let kind = o.type_meta.kind.as_str();
    if kind.is_empty() || kind == "DeleteOptions" {
        return Ok(());
    }
    let is_other_meta_kind = matches!(kind, "CreateOptions" | "UpdateOptions")
        || (matches!(display_gv, "meta.k8s.io/v1" | "meta.k8s.io/v1beta1")
            && matches!(
                kind,
                "ListOptions"
                    | "GetOptions"
                    | "PatchOptions"
                    | "Table"
                    | "TableOptions"
                    | "PartialObjectMetadata"
                    | "PartialObjectMetadataList"
                    | "Status"
                    | "WatchEvent"
                    | "APIVersions"
                    | "APIGroupList"
                    | "APIGroup"
                    | "APIResourceList"
                    | "List"
            ));
    if is_other_meta_kind {
        return Err(ApiError::bad_request(
            "decoded object cannot be converted to DeleteOptions",
        ));
    }
    Err(ApiError::bad_request(format!(
        "no kind {kind:?} is registered for version {display_gv:?} in scheme \"pkg/apis/meta/internalversion/scheme/register.go:27\""
    )))
}

fn decode_delete_options_body(
    req: &RestRequest<'_>,
    _q: &QueryOptions<'_>,
) -> ApiResult<DeleteOptions> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let format =
        rk_wire::negotiate_input(req.content_type, SERVED).map_err(|e| ApiError::wire(&e))?;
    let mut warnings = Vec::new();
    // Upstream `endpoints/handlers/delete.go:108,273` negotiates a non-strict
    // input serializer (`strict=false`) and `SimpleMetaFactory.Interpret`
    // (`serializer/json/meta.go:48`), both using Go's case-insensitive JSON
    // field matching.
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        case_insensitive_fields: true,
        ..DecodeOptions::default()
    };
    let yaml_json = if format == WireFormat::Yaml {
        Some(crate::yaml_wire::yaml_to_json(
            req.body,
            FieldValidation::Ignore,
            &mut warnings,
        )?)
    } else {
        None
    };
    let (decode_bytes, decode_fmt) = match yaml_json.as_deref() {
        Some(j) => (j, WireFormat::Json),
        None => (req.body, format),
    };
    let o = rk_wire::decode::<DeleteOptions>(decode_bytes, decode_fmt, &opts, &mut warnings)
        .map_err(|e| ApiError::wire(&e))?;
    validate_delete_options_type_meta(&o, decode_bytes)?;
    Ok(o)
}

/// Decodes and validates `DeleteOptions` matching upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:95-126,272-301`,
/// `staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/conversion.go:320-346`, and
/// `zz_generated.conversion.go:342`:
/// when a request body is present, it is decoded exclusively (and its
/// `kind`/`apiVersion` validated) while all `DeleteOptions` query parameters
/// are ignored; only when the body is empty are query parameters converted
/// into `DeleteOptions`.
pub(crate) fn delete_options(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<DeleteOptions> {
    let o = if req.body.is_empty() {
        let mut o = DeleteOptions::default();
        if let Some(g) = q.grace_period_seconds() {
            o.grace_period_seconds = Some(g);
        }
        match q.propagation_policy {
            PropagationPolicy::Orphan => o.propagation_policy = Some("Orphan".to_owned()),
            PropagationPolicy::Background => o.propagation_policy = Some("Background".to_owned()),
            PropagationPolicy::Foreground => o.propagation_policy = Some("Foreground".to_owned()),
            PropagationPolicy::Unset => {}
        }
        if let Some(od) = q.orphan_dependents() {
            o.orphan_dependents = Some(od);
        }
        if q.dry_run() {
            // Every repeated `dryRun=All` stays in the decoded list.
            o.dry_run = vec!["All".to_owned(); usize::from(q.dry_run_count().max(1))];
        }
        if !q.uid.is_empty() || !q.resource_version.is_empty() {
            o.preconditions = Some(Box::new(Preconditions {
                uid: (!q.uid.is_empty()).then(|| q.uid.to_owned()),
                resource_version: (!q.resource_version.is_empty())
                    .then(|| q.resource_version.to_owned()),
            }));
        }
        if let Some(ig) = q.ignore_store_read_error_with_cluster_breaking_potential() {
            o.ignore_store_read_error_with_cluster_breaking_potential = Some(ig);
        }
        o
    } else {
        decode_delete_options_body(req, q)?
    };
    validate_delete_options(&o)?;
    Ok(o)
}

/// Returns whether a request asked for server dry-run (`dryRun=All` in the
/// query string, or — when a `DELETE` body is present — `DeleteOptions.dryRun`
/// containing `"All"` in that body alone). Used only when
/// [`crate::server::ApiServer::with_request_observer`] is installed.
pub(crate) fn observed_dry_run(
    method: Method,
    target: &str,
    content_type: &str,
    body: &[u8],
) -> bool {
    let mut scratch = UrlScratch::new();
    let Ok(info) =
        rk_wire::parse_request_with_body_allow_dots(method, target, !body.is_empty(), &mut scratch)
    else {
        return false;
    };
    if method == Method::Delete && !body.is_empty() {
        let Ok(format) = rk_wire::negotiate_input(content_type, SERVED) else {
            return false;
        };
        let mut warnings = Vec::new();
        let decode_opts = DecodeOptions {
            validation: FieldValidation::Ignore,
            case_insensitive_fields: true,
            ..DecodeOptions::default()
        };
        let yaml_json = if format == WireFormat::Yaml {
            let Ok(j) =
                crate::yaml_wire::yaml_to_json(body, FieldValidation::Ignore, &mut warnings)
            else {
                return false;
            };
            Some(j)
        } else {
            None
        };
        let (decode_bytes, decode_fmt) = match yaml_json.as_deref() {
            Some(j) => (j, WireFormat::Json),
            None => (body, format),
        };
        let Ok(opts) =
            rk_wire::decode::<DeleteOptions>(decode_bytes, decode_fmt, &decode_opts, &mut warnings)
        else {
            return false;
        };
        if validate_delete_options_type_meta(&opts, decode_bytes).is_err() {
            return false;
        }
        return !opts.dry_run.is_empty() && opts.dry_run.iter().all(|d| d == "All");
    }
    info.query.dry_run()
}

/// `Store.finalizeDelete` of a kind without `ReturnDeletedObject`: the
/// deleted object's identity and, since v1.38, the revision of its removal
/// (`staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:1531-1554`).
pub(crate) fn deleted_status(group: &str, resource: &str, m: &rk_api_meta::ObjectMeta) -> Status {
    Status {
        type_meta: TypeMeta::new("v1", "Status"),
        metadata: ListMeta {
            resource_version: m.resource_version.clone(),
            ..ListMeta::default()
        },
        status: "Success".to_owned(),
        details: Some(Box::new(StatusDetails {
            name: m.name.clone(),
            group: group.to_owned(),
            kind: resource.to_owned(),
            uid: m.uid.clone(),
            ..StatusDetails::default()
        })),
        ..Status::default()
    }
}

/// Copies `src` into a `Shared`-ready [`Bytes`], carving small frames
/// (`<= 2 KiB`) from a 4 KiB per-thread `BytesMut` slab so `Bytes::clone()` /
/// `Bytes::slice()` incur zero heap allocations.
fn copy_watch_bytes(src: &[u8]) -> Bytes {
    const SLAB_BYTES: usize = 4 * 1024;
    const SLAB_MAX_ITEM: usize = 2 * 1024;
    if src.len() > SLAB_MAX_ITEM {
        return Bytes::copy_from_slice(src);
    }
    WATCH_SLAB.with(|cell| {
        let Ok(mut guard) = cell.try_borrow_mut() else {
            return Bytes::copy_from_slice(src);
        };
        let slab = guard.get_or_insert_with(|| bytes::BytesMut::with_capacity(SLAB_BYTES));
        if slab.capacity() < src.len() {
            *slab = bytes::BytesMut::with_capacity(SLAB_BYTES);
        }
        slab.extend_from_slice(src);
        slab.split().freeze()
    })
}

/// Stages a [`Bytes`] payload using thread-local `STAGE`, carving small frames
/// from [`WATCH_SLAB`] or transferring ownership without copying when
/// `> STAGE_KEEP_BYTES`.
pub(crate) fn stage_to_bytes(staged: Vec<u8>) -> Bytes {
    if staged.len() > STAGE_KEEP_BYTES {
        return Bytes::from(staged);
    }
    let out = copy_watch_bytes(&staged);
    restage(staged);
    out
}

/// Runs `f` with the thread-local staging buffer and returns `f`'s result
/// without allocating a separate `Vec<u8>`.
pub(crate) fn with_stage_buf<R>(f: impl FnOnce(&mut Vec<u8>) -> ApiResult<R>) -> ApiResult<R> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    let res = f(&mut staged);
    restage(staged);
    res
}

/// Encodes `m` as compact JSON into the thread-local staging buffer and passes
/// the bytes to `f`, avoiding an intermediate heap `Vec<u8>`.
pub(crate) fn with_stage_json<M: Message, R>(
    m: &M,
    f: impl FnOnce(&[u8]) -> ApiResult<R>,
) -> ApiResult<R> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    if let Err(e) = rk_wire::encode_json(m, &mut staged) {
        restage(staged);
        return Err(ApiError::wire(&e));
    }
    let res = f(&staged);
    restage(staged);
    res
}

/// Encodes `m` as compact JSON into the thread-local staging buffer and passes
/// the bytes to `f`, avoiding an intermediate heap `Vec<u8>`.
pub(crate) fn with_stage_json_erased<R>(
    m: &dyn DynApiObj,
    f: impl FnOnce(&[u8]) -> ApiResult<R>,
) -> ApiResult<R> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    if let Err(e) = m.encode_json(&mut staged) {
        restage(staged);
        return Err(ApiError::wire(&e));
    }
    let res = f(&staged);
    restage(staged);
    res
}

/// Runs `f` with the thread-local staging buffer and copies out an exact-sized
/// `Vec<u8>` (or returns the staging buffer directly if `> STAGE_KEEP_BYTES`).
pub(crate) fn with_stage_vec_infallible(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    f(&mut staged);
    if staged.len() > STAGE_KEEP_BYTES {
        return staged;
    }
    let out = staged.clone();
    restage(staged);
    out
}

/// Runs `f` with the thread-local staging buffer and copies out an exact-sized
/// `Vec<u8>` (or returns the staging buffer directly if `> STAGE_KEEP_BYTES`).
fn with_stage_vec<E>(f: impl FnOnce(&mut Vec<u8>) -> Result<(), E>) -> Result<Vec<u8>, E> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    if let Err(e) = f(&mut staged) {
        restage(staged);
        return Err(e);
    }
    if staged.len() > STAGE_KEEP_BYTES {
        return Ok(staged);
    }
    let out = staged.clone();
    restage(staged);
    Ok(out)
}

fn encode_partial_object_erased(
    m: &dyn DynApiObj,
    format: WireFormat,
    meta_version: rk_wire::MetaVersion,
) -> ApiResult<Vec<u8>> {
    with_stage_vec(|out| {
        if format == WireFormat::Protobuf {
            m.encode_partial_protobuf(meta_version, out)
        } else {
            m.encode_partial_json(meta_version, out)
        }
    })
    .map_err(|e| ApiError::wire(&e))
}

pub(crate) fn encode_partial_list<M: Message>(
    m: &M,
    format: WireFormat,
    meta_version: rk_wire::MetaVersion,
) -> ApiResult<Vec<u8>> {
    with_stage_vec(|out| {
        if format == WireFormat::Protobuf {
            rk_wire::encode_partial_list_protobuf(m, meta_version, out)
        } else {
            rk_wire::encode_partial_list_json(m, meta_version, out)
        }
    })
    .map_err(|e| ApiError::wire(&e))
}

pub(crate) use crate::watch_cache::{
    CachedFrame, Fnv1aBuildHasher, WatchCacheKey, WatchCacheSubject, WatchCacheTarget,
    WatchFrameCache, copy_short,
};

fn push_varint_stack(buf: &mut [u8; 32], n: &mut usize, mut v: u64) -> Option<()> {
    loop {
        #[allow(clippy::cast_possible_truncation)]
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        *buf.get_mut(*n)? = b;
        *n += 1;
        if v == 0 {
            return Some(());
        }
    }
}

const fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Builds the exact 4-byte-length-prefixed protobuf `WatchEvent` header
/// preceding an `obj_len`-byte `k8s\0` object envelope (byte-for-byte
/// identical to [`rk_wire::write_proto_event_raw`]).
fn proto_watch_prefix(event: EventType, obj_len: usize) -> Option<([u8; 32], usize)> {
    let ev = event.as_str().as_bytes();
    let obj_len_u64 = u64::try_from(obj_len).ok()?;
    let ev_len_u64 = u64::try_from(ev.len()).ok()?;
    let raw_ext_len = 1usize
        .checked_add(varint_len(obj_len_u64))?
        .checked_add(obj_len)?;
    let raw_ext_len_u64 = u64::try_from(raw_ext_len).ok()?;
    let frame_len = (1 + varint_len(ev_len_u64) + ev.len())
        .checked_add(1 + varint_len(raw_ext_len_u64))?
        .checked_add(raw_ext_len)?;
    let frame_len_u32 = u32::try_from(frame_len).ok()?;
    let mut buf = [0u8; 32];
    buf.get_mut(..4)?
        .copy_from_slice(&frame_len_u32.to_be_bytes());
    let mut n = 4usize;
    *buf.get_mut(n)? = (1 << 3) | 2;
    n += 1;
    push_varint_stack(&mut buf, &mut n, ev_len_u64)?;
    buf.get_mut(n..n + ev.len())?.copy_from_slice(ev);
    n += ev.len();
    *buf.get_mut(n)? = (2 << 3) | 2;
    n += 1;
    push_varint_stack(&mut buf, &mut n, raw_ext_len_u64)?;
    *buf.get_mut(n)? = (1 << 3) | 2;
    n += 1;
    push_varint_stack(&mut buf, &mut n, obj_len_u64)?;
    Some((buf, n))
}

/// Encodes and frames a JSON `WatchEvent` line `{"type":…,"object":…}\n` in
/// ONE pass using thread-local `STAGE`.
pub(crate) fn frame_json_in_stage(
    event: EventType,
    encode: impl FnOnce(&mut Vec<u8>) -> ApiResult<()>,
) -> ApiResult<CachedFrame> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    staged.extend_from_slice(b"{\"type\":\"");
    staged.extend_from_slice(event.as_str().as_bytes());
    staged.extend_from_slice(b"\",\"object\":");
    let obj_start = staged.len();
    if let Err(e) = encode(&mut staged) {
        restage(staged);
        return Err(e);
    }
    if staged.last() == Some(&b'\n') {
        staged.pop();
    }
    let obj_end = staged.len();
    staged.extend_from_slice(b"}\n");
    let framed = stage_to_bytes(staged);
    CachedFrame::from_parts(framed, obj_start, obj_end)
        .ok_or_else(|| ApiError::internal("watch frame too large"))
}

/// Encodes and frames a protobuf `WatchEvent` in ONE exact-sized allocation
/// using thread-local `STAGE`.
fn frame_proto_in_stage(
    event: EventType,
    encode: impl FnOnce(&mut Vec<u8>) -> ApiResult<()>,
) -> ApiResult<CachedFrame> {
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    staged.reserve(256);
    if let Err(e) = encode(&mut staged) {
        restage(staged);
        return Err(e);
    }
    let Some((prefix, plen)) = proto_watch_prefix(event, staged.len()) else {
        restage(staged);
        return Err(ApiError::internal("watch frame too large"));
    };
    let total = plen + staged.len();
    let framed = if total <= 2 * 1024 {
        WATCH_SLAB.with(|cell| {
            let Ok(mut guard) = cell.try_borrow_mut() else {
                let mut out = Vec::with_capacity(total);
                out.extend_from_slice(prefix.get(..plen).unwrap_or(&[]));
                out.extend_from_slice(&staged);
                return Bytes::from(out);
            };
            let slab = guard.get_or_insert_with(|| bytes::BytesMut::with_capacity(4 * 1024));
            if slab.capacity() < total {
                *slab = bytes::BytesMut::with_capacity(4 * 1024);
            }
            slab.extend_from_slice(prefix.get(..plen).unwrap_or(&[]));
            slab.extend_from_slice(&staged);
            slab.split().freeze()
        })
    } else {
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(prefix.get(..plen).unwrap_or(&[]));
        out.extend_from_slice(&staged);
        Bytes::from(out)
    };
    restage(staged);
    let obj_end = framed.len();
    CachedFrame::from_parts(framed, plen, obj_end)
        .ok_or_else(|| ApiError::internal("watch frame too large"))
}

fn frame_msg_in_stage<M: Message>(
    event: EventType,
    m: &M,
    format: WireFormat,
) -> ApiResult<CachedFrame> {
    let encode = |out: &mut Vec<u8>| -> ApiResult<()> {
        SCRATCH
            .with(|cell| {
                let mut fresh = ScratchBuf::new();
                let mut guard = cell.try_borrow_mut();
                let tmp = guard.as_deref_mut().unwrap_or(&mut fresh);
                let r = rk_wire::encode(m, format, false, out, tmp);
                tmp.reset();
                r
            })
            .map_err(|e| ApiError::wire(&e))
    };
    if format == WireFormat::Protobuf {
        frame_proto_in_stage(event, encode)
    } else {
        frame_json_in_stage(event, encode)
    }
}

pub(crate) fn frame_partial_in_stage<M: Message>(
    event: EventType,
    m: &M,
    meta_version: rk_wire::MetaVersion,
    format: WireFormat,
) -> ApiResult<CachedFrame> {
    if format == WireFormat::Protobuf {
        frame_proto_in_stage(event, |out| {
            rk_wire::encode_partial_protobuf(m, meta_version, out).map_err(|e| ApiError::wire(&e))
        })
    } else {
        frame_json_in_stage(event, |out| {
            rk_wire::encode_partial_json(m, meta_version, out).map_err(|e| ApiError::wire(&e))
        })
    }
}

/// Erases a typed watch into encoded frames in the negotiated target
/// (object, `Table`, or `PartialObjectMetadata`).
///
/// `Table` events are converted when they are encoded, like upstream's
/// `watchEmbeddedEncoder.doEncode` (`handlers/response.go:80-99`): ages are
/// relative to "now" at each event (`table.now_unix` is refreshed from
/// `clock`), and `columnDefinitions` are sent with the first event only
/// (`NoHeaders` afterwards).
struct ErasedWatch<K, W> {
    inner: KindWatch<K, W>,
    format: WireFormat,
    target: Target,
    table: TableOptions,
    clock: Arc<dyn Clock>,
    cache: Arc<WatchFrameCache>,
}

/// Lifetime of a watch stream from its `timeoutSeconds` (upstream
/// `handlers/get.go:272-281`): upstream multiplies signed `int64` seconds by
/// `1e9` (`time.Duration(*opts.TimeoutSeconds) * time.Second`), where signed
/// 64-bit overflow wraps two's-complement (`9223372037` wraps negative and
/// expires immediately; `-9223372037` wraps positive). When the resulting
/// duration is `0` (unset, `0`, or a wrapping multiple of `2^64` ns), it uses
/// `minRequestTimeout * (1 + rand)` in `[30m, 60m)` with
/// [`crate::server::DEFAULT_WATCH_TIMEOUT`] as `minRequestTimeout` (`jitter /
/// 2^64` is the random fraction); when negative, `context.WithTimeout` is
/// already expired (`Duration::ZERO`).
///
/// Note: upstream's configurable `--min-request-timeout` flag is out of scope
/// here; RustKube uses the upstream default 1800 s.
pub(crate) fn watch_timeout(timeout_seconds: Option<i64>, jitter: u64) -> Duration {
    const NANOS_PER_SEC: i64 = 1_000_000_000;
    let nanos = timeout_seconds.map_or(0_i64, |s| s.wrapping_mul(NANOS_PER_SEC));
    if nanos > 0 {
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(0))
    } else if nanos < 0 {
        Duration::ZERO
    } else {
        let min = crate::server::DEFAULT_WATCH_TIMEOUT;
        let extra = (min.as_nanos() * u128::from(jitter)) >> 64;
        min + Duration::from_nanos(u64::try_from(extra).unwrap_or(0))
    }
}

#[cfg(test)]
mod watch_timeout_tests {
    use super::watch_timeout;
    use std::time::Duration;

    #[test]
    fn zero_and_unset_are_the_randomised_default_negative_is_expired() {
        let min = Duration::from_secs(1800);
        for unset in [None, Some(0)] {
            assert_eq!(watch_timeout(unset, 0), min);
            assert_eq!(watch_timeout(unset, 1 << 63), min + min / 2);
            let max = watch_timeout(unset, u64::MAX);
            assert!(
                max > min * 2 - Duration::from_micros(1) && max < min * 2,
                "{max:?}"
            );
        }
        assert_eq!(watch_timeout(Some(-1), 7), Duration::ZERO);
        assert_eq!(watch_timeout(Some(1), 7), Duration::from_secs(1));
        // Upstream `get.go:274`: `time.Duration(s) * time.Second` wraps int64.
        assert_eq!(
            watch_timeout(Some(9_223_372_036), 7),
            Duration::from_secs(9_223_372_036)
        );
        assert_eq!(watch_timeout(Some(9_223_372_037), 7), Duration::ZERO);
        assert_eq!(
            watch_timeout(Some(-9_223_372_037), 7),
            Duration::from_nanos(
                u64::try_from((-9_223_372_037_i64).wrapping_mul(1_000_000_000)).unwrap_or(0)
            )
        );
        assert_eq!(watch_timeout(Some(i64::MAX), 7), Duration::ZERO);
        // `i64::MIN * 1e9 == 0` mod 2^64, hitting the `timeout == 0` default.
        assert_eq!(watch_timeout(Some(i64::MIN), 0), min);
    }
}

fn encode_event<M: Message>(
    event: EventType,
    m: &M,
    rv: String,
    end: bool,
    format: WireFormat,
) -> WatchOut {
    match frame_msg_in_stage(event, m, format) {
        Ok(frame) => frame.into_watch_out(event, rv, end),
        Err(e) => error_out_in(&e, format),
    }
}

pub(crate) fn error_out_in(e: &ApiError, format: WireFormat) -> WatchOut {
    match frame_msg_in_stage(EventType::Error, e.status(), format) {
        Ok(frame) => frame.into_watch_out(EventType::Error, String::new(), false),
        Err(_) => WatchOut {
            event: EventType::Error,
            body: Bytes::new(),
            framed: Bytes::new(),
            resource_version: String::new(),
            initial_events_end: false,
        },
    }
}

impl<K: ApiKind, W: WatchCursor> ErasedWatch<K, W> {
    fn current_cache_target(
        &mut self,
        bookmark: bool,
        end: bool,
    ) -> (WatchCacheTarget, IncludeObject) {
        let now_unix = if self.target == Target::Table {
            let now = self.clock.now().unix_seconds();
            self.table.now_unix = now;
            now
        } else {
            0
        };
        let table_no_headers = self.table.no_headers;
        let table_include = if bookmark && end && self.table.include_object == IncludeObject::None {
            IncludeObject::Metadata
        } else {
            self.table.include_object
        };
        let cache_target = match self.target {
            Target::Object => WatchCacheTarget::Object,
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                WatchCacheTarget::Partial(self.table.meta_version)
            }
            Target::Table => WatchCacheTarget::Table {
                meta_version: self.table.meta_version,
                include_object: table_include,
                no_headers: table_no_headers,
                now_unix,
            },
        };
        (cache_target, table_include)
    }

    /// Encodes `o` in the negotiated target using single-pass `STAGE` framing
    /// and the shared [`WatchFrameCache`]. `o` is the event's own (owned)
    /// object: once encoded, its `resourceVersion` String moves into the
    /// frame instead of being cloned.
    fn encode_obj(
        &mut self,
        event: EventType,
        o: &mut K,
        bookmark: bool,
        end: bool,
        raw_meta: Option<crate::watch::RawWatchMeta>,
    ) -> WatchOut {
        let f = self.format;
        let (cache_target, table_include) = self.current_cache_target(bookmark, end);
        let raw_cache_key = (!bookmark && event != EventType::Error)
            .then_some(raw_meta)
            .flatten()
            .map(|rm| WatchCacheKey {
                subject: WatchCacheSubject::BuiltinRaw {
                    resource: K::DEF.id,
                    key: rm.key,
                    entry_mod_rev: rm.entry_mod_rev,
                    event_rev: rm.event_rev,
                    service_ip_mode: rm.service_ip_mode,
                },
                event,
                format: f,
                target: cache_target,
            });
        let cache_key = if bookmark {
            o.meta()
                .resource_version
                .parse::<u64>()
                .ok()
                .map(|rev| WatchCacheKey {
                    subject: WatchCacheSubject::BuiltinBookmark {
                        resource: K::DEF.id,
                        rev,
                        initial_events_end: end,
                    },
                    event,
                    format: f,
                    target: cache_target,
                })
        } else if event != EventType::Error {
            o.meta()
                .resource_version
                .parse::<u64>()
                .ok()
                .and_then(|mod_rev| {
                    let (uid, uid_len) = copy_short::<40>(&o.meta().uid)?;
                    Some(WatchCacheKey {
                        subject: WatchCacheSubject::Builtin {
                            resource: K::DEF.id,
                            uid,
                            uid_len,
                            mod_rev,
                        },
                        event,
                        format: f,
                        target: cache_target,
                    })
                })
        } else {
            None
        };
        if let Some(ref key) = cache_key {
            if let Some(hit) = self.cache.get(key) {
                if let Some(rk) = raw_cache_key {
                    self.cache.insert(rk, hit.clone());
                }
                if self.target == Target::Table {
                    self.table.no_headers = true;
                }
                return hit.into_watch_out(
                    event,
                    core::mem::take(&mut o.meta_mut().resource_version),
                    end,
                );
            }
        }
        let frame = match self.target {
            Target::Object => frame_msg_in_stage(event, &*o, f),
            Target::Table => {
                let t = if bookmark {
                    // Upstream `asTable` converts the bookmark object itself:
                    // one row whose object is the bookmark's
                    // `PartialObjectMetadata` (`resourceVersion` and the
                    // `k8s.io/initial-events-end` annotation), kept even for
                    // `includeObject=None` when that annotation is present.
                    let meta = ListMeta {
                        resource_version: o.meta().resource_version.clone(),
                        ..ListMeta::default()
                    };
                    let mut opts = self.table;
                    opts.include_object = table_include;
                    K::table(core::slice::from_ref(&*o), Some(&meta), &opts)
                } else {
                    K::table(core::slice::from_ref(&*o), None, &self.table)
                };
                let framed = match t {
                    Ok(t) => frame_msg_in_stage(event, &t, f),
                    Err(e) => return error_out_in(&ApiError::wire(&e), f),
                };
                self.table.no_headers = true;
                framed
            }
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                frame_partial_in_stage(event, &*o, self.table.meta_version, f)
            }
        };
        match frame {
            Ok(framed) => {
                if let Some(rk) = raw_cache_key {
                    self.cache.insert(rk, framed.clone());
                } else if let Some(key) = cache_key {
                    self.cache.insert(key, framed.clone());
                }
                framed.into_watch_out(
                    event,
                    core::mem::take(&mut o.meta_mut().resource_version),
                    end,
                )
            }
            Err(e) => error_out_in(&e, f),
        }
    }

    fn encode_item(
        &mut self,
        item: WatchItem<K>,
        raw_meta: Option<crate::watch::RawWatchMeta>,
    ) -> WatchOut {
        match item {
            WatchItem::Added(mut o) => {
                self.encode_obj(EventType::Added, &mut o, false, false, raw_meta)
            }
            WatchItem::Modified(mut o) => {
                self.encode_obj(EventType::Modified, &mut o, false, false, raw_meta)
            }
            WatchItem::Deleted(mut o) => {
                self.encode_obj(EventType::Deleted, &mut o, false, false, raw_meta)
            }
            WatchItem::Bookmark {
                rev,
                initial_events_end,
            } => {
                let mut b = bookmark_object::<K>(rev, initial_events_end);
                self.encode_obj(EventType::Bookmark, &mut b, true, initial_events_end, None)
            }
            WatchItem::Error(s) => {
                encode_event(EventType::Error, &*s, String::new(), false, self.format)
            }
        }
    }

    /// Polls `self.inner` with a pre-decode [`WatchFrameCache`] probe so
    /// `(N-1)/N` concurrent `sel.is_everything()` watchers reuse the cached
    /// frame without decoding `KvEntry` bytes.
    fn poll_inner_cached(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
        let target = self.target;
        let format = self.format;
        let table = self.table;
        let clock = &self.clock;
        let cache = &self.cache;
        let mut table_hit = false;
        let polled = self.inner.poll_item_with_probe(cx, |event, rm| {
            let now_unix = if target == Target::Table {
                clock.now().unix_seconds()
            } else {
                0
            };
            let cache_target = match target {
                Target::Object => WatchCacheTarget::Object,
                Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                    WatchCacheTarget::Partial(table.meta_version)
                }
                Target::Table => WatchCacheTarget::Table {
                    meta_version: table.meta_version,
                    include_object: table.include_object,
                    no_headers: table.no_headers,
                    now_unix,
                },
            };
            let key = WatchCacheKey {
                subject: WatchCacheSubject::BuiltinRaw {
                    resource: K::DEF.id,
                    key: rm.key.clone(),
                    entry_mod_rev: rm.entry_mod_rev,
                    event_rev: rm.event_rev,
                    service_ip_mode: rm.service_ip_mode,
                },
                event,
                format,
                target: cache_target,
            };
            let hit = cache.get(&key)?;
            if target == Target::Table {
                table_hit = true;
            }
            Some(hit.into_watch_out(event, rm.event_rev.to_string(), false))
        });
        if table_hit {
            self.table.no_headers = true;
        }
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(crate::watch::PolledWatch::Cached(out))) => Poll::Ready(Some(out)),
            Poll::Ready(Some(crate::watch::PolledWatch::Item(item, raw_meta))) => {
                Poll::Ready(Some(self.encode_item(item, raw_meta)))
            }
        }
    }
}

impl<K: ApiKind, W: WatchCursor> RestWatch for ErasedWatch<K, W> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
        self.poll_inner_cached(cx)
    }

    fn progress_bookmark(&mut self) -> Option<WatchOut> {
        if !self.inner.bookmarks_allowed() {
            return None;
        }
        let rev = self.inner.last_revision();
        Some(self.encode_item(
            WatchItem::Bookmark {
                rev,
                initial_events_end: false,
            },
            None,
        ))
    }
    fn progress_bookmark_at(&mut self, progress: Revision) -> Option<WatchOut> {
        if !self.inner.can_observe_progress() {
            return self.progress_bookmark();
        }
        // The pump re-polls with its own waker right after the tick.
        let mut cx = Context::from_waker(core::task::Waker::noop());
        match self.poll_inner_cached(&mut cx) {
            Poll::Ready(Some(out)) => return Some(out),
            Poll::Ready(None) => return None,
            Poll::Pending => {}
        }
        self.inner.observe_progress(progress);
        self.progress_bookmark()
    }

    fn initial_events_done(&self) -> bool {
        self.inner.initial_events_done()
    }

    fn is_waiting_fresh(&self) -> bool {
        self.inner.is_waiting_fresh()
    }
}

/// Subresource and scope routing (`404` otherwise).
fn route_ok(def: &ResourceDef, info: &RequestInfo<'_>, has_token_issuer: bool) -> bool {
    let sub_ok = match info.subresource {
        "" => true,
        "status" => def.has(registry::SUB_STATUS),
        "scale" => def.has(registry::SUB_SCALE),
        "binding" => def.has(registry::SUB_BINDING),
        "eviction" => def.has(registry::SUB_EVICTION),
        "finalize" => def.has(registry::SUB_FINALIZE),
        "approval" => def.has(registry::SUB_APPROVAL),
        "ephemeralcontainers" => def.has(registry::SUB_EPHEMERAL_CONTAINERS),
        "resize" => def.has(registry::SUB_RESIZE),
        "token" => def.id == ResourceId::ServiceAccounts && has_token_issuer,
        _ => false,
    };
    let collection = matches!(info.verb, Verb::List | Verb::Watch | Verb::DeleteCollection)
        || (info.verb == Verb::Patch && info.name.is_empty());
    let scope_ok = if def.namespaced {
        collection || !info.namespace.is_empty()
    } else {
        // Cluster-scoped kinds are installed only at the cluster path
        // (upstream `endpoints/installer.go`); `/api/v1/namespaces/{name}`
        // carries its own name as the namespace (`request/requestinfo.go`),
        // but `/api/v1/namespaces/{ns}/namespaces[/...]` is a `404`.
        info.namespace.is_empty()
            || (def.id == ResourceId::Namespaces
                && *info.name == *info.namespace
                && !nested_namespaces_path(info.path))
    };
    // Upstream `endpoints/installer.go:534`: standard REST / subresource
    // handlers register exact paths without arbitrary trailing subpaths
    // (e.g. `/api/v1/namespaces/default/status/extra` is 404).
    sub_ok && scope_ok && info.rest.is_empty()
}

/// `/…/namespaces/{ns}/namespaces[/…]`: the namespaced-path form of the
/// cluster-scoped `namespaces` resource, which upstream never installs.
fn nested_namespaces_path(path: &str) -> bool {
    path.split_once("/namespaces/")
        .and_then(|(_, rest)| rest.split_once('/'))
        .is_some_and(|(_, after_ns)| {
            after_ns == "namespaces" || after_ns.starts_with("namespaces/")
        })
}

/// Route-level 405s matching upstream `endpoints/installer.go` +
/// `server/handler.go:176-184` (`serviceErrorHandler`):
/// - unsupported `(verb, subresource)` pairs (e.g. `DELETE .../status`)
/// - POST on a named main resource (`installer.go:539`)
/// - PUT / PATCH on a collection URL (`installer.go:538-539,582-583`)
/// - DELETECOLLECTION on a namespaced resource without a namespace, or
///   on a resource with no `CollectionDeleter` (`namespaces`,
///   `pkg/registry/core/namespace/storage/storage.go:44-308`)
fn is_method_not_allowed(def: &ResourceDef, verb: Verb, info: &RequestInfo<'_>) -> bool {
    let verb_sub_ok = matches!(
        (verb, info.subresource),
        (
            Verb::Get | Verb::Patch,
            "" | "status" | "approval" | "scale" | "ephemeralcontainers" | "resize"
        ) | (
            Verb::List | Verb::Watch | Verb::Delete | Verb::DeleteCollection,
            ""
        ) | (Verb::Create, "" | "binding" | "eviction")
            | (
                Verb::Update,
                "" | "status"
                    | "finalize"
                    | "approval"
                    | "scale"
                    | "ephemeralcontainers"
                    | "resize"
            )
    ) || (verb == Verb::Create
        && info.subresource == "token"
        && def.id == ResourceId::ServiceAccounts);
    !verb_sub_ok
        || match verb {
            Verb::Create => info.subresource.is_empty() && !info.name.is_empty(),
            Verb::Patch | Verb::Update => info.name.is_empty(),
            Verb::DeleteCollection => {
                !def.allows_delete_collection() || (def.namespaced && info.namespace.is_empty())
            }
            _ => false,
        }
}

/// Percent-decodes a short query component (`%XX`, `+` → space) into
/// `tmp`, mirroring the `rk_wire::url` query-key decoder; `None` when it is
/// malformed or longer than `tmp`.
fn decode_component<'k>(raw: &'k str, tmp: &'k mut [u8; 32]) -> Option<&'k [u8]> {
    if !raw.contains(['%', '+']) {
        return Some(raw.as_bytes());
    }
    let hex = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let b = raw.as_bytes();
    let (mut n, mut i) = (0, 0);
    while let Some(&c) = b.get(i) {
        let (byte, step) = match c {
            b'%' => ((hex(*b.get(i + 1)?)? << 4) | hex(*b.get(i + 2)?)?, 3),
            b'+' => (b' ', 1),
            _ => (c, 1),
        };
        *tmp.get_mut(n)? = byte;
        n += 1;
        i += step;
    }
    tmp.get(..n)
}

/// Whether every `%` in `raw` starts a valid two-hex-digit escape.
fn has_valid_escapes(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let ok = b
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
            if !ok {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// The lenient routing view of `watch` used only when the full query fails
/// validation: like Go's `url.Request.Query()`, pairs with a malformed
/// percent-escape in the key or value are dropped (never a watch intent),
/// then the first remaining `watch` value that is not `0` / `false` routes
/// the request as a watch (upstream `NewRequestInfo` fallback).
pub(crate) fn query_routes_watch(raw: &str) -> bool {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (has_valid_escapes(k) && has_valid_escapes(v)).then_some((k, v))
        })
        .find_map(|(k, v)| {
            let mut kt = [0_u8; 32];
            (decode_component(k, &mut kt)? == b"watch").then_some(v)
        })
        .is_some_and(|v| {
            let mut vt = [0_u8; 32];
            // Escapes are valid here, so `None` only means an overlong value,
            // which is neither `0` nor `false`.
            decode_component(v, &mut vt)
                .is_none_or(|v| !(v == b"0" || v.eq_ignore_ascii_case(b"false")))
        })
}

/// Classifies an HTTP request into a canonical [`rk_apf::RequestInfo`] using
/// the exact [`rk_wire::parse_request`] router, percent-decoding, and legacy
/// `/watch/` handling used by [`ApiPipeline::handle`] and upstream
/// `requestinfo.go:191-271`.
pub(crate) fn apf_request_info(
    raw_method: &str,
    _method: Method,
    target: &str,
    _uri: &http::Uri,
    identity: &Identity,
) -> rk_apf::RequestInfo {
    let t = crate::auth::request_target_from_http_method(raw_method, target);
    rk_apf::RequestInfo {
        user: identity.username.clone(),
        groups: identity.groups.clone(),
        verb: t.verb,
        api_group: t.api_group,
        resource: t.resource,
        subresource: t.subresource,
        namespace: t.namespace,
        name: t.name,
        is_resource_request: t.resource_request,
        path: t.path,
    }
}

/// Zero-allocation APF classification from an already-parsed URL result,
/// handing a borrowed [`rk_apf::RequestInfoRef`] to `f` without cloning
/// `identity.username`, `identity.groups`, or target strings.
pub(crate) fn with_apf_request_info_parsed<R>(
    raw_method: &str,
    target: &str,
    parsed: Result<&(RequestInfo<'_>, Option<WireError>), &WireError>,
    identity: &Identity,
    f: impl FnOnce(rk_apf::RequestInfoRef<'_>) -> R,
) -> R {
    match parsed {
        Ok((info, query_err)) => {
            let mut verb = info.authz_verb(raw_method);
            if info.is_resource_request() {
                if query_err.is_some()
                    && info.subresource.is_empty()
                    && info.name.is_empty()
                    && matches!(info.verb, Verb::Get | Verb::List)
                    && target
                        .split_once('#')
                        .map_or(target, |(t, _)| t)
                        .split_once('?')
                        .is_some_and(|(_, raw_q)| query_routes_watch(raw_q))
                {
                    verb = std::borrow::Cow::Borrowed(Verb::Watch.as_str());
                }
                f(rk_apf::RequestInfoRef {
                    user: &identity.username,
                    groups: &identity.groups,
                    verb: verb.as_ref(),
                    api_group: info.api_group,
                    resource: info.resource,
                    subresource: info.subresource,
                    namespace: info.namespace,
                    name: &info.name,
                    is_resource_request: true,
                    path: info.path,
                })
            } else {
                f(rk_apf::RequestInfoRef {
                    user: &identity.username,
                    groups: &identity.groups,
                    verb: verb.as_ref(),
                    api_group: "",
                    resource: "",
                    subresource: "",
                    namespace: "",
                    name: "",
                    is_resource_request: false,
                    path: info.path,
                })
            }
        }
        Err(_) => {
            let no_frag = target.split_once('#').map_or(target, |(t, _)| t);
            let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
            let verb = rk_wire::non_resource_verb(raw_method);
            f(rk_apf::RequestInfoRef {
                user: &identity.username,
                groups: &identity.groups,
                verb: verb.as_ref(),
                api_group: "",
                resource: "",
                subresource: "",
                namespace: "",
                name: "",
                is_resource_request: false,
                path: raw_path,
            })
        }
    }
}

/// Per-request context passed through the typed handlers.
pub(crate) struct Call<'r, 'a> {
    pub(crate) info: &'r RequestInfo<'a>,
    pub(crate) req: &'r RestRequest<'r>,
    pub(crate) ns: &'r str,
    /// Verb (`info.verb`; kept separately for the dispatch match).
    pub(crate) verb: Verb,
    /// `managerOrUserAgent(fieldManager, User-Agent)`.
    pub(crate) manager: String,
    /// Linearizable `Revision` already established by the listener for this
    /// read-only request (e.g. HA `RbacFreshness` barrier), when eligible.
    pub(crate) confirmed_read_index: Option<Revision>,
    /// Whether the caller supports chunked [`RestReply::Stream`] responses.
    pub(crate) stream_body: bool,
}

const DISPATCH_UNCHECKED_PRE_AUTH: u8 = 1 << 0;
const DISPATCH_PRE_AUTHORIZED: u8 = 1 << 0;
const DISPATCH_STREAM_BODY: u8 = 1 << 1;

impl Call<'_, '_> {
    pub(crate) fn q(&self) -> &QueryOptions<'_> {
        &self.info.query
    }

    pub(crate) fn name(&self) -> &str {
        &self.info.name
    }

    pub(crate) fn pretty(&self, n: Negotiated) -> bool {
        wants_pretty(n, &self.info.query, self.req.user_agent)
    }

    /// Tracked write options (`managedFields` owned by [`Self::manager`]).
    fn write_opts(&self) -> WriteOpts<'_> {
        WriteOpts {
            identity: self.req.identity,
            dry_run: self.info.query.dry_run(),
            tracking: Tracking::Update(&self.manager),
            patch: self.verb == Verb::Patch,
            exact: false,
            options: ClientOptions::write(&self.info.query),
        }
    }
}

/// Outcome of pre-body request authorization ([`ApiPipeline::authorize_request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreBodyDecision {
    /// Request is authorized and may proceed to read the request body before
    /// [`ApiPipeline::handle`].
    Allow,
    /// Request is an authorized public probe (`/healthz`, `/livez`, `/readyz`,
    /// `/version`, and their subpaths) that never consumes a request body;
    /// skip body collection completely and dispatch with an empty body.
    SkipBody,
}

/// Opaque pre-body authorization witness tying a [`PreBodyDecision`] to the
/// exact raw HTTP method, request target, effective [`Identity`], and RBAC
/// policy snapshot generation observed when authorization succeeded.
///
/// Passing this witness to [`ApiPipeline::handle_with_preauth`] or
/// [`ApiPipeline::handle_with_preauth_shared`] avoids redundant dispatch-time
/// authorization only while the RBAC snapshot generation and request attributes
/// remain unchanged after `ensure_rbac_fresh()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreAuthToken {
    decision: PreBodyDecision,
    rbac_generation: Option<u64>,
    raw_method: String,
    target: String,
    identity: Identity,
    confirmed_read_index: Option<Revision>,
}

impl PreAuthToken {
    /// Whether the HTTP listener should collect the request body or skip
    /// straight to dispatch (public probes).
    #[inline]
    #[must_use]
    pub const fn decision(&self) -> PreBodyDecision {
        self.decision
    }

    /// Attaches a quorum-confirmed linearizable [`Revision`] already
    /// established for this read-only request (after arrival, with no queued
    /// APF wait) so `GET` / `WATCH` read barriers do not issue a second
    /// sequential Raft `ReadIndex` round trip.
    #[inline]
    #[must_use]
    pub const fn with_confirmed_read_index(mut self, rev: Revision) -> Self {
        self.confirmed_read_index = Some(rev);
        self
    }
}

const fn is_public_probe_route(info: &RequestInfo<'_>) -> bool {
    matches!(info.kind, RequestKind::NonResource)
        && matches!(
            info.non_resource,
            NonResourcePath::Healthz
                | NonResourcePath::Livez
                | NonResourcePath::Readyz
                | NonResourcePath::Version
        )
}

/// Whether [`ApiPipeline::authorize_request_with_method`] for
/// `(raw_method, target)` authorized exactly `a` (identity aside: both use
/// the caller's).
fn pre_body_attrs_match(a: &AuthzAttributes<'_>, raw_method: &str, target: &str) -> bool {
    crate::auth::with_request_target(raw_method, target, |parsed| {
        parsed.is_ok_and(|(t, _)| {
            let b = t.as_authz_attrs(a.identity);
            a.verb == b.verb
                && a.resource_request == b.resource_request
                && a.api_group == b.api_group
                && a.api_version == b.api_version
                && a.resource == b.resource
                && a.subresource == b.subresource
                && a.namespace == b.namespace
                && a.name == b.name
                && a.path == b.path
                && a.field_selector == b.field_selector
                && a.label_selector == b.label_selector
        })
    })
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Pre-authorizes `method` + `target` for `identity` before the HTTP
    /// listener buffers the request body, using the exact same URL router,
    /// named-watch classification, and scope resolution as [`Self::handle`].
    ///
    /// Returns [`PreBodyDecision::SkipBody`] for authorized public probe routes
    /// (`/healthz`, `/livez`, `/readyz`, `/version`, and their subpaths) using
    /// the percent-decoded router classification so percent-encoded probe paths
    /// never block waiting for a request body.
    pub async fn authorize_request(
        &self,
        method: Method,
        target: &str,
        identity: &Identity,
    ) -> ApiResult<PreBodyDecision> {
        self.authorize_request_with_method(method.as_str(), target, identity)
            .await
    }

    /// Like [`Self::authorize_request`], preserving the original raw HTTP
    /// method token (e.g. `"PROPFIND"` -> `"propfind"` for non-resource paths,
    /// `""` for unsupported resource methods; upstream `requestinfo.go:132,175`)
    /// and classifying dot-segment paths as resource requests (`requestinfo.go:191-219`).
    pub async fn authorize_request_with_method(
        &self,
        raw_method: &str,
        target: &str,
        identity: &Identity,
    ) -> ApiResult<PreBodyDecision> {
        self.authorize_request_token(raw_method, target, identity)
            .await
            .map(|t| t.decision())
    }

    /// Pre-authorizes `raw_method` + `target` for `identity` and returns an
    /// opaque [`PreAuthToken`] bound to the request attributes, effective
    /// identity, and live RBAC policy generation.
    pub async fn authorize_request_token(
        &self,
        raw_method: &str,
        target: &str,
        identity: &Identity,
    ) -> ApiResult<PreAuthToken> {
        self.ensure_rbac_fresh_for(identity).await?;
        let gen_before = self.rbac_store.as_ref().map(|s| s.load_with_generation().1);
        // Single source of truth with KEP-5284 constrained impersonation
        // (`auth::with_request_target`, upstream `requestinfo.go:127-274`
        // + `filters/authorization.go:113-149`), parsed once: the same parse
        // classifies public probes. A path that fails to route even without
        // its query is rejected with the strict parse's error.
        let decision =
            crate::auth::with_request_target(raw_method, target, |parsed| -> ApiResult<_> {
                let (t, info) = parsed.map_err(|e| ApiError::wire(&e))?;
                check(&*self.authz, &t.as_authz_attrs(identity))?;
                if !info.is_resource_request() && is_public_probe_route(info) {
                    return Ok(PreBodyDecision::SkipBody);
                }
                Ok(PreBodyDecision::Allow)
            })?;
        // Node-graph-gated requests (`system:nodes`) depend on mutable
        // Pod/Node/VolumeAttachment graph state outside the RBAC SnapshotStore,
        // so never skip dispatch-time reauthorization for node identities.
        let is_node_identity = identity.username.starts_with("system:node:")
            || identity.groups.iter().any(|g| g == "system:nodes");
        let rbac_generation = match (&self.rbac_store, gen_before) {
            (Some(store), Some(g))
                if !is_node_identity
                    && !self.rbac_is_dirty()
                    && store.load_with_generation().1 == g =>
            {
                Some(g)
            }
            _ => None,
        };
        Ok(PreAuthToken {
            decision,
            rbac_generation,
            raw_method: raw_method.to_owned(),
            target: target.to_owned(),
            identity: identity.clone(),
            confirmed_read_index: None,
        })
    }

    /// Serves one request.
    pub async fn handle(&self, req: &RestRequest<'_>) -> RestReply {
        self.handle_with_method_inner(req.method.as_str(), req, None, false, false)
            .await
    }

    /// Serves one request while preserving the original raw HTTP method token
    /// for non-resource authorization (`requestinfo.go:132`).
    pub async fn handle_with_method(&self, raw_method: &str, req: &RestRequest<'_>) -> RestReply {
        self.handle_with_method_inner(raw_method, req, None, false, false)
            .await
    }

    /// Zero-copy counterpart of [`Self::handle_with_method`], leaving cached
    /// response bodies in [`RestResponse::shared_body`].
    pub async fn handle_with_method_shared(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> RestReply {
        self.handle_with_method_inner(raw_method, req, None, false, true)
            .await
    }

    /// Serves one request using a [`PreAuthToken`] obtained from
    /// [`Self::authorize_request_token`], skipping redundant authorization
    /// only when the RBAC policy generation and request attributes are
    /// unchanged after `ensure_rbac_fresh()`.
    pub async fn handle_with_preauth(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_auth: &PreAuthToken,
    ) -> RestReply {
        self.handle_with_method_inner(raw_method, req, Some(pre_auth), false, false)
            .await
    }

    /// Zero-copy counterpart of [`Self::handle_with_preauth`], leaving cached
    /// response bodies in [`RestResponse::shared_body`].
    pub async fn handle_with_preauth_shared(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_auth: &PreAuthToken,
    ) -> RestReply {
        self.handle_with_method_inner(raw_method, req, Some(pre_auth), false, true)
            .await
    }

    /// Legacy compatibility wrapper for callers that did not pass a
    /// [`PreAuthToken`]. When an RBAC snapshot store is attached, dispatch
    /// conservatively re-authorizes after `ensure_rbac_fresh()` so a concurrent
    /// RBAC revocation can never be bypassed; prefer
    /// [`Self::authorize_request_token`] + [`Self::handle_with_preauth`].
    pub async fn handle_preauthorized_with_method(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> RestReply {
        let allow_skip = self.rbac_store.is_none();
        self.handle_with_method_inner(raw_method, req, None, allow_skip, false)
            .await
    }

    /// Zero-copy counterpart of [`Self::handle_preauthorized_with_method`].
    pub async fn handle_preauthorized_with_method_shared(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> RestReply {
        let allow_skip = self.rbac_store.is_none();
        self.handle_with_method_inner(raw_method, req, None, allow_skip, true)
            .await
    }

    /// Like [`Self::handle_with_method_shared`], reusing an already-parsed URL
    /// result so HTTP ingress parses the request target only once.
    pub(crate) async fn handle_parsed_with_method_shared(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
        parsed: Result<(&RequestInfo<'_>, Option<WireError>), &WireError>,
    ) -> RestReply {
        let res = match parsed {
            Ok((info, query_err)) => match crate::request_deadline::Bound::of(info)
                .and_then(|b| b.start(info.query.timeout))
            {
                Err(e) => Err(e),
                Ok(bound) => {
                    self.serve_routed(
                        info,
                        query_err,
                        raw_method,
                        req,
                        None,
                        DISPATCH_STREAM_BODY,
                        bound,
                    )
                    .await
                }
            },
            Err(e) => Err(ApiError::wire(e)),
        };
        finish_rest_reply(req, res, true)
    }

    async fn handle_with_method_inner(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_auth: Option<&PreAuthToken>,
        unchecked_pre_auth: bool,
        zero_copy_body: bool,
    ) -> RestReply {
        let mut scratch = UrlScratch::new();
        let res = match rk_wire::parse_request_with_body_allow_dots_lenient(
            req.method,
            req.target,
            !req.body.is_empty(),
            &mut scratch,
        ) {
            Ok((info, query_err)) => {
                // `filters/request_deadline.go:69-79`: a malformed
                // `timeout` stops the request before dispatch.
                match crate::request_deadline::Bound::of(&info)
                    .and_then(|b| b.start(info.query.timeout))
                {
                    Err(e) => Err(e),
                    Ok(bound) => {
                        let flags = (u8::from(unchecked_pre_auth) * DISPATCH_UNCHECKED_PRE_AUTH)
                            | (u8::from(zero_copy_body) * DISPATCH_STREAM_BODY);
                        self.serve_routed(&info, query_err, raw_method, req, pre_auth, flags, bound)
                            .await
                    }
                }
            }
            Err(e) => Err(ApiError::wire(&e)),
        };
        finish_rest_reply(req, res, zero_copy_body)
    }

    /// A parsed request, served under its request deadline (`bound`,
    /// [`crate::request_deadline`]).
    #[allow(clippy::too_many_arguments)]
    async fn serve_routed(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_auth: Option<&PreAuthToken>,
        flags: u8,
        bound: crate::request_deadline::Started,
    ) -> ApiResult<RestReply> {
        // A write admitted by the built-in chain may warn too
        // (`PodSecurity` `warn`), even when `enforce` denies, so it
        // also gets a warning sink.
        let writes = !matches!(req.method, Method::Get | Method::Head);
        if self.hooks.active() || (writes && self.cfg.admission.is_some()) {
            let routed = bound
                .run(|| self.dispatch_refreshed(info, query_err, raw_method, req, pre_auth, flags));
            let (r, warnings) = Box::pin(crate::webhook::collect_warnings(routed)).await;
            match r {
                Ok(reply) => with_warnings(Ok(reply), warnings),
                Err(e) => {
                    let mut resp =
                        error_response_for_request(req.accept, req.target, req.user_agent, &e);
                    resp.warnings.extend(warnings);
                    Ok(RestReply::Response(resp))
                }
            }
        } else {
            // Inline, as before the deadline: a warm read boxes no
            // dispatch future (`tests/alloc.rs`).
            bound
                .run(|| self.dispatch_refreshed(info, query_err, raw_method, req, pre_auth, flags))
                .await
        }
    }

    /// [`Self::dispatch`] after following persisted CRD changes when the
    /// state is cold or has pending work, under the request deadline: the
    /// refresh runs on the pipeline's own task ([`Self::crd_refresh`]), so
    /// a request timing out while it waits never cancels it.
    async fn dispatch_refreshed(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_auth: Option<&PreAuthToken>,
        flags: u8,
    ) -> ApiResult<RestReply> {
        if let Some(st) = &self.crds {
            // Three atomic loads on the hot path; the (boxed) reload
            // only runs until the first load succeeded or while work is
            // pending — and a `dryRun` or failing request only loads (it
            // never runs the writing controllers).
            if st.needs_reconcile() {
                let dry_run = query_err.is_some() || request_dry_run(info, req);
                Box::pin(self.ensure_crds_loaded_slow(dry_run)).await;
            }
        }
        self.dispatch(info, query_err, raw_method, req, pre_auth, flags)
            .await
    }

    /// The served catalog exactly as a discovery request answered now would
    /// present it: persisted CRD changes are followed first (and the
    /// aggregation routes loaded), so the snapshot lists every custom
    /// resource established so far.
    ///
    /// For in-process consumers that need discovery without an HTTP round
    /// trip (the controller manager's namespace deleter and garbage
    /// collector).
    ///
    /// # Errors
    /// The reconcile error, or `503`, while the persisted CRDs are not
    /// loaded AND reconciled (stricter than a discovery request, which keeps
    /// answering from the last good catalog), and the aggregation load
    /// error: the caller must treat the surface as unknown, never as empty
    /// or as the previous one.
    pub async fn discovery_snapshot(
        &self,
    ) -> ApiResult<std::sync::Arc<crate::catalog::CatalogSnapshot>> {
        if let Some(st) = &self.crds {
            Box::pin(self.crd_refresh(false)).await?;
            if st.needs_reconcile() {
                return Err(ApiError::unavailable(
                    "CustomResourceDefinitions are not reconciled yet",
                ));
            }
        }
        if self.aggregation_needs_load() {
            Box::pin(self.aggregation_load()).await?;
        }
        Ok(self.catalog.snapshot())
    }

    async fn dispatch(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_auth: Option<&PreAuthToken>,
        flags: u8,
    ) -> ApiResult<RestReply> {
        self.ensure_rbac_fresh().await?;
        let pre_authorized = (flags & DISPATCH_UNCHECKED_PRE_AUTH) != 0
            || pre_auth.is_some_and(|tok| {
                tok.raw_method == raw_method
                    && tok.target == req.target
                    && &tok.identity == req.identity
                    && match (&self.rbac_store, tok.rbac_generation) {
                        (Some(store), Some(g)) => {
                            !self.rbac_is_dirty() && store.load_with_generation().1 == g
                        }
                        // Conservatively reauthorize whenever no authoritative
                        // RBAC snapshot generation is bound (e.g. HA or node
                        // graph authorizer).
                        _ => false,
                    }
            });
        match info.kind {
            RequestKind::NonResource => {
                let openapi = matches!(
                    info.non_resource,
                    NonResourcePath::OpenApiV2 | NonResourcePath::OpenApiV3
                );
                if openapi && self.crds.is_some() {
                    Box::pin(self.crd_ready(false)).await?;
                }
                // One atomic load once loaded: no boxed readiness future
                // on the hot discovery / OpenAPI path. A failed load is a
                // `503`: the merged documents could otherwise present
                // built-ins for a persisted remote takeover.
                if openapi && self.aggregation_needs_load() {
                    Box::pin(self.aggregation_load()).await?;
                }
                Box::pin(self.non_resource(info, query_err, raw_method, req, pre_authorized)).await
            }
            RequestKind::Discovery => {
                if self.crds.is_some() {
                    Box::pin(self.crd_ready(false)).await?;
                }
                // Fail closed (`503`): discovery must never present the
                // built-in resources of a group-version a persisted remote
                // `APIService` took over because its routes did not load.
                if self.aggregation_needs_load() {
                    Box::pin(self.aggregation_load()).await?;
                }
                self.discovery(info, query_err, raw_method, req, pre_authorized)
            }
            RequestKind::Resource => {
                if self.aggregation.is_some() && !info.api_group.is_empty() {
                    // Routes are loaded before any `/apis/<g>/<v>` request is
                    // served locally, and a remotely owned group-version is
                    // never served from local storage (`503`); only a
                    // current snapshot (loaded, epoch current) decides.
                    match self.aggregation_local_guard(info.api_group, info.api_version) {
                        Some(r) => r?,
                        None => {
                            Box::pin(
                                self.aggregation_admit_local(info.api_group, info.api_version),
                            )
                            .await?;
                        }
                    }
                }
                let confirmed_read_index =
                    if matches!(req.method, Method::Get | Method::Head) && !self.rbac_is_dirty() {
                        pre_auth.and_then(|tok| tok.confirmed_read_index)
                    } else {
                        None
                    };
                let rflags = (u8::from(pre_authorized) * DISPATCH_PRE_AUTHORIZED)
                    | (flags & DISPATCH_STREAM_BODY);
                self.resource(
                    info,
                    query_err,
                    raw_method,
                    req,
                    rflags,
                    confirmed_read_index,
                )
                .await
            }
        }
    }

    /// Authorizes a non-resource / discovery request (skipped when
    /// [`Self::pre_authorized_once`]).
    fn authorize_path(
        &self,
        info: &RequestInfo<'_>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<()> {
        let verb = info.authz_verb(raw_method);
        let attrs = AuthzAttributes {
            identity: req.identity,
            verb: &verb,
            resource_request: false,
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            namespace: "",
            name: "",
            path: info.path,
            field_selector: "",
            label_selector: "",
        };
        if Self::pre_authorized_once(&attrs, raw_method, req, pre_authorized) {
            return Ok(());
        }
        check(&*self.authz, &attrs)
    }

    /// Whether the pre-body check ([`Self::authorize_request_with_method`])
    /// already authorized exactly `attrs`, so a second identical `authorize`
    /// is skipped: `pre_authorized` is set only by
    /// [`Self::handle_preauthorized_with_method`] AND when the strict query
    /// parse succeeded (no `query_err`).
    ///
    /// Both checks route the same `(method, path)` with the same routing
    /// view of the query (`watch`, `fieldSelector`), and take selectors from
    /// the same raw query, so the attributes are identical. The one case
    /// where this request's query converts but the pre-body (body-less)
    /// strict parse does not is a `DELETE` with a body (`has_body` only
    /// changes `DeleteOptions` decoding), whose routing never consults the
    /// query. When this request's query fails to convert, the pre-body check
    /// used its path-only fallback (and `watch` rewrite), so the request is
    /// authorized again. In-process callers never set `pre_authorized`.
    /// Debug builds re-derive the pre-body attributes and assert they match.
    fn pre_authorized_once(
        attrs: &AuthzAttributes<'_>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> bool {
        if !pre_authorized {
            return false;
        }
        debug_assert!(
            pre_body_attrs_match(attrs, raw_method, req.target),
            "pre-body authorization attributes differ from {attrs:?} for {raw_method} {}",
            req.target
        );
        true
    }

    async fn non_resource(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        self.authorize_path(info, raw_method, req, pre_authorized && query_err.is_none())?;
        let (kind, root) = match info.non_resource {
            NonResourcePath::Version => {
                if let Some(r) = read_only(info, req) {
                    return Ok(r);
                }
                if let Some(e) = query_err {
                    return Err(ApiError::wire(&e));
                }
                return Ok(text(200, discovery::version_json(), "application/json"));
            }
            NonResourcePath::OpenApiV2 | NonResourcePath::OpenApiV3 => {
                if let Some(r) = read_only(info, req) {
                    return Ok(r);
                }
                if let Some(e) = query_err {
                    return Err(ApiError::wire(&e));
                }
                let oidc_served = self
                    .token_issuer
                    .as_deref()
                    .is_some_and(|i| i.oidc_discovery().is_some());
                self.catalog.set_oidc_discovery(oidc_served);
                let snap = self.catalog.snapshot();
                let r = if info.non_resource == NonResourcePath::OpenApiV2 {
                    crate::openapi::serve_v2(&snap, req)?
                } else {
                    crate::openapi::serve_v3(&snap, info.path, req)?
                };
                return Ok(RestReply::Response(r));
            }
            NonResourcePath::OidcDiscovery | NonResourcePath::OidcJwks => {
                let issuer = self.token_issuer.as_deref();
                return crate::oidc::serve(issuer, info.non_resource, req.method, req.accept);
            }
            // component-base metrics/prometheus/slis/routes.go:42 (any
            // method; non-resource RBAC on the path like every route).
            NonResourcePath::Metrics if info.path == "/metrics/slis" => {
                let mut r = RestResponse {
                    code: 200,
                    content_type: "text/plain; version=0.0.4; charset=utf-8; escaping=underscores",
                    body: discovery::health_slis().into_bytes(),
                    headers: vec![("Cache-Control", "no-cache, private".to_owned())],
                    ..RestResponse::default()
                };
                if let Some(t) = discovery::process_start_unix() {
                    r.headers.push(("Process-Start-Time-Unix", t.to_string()));
                }
                return Ok(RestReply::Response(r));
            }
            NonResourcePath::Healthz => (Health::Healthz, "/healthz"),
            NonResourcePath::Livez => (Health::Livez, "/livez"),
            NonResourcePath::Readyz => (Health::Readyz, "/readyz"),
            _ => return Err(ApiError::page_not_found()),
        };
        if let Some(e) = query_err {
            return Err(ApiError::wire(&e));
        }
        let sub = info.path.strip_prefix(root).unwrap_or("").trim_matches('/');
        let query = req.target.split_once('?').map_or("", |(_, q)| q);
        let readiness = self.readiness();
        let mut state = discovery::HealthState {
            storage: None,
            starting: readiness.state() == crate::Readiness::NOT_READY,
            shutting_down: readiness.is_shutting_down(),
        };
        if discovery::health_uses_storage(kind, sub, query) {
            state.storage = self.storage_health().await.err();
        }
        let h = discovery::health(kind, sub, query, &state);
        if h.code == 404 {
            return Err(ApiError::page_not_found());
        }
        let mut r = RestResponse {
            code: h.code,
            content_type: "text/plain; charset=utf-8",
            body: h.body.into_bytes(),
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        };
        if h.nosniff {
            r.headers
                .push(("X-Content-Type-Options", "nosniff".to_owned()));
        }
        Ok(RestReply::Response(r))
    }

    /// The `etcd` / `etcd-readiness` probe: a linearizable `ReadIndex`
    /// round trip through the store (Raft quorum in a replicated
    /// deployment) bounded by upstream's 2 s
    /// `--etcd-healthcheck-timeout` / `--etcd-readycheck-timeout`
    /// (staging/src/k8s.io/apiserver/pkg/storage/storagebackend/config.go:41-42;
    /// the probe itself is factory/etcd3.go:153 `newETCD3Check`). Outside
    /// a Tokio runtime (embedded executors, DST) there is no timer, so the
    /// probe is awaited unbounded there.
    async fn storage_health(&self) -> Result<(), String> {
        let probe = self.store().read_index();
        let res = if tokio::runtime::Handle::try_current().is_ok() {
            tokio::time::timeout(std::time::Duration::from_secs(2), probe).await
        } else {
            Ok(probe.await)
        };
        match res {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("context deadline exceeded".to_owned()),
        }
    }

    /// Legacy and (for `/api`, `/apis`) KEP-3352 aggregated discovery over
    /// the current catalog snapshot; every response varies on `Accept`.
    fn discovery(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        self.authorize_path(info, raw_method, req, pre_authorized && query_err.is_none())?;
        if let Some(r) = read_only(info, req) {
            return Ok(r);
        }
        if let Some(e) = query_err {
            return Err(ApiError::wire(&e));
        }
        let snap = self.catalog.snapshot();
        let root = match (info.api_prefix, info.api_group, info.api_version) {
            ("api", _, "") => Some(Root::Api),
            ("apis", "", _) => Some(Root::Apis),
            _ => None,
        };
        let n = match root {
            Some(root) => match aggregated::negotiate_root(req.accept)? {
                RootChoice::AggregatedJson => {
                    return Ok(RestReply::Response(aggregated::serve(
                        &snap, root, false, req,
                    )));
                }
                RootChoice::AggregatedProtobuf => {
                    return Ok(RestReply::Response(aggregated::serve(
                        &snap, root, true, req,
                    )));
                }
                RootChoice::Legacy(n) => n,
            },
            None => negotiate(req.accept, EndpointKind::Other)?,
        };
        let pretty = wants_pretty(n, &info.query, req.user_agent);
        let mut reply = if !pretty {
            self.cached_legacy_discovery(&snap, info, n)?
        } else {
            match (info.api_prefix, info.api_group, info.api_version) {
                ("api", _, "") => message_reply(n, pretty, 200, &discovery::api_versions_of(&snap)),
                ("api", _, v) => {
                    message_reply(n, pretty, 200, &discovery::resource_list_of(&snap, "", v)?)
                }
                ("apis", "", _) => message_reply(n, pretty, 200, &discovery::group_list_of(&snap)),
                ("apis", g, "") => message_reply(n, pretty, 200, &discovery::group_of(&snap, g)?),
                ("apis", g, v) => {
                    message_reply(n, pretty, 200, &discovery::resource_list_of(&snap, g, v)?)
                }
                _ => Err(ApiError::page_not_found()),
            }?
        };
        if let RestReply::Response(r) = &mut reply {
            r.headers.push(("Vary", "Accept".to_owned()));
        }
        Ok(reply)
    }

    /// Serves non-pretty legacy discovery (`/api`, `/api/v1`, `/apis`,
    /// `/apis/{g}`, `/apis/{g}/{v}`) from `snap.caches.legacy_discovery`,
    /// encoding once per snapshot and sharing via O(1) `Bytes::clone()`.
    fn cached_legacy_discovery(
        &self,
        snap: &crate::catalog::CatalogSnapshot,
        info: &RequestInfo<'_>,
        n: Negotiated,
    ) -> ApiResult<RestReply> {
        use crate::catalog::LegacyDiscoveryKey;
        let key = match (info.api_prefix, info.api_group, info.api_version) {
            ("api", _, "") => LegacyDiscoveryKey::ApiRoot(n.format),
            ("api", _, v) => {
                LegacyDiscoveryKey::ResourceList(String::new(), v.to_owned(), n.format)
            }
            ("apis", "", _) => LegacyDiscoveryKey::ApisRoot(n.format),
            ("apis", g, "") => LegacyDiscoveryKey::Group(g.to_owned(), n.format),
            ("apis", g, v) => {
                LegacyDiscoveryKey::ResourceList(g.to_owned(), v.to_owned(), n.format)
            }
            _ => return Err(ApiError::page_not_found()),
        };
        let cached = snap
            .caches
            .legacy_discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        let bytes = match cached {
            Some(b) => b,
            None => {
                let raw = match &key {
                    LegacyDiscoveryKey::ApiRoot(fmt) => {
                        encode_msg(&discovery::api_versions_of(snap), *fmt, false)?
                    }
                    LegacyDiscoveryKey::ApisRoot(fmt) => {
                        encode_msg(&discovery::group_list_of(snap), *fmt, false)?
                    }
                    LegacyDiscoveryKey::Group(g, fmt) => {
                        encode_msg(&discovery::group_of(snap, g)?, *fmt, false)?
                    }
                    LegacyDiscoveryKey::ResourceList(g, v, fmt) => {
                        encode_msg(&discovery::resource_list_of(snap, g, v)?, *fmt, false)?
                    }
                };
                let b = bytes::Bytes::from(raw);
                snap.caches
                    .legacy_discovery
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(key)
                    .or_insert_with(|| b.clone());
                b
            }
        };
        Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            shared_body: Some(bytes),
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        }))
    }

    /// Authorizes a routed resource request (`server/config.go:1040`,
    /// `requestinfo.go:191-271`, `filters/authorization.go:113-149`).
    ///
    /// Skipped when the HTTPS pre-body check already authorized these exact
    /// attributes ([`Self::pre_authorized_once`]).
    fn authorize_resource(
        &self,
        def: &ResourceDef,
        info: &RequestInfo<'_>,
        verb: Verb,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<()> {
        let no_frag = req.target.split_once('#').map_or(req.target, |(t, _)| t);
        let (field_selector, label_selector) = crate::auth::extract_request_selectors(
            info.path,
            verb.as_str(),
            no_frag.split_once('?').map(|(_, q)| q),
        );
        let attrs = AuthzAttributes {
            identity: req.identity,
            verb: verb.as_str(),
            resource_request: true,
            api_group: def.group,
            api_version: def.version,
            resource: def.resource,
            subresource: info.subresource,
            namespace: info.namespace,
            name: &info.name,
            path: info.path,
            field_selector: &field_selector,
            label_selector: &label_selector,
        };
        if Self::pre_authorized_once(&attrs, raw_method, req, pre_authorized) {
            return Ok(());
        }
        check(&*self.authz, &attrs)
    }

    #[allow(clippy::too_many_lines)]
    async fn resource(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        flags: u8,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<RestReply> {
        if matches!(
            info.api_group,
            "authentication.k8s.io" | "authorization.k8s.io"
        ) {
            if let Some(reply) =
                Box::pin(self.try_auth_review(info, query_err.as_ref(), req)).await?
            {
                return Ok(reply);
            }
        }
        if self.component_statuses.is_some()
            && info.api_group.is_empty()
            && matches!(info.resource, "bindings" | "componentstatuses")
        {
            // Cold: the two storage-less legacy core resources.
            if let Some(reply) =
                Box::pin(self.try_legacy_core(info, req, (flags & DISPATCH_PRE_AUTHORIZED) != 0))
                    .await?
            {
                return Ok(reply);
            }
        }
        let Some(def) = registry::lookup_served(
            info.api_group,
            info.api_version,
            info.resource,
            self.crds.is_some(),
            self.aggregation.is_some(),
            self.dynamic_resources,
        ) else {
            if self.serves_builtin_metrics_resource(info.api_group, info.api_version, info.resource)
            {
                // Cold: opt-in built-in `metrics.k8s.io/v1beta1` `nodes` /
                // `pods` (other resources of the group-version are CRDs).
                return Box::pin(self.metrics_resource(
                    info,
                    query_err,
                    req,
                    (flags & DISPATCH_PRE_AUTHORIZED) != 0,
                ))
                .await;
            }
            if self.crds.is_some() {
                // Cold: only requests no built-in serves reach the CRD path.
                return Box::pin(self.cr_route(
                    info,
                    query_err,
                    req,
                    (flags & DISPATCH_PRE_AUTHORIZED) != 0,
                    confirmed_read_index,
                ))
                .await;
            }
            if let Some(reply) = self.try_empty_crd_list(info, query_err.as_ref(), req)? {
                return Ok(reply);
            }
            return Err(self.unserved_resource(info));
        };
        if !route_ok(def, info, self.token_issuer.is_some()) {
            return Err(ApiError::route_not_found());
        }
        // Upstream `requestinfo.go:191-271` + `filters/authorization.go:113-149`:
        // named `GET ?watch=` keeps verb `get`, named `Namespace` requests carry
        // `namespace = <name>`, and selector-bearing verbs forward raw selectors.
        let verb = info.verb;
        // Authorization runs before route-level 405 and before query option
        // decoding, matching upstream `server/config.go:1040` (`WithAuthorization`)
        // and `endpoints/installer.go:529`.
        self.authorize_resource(
            def,
            info,
            verb,
            raw_method,
            req,
            (flags & DISPATCH_PRE_AUTHORIZED) != 0 && query_err.is_none(),
        )?;
        if is_method_not_allowed(def, verb, info) {
            return Err(ApiError::method_not_allowed());
        }
        // Upstream `endpoints/handlers/patch.go:86`: reject unsupported PATCH
        // media types (`415`) before decoding query parameters (`PatchOptions`).
        if verb == Verb::Patch {
            let _ = patch_kind(req.content_type)?;
        }
        if let Some(e) = query_err {
            return Err(ApiError::wire(&e));
        }
        // Reject unsatisfiable `Accept-Encoding` (none of `identity`, `zstd`,
        // or `gzip` acceptable) before running any resource handler so mutating
        // requests (POST/PUT/PATCH/DELETE/DELETE-collection) never commit
        // writes and watches never allocate cursors only to fail negotiation.
        if !req.raw_items && req.method != Method::Options {
            if let Some(resp) = unacceptable_encoding_response(req.accept_encoding, req.accept) {
                return Ok(RestReply::Response(resp));
            }
        }
        let manager = if matches!(verb, Verb::Create | Verb::Update | Verb::Patch) {
            manager_or_user_agent(info.query.field_manager, req.user_agent)
        } else {
            String::new()
        };
        let call = Call {
            info,
            req,
            ns: if def.namespaced { info.namespace } else { "" },
            verb,
            manager,
            confirmed_read_index,
            stream_body: (flags & DISPATCH_STREAM_BODY) != 0
                && matches!(req.method, Method::Get | Method::Head)
                && (raw_method.eq_ignore_ascii_case("GET") || raw_method == "HEAD"),
        };
        let is_api_service_write = def.id == ResourceId::ApiServices
            && !matches!(verb, Verb::Get | Verb::List | Verb::Watch)
            && !request_dry_run(info, req);
        let api_service_guard = if is_api_service_write {
            self.arm_api_service_write()
        } else {
            crate::aggregation::PassGuard::inactive()
        };
        // Inline (no allocation): every built-in request takes this path.
        let out = self.dispatch_kind(def.id, &call).await;
        let crd_write = def.id == ResourceId::CustomResourceDefinitions
            && !matches!(verb, Verb::Get | Verb::List | Verb::Watch)
            && out.is_ok()
            && !request_dry_run(info, req);
        if crd_write {
            // Boxed (cold): the reply is moved, not held across the await.
            return Box::pin(self.after_crd_write(out)).await;
        }
        if is_api_service_write {
            // A collection delete commits each object separately: one that
            // failed (a `409` precondition on the second item, …) may still
            // have deleted the first. Like a success, it — and any `5xx`
            // (possibly committed) — invalidates and republishes routes and
            // the discovery overlay before the reply, so a deleted
            // `APIService` is never left routable. Only a single-object
            // write refused with `4xx` committed nothing.
            let may_have_committed = out.is_ok()
                || verb == Verb::DeleteCollection
                || out.as_ref().is_err_and(|e| e.code() >= 500);
            if may_have_committed {
                // Boxed (cold): routes and the discovery overlay follow at once.
                // `api_service_guard` stays armed across the write and
                // republication so cancelling at any await invalidates routes.
                let res = Box::pin(self.after_api_service_write(out)).await;
                api_service_guard.disarm();
                return res;
            }
            api_service_guard.disarm();
        }
        if matches!(
            def.id,
            ResourceId::FlowSchemas | ResourceId::PriorityLevelConfigurations
        ) && !matches!(verb, Verb::Get | Verb::List | Verb::Watch)
            && out.is_ok()
            && !request_dry_run(info, req)
        {
            // The live APF configuration follows (`with_flowcontrol`).
            self.kick_flowcontrol();
        }
        out
    }

    /// Settles names, Established, the served-type snapshot, discovery /
    /// OpenAPI and finalization before a CRD write's response is returned.
    /// A failed reconcile is recorded ([`Self::crd_reconcile_error`]) and
    /// retried by the next request; the CRD write itself already committed.
    async fn after_crd_write(&self, out: ApiResult<RestReply>) -> ApiResult<RestReply> {
        // On the pipeline's own task: a request timing out meanwhile never
        // cancels it ([`Self::crd_refresh`]).
        self.request_crd_reconcile();
        let _recorded = self.crd_refresh(false).await;
        // CRD group-versions get (or lose) their automanaged APIService.
        self.kick_aggregation();
        out
    }

    /// The `404` of a resource neither built in nor a CRD's.
    #[cold]
    #[inline(never)]
    fn unserved_resource(&self, info: &RequestInfo<'_>) -> ApiError {
        if registry::installs_group_version(
            info.api_group,
            info.api_version,
            self.crds.is_some(),
            self.aggregation.is_some(),
            self.dynamic_resources,
        ) {
            ApiError::route_not_found()
        } else {
            ApiError::page_not_found()
        }
    }

    /// A request for a resource no built-in serves: follow persisted CRD
    /// changes (`503` until the first load succeeded), then serve the
    /// custom resource of the current snapshot.
    async fn cr_route(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        req: &RestRequest<'_>,
        pre_authorized: bool,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<RestReply> {
        self.crd_ready(query_err.is_some() || request_dry_run(info, req))
            .await?;
        let cr = self.crds.as_ref().and_then(|st| {
            st.registry
                .load()
                .resolve(info.api_group, info.api_version, info.resource)
        });
        let Some((crd, ver)) = cr else {
            return Err(self.unserved_resource(info));
        };
        self.cr_resource(
            info,
            query_err,
            req,
            crate::crd::rest::CrRef { crd, ver },
            pre_authorized,
            confirmed_read_index,
        )
        .await
    }

    /// Type-erased per-kind dispatch, awaited inline (no future box per request;
    /// see [`Self::resource_kind_erased`]). Subresources that belong to a small
    /// fixed subset of kinds (`/scale`, pod `binding`/`eviction`, ServiceAccount
    /// `token`) dispatch before erasing so they stay tightly scoped.
    #[allow(clippy::cognitive_complexity)]
    async fn dispatch_kind(&self, id: ResourceId, call: &Call<'_, '_>) -> ApiResult<RestReply> {
        match (call.verb, call.info.subresource) {
            (_, "scale") => {
                crate::with_scale_kind!(
                    id,
                    |K| self.scale_kind::<K>(call).await,
                    _ => Err(ApiError::method_not_allowed())
                )
            }
            (Verb::Create, "binding" | "eviction") if id == ResourceId::Pods => {
                Box::pin(self.pod_subresource(call, call.ns)).await
            }
            (Verb::Create, "token") if id == ResourceId::ServiceAccounts => {
                Box::pin(self.sa_token_reply(call, call.ns)).await
            }
            _ => self.resource_kind_erased(kind_ops(id), call).await,
        }
    }

    async fn scale_kind<K: ApiKind>(&self, c: &Call<'_, '_>) -> ApiResult<RestReply> {
        let ns = scope_ns::<K>(c.ns);
        match c.verb {
            Verb::Get => self.get_scale_reply::<K>(c, ns).await,
            Verb::Update => Box::pin(self.put_scale_reply::<K>(c, ns)).await,
            Verb::Patch => Box::pin(self.patch_scale_reply::<K>(c, ns)).await,
            _ => Err(ApiError::method_not_allowed()),
        }
    }

    async fn resource_kind_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
    ) -> ApiResult<RestReply> {
        let ns = scope_ns_def(ops.def, c.ns);
        let reply = match (c.verb, c.info.subresource) {
            (Verb::Get, "" | "status" | "approval" | "ephemeralcontainers" | "resize") => {
                self.get_reply_erased(ops, c, ns).await
            }
            (Verb::List, "") => self.list_reply_erased(ops, c, ns).await,
            (Verb::Watch, "") => self.watch_reply_erased(ops, c, ns).await,
            (Verb::Create, "") => Box::pin(self.create_reply_erased(ops, c, ns)).await,
            (
                Verb::Update,
                "" | "status" | "finalize" | "approval" | "ephemeralcontainers" | "resize",
            ) => Box::pin(self.update_reply_erased(ops, c, ns)).await,
            (Verb::Patch, "" | "status" | "approval" | "ephemeralcontainers" | "resize") => {
                self.patch_reply_erased(ops, c, ns).await
            }
            (Verb::Delete, "") => Box::pin(self.delete_reply_erased(ops, c, ns)).await,
            (Verb::DeleteCollection, "") => {
                Box::pin(self.delete_collection_reply_erased(ops, c, ns)).await
            }
            (_, _) => Err(ApiError::method_not_allowed()),
        };
        match crate::with_kind!(ops.def.id, |K| K::DEPRECATION_WARNING) {
            Some(w) => with_warnings(reply, vec![w.to_owned()]),
            None => reply,
        }
    }

    pub(crate) async fn read_barrier_with_confirmed(
        &self,
        rv: &str,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<()> {
        if rv.is_empty() && confirmed_read_index.is_some_and(|r| self.store.current_revision() >= r)
        {
            return Ok(());
        }
        self.read_barrier(rv).await
    }

    async fn get_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Get)?;
        Self::validate_table_opts(c, n)?;
        crate::pipeline::check_item_scope_def(ops.def, ns)?;
        self.read_barrier_with_confirmed(c.q().resource_version, c.confirmed_read_index)
            .await?;
        if crate::raw_proto::can_raw_proto_get(ops, n, c.pretty(n)) {
            return self.get_reply_raw_proto(ops, c, n, ns).await;
        }
        let (_, mut o) = self.fetch_obj_erased(ops, ns, c.name()).await?;
        o.stamp_type_meta();
        self.object_reply_erased(ops, c, n, 200, &*o, Vec::new())
    }

    async fn get_scale_reply<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Get)?;
        Self::validate_table_opts(c, n)?;
        let s = self.get_scale::<K>(ns, c.name()).await?;
        self.scale_object_reply(c, n, 200, &s)
    }

    pub(crate) fn scale_object_reply(
        &self,
        c: &Call<'_, '_>,
        n: Negotiated,
        code: u16,
        s: &rk_api_autoscaling::Scale,
    ) -> ApiResult<RestReply> {
        let pretty = c.pretty(n);
        let body = match n.target {
            Target::Object => encode_msg(s, n.format, pretty)?,
            Target::Table => {
                let opts = self.table_opts(c, n)?;
                let t = crate::table::scale(s, &opts).map_err(|e| ApiError::wire(&e))?;
                encode_msg(&t, n.format, pretty)?
            }
            Target::PartialObjectMetadata => {
                let mut out = Vec::new();
                let r = if n.format == WireFormat::Protobuf {
                    rk_wire::encode_partial_protobuf(s, n.meta_version, &mut out)
                } else {
                    rk_wire::encode_partial_json(s, n.meta_version, &mut out)
                };
                r.map_err(|e| ApiError::wire(&e))?;
                finish_partial_bytes(n.format, out)?
            }
            Target::PartialObjectMetadataList => {
                return Err(ApiError::not_acceptable(
                    "you requested PartialObjectMetadataList, but the requested object is not a list (*autoscaling.Scale)",
                ));
            }
        };
        Ok(RestReply::Response(RestResponse {
            code,
            content_type: n.content_type(),
            body,
            resource_version: s.metadata.resource_version.clone(),
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        }))
    }

    async fn put_scale_reply<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_write_options("UpdateOptions", c.q().field_manager)?;
        let (scale, warnings) = decode_body::<rk_api_autoscaling::Scale>(c.req, c.q())?;
        let out = self
            .update_scale_put::<K>(ns, c.name(), &scale, &c.write_opts())
            .await?;
        with_warnings(message_reply(n, c.pretty(n), 200, &out), warnings)
    }

    /// PATCH `/scale` (JSON / merge / strategic over `autoscaling/v1.Scale`,
    /// or a server-side apply of a `Scale` configuration).
    async fn patch_scale_reply<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        let kind = patch_kind(c.req.content_type)?;
        check_patch_options(kind.is_none(), c.q().field_manager, c.q().force())?;
        let (out, warnings) = match kind {
            None => self.apply_scale_patch::<K>(c, ns).await?,
            Some(kind) => self.merge_scale_patch::<K>(c, ns, kind).await?,
        };
        with_warnings(message_reply(n, c.pretty(n), 200, &out), warnings)
    }

    /// Server-side apply of a `Scale` configuration.
    async fn apply_scale_patch<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<(rk_api_autoscaling::Scale, Vec<String>)> {
        let mut w = c.write_opts();
        w.tracking = Tracking::Applied;
        let req = ApplyRequest {
            body: c.req.body,
            manager: c.q().field_manager,
            force: c.q().force() == Some(true),
            validation: c.q().field_validation,
            sub: "scale",
            now: self.now(),
        };
        self.apply_scale::<K>(ns, c.name(), &req, &w).await
    }

    /// JSON / merge / strategic PATCH over `autoscaling/v1.Scale`.
    async fn merge_scale_patch<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
        kind: PatchKind,
    ) -> ApiResult<(rk_api_autoscaling::Scale, Vec<String>)> {
        validate_json_patch_syntax(c.req.body)?;
        let fv = c.q().field_validation;
        let opts = DecodeOptions::with_validation(fv);
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, obj) = self.fetch_obj::<K>(ns, c.name()).await?;
            let read_rev = entry.mod_rev;
            let cur = crate::subresource::scale_of(&obj)?;
            let cur_json = encode_msg(&cur, WireFormat::Json, false)?;
            let (raw, mut warnings) =
                patch::apply::<rk_api_autoscaling::Scale>(kind, &cur_json, c.req.body, fv)?;
            let mut scale: rk_api_autoscaling::Scale = decode_patched_typed(
                kind,
                &raw,
                c.req.body,
                &opts,
                &mut warnings,
                |s: &mut rk_api_autoscaling::Scale| &mut s.type_meta,
                ("autoscaling/v1", "Scale"),
                MissingApiVersionPolicy::Reject,
            )?;
            let patched_rv = scale.metadata.resource_version.as_str();
            if !patched_rv.is_empty() {
                check_apply_rv(qr::<K>(), c.name(), Some(patched_rv), read_rev)?;
            }
            // Always pin the store CAS write to the exact revision the patch saw.
            scale.metadata.resource_version = rv_string(read_rev);
            match self
                .update_scale_patch::<K>(ns, c.name(), &scale, &c.write_opts())
                .await
            {
                Err(e) if e.code() == 409 && e.is_storage_race() => {}
                Err(e) => return Err(e),
                Ok(out) => return Ok((out, warnings)),
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// Validates negotiated `Table` query options (e.g. `includeObject`)
    /// **before** any storage read or write occurs, so invalid `Table` query
    /// parameters never mutate storage.
    pub(crate) fn validate_table_opts(c: &Call<'_, '_>, n: Negotiated) -> ApiResult<()> {
        if n.target == Target::Table {
            c.q()
                .table_include_object()
                .map_err(|e| ApiError::wire(&e))?;
        }
        Ok(())
    }

    fn table_opts(&self, c: &Call<'_, '_>, n: Negotiated) -> ApiResult<TableOptions> {
        let include_object = if n.target == Target::Table {
            c.q()
                .table_include_object()
                .map_err(|e| ApiError::wire(&e))?
        } else {
            c.q().include_object
        };
        Ok(TableOptions {
            include_object,
            meta_version: n.meta_version,
            no_headers: false,
            now_unix: self.now().unix_seconds(),
        })
    }

    pub(crate) fn object_reply_erased(
        &self,
        ops: &KindOps,
        c: &Call<'_, '_>,
        n: Negotiated,
        code: u16,
        obj: &dyn DynApiObj,
        warnings: Vec<String>,
    ) -> ApiResult<RestReply> {
        let pretty = c.pretty(n);
        let body = match n.target {
            Target::Object => encode_erased_msg(obj, n.format, pretty)?,
            Target::Table => {
                let opts = self.table_opts(c, n)?;
                let t = obj.table_one(&opts).map_err(|e| ApiError::wire(&e))?;
                encode_msg(&t, n.format, pretty)?
            }
            Target::PartialObjectMetadata => finish_partial_bytes(
                n.format,
                encode_partial_object_erased(obj, n.format, n.meta_version)?,
            )?,
            Target::PartialObjectMetadataList => {
                return Err(ApiError::not_acceptable(format!(
                    "you requested PartialObjectMetadataList, but the requested object is not a list (*{}.{})",
                    ops.def.go_pkg(),
                    ops.def.kind,
                )));
            }
        };
        Ok(RestReply::Response(RestResponse {
            code,
            content_type: n.content_type(),
            body,
            shared_body: None,
            warnings,
            resource_version: obj.meta().resource_version.clone(),
            is_status: false,
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
        }))
    }

    fn items_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        n: Negotiated,
        meta: ListMeta,
        items: ErasedVec,
    ) -> ApiResult<RestReply> {
        if c.req.raw_items {
            let raw = items.encode_raw_items(n.format)?;
            return Ok(RestReply::List(RawList {
                format: n.format,
                meta,
                items: raw,
            }));
        }
        let pretty = c.pretty(n);
        let (meta, items) = if c.stream_body && !pretty {
            match crate::list_stream::try_stream_items(
                ops,
                meta,
                items,
                n,
                c.req.accept_encoding,
                c.req.accept,
                c.req.method == Method::Head,
            )? {
                crate::list_stream::StreamOrFallback::Reply(r) => return Ok(r),
                crate::list_stream::StreamOrFallback::Fallback(v) => v,
            }
        } else {
            (meta, items)
        };
        let large_enc = crate::httpcache::negotiate_encoding(
            c.req.accept_encoding,
            crate::httpcache::GZIP_MIN_BYTES,
            true,
        );
        if !pretty
            && items.len() > 64
            && matches!(n.format, WireFormat::Json | WireFormat::Protobuf)
            && matches!(n.target, Target::Object | Target::PartialObjectMetadataList)
            && matches!(
                large_enc,
                Some(
                    crate::httpcache::ContentEncoding::Gzip
                        | crate::httpcache::ContentEncoding::Zstd
                )
            )
        {
            let can_identity =
                crate::httpcache::encoding_qualities(c.req.accept_encoding).identity > 0.0;
            let target_enc = large_enc.unwrap_or(crate::httpcache::ContentEncoding::Gzip);
            let streamed = if n.format == WireFormat::Json {
                stream_json_list_compressed_erased(ops, &meta, &items, n, target_enc, can_identity)?
            } else {
                stream_protobuf_list_compressed_erased(
                    ops,
                    &meta,
                    &items,
                    n,
                    target_enc,
                    can_identity,
                )?
            };
            if let Some((body, encoded)) = streamed {
                let mut headers = Vec::with_capacity(3);
                headers.push(("Cache-Control", "no-cache, private".to_owned()));
                if let Some(ce) = encoded.header_value() {
                    headers.push(("Content-Encoding", ce.to_owned()));
                    headers.push(("Vary", "Accept-Encoding".to_owned()));
                }
                return Ok(RestReply::Response(RestResponse {
                    code: 200,
                    content_type: n.content_type(),
                    body,
                    headers,
                    ..RestResponse::default()
                }));
            }
        }
        let count = items.len();
        let body = match n.target {
            Target::Object => items.encode_list(meta, n.format, pretty)?,
            Target::Table => {
                let opts = self.table_opts(c, n)?;
                let t = items
                    .encode_table(&meta, &opts)
                    .map_err(|e| ApiError::wire(&e))?;
                encode_list_msg(&t, count, n.format, pretty)?
            }
            Target::PartialObjectMetadata => {
                return Err(ApiError::not_acceptable(format!(
                    "you requested PartialObjectMetadata, but the requested object is a list (*{}.{})",
                    ops.def.go_pkg(),
                    ops.def.list_kind,
                )));
            }
            Target::PartialObjectMetadataList => finish_partial_bytes(
                n.format,
                items.encode_partial_list(meta, n.format, n.meta_version)?,
            )?,
        };
        Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            body,
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        }))
    }

    fn partial_metas_reply(
        &self,
        c: &Call<'_, '_>,
        n: Negotiated,
        meta: ListMeta,
        metas: Vec<rk_api_meta::ObjectMeta>,
    ) -> ApiResult<RestReply> {
        let pretty = c.pretty(n);
        let (meta, metas) = if c.stream_body && !pretty {
            match crate::list_stream::try_stream_partial_metas(
                meta,
                metas,
                n,
                c.req.accept_encoding,
                c.req.accept,
                c.req.method == Method::Head,
            )? {
                crate::list_stream::StreamOrFallback::Reply(r) => return Ok(r),
                crate::list_stream::StreamOrFallback::Fallback(v) => v,
            }
        } else {
            (meta, metas)
        };
        let large_enc = crate::httpcache::negotiate_encoding(
            c.req.accept_encoding,
            crate::httpcache::GZIP_MIN_BYTES,
            true,
        );
        if !pretty
            && metas.len() > 64
            && matches!(n.format, WireFormat::Json | WireFormat::Protobuf)
            && matches!(
                large_enc,
                Some(
                    crate::httpcache::ContentEncoding::Gzip
                        | crate::httpcache::ContentEncoding::Zstd
                )
            )
        {
            let can_identity =
                crate::httpcache::encoding_qualities(c.req.accept_encoding).identity > 0.0;
            let target_enc = large_enc.unwrap_or(crate::httpcache::ContentEncoding::Gzip);
            let streamed = if n.format == WireFormat::Json {
                stream_json_partial_metas_compressed(
                    &meta,
                    &metas,
                    n.meta_version,
                    target_enc,
                    can_identity,
                )?
            } else {
                stream_protobuf_partial_metas_compressed(
                    &meta,
                    &metas,
                    n.meta_version,
                    target_enc,
                    can_identity,
                )?
            };
            if let Some((body, encoded)) = streamed {
                let mut headers = Vec::with_capacity(3);
                headers.push(("Cache-Control", "no-cache, private".to_owned()));
                if let Some(ce) = encoded.header_value() {
                    headers.push(("Content-Encoding", ce.to_owned()));
                    headers.push(("Vary", "Accept-Encoding".to_owned()));
                }
                return Ok(RestReply::Response(RestResponse {
                    code: 200,
                    content_type: n.content_type(),
                    body,
                    headers,
                    ..RestResponse::default()
                }));
            }
        }
        let ver = n.meta_version.api_version();
        let items = (!metas.is_empty()).then(|| {
            metas
                .into_iter()
                .map(|metadata| rk_api_meta::PartialObjectMetadata {
                    type_meta: TypeMeta::new(ver, "PartialObjectMetadata"),
                    metadata,
                })
                .collect()
        });
        let list = rk_api_meta::PartialObjectMetadataList {
            type_meta: TypeMeta::new(ver, "PartialObjectMetadataList"),
            metadata: meta,
            items,
        };
        let body = encode_partial_list(&list, n.format, n.meta_version)?;
        Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            body,
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        }))
    }

    async fn list_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::List)?;
        Self::validate_table_opts(c, n)?;
        let lp = list_params(c.q());
        if crate::raw_proto::can_raw_proto_list(ops, n, c.pretty(n), c.req.raw_items, &lp) {
            if let Some(reply) = self.try_list_raw_proto(ops, c, n, ns, &lp).await? {
                return Ok(reply);
            }
        }
        if n.target == Target::PartialObjectMetadataList && !c.req.raw_items {
            let (meta, metas) = self
                .list_metadata_erased_with_confirmed(ops, ns, &lp, c.confirmed_read_index)
                .await?;
            return self.partial_metas_reply(c, n, meta, metas);
        }
        let (meta, items) = self
            .list_erased_with_confirmed(ops, ns, &lp, c.confirmed_read_index)
            .await?;
        self.items_reply_erased(ops, c, n, meta, items)
    }

    async fn watch_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Watch)?;
        let q = c.q();
        validate_watch(q)?;
        let field_selector = named_watch_selector(c.name(), q)?;
        let p = WatchParams {
            label_selector: q.label_selector.to_owned(),
            field_selector,
            shard_selector: q.shard_selector.to_owned(),
            resource_version: q.resource_version.to_owned(),
            send_initial_events: q.send_initial_events(),
            allow_bookmarks: q.allow_watch_bookmarks(),
        };
        let table = self.table_opts(c, n)?;
        check_cluster_scope_def(ops.def, ns)?;
        if ApiError::has_dot_segment(ns) {
            ApiError::validate_storage_key(&ops.def.collection_prefix(ns))?;
        }
        let linear_rev = if crate::watch::watch_needs_read_index(&p) {
            if let Some(rev) = c
                .confirmed_read_index
                .filter(|&r| self.store.current_revision() >= r)
            {
                Some(self.store.current_revision().max(rev))
            } else {
                Some(
                    self.store
                        .read_index()
                        .await
                        .map_err(|e| ApiError::store(ops.qr(), "", &e))?,
                )
            }
        } else {
            None
        };
        let stream: Box<dyn RestWatch> = crate::with_kind!(ops.def.id, |K| {
            let inner = self.watch_with_min_rev::<K>(ns, &p, linear_rev)?;
            Box::new(ErasedWatch {
                inner,
                format: n.format,
                target: n.target,
                table,
                clock: Arc::clone(&self.clock),
                cache: Arc::clone(&self.watch_cache),
            }) as Box<dyn RestWatch>
        });
        let jitter = u64::from_le_bytes(self.random_bytes());
        let timeout = Some(watch_timeout(q.timeout_seconds(), jitter));
        Ok(RestReply::Watch(WatchResponse {
            content_type: n.content_type(),
            format: n.format,
            stream,
            timeout,
            warnings: Vec::new(),
        }))
    }

    async fn create_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        check_write_options("CreateOptions", c.q().field_manager)?;
        let (mut obj, mut warnings) = decode_object_erased(ops, c.req, c.q())?;
        check_type_meta(obj.type_meta_mut(), ops.def)?;
        let (out, strategy_warnings) = self
            .create_with_warnings_erased(ops, ns, obj, &c.write_opts())
            .await?;
        warnings.extend(strategy_warnings);
        self.object_reply_erased(ops, c, n, 201, &*out, warnings)
    }

    async fn pod_subresource(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_write_options("CreateOptions", c.q().field_manager)?;
        let w = c.write_opts();
        let (rv, warnings) = if c.info.subresource == "binding" {
            let (b, warnings) = decode_body::<Binding>(c.req, c.q())?;
            (self.bind(ns, c.name(), &b, &w).await?, warnings)
        } else {
            let (e, warnings) = decode_body::<Eviction>(c.req, c.q())?;
            let rv = Box::pin(self.evict(ns, c.name(), &e, &w)).await?;
            (rv, warnings)
        };
        with_warnings(
            status_reply(n, c.pretty(n), 201, &created_status(rv)),
            warnings,
        )
    }

    async fn sa_token_reply(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_write_options("CreateOptions", c.q().field_manager)?;
        let (tr, mut warnings) = decode_body::<rk_api_authentication::TokenRequest>(c.req, c.q())?;
        let (out, clamp_warnings) = self
            .create_sa_token_request(ns, c.name(), tr, &c.write_opts())
            .await?;
        warnings.extend(clamp_warnings);
        with_warnings(message_reply(n, c.pretty(n), 201, &out), warnings)
    }

    async fn update_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        check_write_options("UpdateOptions", c.q().field_manager)?;
        let (mut obj, mut warnings) = decode_object_erased(ops, c.req, c.q())?;
        check_type_meta(obj.type_meta_mut(), ops.def)?;
        let mode = match c.info.subresource {
            "status" => UpdateMode::Status,
            "finalize" => UpdateMode::Finalize,
            "approval" => UpdateMode::Approval,
            "ephemeralcontainers" => UpdateMode::EphemeralContainers,
            "resize" => UpdateMode::Resize,
            _ => UpdateMode::Main,
        };
        let (out, created, strategy_warnings) = self
            .update_put_with_warnings_erased(ops, ns, c.name(), obj, mode, &c.write_opts())
            .await?;
        warnings.extend(strategy_warnings);
        self.object_reply_erased(ops, c, n, if created { 201 } else { 200 }, &*out, warnings)
    }

    async fn patch_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        let kind = patch_kind(c.req.content_type)?;
        check_patch_options(kind.is_none(), c.q().field_manager, c.q().force())?;
        let mode = match c.info.subresource {
            "status" => UpdateMode::Status,
            "approval" => UpdateMode::Approval,
            "ephemeralcontainers" => UpdateMode::EphemeralContainers,
            "resize" => UpdateMode::Resize,
            _ => UpdateMode::Main,
        };
        match kind {
            Some(kind) => Box::pin(self.merge_patch_reply_erased(ops, c, ns, n, kind, mode)).await,
            None => Box::pin(self.apply_reply_erased(ops, c, ns, n, mode)).await,
        }
    }

    async fn merge_patch_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
        n: Negotiated,
        kind: PatchKind,
        mode: UpdateMode,
    ) -> ApiResult<RestReply> {
        // Upstream `endpoints/handlers/patch.go`: validate patch JSON syntax
        // before fetching the object so a malformed PATCH on a missing object
        // returns `400 Bad Request` rather than `404 NotFound` (`V3-malformed-patch`).
        validate_json_patch_syntax(c.req.body)?;
        let fv = c.q().field_validation;
        let opts = DecodeOptions::with_validation(fv);
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, mut cur) = self.fetch_obj_erased(ops, ns, c.name()).await?;
            cur.stamp_type_meta();
            let read_rev = entry.mod_rev;
            let cur_doc = with_stage_json_erased(&*cur, |cur_json| {
                crate::ssa::parse_dyndoc_with_scratch(cur_json).map_err(|e| {
                    ApiError::internal(format!("failed to decode current object: {e}"))
                })
            })?;
            let (patched_doc, mut warnings) =
                patch::apply_doc_only_by_id(ops.msg_id, kind, &cur_doc, c.req.body, fv)?;
            let warnings_before_decode = warnings.len();
            let mut new = with_stage_buf(|raw| {
                raw.reserve(c.req.body.len().saturating_add(256));
                patched_doc.encode_canonical(raw);
                decode_patched_kind_erased(ops, kind, raw, c.req.body, &opts, &mut warnings)
            })?;
            let decode_had_warnings = warnings.len() > warnings_before_decode;
            new.apply_defaults();
            if let Err(e) = new.check_incoming() {
                return Err(match kind {
                    PatchKind::Json | PatchKind::Merge => patch_decode_invalid(c.req.body, e),
                    PatchKind::Strategic => ApiError::unknown_internal(e),
                });
            }
            mark_managed_fields_reset_doc_erased(&mut *new, &patched_doc);
            let patched_rv = new.meta().resource_version.as_str();
            let pinned = check_apply_rv(ops.qr(), c.name(), Some(patched_rv), read_rev)?;
            if !pinned && !ops.def.unconditional_update {
                return Err(unconditional_update_invalid_def(ops.def, c.name()));
            }
            new.meta_mut().resource_version = rv_string(read_rev);
            let reusable_new_doc = can_reuse_patched_doc(
                ops,
                kind,
                mode,
                fv,
                decode_had_warnings,
                c.req.body,
                &patched_doc,
            )
            .then_some(&patched_doc);
            match self
                .update_with_warnings_live_erased(
                    ops,
                    ns,
                    c.name(),
                    new,
                    mode,
                    &c.write_opts(),
                    Some(crate::pipeline::PatchDocs {
                        live: &cur_doc,
                        new: reusable_new_doc,
                        rev: read_rev,
                    }),
                )
                .await
            {
                Err(e) if e.code() == 409 && e.is_storage_race() => {}
                Err(e) => return Err(e),
                Ok((out, _, strategy_warnings)) => {
                    warnings.extend(strategy_warnings);
                    return self.object_reply_erased(ops, c, n, 200, &*out, warnings);
                }
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    async fn apply_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
        n: Negotiated,
        mode: UpdateMode,
    ) -> ApiResult<RestReply> {
        let mut w = c.write_opts();
        w.tracking = Tracking::Applied;
        let mut req = ApplyRequest {
            body: c.req.body,
            manager: c.q().field_manager,
            force: c.q().force() == Some(true),
            validation: c.q().field_validation,
            sub: mode.subresource(),
            now: self.now(),
        };
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            req.now = self.now();
            if let ApplyRound::Done(out, warnings, code) =
                Box::pin(self.apply_once_erased(ops, c, ns, mode, &req, &w)).await?
            {
                return self.object_reply_erased(ops, c, n, code, &*out, warnings);
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    async fn apply_once_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
        mode: UpdateMode,
        req: &ApplyRequest<'_>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<ApplyRound<ErasedObj>> {
        let live = match self.fetch_obj_erased(ops, ns, c.name()).await {
            Ok((entry, mut cur)) => {
                cur.stamp_type_meta();
                Some((entry, cur))
            }
            Err(e) if e.code() == 404 && mode == UpdateMode::Main => None,
            Err(e) => return Err(e),
        };
        let out = crate::ssa::apply_erased(ops, live.as_ref().map(|(_, cur)| &**cur), req)?;
        let (mut new, mut warnings) = (out.obj, out.warnings);
        if let Err(e) = new.check_incoming() {
            let gvk = format!("{}, Kind={}", ops.def.api_version(), ops.def.kind);
            let scope = if new.meta().namespace.is_empty() {
                ""
            } else {
                ns
            };
            return Err(ApiError::unknown_internal(format!(
                "failed to convert to unversioned ({scope}/{}; {gvk}): {e}",
                c.name()
            )));
        }
        let Some((entry, _)) = live else {
            check_create_uid(ops.qr(), c.name(), &new.meta().uid)?;
            let new = self
                .apply_create_prepare_erased(ops, ns, c.name(), new, w)
                .await?;
            return match self
                .create_named_with_warnings_erased(ops, ns, c.name(), new, w)
                .await
            {
                Ok((o, strategy_warnings)) => {
                    warnings.extend(strategy_warnings);
                    Ok(ApplyRound::Done(o, warnings, 201))
                }
                Err(e) if e.is_storage_race() => Ok(ApplyRound::Retry),
                Err(e) => Err(e),
            };
        };
        let read_rv = rv_string(entry.mod_rev);
        let pinned = check_apply_rv(ops.qr(), c.name(), out.pinned.as_deref(), entry.mod_rev)?;
        if out.pinned.is_some() && !pinned && !ops.def.unconditional_update {
            return Err(unconditional_update_invalid_def(ops.def, c.name()));
        }
        new.meta_mut().resource_version = read_rv;
        match self
            .update_with_warnings_erased(ops, ns, c.name(), new, mode, w)
            .await
        {
            Ok((o, _, strategy_warnings)) => {
                warnings.extend(strategy_warnings);
                Ok(ApplyRound::Done(o, warnings, 200))
            }
            Err(e) if !pinned && e.is_storage_race() => Ok(ApplyRound::Retry),
            Err(e) => Err(e),
        }
    }

    async fn apply_create_prepare_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        mut new: ErasedObj,
        w: &WriteOpts<'_>,
    ) -> ApiResult<ErasedObj> {
        if new.meta().name != name {
            return Err(ApiError::bad_request(format!(
                "the name of the object ({}) does not match the name on the URL ({name})",
                new.meta().name
            )));
        }
        self.authorize_create_on_update_def(ops.def, ns, name, "", w.identity)
            .await?;
        new.meta_mut().resource_version.clear();
        Ok(new)
    }

    async fn delete_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        let opts = delete_options(c.req, c.q())?;
        let mut w = WriteOpts::new(c.req.identity, !opts.dry_run.is_empty());
        w.options = ClientOptions::Delete(&opts);
        match self
            .delete_with_erased(ops, ns, c.name(), &opts, &w, true)
            .await?
        {
            DeleteOutcome::Deleted(o) if !ops.def.return_deleted => status_reply(
                n,
                c.pretty(n),
                200,
                &deleted_status(ops.def.group, ops.def.resource, o.meta()),
            ),
            DeleteOutcome::Deleted(o) | DeleteOutcome::Unfilled(o) => {
                self.object_reply_erased(ops, c, n, 200, &*o, Vec::new())
            }
            DeleteOutcome::Pending(o) => {
                let code = if opts.orphan_dependents == Some(false) {
                    202
                } else {
                    200
                };
                self.object_reply_erased(ops, c, n, code, &*o, Vec::new())
            }
        }
    }

    async fn delete_collection_reply_erased(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::List)?;
        Self::validate_table_opts(c, n)?;
        let list = list_params(c.q());
        validate_list_params(&list)?;
        let opts = delete_options(c.req, c.q())?;
        let mut w = WriteOpts::new(c.req.identity, !opts.dry_run.is_empty());
        w.options = ClientOptions::DeleteCollection(&opts);
        let (meta, mut items) = self
            .delete_collection_erased(ops, ns, &list, &opts, &w)
            .await?;
        items.clear_type_meta_all();
        self.items_reply_erased(ops, c, n, meta, items)
    }
}

pub use rk_apiserver_openapi::{PATCH_MEDIA_TYPES, SERVER_SIDE_APPLY};

fn vary_has_accept_encoding(resp: &RestResponse) -> bool {
    resp.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("Vary")
            && v.split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("Accept-Encoding"))
    })
}

fn ensure_vary_accept_encoding(resp: &mut RestResponse) {
    if let Some((_, vary)) = resp
        .headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("Vary"))
    {
        if !vary
            .split(',')
            .any(|v| v.trim().eq_ignore_ascii_case("Accept-Encoding"))
        {
            if !vary.is_empty() {
                vary.push_str(", ");
            }
            vary.push_str("Accept-Encoding");
        }
    } else {
        resp.headers.push(("Vary", "Accept-Encoding".to_owned()));
    }
}

#[cold]
#[inline(never)]
pub(crate) fn not_acceptable_encoding(accept: &str) -> RestResponse {
    let mut r = error_response(
        accept,
        &ApiError::from_status(Status::failure(
            406,
            "NotAcceptable",
            "none of the requested content-codings are supported",
        )),
    );
    ensure_vary_accept_encoding(&mut r);
    r
}

fn unacceptable_encoding_response(accept_encoding: &str, accept: &str) -> Option<RestResponse> {
    crate::httpcache::negotiate_encoding(accept_encoding, 0, true)
        .is_none()
        .then(|| not_acceptable_encoding(accept))
}

thread_local! {
    /// Reusable per-thread zstd streaming encoder for compressed LIST bodies
    /// (avoids allocating a fresh `~128 KiB` `ZSTD_CCtx` per large LIST).
    static ZSTD_LIST_ENCODER: core::cell::Cell<Option<zstd::stream::raw::Encoder<'static>>> =
        const { core::cell::Cell::new(None) };
}

pub(crate) struct ReusableZstdSink {
    enc: Option<zstd::stream::raw::Encoder<'static>>,
    out: Vec<u8>,
}

impl ReusableZstdSink {
    fn new() -> ApiResult<Self> {
        use zstd::stream::raw::Operation as _;
        let mut enc = match ZSTD_LIST_ENCODER.with(core::cell::Cell::take) {
            Some(mut e) => {
                if e.reinit().is_ok() {
                    e
                } else {
                    zstd::stream::raw::Encoder::new(crate::httpcache::ZSTD_LEVEL)
                        .map_err(|err| ApiError::internal(format!("zstd list init: {err}")))?
                }
            }
            None => zstd::stream::raw::Encoder::new(crate::httpcache::ZSTD_LEVEL)
                .map_err(|err| ApiError::internal(format!("zstd list init: {err}")))?,
        };
        enc.set_pledged_src_size(None)
            .map_err(|err| ApiError::internal(format!("zstd list init: {err}")))?;
        Ok(Self {
            enc: Some(enc),
            out: Vec::with_capacity(32 * 1024),
        })
    }

    fn write(&mut self, bytes: &[u8]) -> ApiResult<()> {
        use zstd::stream::raw::{InBuffer, Operation as _, OutBuffer};
        let Some(enc) = self.enc.as_mut() else {
            return Err(ApiError::internal("zstd list encoder missing"));
        };
        let mut input = InBuffer::around(bytes);
        while input.pos < bytes.len() {
            if self.out.len() == self.out.capacity() {
                self.out.reserve(16 * 1024);
            }
            let pos = self.out.len();
            let mut obuf = OutBuffer::around_pos(&mut self.out, pos);
            enc.run(&mut input, &mut obuf)
                .map_err(|e| ApiError::internal(format!("zstd list: {e}")))?;
        }
        Ok(())
    }

    fn finish(mut self) -> ApiResult<Vec<u8>> {
        use zstd::stream::raw::{Operation as _, OutBuffer};
        let Some(mut enc) = self.enc.take() else {
            return Err(ApiError::internal("zstd list encoder missing"));
        };
        loop {
            if self.out.len() == self.out.capacity() {
                self.out.reserve(4096);
            }
            let pos = self.out.len();
            let mut obuf = OutBuffer::around_pos(&mut self.out, pos);
            let rem = enc
                .finish(&mut obuf, true)
                .map_err(|e| ApiError::internal(format!("zstd list finish: {e}")))?;
            if rem == 0 {
                break;
            }
        }
        let out = core::mem::take(&mut self.out);
        ZSTD_LIST_ENCODER.with(|cell| {
            let prev = cell.take();
            cell.set(prev.or(Some(enc)));
        });
        Ok(out)
    }
}

impl Drop for ReusableZstdSink {
    fn drop(&mut self) {
        if let Some(enc) = self.enc.take() {
            ZSTD_LIST_ENCODER.with(|cell| {
                let prev = cell.take();
                cell.set(prev.or(Some(enc)));
            });
        }
    }
}

/// Threshold-buffered streaming compression sink for large JSON/Protobuf LIST
/// responses: buffers up to the negotiated coding threshold (`ZSTD_MIN_BYTES`
/// or `GZIP_MIN_BYTES`) when identity is acceptable, and switches transparently
/// to a streaming compressor once the threshold is crossed (or immediately
/// when `!can_identity`) so a multi-MB LIST never materializes a giant
/// uncompressed `Vec<u8>`.
pub(crate) enum ListCompressSink {
    Plain {
        buf: Vec<u8>,
        target: crate::httpcache::ContentEncoding,
        threshold: usize,
    },
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Zstd(ReusableZstdSink),
}

impl ListCompressSink {
    pub(crate) fn new(
        target: crate::httpcache::ContentEncoding,
        can_identity: bool,
    ) -> ApiResult<Self> {
        let threshold = match target {
            crate::httpcache::ContentEncoding::Zstd => crate::httpcache::ZSTD_MIN_BYTES,
            crate::httpcache::ContentEncoding::Gzip => crate::httpcache::GZIP_MIN_BYTES,
            crate::httpcache::ContentEncoding::Identity => usize::MAX,
        };
        if can_identity || target == crate::httpcache::ContentEncoding::Identity {
            return Ok(Self::Plain {
                buf: Vec::with_capacity(16 * 1024),
                target,
                threshold,
            });
        }
        Self::start_compressed(target)
    }

    fn start_compressed(target: crate::httpcache::ContentEncoding) -> ApiResult<Self> {
        match target {
            crate::httpcache::ContentEncoding::Gzip => {
                Ok(Self::Gzip(flate2::write::GzEncoder::new(
                    Vec::with_capacity(32 * 1024),
                    flate2::Compression::fast(),
                )))
            }
            crate::httpcache::ContentEncoding::Zstd => Ok(Self::Zstd(ReusableZstdSink::new()?)),
            crate::httpcache::ContentEncoding::Identity => Ok(Self::Plain {
                buf: Vec::with_capacity(16 * 1024),
                target,
                threshold: usize::MAX,
            }),
        }
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> ApiResult<()> {
        match self {
            Self::Plain {
                buf,
                target,
                threshold,
            } => {
                if buf.len().saturating_add(bytes.len()) >= *threshold {
                    let prefix = core::mem::take(buf);
                    let mut next = Self::start_compressed(*target)?;
                    next.write(&prefix)?;
                    next.write(bytes)?;
                    *self = next;
                } else {
                    buf.extend_from_slice(bytes);
                }
            }
            Self::Gzip(gz) => {
                gz.write_all(bytes)
                    .map_err(|e| ApiError::internal(format!("gzip list: {e}")))?;
            }
            Self::Zstd(zs) => {
                zs.write(bytes)?;
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> ApiResult<(Vec<u8>, crate::httpcache::ContentEncoding)> {
        match self {
            Self::Plain { buf, .. } => Ok((buf, crate::httpcache::ContentEncoding::Identity)),
            Self::Gzip(gz) => gz
                .finish()
                .map(|b| (b, crate::httpcache::ContentEncoding::Gzip))
                .map_err(|e| ApiError::internal(format!("gzip list finish: {e}"))),
            Self::Zstd(zs) => zs
                .finish()
                .map(|b| (b, crate::httpcache::ContentEncoding::Zstd)),
        }
    }
}

#[cfg(test)]
fn stream_json_list_compressed<K: ApiKind>(
    meta: &ListMeta,
    items: &[K],
    n: Negotiated,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    let erased = ErasedVec::from_typed(items.to_vec());
    stream_json_list_compressed_erased(
        crate::erased::kind_ops_of::<K>(),
        meta,
        &erased,
        n,
        target_enc,
        can_identity,
    )
}

fn stream_json_list_compressed_erased(
    ops: &KindOps,
    meta: &ListMeta,
    items: &ErasedVec,
    n: Negotiated,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    let (prefix_bytes, suffix_bytes): (Vec<u8>, &[u8]) = match n.target {
        Target::Object => {
            let hdr = (ops.encode_empty_list)(meta.clone(), WireFormat::Json)?;
            if let Some(p) = hdr.strip_suffix(b"]}\n") {
                (p.to_vec(), b"]}\n")
            } else if let Some(p) = hdr.strip_suffix(b"]}") {
                (p.to_vec(), b"]}")
            } else {
                return Ok(None);
            }
        }
        Target::PartialObjectMetadataList => {
            let hdr =
                (ops.encode_empty_partial_list)(meta.clone(), WireFormat::Json, n.meta_version)?;
            if let Some(p) = hdr.strip_suffix(b"null}\n") {
                let mut out = Vec::with_capacity(p.len() + 1);
                out.extend_from_slice(p);
                out.push(b'[');
                (out, b"]}\n")
            } else if let Some(p) = hdr.strip_suffix(b"null}") {
                let mut out = Vec::with_capacity(p.len() + 1);
                out.extend_from_slice(p);
                out.push(b'[');
                (out, b"]}")
            } else {
                return Ok(None);
            }
        }
        _ => return Ok(None),
    };
    let is_partial = n.target == Target::PartialObjectMetadataList;
    let mut sink = ListCompressSink::new(target_enc, can_identity)?;
    sink.write(&prefix_bytes)?;
    let mut staged = STAGE.with(core::cell::Cell::take);
    let res = items.for_each_item(&mut |i, item| {
        staged.clear();
        if i > 0 {
            staged.push(b',');
        }
        let enc = if is_partial {
            item.encode_partial_json(n.meta_version, &mut staged)
        } else {
            item.encode_json(&mut staged)
        };
        if let Err(e) = enc {
            return Err(ApiError::wire(&e));
        }
        sink.write(&staged)
    });
    restage(staged);
    res?;
    sink.write(suffix_bytes)?;
    sink.finish().map(Some)
}

/// Streams a large Protobuf `<Kind>List` or `PartialObjectMetadataList`
/// directly into [`ListCompressSink`] one item at a time using thread-local
/// `STAGE`, avoiding materializing the full uncompressed protobuf buffer.
#[cfg(test)]
fn stream_protobuf_list_compressed<K: ApiKind>(
    meta: &ListMeta,
    items: &[K],
    n: Negotiated,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    let erased = ErasedVec::from_typed(items.to_vec());
    stream_protobuf_list_compressed_erased(
        crate::erased::kind_ops_of::<K>(),
        meta,
        &erased,
        n,
        target_enc,
        can_identity,
    )
}

fn stream_protobuf_list_compressed_erased(
    ops: &KindOps,
    meta: &ListMeta,
    items: &ErasedVec,
    n: Negotiated,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    let meta_len = rk_wire::encode_protobuf_body_len(meta).map_err(|e| ApiError::wire(&e))?;
    match n.target {
        Target::Object => {
            let mut item_lens = Vec::with_capacity(items.len());
            let mut body_len = rk_wire::protobuf_len_field_size(1, meta_len);
            items.for_each_item(&mut |_, item| {
                let ilen = item
                    .encode_protobuf_body_len()
                    .map_err(|e| ApiError::wire(&e))?;
                body_len = body_len.saturating_add(rk_wire::protobuf_len_field_size(2, ilen));
                item_lens.push(ilen);
                Ok(())
            })?;
            let mut sink = ListCompressSink::new(target_enc, can_identity)?;
            let mut staged = STAGE.with(core::cell::Cell::take);
            staged.clear();
            rk_wire::write_protobuf_envelope_header(
                &mut staged,
                ops.def.api_version(),
                ops.def.list_kind,
                body_len,
            );
            rk_wire::write_protobuf_len_field_prefix(&mut staged, 1, meta_len);
            if let Err(e) = rk_wire::encode_protobuf_body_with_len(meta, meta_len, &mut staged) {
                restage(staged);
                return Err(ApiError::wire(&e));
            }
            if let Err(e) = sink.write(&staged) {
                restage(staged);
                return Err(e);
            }
            let res = items.for_each_item(&mut |i, item| {
                let Some(&ilen) = item_lens.get(i) else {
                    return Ok(());
                };
                staged.clear();
                rk_wire::write_protobuf_len_field_prefix(&mut staged, 2, ilen);
                item.encode_protobuf_body_with_len(ilen, &mut staged)
                    .map_err(|e| ApiError::wire(&e))?;
                sink.write(&staged)
            });
            if let Err(e) = res {
                restage(staged);
                return Err(e);
            }
            staged.clear();
            rk_wire::write_protobuf_envelope_trailer(&mut staged);
            if let Err(e) = sink.write(&staged) {
                restage(staged);
                return Err(e);
            }
            restage(staged);
            sink.finish().map(Some)
        }
        Target::PartialObjectMetadataList => stream_protobuf_partial_with_meta_iter(
            meta,
            items.len(),
            (0..items.len()).filter_map(|i| items.meta_at(i)),
            n.meta_version,
            target_enc,
            can_identity,
        ),
        _ => Ok(None),
    }
}

/// Streams a large JSON `PartialObjectMetadataList` directly from decoded
/// [`rk_api_meta::ObjectMeta`] slices into [`ListCompressSink`].
fn stream_json_partial_metas_compressed(
    meta: &ListMeta,
    metas: &[rk_api_meta::ObjectMeta],
    meta_version: rk_wire::MetaVersion,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    let ver = meta_version.api_version();
    let empty = rk_api_meta::PartialObjectMetadataList {
        type_meta: TypeMeta::new(ver, "PartialObjectMetadataList"),
        metadata: meta.clone(),
        items: None,
    };
    let hdr = encode_partial_list(&empty, WireFormat::Json, meta_version)?;
    let Some(p) = hdr.strip_suffix(b"null}") else {
        return Ok(None);
    };
    let mut prefix_bytes = Vec::with_capacity(p.len() + 1);
    prefix_bytes.extend_from_slice(p);
    prefix_bytes.push(b'[');
    let suffix_bytes: &[u8] = b"]}";
    let mut sink = ListCompressSink::new(target_enc, can_identity)?;
    sink.write(&prefix_bytes)?;
    let mut staged = STAGE.with(core::cell::Cell::take);
    for (i, om) in metas.iter().enumerate() {
        staged.clear();
        if i > 0 {
            staged.push(b',');
        }
        staged.extend_from_slice(b"{\"kind\":\"PartialObjectMetadata\",\"apiVersion\":\"");
        staged.extend_from_slice(ver.as_bytes());
        staged.extend_from_slice(b"\",\"metadata\":");
        if let Err(e) = rk_wire::encode_json(om, &mut staged) {
            restage(staged);
            return Err(ApiError::wire(&e));
        }
        staged.push(b'}');
        if let Err(e) = sink.write(&staged) {
            restage(staged);
            return Err(e);
        }
    }
    restage(staged);
    sink.write(suffix_bytes)?;
    sink.finish().map(Some)
}

/// Streams a large Protobuf `PartialObjectMetadataList` directly from decoded
/// [`rk_api_meta::ObjectMeta`] slices into [`ListCompressSink`].
fn stream_protobuf_partial_metas_compressed(
    meta: &ListMeta,
    metas: &[rk_api_meta::ObjectMeta],
    meta_version: rk_wire::MetaVersion,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    stream_protobuf_partial_with_meta_iter(
        meta,
        metas.len(),
        metas.iter(),
        meta_version,
        target_enc,
        can_identity,
    )
}

fn stream_protobuf_partial_with_meta_iter<'a>(
    meta: &ListMeta,
    count: usize,
    metas: impl Iterator<Item = &'a rk_api_meta::ObjectMeta> + Clone,
    meta_version: rk_wire::MetaVersion,
    target_enc: crate::httpcache::ContentEncoding,
    can_identity: bool,
) -> ApiResult<Option<(Vec<u8>, crate::httpcache::ContentEncoding)>> {
    let (meta_tag, items_tag) = rk_wire::partial_list_tags(meta_version);
    let meta_len = rk_wire::encode_protobuf_body_len(meta).map_err(|e| ApiError::wire(&e))?;
    let mut item_lens = Vec::with_capacity(count);
    let mut body_len = rk_wire::protobuf_len_field_size(meta_tag, meta_len);
    for om in metas.clone() {
        let om_len = rk_wire::encode_protobuf_body_len(om).map_err(|e| ApiError::wire(&e))?;
        let partial_body_len = rk_wire::protobuf_len_field_size(1, om_len);
        body_len = body_len.saturating_add(rk_wire::protobuf_len_field_size(
            items_tag,
            partial_body_len,
        ));
        item_lens.push((om_len, partial_body_len));
    }
    let mut sink = ListCompressSink::new(target_enc, can_identity)?;
    let mut staged = STAGE.with(core::cell::Cell::take);
    staged.clear();
    rk_wire::write_protobuf_envelope_header(
        &mut staged,
        meta_version.api_version(),
        "PartialObjectMetadataList",
        body_len,
    );
    if let Err(e) = sink.write(&staged) {
        restage(staged);
        return Err(e);
    }
    let write_meta = |staged: &mut Vec<u8>, sink: &mut ListCompressSink| -> ApiResult<()> {
        staged.clear();
        rk_wire::write_protobuf_len_field_prefix(staged, meta_tag, meta_len);
        rk_wire::encode_protobuf_body(meta, staged).map_err(|e| ApiError::wire(&e))?;
        sink.write(staged)
    };
    let write_items = |staged: &mut Vec<u8>, sink: &mut ListCompressSink| -> ApiResult<()> {
        for (om, (om_len, partial_body_len)) in metas.zip(item_lens) {
            staged.clear();
            rk_wire::write_protobuf_len_field_prefix(staged, items_tag, partial_body_len);
            rk_wire::write_protobuf_len_field_prefix(staged, 1, om_len);
            rk_wire::encode_protobuf_body(om, staged).map_err(|e| ApiError::wire(&e))?;
            sink.write(staged)?;
        }
        Ok(())
    };
    let body_res = if meta_tag < items_tag {
        write_meta(&mut staged, &mut sink).and_then(|()| write_items(&mut staged, &mut sink))
    } else {
        write_items(&mut staged, &mut sink).and_then(|()| write_meta(&mut staged, &mut sink))
    };
    if let Err(e) = body_res {
        restage(staged);
        return Err(e);
    }
    staged.clear();
    rk_wire::write_protobuf_envelope_trailer(&mut staged);
    if let Err(e) = sink.write(&staged) {
        restage(staged);
        return Err(e);
    }
    restage(staged);
    sink.finish().map(Some)
}

fn maybe_compress_response(resp: &mut RestResponse, accept_encoding: &str, accept: &str) {
    if resp.code == 304
        || resp.code == 204
        || resp.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("Content-Encoding") || k.eq_ignore_ascii_case("ETag")
        })
    {
        return;
    }
    let Some(enc) = crate::httpcache::negotiate_encoding(accept_encoding, resp.body_len(), true)
    else {
        if resp.code == 406 && resp.is_status && vary_has_accept_encoding(resp) {
            return;
        }
        *resp = not_acceptable_encoding(accept);
        return;
    };
    match enc {
        crate::httpcache::ContentEncoding::Zstd => {
            let compressed = crate::httpcache::zstd_compress(resp.body_bytes());
            resp.shared_body = None;
            resp.body = compressed;
            resp.headers.push(("Content-Encoding", "zstd".to_owned()));
            ensure_vary_accept_encoding(resp);
        }
        crate::httpcache::ContentEncoding::Gzip => {
            let compressed = crate::httpcache::gzip_fast(resp.body_bytes());
            resp.shared_body = None;
            resp.body = compressed;
            resp.headers.push(("Content-Encoding", "gzip".to_owned()));
            ensure_vary_accept_encoding(resp);
        }
        crate::httpcache::ContentEncoding::Identity => {
            if resp.body_len() >= crate::httpcache::GZIP_MIN_BYTES {
                ensure_vary_accept_encoding(resp);
            }
        }
    }
}

/// `405 Method Not Allowed` (`Allow: GET, HEAD`) for the read-only
/// discovery, `/version` and OpenAPI documents, decided **after**
/// authorization so an unauthorized caller still gets `403`.
fn read_only(info: &RequestInfo<'_>, req: &RestRequest<'_>) -> Option<RestReply> {
    if matches!(req.method, Method::Get | Method::Head) {
        return None;
    }
    let mut r = error_response(
        req.accept,
        &ApiError::method_not_supported(crate::error::gr("", ""), info.verb.as_str()),
    );
    r.headers.push(("Allow", "GET, HEAD".to_owned()));
    Some(RestReply::Response(r))
}

/// Parses a non-empty decimal `u64` resourceVersion (upstream
/// `APIObjectVersioner.ObjectResourceVersion`, `api_object_versioner.go:83`:
/// `strconv.ParseUint(version, 10, 64)` — ASCII digits only, no `+`/`-`).
pub(crate) fn parse_rv_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// The resourceVersion precondition of a write whose input was read at
/// `read_rev`: `""` and `"0"` (parsed as `0`, matching upstream
/// `generic/registry/store.go` `newResourceVersion == 0`) are unconditional
/// (`Ok(false)`), while any other value is parsed as a decimal `u64`
/// (upstream `api_object_versioner.go:83`) and must equal `read_rev` (else a
/// final `409 Conflict`). Returns whether the request pinned a version (a lost
/// CAS race is then final too).
pub(crate) fn check_apply_rv(
    qr: rk_api_meta::GroupResource<'_>,
    name: &str,
    client_rv: Option<&str>,
    read_rev: Revision,
) -> ApiResult<bool> {
    match client_rv {
        None | Some("") => Ok(false),
        Some(rv) if parse_rv_u64(rv) == Some(0) => Ok(false),
        Some(rv) if parse_rv_u64(rv) == Some(read_rev.get()) => Ok(true),
        Some(_) => Err(ApiError::conflict_modified(qr, name)),
    }
}

/// The PATCH flavour of a `Content-Type`: `None` for server-side apply
/// (`application/apply-patch+yaml`; the CBOR flavour is `415`).
/// `applyPatch`: a configuration naming a uid cannot create.
#[cold]
#[inline(never)]
pub(crate) fn check_create_uid(
    qr: rk_api_meta::GroupResource<'_>,
    name: &str,
    uid: &str,
) -> ApiResult<()> {
    if uid.is_empty() {
        return Ok(());
    }
    Err(ApiError::conflict(
        qr,
        name,
        &format!(
            "uid mismatch: the provided object specified uid {uid}, and no existing object was found"
        ),
    ))
}

pub(crate) fn patch_kind(content_type: &str) -> ApiResult<Option<PatchKind>> {
    match rk_wire::negotiate_patch(content_type, true, false).map_err(|e| ApiError::wire(&e))? {
        rk_wire::PatchType::JsonPatch => Ok(Some(PatchKind::Json)),
        rk_wire::PatchType::MergePatch => Ok(Some(PatchKind::Merge)),
        rk_wire::PatchType::StrategicMergePatch => Ok(Some(PatchKind::Strategic)),
        rk_wire::PatchType::ApplyYaml => Ok(None),
        rk_wire::PatchType::ApplyCbor => Err(ApiError::unsupported_patch(
            "application/apply-patch+cbor is not supported by this server",
        )),
    }
}

/// Outcome of one server-side apply round.
enum ApplyRound<K> {
    /// Written: object, strict-decoding warnings, HTTP code.
    Done(K, Vec<String>, u16),
    /// Lost a race: re-apply onto the fresh state.
    Retry,
}

pub(crate) fn with_warnings_for_review(
    r: ApiResult<RestReply>,
    warnings: Vec<String>,
) -> ApiResult<RestReply> {
    with_warnings(r, warnings)
}

/// Attaches decode / patch / deprecation `Warning`s to a complete or
/// streaming response.
pub(crate) fn with_warnings(
    r: ApiResult<RestReply>,
    warnings: Vec<String>,
) -> ApiResult<RestReply> {
    let mut r = r?;
    match &mut r {
        RestReply::Response(resp) => resp.warnings.extend(warnings),
        RestReply::Watch(w) => w.warnings.extend(warnings),
        RestReply::Stream(s) => s.warnings.extend(warnings),
        RestReply::List(_) => {}
    }
    Ok(r)
}

/// `fields.EscapeValue`.
fn escape_selector_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        if matches!(ch, '\\' | ',' | '=') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// The field selector of a (possibly named) watch: a name restricts the
/// watch to `metadata.name=<name>`; an explicit selector must require
/// exactly that name (upstream `ListResource`).
pub(crate) fn named_watch_selector(name: &str, q: &QueryOptions<'_>) -> ApiResult<String> {
    if name.is_empty() {
        return Ok(q.field_selector.to_owned());
    }
    if q.field_selector.is_empty() {
        return Ok(format!("metadata.name={}", escape_selector_value(name)));
    }
    if q.field_selector_name().as_deref() != Some(name) {
        return Err(ApiError::bad_request(
            "fieldSelector metadata.name doesn't match requested name",
        ));
    }
    Ok(q.field_selector.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::gr;

    #[test]
    fn apply_rv_parsed_as_decimal_u64() {
        let cm = gr("", "configmaps");
        assert!(!check_apply_rv(cm, "cm", None, Revision(7)).unwrap());
        assert!(!check_apply_rv(cm, "cm", Some(""), Revision(7)).unwrap());
        assert!(!check_apply_rv(cm, "cm", Some("0"), Revision(7)).unwrap());
        assert!(!check_apply_rv(cm, "cm", Some("00"), Revision(7)).unwrap());
        assert!(check_apply_rv(cm, "cm", Some("7"), Revision(7)).unwrap());
        assert!(check_apply_rv(cm, "cm", Some("007"), Revision(7)).unwrap());
        for bad in ["008", "1", "+7", "-7", "abc", "99999999999999999999999"] {
            let err = check_apply_rv(cm, "cm", Some(bad), Revision(7)).unwrap_err();
            assert_eq!(err.code(), 409, "{bad}: {err:?}");
        }
    }

    #[test]
    fn patch_contract_matches_handler() {
        for ct in PATCH_MEDIA_TYPES {
            assert!(patch_kind(ct).is_ok(), "{ct}");
        }
        assert_eq!(
            patch_kind("application/apply-patch+yaml").is_ok(),
            SERVER_SIDE_APPLY
        );
        assert!(PATCH_MEDIA_TYPES.contains(&"application/apply-patch+yaml"));
        assert!(patch_kind("application/apply-patch+cbor").is_err());
        assert!(!PATCH_MEDIA_TYPES.contains(&"application/apply-patch+cbor"));
    }

    #[test]
    fn maybe_gzip_respects_threshold_and_headers() {
        let mut small = RestResponse {
            code: 200,
            content_type: "application/json",
            body: vec![b'a'; 1024],
            ..RestResponse::default()
        };
        maybe_compress_response(&mut small, "gzip", "application/json");
        assert!(small.headers.is_empty());
        assert_eq!(small.body.len(), 1024);

        // `gzip, identity;q=0` forces gzip even below the 128 KiB threshold.
        let mut small_force_gz = RestResponse {
            code: 200,
            content_type: "application/json",
            body: vec![b'a'; 1024],
            ..RestResponse::default()
        };
        maybe_compress_response(
            &mut small_force_gz,
            "gzip, identity;q=0",
            "application/json",
        );
        assert_eq!(small_force_gz.code, 200);
        assert!(
            small_force_gz
                .headers
                .iter()
                .any(|(k, v)| *k == "Content-Encoding" && v == "gzip")
        );
        assert!(
            small_force_gz
                .headers
                .iter()
                .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding")
        );
        let mut dec = flate2::read::GzDecoder::new(small_force_gz.body.as_slice());
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut plain).unwrap();
        assert_eq!(plain, vec![b'a'; 1024]);

        // `*;q=0` and `identity;q=0` without gzip return 406 NotAcceptable + Vary.
        for bad_ae in ["*;q=0", "identity;q=0", "br, *;q=0"] {
            let mut not_acc = RestResponse {
                code: 200,
                content_type: "application/json",
                body: vec![b'a'; 64],
                ..RestResponse::default()
            };
            maybe_compress_response(&mut not_acc, bad_ae, "application/json");
            assert_eq!(not_acc.code, 406, "{bad_ae}");
            assert!(not_acc.is_status, "{bad_ae}");
            assert!(
                not_acc
                    .headers
                    .iter()
                    .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding"),
                "{bad_ae}: {:?}",
                not_acc.headers
            );
        }

        let payload = vec![b'x'; crate::httpcache::GZIP_MIN_BYTES + 1024];
        let mut large = RestResponse {
            code: 200,
            content_type: "application/json",
            body: payload.clone(),
            ..RestResponse::default()
        };
        maybe_compress_response(&mut large, "gzip", "application/json");
        assert!(
            large
                .headers
                .iter()
                .any(|(k, v)| *k == "Content-Encoding" && v == "gzip")
        );
        assert!(
            large
                .headers
                .iter()
                .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding")
        );
        let mut dec = flate2::read::GzDecoder::new(large.body.as_slice());
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut plain).unwrap();
        assert_eq!(plain, payload);

        // Large identity variant still emits `Vary: Accept-Encoding` without `Content-Encoding`.
        for ae in ["gzip;q=0", "identity", ""] {
            let mut refused = RestResponse {
                code: 200,
                content_type: "application/json",
                body: payload.clone(),
                ..RestResponse::default()
            };
            maybe_compress_response(&mut refused, ae, "application/json");
            assert_eq!(refused.code, 200, "{ae}");
            assert!(
                !refused
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("Content-Encoding")),
                "{ae}"
            );
            assert!(
                refused
                    .headers
                    .iter()
                    .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding"),
                "{ae}: {:?}",
                refused.headers
            );
        }
    }

    #[test]
    fn maybe_zstd_respects_threshold_and_preference() {
        // `zstd` compresses starting at 1024 bytes (`ZSTD_MIN_BYTES`), preferring
        // `zstd` over `gzip` on ties.
        let mut small_zstd = RestResponse {
            code: 200,
            content_type: "application/json",
            body: vec![b'a'; 1024],
            ..RestResponse::default()
        };
        maybe_compress_response(&mut small_zstd, "zstd, gzip", "application/json");
        assert_eq!(small_zstd.code, 200);
        assert!(
            small_zstd
                .headers
                .iter()
                .any(|(k, v)| *k == "Content-Encoding" && v == "zstd")
        );
        assert!(
            small_zstd
                .headers
                .iter()
                .any(|(k, v)| *k == "Vary" && v == "Accept-Encoding")
        );
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let decoded = zstd::bulk::decompress(&small_zstd.body, 4096).unwrap();
        assert_eq!(decoded, vec![b'a'; 1024]);

        // Below 1024 bytes, `zstd` stays identity unless `identity` is rejected.
        let mut tiny_zstd = RestResponse {
            code: 200,
            content_type: "application/json",
            body: vec![b'a'; 512],
            ..RestResponse::default()
        };
        maybe_compress_response(&mut tiny_zstd, "zstd", "application/json");
        assert!(tiny_zstd.headers.is_empty());
        assert_eq!(tiny_zstd.body.len(), 512);

        let mut tiny_force_zstd = RestResponse {
            code: 200,
            content_type: "application/json",
            body: vec![b'a'; 512],
            ..RestResponse::default()
        };
        maybe_compress_response(
            &mut tiny_force_zstd,
            "zstd, identity;q=0",
            "application/json",
        );
        assert!(
            tiny_force_zstd
                .headers
                .iter()
                .any(|(k, v)| *k == "Content-Encoding" && v == "zstd")
        );
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let decoded_tiny = zstd::bulk::decompress(&tiny_force_zstd.body, 4096).unwrap();
        assert_eq!(decoded_tiny, vec![b'a'; 512]);
    }

    #[test]
    fn single_pass_proto_framing_matches_rk_wire() {
        for ev in [
            EventType::Added,
            EventType::Modified,
            EventType::Deleted,
            EventType::Bookmark,
            EventType::Error,
        ] {
            for len in [0usize, 1, 127, 128, 16_384, 70_000] {
                let payload = vec![b'k'; len];
                let framed = frame_proto_in_stage(ev, |out| {
                    out.extend_from_slice(&payload);
                    Ok(())
                })
                .unwrap();
                let mut ref_buf = Vec::new();
                rk_wire::write_proto_event_raw(ev, &payload, &mut ref_buf).unwrap();
                assert_eq!(
                    framed.framed.as_ref(),
                    ref_buf.as_slice(),
                    "{ev:?} len={len}"
                );
                let out = framed.into_watch_out(ev, String::new(), false);
                assert_eq!(out.body.as_ref(), payload.as_slice());
            }
        }
    }

    #[test]
    fn streaming_json_list_compressed_matches_encode_msg() {
        let meta = ListMeta {
            resource_version: "42".to_owned(),
            ..ListMeta::default()
        };
        let mut items = Vec::with_capacity(80);
        for i in 0..80 {
            let mut cm = rk_api_core::ConfigMap::default();
            cm.metadata.name = format!("cm-{i}");
            cm.metadata.namespace = "default".to_owned();
            cm.data = Some(std::collections::BTreeMap::from([(
                "payload".to_owned(),
                "x".repeat(2500),
            )]));
            items.push(cm);
        }
        let expected = encode_msg(
            &rk_api_core::ConfigMap::new_list(meta.clone(), items.clone()),
            WireFormat::Json,
            false,
        )
        .unwrap();
        // Full Object JSON list (> 128 KiB -> gzipped)
        let n_obj = negotiate("application/json", EndpointKind::List).unwrap();
        let (gz, enc) = stream_json_list_compressed(
            &meta,
            &items,
            n_obj,
            crate::httpcache::ContentEncoding::Gzip,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(enc, crate::httpcache::ContentEncoding::Gzip);
        let plain = crate::httpcache::gunzip(&gz, 256 * 1024);
        assert_eq!(plain, expected);

        // Full Object JSON list -> zstd streaming
        let (zs, enc_zs) = stream_json_list_compressed(
            &meta,
            &items,
            n_obj,
            crate::httpcache::ContentEncoding::Zstd,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(enc_zs, crate::httpcache::ContentEncoding::Zstd);
        let plain_zs = zstd::stream::decode_all(zs.as_slice()).unwrap();
        assert_eq!(plain_zs, expected);

        // PartialObjectMetadataList JSON (forced via !can_identity)
        let n_partial = negotiate(
            "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io",
            EndpointKind::List,
        )
        .unwrap();
        let (gz_p, enc_p) = stream_json_list_compressed(
            &meta,
            &items,
            n_partial,
            crate::httpcache::ContentEncoding::Gzip,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(enc_p, crate::httpcache::ContentEncoding::Gzip);
        let plain_p = crate::httpcache::gunzip(&gz_p, 64 * 1024);
        let expected_p = encode_partial_list(
            &rk_api_core::ConfigMap::new_list(meta, items),
            WireFormat::Json,
            n_partial.meta_version,
        )
        .unwrap();
        assert_eq!(plain_p, expected_p);
    }

    #[test]
    fn streaming_protobuf_list_compressed_matches_encode_msg() {
        let meta = ListMeta {
            resource_version: "42".to_owned(),
            ..ListMeta::default()
        };
        let mut items = Vec::with_capacity(80);
        for i in 0..80 {
            let cm = rk_api_core::ConfigMap {
                metadata: rk_api_meta::ObjectMeta {
                    name: format!("cm-{i}"),
                    namespace: "default".to_owned(),
                    ..rk_api_meta::ObjectMeta::default()
                },
                data: Some(std::collections::BTreeMap::from([(
                    "payload".to_owned(),
                    "y".repeat(2500),
                )])),
                ..rk_api_core::ConfigMap::default()
            };
            items.push(cm);
        }
        let expected_pb = encode_msg(
            &rk_api_core::ConfigMap::new_list(meta.clone(), items.clone()),
            WireFormat::Protobuf,
            false,
        )
        .unwrap();
        let n_pb = negotiate("application/vnd.kubernetes.protobuf", EndpointKind::List).unwrap();
        let (gz, enc) = stream_protobuf_list_compressed(
            &meta,
            &items,
            n_pb,
            crate::httpcache::ContentEncoding::Gzip,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(enc, crate::httpcache::ContentEncoding::Gzip);
        assert_eq!(crate::httpcache::gunzip(&gz, 512 * 1024), expected_pb);

        let (zs, enc_zs) = stream_protobuf_list_compressed(
            &meta,
            &items,
            n_pb,
            crate::httpcache::ContentEncoding::Zstd,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(enc_zs, crate::httpcache::ContentEncoding::Zstd);
        assert_eq!(
            zstd::stream::decode_all(zs.as_slice()).unwrap(),
            expected_pb
        );

        // PartialObjectMetadataList v1 and v1beta1 protobuf streaming parity.
        let metas: Vec<rk_api_meta::ObjectMeta> =
            items.iter().map(|c| c.metadata.clone()).collect();
        for accept in [
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io",
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1beta1;g=meta.k8s.io",
        ] {
            let n_p = negotiate(accept, EndpointKind::List).unwrap();
            let expected_p = encode_partial_list(
                &rk_api_core::ConfigMap::new_list(meta.clone(), items.clone()),
                WireFormat::Protobuf,
                n_p.meta_version,
            )
            .unwrap();
            let (zs_p, enc_p) = stream_protobuf_partial_metas_compressed(
                &meta,
                &metas,
                n_p.meta_version,
                crate::httpcache::ContentEncoding::Zstd,
                false,
            )
            .unwrap()
            .unwrap();
            assert_eq!(enc_p, crate::httpcache::ContentEncoding::Zstd);
            assert_eq!(
                zstd::stream::decode_all(zs_p.as_slice()).unwrap(),
                expected_p,
                "mismatch for {accept}"
            );
        }
    }

    #[tokio::test]
    async fn field_selector_pushdown_and_metadata_only_list_parity() {
        let store = rk_mvcc_cacher::MvccCacher::new();
        let pipe = crate::ApiPipeline::new(store);
        let id = rk_client_api::Identity::apiserver();
        let w = crate::WriteOpts::new(&id, false);
        for (ns, name, node) in [
            ("ns-a", "p1", "node-1"),
            ("ns-a", "p2", "node-2"),
            ("ns-b", "p3", "node-1"),
            ("ns-b", "p4", ""),
        ] {
            let mut pod = rk_api_core::Pod {
                metadata: rk_api_meta::ObjectMeta {
                    name: name.to_owned(),
                    namespace: ns.to_owned(),
                    labels: Some(std::collections::BTreeMap::from([(
                        "node".to_owned(),
                        if node.is_empty() { "none" } else { node }.to_owned(),
                    )])),
                    ..rk_api_meta::ObjectMeta::default()
                },
                spec: rk_api_core::PodSpec {
                    node_name: node.to_owned(),
                    containers: Some(vec![rk_api_core::Container {
                        name: "c".to_owned(),
                        image: "busybox".to_owned(),
                        ..rk_api_core::Container::default()
                    }]),
                    ..rk_api_core::PodSpec::default()
                },
                ..rk_api_core::Pod::default()
            };
            ApiKind::apply_defaults(&mut pod);
            pipe.create::<rk_api_core::Pod>(ns, pod, &w).await.unwrap();
        }
        // spec.nodeName push-down (cold seed + incremental warm lookup)
        let lp_node1 = crate::ListParams {
            field_selector: "spec.nodeName=node-1".to_owned(),
            ..crate::ListParams::default()
        };
        let (_, pods1) = pipe.list::<rk_api_core::Pod>("", &lp_node1).await.unwrap();
        let names1: Vec<&str> = pods1.iter().map(|p| p.metadata.name.as_str()).collect();
        assert_eq!(names1, vec!["p1", "p3"]);

        // Bind unscheduled p4 onto node-1 and verify PodNodeIndex stays linearizable.
        let binding = rk_api_core::Binding {
            metadata: rk_api_meta::ObjectMeta {
                name: "p4".to_owned(),
                namespace: "ns-b".to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            target: rk_api_core::ObjectReference {
                api_version: "v1".to_owned(),
                kind: "Node".to_owned(),
                name: "node-1".to_owned(),
                ..rk_api_core::ObjectReference::default()
            },
            ..rk_api_core::Binding::default()
        };
        Box::pin(pipe.bind("ns-b", "p4", &binding, &w))
            .await
            .unwrap();
        let (_, pods2) = pipe.list::<rk_api_core::Pod>("", &lp_node1).await.unwrap();
        let names2: Vec<&str> = pods2.iter().map(|p| p.metadata.name.as_str()).collect();
        assert_eq!(names2, vec!["p1", "p3", "p4"]);
        let lp_unsched = crate::ListParams {
            field_selector: "spec.nodeName=".to_owned(),
            ..crate::ListParams::default()
        };
        let (_, unsched) = pipe
            .list::<rk_api_core::Pod>("", &lp_unsched)
            .await
            .unwrap();
        assert!(unsched.is_empty());

        // metadata.name point-GET push-down + metadata.namespace prefix narrowing
        let lp_pt = crate::ListParams {
            field_selector: "metadata.namespace=ns-b,metadata.name=p3".to_owned(),
            ..crate::ListParams::default()
        };
        let (_, pt_pods) = pipe.list::<rk_api_core::Pod>("", &lp_pt).await.unwrap();
        assert_eq!(pt_pods.len(), 1);
        assert_eq!(pt_pods[0].metadata.name, "p3");

        // Impossible field selector returns empty without error
        let lp_imp = crate::ListParams {
            field_selector: "metadata.name=p1,metadata.name=p2".to_owned(),
            ..crate::ListParams::default()
        };
        let (_, imp_pods) = pipe
            .list::<rk_api_core::Pod>("ns-a", &lp_imp)
            .await
            .unwrap();
        assert!(imp_pods.is_empty());

        // Metadata-only list matches full list metadata field-for-field.
        let (_, full_pods) = pipe
            .list::<rk_api_core::Pod>("ns-a", &crate::ListParams::default())
            .await
            .unwrap();
        let (_, metas) = pipe
            .list_metadata::<rk_api_core::Pod>("ns-a", &crate::ListParams::default())
            .await
            .unwrap();
        let full_metas: Vec<_> = full_pods.into_iter().map(|p| p.metadata).collect();
        assert_eq!(metas, full_metas);
    }

    #[test]
    fn watch_frame_cache_shards_hold_more_than_1000_entries() {
        let cache = WatchFrameCache::new();
        for i in 0..1500_u64 {
            let key = WatchCacheKey {
                subject: WatchCacheSubject::BuiltinRaw {
                    resource: ResourceId::Pods,
                    key: Bytes::from(format!("/registry/pods/default/pod-{i}")),
                    entry_mod_rev: i + 1,
                    event_rev: i + 1,
                    service_ip_mode: 0,
                },
                event: rk_wire::EventType::Added,
                format: WireFormat::Protobuf,
                target: WatchCacheTarget::Object,
            };
            cache.insert(
                key.clone(),
                CachedFrame {
                    framed: Bytes::from_static(b"ok"),
                    body_start: 0,
                    body_end: 2,
                },
            );
            assert!(cache.get(&key).is_some());
        }
        // First inserted pod must still be present across the 4,096-entry sharded cache.
        let probe0 = WatchCacheKey {
            subject: WatchCacheSubject::BuiltinRaw {
                resource: ResourceId::Pods,
                key: Bytes::from_static(b"/registry/pods/default/pod-0"),
                entry_mod_rev: 1,
                event_rev: 1,
                service_ip_mode: 0,
            },
            event: rk_wire::EventType::Added,
            format: WireFormat::Protobuf,
            target: WatchCacheTarget::Object,
        };
        assert!(cache.get(&probe0).is_some());
    }

    /// A large list body leaves with the staging buffer; the next large
    /// list on the thread reserves its learned size up front (one
    /// allocation, no doubling chain), and the thread never keeps more than
    /// [`STAGE_KEEP_BYTES`] of staging capacity.
    #[test]
    fn large_list_reserves_learned_size_up_front() {
        use crate::kind::types::ConfigMap;
        fn list(n: usize, value_len: usize) -> <ConfigMap as ApiKind>::List {
            let items = (0..n)
                .map(|i| {
                    let mut cm = ConfigMap {
                        data: Some([("k".to_owned(), "v".repeat(value_len))].into()),
                        ..ConfigMap::default()
                    };
                    cm.metadata.name = format!("cm-{i}");
                    cm
                })
                .collect();
            ConfigMap::new_list(ListMeta::default(), items)
        }
        fn kept() -> usize {
            STAGE.with(|s| {
                let v = s.take();
                let cap = v.capacity();
                s.set(v);
                cap
            })
        }
        // Fresh thread: no learned size, no staged buffer.
        std::thread::spawn(|| {
            let n = 300;
            let big = list(n, 1000);
            let cold = encode_list_msg(&big, n, WireFormat::Json, false).unwrap();
            assert!(cold.len() > STAGE_KEEP_BYTES, "{}", cold.len());
            assert_eq!(kept(), 0, "the large body took the staging buffer");
            let per = cold.len().div_ceil(n);
            let hint = (per + per / 8) * n;
            let warm = encode_list_msg(&big, n, WireFormat::Json, false).unwrap();
            assert_eq!(warm, cold);
            assert_eq!(
                warm.capacity(),
                hint,
                "the warm list stages into one up-front reservation"
            );
            assert_eq!(warm, encode_msg(&big, WireFormat::Json, false).unwrap());
            // An over-estimate (small items) is not kept, and is corrected.
            let small = encode_list_msg(&list(100, 1), 100, WireFormat::Json, false).unwrap();
            assert!(small.len() <= STAGE_KEEP_BYTES, "{}", small.len());
            assert!(kept() <= STAGE_KEEP_BYTES, "{}", kept());
            let per_small = small.len().div_ceil(100);
            assert_eq!(
                LIST_ITEM_BYTES.with(core::cell::Cell::get),
                per_small + per_small / 8
            );
        })
        .join()
        .unwrap();
    }

    /// Records every authorization (verb, resource, path) and denies
    /// `secrets`.
    /// `(verb, resource, path)` of every `authorize` call.
    type SeenAuthz = Arc<std::sync::Mutex<Vec<(String, String, String)>>>;

    struct CountingAuthz(SeenAuthz);

    impl crate::auth::Authorizer for CountingAuthz {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> crate::auth::Decision {
            self.0.lock().unwrap().push((
                a.verb.to_owned(),
                a.resource.to_owned(),
                a.path.to_owned(),
            ));
            if a.resource == "secrets" {
                crate::auth::Decision::Deny("no secrets".to_owned())
            } else {
                crate::auth::Decision::Allow
            }
        }
    }

    fn counting_pipeline() -> (
        crate::pipeline::ApiPipeline<rk_mvcc_cacher::MvccCacher>,
        SeenAuthz,
    ) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipe = crate::pipeline::ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
            .with_authorizer(CountingAuthz(Arc::clone(&seen)));
        (pipe, seen)
    }

    fn get<'a>(target: &'a str, id: &'a Identity) -> RestRequest<'a> {
        RestRequest {
            method: Method::Get,
            target,
            accept: "application/json",
            content_type: "application/json",
            body: &[],
            identity: id,
            user_agent: "test/1.0",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        }
    }

    /// The HTTPS flow (pre-body check, then `handle_preauthorized_with_method`)
    /// authorizes an allowed request exactly once; a query that fails to
    /// convert is authorized again (the pre-body check used its path-only
    /// fallback); a denied request stays denied; in-process `handle` still
    /// authorizes.
    #[tokio::test]
    async fn preauthorized_request_authorizes_once() {
        let (pipe, seen) = counting_pipeline();
        let id = Identity::new("counted");
        let take = || core::mem::take(&mut *seen.lock().unwrap());
        for (target, verb, resource) in [
            (
                "/api/v1/namespaces/default/configmaps",
                "list",
                "configmaps",
            ),
            (
                "/api/v1/namespaces/default/configmaps?watch=0",
                "list",
                "configmaps",
            ),
            (
                "/api/v1/namespaces/default/configmaps?labelSelector=a%3Db",
                "list",
                "configmaps",
            ),
            (
                "/api/v1/namespaces/default/configmaps/missing",
                "get",
                "configmaps",
            ),
            ("/version", "get", ""),
            ("/apis", "get", ""),
            ("/healthz", "get", ""),
        ] {
            pipe.authorize_request_with_method("GET", target, &id)
                .await
                .unwrap();
            let r = pipe
                .handle_preauthorized_with_method("GET", &get(target, &id))
                .await
                .into_response()
                .unwrap();
            assert_ne!(r.code, 403, "{target}");
            let calls = take();
            assert_eq!(calls.len(), 1, "{target}: {calls:?}");
            assert_eq!(
                (calls[0].0.as_str(), calls[0].1.as_str()),
                (verb, resource),
                "{target}"
            );
            // In-process (Loopback) dispatch authorizes on its own.
            let r = pipe
                .handle(&get(target, &id))
                .await
                .into_response()
                .unwrap();
            assert_ne!(r.code, 403, "{target}");
            assert_eq!(take().len(), 1, "{target}");
        }

        // Unconvertible query: authorized twice, then the query error.
        let bad = "/api/v1/namespaces/default/configmaps?timeoutSeconds=notanumber";
        pipe.authorize_request_with_method("GET", bad, &id)
            .await
            .unwrap();
        let r = pipe
            .handle_preauthorized_with_method("GET", &get(bad, &id))
            .await
            .into_response()
            .unwrap();
        assert!(r.code == 400 || r.code == 422, "{}", r.code);
        assert_eq!(take().len(), 2);

        // Denied: the pre-body check refuses, and the in-process path too.
        let secrets = "/api/v1/namespaces/default/secrets";
        let e = pipe
            .authorize_request_with_method("GET", secrets, &id)
            .await
            .unwrap_err();
        assert_eq!(e.code(), 403);
        let r = pipe
            .handle(&get(secrets, &id))
            .await
            .into_response()
            .unwrap();
        assert_eq!(r.code, 403);
        assert_eq!(take().len(), 2);
    }

    /// Pre-body classification parses once and keeps its error behaviour:
    /// a path that fails to route is rejected with the strict parse's error
    /// (never authorized), an unconvertible query falls back to the path
    /// (nameless `GET ?watch` authorizes `watch`), and public probes skip
    /// the body even with a malformed query.
    #[tokio::test]
    async fn pre_body_parse_errors_and_fallbacks() {
        let (pipe, seen) = counting_pipeline();
        let id = Identity::new("counted");
        let take = || core::mem::take(&mut *seen.lock().unwrap());
        for target in [
            "/api/v1/namespaces/a%2Fb/configmaps",
            "/api/v1/namespaces/default/configmaps/%zz",
            "/api/v1/namespaces/default/configmaps/a\\b?watch=true",
        ] {
            let e = pipe
                .authorize_request_with_method("GET", target, &id)
                .await
                .unwrap_err();
            let mut scratch = UrlScratch::new();
            let want = ApiError::wire(
                &rk_wire::parse_request_allow_dots(Method::Get, target, &mut scratch).unwrap_err(),
            );
            assert_eq!(
                (e.code(), &e.status().message),
                (want.code(), &want.status().message),
                "{target}"
            );
            assert!(take().is_empty(), "{target}: never authorized");
            // The impersonation / APF classification of the same target is
            // the raw-path non-resource fallback.
            let t = crate::auth::request_target_from_http_method("GET", target);
            assert!(!t.resource_request, "{target}");
            assert_eq!(t.verb, "get");
            assert_eq!(t.path, target.split_once('?').map_or(target, |(p, _)| p));
        }
        let cases = [
            (
                "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=notanumber",
                "watch",
                "configmaps",
                PreBodyDecision::Allow,
            ),
            (
                "/api/v1/namespaces/default/configmaps/c?watch=true&timeoutSeconds=notanumber",
                "get",
                "configmaps",
                PreBodyDecision::Allow,
            ),
            ("/healthz?verbose=%zz", "get", "", PreBodyDecision::SkipBody),
            ("/livez/ping", "get", "", PreBodyDecision::SkipBody),
            ("/version#frag", "get", "", PreBodyDecision::SkipBody),
            ("/apis", "get", "", PreBodyDecision::Allow),
        ];
        for (target, verb, resource, decision) in cases {
            let d = pipe
                .authorize_request_with_method("GET", target, &id)
                .await
                .unwrap();
            assert_eq!(d, decision, "{target}");
            let calls = take();
            assert_eq!(calls.len(), 1, "{target}: {calls:?}");
            assert_eq!(
                (calls[0].0.as_str(), calls[0].1.as_str()),
                (verb, resource),
                "{target}"
            );
        }
    }

    #[test]
    fn validate_json_patch_syntax_rejects_invalid_utf8_and_trailing_bytes() {
        assert!(validate_json_patch_syntax(br#"{"spec":{"replicas":2}}"#).is_ok());
        assert!(
            validate_json_patch_syntax(b"  [{\"op\":\"add\",\"path\":\"/a\",\"value\":1}] \n")
                .is_ok()
        );

        for bad in [
            b"{\"a\":\"\xff\"}" as &[u8],
            b"\x80",
            b"{invalid}",
            b"{\"a\":1} trailing",
            b"",
        ] {
            let err = validate_json_patch_syntax(bad).unwrap_err();
            assert_eq!(err.code(), 400, "expected 400 for {bad:?}");
        }
    }
}
