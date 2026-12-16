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
use std::sync::Arc;
use std::time::Duration;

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
use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::patch::{self, PatchKind};
use crate::pipeline::{
    ApiPipeline, ClientOptions, Clock, DeleteOutcome, ListParams, PatchRetry, UpdateMode,
    WriteOpts, clear_type_meta, qr, rv_string, scope_ns, unconditional_update_invalid,
    validate_delete_options, validate_list_params,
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
    /// Body.
    pub body: Vec<u8>,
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
    /// Encoded object (`Status` for `ERROR`).
    pub body: Vec<u8>,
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

/// REST layer output.
#[derive(Debug)]
pub enum RestReply {
    /// Complete response.
    Response(RestResponse),
    /// Raw-items list.
    List(RawList),
    /// Watch stream.
    Watch(WatchResponse),
}

impl RestReply {
    /// The complete response (watch / raw list → `None`).
    pub fn into_response(self) -> Option<RestResponse> {
        match self {
            Self::Response(r) => Some(r),
            Self::List(_) | Self::Watch(_) => None,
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
    encode_staged(m, format, pretty, 0)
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
    let body = encode_staged(m, format, pretty, hint)?;
    if items > 0 && (hint > 0 || body.len() > STAGE_KEEP_BYTES) {
        // Learn (or correct an over-estimate) from this body.
        let per = body.len().div_ceil(items);
        LIST_ITEM_BYTES.with(|c| c.set(per.saturating_add(per / 8)));
    }
    Ok(body)
}

/// Stages `m` into this thread's buffer, reserving `hint` bytes up front
/// when it is non-zero (else the usual 256).
fn encode_staged<M: Message>(
    m: &M,
    format: WireFormat,
    pretty: bool,
    hint: usize,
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
        let r = rk_wire::encode(m, wire_fmt, wire_pretty, &mut staged, tmp);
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

/// Returns the (emptied) staging buffer to this thread, dropping it once its
/// capacity exceeds [`STAGE_KEEP_BYTES`].
fn restage(mut staged: Vec<u8>) {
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

/// Encodes `err` as a `Status` response honoring `Accept` (JSON fallback).
#[must_use]
pub fn error_response(accept: &str, err: &ApiError) -> RestResponse {
    error_response_for(accept, "", err)
}

/// Encodes `err` as a `Status` response honoring both `Accept` and `?pretty=`
/// on the request target (upstream `R2-EK14-pretty-print-errors`).
#[must_use]
pub fn error_response_for(accept: &str, target: &str, err: &ApiError) -> RestResponse {
    let n = negotiate(accept, EndpointKind::Other).unwrap_or_default();
    let (format, ct) = if matches!(
        n.format,
        WireFormat::Protobuf | WireFormat::Json | WireFormat::Yaml
    ) {
        (n.format, n.content_type())
    } else {
        (WireFormat::Json, "application/json")
    };
    let pretty = n.pretty() || target_wants_pretty(target);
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

/// Zero-alloc check for `?pretty=true` / `?pretty=1` / `?pretty` in a request target.
fn target_wants_pretty(target: &str) -> bool {
    let Some((_, q)) = target.split_once('?') else {
        return false;
    };
    let mut wants = false;
    for part in q.split('&') {
        if let Some(v) = part.strip_prefix("pretty=") {
            wants = matches!(v, "" | "1" | "t" | "T" | "true" | "TRUE" | "True");
        } else if part == "pretty" {
            wants = true;
        }
    }
    wants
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

/// `Status{status: Success}` returned by `pods/binding` / `pods/eviction`.
pub(crate) fn created_status() -> Status {
    Status {
        type_meta: TypeMeta::new("v1", "Status"),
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
fn decode_object<K: ApiKind>(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(K, Vec<String>)> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let format =
        rk_wire::negotiate_input(req.content_type, SERVED).map_err(|e| ApiError::wire(&e))?;
    let mut w = Vec::new();
    let opts = DecodeOptions::with_validation(q.field_validation);
    let yaml_json = if format == WireFormat::Yaml {
        Some(crate::yaml_wire::yaml_to_json(
            req.body,
            q.field_validation,
            &mut w,
        )?)
    } else {
        None
    };
    let (decode_bytes, decode_fmt) = match yaml_json.as_deref() {
        Some(j) => (j, WireFormat::Json),
        None => (req.body, format),
    };
    let mut obj = rk_wire::decode::<K>(decode_bytes, decode_fmt, &opts, &mut w)
        .map_err(|e| transform_decode_error(K::DEF.kind, decode_bytes, decode_fmt, &e))?;
    obj.check_incoming().map_err(|e| {
        let (kind, version) = (K::DEF.kind, K::DEF.version);
        ApiError::bad_request(format!(
            "{kind} in version \"{version}\" cannot be handled as a {kind}: {e}"
        ))
    })?;
    obj.apply_defaults();
    mark_managed_fields_reset(&mut obj, decode_bytes);
    Ok((obj, w))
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
            h.push(char::from(HEX[usize::from(b >> 4)]));
            h.push(char::from(HEX[usize::from(b & 0x0f)]));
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
fn mark_managed_fields_reset<K: ApiKind>(obj: &mut K, json: &[u8]) {
    if obj.meta().managed_fields.is_empty() && rk_ssa::smd::explicit_empty_managed_fields(json) {
        obj.meta_mut().managed_fields = rk_ssa::smd::reset_marker();
    }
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
fn decode_patched_kind<K: ApiKind>(
    patch_kind: PatchKind,
    patched: &[u8],
    submitted_patch: &[u8],
    opts: &DecodeOptions,
    warnings: &mut Vec<String>,
) -> ApiResult<K> {
    if patch_kind != PatchKind::Strategic && K::SUPPORTS_ALTERNATE_JSON {
        let peek_opts = DecodeOptions {
            validation: rk_wire::FieldValidation::Ignore,
            ..*opts
        };
        let mut ignored = Vec::new();
        if let Ok(peek_tm) = rk_wire::decode_json::<TypeMeta>(patched, &peek_opts, &mut ignored) {
            if !peek_tm.api_version.is_empty() && peek_tm.api_version != K::DEF.api_version() {
                if let Some(res) = K::decode_alternate_json(
                    &peek_tm.api_version,
                    &peek_tm.kind,
                    patched,
                    opts,
                    warnings,
                ) {
                    let mut obj = res.map_err(|e| map_wire_patch_err(submitted_patch, &e))?;
                    obj.stamp_type_meta();
                    return Ok(obj);
                }
            }
        }
    }
    decode_patched_typed(
        patch_kind,
        patched,
        submitted_patch,
        opts,
        warnings,
        K::type_meta_mut,
        (K::DEF.api_version(), K::DEF.kind),
        MissingApiVersionPolicy::Reject,
    )
}

pub(crate) fn list_params(q: &QueryOptions<'_>) -> ListParams {
    ListParams {
        label_selector: q.label_selector.to_owned(),
        field_selector: q.field_selector.to_owned(),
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

fn deleted_status<K: ApiKind>(obj: &K) -> Status {
    let m = obj.meta();
    Status {
        type_meta: TypeMeta::new("v1", "Status"),
        status: "Success".to_owned(),
        details: Some(Box::new(StatusDetails {
            name: m.name.clone(),
            group: K::DEF.group.to_owned(),
            kind: K::DEF.resource.to_owned(),
            uid: m.uid.clone(),
            ..StatusDetails::default()
        })),
        ..Status::default()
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

/// One watch event's encoded object (JSON without its trailing newline), or
/// the in-stream `ERROR` frame of an encoding failure.
fn event_body<M: Message>(m: &M, format: WireFormat) -> Result<Vec<u8>, WatchOut> {
    match encode_msg(m, format, false) {
        Ok(mut body) => {
            if format == WireFormat::Json && body.last() == Some(&b'\n') {
                body.pop();
            }
            Ok(body)
        }
        Err(e) => Err(error_out(&e)),
    }
}

fn encode_event<M: Message>(
    event: EventType,
    m: &M,
    rv: String,
    end: bool,
    format: WireFormat,
) -> WatchOut {
    match event_body(m, format) {
        Ok(body) => WatchOut {
            event,
            body,
            resource_version: rv,
            initial_events_end: end,
        },
        Err(out) => out,
    }
}

pub(crate) fn error_out(e: &ApiError) -> WatchOut {
    WatchOut {
        event: EventType::Error,
        body: encode_msg(e.status(), WireFormat::Json, false).unwrap_or_default(),
        resource_version: String::new(),
        initial_events_end: false,
    }
}

impl<K: ApiKind, W: WatchCursor> ErasedWatch<K, W> {
    /// Encodes `o` in the negotiated target. `o` is the event's own (owned)
    /// object: once encoded, its `resourceVersion` String moves into the
    /// frame instead of being cloned.
    fn encode_obj(&mut self, event: EventType, o: &mut K, bookmark: bool, end: bool) -> WatchOut {
        let f = self.format;
        let body = match self.target {
            Target::Object => event_body(&*o, f),
            Target::Table => {
                self.table.now_unix = self.clock.now().unix_seconds();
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
                    if end && opts.include_object == IncludeObject::None {
                        opts.include_object = IncludeObject::Metadata;
                    }
                    K::table(core::slice::from_ref(&*o), Some(&meta), &opts)
                } else {
                    K::table(core::slice::from_ref(&*o), None, &self.table)
                };
                let body = match t {
                    Ok(t) => event_body(&t, f),
                    Err(e) => return error_out(&ApiError::wire(&e)),
                };
                self.table.no_headers = true;
                body
            }
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                let mut body = Vec::new();
                let r = if f == WireFormat::Protobuf {
                    rk_wire::encode_partial_protobuf(&*o, self.table.meta_version, &mut body)
                } else {
                    rk_wire::encode_partial_json(&*o, self.table.meta_version, &mut body)
                };
                if let Err(e) = r {
                    return error_out(&ApiError::wire(&e));
                }
                if f == WireFormat::Json && body.last() == Some(&b'\n') {
                    body.pop();
                }
                Ok(body)
            }
        };
        match body {
            Ok(body) => WatchOut {
                event,
                body,
                resource_version: core::mem::take(&mut o.meta_mut().resource_version),
                initial_events_end: end,
            },
            Err(out) => out,
        }
    }

    fn encode_item(&mut self, item: WatchItem<K>) -> WatchOut {
        match item {
            WatchItem::Added(mut o) => self.encode_obj(EventType::Added, &mut o, false, false),
            WatchItem::Modified(mut o) => {
                self.encode_obj(EventType::Modified, &mut o, false, false)
            }
            WatchItem::Deleted(mut o) => self.encode_obj(EventType::Deleted, &mut o, false, false),
            WatchItem::Bookmark {
                rev,
                initial_events_end,
            } => {
                let mut b = bookmark_object::<K>(rev, initial_events_end);
                self.encode_obj(EventType::Bookmark, &mut b, true, initial_events_end)
            }
            WatchItem::Error(s) => {
                encode_event(EventType::Error, &*s, String::new(), false, self.format)
            }
        }
    }
}

impl<K: ApiKind, W: WatchCursor> RestWatch for ErasedWatch<K, W> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
        match self.inner.poll_item(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(item)) => Poll::Ready(Some(self.encode_item(item))),
        }
    }

    fn progress_bookmark(&mut self) -> Option<WatchOut> {
        if !self.inner.bookmarks_allowed() {
            return None;
        }
        let rev = self.inner.last_revision();
        Some(self.encode_item(WatchItem::Bookmark {
            rev,
            initial_events_end: false,
        }))
    }
    fn progress_bookmark_at(&mut self, progress: Revision) -> Option<WatchOut> {
        if !self.inner.can_observe_progress() {
            return self.progress_bookmark();
        }
        // The pump re-polls with its own waker right after the tick.
        let mut cx = Context::from_waker(core::task::Waker::noop());
        match self.inner.poll_item(&mut cx) {
            Poll::Ready(Some(item)) => return Some(self.encode_item(item)),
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

/// Per-request context passed through the typed handlers.
pub(crate) struct Call<'r, 'a> {
    pub(crate) info: &'r RequestInfo<'a>,
    pub(crate) req: &'r RestRequest<'r>,
    pub(crate) ns: &'r str,
    /// Verb (`info.verb`; kept separately for the dispatch match).
    pub(crate) verb: Verb,
    /// `managerOrUserAgent(fieldManager, User-Agent)`.
    pub(crate) manager: String,
}

impl Call<'_, '_> {
    pub(crate) fn q(&self) -> &QueryOptions<'_> {
        &self.info.query
    }

    pub(crate) fn name(&self) -> &str {
        &self.info.name
    }

    pub(crate) fn pretty(&self, n: Negotiated) -> bool {
        n.pretty() || self.info.query.pretty()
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
        self.ensure_rbac_fresh_for(identity).await?;
        // Single source of truth with KEP-5284 constrained impersonation
        // (`auth::request_target_from_http_method`, upstream `requestinfo.go:127-274`
        // + `filters/authorization.go:113-149`), parsed once: the same parse
        // classifies public probes. A path that fails to route even without
        // its query is rejected with the strict parse's error.
        crate::auth::with_request_target(raw_method, target, |parsed| -> ApiResult<_> {
            let (t, info) = parsed.map_err(|e| ApiError::wire(&e))?;
            check(&*self.authz, &t.as_authz_attrs(identity))?;
            if !info.is_resource_request() && is_public_probe_route(info) {
                return Ok(PreBodyDecision::SkipBody);
            }
            Ok(PreBodyDecision::Allow)
        })
    }

    /// Serves one request.
    pub async fn handle(&self, req: &RestRequest<'_>) -> RestReply {
        self.handle_with_method_inner(req.method.as_str(), req, false)
            .await
    }

    /// Serves one request while preserving the original raw HTTP method token
    /// for non-resource authorization (`requestinfo.go:132`).
    pub async fn handle_with_method(&self, raw_method: &str, req: &RestRequest<'_>) -> RestReply {
        self.handle_with_method_inner(raw_method, req, false).await
    }

    /// Like [`Self::handle_with_method`], for callers (`https.rs`) that have
    /// already authorized the request once via [`Self::authorize_request_with_method`]
    /// with the SAME `raw_method`, `req.target` and `req.identity`: the
    /// attributes that check authorized are not authorized again (see
    /// `pre_authorized_once`).
    pub async fn handle_preauthorized_with_method(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> RestReply {
        self.handle_with_method_inner(raw_method, req, true).await
    }

    async fn handle_with_method_inner(
        &self,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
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
                        self.serve_routed(&info, query_err, raw_method, req, pre_authorized, bound)
                            .await
                    }
                }
            }
            Err(e) => Err(ApiError::wire(&e)),
        };
        let mut reply = res.unwrap_or_else(|e| {
            RestReply::Response(error_response_for(req.accept, req.target, &e))
        });
        if !req.raw_items {
            if let RestReply::Response(resp) = &mut reply {
                maybe_gzip_response(resp, req.accept_encoding, req.accept);
            }
        }
        reply
    }

    /// A parsed request, served under its request deadline (`bound`,
    /// [`crate::request_deadline`]).
    async fn serve_routed(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        raw_method: &str,
        req: &RestRequest<'_>,
        pre_authorized: bool,
        bound: crate::request_deadline::Started,
    ) -> ApiResult<RestReply> {
        // A write admitted by the built-in chain may warn too
        // (`PodSecurity` `warn`), even when `enforce` denies, so it
        // also gets a warning sink.
        let writes = !matches!(req.method, Method::Get | Method::Head);
        if self.hooks.active() || (writes && self.cfg.admission.is_some()) {
            let routed = bound
                .run(|| self.dispatch_refreshed(info, query_err, raw_method, req, pre_authorized));
            let (r, warnings) = Box::pin(crate::webhook::collect_warnings(routed)).await;
            match r {
                Ok(reply) => with_warnings(Ok(reply), warnings),
                Err(e) => {
                    let mut resp = error_response_for(req.accept, req.target, &e);
                    resp.warnings.extend(warnings);
                    Ok(RestReply::Response(resp))
                }
            }
        } else {
            // Inline, as before the deadline: a warm read boxes no
            // dispatch future (`tests/alloc.rs`).
            bound
                .run(|| self.dispatch_refreshed(info, query_err, raw_method, req, pre_authorized))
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
        pre_authorized: bool,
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
        self.dispatch(info, query_err, raw_method, req, pre_authorized)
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
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        self.ensure_rbac_fresh().await?;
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
                self.resource(info, query_err, raw_method, req, pre_authorized)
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
            _ => return Err(ApiError::route_not_found()),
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
        let pretty = n.pretty() || info.query.pretty();
        let mut reply = match (info.api_prefix, info.api_group, info.api_version) {
            ("api", _, "") => message_reply(n, pretty, 200, &discovery::api_versions_of(&snap)),
            ("api", _, v) => {
                message_reply(n, pretty, 200, &discovery::resource_list_of(&snap, "", v)?)
            }
            ("apis", "", _) => message_reply(n, pretty, 200, &discovery::group_list_of(&snap)),
            ("apis", g, "") => message_reply(n, pretty, 200, &discovery::group_of(&snap, g)?),
            ("apis", g, v) => {
                message_reply(n, pretty, 200, &discovery::resource_list_of(&snap, g, v)?)
            }
            _ => Err(ApiError::route_not_found()),
        }?;
        if let RestReply::Response(r) = &mut reply {
            r.headers.push(("Vary", "Accept".to_owned()));
        }
        Ok(reply)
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
        pre_authorized: bool,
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
            if let Some(reply) = Box::pin(self.try_legacy_core(info, req, pre_authorized)).await? {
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
                return Box::pin(self.metrics_resource(info, query_err, req)).await;
            }
            if self.crds.is_some() {
                // Cold: only requests no built-in serves reach the CRD path.
                return Box::pin(self.cr_route(info, query_err, req)).await;
            }
            if let Some(reply) = self.try_empty_crd_list(info, query_err.as_ref(), req)? {
                return Ok(reply);
            }
            return Err(ApiError::route_not_found());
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
            pre_authorized && query_err.is_none(),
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
        // Reject unsatisfiable `Accept-Encoding` (neither `identity` nor
        // `gzip` acceptable) before running any resource handler so mutating
        // requests (POST/PUT/PATCH/DELETE/DELETE-collection) never commit
        // writes only to fail content-coding negotiation afterwards.
        if !req.raw_items && verb != Verb::Watch && req.method != Method::Options {
            if let Some(resp) = unacceptable_encoding_response(req.accept_encoding, req.accept) {
                return Ok(RestReply::Response(resp));
            }
        }
        let call = Call {
            info,
            req,
            ns: if def.namespaced { info.namespace } else { "" },
            verb,
            manager: manager_or_user_agent(info.query.field_manager, req.user_agent),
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

    /// A request for a resource no built-in serves: follow persisted CRD
    /// changes (`503` until the first load succeeded), then serve the
    /// custom resource of the current snapshot.
    async fn cr_route(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        req: &RestRequest<'_>,
    ) -> ApiResult<RestReply> {
        self.crd_ready(query_err.is_some() || request_dry_run(info, req))
            .await?;
        let cr = self.crds.as_ref().and_then(|st| {
            st.registry
                .load()
                .resolve(info.api_group, info.api_version, info.resource)
        });
        let Some((crd, ver)) = cr else {
            return Err(ApiError::route_not_found());
        };
        self.cr_resource(info, query_err, req, crate::crd::rest::CrRef { crd, ver })
            .await
    }

    /// Static per-kind dispatch, awaited inline (no future box per request;
    /// see [`Self::resource_kind`]). Subresources that belong to a small fixed
    /// subset of kinds (`/scale`, pod `binding`/`eviction`, ServiceAccount
    /// `token`) dispatch before `with_kind!` so they are not monomorphized
    /// across all 64 built-in kinds.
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
            _ => crate::with_kind!(id, |K| self.resource_kind::<K>(call).await),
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

    /// One built-in request, awaited inline from [`Self::handle`]: reads
    /// (`get` / `list` / `watch`, a few hundred bytes of state) and PATCH
    /// (which boxes its own large merge / apply step) allocate no future
    /// box; only the write handlers holding whole decoded objects across
    /// store awaits (kilobytes each) are boxed, so the request future stays
    /// small (`clippy::large_futures`).
    async fn resource_kind<K: ApiKind>(&self, c: &Call<'_, '_>) -> ApiResult<RestReply> {
        let ns = scope_ns::<K>(c.ns);
        let reply = match (c.verb, c.info.subresource) {
            (Verb::Get, "" | "status" | "approval" | "ephemeralcontainers" | "resize") => {
                self.get_reply::<K>(c, ns).await
            }
            (Verb::List, "") => self.list_reply::<K>(c, ns).await,
            (Verb::Watch, "") => self.watch_reply::<K>(c, ns).await,
            (Verb::Create, "") => Box::pin(self.create_reply::<K>(c, ns)).await,
            (
                Verb::Update,
                "" | "status" | "finalize" | "approval" | "ephemeralcontainers" | "resize",
            ) => Box::pin(self.update_reply::<K>(c, ns)).await,
            (Verb::Patch, "" | "status" | "approval" | "ephemeralcontainers" | "resize") => {
                self.patch_reply::<K>(c, ns).await
            }
            (Verb::Delete, "") => Box::pin(self.delete_reply::<K>(c, ns)).await,
            (Verb::DeleteCollection, "") => {
                Box::pin(self.delete_collection_reply::<K>(c, ns)).await
            }
            (_, _) => Err(ApiError::method_not_allowed()),
        };
        match K::DEPRECATION_WARNING {
            Some(w) => with_warnings(reply, vec![w.to_owned()]),
            None => reply,
        }
    }

    async fn get_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Get)?;
        Self::validate_table_opts(c, n)?;
        let o = self.get::<K>(ns, c.name(), c.q().resource_version).await?;
        self.object_reply(c, n, 200, &o, Vec::new())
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

    fn object_reply<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        n: Negotiated,
        code: u16,
        obj: &K,
        warnings: Vec<String>,
    ) -> ApiResult<RestReply> {
        let pretty = c.pretty(n);
        let body = match n.target {
            Target::Object => encode_msg(obj, n.format, pretty)?,
            Target::Table => {
                let opts = self.table_opts(c, n)?;
                let t = K::table(core::slice::from_ref(obj), None, &opts)
                    .map_err(|e| ApiError::wire(&e))?;
                encode_msg(&t, n.format, pretty)?
            }
            Target::PartialObjectMetadata => {
                let mut out = Vec::new();
                let r = if n.format == WireFormat::Protobuf {
                    rk_wire::encode_partial_protobuf(obj, n.meta_version, &mut out)
                } else {
                    rk_wire::encode_partial_json(obj, n.meta_version, &mut out)
                };
                r.map_err(|e| ApiError::wire(&e))?;
                finish_partial_bytes(n.format, out)?
            }
            // Upstream `endpoints/handlers/response.go:438`.
            Target::PartialObjectMetadataList => {
                return Err(ApiError::not_acceptable(format!(
                    "you requested PartialObjectMetadataList, but the requested object is not a list (*{}.{})",
                    K::DEF.go_pkg(),
                    K::DEF.kind,
                )));
            }
        };
        Ok(RestReply::Response(RestResponse {
            code,
            content_type: n.content_type(),
            body,
            warnings,
            resource_version: obj.meta().resource_version.clone(),
            is_status: false,
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
        }))
    }

    fn items_reply<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        n: Negotiated,
        meta: ListMeta,
        mut items: Vec<K>,
    ) -> ApiResult<RestReply> {
        if c.req.raw_items {
            let mut raw = Vec::with_capacity(items.len());
            for mut it in items {
                it.stamp_type_meta();
                raw.push(RawItem {
                    body: encode_msg(&it, n.format, false)?,
                    // Encoded: the owned item's String moves (no clone).
                    resource_version: core::mem::take(&mut it.meta_mut().resource_version),
                });
            }
            return Ok(RestReply::List(RawList {
                format: n.format,
                meta,
                items: raw,
            }));
        }
        let pretty = c.pretty(n);
        let count = items.len();
        let body = match n.target {
            Target::Object => encode_list_msg(&K::new_list(meta, items), count, n.format, pretty)?,
            Target::Table => {
                let opts = self.table_opts(c, n)?;
                items.iter_mut().for_each(ApiKind::stamp_type_meta);
                let t = K::table(&items, Some(&meta), &opts).map_err(|e| ApiError::wire(&e))?;
                encode_list_msg(&t, count, n.format, pretty)?
            }
            // Upstream `endpoints/handlers/response.go:418`.
            Target::PartialObjectMetadata => {
                return Err(ApiError::not_acceptable(format!(
                    "you requested PartialObjectMetadata, but the requested object is a list (*{}.{})",
                    K::DEF.go_pkg(),
                    K::DEF.list_kind,
                )));
            }
            Target::PartialObjectMetadataList => {
                let list = K::new_list(meta, items);
                let mut out = Vec::new();
                let r = if n.format == WireFormat::Protobuf {
                    rk_wire::encode_partial_list_protobuf(&list, n.meta_version, &mut out)
                } else {
                    rk_wire::encode_partial_list_json(&list, n.meta_version, &mut out)
                };
                r.map_err(|e| ApiError::wire(&e))?;
                finish_partial_bytes(n.format, out)?
            }
        };
        Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            body,
            headers: vec![("Cache-Control", "no-cache, private".to_owned())],
            ..RestResponse::default()
        }))
    }

    async fn list_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::List)?;
        Self::validate_table_opts(c, n)?;
        let (meta, items) = self.list::<K>(ns, &list_params(c.q())).await?;
        self.items_reply(c, n, meta, items)
    }

    async fn watch_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Watch)?;
        let q = c.q();
        validate_watch(q)?;
        let field_selector = named_watch_selector(c.name(), q)?;
        let p = WatchParams {
            label_selector: q.label_selector.to_owned(),
            field_selector,
            resource_version: q.resource_version.to_owned(),
            send_initial_events: q.send_initial_events(),
            allow_bookmarks: q.allow_watch_bookmarks(),
        };
        let table = self.table_opts(c, n)?;
        let inner = self.watch::<K>(ns, &p).await?;
        let jitter = u64::from_le_bytes(self.random_bytes());
        let timeout = Some(watch_timeout(q.timeout_seconds(), jitter));
        Ok(RestReply::Watch(WatchResponse {
            content_type: n.content_type(),
            format: n.format,
            stream: Box::new(ErasedWatch {
                inner,
                format: n.format,
                target: n.target,
                table,
                clock: Arc::clone(&self.clock),
            }),
            timeout,
            warnings: Vec::new(),
        }))
    }

    async fn create_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        check_write_options("CreateOptions", c.q().field_manager)?;
        let (mut obj, mut warnings) = decode_object::<K>(c.req, c.q())?;
        check_type_meta(obj_type_meta(&mut obj), K::DEF)?;
        let (out, strategy_warnings) = self
            .create_with_warnings::<K>(ns, obj, &c.write_opts())
            .await?;
        warnings.extend(strategy_warnings);
        self.object_reply(c, n, 201, &out, warnings)
    }

    async fn pod_subresource(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_write_options("CreateOptions", c.q().field_manager)?;
        let w = c.write_opts();
        let warnings = if c.info.subresource == "binding" {
            let (b, warnings) = decode_body::<Binding>(c.req, c.q())?;
            self.bind(ns, c.name(), &b, &w).await?;
            warnings
        } else {
            let (e, warnings) = decode_body::<Eviction>(c.req, c.q())?;
            Box::pin(self.evict(ns, c.name(), &e, &w)).await?;
            warnings
        };
        with_warnings(
            status_reply(n, c.pretty(n), 201, &created_status()),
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

    async fn update_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        check_write_options("UpdateOptions", c.q().field_manager)?;
        let (mut obj, mut warnings) = decode_object::<K>(c.req, c.q())?;
        check_type_meta(obj_type_meta(&mut obj), K::DEF)?;
        let mode = match c.info.subresource {
            "status" => UpdateMode::Status,
            "finalize" => UpdateMode::Finalize,
            "approval" => UpdateMode::Approval,
            "ephemeralcontainers" => UpdateMode::EphemeralContainers,
            "resize" => UpdateMode::Resize,
            _ => UpdateMode::Main,
        };
        let (out, created, strategy_warnings) = self
            .update_put_with_warnings::<K>(ns, c.name(), obj, mode, &c.write_opts())
            .await?;
        warnings.extend(strategy_warnings);
        self.object_reply(c, n, if created { 201 } else { 200 }, &out, warnings)
    }

    async fn patch_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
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
            Some(kind) => Box::pin(self.merge_patch_reply::<K>(c, ns, n, kind, mode)).await,
            None => Box::pin(self.apply_reply::<K>(c, ns, n, mode)).await,
        }
    }

    /// JSON / merge / strategic merge PATCH (`GuaranteedUpdate` retry
    /// against the latest object unless the patch pins a resourceVersion).
    async fn merge_patch_reply<K: ApiKind>(
        &self,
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
            let (entry, mut cur) = self.fetch_obj::<K>(ns, c.name()).await?;
            cur.stamp_type_meta();
            let read_rev = entry.mod_rev;
            let cur_json = encode_msg(&cur, WireFormat::Json, false)?;
            let (raw, mut warnings) = patch::apply::<K>(kind, &cur_json, c.req.body, fv)?;
            let mut new: K = decode_patched_kind(kind, &raw, c.req.body, &opts, &mut warnings)?;
            new.apply_defaults();
            if let Err(e) = new.check_incoming() {
                return Err(match kind {
                    // `jsonPatcher.applyPatchToCurrentObject`
                    // (`apiserver/pkg/endpoints/handlers/patch.go:349-358`):
                    // `runtime.DecodeInto` runs `versioning.codec.Decode` ->
                    // `Convert_v1_*_To_*` and wraps any non-strict error in
                    // `422 Invalid` on field `"patch"`.
                    PatchKind::Json | PatchKind::Merge => patch_decode_invalid(c.req.body, e),
                    // `smpPatcher.applyPatchToCurrentObject`
                    // (`apiserver/pkg/endpoints/handlers/patch.go:472-475`):
                    // `unsafeConvertor.ConvertToVersion` returns the raw
                    // conversion error (`ErrorToAPIStatus` -> 500, `reason: ""`).
                    PatchKind::Strategic => ApiError::unknown_internal(e),
                });
            }
            mark_managed_fields_reset(&mut new, &raw);
            let patched_rv = new.meta().resource_version.as_str();
            let pinned = check_apply_rv(qr::<K>(), c.name(), Some(patched_rv), read_rev)?;
            if !pinned && !K::DEF.unconditional_update {
                return Err(unconditional_update_invalid::<K>(c.name()));
            }
            // Always pin the store CAS write to the exact revision the patch
            // read, so a non-apply PATCH can never fall through to
            // create-on-update if the object is concurrently deleted.
            new.meta_mut().resource_version = rv_string(read_rev);
            match self
                .update_with_warnings::<K>(ns, c.name(), new, mode, &c.write_opts())
                .await
            {
                Err(e) if e.code() == 409 && e.is_storage_race() => {}
                Err(e) => return Err(e),
                Ok((out, _, strategy_warnings)) => {
                    warnings.extend(strategy_warnings);
                    return self.object_reply(c, n, 200, &out, warnings);
                }
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// Server-side apply (`application/apply-patch+yaml`): applied onto
    /// the latest object (retrying lost races unless the configuration
    /// pins a resourceVersion), or onto the empty object — a create
    /// authorized as verb `create` too — when it does not exist (`201`).
    async fn apply_reply<K: ApiKind>(
        &self,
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
                Box::pin(self.apply_once::<K>(c, ns, mode, &req, &w)).await?
            {
                return self.object_reply(c, n, code, &out, warnings);
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// One apply round against the latest stored state. A configuration's
    /// own non-empty `metadata.resourceVersion` must equal the revision
    /// the merge input was read at (else a final `409`), and the write is
    /// always pinned to exactly that read revision — never to the
    /// configuration's version, which could otherwise authorize writing a
    /// merge of an older read over a newer concurrent update. A lost race
    /// (the typed storage-race marker only) re-applies from scratch unless
    /// the configuration pinned a version.
    async fn apply_once<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
        mode: UpdateMode,
        req: &ApplyRequest<'_>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<ApplyRound<K>> {
        let live = match self.fetch_obj::<K>(ns, c.name()).await {
            Ok((entry, mut cur)) => {
                cur.stamp_type_meta();
                Some((entry, cur))
            }
            Err(e) if e.code() == 404 && mode == UpdateMode::Main => None,
            Err(e) => return Err(e),
        };
        let out = crate::ssa::apply::<K>(live.as_ref().map(|(_, cur)| cur), req)?;
        let (mut new, mut warnings) = (out.obj, out.warnings);
        if let Err(e) = new.check_incoming() {
            // `structuredMergeManager.Apply`
            // (`apimachinery/pkg/util/managedfields/internal/structuredmerge.go:177-180`):
            // `toUnversioned` fails with `failed to convert to unversioned (...)`
            // (`ErrorToAPIStatus` -> 500, `reason: ""`).
            let gvk = format!("{}, Kind={}", K::DEF.api_version(), K::DEF.kind);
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
            check_create_uid(qr::<K>(), c.name(), &new.meta().uid)?;
            let new = self.apply_create_prepare::<K>(ns, c.name(), new, w).await?;
            return match self
                .create_named_with_warnings::<K>(ns, c.name(), new, w)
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
        let pinned = check_apply_rv(qr::<K>(), c.name(), out.pinned.as_deref(), entry.mod_rev)?;
        if out.pinned.is_some() && !pinned && !K::DEF.unconditional_update {
            return Err(unconditional_update_invalid::<K>(c.name()));
        }
        new.meta_mut().resource_version = read_rv;
        match self
            .update_with_warnings::<K>(ns, c.name(), new, mode, w)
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

    /// The create half of an apply: the name must match the URL, a
    /// configured resourceVersion is dropped and the caller must also be
    /// allowed to `create`.
    async fn apply_create_prepare<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        mut new: K,
        w: &WriteOpts<'_>,
    ) -> ApiResult<K> {
        if new.meta().name != name {
            return Err(ApiError::bad_request(format!(
                "the name of the object ({}) does not match the name on the URL ({name})",
                new.meta().name
            )));
        }
        self.authorize_create_on_update::<K>(ns, name, "", w.identity)
            .await?;
        new.meta_mut().resource_version.clear();
        Ok(new)
    }

    async fn delete_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        let opts = delete_options(c.req, c.q())?;
        let mut w = WriteOpts::new(c.req.identity, !opts.dry_run.is_empty());
        w.options = ClientOptions::Delete(&opts);
        match self.delete::<K>(ns, c.name(), &opts, &w).await? {
            DeleteOutcome::Deleted(o) if !K::DEF.return_deleted => {
                status_reply(n, c.pretty(n), 200, &deleted_status(&o))
            }
            DeleteOutcome::Deleted(o) | DeleteOutcome::Unfilled(o) => {
                self.object_reply(c, n, 200, &o, Vec::new())
            }
            DeleteOutcome::Pending(o) => {
                let code = if opts.orphan_dependents == Some(false) {
                    202
                } else {
                    200
                };
                self.object_reply(c, n, code, &o, Vec::new())
            }
        }
    }

    async fn delete_collection_reply<K: ApiKind>(
        &self,
        c: &Call<'_, '_>,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::List)?;
        Self::validate_table_opts(c, n)?;
        // Upstream `endpoints/handlers/delete.go:242-247` validates
        // `ListOptions` (including `sendInitialEvents`) before decoding
        // `DeleteOptions` and before listing.
        let list = list_params(c.q());
        validate_list_params(&list)?;
        let opts = delete_options(c.req, c.q())?;
        let mut w = WriteOpts::new(c.req.identity, !opts.dry_run.is_empty());
        w.options = ClientOptions::DeleteCollection(&opts);
        let (meta, mut items) = self.delete_collection::<K>(ns, &list, &opts, &w).await?;
        items.iter_mut().for_each(clear_type_meta);
        self.items_reply(c, n, meta, items)
    }
}

/// Whether PATCH accepts server-side apply (`application/apply-patch+yaml`).
/// The OpenAPI patch contract is derived from [`PATCH_MEDIA_TYPES`], so it can
/// never advertise more than [`patch_kind`] accepts.
pub const SERVER_SIDE_APPLY: bool = true;

/// Every PATCH `Content-Type` [`patch_kind`] accepts, in upstream
/// OpenAPI `consumes` order.
pub const PATCH_MEDIA_TYPES: [&str; 4] = [
    "application/json-patch+json",
    "application/merge-patch+json",
    "application/strategic-merge-patch+json",
    "application/apply-patch+yaml",
];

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
fn not_acceptable_encoding(accept: &str) -> RestResponse {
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
    let (can_gzip, can_identity) = crate::httpcache::encoding_acceptability(accept_encoding);
    (!can_identity && !can_gzip).then(|| not_acceptable_encoding(accept))
}

/// Applies RFC 9110 §12.5.3 `Accept-Encoding` negotiation to non-cached
/// responses:
/// * When `identity` is rejected (`identity;q=0` or `*;q=0`) and `gzip` is
///   also unacceptable, replaces the response with `406 Not Acceptable` and
///   `Vary: Accept-Encoding`.
/// * When `gzip` is acceptable and either the body is `>= 128 KiB` (upstream
///   `defaultGzipThresholdBytes`) or `identity` is rejected, compresses with
///   `Content-Encoding: gzip` and adds `Vary: Accept-Encoding`.
/// * When a large (`>= 128 KiB`) response is served with `identity`, still
///   adds `Vary: Accept-Encoding` so caches distinguish gzip and identity
///   variants.
///
/// Discovery / OpenAPI responses served via [`crate::httpcache::serve`]
/// already carry `ETag` and handle their own gzip + `Vary` + ETag suffix, so
/// they are left untouched here.
fn maybe_gzip_response(resp: &mut RestResponse, accept_encoding: &str, accept: &str) {
    if resp.code == 304
        || resp.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("Content-Encoding") || k.eq_ignore_ascii_case("ETag")
        })
    {
        return;
    }
    let (can_gzip, can_identity) = crate::httpcache::encoding_acceptability(accept_encoding);
    if !can_identity && !can_gzip {
        if resp.code == 406 && resp.is_status && vary_has_accept_encoding(resp) {
            return;
        }
        *resp = not_acceptable_encoding(accept);
        return;
    }
    let large = resp.body.len() >= crate::httpcache::GZIP_MIN_BYTES;
    if can_gzip && (large || !can_identity) {
        resp.body = crate::httpcache::gzip_fast(&resp.body);
        resp.headers.push(("Content-Encoding", "gzip".to_owned()));
        ensure_vary_accept_encoding(resp);
    } else if large {
        ensure_vary_accept_encoding(resp);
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

/// The decoded body's `apiVersion` / `kind`, read in place: `type_meta_mut`
/// is a plain field accessor (the only way the trait exposes it), so the
/// object is neither cloned nor changed.
fn obj_type_meta<K: ApiKind>(obj: &mut K) -> &TypeMeta {
    obj.type_meta_mut()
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
        maybe_gzip_response(&mut small, "gzip", "application/json");
        assert!(small.headers.is_empty());
        assert_eq!(small.body.len(), 1024);

        // `gzip, identity;q=0` forces gzip even below the 128 KiB threshold.
        let mut small_force_gz = RestResponse {
            code: 200,
            content_type: "application/json",
            body: vec![b'a'; 1024],
            ..RestResponse::default()
        };
        maybe_gzip_response(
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
            maybe_gzip_response(&mut not_acc, bad_ae, "application/json");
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
        maybe_gzip_response(&mut large, "gzip", "application/json");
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
            maybe_gzip_response(&mut refused, ae, "application/json");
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
