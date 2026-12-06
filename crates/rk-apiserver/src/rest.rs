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
use rk_api_meta::{DeleteOptions, ListMeta, Status, StatusDetails, TypeMeta};
use rk_api_policy::Eviction;
use rk_client_api::Identity;
use rk_store_api::{KvStore, Revision, WatchCursor};
use rk_wire::{
    DecodeOptions, EndpointKind, EventType, IncludeObject, Method, Negotiated, NegotiationContext,
    NonResourcePath, PropagationPolicy, QueryOptions, RequestInfo, RequestKind,
    ResourceVersionMatch, ScratchBuf, ServedFormats, TableOptions, Target, UrlScratch, Verb,
    WireFormat,
};

use crate::aggregated::{self, Root, RootChoice};
use crate::auth::{AuthzAttributes, check};
use crate::discovery::{self, Health};
use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::patch::{self, PatchKind};
use crate::pipeline::{
    ApiPipeline, Clock, DeleteOutcome, ListParams, MAX_RETRIES, UpdateMode, WriteOpts,
    clear_type_meta, qr, rv_string, scope_ns, unconditional_update_invalid,
};
use crate::registry::{self, ResourceDef, ResourceId};
use crate::ssa::{
    ApplyRequest, Tracking, check_patch_options, check_write_options, manager_or_user_agent,
};
use crate::watch::{KindWatch, WatchItem, WatchParams, bookmark_object};

/// Served wire formats (JSON + YAML + protobuf).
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
}

/// Encodes any message in `format`.
pub(crate) fn encode_msg<M: Message>(
    m: &M,
    format: WireFormat,
    pretty: bool,
) -> ApiResult<Vec<u8>> {
    let wire_fmt = if format == WireFormat::Yaml {
        WireFormat::Json
    } else {
        format
    };
    let mut out = Vec::with_capacity(256);
    SCRATCH
        .with(|cell| {
            let mut fresh = ScratchBuf::new();
            // Re-entrant use (never expected) falls back to a fresh buffer.
            let mut guard = cell.try_borrow_mut();
            let tmp = guard.as_deref_mut().unwrap_or(&mut fresh);
            let r = rk_wire::encode(
                m,
                wire_fmt,
                pretty && format != WireFormat::Yaml,
                &mut out,
                tmp,
            );
            tmp.reset();
            r
        })
        .map_err(|e| ApiError::wire(&e))?;
    if format == WireFormat::Yaml {
        return crate::yaml::json_to_yaml(&out);
    }
    Ok(out)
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
    rk_wire::negotiate_output(
        accept,
        &NegotiationContext {
            served: SERVED,
            endpoint,
            tables: true,
        },
    )
    .map_err(|e| ApiError::wire(&e))
}

/// Encodes `err` as a `Status` response honoring `Accept` (JSON fallback).
#[must_use]
pub fn error_response(accept: &str, err: &ApiError) -> RestResponse {
    error_response_pretty(accept, err, false)
}

/// [`error_response`], pretty-printed when `pretty` (upstream
/// `responsewriters.ErrorNegotiated` negotiates errors like objects,
/// including `isPrettyPrint`: [`rk_wire::url::pretty_print`]).
pub fn error_response_pretty(accept: &str, err: &ApiError, pretty: bool) -> RestResponse {
    let n = negotiate(accept, EndpointKind::Other).unwrap_or_default();
    let (format, ct) = if matches!(
        n.format,
        WireFormat::Protobuf | WireFormat::Json | WireFormat::Yaml
    ) {
        (n.format, n.content_type())
    } else {
        (WireFormat::Json, "application/json")
    };
    let body = encode_msg(err.status(), format, pretty || n.pretty()).unwrap_or_default();
    RestResponse {
        code: err.code(),
        content_type: ct,
        body,
        is_status: true,
        headers: vec![("Cache-Control", "no-cache, private".to_owned())],
        ..RestResponse::default()
    }
}

/// Whether an unroutable path ([`rk_wire::WireErrorKind::UnroutablePath`])
/// misses every go-restful root, i.e. its first segment is empty, `.` or
/// `..`: upstream's director hands it to the non-go-restful mux, whose
/// `NotFound` handler answers plain text
/// (`staging/src/k8s.io/apiserver/pkg/server/handler.go:146-160`,
/// `staging/src/k8s.io/apiserver/pkg/server/mux/pathrecorder.go`).
fn outside_api_roots(target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let first = path
        .strip_prefix('/')
        .map_or("", |rest| rest.split('/').next().unwrap_or(""));
    let decoded = first.to_ascii_lowercase().replace("%2e", ".");
    decoded.is_empty() || decoded == "." || decoded == ".."
}

/// go-restful's route-selection `Accept` check, run before any handler
/// negotiates (`github.com/emicklei/go-restful/v3@v3.13.0/jsr311.go:132-154`,
/// `route.go:86-111`): only the first `Accept` header counts, and some
/// comma-separated range, its parameters dropped, must be `*/*` or exactly
/// one of the route's `Produces` (no `type/*` wildcard). Otherwise the
/// generic `406` lists those `Produces`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/installer.go:825-1067`):
/// the serializer media types, plus the watch stream types on the list and
/// watch routes and `text/plain` first on `pods/log`; connect subresources
/// produce `*/*`.
fn go_restful_accept(accept: &str, routed_verb: Verb, subresource: &str) -> ApiResult<()> {
    const MEDIA: &str = "application/json, application/yaml, application/vnd.kubernetes.protobuf";
    const STREAM: &str =
        "application/json;stream=watch, application/vnd.kubernetes.protobuf;stream=watch";
    const PRODUCES: [&str; 4] = [
        "application/json",
        "application/yaml",
        "application/vnd.kubernetes.protobuf",
        "text/plain",
    ];
    if matches!(subresource, "exec" | "attach" | "portforward" | "proxy") {
        return Ok(());
    }
    let log = subresource == "log";
    let produces = PRODUCES.get(..if log { 4 } else { 3 }).unwrap_or(&PRODUCES);
    let ok = accept.trim_matches(' ').is_empty()
        || accept.split(',').any(|range| {
            let m = range.split(';').next().unwrap_or("").trim_matches(' ');
            m == "*/*" || produces.contains(&m)
        });
    if ok {
        return Ok(());
    }
    let available = if log {
        format!("text/plain, {MEDIA}")
    } else if matches!(routed_verb, Verb::List | Verb::Watch) {
        format!("{MEDIA}, {STREAM}")
    } else {
        MEDIA.to_owned()
    };
    Err(ApiError::not_acceptable_route(&available))
}

/// Upstream's storage `KeyFunc` name check (`content.IsPathSegmentName`,
/// `staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:281-306`,
/// `staging/src/k8s.io/apimachinery/pkg/api/validate/content/path.go:37-62`):
/// a named request for `.`, `..` or a name holding `%` is `400` `Name
/// parameter invalid` after authorization and before any storage access.
/// Lists and watches never build a key from the name. A PUT whose body names
/// another object fails the earlier URL name check
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/update.go`
/// `checkName`) instead.
pub(crate) fn check_path_segment_name(
    info: &RequestInfo<'_>,
    req: &RestRequest<'_>,
) -> ApiResult<()> {
    let name: &str = &info.name;
    // Only the routes `ApiPipeline::resource_kind` serves reach a store key; a
    // verb a subresource does not register stays its `405`.
    let keyed = matches!(
        (info.verb, info.subresource),
        (
            Verb::Get | Verb::Patch,
            "" | "status" | "approval" | "scale"
        ) | (
            Verb::Update,
            "" | "status" | "finalize" | "approval" | "scale"
        ) | (Verb::Delete, "")
            | (Verb::Create, "binding" | "eviction" | "token")
    );
    if name.is_empty() || !keyed {
        return Ok(());
    }
    match path_segment_name_invalid(name) {
        Some(why) => Err(invalid_path_segment_name(info, req, name, why)),
        None => Ok(()),
    }
}

/// `content.IsPathSegmentName(name)`: why `name` cannot be a storage key
/// segment (`/` never reaches a routed name).
pub(crate) fn path_segment_name_invalid(name: &str) -> Option<&'static str> {
    match name {
        "." => Some("may not be '.'"),
        ".." => Some("may not be '..'"),
        n if n.contains('%') => Some("may not contain '%'"),
        _ => None,
    }
}

/// The `400` of an invalid storage key name (`store.go:290,302`).
#[cold]
#[inline(never)]
pub(crate) fn name_parameter_invalid(name: &str, why: &str) -> ApiError {
    ApiError::bad_request(format!("Name parameter invalid: {name:?}: {why}"))
}

#[cold]
#[inline(never)]
fn invalid_path_segment_name(
    info: &RequestInfo<'_>,
    req: &RestRequest<'_>,
    name: &str,
    why: &str,
) -> ApiError {
    if info.verb == Verb::Update && info.subresource.is_empty() {
        if let Ok(obj) = serde_json::from_slice::<serde_json::Value>(req.body) {
            let body_name = obj
                .pointer("/metadata/name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if body_name != name {
                return ApiError::bad_request(format!(
                    "the name of the object ({body_name}) does not match the name on the URL ({name})"
                ));
            }
        }
    }
    name_parameter_invalid(name, why)
}

/// Whether `e` is go-restful's generic unmatched-route `404`
/// ([`ApiError::route_not_found`]).
fn is_route_not_found(e: &ApiError) -> bool {
    let s = e.status();
    s.code == 404
        && s.message == "the server could not find the requested resource"
        && s.details
            .as_deref()
            .is_some_and(|d| d.name.is_empty() && d.kind.is_empty())
}

/// Go `http.NotFound`: `404 page not found` as `text/plain`.
#[cold]
#[inline(never)]
pub(crate) fn page_not_found() -> RestReply {
    RestReply::Response(RestResponse {
        code: 404,
        content_type: "text/plain; charset=utf-8",
        body: b"404 page not found\n".to_vec(),
        headers: vec![("X-Content-Type-Options", "nosniff".to_owned())],
        ..RestResponse::default()
    })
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

/// A review body decode with upstream's `transformDecodeError` framing for
/// the endpoint's kind (`M::GVK`).
/// Negotiates the request input format and normalizes YAML bodies into JSON
/// bytes up front so every downstream decoder, `TypeMeta` check, decode-error
/// formatter, and `managedFields` reset detector runs through the single
/// existing JSON path (`staging/src/k8s.io/apimachinery/pkg/runtime/serializer/json/json.go:140-147`).
fn normalize_request_body<'a>(
    req: &'a RestRequest<'a>,
    fv: rk_wire::FieldValidation,
    warnings: &mut Vec<String>,
) -> ApiResult<(WireFormat, std::borrow::Cow<'a, [u8]>)> {
    let format =
        rk_wire::negotiate_input(req.content_type, SERVED).map_err(|e| ApiError::wire(&e))?;
    if format == WireFormat::Yaml && !req.body.is_empty() {
        let json_bytes = crate::yaml::yaml_to_json(req.body, fv, warnings)?;
        return Ok((WireFormat::Json, std::borrow::Cow::Owned(json_bytes)));
    }
    Ok((format, std::borrow::Cow::Borrowed(req.body)))
}

pub(crate) fn decode_body_for_review<M: Message>(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(M, Vec<String>)> {
    let mut warnings = Vec::new();
    let (format, body) = normalize_request_body(req, q.field_validation, &mut warnings)?;
    let opts = DecodeOptions::with_validation(q.field_validation);
    let m = if req.body.is_empty() {
        Err(ApiError::bad_request("the request body must not be empty"))
    } else {
        rk_wire::decode::<M>(&body, format, &opts, &mut warnings).map_err(|e| ApiError::wire(&e))
    }
    .map_err(|e| match M::GVK {
        Some(g) => transform_decode_error_with_body(
            g.kind,
            &format!("{}/{}", g.group, g.version),
            format,
            &body,
            e,
        ),
        None => e,
    })?;
    Ok((m, warnings))
}

pub(crate) fn decode_body<M: Message>(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(M, Vec<String>)> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let mut warnings = Vec::new();
    let (format, body) = normalize_request_body(req, q.field_validation, &mut warnings)?;
    let opts = DecodeOptions::with_validation(q.field_validation);
    let m = rk_wire::decode::<M>(&body, format, &opts, &mut warnings)
        .map_err(|e| ApiError::wire(&e))?;
    Ok((m, warnings))
}

/// Decodes a kind body and applies scheme defaulting (upstream defaults on
/// decode).
fn decode_object<K: ApiKind>(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<(K, Vec<String>)> {
    let mut warnings = Vec::new();
    let (format, body) = normalize_request_body(req, q.field_validation, &mut warnings)?;
    let opts = DecodeOptions::with_validation(q.field_validation);
    let mut obj = if req.body.is_empty() {
        Err(ApiError::bad_request("the request body must not be empty"))
    } else {
        rk_wire::decode::<K>(&body, format, &opts, &mut warnings).map_err(|e| ApiError::wire(&e))
    }
    .map_err(|e| {
        transform_decode_error_with_body(K::DEF.kind, K::DEF.api_version(), format, &body, e)
    })?;
    obj.apply_defaults();
    // Inspect the normalized JSON bytes (not raw YAML) so YAML PUT with
    // `metadata.managedFields: []` clears ownership (`fieldmanager.go:96`).
    mark_managed_fields_reset(&mut obj, &body);
    Ok((obj, warnings))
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
    let api_version = if tm.api_version.is_empty() {
        def.api_version()
    } else {
        tm.api_version.as_str()
    };
    let kind = if tm.kind.is_empty() {
        def.kind
    } else {
        tm.kind.as_str()
    };
    if api_version == def.api_version() && kind == def.kind {
        return Ok(());
    }
    Err(type_meta_mismatch(api_version, kind, def))
}

/// The `400` upstream answers when a create / update body names another
/// `apiVersion` / `kind` (`transformDecodeError`,
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/rest.go:244-256`): a
/// kind the scheme knows in that version fails conversion to the endpoint's
/// internal type, anything else is not registered in the legacy scheme
/// (`staging/src/k8s.io/apimachinery/pkg/runtime/{converter,scheme,error}.go`).
#[cold]
#[inline(never)]
fn type_meta_mismatch(api_version: &str, kind: &str, def: &ResourceDef) -> ApiError {
    type_meta_mismatch_for(api_version, kind, def.kind, def.group)
}

/// Kinds the legacy scheme registers that no [`registry::ALL`] entry serves
/// (the review and `TokenRequest` endpoints).
const REVIEW_KINDS: [(&str, &str); 7] = [
    ("authentication.k8s.io/v1", "TokenReview"),
    ("authentication.k8s.io/v1", "SelfSubjectReview"),
    ("authentication.k8s.io/v1", "TokenRequest"),
    ("authorization.k8s.io/v1", "SelfSubjectAccessReview"),
    ("authorization.k8s.io/v1", "SelfSubjectRulesReview"),
    ("authorization.k8s.io/v1", "SubjectAccessReview"),
    ("authorization.k8s.io/v1", "LocalSubjectAccessReview"),
];

/// [`type_meta_mismatch`] for an endpoint of `target_kind` in `target_group`.
#[cold]
#[inline(never)]
pub(crate) fn type_meta_mismatch_for(
    api_version: &str,
    kind: &str,
    target_kind: &str,
    target_group: &str,
) -> ApiError {
    let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
    let known = registry::in_group_version(group, version).any(|d| d.kind == kind)
        || REVIEW_KINDS.contains(&(api_version, kind));
    let inner = if known {
        // The internal package of the endpoint's type (`core.Pod`,
        // `apps.Deployment`, `rbac.Role`; `events.k8s.io` stores `core.Event`).
        let internal = match target_group {
            "" | "events.k8s.io" => "core",
            g => g.split('.').next().unwrap_or(g),
        };
        format!("converting ({version}.{kind}) to ({internal}.{target_kind}): unknown conversion")
    } else {
        format!(
            "no kind {kind:?} is registered for version {api_version:?} in scheme \"pkg/api/legacyscheme/scheme.go:30\""
        )
    };
    ApiError::bad_request(format!(
        "{kind} in version {version:?} cannot be handled as a {target_kind}: {inner}"
    ))
}

/// The serializers' `apiVersion` / `kind` peek, `json.Unmarshal` into
/// `struct{ APIVersion, Kind string }` (`SimpleMetaFactory.Interpret`,
/// `staging/src/k8s.io/apimachinery/pkg/runtime/serializer/json/meta.go:45-60`):
/// the pair, or Go `encoding/json` syntax / type error text.
pub(crate) fn peek_type_meta(body: &[u8]) -> Result<(String, String), String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Err("unexpected end of JSON input".to_owned());
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Err(go_json_syntax_error(body));
    };
    peek_type_meta_of(&v)
}

/// Formats a byte like Go's `strconv.QuoteRune(rune(b))` for `encoding/json`
/// `SyntaxError` messages.
#[cold]
#[inline(never)]
fn go_quote_byte(b: u8) -> String {
    match b {
        b'\'' => "'\\''".to_owned(),
        b'\\' => "'\\\\'".to_owned(),
        b'\n' => "'\\n'".to_owned(),
        b'\r' => "'\\r'".to_owned(),
        b'\t' => "'\\t'".to_owned(),
        0x20..=0x7E => format!("'{}'", char::from(b)),
        _ => format!("'\\x{b:02x}'"),
    }
}

/// Go `encoding/json/scanner.go` syntax-error wording on an already-known
/// invalid JSON byte slice (cold path).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn go_json_syntax_error(body: &[u8]) -> String {
    #[derive(Clone, Copy)]
    enum Container {
        Object,
        Array,
    }
    #[derive(Clone, Copy)]
    enum State {
        BeginValue,
        BeginValueOrEmpty,
        BeginObjectKey,
        BeginObjectKeyAfterComma,
        AfterObjectKey,
        AfterValue,
        AfterTopLevel,
    }

    let mut stack: Vec<Container> = Vec::new();
    let mut state = State::BeginValue;
    let mut i = 0;

    let skip_ws = |b: &[u8], idx: &mut usize| {
        while let Some(&c) = b.get(*idx) {
            if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                *idx += 1;
            } else {
                break;
            }
        }
    };

    let scan_string = |b: &[u8], idx: &mut usize| -> Result<(), String> {
        *idx += 1; // opening '"'
        while let Some(&c) = b.get(*idx) {
            if c == b'"' {
                *idx += 1;
                return Ok(());
            }
            if c < 0x20 {
                return Err(format!(
                    "invalid character {} in string literal",
                    go_quote_byte(c)
                ));
            }
            if c == b'\\' {
                *idx += 1;
                let Some(&esc) = b.get(*idx) else {
                    return Err("unexpected end of JSON input".to_owned());
                };
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *idx += 1,
                    b'u' => {
                        *idx += 1;
                        for _ in 0..4 {
                            let Some(&h) = b.get(*idx) else {
                                return Err("unexpected end of JSON input".to_owned());
                            };
                            if !h.is_ascii_hexdigit() {
                                return Err(format!(
                                    "invalid character {} in \\u hexadecimal character escape",
                                    go_quote_byte(h)
                                ));
                            }
                            *idx += 1;
                        }
                    }
                    _ => {
                        return Err(format!(
                            "invalid character {} in string escape code",
                            go_quote_byte(esc)
                        ));
                    }
                }
            } else {
                *idx += 1;
            }
        }
        Err("unexpected end of JSON input".to_owned())
    };

    loop {
        skip_ws(body, &mut i);
        let Some(&c) = body.get(i) else {
            return "unexpected end of JSON input".to_owned();
        };
        match state {
            State::BeginObjectKey => {
                if c == b'}' {
                    i += 1;
                    stack.pop();
                    state = if stack.is_empty() {
                        State::AfterTopLevel
                    } else {
                        State::AfterValue
                    };
                    continue;
                }
                if c != b'"' {
                    return format!(
                        "invalid character {} looking for beginning of object key string",
                        go_quote_byte(c)
                    );
                }
                if let Err(msg) = scan_string(body, &mut i) {
                    return msg;
                }
                state = State::AfterObjectKey;
            }
            State::BeginObjectKeyAfterComma => {
                if c != b'"' {
                    return format!(
                        "invalid character {} looking for beginning of object key string",
                        go_quote_byte(c)
                    );
                }
                if let Err(msg) = scan_string(body, &mut i) {
                    return msg;
                }
                state = State::AfterObjectKey;
            }
            State::AfterObjectKey => {
                if c != b':' {
                    return format!("invalid character {} after object key", go_quote_byte(c));
                }
                i += 1;
                state = State::BeginValue;
            }
            State::BeginValueOrEmpty => {
                if c == b']' {
                    i += 1;
                    stack.pop();
                    state = if stack.is_empty() {
                        State::AfterTopLevel
                    } else {
                        State::AfterValue
                    };
                    continue;
                }
                state = State::BeginValue;
            }
            State::BeginValue => match c {
                b'{' => {
                    i += 1;
                    stack.push(Container::Object);
                    state = State::BeginObjectKey;
                }
                b'[' => {
                    i += 1;
                    stack.push(Container::Array);
                    state = State::BeginValueOrEmpty;
                }
                b'"' => {
                    if let Err(msg) = scan_string(body, &mut i) {
                        return msg;
                    }
                    state = if stack.is_empty() {
                        State::AfterTopLevel
                    } else {
                        State::AfterValue
                    };
                }
                b't' | b'f' | b'n' => {
                    let lit: &[u8] = match c {
                        b't' => b"true",
                        b'f' => b"false",
                        _ => b"null",
                    };
                    let lit_name = core::str::from_utf8(lit).unwrap_or("");
                    for &want in lit {
                        let Some(&got) = body.get(i) else {
                            return "unexpected end of JSON input".to_owned();
                        };
                        if got != want {
                            return format!(
                                "invalid character {} in literal {lit_name} (expecting {})",
                                go_quote_byte(got),
                                go_quote_byte(want)
                            );
                        }
                        i += 1;
                    }
                    state = if stack.is_empty() {
                        State::AfterTopLevel
                    } else {
                        State::AfterValue
                    };
                }
                b'-' | b'0'..=b'9' => {
                    if c == b'-' {
                        i += 1;
                        let Some(&d) = body.get(i) else {
                            return "unexpected end of JSON input".to_owned();
                        };
                        if !d.is_ascii_digit() {
                            return format!(
                                "invalid character {} in numeric literal",
                                go_quote_byte(d)
                            );
                        }
                    }
                    if body.get(i) == Some(&b'0') {
                        i += 1;
                    } else {
                        while body.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                    }
                    if body.get(i) == Some(&b'.') {
                        i += 1;
                        let Some(&d) = body.get(i) else {
                            return "unexpected end of JSON input".to_owned();
                        };
                        if !d.is_ascii_digit() {
                            return format!(
                                "invalid character {} after decimal point in numeric literal",
                                go_quote_byte(d)
                            );
                        }
                        while body.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                    }
                    if body.get(i).is_some_and(|&b| b == b'e' || b == b'E') {
                        i += 1;
                        if body.get(i).is_some_and(|&b| b == b'+' || b == b'-') {
                            i += 1;
                        }
                        let Some(&d) = body.get(i) else {
                            return "unexpected end of JSON input".to_owned();
                        };
                        if !d.is_ascii_digit() {
                            return format!(
                                "invalid character {} in exponent of numeric literal",
                                go_quote_byte(d)
                            );
                        }
                        while body.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                    }
                    state = if stack.is_empty() {
                        State::AfterTopLevel
                    } else {
                        State::AfterValue
                    };
                }
                _ => {
                    return format!(
                        "invalid character {} looking for beginning of value",
                        go_quote_byte(c)
                    );
                }
            },
            State::AfterValue => match stack.last().copied() {
                Some(Container::Object) => match c {
                    b',' => {
                        i += 1;
                        state = State::BeginObjectKeyAfterComma;
                    }
                    b'}' => {
                        i += 1;
                        stack.pop();
                        state = if stack.is_empty() {
                            State::AfterTopLevel
                        } else {
                            State::AfterValue
                        };
                    }
                    _ => {
                        return format!(
                            "invalid character {} after object key:value pair",
                            go_quote_byte(c)
                        );
                    }
                },
                Some(Container::Array) => match c {
                    b',' => {
                        i += 1;
                        state = State::BeginValue;
                    }
                    b']' => {
                        i += 1;
                        stack.pop();
                        state = if stack.is_empty() {
                            State::AfterTopLevel
                        } else {
                            State::AfterValue
                        };
                    }
                    _ => {
                        return format!(
                            "invalid character {} after array element",
                            go_quote_byte(c)
                        );
                    }
                },
                None => {
                    state = State::AfterTopLevel;
                }
            },
            State::AfterTopLevel => {
                return format!(
                    "invalid character {} after top-level value",
                    go_quote_byte(c)
                );
            }
        }
    }
}

/// [`peek_type_meta`] of an already parsed JSON body.
pub(crate) fn peek_type_meta_of(v: &serde_json::Value) -> Result<(String, String), String> {
    const PEEK: &str = r#"struct { APIVersion string "json:\"apiVersion,omitempty\""; Kind string "json:\"kind,omitempty\"" }"#;
    let field = |k: &str| match v.get(k) {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(o) => Err(format!(
            "json: cannot unmarshal {} into Go struct field .{k} of type string",
            go_json_type(o)
        )),
    };
    match v {
        serde_json::Value::Object(_) => Ok((field("apiVersion")?, field("kind")?)),
        serde_json::Value::Null => Ok((String::new(), String::new())),
        o => Err(format!(
            "json: cannot unmarshal {} into Go value of type {PEEK}",
            go_json_type(o)
        )),
    }
}

/// The JSON value kind `encoding/json` names in an `UnmarshalTypeError`.
pub(crate) const fn go_json_type(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// `the object provided is unrecognized (must be of type <Kind>): <err>
/// (<summary>)` (`transformDecodeError` without a readable kind).
#[cold]
#[inline(never)]
pub(crate) fn unrecognized_object(target_kind: &str, err: &str, body: &[u8]) -> ApiError {
    ApiError::bad_request(format!(
        "the object provided is unrecognized (must be of type {target_kind}): {err} ({})",
        summarize_data(body, 30)
    ))
}

/// Upstream `transformDecodeError`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/rest.go:244-256`) for
/// a create / update body that failed to decode (`400` only): with a
/// readable `apiVersion` / `kind` (defaulted from the endpoint) the message is
/// `<Kind> in version "<v>" cannot be handled as a <Kind>: <err>`; a JSON body
/// whose type cannot be read is `the object provided is unrecognized (must be
/// of type <Kind>): couldn't get version/kind; json parse error: <err>
/// (<summary>)` (`summarizeData`).
#[cold]
#[inline(never)]
fn transform_decode_error_with_body(
    target_kind: &str,
    target_av: &str,
    format: WireFormat,
    body: &[u8],
    e: ApiError,
) -> ApiError {
    if e.code() != 400 {
        return e;
    }
    if !(body.is_empty() || format == WireFormat::Json) {
        return e;
    }
    let (api_version, kind) = match peek_type_meta(body) {
        Ok(tm) => tm,
        Err(inner) => {
            return unrecognized_object(
                target_kind,
                &format!("couldn't get version/kind; json parse error: {inner}"),
                body,
            );
        }
    };
    let kind = if kind.is_empty() {
        target_kind
    } else {
        kind.as_str()
    };
    let api_version = if api_version.is_empty() {
        target_av
    } else {
        api_version.as_str()
    };
    let version = api_version.split_once('/').map_or(api_version, |(_, v)| v);
    ApiError::bad_request(format!(
        "{kind} in version {version:?} cannot be handled as a {target_kind}: {}",
        e.message()
    ))
}

/// Upstream `summarizeData`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/rest.go:355-370`): a
/// body starting with `{` as text, anything else hex-encoded.
fn summarize_data(data: &[u8], max_len: usize) -> String {
    let head = data.get(..max_len).unwrap_or(data);
    let more = if data.len() > max_len { " ..." } else { "" };
    match data {
        [] => "<empty>".to_owned(),
        [b'{', ..] => format!("{}{more}", String::from_utf8_lossy(head)),
        _ => {
            let mut hex = String::with_capacity(head.len() * 2 + more.len());
            for b in head {
                hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
                hex.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
            }
            hex.push_str(more);
            hex
        }
    }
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
    let mut obj: M = rk_wire::decode_json(patched, opts, warnings)
        .map_err(|e| map_wire_patch_err(submitted_patch, &e))?;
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
        limit: q.limit.max(0),
        continue_token: q.continue_token.to_owned(),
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
    match q.send_initial_events() {
        Some(_) => {
            if q.resource_version_match != ResourceVersionMatch::NotOlderThan {
                errs.push(FieldError::forbidden(
                    &FieldPath::new("resourceVersionMatch"),
                    "sendInitialEvents requires setting resourceVersionMatch to NotOlderThan",
                ));
            }
        }
        None if q.resource_version_match != ResourceVersionMatch::Unset => {
            errs.push(FieldError::forbidden(
                &FieldPath::new("resourceVersionMatch"),
                "resourceVersionMatch is forbidden for watch unless sendInitialEvents is provided",
            ));
        }
        None => {}
    }
    if q.resource_version_match != ResourceVersionMatch::Unset && !q.continue_token.is_empty() {
        errs.push(FieldError::forbidden(
            &FieldPath::new("resourceVersionMatch"),
            "resourceVersionMatch is forbidden when continue is provided",
        ));
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(list_options_invalid(&errs))
    }
}

/// Whether `info` / `req` asks for a dry run: `?dryRun=All`, **or** — for
/// DELETE / deletecollection — `dryRun` in the body `DeleteOptions` (JSON
/// or Protobuf, exactly what [`delete_options`] will honour). Decides
/// whether a request may run the writing CRD controllers; a body that does
/// not decode counts as a dry run (read-only: the request fails anyway).
pub(crate) fn request_dry_run(info: &RequestInfo<'_>, req: &RestRequest<'_>) -> bool {
    if info.query.dry_run() {
        return true;
    }
    if req.body.is_empty() || !matches!(info.verb, Verb::Delete | Verb::DeleteCollection) {
        return false;
    }
    body_dry_run(req, &info.query)
}

#[cold]
#[inline(never)]
fn body_dry_run(req: &RestRequest<'_>, q: &QueryOptions<'_>) -> bool {
    match decode_delete_options_body(req, q) {
        Ok(o) => !o.dry_run.is_empty(),
        Err(_) => true,
    }
}

/// Decodes a non-empty `DeleteOptions` request body (converting YAML to JSON
/// first, then validating `apiVersion`/`kind` identically across JSON, YAML
/// and Protobuf, mirroring upstream `handlers/delete.go:103-114`).
fn decode_delete_options_body(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<DeleteOptions> {
    let (o, _) = decode_body::<DeleteOptions>(req, q)?;
    check_delete_options_type_meta(&o.type_meta)?;
    Ok(o)
}

/// Validates `DeleteOptions` `TypeMeta` against upstream
/// `metainternalversionscheme.Scheme` (`handlers/delete.go:103-114`,
/// `apis/meta/internalversion/register.go:52-77`): `DeleteOptions` is
/// unversioned (any valid `group/version` or empty is accepted when `kind` is
/// empty or `"DeleteOptions"`), while any other `kind` or malformed
/// `apiVersion` is rejected with `400 BadRequest` before storage deletion.
fn check_delete_options_type_meta(tm: &TypeMeta) -> ApiResult<()> {
    let av = tm.api_version.as_str();
    if !av.is_empty() {
        let mut parts = av.split('/');
        let first = parts.next().unwrap_or("");
        if let Some(second) = parts.next() {
            if parts.next().is_some() {
                return Err(delete_options_bad_gv(av));
            }
            if second.is_empty() {
                return Err(ApiError::bad_request(format!(
                    "Object 'apiVersion' is missing a version in {av:?}"
                )));
            }
            let _ = first;
        }
    }
    let kind = tm.kind.as_str();
    if kind.is_empty() || kind == "DeleteOptions" {
        return Ok(());
    }
    Err(delete_options_wrong_kind(av, kind))
}

#[cold]
#[inline(never)]
fn delete_options_bad_gv(av: &str) -> ApiError {
    ApiError::bad_request(format!("unexpected GroupVersion string: {av}"))
}

#[cold]
#[inline(never)]
fn delete_options_wrong_kind(api_version: &str, kind: &str) -> ApiError {
    // Other types registered in `meta/internalversion` decode into a non-
    // `DeleteOptions` struct (`delete.go:110-114`); everything else fails
    // scheme lookup (`delete.go:104-108`).
    if matches!(
        kind,
        "ListOptions"
            | "GetOptions"
            | "CreateOptions"
            | "UpdateOptions"
            | "PatchOptions"
            | "Table"
            | "TableOptions"
            | "PartialObjectMetadata"
            | "PartialObjectMetadataList"
            | "Status"
            | "APIVersions"
            | "APIGroupList"
            | "APIGroup"
            | "APIResourceList"
    ) {
        return ApiError::bad_request("decoded object cannot be converted to DeleteOptions");
    }
    let av = if api_version.is_empty() {
        "v1"
    } else {
        api_version
    };
    ApiError::bad_request(format!(
        "no kind {kind:?} is registered for version {av:?} in scheme \"k8s.io/apimachinery/pkg/apis/meta/internalversion/scheme/register.go:27\""
    ))
}

/// Merges query parameters into body `DeleteOptions` and validates them.
pub(crate) fn delete_options(
    req: &RestRequest<'_>,
    q: &QueryOptions<'_>,
) -> ApiResult<DeleteOptions> {
    let mut o = if req.body.is_empty() {
        DeleteOptions::default()
    } else {
        decode_delete_options_body(req, q)?
    };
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
    if q.dry_run() && o.dry_run.is_empty() {
        o.dry_run = vec!["All".to_owned()];
    }
    let mut errs = ErrorList::new();
    if o.orphan_dependents.is_some() && o.propagation_policy.is_some() {
        errs.push(FieldError::invalid(
            &FieldPath::new("propagationPolicy"),
            o.propagation_policy.as_deref().unwrap_or_default(),
            "orphanDependents and deletionPropagation cannot be both set",
        ));
    }
    if let Some(p) = o.propagation_policy.as_deref() {
        if !matches!(p, "Orphan" | "Background" | "Foreground") {
            errs.push(FieldError::not_supported(
                &FieldPath::new("propagationPolicy"),
                p,
                &["Foreground", "Background", "Orphan", "nil"],
            ));
        }
    }
    // `ValidateDryRun`: one `NotSupported` on the whole `[]string`
    // (`staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/validation/validation.go:236-242`).
    if o.dry_run.iter().any(|d| d != "All") {
        errs.push(FieldError::not_supported(
            &FieldPath::new("dryRun"),
            rk_api_meta::validation::BadValue::string_list(Some(o.dry_run.as_slice())),
            &["All"],
        ));
    }
    if !errs.is_empty() {
        return Err(ApiError::invalid("meta.k8s.io", "DeleteOptions", "", &errs));
    }
    Ok(o)
}

/// Returns whether a request asked for server dry-run (`dryRun=All` in the
/// query string, or `DeleteOptions.dryRun` containing `"All"` in a `DELETE`
/// body). Used only when [`crate::server::ApiServer::with_request_observer`]
/// is installed.
pub(crate) fn observed_dry_run(
    method: Method,
    target: &str,
    content_type: &str,
    body: &[u8],
) -> bool {
    let mut scratch = UrlScratch::new();
    let Ok(info) = rk_wire::parse_request_allow_dots(method, target, &mut scratch) else {
        return false;
    };
    if method == Method::Delete && !body.is_empty() {
        let Ok(format) = rk_wire::negotiate_input(content_type, SERVED) else {
            return false;
        };
        let mut warnings = Vec::new();
        let Ok(mut opts) = rk_wire::decode::<DeleteOptions>(
            body,
            format,
            &DecodeOptions::default(),
            &mut warnings,
        ) else {
            return false;
        };
        if info.query.dry_run() && opts.dry_run.is_empty() {
            opts.dry_run.push("All".to_owned());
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

fn encode_event<M: Message>(
    event: EventType,
    m: &M,
    rv: String,
    end: bool,
    format: WireFormat,
) -> WatchOut {
    match encode_msg(m, format, false) {
        Ok(mut body) => {
            if format == WireFormat::Json && body.last() == Some(&b'\n') {
                body.pop();
            }
            WatchOut {
                event,
                body,
                resource_version: rv,
                initial_events_end: end,
            }
        }
        Err(e) => WatchOut {
            event: EventType::Error,
            body: encode_msg(e.status(), WireFormat::Json, false).unwrap_or_default(),
            resource_version: String::new(),
            initial_events_end: false,
        },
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
    /// Encodes `o` in the negotiated target.
    fn encode_obj(&mut self, event: EventType, o: &K, bookmark: bool, end: bool) -> WatchOut {
        let f = self.format;
        let rv = o.meta().resource_version.clone();
        match self.target {
            Target::Object => encode_event(event, o, rv, end, f),
            Target::Table => {
                self.table.now_unix = self.clock.now().unix_seconds();
                let t = if bookmark {
                    // Upstream `asTable` converts the bookmark object itself:
                    // one row whose object is the bookmark's
                    // `PartialObjectMetadata` (`resourceVersion` and the
                    // `k8s.io/initial-events-end` annotation), kept even for
                    // `includeObject=None` when that annotation is present.
                    let meta = ListMeta {
                        resource_version: rv.clone(),
                        ..ListMeta::default()
                    };
                    let mut opts = self.table;
                    if end && opts.include_object == IncludeObject::None {
                        opts.include_object = IncludeObject::Metadata;
                    }
                    K::table(core::slice::from_ref(o), Some(&meta), &opts)
                } else {
                    K::table(core::slice::from_ref(o), None, &self.table)
                };
                let out = match t {
                    Ok(t) => encode_event(event, &t, rv, end, f),
                    Err(e) => return error_out(&ApiError::wire(&e)),
                };
                self.table.no_headers = true;
                out
            }
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                let mut body = Vec::new();
                let r = if f == WireFormat::Protobuf {
                    rk_wire::encode_partial_protobuf(o, self.table.meta_version, &mut body)
                } else {
                    rk_wire::encode_partial_json(o, self.table.meta_version, &mut body)
                };
                if let Err(e) = r {
                    return error_out(&ApiError::wire(&e));
                }
                if f == WireFormat::Json && body.last() == Some(&b'\n') {
                    body.pop();
                }
                WatchOut {
                    event,
                    body,
                    resource_version: rv,
                    initial_events_end: end,
                }
            }
        }
    }

    fn encode_item(&mut self, item: WatchItem<K>) -> WatchOut {
        match item {
            WatchItem::Added(o) => self.encode_obj(EventType::Added, &o, false, false),
            WatchItem::Modified(o) => self.encode_obj(EventType::Modified, &o, false, false),
            WatchItem::Deleted(o) => self.encode_obj(EventType::Deleted, &o, false, false),
            WatchItem::Bookmark {
                rev,
                initial_events_end,
            } => {
                let b = bookmark_object::<K>(rev, initial_events_end);
                self.encode_obj(EventType::Bookmark, &b, true, initial_events_end)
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
        "token" => def.id == ResourceId::ServiceAccounts && has_token_issuer,
        _ => false,
    };
    // On a namespaced resource, the all-namespaces collection path
    // (`/api/v1/<resource>`) is a registered go-restful route (`GET`-only,
    // `installer.go:593-597`), so any method on that collection path matches
    // the route and unrouted methods (POST, PUT, PATCH, DELETE, OPTIONS, HEAD)
    // yield go-restful's generic `405` rather than `404`.
    // `List` and `Watch` may carry `info.name` extracted from
    // `fieldSelector=metadata.name=<v>` (`RequestInfoFactory.NewRequestInfo`),
    // so they are collection paths even when `info.name` is non-empty.
    let collection = (matches!(info.verb, Verb::List | Verb::Watch) || info.name.is_empty())
        && info.subresource.is_empty();
    let scope_ok = if def.namespaced {
        collection || !info.namespace.is_empty()
    } else {
        // `/api/v1/namespaces/{name}` carries its name as the namespace too;
        // `/namespaces/{ns}/namespaces[/...]` matches no cluster-scoped route
        // (generic `404`, `details: {}`).
        info.namespace.is_empty()
            || (def.id == ResourceId::Namespaces && !nested_namespaces_path(info.path))
    };
    sub_ok && scope_ok
}

/// `/…/namespaces/{ns}/namespaces[/…]`: the namespaces resource requested
/// inside a namespace.
fn nested_namespaces_path(path: &str) -> bool {
    let mut it = path.split('/').skip_while(|s| *s != "namespaces").skip(2);
    it.next() == Some("namespaces")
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

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Pre-authorizes `method` + `target` for `identity` before the HTTP
    /// listener buffers the request body, using the exact same URL router,
    /// named-watch classification, and scope resolution as [`Self::handle`].
    ///
    /// An unroutable path is authorized as the raw non-resource path it is;
    /// `handle` then answers the upstream `404` without reading the body.
    fn authorize_unroutable(
        &self,
        method: Method,
        no_frag: &str,
        identity: &Identity,
    ) -> ApiResult<PreBodyDecision> {
        let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
        let verb = rk_wire::Verb::for_non_resource(method);
        check(&*self.authz, &non_resource_attrs(identity, verb, raw_path))?;
        Ok(PreBodyDecision::SkipBody)
    }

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
        self.ensure_rbac_fresh().await?;
        let method = Method::parse(raw_method);
        let mut scratch = UrlScratch::new();
        let no_frag = target.split_once('#').map_or(target, |(t, _)| t);
        let info = match rk_wire::parse_request_allow_dots(method, target, &mut scratch) {
            Ok(info) => info,
            Err(e) => {
                let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
                scratch.reset();
                match rk_wire::parse_request_allow_dots(method, raw_path, &mut scratch) {
                    Ok(info) => info,
                    // EK15: an unroutable path is authorized as the raw
                    // non-resource path it is, then `handle` answers the
                    // upstream 404 without reading the body.
                    Err(pe) if pe.kind() == rk_wire::WireErrorKind::UnroutablePath => {
                        return self.authorize_unroutable(method, no_frag, identity);
                    }
                    Err(_) => return Err(ApiError::wire(&e)),
                }
            }
        };
        // Single source of truth with KEP-5284 constrained impersonation
        // (`auth::request_target_from_http_method`, upstream `requestinfo.go:127-274`
        // + `filters/authorization.go:113-149`).
        let req_target = crate::auth::request_target_from_http_method(raw_method, target);
        check(
            &*self.authz,
            &req_target.as_authz_attrs(identity, &req_target.verb),
        )?;
        if !info.is_resource_request() && is_public_probe_route(&info) {
            return Ok(PreBodyDecision::SkipBody);
        }
        Ok(PreBodyDecision::Allow)
    }

    /// Serves one request.
    pub fn handle<'a>(
        &'a self,
        req: &'a RestRequest<'a>,
    ) -> impl core::future::Future<Output = RestReply> + Send + 'a {
        self.handle_with_method_inner(req.method.as_str(), req, false)
    }

    /// Serves one request while preserving the original raw HTTP method token
    /// for non-resource authorization (`requestinfo.go:132`).
    pub async fn handle_with_method(&self, raw_method: &str, req: &RestRequest<'_>) -> RestReply {
        self.handle_with_method_inner(raw_method, req, false).await
    }

    /// Like [`Self::handle_with_method`], for callers (`https.rs`) that have
    /// already authorized the request once via [`Self::authorize_request_with_method`].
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
        let target = req.target.split_once('#').map_or(req.target, |(t, _)| t);
        let raw_query = target.split_once('?').map_or("", |(_, q)| q);
        let pretty = rk_wire::url::pretty_print(raw_query, req.user_agent);
        let res = match rk_wire::parse_request_allow_dots(req.method, req.target, &mut scratch) {
            Ok(mut info) => {
                type BoxFut<'a, T> =
                    core::pin::Pin<Box<dyn core::future::Future<Output = T> + Send + 'a>>;
                info.query.set_pretty(pretty);
                if let Some(st) = &self.crds {
                    // Two atomic loads on the hot path; the (boxed, type-erased)
                    // reload only runs until the first load succeeded or after a
                    // failed reconcile — and a `dryRun` request only loads
                    // (it never runs the writing controllers).
                    if st.needs_reconcile() {
                        let dry_run = request_dry_run(&info, req);
                        let fut: BoxFut<'_, ()> = Box::pin(self.ensure_crds_loaded_slow(dry_run));
                        fut.await;
                    }
                }
                let r = if self.hooks.active() {
                    let fut: BoxFut<'_, (ApiResult<RestReply>, Vec<String>)> =
                        Box::pin(crate::webhook::collect_warnings(self.dispatch(
                            &info,
                            raw_method,
                            req,
                            pre_authorized,
                        )));
                    let (r, warnings) = fut.await;
                    with_warnings(r, warnings)
                } else {
                    self.dispatch(&info, raw_method, req, pre_authorized).await
                };
                match r {
                    Err(e) if is_route_not_found(&e) && self.outside_go_restful(&info) => {
                        Ok(page_not_found())
                    }
                    r => r,
                }
            }
            Err(e)
                if e.kind() == rk_wire::WireErrorKind::UnroutablePath
                    && outside_api_roots(req.target) =>
            {
                Ok(page_not_found())
            }
            Err(e) => Err(ApiError::wire(&e)),
        };
        let mut reply = res
            .unwrap_or_else(|e| RestReply::Response(error_response_pretty(req.accept, &e, pretty)));
        if !req.raw_items {
            if let RestReply::Response(resp) = &mut reply {
                maybe_gzip_response(resp, req.accept_encoding, req.accept);
            }
        }
        reply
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
                Box::pin(self.non_resource(info, raw_method, req)).await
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
                self.discovery(info, raw_method, req)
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
                self.resource(info, req, pre_authorized).await
            }
        }
    }

    /// Whether an unmatched `info` falls through the go-restful container to
    /// the `NonGoRestfulMux` `NotFoundHandler` (`http.NotFound`, plain text):
    /// a non-resource path other than `/`, or `/apis/<group>/...` of a group
    /// no web service is registered for
    /// (`staging/src/k8s.io/apiserver/pkg/server/handler.go:125-154`).
    #[cold]
    #[inline(never)]
    fn outside_go_restful(&self, info: &RequestInfo<'_>) -> bool {
        match info.kind {
            RequestKind::NonResource => {
                matches!(
                    info.non_resource,
                    NonResourcePath::Other | NonResourcePath::Metrics
                ) && !info.path.trim_matches('/').is_empty()
            }
            RequestKind::Discovery | RequestKind::Resource => {
                info.api_prefix == "apis"
                    && !info.api_group.is_empty()
                    && self
                        .catalog
                        .snapshot()
                        .served_group(info.api_group)
                        .is_none()
            }
        }
    }

    fn authorize_path(
        &self,
        info: &RequestInfo<'_>,
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> ApiResult<()> {
        let verb = info.authz_verb(raw_method);
        check(
            &*self.authz,
            &AuthzAttributes {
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
            },
        )
    }

    async fn non_resource(
        &self,
        info: &RequestInfo<'_>,
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> ApiResult<RestReply> {
        self.authorize_path(info, raw_method, req)?;
        let (kind, root) = match info.non_resource {
            NonResourcePath::Version => {
                read_only(info, req)?;
                return Ok(text(200, discovery::version_json(), "application/json"));
            }
            NonResourcePath::OpenApiV2 | NonResourcePath::OpenApiV3 => {
                read_only(info, req)?;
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
        raw_method: &str,
        req: &RestRequest<'_>,
    ) -> ApiResult<RestReply> {
        self.authorize_path(info, raw_method, req)?;
        read_only(info, req)?;
        if go_restful_get_only(info) {
            go_restful_accept(req.accept, Verb::Get, "")?;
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

    async fn resource(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        pre_authorized: bool,
    ) -> ApiResult<RestReply> {
        if matches!(
            info.api_group,
            "authentication.k8s.io" | "authorization.k8s.io"
        ) {
            if let Some(reply) = Box::pin(self.try_auth_review(info, req)).await? {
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
        let Some(def) = registry::lookup_opt(
            info.api_group,
            info.api_version,
            info.resource,
            self.crds.is_some(),
            self.aggregation.is_some(),
        ) else {
            if self.serves_builtin_metrics_resource(info.api_group, info.api_version, info.resource)
            {
                // Cold: opt-in built-in `metrics.k8s.io/v1beta1` `nodes` /
                // `pods` (other resources of the group-version are CRDs).
                return Box::pin(self.metrics_resource(info, req)).await;
            }
            if self.crds.is_some() {
                // Cold: only requests no built-in serves reach the CRD path.
                return Box::pin(self.cr_route(info, req)).await;
            }
            if let Some(reply) = self.try_empty_crd_list(info, req)? {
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
        let no_frag = req.target.split_once('#').map_or(req.target, |(t, _)| t);
        let (field_selector, label_selector) = crate::auth::extract_request_selectors(
            info.path,
            verb.as_str(),
            no_frag.split_once('?').map(|(_, q)| q),
        );
        check(
            &*self.authz,
            &AuthzAttributes {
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
            },
        )?;
        // go-restful route selection order (`jsr311.go:90-155`):
        // 1. HTTP method (`405` generic, `details: {}`),
        // 2. `Content-Type` / `Consumes` on PATCH (`415`),
        // 3. `Accept` / `Produces` (`406`, `details: {}`).
        head_not_routed(req, info)?;
        if !builtin_method_allowed(def, verb, info) {
            return Err(ApiError::method_not_allowed());
        }
        if verb == Verb::Patch {
            patch_kind(req.content_type)?;
        }
        go_restful_accept(req.accept, verb, info.subresource)?;
        check_path_segment_name(info, req)?;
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
        out
    }

    /// Settles names, Established, the served-type snapshot, discovery /
    /// OpenAPI and finalization before a CRD write's response is returned.
    /// A failed reconcile is recorded ([`Self::crd_reconcile_error`]) and
    /// retried by the next request; the CRD write itself already committed.
    async fn after_crd_write(&self, out: ApiResult<RestReply>) -> ApiResult<RestReply> {
        let _recorded = self.reconcile_crds().await;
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
        req: &RestRequest<'_>,
    ) -> ApiResult<RestReply> {
        self.crd_ready(request_dry_run(info, req)).await?;
        let cr = self.crds.as_ref().and_then(|st| {
            st.registry
                .load()
                .resolve(info.api_group, info.api_version, info.resource)
        });
        let Some((crd, ver)) = cr else {
            return Err(ApiError::route_not_found());
        };
        self.cr_resource(info, req, crate::crd::rest::CrRef { crd, ver })
            .await
    }

    /// Static per-kind dispatch (35-arm macro table), awaited inline (no
    /// future box per request; see [`Self::resource_kind`]).
    #[allow(clippy::cognitive_complexity)]
    async fn dispatch_kind(&self, id: ResourceId, call: &Call<'_, '_>) -> ApiResult<RestReply> {
        crate::with_kind!(id, |K| self.resource_kind::<K>(call).await)
    }

    /// One built-in request, awaited inline from [`Self::handle`]: reads
    /// (`get` / `list` / `watch`, a few hundred bytes of state) and PATCH
    /// (which boxes its own large merge / apply step) allocate no future
    /// box; only the write handlers holding whole decoded objects across
    /// store awaits (kilobytes each) are boxed, so the request future stays
    /// small (`clippy::large_futures`).
    async fn resource_kind<K: ApiKind>(&self, c: &Call<'_, '_>) -> ApiResult<RestReply> {
        let ns = scope_ns::<K>(c.ns);
        match (c.verb, c.info.subresource) {
            // PUT is only registered on the item path
            // (`staging/src/k8s.io/apiserver/pkg/endpoints/installer.go:538,582`),
            // so a collection PUT is go-restful's generic route `405`.
            (Verb::Update, _) if c.name().is_empty() => Err(ApiError::method_not_allowed()),
            (Verb::Get, "" | "status" | "approval" | "ephemeralcontainers") => {
                self.get_reply::<K>(c, ns).await
            }
            (Verb::Get, "scale") => self.get_scale_reply::<K>(c, ns).await,
            (Verb::List, "") => self.list_reply::<K>(c, ns).await,
            (Verb::Watch, "") => self.watch_reply::<K>(c, ns).await,
            (Verb::Create, "") => Box::pin(self.create_reply::<K>(c, ns)).await,
            (Verb::Create, "binding" | "eviction") => Box::pin(self.pod_subresource(c, ns)).await,
            (Verb::Create, "token") if K::DEF.id == ResourceId::ServiceAccounts => {
                Box::pin(self.sa_token_reply(c, ns)).await
            }
            (Verb::Update, "" | "status" | "finalize" | "approval" | "ephemeralcontainers") => {
                Box::pin(self.update_reply::<K>(c, ns)).await
            }
            (Verb::Update, "scale") => Box::pin(self.put_scale_reply::<K>(c, ns)).await,
            (Verb::Patch, "" | "status" | "approval" | "ephemeralcontainers") => {
                self.patch_reply::<K>(c, ns).await
            }
            (Verb::Patch, "scale") => Box::pin(self.patch_scale_reply::<K>(c, ns)).await,
            (Verb::Delete, "") => Box::pin(self.delete_reply::<K>(c, ns)).await,
            (Verb::DeleteCollection, "") => {
                Box::pin(self.delete_collection_reply::<K>(c, ns)).await
            }
            (_, _) => Err(ApiError::method_not_allowed()),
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
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        let s = self.get_scale::<K>(ns, c.name()).await?;
        message_reply(n, c.pretty(n), 200, &s)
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
            .update_scale::<K>(ns, c.name(), &scale, &c.write_opts())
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
        let fv = c.q().field_validation;
        let opts = DecodeOptions::with_validation(fv);
        for _ in 0..MAX_RETRIES {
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
                .update_scale::<K>(ns, c.name(), &scale, &c.write_opts())
                .await
            {
                Err(e) if e.code() == 409 && e.is_storage_race() => {}
                Err(e) => return Err(e),
                Ok(out) => return Ok((out, warnings)),
            }
        }
        Err(ApiError::conflict_modified(qr::<K>(), c.name()))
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
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                let mut out = Vec::new();
                let r = if n.format == WireFormat::Protobuf {
                    rk_wire::encode_partial_protobuf(obj, n.meta_version, &mut out)
                } else {
                    rk_wire::encode_partial_json(obj, n.meta_version, &mut out)
                };
                r.map_err(|e| ApiError::wire(&e))?;
                if n.format == WireFormat::Yaml {
                    crate::yaml::json_to_yaml(&out)?
                } else {
                    out
                }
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
                    resource_version: it.meta().resource_version.clone(),
                });
            }
            return Ok(RestReply::List(RawList {
                format: n.format,
                meta,
                items: raw,
            }));
        }
        let pretty = c.pretty(n);
        let body = match n.target {
            Target::Object => encode_msg(&K::new_list(meta, items), n.format, pretty)?,
            Target::Table => {
                let opts = self.table_opts(c, n)?;
                items.iter_mut().for_each(ApiKind::stamp_type_meta);
                let t = K::table(&items, Some(&meta), &opts).map_err(|e| ApiError::wire(&e))?;
                encode_msg(&t, n.format, pretty)?
            }
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                let list = K::new_list(meta, items);
                let mut out = Vec::new();
                let r = if n.format == WireFormat::Protobuf {
                    rk_wire::encode_partial_list_protobuf(&list, n.meta_version, &mut out)
                } else {
                    rk_wire::encode_partial_list_json(&list, n.meta_version, &mut out)
                };
                r.map_err(|e| ApiError::wire(&e))?;
                if n.format == WireFormat::Yaml {
                    crate::yaml::json_to_yaml(&out)?
                } else {
                    out
                }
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
        if c.q().send_initial_events().is_some() {
            let mut errs = ErrorList::new();
            errs.push(FieldError::forbidden(
                &FieldPath::new("sendInitialEvents"),
                "sendInitialEvents is forbidden for list",
            ));
            return Err(list_options_invalid(&errs));
        }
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
        let (obj, mut warnings) = decode_object::<K>(c.req, c.q())?;
        check_type_meta(&obj_type_meta(&obj), K::DEF)?;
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
        let (obj, mut warnings) = decode_object::<K>(c.req, c.q())?;
        check_type_meta(&obj_type_meta(&obj), K::DEF)?;
        let mode = match c.info.subresource {
            "status" => UpdateMode::Status,
            "finalize" => UpdateMode::Finalize,
            "approval" => UpdateMode::Approval,
            "ephemeralcontainers" => UpdateMode::EphemeralContainers,
            _ => UpdateMode::Main,
        };
        let (out, created, strategy_warnings) = self
            .update_with_warnings::<K>(ns, c.name(), obj, mode, &c.write_opts())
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
        let fv = c.q().field_validation;
        let opts = DecodeOptions::with_validation(fv);
        for _ in 0..MAX_RETRIES {
            let (entry, mut cur) = self.fetch_obj::<K>(ns, c.name()).await?;
            cur.stamp_type_meta();
            let read_rev = entry.mod_rev;
            let cur_json = encode_msg(&cur, WireFormat::Json, false)?;
            let (raw, mut warnings) = patch::apply::<K>(kind, &cur_json, c.req.body, fv)?;
            let mut new: K = decode_patched_kind(kind, &raw, c.req.body, &opts, &mut warnings)?;
            new.apply_defaults();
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
        Err(ApiError::conflict_modified(qr::<K>(), c.name()))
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
        for _ in 0..MAX_RETRIES {
            req.now = self.now();
            if let ApplyRound::Done(out, warnings, code) =
                Box::pin(self.apply_once::<K>(c, ns, mode, &req, &w)).await?
            {
                return self.object_reply(c, n, code, &out, warnings);
            }
        }
        Err(ApiError::conflict_modified(qr::<K>(), c.name()))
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
        self.authorize_create_on_update::<K>(ns, name, w.identity)
            .await?;
        new.meta_mut().resource_version.clear();
        Ok(new)
    }

    async fn delete_reply<K: ApiKind>(&self, c: &Call<'_, '_>, ns: &str) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        Self::validate_table_opts(c, n)?;
        let opts = delete_options(c.req, c.q())?;
        let w = WriteOpts::new(c.req.identity, !opts.dry_run.is_empty());
        match self.delete::<K>(ns, c.name(), &opts, &w).await? {
            DeleteOutcome::Deleted(o) if !K::DEF.return_deleted => {
                status_reply(n, c.pretty(n), 200, &deleted_status(&o))
            }
            DeleteOutcome::Deleted(o) => self.object_reply(c, n, 200, &o, Vec::new()),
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
        let opts = delete_options(c.req, c.q())?;
        let w = WriteOpts::new(c.req.identity, !opts.dry_run.is_empty());
        let (meta, mut items) = self
            .delete_collection::<K>(ns, &list_params(c.q()), &opts, &w)
            .await?;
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
        resp.body = crate::httpcache::gzip(&resp.body);
        resp.headers.push(("Content-Encoding", "gzip".to_owned()));
        ensure_vary_accept_encoding(resp);
    } else if large {
        ensure_vary_accept_encoding(resp);
    }
}

/// `405 MethodNotAllowed` for writes on the read-only discovery, `/version`
/// and OpenAPI documents, decided **after** authorization so an
/// unauthorized caller still gets `403`. The status is go-restful's generic
/// route `405` (`details: {}`, no `Allow` header,
/// `staging/src/k8s.io/apiserver/pkg/server/handler.go:176-184`), and `HEAD`
/// is one more unrouted method on the GET-only go-restful routes `/api`,
/// `/api/<v>`, `/apis/<g>/<v>` and `/version`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/discovery/{legacy,version}.go`,
/// `staging/src/k8s.io/apiserver/pkg/server/routes/version.go`); `/apis`,
/// `/apis/<g>` and OpenAPI live on the non-go-restful mux, which serves
/// `HEAD`.
/// Authorization attributes of a non-resource request.
fn non_resource_attrs<'a>(
    identity: &'a Identity,
    verb: rk_wire::Verb,
    path: &'a str,
) -> AuthzAttributes<'a> {
    AuthzAttributes {
        identity,
        verb: verb.as_str(),
        resource_request: false,
        api_group: "",
        api_version: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path,
        field_selector: "",
        label_selector: "",
    }
}

/// Method check for discovery, `/version` and OpenAPI. The go-restful
/// web services (`/api`, `/api/<v>`, `/apis/<g>/<v>`, `/version`) register
/// only `GET`, so any other method is the generic route `405`; `/apis`,
/// `/apis/<g>` and `/openapi/*` are `NonGoRestfulMux` handlers that serve
/// every method (`staging/src/k8s.io/apiserver/pkg/server/handler.go:121-154`).
fn read_only(info: &RequestInfo<'_>, req: &RestRequest<'_>) -> ApiResult<()> {
    if req.method == Method::Get || !go_restful_get_only(info) {
        Ok(())
    } else {
        Err(ApiError::method_not_allowed())
    }
}

fn go_restful_get_only(info: &RequestInfo<'_>) -> bool {
    match info.kind {
        RequestKind::Discovery => info.api_prefix == "api" || !info.api_version.is_empty(),
        _ => info.non_resource == NonResourcePath::Version,
    }
}

/// `HEAD` on a resource path is authorized as `get` (`RequestInfoFactory`)
/// but no go-restful route serves it: only the connect `proxy`
/// subresources register `HEAD` (`proxyMethods` in
/// `staging/src/k8s.io/apiserver/pkg/endpoints/installer.go`), so everything
/// else is the generic route `405`.
pub(crate) fn head_not_routed(req: &RestRequest<'_>, info: &RequestInfo<'_>) -> ApiResult<()> {
    if req.method == Method::Head && info.subresource != "proxy" {
        return Err(ApiError::method_not_allowed());
    }
    Ok(())
}

/// Whether go-restful registers a route for `(verb, info)` on `def`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/installer.go:520-598`).
/// Unregistered methods on a matched path yield go-restful's generic `405`
/// (`details: {}`), checked before `Consumes` (`415`) and `Produces` (`406`)
/// (`go-restful/v3/jsr311.go:90-155`).
fn builtin_method_allowed(def: &ResourceDef, verb: Verb, info: &RequestInfo<'_>) -> bool {
    let has_name = !info.name.is_empty();
    let has_ns = !def.namespaced || !info.namespace.is_empty();
    match (verb, info.subresource) {
        // `List` and `Watch` carry `info.name` when `?fieldSelector=metadata.name=<v>`
        // is set (`RequestInfoFactory.NewRequestInfo`); they are always routed
        // as collection/watch endpoints.
        (Verb::List | Verb::Watch, "") => true,
        (Verb::DeleteCollection, "") => has_ns,
        (Verb::Create, "") => !has_name && has_ns,
        (Verb::Create, "token") => def.id == ResourceId::ServiceAccounts && has_name,
        (Verb::Get | Verb::Patch, "" | "status" | "approval" | "scale" | "ephemeralcontainers")
        | (
            Verb::Update,
            "" | "status" | "finalize" | "approval" | "scale" | "ephemeralcontainers",
        )
        | (Verb::Create, "binding" | "eviction")
        | (Verb::Delete, "") => has_name,
        _ => false,
    }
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

fn obj_type_meta<K: ApiKind>(obj: &K) -> TypeMeta {
    let mut c = obj.clone();
    let tm = c.type_meta_mut();
    TypeMeta {
        kind: core::mem::take(&mut tm.kind),
        api_version: core::mem::take(&mut tm.api_version),
    }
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
}
