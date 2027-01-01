//! Kubernetes REST request-target parser: the Rust counterpart of
//! `k8s.io/apiserver/pkg/endpoints/request.RequestInfoFactory.NewRequestInfo`
//! plus the `metav1` query-parameter conversions (`ListOptions`,
//! `CreateOptions`, `PatchOptions`, `DeleteOptions`, `TableOptions`).
//!
//! Everything borrows from the request target or from a reusable
//! [`UrlScratch`]: parsing a warmed request performs zero heap allocations.
//!
//! Safety rules applied before any routing (all answer `400 BadRequest`):
//! * the path must be origin-form (`/...`); a single trailing `/` is ignored;
//! * empty segments (`//`), `.` and `..` segments (also when percent-encoded)
//!   are rejected;
//! * encoded `/` (`%2F`), `\` (`%5C`) and NUL (`%00`), malformed `%` escapes,
//!   raw `\`, NUL / control bytes and non-UTF-8 results are rejected.
//!
//! Query parameters are converted **per routed verb**, like the upstream
//! handlers that each decode only their own options struct: `get` decodes
//! `GetOptions` (`resourceVersion`), `list` / `watch` decode `ListOptions`,
//! `create` / `update` / `patch` their write options, `delete` its
//! `DeleteOptions` and `deletecollection` both `DeleteOptions` and
//! `ListOptions`. A malformed parameter that the routed handler never decodes
//! (`GET /pods/x?limit=bad`) is ignored. `includeObject` belongs to
//! `TableOptions` and is validated only when a response is converted to a
//! `Table` ([`QueryOptions::table_include_object`], 400 `BadRequest`).

use std::borrow::Cow;

use crate::error::{WireError, WireErrorKind, err, err_value};

/// Maximum number of leading path segments routing looks at.
const MAX_SEGS: usize = 12;

/// HTTP request method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
    /// `OPTIONS`.
    Options,
    /// Any other method.
    Other,
}

impl Method {
    /// Parses an HTTP method token (case-sensitive, RFC 7231 §4.1).
    #[must_use]
    pub fn parse(m: &str) -> Self {
        match m {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "OPTIONS" => Self::Options,
            _ => Self::Other,
        }
    }

    /// The method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Other => "",
        }
    }
}

/// Kubernetes authorization verb (`RequestInfo.Verb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verb {
    /// `get` (resource GET/HEAD with a name; non-resource GET).
    Get,
    /// `list` (collection GET).
    List,
    /// `watch` (`?watch=true` or the legacy `/watch/` prefix).
    Watch,
    /// `create` (resource POST).
    Create,
    /// `update` (resource PUT).
    Update,
    /// `patch` (PATCH).
    Patch,
    /// `delete` (DELETE with a name).
    Delete,
    /// `deletecollection` (collection DELETE).
    DeleteCollection,
    /// `proxy` (legacy `/proxy/` prefix).
    Proxy,
    /// `head` (non-resource HEAD).
    Head,
    /// `post` (non-resource POST).
    Post,
    /// `put` (non-resource PUT).
    Put,
    /// `options` (non-resource OPTIONS).
    Options,
    /// Unrecognised method (`""` upstream).
    Unknown,
}

impl Verb {
    /// The verb string authorizers and audit logs use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::List => "list",
            Self::Watch => "watch",
            Self::Create => "create",
            Self::Update => "update",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::DeleteCollection => "deletecollection",
            Self::Proxy => "proxy",
            Self::Head => "head",
            Self::Post => "post",
            Self::Put => "put",
            Self::Options => "options",
            Self::Unknown => "",
        }
    }

    /// Resource verb for `method` (`POST` -> `create`, `GET`/`HEAD` -> `get`, ...).
    #[must_use]
    pub const fn for_resource(method: Method) -> Self {
        match method {
            Method::Get | Method::Head => Self::Get,
            Method::Post => Self::Create,
            Method::Put => Self::Update,
            Method::Patch => Self::Patch,
            Method::Delete => Self::Delete,
            Method::Options | Method::Other => Self::Unknown,
        }
    }

    /// Non-resource verb for `method` (the lower-cased method).
    #[must_use]
    pub const fn for_non_resource(method: Method) -> Self {
        match method {
            Method::Get => Self::Get,
            Method::Head => Self::Head,
            Method::Post => Self::Post,
            Method::Put => Self::Put,
            Method::Patch => Self::Patch,
            Method::Delete => Self::Delete,
            Method::Options => Self::Options,
            Method::Other => Self::Unknown,
        }
    }
}

/// Non-resource authorization verb for an arbitrary HTTP method token:
/// `strings.ToLower(req.Method)` (upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go:132`).
///
/// Borrows `'static` strings for all standard HTTP methods (zero allocations on
/// the hot path) and lowercases any extension method token (e.g. `"PROPFIND"` ->
/// `"propfind"`).
#[must_use]
pub fn non_resource_verb(raw_method: &str) -> Cow<'static, str> {
    match raw_method {
        "GET" | "get" => Cow::Borrowed("get"),
        "HEAD" | "head" => Cow::Borrowed("head"),
        "POST" | "post" => Cow::Borrowed("post"),
        "PUT" | "put" => Cow::Borrowed("put"),
        "PATCH" | "patch" => Cow::Borrowed("patch"),
        "DELETE" | "delete" => Cow::Borrowed("delete"),
        "OPTIONS" | "options" => Cow::Borrowed("options"),
        "" => Cow::Borrowed(""),
        other => Cow::Owned(other.to_lowercase()),
    }
}

/// Request class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestKind {
    /// `/api/v1/...` or `/apis/<group>/<version>/...` with a resource.
    Resource,
    /// Discovery roots: `/api`, `/api/v1`, `/apis`, `/apis/<g>`, `/apis/<g>/<v>`
    /// (non-resource requests upstream).
    Discovery,
    /// Any other path (`/healthz`, `/version`, `/openapi/v3`, ...).
    NonResource,
}

/// Well-known non-resource endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NonResourcePath {
    /// Not a non-resource request.
    None,
    /// `/healthz[/...]`.
    Healthz,
    /// `/livez[/...]`.
    Livez,
    /// `/readyz[/...]`.
    Readyz,
    /// `/version`.
    Version,
    /// `/metrics[/...]`.
    Metrics,
    /// `/openapi/v2`.
    OpenApiV2,
    /// `/openapi/v3[/...]`.
    OpenApiV3,
    /// `/.well-known/openid-configuration[/]`: the ServiceAccount issuer's
    /// OIDC discovery document (upstream `serviceaccount.OpenIDConfigPath`,
    /// `pkg/serviceaccount/openidmetadata.go:42`).
    OidcDiscovery,
    /// `/openid/v1/jwks[/]`: the ServiceAccount issuer's JSON Web Key Set
    /// (upstream `serviceaccount.JWKSPath`, `pkg/serviceaccount/openidmetadata.go:47`).
    OidcJwks,
    /// Anything else.
    Other,
}

/// `resourceVersionMatch`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ResourceVersionMatch {
    /// Not specified.
    #[default]
    Unset,
    /// `Exact`.
    Exact,
    /// `NotOlderThan`.
    NotOlderThan,
}

/// `fieldValidation` directive (server default `Warn`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FieldValidation {
    /// Drop unknown / duplicate fields silently.
    Ignore,
    /// Drop them and report each as a `Warning` header.
    #[default]
    Warn,
    /// Fail the request (400) on any unknown or duplicate field.
    Strict,
}

impl FieldValidation {
    /// The directive string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "Ignore",
            Self::Warn => "Warn",
            Self::Strict => "Strict",
        }
    }
}

/// `propagationPolicy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PropagationPolicy {
    /// Not specified (per-resource default).
    #[default]
    Unset,
    /// `Orphan`.
    Orphan,
    /// `Background`.
    Background,
    /// `Foreground`.
    Foreground,
}

/// `includeObject` for `Table` responses (default `Metadata`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IncludeObject {
    /// `None`: rows carry no object.
    None,
    /// `Metadata`: rows carry a `PartialObjectMetadata`.
    #[default]
    Metadata,
    /// `Object`: rows carry the full object.
    Object,
}

const UNSET_I64: i64 = i64::MIN;

const F_WATCH: u16 = 1;
const F_BOOKMARKS: u16 = 1 << 1;
const F_PRETTY: u16 = 1 << 2;
const F_DRY_RUN_ALL: u16 = 1 << 3;
const F_SIE_SET: u16 = 1 << 4;
const F_SIE: u16 = 1 << 5;
const F_FORCE_SET: u16 = 1 << 6;
const F_FORCE: u16 = 1 << 7;
const F_ORPHAN_SET: u16 = 1 << 8;
const F_ORPHAN: u16 = 1 << 9;
const F_IGNORE_READ_ERR_SET: u16 = 1 << 10;
const F_IGNORE_READ_ERR: u16 = 1 << 11;
const F_FIELD_VALIDATION_SET: u16 = 1 << 12;
/// `gracePeriodSeconds` was given: every `i64` is a valid period
/// (`i64::MIN` included), so presence is not a sentinel value.
const F_GRACE_SET: u16 = 1 << 13;
const F_TIMEOUT_INVALID_UTF8: u16 = 1 << 14;
const F_PRETTY_SET: u16 = 1 << 15;

/// Structured query parameters (`metav1.ListOptions` + write/delete/table
/// options). String values borrow from the query or its decode buffer; an
/// empty string means "not specified", exactly like the Go structs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryOptions<'a> {
    /// `resourceVersion`.
    pub resource_version: &'a str,
    /// `continue`.
    pub continue_token: &'a str,
    /// `labelSelector`.
    pub label_selector: &'a str,
    /// `fieldSelector`.
    pub field_selector: &'a str,
    /// `shardSelector`.
    pub shard_selector: &'a str,
    /// `fieldManager`.
    pub field_manager: &'a str,
    /// Decoded `timeout`. In the lenient view also check
    /// [`Self::timeout_invalid_utf8`] before interpreting an empty value.
    pub timeout: &'a str,
    /// `uid` (`metav1.DeleteOptions` precondition query parameter, upstream
    /// `staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/conversion.go:325-328`).
    pub uid: &'a str,
    /// `limit` (`0` = unlimited).
    pub limit: i64,
    timeout_seconds: i64,
    grace_period_seconds: i64,
    flags: u16,
    /// `resourceVersionMatch`.
    pub resource_version_match: ResourceVersionMatch,
    /// Unrecognized `resourceVersionMatch` value (`""` when valid or absent);
    /// validated in `ValidateListOptions` so the `422 ListOptions` envelope
    /// and causes match upstream (`validation.go:41`).
    resource_version_match_raw: &'a str,
    /// `fieldValidation` (default [`FieldValidation::Warn`]).
    pub field_validation: FieldValidation,
    /// `propagationPolicy`.
    pub propagation_policy: PropagationPolicy,
    /// `includeObject` (default [`IncludeObject::Metadata`]); a malformed
    /// value leaves the default here and is reported by
    /// [`QueryOptions::table_include_object`].
    pub include_object: IncludeObject,
    /// The malformed `includeObject` value (`""` when valid or absent).
    include_object_raw: &'a str,
    /// How many (valid, `All`) `dryRun` values the query repeated.
    dry_run_count: u16,
}

const _: () = assert!(core::mem::size_of::<QueryOptions<'static>>() <= 192);

impl Default for QueryOptions<'_> {
    fn default() -> Self {
        Self {
            resource_version: "",
            continue_token: "",
            label_selector: "",
            field_selector: "",
            shard_selector: "",
            field_manager: "",
            timeout: "",
            uid: "",
            limit: 0,
            timeout_seconds: UNSET_I64,
            grace_period_seconds: UNSET_I64,
            flags: 0,
            resource_version_match: ResourceVersionMatch::Unset,
            resource_version_match_raw: "",
            field_validation: FieldValidation::Warn,
            propagation_policy: PropagationPolicy::Unset,
            include_object: IncludeObject::Metadata,
            include_object_raw: "",
            dry_run_count: 0,
        }
    }
}

impl QueryOptions<'_> {
    /// The first timeout value had valid URL escaping but contained
    /// invalid UTF-8. This survives an unrelated option failing first.
    #[must_use]
    pub const fn timeout_invalid_utf8(&self) -> bool {
        self.flag(F_TIMEOUT_INVALID_UTF8)
    }

    const fn flag(&self, f: u16) -> bool {
        self.flags & f != 0
    }

    const fn tri(&self, set: u16, val: u16) -> Option<bool> {
        if self.flag(set) {
            Some(self.flag(val))
        } else {
            None
        }
    }

    /// `watch`.
    #[must_use]
    pub const fn watch(&self) -> bool {
        self.flag(F_WATCH)
    }

    /// `allowWatchBookmarks`.
    #[must_use]
    pub const fn allow_watch_bookmarks(&self) -> bool {
        self.flag(F_BOOKMARKS)
    }

    /// `pretty` query parameter (`None` when absent or empty, `Some(b)` when a
    /// non-empty value was supplied and parsed with Go's `strconv.ParseBool`,
    /// matching upstream `negotiation.isPrettyPrint`).
    #[must_use]
    pub const fn pretty_param(&self) -> Option<bool> {
        self.tri(F_PRETTY_SET, F_PRETTY)
    }

    /// `pretty` (`false` when absent or empty).
    #[must_use]
    pub const fn pretty(&self) -> bool {
        self.flag(F_PRETTY)
    }

    /// `dryRun=All`.
    #[must_use]
    pub const fn dry_run(&self) -> bool {
        self.flag(F_DRY_RUN_ALL)
    }

    /// The number of `dryRun=All` values the query carried (`0`: none):
    /// the decoded options' `dryRun` list keeps every repeated value
    /// (upstream `Convert_Slice_string_To_..._DryRun` copies the slice),
    /// while [`Self::dry_run`] is what persistence decisions read.
    #[must_use]
    pub const fn dry_run_count(&self) -> u16 {
        self.dry_run_count
    }

    /// `fieldValidation` exactly as the client gave it (`None`: absent or
    /// empty, so the server default [`Self::field_validation`] applies).
    /// The decoded `CreateOptions` / `UpdateOptions` / `PatchOptions`
    /// carry only this explicit value (upstream `request.options` in an
    /// `AdmissionReview`).
    #[must_use]
    pub const fn field_validation_explicit(&self) -> Option<FieldValidation> {
        if self.flag(F_FIELD_VALIDATION_SET) {
            Some(self.field_validation)
        } else {
            None
        }
    }

    /// `sendInitialEvents` (`None` = not specified).
    #[must_use]
    pub const fn send_initial_events(&self) -> Option<bool> {
        self.tri(F_SIE_SET, F_SIE)
    }

    /// `force` (`None` = not specified).
    #[must_use]
    pub const fn force(&self) -> Option<bool> {
        self.tri(F_FORCE_SET, F_FORCE)
    }

    /// `orphanDependents` (`None` = not specified).
    #[must_use]
    pub const fn orphan_dependents(&self) -> Option<bool> {
        self.tri(F_ORPHAN_SET, F_ORPHAN)
    }

    /// `ignoreStoreReadErrorWithClusterBreakingPotential` (`None` = not
    /// specified; upstream `metav1.DeleteOptions` query conversion at
    /// `staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/zz_generated.conversion.go:342`).
    #[must_use]
    pub const fn ignore_store_read_error_with_cluster_breaking_potential(&self) -> Option<bool> {
        self.tri(F_IGNORE_READ_ERR_SET, F_IGNORE_READ_ERR)
    }

    /// `timeoutSeconds` (`None` = not specified).
    #[must_use]
    pub const fn timeout_seconds(&self) -> Option<i64> {
        if self.timeout_seconds == UNSET_I64 {
            None
        } else {
            Some(self.timeout_seconds)
        }
    }

    /// Raw unrecognized `resourceVersionMatch` value (`""` when valid or absent).
    #[must_use]
    pub const fn resource_version_match_raw(&self) -> &str {
        self.resource_version_match_raw
    }

    /// `gracePeriodSeconds` (`None` = not specified).
    #[must_use]
    pub const fn grace_period_seconds(&self) -> Option<i64> {
        if self.flag(F_GRACE_SET) {
            Some(self.grace_period_seconds)
        } else {
            None
        }
    }
}

/// `path.IsValidPathSegmentName`: not `.`/`..`, no `/` or `%`.
fn is_valid_path_segment_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '%'])
}

/// Parsed request (`request.RequestInfo`) borrowing the request target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestInfo<'a> {
    /// The decoded, validated path.
    pub path: &'a str,
    /// Request class.
    pub kind: RequestKind,
    /// Well-known non-resource endpoint ([`NonResourcePath::None`] otherwise).
    pub non_resource: NonResourcePath,
    /// Authorization verb.
    pub verb: Verb,
    /// `api` or `apis` (`""` for non-resource paths).
    pub api_prefix: &'a str,
    /// API group (`""` for the legacy core group).
    pub api_group: &'a str,
    /// API version.
    pub api_version: &'a str,
    /// Namespace (`""` when cluster-scoped).
    pub namespace: &'a str,
    /// Resource (plural).
    pub resource: &'a str,
    /// Object name: borrowed from the path, or from a `fieldSelector`
    /// `metadata.name=<v>` term of a list / watch. Only a selector value that
    /// needs unescaping (`a\,b` -> `a,b`, `fields.UnescapeValue`) is owned;
    /// every other request routes with zero heap allocations.
    pub name: Cow<'a, str>,
    /// Subresource (`status`, `scale`, `exec`, ...).
    pub subresource: &'a str,
    /// Path remainder after the subresource (or after the name for the
    /// `proxy` verb), without its leading `/`: the proxied path. A trailing
    /// `/` on the request is preserved (`a/b/`), and a bare `.../proxy/`
    /// yields `"/"`, like upstream `getRequestOptions`, which re-appends the
    /// original path's trailing slash to the connect subpath.
    pub rest: &'a str,
    /// Query parameters.
    pub query: QueryOptions<'a>,
}

const _: () = assert!(core::mem::size_of::<RequestInfo<'static>>() <= 352);

impl RequestInfo<'_> {
    /// `IsResourceRequest`.
    #[must_use]
    pub const fn is_resource_request(&self) -> bool {
        matches!(self.kind, RequestKind::Resource)
    }

    /// Upstream `filters/longrunning.go` with the kube-apiserver sets.
    /// These routes bypass the request deadline filter.
    #[must_use]
    pub fn is_long_running(&self) -> bool {
        matches!(self.verb, Verb::Watch | Verb::Proxy)
            || (self.is_resource_request()
                && matches!(
                    self.subresource,
                    "attach" | "exec" | "proxy" | "log" | "portforward"
                ))
            || (!self.is_resource_request() && self.path.starts_with("/debug/pprof/"))
    }

    /// Upstream `RequestInfo.Verb` (`requestinfo.go:132,175`):
    /// * For resource requests: the routed Kubernetes verb (`""` for
    ///   unsupported HTTP methods such as `OPTIONS` or `PROPFIND`).
    /// * For non-resource and discovery requests: the lowercased original HTTP
    ///   method token (`"propfind"`, `"head"`, `"options"`, …).
    #[must_use]
    pub fn authz_verb(&self, raw_method: &str) -> Cow<'static, str> {
        if self.is_resource_request() {
            Cow::Borrowed(self.verb.as_str())
        } else {
            non_resource_verb(raw_method)
        }
    }
}

/// Reusable percent-decoding buffers for [`parse_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UrlScratch {
    path: Vec<u8>,
    query: Vec<u8>,
}

const _: () = assert!(core::mem::size_of::<UrlScratch>() == 48);

impl UrlScratch {
    /// Empty buffers (no allocation).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            path: Vec::new(),
            query: Vec::new(),
        }
    }

    /// Clears both buffers, releasing any that grew past 64 KiB.
    pub fn reset(&mut self) {
        shrink_clear(&mut self.path);
        shrink_clear(&mut self.query);
    }
}

fn shrink_clear(b: &mut Vec<u8>) {
    b.clear();
    if b.capacity() > crate::scratch::SCRATCH_SHRINK_THRESHOLD {
        *b = Vec::new();
    }
}

/// Parses one request target (`/path?query`) into a [`RequestInfo`].
pub fn parse_request<'a>(
    method: Method,
    target: &'a str,
    scratch: &'a mut UrlScratch,
) -> Result<RequestInfo<'a>, WireError> {
    parse_request_with_body(method, target, false, scratch)
}

/// Parses one request target (`/path?query`) into a [`RequestInfo`] following
/// upstream `RequestInfoFactory.NewRequestInfo` (`requestinfo.go:127-274`),
/// preserving `.` and `..` path segments (including `%2e` / `%2e%2e`) so they
/// classify as resource requests for authorization before downstream storage
/// key validation rejects them (`store.go:290`, `storage/interfaces.go:420`).
pub fn parse_request_allow_dots<'a>(
    method: Method,
    target: &'a str,
    scratch: &'a mut UrlScratch,
) -> Result<RequestInfo<'a>, WireError> {
    parse_request_with_body_allow_dots(method, target, false, scratch)
}

/// Parses one request target (`/path?query`) into a [`RequestInfo`].
///
/// When `has_body` is `true`, matches upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:95-125,272-301`:
/// a `DELETE` / `DELETECOLLECTION` request carrying a non-empty body decodes
/// `DeleteOptions` solely from that body and ignores `DeleteOptions` query
/// parameters (`DELETECOLLECTION` still decodes `ListOptions` from the query).
pub fn parse_request_with_body<'a>(
    method: Method,
    target: &'a str,
    has_body: bool,
    scratch: &'a mut UrlScratch,
) -> Result<RequestInfo<'a>, WireError> {
    let (info, query_err) = parse_request_with_body_lenient(method, target, has_body, scratch)?;
    if let Some(err) = query_err {
        return Err(err);
    }
    Ok(info)
}

/// Like [`parse_request_with_body`], preserving `.` and `..` path segments
/// (see [`parse_request_allow_dots`]).
pub fn parse_request_with_body_allow_dots<'a>(
    method: Method,
    target: &'a str,
    has_body: bool,
    scratch: &'a mut UrlScratch,
) -> Result<RequestInfo<'a>, WireError> {
    let (info, query_err) =
        parse_request_with_body_allow_dots_lenient(method, target, has_body, scratch)?;
    if let Some(err) = query_err {
        return Err(err);
    }
    Ok(info)
}

/// Parses one request target (`/path?query`) into `(RequestInfo, query_err)`,
/// deferring query option conversion errors until after authorization and
/// route/method checks (matching upstream
/// `staging/src/k8s.io/apiserver/pkg/server/config.go:1040` and
/// `staging/src/k8s.io/apiserver/pkg/endpoints/installer.go:529`).
///
/// Path-decoding and routing errors still fail immediately. When query option
/// conversion fails, `info.query` holds the lenient routing and deadline view
/// (`watch`, `fieldSelector` and `timeout`) and the conversion error is returned in the second slot.
pub fn parse_request_with_body_lenient<'a>(
    method: Method,
    target: &'a str,
    has_body: bool,
    scratch: &'a mut UrlScratch,
) -> Result<(RequestInfo<'a>, Option<WireError>), WireError> {
    parse_request_inner(method, target, has_body, false, scratch)
}

/// Like [`parse_request_with_body_lenient`], preserving `.` and `..` path
/// segments (see [`parse_request_allow_dots`]).
pub fn parse_request_with_body_allow_dots_lenient<'a>(
    method: Method,
    target: &'a str,
    has_body: bool,
    scratch: &'a mut UrlScratch,
) -> Result<(RequestInfo<'a>, Option<WireError>), WireError> {
    parse_request_inner(method, target, has_body, true, scratch)
}

fn parse_request_inner<'a>(
    method: Method,
    target: &'a str,
    has_body: bool,
    allow_dots: bool,
    scratch: &'a mut UrlScratch,
) -> Result<(RequestInfo<'a>, Option<WireError>), WireError> {
    let target = target.split_once('#').map_or(target, |(t, _)| t);
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let UrlScratch {
        path: pbuf,
        query: qbuf,
    } = scratch;
    let path = decode_path_inner(raw_path, pbuf, allow_dots)?;
    let raw = collect_query(raw_query, qbuf);
    let mut info = route(method, path, raw.routing())?;
    // Only a collection GET/HEAD derives a name from ListOptions. Legacy
    // /watch/ requests already have their verb and retain their path name.
    let collection_read =
        info.is_resource_request() && info.verb == Verb::Get && info.name.is_empty();
    if collection_read {
        info.verb = if info.query.watch() {
            Verb::Watch
        } else {
            Verb::List
        };
    }
    let scope = if has_body {
        match (info.kind, info.verb) {
            (RequestKind::Resource, Verb::Delete) => SCOPE_COMMON,
            (RequestKind::Resource, Verb::DeleteCollection) => SCOPE_LIST,
            _ => scope_for(info.kind, info.verb),
        }
    } else {
        scope_for(info.kind, info.verb)
    };
    match raw.convert(
        scope,
        info.is_long_running(),
        collection_read.then_some(&mut info.name),
    ) {
        Ok(q) => {
            info.query = q;
            Ok((info, None))
        }
        Err(e) => Ok((info, Some(e))),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Appends the percent-decoded `raw` to `out` (`+` -> space when
/// `plus_space`); `None` on a malformed escape.
fn append_decoded(raw: &[u8], plus_space: bool, out: &mut Vec<u8>) -> Option<()> {
    let mut i = 0;
    while let Some(&c) = raw.get(i) {
        match c {
            b'%' => {
                let hi = hex_val(*raw.get(i + 1)?)?;
                let lo = hex_val(*raw.get(i + 2)?)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_space => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(())
}

/// True when `raw` holds an escape that would smuggle a separator: `%2F`,
/// `%5C` or `%00` (any case).
fn has_forbidden_escape(raw: &[u8]) -> bool {
    raw.windows(3).any(|w| {
        w.first() == Some(&b'%')
            && matches!(
                (w.get(1).copied(), w.get(2).map(u8::to_ascii_lowercase)),
                (Some(b'2'), Some(b'f')) | (Some(b'5'), Some(b'c')) | (Some(b'0'), Some(b'0'))
            )
    })
}

/// Percent-decodes and validates a request path (see the module docs).
/// Borrows `raw` when it has no escapes; otherwise decodes into `buf`.
pub fn decode_path<'a>(raw: &'a str, buf: &'a mut Vec<u8>) -> Result<&'a str, WireError> {
    decode_path_inner(raw, buf, false)
}

/// Percent-decodes and validates a request path while preserving `.` and `..`
/// segments (upstream `url.ParseRequestURI` + `requestinfo.go:295-301`) so
/// downstream authorization and storage validation see the decoded segments.
pub fn decode_path_allow_dots<'a>(
    raw: &'a str,
    buf: &'a mut Vec<u8>,
) -> Result<&'a str, WireError> {
    decode_path_inner(raw, buf, true)
}

fn decode_path_inner<'a>(
    raw: &'a str,
    buf: &'a mut Vec<u8>,
    allow_dots: bool,
) -> Result<&'a str, WireError> {
    let path = if raw.contains('%') {
        if has_forbidden_escape(raw.as_bytes()) {
            return Err(err_value(
                WireErrorKind::BadPath,
                "path contains an encoded '/', '\\' or NUL",
                raw,
            ));
        }
        buf.clear();
        if append_decoded(raw.as_bytes(), false, buf).is_none() {
            return Err(err_value(
                WireErrorKind::BadPath,
                "invalid URL escape in path",
                raw,
            ));
        }
        let decoded: &'a Vec<u8> = buf;
        std::str::from_utf8(decoded)
            .map_err(|_utf8| err_value(WireErrorKind::BadPath, "path is not valid UTF-8", raw))?
    } else {
        raw
    };
    validate_path(path, allow_dots)?;
    Ok(path)
}

fn validate_path(path: &str, allow_dots: bool) -> Result<(), WireError> {
    let Some(body) = path.strip_prefix('/') else {
        return Err(err_value(
            WireErrorKind::BadPath,
            "path must start with '/'",
            path,
        ));
    };
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(err_value(
            WireErrorKind::BadPath,
            "path contains a control character or '\\'",
            path,
        ));
    }
    if body.is_empty() {
        return Ok(());
    }
    let body = body.strip_suffix('/').unwrap_or(body);
    if !allow_dots && body.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(err_value(
            WireErrorKind::BadPath,
            "path contains a '.' or '..' segment",
            path,
        ));
    }
    Ok(())
}

/// Whether `path` contains an empty segment (`//`) before an optional single
/// trailing slash (e.g. `/api/v1/namespaces//nodes` or `/api//v1`). Upstream
/// `go-restful` never matches such paths (`404`, `endpoints/installer.go:503`).
fn has_empty_segment(path: &str) -> bool {
    let body = path.strip_prefix('/').unwrap_or(path);
    let body = body.strip_suffix('/').unwrap_or(body);
    !body.is_empty() && body.split('/').any(str::is_empty)
}

/// The first [`MAX_SEGS`] path segments with their byte offsets.
struct Segs<'a> {
    seg: [&'a str; MAX_SEGS],
    off: [usize; MAX_SEGS],
    n: usize,
}

impl<'a> Segs<'a> {
    fn split(path: &'a str) -> Self {
        let mut s = Self {
            seg: [""; MAX_SEGS],
            off: [0; MAX_SEGS],
            n: 0,
        };
        let body = path.strip_prefix('/').unwrap_or(path);
        let body = body.strip_suffix('/').unwrap_or(body);
        if body.is_empty() {
            return s;
        }
        let mut at = 1;
        for (slot, part) in body.split('/').enumerate() {
            if let (Some(seg), Some(off)) = (s.seg.get_mut(slot), s.off.get_mut(slot)) {
                *seg = part;
                *off = at;
            }
            at += part.len() + 1;
            s.n = slot + 1;
        }
        s
    }

    fn get(&self, i: usize) -> &'a str {
        if i < self.n {
            self.seg.get(i).copied().unwrap_or("")
        } else {
            ""
        }
    }

    /// The path from segment `i` on, trailing `/` included (`""` past the
    /// end).
    fn rest(&self, path: &'a str, i: usize) -> &'a str {
        if i >= self.n {
            return "";
        }
        self.off.get(i).and_then(|&o| path.get(o..)).unwrap_or("")
    }
}

fn classify_non_resource(s: &Segs<'_>) -> NonResourcePath {
    match (s.get(0), s.get(1)) {
        ("healthz", _) => NonResourcePath::Healthz,
        ("livez", _) => NonResourcePath::Livez,
        ("readyz", _) => NonResourcePath::Readyz,
        ("version", "") => NonResourcePath::Version,
        ("metrics", _) => NonResourcePath::Metrics,
        ("openapi", "v2") if s.n == 2 => NonResourcePath::OpenApiV2,
        ("openapi", "v3") => NonResourcePath::OpenApiV3,
        // go-restful serves the web-service root and its `/`-suffixed form
        // only (`jsr311.go` `selectRoutes`); `Segs` already folds the slash.
        (".well-known", "openid-configuration") if s.n == 2 => NonResourcePath::OidcDiscovery,
        ("openid", "v1") if s.n == 3 && s.get(2) == "jwks" => NonResourcePath::OidcJwks,
        _ => NonResourcePath::Other,
    }
}

fn non_resource<'a>(
    method: Method,
    path: &'a str,
    s: &Segs<'a>,
    query: QueryOptions<'a>,
) -> RequestInfo<'a> {
    let discovery = match s.get(0) {
        "api" => s.n <= 2,
        "apis" => s.n <= 3,
        _ => false,
    };
    let (kind, nr) = if discovery {
        (RequestKind::Discovery, NonResourcePath::None)
    } else {
        (RequestKind::NonResource, classify_non_resource(s))
    };
    let (prefix, group, version) = match (discovery, s.get(0)) {
        (true, "api") => ("api", "", s.get(1)),
        (true, _) => ("apis", s.get(1), s.get(2)),
        (false, _) => ("", "", ""),
    };
    RequestInfo {
        path,
        kind,
        non_resource: nr,
        verb: Verb::for_non_resource(method),
        api_prefix: prefix,
        api_group: group,
        api_version: version,
        namespace: "",
        resource: "",
        name: Cow::Borrowed(""),
        subresource: "",
        rest: "",
        query,
    }
}

/// `NewRequestInfo` routing over a validated path.
fn route<'a>(
    method: Method,
    path: &'a str,
    query: QueryOptions<'a>,
) -> Result<RequestInfo<'a>, WireError> {
    if has_empty_segment(path) {
        return Ok(RequestInfo {
            path,
            kind: RequestKind::NonResource,
            non_resource: NonResourcePath::Other,
            verb: Verb::for_non_resource(method),
            api_prefix: "",
            api_group: "",
            api_version: "",
            namespace: "",
            resource: "",
            name: Cow::Borrowed(""),
            subresource: "",
            rest: "",
            query,
        });
    }
    let s = Segs::split(path);
    let prefix = s.get(0);
    let grouped = prefix == "apis";
    let min = if grouped { 4 } else { 3 };
    if !(prefix == "api" || grouped) || s.n < min {
        return Ok(non_resource(method, path, &s, query));
    }
    let (group, mut i) = if grouped { (s.get(1), 2) } else { ("", 1) };
    let version = s.get(i);
    i += 1;
    let mut verb = Verb::for_resource(method);
    if matches!(s.get(i), "watch" | "proxy") {
        if s.n < i + 2 {
            return Err(err_value(
                WireErrorKind::BadPath,
                "unable to determine kind and namespace from url",
                path,
            ));
        }
        verb = if s.get(i) == "watch" {
            Verb::Watch
        } else {
            Verb::Proxy
        };
        i += 1;
    }
    let mut namespace = "";
    if s.get(i) == "namespaces" && s.n > i + 1 {
        namespace = s.get(i + 1);
        if s.n > i + 2 && !matches!(s.get(i + 2), "status" | "finalize") {
            i += 2;
        }
    }
    Ok(resource_parts(
        path,
        &s,
        i,
        verb,
        query,
        [group, version, namespace],
    ))
}

/// Resolves `resource/name/subresource/...` from segment `i` and applies the
/// deletecollection verb rewrite.
fn resource_parts<'a>(
    path: &'a str,
    s: &Segs<'a>,
    i: usize,
    mut verb: Verb,
    query: QueryOptions<'a>,
    [group, version, namespace]: [&'a str; 3],
) -> RequestInfo<'a> {
    let parts = s.n - i;
    let resource = s.get(i);
    let name = Cow::Borrowed(if parts >= 2 { s.get(i + 1) } else { "" });
    let (subresource, mut rest) = if verb == Verb::Proxy {
        ("", s.rest(path, i + 2))
    } else if parts >= 3 {
        (s.get(i + 2), s.rest(path, i + 3))
    } else {
        ("", "")
    };
    // `.../proxy/`: upstream's connect subpath is `"/"` (the request's
    // trailing slash), not empty.
    let bare_proxy = (verb == Verb::Proxy && parts == 2) || (parts == 3 && subresource == "proxy");
    if rest.is_empty() && bare_proxy && path.len() > 1 && path.ends_with('/') {
        rest = "/";
    }
    if name.is_empty() && verb == Verb::Delete {
        verb = Verb::DeleteCollection;
    }
    RequestInfo {
        path,
        kind: RequestKind::Resource,
        non_resource: NonResourcePath::None,
        verb,
        api_prefix: s.get(0),
        api_group: group,
        api_version: version,
        namespace,
        resource,
        name,
        subresource,
        rest,
        query,
    }
}

// ---------------------------------------------------------------------------
// Query parameters.
// ---------------------------------------------------------------------------

const PARAMS: [&str; 23] = [
    "watch",
    "resourceVersion",
    "resourceVersionMatch",
    "allowWatchBookmarks",
    "sendInitialEvents",
    "timeoutSeconds",
    "limit",
    "continue",
    "labelSelector",
    "fieldSelector",
    "pretty",
    "dryRun",
    "fieldValidation",
    "fieldManager",
    "force",
    "gracePeriodSeconds",
    "propagationPolicy",
    "orphanDependents",
    "includeObject",
    "timeout",
    "uid",
    "ignoreStoreReadErrorWithClusterBreakingPotential",
    "shardSelector",
];
const MAX_PARAM_KEY_LEN: usize = 64;
const _: () = {
    let mut rest: &[&str] = &PARAMS;
    while let Some((first, tail)) = rest.split_first() {
        assert!(first.len() <= MAX_PARAM_KEY_LEN);
        rest = tail;
    }
};
const P_WATCH: usize = 0;
const P_RESOURCE_VERSION: usize = 1;
const P_FIELD_SELECTOR: usize = 9;
const P_PRETTY: usize = 10;
const P_DRY_RUN: usize = 11;
const P_FIELD_VALIDATION: usize = 12;
const P_FIELD_MANAGER: usize = 13;
const P_FORCE: usize = 14;
const P_GRACE_PERIOD: usize = 15;
const P_PROPAGATION: usize = 16;
const P_ORPHAN: usize = 17;
const P_INCLUDE_OBJECT: usize = 18;
const P_TIMEOUT: usize = 19;
const P_UID: usize = 20;
const P_IGNORE_STORE_READ_ERROR: usize = 21;
const P_SHARD_SELECTOR: usize = 22;

const fn bit(p: usize) -> u32 {
    1 << p
}

/// Every parameter ([`parse_query`]).
const SCOPE_ALL: u32 = (1 << PARAMS.len()) - 1;
/// Read by every handler: `pretty`, the request `timeout`, and `TableOptions`
/// (validated lazily by [`QueryOptions::table_include_object`]).
const SCOPE_COMMON: u32 = bit(P_PRETTY) | bit(P_TIMEOUT) | bit(P_INCLUDE_OBJECT);
/// `metav1.GetOptions`.
const SCOPE_GET: u32 = SCOPE_COMMON | bit(P_RESOURCE_VERSION);
/// `metav1.ListOptions` (`watch` ..= `fieldSelector`, `shardSelector`).
const SCOPE_LIST: u32 = SCOPE_COMMON | (bit(P_FIELD_SELECTOR + 1) - 1) | bit(P_SHARD_SELECTOR);
/// `metav1.CreateOptions` / `metav1.UpdateOptions`.
const SCOPE_WRITE: u32 =
    SCOPE_COMMON | bit(P_DRY_RUN) | bit(P_FIELD_VALIDATION) | bit(P_FIELD_MANAGER);
/// `metav1.PatchOptions`.
const SCOPE_PATCH: u32 = SCOPE_WRITE | bit(P_FORCE);
/// `metav1.DeleteOptions` (`Convert_url_Values_To_v1_DeleteOptions` in
/// `staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/conversion.go:320-346` and
/// `zz_generated.conversion.go:342`).
const SCOPE_DELETE: u32 = SCOPE_COMMON
    | bit(P_RESOURCE_VERSION)
    | bit(P_DRY_RUN)
    | bit(P_GRACE_PERIOD)
    | bit(P_PROPAGATION)
    | bit(P_ORPHAN)
    | bit(P_UID)
    | bit(P_IGNORE_STORE_READ_ERROR);

/// The parameters the handler routed for `(kind, verb)` decodes.
const fn scope_for(kind: RequestKind, verb: Verb) -> u32 {
    if !matches!(kind, RequestKind::Resource) {
        return SCOPE_COMMON;
    }
    match verb {
        Verb::Get => SCOPE_GET,
        Verb::List | Verb::Watch => SCOPE_LIST,
        Verb::Create | Verb::Update => SCOPE_WRITE,
        Verb::Patch => SCOPE_PATCH,
        Verb::Delete => SCOPE_DELETE,
        Verb::DeleteCollection => SCOPE_DELETE | SCOPE_LIST,
        Verb::Proxy | Verb::Head | Verb::Post | Verb::Put | Verb::Options | Verb::Unknown => {
            SCOPE_COMMON
        }
    }
}

/// Where a parameter's (first) value lives.
#[derive(Clone, Copy)]
enum Loc<'a> {
    Unset,
    Raw(&'a str),
    Buf(usize, usize),
}

/// `dryRun` values seen so far (every value must be `All`).
#[derive(Clone, Copy)]
enum DryRun<'a> {
    Unset,
    /// This many `All` values (saturating).
    All(u16),
    Bad(&'a str),
}

/// Located but not yet converted query parameters.
struct RawQuery<'a> {
    /// Successfully decoded slots. Repeated dryRun values are handled separately.
    present: u32,
    slots: [Loc<'a>; PARAMS.len()],
    decoded: &'a [u8],
    dry_run: DryRun<'a>,
}

/// Decodes a short query key into `tmp`; `None` if it is malformed or
/// longer than any known parameter.
fn decode_key<'k>(raw: &'k str, tmp: &'k mut [u8; MAX_PARAM_KEY_LEN]) -> Option<&'k [u8]> {
    if !raw.contains(['%', '+']) {
        return Some(raw.as_bytes());
    }
    let mut n = 0;
    let mut i = 0;
    let b = raw.as_bytes();
    while let Some(&c) = b.get(i) {
        let (byte, step) = match c {
            b'%' => (
                (hex_val(*b.get(i + 1)?)? << 4) | hex_val(*b.get(i + 2)?)?,
                3,
            ),
            b'+' => (b' ', 1),
            _ => (c, 1),
        };
        *tmp.get_mut(n)? = byte;
        n += 1;
        i += step;
    }
    tmp.get(..n)
}

/// Locates (and percent-decodes into `buf`) the first value of every known
/// parameter; nothing is converted yet. Unknown parameters and pairs with
/// malformed escapes are ignored like `url.Request.Query()`.
fn collect_query<'a>(raw: &'a str, buf: &'a mut Vec<u8>) -> RawQuery<'a> {
    buf.clear();
    let mut present = 0;
    let mut slots = [Loc::Unset; PARAMS.len()];
    let mut dry_run = DryRun::Unset;
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let mut tmp = [0_u8; MAX_PARAM_KEY_LEN];
        let Some(key) = decode_key(k, &mut tmp) else {
            continue;
        };
        let Some(idx) = PARAMS.iter().position(|p| p.as_bytes() == key) else {
            continue;
        };
        if idx == P_DRY_RUN {
            if !matches!(dry_run, DryRun::Bad(_)) {
                dry_run = if is_dry_run_all(v) {
                    match dry_run {
                        DryRun::All(n) => DryRun::All(n.saturating_add(1)),
                        _ => DryRun::All(1),
                    }
                } else {
                    DryRun::Bad(v)
                };
            }
            continue;
        }
        let Some(slot) = slots.get_mut(idx) else {
            continue;
        };
        if present & bit(idx) != 0 {
            continue;
        }
        *slot = if !v.contains(['%', '+']) {
            Loc::Raw(v)
        } else {
            let start = buf.len();
            if append_decoded(v.as_bytes(), true, buf).is_none() {
                buf.truncate(start);
                continue;
            }
            Loc::Buf(start, buf.len())
        };
        present |= bit(idx);
    }
    let decoded: &'a [u8] = buf;
    RawQuery {
        present,
        slots,
        decoded,
        dry_run,
    }
}

impl<'a> RawQuery<'a> {
    /// The (decoded) first value of parameter `idx`.
    fn value(&self, idx: usize) -> Option<Result<&'a str, WireError>> {
        let decoded = self.decoded;
        match self.slots.get(idx).copied()? {
            Loc::Unset => None,
            Loc::Raw(v) => Some(Ok(v)),
            Loc::Buf(a, b) => Some(
                std::str::from_utf8(decoded.get(a..b).unwrap_or_default()).map_err(|_utf8| {
                    err(WireErrorKind::BadQuery, "query value is not valid UTF-8")
                }),
            ),
        }
    }

    /// The lenient view for routing and the request deadline, never
    /// failing (upstream falls back to the raw
    /// `watch` value when `ListOptions` do not decode).
    fn routing(&self) -> QueryOptions<'a> {
        let mut q = QueryOptions::default();
        if let Some(Ok(v)) = self.value(P_WATCH) {
            q.set(0, F_WATCH, parse_bool(v));
        }
        if let Some(Ok(v)) = self.value(P_FIELD_SELECTOR) {
            q.field_selector = v;
        }
        // The receipt filter reads timeout independently. In particular,
        // DELETE query options can become irrelevant once a body arrives.
        match self.value(P_TIMEOUT) {
            Some(Ok(v)) => q.timeout = v,
            Some(Err(_)) => q.flags |= F_TIMEOUT_INVALID_UTF8,
            None => {}
        }
        q
    }

    /// Converts the parameters selected by `scope` (a `bit(P_*)` mask).
    fn convert(
        &self,
        scope: u32,
        long_running: bool,
        collection_name: Option<&mut Cow<'a, str>>,
    ) -> Result<QueryOptions<'a>, WireError> {
        let mut selected_name = None;
        let mut opts = QueryOptions::default();
        if scope & bit(P_DRY_RUN) != 0 {
            match self.dry_run {
                DryRun::Unset => {}
                DryRun::All(n) => {
                    opts.flags |= F_DRY_RUN_ALL;
                    opts.dry_run_count = n;
                }
                DryRun::Bad(v) => {
                    return Err(err(
                        WireErrorKind::InvalidOptions,
                        unsupported_msg("dryRun", v, &["All"]),
                    ));
                }
            }
        }
        // Visit populated options in conversion order to preserve error precedence.
        let mut pending = scope & self.present;
        while pending != 0 {
            let idx = pending.trailing_zeros() as usize;
            pending &= pending - 1;
            if let Some(v) = self.value(idx) {
                // Exempt requests still decode handler options such as timeoutSeconds.
                if idx == P_TIMEOUT && long_running && v.is_err() {
                    continue;
                }
                let value = v?;
                if idx == P_FIELD_SELECTOR {
                    selected_name = parse_field_selector(value)?;
                    opts.field_selector = value;
                } else {
                    opts.apply(idx, value)?;
                }
            }
        }
        // NewRequestInfo discards partial ListOptions on conversion errors.
        // The independent deadline check below does not affect name resolution.
        if let (Some(dest), Some(raw)) = (collection_name, selected_name) {
            if let Some(name) = selector_path_name(raw) {
                *dest = name;
            }
        }
        // Upstream `staging/src/k8s.io/apiserver/pkg/endpoints/filters/request_deadline.go:64-88`:
        // All long-running requests are exempt from `?timeout=` validation.
        // Ordinary requests use the same Go duration parser as the deadline filter.
        // Only the unscoped query parser infers a watch from its options.
        // A routed DELETE collection can decode ListOptions without being a watch.
        if !(long_running || (scope == SCOPE_ALL && opts.watch()) || opts.timeout.is_empty())
            && rk_api_meta::Duration::parse(opts.timeout).is_err()
        {
            return Err(bad_timeout(opts.timeout));
        }
        Ok(opts)
    }
}

/// Parses a raw query string (without `?`) into [`QueryOptions`], converting
/// **every** known parameter. The first value of each parameter wins
/// (`url.Values.Get`); unknown parameters and pairs with malformed escapes
/// are ignored like `url.Request.Query()`. [`parse_request`] instead converts
/// only what the routed handler decodes ([`parse_query_for`]).
pub fn parse_query<'a>(raw: &'a str, buf: &'a mut Vec<u8>) -> Result<QueryOptions<'a>, WireError> {
    collect_query(raw, buf).convert(SCOPE_ALL, false, None)
}

/// Like [`parse_query`] but converts only the options struct the handler of
/// resource verb `verb` decodes (`get` -> `GetOptions`, `list` / `watch` ->
/// `ListOptions`, ...); other parameters are ignored, as upstream does.
pub fn parse_query_for<'a>(
    raw: &'a str,
    buf: &'a mut Vec<u8>,
    verb: Verb,
) -> Result<QueryOptions<'a>, WireError> {
    collect_query(raw, buf).convert(
        scope_for(RequestKind::Resource, verb),
        matches!(verb, Verb::Watch | Verb::Proxy),
        None,
    )
}

/// Bounded `dry_run` metric label for a raw URL query. Only inspect this
/// option, even on failed requests with other invalid query parameters.
/// Repeated `All` values collapse to one label. Never retain user input.
#[must_use]
pub fn dry_run_label(raw: &str) -> &'static str {
    if !raw.contains("dryRun") && !raw.contains('%') {
        return "";
    }
    let mut result = "";
    for pair in raw.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let mut tmp = [0_u8; MAX_PARAM_KEY_LEN];
        if matches!(decode_key(k, &mut tmp), Some(b"dryRun")) {
            if !is_dry_run_all(v) {
                return "invalid";
            }
            result = "All";
        }
    }
    result
}

/// `dryRun` must only ever be `All` (`ValidateDryRun`).
fn is_dry_run_all(raw: &str) -> bool {
    let mut tmp = [0_u8; MAX_PARAM_KEY_LEN];
    matches!(decode_key(raw, &mut tmp), Some(b"All"))
}

#[cold]
#[inline(never)]
fn unsupported_msg(field: &str, value: &str, allowed: &[&str]) -> String {
    let allowed: Vec<String> = allowed.iter().map(|a| format!("{a:?}")).collect();
    format!(
        "{field}: Unsupported value: {value:?}: supported values: {}",
        allowed.join(", ")
    )
}

#[cold]
#[inline(never)]
fn unsupported(field: &str, value: &str, allowed: &[&str]) -> WireError {
    err(
        WireErrorKind::InvalidOptions,
        unsupported_msg(field, value, allowed),
    )
}

/// `strconv.ParseInt(s, 10, 64)`.
fn parse_i64(s: &str) -> Result<i64, WireError> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..).unwrap_or("")),
        Some(b'+') => (false, s.get(1..).unwrap_or("")),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(parse_int_err(s, "invalid syntax"));
    }
    let mut v: i64 = 0;
    for b in digits.bytes() {
        let d = i64::from(b - b'0');
        v = v
            .checked_mul(10)
            .and_then(|v| {
                if neg {
                    v.checked_sub(d)
                } else {
                    v.checked_add(d)
                }
            })
            .ok_or_else(|| parse_int_err(s, "value out of range"))?;
    }
    Ok(v)
}

#[cold]
#[inline(never)]
fn parse_int_err(s: &str, why: &str) -> WireError {
    err(
        WireErrorKind::BadQuery,
        format!("strconv.ParseInt: parsing {s:?}: {why}"),
    )
}

/// `runtime.Convert_Slice_string_To_bool`: `"0"` / `false` (any case) is
/// false, anything else (even empty) is true.
fn parse_bool(s: &str) -> bool {
    !(s == "0" || s.eq_ignore_ascii_case("false"))
}

/// `strconv.ParseBool(s)` (ignoring syntax errors, returning `false`),
/// matching upstream `negotiation.isPrettyPrint`.
fn parse_go_bool(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

impl<'a> QueryOptions<'a> {
    /// `metadata.name` when `fieldSelector` requires an exact name match
    /// (`fields.ParseSelector` + `RequiresExactMatch("metadata.name")`
    /// restricted to valid path-segment names), as `NewRequestInfo` uses for
    /// list/watch.
    ///
    /// The whole selector is parsed first: any invalid term or escape yields
    /// `None`. Only `=` / `==` terms match (`!=` never does); with several
    /// `metadata.name` terms the lexicographically first term wins (upstream
    /// sorts the terms). The value is unescaped like `fields.UnescapeValue`
    /// (`\,`, `\=`, `\\`): borrowed when it holds no escape, owned only
    /// otherwise; the *unescaped* name must be a valid path segment.
    #[must_use]
    pub fn field_selector_name(&self) -> Option<Cow<'a, str>> {
        let v = parse_field_selector(self.field_selector).ok().flatten()?;
        selector_path_name(v)
    }

    /// `TableOptions.includeObject`, validated the way upstream validates it:
    /// only when the response is converted to a `Table`
    /// (`transformResponseObject` -> `ValidateTableOptions`), failing with a
    /// 400 `BadRequest`.
    pub fn table_include_object(&self) -> Result<IncludeObject, WireError> {
        if self.include_object_raw.is_empty() {
            Ok(self.include_object)
        } else {
            Err(bad_include_object(self.include_object_raw))
        }
    }

    fn set(&mut self, set: u16, val: u16, on: bool) {
        self.flags |= set;
        if on {
            self.flags |= val;
        }
    }

    fn apply(&mut self, idx: usize, v: &'a str) -> Result<(), WireError> {
        match idx {
            0 => self.set(0, F_WATCH, parse_bool(v)),
            1 => self.resource_version = v,
            2 => match parse_rv_match(v) {
                Some(m) => {
                    self.resource_version_match = m;
                    self.resource_version_match_raw = "";
                }
                None => {
                    self.resource_version_match = ResourceVersionMatch::Unset;
                    self.resource_version_match_raw = v;
                }
            },
            3 => self.set(0, F_BOOKMARKS, parse_bool(v)),
            4 => self.set(F_SIE_SET, F_SIE, parse_bool(v)),
            5 => self.timeout_seconds = parse_i64(v)?,
            6 => self.limit = parse_i64(v)?,
            7 => self.continue_token = v,
            8 => self.label_selector = v,
            10 => {
                if !v.is_empty() {
                    self.set(F_PRETTY_SET, F_PRETTY, parse_go_bool(v));
                }
            }
            12 => {
                self.field_validation = parse_field_validation(v)?;
                // `""` decodes to the empty `fieldValidation` of the Go
                // options struct: not given.
                self.flags &= !F_FIELD_VALIDATION_SET;
                if !v.is_empty() {
                    self.flags |= F_FIELD_VALIDATION_SET;
                }
            }
            13 => self.field_manager = v,
            14 => self.set(F_FORCE_SET, F_FORCE, parse_bool(v)),
            15 => {
                self.grace_period_seconds = parse_i64(v)?;
                self.flags |= F_GRACE_SET;
            }
            16 => self.propagation_policy = parse_propagation(v)?,
            17 => self.set(F_ORPHAN_SET, F_ORPHAN, parse_bool(v)),
            18 => match parse_include_object(v) {
                Some(io) => {
                    self.include_object = io;
                    self.include_object_raw = "";
                }
                None => self.include_object_raw = v,
            },
            19 => self.timeout = v,
            20 => self.uid = v,
            21 => self.set(F_IGNORE_READ_ERR_SET, F_IGNORE_READ_ERR, parse_bool(v)),
            22 => self.shard_selector = v,
            _ => {}
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn bad_timeout(v: &str) -> WireError {
    err(
        WireErrorKind::BadQuery,
        format!("Invalid timeout value: {v:?}"),
    )
}

fn parse_rv_match(v: &str) -> Option<ResourceVersionMatch> {
    match v {
        "" => Some(ResourceVersionMatch::Unset),
        "Exact" => Some(ResourceVersionMatch::Exact),
        "NotOlderThan" => Some(ResourceVersionMatch::NotOlderThan),
        _ => None,
    }
}

fn parse_field_validation(v: &str) -> Result<FieldValidation, WireError> {
    match v {
        "" | "Warn" => Ok(FieldValidation::Warn),
        "Ignore" => Ok(FieldValidation::Ignore),
        "Strict" => Ok(FieldValidation::Strict),
        _ => Err(unsupported(
            "fieldValidation",
            v,
            &["Ignore", "Strict", "Warn"],
        )),
    }
}

/// Converts `propagationPolicy` query parameter matching upstream
/// `apimachinery/pkg/apis/meta/v1/conversion.go:299` and
/// `apimachinery/pkg/apis/meta/v1/validation/validation.go:165`:
/// an explicitly supplied empty value (`?propagationPolicy=`) is preserved as
/// a supplied policy (`""`), not treated as absent, and fails validation with
/// `422 Invalid`.
fn parse_propagation(v: &str) -> Result<PropagationPolicy, WireError> {
    match v {
        "Orphan" => Ok(PropagationPolicy::Orphan),
        "Background" => Ok(PropagationPolicy::Background),
        "Foreground" => Ok(PropagationPolicy::Foreground),
        _ => Err(unsupported(
            "propagationPolicy",
            v,
            &["Foreground", "Background", "Orphan", "nil"],
        )),
    }
}

fn parse_include_object(v: &str) -> Option<IncludeObject> {
    match v {
        "" | "Metadata" => Some(IncludeObject::Metadata),
        "None" => Some(IncludeObject::None),
        "Object" => Some(IncludeObject::Object),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn bad_include_object(v: &str) -> WireError {
    err(
        WireErrorKind::BadQuery,
        format!(
            "Unable to convert to Table as requested: includeObject: Invalid value: {v:?}: must be 'Metadata', 'Object', 'None', or empty"
        ),
    )
}

/// Classification of a single malformed `fieldSelector` term, held without
/// heap allocation while scanning for the lexicographically first bad term.
#[derive(Clone, Copy)]
enum BadFieldTerm {
    Unparsed,
    BadEscape(Option<char>),
    Unescaped(char),
}

/// `fields.ParseSelector` (validation only, zero-alloc): splits on unescaped
/// `,`, requires every non-empty term to be `<field>(=|==|!=)<value>` with a
/// valid escaped value, and returns the raw (still escaped) value of the
/// lexicographically first `metadata.name=` / `metadata.name==` term.
///
/// Matches upstream `fields/selector.go:432` (`sort.StringSlice(parts).Sort()`)
/// on errors without allocating: when multiple terms are malformed, reports
/// the lexicographically smallest failing term.
fn parse_field_selector(sel: &str) -> Result<Option<&str>, WireError> {
    let mut best: Option<(&str, &str)> = None;
    let mut first_err: Option<(&str, BadFieldTerm)> = None;
    for part in field_selector_terms(sel) {
        let Some((lhs, negate, rhs)) = split_field_term(part) else {
            if first_err.is_none_or(|(p, _)| part < p) {
                first_err = Some((part, BadFieldTerm::Unparsed));
            }
            continue;
        };
        if let Err(e) = check_selector_value(rhs) {
            if first_err.is_none_or(|(p, _)| part < p) {
                first_err = Some((part, e));
            }
            continue;
        }
        if lhs == "metadata.name" && !negate && best.is_none_or(|(p, _)| part < p) {
            best = Some((part, rhs));
        }
    }
    if let Some((part, kind)) = first_err {
        return Err(match kind {
            BadFieldTerm::Unparsed => bad_selector(sel, part),
            BadFieldTerm::BadEscape(c) => bad_escape(c),
            BadFieldTerm::Unescaped(c) => unescaped_rune(c),
        });
    }
    Ok(best.map(|(_, v)| v))
}

/// Nonempty field selector terms in input order, retaining value escapes.
/// A comma is escaped only after an odd run of backslashes. Scanning just
/// the delimiters lets the common single-term case skip decoding UTF-8.
#[inline]
pub fn field_selector_terms(sel: &str) -> impl Iterator<Item = &str> {
    let mut start = 0;
    sel.match_indices(',')
        .map(|(i, _)| i)
        .chain([sel.len()])
        .filter_map(move |end| {
            let part = sel.get(start..end)?;
            if end != sel.len()
                && part.ends_with('\\')
                && part.bytes().rev().take_while(|&c| c == b'\\').count() % 2 == 1
            {
                return None;
            }
            start = end + 1;
            (!part.is_empty()).then_some(part)
        })
}

/// Splits at the first `!=`, `==` or `=`, returning the field, whether the
/// comparison is negated, and the still-escaped value.
#[inline]
#[must_use]
pub fn split_field_term(term: &str) -> Option<(&str, bool, &str)> {
    let (lhs, rhs) = term.split_once('=')?;
    if let Some(field) = lhs.strip_suffix('!') {
        Some((field, true, rhs))
    } else {
        Some((lhs, false, rhs.strip_prefix('=').unwrap_or(rhs)))
    }
}

fn selector_path_name(raw: &str) -> Option<Cow<'_, str>> {
    let name = unescape_selector_value(raw);
    is_valid_path_segment_name(&name).then_some(name)
}

/// `fields.UnescapeValue` of a value [`check_selector_value`] accepted:
/// borrowed (zero allocations) unless it holds an escape.
fn unescape_selector_value(v: &str) -> Cow<'_, str> {
    if !v.contains('\\') {
        return Cow::Borrowed(v);
    }
    let mut out = String::with_capacity(v.len());
    let mut in_slash = false;
    for c in v.chars() {
        if in_slash || c != '\\' {
            out.push(c);
            in_slash = false;
        } else {
            in_slash = true;
        }
    }
    Cow::Owned(out)
}

/// `fields.UnescapeValue` validation: only `\\`, `\,` and `\=` escapes,
/// no unescaped `,` / `=`.
fn check_selector_value(v: &str) -> Result<(), BadFieldTerm> {
    let mut in_slash = false;
    for c in v.chars() {
        if in_slash {
            if !matches!(c, '\\' | ',' | '=') {
                return Err(BadFieldTerm::BadEscape(Some(c)));
            }
            in_slash = false;
            continue;
        }
        match c {
            '\\' => in_slash = true,
            ',' | '=' => return Err(BadFieldTerm::Unescaped(c)),
            _ => {}
        }
    }
    if in_slash {
        return Err(BadFieldTerm::BadEscape(None));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn bad_selector(sel: &str, part: &str) -> WireError {
    err(
        WireErrorKind::BadQuery,
        format!("invalid selector: '{sel}'; can't understand '{part}'"),
    )
}

#[cold]
#[inline(never)]
fn bad_escape(c: Option<char>) -> WireError {
    let seq = c.map_or_else(|| "\\".to_owned(), |c| format!("\\{c}"));
    err(
        WireErrorKind::BadQuery,
        format!("invalid field selector: invalid escape sequence: {seq}"),
    )
}

#[cold]
#[inline(never)]
fn unescaped_rune(c: char) -> WireError {
    // Go formats the rune with `%v`: its code point.
    err(
        WireErrorKind::BadQuery,
        format!(
            "invalid field selector: unescaped character in value: {}",
            u32::from(c)
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(m: Method, t: &str) -> Result<RequestInfo<'_>, WireError> {
        // Leak a scratch per call: tests only.
        let s: &'static mut UrlScratch = Box::leak(Box::default());
        parse_request(m, t, s)
    }

    #[test]
    fn request_timeout_exemptions_apply_to_all_long_running_routes() {
        for path in [
            "/api/v1/namespaces/ns/pods/p/log",
            "/api/v1/namespaces/ns/pods/p/exec",
            "/api/v1/namespaces/ns/pods/p/portforward",
            "/api/v1/namespaces/ns/pods/p/attach",
            "/api/v1/namespaces/ns/services/s/proxy",
            "/api/v1/proxy/namespaces/ns/services/s",
            "/debug/pprof/profile",
        ] {
            for timeout in ["bogus", "%FF"] {
                let target = format!("{path}?timeout={timeout}");
                let info = parse(Method::Get, &target).unwrap_or_else(|e| panic!("{target}: {e}"));
                assert!(info.is_long_running(), "{target}");
            }
        }
        for timeout in ["bogus", "%FF"] {
            let target = format!("/api/v1/namespaces/ns/pods/p?timeout={timeout}");
            assert_eq!(
                parse(Method::Get, &target)
                    .expect_err(&target)
                    .http_status(),
                400
            );
        }
    }

    #[test]
    fn an_unrelated_watch_option_cannot_exempt_delete_collection() {
        let target = "/api/v1/pods?watch=true&timeout=bogus";
        let mut scratch = UrlScratch::new();
        for has_body in [false, true] {
            let (info, error) =
                parse_request_with_body_lenient(Method::Delete, target, has_body, &mut scratch)
                    .unwrap();
            assert_eq!(info.verb, Verb::DeleteCollection);
            assert!(!info.is_long_running());
            assert_eq!(info.query.timeout, "bogus");
            assert_eq!(error.expect("ordinary request timeout").http_status(), 400);
        }
        let watch = parse(Method::Get, target).unwrap();
        assert_eq!(watch.verb, Verb::Watch);
        assert_eq!(watch.query.timeout, "bogus");
    }

    #[test]
    fn verb_scoped_queries_skip_only_the_exempt_request_timeout() {
        let mut buf = Vec::new();
        let raw = "timeout=%FF&timeout=3s&timeoutSeconds=12";
        let watch = parse_query_for(raw, &mut buf, Verb::Watch).unwrap();
        assert_eq!(watch.timeout_seconds(), Some(12));
        assert_eq!(watch.timeout, "");
        let proxy = parse_query_for(raw, &mut buf, Verb::Proxy).unwrap();
        assert_eq!(proxy.timeout, "");
        assert!(parse_query_for(raw, &mut buf, Verb::Get).is_err());
        assert!(parse_query_for("timeout=%FF&timeoutSeconds=no", &mut buf, Verb::Watch).is_err());
        assert!(
            parse_query_for("timeout=bogus&watch=true", &mut buf, Verb::DeleteCollection).is_err()
        );
        assert!(
            parse_query("watch=true&timeout=bogus", &mut buf)
                .unwrap()
                .watch()
        );
    }

    #[test]
    fn first_timeout_decoding_error_is_independent_of_handler_options() {
        let mut scratch = UrlScratch::new();
        let (info, err) = parse_request_with_body_lenient(
            Method::Post,
            "/api/v1/pods?dryRun=Wrong&time%6fut=%FF&timeout=1s",
            false,
            &mut scratch,
        )
        .unwrap();
        assert!(info.query.timeout_invalid_utf8());
        assert_eq!(err.unwrap().kind(), WireErrorKind::InvalidOptions);
        let watch = parse_request(
            Method::Get,
            "/api/v1/pods?watch=true&timeout=%FF&timeoutSeconds=12",
            &mut scratch,
        )
        .unwrap();
        assert_eq!(watch.verb, Verb::Watch);
        assert_eq!(watch.query.timeout_seconds(), Some(12));
        assert!(
            parse_request(
                Method::Get,
                "/api/v1/pods?watch=true&timeout=%FF&limit=no",
                &mut scratch
            )
            .is_err()
        );
    }

    #[test]
    fn deferred_delete_options_keep_the_first_decoded_timeout() {
        let mut scratch = UrlScratch::new();
        let target = "/api/v1/namespaces/ns/pods/a?propagationPolicy=&time%6fut=1%73&timeout=2s";
        for has_body in [false, true] {
            let (info, error) =
                parse_request_with_body_lenient(Method::Delete, target, has_body, &mut scratch)
                    .unwrap();
            assert_eq!(error.is_some(), !has_body);
            assert_eq!(info.query.timeout, "1s", "body={has_body}");
        }
    }

    #[test]
    fn resource_paths() {
        let r = parse(
            Method::Get,
            "/api/v1/namespaces/default/pods/p1/log?follow=1",
        )
        .unwrap();
        assert_eq!(
            (
                r.verb,
                r.api_group,
                r.api_version,
                r.namespace,
                r.resource,
                &*r.name,
                r.subresource
            ),
            (Verb::Get, "", "v1", "default", "pods", "p1", "log")
        );
        let r = parse(Method::Get, "/apis/apps/v1/deployments").unwrap();
        assert_eq!(
            (r.verb, r.api_group, r.resource, r.namespace),
            (Verb::List, "apps", "deployments", "")
        );
        let r = parse(Method::Get, "/api/v1/watch/namespaces/ns/pods/x").unwrap();
        assert_eq!(
            (r.verb, r.namespace, r.resource, &*r.name),
            (Verb::Watch, "ns", "pods", "x")
        );
        let r = parse(Method::Delete, "/api/v1/namespaces/ns/pods").unwrap();
        assert_eq!(r.verb, Verb::DeleteCollection);
        // LS8: field-selector terms are sorted before reporting malformed terms (`fields/selector.go:432`).
        let e = parse(Method::Get, "/api/v1/pods?fieldSelector=z,a").unwrap_err();
        assert_eq!(e.detail(), "invalid selector: 'z,a'; can't understand 'a'");
        // LS8: unrecognized resourceVersionMatch is deferred to ValidateListOptions (`validation.go:41`).
        let r = parse(
            Method::Get,
            "/api/v1/configmaps?resourceVersion=1&resourceVersionMatch=Bogus",
        )
        .unwrap();
        assert_eq!(r.query.resource_version_match, ResourceVersionMatch::Unset);
        assert_eq!(r.query.resource_version_match_raw(), "Bogus");
        let r = parse(Method::Put, "/api/v1/namespaces/ns/finalize").unwrap();
        assert_eq!(
            (r.verb, r.resource, &*r.name, r.subresource),
            (Verb::Update, "namespaces", "ns", "finalize")
        );
        let r = parse(Method::Get, "/api/v1/namespaces/ns").unwrap();
        assert_eq!(
            (r.verb, r.resource, &*r.name, r.namespace),
            (Verb::Get, "namespaces", "ns", "ns")
        );
        let r = parse(Method::Get, "/api/v1/proxy/namespaces/ns/pods/p/a/b").unwrap();
        assert_eq!(
            (r.verb, &*r.name, r.subresource, r.rest),
            (Verb::Proxy, "p", "", "a/b")
        );
        let r = parse(
            Method::Get,
            "/api/v1/pods?fieldSelector=metadata.name%3Dabc&watch=1",
        )
        .unwrap();
        assert_eq!((r.verb, &*r.name), (Verb::Watch, "abc"));
        assert!(parse(Method::Get, "/api/v1/watch").is_err());
    }

    #[test]
    fn discovery_and_non_resource() {
        for p in ["/api", "/api/v1", "/apis", "/apis/apps", "/apis/apps/v1"] {
            assert_eq!(
                parse(Method::Get, p).unwrap().kind,
                RequestKind::Discovery,
                "{p}"
            );
        }
        let r = parse(Method::Get, "/healthz/etcd").unwrap();
        assert_eq!(
            (r.kind, r.non_resource, r.verb),
            (
                RequestKind::NonResource,
                NonResourcePath::Healthz,
                Verb::Get
            )
        );
        assert_eq!(
            parse(Method::Get, "/openapi/v3/apis/apps/v1")
                .unwrap()
                .non_resource,
            NonResourcePath::OpenApiV3
        );
        assert_eq!(parse(Method::Post, "/version").unwrap().verb, Verb::Post);
        assert_eq!(
            parse(Method::Get, "/").unwrap().non_resource,
            NonResourcePath::Other
        );
    }

    /// Audit round 2 DO1: the ServiceAccount issuer discovery paths are
    /// classified (exact path or trailing `/` only), so the apiserver can
    /// route them instead of answering `404`.
    #[test]
    fn oidc_issuer_discovery_paths() {
        for (p, want) in [
            (
                "/.well-known/openid-configuration",
                NonResourcePath::OidcDiscovery,
            ),
            (
                "/.well-known/openid-configuration/",
                NonResourcePath::OidcDiscovery,
            ),
            ("/openid/v1/jwks", NonResourcePath::OidcJwks),
            ("/openid/v1/jwks/", NonResourcePath::OidcJwks),
            ("/openid/v1/jwks/x", NonResourcePath::Other),
            ("/openid/v1", NonResourcePath::Other),
            ("/openid/v2/jwks", NonResourcePath::Other),
            (
                "/.well-known/openid-configuration/x",
                NonResourcePath::Other,
            ),
            ("/.well-known", NonResourcePath::Other),
        ] {
            let r = parse(Method::Get, p).unwrap();
            assert_eq!(
                (r.kind, r.non_resource, r.verb),
                (RequestKind::NonResource, want, Verb::Get),
                "{p}"
            );
        }
    }

    #[test]
    fn request_timeout_matches_deadline_at_fractional_hour_boundary() {
        // The thirteenth decimal place in hours can still add a nanosecond.
        // A valid final nanosecond must survive, and one more must be refused.
        for (duration, valid) in [
            ("9223372036854775806ns0.0000000000003h", true),
            ("9223372036854775807ns0.0000000000003h", false),
            ("-9223372036854775807ns0.0000000000003h", true),
            ("-9223372036854775808ns0.0000000000003h", false),
        ] {
            assert_eq!(rk_api_meta::Duration::parse(duration).is_ok(), valid);
            let target = format!("/api/v1/pods?timeout={duration}");
            let parsed = parse(Method::Get, &target);
            if valid {
                assert_eq!(parsed.expect(&target).query.timeout, duration);
            } else {
                assert_eq!(parsed.expect_err(&target).http_status(), 400);
            }
            let watch = format!("/api/v1/watch/pods?timeout={duration}");
            assert_eq!(
                parse(Method::Get, &watch).expect(&watch).query.timeout,
                duration
            );
        }
    }

    #[test]
    fn timeout_query_validates_go_durations() {
        for (raw, decoded) in [
            ("", ""),
            ("0", "0"),
            ("-0", "-0"),
            ("%2B0", "+0"),
            ("-1s", "-1s"),
            ("%2B5s", "+5s"),
            ("30s", "30s"),
            ("1m30s", "1m30s"),
            ("500ms", "500ms"),
            ("1.5s", "1.5s"),
            ("2h", "2h"),
            ("100us", "100us"),
            ("50ns", "50ns"),
        ] {
            let target = format!("/api/v1/pods?timeout={raw}");
            let r = parse(Method::Get, &target).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert_eq!(r.query.timeout, decoded);
        }
        for bad in ["bogus", "-", "%2B", "10x", "10", "100000000000h", "s", "."] {
            let target = format!("/api/v1/pods?timeout={bad}");
            let e = parse(Method::Get, &target).expect_err(&target);
            assert_eq!(e.http_status(), 400, "{target}: {e}");
        }
        // Long-running watch requests (both `?watch=true` and legacy `/watch/`
        // paths) are exempt from request-deadline `?timeout=` validation.
        let watch = parse(Method::Get, "/api/v1/pods?timeout=bogus&watch=true").unwrap();
        assert!(watch.query.watch());
        assert_eq!(watch.query.timeout, "bogus");
        let watch_path = parse(Method::Get, "/api/v1/watch/pods?timeout=bogus").unwrap();
        assert_eq!(watch_path.verb, Verb::Watch);
        assert_eq!(watch_path.query.timeout, "bogus");
    }

    #[test]
    fn rejects_unsafe_paths() {
        for p in [
            "/api/v1/../secrets",
            "/api/v1/%2e%2e/x",
            "/api/v1/a%2fb",
            "/api/v1/a%00",
            "/api/v1/a\\b",
            "api/v1",
            "/api/v1/%zz",
            "/api/v1/%ff",
        ] {
            let e = parse(Method::Get, p).unwrap_err();
            assert_eq!(e.kind(), WireErrorKind::BadPath, "{p}");
        }
        // Empty path segments (`//`) do not match any resource/discovery route
        // and surface as 404 (upstream `endpoints/installer.go:503`).
        for p in ["/api//v1", "/api/v1/namespaces//nodes"] {
            let r = parse(Method::Get, p).unwrap();
            assert_eq!(
                (r.kind, r.non_resource),
                (RequestKind::NonResource, NonResourcePath::Other),
                "{p}"
            );
        }
    }

    #[test]
    fn dry_run_metrics_are_bounded_and_decode_parameter_names() {
        assert_eq!(dry_run_label("q=dryRun&pretty=1"), "");
        assert_eq!(dry_run_label("dryRun=All&dry%52un=%41ll"), "All");
        assert_eq!(dry_run_label("dry%52un=All"), "All");
        assert_eq!(dry_run_label("dryRun=All&dryRun=unknown"), "invalid");
        assert_eq!(dry_run_label("dryRun"), "invalid");
    }

    #[test]
    fn sparse_query_preserves_first_decoded_value_scope_and_error_order() {
        let mut buf = Vec::new();
        let q = parse_query_for(
            "limit=1%ZZ&limit=%32&limit=3&watch=&shardSelector=x%28y%29&force=%FF",
            &mut buf,
            Verb::List,
        )
        .unwrap();
        assert_eq!(q.limit, 2);
        assert!(q.watch());
        assert_eq!(q.shard_selector, "x(y)");
        assert_eq!(q.force(), None);
        for raw in [
            "limit=bad&timeoutSeconds=oops",
            "timeoutSeconds=oops&limit=bad",
        ] {
            let err = parse_query_for(raw, &mut buf, Verb::List).unwrap_err();
            assert_eq!(
                err.detail(),
                r#"strconv.ParseInt: parsing "oops": invalid syntax"#
            );
        }
        assert_eq!(parse_query("", &mut buf).unwrap(), QueryOptions::default());
    }

    #[test]
    fn query_conversions() {
        let mut b = Vec::new();
        let q = parse_query(
            "watch&resourceVersion=12&resourceVersionMatch=NotOlderThan&timeoutSeconds=30&limit=5&continue=abc&labelSelector=a%3Db%2Cc+in+(x)&sendInitialEvents=false&gracePeriodSeconds=-1&propagationPolicy=Foreground&includeObject=Object&dryRun=All&dryRun=All&fieldValidation=Strict&force=true&limit=9&shardSelector=f%28a%29",
            &mut b,
        )
        .unwrap();
        assert!(q.watch());
        assert_eq!(q.resource_version, "12");
        assert_eq!(q.resource_version_match, ResourceVersionMatch::NotOlderThan);
        assert_eq!(q.timeout_seconds(), Some(30));
        assert_eq!(q.limit, 5);
        assert_eq!(q.label_selector, "a=b,c in (x)");
        assert_eq!(q.shard_selector, "f(a)");
        assert_eq!(q.send_initial_events(), Some(false));
        assert_eq!(q.grace_period_seconds(), Some(-1));
        assert_eq!(q.propagation_policy, PropagationPolicy::Foreground);
        assert_eq!(q.include_object, IncludeObject::Object);
        assert!(q.dry_run());
        assert_eq!(q.field_validation, FieldValidation::Strict);
        assert_eq!(q.force(), Some(true));
        assert_eq!(q.orphan_dependents(), None);
        let d = QueryOptions::default();
        assert_eq!(
            (d.field_validation, d.include_object, d.timeout_seconds()),
            (FieldValidation::Warn, IncludeObject::Metadata, None)
        );
        assert_eq!(
            parse_query("limit=x", &mut b).unwrap_err().detail(),
            "strconv.ParseInt: parsing \"x\": invalid syntax"
        );
        assert_eq!(
            parse_query("dryRun=Some", &mut b)
                .unwrap_err()
                .http_status(),
            422
        );
        assert_eq!(
            parse_query("fieldValidation=Loose", &mut b)
                .unwrap_err()
                .kind(),
            WireErrorKind::InvalidOptions
        );
        assert!(parse_query("limit=99999999999999999999", &mut b).is_err());
        assert!(
            parse_query("watch=false&watch=true", &mut b)
                .map(|q| !q.watch())
                .unwrap()
        );
    }
    /// The decoded options keep what the client gave: an explicit
    /// `fieldValidation` (never the server default) and every repeated
    /// `dryRun=All` value.
    #[test]
    fn explicit_field_validation_and_dry_run_count() {
        let mut b = Vec::new();
        // The full signed range is a valid period (no sentinel collision).
        for (raw, want) in [
            ("gracePeriodSeconds=-9223372036854775808", Some(i64::MIN)),
            ("gracePeriodSeconds=9223372036854775807", Some(i64::MAX)),
            ("gracePeriodSeconds=0", Some(0)),
            ("", None),
        ] {
            let q = parse_query(raw, &mut b).unwrap();
            assert_eq!(q.grace_period_seconds(), want, "{raw}");
        }
        let q = parse_query("dryRun=All&dryRun=All&fieldValidation=Strict", &mut b).unwrap();
        assert_eq!(q.field_validation_explicit(), Some(FieldValidation::Strict));
        assert_eq!(q.dry_run_count(), 2, "every repeated dryRun=All is kept");
        assert!(q.dry_run());
        let d = QueryOptions::default();
        assert_eq!(d.field_validation_explicit(), None);
        assert_eq!(d.dry_run_count(), 0);
        assert_eq!(
            parse_query("dryRun=All", &mut b).unwrap().dry_run_count(),
            1
        );
        // An explicit `Warn` is recorded; an empty value is not given.
        assert_eq!(
            parse_query("fieldValidation=Warn", &mut b)
                .unwrap()
                .field_validation_explicit(),
            Some(FieldValidation::Warn)
        );
        assert_eq!(
            parse_query("fieldValidation=", &mut b)
                .unwrap()
                .field_validation_explicit(),
            None
        );
    }

    /// Each handler decodes only its own options struct.
    #[test]
    fn query_is_scoped_by_verb() {
        // GetOptions: only `resourceVersion`; a bad list / write / delete
        // parameter is ignored.
        let r = parse(
            Method::Get,
            "/api/v1/namespaces/ns/pods/p?limit=bad&resourceVersion=7&dryRun=Some&propagationPolicy=x&fieldSelector=bogus",
        )
        .unwrap();
        assert_eq!(
            (r.verb, r.query.resource_version, r.query.limit),
            (Verb::Get, "7", 0)
        );
        assert!(!r.query.dry_run());
        assert_eq!(r.query.field_selector, "");
        // ListOptions decode it (400 BadRequest).
        let e = parse(Method::Get, "/api/v1/namespaces/ns/pods?limit=bad").unwrap_err();
        assert_eq!((e.kind(), e.http_status()), (WireErrorKind::BadQuery, 400));
        // Create / update: dryRun + fieldValidation + fieldManager only.
        let r = parse(
            Method::Post,
            "/api/v1/namespaces/ns/pods?limit=bad&dryRun=All&fieldValidation=Strict&force=true",
        )
        .unwrap();
        assert!(r.query.dry_run());
        assert_eq!(r.query.field_validation, FieldValidation::Strict);
        assert_eq!(r.query.force(), None);
        let e = parse(Method::Post, "/api/v1/namespaces/ns/pods?dryRun=Some").unwrap_err();
        assert_eq!(e.http_status(), 422);
        // `force` is a PatchOptions field.
        let r = parse(Method::Patch, "/api/v1/namespaces/ns/pods/p?force=true").unwrap();
        assert_eq!(r.query.force(), Some(true));
        // DeleteOptions.
        let r = parse(
            Method::Delete,
            "/api/v1/namespaces/ns/pods/p?limit=bad&gracePeriodSeconds=5",
        )
        .unwrap();
        assert_eq!(
            (r.verb, r.query.grace_period_seconds()),
            (Verb::Delete, Some(5))
        );
        let e = parse(
            Method::Delete,
            "/api/v1/namespaces/ns/pods/p?propagationPolicy=Bogus",
        )
        .unwrap_err();
        assert_eq!(e.http_status(), 422);
        // deletecollection decodes DeleteOptions *and* ListOptions.
        let e = parse(Method::Delete, "/api/v1/namespaces/ns/pods?limit=bad").unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::BadQuery);
        // Non-resource requests decode none of them.
        assert!(parse(Method::Get, "/healthz?limit=bad&dryRun=x").is_ok());
        let mut b = Vec::new();
        let q = parse_query_for("limit=bad&resourceVersion=3", &mut b, Verb::Get).unwrap();
        assert_eq!(q.resource_version, "3");
        assert!(parse_query_for("limit=bad", &mut b, Verb::List).is_err());
    }

    /// `includeObject` is `TableOptions`: validated only for Table responses,
    /// as a 400 (not 422).
    #[test]
    fn include_object_is_validated_only_for_tables() {
        let r = parse(Method::Get, "/api/v1/pods?includeObject=Bogus").unwrap();
        assert_eq!(r.query.include_object, IncludeObject::Metadata);
        let e = r.query.table_include_object().unwrap_err();
        assert_eq!((e.kind(), e.http_status()), (WireErrorKind::BadQuery, 400));
        assert_eq!(
            e.detail(),
            "Unable to convert to Table as requested: includeObject: Invalid value: \"Bogus\": must be 'Metadata', 'Object', 'None', or empty"
        );
        let r = parse(
            Method::Get,
            "/api/v1/namespaces/ns/pods/p?includeObject=None",
        )
        .unwrap();
        assert_eq!(r.query.table_include_object().unwrap(), IncludeObject::None);
        let mut b = Vec::new();
        let q = parse_query("includeObject=Object", &mut b).unwrap();
        assert_eq!(q.table_include_object().unwrap(), IncludeObject::Object);
        assert!(parse_query("includeObject=Bogus", &mut b).is_ok());
    }

    #[test]
    fn field_term_boundaries_and_operator_precedence() {
        let raw = r",x=one\,two,y=a\\,z=b\\\,c,,名字=值,";
        assert_eq!(
            field_selector_terms(raw).collect::<Vec<_>>(),
            [r"x=one\,two", r"y=a\\", r"z=b\\\,c", "名字=值"]
        );
        assert_eq!(split_field_term("a!==b"), Some(("a", true, "=b")));
        assert_eq!(split_field_term("a===b"), Some(("a", false, "=b")));
        assert_eq!(split_field_term("a!b=c"), Some(("a!b", false, "c")));
        assert_eq!(split_field_term("名字==值"), Some(("名字", false, "值")));
        assert!(parse_field_selector("x=a\\").is_err());
    }

    #[test]
    fn collection_name_requires_valid_list_options() {
        let mut scratch = UrlScratch::new();
        for (query, verb) in [
            ("limit=oops", Verb::List),
            ("watch=true&timeoutSeconds=oops", Verb::Watch),
            ("watch=0&limit=9223372036854775808", Verb::List),
        ] {
            let target = format!("/api/v1/pods?fieldSelector=metadata.name%3Ddemo&{query}");
            let (info, error) =
                parse_request_with_body_lenient(Method::Get, &target, false, &mut scratch).unwrap();
            assert!(error.is_some());
            assert_eq!(info.verb, verb);
            assert!(info.name.is_empty(), "{query}");
        }
        // The request deadline is independent of ListOptions conversion.
        let (info, error) = parse_request_with_body_lenient(
            Method::Get,
            "/api/v1/pods?fieldSelector=metadata.name%3Ddemo&timeout=invalid",
            false,
            &mut scratch,
        )
        .unwrap();
        assert!(error.is_some());
        assert_eq!(info.name, "demo");
    }

    #[test]
    fn selector_names_apply_only_to_collection_reads() {
        for (method, path, name) in [
            (Method::Head, "/api/v1/pods", "demo"),
            (Method::Get, "/api/v1/watch/pods", ""),
            (Method::Get, "/api/v1/watch/pods/other", "other"),
            (Method::Delete, "/api/v1/pods", ""),
            (Method::Get, "/api/v1/pods/other", "other"),
        ] {
            let target = format!("{path}?fieldSelector=metadata.name%3Ddemo");
            let info = parse(method, &target).unwrap();
            assert_eq!(info.name, name, "{method:?} {path}");
        }
    }

    #[test]
    fn field_selector_is_fully_parsed() {
        let q = |s: &'static str| QueryOptions {
            field_selector: s,
            ..QueryOptions::default()
        };
        let q = |s: &'static str| q(s).field_selector_name();
        assert_eq!(q("metadata.name=abc").as_deref(), Some("abc"));
        assert!(matches!(q("metadata.name=abc"), Some(Cow::Borrowed("abc"))));
        assert_eq!(q("metadata.name==abc").as_deref(), Some("abc"));
        assert_eq!(
            q("spec.nodeName=n1,metadata.name=abc").as_deref(),
            Some("abc")
        );
        assert_eq!(q(",metadata.name=x,").as_deref(), Some("x"));
        // `!=` never requires an exact match.
        assert_eq!(q("metadata.name!=abc").as_deref(), None);
        // Upstream sorts the terms: the lexicographically first one wins.
        assert_eq!(q("metadata.name=b,metadata.name=a").as_deref(), Some("a"));
        // Escaped `,` does not split terms.
        assert_eq!(q(r"spec.x=a\,b,metadata.name=y").as_deref(), Some("y"));
        // Any invalid term or escape poisons the whole selector.
        for bad in [
            "metadata.name=abc,bogus",
            r"metadata.name=abc,x=a\q",
            "metadata.name=a=b",
            r"metadata.name=abc\",
            r"spec.x=a\,metadata.name=y",
        ] {
            assert_eq!(q(bad).as_deref(), None, "{bad}");
        }
        assert_eq!(q("metadata.name=..").as_deref(), None);
        assert_eq!(q("").as_deref(), None);
        // ListOptions conversion rejects malformed selectors with a 400.
        let e = parse(Method::Get, "/api/v1/pods?fieldSelector=bogus").unwrap_err();
        assert_eq!(
            (e.http_status(), e.detail()),
            (400, "invalid selector: 'bogus'; can't understand 'bogus'")
        );
        let e = parse(Method::Get, "/api/v1/pods?fieldSelector=a%3Db%5Cq").unwrap_err();
        assert_eq!(
            e.detail(),
            "invalid field selector: invalid escape sequence: \\q"
        );
        let e = parse(Method::Get, "/api/v1/pods?fieldSelector=a%3Db%3Dc").unwrap_err();
        assert_eq!(
            e.detail(),
            "invalid field selector: unescaped character in value: 61"
        );
        let r = parse(
            Method::Get,
            "/api/v1/pods?fieldSelector=metadata.name%21%3Dx",
        )
        .unwrap();
        assert_eq!((r.verb, &*r.name), (Verb::List, ""));
    }

    /// `fields.UnescapeValue`: a `metadata.name` selector value with escapes
    /// is unescaped before routing (owned only then; borrowed otherwise).
    #[test]
    fn field_selector_name_is_unescaped() {
        let q = |s: &'static str| {
            QueryOptions {
                field_selector: s,
                ..QueryOptions::default()
            }
            .field_selector_name()
        };
        // `fields.UnescapeValue`: an escaped value is unescaped (owned only
        // then); invalid (unescaped) segment names are never routed.
        assert!(matches!(q(r"metadata.name=a\,b"), Some(Cow::Owned(ref n)) if n == "a,b"));
        assert_eq!(q(r"metadata.name=a\=b\\c").as_deref(), Some(r"a=b\c"));
        assert_eq!(
            q(r"metadata.name=a\,b,metadata.name=a\,a").as_deref(),
            Some("a,a")
        );
        assert_eq!(q(r"metadata.name=a/b").as_deref(), None);
        // `metadata.name=a\,b` routes a list/watch to the unescaped name.
        let r = parse(
            Method::Get,
            "/api/v1/namespaces/ns/pods?fieldSelector=metadata.name%3Da%5C%2Cb&watch=1",
        )
        .unwrap();
        assert_eq!((r.verb, &*r.name), (Verb::Watch, "a,b"));
        assert!(matches!(r.name, Cow::Owned(_)));
        let r = parse(
            Method::Get,
            "/api/v1/pods?fieldSelector=metadata.name%3Dplain",
        )
        .unwrap();
        assert_eq!((r.verb, &*r.name), (Verb::List, "plain"));
        assert!(matches!(r.name, Cow::Borrowed("plain")));
    }

    /// Upstream `getRequestOptions` re-appends the request's trailing slash
    /// to the connect subpath.
    #[test]
    fn proxy_tail_keeps_trailing_slash() {
        let r = parse(Method::Get, "/api/v1/namespaces/ns/pods/p/proxy/a/b/").unwrap();
        assert_eq!((r.subresource, r.rest), ("proxy", "a/b/"));
        let r = parse(Method::Get, "/api/v1/namespaces/ns/pods/p/proxy/a/b").unwrap();
        assert_eq!(r.rest, "a/b");
        let r = parse(Method::Get, "/api/v1/namespaces/ns/services/s/proxy/").unwrap();
        assert_eq!((r.subresource, r.rest), ("proxy", "/"));
        let r = parse(Method::Get, "/api/v1/namespaces/ns/services/s/proxy").unwrap();
        assert_eq!(r.rest, "");
        let r = parse(Method::Get, "/api/v1/proxy/namespaces/ns/pods/p/").unwrap();
        assert_eq!((r.verb, &*r.name, r.rest), (Verb::Proxy, "p", "/"));
        let r = parse(Method::Get, "/api/v1/namespaces/ns/pods/p/status/").unwrap();
        assert_eq!((r.subresource, r.rest), ("status", ""));
    }

    #[test]
    fn ipaddress_ipv6_names_with_colons() {
        for (method, verb) in [
            (Method::Get, Verb::Get),
            (Method::Put, Verb::Update),
            (Method::Patch, Verb::Patch),
            (Method::Delete, Verb::Delete),
        ] {
            for name in ["fe80::42:1dff:fe84:f9e2", "2001:db8::1", "::"] {
                let target = format!("/apis/networking.k8s.io/v1/ipaddresses/{name}");
                let r = parse(method, &target).unwrap();
                assert_eq!(
                    (r.verb, r.api_group, r.api_version, r.resource, &*r.name),
                    (verb, "networking.k8s.io", "v1", "ipaddresses", name)
                );
                assert!(matches!(r.name, Cow::Borrowed(_)));
            }
        }
        // Percent-encoded colons in path decode cleanly.
        let r = parse(
            Method::Get,
            "/apis/networking.k8s.io/v1/ipaddresses/fe80%3A%3A42%3A1dff%3Afe84%3Af9e2",
        )
        .unwrap();
        assert_eq!((r.verb, &*r.name), (Verb::Get, "fe80::42:1dff:fe84:f9e2"));

        // Legacy `/watch/` path with IPv6 name.
        let r = parse(
            Method::Get,
            "/apis/networking.k8s.io/v1/watch/ipaddresses/fe80::42:1dff:fe84:f9e2",
        )
        .unwrap();
        assert_eq!((r.verb, &*r.name), (Verb::Watch, "fe80::42:1dff:fe84:f9e2"));

        // `fieldSelector=metadata.name=<ipv6>` (both raw and percent-encoded colons).
        for (target, expected_verb, expected_name) in [
            (
                "/apis/networking.k8s.io/v1/ipaddresses?fieldSelector=metadata.name%3Dfe80::42:1dff:fe84:f9e2",
                Verb::List,
                "fe80::42:1dff:fe84:f9e2",
            ),
            (
                "/apis/networking.k8s.io/v1/ipaddresses?fieldSelector=metadata.name%3Dfe80%3A%3A42%3A1dff%3Afe84%3Af9e2&watch=true",
                Verb::Watch,
                "fe80::42:1dff:fe84:f9e2",
            ),
            (
                "/apis/networking.k8s.io/v1/ipaddresses?fieldSelector=metadata.name%3D%3A%3A",
                Verb::List,
                "::",
            ),
        ] {
            let r = parse(Method::Get, target).unwrap();
            assert_eq!(
                (r.verb, &*r.name),
                (expected_verb, expected_name),
                "{target}"
            );
            assert!(matches!(r.name, Cow::Borrowed(_)));
        }

        // DeleteCollection with labelSelector.
        let r = parse(
            Method::Delete,
            "/apis/networking.k8s.io/v1/ipaddresses?labelSelector=type%3Dlink-local",
        )
        .unwrap();
        assert_eq!(
            (r.verb, r.resource, &*r.name, r.query.label_selector),
            (Verb::DeleteCollection, "ipaddresses", "", "type=link-local")
        );
    }

    /// DL1 / DL10: empty-body DELETE / DELETECOLLECTION decodes `uid` and
    /// `resourceVersion` query preconditions; non-empty body ignores all
    /// `DeleteOptions` query params (`DELETECOLLECTION` keeps `ListOptions`).
    #[test]
    fn delete_query_preconditions_and_body_precedence() {
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps/q1?resourceVersion=42&uid=u-1&dryRun=All",
            false,
            &mut s,
        )
        .unwrap();
        assert_eq!(r.verb, Verb::Delete);
        assert_eq!(r.query.resource_version, "42");
        assert_eq!(r.query.uid, "u-1");
        assert!(r.query.dry_run());

        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps?labelSelector=a%3Db&resourceVersion=0&uid=u-2",
            false,
            &mut s,
        )
        .unwrap();
        assert_eq!(r.verb, Verb::DeleteCollection);
        assert_eq!(r.query.label_selector, "a=b");
        assert_eq!(r.query.resource_version, "0");
        assert_eq!(r.query.uid, "u-2");

        // With a body present, single DELETE ignores even invalid DeleteOptions query params.
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps/q1?dryRun=Bogus&gracePeriodSeconds=abc&propagationPolicy=Bogus&uid=u-1&resourceVersion=1",
            true,
            &mut s,
        )
        .unwrap();
        assert_eq!(r.verb, Verb::Delete);
        assert!(!r.query.dry_run());
        assert_eq!(r.query.grace_period_seconds(), None);
        assert_eq!(r.query.propagation_policy, PropagationPolicy::Unset);
        assert_eq!(r.query.uid, "");
        assert_eq!(r.query.resource_version, "");

        // With a body present, DELETECOLLECTION still decodes ListOptions
        // while ignoring DeleteOptions-only query params.
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps?labelSelector=k%3Dv&resourceVersion=0&dryRun=Bogus&gracePeriodSeconds=abc&propagationPolicy=Bogus&uid=u-3&shardSelector=s%28%29",
            true,
            &mut s,
        )
        .unwrap();
        assert_eq!(r.verb, Verb::DeleteCollection);
        assert_eq!(r.query.label_selector, "k=v");
        assert_eq!(r.query.resource_version, "0");
        assert!(!r.query.dry_run());
        assert_eq!(r.query.shard_selector, "s()");
        assert_eq!(r.query.grace_period_seconds(), None);
        assert_eq!(r.query.uid, "");
    }

    /// P0-3 / P2(b): empty-body DELETE / DELETECOLLECTION decodes
    /// `ignoreStoreReadErrorWithClusterBreakingPotential` (including percent-encoded
    /// keys > 32 bytes), non-empty body ignores it, and lenient parsing preserves
    /// route info alongside a deferred query error.
    #[test]
    fn delete_ignore_store_read_error_and_lenient_parse() {
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps?ignoreStoreReadErrorWithClusterBreakingPotential=true",
            false,
            &mut s,
        )
        .unwrap();
        assert_eq!(
            r.query
                .ignore_store_read_error_with_cluster_breaking_potential(),
            Some(true)
        );

        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps?%69gnoreStoreReadErrorWithClusterBreakingPotential=false",
            false,
            &mut s,
        )
        .unwrap();
        assert_eq!(
            r.query
                .ignore_store_read_error_with_cluster_breaking_potential(),
            Some(false)
        );

        // Non-empty body ignores DeleteOptions query params.
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps?ignoreStoreReadErrorWithClusterBreakingPotential=true",
            true,
            &mut s,
        )
        .unwrap();
        assert_eq!(
            r.query
                .ignore_store_read_error_with_cluster_breaking_potential(),
            None
        );

        // Lenient parsing preserves route + verb alongside deferred query error.
        let mut s = UrlScratch::new();
        let (info, qerr) = parse_request_with_body_lenient(
            Method::Delete,
            "/api/v1/namespaces?limit=bad",
            false,
            &mut s,
        )
        .unwrap();
        assert_eq!(info.verb, Verb::DeleteCollection);
        assert_eq!(info.resource, "namespaces");
        assert!(qerr.is_some());
    }

    /// Explicit empty `?propagationPolicy=` is a supplied value and fails
    /// validation with 422 (`conversion.go:299`, `validation.go:165`), while
    /// omitting it leaves `Unset` and a non-empty DELETE body ignores it.
    #[test]
    fn empty_propagation_policy_is_rejected_422() {
        for target in [
            "/api/v1/namespaces/ns/configmaps/x?propagationPolicy=",
            "/api/v1/namespaces/ns/configmaps/x?propagationPolicy",
            "/api/v1/namespaces/ns/configmaps?propagationPolicy=",
        ] {
            let mut s = UrlScratch::new();
            let e = parse_request_with_body(Method::Delete, target, false, &mut s).unwrap_err();
            assert_eq!(e.kind(), WireErrorKind::InvalidOptions, "{target}: {e}");
            assert_eq!(e.http_status(), 422, "{target}: {e}");
            assert!(
                e.detail().contains("propagationPolicy") && e.detail().contains("\"\""),
                "{target}: {e}"
            );
        }
        // Omitted -> Unset.
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps/x",
            false,
            &mut s,
        )
        .unwrap();
        assert_eq!(r.query.propagation_policy, PropagationPolicy::Unset);

        // With non-empty body -> query propagationPolicy= is ignored.
        let mut s = UrlScratch::new();
        let r = parse_request_with_body(
            Method::Delete,
            "/api/v1/namespaces/ns/configmaps/x?propagationPolicy=",
            true,
            &mut s,
        )
        .unwrap();
        assert_eq!(r.query.propagation_policy, PropagationPolicy::Unset);
    }

    #[test]
    fn non_resource_verb_and_allow_dots_match_upstream_requestinfo() {
        assert_eq!(non_resource_verb("PROPFIND"), "propfind");
        assert_eq!(non_resource_verb("OPTIONS"), "options");
        assert_eq!(non_resource_verb("HEAD"), "head");
        assert_eq!(non_resource_verb("GET"), "get");

        let mut s = UrlScratch::new();
        let ri = parse_request_allow_dots(Method::Other, "/version", &mut s).unwrap();
        assert!(!ri.is_resource_request());
        assert_eq!(ri.authz_verb("PROPFIND"), "propfind");

        s.reset();
        let ri = parse_request_allow_dots(Method::Options, "/api/v1/pods", &mut s).unwrap();
        assert!(ri.is_resource_request());
        assert_eq!(ri.authz_verb("OPTIONS"), "");

        s.reset();
        let ri = parse_request_allow_dots(Method::Other, "/api/v1/pods", &mut s).unwrap();
        assert!(ri.is_resource_request());
        assert_eq!(ri.authz_verb("PROPFIND"), "");

        s.reset();
        let ri = parse_request_allow_dots(
            Method::Get,
            "/api/v1/namespaces/default/configmaps/%2e%2e?watch=true",
            &mut s,
        )
        .unwrap();
        assert!(ri.is_resource_request());
        assert_eq!(ri.verb, Verb::Get);
        assert_eq!(ri.namespace, "default");
        assert_eq!(ri.resource, "configmaps");
        assert_eq!(&*ri.name, "..");
        assert_eq!(ri.path, "/api/v1/namespaces/default/configmaps/..");

        s.reset();
        let ri = parse_request_allow_dots(
            Method::Get,
            "/api/v1/namespaces/%2e%2e/configmaps/c",
            &mut s,
        )
        .unwrap();
        assert!(ri.is_resource_request());
        assert_eq!(ri.verb, Verb::Get);
        assert_eq!(ri.namespace, "..");
        assert_eq!(ri.resource, "configmaps");
        assert_eq!(&*ri.name, "c");
        assert_eq!(ri.path, "/api/v1/namespaces/../configmaps/c");
    }

    #[test]
    fn pretty_param_tracks_explicit_go_parse_bool_and_empty_absent() {
        let mut buf = Vec::new();
        for (query, expected) in [
            ("", None),
            ("pretty", None),
            ("pretty=", None),
            ("pretty=&pretty=true", None),
            ("pretty=1", Some(true)),
            ("pretty=t", Some(true)),
            ("pretty=T", Some(true)),
            ("pretty=true", Some(true)),
            ("pretty=TRUE", Some(true)),
            ("pretty=True", Some(true)),
            ("pretty=0", Some(false)),
            ("pretty=f", Some(false)),
            ("pretty=F", Some(false)),
            ("pretty=false", Some(false)),
            ("pretty=FALSE", Some(false)),
            ("pretty=False", Some(false)),
            ("pretty=bogus", Some(false)),
            ("pretty=false&pretty=true", Some(false)),
            ("pretty=true&pretty=false", Some(true)),
        ] {
            buf.clear();
            let q = parse_query(query, &mut buf).unwrap();
            assert_eq!(q.pretty_param(), expected, "query={query:?}");
            assert_eq!(q.pretty(), expected.unwrap_or(false), "query={query:?}");
        }
    }
}
