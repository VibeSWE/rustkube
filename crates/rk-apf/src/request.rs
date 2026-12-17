//! Request attributes, concurrency [`WorkEstimate`], and [`Classification`]
//! results (including HTTP response header helpers).

use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use rk_client_api::Identity;

/// Standard Kubernetes APF response header carrying the matched `FlowSchema` UID.
pub const HEADER_FLOW_SCHEMA_UID: &str = "X-Kubernetes-PF-FlowSchema-UID";

/// Standard Kubernetes APF response header carrying the matched
/// `PriorityLevelConfiguration` UID.
pub const HEADER_PRIORITY_LEVEL_UID: &str = "X-Kubernetes-PF-PriorityLevel-UID";

/// Standard HTTP `Retry-After` header emitted on `429 Too Many Requests` rejections.
pub const HEADER_RETRY_AFTER: &str = "Retry-After";

/// Default number of objects per concurrency seat for `LIST` work estimation
/// (matches upstream `kube-apiserver` `objectsPerSeat = 100`).
pub const DEFAULT_OBJECTS_PER_SEAT: u64 = 100;

/// Default maximum seats charged to a single `LIST` request
/// (matches upstream `kube-apiserver` `maximumSeats = 10`).
pub const DEFAULT_MAX_LIST_SEATS: u32 = 10;

/// Default watchers per seat for mutating request watch-fanout estimation
/// (matches upstream `kube-apiserver` `watchesPerSeat = 10.0`).
pub const DEFAULT_WATCHERS_PER_SEAT: u64 = 10;

/// Default maximum tail seats charged to a single mutating request
/// (matches upstream `kube-apiserver` `MaximumMutatingSeatsLimit = 10`).
pub const DEFAULT_MAX_MUTATING_SEATS: u32 = 10;

/// Default additional tail duration per mutating watch-fanout seat
/// (matches upstream `kube-apiserver` `eventAdditionalDuration = 5ms`).
pub const DEFAULT_EVENT_ADDITIONAL_DURATION: Duration = Duration::from_millis(5);

/// Request metadata evaluated by the APF [`crate::classifier::CompiledClassifier`].
///
/// Mirrors upstream Kubernetes `request.RequestInfo` + `user.Info` fields
/// consulted by `FlowSchema` policy rules and flow distinguishers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestInfo {
    /// Authenticated username (e.g., `system:kube-scheduler`,
    /// `system:serviceaccount:default:app`, `system:anonymous`).
    pub user: String,
    /// Authenticated group memberships (e.g., `system:masters`, `system:nodes`,
    /// `system:authenticated`, `system:unauthenticated`).
    pub groups: Vec<String>,
    /// Kubernetes verb (`get`, `list`, `watch`, `create`, `update`, `patch`,
    /// `delete`, `deletecollection`, or lowercase HTTP method for non-resource URLs).
    pub verb: String,
    /// API group (`""` for core `v1`, `"apps"`, `"coordination.k8s.io"`, etc.).
    pub api_group: String,
    /// Plural resource name (`"pods"`, `"leases"`, `"nodes"`, etc.).
    pub resource: String,
    /// Optional subresource (`"status"`, `"log"`, `"scale"`, etc.), empty if none.
    pub subresource: String,
    /// Request namespace, empty for cluster-scoped or non-resource requests.
    pub namespace: String,
    /// Optional object name, empty for collection/create/non-resource requests.
    pub name: String,
    /// `true` for Kubernetes API resource requests (`/api/...`, `/apis/...`),
    /// `false` for non-resource URL requests (`/healthz`, `/readyz`, `/metrics`, etc.).
    pub is_resource_request: bool,
    /// Raw URL path (e.g. `"/healthz"`, `"/api/v1/namespaces/default/pods"`).
    pub path: String,
}

/// Borrowed counterpart of [`RequestInfo`] for zero-allocation APF
/// classification and seat acquisition on the HTTP hot path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestInfoRef<'a> {
    /// Authenticated username.
    pub user: &'a str,
    /// Authenticated group memberships.
    pub groups: &'a [String],
    /// Kubernetes verb (`get`, `list`, `watch`, `create`, `update`, `patch`,
    /// `delete`, `deletecollection`, or lowercase HTTP method for non-resource URLs).
    pub verb: &'a str,
    /// API group (`""` for core `v1`, `"apps"`, `"coordination.k8s.io"`, etc.).
    pub api_group: &'a str,
    /// Plural resource name (`"pods"`, `"leases"`, `"nodes"`, etc.).
    pub resource: &'a str,
    /// Optional subresource (`"status"`, `"log"`, `"scale"`, etc.), empty if none.
    pub subresource: &'a str,
    /// Request namespace, empty for cluster-scoped or non-resource requests.
    pub namespace: &'a str,
    /// Optional object name, empty for collection/create/non-resource requests.
    pub name: &'a str,
    /// `true` for Kubernetes API resource requests (`/api/...`, `/apis/...`),
    /// `false` for non-resource URL requests (`/healthz`, `/readyz`, `/metrics`, etc.).
    pub is_resource_request: bool,
    /// Raw URL path (e.g. `"/healthz"`, `"/api/v1/namespaces/default/pods"`).
    pub path: &'a str,
}

impl RequestInfo {
    /// Borrows this owned [`RequestInfo`] as a [`RequestInfoRef`].
    #[inline]
    #[must_use]
    pub fn as_ref(&self) -> RequestInfoRef<'_> {
        RequestInfoRef {
            user: &self.user,
            groups: &self.groups,
            verb: &self.verb,
            api_group: &self.api_group,
            resource: &self.resource,
            subresource: &self.subresource,
            namespace: &self.namespace,
            name: &self.name,
            is_resource_request: self.is_resource_request,
            path: &self.path,
        }
    }

    /// Creates a resource request (`is_resource_request = true`).
    #[must_use]
    pub fn resource(
        user: impl Into<String>,
        verb: impl Into<String>,
        api_group: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            user: user.into(),
            groups: Vec::new(),
            verb: verb.into(),
            api_group: api_group.into(),
            resource: resource.into(),
            subresource: String::new(),
            namespace: String::new(),
            name: String::new(),
            is_resource_request: true,
            path: String::new(),
        }
    }

    /// Creates a non-resource URL request (`is_resource_request = false`).
    #[must_use]
    pub fn non_resource(
        user: impl Into<String>,
        verb: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            user: user.into(),
            groups: Vec::new(),
            verb: verb.into(),
            api_group: String::new(),
            resource: String::new(),
            subresource: String::new(),
            namespace: String::new(),
            name: String::new(),
            is_resource_request: false,
            path: path.into(),
        }
    }

    /// Copies username and groups from an authenticated [`Identity`].
    #[must_use]
    pub fn with_identity(mut self, identity: &Identity) -> Self {
        self.user.clone_from(&identity.username);
        self.groups.clone_from(&identity.groups);
        self
    }

    /// Appends one group to `groups`.
    #[must_use]
    pub fn with_group(mut self, group: impl Into<String>) -> Self {
        self.groups.push(group.into());
        self
    }

    /// Replaces `groups`.
    #[must_use]
    pub fn with_groups<I, S>(mut self, groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.groups = groups.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `namespace`.
    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = namespace.into();
        self
    }

    /// Sets `subresource`.
    #[must_use]
    pub fn with_subresource(mut self, subresource: impl Into<String>) -> Self {
        self.subresource = subresource.into();
        self
    }

    /// Sets object `name`.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets raw `path`.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Parses an [`http::Request`] and authenticated [`Identity`] into a
    /// Kubernetes APF [`RequestInfo`].
    ///
    /// Recognizes standard core (`/api/<version>/...`), named-group
    /// (`/apis/<group>/<version>/...`), and non-resource URLs (`/healthz`,
    /// `/readyz`, `/livez`, `/metrics`, `/openapi/...`, discovery roots),
    /// mapping HTTP methods + `?watch=true`/`?watch=1` to canonical Kubernetes
    /// verbs.
    #[must_use]
    pub fn from_http_request<B>(req: &http::Request<B>, identity: &Identity) -> Self {
        Self::from_http_parts(req.method().as_str(), req.uri(), identity)
    }

    /// Parses an HTTP method, URI, and authenticated [`Identity`] into a
    /// Kubernetes APF [`RequestInfo`].
    #[must_use]
    pub fn from_http_parts(method: &str, uri: &http::Uri, identity: &Identity) -> Self {
        let path = uri.path();
        let query = uri.query().unwrap_or("");
        let is_watch = query_is_watch(query);

        if let Some((api_group, rest)) = split_k8s_api_path(path) {
            let mut segments = rest.split('/').filter(|s| !s.is_empty());
            let mut namespace = String::new();
            let mut resource = String::new();
            let mut name = String::new();
            let mut subresource = String::new();

            if let Some(first) = segments.next() {
                if first == "namespaces" {
                    if let Some(ns) = segments.next() {
                        if let Some(res) = segments.next() {
                            if let Some(obj_name) = segments.next() {
                                ns.clone_into(&mut namespace);
                                res.clone_into(&mut resource);
                                obj_name.clone_into(&mut name);
                                if let Some(sub) = segments.next() {
                                    sub.clone_into(&mut subresource);
                                }
                            } else if api_group.is_empty() && (res == "status" || res == "finalize")
                            {
                                // `/api/v1/namespaces/<ns>/status` and
                                // `/api/v1/namespaces/<ns>/finalize` target
                                // subresources of the `namespaces` resource.
                                first.clone_into(&mut resource);
                                ns.clone_into(&mut name);
                                res.clone_into(&mut subresource);
                            } else {
                                ns.clone_into(&mut namespace);
                                res.clone_into(&mut resource);
                            }
                        } else {
                            // `/api/v1/namespaces/<ns>` targets the `namespaces` resource itself.
                            first.clone_into(&mut resource);
                            ns.clone_into(&mut name);
                        }
                    } else {
                        first.clone_into(&mut resource);
                    }
                } else {
                    first.clone_into(&mut resource);
                    if let Some(obj_name) = segments.next() {
                        obj_name.clone_into(&mut name);
                        if let Some(sub) = segments.next() {
                            sub.clone_into(&mut subresource);
                        }
                    }
                }
            }

            if !resource.is_empty() {
                let verb = map_resource_verb(method, !name.is_empty(), is_watch).to_owned();
                return Self {
                    user: identity.username.clone(),
                    groups: identity.groups.clone(),
                    verb,
                    api_group: api_group.to_owned(),
                    resource,
                    subresource,
                    namespace,
                    name,
                    is_resource_request: true,
                    path: path.to_owned(),
                };
            }
        }

        Self {
            user: identity.username.clone(),
            groups: identity.groups.clone(),
            verb: method.to_ascii_lowercase(),
            api_group: String::new(),
            resource: String::new(),
            subresource: String::new(),
            namespace: String::new(),
            name: String::new(),
            is_resource_request: false,
            path: path.to_owned(),
        }
    }
}

fn split_k8s_api_path(path: &str) -> Option<(&str, &str)> {
    if let Some(after_api) = path.strip_prefix("/api/") {
        let (_version, rest) = after_api.split_once('/')?;
        return Some(("", rest));
    }
    if let Some(after_apis) = path.strip_prefix("/apis/") {
        let (group, after_group) = after_apis.split_once('/')?;
        let (_version, rest) = after_group.split_once('/')?;
        return Some((group, rest));
    }
    None
}

fn query_is_watch(query: &str) -> bool {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "watch" && (v.eq_ignore_ascii_case("true") || v == "1") {
                return true;
            }
        } else if pair == "watch" {
            return true;
        }
    }
    false
}

fn map_resource_verb(method: &str, has_name: bool, is_watch: bool) -> &'static str {
    match method {
        "GET" | "HEAD" => {
            if is_watch {
                "watch"
            } else if has_name {
                "get"
            } else {
                "list"
            }
        }
        "POST" => "create",
        "PUT" => "update",
        "PATCH" => "patch",
        "DELETE" => {
            if has_name {
                "delete"
            } else {
                "deletecollection"
            }
        }
        _ => "get",
    }
}

/// Estimated server concurrency cost for a single API request (upstream
/// `flowcontrol/request.WorkEstimate`, KEP-1040).
///
/// * `initial_seats`: concurrency seats occupied while the request executes
///   (or during the initial snapshot phase of a watch / WatchList).
/// * `final_seats`: concurrency seats retained for `additional_latency` after
///   the primary handler completes (e.g., watch-notification fanout cost for
///   mutating requests, or `0` for reads and watches).
/// * `additional_latency`: duration for which `final_seats` remain occupied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkEstimate {
    /// Seats occupied during primary execution (clamped to `>= 1` on acquisition).
    pub initial_seats: u32,
    /// Seats occupied during the `additional_latency` tail phase.
    pub final_seats: u32,
    /// Duration for which `final_seats` remain occupied after completion.
    pub additional_latency: Duration,
}

const _: () = assert!(core::mem::size_of::<WorkEstimate>() <= 32);

impl Default for WorkEstimate {
    fn default() -> Self {
        Self::single()
    }
}

impl WorkEstimate {
    /// Standard single-seat request (`initial_seats = 1`, `final_seats = 0`).
    #[inline]
    #[must_use]
    pub const fn single() -> Self {
        Self {
            initial_seats: 1,
            final_seats: 0,
            additional_latency: Duration::ZERO,
        }
    }

    /// Explicit work estimate with `initial_seats` clamped to `>= 1`.
    #[inline]
    #[must_use]
    pub const fn new(initial_seats: u32, final_seats: u32, additional_latency: Duration) -> Self {
        let initial = if initial_seats == 0 { 1 } else { initial_seats };
        Self {
            initial_seats: initial,
            final_seats,
            additional_latency,
        }
    }

    /// Estimates concurrency seats for a `LIST` request using Kubernetes
    /// default parameters (`100` objects/seat, capped at `10` seats).
    #[inline]
    #[must_use]
    pub const fn for_list(estimated_objects: u64) -> Self {
        Self::for_list_with_config(
            estimated_objects,
            DEFAULT_OBJECTS_PER_SEAT,
            DEFAULT_MAX_LIST_SEATS,
        )
    }

    /// Estimates concurrency seats for a `LIST` request with explicit scaling.
    #[inline]
    #[must_use]
    pub const fn for_list_with_config(
        estimated_objects: u64,
        objects_per_seat: u64,
        max_seats: u32,
    ) -> Self {
        let denom = if objects_per_seat == 0 {
            1
        } else {
            objects_per_seat
        };
        let cap = if max_seats == 0 { 1 } else { max_seats };
        let ceil_seats = estimated_objects.saturating_add(denom - 1) / denom;
        let seats = if ceil_seats <= 1 {
            1
        } else if ceil_seats >= cap as u64 {
            cap
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                ceil_seats as u32
            }
        };
        Self {
            initial_seats: seats,
            final_seats: 0,
            additional_latency: Duration::ZERO,
        }
    }

    /// Estimates **watch-init seats** for a `WATCH` / `WatchList` request.
    ///
    /// The watch holds `initial_seats` during its initial `LIST`/snapshot phase
    /// and transitions to `0` seats via [`crate::fqsr::Permit::finish_watch_init`]
    /// once streaming begins.
    #[inline]
    #[must_use]
    pub const fn for_watch_init(estimated_initial_objects: u64) -> Self {
        Self::for_list(estimated_initial_objects)
    }

    /// Estimates concurrency seats for a mutating request that will fan out
    /// watch events to `watcher_count` watchers over `additional_latency`
    /// (matching upstream `mutating_work_estimator.go:102`: tail starts at
    /// `10` watchers, `10` watchers per seat, capped at `10` seats with
    /// proportional tail-duration extension to preserve total seat-time work).
    #[inline]
    #[must_use]
    pub const fn for_mutating(watcher_count: u64, additional_latency: Duration) -> Self {
        Self::for_mutating_with_config(
            watcher_count,
            DEFAULT_WATCHERS_PER_SEAT,
            DEFAULT_MAX_MUTATING_SEATS,
            additional_latency,
        )
    }

    /// Estimates concurrency seats for a mutating request with explicit
    /// `watchers_per_seat` and `max_seats` parameters.
    ///
    /// When `ceil(watcher_count / watchers_per_seat)` exceeds `max_seats`,
    /// `final_seats` is capped to `max_seats` and `additional_latency` is
    /// scaled proportionally (`additional_latency * raw_seats / final_seats`)
    /// so total seat-time work is preserved.
    #[inline]
    #[must_use]
    pub const fn for_mutating_with_config(
        watcher_count: u64,
        watchers_per_seat: u64,
        max_seats: u32,
        additional_latency: Duration,
    ) -> Self {
        let denom = if watchers_per_seat == 0 {
            1
        } else {
            watchers_per_seat
        };
        if watcher_count < denom || additional_latency.is_zero() {
            return Self::single();
        }
        let cap = if max_seats == 0 { 1 } else { max_seats };
        let raw_seats = watcher_count.saturating_add(denom - 1) / denom;
        let (final_seats, scaled_latency) = if raw_seats > cap as u64 {
            let scaled = scale_duration_ratio(additional_latency, raw_seats, cap as u64);
            (cap, scaled)
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let s = raw_seats as u32;
            (s, additional_latency)
        };
        Self {
            initial_seats: 1,
            final_seats,
            additional_latency: scaled_latency,
        }
    }

    /// Returns `(effective_final_seats, effective_additional_latency)` after
    /// capping `final_seats` to `max_tail_seats` (`>= 1`) and proportionally
    /// extending `additional_latency` so total seat-time work is preserved
    /// (matching upstream `queueset.go:827-832`).
    #[inline]
    #[must_use]
    pub const fn capped_tail(self, max_tail_seats: u32) -> (u32, Duration) {
        if !self.has_tail_phase() {
            return (0, Duration::ZERO);
        }
        let cap = if max_tail_seats == 0 {
            1
        } else {
            max_tail_seats
        };
        if self.final_seats > cap {
            let scaled =
                scale_duration_ratio(self.additional_latency, self.final_seats as u64, cap as u64);
            (cap, scaled)
        } else {
            (self.final_seats, self.additional_latency)
        }
    }

    /// Peak concurrency seats required by this work estimate (`>= 1`).
    #[inline]
    #[must_use]
    pub const fn max_seats(self) -> u32 {
        let peak = if self.final_seats > self.initial_seats && !self.additional_latency.is_zero() {
            self.final_seats
        } else {
            self.initial_seats
        };
        if peak == 0 { 1 } else { peak }
    }

    /// Normalized initial seats (`>= 1`).
    #[inline]
    #[must_use]
    pub const fn effective_initial_seats(self) -> u32 {
        if self.initial_seats == 0 {
            1
        } else {
            self.initial_seats
        }
    }

    /// Returns `true` if a non-zero tail phase (`final_seats > 0` and
    /// `additional_latency > 0`) is configured.
    #[inline]
    #[must_use]
    pub const fn has_tail_phase(self) -> bool {
        self.final_seats > 0 && !self.additional_latency.is_zero()
    }
}

const fn scale_duration_ratio(base: Duration, num: u64, den: u64) -> Duration {
    if den == 0 || num == 0 {
        return Duration::ZERO;
    }
    let total_nanos = base.as_nanos().saturating_mul(num as u128);
    let per_seat_nanos = total_nanos / (den as u128);
    let secs_u128 = per_seat_nanos / 1_000_000_000;
    let secs = if secs_u128 > u64::MAX as u128 {
        u64::MAX
    } else {
        #[allow(clippy::cast_possible_truncation)]
        {
            secs_u128 as u64
        }
    };
    #[allow(clippy::cast_possible_truncation)]
    let subsec = (per_seat_nanos % 1_000_000_000) as u32;
    Duration::new(secs, subsec)
}

/// Precomputed shared `HeaderValue`s for `X-Kubernetes-PF-FlowSchema-UID` and
/// `X-Kubernetes-PF-PriorityLevel-UID`, allocated and promoted to shared
/// `Bytes` storage once when compiling a snapshot so request-path
/// [`Classification::write_http_headers`] clones them with zero heap
/// allocations.
#[derive(Debug)]
pub(crate) struct PrecomputedUidHeaders {
    pub(crate) priority_level_index: usize,
    flow_schema_uid: Option<HeaderValue>,
    priority_level_uid: Option<HeaderValue>,
}

impl PrecomputedUidHeaders {
    /// Combines a flow-schema UID with an already-promoted priority-level UID
    /// header.
    pub(crate) fn new(
        flow_schema_uid: &str,
        priority_level_index: usize,
        pl_uid_headers: &[Option<HeaderValue>],
    ) -> Self {
        Self {
            flow_schema_uid: precompute_header_value(flow_schema_uid),
            priority_level_index,
            priority_level_uid: pl_uid_headers
                .get(priority_level_index)
                .and_then(Clone::clone),
        }
    }
}

/// Parses `uid` into a [`HeaderValue`] and eagerly promotes its backing
/// `Bytes` from promotable-Vec to shared-Arc storage at compile time so even
/// the very first request-path `.clone()` performs zero heap allocations.
pub(crate) fn precompute_header_value(uid: &str) -> Option<HeaderValue> {
    let hdr = HeaderValue::from_str(uid).ok()?;
    drop(HeaderValue::clone(&hdr));
    Some(hdr)
}

#[inline]
fn uid_header_value(cached: Option<&HeaderValue>, uid: &str) -> Option<HeaderValue> {
    if let Some(hdr) = cached {
        if hdr.as_bytes() == uid.as_bytes() {
            return Some(hdr.clone());
        }
    }
    HeaderValue::from_str(uid).ok()
}

/// Output of classifying a [`RequestInfo`] against a compiled APF snapshot.
#[derive(Clone, Debug)]
pub struct Classification {
    /// Matched `FlowSchema` name.
    pub flow_schema_name: Arc<str>,
    /// Matched `FlowSchema` UID (emitted in `X-Kubernetes-PF-FlowSchema-UID`).
    pub flow_schema_uid: Arc<str>,
    /// Matched `PriorityLevelConfiguration` name.
    pub priority_level_name: Arc<str>,
    /// Matched `PriorityLevelConfiguration` UID (emitted in `X-Kubernetes-PF-PriorityLevel-UID`).
    pub priority_level_uid: Arc<str>,
    /// Computed flow distinguisher (`""` when distinguisher method is `None`).
    pub distinguisher: String,
    /// Deterministic 64-bit flow hash computed from `(flow_schema_uid, distinguisher)`.
    pub flow_hash: u64,
    /// `true` if the matched priority level is `Exempt`.
    pub is_exempt: bool,
    /// Share the snapshot index and cached UID headers in one pointer.
    pub(crate) uid_headers: Arc<PrecomputedUidHeaders>,
}

const _: () = assert!(core::mem::size_of::<Classification>() <= 112);

impl PartialEq for Classification {
    fn eq(&self, other: &Self) -> bool {
        self.flow_schema_name == other.flow_schema_name
            && self.flow_schema_uid == other.flow_schema_uid
            && self.priority_level_name == other.priority_level_name
            && self.priority_level_uid == other.priority_level_uid
            && self.distinguisher == other.distinguisher
            && self.flow_hash == other.flow_hash
            && self.is_exempt == other.is_exempt
            && self.uid_headers.priority_level_index == other.uid_headers.priority_level_index
    }
}

impl Eq for Classification {}

impl Classification {
    /// Returns the two canonical Kubernetes APF response header `(name, value)` pairs.
    #[inline]
    #[must_use]
    pub fn header_pairs(&self) -> [(&'static str, &str); 2] {
        [
            (HEADER_FLOW_SCHEMA_UID, self.flow_schema_uid.as_ref()),
            (HEADER_PRIORITY_LEVEL_UID, self.priority_level_uid.as_ref()),
        ]
    }

    /// Inserts `X-Kubernetes-PF-FlowSchema-UID` and `X-Kubernetes-PF-PriorityLevel-UID`
    /// into an [`http::HeaderMap`].
    pub fn write_http_headers(&self, headers: &mut http::HeaderMap) {
        if let Some(val) = uid_header_value(
            self.uid_headers.flow_schema_uid.as_ref(),
            &self.flow_schema_uid,
        ) {
            headers.insert(
                HeaderName::from_static("x-kubernetes-pf-flowschema-uid"),
                val,
            );
        }
        if let Some(val) = uid_header_value(
            self.uid_headers.priority_level_uid.as_ref(),
            &self.priority_level_uid,
        ) {
            headers.insert(
                HeaderName::from_static("x-kubernetes-pf-prioritylevel-uid"),
                val,
            );
        }
    }
}
