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

/// Default watchers per seat for mutating request watch-fanout estimation.
pub const DEFAULT_WATCHERS_PER_SEAT: u64 = 50;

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

impl RequestInfo {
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
    /// watch events to `watcher_count` watchers over `additional_latency`.
    #[inline]
    #[must_use]
    pub const fn for_mutating(watcher_count: u64, additional_latency: Duration) -> Self {
        if watcher_count == 0 || additional_latency.is_zero() {
            return Self::single();
        }
        let ceil =
            watcher_count.saturating_add(DEFAULT_WATCHERS_PER_SEAT - 1) / DEFAULT_WATCHERS_PER_SEAT;
        let final_seats = if ceil >= DEFAULT_MAX_LIST_SEATS as u64 {
            DEFAULT_MAX_LIST_SEATS
        } else if ceil == 0 {
            1
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                ceil as u32
            }
        };
        Self {
            initial_seats: 1,
            final_seats,
            additional_latency,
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

/// Output of classifying a [`RequestInfo`] against a compiled APF snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// Index of the priority level within the compiled snapshot.
    pub(crate) priority_level_index: usize,
}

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
        if let Ok(val) = HeaderValue::from_str(&self.flow_schema_uid) {
            headers.insert(
                HeaderName::from_static("x-kubernetes-pf-flowschema-uid"),
                val,
            );
        }
        if let Ok(val) = HeaderValue::from_str(&self.priority_level_uid) {
            headers.insert(
                HeaderName::from_static("x-kubernetes-pf-prioritylevel-uid"),
                val,
            );
        }
    }
}
