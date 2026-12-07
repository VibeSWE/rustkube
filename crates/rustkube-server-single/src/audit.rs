//! In-process structured audit sink recording ONE complete request-outcome
//! event per API request (HTTPS and `Loopback`), including caller identity,
//! verb, resource, authorization decision, real HTTP status code, and elapsed
//! duration, plus `rk-metrics` apiserver counters and file-write failure tracking.

use core::future::Future;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_api_meta::Status;
use rk_apiserver::rest::error_response;
use rk_apiserver::{
    Authorizer, AuthzAttributes, Decision, ImpersonationRequest, LoopbackClient, LoopbackWatch,
    RestReply, RestRequest, RestResponse,
};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, Identity,
    ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
    watch_typed_mapped,
};
use rk_metrics::{ApiRequestLabels, ApiVerb, HttpCode, RequestScope};
use rk_raft_store::RaftStore;
use rk_store_api::{BatchOp, BatchTxnRequest, ExpectRev, KvStore, Revision, StoreError};
use rk_wire::{Method, WireFormat};

use crate::authz::{PREFIX_CLUSTERROLEBINDINGS, PREFIX_CLUSTERROLES};
use crate::error::{ServerError, err_bootstrap, err_io};
use crate::pki::create_dir_all_durable;

/// Authorization decision captured in an [`AuditRecord`], kept distinct from
/// the final HTTP outcome (`status_code`, e.g. admission `403`/`422` or
/// oversized-body `413` after authz `Allow`, or pre-authz `401`/`405` with
/// `NotEvaluated`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AuditDecision {
    /// Authorization allowed the request.
    Allow = 0,
    /// Authorization denied the request (`403 Forbidden`).
    Deny = 1,
    /// Request terminated before authorization ran (e.g. `401`, `405`, `400`).
    NotEvaluated = 2,
}

const _: () = assert!(core::mem::size_of::<AuditDecision>() == 1);

impl AuditDecision {
    /// Lowercase label used in JSON-lines audit output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::NotEvaluated => "not_evaluated",
        }
    }
}

/// The reviewed subject, attributes and verdict of an access review
/// (`SubjectAccessReview`, `LocalSubjectAccessReview`,
/// `SelfSubjectAccessReview`) evaluated while serving the audited `create`
/// request. Lets an audit consumer prove WHICH identity a delegating backend
/// (e.g. an aggregated API server running delegated authorization for a
/// front-proxy-forwarded `X-Remote-User`) asked about, not only that it asked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditAccessReview {
    /// Reviewed username (`spec.user`; the caller for self reviews).
    pub user: String,
    /// Reviewed groups.
    pub groups: Vec<String>,
    /// `true` for `resourceAttributes`, `false` for `nonResourceAttributes`.
    pub resource_request: bool,
    /// Reviewed verb.
    pub verb: String,
    /// Reviewed API group.
    pub api_group: String,
    /// Reviewed plural resource.
    pub resource: String,
    /// Reviewed subresource.
    pub subresource: String,
    /// Reviewed namespace.
    pub namespace: String,
    /// Reviewed object name.
    pub name: String,
    /// Reviewed non-resource path.
    pub path: String,
    /// `status.allowed` of the review.
    pub allowed: bool,
}

impl AuditAccessReview {
    fn from_attrs(attrs: &AuthzAttributes<'_>, allowed: bool) -> Self {
        Self {
            user: attrs.identity.username.clone(),
            groups: attrs.identity.groups.clone(),
            resource_request: attrs.resource_request,
            verb: attrs.verb.to_owned(),
            api_group: attrs.api_group.to_owned(),
            resource: attrs.resource.to_owned(),
            subresource: attrs.subresource.to_owned(),
            namespace: attrs.namespace.to_owned(),
            name: attrs.name.to_owned(),
            path: attrs.path.to_owned(),
            allowed,
        }
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "user": self.user,
            "groups": self.groups,
            "resourceRequest": self.resource_request,
            "verb": self.verb,
            "apiGroup": self.api_group,
            "resource": self.resource,
            "subresource": self.subresource,
            "namespace": self.namespace,
            "name": self.name,
            "path": self.path,
            "allowed": self.allowed,
        })
    }
}

/// One structured audit record captured on completion of an API or non-resource
/// request (HTTPS or `Loopback`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    /// Monotonic sequence number (`1..`).
    pub seq: u64,
    /// Unix timestamp in milliseconds when the request completed.
    pub timestamp_unix_ms: u64,
    /// Authenticated caller username (empty on `401` / pre-authn failure).
    pub username: String,
    /// Authenticated caller groups.
    pub groups: Vec<String>,
    /// Kubernetes verb (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, …).
    pub verb: String,
    /// `true` for Kubernetes resource requests, `false` for non-resource paths.
    pub resource_request: bool,
    /// API group (`""` for core v1).
    pub api_group: String,
    /// Plural resource name (`pods`, `nodes`, `leases`, …).
    pub resource: String,
    /// Optional subresource (`status`, `binding`, …).
    pub subresource: String,
    /// Namespace (`""` for cluster-scoped or all-namespace requests).
    pub namespace: String,
    /// Object name (`""` for collections).
    pub name: String,
    /// Request URL path.
    pub path: String,
    /// Authorization decision (distinct from `status_code`).
    pub decision: AuditDecision,
    /// Final HTTP response status code (`200`, `201`, `400`, `401`, `403`, `405`, `413`, `422`, `503`, …).
    pub status_code: u16,
    /// Request handling latency in microseconds.
    pub duration_us: u64,
    /// Optional denial or failure reason.
    pub reason: String,
    /// Access-review subject + verdict when the request created an access
    /// review (emitted as `accessReview`; omitted otherwise).
    pub access_review: Option<AuditAccessReview>,
    /// Admission and policy audit annotations (e.g.
    /// `pod-security.kubernetes.io/enforce-policy`,
    /// `pod-security.kubernetes.io/audit-violations`).
    pub annotations: BTreeMap<String, String>,
}

impl AuditRecord {
    /// Encodes this record as one compact JSON line (no trailing newline).
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut v = serde_json::json!({
            "seq": self.seq,
            "timestampUnixMs": self.timestamp_unix_ms,
            "user": {
                "username": self.username,
                "groups": self.groups,
            },
            "verb": self.verb,
            "resourceRequest": self.resource_request,
            "apiGroup": self.api_group,
            "resource": self.resource,
            "subresource": self.subresource,
            "namespace": self.namespace,
            "name": self.name,
            "path": self.path,
            "decision": self.decision.as_str(),
            "statusCode": self.status_code,
            "durationUs": self.duration_us,
            "reason": self.reason,
            "annotations": self.annotations,
        });
        if let (Some(review), Some(obj)) = (self.access_review.as_ref(), v.as_object_mut()) {
            obj.insert("accessReview".to_owned(), review.to_json());
        }
        v.to_string()
    }
}

/// Completed request metadata handed to [`AuditSink::record_completion`].
#[derive(Clone, Debug)]
pub struct AuditCompletion {
    /// Caller username.
    pub username: String,
    /// Caller groups.
    pub groups: Vec<String>,
    /// Kubernetes or HTTP verb.
    pub verb: String,
    /// `true` for resource requests.
    pub resource_request: bool,
    /// API group.
    pub api_group: String,
    /// Plural resource.
    pub resource: String,
    /// Optional subresource.
    pub subresource: String,
    /// Namespace.
    pub namespace: String,
    /// Object name.
    pub name: String,
    /// Request path.
    pub path: String,
    /// Authorization decision.
    pub decision: AuditDecision,
    /// Real final HTTP status code.
    pub status_code: u16,
    /// Real request duration.
    pub duration: Duration,
    /// Denial / error detail.
    pub reason: String,
    /// Access-review subject + verdict (see [`AuditAccessReview`]).
    pub access_review: Option<AuditAccessReview>,
    /// Admission audit annotations captured for this request.
    pub annotations: BTreeMap<String, String>,
}

/// Captured authorization step within a tracked HTTPS or Loopback request.
#[derive(Clone, Debug)]
pub(crate) struct CapturedAuthz {
    pub(crate) username: String,
    pub(crate) groups: Vec<String>,
    pub(crate) verb: String,
    pub(crate) resource_request: bool,
    pub(crate) api_group: String,
    pub(crate) resource: String,
    pub(crate) subresource: String,
    pub(crate) namespace: String,
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) decision: AuditDecision,
    pub(crate) reason: String,
    pub(crate) access_review: Option<AuditAccessReview>,
}

/// Captured authorization and admission audit metadata within a tracked HTTPS
/// or Loopback request.
#[derive(Clone, Debug, Default)]
pub(crate) struct CapturedAudit {
    pub(crate) authz: Option<CapturedAuthz>,
    pub(crate) annotations: BTreeMap<String, String>,
}

tokio::task_local! {
    static REQUEST_AUTHZ_CAPTURE: Arc<Mutex<Option<CapturedAuthz>>>;
}

/// Runs `fut` inside a per-request audit capture scope so [`AuditingAuthorizer`]
/// attaches its authorization decision and admission plugins attach their audit
/// annotations to the caller's single completion record instead of emitting a
/// duplicate pre-outcome event.
pub(crate) async fn scope_audit_capture<F: Future>(fut: F) -> (F::Output, CapturedAudit) {
    let slot = Arc::new(Mutex::new(None));
    let (out, raw_annotations) = REQUEST_AUTHZ_CAPTURE
        .scope(
            Arc::clone(&slot),
            Box::pin(rk_apiserver::scope_audit_annotations(fut)),
        )
        .await;
    let authz = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    let annotations: BTreeMap<String, String> = raw_annotations.into_iter().collect();
    (out, CapturedAudit { authz, annotations })
}

fn capture_authz_if_scoped(attrs: &AuthzAttributes<'_>, decision: &Decision) -> bool {
    let (dec, reason) = match decision {
        Decision::Allow => (AuditDecision::Allow, String::new()),
        Decision::Deny(why) => (AuditDecision::Deny, why.clone()),
    };
    REQUEST_AUTHZ_CAPTURE
        .try_with(|slot| {
            let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_mut() {
                None => {
                    *guard = Some(CapturedAuthz {
                        username: attrs.identity.username.clone(),
                        groups: attrs.identity.groups.clone(),
                        verb: attrs.verb.to_owned(),
                        resource_request: attrs.resource_request,
                        api_group: attrs.api_group.to_owned(),
                        resource: attrs.resource.to_owned(),
                        subresource: attrs.subresource.to_owned(),
                        namespace: attrs.namespace.to_owned(),
                        name: attrs.name.to_owned(),
                        path: attrs.path.to_owned(),
                        decision: dec,
                        reason,
                        access_review: None,
                    });
                }
                Some(existing)
                    if existing.verb == "impersonate"
                        && existing.decision == AuditDecision::Allow =>
                {
                    // Impersonation succeeded: record the actual impersonated request.
                    *existing = CapturedAuthz {
                        username: attrs.identity.username.clone(),
                        groups: attrs.identity.groups.clone(),
                        verb: attrs.verb.to_owned(),
                        resource_request: attrs.resource_request,
                        api_group: attrs.api_group.to_owned(),
                        resource: attrs.resource.to_owned(),
                        subresource: attrs.subresource.to_owned(),
                        namespace: attrs.namespace.to_owned(),
                        name: attrs.name.to_owned(),
                        path: attrs.path.to_owned(),
                        decision: dec,
                        reason,
                        access_review: None,
                    };
                }
                Some(existing) => {
                    // Optional RBAC escalation shortcut probes (`escalate` / `bind`) run
                    // AFTER top-level authorization already returned `Allow`. A `Deny` on
                    // those optional probes is NOT a top-level denial — RBAC may still
                    // authorize the write via held-permission coverage (`200`/`201`).
                    // Never let an optional `escalate`/`bind` probe overwrite an outer
                    // `Allow` decision; other mandatory nested checks (such as
                    // create-on-update `create`) still propagate `Deny`.
                    let is_optional_rbac_probe = attrs.resource_request
                        && attrs.api_group == "rbac.authorization.k8s.io"
                        && matches!(attrs.verb, "escalate" | "bind")
                        && existing.decision == AuditDecision::Allow;
                    if !is_optional_rbac_probe && dec == AuditDecision::Deny {
                        existing.decision = AuditDecision::Deny;
                        existing.reason = reason;
                    }
                }
            }
        })
        .is_ok()
}

struct SinkInner {
    ring: VecDeque<AuditRecord>,
    capacity: usize,
    file: Option<File>,
    last_write_error: Option<String>,
}

const ACCESS_REVIEW_RESOURCES: [&str; 3] = [
    "subjectaccessreviews",
    "localsubjectaccessreviews",
    "selfsubjectaccessreviews",
];

/// Attaches the FIRST access-review evaluation (`explain_authz`) made while
/// serving an allowed `create` of an `authorization.k8s.io` access review to
/// that request's single completion record. Any other scoped request, or an
/// evaluation of the outer request itself, is left untouched.
fn capture_access_review_if_scoped(attrs: &AuthzAttributes<'_>, allowed: bool) {
    let _ignored = REQUEST_AUTHZ_CAPTURE.try_with(|slot| {
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(existing) = guard.as_mut() else {
            return;
        };
        let is_review_create = existing.resource_request
            && existing.verb == "create"
            && existing.api_group == "authorization.k8s.io"
            && existing.subresource.is_empty()
            && ACCESS_REVIEW_RESOURCES.contains(&existing.resource.as_str())
            && existing.decision == AuditDecision::Allow;
        let is_outer_request = attrs.resource_request
            && attrs.verb == "create"
            && attrs.api_group == "authorization.k8s.io"
            && attrs.resource == existing.resource
            && attrs.identity.username == existing.username;
        if is_review_create && !is_outer_request && existing.access_review.is_none() {
            existing.access_review = Some(AuditAccessReview::from_attrs(attrs, allowed));
        }
    });
}

/// Thread-safe bounded in-memory audit ring with optional JSON-lines file sink
/// and tracked file-write error reporting.
pub struct AuditSink {
    seq: AtomicU64,
    write_errors: AtomicU64,
    inner: Mutex<SinkInner>,
}

impl core::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditSink")
            .field("total_events", &self.total_events())
            .field("write_errors", &self.write_errors())
            .finish_non_exhaustive()
    }
}

impl AuditSink {
    /// Creates an in-memory audit sink retaining the most recent `capacity`
    /// events, optionally also appending JSON lines to `log_path` (`0600`).
    ///
    /// # Errors
    /// [`ServerError`] if `log_path` cannot be opened for append.
    pub fn new(capacity: usize, log_path: Option<&Path>) -> Result<Self, ServerError> {
        let cap = capacity.max(1);
        let file = match log_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        create_dir_all_durable(parent, 0o700)?;
                    }
                }
                let mut opts = OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    opts.mode(0o600);
                }
                let f = opts
                    .open(path)
                    .map_err(|e| err_io(format!("open audit log {}: {e}", path.display())))?;
                Some(f)
            }
            None => None,
        };
        Ok(Self {
            seq: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            inner: Mutex::new(SinkInner {
                ring: VecDeque::with_capacity(cap.min(1024)),
                capacity: cap,
                file,
                last_write_error: None,
            }),
        })
    }

    /// Creates an [`AuditSink`] backed by an already-opened [`File`] handle
    /// (useful for deterministic write-error testing).
    #[must_use]
    pub fn with_file(capacity: usize, file: File) -> Self {
        let cap = capacity.max(1);
        Self {
            seq: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            inner: Mutex::new(SinkInner {
                ring: VecDeque::with_capacity(cap.min(1024)),
                capacity: cap,
                file: Some(file),
                last_write_error: None,
            }),
        }
    }

    /// Total audit events recorded since server start.
    #[must_use]
    pub fn total_events(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Total audit-log file write failures observed (never silently discarded).
    #[must_use]
    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Acquire)
    }

    /// Most recent audit-log file write error, if any.
    #[must_use]
    pub fn last_write_error(&self) -> Option<String> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.last_write_error.clone()
    }

    /// Records one completed API / non-resource request and updates `rk-metrics`
    /// with the real HTTP status code and real request latency.
    pub fn record_completion(&self, item: AuditCompletion) {
        let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let duration_us = u64::try_from(item.duration.as_micros()).unwrap_or(u64::MAX);

        let scope = if !item.resource_request {
            RequestScope::Cluster
        } else if !item.name.is_empty() {
            RequestScope::Resource
        } else if !item.namespace.is_empty() {
            RequestScope::Namespace
        } else {
            RequestScope::Cluster
        };
        let labels = ApiRequestLabels::new(
            map_verb(&item.verb),
            &item.api_group,
            if item.resource_request { "v1" } else { "" },
            &item.resource,
            scope,
        )
        .with_subresource(&item.subresource);
        rk_metrics::global().apiserver().record_request(
            labels,
            HttpCode::from_u16(item.status_code),
            item.duration,
        );

        let rec = AuditRecord {
            seq,
            timestamp_unix_ms,
            username: item.username,
            groups: item.groups,
            verb: item.verb,
            resource_request: item.resource_request,
            api_group: item.api_group,
            resource: item.resource,
            subresource: item.subresource,
            namespace: item.namespace,
            name: item.name,
            path: item.path,
            decision: item.decision,
            status_code: item.status_code,
            duration_us,
            reason: item.reason,
            access_review: item.access_review,
            annotations: item.annotations,
        };

        let mut write_err_msg: Option<String> = None;
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(f) = guard.file.as_mut() {
                let line = rec.to_json_line();
                if let Err(e) = writeln!(f, "{line}").and_then(|()| f.flush()) {
                    let count = self.write_errors.fetch_add(1, Ordering::AcqRel) + 1;
                    let msg = format!("audit log write failed (#{count}): {e}");
                    guard.last_write_error = Some(msg.clone());
                    if count == 1 || count.is_power_of_two() {
                        write_err_msg = Some(msg);
                    }
                }
            }
            if guard.ring.len() >= guard.capacity {
                guard.ring.pop_front();
            }
            guard.ring.push_back(rec);
        }
        if let Some(msg) = write_err_msg {
            let mut stderr = io::stderr().lock();
            let _ignored = writeln!(stderr, "warning: {msg}");
        }
    }

    /// Records a standalone authorization evaluation (used when
    /// [`AuditingAuthorizer`] is invoked outside a tracked HTTPS/Loopback scope).
    pub fn record_authz(&self, attrs: &AuthzAttributes<'_>, decision: &Decision) {
        let (dec, status_code, reason) = match decision {
            Decision::Allow => (AuditDecision::Allow, 200, String::new()),
            Decision::Deny(why) => (AuditDecision::Deny, 403, why.clone()),
        };
        self.record_completion(AuditCompletion {
            username: attrs.identity.username.clone(),
            groups: attrs.identity.groups.clone(),
            verb: attrs.verb.to_owned(),
            resource_request: attrs.resource_request,
            api_group: attrs.api_group.to_owned(),
            resource: attrs.resource.to_owned(),
            subresource: attrs.subresource.to_owned(),
            namespace: attrs.namespace.to_owned(),
            name: attrs.name.to_owned(),
            path: attrs.path.to_owned(),
            decision: dec,
            status_code,
            duration: Duration::ZERO,
            reason,
            access_review: None,
            annotations: BTreeMap::new(),
        });
    }

    /// Returns a cloned snapshot of all records currently in the ring buffer.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditRecord> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ring.iter().cloned().collect()
    }

    /// Returns `true` if any recorded event matches `pred`.
    #[must_use]
    pub fn any(&self, pred: impl Fn(&AuditRecord) -> bool) -> bool {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ring.iter().any(pred)
    }
}

/// [`Authorizer`] decorator that captures authorization decisions into the
/// active HTTPS / `Loopback` request audit scope (or records directly into
/// [`AuditSink`] when called outside a tracked scope).
pub struct AuditingAuthorizer<A> {
    inner: A,
    sink: Arc<AuditSink>,
}

impl<A> core::fmt::Debug for AuditingAuthorizer<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditingAuthorizer")
            .field("sink", &self.sink)
            .finish_non_exhaustive()
    }
}

impl<A> AuditingAuthorizer<A> {
    /// Wraps `inner` with structured auditing into `sink`.
    #[must_use]
    pub fn new(inner: A, sink: Arc<AuditSink>) -> Self {
        Self { inner, sink }
    }
}

fn map_verb(verb: &str) -> ApiVerb {
    match verb {
        "list" => ApiVerb::List,
        "watch" => ApiVerb::Watch,
        "create" => ApiVerb::Create,
        "update" => ApiVerb::Update,
        "patch" => ApiVerb::Patch,
        "delete" => ApiVerb::Delete,
        "deletecollection" => ApiVerb::DeleteCollection,
        _ => ApiVerb::Get,
    }
}

impl<A: Authorizer> Authorizer for AuditingAuthorizer<A> {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
        let decision = self.inner.authorize(attrs);
        if !capture_authz_if_scoped(attrs, &decision) {
            self.sink.record_authz(attrs, &decision);
        }
        decision
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> rk_authz::AuthorizerResult {
        let result = self.inner.explain_authz(attrs);
        capture_access_review_if_scoped(attrs, result.decision == rk_authz::Decision::Allow);
        result
    }

    fn rules_for(&self, identity: &Identity, namespace: &str) -> rk_authz::RuleResolution {
        self.inner.rules_for(identity, namespace)
    }
}

/// Audited in-process `Loopback` [`RkClient`] wrapping `LoopbackClient<S>`.
///
/// Records ONE complete [`AuditRecord`] and `rk-metrics` observation per
/// Loopback call with the real HTTP status code (including admission `400`/`403`/
/// `404`/`422`), actual latency, and separate authorization decision vs outcome.
pub struct AuditingLoopback<S: KvStore = RaftStore> {
    inner: LoopbackClient<S>,
    sink: Arc<AuditSink>,
}

impl<S: KvStore> Clone for AuditingLoopback<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            sink: Arc::clone(&self.sink),
        }
    }
}

impl<S: KvStore> core::fmt::Debug for AuditingLoopback<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditingLoopback")
            .field("inner", &self.inner)
            .field("sink", &self.sink)
            .finish()
    }
}

impl<S: KvStore> AuditingLoopback<S> {
    /// Creates an audited loopback client wrapping `inner` and reporting to `sink`.
    #[must_use]
    pub fn new(inner: LoopbackClient<S>, sink: Arc<AuditSink>) -> Self {
        Self { inner, sink }
    }

    /// Underlying unwrapped [`LoopbackClient`].
    #[must_use]
    pub fn inner(&self) -> &LoopbackClient<S> {
        &self.inner
    }

    /// Returns a clone of this loopback client negotiating `format` (e.g.
    /// [`ContentFormat::Json`] for controllers that read JSON-only CRD
    /// subresources such as `/scale`).
    #[must_use]
    pub fn with_format(&self, format: ContentFormat) -> Self {
        Self {
            inner: self.inner.clone().with_format(format),
            sink: Arc::clone(&self.sink),
        }
    }

    /// Audit sink wired to `--audit-log` and the in-memory audit ring.
    #[must_use]
    pub fn sink(&self) -> &Arc<AuditSink> {
        &self.sink
    }

    async fn authorize_cluster_rbac_delete(
        &self,
        ctx: &RequestContext,
        identity: &Identity,
        target: &ObjectRef,
        path: &str,
        started: Instant,
    ) -> Result<CapturedAudit, ServerError> {
        let (authz, captured) = Box::pin(scope_audit_capture(
            self.inner
                .pipeline()
                .authorize_request(Method::Delete, path, identity),
        ))
        .await;
        if let Err(e) = authz {
            let code = u16::try_from(e.status().code).unwrap_or(403);
            self.record_rest_completion(
                ctx,
                "delete",
                &target.gvr.group,
                &target.gvr.resource,
                "",
                "",
                &target.name,
                code,
                e.to_string(),
                started.elapsed(),
                captured,
            );
            return Err(err_bootstrap(format!(
                "authorize delete {}/{}: {e}",
                target.gvr.resource, target.name
            )));
        }
        Ok(captured)
    }

    /// Atomically deletes a cluster-scoped RBAC `(ClusterRole, ClusterRoleBinding)`
    /// pair in ONE [`BatchTxnRequest`] guarded by `ExpectRev::Exact`
    /// on both observed revisions, while running the same authorization capture
    /// and [`Self::record_rest_completion`] audit path as [`RkClient::delete`]
    /// for BOTH resources.
    ///
    /// * Authorizes both `delete` requests through the pipeline's authorizer
    ///   inside [`scope_audit_capture`] before touching the store; on denial,
    ///   records the denied `403` audit event and returns `Err`.
    /// * On `StoreError::Conflict`, zero mutations apply and NO false `"delete"`
    ///   audit entry is emitted (`Ok(None)`).
    /// * On commit, emits attributed `200` `delete` audit records for both
    ///   `clusterroles/<name>` and `clusterrolebindings/<name>` via
    ///   [`Self::record_rest_completion`] and returns `Ok(Some(commit_rev))`.
    ///
    /// # Errors
    /// [`ServerError`] on authorization denial, path error, or storage failure.
    pub(crate) async fn atomic_delete_cluster_rbac_pair(
        &self,
        ctx: &RequestContext,
        store: &S,
        name: &str,
        role_rev: Revision,
        binding_rev: Revision,
    ) -> Result<Option<Revision>, ServerError> {
        let started = Instant::now();
        let role_target = ObjectRef::new(
            rk_client_api::GroupVersionResource::new(
                "rbac.authorization.k8s.io",
                "v1",
                "clusterroles",
            ),
            NamespaceScope::Cluster,
            name,
        );
        let binding_target = ObjectRef::new(
            rk_client_api::GroupVersionResource::new(
                "rbac.authorization.k8s.io",
                "v1",
                "clusterrolebindings",
            ),
            NamespaceScope::Cluster,
            name,
        );
        let role_path = role_target
            .api_path()
            .map_err(|e| err_bootstrap(format!("build ClusterRole/{name} path: {e}")))?;
        let binding_path = binding_target
            .api_path()
            .map_err(|e| err_bootstrap(format!("build ClusterRoleBinding/{name} path: {e}")))?;

        let impersonated: Identity;
        let identity = match ctx.impersonate.as_ref() {
            None => &ctx.identity,
            Some(target_id) => {
                let req = ImpersonationRequest::from_identity(target_id);
                impersonated = self
                    .inner
                    .pipeline()
                    .impersonate_fresh(&ctx.identity, &req)
                    .await
                    .map_err(|e| err_bootstrap(format!("impersonate for delete {name}: {e}")))?;
                &impersonated
            }
        };

        let role_captured = self
            .authorize_cluster_rbac_delete(ctx, identity, &role_target, &role_path, started)
            .await?;
        let binding_captured = self
            .authorize_cluster_rbac_delete(ctx, identity, &binding_target, &binding_path, started)
            .await?;

        let Some(commit_rev) =
            atomic_delete_cluster_rbac_pair_in_store(store, name, role_rev, binding_rev).await?
        else {
            return Ok(None);
        };
        let duration = started.elapsed();

        let fallback_capture = |resource: &str, path: &str| CapturedAuthz {
            username: identity.username.clone(),
            groups: identity.groups.clone(),
            verb: "delete".to_owned(),
            resource_request: true,
            api_group: "rbac.authorization.k8s.io".to_owned(),
            resource: resource.to_owned(),
            subresource: String::new(),
            namespace: String::new(),
            name: name.to_owned(),
            path: path.to_owned(),
            decision: AuditDecision::Allow,
            reason: String::new(),
            access_review: None,
        };
        for (target, path, mut captured) in [
            (&role_target, &role_path, role_captured),
            (&binding_target, &binding_path, binding_captured),
        ] {
            if captured.authz.is_none() {
                captured.authz = Some(fallback_capture(&target.gvr.resource, path.as_str()));
            }
            self.record_rest_completion(
                ctx,
                "delete",
                &target.gvr.group,
                &target.gvr.resource,
                "",
                "",
                name,
                200,
                String::new(),
                duration,
                captured,
            );
        }
        Ok(Some(commit_rev))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_audited<T, F>(
        &self,
        ctx: &RequestContext,
        verb: &str,
        api_group: &str,
        resource: &str,
        subresource: &str,
        namespace: &str,
        name: &str,
        ok_code: u16,
        fut: F,
    ) -> Result<T, ClientError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        let started = Instant::now();
        let (res, captured) = Box::pin(scope_audit_capture(Box::pin(fut))).await;
        let duration = started.elapsed();

        let (status_code, err_reason) = match &res {
            Ok(_) => (ok_code, String::new()),
            Err(e) => (
                e.status_code()
                    .and_then(|c| u16::try_from(c).ok())
                    .unwrap_or(500),
                e.to_string(),
            ),
        };

        let completion = match captured.authz {
            Some(c) => {
                let reason = if !c.reason.is_empty() {
                    c.reason
                } else {
                    err_reason
                };
                AuditCompletion {
                    username: c.username,
                    groups: c.groups,
                    verb: c.verb,
                    resource_request: c.resource_request,
                    api_group: c.api_group,
                    resource: c.resource,
                    subresource: c.subresource,
                    namespace: c.namespace,
                    name: c.name,
                    path: c.path,
                    decision: c.decision,
                    status_code,
                    duration,
                    reason,
                    access_review: c.access_review,
                    annotations: captured.annotations,
                }
            }
            None => {
                let id = ctx.impersonate.as_ref().unwrap_or(&ctx.identity);
                AuditCompletion {
                    username: id.username.clone(),
                    groups: id.groups.clone(),
                    verb: verb.to_owned(),
                    resource_request: true,
                    api_group: api_group.to_owned(),
                    resource: resource.to_owned(),
                    subresource: subresource.to_owned(),
                    namespace: namespace.to_owned(),
                    name: name.to_owned(),
                    path: String::new(),
                    decision: AuditDecision::NotEvaluated,
                    status_code,
                    duration,
                    reason: err_reason,
                    access_review: None,
                    annotations: captured.annotations,
                }
            }
        };
        self.sink.record_completion(completion);
        res
    }

    fn wire_format(&self) -> WireFormat {
        if self.inner.preferred_format() == ContentFormat::Json {
            WireFormat::Json
        } else {
            WireFormat::Protobuf
        }
    }

    fn status_error(&self, r: &RestResponse) -> ClientError {
        let fmt = if r.content_type.starts_with("application/json") {
            WireFormat::Json
        } else {
            self.wire_format()
        };
        let mut warnings = Vec::new();
        match rk_wire::decode::<Status>(
            &r.body,
            fmt,
            &rk_wire::DecodeOptions::default(),
            &mut warnings,
        ) {
            Ok(s) => ClientError::from_status(s),
            Err(e) => ClientError::codec(format!("undecodable error status ({}): {e}", r.code)),
        }
    }

    fn format_for(&self, content_type: &str) -> ContentFormat {
        if content_type.starts_with("application/json") {
            ContentFormat::Json
        } else if content_type.starts_with("application/vnd.kubernetes.protobuf") {
            ContentFormat::Protobuf
        } else {
            self.inner.preferred_format()
        }
    }

    async fn call_pipeline(
        &self,
        ctx: &RequestContext,
        method: Method,
        target: &str,
        body: &[u8],
        content_type: &str,
    ) -> RestReply {
        let accept = match self.inner.preferred_format() {
            ContentFormat::Protobuf => {
                "application/vnd.kubernetes.protobuf, application/json;q=0.9"
            }
            ContentFormat::Cbor => "application/cbor, application/json;q=0.9",
            ContentFormat::Json => "application/json",
        };
        let pipeline = self.inner.pipeline();
        let impersonated: Identity;
        let identity = match ctx.impersonate.as_ref() {
            None => &ctx.identity,
            Some(target_id) => {
                let req = ImpersonationRequest::from_identity(target_id);
                match pipeline.impersonate_fresh(&ctx.identity, &req).await {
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
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        };
        pipeline.handle(&req).await
    }

    #[allow(clippy::too_many_arguments)]
    fn record_rest_completion(
        &self,
        ctx: &RequestContext,
        verb: &str,
        api_group: &str,
        resource: &str,
        subresource: &str,
        namespace: &str,
        name: &str,
        status_code: u16,
        err_reason: String,
        duration: Duration,
        captured: CapturedAudit,
    ) {
        let completion = match captured.authz {
            Some(c) => {
                let reason = if !c.reason.is_empty() {
                    c.reason
                } else {
                    err_reason
                };
                AuditCompletion {
                    username: c.username,
                    groups: c.groups,
                    verb: c.verb,
                    resource_request: c.resource_request,
                    api_group: c.api_group,
                    resource: c.resource,
                    subresource: c.subresource,
                    namespace: c.namespace,
                    name: c.name,
                    path: c.path,
                    decision: c.decision,
                    status_code,
                    duration,
                    reason,
                    access_review: c.access_review,
                    annotations: captured.annotations,
                }
            }
            None => {
                let id = ctx.impersonate.as_ref().unwrap_or(&ctx.identity);
                AuditCompletion {
                    username: id.username.clone(),
                    groups: id.groups.clone(),
                    verb: verb.to_owned(),
                    resource_request: true,
                    api_group: api_group.to_owned(),
                    resource: resource.to_owned(),
                    subresource: subresource.to_owned(),
                    namespace: namespace.to_owned(),
                    name: name.to_owned(),
                    path: String::new(),
                    decision: AuditDecision::NotEvaluated,
                    status_code,
                    duration,
                    reason: err_reason,
                    access_review: None,
                    annotations: captured.annotations,
                }
            }
        };
        self.sink.record_completion(completion);
    }
}

/// Atomically deletes BOTH `/registry/clusterroles/<name>` and
/// `/registry/clusterrolebindings/<name>` in ONE single Raft MVCC
/// [`BatchTxnRequest`] guarded by `ExpectRev::Exact` on both observed
/// revisions. Returns `Ok(Some(commit_rev))` on commit, or `Ok(None)` on
/// `StoreError::Conflict` (with zero mutations applied to either key).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub(crate) async fn atomic_delete_cluster_rbac_pair_in_store<S: KvStore>(
    store: &S,
    name: &str,
    role_rev: Revision,
    binding_rev: Revision,
) -> Result<Option<Revision>, ServerError> {
    let mut role_key = Vec::with_capacity(PREFIX_CLUSTERROLES.len() + name.len());
    role_key.extend_from_slice(PREFIX_CLUSTERROLES);
    role_key.extend_from_slice(name.as_bytes());
    let mut binding_key = Vec::with_capacity(PREFIX_CLUSTERROLEBINDINGS.len() + name.len());
    binding_key.extend_from_slice(PREFIX_CLUSTERROLEBINDINGS);
    binding_key.extend_from_slice(name.as_bytes());

    let ops = vec![
        BatchOp::delete(role_key).with_expect(ExpectRev::Exact(role_rev)),
        BatchOp::delete(binding_key).with_expect(ExpectRev::Exact(binding_rev)),
    ];
    match store.batch_txn(BatchTxnRequest::new(ops)).await {
        Ok(resp) => Ok(Some(resp.rev)),
        Err(StoreError::Conflict { .. }) => Ok(None),
        Err(e) => Err(err_bootstrap(format!(
            "atomic delete legacy pair {name}: {e}"
        ))),
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn escape_query(out: &mut String, v: &str) {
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

fn append_query_param(q: &mut String, key: &str, value: &str) {
    if !value.is_empty() {
        q.push(if q.is_empty() { '?' } else { '&' });
        q.push_str(key);
        q.push('=');
        escape_query(q, value);
    }
}

fn build_write_target(
    base: String,
    dry_run: &[String],
    field_manager: &str,
    field_validation: &str,
) -> String {
    let mut q = String::new();
    for v in dry_run {
        append_query_param(&mut q, "dryRun", v);
    }
    append_query_param(&mut q, "fieldManager", field_manager);
    append_query_param(&mut q, "fieldValidation", field_validation);
    let mut out = base;
    out.push_str(&q);
    out
}

fn scope_ns(scope: &NamespaceScope) -> &str {
    match scope {
        NamespaceScope::Cluster => "",
        NamespaceScope::Namespaced(ns) => ns.as_str(),
    }
}

impl<S: KvStore + 'static> RkClient for AuditingLoopback<S>
where
    S::Watch: 'static,
{
    type Watch = LoopbackWatch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<LoopbackWatch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.run_audited(
            ctx,
            "get",
            &target.gvr.group,
            &target.gvr.resource,
            "",
            scope_ns(&target.namespace),
            &target.name,
            200,
            self.inner.get(ctx, target, opts),
        )
        .await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.run_audited(
            ctx,
            "list",
            &collection.gvr.group,
            &collection.gvr.resource,
            "",
            scope_ns(&collection.namespace),
            "",
            200,
            self.inner.list(ctx, collection, opts),
        )
        .await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        Box::pin(self.run_audited(
            ctx,
            "create",
            &collection.gvr.group,
            &collection.gvr.resource,
            "",
            scope_ns(&collection.namespace),
            "",
            201,
            self.inner.create(ctx, collection, body, opts),
        ))
        .await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let started = Instant::now();
        let target_path = match target.api_path() {
            Ok(p) => build_write_target(
                p,
                &opts.dry_run,
                &opts.field_manager,
                &opts.field_validation,
            ),
            Err(e) => {
                let code = e
                    .status_code()
                    .and_then(|c| u16::try_from(c).ok())
                    .unwrap_or(400);
                self.record_rest_completion(
                    ctx,
                    "update",
                    &target.gvr.group,
                    &target.gvr.resource,
                    "",
                    scope_ns(&target.namespace),
                    &target.name,
                    code,
                    e.to_string(),
                    started.elapsed(),
                    CapturedAudit::default(),
                );
                return Err(e);
            }
        };

        let (reply, captured) = Box::pin(scope_audit_capture(Box::pin(self.call_pipeline(
            ctx,
            Method::Put,
            &target_path,
            &body.bytes,
            body.format.content_type(),
        ))))
        .await;
        let duration = started.elapsed();

        let (status_code, err_reason, res) = match reply {
            RestReply::Response(r) if r.code < 300 => (
                r.code,
                String::new(),
                Ok(RawObject {
                    body: EncodedBody::new(self.format_for(r.content_type), r.body),
                    resource_version: r.resource_version,
                }),
            ),
            RestReply::Response(r) => {
                let code = r.code;
                let err = self.status_error(&r);
                let reason = err.to_string();
                (code, reason, Err(err))
            }
            RestReply::List(_) | RestReply::Watch(_) => {
                let err = ClientError::codec("unexpected stream reply");
                let reason = err.to_string();
                (500, reason, Err(err))
            }
        };

        self.record_rest_completion(
            ctx,
            "update",
            &target.gvr.group,
            &target.gvr.resource,
            "",
            scope_ns(&target.namespace),
            &target.name,
            status_code,
            err_reason,
            duration,
            captured,
        );
        res
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        Box::pin(self.run_audited(
            ctx,
            "patch",
            &target.gvr.group,
            &target.gvr.resource,
            "",
            scope_ns(&target.namespace),
            &target.name,
            200,
            self.inner.patch(ctx, target, patch, opts),
        ))
        .await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let started = Instant::now();
        let target_path = match target.api_path() {
            Ok(p) => p,
            Err(e) => {
                let code = e
                    .status_code()
                    .and_then(|c| u16::try_from(c).ok())
                    .unwrap_or(400);
                self.record_rest_completion(
                    ctx,
                    "delete",
                    &target.gvr.group,
                    &target.gvr.resource,
                    "",
                    scope_ns(&target.namespace),
                    &target.name,
                    code,
                    e.to_string(),
                    started.elapsed(),
                    CapturedAudit::default(),
                );
                return Err(e);
            }
        };
        let mut del_body = Vec::new();
        let _encoded = rk_wire::encode_json(opts, &mut del_body);

        let (reply, captured) = Box::pin(scope_audit_capture(Box::pin(self.call_pipeline(
            ctx,
            Method::Delete,
            &target_path,
            &del_body,
            "application/json",
        ))))
        .await;
        let duration = started.elapsed();

        let (status_code, err_reason, res) = match reply {
            RestReply::Response(r) if r.code < 300 && r.is_status => {
                let code = r.code;
                let b = EncodedBody::new(self.format_for(r.content_type), r.body);
                match b.decode_status() {
                    Ok(s) => (code, String::new(), Ok(DeleteResult::Status(Box::new(s)))),
                    Err(e) => {
                        let reason = e.to_string();
                        (code, reason, Err(e))
                    }
                }
            }
            RestReply::Response(r) if r.code < 300 => (
                r.code,
                String::new(),
                Ok(DeleteResult::Object(RawObject {
                    body: EncodedBody::new(self.format_for(r.content_type), r.body),
                    resource_version: r.resource_version,
                })),
            ),
            RestReply::Response(r) => {
                let code = r.code;
                let err = self.status_error(&r);
                let reason = err.to_string();
                (code, reason, Err(err))
            }
            RestReply::List(_) | RestReply::Watch(_) => {
                let err = ClientError::codec("unexpected stream reply");
                let reason = err.to_string();
                (500, reason, Err(err))
            }
        };

        self.record_rest_completion(
            ctx,
            "delete",
            &target.gvr.group,
            &target.gvr.resource,
            "",
            scope_ns(&target.namespace),
            &target.name,
            status_code,
            err_reason,
            duration,
            captured,
        );
        res
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.run_audited(
            ctx,
            "deletecollection",
            &collection.gvr.group,
            &collection.gvr.resource,
            "",
            scope_ns(&collection.namespace),
            "",
            200,
            self.inner.delete_collection(ctx, collection, opts),
        )
        .await
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.run_audited(
            ctx,
            "watch",
            &collection.gvr.group,
            &collection.gvr.resource,
            "",
            scope_ns(&collection.namespace),
            "",
            200,
            self.inner.watch(ctx, collection, opts),
        )
        .await
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.run_audited(
            ctx,
            "get",
            &target.gvr.group,
            &target.gvr.resource,
            subresource.as_str(),
            scope_ns(&target.namespace),
            &target.name,
            200,
            self.inner.get_subresource(ctx, target, subresource, opts),
        )
        .await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        Box::pin(
            self.run_audited(
                ctx,
                "update",
                &target.gvr.group,
                &target.gvr.resource,
                subresource.as_str(),
                scope_ns(&target.namespace),
                &target.name,
                200,
                self.inner
                    .update_subresource(ctx, target, subresource, body, opts),
            ),
        )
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
        Box::pin(
            self.run_audited(
                ctx,
                "patch",
                &target.gvr.group,
                &target.gvr.resource,
                subresource.as_str(),
                scope_ns(&target.namespace),
                &target.name,
                200,
                self.inner
                    .patch_subresource(ctx, target, subresource, patch, opts),
            ),
        )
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
        Box::pin(
            self.run_audited(
                ctx,
                "create",
                &target.gvr.group,
                &target.gvr.resource,
                subresource.as_str(),
                scope_ns(&target.namespace),
                &target.name,
                201,
                self.inner
                    .create_subresource(ctx, target, subresource, body, opts),
            ),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKEND: &str = "system:serviceaccount:kube-system:metrics-server";
    const FORWARDED: &str = "system:serviceaccount:gate:metrics-scoped";

    /// Allows the delegating backend to create reviews, and the forwarded
    /// identity to list `pods.metrics.k8s.io` in `kube-system` only.
    struct DelegatedRbac;

    impl Authorizer for DelegatedRbac {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            let backend_review = a.identity.username == BACKEND
                && a.verb == "create"
                && a.api_group == "authorization.k8s.io";
            let scoped_read = a.identity.username == FORWARDED
                && a.api_group == "metrics.k8s.io"
                && a.resource == "pods"
                && a.namespace == "kube-system";
            if backend_review || scoped_read {
                Decision::Allow
            } else {
                Decision::Deny("no rule".to_owned())
            }
        }
    }

    fn attrs<'a>(
        identity: &'a Identity,
        verb: &'a str,
        api_group: &'a str,
        resource: &'a str,
        namespace: &'a str,
    ) -> AuthzAttributes<'a> {
        AuthzAttributes {
            identity,
            verb,
            resource_request: true,
            api_group,
            resource,
            subresource: "",
            namespace,
            name: "",
            path: "",
        }
    }

    fn completion(c: CapturedAuthz, status_code: u16) -> AuditCompletion {
        AuditCompletion {
            username: c.username,
            groups: c.groups,
            verb: c.verb,
            resource_request: c.resource_request,
            api_group: c.api_group,
            resource: c.resource,
            subresource: c.subresource,
            namespace: c.namespace,
            name: c.name,
            path: c.path,
            decision: c.decision,
            status_code,
            duration: Duration::ZERO,
            reason: c.reason,
            access_review: c.access_review,
            annotations: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn delegated_review_records_reviewed_subject_and_verdict() {
        let sink = Arc::new(AuditSink::new(8, None).expect("sink"));
        let authz = AuditingAuthorizer::new(DelegatedRbac, Arc::clone(&sink));
        let backend = Identity::new(BACKEND);
        let mut forwarded = Identity::new(FORWARDED);
        forwarded.groups = vec!["system:authenticated".to_owned()];
        let ((), captured) = scope_audit_capture(async {
            let outer = attrs(
                &backend,
                "create",
                "authorization.k8s.io",
                "subjectaccessreviews",
                "",
            );
            assert_eq!(authz.authorize(&outer), Decision::Allow);
            let reviewed = attrs(&forwarded, "list", "metrics.k8s.io", "pods", "kube-system");
            assert!(authz.explain_authz(&reviewed).decision == rk_authz::Decision::Allow);
            // Only the first evaluation is recorded; a later one never overwrites it.
            let other = attrs(&backend, "list", "metrics.k8s.io", "nodes", "");
            assert!(authz.explain_authz(&other).decision != rk_authz::Decision::Allow);
        })
        .await;
        let captured = captured.authz.expect("captured");
        let review = captured.access_review.clone().expect("access review");
        assert_eq!(review.user, FORWARDED);
        assert_eq!(review.groups, vec!["system:authenticated".to_owned()]);
        assert_eq!(
            (
                review.verb.as_str(),
                review.api_group.as_str(),
                review.resource.as_str(),
                review.namespace.as_str()
            ),
            ("list", "metrics.k8s.io", "pods", "kube-system")
        );
        assert!(review.allowed);
        assert_eq!(captured.username, BACKEND);

        sink.record_completion(completion(captured, 201));
        let line = sink.snapshot().first().expect("record").to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).expect("json");
        assert_eq!(v["user"]["username"], BACKEND);
        assert_eq!(v["resource"], "subjectaccessreviews");
        assert_eq!(v["statusCode"], 201);
        assert_eq!(v["accessReview"]["user"], FORWARDED);
        assert_eq!(v["accessReview"]["resource"], "pods");
        assert_eq!(v["accessReview"]["namespace"], "kube-system");
        assert_eq!(v["accessReview"]["verb"], "list");
        assert_eq!(v["accessReview"]["allowed"], true);
    }

    #[tokio::test]
    async fn denied_review_and_non_review_requests() {
        let sink = Arc::new(AuditSink::new(8, None).expect("sink"));
        let authz = AuditingAuthorizer::new(DelegatedRbac, Arc::clone(&sink));
        let backend = Identity::new(BACKEND);
        let forwarded = Identity::new(FORWARDED);

        // A denied review records `allowed: false`.
        let ((), captured) = scope_audit_capture(async {
            let outer = attrs(
                &backend,
                "create",
                "authorization.k8s.io",
                "subjectaccessreviews",
                "",
            );
            assert_eq!(authz.authorize(&outer), Decision::Allow);
            let reviewed = attrs(&forwarded, "list", "metrics.k8s.io", "nodes", "");
            assert!(authz.explain_authz(&reviewed).decision != rk_authz::Decision::Allow);
        })
        .await;
        let review = captured
            .authz
            .expect("captured")
            .access_review
            .expect("access review");
        assert_eq!((review.user.as_str(), review.allowed), (FORWARDED, false));

        // A non-review request never carries an access review, and its JSON
        // line has no `accessReview` key.
        let ((), captured) = scope_audit_capture(async {
            let outer = attrs(&forwarded, "list", "metrics.k8s.io", "pods", "kube-system");
            assert_eq!(authz.authorize(&outer), Decision::Allow);
            let _result = authz.explain_authz(&outer);
        })
        .await;
        let captured = captured.authz.expect("captured");
        assert!(captured.access_review.is_none());
        sink.record_completion(completion(captured, 200));
        let line = sink.snapshot().first().expect("record").to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).expect("json");
        assert!(v.get("accessReview").is_none());

        // A review create that authorization denied records no subject.
        let denied_caller = Identity::new("system:serviceaccount:gate:metrics-denied");
        let ((), captured) = scope_audit_capture(async {
            let outer = attrs(
                &denied_caller,
                "create",
                "authorization.k8s.io",
                "subjectaccessreviews",
                "",
            );
            assert!(authz.authorize(&outer) != Decision::Allow);
            let _result = authz.explain_authz(&attrs(
                &forwarded,
                "list",
                "metrics.k8s.io",
                "pods",
                "kube-system",
            ));
        })
        .await;
        assert!(captured.authz.expect("captured").access_review.is_none());
    }
}
