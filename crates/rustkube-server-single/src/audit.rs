//! In-process structured audit sink recording every API request (HTTPS and
//! `Loopback`), including caller identity, verb, resource, and authz decision.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_apiserver::{Authorizer, AuthzAttributes, Decision};
use rk_metrics::{ApiRequestLabels, ApiVerb, HttpCode, RequestScope};

use crate::error::{ServerError, err_io};

/// Authorization outcome captured in an [`AuditRecord`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AuditDecision {
    /// Request was authorized.
    Allow = 0,
    /// Request was denied (`403 Forbidden`).
    Deny = 1,
}

const _: () = assert!(core::mem::size_of::<AuditDecision>() == 1);

impl AuditDecision {
    /// Lowercase label used in JSON-lines audit output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// One structured audit record captured for an API or non-resource request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    /// Monotonic sequence number (`1..`).
    pub seq: u64,
    /// Unix timestamp in milliseconds when the request was evaluated.
    pub timestamp_unix_ms: u64,
    /// Authenticated caller username (e.g. `system:kube-scheduler`,
    /// `system:node:<node-name>`, `system:apiserver`, `kubernetes-admin`).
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
    /// Authorization decision.
    pub decision: AuditDecision,
    /// Optional denial / decision reason.
    pub reason: String,
}

impl AuditRecord {
    /// Encodes this record as one compact JSON line (no trailing newline).
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let v = serde_json::json!({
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
            "reason": self.reason,
        });
        v.to_string()
    }
}

struct SinkInner {
    ring: VecDeque<AuditRecord>,
    capacity: usize,
    file: Option<File>,
}

/// Thread-safe bounded in-memory audit ring with optional JSON-lines file sink.
pub struct AuditSink {
    seq: AtomicU64,
    inner: Mutex<SinkInner>,
}

impl core::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditSink")
            .field("total_events", &self.total_events())
            .finish_non_exhaustive()
    }
}

impl AuditSink {
    /// Creates an in-memory audit sink retaining the most recent `capacity`
    /// events, optionally also appending JSON lines to `log_path`.
    ///
    /// # Errors
    /// [`ServerError`] if `log_path` cannot be opened for append.
    pub fn new(capacity: usize, log_path: Option<&Path>) -> Result<Self, ServerError> {
        let cap = capacity.max(1);
        let file = match log_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            err_io(format!(
                                "create audit log parent dir {}: {e}",
                                parent.display()
                            ))
                        })?;
                    }
                }
                let f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| err_io(format!("open audit log {}: {e}", path.display())))?;
                Some(f)
            }
            None => None,
        };
        Ok(Self {
            seq: AtomicU64::new(0),
            inner: Mutex::new(SinkInner {
                ring: VecDeque::with_capacity(cap.min(1024)),
                capacity: cap,
                file,
            }),
        })
    }

    /// Total audit events recorded since server start.
    #[must_use]
    pub fn total_events(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Records one authorization evaluation from [`AuthzAttributes`] and its
    /// [`Decision`].
    pub fn record_authz(&self, attrs: &AuthzAttributes<'_>, decision: &Decision) {
        let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let (dec, reason) = match decision {
            Decision::Allow => (AuditDecision::Allow, String::new()),
            Decision::Deny(why) => (AuditDecision::Deny, why.clone()),
        };
        let rec = AuditRecord {
            seq,
            timestamp_unix_ms,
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
        };
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = guard.file.as_mut() {
            let line = rec.to_json_line();
            let _ignored = writeln!(f, "{line}");
        }
        if guard.ring.len() >= guard.capacity {
            guard.ring.pop_front();
        }
        guard.ring.push_back(rec);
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

/// [`Authorizer`] decorator that records every authorization check (both HTTPS
/// and `Loopback`) into [`AuditSink`] and bumps `rk-metrics` apiserver counters.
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
        self.sink.record_authz(attrs, &decision);
        let scope = if !attrs.resource_request {
            RequestScope::Cluster
        } else if !attrs.name.is_empty() {
            RequestScope::Resource
        } else if !attrs.namespace.is_empty() {
            RequestScope::Namespace
        } else {
            RequestScope::Cluster
        };
        let code = match decision {
            Decision::Allow => HttpCode::Ok,
            Decision::Deny(_) => HttpCode::Forbidden,
        };
        let labels = ApiRequestLabels::new(
            map_verb(attrs.verb),
            attrs.api_group,
            if attrs.resource_request { "v1" } else { "" },
            attrs.resource,
            scope,
        )
        .with_subresource(attrs.subresource);
        rk_metrics::global()
            .apiserver()
            .record_request(labels, code, std::time::Duration::ZERO);
        decision
    }
}
