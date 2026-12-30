//! In-process structured audit sink recording ONE complete request-outcome
//! event per API request (HTTPS and `Loopback`), including caller identity,
//! verb, resource, authorization decision, real HTTP status code, and elapsed
//! duration, plus `rk-metrics` apiserver counters and file-write failure tracking.

use core::future::Future;
use std::borrow::Cow;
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
    RestReply, RestRequest, RestResponse, StorageFence, with_storage_fence,
};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, Identity,
    ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
    watch_typed_mapped,
};
use rk_controller_runtime::LeaseTerm;
use rk_metrics::{ApiRequestLabels, ApiVerb, HttpCode, RequestScope};
use rk_raft_store::RaftStore;
use rk_store_api::KvStore;
use rk_wire::{Method, WireFormat};

use crate::error::{ServerError, err_io};
use crate::lease_fence::LeaseFence;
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

/// Interns well-known Kubernetes/HTTP verbs to static slices so neither
/// disabled-audit metrics capture nor the `--audit-ring` allocates per request.
fn intern_verb(s: &str) -> Cow<'static, str> {
    match s {
        "" => Cow::Borrowed(""),
        "get" => Cow::Borrowed("get"),
        "list" => Cow::Borrowed("list"),
        "watch" => Cow::Borrowed("watch"),
        "create" => Cow::Borrowed("create"),
        "update" => Cow::Borrowed("update"),
        "patch" => Cow::Borrowed("patch"),
        "delete" => Cow::Borrowed("delete"),
        "deletecollection" => Cow::Borrowed("deletecollection"),
        "head" => Cow::Borrowed("head"),
        "options" => Cow::Borrowed("options"),
        "post" => Cow::Borrowed("post"),
        "put" => Cow::Borrowed("put"),
        "proxy" => Cow::Borrowed("proxy"),
        "impersonate" => Cow::Borrowed("impersonate"),
        "impersonate:user-info" => Cow::Borrowed("impersonate:user-info"),
        "impersonate:serviceaccount" => Cow::Borrowed("impersonate:serviceaccount"),
        "impersonate:arbitrary-node" => Cow::Borrowed("impersonate:arbitrary-node"),
        "impersonate:associated-node" => Cow::Borrowed("impersonate:associated-node"),
        "escalate" => Cow::Borrowed("escalate"),
        "bind" => Cow::Borrowed("bind"),
        "approve" => Cow::Borrowed("approve"),
        "sign" => Cow::Borrowed("sign"),
        other => Cow::Owned(other.to_owned()),
    }
}

fn intern_api_group(s: &str) -> Cow<'static, str> {
    match s {
        "" => Cow::Borrowed(""),
        "apps" => Cow::Borrowed("apps"),
        "batch" => Cow::Borrowed("batch"),
        "autoscaling" => Cow::Borrowed("autoscaling"),
        "policy" => Cow::Borrowed("policy"),
        "networking.k8s.io" => Cow::Borrowed("networking.k8s.io"),
        "discovery.k8s.io" => Cow::Borrowed("discovery.k8s.io"),
        "rbac.authorization.k8s.io" => Cow::Borrowed("rbac.authorization.k8s.io"),
        "coordination.k8s.io" => Cow::Borrowed("coordination.k8s.io"),
        "storage.k8s.io" => Cow::Borrowed("storage.k8s.io"),
        "resource.k8s.io" => Cow::Borrowed("resource.k8s.io"),
        "admissionregistration.k8s.io" => Cow::Borrowed("admissionregistration.k8s.io"),
        "apiextensions.k8s.io" => Cow::Borrowed("apiextensions.k8s.io"),
        "apiregistration.k8s.io" => Cow::Borrowed("apiregistration.k8s.io"),
        "authentication.k8s.io" => Cow::Borrowed("authentication.k8s.io"),
        "authorization.k8s.io" => Cow::Borrowed("authorization.k8s.io"),
        "certificates.k8s.io" => Cow::Borrowed("certificates.k8s.io"),
        "events.k8s.io" => Cow::Borrowed("events.k8s.io"),
        "flowcontrol.apiserver.k8s.io" => Cow::Borrowed("flowcontrol.apiserver.k8s.io"),
        "metrics.k8s.io" => Cow::Borrowed("metrics.k8s.io"),
        "node.k8s.io" => Cow::Borrowed("node.k8s.io"),
        "scheduling.k8s.io" => Cow::Borrowed("scheduling.k8s.io"),
        "storagemigration.k8s.io" => Cow::Borrowed("storagemigration.k8s.io"),
        other => Cow::Owned(other.to_owned()),
    }
}

fn intern_api_version(s: &str) -> Cow<'static, str> {
    match s {
        "" => Cow::Borrowed(""),
        "v1" => Cow::Borrowed("v1"),
        "v1beta1" => Cow::Borrowed("v1beta1"),
        "v1beta2" => Cow::Borrowed("v1beta2"),
        "v1alpha1" => Cow::Borrowed("v1alpha1"),
        "v2" => Cow::Borrowed("v2"),
        other => Cow::Owned(other.to_owned()),
    }
}

fn intern_resource(s: &str) -> Cow<'static, str> {
    match s {
        "" => Cow::Borrowed(""),
        "pods" => Cow::Borrowed("pods"),
        "nodes" => Cow::Borrowed("nodes"),
        "namespaces" => Cow::Borrowed("namespaces"),
        "services" => Cow::Borrowed("services"),
        "endpoints" => Cow::Borrowed("endpoints"),
        "endpointslices" => Cow::Borrowed("endpointslices"),
        "events" => Cow::Borrowed("events"),
        "leases" => Cow::Borrowed("leases"),
        "configmaps" => Cow::Borrowed("configmaps"),
        "secrets" => Cow::Borrowed("secrets"),
        "serviceaccounts" => Cow::Borrowed("serviceaccounts"),
        "persistentvolumes" => Cow::Borrowed("persistentvolumes"),
        "persistentvolumeclaims" => Cow::Borrowed("persistentvolumeclaims"),
        "deployments" => Cow::Borrowed("deployments"),
        "replicasets" => Cow::Borrowed("replicasets"),
        "daemonsets" => Cow::Borrowed("daemonsets"),
        "statefulsets" => Cow::Borrowed("statefulsets"),
        "jobs" => Cow::Borrowed("jobs"),
        "cronjobs" => Cow::Borrowed("cronjobs"),
        "horizontalpodautoscalers" => Cow::Borrowed("horizontalpodautoscalers"),
        "poddisruptionbudgets" => Cow::Borrowed("poddisruptionbudgets"),
        "roles" => Cow::Borrowed("roles"),
        "rolebindings" => Cow::Borrowed("rolebindings"),
        "clusterroles" => Cow::Borrowed("clusterroles"),
        "clusterrolebindings" => Cow::Borrowed("clusterrolebindings"),
        "storageclasses" => Cow::Borrowed("storageclasses"),
        "csinodes" => Cow::Borrowed("csinodes"),
        "csidrivers" => Cow::Borrowed("csidrivers"),
        "volumeattachments" => Cow::Borrowed("volumeattachments"),
        "volumeattributesclasses" => Cow::Borrowed("volumeattributesclasses"),
        "resourceclaims" => Cow::Borrowed("resourceclaims"),
        "resourceclaimtemplates" => Cow::Borrowed("resourceclaimtemplates"),
        "resourceslices" => Cow::Borrowed("resourceslices"),
        "deviceclasses" => Cow::Borrowed("deviceclasses"),
        "devicetaintrules" => Cow::Borrowed("devicetaintrules"),
        "customresourcedefinitions" => Cow::Borrowed("customresourcedefinitions"),
        "apiservices" => Cow::Borrowed("apiservices"),
        "servicecidrs" => Cow::Borrowed("servicecidrs"),
        "ipaddresses" => Cow::Borrowed("ipaddresses"),
        "ingresses" => Cow::Borrowed("ingresses"),
        "ingressclasses" => Cow::Borrowed("ingressclasses"),
        "networkpolicies" => Cow::Borrowed("networkpolicies"),
        "limitranges" => Cow::Borrowed("limitranges"),
        "resourcequotas" => Cow::Borrowed("resourcequotas"),
        "priorityclasses" => Cow::Borrowed("priorityclasses"),
        "runtimeclasses" => Cow::Borrowed("runtimeclasses"),
        "certificatesigningrequests" => Cow::Borrowed("certificatesigningrequests"),
        "validatingwebhookconfigurations" => Cow::Borrowed("validatingwebhookconfigurations"),
        "mutatingwebhookconfigurations" => Cow::Borrowed("mutatingwebhookconfigurations"),
        "validatingadmissionpolicies" => Cow::Borrowed("validatingadmissionpolicies"),
        "validatingadmissionpolicybindings" => Cow::Borrowed("validatingadmissionpolicybindings"),
        "flowschemas" => Cow::Borrowed("flowschemas"),
        "prioritylevelconfigurations" => Cow::Borrowed("prioritylevelconfigurations"),
        "subjectaccessreviews" => Cow::Borrowed("subjectaccessreviews"),
        "localsubjectaccessreviews" => Cow::Borrowed("localsubjectaccessreviews"),
        "selfsubjectaccessreviews" => Cow::Borrowed("selfsubjectaccessreviews"),
        "selfsubjectrulesreviews" => Cow::Borrowed("selfsubjectrulesreviews"),
        "tokenreviews" => Cow::Borrowed("tokenreviews"),
        "controllerrevisions" => Cow::Borrowed("controllerrevisions"),
        "replicationcontrollers" => Cow::Borrowed("replicationcontrollers"),
        "podtemplates" => Cow::Borrowed("podtemplates"),
        "componentstatuses" => Cow::Borrowed("componentstatuses"),
        "storagemigrations" => Cow::Borrowed("storagemigrations"),
        other => Cow::Owned(other.to_owned()),
    }
}

fn intern_subresource(s: &str) -> Cow<'static, str> {
    match s {
        "" => Cow::Borrowed(""),
        "status" => Cow::Borrowed("status"),
        "scale" => Cow::Borrowed("scale"),
        "binding" => Cow::Borrowed("binding"),
        "finalizers" => Cow::Borrowed("finalizers"),
        "token" => Cow::Borrowed("token"),
        "approval" => Cow::Borrowed("approval"),
        "eviction" => Cow::Borrowed("eviction"),
        "log" => Cow::Borrowed("log"),
        "exec" => Cow::Borrowed("exec"),
        "attach" => Cow::Borrowed("attach"),
        "portforward" => Cow::Borrowed("portforward"),
        "proxy" => Cow::Borrowed("proxy"),
        "ephemeralcontainers" => Cow::Borrowed("ephemeralcontainers"),
        "resize" => Cow::Borrowed("resize"),
        other => Cow::Owned(other.to_owned()),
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
    /// Authenticated caller UID (`audit.Event.User.UID`, upstream
    /// `staging/src/k8s.io/apiserver/pkg/audit/request.go:68`).
    pub uid: String,
    /// Authenticated caller groups.
    pub groups: Vec<String>,
    /// Authenticated caller extras (`audit.Event.User.Extra`, upstream
    /// `audit/request.go:63-66`), including ServiceAccount bound-object
    /// attribution (`authentication.kubernetes.io/pod-name`, `pod-uid`,
    /// `node-name`, `node-uid`, `credential-id`).
    pub extra: BTreeMap<String, Vec<String>>,
    /// Kubernetes verb (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, …).
    pub verb: Cow<'static, str>,
    /// `true` for Kubernetes resource requests, `false` for non-resource paths.
    pub resource_request: bool,
    /// API group (`""` for core v1).
    pub api_group: Cow<'static, str>,
    /// API version (`"v1"`, `"v1beta1"`, `""` for non-resource).
    pub api_version: Cow<'static, str>,
    /// Plural resource name (`pods`, `nodes`, `leases`, …).
    pub resource: Cow<'static, str>,
    /// Optional subresource (`status`, `binding`, …).
    pub subresource: Cow<'static, str>,
    /// Namespace (`""` for cluster-scoped or all-namespace requests).
    pub namespace: String,
    /// Object name (`""` for collections).
    pub name: String,
    /// Request URL path.
    pub path: String,
    /// Raw `fieldSelector` forwarded to the authorizer (`""` when absent).
    pub field_selector: String,
    /// Raw `labelSelector` forwarded to the authorizer (`""` when absent).
    pub label_selector: String,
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
    /// Effective impersonated identity (`audit.Event.ImpersonatedUser`,
    /// upstream `staging/src/k8s.io/apiserver/pkg/audit/context.go:135-148`),
    /// `None` when the request was not impersonated. `username` / `groups`
    /// always hold the authenticated caller (`audit.Event.User`).
    pub impersonated_user: Option<Identity>,
    /// KEP-5284 constrained impersonation verb (`"impersonate:user-info"`,
    /// `"impersonate:serviceaccount"`, `"impersonate:arbitrary-node"`,
    /// `"impersonate:associated-node"`, or `""` for non-impersonated / legacy).
    pub impersonation_constraint: Cow<'static, str>,
}

impl AuditRecord {
    /// Encodes this record as one compact JSON line (no trailing newline).
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut user_obj = serde_json::Map::new();
        user_obj.insert(
            "username".to_owned(),
            serde_json::Value::String(self.username.clone()),
        );
        if !self.uid.is_empty() {
            user_obj.insert(
                "uid".to_owned(),
                serde_json::Value::String(self.uid.clone()),
            );
        }
        user_obj.insert("groups".to_owned(), serde_json::json!(self.groups));
        if !self.extra.is_empty() {
            user_obj.insert("extra".to_owned(), serde_json::json!(self.extra));
        }
        let mut response_status = serde_json::Map::new();
        response_status.insert("code".to_owned(), serde_json::json!(self.status_code));
        if !self.reason.is_empty() {
            response_status.insert(
                "message".to_owned(),
                serde_json::Value::String(self.reason.clone()),
            );
        }
        let mut v = serde_json::json!({
            "seq": self.seq,
            "timestampUnixMs": self.timestamp_unix_ms,
            "user": serde_json::Value::Object(user_obj),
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
            "responseStatus": serde_json::Value::Object(response_status),
            "durationUs": self.duration_us,
            "reason": self.reason,
            "annotations": self.annotations,
        });
        if let Some(obj) = v.as_object_mut() {
            if !self.api_version.is_empty() {
                obj.insert(
                    "apiVersion".to_owned(),
                    serde_json::Value::String(self.api_version.as_ref().to_owned()),
                );
            }
            if !self.field_selector.is_empty() {
                obj.insert(
                    "fieldSelector".to_owned(),
                    serde_json::Value::String(self.field_selector.clone()),
                );
            }
            if !self.label_selector.is_empty() {
                obj.insert(
                    "labelSelector".to_owned(),
                    serde_json::Value::String(self.label_selector.clone()),
                );
            }
            if let Some(review) = self.access_review.as_ref() {
                obj.insert("accessReview".to_owned(), review.to_json());
            }
            if let Some(imp) = &self.impersonated_user {
                let mut iu = serde_json::Map::new();
                iu.insert(
                    "username".to_owned(),
                    serde_json::Value::String(imp.username.clone()),
                );
                if !imp.uid.is_empty() {
                    iu.insert("uid".to_owned(), serde_json::Value::String(imp.uid.clone()));
                }
                if !imp.groups.is_empty() {
                    iu.insert("groups".to_owned(), serde_json::json!(imp.groups));
                }
                if !imp.extra.is_empty() {
                    iu.insert("extra".to_owned(), serde_json::json!(imp.extra));
                }
                obj.insert("impersonatedUser".to_owned(), serde_json::Value::Object(iu));
            }
            if !self.impersonation_constraint.is_empty() {
                obj.insert(
                    "authenticationMetadata".to_owned(),
                    serde_json::json!({
                        "impersonationConstraint": self.impersonation_constraint,
                    }),
                );
            }
        }
        v.to_string()
    }
}

/// Completed request metadata handed to [`AuditSink::record_completion`].
#[derive(Clone, Debug)]
pub struct AuditCompletion {
    /// Authenticated caller username (`audit.Event.User.Username`).
    pub username: String,
    /// Authenticated caller UID (`audit.Event.User.UID`).
    pub uid: String,
    /// Authenticated caller groups (`audit.Event.User.Groups`).
    pub groups: Vec<String>,
    /// Authenticated caller extras (`audit.Event.User.Extra`).
    pub extra: BTreeMap<String, Vec<String>>,
    /// Kubernetes or HTTP verb.
    pub verb: String,
    /// `true` for resource requests.
    pub resource_request: bool,
    /// API group.
    pub api_group: String,
    /// API version.
    pub api_version: String,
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
    /// Raw `fieldSelector` forwarded to the authorizer.
    pub field_selector: String,
    /// Raw `labelSelector` forwarded to the authorizer.
    pub label_selector: String,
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
    /// Effective impersonated identity (`audit.Event.ImpersonatedUser`), if any.
    pub impersonated_user: Option<Identity>,
    /// KEP-5284 `AuthenticationMetadata.ImpersonationConstraint` (`""` if none).
    pub impersonation_constraint: String,
}

/// Captured authorization step within a tracked HTTPS or Loopback request.
#[derive(Clone, Debug)]
pub(crate) struct CapturedAuthz {
    pub(crate) username: String,
    pub(crate) uid: String,
    pub(crate) groups: Vec<String>,
    pub(crate) extra: BTreeMap<String, Vec<String>>,
    pub(crate) verb: Cow<'static, str>,
    pub(crate) resource_request: bool,
    pub(crate) api_group: Cow<'static, str>,
    pub(crate) api_version: Cow<'static, str>,
    pub(crate) resource: Cow<'static, str>,
    pub(crate) subresource: Cow<'static, str>,
    pub(crate) namespace: Cow<'static, str>,
    pub(crate) name: Cow<'static, str>,
    pub(crate) path: String,
    pub(crate) field_selector: String,
    pub(crate) label_selector: String,
    pub(crate) decision: AuditDecision,
    pub(crate) reason: String,
    pub(crate) access_review: Option<AuditAccessReview>,
}

/// Combined authorization, admission annotations, and impersonation
/// attribution captured over one tracked HTTPS or Loopback request.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuditCapture {
    pub(crate) caller: Option<Arc<rk_client_api::Identity>>,
    pub(crate) authz: Option<CapturedAuthz>,
    pub(crate) annotations: BTreeMap<String, String>,
    pub(crate) impersonation: Option<rk_apiserver::ImpersonationAudit>,
}

pub(crate) fn is_impersonation_verb(verb: &str) -> bool {
    verb == "impersonate" || verb.starts_with("impersonate:") || verb.starts_with("impersonate-on:")
}

impl CapturedAuthz {
    /// Captures `attrs`. Without an audit consumer (`full == false`) only the
    /// fields the `apiserver_request_*` metric labels are derived from (verb,
    /// resource-request flag, group, version, resource, subresource, namespace, name)
    /// and the decision are kept: identity, path, selectors and the
    /// denial reason are left empty instead of deep-cloned.
    fn from_attrs(
        attrs: &AuthzAttributes<'_>,
        decision: AuditDecision,
        reason: String,
        full: bool,
    ) -> Self {
        let audit_only = |s: &str| if full { s.to_owned() } else { String::new() };
        // Metrics only check whether `namespace` / `name` are non-empty to
        // classify `RequestScope`, so disabled-audit capture borrows a static
        // sentinel with zero heap allocations.
        let scope_cow = |s: &str| -> Cow<'static, str> {
            if full {
                if s.is_empty() {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(s.to_owned())
                }
            } else if s.is_empty() {
                Cow::Borrowed("")
            } else {
                Cow::Borrowed("_")
            }
        };
        Self {
            username: audit_only(attrs.identity.username.as_str()),
            uid: audit_only(attrs.identity.uid.as_str()),
            groups: if full {
                attrs.identity.groups.clone()
            } else {
                Vec::new()
            },
            extra: if full {
                attrs.identity.extra.clone()
            } else {
                BTreeMap::new()
            },
            verb: intern_verb(attrs.verb),
            resource_request: attrs.resource_request,
            api_group: intern_api_group(attrs.api_group),
            api_version: intern_api_version(attrs.api_version),
            resource: intern_resource(attrs.resource),
            subresource: intern_subresource(attrs.subresource),
            namespace: scope_cow(attrs.namespace),
            name: scope_cow(attrs.name),
            path: audit_only(attrs.path),
            field_selector: audit_only(attrs.field_selector),
            label_selector: audit_only(attrs.label_selector),
            decision,
            reason,
            access_review: None,
        }
    }
}

/// Per-request authorization capture slot. `full` is `false` when the
/// request's [`AuditSink`] has no consumer ([`AuditSink::enabled`]): the slot
/// then only carries what the request metrics need.
struct CaptureSlot {
    received: Instant,
    full: bool,
    caller: Mutex<Option<Arc<rk_client_api::Identity>>>,
    authz: Mutex<Option<CapturedAuthz>>,
}

tokio::task_local! {
    static REQUEST_AUTHZ_CAPTURE: Arc<CaptureSlot>;
}

/// Keep only a timestamp and a stable metric reference in the spawned pump.
/// Opening a watch must not clone the captured identity or reparse the URL.
pub(crate) fn watch_list_timer() -> Option<(Instant, &'static rk_metrics::Histogram64<25>)> {
    REQUEST_AUTHZ_CAPTURE
        .try_with(|slot| {
            let guard = slot.authz.lock().unwrap_or_else(PoisonError::into_inner);
            let request = guard
                .as_ref()
                .filter(|r| r.resource_request && r.verb == "watch")?;
            let scope = request_scope(true, &request.name, &request.verb, &request.namespace);
            let histogram = rk_metrics::global().apiserver().watch_list_latency(
                &request.api_group,
                &request.api_version,
                &request.resource,
                scope,
            )?;
            Some((slot.received, histogram))
        })
        .ok()
        .flatten()
}

/// APF may time out before the authorizer records any attributes.
pub(crate) fn capture_caller(caller: &Arc<rk_client_api::Identity>) {
    let _outside = REQUEST_AUTHZ_CAPTURE.try_with(|slot| {
        if slot.full {
            *slot.caller.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(caller));
        }
    });
}

/// Runs `fut` inside a per-request audit capture scope so [`AuditingAuthorizer`]
/// attaches its authorization decision, admission plugins attach their audit
/// annotations, and [`rk_apiserver::ApiPipeline::impersonate_for_request`]
/// attaches impersonation attribution (`user`, `impersonatedUser`,
/// `impersonationConstraint`) to the caller's single completion record.
///
/// With `full == false` (pass [`AuditSink::enabled`]: no `--audit-log` file
/// and no in-memory ring) only the metric-label part of the authorization
/// attributes is captured (see [`CapturedAuthz::from_attrs`]); no admission
/// annotation, impersonation attribution or access-review scope is installed.
pub(crate) async fn scope_audit_capture<F: Future>(
    full: bool,
    received: Instant,
    fut: F,
) -> (F::Output, AuditCapture) {
    let slot = Arc::new(CaptureSlot {
        received,
        full,
        caller: Mutex::new(None),
        authz: Mutex::new(None),
    });
    if !full {
        let out = REQUEST_AUTHZ_CAPTURE.scope(Arc::clone(&slot), fut).await;
        let authz = slot
            .authz
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        return (
            out,
            AuditCapture {
                authz,
                ..AuditCapture::default()
            },
        );
    }
    Box::pin(scope_audit_capture_full(slot, fut)).await
}

async fn scope_audit_capture_full<F: Future>(
    slot: Arc<CaptureSlot>,
    fut: F,
) -> (F::Output, AuditCapture) {
    let ((out, impersonation), raw_annotations) = REQUEST_AUTHZ_CAPTURE
        .scope(
            Arc::clone(&slot),
            rk_apiserver::scope_audit_annotations(rk_apiserver::scope_impersonation_audit(fut)),
        )
        .await;
    let authz = slot
        .authz
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let caller = slot
        .caller
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let annotations: BTreeMap<String, String> = raw_annotations.into_iter().collect();
    (
        out,
        AuditCapture {
            caller,
            authz,
            annotations,
            impersonation,
        },
    )
}

fn capture_authz_if_scoped(attrs: &AuthzAttributes<'_>, decision: &Decision) -> bool {
    REQUEST_AUTHZ_CAPTURE
        .try_with(|slot| {
            let (dec, reason) = match decision {
                Decision::Allow => (AuditDecision::Allow, String::new()),
                Decision::Deny(why) if slot.full => (AuditDecision::Deny, why.clone()),
                Decision::Deny(_) => (AuditDecision::Deny, String::new()),
            };
            let full = slot.full;
            let mut guard = slot.authz.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_mut() {
                None => {
                    *guard = Some(CapturedAuthz::from_attrs(attrs, dec, reason, full));
                }
                Some(existing) if is_impersonation_verb(&existing.verb) => {
                    let next_is_imp = is_impersonation_verb(attrs.verb);
                    let replace = if next_is_imp {
                        // Advance through impersonation checks while allowed,
                        // or when a fallback mode (e.g. legacy after constrained
                        // denial) succeeds. Keep the first failing mode's denial
                        // when all modes fail.
                        existing.decision == AuditDecision::Allow || dec == AuditDecision::Allow
                    } else {
                        // Impersonation succeeded: record the actual impersonated request.
                        existing.decision == AuditDecision::Allow
                    };
                    if replace {
                        *existing = CapturedAuthz::from_attrs(attrs, dec, reason, full);
                    }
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
        if !slot.full {
            return;
        }
        let mut guard = slot.authz.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(existing) = guard.as_mut() else {
            return;
        };
        let is_review_create = existing.resource_request
            && existing.verb == "create"
            && existing.api_group == "authorization.k8s.io"
            && existing.subresource.is_empty()
            && ACCESS_REVIEW_RESOURCES.contains(&existing.resource.as_ref())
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

#[path = "audit_forbidden.rs"]
mod forbidden;
pub(crate) use forbidden::ForbiddenContext;

/// Thread-safe bounded in-memory audit ring with optional JSON-lines file sink
/// and tracked file-write error reporting.
///
/// With neither a ring (`capacity == 0`) nor a file the sink is disabled
/// ([`Self::enabled`]): [`Self::record_completion`] then only records the
/// `apiserver_request_*` metrics (identical labels) and never takes the sink
/// mutex, and request scopes skip the audit-only captures.
pub struct AuditSink {
    seq: AtomicU64,
    write_errors: AtomicU64,
    webhook_dropped: AtomicU64,
    /// `true` when a ring, a file, or a webhook consumes records (fixed at construction).
    enabled: bool,
    /// `true` to include sanitized username/namespace/name/path/reason in
    /// operational `request_forbidden` logs even when the audit sink is disabled.
    log_forbidden_identity: bool,
    policy: Option<Arc<crate::audit_policy::AuditPolicy>>,
    webhook: Option<tokio::sync::mpsc::Sender<String>>,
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
    /// events (`0` = no in-memory ring), optionally also appending JSON lines
    /// to `log_path` (`0600`). `new(0, None)` is a disabled, metrics-only sink.
    ///
    /// # Errors
    /// [`ServerError`] if `log_path` cannot be opened for append.
    pub fn new(capacity: usize, log_path: Option<&Path>) -> Result<Self, ServerError> {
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
        Ok(Self::build(capacity, file))
    }

    /// Creates an [`AuditSink`] backed by an already-opened [`File`] handle
    /// (useful for deterministic write-error testing); `capacity` as in
    /// [`Self::new`].
    #[must_use]
    pub fn with_file(capacity: usize, file: File) -> Self {
        Self::build(capacity, Some(file))
    }

    fn build(capacity: usize, file: Option<File>) -> Self {
        Self {
            seq: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            webhook_dropped: AtomicU64::new(0),
            enabled: capacity > 0 || file.is_some(),
            log_forbidden_identity: false,
            policy: None,
            webhook: None,
            inner: Mutex::new(SinkInner {
                ring: VecDeque::with_capacity(capacity.min(1024)),
                capacity,
                file,
                last_write_error: None,
            }),
        }
    }

    /// Attaches an upstream `audit.k8s.io/v1` [`crate::audit_policy::AuditPolicy`];
    /// when set, file log output is filtered by policy rules and emitted in
    /// upstream `audit.k8s.io/v1` `Event` JSON format.
    #[must_use]
    pub fn with_policy(mut self, policy: Arc<crate::audit_policy::AuditPolicy>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Attaches a bounded channel carrying `audit.k8s.io/v1` `Event` JSON to an
    /// external audit webhook (`--audit-webhook-config-file`), enabling the sink.
    #[must_use]
    pub fn with_webhook(mut self, tx: tokio::sync::mpsc::Sender<String>) -> Self {
        self.webhook = Some(tx);
        self.enabled = true;
        self
    }

    /// Total audit events dropped because the webhook queue was full or closed.
    #[must_use]
    pub fn webhook_dropped(&self) -> u64 {
        self.webhook_dropped.load(Ordering::Acquire)
    }

    /// `true` when records are consumed (an in-memory ring or an audit log
    /// file). A disabled sink only records request metrics.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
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
    /// with the real HTTP status code and real request latency. On a disabled
    /// sink ([`Self::enabled`]) only the metrics (and [`Self::total_events`])
    /// are updated.
    pub fn record_completion(&self, item: AuditCompletion) {
        self.record_with_metrics(item, "", None);
    }

    /// HTTPS requests carry both a bounded dry-run label and real latency
    /// exclusions. Internal authorization checks have no measured HTTP SLI.
    pub(crate) fn record_with_metrics(
        &self,
        item: AuditCompletion,
        dry_run: &'static str,
        excluded: Option<Duration>,
    ) {
        self.record_with_metrics_inner(item, dry_run, excluded, true);
    }

    fn record_with_metrics_inner(
        &self,
        item: AuditCompletion,
        dry_run: &'static str,
        excluded: Option<Duration>,
        log_http_forbidden: bool,
    ) {
        let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        record_request_metrics(&item, dry_run, excluded);
        if log_http_forbidden && item.status_code == 403 {
            self.log_forbidden(&ForbiddenContext {
                resource_request: item.resource_request,
                username: &item.username,
                verb: &item.verb,
                api_group: &item.api_group,
                resource: &item.resource,
                subresource: &item.subresource,
                namespace: &item.namespace,
                name: &item.name,
                path: &item.path,
                reason: &item.reason,
            });
        }
        if !self.enabled {
            return;
        }
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let duration_us = u64::try_from(item.duration.as_micros()).unwrap_or(u64::MAX);

        let rec = AuditRecord {
            seq,
            timestamp_unix_ms,
            username: item.username,
            uid: item.uid,
            groups: item.groups,
            extra: item.extra,
            verb: intern_verb(&item.verb),
            resource_request: item.resource_request,
            api_group: intern_api_group(&item.api_group),
            api_version: intern_api_version(&item.api_version),
            resource: intern_resource(&item.resource),
            subresource: intern_subresource(&item.subresource),
            namespace: item.namespace,
            name: item.name,
            path: item.path,
            field_selector: item.field_selector,
            label_selector: item.label_selector,
            decision: item.decision,
            status_code: item.status_code,
            duration_us,
            reason: item.reason,
            access_review: item.access_review,
            annotations: item.annotations,
            impersonated_user: item.impersonated_user,
            impersonation_constraint: intern_verb(&item.impersonation_constraint),
        };

        let (policy_line, webhook_event) = crate::external_auth::format_audit_outputs(
            &rec,
            self.policy.as_deref(),
            self.webhook.is_some(),
        );

        let mut write_err_msg: Option<String> = None;
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let (Some(f), Some(mut line)) = (guard.file.as_mut(), policy_line) {
                // One `write(2)` per record: the line and its `\n` go out in a single
                // `write_all` (`writeln!` on the unbuffered `File` issued one call per
                // format piece). Same bytes, same `O_APPEND` file, same error.
                line.push('\n');
                if let Err(e) = f.write_all(line.as_bytes()).and_then(|()| f.flush()) {
                    let count = self.write_errors.fetch_add(1, Ordering::AcqRel) + 1;
                    let msg = format!("audit log write failed (#{count}): {e}");
                    guard.last_write_error = Some(msg.clone());
                    if count == 1 || count.is_power_of_two() {
                        write_err_msg = Some(msg);
                    }
                }
            }
            if guard.capacity > 0 {
                if guard.ring.len() >= guard.capacity {
                    guard.ring.pop_front();
                }
                guard.ring.push_back(rec);
            }
        }
        if let (Some(tx), Some(event_json)) = (&self.webhook, webhook_event) {
            crate::external_auth::enqueue_audit_webhook(tx, &self.webhook_dropped, event_json);
        }
        if let Some(msg) = write_err_msg {
            let mut stderr = io::stderr().lock();
            let _ignored = writeln!(stderr, "warning: {msg}");
        }
    }

    /// Fast metrics-only path when [`Self::enabled`] is `false`: increments
    /// [`Self::total_events`] and records `apiserver_request_*` metrics from
    /// borrowed slices without constructing [`AuditCompletion`] or [`AuditRecord`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_disabled_metrics(
        &self,
        resource_request: bool,
        verb: &str,
        api_group: &str,
        api_version: &str,
        resource: &str,
        subresource: &str,
        namespace: &str,
        name: &str,
        status_code: u16,
        duration: Duration,
        dry_run: &'static str,
        excluded: Option<Duration>,
    ) {
        self.seq.fetch_add(1, Ordering::AcqRel);
        record_request_metrics_raw(
            resource_request,
            verb,
            api_group,
            api_version,
            resource,
            subresource,
            namespace,
            name,
            status_code,
            duration,
            dry_run,
            excluded,
        );
    }

    /// Enables or disables including sanitized identity/object details in
    /// operational `request_forbidden` logs when the audit sink is disabled.
    #[must_use]
    pub fn with_forbidden_identity_logging(mut self, allow: bool) -> Self {
        self.log_forbidden_identity = allow;
        self
    }

    /// Emits a rate-limited, sanitized `request_forbidden` log line for a
    /// completed HTTP `403` response. Identity details are gated strictly on
    /// explicit `with_forbidden_identity_logging(true)` (independent of
    /// `self.enabled`, so enabling an audit file does not copy identities to
    /// stderr).
    pub(crate) fn log_forbidden(&self, ctx: &ForbiddenContext<'_>) {
        forbidden::emit_if_allowed(ctx, self.log_forbidden_identity);
    }

    /// Cold-path helper for completed HTTP `403` responses when the audit sink
    /// is disabled. Reads `username` from the real caller identity and resolves
    /// `"_"` placeholders in `CapturedAuthz` lazily from the raw HTTP target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn log_http_forbidden_disabled(
        &self,
        captured: Option<&CapturedAuthz>,
        raw_method: &str,
        target: &str,
        path: &str,
        username: &str,
        outcome_reason: &str,
    ) {
        forbidden::emit_http_disabled(
            self.log_forbidden_identity,
            captured,
            raw_method,
            target,
            path,
            username,
            outcome_reason,
        );
    }

    /// Records a standalone authorization evaluation (used when
    /// [`AuditingAuthorizer`] is invoked outside a tracked HTTPS/Loopback scope).
    /// Does not emit `request_forbidden` because standalone checks have no
    /// completed HTTP response status.
    pub fn record_authz(&self, attrs: &AuthzAttributes<'_>, decision: &Decision) {
        let (dec, status_code, reason) = match decision {
            Decision::Allow => (AuditDecision::Allow, 200, String::new()),
            Decision::Deny(why) if self.enabled => (AuditDecision::Deny, 403, why.clone()),
            Decision::Deny(_) => (AuditDecision::Deny, 403, String::new()),
        };
        if !self.enabled {
            self.record_disabled_metrics(
                attrs.resource_request,
                attrs.verb,
                attrs.api_group,
                attrs.api_version,
                attrs.resource,
                attrs.subresource,
                attrs.namespace,
                attrs.name,
                status_code,
                Duration::ZERO,
                "",
                None,
            );
            return;
        }
        let c = CapturedAuthz::from_attrs(attrs, dec, reason, true);
        self.record_with_metrics_inner(
            AuditCompletion {
                username: c.username,
                uid: c.uid,
                groups: c.groups,
                extra: c.extra,
                verb: c.verb.into_owned(),
                resource_request: c.resource_request,
                api_group: c.api_group.into_owned(),
                api_version: c.api_version.into_owned(),
                resource: c.resource.into_owned(),
                subresource: c.subresource.into_owned(),
                namespace: c.namespace.into_owned(),
                name: c.name.into_owned(),
                path: c.path,
                field_selector: c.field_selector,
                label_selector: c.label_selector,
                decision: c.decision,
                status_code,
                duration: Duration::ZERO,
                reason: c.reason,
                access_review: None,
                annotations: BTreeMap::new(),
                impersonated_user: None,
                impersonation_constraint: String::new(),
            },
            "",
            None,
            false,
        );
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

/// F-225: a write the API server makes on its own behalf (the legacy-token
/// last-used stamp) is audited like upstream's loopback request: as
/// `system:apiserver` (`system:masters`), allowed, with its real status code
/// and latency (`504` when abandoned at the authenticating request's
/// deadline, its commit then uncertain).
impl rk_apiserver::InternalWriteAudit for AuditSink {
    /// F-251: operator-visible, since `last-used` stops advancing (a policy
    /// engine that mutates every Secret abandons every stamp).
    fn legacy_stamp_abandoned(&self, namespace: &str, name: &str) {
        crate::log::warn(
            "apiserver",
            "legacy_token_stamp_abandoned",
            format!(
                "secret={}/{} reason={} impact={}",
                crate::log::quote_value(namespace),
                crate::log::quote_value(name),
                crate::log::quote_value(rk_apiserver::error::ADMISSION_CHANGED_EXACT_WRITE),
                crate::log::quote_value(
                    "the legacy token's last-used label is not updated while mutating admission \
                     changes this Secret; retried after the stamp backoff"
                )
            ),
        );
    }

    fn record(&self, w: rk_apiserver::InternalWrite) {
        let path = format!(
            "/api/v1/namespaces/{}/{}/{}",
            w.namespace, w.resource, w.name
        );
        self.record_completion(AuditCompletion {
            username: rk_apiserver::flowcontrol::CONTROLLER_USER.to_owned(),
            uid: String::new(),
            groups: vec!["system:masters".to_owned()],
            extra: BTreeMap::new(),
            verb: w.verb.to_owned(),
            resource_request: true,
            api_group: String::new(),
            api_version: "v1".to_owned(),
            resource: w.resource.to_owned(),
            subresource: String::new(),
            namespace: w.namespace,
            name: w.name,
            path,
            field_selector: String::new(),
            label_selector: String::new(),
            decision: AuditDecision::Allow,
            status_code: w.status_code,
            duration: w.duration,
            reason: w.reason,
            access_review: None,
            annotations: BTreeMap::new(),
            impersonated_user: None,
            impersonation_constraint: String::new(),
        });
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

/// The `scope` label: upstream `metrics.CleanScope` (`resource` for a named
/// object AND for every `create`, which names its object in the body; then
/// `namespace`, then `cluster`). Upstream gives non-resource requests an empty
/// scope; [`RequestScope`] has no empty value, so they keep `cluster`.
fn request_scope(resource_request: bool, name: &str, verb: &str, namespace: &str) -> RequestScope {
    if !resource_request {
        RequestScope::Cluster
    } else if !name.is_empty() || verb == "create" {
        RequestScope::Resource
    } else if !namespace.is_empty() {
        RequestScope::Namespace
    } else {
        RequestScope::Cluster
    }
}

/// Records `apiserver_request_total` / `apiserver_request_duration_seconds`
/// for one completed request (labels from verb, group, resource-request flag,
/// resource, subresource and the name/namespace scope; real code + latency).
fn record_request_metrics(item: &AuditCompletion, dry_run: &str, excluded: Option<Duration>) {
    record_request_metrics_raw(
        item.resource_request,
        &item.verb,
        &item.api_group,
        &item.api_version,
        &item.resource,
        &item.subresource,
        &item.namespace,
        &item.name,
        item.status_code,
        item.duration,
        dry_run,
        excluded,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_request_metrics_raw(
    resource_request: bool,
    verb: &str,
    api_group: &str,
    api_version: &str,
    resource: &str,
    subresource: &str,
    namespace: &str,
    name: &str,
    status_code: u16,
    duration: Duration,
    dry_run: &str,
    excluded: Option<Duration>,
) {
    let scope = request_scope(resource_request, name, verb, namespace);
    let labels = ApiRequestLabels::new(map_verb(verb), api_group, api_version, resource, scope)
        .with_subresource(subresource)
        .with_dry_run(dry_run);
    let metrics = rk_metrics::global().apiserver();
    if let Some(wait) = excluded {
        metrics.observe_request_sli(labels, duration, wait);
    }
    metrics.record_request(labels, HttpCode::from_u16(status_code), duration);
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

    fn authorize_raw_subresource(
        &self,
        attrs: &AuthzAttributes<'_>,
        subresource_bytes: &[u8],
    ) -> Decision {
        let decision = self
            .inner
            .authorize_raw_subresource(attrs, subresource_bytes);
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

/// Empty caller identity for a disabled [`AuditSink`] (metrics never read it).
fn no_identity() -> (String, String, Vec<String>, BTreeMap<String, Vec<String>>) {
    (String::new(), String::new(), Vec::new(), BTreeMap::new())
}

/// Audited in-process `Loopback` [`RkClient`] wrapping `LoopbackClient<S>`.
///
/// Records ONE complete [`AuditRecord`] and `rk-metrics` observation per
/// Loopback call with the real HTTP status code (including admission `400`/`403`/
/// `404`/`422`), actual latency, and separate authorization decision vs outcome.
pub struct AuditingLoopback<S: KvStore = RaftStore> {
    inner: LoopbackClient<S>,
    sink: Arc<AuditSink>,
    fence: Option<Arc<LeaseFence>>,
}

impl<S: KvStore> Clone for AuditingLoopback<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            sink: Arc::clone(&self.sink),
            fence: self.fence.clone(),
        }
    }
}

impl<S: KvStore> core::fmt::Debug for AuditingLoopback<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditingLoopback")
            .field("inner", &self.inner)
            .field("sink", &self.sink)
            .field("fence", &self.fence)
            .finish()
    }
}

impl<S: KvStore> AuditingLoopback<S> {
    /// Creates an audited loopback client wrapping `inner` and reporting to `sink`.
    #[must_use]
    pub fn new(inner: LoopbackClient<S>, sink: Arc<AuditSink>) -> Self {
        Self {
            inner,
            sink,
            fence: None,
        }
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
            fence: self.fence.clone(),
        }
    }

    /// Returns a clone of this loopback client whose mutating verbs are gated
    /// on `term` and commit-fenced on `Lease/<lease_namespace>/<lease_name>`
    /// (3-layer fencing contract implemented by [`crate::lease_fence::LeaseFence`],
    /// without monomorphizing controllers and scheduler a second time).
    #[must_use]
    pub(crate) fn with_lease_fence(
        &self,
        term: LeaseTerm,
        lease_namespace: &str,
        lease_name: &str,
    ) -> Self {
        Self {
            inner: self.inner.clone(),
            sink: Arc::clone(&self.sink),
            fence: Some(Arc::new(LeaseFence::new(term, lease_namespace, lease_name))),
        }
    }

    fn fence_gate(&self, verb: &str) -> Result<Option<StorageFence>, ClientError> {
        self.fence.as_ref().map(|f| f.gate(verb)).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_audited_inner<T, F>(
        &self,
        ctx: &RequestContext,
        verb: &str,
        api_group: &str,
        resource: &str,
        subresource: &str,
        namespace: &str,
        name: &str,
        ok_code: u16,
        fenced: bool,
        fut: F,
    ) -> Result<T, ClientError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        let fence = if fenced { self.fence_gate(verb)? } else { None };
        let enabled = self.sink.enabled();
        let started = Instant::now();
        // One Box::pin keeps `AuditingLoopback` futures well under `clippy::large_futures`
        // (4096 B) with zero extra heap allocation on unfenced loopback calls.
        let (res, captured) = match fence {
            Some(sf) => {
                Box::pin(with_storage_fence(
                    sf,
                    scope_audit_capture(enabled, started, fut),
                ))
                .await
            }
            None => Box::pin(scope_audit_capture(enabled, started, fut)).await,
        };
        self.finish_audited(
            enabled,
            ctx,
            verb,
            api_group,
            resource,
            subresource,
            namespace,
            name,
            ok_code,
            started.elapsed(),
            res.as_ref().err(),
            captured,
        );
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn run_audited<'a, T: 'a, F>(
        &'a self,
        ctx: &'a RequestContext,
        verb: &'a str,
        api_group: &'a str,
        resource: &'a str,
        subresource: &'a str,
        namespace: &'a str,
        name: &'a str,
        ok_code: u16,
        fut: F,
    ) -> impl Future<Output = Result<T, ClientError>> + 'a
    where
        F: Future<Output = Result<T, ClientError>> + 'a,
    {
        self.run_audited_inner(
            ctx,
            verb,
            api_group,
            resource,
            subresource,
            namespace,
            name,
            ok_code,
            false,
            fut,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_fenced_audited<'a, T: 'a, F>(
        &'a self,
        ctx: &'a RequestContext,
        verb: &'a str,
        api_group: &'a str,
        resource: &'a str,
        subresource: &'a str,
        namespace: &'a str,
        name: &'a str,
        ok_code: u16,
        fut: F,
    ) -> impl Future<Output = Result<T, ClientError>> + 'a
    where
        F: Future<Output = Result<T, ClientError>> + 'a,
    {
        self.run_audited_inner(
            ctx,
            verb,
            api_group,
            resource,
            subresource,
            namespace,
            name,
            ok_code,
            true,
            fut,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_audited(
        &self,
        enabled: bool,
        ctx: &RequestContext,
        verb: &str,
        api_group: &str,
        resource: &str,
        subresource: &str,
        namespace: &str,
        name: &str,
        ok_code: u16,
        duration: Duration,
        err: Option<&ClientError>,
        captured: AuditCapture,
    ) {
        let (status_code, err_reason) = match err {
            None => (ok_code, String::new()),
            Some(e) => (
                e.status_code()
                    .and_then(|c| u16::try_from(c).ok())
                    .unwrap_or(500),
                if enabled {
                    e.to_string()
                } else {
                    String::new()
                },
            ),
        };

        if !enabled {
            match captured.authz {
                Some(c) => {
                    self.sink.record_disabled_metrics(
                        c.resource_request,
                        &c.verb,
                        &c.api_group,
                        &c.api_version,
                        &c.resource,
                        &c.subresource,
                        &c.namespace,
                        &c.name,
                        status_code,
                        duration,
                        "",
                        None,
                    );
                    if status_code == 403 {
                        // When audit is disabled, `CapturedAuthz::from_attrs(..., false)`
                        // drops `username` and replaces non-empty `namespace`/`name`
                        // with `"_"`, so read the real caller identity and target args.
                        let reason = err.map_or_else(String::new, ToString::to_string);
                        self.sink.log_forbidden(&ForbiddenContext {
                            resource_request: c.resource_request,
                            username: &ctx.identity.username,
                            verb: &c.verb,
                            api_group: &c.api_group,
                            resource: &c.resource,
                            subresource: &c.subresource,
                            namespace,
                            name,
                            path: "",
                            reason: &reason,
                        });
                    }
                }
                None => {
                    self.sink.record_disabled_metrics(
                        true,
                        verb,
                        api_group,
                        "",
                        resource,
                        subresource,
                        namespace,
                        name,
                        status_code,
                        duration,
                        "",
                        None,
                    );
                    if status_code == 403 {
                        let reason = err.map_or_else(String::new, ToString::to_string);
                        self.sink.log_forbidden(&ForbiddenContext {
                            resource_request: true,
                            username: &ctx.identity.username,
                            verb,
                            api_group,
                            resource,
                            subresource,
                            namespace,
                            name,
                            path: "",
                            reason: &reason,
                        });
                    }
                }
            }
            return;
        }

        let completion = Self::build_completion(
            enabled,
            ctx,
            verb,
            api_group,
            resource,
            subresource,
            namespace,
            name,
            status_code,
            err_reason,
            duration,
            captured,
        );
        self.sink.record_completion(completion);
    }

    #[allow(clippy::too_many_arguments)]
    fn build_completion(
        full: bool,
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
        captured: AuditCapture,
    ) -> AuditCompletion {
        let (imp_caller, impersonated_user, impersonation_constraint) = match captured.impersonation
        {
            Some(imp) => (
                Some((
                    imp.caller.username,
                    imp.caller.uid,
                    imp.caller.groups,
                    imp.caller.extra,
                )),
                Some(imp.impersonated),
                imp.constraint.to_owned(),
            ),
            None => (None, None, String::new()),
        };
        let annotations = captured.annotations;
        match captured.authz {
            Some(c) => {
                // On Loopback, `ctx.identity` is always the authentic caller
                // (preserving full UID and extras even if a constrained-mode
                // check used a wrapped identity such as associated-node keys).
                let (username, uid, groups, extra) = imp_caller.unwrap_or_else(|| {
                    if !full {
                        no_identity()
                    } else if c.username == ctx.identity.username {
                        (
                            ctx.identity.username.clone(),
                            ctx.identity.uid.clone(),
                            ctx.identity.groups.clone(),
                            ctx.identity.extra.clone(),
                        )
                    } else {
                        (c.username, c.uid, c.groups, c.extra)
                    }
                });
                let reason = if !c.reason.is_empty() {
                    c.reason
                } else {
                    err_reason
                };
                AuditCompletion {
                    username,
                    uid,
                    groups,
                    extra,
                    verb: c.verb.into_owned(),
                    resource_request: c.resource_request,
                    api_group: c.api_group.into_owned(),
                    api_version: c.api_version.into_owned(),
                    resource: c.resource.into_owned(),
                    subresource: c.subresource.into_owned(),
                    namespace: c.namespace.into_owned(),
                    name: c.name.into_owned(),
                    path: c.path,
                    field_selector: c.field_selector,
                    label_selector: c.label_selector,
                    decision: c.decision,
                    status_code,
                    duration,
                    reason,
                    access_review: c.access_review,
                    annotations,
                    impersonated_user,
                    impersonation_constraint,
                }
            }
            None => {
                let (username, uid, groups, extra) = imp_caller.unwrap_or_else(|| {
                    if !full {
                        return no_identity();
                    }
                    (
                        ctx.identity.username.clone(),
                        ctx.identity.uid.clone(),
                        ctx.identity.groups.clone(),
                        ctx.identity.extra.clone(),
                    )
                });
                AuditCompletion {
                    username,
                    uid,
                    groups,
                    extra,
                    verb: verb.to_owned(),
                    resource_request: true,
                    api_group: api_group.to_owned(),
                    api_version: String::new(),
                    resource: resource.to_owned(),
                    subresource: subresource.to_owned(),
                    namespace: namespace.to_owned(),
                    name: name.to_owned(),
                    path: String::new(),
                    field_selector: String::new(),
                    label_selector: String::new(),
                    decision: AuditDecision::NotEvaluated,
                    status_code,
                    duration,
                    reason: err_reason,
                    access_review: None,
                    annotations,
                    impersonated_user,
                    impersonation_constraint,
                }
            }
        }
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
                match pipeline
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
        captured: AuditCapture,
    ) {
        let completion = Self::build_completion(
            self.sink.enabled(),
            ctx,
            verb,
            api_group,
            resource,
            subresource,
            namespace,
            name,
            status_code,
            err_reason,
            duration,
            captured,
        );
        self.sink.record_completion(completion);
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

    fn supports_watch_list(&self) -> bool {
        self.inner.supports_watch_list()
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

    async fn list_metadata(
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
            self.inner.list_metadata(ctx, collection, opts),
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
        Box::pin(self.run_fenced_audited(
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
        let fence = self.fence_gate("update")?;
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
                    AuditCapture::default(),
                );
                return Err(e);
            }
        };

        let call = self.call_pipeline(
            ctx,
            Method::Put,
            &target_path,
            &body.bytes,
            body.format.content_type(),
        );
        let (reply, captured) = match fence {
            Some(sf) => {
                Box::pin(with_storage_fence(
                    sf,
                    scope_audit_capture(self.sink.enabled(), started, Box::pin(call)),
                ))
                .await
            }
            None => {
                Box::pin(scope_audit_capture(
                    self.sink.enabled(),
                    started,
                    Box::pin(call),
                ))
                .await
            }
        };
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
            RestReply::List(_) | RestReply::Watch(_) | RestReply::Stream(_) => {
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
        Box::pin(self.run_fenced_audited(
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
        let fence = self.fence_gate("delete")?;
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
                    AuditCapture::default(),
                );
                return Err(e);
            }
        };
        let mut del_body = Vec::new();
        let _encoded = rk_wire::encode_json(opts, &mut del_body);

        let call = self.call_pipeline(
            ctx,
            Method::Delete,
            &target_path,
            &del_body,
            "application/json",
        );
        let (reply, captured) = match fence {
            Some(sf) => {
                Box::pin(with_storage_fence(
                    sf,
                    scope_audit_capture(self.sink.enabled(), started, Box::pin(call)),
                ))
                .await
            }
            None => {
                Box::pin(scope_audit_capture(
                    self.sink.enabled(),
                    started,
                    Box::pin(call),
                ))
                .await
            }
        };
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
            RestReply::List(_) | RestReply::Watch(_) | RestReply::Stream(_) => {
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
        self.run_fenced_audited(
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

    async fn watch_metadata(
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
            self.inner.watch_metadata(ctx, collection, opts),
        )
        .await
    }

    #[inline]
    fn watch_typed_uses_raw(&self) -> bool {
        true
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
            self.run_fenced_audited(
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
            self.run_fenced_audited(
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
            self.run_fenced_audited(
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
            api_version: "",
            resource,
            subresource: "",
            namespace,
            name: "",
            path: "",
            field_selector: "",
            label_selector: "",
        }
    }

    fn completion(c: CapturedAuthz, status_code: u16) -> AuditCompletion {
        AuditCompletion {
            username: c.username,
            uid: c.uid,
            groups: c.groups,
            extra: c.extra,
            verb: c.verb.into_owned(),
            resource_request: c.resource_request,
            api_group: c.api_group.into_owned(),
            api_version: c.api_version.into_owned(),
            resource: c.resource.into_owned(),
            subresource: c.subresource.into_owned(),
            namespace: c.namespace.into_owned(),
            name: c.name.into_owned(),
            path: c.path,
            field_selector: c.field_selector,
            label_selector: c.label_selector,
            decision: c.decision,
            status_code,
            duration: Duration::ZERO,
            reason: c.reason,
            access_review: c.access_review,
            annotations: BTreeMap::new(),
            impersonated_user: None,
            impersonation_constraint: String::new(),
        }
    }

    /// `write(2)`-family calls this thread has made (`syscw` of
    /// `/proc/thread-self/io`); `None` where task I/O accounting is unavailable.
    fn thread_write_syscalls() -> Option<u64> {
        let io = std::fs::read_to_string("/proc/thread-self/io").ok()?;
        io.lines()
            .find_map(|l| l.strip_prefix("syscw:"))
            .and_then(|v| v.trim().parse().ok())
    }

    fn probe_completion(status_code: u16) -> AuditCompletion {
        AuditCompletion {
            username: "alice".to_owned(),
            uid: String::new(),
            groups: vec!["system:authenticated".to_owned()],
            extra: BTreeMap::new(),
            verb: "get".to_owned(),
            resource_request: true,
            api_group: String::new(),
            api_version: "v1".to_owned(),
            resource: "configmaps".to_owned(),
            subresource: String::new(),
            namespace: "default".to_owned(),
            name: "probe".to_owned(),
            path: "/api/v1/namespaces/default/configmaps/probe".to_owned(),
            field_selector: String::new(),
            label_selector: String::new(),
            decision: AuditDecision::Allow,
            status_code,
            duration: Duration::from_micros(250),
            reason: String::new(),
            access_review: None,
            annotations: BTreeMap::new(),
            impersonated_user: None,
            impersonation_constraint: String::new(),
        }
    }

    /// crate-perf probe: `write(2)` calls made while appending audit JSON lines to
    /// the `--audit-log` file (measured on this thread only), and the file holds
    /// exactly one `to_json_line()` + `\n` per record, in ring order.
    #[test]
    fn audit_log_write_syscalls_probe() {
        const AUDIT_LOG_WRITE_SYSCALLS_BUDGET: usize = 8;
        const LINES: u16 = 8;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.log");
        let sink = AuditSink::new(64, Some(path.as_path())).expect("sink");
        sink.record_completion(probe_completion(200));
        let before = thread_write_syscalls();
        for i in 0..LINES {
            sink.record_completion(probe_completion(200 + i));
        }
        let after = thread_write_syscalls();
        let mut expected = String::new();
        for rec in sink.snapshot() {
            expected.push_str(&rec.to_json_line());
            expected.push('\n');
        }
        let written = std::fs::read_to_string(&path).expect("read audit log");
        assert_eq!(written, expected);
        assert_eq!(written.lines().count(), usize::from(LINES) + 1);
        assert_eq!(sink.write_errors(), 0);
        if let (Some(b), Some(a)) = (before, after) {
            let n = usize::try_from(a.saturating_sub(b)).unwrap_or(usize::MAX);
            assert!(
                n <= AUDIT_LOG_WRITE_SYSCALLS_BUDGET,
                "AUDIT_LOG_WRITE_SYSCALLS measured {n} for {LINES} lines"
            );
        }
    }

    /// F-225: the server's own legacy-token stamp lands in the audit log as
    /// `system:apiserver`'s update of the Secret, with its real status.
    #[test]
    fn internal_write_is_audited_as_the_apiserver() {
        use rk_apiserver::InternalWriteAudit as _;

        let sink = AuditSink::new(8, None).expect("sink");
        sink.record(rk_apiserver::InternalWrite {
            verb: "update",
            resource: "secrets",
            namespace: "demo".to_owned(),
            name: "tok".to_owned(),
            status_code: 504,
            duration: Duration::from_millis(500),
            reason: "abandoned".to_owned(),
        });
        let line = sink.snapshot().first().expect("record").to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).expect("json");
        assert_eq!(v["user"]["username"], "system:apiserver", "{line}");
        assert_eq!(v["verb"], "update", "{line}");
        assert_eq!(v["resource"], "secrets", "{line}");
        assert_eq!(v["namespace"], "demo", "{line}");
        assert_eq!(v["name"], "tok", "{line}");
        assert_eq!(v["statusCode"], 504, "{line}");
    }

    #[tokio::test]
    async fn delegated_review_records_reviewed_subject_and_verdict() {
        let sink = Arc::new(AuditSink::new(8, None).expect("sink"));
        let authz = AuditingAuthorizer::new(DelegatedRbac, Arc::clone(&sink));
        let backend = Identity::new(BACKEND);
        let mut forwarded = Identity::new(FORWARDED);
        forwarded.groups = vec!["system:authenticated".to_owned()];
        let ((), captured) = scope_audit_capture(true, Instant::now(), async {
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
        let ((), captured) = scope_audit_capture(true, Instant::now(), async {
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
        let ((), captured) = scope_audit_capture(true, Instant::now(), async {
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
        let ((), captured) = scope_audit_capture(true, Instant::now(), async {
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

    /// `apiserver_request_total` sample lines for `resource`, with the
    /// resource label value replaced by `RES` so two probes compare equal.
    fn request_total_lines(resource: &str) -> Vec<String> {
        let mut out = String::new();
        let text =
            rk_metrics::MetricsEncoder::new().encode_to_string(rk_metrics::global(), &mut out);
        let needle = format!("resource=\"{resource}\"");
        let mut lines: Vec<String> = text
            .lines()
            .filter(|l| l.starts_with("apiserver_request_total{") && l.contains(&needle))
            .map(|l| l.replace(&needle, "resource=\"RES\""))
            .collect();
        lines.sort();
        lines
    }

    /// Drives one scoped, denied `list` of `resource/status` (completed as a
    /// `404`) and one unscoped, denied `watch` (recorded directly by the
    /// authorizer as a `403`) through `sink`.
    async fn drive_probe(sink: &Arc<AuditSink>, resource: &str) -> CapturedAuthz {
        let authz = AuditingAuthorizer::new(DelegatedRbac, Arc::clone(sink));
        let mut forwarded = Identity::new(FORWARDED);
        forwarded.groups = vec!["system:authenticated".to_owned()];
        let mut a = attrs(&forwarded, "list", "metrics.k8s.io", "pods", "kube-system");
        a.resource = resource;
        a.subresource = "status";
        a.name = "probe";
        a.api_version = "v1beta1";
        a.path = "/apis/metrics.k8s.io/v1beta1/namespaces/kube-system/pods/probe/status";
        a.label_selector = "app=probe";
        let ((), captured) = scope_audit_capture(sink.enabled(), Instant::now(), async {
            let _decision = authz.authorize(&a);
        })
        .await;
        let captured = captured.authz.expect("captured");
        sink.record_completion(completion(captured.clone(), 404));
        // Unscoped (e.g. a spawned controller task): records directly.
        let mut denied = attrs(&forwarded, "watch", "metrics.k8s.io", "nodes", "");
        denied.resource = resource;
        assert!(authz.authorize(&denied) != Decision::Allow);
        captured
    }

    /// `scope` follows upstream `CleanScope`: a `create` is `resource` scoped
    /// (namespaced or not) like a named request, so clusterloader2 groups
    /// `POST pods` with upstream's `POST|resource|pods`.
    #[test]
    fn request_scope_matches_upstream_clean_scope() {
        use rk_metrics::RequestScope as S;
        assert_eq!(request_scope(true, "", "create", "ns"), S::Resource);
        assert_eq!(request_scope(true, "", "create", ""), S::Resource);
        assert_eq!(request_scope(true, "p", "get", "ns"), S::Resource);
        assert_eq!(request_scope(true, "", "list", "ns"), S::Namespace);
        assert_eq!(
            request_scope(true, "", "deletecollection", "ns"),
            S::Namespace
        );
        assert_eq!(request_scope(true, "", "list", ""), S::Cluster);
        assert_eq!(request_scope(true, "", "watch", ""), S::Cluster);
        assert_eq!(request_scope(false, "", "get", ""), S::Cluster);
    }

    /// No ring and no file: the sink is disabled, keeps nothing, skips the
    /// identity / path / selector clones, and still records request metrics
    /// with exactly the labels an enabled sink records.
    #[tokio::test]
    async fn disabled_sink_records_identical_request_metrics() {
        let on = Arc::new(AuditSink::new(8, None).expect("sink"));
        let off = Arc::new(AuditSink::new(0, None).expect("sink"));
        assert!(on.enabled());
        assert!(!off.enabled());

        let on_capture = drive_probe(&on, "auditprobeson").await;
        let off_capture = drive_probe(&off, "auditprobesoff").await;

        // Label-bearing fields match; built-in strings and scope sentinels borrow
        // statically with zero heap allocations when auditing is disabled.
        assert_eq!(
            (
                off_capture.verb.as_ref(),
                off_capture.resource_request,
                off_capture.api_group.as_ref(),
                off_capture.subresource.as_ref(),
                off_capture.namespace.is_empty(),
                off_capture.name.is_empty(),
                off_capture.decision,
            ),
            (
                on_capture.verb.as_ref(),
                on_capture.resource_request,
                on_capture.api_group.as_ref(),
                on_capture.subresource.as_ref(),
                on_capture.namespace.is_empty(),
                on_capture.name.is_empty(),
                on_capture.decision,
            )
        );
        assert!(matches!(off_capture.verb, Cow::Borrowed("list")));
        assert!(matches!(
            off_capture.api_group,
            Cow::Borrowed("metrics.k8s.io")
        ));
        assert!(matches!(off_capture.api_version, Cow::Borrowed("v1beta1")));
        assert!(matches!(off_capture.subresource, Cow::Borrowed("status")));
        assert!(matches!(off_capture.namespace, Cow::Borrowed("_")));
        assert!(matches!(off_capture.name, Cow::Borrowed("_")));
        assert_eq!(on_capture.username, FORWARDED);
        assert_eq!(on_capture.label_selector, "app=probe");
        assert!(off_capture.username.is_empty() && off_capture.groups.is_empty());
        assert!(off_capture.path.is_empty() && off_capture.label_selector.is_empty());
        assert_eq!(off_capture.api_version, "v1beta1");
        assert_eq!(on_capture.decision, AuditDecision::Deny);
        assert_eq!(on_capture.reason, "no rule");
        assert!(off_capture.reason.is_empty());

        // Both completions counted; only the enabled sink retains records.
        assert_eq!((on.total_events(), off.total_events()), (2, 2));
        assert_eq!(on.snapshot().len(), 2);
        assert!(off.snapshot().is_empty());

        let on_lines = request_total_lines("auditprobeson");
        assert_eq!(on_lines.len(), 2, "{on_lines:?}");
        assert!(
            on_lines.iter().any(|l| l.contains("code=\"404\"")),
            "{on_lines:?}"
        );
        assert!(
            on_lines.iter().any(|l| l.contains("code=\"403\"")),
            "{on_lines:?}"
        );
        assert!(on_lines.iter().any(|l| l.contains("version=\"v1beta1\"")));
        assert_eq!(request_total_lines("auditprobesoff"), on_lines);
    }

    /// A file-only sink (ring off) writes exactly the JSON lines a sink with
    /// a ring writes, and records the same `seq` order.
    #[test]
    fn file_only_sink_writes_the_same_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with_ring = dir.path().join("ring.log");
        let file_only = dir.path().join("file-only.log");
        let a = AuditSink::new(64, Some(with_ring.as_path())).expect("sink");
        let b = AuditSink::new(0, Some(file_only.as_path())).expect("sink");
        assert!(b.enabled());
        for code in [200, 404, 422] {
            a.record_completion(probe_completion(code));
            b.record_completion(probe_completion(code));
        }
        assert!(b.snapshot().is_empty());
        let strip = |path: &Path| -> Vec<serde_json::Value> {
            std::fs::read_to_string(path)
                .expect("read audit log")
                .lines()
                .map(|l| {
                    let mut v: serde_json::Value = serde_json::from_str(l).expect("json");
                    if let Some(obj) = v.as_object_mut() {
                        obj.remove("timestampUnixMs");
                    }
                    v
                })
                .collect()
        };
        let ring_lines = strip(&with_ring);
        assert_eq!(ring_lines.len(), 3);
        assert_eq!(ring_lines, strip(&file_only));
        let mut expected = String::new();
        for rec in a.snapshot() {
            expected.push_str(&rec.to_json_line());
            expected.push('\n');
        }
        assert_eq!(std::fs::read_to_string(&with_ring).expect("read"), expected);
    }
}
