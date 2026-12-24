//! Kubernetes compatibility differential oracle.
//!
//! Three pieces plug together:
//!
//! 1. [`K8sModelOracle`] — a small, obviously-correct in-memory state machine of the
//!    Kubernetes REST/watch semantics RustKube must reproduce: dense, monotonic
//!    `resourceVersion`s, `409 AlreadyExists` / `409 Conflict` CAS, `404 NotFound`,
//!    `410 Expired` below the compaction floor, ordered watch delivery, label-selector
//!    transition synthesis (`ADDED` on enter, `DELETED` with the previous object on
//!    exit), and WatchList (`sendInitialEvents=true` + `initial-events-end` bookmark).
//! 2. [`StoreBackedApi`] — the Phase-0 RustKube handler: the same REST verbs
//!    implemented on top of any [`KvStore`] (simulated or real), bytes-only, with
//!    `resourceVersion` stamped out-of-band from `mod_rev` (ADR-013).
//! 3. [`GoldenTranscript`] — a `serde_json` request/response/event transcript format.
//!    Transcripts are recorded from an upstream `kube-apiserver` (or a live K3s
//!    cluster) and [`replay`]ed against any [`ApiHandler`] with field-normalising
//!    diffs: volatile fields (`uid`, `creationTimestamp`, `managedFields`, Status
//!    `message`) are ignored, `resourceVersion`s are compared by *rank* (so upstream
//!    etcd RVs and RustKube's `10^12`-based RVs compare equal when their ordering
//!    matches), while status codes, reasons, payloads and event sequences are strict.
//!
//! Plus two reusable checkers: [`SelectorWatchFilter`] (store event → Kubernetes
//! event under a label selector) and [`LeaseModel`] (Lease tenure mutual exclusion).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use bytes::Bytes;
use rk_meta_soa::{LabelSelector, Op, Requirement};
use rk_store_api::{
    KvEntry, KvStore, Revision, StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::scheduler::block_on;

/// Annotation marking the end of WatchList initial events.
pub const INITIAL_EVENTS_END: &str = "k8s.io/initial-events-end";

// ---------------------------------------------------------------------------
// Request / response model
// ---------------------------------------------------------------------------

/// A Kubernetes REST request (the subset exercised by Phases 1–3 oracles).
///
/// String fields may contain `"$rv:N"` (the `metadata.resourceVersion` of step
/// `N`'s response body) or `"$rv:N:event:M"` placeholders, resolved at replay time
/// against the *actual* responses of the handler under test.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum ApiRequest {
    /// `POST /api/v1/namespaces/{ns}/{resource}` (or `.../{name}/{subresource}`).
    Create {
        /// Optional API group/version (e.g. `"policy/v1"`); `None` means core `v1`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_group: Option<String>,
        /// Plural resource, e.g. `configmaps`, `pods`.
        resource: String,
        /// Namespace.
        namespace: String,
        /// Target object name for subresource POSTs (e.g. `pods/{name}/binding`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional subresource, e.g. `"binding"`, `"eviction"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subresource: Option<String>,
        /// Object body.
        body: Value,
    },
    /// `GET .../{name}` (or `.../{name}/{subresource}`).
    Get {
        /// Optional API group/version (`None` means core `v1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_group: Option<String>,
        /// Plural resource.
        resource: String,
        /// Namespace.
        namespace: String,
        /// Name.
        name: String,
        /// Optional subresource, e.g. `"status"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subresource: Option<String>,
    },
    /// `PUT .../{name}` (or `.../{name}/{subresource}`; CAS when `body.metadata.resourceVersion` is set).
    Update {
        /// Optional API group/version (`None` means core `v1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_group: Option<String>,
        /// Plural resource.
        resource: String,
        /// Namespace.
        namespace: String,
        /// Name.
        name: String,
        /// Optional subresource, e.g. `"status"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subresource: Option<String>,
        /// Full object body.
        body: Value,
    },
    /// `DELETE .../{name}` with optional `preconditions.resourceVersion`.
    Delete {
        /// Optional API group/version (`None` means core `v1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_group: Option<String>,
        /// Plural resource.
        resource: String,
        /// Namespace.
        namespace: String,
        /// Name.
        name: String,
        /// Optional subresource (rejected with `404 NotFound` when unknown).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subresource: Option<String>,
        /// Precondition.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_version: Option<String>,
    },
    /// `GET .../{resource}?labelSelector=`
    List {
        /// Optional API group/version (`None` means core `v1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_group: Option<String>,
        /// Plural resource.
        resource: String,
        /// Namespace.
        namespace: String,
        /// Label selector.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label_selector: Option<String>,
    },
    /// `GET .../{resource}?watch=1&resourceVersion=&labelSelector=&sendInitialEvents=`.
    /// Returns every event available *now* (non-blocking drain).
    Watch {
        /// Optional API group/version (`None` means core `v1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_group: Option<String>,
        /// Plural resource.
        resource: String,
        /// Namespace.
        namespace: String,
        /// Start after this RV (ignored with `send_initial_events`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_version: Option<String>,
        /// Label selector.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label_selector: Option<String>,
        /// WatchList mode.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        send_initial_events: bool,
    },
    /// Out-of-band storage compaction to the current revision (`etcdctl compact`).
    Compact,
}

/// One watch event on the wire.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WatchRecord {
    /// `ADDED` / `MODIFIED` / `DELETED` / `BOOKMARK` / `ERROR`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Event object (a `Status` for `ERROR`).
    pub object: Value,
}

/// A response: HTTP status, body and (for watches) events.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApiResponse {
    /// HTTP status code.
    pub code: u16,
    /// Response body.
    #[serde(default)]
    pub body: Value,
    /// Watch events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<WatchRecord>,
}

impl ApiResponse {
    fn ok(code: u16, body: Value) -> Self {
        ApiResponse {
            code,
            body,
            events: Vec::new(),
        }
    }

    fn watch(events: Vec<WatchRecord>) -> Self {
        ApiResponse {
            code: 200,
            body: Value::Null,
            events,
        }
    }

    /// `metadata.resourceVersion` of the body, if any.
    pub fn body_rv(&self) -> Option<&str> {
        self.body
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
    }
}

/// Anything that serves Kubernetes REST requests.
pub trait ApiHandler {
    /// Serve one request.
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse;
}

// ---------------------------------------------------------------------------
// Shared Kubernetes object helpers
// ---------------------------------------------------------------------------

/// `(apiVersion, kind)` for a plural resource.
pub fn type_meta(resource: &str) -> (String, String) {
    match resource {
        "configmaps" => ("v1".into(), "ConfigMap".into()),
        "secrets" => ("v1".into(), "Secret".into()),
        "pods" => ("v1".into(), "Pod".into()),
        "services" => ("v1".into(), "Service".into()),
        "leases" => ("coordination.k8s.io/v1".into(), "Lease".into()),
        "poddisruptionbudgets" => ("policy/v1".into(), "PodDisruptionBudget".into()),
        other => {
            let singular = other.strip_suffix('s').unwrap_or(other);
            let mut c = singular.chars();
            let kind = c
                .next()
                .map(|f| {
                    let mut s = String::with_capacity(singular.len());
                    s.push(f.to_ascii_uppercase());
                    s.push_str(c.as_str());
                    s
                })
                .unwrap_or_default();
            ("v1".into(), kind)
        }
    }
}

fn status(code: u16, reason: &str, message: &str, name: Option<&str>, resource: &str) -> Value {
    let mut s = json!({
        "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
        "message": message, "reason": reason, "code": code,
    });
    if let Some(name) = name {
        s["details"] = json!({ "name": name, "kind": resource });
    }
    s
}

fn not_found(resource: &str, name: &str) -> ApiResponse {
    ApiResponse::ok(
        404,
        status(
            404,
            "NotFound",
            &format!("{resource} \"{name}\" not found"),
            Some(name),
            resource,
        ),
    )
}

fn already_exists(resource: &str, name: &str) -> ApiResponse {
    ApiResponse::ok(
        409,
        status(
            409,
            "AlreadyExists",
            &format!("{resource} \"{name}\" already exists"),
            Some(name),
            resource,
        ),
    )
}

fn conflict(resource: &str, name: &str) -> ApiResponse {
    let msg = format!(
        "Operation cannot be fulfilled on {resource} \"{name}\": the object has been modified; please apply your changes to the latest version and try again"
    );
    ApiResponse::ok(409, status(409, "Conflict", &msg, Some(name), resource))
}

/// Upstream `genericregistry/store.go` reports failed DELETE preconditions with the
/// singular `Kind` (e.g. `"ConfigMap"`) in `Status.details.kind`, unlike PUT CAS
/// conflicts which report the plural resource (`"configmaps"`).
fn delete_precondition_conflict(resource: &str, name: &str) -> ApiResponse {
    let (_, kind) = type_meta(resource);
    let msg = format!(
        "Operation cannot be fulfilled on {kind} \"{name}\": the ResourceVersion in the precondition does not match the ResourceVersion in record. The object might have been modified"
    );
    ApiResponse::ok(409, status(409, "Conflict", &msg, Some(name), &kind))
}

fn bad_request(resource: &str, msg: &str) -> ApiResponse {
    ApiResponse::ok(400, status(400, "BadRequest", msg, None, resource))
}

fn unprocessable(resource: &str, name: Option<&str>, msg: &str) -> ApiResponse {
    ApiResponse::ok(422, status(422, "Invalid", msg, name, resource))
}

fn subresource_not_found(verb: &str, resource: &str, subresource: &str) -> ApiResponse {
    let target = if subresource.is_empty() {
        resource.to_owned()
    } else {
        format!("{resource}/{subresource}")
    };
    ApiResponse::ok(
        404,
        status(
            404,
            "NotFound",
            &format!("the server could not find the requested resource ({verb} {target})"),
            None,
            resource,
        ),
    )
}

fn supports_status_subresource(resource: &str) -> bool {
    matches!(
        resource,
        "pods"
            | "poddisruptionbudgets"
            | "nodes"
            | "services"
            | "namespaces"
            | "deployments"
            | "replicasets"
            | "statefulsets"
            | "daemonsets"
            | "jobs"
            | "cronjobs"
            | "persistentvolumes"
            | "persistentvolumeclaims"
            | "replicationcontrollers"
            | "horizontalpodautoscalers"
            | "ingresses"
    )
}

fn tracks_generation(resource: &str) -> bool {
    supports_status_subresource(resource)
}

/// Validate `(verb, resource, name, subresource)` before touching the store.
/// Unknown or unsupported subresources always return `404 NotFound`.
fn validate_subresource(
    verb: &str,
    resource: &str,
    name: Option<&str>,
    subresource: Option<&str>,
) -> Result<(), ApiResponse> {
    match subresource {
        None => {
            if verb == "create" && name.is_some() {
                return Err(subresource_not_found(verb, resource, ""));
            }
            Ok(())
        }
        Some("status") => {
            if matches!(verb, "get" | "update") && supports_status_subresource(resource) {
                Ok(())
            } else {
                Err(subresource_not_found(verb, resource, "status"))
            }
        }
        Some("binding") => {
            if verb == "create" && resource == "pods" && name.is_some() {
                Ok(())
            } else {
                Err(subresource_not_found(verb, resource, "binding"))
            }
        }
        Some("eviction") => {
            if verb == "create" && resource == "pods" && name.is_some() {
                Ok(())
            } else {
                Err(subresource_not_found(verb, resource, "eviction"))
            }
        }
        Some(other) => Err(subresource_not_found(verb, resource, other)),
    }
}

fn eviction_too_many_requests(pdb: &Value) -> ApiResponse {
    let pdb_name = pdb
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let cause_msg = match (
        pdb.pointer("/status/desiredHealthy")
            .and_then(Value::as_i64),
        pdb.pointer("/status/currentHealthy")
            .and_then(Value::as_i64),
    ) {
        (Some(desired), Some(current)) => {
            format!(
                "The disruption budget {pdb_name} needs {desired} healthy pods and has {current} currently"
            )
        }
        _ => format!("The disruption budget {pdb_name} currently allows 0 disruptions"),
    };
    ApiResponse::ok(
        429,
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": "Cannot evict pod as it would violate the pod's disruption budget.",
            "reason": "TooManyRequests",
            "details": {
                "causes": [
                    {
                        "reason": "DisruptionBudget",
                        "message": cause_msg
                    }
                ]
            },
            "code": 429
        }),
    )
}

/// Convert a Kubernetes `metav1.LabelSelector` JSON object (`matchLabels` + `matchExpressions`)
/// into a [`LabelSelector`]. A missing/null selector matches nothing (returns `None`).
fn pdb_selector(pdb: &Value) -> Option<LabelSelector> {
    let sel = pdb.pointer("/spec/selector")?.as_object()?;
    let mut reqs = Vec::new();
    if let Some(match_labels) = sel.get("matchLabels").and_then(Value::as_object) {
        for (k, v) in match_labels {
            let val = v.as_str().unwrap_or_default();
            reqs.push(Requirement::new(k.clone(), Op::Eq, [val]));
        }
    }
    if let Some(exprs) = sel.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str)?;
            let op_str = expr.get("operator").and_then(Value::as_str)?;
            let op = match op_str {
                "In" => Op::In,
                "NotIn" => Op::NotIn,
                "Exists" => Op::Exists,
                "DoesNotExist" => Op::DoesNotExist,
                _ => return None,
            };
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            reqs.push(Requirement::new(key, op, vals));
        }
    }
    Some(LabelSelector::new(reqs))
}

fn is_terminal_pod(pod: &Value) -> bool {
    matches!(
        pod.pointer("/status/phase").and_then(Value::as_str),
        Some("Succeeded" | "Failed")
    )
}

fn parse_int_or_percent(val: &Value, total: usize, round_up: bool) -> Option<usize> {
    if let Some(n) = val.as_i64() {
        return Some(usize::try_from(n.max(0)).unwrap_or(0));
    }
    if let Some(s) = val.as_str() {
        if let Some(pct_str) = s.trim().strip_suffix('%') {
            if let Ok(pct) = pct_str.trim().parse::<usize>() {
                let prod = total.saturating_mul(pct);
                return Some(if round_up {
                    prod.div_ceil(100)
                } else {
                    prod / 100
                });
            }
        } else if let Ok(n) = s.trim().parse::<usize>() {
            return Some(n);
        }
    }
    None
}

/// Evaluate all `PodDisruptionBudget`s in the pod's namespace against an eviction request.
/// Returns `Err(429 TooManyRequests)` if any matching PDB forbids disruption; otherwise returns
/// `(pdb_name, updated_pdb)` pairs for matching PDBs whose `status.disruptionsAllowed > 0`
/// must be decremented when the eviction succeeds.
fn check_pdb_eviction(
    pod: &Value,
    pdbs: &[(String, Value)],
    pods_in_ns: &[Value],
) -> Result<Vec<(String, Value)>, ApiResponse> {
    if is_terminal_pod(pod) {
        return Ok(Vec::new());
    }
    let pod_labels = labels_of(pod);
    let mut decrements = Vec::new();
    for (pdb_name, pdb) in pdbs {
        let Some(sel) = pdb_selector(pdb) else {
            continue;
        };
        if !sel.matches_pairs(&pod_labels) {
            continue;
        }
        if let Some(allowed) = pdb
            .pointer("/status/disruptionsAllowed")
            .and_then(Value::as_i64)
        {
            if allowed <= 0 {
                return Err(eviction_too_many_requests(pdb));
            }
            let mut updated = pdb.clone();
            if let Some(st) = updated.get_mut("status").and_then(Value::as_object_mut) {
                st.insert("disruptionsAllowed".into(), json!(allowed - 1));
            }
            decrements.push((pdb_name.clone(), updated));
            continue;
        }
        let matching_active = pods_in_ns
            .iter()
            .filter(|p| !is_terminal_pod(p) && sel.matches_pairs(&labels_of(p)))
            .count();
        if let Some(max_unavail) = pdb.pointer("/spec/maxUnavailable") {
            if let Some(limit) = parse_int_or_percent(max_unavail, matching_active, false) {
                if limit == 0 {
                    return Err(eviction_too_many_requests(pdb));
                }
            }
        }
        if let Some(min_avail) = pdb.pointer("/spec/minAvailable") {
            if let Some(required) = parse_int_or_percent(min_avail, matching_active, true) {
                if matching_active.saturating_sub(1) < required {
                    return Err(eviction_too_many_requests(pdb));
                }
            }
        }
    }
    Ok(decrements)
}

fn expired_event(requested: u64, floor: u64) -> WatchRecord {
    let mut s = status(
        410,
        "Expired",
        &format!("too old resource version: {requested} ({floor})"),
        None,
        "",
    );
    s.as_object_mut().expect("object").remove("details");
    WatchRecord {
        kind: "ERROR".into(),
        object: s,
    }
}

fn store_error(resource: &str, name: &str, e: &StoreError) -> ApiResponse {
    match e {
        StoreError::NotFound => not_found(resource, name),
        StoreError::Conflict { .. } => conflict(resource, name),
        other => ApiResponse::ok(
            other.http_status(),
            status(
                other.http_status(),
                other.reason(),
                &other.to_string(),
                Some(name),
                resource,
            ),
        ),
    }
}

fn delete_success(resource: &str, name: &str, uid: &Value) -> Value {
    json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Success",
           "details": {"name": name, "kind": resource, "uid": uid}})
}

fn created_status() -> ApiResponse {
    ApiResponse::ok(
        201,
        json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Success", "code": 201}),
    )
}

fn binding_conflict(name: &str, node: &str) -> ApiResponse {
    let msg = format!(
        "Operation cannot be fulfilled on pods/binding \"{name}\": pod {name} is already assigned to node \"{node}\""
    );
    ApiResponse::ok(
        409,
        status(409, "Conflict", &msg, Some(name), "pods/binding"),
    )
}

/// Return `obj` with `metadata.resourceVersion` set to `rv`.
pub fn with_rv(obj: &Value, rv: u64) -> Value {
    let mut o = obj.clone();
    if let Some(m) = o.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert("resourceVersion".into(), Value::String(rv.to_string()));
    }
    o
}

fn list_item(obj: Value) -> Value {
    let mut o = obj;
    if let Some(m) = o.as_object_mut() {
        m.remove("apiVersion");
        m.remove("kind");
    }
    o
}

fn bookmark(resource: &str, rv: u64) -> WatchRecord {
    let (api_version, kind) = type_meta(resource);
    WatchRecord {
        kind: "BOOKMARK".into(),
        object: json!({"kind": kind, "apiVersion": api_version,
                       "metadata": {"resourceVersion": rv.to_string(), "annotations": {INITIAL_EVENTS_END: "true"}}}),
    }
}

/// Label pairs of a JSON object (`metadata.labels`).
pub fn labels_of(obj: &Value) -> Vec<(String, String)> {
    obj.pointer("/metadata/labels")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

/// Label pairs of a JSON-encoded object.
pub fn labels_of_bytes(raw: &[u8]) -> Vec<(String, String)> {
    serde_json::from_slice::<Value>(raw)
        .map(|v| labels_of(&v))
        .unwrap_or_default()
}

fn parse_selector(resource: &str, raw: Option<&str>) -> Result<LabelSelector, ApiResponse> {
    LabelSelector::parse(raw.unwrap_or("")).map_err(|e| bad_request(resource, &e.to_string()))
}

/// Selector transition: given whether the old/new object matched (`None` = absent),
/// the Kubernetes event type to emit (`None` = suppress).
pub fn selector_transition(
    prev_matches: Option<bool>,
    cur_matches: Option<bool>,
) -> Option<&'static str> {
    match (prev_matches.unwrap_or(false), cur_matches) {
        (false, Some(true)) => Some("ADDED"),
        (true, Some(true)) => Some("MODIFIED"),
        (true, Some(false) | None) => Some("DELETED"),
        (false, _) => None,
    }
}

fn prepare_new(
    resource: &str,
    namespace: &str,
    body: &Value,
    uid: String,
    created: &str,
) -> Result<(String, Value), ApiResponse> {
    let mut obj = body.clone();
    let Some(name) = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return Err(bad_request(resource, "metadata.name is required"));
    };
    let (api_version, kind) = type_meta(resource);
    let o = obj
        .as_object_mut()
        .ok_or_else(|| bad_request(resource, "body must be an object"))?;
    o.entry("apiVersion").or_insert(Value::String(api_version));
    o.entry("kind").or_insert(Value::String(kind));
    let m = o
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .expect("name present");
    m.insert("namespace".into(), Value::String(namespace.into()));
    m.insert("uid".into(), Value::String(uid));
    m.insert("creationTimestamp".into(), Value::String(created.into()));
    if tracks_generation(resource) {
        m.insert("generation".into(), json!(1));
    }
    m.remove("resourceVersion");
    Ok((name, obj))
}

/// Build the stored form of an update: body fields, identity carried from `current`.
/// For resources that track `metadata.generation`, increments `generation` iff `spec` changes
/// and preserves existing `status`.
fn prepare_update(
    resource: &str,
    namespace: &str,
    name: &str,
    body: &Value,
    current: &Value,
) -> Value {
    let mut obj = body.clone();
    if let Some(o) = obj.as_object_mut() {
        for k in ["apiVersion", "kind"] {
            if let Some(v) = current.get(k) {
                o.entry(k).or_insert(v.clone());
            }
        }
        let m = o
            .entry("metadata")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(m) = m.as_object_mut() {
            m.insert("name".into(), Value::String(name.into()));
            m.insert("namespace".into(), Value::String(namespace.into()));
            for k in ["uid", "creationTimestamp"] {
                if let Some(v) = current.pointer(&format!("/metadata/{k}")) {
                    m.insert(k.into(), v.clone());
                }
            }
            if tracks_generation(resource) {
                let prev_gen = current
                    .pointer("/metadata/generation")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let next_gen = if body.get("spec") != current.get("spec") {
                    prev_gen + 1
                } else {
                    prev_gen
                };
                m.insert("generation".into(), json!(next_gen));
            }
            m.remove("resourceVersion");
        }
        if supports_status_subresource(resource) {
            if let Some(st) = current.get("status") {
                o.insert("status".into(), st.clone());
            }
        }
    }
    obj
}

/// Build the stored form of a `/status` subresource update: only `status` changes;
/// `spec` and `metadata` identity (including `generation`) are preserved from `current`.
fn prepare_status_update(body: &Value, current: &Value) -> Value {
    let mut obj = current.clone();
    if let Some(o) = obj.as_object_mut() {
        let new_status = body
            .get("status")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));
        o.insert("status".into(), new_status);
    }
    obj
}

/// Validate a `v1/Binding` request payload: `metadata.name` (when present and non-empty)
/// must match the URL pod name, `target.kind` must be `"Node"` if present, and
/// `target.name` must be a non-empty string.
fn validate_binding_body<'a>(target_name: &str, body: &'a Value) -> Result<&'a str, ApiResponse> {
    if let Some(meta_name) = body.pointer("/metadata/name").filter(|v| !v.is_null()) {
        let Some(name_str) = meta_name.as_str() else {
            return Err(bad_request(
                "pods/binding",
                &format!(
                    "the name of the object ({meta_name}) does not match the name on the URL ({target_name})"
                ),
            ));
        };
        if !name_str.is_empty() && name_str != target_name {
            return Err(bad_request(
                "pods/binding",
                &format!(
                    "the name of the object ({name_str}) does not match the name on the URL ({target_name})"
                ),
            ));
        }
    }
    if let Some(kind_val) = body.pointer("/target/kind").filter(|v| !v.is_null()) {
        if kind_val.as_str() != Some("Node") {
            return Err(unprocessable(
                "Binding",
                Some(target_name),
                &format!(
                    "Binding \"{target_name}\" is invalid: target.kind: Unsupported value: {kind_val}: supported values: \"Node\""
                ),
            ));
        }
    }
    let Some(node) = body
        .pointer("/target/name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return Err(unprocessable(
            "Binding",
            Some(target_name),
            &format!("Binding \"{target_name}\" is invalid: target.name: Required value"),
        ));
    };
    Ok(node)
}

/// Apply a validated `v1/Binding` target node to a Pod, rejecting if already bound.
fn apply_binding(current: &Value, target_node: &str) -> Result<Value, String> {
    if let Some(existing) = current
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Err(existing.to_owned());
    }
    let mut obj = current.clone();
    if let Some(o) = obj.as_object_mut() {
        let spec = o.entry("spec").or_insert_with(|| Value::Object(Map::new()));
        if let Some(s) = spec.as_object_mut() {
            s.insert("nodeName".into(), Value::String(target_node.to_owned()));
        }
        let st = o
            .entry("status")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(st_obj) = st.as_object_mut() {
            let conds = st_obj
                .entry("conditions")
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = conds.as_array_mut() {
                arr.retain(|c| c.get("type").and_then(Value::as_str) != Some("PodScheduled"));
                arr.push(json!({
                    "type": "PodScheduled",
                    "status": "True",
                    "lastProbeTime": null,
                    "lastTransitionTime": "1970-01-01T00:00:00Z"
                }));
            }
        }
    }
    Ok(obj)
}

fn parse_rv(raw: &str) -> Option<u64> {
    raw.parse().ok()
}

// ---------------------------------------------------------------------------
// Reference model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ModelObj {
    obj: Value,
    mod_rev: u64,
}

#[derive(Clone, Debug)]
struct ModelEvent {
    rev: u64,
    resource: String,
    namespace: String,
    prev: Option<Value>,
    cur: Option<Value>,
}

/// Authoritative in-memory reference model of Kubernetes API semantics.
#[derive(Clone, Debug)]
pub struct K8sModelOracle {
    rev: u64,
    compacted: u64,
    objects: BTreeMap<(String, String, String), ModelObj>,
    events: Vec<ModelEvent>,
    uid_seq: u64,
}

impl Default for K8sModelOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl K8sModelOracle {
    /// Empty model at revision `10^12`.
    pub fn new() -> Self {
        K8sModelOracle {
            rev: rk_store_api::INITIAL_REVISION,
            compacted: rk_store_api::INITIAL_REVISION,
            objects: BTreeMap::new(),
            events: Vec::new(),
            uid_seq: 0,
        }
    }

    /// Current revision.
    pub fn revision(&self) -> u64 {
        self.rev
    }

    fn key(resource: &str, ns: &str, name: &str) -> (String, String, String) {
        (resource.into(), ns.into(), name.into())
    }

    fn commit(&mut self, resource: &str, namespace: &str, name: &str, cur: Option<Value>) -> u64 {
        self.rev += 1;
        let key = Self::key(resource, namespace, name);
        let prev = match &cur {
            Some(obj) => self.objects.insert(
                key,
                ModelObj {
                    obj: obj.clone(),
                    mod_rev: self.rev,
                },
            ),
            None => self.objects.remove(&key),
        }
        .map(|p| p.obj);
        self.events.push(ModelEvent {
            rev: self.rev,
            resource: resource.into(),
            namespace: namespace.into(),
            prev,
            cur,
        });
        self.rev
    }

    fn matching<'a>(
        &'a self,
        resource: &'a str,
        namespace: &'a str,
        sel: &'a LabelSelector,
    ) -> impl Iterator<Item = &'a ModelObj> + 'a {
        self.objects
            .iter()
            .filter(move |((r, n, _), _)| r == resource && n == namespace)
            .map(|(_, o)| o)
            .filter(move |o| sel.matches_pairs(&labels_of(&o.obj)))
    }
}

impl K8sModelOracle {
    fn handle_create_subresource(
        &mut self,
        resource: &str,
        namespace: &str,
        target_name: &str,
        sub: &str,
        body: &Value,
    ) -> ApiResponse {
        match sub {
            "binding" => {
                let target_node = match validate_binding_body(target_name, body) {
                    Ok(n) => n,
                    Err(r) => return r,
                };
                let Some(cur) = self
                    .objects
                    .get(&Self::key(resource, namespace, target_name))
                    .cloned()
                else {
                    return not_found(resource, target_name);
                };
                match apply_binding(&cur.obj, target_node) {
                    Ok(bound) => {
                        self.commit(resource, namespace, target_name, Some(bound));
                        created_status()
                    }
                    Err(existing_node) => binding_conflict(target_name, &existing_node),
                }
            }
            "eviction" => {
                let Some(cur) = self
                    .objects
                    .get(&Self::key(resource, namespace, target_name))
                    .cloned()
                else {
                    return not_found(resource, target_name);
                };
                let pdbs: Vec<(String, Value)> = self
                    .objects
                    .iter()
                    .filter(|((r, n, _), _)| r == "poddisruptionbudgets" && n == namespace)
                    .map(|((_, _, pdb_name), o)| (pdb_name.clone(), o.obj.clone()))
                    .collect();
                let pods_in_ns: Vec<Value> = self
                    .objects
                    .iter()
                    .filter(|((r, n, _), _)| r == "pods" && n == namespace)
                    .map(|(_, o)| o.obj.clone())
                    .collect();
                let decrements = match check_pdb_eviction(&cur.obj, &pdbs, &pods_in_ns) {
                    Ok(d) => d,
                    Err(blocked) => return blocked,
                };
                for (pdb_name, updated_pdb) in decrements {
                    self.commit(
                        "poddisruptionbudgets",
                        namespace,
                        &pdb_name,
                        Some(updated_pdb),
                    );
                }
                self.commit(resource, namespace, target_name, None);
                created_status()
            }
            other => subresource_not_found("create", resource, other),
        }
    }
    fn handle_create(
        &mut self,
        resource: &str,
        namespace: &str,
        name: Option<&str>,
        subresource: Option<&str>,
        body: &Value,
    ) -> ApiResponse {
        if let Err(resp) = validate_subresource("create", resource, name, subresource) {
            return resp;
        }
        if let (Some(target_name), Some(sub)) = (name, subresource) {
            return self.handle_create_subresource(resource, namespace, target_name, sub, body);
        }
        self.uid_seq += 1;
        let uid = format!("model-{:04}", self.uid_seq);
        let (name, obj) = match prepare_new(resource, namespace, body, uid, "1970-01-01T00:00:00Z")
        {
            Ok(v) => v,
            Err(r) => return r,
        };
        if self
            .objects
            .contains_key(&Self::key(resource, namespace, &name))
        {
            return already_exists(resource, &name);
        }
        let rev = self.commit(resource, namespace, &name, Some(obj.clone()));
        ApiResponse::ok(201, with_rv(&obj, rev))
    }

    fn handle_update(
        &mut self,
        resource: &str,
        namespace: &str,
        name: &str,
        subresource: Option<&str>,
        body: &Value,
    ) -> ApiResponse {
        if let Err(resp) = validate_subresource("update", resource, Some(name), subresource) {
            return resp;
        }
        let Some(cur) = self
            .objects
            .get(&Self::key(resource, namespace, name))
            .cloned()
        else {
            return not_found(resource, name);
        };
        if let Some(rv) = body
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
        {
            if parse_rv(rv) != Some(cur.mod_rev) {
                return conflict(resource, name);
            }
        }
        let obj = if subresource == Some("status") {
            prepare_status_update(body, &cur.obj)
        } else {
            prepare_update(resource, namespace, name, body, &cur.obj)
        };
        let rev = self.commit(resource, namespace, name, Some(obj.clone()));
        ApiResponse::ok(200, with_rv(&obj, rev))
    }

    fn handle_delete(
        &mut self,
        resource: &str,
        namespace: &str,
        name: &str,
        subresource: Option<&str>,
        resource_version: Option<&str>,
    ) -> ApiResponse {
        if let Err(resp) = validate_subresource("delete", resource, Some(name), subresource) {
            return resp;
        }
        let Some(cur) = self
            .objects
            .get(&Self::key(resource, namespace, name))
            .cloned()
        else {
            return not_found(resource, name);
        };
        if resource_version.is_some_and(|rv| parse_rv(rv) != Some(cur.mod_rev)) {
            return delete_precondition_conflict(resource, name);
        }
        self.commit(resource, namespace, name, None);
        ApiResponse::ok(
            200,
            delete_success(
                resource,
                name,
                cur.obj.pointer("/metadata/uid").unwrap_or(&Value::Null),
            ),
        )
    }

    fn handle_watch(
        &self,
        resource: &str,
        namespace: &str,
        resource_version: Option<&str>,
        label_selector: Option<&str>,
        send_initial_events: bool,
    ) -> ApiResponse {
        let sel = match parse_selector(resource, label_selector) {
            Ok(s) => s,
            Err(r) => return r,
        };
        if send_initial_events {
            let mut events: Vec<WatchRecord> = self
                .matching(resource, namespace, &sel)
                .map(|o| WatchRecord {
                    kind: "ADDED".into(),
                    object: with_rv(&o.obj, o.mod_rev),
                })
                .collect();
            events.push(bookmark(resource, self.rev));
            return ApiResponse::watch(events);
        }
        let Some(from) = resource_version.and_then(parse_rv) else {
            return bad_request(resource, "watch requires a numeric resourceVersion");
        };
        if from < self.compacted {
            return ApiResponse::watch(vec![expired_event(from, self.compacted)]);
        }
        let m = |o: &Option<Value>| o.as_ref().map(|v| sel.matches_pairs(&labels_of(v)));
        let events = self
            .events
            .iter()
            .filter(|e| e.rev > from && e.resource == *resource && e.namespace == *namespace)
            .filter_map(|e| {
                let kind = selector_transition(m(&e.prev), m(&e.cur))?;
                let src = if kind == "DELETED" {
                    e.prev.as_ref()
                } else {
                    e.cur.as_ref()
                };
                Some(WatchRecord {
                    kind: kind.into(),
                    object: with_rv(src.expect("present"), e.rev),
                })
            })
            .collect();
        ApiResponse::watch(events)
    }
}

impl ApiHandler for K8sModelOracle {
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse {
        match req {
            ApiRequest::Create {
                resource,
                namespace,
                name,
                subresource,
                body,
                ..
            } => self.handle_create(
                resource,
                namespace,
                name.as_deref(),
                subresource.as_deref(),
                body,
            ),
            ApiRequest::Get {
                resource,
                namespace,
                name,
                subresource,
                ..
            } => {
                if let Err(resp) = validate_subresource(
                    "get",
                    resource,
                    Some(name.as_str()),
                    subresource.as_deref(),
                ) {
                    return resp;
                }
                match self.objects.get(&Self::key(resource, namespace, name)) {
                    Some(o) => ApiResponse::ok(200, with_rv(&o.obj, o.mod_rev)),
                    None => not_found(resource, name),
                }
            }
            ApiRequest::Update {
                resource,
                namespace,
                name,
                subresource,
                body,
                ..
            } => self.handle_update(resource, namespace, name, subresource.as_deref(), body),
            ApiRequest::Delete {
                resource,
                namespace,
                name,
                subresource,
                resource_version,
                ..
            } => self.handle_delete(
                resource,
                namespace,
                name,
                subresource.as_deref(),
                resource_version.as_deref(),
            ),
            ApiRequest::List {
                resource,
                namespace,
                label_selector,
                ..
            } => {
                let sel = match parse_selector(resource, label_selector.as_deref()) {
                    Ok(s) => s,
                    Err(r) => return r,
                };
                let items: Vec<Value> = self
                    .matching(resource, namespace, &sel)
                    .map(|o| list_item(with_rv(&o.obj, o.mod_rev)))
                    .collect();
                let (api_version, kind) = type_meta(resource);
                ApiResponse::ok(
                    200,
                    json!({"kind": format!("{kind}List"), "apiVersion": api_version,
                           "metadata": {"resourceVersion": self.rev.to_string()}, "items": items}),
                )
            }
            ApiRequest::Watch {
                resource,
                namespace,
                resource_version,
                label_selector,
                send_initial_events,
                ..
            } => self.handle_watch(
                resource,
                namespace,
                resource_version.as_deref(),
                label_selector.as_deref(),
                *send_initial_events,
            ),
            ApiRequest::Compact => {
                self.compacted = self.rev;
                let floor = self.compacted;
                self.events.retain(|e| e.rev > floor);
                ApiResponse::ok(200, json!({}))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RustKube handler over a KvStore
// ---------------------------------------------------------------------------

/// Kubernetes event derived from a store event under a label selector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilteredEvent {
    /// `ADDED` / `MODIFIED` / `DELETED` / `BOOKMARK`.
    pub kind: &'static str,
    /// Object bytes to send (previous value for `DELETED`), `None` for bookmarks.
    pub object: Option<KvEntry>,
    /// Event revision (to stamp as `resourceVersion`).
    pub rev: Revision,
}

/// Converts raw store [`WatchEvent`]s (with `prev`) into Kubernetes watch events for
/// a label selector, synthesising `ADDED`/`DELETED` on selector enter/exit exactly as
/// the upstream watch cache does.
#[derive(Clone, Debug)]
pub struct SelectorWatchFilter {
    selector: LabelSelector,
}

impl SelectorWatchFilter {
    /// Filter for `selector`.
    pub fn new(selector: LabelSelector) -> Self {
        SelectorWatchFilter { selector }
    }

    /// Whether a JSON-encoded object matches.
    pub fn matches(&self, raw: &[u8]) -> bool {
        self.selector.matches_pairs(&labels_of_bytes(raw))
    }

    /// Map one store event.
    pub fn apply(&self, ev: &WatchEvent) -> Option<FilteredEvent> {
        let (prev, cur) = match ev {
            WatchEvent::Added { entry } => (None, Some(entry)),
            WatchEvent::Modified { entry, prev } => (Some(&**prev), Some(entry)),
            WatchEvent::Deleted { prev, .. } => (Some(prev), None),
            WatchEvent::Bookmark { rev, .. } => {
                return Some(FilteredEvent {
                    kind: "BOOKMARK",
                    object: None,
                    rev: *rev,
                });
            }
        };
        let kind = selector_transition(
            prev.map(|p| self.matches(&p.value)),
            cur.map(|c| self.matches(&c.value)),
        )?;
        let object = if kind == "DELETED" { prev } else { cur };
        Some(FilteredEvent {
            kind,
            object: object.cloned(),
            rev: ev.rev(),
        })
    }
}

/// Phase-0 RustKube REST handler implemented over a [`KvStore`].
#[derive(Debug)]
pub struct StoreBackedApi<S: KvStore> {
    store: S,
    uid_seq: u64,
}

impl<S: KvStore> StoreBackedApi<S> {
    /// Wrap a store.
    pub fn new(store: S) -> Self {
        StoreBackedApi { store, uid_seq: 0 }
    }

    /// The underlying store.
    pub fn store(&self) -> &S {
        &self.store
    }

    fn key(resource: &str, ns: &str, name: &str) -> Bytes {
        Bytes::from(format!("/registry/{resource}/{ns}/{name}"))
    }

    fn prefix(resource: &str, ns: &str) -> Bytes {
        Bytes::from(format!("/registry/{resource}/{ns}/"))
    }

    fn decode(entry: &KvEntry) -> Value {
        serde_json::from_slice(&entry.value)
            .expect("store holds valid JSON written by this handler")
    }

    fn encode(obj: &Value) -> Bytes {
        Bytes::from(serde_json::to_vec(obj).expect("serialisable"))
    }

    /// CAS loop shared by update/delete: `explicit` precondition → single attempt;
    /// otherwise retry against the latest `mod_rev` to preserve object identity.
    fn cas(
        &mut self,
        resource: &str,
        name: &str,
        key: &Bytes,
        explicit: Option<Option<u64>>,
        is_delete: bool,
        build: impl Fn(&KvEntry) -> TxnRequest,
    ) -> Result<(TxnOutcome, KvEntry), ApiResponse> {
        let on_conflict = || {
            if is_delete {
                delete_precondition_conflict(resource, name)
            } else {
                conflict(resource, name)
            }
        };
        for _ in 0..16 {
            let cur = match block_on(self.store.get(key, None)) {
                Ok((Some(c), _)) => c,
                Ok((None, _)) => return Err(not_found(resource, name)),
                Err(e) => return Err(store_error(resource, name, &e)),
            };
            let mut req = build(&cur);
            if let Some(expect) = explicit {
                match expect {
                    Some(rv) => req.expect = rk_store_api::ExpectRev::Exact(Revision(rv)),
                    None => return Err(on_conflict()),
                }
            }
            match block_on(self.store.txn(req)) {
                Ok(out @ TxnOutcome::Committed { .. }) => return Ok((out, cur)),
                Ok(TxnOutcome::Conflict { current: None, .. }) | Err(StoreError::NotFound) => {
                    return Err(not_found(resource, name));
                }
                Ok(TxnOutcome::Conflict { .. }) if explicit.is_some() => return Err(on_conflict()),
                Ok(TxnOutcome::Conflict { .. }) => continue,
                Err(e) => return Err(store_error(resource, name, &e)),
            }
        }
        Err(on_conflict())
    }

    fn drain(
        &self,
        resource: &str,
        mut w: S::Watch,
        filter: &SelectorWatchFilter,
    ) -> Vec<WatchRecord> {
        let mut out = Vec::new();
        loop {
            match w.try_next() {
                Ok(Some(ev)) => {
                    if let Some(f) = filter.apply(&ev) {
                        let record = match f.object {
                            Some(obj) => WatchRecord {
                                kind: f.kind.into(),
                                object: with_rv(&Self::decode(&obj), f.rev.get()),
                            },
                            None => bookmark(resource, f.rev.get()),
                        };
                        out.push(record);
                    }
                }
                Ok(None) => return out,
                Err(StoreError::Compacted {
                    requested,
                    compacted,
                }) => {
                    out.push(expired_event(requested.get(), compacted.get()));
                    return out;
                }
                Err(e) => {
                    out.push(WatchRecord {
                        kind: "ERROR".into(),
                        object: status(e.http_status(), e.reason(), &e.to_string(), None, resource),
                    });
                    return out;
                }
            }
        }
    }

    fn handle_create_subresource(
        &mut self,
        resource: &str,
        namespace: &str,
        target_name: &str,
        sub: &str,
        body: &Value,
    ) -> ApiResponse {
        let key = Self::key(resource, namespace, target_name);
        match sub {
            "binding" => {
                let target_node = match validate_binding_body(target_name, body) {
                    Ok(n) => n,
                    Err(r) => return r,
                };
                for _ in 0..16 {
                    let cur = match block_on(self.store.get(&key, None)) {
                        Ok((Some(c), _)) => c,
                        Ok((None, _)) => return not_found(resource, target_name),
                        Err(e) => return store_error(resource, target_name, &e),
                    };
                    let bound = match apply_binding(&Self::decode(&cur), target_node) {
                        Ok(v) => v,
                        Err(existing_node) => return binding_conflict(target_name, &existing_node),
                    };
                    match block_on(self.store.txn(TxnRequest::update(
                        key.clone(),
                        cur.mod_rev,
                        Self::encode(&bound),
                    ))) {
                        Ok(TxnOutcome::Committed { .. }) => return created_status(),
                        Ok(TxnOutcome::Conflict { current: None, .. })
                        | Err(StoreError::NotFound) => return not_found(resource, target_name),
                        Ok(TxnOutcome::Conflict { .. }) => continue,
                        Err(e) => return store_error(resource, target_name, &e),
                    }
                }
                conflict(resource, target_name)
            }
            "eviction" => {
                'evict: for _ in 0..16 {
                    let cur = match block_on(self.store.get(&key, None)) {
                        Ok((Some(c), _)) => c,
                        Ok((None, _)) => return not_found(resource, target_name),
                        Err(e) => return store_error(resource, target_name, &e),
                    };
                    let pod = Self::decode(&cur);
                    let pdb_entries = match block_on(self.store.list_page(
                        &Self::prefix("poddisruptionbudgets", namespace),
                        None,
                        0,
                        None,
                    )) {
                        Ok(page) => page.entries,
                        Err(e) => return store_error("poddisruptionbudgets", "", &e),
                    };
                    let mut decrements = Vec::new();
                    if !pdb_entries.is_empty() {
                        let pdbs: Vec<(String, Value)> = pdb_entries
                            .iter()
                            .map(|e| {
                                let val = Self::decode(e);
                                let name = val
                                    .pointer("/metadata/name")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                (name, val)
                            })
                            .collect();
                        let pods_in_ns = match block_on(self.store.list_page(
                            &Self::prefix("pods", namespace),
                            None,
                            0,
                            None,
                        )) {
                            Ok(page) => page.entries.iter().map(Self::decode).collect::<Vec<_>>(),
                            Err(e) => return store_error("pods", "", &e),
                        };
                        decrements = match check_pdb_eviction(&pod, &pdbs, &pods_in_ns) {
                            Ok(d) => d,
                            Err(blocked) => return blocked,
                        };
                    }
                    for (pdb_name, updated_pdb) in decrements {
                        let pdb_key = Self::key("poddisruptionbudgets", namespace, &pdb_name);
                        let Some(entry) = pdb_entries.iter().find(|e| e.key == pdb_key) else {
                            continue 'evict;
                        };
                        match block_on(self.store.txn(TxnRequest::update(
                            pdb_key,
                            entry.mod_rev,
                            Self::encode(&updated_pdb),
                        ))) {
                            Ok(TxnOutcome::Committed { .. }) => {}
                            Ok(TxnOutcome::Conflict { .. }) => continue 'evict,
                            Err(e) => return store_error("poddisruptionbudgets", &pdb_name, &e),
                        }
                    }
                    let mut del_rev = cur.mod_rev;
                    for _ in 0..16 {
                        match block_on(
                            self.store
                                .txn(TxnRequest::delete(key.clone(), Some(del_rev))),
                        ) {
                            Ok(TxnOutcome::Committed { .. }) => return created_status(),
                            Ok(TxnOutcome::Conflict { current: None, .. })
                            | Err(StoreError::NotFound) => return not_found(resource, target_name),
                            Ok(TxnOutcome::Conflict {
                                current: Some(latest),
                                ..
                            }) => {
                                del_rev = latest.mod_rev;
                            }
                            Err(e) => return store_error(resource, target_name, &e),
                        }
                    }
                    return conflict(resource, target_name);
                }
                conflict(resource, target_name)
            }
            other => subresource_not_found("create", resource, other),
        }
    }
    fn handle_create(
        &mut self,
        resource: &str,
        namespace: &str,
        name: Option<&str>,
        subresource: Option<&str>,
        body: &Value,
    ) -> ApiResponse {
        if let Err(resp) = validate_subresource("create", resource, name, subresource) {
            return resp;
        }
        if let (Some(target_name), Some(sub)) = (name, subresource) {
            return self.handle_create_subresource(resource, namespace, target_name, sub, body);
        }
        self.uid_seq += 1;
        let uid = format!("{:08x}-0000-4000-8000-{:012x}", self.uid_seq, self.uid_seq);
        let (name, obj) = match prepare_new(resource, namespace, body, uid, "2026-01-01T00:00:00Z")
        {
            Ok(v) => v,
            Err(r) => return r,
        };
        match block_on(self.store.txn(TxnRequest::create(
            Self::key(resource, namespace, &name),
            Self::encode(&obj),
        ))) {
            Ok(TxnOutcome::Committed { rev, .. }) => ApiResponse::ok(201, with_rv(&obj, rev.get())),
            Ok(TxnOutcome::Conflict { .. }) => already_exists(resource, &name),
            Err(e) => store_error(resource, &name, &e),
        }
    }

    fn handle_update(
        &mut self,
        resource: &str,
        namespace: &str,
        name: &str,
        subresource: Option<&str>,
        body: &Value,
    ) -> ApiResponse {
        if let Err(resp) = validate_subresource("update", resource, Some(name), subresource) {
            return resp;
        }
        let key = Self::key(resource, namespace, name);
        let explicit = body
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .map(parse_rv);
        let is_status = subresource == Some("status");
        let result = self.cas(resource, name, &key, explicit, false, |cur| {
            let decoded = Self::decode(cur);
            let obj = if is_status {
                prepare_status_update(body, &decoded)
            } else {
                prepare_update(resource, namespace, name, body, &decoded)
            };
            TxnRequest::update(key.clone(), cur.mod_rev, Self::encode(&obj))
        });
        match result {
            Ok((
                TxnOutcome::Committed {
                    current: Some(e), ..
                },
                _,
            )) => ApiResponse::ok(200, with_rv(&Self::decode(&e), e.mod_rev.get())),
            Ok(_) => ApiResponse::ok(
                500,
                status(
                    500,
                    "InternalError",
                    "put commit returned no entry",
                    Some(name),
                    resource,
                ),
            ),
            Err(r) => r,
        }
    }

    fn handle_list(
        &self,
        resource: &str,
        namespace: &str,
        label_selector: Option<&str>,
    ) -> ApiResponse {
        let sel = match parse_selector(resource, label_selector) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let filter = SelectorWatchFilter::new(sel);
        match block_on(
            self.store
                .list_page(&Self::prefix(resource, namespace), None, 0, None),
        ) {
            Ok(page) => {
                let items: Vec<Value> = page
                    .entries
                    .iter()
                    .filter(|e| filter.matches(&e.value))
                    .map(|e| list_item(with_rv(&Self::decode(e), e.mod_rev.get())))
                    .collect();
                let (api_version, kind) = type_meta(resource);
                ApiResponse::ok(
                    200,
                    json!({"kind": format!("{kind}List"), "apiVersion": api_version,
                           "metadata": {"resourceVersion": page.rev.get().to_string()}, "items": items}),
                )
            }
            Err(e) => store_error(resource, "", &e),
        }
    }

    fn handle_watch(
        &self,
        resource: &str,
        namespace: &str,
        resource_version: Option<&str>,
        label_selector: Option<&str>,
        send_initial_events: bool,
    ) -> ApiResponse {
        let sel = match parse_selector(resource, label_selector) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let filter = SelectorWatchFilter::new(sel);
        let prefix = Self::prefix(resource, namespace);
        let cursor = if send_initial_events {
            self.store.watch_list(&prefix)
        } else {
            let Some(from) = resource_version.and_then(parse_rv) else {
                return bad_request(resource, "watch requires a numeric resourceVersion");
            };
            self.store.subscribe(&prefix, Revision(from))
        };
        match cursor {
            Ok(w) => ApiResponse::watch(self.drain(resource, w, &filter)),
            Err(StoreError::Compacted {
                requested,
                compacted,
            }) => ApiResponse::watch(vec![expired_event(requested.get(), compacted.get())]),
            Err(e) => store_error(resource, "", &e),
        }
    }
}

impl<S: KvStore> ApiHandler for StoreBackedApi<S> {
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse {
        match req {
            ApiRequest::Create {
                resource,
                namespace,
                name,
                subresource,
                body,
                ..
            } => self.handle_create(
                resource,
                namespace,
                name.as_deref(),
                subresource.as_deref(),
                body,
            ),
            ApiRequest::Get {
                resource,
                namespace,
                name,
                subresource,
                ..
            } => {
                if let Err(resp) = validate_subresource(
                    "get",
                    resource,
                    Some(name.as_str()),
                    subresource.as_deref(),
                ) {
                    return resp;
                }
                match block_on(self.store.get(&Self::key(resource, namespace, name), None)) {
                    Ok((Some(e), _)) => {
                        ApiResponse::ok(200, with_rv(&Self::decode(&e), e.mod_rev.get()))
                    }
                    Ok((None, _)) => not_found(resource, name),
                    Err(e) => store_error(resource, name, &e),
                }
            }
            ApiRequest::Update {
                resource,
                namespace,
                name,
                subresource,
                body,
                ..
            } => self.handle_update(resource, namespace, name, subresource.as_deref(), body),
            ApiRequest::Delete {
                resource,
                namespace,
                name,
                subresource,
                resource_version,
                ..
            } => {
                if let Err(resp) = validate_subresource(
                    "delete",
                    resource,
                    Some(name.as_str()),
                    subresource.as_deref(),
                ) {
                    return resp;
                }
                let key = Self::key(resource, namespace, name);
                let explicit = resource_version.as_deref().map(parse_rv);
                match self.cas(resource, name, &key, explicit, true, |cur| {
                    TxnRequest::delete(key.clone(), Some(cur.mod_rev))
                }) {
                    Ok((_, prev)) => {
                        let obj = Self::decode(&prev);
                        ApiResponse::ok(
                            200,
                            delete_success(
                                resource,
                                name,
                                obj.pointer("/metadata/uid").unwrap_or(&Value::Null),
                            ),
                        )
                    }
                    Err(r) => r,
                }
            }
            ApiRequest::List {
                resource,
                namespace,
                label_selector,
                ..
            } => self.handle_list(resource, namespace, label_selector.as_deref()),
            ApiRequest::Watch {
                resource,
                namespace,
                resource_version,
                label_selector,
                send_initial_events,
                ..
            } => self.handle_watch(
                resource,
                namespace,
                resource_version.as_deref(),
                label_selector.as_deref(),
                *send_initial_events,
            ),
            ApiRequest::Compact => {
                let cur = self.store.current_revision();
                match block_on(self.store.compact(cur)) {
                    Ok(_) => ApiResponse::ok(200, json!({})),
                    Err(e) => store_error("", "", &e),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Golden transcripts, normalisation and diffing
// ---------------------------------------------------------------------------

/// One recorded request/response pair.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GoldenStep {
    /// Human note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Request (may contain `$rv:` placeholders).
    pub request: ApiRequest,
    /// Expected response as recorded upstream.
    pub response: ApiResponse,
}

/// A recorded request/response/event transcript.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GoldenTranscript {
    /// Transcript name.
    pub name: String,
    /// Where it was recorded (e.g. `kube-apiserver v1.37.2`, `k3s v1.37.2+k3s1`, `model`).
    pub source: String,
    /// Description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Steps.
    pub steps: Vec<GoldenStep>,
}

impl GoldenTranscript {
    /// Parse JSON.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// Pretty JSON.
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("serialisable")
    }

    /// Record a transcript by running `requests` against `handler` (an upstream
    /// proxy, a live cluster adapter, or the model).
    pub fn record<H: ApiHandler>(
        name: &str,
        source: &str,
        handler: &mut H,
        requests: Vec<ApiRequest>,
    ) -> Self {
        let mut responses: Vec<ApiResponse> = Vec::new();
        let mut steps = Vec::new();
        for req in requests {
            let resolved = resolve_placeholders(&req, &responses);
            let resp = handler.handle(&resolved);
            responses.push(resp.clone());
            steps.push(GoldenStep {
                note: String::new(),
                request: req,
                response: resp,
            });
        }
        GoldenTranscript {
            name: name.into(),
            source: source.into(),
            description: String::new(),
            steps,
        }
    }
}

fn placeholder_value(token: &str, responses: &[ApiResponse]) -> Option<String> {
    let rest = token.strip_prefix("$rv:")?;
    let mut parts = rest.split(':');
    let step: usize = parts.next()?.parse().ok()?;
    let resp = responses.get(step)?;
    match (parts.next(), parts.next()) {
        (None, _) => resp.body_rv().map(str::to_owned),
        (Some("event"), Some(i)) => {
            let ev = resp.events.get(i.parse::<usize>().ok()?)?;
            ev.object
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
                .map(str::to_owned)
        }
        _ => None,
    }
}

/// Replace `$rv:N` / `$rv:N:event:M` placeholders using earlier responses.
pub fn resolve_placeholders(req: &ApiRequest, responses: &[ApiResponse]) -> ApiRequest {
    fn walk(v: &mut Value, responses: &[ApiResponse]) {
        match v {
            Value::String(s) if s.starts_with("$rv:") => {
                if let Some(rv) = placeholder_value(s, responses) {
                    *s = rv;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, responses)),
            Value::Object(o) => o.values_mut().for_each(|x| walk(x, responses)),
            _ => {}
        }
    }
    let mut v = serde_json::to_value(req).expect("serialisable");
    walk(&mut v, responses);
    serde_json::from_value(v).expect("round-trip")
}

/// Metadata fields that legitimately differ between implementations/runs.
pub const VOLATILE_METADATA: &[&str] = &["uid", "creationTimestamp", "managedFields", "selfLink"];

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Role {
    Object,
    ListMeta,
    Bookmark,
    Status,
}

fn visit(resp: &mut ApiResponse, f: &mut impl FnMut(Role, &mut Value)) {
    let body = &mut resp.body;
    if body.get("kind").and_then(Value::as_str) == Some("Status") {
        f(Role::Status, body);
    } else if body.get("items").is_some() {
        f(Role::ListMeta, body);
        if let Some(items) = body.get_mut("items").and_then(Value::as_array_mut) {
            items.iter_mut().for_each(|i| f(Role::Object, i));
        }
    } else if body.get("metadata").is_some() {
        f(Role::Object, body);
    }
    for ev in &mut resp.events {
        let role = match ev.kind.as_str() {
            "BOOKMARK" => Role::Bookmark,
            "ERROR" => Role::Status,
            _ => Role::Object,
        };
        f(role, &mut ev.object);
    }
}

fn request_resource_and_namespace(req: &ApiRequest) -> Option<(&str, &str)> {
    match req {
        ApiRequest::Create {
            resource,
            namespace,
            ..
        }
        | ApiRequest::Get {
            resource,
            namespace,
            ..
        }
        | ApiRequest::Update {
            resource,
            namespace,
            ..
        }
        | ApiRequest::Delete {
            resource,
            namespace,
            ..
        }
        | ApiRequest::List {
            resource,
            namespace,
            ..
        }
        | ApiRequest::Watch {
            resource,
            namespace,
            ..
        } => Some((resource.as_str(), namespace.as_str())),
        ApiRequest::Compact => None,
    }
}

fn update_server_bound_pods(
    req: &ApiRequest,
    code: u16,
    server_bound_pods: &mut BTreeSet<(String, String)>,
) {
    if code >= 300 {
        return;
    }
    match req {
        ApiRequest::Create {
            resource,
            namespace,
            name: Some(pod_name),
            subresource: Some(sub),
            ..
        } if resource == "pods" && sub == "binding" => {
            server_bound_pods.insert((namespace.clone(), pod_name.clone()));
        }
        ApiRequest::Update {
            resource,
            namespace,
            name,
            subresource: Some(sub),
            ..
        } if resource == "pods" && sub == "status" => {
            server_bound_pods.remove(&(namespace.clone(), name.clone()));
        }
        ApiRequest::Delete {
            resource,
            namespace,
            name,
            ..
        } if resource == "pods" => {
            server_bound_pods.remove(&(namespace.clone(), name.clone()));
        }
        ApiRequest::Create {
            resource,
            namespace,
            name: Some(pod_name),
            subresource: Some(sub),
            ..
        } if resource == "pods" && sub == "eviction" => {
            server_bound_pods.remove(&(namespace.clone(), pod_name.clone()));
        }
        _ => {}
    }
}

fn normalize_run_inner(
    requests: Option<&[ApiRequest]>,
    responses: &[ApiResponse],
) -> Vec<ApiResponse> {
    let mut out = responses.to_vec();
    let mut rvs = BTreeSet::new();
    for r in &mut out {
        visit(r, &mut |role, v| {
            if role == Role::Object {
                if let Some(rv) = v
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str)
                    .and_then(parse_rv)
                {
                    rvs.insert(rv);
                }
            }
        });
    }
    let rank: BTreeMap<u64, usize> = rvs
        .into_iter()
        .enumerate()
        .map(|(i, rv)| (rv, i + 1))
        .collect();
    // Track pods whose current `PodScheduled` condition was server-synthesised by
    // `POST pods/<name>/binding` so caller-supplied `PodScheduled.lastTransitionTime`
    // written via `PUT pods/<name>/status` is never stripped.
    let mut server_bound_pods: BTreeSet<(String, String)> = BTreeSet::new();
    for (idx, r) in out.iter_mut().enumerate() {
        let req = requests.and_then(|rs| rs.get(idx));
        if let Some(req) = req {
            update_server_bound_pods(req, r.code, &mut server_bound_pods);
        }
        let req_ctx = req.and_then(request_resource_and_namespace);
        visit(r, &mut |role, v| {
            match role {
                Role::Status => {
                    if let Some(o) = v.as_object_mut() {
                        o.remove("message");
                        // The recordings are upstream v1.37's; since v1.38 a
                        // DELETE, binding or eviction reports the revision
                        // it wrote (`generic/registry/store.go:1552`).
                        if o.get("status").and_then(Value::as_str) == Some("Success") {
                            if let Some(m) = o.get_mut("metadata").and_then(Value::as_object_mut) {
                                m.remove("resourceVersion");
                            }
                        }
                        if let Some(d) = o.get_mut("details").and_then(Value::as_object_mut) {
                            d.remove("uid");
                        }
                    }
                    return;
                }
                Role::Object | Role::ListMeta | Role::Bookmark => {}
            }
            let is_pod = v.get("kind").and_then(Value::as_str) == Some("Pod")
                || req_ctx.is_some_and(|(res, _)| res == "pods");
            let pod_key = if role == Role::Object && is_pod {
                let ns = v
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .or_else(|| req_ctx.map(|(_, ns)| ns))
                    .unwrap_or_default()
                    .to_owned();
                v.pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .map(|name| (ns, name.to_owned()))
            } else {
                None
            };
            let Some(m) = v.get_mut("metadata").and_then(Value::as_object_mut) else {
                return;
            };
            for k in VOLATILE_METADATA {
                m.remove(*k);
            }
            if let Some(Value::String(rv)) = m.get_mut("resourceVersion") {
                *rv = match role {
                    Role::Object => parse_rv(rv)
                        .and_then(|n| rank.get(&n))
                        .map_or_else(|| format!("RV?{rv}"), |r| format!("RV#{r}")),
                    Role::ListMeta => "RV:list".into(),
                    _ => "RV:bookmark".into(),
                };
            }
            if let Some(key) = pod_key {
                if server_bound_pods.contains(&key) {
                    if let Some(conds) = v
                        .pointer_mut("/status/conditions")
                        .and_then(Value::as_array_mut)
                    {
                        for c in conds {
                            if let Some(obj) = c.as_object_mut() {
                                // Only strip server-generated transition timestamps synthesised by
                                // POST pods/<name>/binding; caller-supplied timestamps written via
                                // /status (even on PodScheduled) remain verbatim.
                                if obj.get("type").and_then(Value::as_str) == Some("PodScheduled") {
                                    obj.remove("lastTransitionTime");
                                }
                            }
                        }
                    }
                }
            }
        });
    }
    out
}

/// Normalise a run of responses: object RVs → `RV#<rank>` (rank among all object RVs
/// in the run), list/bookmark RVs → `RV:list` / `RV:bookmark`, volatile metadata and
/// Status messages dropped. Caller-supplied condition timestamps (including
/// `PodScheduled` written via `/status`) are preserved verbatim; use
/// [`normalize_run_with_requests`] when normalising transcripts that include
/// server-synthesised `POST pods/<name>/binding` steps.
pub fn normalize_run(responses: &[ApiResponse]) -> Vec<ApiResponse> {
    normalize_run_inner(None, responses)
}

/// Normalise a run of responses using the paired request stream so that
/// server-synthesised `PodScheduled.lastTransitionTime` values created by
/// `POST pods/<name>/binding` are stripped while caller-supplied
/// `lastTransitionTime` values (including on `PodScheduled` via `/status`)
/// remain verbatim.
pub fn normalize_run_with_requests(
    requests: &[ApiRequest],
    responses: &[ApiResponse],
) -> Vec<ApiResponse> {
    normalize_run_inner(Some(requests), responses)
}

/// One field-level difference.
#[derive(Clone, Debug, PartialEq)]
pub struct Diff {
    /// Step index.
    pub step: usize,
    /// JSON path.
    pub path: String,
    /// Expected (normalised) value.
    pub expected: Value,
    /// Actual (normalised) value.
    pub actual: Value,
}

fn diff_values(step: usize, path: &str, expected: &Value, actual: &Value, out: &mut Vec<Diff>) {
    match (expected, actual) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for k in keys {
                let (x, y) = (
                    a.get(k).unwrap_or(&Value::Null),
                    b.get(k).unwrap_or(&Value::Null),
                );
                diff_values(step, &format!("{path}/{k}"), x, y, out);
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                diff_values(step, &format!("{path}/{i}"), x, y, out);
            }
        }
        (x, y) if x != y => out.push(Diff {
            step,
            path: if path.is_empty() {
                "/".into()
            } else {
                path.into()
            },
            expected: x.clone(),
            actual: y.clone(),
        }),
        _ => {}
    }
}

/// Diff two normalised runs step by step.
pub fn diff_runs(expected: &[ApiResponse], actual: &[ApiResponse]) -> Vec<Diff> {
    let mut out = Vec::new();
    for (i, (e, a)) in expected.iter().zip(actual).enumerate() {
        let ev = serde_json::to_value(e).expect("serialisable");
        let av = serde_json::to_value(a).expect("serialisable");
        diff_values(i, "", &ev, &av, &mut out);
    }
    if expected.len() != actual.len() {
        out.push(Diff {
            step: expected.len().min(actual.len()),
            path: "/<steps>".into(),
            expected: json!(expected.len()),
            actual: json!(actual.len()),
        });
    }
    out
}

fn check_rv(
    v: &mut Vec<String>,
    step: usize,
    fixed_width: bool,
    raw: &str,
    what: &str,
) -> Option<u64> {
    let n = parse_rv(raw);
    if n.is_none() {
        v.push(format!(
            "step {step}: {what} resourceVersion {raw:?} is not numeric"
        ));
    }
    if fixed_width && raw.len() != rk_store_api::REVISION_DIGITS {
        v.push(format!(
            "step {step}: {what} resourceVersion {raw:?} is not 13 fixed-width digits"
        ));
    }
    n
}

/// Structural Kubernetes invariants over one handler's (un-normalised) run:
/// write RVs strictly increase, list RVs are linearizable, watch event RVs strictly
/// increase after the initial-events bookmark, error bodies are `Status` with a
/// matching code, and (optionally) every RV is a fixed-width 13-digit RustKube RV.
pub fn check_invariants(
    requests: &[ApiRequest],
    responses: &[ApiResponse],
    fixed_width_rv: bool,
) -> Vec<String> {
    let mut v = Vec::new();
    let mut last_write = 0u64;
    let mut max_seen = 0u64;
    for (i, (req, resp)) in requests.iter().zip(responses).enumerate() {
        if resp.code >= 400 {
            if resp.body.get("kind").and_then(Value::as_str) != Some("Status")
                || resp.body.get("code").and_then(Value::as_u64) != Some(u64::from(resp.code))
            {
                v.push(format!(
                    "step {i}: error {} without a matching Status body",
                    resp.code
                ));
            }
            continue;
        }
        match req {
            ApiRequest::Create { .. } | ApiRequest::Update { .. } => {
                if let Some(rv) = resp
                    .body_rv()
                    .and_then(|r| check_rv(&mut v, i, fixed_width_rv, r, "write"))
                {
                    if rv <= last_write {
                        v.push(format!("step {i}: write RV {rv} not greater than previous write RV {last_write}"));
                    }
                    last_write = rv;
                    max_seen = max_seen.max(rv);
                }
            }
            ApiRequest::Get { .. } => {
                if let Some(rv) = resp
                    .body_rv()
                    .and_then(|r| check_rv(&mut v, i, fixed_width_rv, r, "get"))
                {
                    max_seen = max_seen.max(rv);
                }
            }
            ApiRequest::List { .. } => {
                if let Some(rv) = resp
                    .body_rv()
                    .and_then(|r| check_rv(&mut v, i, fixed_width_rv, r, "list"))
                {
                    if rv < max_seen {
                        v.push(format!("step {i}: list RV {rv} older than already-observed RV {max_seen} (non-linearizable)"));
                    }
                }
            }
            ApiRequest::Watch {
                send_initial_events,
                ..
            } => {
                let mut in_initial = *send_initial_events;
                let mut last = 0u64;
                let mut initial_max = 0u64;
                for (j, ev) in resp.events.iter().enumerate() {
                    if ev.kind == "ERROR" {
                        continue;
                    }
                    let Some(rv) = ev
                        .object
                        .pointer("/metadata/resourceVersion")
                        .and_then(Value::as_str)
                        .and_then(|r| check_rv(&mut v, i, fixed_width_rv, r, "event"))
                    else {
                        v.push(format!("step {i} event {j}: missing resourceVersion"));
                        continue;
                    };
                    if in_initial {
                        if ev.kind == "BOOKMARK" {
                            if rv < initial_max {
                                v.push(format!("step {i}: initial-events-end bookmark RV {rv} < initial object RV {initial_max}"));
                            }
                            in_initial = false;
                            last = rv;
                        } else {
                            initial_max = initial_max.max(rv);
                        }
                        continue;
                    }
                    if rv <= last && ev.kind != "BOOKMARK" {
                        v.push(format!(
                            "step {i} event {j}: RV {rv} not after previous event RV {last}"
                        ));
                    }
                    last = last.max(rv);
                }
            }
            ApiRequest::Delete { .. } | ApiRequest::Compact => {}
        }
    }
    v
}

/// Replay options.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplayOptions {
    /// Require RustKube fixed-width (13-digit) RVs from the handler under test.
    pub fixed_width_rv: bool,
}

/// Outcome of replaying a transcript.
#[derive(Clone, Debug)]
pub struct ReplayReport {
    /// Transcript name.
    pub transcript: String,
    /// Steps executed.
    pub steps: usize,
    /// Field-level diffs after normalisation.
    pub diffs: Vec<Diff>,
    /// Structural invariant violations of the handler under test.
    pub invariant_violations: Vec<String>,
    /// Actual raw responses.
    pub actual: Vec<ApiResponse>,
}

impl ReplayReport {
    /// No diffs and no violations.
    pub fn is_clean(&self) -> bool {
        self.diffs.is_empty() && self.invariant_violations.is_empty()
    }

    /// Human-readable diagnostics.
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    pub fn render(&self) -> String {
        let mut s = format!(
            "transcript {:?}: {} steps, {} diffs, {} invariant violations\n",
            self.transcript,
            self.steps,
            self.diffs.len(),
            self.invariant_violations.len()
        );
        for d in &self.diffs {
            let _ = writeln!(
                s,
                "  step {} {}: expected {} got {}",
                d.step, d.path, d.expected, d.actual
            );
        }
        for v in &self.invariant_violations {
            let _ = writeln!(s, "  invariant: {v}");
        }
        s
    }
}

/// Replay `t` against `handler` and diff with normalisation.
pub fn replay<H: ApiHandler>(
    t: &GoldenTranscript,
    handler: &mut H,
    opts: ReplayOptions,
) -> ReplayReport {
    let mut actual = Vec::new();
    let mut resolved = Vec::new();
    for step in &t.steps {
        let req = resolve_placeholders(&step.request, &actual);
        actual.push(handler.handle(&req));
        resolved.push(req);
    }
    let reqs: Vec<ApiRequest> = t.steps.iter().map(|s| s.request.clone()).collect();
    let expected: Vec<ApiResponse> = t.steps.iter().map(|s| s.response.clone()).collect();
    let diffs = diff_runs(
        &normalize_run_with_requests(&reqs, &expected),
        &normalize_run_with_requests(&resolved, &actual),
    );
    let invariant_violations = check_invariants(&resolved, &actual, opts.fixed_width_rv);
    ReplayReport {
        transcript: t.name.clone(),
        steps: t.steps.len(),
        diffs,
        invariant_violations,
        actual,
    }
}

// ---------------------------------------------------------------------------
// Lease mutual exclusion
// ---------------------------------------------------------------------------

/// One leadership tenure in global simulated time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tenure {
    /// Holder node.
    pub holder: usize,
    /// Fencing token (`leaseTransitions` at acquisition).
    pub token: u64,
    /// Global tick when the holder started believing it leads.
    pub start: u64,
    /// Global tick after which the holder's monotonic write gate is closed.
    pub end: u64,
}

/// Reference checker for `coordination.k8s.io/v1` Lease mutual exclusion: tenures
/// of different tokens never overlap in global time, tokens strictly increase per
/// acquisition, and fenced writes happen only inside their holder's tenure.
#[derive(Clone, Debug, Default)]
pub struct LeaseModel {
    tenures: Vec<Tenure>,
}

impl LeaseModel {
    /// Empty model.
    pub fn new() -> Self {
        Self::default()
    }

    /// All tenures.
    pub fn tenures(&self) -> &[Tenure] {
        &self.tenures
    }

    /// Record a new acquisition.
    pub fn begin(&mut self, t: Tenure) -> Result<(), String> {
        if let Some(max) = self.tenures.iter().map(|x| x.token).max() {
            if t.token <= max {
                return Err(format!(
                    "acquisition token {} by node {} is not above previous max token {max}",
                    t.token, t.holder
                ));
            }
        }
        if let Some(o) = self.tenures.iter().find(|x| x.end > t.start) {
            return Err(format!(
                "split brain: node {} (token {}) leads from t={} while node {} (token {}) leads until t={}",
                t.holder, t.token, t.start, o.holder, o.token, o.end
            ));
        }
        self.tenures.push(t);
        Ok(())
    }

    /// Record a renewal extending `token`'s tenure to `new_end`.
    pub fn extend(&mut self, holder: usize, token: u64, new_end: u64) -> Result<(), String> {
        let later_start = self
            .tenures
            .iter()
            .filter(|x| x.token > token)
            .map(|x| x.start)
            .min();
        let t = self
            .tenures
            .iter_mut()
            .find(|x| x.token == token)
            .ok_or_else(|| format!("renewal of unknown token {token}"))?;
        if t.holder != holder {
            return Err(format!(
                "node {holder} renewed token {token} held by node {}",
                t.holder
            ));
        }
        if let Some(s) = later_start {
            if new_end > s {
                return Err(format!(
                    "split brain: token {token} extended to t={new_end} past successor start t={s}"
                ));
            }
        }
        t.end = t.end.max(new_end);
        Ok(())
    }

    /// Whether `holder` may perform a fenced write with `token` at global time `at`.
    pub fn check_write(&self, holder: usize, token: u64, at: u64) -> Result<(), String> {
        match self.tenures.iter().find(|x| x.token == token) {
            Some(t) if t.holder == holder && t.start <= at && at < t.end => Ok(()),
            Some(t) => Err(format!(
                "node {holder} wrote with token {token} at t={at} outside tenure {t:?}"
            )),
            None => Err(format!("node {holder} wrote with unknown token {token}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_transitions() {
        assert_eq!(selector_transition(None, Some(true)), Some("ADDED"));
        assert_eq!(selector_transition(Some(false), Some(true)), Some("ADDED"));
        assert_eq!(
            selector_transition(Some(true), Some(true)),
            Some("MODIFIED")
        );
        assert_eq!(
            selector_transition(Some(true), Some(false)),
            Some("DELETED")
        );
        assert_eq!(selector_transition(Some(true), None), Some("DELETED"));
        assert_eq!(selector_transition(Some(false), Some(false)), None);
        assert_eq!(selector_transition(Some(false), None), None);
    }

    #[test]
    fn lease_model_detects_overlap() {
        let mut m = LeaseModel::new();
        m.begin(Tenure {
            holder: 0,
            token: 1,
            start: 0,
            end: 10,
        })
        .unwrap();
        assert!(
            m.begin(Tenure {
                holder: 1,
                token: 2,
                start: 5,
                end: 20
            })
            .is_err()
        );
        m.begin(Tenure {
            holder: 1,
            token: 2,
            start: 10,
            end: 20,
        })
        .unwrap();
        assert!(m.extend(0, 1, 15).is_err());
        assert!(m.check_write(1, 2, 12).is_ok());
        assert!(m.check_write(0, 1, 12).is_err());
    }
}
