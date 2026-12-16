//! Semantic diff of shadow-mode intended writes against observed cluster
//! state (see the [`shadow`](super) module docs for the evaluation model).
//!
//! Every intended write and every observed object is first brought to the
//! same canonical JSON (typed decode, then the one `rk-wire` JSON encoder),
//! then [`normalize`]d: server-generated / ephemeral fields (`uid`,
//! `resourceVersion`, `creationTimestamp`, `generation`, `managedFields`,
//! `selfLink`, deletion bookkeeping, the generated `name` of a
//! `generateName` object, condition timestamps, EndpointSlice
//! `last-change-trigger-time`, `targetRef.resourceVersion`) are removed,
//! set-like lists (conditions, owner references, EndpointSlice endpoints /
//! addresses / ports) are sorted, and empty values are pruned. What is
//! left is compared field by field and reported as RFC 6901 paths.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_core::Pod;
use rk_api_discovery::EndpointSlice;
use rk_client_api::{
    ContentFormat, EncodedBody, GroupVersionResource, ResourceObject, Subresource,
};
use rk_controller_runtime::{DryRunOp, RecordedWrite};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::resource::{ApiKind, Kube};

/// `kubernetes.io/service-name` (EndpointSlice -> Service link).
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";
/// Upper bound on [`FieldDiff`]s kept per [`Divergence`].
pub const MAX_FIELD_DIFFS: usize = 64;

/// Metadata fields assigned by the API server (never compared).
const EPHEMERAL_META: [&str; 9] = [
    "uid",
    "resourceVersion",
    "creationTimestamp",
    "generation",
    "managedFields",
    "selfLink",
    "deletionTimestamp",
    "deletionGracePeriodSeconds",
    "generateName",
];
/// Annotations that carry wall-clock or client bookkeeping only.
const EPHEMERAL_ANNOTATIONS: [&str; 2] = [
    "endpoints.kubernetes.io/last-change-trigger-time",
    "kubectl.kubernetes.io/last-applied-configuration",
];
/// Condition timestamps (controller clock, never semantically compared).
const CONDITION_TIMES: [&str; 4] = [
    "lastTransitionTime",
    "lastUpdateTime",
    "lastHeartbeatTime",
    "lastProbeTime",
];

/// Shadowed controller whose intended writes are diffed.
///
/// Every intended write is attributed to the controller that EMITTED it
/// (each controller records into its own dry-run sink), never guessed from
/// the target kind: the ReplicaSets the Deployment controller creates /
/// scales are `deployment` intents.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShadowController {
    /// Deployment reconciliation: Deployment status and the ReplicaSets it
    /// creates / updates / scales / deletes.
    Deployment,
    /// ReplicaSet reconciliation: ReplicaSet status and the Pods a
    /// ReplicaSet owns.
    ReplicaSet,
    /// Service/Pod -> EndpointSlice reconciliation.
    EndpointSlice,
}

impl ShadowController {
    /// Every shadowed controller.
    pub const ALL: [Self; 3] = [Self::Deployment, Self::ReplicaSet, Self::EndpointSlice];

    /// Report key (`deployment`, `replicaset`, `endpointslice`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::ReplicaSet => "replicaset",
            Self::EndpointSlice => "endpointslice",
        }
    }
}

/// A diffed target kind (how an intent is evaluated, independent of the
/// controller it is attributed to).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum DiffedKind {
    Deployment,
    ReplicaSet,
    Pod,
    EndpointSlice,
}

impl DiffedKind {
    /// `None` for writes that are not diffed (events, other kinds).
    fn of(gvr: &GroupVersionResource) -> Option<Self> {
        match (gvr.group.as_str(), gvr.resource.as_str()) {
            ("apps", "deployments") => Some(Self::Deployment),
            ("apps", "replicasets") => Some(Self::ReplicaSet),
            ("", "pods") => Some(Self::Pod),
            ("discovery.k8s.io", "endpointslices") => Some(Self::EndpointSlice),
            _ => None,
        }
    }
}

/// Kind of an intended write.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WriteOp {
    /// `POST` create.
    Create,
    /// `PUT` object.
    Update,
    /// `PUT .../status`.
    UpdateStatus,
    /// `DELETE` object.
    Delete,
    /// `PATCH` (object or subresource); not semantically diffable.
    Patch,
    /// Any other subresource write (`/scale`, `/binding`, …).
    Subresource,
}

/// One controller write captured in shadow mode, decoded to canonical JSON.
#[derive(Clone, Debug, PartialEq)]
pub struct IntendedWrite {
    /// Dry-run sequence number.
    pub seq: u64,
    /// Write kind.
    pub op: WriteOp,
    /// Target resource.
    pub gvr: GroupVersionResource,
    /// Target namespace (`""` for cluster scope).
    pub namespace: String,
    /// Target name (`""` for a `generateName` create).
    pub name: String,
    /// Canonical JSON body (`None` for deletes and patches).
    pub body: Option<Value>,
    /// Decode failure, if the body could not be brought to JSON.
    pub error: Option<String>,
}

fn typed_json<T: ApiKind>(body: &EncodedBody) -> Result<Value, String> {
    let obj = Kube::<T>::decode(body).map_err(|e| e.to_string())?;
    object_json(&obj)
}

/// Canonical JSON of a typed object (the one `rk-wire` JSON encoder).
///
/// # Errors
///
/// Encoding or JSON parsing failures.
pub fn object_json<T: ApiKind>(obj: &Kube<T>) -> Result<Value, String> {
    let enc = obj.encode(ContentFormat::Json).map_err(|e| e.to_string())?;
    serde_json::from_slice(enc.as_slice()).map_err(|e| e.to_string())
}

/// Canonical JSON of a write body for one of the diffed kinds.
///
/// # Errors
///
/// The body is undecodable or not one of the diffed kinds.
pub fn body_json(gvr: &GroupVersionResource, body: &EncodedBody) -> Result<Value, String> {
    match (gvr.group.as_str(), gvr.resource.as_str()) {
        ("apps", "deployments") => typed_json::<Deployment>(body),
        ("apps", "replicasets") => typed_json::<ReplicaSet>(body),
        ("", "pods") => typed_json::<Pod>(body),
        ("discovery.k8s.io", "endpointslices") => typed_json::<EndpointSlice>(body),
        _ => Err(format!("{gvr}: not a shadow-diffed kind")),
    }
}

fn meta_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.pointer(&format!("/metadata/{key}"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl IntendedWrite {
    /// Decodes a dry-run [`RecordedWrite`].
    #[must_use]
    pub fn from_recorded(w: &RecordedWrite) -> Self {
        let (op, gvr, namespace, name, body) = match &w.op {
            DryRunOp::Create {
                collection, body, ..
            } => (
                WriteOp::Create,
                &collection.gvr,
                collection.namespace.as_deref().unwrap_or_default(),
                "",
                Some(body),
            ),
            DryRunOp::Update { target, body, .. } => (
                WriteOp::Update,
                &target.gvr,
                target.namespace.as_deref().unwrap_or_default(),
                target.name.as_str(),
                Some(body),
            ),
            DryRunOp::UpdateSubresource {
                target,
                subresource,
                body,
                ..
            } => {
                let op = if *subresource == Subresource::Status {
                    WriteOp::UpdateStatus
                } else {
                    WriteOp::Subresource
                };
                let body = (op == WriteOp::UpdateStatus).then_some(body);
                (
                    op,
                    &target.gvr,
                    target.namespace.as_deref().unwrap_or_default(),
                    target.name.as_str(),
                    body,
                )
            }
            DryRunOp::Delete { target, .. } => (
                WriteOp::Delete,
                &target.gvr,
                target.namespace.as_deref().unwrap_or_default(),
                target.name.as_str(),
                None,
            ),
            DryRunOp::Patch { target, patch, .. } => {
                let mut out = Self {
                    seq: w.seq,
                    op: WriteOp::Patch,
                    gvr: target.gvr.clone(),
                    namespace: target.namespace.as_deref().unwrap_or_default().to_owned(),
                    name: target.name.clone(),
                    body: None,
                    error: None,
                };
                if patch.patch_type == rk_client_api::PatchType::MergePatch {
                    match serde_json::from_slice::<Value>(patch.bytes.as_ref()) {
                        Ok(v) => out.body = Some(v),
                        Err(e) => out.error = Some(e.to_string()),
                    }
                }
                return out;
            }
            DryRunOp::PatchSubresource { target, .. } => (
                WriteOp::Patch,
                &target.gvr,
                target.namespace.as_deref().unwrap_or_default(),
                target.name.as_str(),
                None,
            ),
            DryRunOp::CreateSubresource { target, .. } => (
                WriteOp::Subresource,
                &target.gvr,
                target.namespace.as_deref().unwrap_or_default(),
                target.name.as_str(),
                None,
            ),
        };
        let mut out = Self {
            seq: w.seq,
            op,
            gvr: gvr.clone(),
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            body: None,
            error: None,
        };
        if let Some(body) = body {
            match body_json(gvr, body) {
                Ok(v) => {
                    if out.name.is_empty() {
                        meta_str(&v, "name").clone_into(&mut out.name);
                    }
                    if out.namespace.is_empty() {
                        meta_str(&v, "namespace").clone_into(&mut out.namespace);
                    }
                    out.body = Some(v);
                }
                Err(e) => out.error = Some(e),
            }
        }
        out
    }

    /// `generateName` of a create body (`""` otherwise).
    #[must_use]
    pub fn generate_name(&self) -> &str {
        self.body
            .as_ref()
            .map(|b| meta_str(b, "generateName"))
            .unwrap_or_default()
    }

    /// `group/version/resource/namespace/name` label.
    #[must_use]
    pub fn object_label(&self) -> String {
        object_label(&self.gvr, &self.namespace, &self.name)
    }
}

fn object_label(gvr: &GroupVersionResource, ns: &str, name: &str) -> String {
    if ns.is_empty() {
        format!("{gvr}/{name}")
    } else {
        format!("{gvr}/{ns}/{name}")
    }
}

/// Live cluster state of the diffed kinds, as canonical JSON.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ObservedState {
    /// `apps/v1` Deployments.
    pub deployments: Vec<Value>,
    /// `apps/v1` ReplicaSets.
    pub replicasets: Vec<Value>,
    /// `v1` Pods.
    pub pods: Vec<Value>,
    /// `discovery.k8s.io/v1` EndpointSlices.
    pub endpointslices: Vec<Value>,
}

/// Object counts of an [`ObservedState`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ObservedCounts {
    /// Deployments.
    pub deployments: u64,
    /// ReplicaSets.
    pub replicasets: u64,
    /// Pods.
    pub pods: u64,
    /// EndpointSlices.
    pub endpointslices: u64,
}

fn count(v: &[Value]) -> u64 {
    u64::try_from(v.len()).unwrap_or(u64::MAX)
}

impl ObservedState {
    fn items(&self, gvr: &GroupVersionResource) -> &[Value] {
        match DiffedKind::of(gvr) {
            Some(DiffedKind::Deployment) => &self.deployments,
            Some(DiffedKind::ReplicaSet) => &self.replicasets,
            Some(DiffedKind::Pod) => &self.pods,
            Some(DiffedKind::EndpointSlice) => &self.endpointslices,
            None => &[],
        }
    }

    /// The object `ns/name` of `gvr`, if observed.
    #[must_use]
    pub fn find(&self, gvr: &GroupVersionResource, ns: &str, name: &str) -> Option<&Value> {
        self.items(gvr)
            .iter()
            .find(|v| meta_str(v, "namespace") == ns && meta_str(v, "name") == name)
    }

    /// Object counts.
    #[must_use]
    pub fn counts(&self) -> ObservedCounts {
        ObservedCounts {
            deployments: count(&self.deployments),
            replicasets: count(&self.replicasets),
            pods: count(&self.pods),
            endpointslices: count(&self.endpointslices),
        }
    }

    /// `kind/ns/name -> resourceVersion` (detects changes between snapshots).
    #[must_use]
    pub fn fingerprint(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (kind, items) in [
            ("deployments", &self.deployments),
            ("replicasets", &self.replicasets),
            ("pods", &self.pods),
            ("endpointslices", &self.endpointslices),
        ] {
            for v in items {
                out.insert(
                    format!(
                        "{kind}/{}/{}",
                        meta_str(v, "namespace"),
                        meta_str(v, "name")
                    ),
                    meta_str(v, "resourceVersion").to_owned(),
                );
            }
        }
        out
    }

    fn slices_of_service(&self, ns: &str, svc: &str) -> Vec<&Value> {
        self.endpointslices
            .iter()
            .filter(|s| {
                meta_str(s, "namespace") == ns
                    && s.pointer(&format!("/metadata/labels/{}", escape(SERVICE_NAME_LABEL)))
                        .and_then(Value::as_str)
                        == Some(svc)
            })
            .collect()
    }
}

/// One differing field (RFC 6901 path; `null` = absent on that side).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FieldDiff {
    /// JSON pointer of the field.
    pub path: String,
    /// What RustKube's controller intended.
    pub rk: Value,
    /// What the cluster actually holds.
    pub observed: Value,
}

/// Divergence class.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DivergenceKind {
    /// Same object, different field values.
    FieldMismatch,
    /// RustKube would create/update an object the cluster does not hold.
    Missing,
    /// RustKube would delete an object the cluster still holds.
    UnexpectedExtra,
    /// RustKube would create/delete Pods the cluster did not.
    PodCount,
    /// A Service's endpoint set (addresses, readiness, ports) differs.
    Endpoints,
    /// Same endpoints, but a different number of EndpointSlices.
    SliceCount,
    /// The write could not be diffed (patch, subresource, undecodable body).
    Unverifiable,
}

/// One semantic divergence between RustKube's intent and the cluster.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Divergence {
    /// Divergence class.
    pub kind: DivergenceKind,
    /// The intended write that exposed it (the last one, when deduplicated).
    pub op: WriteOp,
    /// Object (or `.../service=<name>`, `.../owner=<rs>`) it concerns.
    pub object: String,
    /// Human-readable summary.
    pub detail: String,
    /// Differing fields (at most [`MAX_FIELD_DIFFS`]).
    pub fields: Vec<FieldDiff>,
    /// `true` when more than [`MAX_FIELD_DIFFS`] fields differed.
    pub truncated: bool,
}

/// Per-controller diff result.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ControllerDiff {
    /// Reconciles the controller ran (settle + measure phases).
    pub reconciles: u64,
    /// Reconciles of the settle (warm-up) phase alone.
    pub warmup_reconciles: u64,
    /// Reconciles of the measure phase alone: the activity evidence. A
    /// controller with none never evaluated the measured cluster, whatever
    /// it did while warming up (see
    /// [`ShadowReport::measure_idle_controllers`](super::ShadowReport::measure_idle_controllers)).
    pub measure_reconciles: u64,
    /// Reconciles that returned an error (settle + measure phases); any
    /// makes the verdict incomplete, since a failed reconcile may never
    /// have recorded the write it meant to make.
    pub reconcile_errors: u64,
    /// Raw intended writes EMITTED by this controller (measure phase).
    pub intended_writes: u64,
    /// Evaluated units (deduplicated objects, RS pod sets, Services) whose
    /// intent matches the observed state.
    pub converged: u64,
    /// Evaluated units that diverge (one [`Divergence`] each).
    pub diverged: u64,
    /// The divergences.
    pub divergences: Vec<Divergence>,
}

impl ControllerDiff {
    fn push(&mut self, d: Divergence) {
        self.diverged = self.diverged.saturating_add(1);
        self.divergences.push(d);
    }

    fn ok(&mut self) {
        self.converged = self.converged.saturating_add(1);
    }
}

/// Result of [`diff_intents`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiffOutcome {
    /// Per shadowed controller.
    pub controllers: BTreeMap<ShadowController, ControllerDiff>,
    /// Writes outside the diffed kinds, by `events` / `other:<gvr>`.
    pub ignored_writes: BTreeMap<String, u64>,
}

impl DiffOutcome {
    /// Total divergences.
    #[must_use]
    pub fn total_divergences(&self) -> u64 {
        self.controllers
            .values()
            .fold(0u64, |a, c| a.saturating_add(c.diverged))
    }
}

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

/// RFC 6901 escaping of one path segment.
#[must_use]
pub fn escape(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

fn sort_key(v: &Value, fields: &[&str]) -> String {
    let mut k = String::new();
    for f in fields {
        if let Some(x) = v.get(*f) {
            k.push_str(&x.to_string());
        }
        k.push('\u{1f}');
    }
    k
}

fn sort_by_fields(arr: &mut [Value], fields: &[&str]) {
    arr.sort_by_cached_key(|v| sort_key(v, fields));
}

fn is_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Object(m) => m.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Removes `null`, `{}` and `[]` members recursively.
fn prune(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for x in m.values_mut() {
                prune(x);
            }
            m.retain(|_, x| !is_empty_value(x));
        }
        Value::Array(a) => {
            for x in a {
                prune(x);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Strips condition timestamps and sorts every `conditions` list by type.
fn normalize_conditions(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "conditions" {
                    if let Value::Array(conds) = x {
                        for c in &mut *conds {
                            if let Value::Object(cm) = c {
                                for t in CONDITION_TIMES {
                                    cm.remove(t);
                                }
                            }
                        }
                        sort_by_fields(conds, &["type"]);
                    }
                } else {
                    normalize_conditions(x);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                normalize_conditions(x);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn normalize_metadata(meta: &mut Map<String, Value>) {
    let generated = meta
        .get("generateName")
        .and_then(Value::as_str)
        .is_some_and(|g| !g.is_empty());
    if generated {
        // The random suffix of a `generateName` object is server-assigned.
        meta.remove("name");
    }
    for f in EPHEMERAL_META {
        meta.remove(f);
    }
    if let Some(Value::Object(ann)) = meta.get_mut("annotations") {
        for a in EPHEMERAL_ANNOTATIONS {
            ann.remove(a);
        }
    }
    if let Some(Value::Array(owners)) = meta.get_mut("ownerReferences") {
        sort_by_fields(owners, &["kind", "name"]);
    }
}

fn normalize_endpoint_slice(m: &mut Map<String, Value>) {
    if let Some(Value::Array(eps)) = m.get_mut("endpoints") {
        for ep in &mut *eps {
            if let Some(Value::Array(addrs)) = ep.get_mut("addresses") {
                addrs.sort_by_cached_key(Value::to_string);
            }
            if let Some(Value::Object(tr)) = ep.get_mut("targetRef") {
                tr.remove("resourceVersion");
            }
        }
        sort_by_fields(eps, &["addresses", "targetRef"]);
    }
    if let Some(Value::Array(ports)) = m.get_mut("ports") {
        sort_by_fields(ports, &["name", "port", "protocol"]);
    }
}

/// Canonical, comparison-ready form of an object (see the module docs).
#[must_use]
pub fn normalize(v: &Value) -> Value {
    let mut v = v.clone();
    if let Value::Object(m) = &mut v {
        m.remove("apiVersion");
        m.remove("kind");
        if let Some(Value::Object(meta)) = m.get_mut("metadata") {
            normalize_metadata(meta);
        }
        if m.contains_key("addressType") || m.contains_key("endpoints") {
            normalize_endpoint_slice(m);
        }
    }
    normalize_conditions(&mut v);
    prune(&mut v);
    v
}

/// The compared section of a normalized object for `op`.
fn section(v: &Value, op: WriteOp) -> Value {
    let mut out = Map::new();
    if op == WriteOp::UpdateStatus {
        if let Some(s) = v.get("status") {
            out.insert("status".to_owned(), s.clone());
        }
        return Value::Object(out);
    }
    if let Some(meta) = v.get("metadata") {
        let mut m = Map::new();
        for k in ["labels", "annotations", "ownerReferences", "finalizers"] {
            if let Some(x) = meta.get(k) {
                m.insert(k.to_owned(), x.clone());
            }
        }
        out.insert("metadata".to_owned(), Value::Object(m));
    }
    for k in ["spec", "addressType", "endpoints", "ports"] {
        if let Some(x) = v.get(k) {
            out.insert(k.to_owned(), x.clone());
        }
    }
    let mut out = Value::Object(out);
    prune(&mut out);
    out
}

// ---------------------------------------------------------------------------
// Field diff
// ---------------------------------------------------------------------------

/// Field-by-field diff of two normalized values (absent == `null` == empty).
#[must_use]
pub fn diff_json(rk: &Value, observed: &Value) -> (Vec<FieldDiff>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    walk(&mut String::new(), rk, observed, &mut out, &mut truncated);
    (out, truncated)
}

fn push_diff(path: &str, rk: &Value, obs: &Value, out: &mut Vec<FieldDiff>, truncated: &mut bool) {
    if out.len() >= MAX_FIELD_DIFFS {
        *truncated = true;
        return;
    }
    out.push(FieldDiff {
        path: if path.is_empty() {
            "/".to_owned()
        } else {
            path.to_owned()
        },
        rk: rk.clone(),
        observed: obs.clone(),
    });
}

static NULL: Value = Value::Null;

fn walk(
    path: &mut String,
    rk: &Value,
    obs: &Value,
    out: &mut Vec<FieldDiff>,
    truncated: &mut bool,
) {
    if is_empty_value(rk) && is_empty_value(obs) {
        return;
    }
    let len = path.len();
    match (rk, obs) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for k in keys {
                path.push('/');
                path.push_str(&escape(k));
                walk(
                    path,
                    a.get(k).unwrap_or(&NULL),
                    b.get(k).unwrap_or(&NULL),
                    out,
                    truncated,
                );
                path.truncate(len);
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for i in 0..a.len().max(b.len()) {
                path.push('/');
                path.push_str(&i.to_string());
                walk(
                    path,
                    a.get(i).unwrap_or(&NULL),
                    b.get(i).unwrap_or(&NULL),
                    out,
                    truncated,
                );
                path.truncate(len);
            }
        }
        (a, b) => {
            if a != b {
                push_diff(path, a, b, out, truncated);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

fn divergence(kind: DivergenceKind, op: WriteOp, object: String, detail: String) -> Divergence {
    Divergence {
        kind,
        op,
        object,
        detail,
        fields: Vec::new(),
        truncated: false,
    }
}

fn is_terminating(v: &Value) -> bool {
    v.pointer("/metadata/deletionTimestamp")
        .is_some_and(|t| !is_empty_value(t))
}

/// Controller owner `(kind, name)` of an object.
fn controller_owner(v: &Value) -> Option<(&str, &str)> {
    v.pointer("/metadata/ownerReferences")?
        .as_array()?
        .iter()
        .find(|o| o.get("controller").and_then(Value::as_bool) == Some(true))
        .map(|o| {
            (
                o.get("kind").and_then(Value::as_str).unwrap_or_default(),
                o.get("name").and_then(Value::as_str).unwrap_or_default(),
            )
        })
}

/// Pods counted as active by a ReplicaSet (not terminating, not finished).
fn active_owned_pods(state: &ObservedState, ns: &str, rs: &str) -> i64 {
    let n = state
        .pods
        .iter()
        .filter(|p| {
            meta_str(p, "namespace") == ns
                && controller_owner(p) == Some(("ReplicaSet", rs))
                && !is_terminating(p)
                && !matches!(
                    p.pointer("/status/phase").and_then(Value::as_str),
                    Some("Succeeded" | "Failed")
                )
        })
        .count();
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Intents of one controller, split by how they are evaluated.
#[derive(Default)]
struct ControllerIntents {
    /// Last intent per (object, write kind).
    named: BTreeMap<(String, WriteOp), IntendedWrite>,
    pods: Vec<IntendedWrite>,
    slices: Vec<IntendedWrite>,
}

/// Diffs the intended writes (recorded on the settled `before` state)
/// against the `after` state observed once the measure window closed.
///
/// Each write is attributed to the controller that EMITTED it (the
/// [`ShadowController`] paired with it), whatever kind it targets: the
/// ReplicaSet writes of the Deployment controller land in `deployment`.
#[must_use]
pub fn diff_intents(
    writes: &[(ShadowController, RecordedWrite)],
    before: &ObservedState,
    after: &ObservedState,
) -> DiffOutcome {
    let mut out = DiffOutcome::default();
    for c in ShadowController::ALL {
        out.controllers.insert(c, ControllerDiff::default());
    }
    let mut intents: BTreeMap<ShadowController, ControllerIntents> = BTreeMap::new();
    for (ctrl, w) in writes {
        let iw = IntendedWrite::from_recorded(w);
        let Some(kind) = DiffedKind::of(&iw.gvr) else {
            let key = if iw.gvr.resource == "events" {
                "events".to_owned()
            } else {
                format!("other:{}", iw.gvr)
            };
            let n = out.ignored_writes.entry(key).or_insert(0);
            *n = n.saturating_add(1);
            continue;
        };
        let c = out.controllers.entry(*ctrl).or_default();
        c.intended_writes = c.intended_writes.saturating_add(1);
        let mine = intents.entry(*ctrl).or_default();
        match kind {
            DiffedKind::Pod => mine.pods.push(iw),
            DiffedKind::EndpointSlice => mine.slices.push(iw),
            DiffedKind::Deployment | DiffedKind::ReplicaSet => {
                // Last intent per object and write kind wins.
                let op = match iw.op {
                    WriteOp::Update => WriteOp::Create,
                    other => other,
                };
                mine.named.insert((iw.object_label(), op), iw);
            }
        }
    }
    for (ctrl, mine) in intents {
        let c = out.controllers.entry(ctrl).or_default();
        for iw in mine.named.values() {
            eval_named(c, iw, after);
        }
        eval_pods(c, &mine.pods, before, after);
        eval_slices(c, &mine.slices, before, after);
    }
    out
}

fn unverifiable(iw: &IntendedWrite) -> Option<Divergence> {
    let why = match (&iw.error, iw.op) {
        (Some(e), _) => format!("undecodable intended body: {e}"),
        (None, WriteOp::Patch) => "PATCH intents are not semantically diffed".to_owned(),
        (None, WriteOp::Subresource) => "subresource write is not semantically diffed".to_owned(),
        (None, _) => return None,
    };
    Some(divergence(
        DivergenceKind::Unverifiable,
        iw.op,
        iw.object_label(),
        why,
    ))
}

fn eval_named(c: &mut ControllerDiff, iw: &IntendedWrite, after: &ObservedState) {
    if let Some(d) = unverifiable(iw) {
        c.push(d);
        return;
    }
    let observed = after
        .find(&iw.gvr, &iw.namespace, &iw.name)
        .filter(|v| !is_terminating(v));
    match (iw.op, observed, &iw.body) {
        (WriteOp::Delete, None, _) => c.ok(),
        (WriteOp::Delete, Some(_), _) => c.push(divergence(
            DivergenceKind::UnexpectedExtra,
            iw.op,
            iw.object_label(),
            "RustKube would delete this object; the cluster still holds it".to_owned(),
        )),
        (_, None, _) => c.push(divergence(
            DivergenceKind::Missing,
            iw.op,
            iw.object_label(),
            format!(
                "RustKube would {} this object; the cluster does not hold it",
                if iw.op == WriteOp::Create {
                    "create"
                } else {
                    "write"
                }
            ),
        )),
        (_, Some(obs), Some(body)) => {
            let rk = section(&normalize(body), iw.op);
            let ob = section(&normalize(obs), iw.op);
            let (fields, truncated) = diff_json(&rk, &ob);
            if fields.is_empty() {
                c.ok();
            } else {
                let mut d = divergence(
                    DivergenceKind::FieldMismatch,
                    iw.op,
                    iw.object_label(),
                    format!("{} field(s) differ", fields.len()),
                );
                d.fields = fields;
                d.truncated = truncated;
                c.push(d);
            }
        }
        (_, Some(_), None) => c.push(divergence(
            DivergenceKind::Unverifiable,
            iw.op,
            iw.object_label(),
            "intended write carried no body".to_owned(),
        )),
    }
}

/// RS pod-count evaluation: per owning ReplicaSet, RustKube's net pod delta
/// converges iff the cluster moved by exactly that delta meanwhile.
fn eval_pods(
    c: &mut ControllerDiff,
    writes: &[IntendedWrite],
    before: &ObservedState,
    after: &ObservedState,
) {
    // (ns, rs) -> (creates, unique deleted pod names)
    let mut owners: BTreeMap<(String, String), (i64, BTreeSet<String>)> = BTreeMap::new();
    for iw in writes {
        let owner = match iw.op {
            WriteOp::Create => iw.body.as_ref().and_then(controller_owner),
            WriteOp::Delete => before
                .find(&iw.gvr, &iw.namespace, &iw.name)
                .and_then(controller_owner),
            _ => None,
        };
        let Some(("ReplicaSet", rs)) = owner else {
            c.push(unverifiable(iw).unwrap_or_else(|| {
                divergence(
                    DivergenceKind::Unverifiable,
                    iw.op,
                    iw.object_label(),
                    "Pod write without a ReplicaSet controller owner".to_owned(),
                )
            }));
            continue;
        };
        let e = owners
            .entry((iw.namespace.clone(), rs.to_owned()))
            .or_default();
        if iw.op == WriteOp::Create {
            e.0 = e.0.saturating_add(1);
        } else {
            e.1.insert(iw.name.clone());
        }
    }
    let rs_gvr = GroupVersionResource::new("apps", "v1", "replicasets");
    for ((ns, rs), (creates, deletes)) in owners {
        let deletes = i64::try_from(deletes.len()).unwrap_or(i64::MAX);
        let delta = creates.saturating_sub(deletes);
        let was = active_owned_pods(before, &ns, &rs);
        let now = active_owned_pods(after, &ns, &rs);
        if delta == 0 || now.saturating_sub(was) == delta {
            c.ok();
            continue;
        }
        let desired = after
            .find(&rs_gvr, &ns, &rs)
            .and_then(|v| v.pointer("/spec/replicas"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut d = divergence(
            DivergenceKind::PodCount,
            if creates > 0 {
                WriteOp::Create
            } else {
                WriteOp::Delete
            },
            format!("v1/pods/{ns}/owner={rs}"),
            format!(
                "RustKube would create {creates} and delete {deletes} pod(s) (active {was} -> {}); the cluster has {now} active (spec.replicas={desired})",
                was.saturating_add(delta)
            ),
        );
        d.fields.push(FieldDiff {
            path: "/activePods".to_owned(),
            rk: Value::from(was.saturating_add(delta)),
            observed: Value::from(now),
        });
        c.push(d);
    }
}

/// Endpoint multiset of a set of slices: `addressType|ports -> addresses -> endpoints`.
type EndpointIndex = BTreeMap<String, BTreeMap<String, Vec<Value>>>;

fn endpoint_index(slices: &[Value]) -> EndpointIndex {
    let mut idx: EndpointIndex = BTreeMap::new();
    for s in slices {
        let at = s
            .get("addressType")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ports = s
            .get("ports")
            .map_or_else(|| "[]".to_owned(), Value::to_string);
        let group = idx.entry(format!("{at}|ports={ports}")).or_default();
        for ep in s
            .get("endpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let addrs = ep
                .get("addresses")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            group.entry(addrs).or_default().push(ep.clone());
        }
    }
    idx
}

fn labels_set(slices: &[Value]) -> BTreeSet<String> {
    slices
        .iter()
        .map(|s| {
            s.pointer("/metadata/labels")
                .map_or_else(String::new, Value::to_string)
        })
        .collect()
}

fn diff_endpoints(rk: &[Value], obs: &[Value]) -> (Vec<FieldDiff>, bool) {
    let (ri, oi) = (endpoint_index(rk), endpoint_index(obs));
    let mut out = Vec::new();
    let mut truncated = false;
    let groups: BTreeSet<&String> = ri.keys().chain(oi.keys()).collect();
    let empty = BTreeMap::new();
    for g in groups {
        let (a, b) = (ri.get(g).unwrap_or(&empty), oi.get(g).unwrap_or(&empty));
        let addrs: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for addr in addrs {
            let ra = Value::Array(a.get(addr).cloned().unwrap_or_default());
            let ob = Value::Array(b.get(addr).cloned().unwrap_or_default());
            let mut path = format!("/endpoints/{}/{}", escape(g), escape(addr));
            walk(&mut path, &ra, &ob, &mut out, &mut truncated);
        }
    }
    let (rl, ol) = (labels_set(rk), labels_set(obs));
    if rl != ol {
        let to_json = |s: &BTreeSet<String>| {
            Value::Array(
                s.iter()
                    .map(|x| serde_json::from_str(x).unwrap_or(Value::Null))
                    .collect(),
            )
        };
        push_diff(
            "/metadata/labels",
            &to_json(&rl),
            &to_json(&ol),
            &mut out,
            &mut truncated,
        );
    }
    (out, truncated)
}

fn service_of(iw: &IntendedWrite, before: &ObservedState) -> Option<String> {
    let label = format!("/metadata/labels/{}", escape(SERVICE_NAME_LABEL));
    iw.body
        .as_ref()
        .and_then(|b| b.pointer(&label))
        .or_else(|| {
            before
                .find(&iw.gvr, &iw.namespace, &iw.name)
                .and_then(|s| s.pointer(&label))
        })
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn apply_json_merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(patch_map) => {
            if !target.is_object() {
                *target = Value::Object(serde_json::Map::new());
            }
            if let Some(target_map) = target.as_object_mut() {
                for (k, v) in patch_map {
                    if v.is_null() {
                        target_map.remove(k);
                    } else {
                        let entry = target_map.entry(k.clone()).or_insert(Value::Null);
                        apply_json_merge_patch(entry, v);
                    }
                }
            }
        }
        other => *target = other.clone(),
    }
}

/// RustKube's resulting slice set for one Service: the settled slices with
/// its updates / patches / deletes / creates applied (normalized).
fn rk_slice_set(
    before: &ObservedState,
    ns: &str,
    svc: &str,
    intents: &[&IntendedWrite],
) -> Vec<Value> {
    let mut rk: BTreeMap<String, Value> = BTreeMap::new();
    for s in before.slices_of_service(ns, svc) {
        rk.insert(meta_str(s, "name").to_owned(), s.clone());
    }
    for iw in intents {
        match (iw.op, &iw.body) {
            (WriteOp::Delete, _) => {
                rk.remove(&iw.name);
            }
            (WriteOp::Patch, Some(patch)) => {
                if let Some(existing) = rk.get_mut(&iw.name) {
                    apply_json_merge_patch(existing, patch);
                }
            }
            (_, Some(b)) => {
                // A dry-run create never becomes visible, so a re-reconcile
                // repeats it verbatim: identical generated slices collapse.
                let key = if iw.name.is_empty() {
                    format!("\u{0}generated:{}", normalize(b))
                } else {
                    iw.name.clone()
                };
                rk.insert(key, b.clone());
            }
            (_, None) => {}
        }
    }
    rk.values().map(normalize).collect()
}

fn eval_service(
    c: &mut ControllerDiff,
    ns: &str,
    svc: &str,
    last: WriteOp,
    rk: &[Value],
    obs: &[Value],
) {
    let object = format!("discovery.k8s.io/v1/endpointslices/{ns}/service={svc}");
    let (fields, truncated) = diff_endpoints(rk, obs);
    if !fields.is_empty() {
        let mut d = divergence(
            DivergenceKind::Endpoints,
            last,
            object,
            format!(
                "{} endpoint field(s) differ for Service {ns}/{svc}",
                fields.len()
            ),
        );
        d.fields = fields;
        d.truncated = truncated;
        c.push(d);
    } else if rk.len() == obs.len() {
        c.ok();
    } else {
        let mut d = divergence(
            DivergenceKind::SliceCount,
            last,
            object,
            format!(
                "same endpoints, but RustKube would keep {} slice(s) where the cluster holds {}",
                rk.len(),
                obs.len()
            ),
        );
        d.fields.push(FieldDiff {
            path: "/sliceCount".to_owned(),
            rk: Value::from(rk.len()),
            observed: Value::from(obs.len()),
        });
        c.push(d);
    }
}

/// EndpointSlice evaluation per Service: RustKube's resulting slice set
/// ([`rk_slice_set`]) is compared with the observed slice set as an
/// endpoint multiset, so a pure re-packing of identical endpoints is not a
/// divergence (a different slice COUNT still is).
fn eval_slices(
    c: &mut ControllerDiff,
    writes: &[IntendedWrite],
    before: &ObservedState,
    after: &ObservedState,
) {
    let mut per_svc: BTreeMap<(String, String), Vec<&IntendedWrite>> = BTreeMap::new();
    for iw in writes {
        let is_merge_patch = iw.op == WriteOp::Patch && iw.body.is_some() && iw.error.is_none();
        if !is_merge_patch {
            if let Some(d) = unverifiable(iw) {
                c.push(d);
                continue;
            }
        }
        match service_of(iw, before) {
            Some(svc) => per_svc
                .entry((iw.namespace.clone(), svc))
                .or_default()
                .push(iw),
            None => c.push(divergence(
                DivergenceKind::Unverifiable,
                iw.op,
                iw.object_label(),
                format!("EndpointSlice write without a {SERVICE_NAME_LABEL} label"),
            )),
        }
    }
    for ((ns, svc), intents) in per_svc {
        let last = intents.last().map_or(WriteOp::Update, |iw| iw.op);
        let rk = rk_slice_set(before, &ns, &svc, &intents);
        let obs: Vec<Value> = after
            .slices_of_service(&ns, &svc)
            .into_iter()
            .filter(|s| !is_terminating(s))
            .map(normalize)
            .collect();
        eval_service(c, &ns, &svc, last, &rk, &obs);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn normalize_drops_ephemeral_fields_and_sorts_sets() {
        let a = json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "web-abcde", "generateName": "web-", "namespace": "ns",
                "uid": "u1", "resourceVersion": "7", "creationTimestamp": "2026-01-01T00:00:00Z",
                "generation": 3, "managedFields": [{"manager": "x"}],
                "annotations": {"endpoints.kubernetes.io/last-change-trigger-time": "t"},
                "labels": {"kubernetes.io/service-name": "web"}
            },
            "addressType": "IPv4",
            "endpoints": [
                {"addresses": ["10.0.0.2"], "targetRef": {"kind": "Pod", "name": "b", "resourceVersion": "9"}},
                {"addresses": ["10.0.0.1"], "conditions": {"ready": true}}
            ],
            "ports": [{"name": "b", "port": 2}, {"name": "a", "port": 1}]
        });
        let b = json!({
            "metadata": {
                "name": "web-zzzzz", "generateName": "web-", "namespace": "ns", "uid": "u2",
                "labels": {"kubernetes.io/service-name": "web"}
            },
            "addressType": "IPv4",
            "endpoints": [
                {"addresses": ["10.0.0.1"], "conditions": {"ready": true}},
                {"addresses": ["10.0.0.2"], "targetRef": {"kind": "Pod", "name": "b"}}
            ],
            "ports": [{"name": "a", "port": 1}, {"name": "b", "port": 2}]
        });
        assert_eq!(normalize(&a), normalize(&b));
        assert!(diff_json(&normalize(&a), &normalize(&b)).0.is_empty());
    }

    #[test]
    fn condition_timestamps_are_ignored_but_status_values_are_not() {
        let a = json!({"status": {"replicas": 2, "conditions": [
            {"type": "B", "status": "True", "lastTransitionTime": "x"},
            {"type": "A", "status": "True", "lastUpdateTime": "y"}]}});
        let b = json!({"status": {"replicas": 3, "conditions": [
            {"type": "A", "status": "True"},
            {"type": "B", "status": "True", "lastTransitionTime": "z"}]}});
        let (d, truncated) = diff_json(
            &section(&normalize(&a), WriteOp::UpdateStatus),
            &section(&normalize(&b), WriteOp::UpdateStatus),
        );
        assert!(!truncated);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].path, "/status/replicas");
        assert_eq!(d[0].rk, json!(2));
        assert_eq!(d[0].observed, json!(3));
    }

    #[test]
    fn json_pointer_escaping_and_absent_equals_empty() {
        let a = json!({"metadata": {"labels": {"app.kubernetes.io/name": "x"}, "annotations": {}}});
        let b = json!({"metadata": {"labels": {"app.kubernetes.io/name": "y"}}});
        let (d, _) = diff_json(&a, &b);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].path, "/metadata/labels/app.kubernetes.io~1name");
        assert_eq!(escape("a~b/c"), "a~0b~1c");
    }

    #[test]
    fn field_diffs_are_capped() {
        let mut a = Map::new();
        for i in 0..(MAX_FIELD_DIFFS + 5) {
            a.insert(format!("k{i}"), json!(i));
        }
        let (d, truncated) = diff_json(&Value::Object(a), &json!({}));
        assert_eq!(d.len(), MAX_FIELD_DIFFS);
        assert!(truncated);
    }

    fn delete(seq: u64, gvr: GroupVersionResource, ns: &str, name: &str) -> RecordedWrite {
        RecordedWrite {
            seq,
            identity: rk_client_api::Identity::new("shadow-test"),
            fencing_token: None,
            op: DryRunOp::Delete {
                target: rk_client_api::ObjectRef::namespaced(gvr, ns, name),
                options: rk_client_api::DeleteOptions::default(),
            },
        }
    }

    /// Astra R1 P1 #4: a ReplicaSet write EMITTED by the Deployment
    /// controller is a `deployment` intent (never re-bucketed under
    /// `replicaset` by its target kind), so a `--controllers deployment`
    /// report keeps its details and its totals agree.
    #[test]
    fn writes_are_attributed_to_the_emitting_controller_not_the_target_kind() {
        let rs = GroupVersionResource::new("apps", "v1", "replicasets");
        let observed = ObservedState {
            replicasets: vec![json!({"metadata": {"namespace": "a", "name": "web-old"}})],
            ..ObservedState::default()
        };
        let writes = [
            (
                ShadowController::Deployment,
                delete(1, rs.clone(), "a", "web-old"),
            ),
            (ShadowController::Deployment, delete(2, rs, "a", "web-gone")),
        ];
        let out = diff_intents(&writes, &observed, &observed);
        let dep = &out.controllers[&ShadowController::Deployment];
        assert_eq!(dep.intended_writes, 2, "{dep:?}");
        assert_eq!(dep.converged, 1, "{dep:?}");
        assert_eq!(dep.diverged, 1, "{dep:?}");
        assert_eq!(dep.divergences[0].kind, DivergenceKind::UnexpectedExtra);
        assert!(dep.divergences[0].object.ends_with("/a/web-old"), "{dep:?}");
        let rsc = &out.controllers[&ShadowController::ReplicaSet];
        assert_eq!(rsc.intended_writes, 0, "{rsc:?}");
        assert_eq!(rsc.diverged, 0, "{rsc:?}");
        assert_eq!(out.total_divergences(), dep.diverged);
    }
}
