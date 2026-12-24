//! Server-side `meta.k8s.io/v1` `Table` generation
//! (`Accept: application/json;as=Table;g=meta.k8s.io;v=v1`).
//!
//! Ports the apiserver's printer-backed `TableConvertor` (always invoked
//! with `GenerateOptions{Wide: true}`, so priority-1 "wide" columns are
//! included) for Pod, Service, Node, Namespace, Deployment, ReplicaSet,
//! DaemonSet, ConfigMap, Secret, Event, Lease, EndpointSlice and
//! ClusterRole, plus `rest.NewDefaultTableConvertor` (`Name`, `Created At`)
//! for every other object ([`default_table_for_object`]).
//!
//! Cells, conditions and column names / types / priorities follow upstream's
//! `printers.go` exactly (including `HumanDuration` ages, `<none>` /
//! `<unknown>` placeholders and the Pod status state machine). Column
//! descriptions are upstream's verbatim: the `types_swagger_doc_generated.go`
//! docs (`k8s.io/api@v0.37.3`, `apimachinery@v0.37.3` for `ObjectMeta`) the
//! `*ColumnDefinitions` reference, or their literal text.
//!
//! Row objects honour `includeObject` like
//! `apiserver@v0.37.3/pkg/endpoints/handlers/response.go#L384-L406`:
//! `None` → `null` (except a `k8s.io/initial-events-end` watch bookmark,
//! which keeps its `PartialObjectMetadata` so clients still see the
//! annotation), `Metadata` (default) → a `PartialObjectMetadata`, `Object` →
//! the full object converted to its version (`kind` / `apiVersion` stamped
//! from the item's registered GVK when the struct leaves them unset).

use std::any::Any as StdAny;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use rk_api_apps::apps_v1::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
use rk_api_coordination::coordination_v1::Lease;
use rk_api_core::core_v1::{
    ConfigMap, Container, ContainerStatus, Endpoints, Event, Namespace, Node, PersistentVolume,
    PersistentVolumeClaim, Pod, PodCondition, PodTemplate, ReplicationController, ResourceQuota,
    Secret, Service, ServiceAccount, ServicePort,
};
use rk_api_discovery::discovery_v1::{Endpoint, EndpointPort, EndpointSlice};
use rk_api_meta::schema::{FieldVisitor, Message, Value};
use rk_api_meta::{
    Any, LabelSelector, ListMeta, MicroTime, ObjectMeta, RawExtension, Table,
    TableColumnDefinition, TableRow, TableRowCondition, Time, TypeMeta, write_json_string,
};
use rk_api_rbac::rbac_v1::{ClusterRole, ClusterRoleBinding, RoleBinding, Subject};

use crate::error::WireError;
use crate::json::{encode_json, write_i64};
use crate::media::MetaVersion;
use crate::partial::{encode_partial_json, object_meta_field};
use crate::protobuf::{registered_gvk, type_meta_field};
use crate::url::IncludeObject;

/// `metav1.ObjectMeta{}.SwaggerDoc()["name"]`.
pub const NAME_DESCRIPTION: &str = "Name must be unique within a namespace. Is required when creating resources, although some resources may allow a client to request the generation of an appropriate name automatically. Name is primarily intended for creation idempotence and configuration definition. Cannot be updated. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/names#names";

/// `metav1.ObjectMeta{}.SwaggerDoc()["creationTimestamp"]`.
pub const CREATION_TIMESTAMP_DESCRIPTION: &str = "CreationTimestamp is a timestamp representing the server time when this object was created. It is not guaranteed to be set in happens-before order across separate operations. Clients may not set this value. It is represented in RFC3339 form and is in UTC.\n\nPopulated by the system. Read-only. Null for lists. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata";

/// One static column definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column {
    /// Header text.
    pub name: &'static str,
    /// OpenAPI type (`string`, `integer`, `date`).
    pub type_: &'static str,
    /// OpenAPI format (`name` for the name column).
    pub format: &'static str,
    /// Description.
    pub description: &'static str,
    /// 0 = standard, 1 = wide-only.
    pub priority: i32,
}

const _: () = assert!(core::mem::size_of::<Column>() <= 72);

/// Constructs a standard (priority 0) [`Column`].
#[must_use]
pub const fn col(name: &'static str, type_: &'static str, description: &'static str) -> Column {
    Column {
        name,
        type_,
        format: "",
        description,
        priority: 0,
    }
}

/// Constructs a wide-only (priority 1) [`Column`].
#[must_use]
pub const fn wide(name: &'static str, type_: &'static str, description: &'static str) -> Column {
    Column {
        name,
        type_,
        format: "",
        description,
        priority: 1,
    }
}

/// Standard `Name` column (`format: "name"`, priority 0).
pub const NAME: Column = Column {
    name: "Name",
    type_: "string",
    format: "name",
    description: NAME_DESCRIPTION,
    priority: 0,
};
/// Standard `Age` column (priority 0).
pub const AGE: Column = col("Age", "string", CREATION_TIMESTAMP_DESCRIPTION);
/// Standard `Created At` column (priority 0).
pub const CREATED_AT: Column = col("Created At", "date", CREATION_TIMESTAMP_DESCRIPTION);

/// Table generation options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableOptions {
    /// `includeObject` query parameter.
    pub include_object: IncludeObject,
    /// `meta.k8s.io` version of the Table (and row partials).
    pub meta_version: MetaVersion,
    /// `TableOptions.NoHeaders`: omit `columnDefinitions`.
    pub no_headers: bool,
    /// "Now" in Unix seconds (ages are `HumanDuration(now - t)`).
    pub now_unix: i64,
}

const _: () = assert!(core::mem::size_of::<TableOptions>() <= 16);

impl TableOptions {
    /// Default options at `now_unix`.
    #[must_use]
    pub fn at(now_unix: i64) -> Self {
        Self {
            include_object: IncludeObject::Metadata,
            meta_version: MetaVersion::V1,
            no_headers: false,
            now_unix,
        }
    }
}

/// Row under construction: typed cells are encoded as JSON `interface{}`.
#[derive(Debug, Default)]
pub struct Row {
    cells: Vec<Any>,
    conditions: Vec<TableRowCondition>,
    buf: Vec<u8>,
}

const _: () = assert!(core::mem::size_of::<Row>() <= 72);

impl Row {
    fn push_raw(&mut self) {
        self.cells
            .push(Any::from_json(&self.buf).unwrap_or_default());
    }

    /// Appends a string cell.
    pub fn push_str(&mut self, s: &str) {
        self.buf.clear();
        write_json_string(s, &mut self.buf);
        self.push_raw();
    }

    /// Appends an integer cell (`int64`).
    pub fn push_int(&mut self, v: i64) {
        self.buf.clear();
        write_i64(&mut self.buf, v);
        self.push_raw();
    }

    /// Appends a boolean cell (`bool`).
    pub fn push_bool(&mut self, v: bool) {
        self.buf.clear();
        self.buf
            .extend_from_slice(if v { b"true" } else { b"false" });
        self.push_raw();
    }

    /// Appends a row condition.
    pub fn push_condition(&mut self, type_: &str, status: &str, reason: &str, message: &str) {
        self.conditions.push(TableRowCondition {
            type_: type_.to_owned(),
            status: status.to_owned(),
            reason: reason.to_owned(),
            message: message.to_owned(),
        });
    }
}

/// A kind with an upstream table printer.
pub trait Printer: Message {
    /// Column definitions (wide columns included).
    const COLUMNS: &'static [Column];
    /// The object's metadata.
    fn object_meta(&self) -> &ObjectMeta;
    /// Appends this object's cells (and conditions) to `row`.
    fn print_row(&self, now_unix: i64, row: &mut Row);
}

// ===========================================================================
// Table assembly.
// ===========================================================================

fn new_table(columns: &[Column], opts: &TableOptions) -> Table {
    let defs = columns
        .iter()
        .map(|c| TableColumnDefinition {
            name: c.name.to_owned(),
            type_: c.type_.to_owned(),
            format: c.format.to_owned(),
            description: c.description.to_owned(),
            priority: c.priority,
        })
        .collect();
    Table {
        type_meta: TypeMeta::new(opts.meta_version.api_version(), "Table"),
        column_definitions: (!opts.no_headers).then_some(defs),
        ..Table::default()
    }
}

fn copy_list_meta(dst: &mut ListMeta, src: &ListMeta) {
    dst.resource_version.clone_from(&src.resource_version);
    dst.continue_.clone_from(&src.continue_);
    dst.remaining_item_count = src.remaining_item_count;
}

/// `metav1.InitialEventsAnnotationKey`: marks the bookmark that ends the
/// initial events of a `sendInitialEvents=true` watch.
pub const INITIAL_EVENTS_END_ANNOTATION: &str = "k8s.io/initial-events-end";

/// True for the `k8s.io/initial-events-end: "true"` watch bookmark.
fn is_initial_events_end<M: Message>(obj: &M) -> bool {
    let Ok(idx) = object_meta_field::<M>() else {
        return false;
    };
    let mut hit = false;
    obj.visit_field(
        idx,
        &mut WithMeta(|m: &ObjectMeta| {
            hit = m
                .annotations
                .as_ref()
                .and_then(|a| a.get(INITIAL_EVENTS_END_ANNOTATION))
                .is_some_and(|v| v == "true");
        }),
    );
    hit
}

/// The row's `object` per `includeObject`.
fn row_object<M: Message>(obj: &M, opts: &TableOptions) -> Result<RawExtension, WireError> {
    let mut buf = Vec::new();
    match opts.include_object {
        IncludeObject::None if !is_initial_events_end(obj) => {
            return Ok(RawExtension::default());
        }
        IncludeObject::None | IncludeObject::Metadata => {
            encode_partial_json(obj, opts.meta_version, &mut buf)?;
        }
        IncludeObject::Object => versioned_object_json(obj, &mut buf)?,
    }
    Ok(RawExtension::new(buf))
}

/// Reads the inline `TypeMeta` of an object.
struct ReadTypeMeta(Option<TypeMeta>);

impl FieldVisitor for ReadTypeMeta {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        if let Some(tm) = (value as &dyn StdAny).downcast_ref::<TypeMeta>() {
            self.0 = Some(tm.clone());
        }
    }
}

/// `ConvertToVersion(item, kind.GroupVersion())` as JSON: the object with
/// `kind` / `apiVersion` stamped from its registered GVK when unset (list
/// items usually carry an empty `TypeMeta`).
fn versioned_object_json<M: Message>(obj: &M, buf: &mut Vec<u8>) -> Result<(), WireError> {
    let (Some(gvk), Some(idx)) = (
        registered_gvk::<M>(),
        M::schema().as_ref().and_then(type_meta_field),
    ) else {
        return encode_json(obj, buf);
    };
    let mut r = ReadTypeMeta(None);
    obj.visit_field(idx, &mut r);
    let tm = r.0.unwrap_or_default();
    if !tm.kind.is_empty() && !tm.api_version.is_empty() {
        return encode_json(obj, buf);
    }
    let mut body = Vec::new();
    encode_json(obj, &mut body)?;
    // The encoder writes the inline TypeMeta first: `{"kind":..,"apiVersion":..`
    // (each omitted when empty). Strip what it wrote, then write both.
    let mut prefix = vec![b'{'];
    let mut sep = "";
    for (key, v) in [("kind", &tm.kind), ("apiVersion", &tm.api_version)] {
        if !v.is_empty() {
            prefix.extend_from_slice(sep.as_bytes());
            prefix.push(b'"');
            prefix.extend_from_slice(key.as_bytes());
            prefix.extend_from_slice(b"\":");
            write_json_string(v, &mut prefix);
            sep = ",";
        }
    }
    let Some(rest) = body.strip_prefix(prefix.as_slice()) else {
        buf.extend_from_slice(&body);
        return Ok(());
    };
    let rest = rest.strip_prefix(b",").unwrap_or(rest);
    let kind = if tm.kind.is_empty() {
        gvk.kind
    } else {
        &tm.kind
    };
    let api_version = if tm.api_version.is_empty() {
        if gvk.group.is_empty() {
            gvk.version.to_owned()
        } else {
            format!("{}/{}", gvk.group, gvk.version)
        }
    } else {
        tm.api_version
    };
    buf.extend_from_slice(b"{\"kind\":");
    write_json_string(kind, buf);
    buf.extend_from_slice(b",\"apiVersion\":");
    write_json_string(&api_version, buf);
    if rest != b"}" {
        buf.push(b',');
    }
    buf.extend_from_slice(rest);
    Ok(())
}

fn finish_row<M: Message>(obj: &M, row: Row, opts: &TableOptions) -> Result<TableRow, WireError> {
    Ok(TableRow {
        cells: Some(row.cells),
        conditions: row.conditions,
        object: row_object(obj, opts)?,
    })
}

fn printed_row<P: Printer>(obj: &P, opts: &TableOptions) -> Result<TableRow, WireError> {
    let mut row = Row::default();
    obj.print_row(opts.now_unix, &mut row);
    finish_row(obj, row, opts)
}

/// `TableConvertor.ConvertToTable` for one object.
pub fn table_for_object<P: Printer>(obj: &P, opts: &TableOptions) -> Result<Table, WireError> {
    let mut t = new_table(P::COLUMNS, opts);
    t.metadata
        .resource_version
        .clone_from(&obj.object_meta().resource_version);
    t.rows = Some(vec![printed_row(obj, opts)?]);
    Ok(t)
}

/// `TableConvertor.ConvertToTable` for a list (`rows: []` when empty).
pub fn table_for_list<P: Printer>(
    items: &[P],
    list: &ListMeta,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    let mut t = new_table(P::COLUMNS, opts);
    copy_list_meta(&mut t.metadata, list);
    let rows = items
        .iter()
        .map(|item| printed_row(item, opts))
        .collect::<Result<Vec<_>, _>>()?;
    t.rows = Some(rows);
    Ok(t)
}

/// `TableConvertor.ConvertToTable` for one object with caller-supplied columns
/// and row printer (for kinds defined outside `rk-wire`'s dependency set).
pub fn table_for_object_with<M: Message>(
    obj: &M,
    columns: &[Column],
    opts: &TableOptions,
    print: impl FnOnce(&M, i64, &mut Row),
) -> Result<Table, WireError> {
    let mut t = new_table(columns, opts);
    let idx = object_meta_field::<M>()?;
    obj.visit_field(
        idx,
        &mut WithMeta(|m: &ObjectMeta| {
            t.metadata.resource_version.clone_from(&m.resource_version);
        }),
    );
    let mut row = Row::default();
    print(obj, opts.now_unix, &mut row);
    t.rows = Some(vec![finish_row(obj, row, opts)?]);
    Ok(t)
}

/// `TableConvertor.ConvertToTable` for a list with caller-supplied columns and
/// row printer (`rows: []` when empty).
pub fn table_for_list_with<M: Message>(
    items: &[M],
    list: &ListMeta,
    columns: &[Column],
    opts: &TableOptions,
    print: impl Fn(&M, i64, &mut Row),
) -> Result<Table, WireError> {
    let mut t = new_table(columns, opts);
    copy_list_meta(&mut t.metadata, list);
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        let mut row = Row::default();
        print(item, opts.now_unix, &mut row);
        rows.push(finish_row(item, row, opts)?);
    }
    t.rows = Some(rows);
    Ok(t)
}

/// Calls `f` with the object's `ObjectMeta`.
struct WithMeta<F>(F);

impl<F: FnMut(&ObjectMeta)> FieldVisitor for WithMeta<F> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        if let Some(m) = (value as &dyn StdAny).downcast_ref::<ObjectMeta>() {
            (self.0)(m);
        }
    }
}

fn default_row<M: Message>(obj: &M, opts: &TableOptions) -> Result<TableRow, WireError> {
    let idx = object_meta_field::<M>()?;
    let mut row = Row::default();
    obj.visit_field(
        idx,
        &mut WithMeta(|m: &ObjectMeta| {
            row.push_str(&m.name);
            row.push_str(&rfc3339(&m.creation_timestamp));
        }),
    );
    finish_row(obj, row, opts)
}

/// `rest.NewDefaultTableConvertor(...).ConvertToTable` for one object.
pub fn default_table_for_object<M: Message>(
    obj: &M,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    let mut t = new_table(&[NAME, CREATED_AT], opts);
    let idx = object_meta_field::<M>()?;
    obj.visit_field(
        idx,
        &mut WithMeta(|m: &ObjectMeta| {
            t.metadata.resource_version.clone_from(&m.resource_version);
        }),
    );
    t.rows = Some(vec![default_row(obj, opts)?]);
    Ok(t)
}

/// `rest.NewDefaultTableConvertor(...).ConvertToTable` for a list
/// (`rows: null` when empty, like upstream's nil slice).
pub fn default_table_for_list<M: Message>(
    items: &[M],
    list: &ListMeta,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    let mut t = new_table(&[NAME, CREATED_AT], opts);
    copy_list_meta(&mut t.metadata, list);
    let rows = items
        .iter()
        .map(|item| default_row(item, opts))
        .collect::<Result<Vec<_>, _>>()?;
    t.rows = (!rows.is_empty()).then_some(rows);
    Ok(t)
}

// ===========================================================================
// Formatting helpers.
// ===========================================================================

/// `duration.HumanDuration` for a whole number of seconds.
#[must_use]
pub fn human_duration(secs: i64) -> String {
    if secs < -1 {
        return "<invalid>".to_owned();
    }
    if secs < 0 {
        return "0s".to_owned();
    }
    if secs < 120 {
        return format!("{secs}s");
    }
    let minutes = secs / 60;
    if minutes < 10 {
        return match secs % 60 {
            0 => format!("{minutes}m"),
            s => format!("{minutes}m{s}s"),
        };
    }
    if minutes < 180 {
        return format!("{minutes}m");
    }
    human_hours(secs / 3600, minutes)
}

fn human_hours(hours: i64, minutes: i64) -> String {
    let days = hours / 24;
    if hours < 8 {
        return match minutes % 60 {
            0 => format!("{hours}h"),
            m => format!("{hours}h{m}m"),
        };
    }
    if hours < 48 {
        return format!("{hours}h");
    }
    if hours < 24 * 8 {
        return match hours % 24 {
            0 => format!("{days}d"),
            h => format!("{days}d{h}h"),
        };
    }
    if hours < 24 * 365 * 2 {
        return format!("{days}d");
    }
    if hours < 24 * 365 * 8 {
        return match days % 365 {
            0 => format!("{}y", days / 365),
            dy => format!("{}y{dy}d", days / 365),
        };
    }
    format!("{}y", days / 365)
}

/// `translateTimestampSince`.
#[must_use]
pub fn since(t: &Time, now_unix: i64) -> String {
    if t.is_zero() {
        return "<unknown>".to_owned();
    }
    human_duration(now_unix.saturating_sub(t.unix_seconds()))
}

/// `translateMicroTimestampSince`.
#[must_use]
pub fn since_micro(t: &MicroTime, now_unix: i64) -> String {
    if t.is_zero() {
        return "<unknown>".to_owned();
    }
    human_duration(now_unix.saturating_sub(t.unix_seconds()))
}

/// `t.UTC().Format(time.RFC3339)`.
fn rfc3339(t: &Time) -> String {
    let mut b = Vec::new();
    t.write_rfc3339(&mut b);
    String::from_utf8(b).unwrap_or_default()
}

/// `labels.FormatLabels`: sorted `k=v,...` or `<none>`.
#[must_use]
pub fn format_labels(labels: Option<&BTreeMap<String, String>>) -> String {
    let mut out = String::new();
    for (k, v) in labels.into_iter().flatten() {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    if out.is_empty() {
        out.push_str("<none>");
    }
    out
}

/// `labels.Selector.String()` of `LabelSelectorAsSelector(sel)`; `None`
/// when the selector is invalid.
#[must_use]
pub fn selector_string(sel: Option<&LabelSelector>) -> Option<String> {
    let Some(sel) = sel else {
        return Some(String::new());
    };
    sel.validate().ok()?;
    let mut reqs: Vec<(&str, String)> = Vec::new();
    for (k, v) in sel.match_labels.iter().flatten() {
        reqs.push((k, requirement(k, "=", std::slice::from_ref(v))));
    }
    for e in &sel.match_expressions {
        reqs.push((&e.key, requirement(&e.key, &e.operator, &e.values)));
    }
    reqs.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::new();
    for (i, (_, r)) in reqs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r);
    }
    Some(out)
}

/// `labels.Requirement.String()`.
fn requirement(key: &str, op: &str, values: &[String]) -> String {
    let (prefix, sep, parens) = match op {
        "=" => ("", "=", false),
        "In" => ("", " in ", true),
        "NotIn" => ("", " notin ", true),
        "DoesNotExist" => ("!", "", false),
        _ => ("", "", false),
    };
    let mut s = format!("{prefix}{key}");
    if matches!(op, "Exists" | "DoesNotExist") {
        return s;
    }
    let mut sorted: Vec<&str> = values.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    s.push_str(sep);
    if parens {
        s.push('(');
    }
    for (i, v) in sorted.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(v);
    }
    if parens {
        s.push(')');
    }
    s
}

/// `metav1.FormatLabelSelector`: `<error>` / `<none>` placeholders.
#[must_use]
pub fn format_label_selector(sel: Option<&LabelSelector>) -> String {
    match selector_string(sel) {
        None => "<error>".to_owned(),
        Some(s) if s.is_empty() => "<none>".to_owned(),
        Some(s) => s,
    }
}

/// `layoutContainerCells`: comma-joined names and images.
fn container_cells(containers: &[Container]) -> (String, String) {
    let seps = containers.len().saturating_sub(1);
    let names_len = containers.iter().map(|c| c.name.len()).sum::<usize>() + seps;
    let images_len = containers.iter().map(|c| c.image.len()).sum::<usize>() + seps;
    let mut names = String::with_capacity(names_len);
    let mut images = String::with_capacity(images_len);
    for (i, c) in containers.iter().enumerate() {
        if i > 0 {
            names.push(',');
            images.push(',');
        }
        names.push_str(&c.name);
        images.push_str(&c.image);
    }
    (names, images)
}

/// Returns `s` when non-empty, otherwise `placeholder`.
#[must_use]
pub fn or_placeholder(s: &str, placeholder: &str) -> String {
    (if s.is_empty() { placeholder } else { s }).to_owned()
}

// ===========================================================================
// Pod.
// ===========================================================================

const POD_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Ready",
        "string",
        "The aggregate readiness state of this pod for accepting traffic.",
    ),
    col(
        "Status",
        "string",
        "The aggregate status of the containers in this pod.",
    ),
    col(
        "Restarts",
        "string",
        "The number of times the containers in this pod have been restarted and when the last container in this pod has restarted.",
    ),
    AGE,
    wide(
        "IP",
        "string",
        "podIP address allocated to the pod. Routable at least within the cluster. Empty if not yet allocated.",
    ),
    wide(
        "Node",
        "string",
        "nodeName indicates in which node this pod is scheduled. If empty, this pod is a candidate for scheduling by the scheduler defined in schedulerName. Once this field is set, the kubelet for this node becomes responsible for the lifecycle of this pod. This field should not be used to express a desire for the pod to be scheduled on a specific node. https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/#nodename",
    ),
    wide(
        "Nominated Node",
        "string",
        "nominatedNodeName is set only when this pod preempts other pods on the node, but it cannot be scheduled right away as preemption victims receive their graceful termination periods. This field does not guarantee that the pod will be scheduled on this node. Scheduler may decide to place the pod elsewhere if other nodes become available sooner. Scheduler may also decide to give the resources on this node to a higher priority pod that is created after preemption. As a result, this field may be different than PodSpec.nodeName when the pod is scheduled.",
    ),
    wide(
        "Readiness Gates",
        "string",
        "readinessGates if specified, all readiness gates will be evaluated for pod readiness. A pod is ready when all its containers are ready AND all conditions specified in the readiness gates have status equal to \"True\" More info: https://git.k8s.io/enhancements/keps/sig-network/580-pod-readiness-gates",
    ),
];

/// Running totals of the Pod status state machine.
struct PodSummary {
    ready: i64,
    restarts: i64,
    last_restart: Time,
    reason: String,
}

fn is_restartable(c: Option<&Container>) -> bool {
    c.is_some_and(|c| c.restart_policy.as_deref() == Some("Always"))
}

fn has_condition(conds: &[PodCondition], ty: &str) -> bool {
    conds.iter().any(|c| c.type_ == ty && c.status == "True")
}

fn last_terminated(cs: &ContainerStatus) -> Option<Time> {
    cs.last_state.terminated.as_deref().map(|t| t.finished_at)
}

/// Reason of a failing / waiting / pending init container (`None` = the
/// container is done and the loop continues).
fn init_reason(cs: &ContainerStatus, started_sidecar: bool, i: usize, n: usize) -> Option<String> {
    let term = cs.state.terminated.as_deref();
    if term.is_some_and(|t| t.exit_code == 0) || started_sidecar {
        return None;
    }
    if let Some(t) = term {
        return Some(match (t.reason.is_empty(), t.signal) {
            (false, _) => format!("Init:{}", t.reason),
            (true, 0) => format!("Init:ExitCode:{}", t.exit_code),
            (true, sig) => format!("Init:Signal:{sig}"),
        });
    }
    match cs.state.waiting.as_deref() {
        Some(w) if !w.reason.is_empty() && w.reason != "PodInitializing" => {
            Some(format!("Init:{}", w.reason))
        }
        _ => Some(format!("Init:{i}/{n}")),
    }
}

/// Init-container pass; returns `(initializing, sidecar restarts, sidecar last restart)`.
fn pod_init(pod: &Pod, s: &mut PodSummary) -> (bool, i64, Time) {
    let specs = &pod.spec.init_containers;
    let (mut side_restarts, mut side_last) = (0_i64, Time::ZERO);
    for (i, cs) in pod.status.init_container_statuses.iter().enumerate() {
        let term = last_terminated(cs);
        s.restarts += i64::from(cs.restart_count);
        s.last_restart = s.last_restart.max(term.unwrap_or(Time::ZERO));
        let restartable = is_restartable(specs.iter().find(|c| c.name == cs.name));
        if restartable {
            side_restarts += i64::from(cs.restart_count);
            side_last = side_last.max(term.unwrap_or(Time::ZERO));
        }
        let started_sidecar = restartable && cs.started == Some(true);
        if started_sidecar
            && cs.ready
            && cs
                .state
                .terminated
                .as_deref()
                .is_none_or(|t| t.exit_code != 0)
        {
            s.ready += 1;
        }
        if let Some(reason) = init_reason(cs, started_sidecar, i, specs.len()) {
            s.reason = reason;
            return (true, side_restarts, side_last);
        }
    }
    (false, side_restarts, side_last)
}

/// Reason a regular container contributes (waiting / terminated).
fn container_reason(cs: &ContainerStatus) -> Option<String> {
    if let Some(w) = cs.state.waiting.as_deref().filter(|w| !w.reason.is_empty()) {
        return Some(w.reason.clone());
    }
    let t = cs.state.terminated.as_deref()?;
    Some(match (t.reason.is_empty(), t.signal) {
        (false, _) => t.reason.clone(),
        (true, 0) => format!("ExitCode:{}", t.exit_code),
        (true, sig) => format!("Signal:{sig}"),
    })
}

/// Regular-container pass (iterated last to first, like upstream
/// `printers.go` `printPod`): the reason of the lowest-index container that
/// terminated with a non-zero exit code is remembered as `errorReason` and
/// replaces a final `Completed` (another container exited 0) unless a
/// running container keeps a Ready pod `Running`.
fn pod_containers(pod: &Pod, s: &mut PodSummary) {
    let mut has_running = false;
    let mut error_reason: Option<String> = None;
    for cs in pod.status.container_statuses.iter().rev() {
        s.restarts += i64::from(cs.restart_count);
        s.last_restart = s
            .last_restart
            .max(last_terminated(cs).unwrap_or(Time::ZERO));
        if let Some(reason) = container_reason(cs) {
            let failed = cs
                .state
                .waiting
                .as_deref()
                .is_none_or(|w| w.reason.is_empty())
                && cs
                    .state
                    .terminated
                    .as_deref()
                    .is_some_and(|t| t.exit_code != 0);
            if failed {
                error_reason = Some(reason.clone());
            }
            s.reason = reason;
        } else if cs.ready && cs.state.running.is_some() {
            has_running = true;
            s.ready += 1;
        }
    }
    if s.reason == "Completed" {
        if has_running && has_condition(&pod.status.conditions, "Ready") {
            "Running".clone_into(&mut s.reason);
        } else if let Some(reason) = error_reason {
            s.reason = reason;
        } else if has_running {
            "NotReady".clone_into(&mut s.reason);
        }
    }
}

fn pod_summary(pod: &Pod) -> PodSummary {
    let st = &pod.status;
    let mut reason = if st.reason.is_empty() {
        &st.phase
    } else {
        &st.reason
    }
    .clone();
    if st
        .conditions
        .iter()
        .any(|c| c.type_ == "PodScheduled" && c.reason == "SchedulingGated")
    {
        "SchedulingGated".clone_into(&mut reason);
    }
    let mut s = PodSummary {
        ready: 0,
        restarts: 0,
        last_restart: Time::ZERO,
        reason,
    };
    let (initializing, side_restarts, side_last) = pod_init(pod, &mut s);
    if !initializing || has_condition(&st.conditions, "Initialized") {
        s.restarts = side_restarts;
        s.last_restart = side_last;
        pod_containers(pod, &mut s);
    }
    let terminal = matches!(st.phase.as_str(), "Succeeded" | "Failed");
    if pod.metadata.deletion_timestamp.is_some() {
        if st.reason == "NodeLost" {
            "Unknown".clone_into(&mut s.reason);
        } else if !terminal {
            "Terminating".clone_into(&mut s.reason);
        }
    }
    s
}

fn readiness_gates(pod: &Pod) -> String {
    let gates = &pod.spec.readiness_gates;
    if gates.is_empty() {
        return "<none>".to_owned();
    }
    let ok = gates
        .iter()
        .filter(|g| {
            pod.status
                .conditions
                .iter()
                .find(|c| c.type_ == g.condition_type)
                .is_some_and(|c| c.status == "True")
        })
        .count();
    format!("{ok}/{}", gates.len())
}

impl Printer for Pod {
    const COLUMNS: &'static [Column] = POD_COLUMNS;

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let containers = self.spec.containers.as_deref().unwrap_or_default();
        let sidecars = self
            .spec
            .init_containers
            .iter()
            .filter(|c| is_restartable(Some(c)))
            .count();
        let total = containers.len() + sidecars;
        let s = pod_summary(self);
        match self.status.phase.as_str() {
            "Succeeded" => row.push_condition(
                "Completed",
                "True",
                "Succeeded",
                "The pod has completed successfully.",
            ),
            "Failed" => row.push_condition("Completed", "True", "Failed", "The pod failed."),
            _ => {}
        }
        let mut restarts = s.restarts.to_string();
        if s.restarts != 0 && !s.last_restart.is_zero() {
            restarts = format!("{} ({} ago)", s.restarts, since(&s.last_restart, now_unix));
        }
        row.push_str(&self.metadata.name);
        row.push_str(&format!("{}/{total}", s.ready));
        row.push_str(&s.reason);
        row.push_str(&restarts);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        let ip = self
            .status
            .pod_ips
            .first()
            .map(|p| p.ip.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(self.status.pod_ip.as_str());
        row.push_str(&or_placeholder(ip, "<none>"));
        row.push_str(&or_placeholder(&self.spec.node_name, "<none>"));
        row.push_str(&or_placeholder(&self.status.nominated_node_name, "<none>"));
        row.push_str(&readiness_gates(self));
    }
}

// ===========================================================================
// Service.
// ===========================================================================

impl Printer for Service {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Type",
            "string",
            "type determines how the Service is exposed. Defaults to ClusterIP. Valid options are ExternalName, ClusterIP, NodePort, and LoadBalancer. \"ClusterIP\" allocates a cluster-internal IP address for load-balancing to endpoints. Endpoints are determined by the selector or if that is not specified, by manual construction of an Endpoints object or EndpointSlice objects. If clusterIP is \"None\", no virtual IP is allocated and the endpoints are published as a set of endpoints rather than a virtual IP. \"NodePort\" builds on ClusterIP and allocates a port on every node which routes to the same endpoints as the clusterIP. \"LoadBalancer\" builds on NodePort and creates an external load-balancer (if supported in the current cloud) which routes to the same endpoints as the clusterIP. \"ExternalName\" aliases this service to the specified externalName. Several other fields do not apply to ExternalName services. More info: https://kubernetes.io/docs/concepts/services-networking/service/#publishing-services-service-types",
        ),
        col(
            "Cluster-IP",
            "string",
            "clusterIP is the IP address of the service and is usually assigned randomly. If an address is specified manually, is in-range (as per system configuration), and is not in use, it will be allocated to the service; otherwise creation of the service will fail. This field may not be changed through updates unless the type field is also being changed to ExternalName (which requires this field to be blank) or the type field is being changed from ExternalName (in which case this field may optionally be specified, as describe above).  Valid values are \"None\", empty string (\"\"), or a valid IP address. Setting this to \"None\" makes a \"headless service\" (no virtual IP), which is useful when direct endpoint connections are preferred and proxying is not required.  Only applies to types ClusterIP, NodePort, and LoadBalancer. If this field is specified when creating a Service of type ExternalName, creation will fail. This field will be wiped when updating a Service to type ExternalName. More info: https://kubernetes.io/docs/concepts/services-networking/service/#virtual-ips-and-service-proxies",
        ),
        col(
            "External-IP",
            "string",
            "externalIPs is a list of IP addresses for which nodes in the cluster will also accept traffic for this service.  These IPs are not managed by Kubernetes.  The user is responsible for ensuring that traffic arrives at a node with this IP.  A common example is external load-balancers that are not part of the Kubernetes system.",
        ),
        col(
            "Port(s)",
            "string",
            "ports is the list of ports that are exposed by this service. More info: https://kubernetes.io/docs/concepts/services-networking/service/#virtual-ips-and-service-proxies",
        ),
        AGE,
        wide(
            "Selector",
            "string",
            "selector routes service traffic to pods with label keys and values matching this selector. If empty or not present, the service is assumed to have an external process managing its endpoints, which Kubernetes will not modify. Only applies to types ClusterIP, NodePort, and LoadBalancer. Ignored if type is ExternalName. More info: https://kubernetes.io/docs/concepts/services-networking/service/",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let cluster_ip = self
            .spec
            .cluster_ips
            .first()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| (!self.spec.cluster_ip.is_empty()).then_some(self.spec.cluster_ip.as_str()))
            .unwrap_or("<none>");
        let ports = port_string(&self.spec.ports);
        row.push_str(&self.metadata.name);
        row.push_str(&self.spec.type_);
        row.push_str(cluster_ip);
        row.push_str(&service_external_ip(self));
        row.push_str(&or_placeholder(&ports, "<none>"));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&format_labels(self.spec.selector.as_ref()));
    }
}

/// `makePortString`.
fn port_string(ports: &[ServicePort]) -> String {
    let mut out = String::new();
    for (i, p) in ports.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let r = if p.node_port > 0 {
            write!(out, "{}:{}/{}", p.port, p.node_port, p.protocol)
        } else {
            write!(out, "{}/{}", p.port, p.protocol)
        };
        if r.is_err() {
            break;
        }
    }
    out
}

/// `loadBalancerStatusStringer(s, wide=true)`: sorted unique IPs / hostnames.
fn lb_ingress(svc: &Service) -> Vec<&str> {
    let mut v: Vec<&str> = svc
        .status
        .load_balancer
        .ingress
        .iter()
        .filter_map(|i| {
            if !i.ip.is_empty() {
                Some(i.ip.as_str())
            } else if !i.hostname.is_empty() {
                Some(i.hostname.as_str())
            } else {
                None
            }
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// `getServiceExternalIP(svc, wide=true)`.
fn service_external_ip(svc: &Service) -> String {
    let ext = &svc.spec.external_ips;
    match svc.spec.type_.as_str() {
        "ClusterIP" | "NodePort" if ext.is_empty() => "<none>".to_owned(),
        "ClusterIP" | "NodePort" => ext.join(","),
        "LoadBalancer" => {
            let mut all = lb_ingress(svc);
            all.extend(ext.iter().map(String::as_str));
            if all.is_empty() {
                "<pending>".to_owned()
            } else {
                all.join(",")
            }
        }
        "ExternalName" => svc.spec.external_name.clone(),
        _ => "<unknown>".to_owned(),
    }
}

// ===========================================================================
// Node / Namespace.
// ===========================================================================

impl Printer for Node {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col("Status", "string", "The status of the node"),
        col("Roles", "string", "The roles of the node"),
        AGE,
        col("Version", "string", "kubeletVersion reported by the node."),
        wide(
            "Internal-IP",
            "string",
            "List of addresses reachable to the node. Queried from cloud provider, if available. More info: https://kubernetes.io/docs/reference/node/node-status/#addresses Note: This field is declared as mergeable, but the merge key is not sufficiently unique, which can cause data corruption when it is merged. Callers should instead use a full-replacement patch. See https://pr.k8s.io/79391 for an example. Consumers should assume that addresses can change during the lifetime of a Node. However, there are some exceptions where this may not be possible, such as Pods that inherit a Node's address in its own status or consumers of the downward API (status.hostIP).",
        ),
        wide(
            "External-IP",
            "string",
            "List of addresses reachable to the node. Queried from cloud provider, if available. More info: https://kubernetes.io/docs/reference/node/node-status/#addresses Note: This field is declared as mergeable, but the merge key is not sufficiently unique, which can cause data corruption when it is merged. Callers should instead use a full-replacement patch. See https://pr.k8s.io/79391 for an example. Consumers should assume that addresses can change during the lifetime of a Node. However, there are some exceptions where this may not be possible, such as Pods that inherit a Node's address in its own status or consumers of the downward API (status.hostIP).",
        ),
        wide(
            "OS-Image",
            "string",
            "osImage reported by the node from /etc/os-release (e.g. Debian GNU/Linux 7 (wheezy)).",
        ),
        wide(
            "Kernel-Version",
            "string",
            "kernelVersion is kernel Version reported by the node from 'uname -r' (e.g. 3.16.0-0.bpo.4-amd64).",
        ),
        wide(
            "Container-Runtime",
            "string",
            "containerRuntimeVersion reported by the node through runtime remote API (e.g. containerd://1.4.2).",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let info = &self.status.node_info;
        row.push_str(&self.metadata.name);
        row.push_str(&node_status(self));
        row.push_str(&node_roles(self));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&info.kubelet_version);
        row.push_str(node_address(self, "InternalIP"));
        row.push_str(node_address(self, "ExternalIP"));
        row.push_str(&or_placeholder(&info.os_image, "<unknown>"));
        // Upstream `pkg/printers/internalversion/printers.go:2060-2069`:
        // default empty `kernelVersion` to `<unknown>`, then append
        // ` (<architecture>)` whenever `nodeInfo.architecture` is non-empty.
        let mut kernel = or_placeholder(&info.kernel_version, "<unknown>");
        if !info.architecture.is_empty() {
            kernel.push_str(" (");
            kernel.push_str(&info.architecture);
            kernel.push(')');
        }
        row.push_str(&kernel);
        row.push_str(&or_placeholder(
            &info.container_runtime_version,
            "<unknown>",
        ));
    }
}

fn node_status(node: &Node) -> String {
    let ready = node
        .status
        .conditions
        .iter()
        .rev()
        .find(|c| c.type_ == "Ready");
    let mut s = match ready {
        Some(c) if c.status == "True" => "Ready",
        Some(_) => "NotReady",
        None => "Unknown",
    }
    .to_owned();
    if node.spec.unschedulable {
        s.push_str(",SchedulingDisabled");
    }
    s
}

fn node_roles(node: &Node) -> String {
    let mut roles: Vec<&str> = node
        .metadata
        .labels
        .iter()
        .flatten()
        .filter_map(|(k, v)| match k.strip_prefix("node-role.kubernetes.io/") {
            Some(role) => (!role.is_empty()).then_some(role),
            None => (k == "kubernetes.io/role" && !v.is_empty()).then_some(v.as_str()),
        })
        .collect();
    roles.sort_unstable();
    roles.dedup();
    if roles.is_empty() {
        "<none>".to_owned()
    } else {
        roles.join(",")
    }
}

fn node_address<'n>(node: &'n Node, ty: &str) -> &'n str {
    node.status
        .addresses
        .iter()
        .find(|a| a.type_ == ty)
        .map_or("<none>", |a| a.address.as_str())
}

impl Printer for Namespace {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col("Status", "string", "The status of the namespace"),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_str(&self.status.phase);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

// ===========================================================================
// Workloads.
// ===========================================================================

const CONTAINERS: Column = wide(
    "Containers",
    "string",
    "Names of each container in the template.",
);
const IMAGES: Column = wide(
    "Images",
    "string",
    "Images referenced by each container in the template.",
);

impl Printer for Deployment {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col("Ready", "string", "Number of the pod with ready state"),
        col(
            "Up-to-date",
            "string",
            "updatedReplicas is total number of non-terminating pods targeted by this deployment that have the desired template spec.",
        ),
        col(
            "Available",
            "string",
            "availableReplicas is the total number of available non-terminating pods (ready for at least minReadySeconds) targeted by this deployment.",
        ),
        AGE,
        CONTAINERS,
        IMAGES,
        wide(
            "Selector",
            "string",
            "selector is a label selector for pods. Existing ReplicaSets whose pods are selected by this will be the ones affected by this deployment. It must match the pod template's labels.",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let st = &self.status;
        let desired = self.spec.replicas.unwrap_or(0);
        let (names, images) = container_cells(
            self.spec
                .template
                .spec
                .containers
                .as_deref()
                .unwrap_or_default(),
        );
        let selector = selector_string(self.spec.selector.as_deref())
            .unwrap_or_else(|| "<invalid>".to_owned());
        row.push_str(&self.metadata.name);
        row.push_str(&format!("{}/{desired}", st.ready_replicas));
        row.push_int(i64::from(st.updated_replicas));
        row.push_int(i64::from(st.available_replicas));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&names);
        row.push_str(&images);
        row.push_str(&selector);
    }
}

impl Printer for ReplicaSet {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Desired",
            "integer",
            "replicas is the number of desired pods. This is a pointer to distinguish between explicit zero and unspecified. Defaults to 1. More info: https://kubernetes.io/docs/concepts/workloads/controllers/replicaset",
        ),
        col(
            "Current",
            "integer",
            "replicas is the most recently observed number of non-terminating pods. More info: https://kubernetes.io/docs/concepts/workloads/controllers/replicaset",
        ),
        col(
            "Ready",
            "integer",
            "readyReplicas is the number of non-terminating pods targeted by this ReplicaSet with a Ready Condition.",
        ),
        AGE,
        CONTAINERS,
        IMAGES,
        wide(
            "Selector",
            "string",
            "selector is a label query over pods that should match the replica count. Label keys and values that must match in order to be controlled by this replica set. It must match the pod template's labels. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let (names, images) = container_cells(
            self.spec
                .template
                .spec
                .containers
                .as_deref()
                .unwrap_or_default(),
        );
        row.push_str(&self.metadata.name);
        row.push_int(i64::from(self.spec.replicas.unwrap_or(0)));
        row.push_int(i64::from(self.status.replicas));
        row.push_int(i64::from(self.status.ready_replicas));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&names);
        row.push_str(&images);
        row.push_str(&format_label_selector(self.spec.selector.as_deref()));
    }
}

impl Printer for DaemonSet {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Desired",
            "integer",
            "desiredNumberScheduled is the total number of nodes that should be running the daemon pod (including nodes correctly running the daemon pod). More info: https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/",
        ),
        col(
            "Current",
            "integer",
            "currentNumberScheduled is the number of nodes that are running at least 1 daemon pod and are supposed to run the daemon pod. More info: https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/",
        ),
        col(
            "Ready",
            "integer",
            "numberReady is the number of nodes that should be running the daemon pod and have one or more of the daemon pod running with a Ready Condition.",
        ),
        col(
            "Up-to-date",
            "integer",
            "updatedNumberScheduled is the total number of nodes that are running updated daemon pod.",
        ),
        col(
            "Available",
            "integer",
            "numberAvailable is the number of nodes that should be running the daemon pod and have one or more of the daemon pod running and available (ready for at least spec.minReadySeconds).",
        ),
        col(
            "Node Selector",
            "string",
            "nodeSelector is a selector which must be true for the pod to fit on a node. Selector which must match a node's labels for the pod to be scheduled on that node. More info: https://kubernetes.io/docs/concepts/configuration/assign-pod-node/",
        ),
        AGE,
        CONTAINERS,
        IMAGES,
        wide(
            "Selector",
            "string",
            "selector is the label query to identify pods that are managed by the daemon set. Must match in order to be controlled. It must match the pod template's labels. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let st = &self.status;
        let pod = &self.spec.template.spec;
        let (names, images) = container_cells(pod.containers.as_deref().unwrap_or_default());
        row.push_str(&self.metadata.name);
        for n in [
            st.desired_number_scheduled,
            st.current_number_scheduled,
            st.number_ready,
            st.updated_number_scheduled,
            st.number_available,
        ] {
            row.push_int(i64::from(n));
        }
        row.push_str(&format_labels(pod.node_selector.as_ref()));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&names);
        row.push_str(&images);
        row.push_str(&format_label_selector(self.spec.selector.as_deref()));
    }
}

// ===========================================================================
// Config.
// ===========================================================================

fn map_len<V>(m: Option<&BTreeMap<String, V>>) -> i64 {
    i64::try_from(m.map_or(0, BTreeMap::len)).unwrap_or(i64::MAX)
}

impl Printer for ConfigMap {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Data",
            "string",
            "data contains the configuration data. Each key must consist of alphanumeric characters, '-', '_' or '.'. Values with non-UTF-8 byte sequences must use the BinaryData field. The keys stored in Data must not overlap with the keys in the BinaryData field, this is enforced during validation process.",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_int(
            map_len(self.data.as_ref()).saturating_add(map_len(self.binary_data.as_ref())),
        );
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

impl Printer for Secret {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Type",
            "string",
            "type is used to facilitate programmatic handling of secret data. More info: https://kubernetes.io/docs/concepts/configuration/secret/#secret-types",
        ),
        col(
            "Data",
            "string",
            "data contains the secret data. Each key must consist of alphanumeric characters, '-', '_' or '.'. The serialized form of the secret data is a base64 encoded string, representing the arbitrary (possibly non-string) data value here. Described in https://tools.ietf.org/html/rfc4648#section-4",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        // `stringData` is merged into `data` by the v1 -> internal conversion.
        let extra = self
            .string_data
            .iter()
            .flatten()
            .filter(|(k, _)| !self.data.as_ref().is_some_and(|d| d.contains_key(*k)))
            .count();
        let n = map_len(self.data.as_ref()).saturating_add(i64::try_from(extra).unwrap_or(0));
        row.push_str(&self.metadata.name);
        row.push_str(&self.type_);
        row.push_int(n);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

// ===========================================================================
// Event / Lease / EndpointSlice / ClusterRole.
// ===========================================================================

/// Upstream `eventColumnDefinitions` shared by `core/v1` and `events.k8s.io/v1` `Event`.
pub const EVENT_COLUMNS: &[Column] = &[
    col(
        "Last Seen",
        "string",
        "lastTimestamp is the time at which the most recent occurrence of this event was recorded.",
    ),
    col(
        "Type",
        "string",
        "type is the type of this event (Normal, Warning), new types could be added in the future",
    ),
    col(
        "Reason",
        "string",
        "reason is a short, machine understandable string that gives the reason for the transition into the object's current status.",
    ),
    col(
        "Object",
        "string",
        "involvedObject is the object that this event is about.",
    ),
    wide(
        "Subobject",
        "string",
        "fieldPath if referring to a piece of an object instead of an entire object, this string should contain a valid JSON/Go field access statement, such as desiredState.manifest.containers[2]. For example, if the object reference is to a container within a pod, this would take on a value like: \"spec.containers{name}\" (where \"name\" refers to the name of the container that triggered the event) or if no container name is specified \"spec.containers[2]\" (container with index 2 in this pod). This syntax is chosen only to have some well-defined way of referencing a part of an object.",
    ),
    wide(
        "Source",
        "string",
        "source is the component reporting this event. Should be a short machine understandable string.",
    ),
    col(
        "Message",
        "string",
        "message is a human-readable description of the status of this operation.",
    ),
    wide(
        "First Seen",
        "string",
        "firstTimestamp is the time at which the event was first recorded. (Time of server receipt is in TypeMeta.)",
    ),
    wide(
        "Count",
        "string",
        "count is the number of times this event has occurred.",
    ),
    Column {
        name: "Name",
        type_: "string",
        format: "name",
        description: NAME_DESCRIPTION,
        priority: 1,
    },
];

impl Printer for Event {
    const COLUMNS: &'static [Column] = EVENT_COLUMNS;

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let first = if self.first_timestamp.is_zero() {
            since_micro(&self.event_time, now_unix)
        } else {
            since(&self.first_timestamp, now_unix)
        };
        let mut last = if self.last_timestamp.is_zero() {
            first.clone()
        } else {
            since(&self.last_timestamp, now_unix)
        };
        let mut count = self.count;
        if let Some(series) = self.series.as_deref() {
            last = since_micro(&series.last_observed_time, now_unix);
            count = series.count;
        } else if count == 0 {
            count = 1;
        }
        let obj = &self.involved_object;
        let kind = obj.kind.to_lowercase();
        let target = if obj.name.is_empty() {
            kind
        } else {
            format!("{kind}/{}", obj.name)
        };
        row.push_str(&last);
        row.push_str(&self.type_);
        row.push_str(&self.reason);
        row.push_str(&target);
        row.push_str(&obj.field_path);
        row.push_str(&event_source(self));
        row.push_str(self.message.trim());
        row.push_str(&first);
        row.push_int(i64::from(count));
        row.push_str(&self.metadata.name);
    }
}

/// `formatEventSource`.
fn event_source(e: &Event) -> String {
    let first = |a: &str, b: &str| if a.is_empty() { b } else { a }.to_owned();
    let component = first(&e.source.component, &e.reporting_component);
    let instance = first(&e.source.host, &e.reporting_instance);
    if instance.is_empty() {
        component
    } else {
        format!("{component}, {instance}")
    }
}

impl Printer for Lease {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Holder",
            "string",
            "holderIdentity contains the identity of the holder of a current lease. If Coordinated Leader Election is used, the holder identity must be equal to the elected LeaseCandidate.metadata.name field.",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_str(self.spec.holder_identity.as_deref().unwrap_or(""));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

/// `listWithMoreString`.
fn list_with_more(list: &[String], count: usize) -> String {
    let joined = list.join(",");
    if count > 3 {
        return format!("{joined} + {} more...", count - 3);
    }
    if joined.is_empty() {
        "<unset>".to_owned()
    } else {
        joined
    }
}

/// `formatDiscoveryPorts`.
fn discovery_ports(ports: &[EndpointPort]) -> String {
    let list: Vec<String> = ports
        .iter()
        .take(3)
        .map(|p| match (p.port, p.name.as_deref()) {
            (Some(n), _) => n.to_string(),
            (None, Some(name)) => name.to_owned(),
            (None, None) => "*".to_owned(),
        })
        .collect();
    list_with_more(&list, ports.len())
}

/// `formatDiscoveryEndpoints`.
fn discovery_endpoints(endpoints: &[Endpoint]) -> String {
    if endpoints.is_empty() {
        return "<unset>".to_owned();
    }
    let all = endpoints.iter().flat_map(|e| e.addresses.iter().flatten());
    let list: Vec<String> = all.clone().take(3).cloned().collect();
    list_with_more(&list, all.count())
}

impl Printer for EndpointSlice {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "AddressType",
            "string",
            "addressType specifies the type of address carried by this EndpointSlice. All addresses in this slice must be the same type. This field is immutable after creation. The following address types are currently supported: * IPv4: Represents an IPv4 Address. * IPv6: Represents an IPv6 Address. * FQDN: Represents a Fully Qualified Domain Name. (Deprecated) The EndpointSlice controller only generates, and kube-proxy only processes, slices of addressType \"IPv4\" and \"IPv6\". No semantics are defined for the \"FQDN\" type.",
        ),
        col(
            "Ports",
            "string",
            "ports specifies the list of network ports exposed by each endpoint in this slice. Each port must have a unique name. Each slice may include a maximum of 100 ports. Services always have at least 1 port, so EndpointSlices generated by the EndpointSlice controller will likewise always have at least 1 port. EndpointSlices used for other purposes may have an empty ports list.",
        ),
        col(
            "Endpoints",
            "string",
            "endpoints is a list of unique endpoints in this slice. Each slice may include a maximum of 1000 endpoints.",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_str(&self.address_type);
        row.push_str(&discovery_ports(self.ports.as_deref().unwrap_or_default()));
        row.push_str(&discovery_endpoints(
            self.endpoints.as_deref().unwrap_or_default(),
        ));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

impl Printer for ClusterRole {
    const COLUMNS: &'static [Column] = &[NAME, CREATED_AT];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, _now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_str(&rfc3339(&self.metadata.creation_timestamp));
    }
}

// ===========================================================================
// Additional Phase-1 core / apps / rbac printers (upstream printers.go v1.37).
// ===========================================================================

/// `formatEndpoints` (`pkg/printers/internalversion/printers.go`).
fn format_endpoints(ep: &Endpoints) -> String {
    if ep.subsets.is_empty() {
        return "<none>".to_owned();
    }
    let mut out = String::new();
    let max = 3_usize;
    let mut shown = 0_usize;
    let mut more = false;
    let mut count = 0_usize;
    for ss in &ep.subsets {
        if ss.ports.is_empty() {
            count = count.saturating_add(ss.addresses.len());
            for addr in &ss.addresses {
                if shown == max {
                    more = true;
                    break;
                }
                if shown > 0 {
                    out.push(',');
                }
                out.push_str(&addr.ip);
                shown += 1;
            }
            continue;
        }
        for port in &ss.ports {
            count = count.saturating_add(ss.addresses.len());
            for addr in &ss.addresses {
                if shown == max {
                    more = true;
                    break;
                }
                if shown > 0 {
                    out.push(',');
                }
                let r = if addr.ip.contains(':') {
                    write!(out, "[{}]:{}", addr.ip, port.port)
                } else {
                    write!(out, "{}:{}", addr.ip, port.port)
                };
                if r.is_err() {
                    break;
                }
                shown += 1;
            }
        }
    }
    if more && write!(out, " + {} more...", count.saturating_sub(max)).is_err() {
        return out;
    }
    out
}

impl Printer for Endpoints {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Endpoints",
            "string",
            "The set of all endpoints is the union of all subsets. Addresses are placed into subsets according to the IPs they share. A single address with multiple ports, some of which are ready and some of which are not (because they come from different containers) will result in the address being displayed in different subsets for the different ports. No address will appear in both Addresses and NotReadyAddresses in the same subset. Sets of addresses and ports that comprise a service.",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_str(&format_endpoints(self));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

impl Printer for ServiceAccount {
    const COLUMNS: &'static [Column] = &[NAME, AGE];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

/// `helper.GetAccessModesAsString` (`pkg/apis/core/helper/helpers.go:354`):
/// canonical order `RWO,ROX,RWX,RWOP`, deduplicated.
fn format_access_modes(modes: &[String]) -> String {
    const ORDER: [(&str, &str); 4] = [
        ("ReadWriteOnce", "RWO"),
        ("ReadOnlyMany", "ROX"),
        ("ReadWriteMany", "RWX"),
        ("ReadWriteOncePod", "RWOP"),
    ];
    let mut mask = 0_u8;
    for m in modes {
        for (i, &(full, _)) in ORDER.iter().enumerate() {
            if m == full {
                mask |= 1_u8 << i;
                break;
            }
        }
    }
    let mut out = String::new();
    for (i, &(_, short)) in ORDER.iter().enumerate() {
        if (mask & (1_u8 << i)) != 0 {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(short);
        }
    }
    out
}

impl Printer for PersistentVolume {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Capacity",
            "string",
            "capacity is the description of the persistent volume's resources and capacity. More info: https://kubernetes.io/docs/concepts/storage/persistent-volumes#capacity",
        ),
        col(
            "Access Modes",
            "string",
            "accessModes contains all ways the volume can be mounted. More info: https://kubernetes.io/docs/concepts/storage/persistent-volumes#access-modes",
        ),
        col(
            "Reclaim Policy",
            "string",
            "persistentVolumeReclaimPolicy defines what happens to a persistent volume when released from its claim. Valid options are Retain (default for manually created PersistentVolumes), Delete (default for dynamically provisioned PersistentVolumes), and Recycle (deprecated). Recycle must be supported by the volume plugin underlying this PersistentVolume. More info: https://kubernetes.io/docs/concepts/storage/persistent-volumes#reclaiming",
        ),
        col(
            "Status",
            "string",
            "phase indicates if a volume is available, bound to a claim, or released by a claim. More info: https://kubernetes.io/docs/concepts/storage/persistent-volumes#phase",
        ),
        col(
            "Claim",
            "string",
            "claimRef is part of a bi-directional binding between PersistentVolume and PersistentVolumeClaim. Expected to be non-nil when bound. claim.VolumeName is the authoritative bind between PV and PVC. More info: https://kubernetes.io/docs/concepts/storage/persistent-volumes#binding",
        ),
        col("StorageClass", "string", "StorageClass of the pv"),
        col(
            "VolumeAttributesClass",
            "string",
            "VolumeAttributesClass of the pv",
        ),
        col(
            "Reason",
            "string",
            "reason is a brief CamelCase string that describes any failure and is meant for machine parsing and tidy display in the CLI.",
        ),
        AGE,
        wide(
            "VolumeMode",
            "string",
            "volumeMode defines if a volume is intended to be used with a formatted filesystem or to remain in raw block state. Value of Filesystem is implied when not included in spec.",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let claim = match self.spec.claim_ref.as_deref() {
            Some(c) => format!("{}/{}", c.namespace, c.name),
            None => String::new(),
        };
        let cap = self
            .spec
            .capacity
            .as_ref()
            .and_then(|m| m.get("storage"))
            .map_or_else(|| "0".to_owned(), ToString::to_string);
        let phase = if self.metadata.deletion_timestamp.is_some() {
            "Terminating"
        } else {
            self.status.phase.as_str()
        };
        let storage_class = self
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION))
            .map_or(self.spec.storage_class_name.as_str(), String::as_str);
        let vac = self
            .spec
            .volume_attributes_class_name
            .as_deref()
            .unwrap_or("<unset>");
        let vol_mode = self.spec.volume_mode.as_deref().unwrap_or("<unset>");
        row.push_str(&self.metadata.name);
        row.push_str(&cap);
        row.push_str(&format_access_modes(&self.spec.access_modes));
        row.push_str(&self.spec.persistent_volume_reclaim_policy);
        row.push_str(phase);
        row.push_str(&claim);
        row.push_str(storage_class);
        row.push_str(vac);
        row.push_str(&self.status.reason);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(vol_mode);
    }
}

impl Printer for PersistentVolumeClaim {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Status",
            "string",
            "phase represents the current phase of PersistentVolumeClaim.",
        ),
        col(
            "Volume",
            "string",
            "volumeName is the binding reference to the PersistentVolume backing this claim.",
        ),
        col(
            "Capacity",
            "string",
            "capacity represents the actual resources of the underlying volume.",
        ),
        col(
            "Access Modes",
            "string",
            "accessModes contains the actual access modes the volume backing the PVC has. More info: https://kubernetes.io/docs/concepts/storage/persistent-volumes#access-modes-1",
        ),
        col("StorageClass", "string", "StorageClass of the pvc"),
        col(
            "VolumeAttributesClass",
            "string",
            "VolumeAttributesClass of the pvc",
        ),
        AGE,
        wide(
            "VolumeMode",
            "string",
            "volumeMode defines what type of volume is required by the claim. Value of Filesystem is implied when not included in claim spec.",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let phase = if self.metadata.deletion_timestamp.is_some() {
            "Terminating"
        } else {
            self.status.phase.as_str()
        };
        let (capacity, access_modes) = if self.spec.volume_name.is_empty() {
            (String::new(), String::new())
        } else {
            let cap = self
                .status
                .capacity
                .as_ref()
                .and_then(|m| m.get("storage"))
                .map_or_else(|| "0".to_owned(), ToString::to_string);
            (cap, format_access_modes(&self.status.access_modes))
        };
        let storage_class = self
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION))
            .map(String::as_str)
            .or(self.spec.storage_class_name.as_deref())
            .unwrap_or("");
        let vac = self
            .spec
            .volume_attributes_class_name
            .as_deref()
            .unwrap_or("<unset>");
        let vol_mode = self.spec.volume_mode.as_deref().unwrap_or("<unset>");
        row.push_str(&self.metadata.name);
        row.push_str(phase);
        row.push_str(&self.spec.volume_name);
        row.push_str(&capacity);
        row.push_str(&access_modes);
        row.push_str(storage_class);
        row.push_str(vac);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(vol_mode);
    }
}

impl Printer for ResourceQuota {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Request",
            "string",
            "Request represents a minimum amount of cpu/memory that a container may consume.",
        ),
        col(
            "Limit",
            "string",
            "Limits control the maximum amount of cpu/memory that a container may use independent of contention on the node.",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let mut req_col = String::new();
        let mut lim_col = String::new();
        for (res, hard) in self.status.hard.iter().flatten() {
            let target = if res.starts_with("limits.") {
                &mut lim_col
            } else {
                &mut req_col
            };
            if !target.is_empty() {
                target.push_str(", ");
            }
            let r = match self.status.used.as_ref().and_then(|u| u.get(res)) {
                Some(used) => write!(target, "{res}: {used}/{hard}"),
                None => write!(target, "{res}: 0/{hard}"),
            };
            if r.is_err() {
                break;
            }
        }
        row.push_str(&self.metadata.name);
        row.push_str(&req_col);
        row.push_str(&lim_col);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

impl Printer for ReplicationController {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Desired",
            "integer",
            "replicas is the number of desired replicas. This is a pointer to distinguish between explicit zero and unspecified. Defaults to 1. More info: https://kubernetes.io/docs/concepts/workloads/controllers/replicationcontroller#what-is-a-replicationcontroller",
        ),
        col(
            "Current",
            "integer",
            "Replicas is the most recently observed number of replicas. More info: https://kubernetes.io/docs/concepts/workloads/controllers/replicationcontroller#what-is-a-replicationcontroller",
        ),
        col(
            "Ready",
            "integer",
            "The number of ready replicas for this replication controller.",
        ),
        AGE,
        CONTAINERS,
        IMAGES,
        wide(
            "Selector",
            "string",
            "selector is a label query over pods that should match the Replicas count. If Selector is empty, it is defaulted to the labels present on the Pod template. Label keys and values that must match in order to be controlled by this replication controller, if empty defaulted to labels on Pod template. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let containers = self
            .spec
            .template
            .as_deref()
            .and_then(|t| t.spec.containers.as_deref())
            .unwrap_or_default();
        let (names, images) = container_cells(containers);
        row.push_str(&self.metadata.name);
        row.push_int(i64::from(self.spec.replicas.unwrap_or(0)));
        row.push_int(i64::from(self.status.replicas));
        row.push_int(i64::from(self.status.ready_replicas));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&names);
        row.push_str(&images);
        row.push_str(&format_labels(self.spec.selector.as_ref()));
    }
}

impl Printer for PodTemplate {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Containers",
            "string",
            "Names of each container in the template.",
        ),
        col(
            "Images",
            "string",
            "Images referenced by each container in the template.",
        ),
        col("Pod Labels", "string", "The labels for the pod template."),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, _now_unix: i64, row: &mut Row) {
        let (names, images) =
            container_cells(self.template.spec.containers.as_deref().unwrap_or_default());
        row.push_str(&self.metadata.name);
        row.push_str(&names);
        row.push_str(&images);
        row.push_str(&format_labels(self.template.metadata.labels.as_ref()));
    }
}

impl Printer for StatefulSet {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col("Ready", "string", "Number of the pod with ready state"),
        AGE,
        CONTAINERS,
        IMAGES,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let desired = self.spec.replicas.unwrap_or(0);
        let (names, images) = container_cells(
            self.spec
                .template
                .spec
                .containers
                .as_deref()
                .unwrap_or_default(),
        );
        row.push_str(&self.metadata.name);
        row.push_str(&format!("{}/{desired}", self.status.ready_replicas));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&names);
        row.push_str(&images);
    }
}

impl Printer for ControllerRevision {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col("Controller", "string", "Controller of the object"),
        col(
            "Revision",
            "string",
            "revision indicates the revision of the state represented by Data.",
        ),
        AGE,
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let controller = self
            .metadata
            .owner_references
            .iter()
            .find(|r| r.controller == Some(true))
            .map_or_else(
                || "<none>".to_owned(),
                |r| {
                    let group = r.api_version.split_once('/').map_or("", |(g, _)| g);
                    let kind = r.kind.to_ascii_lowercase();
                    if group.is_empty() {
                        format!("{kind}/{}", r.name)
                    } else {
                        format!("{kind}.{group}/{}", r.name)
                    }
                },
            );
        row.push_str(&self.metadata.name);
        row.push_str(&controller);
        row.push_int(self.revision);
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
    }
}

/// `rbac.SubjectsStrings`: splits subjects into `(users, groups, service_accounts)`.
fn rbac_subject_cells(subjects: &[Subject]) -> (String, String, String) {
    let mut users = String::new();
    let mut groups = String::new();
    let mut sas = String::new();
    for s in subjects {
        match s.kind.as_str() {
            "User" => {
                if !users.is_empty() {
                    users.push_str(", ");
                }
                users.push_str(&s.name);
            }
            "Group" => {
                if !groups.is_empty() {
                    groups.push_str(", ");
                }
                groups.push_str(&s.name);
            }
            "ServiceAccount" => {
                if !sas.is_empty() {
                    sas.push_str(", ");
                }
                sas.push_str(&s.namespace);
                sas.push('/');
                sas.push_str(&s.name);
            }
            _ => {}
        }
    }
    (users, groups, sas)
}

impl Printer for RoleBinding {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Role",
            "string",
            "roleRef can reference a Role in the current namespace or a ClusterRole in the global namespace. If the RoleRef cannot be resolved, the Authorizer must return an error.",
        ),
        AGE,
        wide("Users", "string", "Users in the roleBinding"),
        wide("Groups", "string", "Groups in the roleBinding"),
        wide(
            "ServiceAccounts",
            "string",
            "ServiceAccounts in the roleBinding",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let (users, groups, sas) = rbac_subject_cells(&self.subjects);
        row.push_str(&self.metadata.name);
        row.push_str(&format!("{}/{}", self.role_ref.kind, self.role_ref.name));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&users);
        row.push_str(&groups);
        row.push_str(&sas);
    }
}

impl Printer for ClusterRoleBinding {
    const COLUMNS: &'static [Column] = &[
        NAME,
        col(
            "Role",
            "string",
            "roleRef can only reference a ClusterRole in the global namespace. If the RoleRef cannot be resolved, the Authorizer must return an error.",
        ),
        AGE,
        wide("Users", "string", "Users in the clusterRoleBinding"),
        wide("Groups", "string", "Groups in the clusterRoleBinding"),
        wide(
            "ServiceAccounts",
            "string",
            "ServiceAccounts in the clusterRoleBinding",
        ),
    ];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        let (users, groups, sas) = rbac_subject_cells(&self.subjects);
        row.push_str(&self.metadata.name);
        row.push_str(&format!("{}/{}", self.role_ref.kind, self.role_ref.name));
        row.push_str(&since(&self.metadata.creation_timestamp, now_unix));
        row.push_str(&users);
        row.push_str(&groups);
        row.push_str(&sas);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_durations_match_upstream() {
        let cases = [
            (-2, "<invalid>"),
            (-1, "0s"),
            (0, "0s"),
            (119, "119s"),
            (120, "2m"),
            (125, "2m5s"),
            (600, "10m"),
            (179 * 60, "179m"),
            (3 * 3600, "3h"),
            (3 * 3600 + 120, "3h2m"),
            (47 * 3600, "47h"),
            (49 * 3600, "2d1h"),
            (8 * 86_400, "8d"),
            (730 * 86_400, "2y"),
            (731 * 86_400, "2y1d"),
            (8 * 365 * 86_400, "8y"),
        ];
        for (secs, want) in cases {
            assert_eq!(human_duration(secs), want, "{secs}");
        }
    }

    #[test]
    fn selectors_format_like_labels_package() {
        let sel = LabelSelector {
            match_labels: Some([("b".to_owned(), "2".to_owned())].into()),
            match_expressions: vec![rk_api_meta::LabelSelectorRequirement {
                key: "a".into(),
                operator: "In".into(),
                values: vec!["y".into(), "x".into()],
            }],
        };
        assert_eq!(selector_string(Some(&sel)).unwrap(), "a in (x,y),b=2");
        assert_eq!(format_label_selector(None), "<none>");
        assert_eq!(format_labels(None), "<none>");
    }

    fn col_summary(t: &Table) -> Vec<(&str, &str, i32)> {
        t.column_definitions
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|c| (c.name.as_str(), c.type_.as_str(), c.priority))
            .collect()
    }

    fn row_cells(t: &Table) -> Vec<String> {
        t.rows
            .as_deref()
            .and_then(|r| r.first())
            .and_then(|r| r.cells.as_deref())
            .unwrap_or_default()
            .iter()
            .map(|c| String::from_utf8_lossy(c.as_json()).into_owned())
            .collect()
    }

    #[test]
    fn additional_core_rbac_printers_match_upstream() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);

        let sa = ServiceAccount {
            metadata: ObjectMeta {
                name: "tsa".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            ..ServiceAccount::default()
        };
        let t = table_for_object(&sa, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [("Name", "string", 0), ("Age", "string", 0)]
        );
        assert_eq!(row_cells(&t), ["\"tsa\"", "\"60s\""]);

        let rb = RoleBinding {
            metadata: ObjectMeta {
                name: "trb".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            role_ref: rk_api_rbac::rbac_v1::RoleRef {
                kind: "Role".into(),
                name: "tr".into(),
                ..Default::default()
            },
            subjects: vec![
                Subject {
                    kind: "User".into(),
                    name: "jane".into(),
                    ..Default::default()
                },
                Subject {
                    kind: "Group".into(),
                    name: "devs".into(),
                    ..Default::default()
                },
                Subject {
                    kind: "ServiceAccount".into(),
                    name: "tsa".into(),
                    namespace: "ns1".into(),
                    ..Default::default()
                },
            ],
            ..RoleBinding::default()
        };
        let t = table_for_object(&rb, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Role", "string", 0),
                ("Age", "string", 0),
                ("Users", "string", 1),
                ("Groups", "string", 1),
                ("ServiceAccounts", "string", 1),
            ]
        );
        assert_eq!(
            row_cells(&t),
            [
                "\"trb\"",
                "\"Role/tr\"",
                "\"60s\"",
                "\"jane\"",
                "\"devs\"",
                "\"ns1/tsa\"",
            ]
        );
    }

    #[test]
    fn additional_apps_endpoints_printers_match_upstream() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);

        let sts = StatefulSet {
            metadata: ObjectMeta {
                name: "db".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_apps::apps_v1::StatefulSetSpec {
                replicas: Some(3),
                template: rk_api_core::core_v1::PodTemplateSpec {
                    spec: rk_api_core::core_v1::PodSpec {
                        containers: Some(vec![Container {
                            name: "pg".into(),
                            image: "postgres:16".into(),
                            ..Default::default()
                        }]),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            status: rk_api_apps::apps_v1::StatefulSetStatus {
                ready_replicas: 2,
                ..Default::default()
            },
            ..StatefulSet::default()
        };
        let t = table_for_object(&sts, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Ready", "string", 0),
                ("Age", "string", 0),
                ("Containers", "string", 1),
                ("Images", "string", 1),
            ]
        );
        assert_eq!(
            row_cells(&t),
            ["\"db\"", "\"2/3\"", "\"60s\"", "\"pg\"", "\"postgres:16\""]
        );

        let ep = Endpoints {
            metadata: ObjectMeta {
                name: "web".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            subsets: vec![rk_api_core::core_v1::EndpointSubset {
                addresses: vec![rk_api_core::core_v1::EndpointAddress {
                    ip: "10.0.0.1".into(),
                    ..Default::default()
                }],
                ports: vec![rk_api_core::core_v1::EndpointPort {
                    port: 8080,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Endpoints::default()
        };
        let t = table_for_object(&ep, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Endpoints", "string", 0),
                ("Age", "string", 0),
            ]
        );
        assert_eq!(row_cells(&t), ["\"web\"", "\"10.0.0.1:8080\"", "\"60s\""]);
    }

    #[test]
    fn pv_pvc_access_modes_canonical_order_and_missing_capacity_zero() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);

        assert_eq!(
            format_access_modes(&["ReadWriteMany".into(), "ReadWriteOnce".into()]),
            "RWO,RWX"
        );
        assert_eq!(
            format_access_modes(&[
                "ReadWriteOncePod".into(),
                "ReadWriteMany".into(),
                "ReadOnlyMany".into(),
                "ReadWriteOnce".into(),
                "ReadWriteOnce".into(),
            ]),
            "RWO,ROX,RWX,RWOP"
        );

        let pv = PersistentVolume {
            metadata: ObjectMeta {
                name: "pv-empty-cap".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_core::core_v1::PersistentVolumeSpec {
                capacity: None,
                access_modes: vec!["ReadWriteMany".into(), "ReadWriteOnce".into()],
                persistent_volume_reclaim_policy: "Retain".into(),
                ..Default::default()
            },
            ..PersistentVolume::default()
        };
        let t = table_for_object(&pv, &opts).unwrap();
        let cells = row_cells(&t);
        assert_eq!(cells.first().map(String::as_str), Some("\"pv-empty-cap\""));
        assert_eq!(cells.get(1).map(String::as_str), Some("\"0\""));
        assert_eq!(cells.get(2).map(String::as_str), Some("\"RWO,RWX\""));

        let pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: "pvc-bound".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_core::core_v1::PersistentVolumeClaimSpec {
                volume_name: "pv-empty-cap".into(),
                ..Default::default()
            },
            status: rk_api_core::core_v1::PersistentVolumeClaimStatus {
                phase: "Bound".into(),
                access_modes: vec![
                    "ReadWriteOncePod".into(),
                    "ReadWriteMany".into(),
                    "ReadWriteOnce".into(),
                ],
                ..Default::default()
            },
            ..PersistentVolumeClaim::default()
        };
        let t = table_for_object(&pvc, &opts).unwrap();
        let cells = row_cells(&t);
        assert_eq!(cells.get(3).map(String::as_str), Some("\"0\""));
        assert_eq!(cells.get(4).map(String::as_str), Some("\"RWO,RWX,RWOP\""));
    }

    #[test]
    fn node_kernel_version_appends_architecture() {
        let opts = TableOptions::at(1000);
        let mk = |kernel_version: &str, architecture: &str| {
            let mut n = Node::default();
            n.metadata.name = "n1".into();
            n.metadata.creation_timestamp = Time::from_unix(940, 0);
            n.status.node_info.kernel_version = kernel_version.into();
            n.status.node_info.architecture = architecture.into();
            let t = table_for_object(&n, &opts).unwrap();
            row_cells(&t).get(8).cloned()
        };
        assert_eq!(
            mk("6.8.0-117-generic", "amd64").as_deref(),
            Some("\"6.8.0-117-generic (amd64)\"")
        );
        assert_eq!(
            mk("", "arm64").as_deref(),
            Some("\"\\u003cunknown\\u003e (arm64)\"")
        );
        assert_eq!(
            mk("6.8.0-117-generic", "").as_deref(),
            Some("\"6.8.0-117-generic\"")
        );
    }

    /// LS8: the binding `Role` column descriptions are upstream's
    /// `rbacv1beta1.{,Cluster}RoleBinding{}.SwaggerDoc()["roleRef"]`
    /// (`pkg/printers/internalversion/printers.go:394,405`).
    #[test]
    fn binding_role_column_descriptions_match_upstream() {
        let role = |cols: &[Column]| {
            cols.iter()
                .find(|c| c.name == "Role")
                .map(|c| c.description)
        };
        assert_eq!(
            role(<RoleBinding as Printer>::COLUMNS),
            Some(
                "roleRef can reference a Role in the current namespace or a ClusterRole in the global namespace. If the RoleRef cannot be resolved, the Authorizer must return an error."
            )
        );
        assert_eq!(
            role(<ClusterRoleBinding as Printer>::COLUMNS),
            Some(
                "roleRef can only reference a ClusterRole in the global namespace. If the RoleRef cannot be resolved, the Authorizer must return an error."
            )
        );
    }
}
