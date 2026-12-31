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
use crate::json::{FieldWriter, JsonWriter, encode_json, write_key};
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
}

const _: () = assert!(core::mem::size_of::<Row>() <= 48);

mod cell_text;
use cell_text::{label_pairs, push_rbac_subjects};

impl Row {
    fn with_columns(count: usize) -> Self {
        Self {
            cells: Vec::with_capacity(count),
            conditions: Vec::new(),
        }
    }

    /// Appends a string cell.
    pub fn push_str(&mut self, s: &str) {
        self.cells.push(Any::from(s));
    }

    /// Appends a Kubernetes Age cell without allocating a temporary string.
    pub fn push_age(&mut self, t: &Time, now_unix: i64) {
        self.push_str(age_text(t, now_unix, &mut [0; 16]));
    }

    /// Append the elapsed duration between timestamps, including a zero start time.
    pub fn push_duration(&mut self, start: &Time, end: &Time) {
        let secs = elapsed_seconds(
            end.unix_seconds(),
            start.unix_seconds(),
            start.nanos() - end.nanos(),
        );
        self.push_str(duration_text(secs, &mut [0; 16]));
    }

    fn push_or(&mut self, value: &str, fallback: &str) {
        self.push_str(if value.is_empty() { fallback } else { value });
    }

    /// Appends an integer cell (`int64`).
    pub fn push_int(&mut self, v: i64) {
        self.cells.push(Any::from(v));
    }

    /// Appends a boolean cell (`bool`).
    pub fn push_bool(&mut self, v: bool) {
        self.cells.push(Any::from(v));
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
    let column_definitions = (!opts.no_headers).then(|| {
        columns
            .iter()
            .map(|c| TableColumnDefinition {
                name: c.name.to_owned(),
                type_: c.type_.to_owned(),
                format: c.format.to_owned(),
                description: c.description.to_owned(),
                priority: c.priority,
            })
            .collect()
    });
    Table {
        type_meta: TypeMeta::new(opts.meta_version.api_version(), "Table"),
        column_definitions,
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

/// Emit a Table row's embedded object in one pass. Override only the inline
/// TypeMeta so nested objects still use the ordinary wire encoder.
struct VersionedFields<'w, 'o> {
    fields: FieldWriter<'w, 'o>,
    type_meta: u8,
    gvk: rk_api_meta::schema::Gvk,
}

impl FieldVisitor for VersionedFields<'_, '_> {
    fn field<T: Value>(&mut self, idx: u8, value: &T) {
        if idx == self.type_meta {
            if let Some(tm) = (value as &dyn StdAny).downcast_ref::<TypeMeta>() {
                self.write_type_meta(tm);
                return;
            }
        }
        self.fields.field(idx, value);
    }
}

impl VersionedFields<'_, '_> {
    fn write_type_meta(&mut self, tm: &TypeMeta) {
        let out = &mut *self.fields.w.out;
        let gvk = self.gvk;
        write_key(out, "kind", self.fields.first);
        write_json_string(
            if tm.kind.is_empty() {
                gvk.kind
            } else {
                &tm.kind
            },
            out,
        );
        write_key(out, "apiVersion", self.fields.first);
        if !tm.api_version.is_empty() {
            write_json_string(&tm.api_version, out);
        } else if gvk.group.is_empty() {
            write_json_string(gvk.version, out);
        } else {
            write_json_string(&format!("{}/{}", gvk.group, gvk.version), out);
        }
    }
}

/// `ConvertToVersion(item, kind.GroupVersion())` fills missing kind and
/// apiVersion independently without modifying the list item.
fn versioned_object_json<M: Message>(obj: &M, buf: &mut Vec<u8>) -> Result<(), WireError> {
    let (Some(gvk), Some(schema)) = (registered_gvk::<M>(), M::schema()) else {
        return encode_json(obj, buf);
    };
    let Some(type_meta) = type_meta_field(&schema) else {
        return encode_json(obj, buf);
    };
    let mut w = JsonWriter::new(buf);
    w.out.push(b'{');
    let mut first = true;
    obj.visit_fields(&mut VersionedFields {
        fields: FieldWriter {
            w: &mut w,
            schema,
            first: &mut first,
        },
        type_meta,
        gvk,
    });
    w.out.push(b'}');
    w.finish()
}

fn finish_row<M: Message>(obj: &M, row: Row, opts: &TableOptions) -> Result<TableRow, WireError> {
    Ok(TableRow {
        cells: Some(row.cells),
        conditions: row.conditions,
        object: row_object(obj, opts)?,
    })
}

fn printed_row<P: Printer>(obj: &P, opts: &TableOptions) -> Result<TableRow, WireError> {
    let mut row = Row::with_columns(P::COLUMNS.len());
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
    table_for_list_with(items, list, P::COLUMNS, opts, P::print_row)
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
    let mut row = Row::with_columns(columns.len());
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
        let mut row = Row::with_columns(columns.len());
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
    let mut row = Row::with_columns(2);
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
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        rows.push(default_row(item, opts)?);
    }
    t.rows = (!rows.is_empty()).then_some(rows);
    Ok(t)
}

// ===========================================================================
// Formatting helpers.
// ===========================================================================

/// `duration.HumanDuration` for a whole number of seconds.
#[must_use]
pub fn human_duration(secs: i64) -> String {
    duration_text(secs, &mut [0; 16]).to_owned()
}

// The longest result even for i64::MAX seconds is 12 year digits and 'y'.
// Formatting into stack storage lets Table cells use the HTML-safe JSON
// encoder directly, including for the two angle-bracket placeholders.
fn duration_text(secs: i64, buf: &mut [u8; 16]) -> &str {
    use std::io::Write as _;

    if secs < -1 {
        return "<invalid>";
    }
    let secs = secs.max(0);
    let minutes = secs / 60;
    let hours = minutes / 60;
    let days = hours / 24;
    let (major, unit, minor, suffix) = if secs < 120 {
        (secs, 's', 0, 's')
    } else if minutes < 10 {
        (minutes, 'm', secs % 60, 's')
    } else if minutes < 180 {
        (minutes, 'm', 0, 's')
    } else if hours < 8 {
        (hours, 'h', minutes % 60, 'm')
    } else if hours < 48 {
        (hours, 'h', 0, 'm')
    } else if days < 8 {
        (days, 'd', hours % 24, 'h')
    } else if days < 730 {
        (days, 'd', 0, 'h')
    } else if days < 8 * 365 {
        (days / 365, 'y', days % 365, 'd')
    } else {
        (days / 365, 'y', 0, 'd')
    };
    let mut out = buf.as_mut_slice();
    if write!(out, "{major}{unit}").is_err()
        || (minor != 0 && write!(out, "{minor}{suffix}").is_err())
    {
        return "<invalid>";
    }
    let len = 16 - out.len();
    std::str::from_utf8(buf.split_at(len).0).unwrap_or("<invalid>")
}

// Go time.Time.Sub saturates at the limits of a signed nanosecond
// duration. HumanDuration truncates fractional seconds toward zero.
fn elapsed_seconds(now: i64, then: i64, start_minus_end_nanos: i32) -> i64 {
    let delta = now.saturating_sub(then);
    let whole = delta - i64::from(delta > 0 && start_minus_end_nanos > 0)
        + i64::from(delta < 0 && start_minus_end_nanos < 0);
    whole.clamp(i64::MIN / 1_000_000_000, i64::MAX / 1_000_000_000)
}

fn age_text<'a>(t: &Time, now: i64, buf: &'a mut [u8; 16]) -> &'a str {
    if t.is_zero() {
        return "<unknown>";
    }
    duration_text(elapsed_seconds(now, t.unix_seconds(), t.nanos()), buf)
}

/// `translateTimestampSince`.
#[must_use]
pub fn since(t: &Time, now_unix: i64) -> String {
    age_text(t, now_unix, &mut [0; 16]).to_owned()
}

/// `translateMicroTimestampSince`.
#[must_use]
pub fn since_micro(t: &MicroTime, now_unix: i64) -> String {
    if t.is_zero() {
        return "<unknown>".to_owned();
    }
    human_duration(elapsed_seconds(now_unix, t.unix_seconds(), t.nanos()))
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
    labels
        .filter(|m| !m.is_empty())
        .map_or_else(|| "<none>".to_owned(), cell_text::format_pairs)
}

/// `labels.Selector.String()` of `LabelSelectorAsSelector(sel)`; `None`
/// when the selector is invalid.
#[must_use]
pub fn selector_string(sel: Option<&LabelSelector>) -> Option<String> {
    let Some(sel) = sel else {
        return Some(String::new());
    };
    sel.validate().ok()?;
    if sel.match_expressions.is_empty() {
        return Some(
            sel.match_labels
                .as_ref()
                .map_or_else(String::new, label_pairs),
        );
    }

    // Sort borrowed descriptors, preserving the order of equal keys. A
    // requirement's values stay in their original order in the API object.
    let labels = sel.match_labels.as_ref();
    let mut reqs =
        Vec::with_capacity(labels.map_or(0, BTreeMap::len) + sel.match_expressions.len());
    let mut capacity = 0;
    for (k, v) in labels.into_iter().flatten() {
        capacity += k.len() + v.len() + 2;
        reqs.push((k.as_str(), "=", std::slice::from_ref(v)));
    }
    for e in &sel.match_expressions {
        capacity += e.key.len() + 10 + e.values.iter().map(|v| v.len() + 1).sum::<usize>();
        reqs.push((e.key.as_str(), e.operator.as_str(), e.values.as_slice()));
    }
    reqs.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::with_capacity(capacity);
    for (i, (key, op, values)) in reqs.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if op == "DoesNotExist" {
            out.push('!');
        }
        out.push_str(key);
        match op {
            "=" => out.push('='),
            "In" => out.push_str(" in ("),
            "NotIn" => out.push_str(" notin ("),
            _ => continue,
        }
        if values.is_sorted() {
            push_values(&mut out, values.iter().map(String::as_str));
        } else {
            let mut sorted: Vec<_> = values.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            push_values(&mut out, sorted.into_iter());
        }
        if op != "=" {
            out.push(')');
        }
    }
    Some(out)
}

fn push_values<'a>(out: &mut String, values: impl Iterator<Item = &'a str>) {
    for (i, value) in values.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(value);
    }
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
struct PodSummary<'a> {
    ready: i64,
    restarts: i64,
    last_restart: Time,
    reason: PodReason<'a>,
}

const _: () = assert!(core::mem::size_of::<PodSummary<'static>>() <= 56);

fn is_restartable(c: Option<&Container>) -> bool {
    c.is_some_and(|c| c.restart_policy.as_deref() == Some("Always"))
}

fn has_condition(conds: &[PodCondition], ty: &str) -> bool {
    conds.iter().any(|c| c.type_ == ty && c.status == "True")
}

fn last_terminated(cs: &ContainerStatus) -> Option<Time> {
    cs.last_state.terminated.as_deref().map(|t| t.finished_at)
}

mod pod_reason;
use pod_reason::{PodReason, container_reason, init_reason};

/// Init-container pass; returns `(initializing, sidecar restarts, sidecar last restart)`.
fn pod_init<'a>(pod: &'a Pod, s: &mut PodSummary<'a>) -> (bool, i64, Time) {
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

/// Regular-container pass (iterated last to first, like upstream
/// `printers.go` `printPod`): the reason of the lowest-index container that
/// terminated with a non-zero exit code is remembered as `errorReason` and
/// replaces a final `Completed` (another container exited 0) unless a
/// running container keeps a Ready pod `Running`.
fn pod_containers<'a>(pod: &'a Pod, s: &mut PodSummary<'a>) {
    let mut has_running = false;
    let mut error_reason = None;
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
                error_reason = Some(reason);
            }
            s.reason = reason;
        } else if cs.ready && cs.state.running.is_some() {
            has_running = true;
            s.ready += 1;
        }
    }
    if matches!(s.reason, PodReason::Text("Completed")) {
        if has_running && has_condition(&pod.status.conditions, "Ready") {
            s.reason = PodReason::Text("Running");
        } else if let Some(reason) = error_reason {
            s.reason = reason;
        } else if has_running {
            s.reason = PodReason::Text("NotReady");
        }
    }
}

fn pod_summary(pod: &Pod) -> PodSummary<'_> {
    let st = &pod.status;
    let mut reason = if st.reason.is_empty() {
        st.phase.as_str()
    } else {
        st.reason.as_str()
    };
    if st
        .conditions
        .iter()
        .any(|c| c.type_ == "PodScheduled" && c.reason == "SchedulingGated")
    {
        reason = "SchedulingGated";
    }
    let mut s = PodSummary {
        ready: 0,
        restarts: 0,
        last_restart: Time::ZERO,
        reason: PodReason::Text(reason),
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
            s.reason = PodReason::Text("Unknown");
        } else if !terminal {
            s.reason = PodReason::Text("Terminating");
        }
    }
    s
}

fn push_readiness_gates(row: &mut Row, pod: &Pod) {
    let gates = &pod.spec.readiness_gates;
    if gates.is_empty() {
        row.push_str("<none>");
        return;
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
    row.push_formatted(format_args!("{ok}/{}", gates.len()));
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
        row.push_str(&self.metadata.name);
        row.push_formatted(format_args!("{}/{total}", s.ready));
        s.reason.push(row);
        if s.restarts == 0 {
            row.push_str("0");
        } else if s.last_restart.is_zero() {
            row.push_formatted(format_args!("{}", s.restarts));
        } else {
            row.push_formatted(format_args!(
                "{} ({} ago)",
                s.restarts,
                age_text(&s.last_restart, now_unix, &mut [0; 16])
            ));
        }
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        let ip = self
            .status
            .pod_ips
            .first()
            .map(|p| p.ip.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(self.status.pod_ip.as_str());
        row.push_or(ip, "<none>");
        row.push_or(&self.spec.node_name, "<none>");
        row.push_or(&self.status.nominated_node_name, "<none>");
        push_readiness_gates(row, self);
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
            .map_or("<none>", String::as_str);
        row.push_str(&self.metadata.name);
        row.push_str(&self.spec.type_);
        row.push_str(cluster_ip);
        let external = &self.spec.external_ips;
        match self.spec.type_.as_str() {
            "ExternalName" => row.push_str(&self.spec.external_name),
            "ClusterIP" | "NodePort" => {
                row.push_load_balancer(std::iter::empty(), external, "<none>");
            }
            "LoadBalancer" => {
                let addresses = self
                    .status
                    .load_balancer
                    .ingress
                    .iter()
                    .map(|i| (i.ip.as_str(), i.hostname.as_str()));
                row.push_load_balancer(addresses, external, "<pending>");
            }
            _ => row.push_str("<unknown>"),
        }
        if self.spec.ports.is_empty() {
            row.push_str("<none>");
        } else {
            row.push_formatted(format_args!("{}", ServicePorts(&self.spec.ports)));
        }
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_labels(self.spec.selector.as_ref());
    }
}

/// Kubernetes makePortString preserves the original port order.
struct ServicePorts<'a>(&'a [ServicePort]);

const _: () = assert!(core::mem::size_of::<ServicePorts<'static>>() <= 16);

impl std::fmt::Display for ServicePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, p) in self.0.iter().enumerate() {
            if i != 0 {
                f.write_char(',')?;
            }
            if p.node_port > 0 {
                write!(f, "{}:{}/{}", p.port, p.node_port, p.protocol)?;
            } else {
                write!(f, "{}/{}", p.port, p.protocol)?;
            }
        }
        Ok(())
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
        let status = node_status(self);
        if self.spec.unschedulable {
            row.push_formatted(format_args!("{status},SchedulingDisabled"));
        } else {
            row.push_str(status);
        }
        row.push_node_roles(self.metadata.labels.as_ref());
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_str(&info.kubelet_version);
        row.push_str(node_address(self, "InternalIP"));
        row.push_str(node_address(self, "ExternalIP"));
        row.push_or(&info.os_image, "<unknown>");
        // Upstream `pkg/printers/internalversion/printers.go:2060-2069`:
        // default empty `kernelVersion` to `<unknown>`, then append
        // ` (<architecture>)` whenever `nodeInfo.architecture` is non-empty.
        let kernel = if info.kernel_version.is_empty() {
            "<unknown>"
        } else {
            &info.kernel_version
        };
        if info.architecture.is_empty() {
            row.push_str(kernel);
        } else {
            row.push_formatted(format_args!("{kernel} ({})", info.architecture));
        }
        row.push_or(&info.container_runtime_version, "<unknown>");
    }
}

fn node_status(node: &Node) -> &'static str {
    let ready = node
        .status
        .conditions
        .iter()
        .rev()
        .find(|c| c.type_ == "Ready");
    match ready {
        Some(c) if c.status == "True" => "Ready",
        Some(_) => "NotReady",
        None => "Unknown",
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        let selector = selector_string(self.spec.selector.as_deref())
            .unwrap_or_else(|| "<invalid>".to_owned());
        row.push_str(&self.metadata.name);
        row.push_formatted(format_args!("{}/{desired}", st.ready_replicas));
        row.push_int(i64::from(st.updated_replicas));
        row.push_int(i64::from(st.available_replicas));
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_containers(
            self.spec
                .template
                .spec
                .containers
                .as_deref()
                .unwrap_or_default(),
        );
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
        row.push_str(&self.metadata.name);
        row.push_int(i64::from(self.spec.replicas.unwrap_or(0)));
        row.push_int(i64::from(self.status.replicas));
        row.push_int(i64::from(self.status.ready_replicas));
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_containers(
            self.spec
                .template
                .spec
                .containers
                .as_deref()
                .unwrap_or_default(),
        );
        row.push_label_selector(self.spec.selector.as_deref());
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
        row.push_labels(pod.node_selector.as_ref());
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_containers(pod.containers.as_deref().unwrap_or_default());
        row.push_label_selector(self.spec.selector.as_deref());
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        EventRow {
            first: &self.first_timestamp,
            last: &self.last_timestamp,
            event_time: &self.event_time,
            count: self.count,
            series: self
                .series
                .as_deref()
                .map(|s| (s.count, &s.last_observed_time)),
            object: &self.involved_object,
            source: &self.source,
            controller: &self.reporting_component,
            instance: &self.reporting_instance,
            type_: &self.type_,
            reason: &self.reason,
            message: &self.message,
            name: &self.metadata.name,
        }
        .print(now_unix, row);
    }
}

/// Borrowed inputs to the common core/v1 and events.k8s.io/v1 Event printer.
/// Both versions use the same columns and precedence rules in Kubernetes.
pub struct EventRow<'a> {
    /// Legacy first observation.
    pub first: &'a Time,
    /// Legacy last observation.
    pub last: &'a Time,
    /// First observation when the legacy field is absent.
    pub event_time: &'a MicroTime,
    /// Legacy occurrence count.
    pub count: i32,
    /// Series count and last observation override their legacy counterparts.
    pub series: Option<(i32, &'a MicroTime)>,
    /// Object the Event concerns.
    pub object: &'a rk_api_core::ObjectReference,
    /// Legacy source of the Event.
    pub source: &'a rk_api_core::EventSource,
    /// Fallback reporting component.
    pub controller: &'a str,
    /// Fallback reporting host.
    pub instance: &'a str,
    /// Event severity.
    pub type_: &'a str,
    /// Machine-readable reason.
    pub reason: &'a str,
    /// Human-readable note.
    pub message: &'a str,
    /// Event metadata name.
    pub name: &'a str,
}

const _: () = assert!(core::mem::size_of::<EventRow<'_>>() <= 160);

impl EventRow<'_> {
    /// Append the cells for [`EVENT_COLUMNS`].
    pub fn print(self, now_unix: i64, row: &mut Row) {
        let first = if self.first.is_zero() {
            since_micro(self.event_time, now_unix)
        } else {
            since(self.first, now_unix)
        };
        let count = if let Some((count, time)) = self.series {
            row.push_str(&since_micro(time, now_unix));
            count
        } else {
            if self.last.is_zero() {
                row.push_str(&first);
            } else {
                row.push_age(self.last, now_unix);
            }
            if self.count == 0 { 1 } else { self.count }
        };
        row.push_str(self.type_);
        row.push_str(self.reason);
        let obj = self.object;
        let mut target = String::with_capacity(obj.kind.len() + 1 + obj.name.len());
        // Go strings.ToLower uses simple, one-code-point case mappings.
        target.extend(obj.kind.chars().filter_map(|ch| ch.to_lowercase().next()));
        if !obj.name.is_empty() {
            target.push('/');
            target.push_str(&obj.name);
        }
        row.push_str(&target);
        row.push_str(&obj.field_path);
        let component = if self.source.component.is_empty() {
            self.controller
        } else {
            &self.source.component
        };
        let instance = if self.source.host.is_empty() {
            self.instance
        } else {
            &self.source.host
        };
        if instance.is_empty() {
            row.push_str(component);
        } else {
            row.push_formatted(format_args!("{component}, {instance}"));
        }
        row.push_str(self.message.trim());
        row.push_str(&first);
        row.push_int(i64::from(count));
        row.push_str(self.name);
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
    }
}

/// `listWithMoreString`: display only the first three entries. Reserve
/// space for commas and the optional suffix in the same output buffer.
fn list_with_more<T>(
    items: impl Iterator<Item = T> + Clone,
    count: usize,
    width: impl Fn(T) -> usize,
    append: impl Fn(&mut String, T) -> std::fmt::Result,
) -> String {
    let shown = items.take(3);
    let suffix = if count > 3 { 32 } else { 0 };
    let capacity =
        shown.clone().map(width).sum::<usize>() + count.min(3).saturating_sub(1) + suffix;
    let mut out = String::with_capacity(capacity);
    for (i, item) in shown.enumerate() {
        if i != 0 {
            out.push(',');
        }
        if append(&mut out, item).is_err() {
            return out;
        }
    }
    if count > 3 && write!(out, " + {} more...", count - 3).is_err() {
        return out;
    }
    out
}

/// `formatDiscoveryPorts`.
fn discovery_ports(ports: &[EndpointPort]) -> String {
    list_with_more(
        ports.iter(),
        ports.len(),
        |p| {
            if p.port.is_some() {
                11
            } else {
                p.name.as_ref().map_or(1, String::len)
            }
        },
        |out, p| match p.port {
            Some(n) => write!(out, "{n}"),
            None => out.write_str(p.name.as_deref().unwrap_or("*")),
        },
    )
}

/// `formatDiscoveryEndpoints`. Count addresses from the slice lengths so
/// addresses beyond the three displayed ones never need to be visited.
fn discovery_endpoints(endpoints: &[Endpoint]) -> String {
    let addresses = endpoints.iter().filter_map(|e| e.addresses.as_deref());
    let count = addresses.clone().map(<[_]>::len).sum();
    list_with_more(addresses.flatten(), count, String::len, |out, addr| {
        out.write_str(addr)
    })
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
        row.push_or(
            &discovery_ports(self.ports.as_deref().unwrap_or_default()),
            "<unset>",
        );
        row.push_or(
            &discovery_endpoints(self.endpoints.as_deref().unwrap_or_default()),
            "<unset>",
        );
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
    }
}

impl Printer for ServiceAccount {
    const COLUMNS: &'static [Column] = &[NAME, AGE];

    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn print_row(&self, now_unix: i64, row: &mut Row) {
        row.push_str(&self.metadata.name);
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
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
        row.push_str(&self.metadata.name);
        row.push_int(i64::from(self.spec.replicas.unwrap_or(0)));
        row.push_int(i64::from(self.status.replicas));
        row.push_int(i64::from(self.status.ready_replicas));
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_containers(containers);
        row.push_labels(self.spec.selector.as_ref());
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
        row.push_str(&self.metadata.name);
        row.push_containers(self.template.spec.containers.as_deref().unwrap_or_default());
        row.push_labels(self.template.metadata.labels.as_ref());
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
        row.push_str(&self.metadata.name);
        row.push_formatted(format_args!("{}/{desired}", self.status.ready_replicas));
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        row.push_containers(
            self.spec
                .template
                .spec
                .containers
                .as_deref()
                .unwrap_or_default(),
        );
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
        row.push_age(&self.metadata.creation_timestamp, now_unix);
    }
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
        row.push_str(&self.metadata.name);
        row.push_formatted(format_args!(
            "{}/{}",
            self.role_ref.kind, self.role_ref.name
        ));
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        push_rbac_subjects(row, &self.subjects);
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
        row.push_str(&self.metadata.name);
        row.push_formatted(format_args!(
            "{}/{}",
            self.role_ref.kind, self.role_ref.name
        ));
        row.push_age(&self.metadata.creation_timestamp, now_unix);
        push_rbac_subjects(row, &self.subjects);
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
    fn age_cells_follow_go_duration_precision_and_range() {
        for (secs, nanos, expected) in [
            (0, 0, "2m"),
            (0, 1_000, "119s"),
            (119, 999_999_000, "0s"),
            (121, 999_999_000, "0s"),
            (122, 0, "<invalid>"),
            (-62_135_596_800, 0, "<unknown>"),
            (-62_135_596_799, 0, "292y"),
        ] {
            let t = Time::from_unix(secs, nanos);
            let mt = MicroTime::from_unix(secs, nanos);
            assert_eq!(since(&t, 120), expected);
            assert_eq!(since_micro(&mt, 120), expected);
            let mut row = Row::default();
            row.push_age(&t, 120);
            assert_eq!(row.cells, [Any::from(expected)]);
        }
        assert_eq!(human_duration(i64::MAX), "292471208677y");
    }

    #[test]
    fn table_label_sets_sort_rendered_pairs_but_selectors_sort_keys() {
        for count in [0, 9] {
            let mut map = BTreeMap::from([
                ("app".to_owned(), "web".to_owned()),
                ("app.kubernetes.io/name".to_owned(), "nginx".to_owned()),
                ("app_1".to_owned(), "worker".to_owned()),
                ("app-1".to_owned(), String::new()),
            ]);
            for i in 0..count {
                map.insert(format!("z{i}"), i.to_string());
            }
            let mut pairs = map
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>();
            let by_key = pairs.join(",");
            pairs.sort();
            let by_pair = pairs.join(",");
            assert_ne!(by_pair, by_key);
            assert_eq!(format_labels(Some(&map)), by_pair);
            let mut row = Row::default();
            row.push_labels(Some(&map));
            let selector = LabelSelector {
                match_labels: Some(map),
                ..Default::default()
            };
            row.push_label_selector(Some(&selector));
            assert_eq!(format_label_selector(Some(&selector)), by_key);
            assert_eq!(
                row.cells,
                [Any::from(by_pair.as_str()), Any::from(by_key.as_str())]
            );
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
        assert_eq!(sel.match_expressions.first().unwrap().values, ["y", "x"]);
        let mut mixed = sel;
        for (key, op, values) in [
            ("b", "Exists", vec![]),
            ("z", "DoesNotExist", vec![]),
            ("d", "NotIn", vec!["a".into(), "b".into()]),
        ] {
            mixed
                .match_expressions
                .push(rk_api_meta::LabelSelectorRequirement {
                    key: key.into(),
                    operator: op.into(),
                    values,
                });
        }
        assert_eq!(
            format_label_selector(Some(&mixed)),
            "a in (x,y),b=2,b,d notin (a,b),!z"
        );
        let mut labels = LabelSelector {
            match_labels: Some([("k".into(), String::new())].into()),
            ..Default::default()
        };
        assert_eq!(format_label_selector(Some(&labels)), "k=");
        labels.match_labels = Some([("not valid".into(), String::new())].into());
        assert_eq!(format_label_selector(Some(&labels)), "<error>");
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
