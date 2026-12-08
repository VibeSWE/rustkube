//! `metrics.k8s.io/v1beta1` wire types (upstream
//! `k8s.io/metrics/pkg/apis/metrics/v1beta1` JSON field names and order),
//! their rendering from computed usages, `meta.k8s.io` `Table`s (columns of
//! metrics-server's `ConvertToTable`) and `PartialObjectMetadata` views.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::format::{cpu_quantity, go_duration, memory_quantity, rfc3339};
use crate::select::Labeled;
use crate::store::{NodeUsage, PodUsage, Usage};

/// `metrics.k8s.io`.
pub const GROUP: &str = "metrics.k8s.io";
/// `v1beta1`.
pub const VERSION: &str = "v1beta1";
/// `metrics.k8s.io/v1beta1`.
pub const API_VERSION: &str = "metrics.k8s.io/v1beta1";

/// The subset of `metav1.ObjectMeta` metrics-server fills.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectMeta {
    /// Node / pod name.
    pub name: String,
    /// Pod namespace (absent for nodes).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    /// Render time (metrics-server stamps `time.Now()`).
    pub creation_timestamp: String,
    /// The node's / pod's labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// An empty `metav1.ListMeta` (`{}`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMeta {}

/// `ResourceList` of `cpu` + `memory` quantities.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsage {
    /// CPU (`"123456n"`, `"250m"`).
    pub cpu: String,
    /// Memory (`"15828Ki"`).
    pub memory: String,
}

/// `NodeMetrics`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeMetrics {
    /// `NodeMetrics`.
    pub kind: String,
    /// `metrics.k8s.io/v1beta1`.
    pub api_version: String,
    /// Metadata.
    pub metadata: ObjectMeta,
    /// End of the measurement window (RFC 3339).
    pub timestamp: String,
    /// Measurement window (Go duration).
    pub window: String,
    /// Usage.
    pub usage: ResourceUsage,
}

/// `NodeMetricsList`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeMetricsList {
    /// `NodeMetricsList`.
    pub kind: String,
    /// `metrics.k8s.io/v1beta1`.
    pub api_version: String,
    /// `{}`.
    pub metadata: ListMeta,
    /// Items.
    pub items: Vec<NodeMetrics>,
}

/// `ContainerMetrics`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerMetrics {
    /// Container name.
    pub name: String,
    /// Usage.
    pub usage: ResourceUsage,
}

/// `PodMetrics`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PodMetrics {
    /// `PodMetrics`.
    pub kind: String,
    /// `metrics.k8s.io/v1beta1`.
    pub api_version: String,
    /// Metadata.
    pub metadata: ObjectMeta,
    /// End of the measurement window (RFC 3339).
    pub timestamp: String,
    /// Measurement window (Go duration).
    pub window: String,
    /// Containers.
    pub containers: Vec<ContainerMetrics>,
}

/// `PodMetricsList`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PodMetricsList {
    /// `PodMetricsList`.
    pub kind: String,
    /// `metrics.k8s.io/v1beta1`.
    pub api_version: String,
    /// `{}`.
    pub metadata: ListMeta,
    /// Items.
    pub items: Vec<PodMetrics>,
}

fn resource_usage(u: &Usage) -> ResourceUsage {
    ResourceUsage {
        cpu: cpu_quantity(u.cpu_nanocores),
        memory: memory_quantity(u.memory_bytes),
    }
}

/// Renders one node at `now_ns`.
#[must_use]
pub fn node_metrics(n: &Labeled<NodeUsage>, now_ns: u64) -> NodeMetrics {
    NodeMetrics {
        kind: "NodeMetrics".to_owned(),
        api_version: API_VERSION.to_owned(),
        metadata: ObjectMeta {
            name: n.item.name.clone(),
            namespace: String::new(),
            creation_timestamp: rfc3339(now_ns),
            labels: n.labels.clone(),
        },
        timestamp: rfc3339(n.item.usage.timestamp_ns),
        window: go_duration(n.item.usage.window_ns),
        usage: resource_usage(&n.item.usage),
    }
}

/// Renders one pod at `now_ns`.
#[must_use]
pub fn pod_metrics(p: &Labeled<PodUsage>, now_ns: u64) -> PodMetrics {
    PodMetrics {
        kind: "PodMetrics".to_owned(),
        api_version: API_VERSION.to_owned(),
        metadata: ObjectMeta {
            name: p.item.name.clone(),
            namespace: p.item.namespace.clone(),
            creation_timestamp: rfc3339(now_ns),
            labels: p.labels.clone(),
        },
        timestamp: rfc3339(p.item.timestamp_ns),
        window: go_duration(p.item.window_ns),
        containers: p
            .item
            .containers
            .iter()
            .map(|c| ContainerMetrics {
                name: c.name.clone(),
                usage: resource_usage(&c.usage),
            })
            .collect(),
    }
}

/// Renders a node list.
#[must_use]
pub fn node_metrics_list(items: &[Labeled<NodeUsage>], now_ns: u64) -> NodeMetricsList {
    NodeMetricsList {
        kind: "NodeMetricsList".to_owned(),
        api_version: API_VERSION.to_owned(),
        metadata: ListMeta {},
        items: items.iter().map(|n| node_metrics(n, now_ns)).collect(),
    }
}

/// Renders a pod list.
#[must_use]
pub fn pod_metrics_list(items: &[Labeled<PodUsage>], now_ns: u64) -> PodMetricsList {
    PodMetricsList {
        kind: "PodMetricsList".to_owned(),
        api_version: API_VERSION.to_owned(),
        metadata: ListMeta {},
        items: items.iter().map(|p| pod_metrics(p, now_ns)).collect(),
    }
}

/// `includeObject` of a `Table` request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncludeObject {
    /// No row objects.
    None,
    /// `PartialObjectMetadata` row objects (the default).
    #[default]
    Metadata,
    /// The full objects.
    Object,
}

/// `PartialObjectMetadata` of `meta` in `meta_api_version`
/// (`meta.k8s.io/v1` or `v1beta1`).
#[must_use]
pub fn partial_object_metadata(meta: &ObjectMeta, meta_api_version: &str) -> Value {
    json!({
        "kind": "PartialObjectMetadata",
        "apiVersion": meta_api_version,
        "metadata": meta,
    })
}

/// `PartialObjectMetadataList` of `metas`.
#[must_use]
pub fn partial_object_metadata_list<'a>(
    metas: impl Iterator<Item = &'a ObjectMeta>,
    meta_api_version: &str,
) -> Value {
    let items: Vec<Value> = metas
        .map(|m| partial_object_metadata(m, meta_api_version))
        .collect();
    json!({
        "kind": "PartialObjectMetadataList",
        "apiVersion": meta_api_version,
        "metadata": {},
        "items": items,
    })
}

fn column(name: &str, format: &str, description: &str) -> Value {
    json!({"name": name, "type": "string", "format": format, "description": description, "priority": 0})
}

fn columns() -> Value {
    json!([
        column("Name", "name", "Name of the resource"),
        column("cpu", "quantity", ""),
        column("memory", "quantity", ""),
        column("Window", "duration", ""),
    ])
}

/// One `Table` row. `obj` (the full object as a JSON value: a whole
/// serialization of the document) is built only for
/// [`IncludeObject::Object`], never for the default `Metadata` or `None`.
fn row(
    cells: Value,
    meta: &ObjectMeta,
    obj: impl FnOnce() -> Value,
    include: IncludeObject,
    mv: &str,
) -> Value {
    let mut r = Map::new();
    r.insert("cells".to_owned(), cells);
    match include {
        IncludeObject::None => {}
        IncludeObject::Metadata => {
            r.insert("object".to_owned(), partial_object_metadata(meta, mv));
        }
        IncludeObject::Object => {
            r.insert("object".to_owned(), obj());
        }
    }
    Value::Object(r)
}

fn table(rows: &[Value], mv: &str) -> Value {
    json!({
        "kind": "Table",
        "apiVersion": mv,
        "metadata": {},
        "columnDefinitions": columns(),
        "rows": rows,
    })
}

/// metrics-server's node `Table` (`Name`, `cpu`, `memory`, `Window`).
#[must_use]
pub fn node_table(items: &[NodeMetrics], include: IncludeObject, meta_api_version: &str) -> Value {
    let rows: Vec<Value> = items
        .iter()
        .map(|n| {
            let cells = json!([n.metadata.name, n.usage.cpu, n.usage.memory, n.window]);
            let obj = || serde_json::to_value(n).unwrap_or(Value::Null);
            row(cells, &n.metadata, obj, include, meta_api_version)
        })
        .collect();
    table(&rows, meta_api_version)
}

/// metrics-server's pod `Table` (container usages summed per pod).
#[must_use]
pub fn pod_table(
    items: &[(PodMetrics, (u64, u64))],
    include: IncludeObject,
    meta_api_version: &str,
) -> Value {
    let rows: Vec<Value> = items
        .iter()
        .map(|(p, (cpu, mem))| {
            let cells = json!([
                p.metadata.name,
                cpu_quantity(*cpu),
                memory_quantity(*mem),
                p.window
            ]);
            let obj = || serde_json::to_value(p).unwrap_or(Value::Null);
            row(cells, &p.metadata, obj, include, meta_api_version)
        })
        .collect();
    table(&rows, meta_api_version)
}

/// Serializes `v` (pretty-printed when asked).
#[must_use]
pub fn to_json<T: Serialize + ?Sized>(v: &T, pretty: bool) -> Vec<u8> {
    let r = if pretty {
        serde_json::to_vec_pretty(v)
    } else {
        serde_json::to_vec(v)
    };
    r.unwrap_or_default()
}

/// OpenAPI v3 structural schema of `kind` (`NodeMetrics` / `PodMetrics`),
/// CRD-style: `apiVersion`, `kind` and `metadata` are added by the server.
#[must_use]
pub fn openapi_schema(kind: &str) -> Value {
    let quantity = json!({
        "anyOf": [{"type": "integer"}, {"type": "string"}],
        "pattern": "^(\\+|-)?(([0-9]+(\\.[0-9]*)?)|(\\.[0-9]+))(([KMGTPE]i)|[numkMGTPE]|([eE](\\+|-)?(([0-9]+(\\.[0-9]*)?)|(\\.[0-9]+))))?$",
        "x-kubernetes-int-or-string": true
    });
    let usage = json!({
        "description": "The memory and CPU usage.",
        "type": "object",
        "additionalProperties": quantity,
    });
    let common = json!({
        "timestamp": {
            "description": "The following fields define time interval from which metrics were collected from the interval [Timestamp-Window, Timestamp].",
            "type": "string",
            "format": "date-time",
        },
        "window": {"type": "string"},
    });
    let Value::Object(mut props) = common else {
        return Value::Null;
    };
    let (description, required) = if kind == "PodMetrics" {
        props.insert(
            "containers".to_owned(),
            json!({
                "description": "Metrics for all containers are collected within the same time window.",
                "type": "array",
                "x-kubernetes-list-type": "atomic",
                "items": {
                    "description": "ContainerMetrics sets resource usage metrics of a container.",
                    "type": "object",
                    "required": ["name", "usage"],
                    "properties": {
                        "name": {"description": "Container name corresponding to the one from pod.spec.containers.", "type": "string"},
                        "usage": usage,
                    },
                },
            }),
        );
        (
            "PodMetrics sets resource usage metrics of a pod.",
            json!(["timestamp", "window", "containers"]),
        )
    } else {
        props.insert("usage".to_owned(), usage);
        (
            "NodeMetrics sets resource usage metrics of a node.",
            json!(["timestamp", "window", "usage"]),
        )
    };
    json!({
        "description": description,
        "type": "object",
        "required": required,
        "properties": props,
    })
}
