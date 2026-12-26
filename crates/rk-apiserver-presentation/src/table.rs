//! Upstream v1.37 `meta.k8s.io/v1` `Table` printers for Phase-1 kinds whose
//! API groups live outside `rk-wire`'s minimal dependency set (`events.k8s.io`,
//! `networking.k8s.io`, `policy`, `autoscaling`, `batch`, `scheduling.k8s.io`,
//! `flowcontrol.apiserver.k8s.io`).
//!
//! Column names, types, formats, priorities and cell formatting mirror
//! `k8s.io/kubernetes/pkg/printers/internalversion/printers.go` (`v1.37.3`).

use std::borrow::Borrow;

use rk_api_apiregistration::APIService;
use rk_api_autoscaling::{HorizontalPodAutoscaler, Scale, autoscaling_v2};
use rk_api_certificates::{CertificateSigningRequest, ClusterTrustBundle, PodCertificateRequest};
use rk_api_events::Event as EventV1;
use rk_api_flowcontrol::{FlowSchema, PriorityLevelConfiguration};
use rk_api_meta::schema::Message;
use rk_api_meta::{ListMeta, Table};
use rk_api_networking::{IPAddress, Ingress, IngressClass, NetworkPolicy, ServiceCIDR};
use rk_api_node::RuntimeClass;
use rk_api_policy::PodDisruptionBudget;
use rk_api_resource::{DeviceTaintRule, ResourceClaim};
use rk_api_scheduling::PriorityClass;
use rk_api_storage::{CSIDriver, CSINode, StorageClass, VolumeAttachment, VolumeAttributesClass};
use rk_wire::table::{
    AGE, Column, EVENT_COLUMNS, NAME, Row, col, format_label_selector, human_duration, since,
    since_micro, table_for_list_with, table_for_object_with, wide,
};
use rk_wire::{TableOptions, WireError};

fn dispatch<M: Message>(
    items: &[M],
    list: Option<&ListMeta>,
    columns: &[Column],
    opts: &TableOptions,
    print: impl Fn(&M, i64, &mut Row),
) -> Result<Table, WireError> {
    match (list, items) {
        (None, [one]) => table_for_object_with(one, columns, opts, print),
        (list, items) => table_for_list_with(
            items,
            list.unwrap_or(&ListMeta::default()),
            columns,
            opts,
            print,
        ),
    }
}

// ===========================================================================
// certificates.k8s.io/v1 CertificateSigningRequest
// ===========================================================================

const CSR_COLUMNS: &[Column] = &[
    NAME,
    AGE,
    col(
        "SignerName",
        "string",
        "signerName is the requested signer for the request. It is a qualified name in the form: `scope-hostname.io/name`. If empty, it will be defaulted:\n 1. If it's a kubelet client certificate, it is assigned\n    \"kubernetes.io/kube-apiserver-client-kubelet\".\n 2. If it's a kubelet serving certificate, it is assigned\n    \"kubernetes.io/kubelet-serving\".\n 3. Otherwise, it is assigned \"kubernetes.io/legacy-unknown\".\nDistribution of trust for signers happens out of band. You can select on this field using `spec.signerName`.",
    ),
    col(
        "Requestor",
        "string",
        "request is Base64-encoded PKCS#10 CSR data",
    ),
    col(
        "RequestedDuration",
        "string",
        "expirationSeconds is the requested duration of validity of the issued certificate. The certificate signer may issue a certificate with a different validity duration so a client must check the delta between the notBefore and and notAfter fields in the issued certificate to determine the actual duration.\n\nThe v1.22+ in-tree implementations of the well-known Kubernetes signers will honor this field as long as the requested duration is not greater than the maximum duration they will honor per the --cluster-signing-duration CLI flag to the Kubernetes controller manager.\n\nCertificate signers may not honor this field for various reasons:\n\n  1. Old signer that is unaware of the field (such as the in-tree\n     implementations prior to v1.22)\n  2. Signer whose configured maximum is shorter than the requested duration\n  3. Signer whose configured minimum is longer than the requested duration\n\nThe minimum valid value for expirationSeconds is 600, i.e. 10 minutes.",
    ),
    col(
        "Condition",
        "string",
        "Conditions applied to the request, such as approval or denial.",
    ),
];

fn extract_csr_status(csr: &CertificateSigningRequest) -> String {
    let mut approved = false;
    let mut denied = false;
    let mut failed = false;
    for c in &csr.status.conditions {
        match c.type_.as_str() {
            "Approved" => approved = true,
            "Denied" => denied = true,
            "Failed" => failed = true,
            _ => {}
        }
    }
    let mut status = String::with_capacity(24);
    if denied {
        status.push_str("Denied");
    } else if approved {
        status.push_str("Approved");
    } else {
        status.push_str("Pending");
    }
    if failed {
        status.push_str(",Failed");
    }
    if csr
        .status
        .certificate
        .as_deref()
        .is_some_and(|c| !c.is_empty())
    {
        status.push_str(",Issued");
    }
    status
}

fn print_csr(csr: &CertificateSigningRequest, now_unix: i64, row: &mut Row) {
    let signer = if csr.spec.signer_name.is_empty() {
        "<none>"
    } else {
        csr.spec.signer_name.as_str()
    };
    let requested_duration = csr
        .spec
        .expiration_seconds
        .map_or_else(|| "<none>".to_owned(), |s| human_duration(i64::from(s)));
    row.push_str(&csr.metadata.name);
    row.push_str(&since(&csr.metadata.creation_timestamp, now_unix));
    row.push_str(signer);
    row.push_str(&csr.spec.username);
    row.push_str(&requested_duration);
    row.push_str(&extract_csr_status(csr));
}

/// Server-side `Table` for `certificates.k8s.io/v1` `CertificateSigningRequest`
/// (upstream `printCertificateSigningRequest` in `printers.go`).
pub fn certificate_signing_request(
    items: &[CertificateSigningRequest],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, CSR_COLUMNS, opts, print_csr)
}

// ===========================================================================
// autoscaling/v1 Scale (`/scale` subresource Table view)
// ===========================================================================

const SCALE_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Desired",
        "integer",
        "replicas is the desired number of instances for the scaled object.",
    ),
    col(
        "Available",
        "integer",
        "replicas is the actual number of observed instances of the scaled object.",
    ),
    AGE,
];

fn print_scale(s: &Scale, now_unix: i64, row: &mut Row) {
    row.push_str(&s.metadata.name);
    row.push_int(i64::from(s.spec.replicas));
    row.push_int(i64::from(s.status.replicas));
    row.push_str(&since(&s.metadata.creation_timestamp, now_unix));
}

/// Server-side `Table` for `autoscaling/v1` `Scale` (upstream
/// `pkg/printers/internalversion/printers.go:666-672`: `Name`, `Desired`,
/// `Available`, `Age`).
pub fn scale(s: &Scale, opts: &TableOptions) -> Result<Table, WireError> {
    table_for_object_with(s, SCALE_COLUMNS, opts, print_scale)
}

// ===========================================================================
// events.k8s.io/v1 Event
// ===========================================================================

fn event_v1_source(e: &EventV1) -> String {
    let first = |a: &str, b: &str| if a.is_empty() { b } else { a }.to_owned();
    let component = first(&e.deprecated_source.component, &e.reporting_controller);
    let instance = first(&e.deprecated_source.host, &e.reporting_instance);
    if instance.is_empty() {
        component
    } else {
        format!("{component}, {instance}")
    }
}

fn print_event_v1(e: &EventV1, now_unix: i64, row: &mut Row) {
    let first = if e.deprecated_first_timestamp.is_zero() {
        since_micro(&e.event_time, now_unix)
    } else {
        since(&e.deprecated_first_timestamp, now_unix)
    };
    let mut last = if e.deprecated_last_timestamp.is_zero() {
        first.clone()
    } else {
        since(&e.deprecated_last_timestamp, now_unix)
    };
    let mut count = e.deprecated_count;
    if let Some(series) = e.series.as_deref() {
        last = since_micro(&series.last_observed_time, now_unix);
        count = series.count;
    } else if count == 0 {
        count = 1;
    }
    let obj = &e.regarding;
    let kind = obj.kind.to_ascii_lowercase();
    let target = if obj.name.is_empty() {
        kind
    } else {
        format!("{kind}/{}", obj.name)
    };
    row.push_str(&last);
    row.push_str(&e.type_);
    row.push_str(&e.reason);
    row.push_str(&target);
    row.push_str(&obj.field_path);
    row.push_str(&event_v1_source(e));
    row.push_str(e.note.trim());
    row.push_str(&first);
    row.push_int(i64::from(count));
    row.push_str(&e.metadata.name);
}

/// Server-side `Table` for `events.k8s.io/v1` `Event`.
pub fn event_v1(
    items: &[EventV1],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, EVENT_COLUMNS, opts, print_event_v1)
}

// ===========================================================================
// networking.k8s.io/v1
// ===========================================================================

const INGRESS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Class",
        "string",
        "The name of the IngressClass resource that should be used for additional configuration",
    ),
    col(
        "Hosts",
        "string",
        "Hosts that incoming requests are matched against before the ingress rule",
    ),
    col(
        "Address",
        "string",
        "Address is a list containing ingress points for the load-balancer",
    ),
    col("Ports", "string", "Ports of TLS configurations that open"),
    AGE,
];

fn format_ingress_hosts(ing: &Ingress) -> String {
    let mut list: Vec<&str> = Vec::new();
    let max = 3_usize;
    let mut more = false;
    for rule in &ing.spec.rules {
        if list.len() == max {
            more = true;
        }
        if !more && !rule.host.is_empty() {
            list.push(rule.host.as_str());
        }
    }
    if list.is_empty() {
        return "*".to_owned();
    }
    let joined = list.join(",");
    if more {
        format!(
            "{joined} + {} more...",
            ing.spec.rules.len().saturating_sub(max)
        )
    } else {
        joined
    }
}

fn format_ingress_address(ing: &Ingress) -> String {
    let mut addrs: Vec<&str> = ing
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
    addrs.sort_unstable();
    addrs.dedup();
    addrs.join(",")
}

/// Server-side `Table` for `networking.k8s.io/v1` `Ingress`.
pub fn ingress(
    items: &[Ingress],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, INGRESS_COLUMNS, opts, |ing, now, row| {
        let class = ing.spec.ingress_class_name.as_deref().unwrap_or("<none>");
        let ports = if ing.spec.tls.is_empty() {
            "80"
        } else {
            "80, 443"
        };
        row.push_str(&ing.metadata.name);
        row.push_str(class);
        row.push_str(&format_ingress_hosts(ing));
        row.push_str(&format_ingress_address(ing));
        row.push_str(ports);
        row.push_str(&since(&ing.metadata.creation_timestamp, now));
    })
}

const NETWORK_POLICY_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Pod-Selector",
        "string",
        "podSelector selects the pods to which this NetworkPolicy object applies. The array of rules is applied to any pods selected by this field. An empty selector matches all pods in the policy's namespace. Multiple network policies can select the same set of pods. In this case, the ingress rules for each are combined additively. This field is optional. If it is not specified, it defaults to an empty selector.",
    ),
    AGE,
];

/// Server-side `Table` for `networking.k8s.io/v1` `NetworkPolicy`.
pub fn network_policy(
    items: &[NetworkPolicy],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, NETWORK_POLICY_COLUMNS, opts, |np, now, row| {
        row.push_str(&np.metadata.name);
        row.push_str(&format_label_selector(Some(&np.spec.pod_selector)));
        row.push_str(&since(&np.metadata.creation_timestamp, now));
    })
}

const INGRESS_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Controller",
        "string",
        "Controller that is responsible for handling this class",
    ),
    col(
        "Parameters",
        "string",
        "A reference to a resource with additional parameters",
    ),
    AGE,
];

const DEFAULT_INGRESS_CLASS_ANNOTATION: &str = "ingressclass.kubernetes.io/is-default-class";

/// Server-side `Table` for `networking.k8s.io/v1` `IngressClass`.
pub fn ingress_class(
    items: &[IngressClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, INGRESS_CLASS_COLUMNS, opts, |ic, now, row| {
        let is_default = ic
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(DEFAULT_INGRESS_CLASS_ANNOTATION))
            .is_some_and(|v| v == "true");
        let name = if is_default {
            format!("{} (default)", ic.metadata.name)
        } else {
            ic.metadata.name.clone()
        };
        let params = match ic.spec.parameters.as_deref() {
            None => "<none>".to_owned(),
            Some(p) => match p.api_group.as_deref() {
                Some(g) => format!("{}.{g}/{}", p.kind, p.name),
                None => format!("{}/{}", p.kind, p.name),
            },
        };
        row.push_str(&name);
        row.push_str(&ic.spec.controller);
        row.push_str(&params);
        row.push_str(&since(&ic.metadata.creation_timestamp, now));
    })
}

const IP_ADDRESS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "ParentRef",
        "string",
        "parentRef references the resource that an IPAddress is attached to. An IPAddress must reference a parent object.",
    ),
];

/// Server-side `Table` for `networking.k8s.io/v1` `IPAddress`.
///
/// Mirrors upstream Kubernetes v1.37.3 (`printers.go:746,3231`): two column
/// definitions (`Name`, `ParentRef`) and three row cells (`name`, `parentRef`,
/// `age`).
pub fn ip_address(
    items: &[IPAddress],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, IP_ADDRESS_COLUMNS, opts, |ip, now, row| {
        let parent = match ip.spec.parent_ref.as_deref() {
            None => "<none>".to_owned(),
            Some(p) => {
                let gr = if p.group.is_empty() {
                    p.resource.to_ascii_lowercase()
                } else {
                    format!(
                        "{}.{}",
                        p.resource.to_ascii_lowercase(),
                        p.group.to_ascii_lowercase()
                    )
                };
                if p.namespace.is_empty() {
                    format!("{gr}/{}", p.name)
                } else {
                    format!("{gr}/{}/{}", p.namespace, p.name)
                }
            }
        };
        row.push_str(&ip.metadata.name);
        row.push_str(&parent);
        row.push_str(&since(&ip.metadata.creation_timestamp, now));
    })
}

const SERVICE_CIDR_COLUMNS: &[Column] = &[
    NAME,
    col(
        "CIDRs",
        "string",
        "CIDRs defines the IP blocks in CIDR notation (e.g. \"192.168.0.0/24\" or \"2001:db8::/64\") from which to assign service cluster IPs. Max of two CIDRs is allowed, one of each IP family. This field is immutable.",
    ),
    AGE,
];

/// Server-side `Table` for `networking.k8s.io/v1` `ServiceCIDR`.
pub fn service_cidr(
    items: &[ServiceCIDR],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, SERVICE_CIDR_COLUMNS, opts, |sc, now, row| {
        row.push_str(&sc.metadata.name);
        row.push_str(&sc.spec.cidrs.join(","));
        row.push_str(&since(&sc.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// policy/v1 PodDisruptionBudget
// ===========================================================================

const PDB_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Min Available",
        "string",
        "The minimum number of pods that must be available.",
    ),
    col(
        "Max Unavailable",
        "string",
        "The maximum number of pods that may be unavailable.",
    ),
    col(
        "Allowed Disruptions",
        "integer",
        "Calculated number of pods that may be disrupted at this time.",
    ),
    AGE,
];

/// Server-side `Table` for `policy/v1` `PodDisruptionBudget`.
pub fn pod_disruption_budget(
    items: &[PodDisruptionBudget],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, PDB_COLUMNS, opts, |pdb, now, row| {
        let min_avail = pdb
            .spec
            .min_available
            .as_ref()
            .map_or_else(|| "N/A".to_owned(), ToString::to_string);
        let max_unavail = pdb
            .spec
            .max_unavailable
            .as_ref()
            .map_or_else(|| "N/A".to_owned(), ToString::to_string);
        row.push_str(&pdb.metadata.name);
        row.push_str(&min_avail);
        row.push_str(&max_unavail);
        row.push_int(i64::from(pdb.status.disruptions_allowed));
        row.push_str(&since(&pdb.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// autoscaling/v1 HorizontalPodAutoscaler
// ===========================================================================

const HPA_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Reference",
        "string",
        "scaleTargetRef points to the target resource to scale, and is used to the pods for which metrics should be collected, as well as to actually change the replica count.",
    ),
    col(
        "Targets",
        "string",
        "metrics contains the specifications for which to use to calculate the desired replica count (the maximum replica count across all metrics will be used).  The desired replica count is calculated multiplying the ratio between the target value and the current value by the current number of pods.  Ergo, metrics used must decrease as the pod count is increased, and vice-versa.  See the individual metric source types for more information about how each type of metric must respond. If not set, the default metric will be set to 80% average CPU utilization.",
    ),
    col(
        "MinPods",
        "string",
        "minReplicas is the lower limit for the number of replicas to which the autoscaler can scale down.  It defaults to 1 pod.  minReplicas is allowed to be 0 if the alpha feature gate HPAScaleToZero is enabled and at least one Object or External metric is configured.  Scaling is active as long as at least one metric value is available.",
    ),
    col(
        "MaxPods",
        "string",
        "maxReplicas is the upper limit for the number of replicas to which the autoscaler can scale up. It cannot be less that minReplicas.",
    ),
    col(
        "Replicas",
        "string",
        "currentReplicas is current number of replicas of pods managed by this autoscaler, as last seen by the autoscaler.",
    ),
    AGE,
];

const HPA_METRIC_SPECS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/metrics";
const HPA_METRIC_STATUSES_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/current-metrics";
const HPA_DEFAULT_CPU_UTILIZATION: i32 = 80;

fn json_str<'a>(v: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = v.get(k).and_then(serde_json::Value::as_str) {
            return Some(s);
        }
    }
    None
}

fn json_i64(v: &serde_json::Value, keys: &[&str]) -> Option<i64> {
    for &k in keys {
        if let Some(n) = v.get(k).and_then(serde_json::Value::as_i64) {
            return Some(n);
        }
    }
    None
}

fn format_hpa_resource_metric(
    spec_obj: &serde_json::Value,
    status_obj: Option<&serde_json::Value>,
) -> String {
    let name = spec_obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let target_obj = spec_obj.get("target");
    let current_obj = status_obj.and_then(|s| s.get("current"));
    let target_avg_val = json_str(spec_obj, &["targetAverageValue"])
        .or_else(|| target_obj.and_then(|t| json_str(t, &["averageValue"])));
    if let Some(target_val) = target_avg_val {
        let current = status_obj
            .and_then(|s| {
                json_str(s, &["currentAverageValue"])
                    .or_else(|| current_obj.and_then(|c| json_str(c, &["averageValue"])))
            })
            .unwrap_or("<unknown>");
        return format!("{name}: {current}/{target_val}");
    }
    let current = status_obj
        .and_then(|s| {
            json_i64(s, &["currentAverageUtilization"])
                .or_else(|| current_obj.and_then(|c| json_i64(c, &["averageUtilization"])))
        })
        .map_or_else(|| "<unknown>".to_owned(), |v| format!("{v}%"));
    let target = json_i64(spec_obj, &["targetAverageUtilization"])
        .or_else(|| target_obj.and_then(|t| json_i64(t, &["averageUtilization"])))
        .map_or_else(|| "<auto>".to_owned(), |v| format!("{v}%"));
    format!("{name}: {current}/{target}")
}

fn format_hpa_annotation_metric(
    spec: &serde_json::Value,
    status: Option<&serde_json::Value>,
) -> String {
    match spec.get("type").and_then(serde_json::Value::as_str) {
        Some("External") => {
            let Some(ext) = spec.get("external") else {
                return "<unknown type>".to_owned();
            };
            let st_ext = status.and_then(|s| s.get("external"));
            let target_avg = json_str(ext, &["targetAverageValue"]).or_else(|| {
                ext.get("target")
                    .and_then(|t| json_str(t, &["averageValue"]))
            });
            if let Some(target_val) = target_avg {
                let current = st_ext
                    .and_then(|s| {
                        json_str(s, &["currentAverageValue"]).or_else(|| {
                            s.get("current")
                                .and_then(|c| json_str(c, &["averageValue"]))
                        })
                    })
                    .unwrap_or("<unknown>");
                format!("{current}/{target_val} (avg)")
            } else {
                let target_val = json_str(ext, &["targetValue"])
                    .or_else(|| ext.get("target").and_then(|t| json_str(t, &["value"])))
                    .unwrap_or("0");
                let current = st_ext
                    .and_then(|s| {
                        json_str(s, &["currentValue"])
                            .or_else(|| s.get("current").and_then(|c| json_str(c, &["value"])))
                    })
                    .unwrap_or("<unknown>");
                format!("{current}/{target_val}")
            }
        }
        Some("Pods") => {
            let Some(pods) = spec.get("pods") else {
                return "<unknown type>".to_owned();
            };
            let st_pods = status.and_then(|s| s.get("pods"));
            let target_val = json_str(pods, &["targetAverageValue"])
                .or_else(|| {
                    pods.get("target")
                        .and_then(|t| json_str(t, &["averageValue"]))
                })
                .unwrap_or("0");
            let current = st_pods
                .and_then(|s| {
                    json_str(s, &["currentAverageValue"]).or_else(|| {
                        s.get("current")
                            .and_then(|c| json_str(c, &["averageValue"]))
                    })
                })
                .unwrap_or("<unknown>");
            format!("{current}/{target_val}")
        }
        Some("Object") => {
            let Some(obj) = spec.get("object") else {
                return "<unknown type>".to_owned();
            };
            let st_obj = status.and_then(|s| s.get("object"));
            let target_avg = json_str(obj, &["averageValue"]).or_else(|| {
                obj.get("target")
                    .and_then(|t| json_str(t, &["averageValue"]))
            });
            if let Some(target_val) = target_avg {
                let current = st_obj
                    .and_then(|s| {
                        json_str(s, &["averageValue"]).or_else(|| {
                            s.get("current")
                                .and_then(|c| json_str(c, &["averageValue"]))
                        })
                    })
                    .unwrap_or("<unknown>");
                format!("{current}/{target_val} (avg)")
            } else {
                let target_val = json_str(obj, &["targetValue"])
                    .or_else(|| obj.get("target").and_then(|t| json_str(t, &["value"])))
                    .unwrap_or("0");
                let current = st_obj
                    .and_then(|s| {
                        json_str(s, &["currentValue"])
                            .or_else(|| s.get("current").and_then(|c| json_str(c, &["value"])))
                    })
                    .unwrap_or("<unknown>");
                format!("{current}/{target_val}")
            }
        }
        Some("Resource") => match spec.get("resource") {
            Some(r) => format_hpa_resource_metric(r, status.and_then(|s| s.get("resource"))),
            None => "<unknown type>".to_owned(),
        },
        Some("ContainerResource") => match spec.get("containerResource") {
            Some(r) => {
                format_hpa_resource_metric(r, status.and_then(|s| s.get("containerResource")))
            }
            None => "<unknown type>".to_owned(),
        },
        _ => "<unknown type>".to_owned(),
    }
}

/// Formats `Targets` mirroring upstream `autoscaling/v1` conversion
/// (`conversion.go:383-443`) + `formatHPAMetrics` (`printers.go:2543-2642`):
/// round-trip metric annotations (`autoscaling.alpha.kubernetes.io/metrics` &
/// `current-metrics`) are parsed first, followed by
/// `targetCPUUtilizationPercentage`, and when no metrics are specified at all
/// the implicit default 80% CPU utilization target applies.
fn format_hpa_targets(hpa: &HorizontalPodAutoscaler) -> String {
    let ann = hpa.metadata.annotations.as_ref();
    let other_specs: Vec<serde_json::Value> = ann
        .and_then(|a| a.get(HPA_METRIC_SPECS_ANNOTATION))
        .and_then(|raw| serde_json::from_str::<Vec<serde_json::Value>>(raw).ok())
        .unwrap_or_default();
    let ann_statuses: Option<Vec<serde_json::Value>> = ann
        .and_then(|a| a.get(HPA_METRIC_STATUSES_ANNOTATION))
        .and_then(|raw| serde_json::from_str::<Vec<serde_json::Value>>(raw).ok());

    let cpu_target = hpa.spec.target_cpu_utilization_percentage.or_else(|| {
        other_specs
            .is_empty()
            .then_some(HPA_DEFAULT_CPU_UTILIZATION)
    });

    let mut entries: Vec<String> =
        Vec::with_capacity(other_specs.len() + usize::from(cpu_target.is_some()));
    for (i, spec) in other_specs.iter().enumerate() {
        let st = ann_statuses.as_deref().and_then(|v| v.get(i));
        entries.push(format_hpa_annotation_metric(spec, st));
    }
    if let Some(target) = cpu_target {
        let idx = other_specs.len();
        let current = if let Some(statuses) = ann_statuses.as_deref() {
            statuses
                .get(idx)
                .and_then(|s| s.get("resource"))
                .and_then(|r| {
                    json_i64(r, &["currentAverageUtilization"]).or_else(|| {
                        r.get("current")
                            .and_then(|c| json_i64(c, &["averageUtilization"]))
                    })
                })
                .map_or_else(|| "<unknown>".to_owned(), |v| format!("{v}%"))
        } else {
            hpa.status
                .current_cpu_utilization_percentage
                .map_or_else(|| "<unknown>".to_owned(), |v| format!("{v}%"))
        };
        entries.push(format!("cpu: {current}/{target}%"));
    }

    if entries.is_empty() {
        return "<none>".to_owned();
    }
    const MAX: usize = 2;
    if entries.len() > MAX {
        let extra = entries.len() - MAX;
        let head = entries.get(..MAX).unwrap_or(&entries).join(", ");
        format!("{head} + {extra} more...")
    } else {
        entries.join(", ")
    }
}

/// Server-side `Table` for `autoscaling/v1` `HorizontalPodAutoscaler`.
pub fn horizontal_pod_autoscaler(
    items: &[HorizontalPodAutoscaler],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, HPA_COLUMNS, opts, |hpa, now, row| {
        let reference = format!(
            "{}/{}",
            hpa.spec.scale_target_ref.kind, hpa.spec.scale_target_ref.name
        );
        let targets = format_hpa_targets(hpa);
        let min_pods = hpa
            .spec
            .min_replicas
            .map_or_else(|| "<unset>".to_owned(), |n| n.to_string());
        row.push_str(&hpa.metadata.name);
        row.push_str(&reference);
        row.push_str(&targets);
        row.push_str(&min_pods);
        row.push_int(i64::from(hpa.spec.max_replicas));
        row.push_int(i64::from(hpa.status.current_replicas));
        row.push_str(&since(&hpa.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// autoscaling/v2 HorizontalPodAutoscaler
// ===========================================================================

fn quantity_text(q: Option<&rk_api_meta::Quantity>) -> &str {
    // `(*resource.Quantity)(nil).String()`.
    q.map_or("<nil>", rk_api_meta::Quantity::as_str)
}

/// `formatHPAMetrics` (`printers.go:2543`): each target is paired with the
/// current metric at the same index of the ORIGINAL slices.
fn format_hpa_v2_targets(
    specs: &[autoscaling_v2::MetricSpec],
    statuses: &[autoscaling_v2::MetricStatus],
) -> String {
    const UNKNOWN: &str = "<unknown>";
    const MAX: usize = 2;
    if specs.is_empty() {
        return "<none>".to_owned();
    }
    let percent =
        |v: Option<i32>, missing: &str| v.map_or_else(|| missing.to_owned(), |v| format!("{v}%"));
    let mut list: Vec<String> = Vec::with_capacity(specs.len().min(MAX));
    for (i, spec) in specs.iter().enumerate().take(MAX) {
        let status = statuses.get(i);
        let entry = match spec.type_.as_str() {
            "External" => spec.external.as_deref().map(|src| {
                let cur = status
                    .and_then(|s| s.external.as_deref())
                    .map(|s| &s.current);
                match src.target.average_value.as_ref() {
                    Some(avg) => {
                        let current = cur
                            .and_then(|c| c.average_value.as_ref())
                            .map_or(UNKNOWN, rk_api_meta::Quantity::as_str);
                        format!("{current}/{} (avg)", avg.as_str())
                    }
                    None => format!(
                        "{}/{}",
                        cur.map_or(UNKNOWN, |c| quantity_text(c.value.as_ref())),
                        quantity_text(src.target.value.as_ref())
                    ),
                }
            }),
            "Pods" => spec.pods.as_deref().map(|src| {
                let cur = status.and_then(|s| s.pods.as_deref()).map(|s| &s.current);
                format!(
                    "{}/{}",
                    cur.map_or(UNKNOWN, |c| quantity_text(c.average_value.as_ref())),
                    quantity_text(src.target.average_value.as_ref())
                )
            }),
            "Object" => spec.object.as_deref().map(|src| {
                let cur = status.and_then(|s| s.object.as_deref()).map(|s| &s.current);
                match src.target.average_value.as_ref() {
                    Some(avg) => {
                        let current = cur
                            .and_then(|c| c.average_value.as_ref())
                            .map_or(UNKNOWN, rk_api_meta::Quantity::as_str);
                        format!("{current}/{} (avg)", avg.as_str())
                    }
                    None => format!(
                        "{}/{}",
                        cur.map_or(UNKNOWN, |c| quantity_text(c.value.as_ref())),
                        quantity_text(src.target.value.as_ref())
                    ),
                }
            }),
            "Resource" | "ContainerResource" => {
                let (src, cur) = if spec.type_ == "Resource" {
                    (
                        spec.resource.as_deref().map(|r| (&r.name, &r.target)),
                        status
                            .and_then(|s| s.resource.as_deref())
                            .map(|s| &s.current),
                    )
                } else {
                    (
                        spec.container_resource
                            .as_deref()
                            .map(|r| (&r.name, &r.target)),
                        status
                            .and_then(|s| s.container_resource.as_deref())
                            .map(|s| &s.current),
                    )
                };
                src.map(|(name, target)| match target.average_value.as_ref() {
                    Some(avg) => format!(
                        "{name}: {}/{}",
                        cur.map_or(UNKNOWN, |c| quantity_text(c.average_value.as_ref())),
                        avg.as_str()
                    ),
                    None => format!(
                        "{name}: {}/{}",
                        percent(cur.and_then(|c| c.average_utilization), UNKNOWN),
                        percent(target.average_utilization, "<auto>")
                    ),
                })
            }
            _ => None,
        };
        list.push(entry.unwrap_or_else(|| "<unknown type>".to_owned()));
    }
    let ret = list.join(", ");
    if specs.len() > MAX {
        format!("{ret} + {} more...", specs.len() - MAX)
    } else {
        ret
    }
}

/// Server-side `Table` for `autoscaling/v2` `HorizontalPodAutoscaler`
/// (`printHorizontalPodAutoscaler`; the columns are the same for every
/// served version).
pub fn horizontal_pod_autoscaler_v2(
    items: &[autoscaling_v2::HorizontalPodAutoscaler],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, HPA_COLUMNS, opts, |hpa, now, row| {
        let reference = format!(
            "{}/{}",
            hpa.spec.scale_target_ref.kind, hpa.spec.scale_target_ref.name
        );
        let targets = format_hpa_v2_targets(
            &hpa.spec.metrics,
            hpa.status.current_metrics.as_deref().unwrap_or(&[]),
        );
        let min_pods = hpa
            .spec
            .min_replicas
            .map_or_else(|| "<unset>".to_owned(), |n| n.to_string());
        row.push_str(&hpa.metadata.name);
        row.push_str(&reference);
        row.push_str(&targets);
        row.push_str(&min_pods);
        row.push_int(i64::from(hpa.spec.max_replicas));
        row.push_int(i64::from(hpa.status.current_replicas));
        row.push_str(&since(&hpa.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// batch/v1 Job, CronJob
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
const JOB_SELECTOR: Column = wide(
    "Selector",
    "string",
    "selector is a label query over pods that should match the pod count. Normally, the system sets this field for you. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
);

const JOB_COLUMNS: &[Column] = &[
    NAME,
    col("Status", "string", "Status of the job."),
    col(
        "Completions",
        "string",
        "The number of pods which reached phase Succeeded. The value increases monotonically for a given spec. However, it may decrease in reaction to scale down of elastic indexed jobs.",
    ),
    col("Duration", "string", "Time required to complete the job."),
    AGE,
    CONTAINERS,
    IMAGES,
    JOB_SELECTOR,
];

const CRON_JOB_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Schedule",
        "string",
        "schedule is the schedule in Cron format, see https://en.wikipedia.org/wiki/Cron.",
    ),
    col(
        "Timezone",
        "string",
        "timeZone is the time zone name for the given schedule, see https://en.wikipedia.org/wiki/List_of_tz_database_time_zones. If not specified, this will default to the time zone of the kube-controller-manager process. The set of valid time zone names and the time zone offset is loaded from the system-wide time zone database by the API server during CronJob validation and the controller manager during execution. If no system-wide time zone database can be found a bundled version of the database is used instead. If the time zone name becomes invalid during the lifetime of a CronJob or due to a change in host configuration, the controller will stop creating new new Jobs and will create a system event with the reason UnknownTimeZone. More information can be found in https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/#time-zones",
    ),
    col(
        "Suspend",
        "boolean",
        "suspend is a flag that tells the controller to suspend subsequent executions, it does not apply to already started executions.  Defaults to false.",
    ),
    col(
        "Active",
        "integer",
        "A list of pointers to currently running jobs.",
    ),
    col(
        "Last Schedule",
        "string",
        "Information when was the last time the job was successfully scheduled.",
    ),
    AGE,
    CONTAINERS,
    IMAGES,
    JOB_SELECTOR,
];

/// `layoutContainerCells` + `metav1.FormatLabelSelector` of a job spec.
fn push_job_template_cells(spec: &rk_api_batch::JobSpec, row: &mut Row) {
    let containers = spec.template.spec.containers.as_deref().unwrap_or_default();
    let names: Vec<&str> = containers.iter().map(|c| c.name.as_str()).collect();
    let images: Vec<&str> = containers.iter().map(|c| c.image.as_str()).collect();
    row.push_str(&names.join(","));
    row.push_str(&images.join(","));
    row.push_str(&format_label_selector(spec.selector.as_deref()));
}

/// `hasJobCondition`: the first condition of that type decides.
fn has_job_condition(job: &rk_api_batch::Job, type_: &str) -> bool {
    job.status
        .conditions
        .iter()
        .find(|c| c.type_ == type_)
        .is_some_and(|c| c.status == "True")
}

/// Server-side `Table` for `batch/v1` `Job` (`printJob`).
pub fn job(
    items: &[rk_api_batch::Job],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, JOB_COLUMNS, opts, |job, now, row| {
        let succeeded = job.status.succeeded;
        let completions = match job.spec.completions {
            Some(c) => format!("{succeeded}/{c}"),
            None => match job.spec.parallelism.unwrap_or(0) {
                p if p > 1 => format!("{succeeded}/1 of {p}"),
                _ => format!("{succeeded}/1"),
            },
        };
        let duration = match (job.status.start_time, job.status.completion_time) {
            (None, _) => String::new(),
            (Some(start), None) => since(&start, now),
            (Some(start), Some(done)) => human_duration(done.unix_seconds() - start.unix_seconds()),
        };
        let status = if has_job_condition(job, "Complete") {
            "Complete"
        } else if has_job_condition(job, "Failed") {
            "Failed"
        } else if job.metadata.deletion_timestamp.is_some() {
            "Terminating"
        } else if has_job_condition(job, "Suspended") {
            "Suspended"
        } else if has_job_condition(job, "FailureTarget") {
            "FailureTarget"
        } else if has_job_condition(job, "SuccessCriteriaMet") {
            "SuccessCriteriaMet"
        } else {
            "Running"
        };
        row.push_str(&job.metadata.name);
        row.push_str(status);
        row.push_str(&completions);
        row.push_str(&duration);
        row.push_str(&since(&job.metadata.creation_timestamp, now));
        push_job_template_cells(&job.spec, row);
    })
}

/// Server-side `Table` for `batch/v1` `CronJob` (`printCronJob`).
pub fn cron_job(
    items: &[rk_api_batch::CronJob],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, CRON_JOB_COLUMNS, opts, |cj, now, row| {
        let last_schedule = cj
            .status
            .last_schedule_time
            .map_or_else(|| "<none>".to_owned(), |t| since(&t, now));
        // `printBoolPtr`.
        let suspend = match cj.spec.suspend {
            Some(true) => "True",
            Some(false) => "False",
            None => "<unset>",
        };
        row.push_str(&cj.metadata.name);
        row.push_str(&cj.spec.schedule);
        row.push_str(cj.spec.time_zone.as_deref().unwrap_or("<none>"));
        row.push_str(suspend);
        row.push_int(i64::try_from(cj.status.active.len()).unwrap_or(i64::MAX));
        row.push_str(&last_schedule);
        row.push_str(&since(&cj.metadata.creation_timestamp, now));
        push_job_template_cells(&cj.spec.job_template.spec, row);
    })
}

// ===========================================================================
// scheduling.k8s.io/v1 PriorityClass
// ===========================================================================

const PRIORITY_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Value",
        "integer",
        "value represents the integer value of this priority class. This is the actual priority that pods receive when they have the name of this class in their pod spec.",
    ),
    col(
        "Global-Default",
        "boolean",
        "globalDefault specifies whether this PriorityClass should be considered as the default priority for pods that do not have any priority class. Only one PriorityClass can be marked as `globalDefault`. However, if more than one PriorityClasses exists with their `globalDefault` field set to true, the smallest value of such global default PriorityClasses will be used as the default priority.",
    ),
    AGE,
    col(
        "PreemptionPolicy",
        "string",
        "preemptionPolicy is the Policy for preempting pods with lower priority. One of Never, PreemptLowerPriority. Defaults to PreemptLowerPriority if unset.",
    ),
];

/// Server-side `Table` for `scheduling.k8s.io/v1` `PriorityClass`.
pub fn priority_class(
    items: &[PriorityClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, PRIORITY_CLASS_COLUMNS, opts, |pc, now, row| {
        row.push_str(&pc.metadata.name);
        row.push_int(i64::from(pc.value));
        row.push_bool(pc.global_default);
        row.push_str(&since(&pc.metadata.creation_timestamp, now));
        row.push_str(pc.preemption_policy.as_deref().unwrap_or(""));
    })
}

// ===========================================================================
// flowcontrol.apiserver.k8s.io/v1 FlowSchema / PriorityLevelConfiguration
// ===========================================================================

const FLOW_SCHEMA_COLUMNS: &[Column] = &[
    NAME,
    col(
        "PriorityLevel",
        "string",
        "name is the name of the priority level configuration being referenced Required.",
    ),
    col(
        "MatchingPrecedence",
        "string",
        "matchingPrecedence is used to choose among the FlowSchemas that match a given request. The chosen FlowSchema is among those with the numerically lowest (which we take to be logically highest) MatchingPrecedence.  Each MatchingPrecedence value must be ranged in [1,10000]. Note that if the precedence is not specified, it will be set to 1000 as default.",
    ),
    col(
        "DistinguisherMethod",
        "string",
        "distinguisherMethod defines how to compute the flow distinguisher for requests that match this schema. `nil` specifies that the distinguisher is disabled and thus will always be the empty string.",
    ),
    AGE,
    col(
        "MissingPL",
        "string",
        "references a broken or non-existent PriorityLevelConfiguration",
    ),
];

/// Server-side `Table` for `flowcontrol.apiserver.k8s.io/v1` `FlowSchema`
/// (upstream `printFlowSchema`: `<none>` without a distinguisher, the
/// `Dangling` condition status, `?` before the config controller set it).
pub fn flow_schema(
    items: &[FlowSchema],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, FLOW_SCHEMA_COLUMNS, opts, |fs, now, row| {
        row.push_str(&fs.metadata.name);
        row.push_str(&fs.spec.priority_level_configuration.name);
        row.push_int(i64::from(fs.spec.matching_precedence));
        row.push_str(
            fs.spec
                .distinguisher_method
                .as_deref()
                .map_or("<none>", |d| d.type_.as_str()),
        );
        row.push_str(&since(&fs.metadata.creation_timestamp, now));
        row.push_str(
            fs.status
                .conditions
                .iter()
                .find(|c| c.type_ == "Dangling")
                .map_or("?", |c| c.status.as_str()),
        );
    })
}

const PRIORITY_LEVEL_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Type",
        "string",
        "type indicates whether this priority level is subject to limitation on request execution.  A value of `\"Exempt\"` means that requests of this priority level are not subject to a limit (and thus are never queued) and do not detract from the capacity made available to other priority levels.  A value of `\"Limited\"` means that (a) requests of this priority level _are_ subject to limits and (b) some of the server's limited capacity is made available exclusively to this priority level. Required.",
    ),
    col(
        "NominalConcurrencyShares",
        "string",
        "nominalConcurrencyShares (NCS) contributes to the computation of the NominalConcurrencyLimit (NominalCL) of this level. This is the number of execution seats available at this priority level. This is used both for requests dispatched from this priority level as well as requests dispatched from other priority levels borrowing seats from this level. The server's concurrency limit (ServerCL) is divided among the Limited priority levels in proportion to their NCS values:\n\nNominalCL(i)  = ceil( ServerCL * NCS(i) / sum_ncs ) sum_ncs = sum[priority level k] NCS(k)\n\nBigger numbers mean a larger nominal concurrency limit, at the expense of every other priority level.\n\nIf not specified, this field defaults to a value of 30.\n\nSetting this field to zero supports the construction of a \"jail\" for this priority level that is used to hold some request(s)",
    ),
    col(
        "Queues",
        "string",
        "queues is the number of queues for this priority level. The queues exist independently at each apiserver. The value must be positive.  Setting it to 1 effectively precludes shufflesharding and thus makes the distinguisher method of associated flow schemas irrelevant.  This field has a default value of 64.",
    ),
    col(
        "HandSize",
        "string",
        "handSize is a small positive number that configures the shuffle sharding of requests into queues.  When enqueuing a request at this priority level the request's flow identifier (a string pair) is hashed and the hash value is used to shuffle the list of queues and deal a hand of the size specified here.  The request is put into one of the shortest queues in that hand. `handSize` must be no larger than `queues`, and should be significantly smaller (so that a few heavy flows do not saturate most of the queues).  See the user-facing documentation for more extensive guidance on setting this field.  This field has a default value of 8.",
    ),
    col(
        "QueueLengthLimit",
        "string",
        "queueLengthLimit is the maximum number of requests allowed to be waiting in a given queue of this priority level at a time; excess requests are rejected.  This value must be positive.  If not specified, it will be defaulted to 50.",
    ),
    AGE,
];

/// Server-side `Table` for `flowcontrol.apiserver.k8s.io/v1`
/// `PriorityLevelConfiguration` (upstream `printPriorityLevelConfiguration`:
/// `<none>` for every limited / queuing cell the spec does not carry).
pub fn priority_level_configuration(
    items: &[PriorityLevelConfiguration],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, PRIORITY_LEVEL_COLUMNS, opts, |pl, now, row| {
        row.push_str(&pl.metadata.name);
        row.push_str(&pl.spec.type_);
        let limited = pl.spec.limited.as_deref();
        match limited {
            Some(l) => row.push_int(i64::from(l.nominal_concurrency_shares.unwrap_or(0))),
            None => row.push_str("<none>"),
        }
        match limited.and_then(|l| l.limit_response.queuing.as_deref()) {
            Some(q) => {
                row.push_int(i64::from(q.queues));
                row.push_int(i64::from(q.hand_size));
                row.push_int(i64::from(q.queue_length_limit));
            }
            None => {
                for _ in 0..3 {
                    row.push_str("<none>");
                }
            }
        }
        row.push_str(&since(&pl.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// certificates.k8s.io/v1 ClusterTrustBundle & PodCertificateRequest
// ===========================================================================

const CLUSTER_TRUST_BUNDLE_COLUMNS: &[Column] = &[
    NAME,
    col(
        "SignerName",
        "string",
        "signerName indicates the associated signer, if any.\n\nIn order to create or update a ClusterTrustBundle that sets signerName, you must have the following cluster-scoped permission: group=certificates.k8s.io resource=signers resourceName=<the signer name> verb=attest.\n\nIf signerName is not empty, then the ClusterTrustBundle object must be named with the signer name as a prefix (translating slashes to colons). For example, for the signer name `example.com/foo`, valid ClusterTrustBundle object names include `example.com:foo:abc` and `example.com:foo:v1`.\n\nIf signerName is empty, then the ClusterTrustBundle object's name must not have such a prefix.\n\nList/watch requests for ClusterTrustBundles can filter on this field using a `spec.signerName=NAME` field selector.",
    ),
    AGE,
];

/// Server-side `Table` for `certificates.k8s.io/v1` `ClusterTrustBundle`.
pub fn cluster_trust_bundle(
    items: &[ClusterTrustBundle],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        CLUSTER_TRUST_BUNDLE_COLUMNS,
        opts,
        |ctb, now, row| {
            row.push_str(&ctb.metadata.name);
            let signer = if ctb.spec.signer_name.is_empty() {
                "<none>"
            } else {
                ctb.spec.signer_name.as_str()
            };
            row.push_str(signer);
            row.push_str(&since(&ctb.metadata.creation_timestamp, now));
        },
    )
}

const POD_CERTIFICATE_REQUEST_COLUMNS: &[Column] = &[
    NAME,
    col(
        "SignerName",
        "string",
        "signerName indicates the requested signer.\n\nAll signer names beginning with `kubernetes.io` are reserved for use by the Kubernetes project.  There is currently one well-known signer documented by the Kubernetes project, `kubernetes.io/kube-apiserver-client-pod`, which will issue client certificates understood by kube-apiserver.  It is currently unimplemented.",
    ),
    col(
        "PodName",
        "string",
        "podName is the name of the pod into which the certificate will be mounted.",
    ),
    col(
        "NodeName",
        "string",
        "nodeName is the name of the node the pod is assigned to.",
    ),
    AGE,
];

/// Server-side `Table` for `certificates.k8s.io/v1` `PodCertificateRequest`.
pub fn pod_certificate_request(
    items: &[PodCertificateRequest],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        POD_CERTIFICATE_REQUEST_COLUMNS,
        opts,
        |pcr, now, row| {
            row.push_str(&pcr.metadata.name);
            row.push_str(&pcr.spec.signer_name);
            row.push_str(&pcr.spec.pod_name);
            row.push_str(&pcr.spec.node_name);
            row.push_str(&since(&pcr.metadata.creation_timestamp, now));
        },
    )
}

// ===========================================================================
// apiregistration.k8s.io/v1 APIService (kube-aggregator `apiservice/etcd`)
// ===========================================================================

const API_SERVICE_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Service",
        "string",
        "The reference to the service that hosts this API endpoint.",
    ),
    col("Available", "string", "Whether this service is available."),
    AGE,
];

/// Server-side `Table` for `apiregistration.k8s.io/v1` `APIService`
/// (upstream `kube-aggregator` `printAPIService`: `Local` or
/// `<namespace>/<name>`, the `Available` condition with its reason when not
/// `True`, `Unknown` without one).
pub fn api_service(
    items: &[APIService],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, API_SERVICE_COLUMNS, opts, |a, now, row| {
        row.push_str(&a.metadata.name);
        match &a.spec.service {
            Some(s) => row.push_str(&format!("{}/{}", s.namespace, s.name)),
            None => row.push_str("Local"),
        }
        let available = a.status.conditions.iter().find(|c| c.type_ == "Available");
        match available {
            Some(c) if c.status == "True" => row.push_str("True"),
            Some(c) => row.push_str(&format!("{} ({})", c.status, c.reason)),
            None => row.push_str("Unknown"),
        }
        row.push_str(&since(&a.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// storage.k8s.io/v1
// ===========================================================================

const STORAGE_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Provisioner",
        "string",
        "provisioner indicates the type of the provisioner.",
    ),
    col(
        "ReclaimPolicy",
        "string",
        "reclaimPolicy controls the reclaimPolicy for dynamically provisioned PersistentVolumes of this storage class. Defaults to Delete.",
    ),
    col(
        "VolumeBindingMode",
        "string",
        "volumeBindingMode indicates how PersistentVolumeClaims should be provisioned and bound.  When unset, VolumeBindingImmediate is used. This field is only honored by servers that enable the VolumeScheduling feature.",
    ),
    col(
        "AllowVolumeExpansion",
        "string",
        "allowVolumeExpansion shows whether the storage class allow volume expand.",
    ),
    AGE,
];

/// `storageutil.IsDefaultAnnotation`.
fn is_default_storage_class(sc: &StorageClass) -> bool {
    let annotation = |k: &str| {
        sc.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(k))
            .is_some_and(|v| v == "true")
    };
    annotation("storageclass.kubernetes.io/is-default-class")
        || annotation("storageclass.beta.kubernetes.io/is-default-class")
}

/// `getEffectiveDefaultStorageClass`: of the classes carrying the default
/// annotation, the most recently created one (ties: the smallest name).
fn effective_default_storage_class(items: &[StorageClass]) -> Option<&str> {
    let mut best: Option<&StorageClass> = None;
    for sc in items.iter().filter(|sc| is_default_storage_class(sc)) {
        let newer = best.is_none_or(|b| {
            let (t, bt) = (
                sc.metadata.creation_timestamp.unix_seconds(),
                b.metadata.creation_timestamp.unix_seconds(),
            );
            t > bt || (t == bt && sc.metadata.name < b.metadata.name)
        });
        if newer {
            best = Some(sc);
        }
    }
    best.map(|sc| sc.metadata.name.as_str())
}

/// Server-side `Table` for `storage.k8s.io/v1` `StorageClass` (upstream
/// `printStorageClass` / `printStorageClassList`: only a LIST marks the
/// effective default class with ` (default)`).
pub fn storage_class(
    items: &[StorageClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    let default = match list {
        Some(_) => effective_default_storage_class(items),
        None => None,
    };
    dispatch(items, list, STORAGE_CLASS_COLUMNS, opts, |sc, now, row| {
        if default == Some(sc.metadata.name.as_str()) {
            row.push_str(&format!("{} (default)", sc.metadata.name));
        } else {
            row.push_str(&sc.metadata.name);
        }
        row.push_str(&sc.provisioner);
        row.push_str(sc.reclaim_policy.as_deref().unwrap_or("Delete"));
        row.push_str(sc.volume_binding_mode.as_deref().unwrap_or("Immediate"));
        row.push_bool(sc.allow_volume_expansion.unwrap_or(false));
        row.push_str(&since(&sc.metadata.creation_timestamp, now));
    })
}

const CSI_DRIVER_COLUMNS: &[Column] = &[
    NAME,
    col(
        "AttachRequired",
        "boolean",
        "attachRequired indicates this CSI volume driver requires an attach operation (because it implements the CSI ControllerPublishVolume() method), and that the Kubernetes attach detach controller should call the attach volume interface which checks the volumeattachment status and waits until the volume is attached before proceeding to mounting. The CSI external-attacher coordinates with CSI volume driver and updates the volumeattachment status when the attach operation is complete. If the value is specified to false, the attach operation will be skipped. Otherwise the attach operation will be called.\n\nThis field is immutable.",
    ),
    col(
        "PodInfoOnMount",
        "boolean",
        "podInfoOnMount indicates this CSI volume driver requires additional pod information (like podName, podUID, etc.) during mount operations, if set to true. If set to false, pod information will not be passed on mount. Default is false.\n\nThe CSI driver specifies podInfoOnMount as part of driver deployment. If true, Kubelet will pass pod information as VolumeContext in the CSI NodePublishVolume() calls. The CSI driver is responsible for parsing and validating the information passed in as VolumeContext.\n\nThe following VolumeContext will be passed if podInfoOnMount is set to true. This list might grow, but the prefix will be used. \"csi.storage.k8s.io/pod.name\": pod.Name \"csi.storage.k8s.io/pod.namespace\": pod.Namespace \"csi.storage.k8s.io/pod.uid\": string(pod.UID) \"csi.storage.k8s.io/ephemeral\": \"true\" if the volume is an ephemeral inline volume\n                                defined by a CSIVolumeSource, otherwise \"false\"\n\n\"csi.storage.k8s.io/ephemeral\" is a new feature in Kubernetes 1.16. It is only required for drivers which support both the \"Persistent\" and \"Ephemeral\" VolumeLifecycleMode. Other drivers can leave pod info disabled and/or ignore this field. As Kubernetes 1.15 doesn't support this field, drivers can only support one mode when deployed on such a cluster and the deployment determines which mode that is, for example via a command line parameter of the driver.\n\nThis field was immutable in Kubernetes < 1.29 and now is mutable.",
    ),
    col(
        "StorageCapacity",
        "boolean",
        "storageCapacity indicates that the CSI volume driver wants pod scheduling to consider the storage capacity that the driver deployment will report by creating CSIStorageCapacity objects with capacity information, if set to true.\n\nThe check can be enabled immediately when deploying a driver. In that case, provisioning new volumes with late binding will pause until the driver deployment has published some suitable CSIStorageCapacity object.\n\nAlternatively, the driver can be deployed with the field unset or false and it can be flipped later when storage capacity information has been published.\n\nThis field was immutable in Kubernetes <= 1.22 and now is mutable.",
    ),
    col(
        "TokenRequests",
        "string",
        "tokenRequests indicates the CSI driver needs pods' service account tokens it is mounting volume for to do necessary authentication. Kubelet will pass the tokens in VolumeContext in the CSI NodePublishVolume calls. The CSI driver should parse and validate the following VolumeContext: \"csi.storage.k8s.io/serviceAccount.tokens\": {\n  \"<audience>\": {\n    \"token\": <token>,\n    \"expirationTimestamp\": <expiration timestamp in RFC3339>,\n  },\n  ...\n}\n\nNote: Audience in each TokenRequest should be different and at most one token is empty string. To receive a new token after expiry, RequiresRepublish can be used to trigger NodePublishVolume periodically.",
    ),
    col(
        "RequiresRepublish",
        "boolean",
        "requiresRepublish indicates the CSI driver wants `NodePublishVolume` being periodically called to reflect any possible change in the mounted volume. This field defaults to false.\n\nNote: After a successful initial NodePublishVolume call, subsequent calls to NodePublishVolume should only update the contents of the volume. New mount points will not be seen by a running container.",
    ),
    col(
        "Modes",
        "string",
        "volumeLifecycleModes defines what kind of volumes this CSI volume driver supports. The default if the list is empty is \"Persistent\", which is the usage defined by the CSI specification and implemented in Kubernetes via the usual PV/PVC mechanism.\n\nThe other mode is \"Ephemeral\". In this mode, volumes are defined inline inside the pod spec with CSIVolumeSource and their lifecycle is tied to the lifecycle of that pod. A driver has to be aware of this because it is only going to get a NodePublishVolume call for such a volume.\n\nFor more information about implementing this mode, see https://kubernetes-csi.github.io/docs/ephemeral-local-volumes.html A driver can support one or more of these modes and more modes may be added in the future.\n\nThis field is beta. This field is immutable.",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `CSIDriver` (upstream
/// `printCSIDriver`).
pub fn csi_driver(
    items: &[CSIDriver],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, CSI_DRIVER_COLUMNS, opts, |d, now, row| {
        let spec = &d.spec;
        row.push_str(&d.metadata.name);
        row.push_bool(spec.attach_required.unwrap_or(true));
        row.push_bool(spec.pod_info_on_mount.unwrap_or(false));
        row.push_bool(spec.storage_capacity.unwrap_or(false));
        if spec.token_requests.is_empty() {
            row.push_str("<unset>");
        } else {
            let audiences: Vec<&str> = spec
                .token_requests
                .iter()
                .map(|t| t.audience.as_str())
                .collect();
            row.push_str(&audiences.join(","));
        }
        row.push_bool(spec.requires_republish.unwrap_or(false));
        if spec.volume_lifecycle_modes.is_empty() {
            row.push_str("<none>");
        } else {
            row.push_str(&spec.volume_lifecycle_modes.join(","));
        }
        row.push_str(&since(&d.metadata.creation_timestamp, now));
    })
}

const CSI_NODE_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Drivers",
        "integer",
        "Drivers indicates the number of CSI drivers registered on the node",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `CSINode` (upstream
/// `printCSINode`).
pub fn csi_node(
    items: &[CSINode],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, CSI_NODE_COLUMNS, opts, |n, now, row| {
        let drivers = n.spec.drivers.as_deref().map_or(0, <[_]>::len);
        row.push_str(&n.metadata.name);
        row.push_int(i64::try_from(drivers).unwrap_or(i64::MAX));
        row.push_str(&since(&n.metadata.creation_timestamp, now));
    })
}

const VOLUME_ATTACHMENT_COLUMNS: &[Column] = &[
    NAME,
    Column {
        name: "Attacher",
        type_: "string",
        format: "name",
        description: "attacher indicates the name of the volume driver that MUST handle this request. This is the name returned by GetPluginName().",
        priority: 0,
    },
    col(
        "PV",
        "string",
        "persistentVolumeName represents the name of the persistent volume to attach.",
    ),
    col(
        "Node",
        "string",
        "nodeName represents the node that the volume should be attached to.",
    ),
    col(
        "Attached",
        "boolean",
        "attached indicates the volume is successfully attached. This field must only be set by the entity completing the attach operation, i.e. the external-attacher.",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `VolumeAttachment`
/// (upstream `printVolumeAttachment`).
pub fn volume_attachment(
    items: &[VolumeAttachment],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        VOLUME_ATTACHMENT_COLUMNS,
        opts,
        |va, now, row| {
            row.push_str(&va.metadata.name);
            row.push_str(&va.spec.attacher);
            row.push_str(
                va.spec
                    .source
                    .persistent_volume_name
                    .as_deref()
                    .unwrap_or(""),
            );
            row.push_str(&va.spec.node_name);
            row.push_bool(va.status.attached);
            row.push_str(&since(&va.metadata.creation_timestamp, now));
        },
    )
}

const VOLUME_ATTRIBUTES_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "DriverName",
        "string",
        "driverName is the name of the CSI driver This field is immutable.",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `VolumeAttributesClass`
/// (upstream `printVolumeAttributesClass`).
pub fn volume_attributes_class(
    items: &[VolumeAttributesClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        VOLUME_ATTRIBUTES_CLASS_COLUMNS,
        opts,
        |c, now, row| {
            row.push_str(&c.metadata.name);
            row.push_str(&c.driver_name);
            row.push_str(&since(&c.metadata.creation_timestamp, now));
        },
    )
}

// ===========================================================================
// node.k8s.io/v1 RuntimeClass
// ===========================================================================

const RUNTIME_CLASS_COLUMNS: &[Column] = &[NAME, col("Handler", "string", ""), AGE];

/// Server-side `Table` for `node.k8s.io/v1` `RuntimeClass` (upstream
/// `printRuntimeClass`).
pub fn runtime_class(
    items: &[RuntimeClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, RUNTIME_CLASS_COLUMNS, opts, |rc, now, row| {
        row.push_str(&rc.metadata.name);
        row.push_str(&rc.handler);
        row.push_str(&since(&rc.metadata.creation_timestamp, now));
    })
}

// ===========================================================================
// resource.k8s.io/v1 ResourceClaim (opt-in)
// ===========================================================================

const RESOURCE_CLAIM_COLUMNS: &[Column] = &[
    NAME,
    col(
        "State",
        "string",
        "A summary of the current state (allocated, pending, reserved, etc.).",
    ),
    AGE,
];

/// Upstream `resourceClaimState`: `deleted` / `pending` / `allocated`, plus
/// `reserved` when consumers are listed.
fn resource_claim_state(c: &ResourceClaim) -> String {
    let deleted = c.metadata.deletion_timestamp.is_some();
    let mut states: Vec<&str> = Vec::with_capacity(3);
    if deleted {
        states.push("deleted");
    }
    if c.status.allocation.is_some() {
        states.push("allocated");
    } else if !deleted {
        states.push("pending");
    }
    if !c.status.reserved_for.is_empty() {
        states.push("reserved");
    }
    states.join(",")
}

/// Server-side `Table` for `resource.k8s.io/v1` `ResourceClaim` (upstream
/// `printResourceClaim`: `Name`, `State`, `Age`), or of its `v1beta2` view.
pub fn resource_claim<M: Message + Borrow<ResourceClaim>>(
    items: &[M],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, RESOURCE_CLAIM_COLUMNS, opts, |c, now, row| {
        let c: &ResourceClaim = c.borrow();
        row.push_str(&c.metadata.name);
        row.push_str(&resource_claim_state(c));
        row.push_str(&since(&c.metadata.creation_timestamp, now));
    })
}

/// Upstream `deviceTaintColumnDefinitions` (the selector is not printed,
/// the taint is).
const DEVICE_TAINT_RULE_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Key",
        "string",
        "key is the taint key to be applied to a device. Must be a label name.",
    ),
    col(
        "Value",
        "string",
        "value is the taint value corresponding to the taint key. Must be a label value.",
    ),
    col(
        "Effect",
        "string",
        "effect is the effect of the taint on claims that do not tolerate the taint and through such claims on the pods using them.\n\nValid effects are None, NoSchedule and NoExecute. PreferNoSchedule as used for nodes is not valid here. More effects may get added in the future. Consumers must treat unknown effects like None.",
    ),
    col(
        "TimeAdded",
        "string",
        "timeAdded represents the time at which the taint was added or (only in a DeviceTaintRule) the effect was modified. Added automatically during create or update if not set.\n\nIn addition, in a DeviceTaintRule a value provided during an update gets replaced with the current time if the provided value is the same as the old one and the new effect is different. Changing the key and/or value while keeping the effect unchanged is possible and does not update the time stamp because the eviction which uses it is either already started (NoExecute) or not started yet (NoEffect, NoSchedule).",
    ),
    AGE,
];

/// Upstream `printDeviceTaint` / `printDeviceTaintRuleList` (`v1`, or its
/// `v1beta2` view).
pub fn device_taint_rule<M: Message + Borrow<DeviceTaintRule>>(
    items: &[M],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        DEVICE_TAINT_RULE_COLUMNS,
        opts,
        |r, now, row| {
            let r: &DeviceTaintRule = r.borrow();
            let taint = &r.spec.taint;
            row.push_str(&r.metadata.name);
            row.push_str(&taint.key);
            row.push_str(&taint.value);
            row.push_str(&taint.effect);
            row.push_str(
                &taint
                    .time_added
                    .as_ref()
                    .map_or_else(String::new, |t| since(t, now)),
            );
            row.push_str(&since(&r.metadata.creation_timestamp, now));
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{IntOrString, ObjectMeta, Time};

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
    fn tier2_scheduling_policy_printers() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);

        let pc = PriorityClass {
            metadata: ObjectMeta {
                name: "high".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            value: 1000,
            global_default: true,
            preemption_policy: Some("PreemptLowerPriority".into()),
            ..PriorityClass::default()
        };
        let t = priority_class(&[pc], None, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Value", "integer", 0),
                ("Global-Default", "boolean", 0),
                ("Age", "string", 0),
                ("PreemptionPolicy", "string", 0),
            ]
        );
        assert_eq!(
            row_cells(&t),
            [
                "\"high\"",
                "1000",
                "true",
                "\"60s\"",
                "\"PreemptLowerPriority\"",
            ]
        );

        let pdb = PodDisruptionBudget {
            metadata: ObjectMeta {
                name: "web-pdb".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_policy::PodDisruptionBudgetSpec {
                min_available: Some(IntOrString::from_int(2)),
                ..Default::default()
            },
            status: rk_api_policy::PodDisruptionBudgetStatus {
                disruptions_allowed: 1,
                ..Default::default()
            },
            ..PodDisruptionBudget::default()
        };
        let t = pod_disruption_budget(&[pdb], None, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Min Available", "string", 0),
                ("Max Unavailable", "string", 0),
                ("Allowed Disruptions", "integer", 0),
                ("Age", "string", 0),
            ]
        );
        assert_eq!(
            row_cells(&t),
            ["\"web-pdb\"", "\"2\"", "\"N/A\"", "1", "\"60s\""]
        );
    }

    #[test]
    fn tier2_networking_printers() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);

        let ing = Ingress {
            metadata: ObjectMeta {
                name: "web".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_networking::IngressSpec {
                ingress_class_name: Some("nginx".into()),
                rules: vec![rk_api_networking::IngressRule {
                    host: "app.example.com".into(),
                    ..Default::default()
                }],
                tls: vec![rk_api_networking::IngressTLS::default()],
                ..Default::default()
            },
            ..Ingress::default()
        };
        let t = ingress(&[ing], None, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Class", "string", 0),
                ("Hosts", "string", 0),
                ("Address", "string", 0),
                ("Ports", "string", 0),
                ("Age", "string", 0),
            ]
        );
        assert_eq!(
            row_cells(&t),
            [
                "\"web\"",
                "\"nginx\"",
                "\"app.example.com\"",
                "\"\"",
                "\"80, 443\"",
                "\"60s\"",
            ]
        );

        let np = NetworkPolicy {
            metadata: ObjectMeta {
                name: "deny".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            ..NetworkPolicy::default()
        };
        let t = network_policy(&[np], None, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Pod-Selector", "string", 0),
                ("Age", "string", 0),
            ]
        );
        assert_eq!(
            row_cells(&t),
            ["\"deny\"", "\"\\u003cnone\\u003e\"", "\"60s\""]
        );

        // Upstream v1.37.3 printers.go:746,3231: IPAddress advertises 2 columns
        // (Name, ParentRef) and emits 3 cells (name, parentRef, age).
        let ip = IPAddress {
            metadata: ObjectMeta {
                name: "10.96.0.10".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_networking::IPAddressSpec {
                parent_ref: Some(Box::new(rk_api_networking::ParentReference {
                    group: String::new(),
                    resource: "services".into(),
                    namespace: "default".into(),
                    name: "web".into(),
                })),
            },
            ..IPAddress::default()
        };
        let t = ip_address(&[ip], None, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [("Name", "string", 0), ("ParentRef", "string", 0)]
        );
        assert_eq!(
            row_cells(&t),
            ["\"10.96.0.10\"", "\"services/default/web\"", "\"60s\""]
        );
    }

    #[test]
    fn hpa_defaults_to_80pct_cpu_and_formats_v1_metric_annotations() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);

        // No explicit targetCPUUtilizationPercentage and no metric annotations -> 80% CPU default.
        let default_hpa = HorizontalPodAutoscaler {
            metadata: ObjectMeta {
                name: "hpa-default".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_autoscaling::HorizontalPodAutoscalerSpec {
                scale_target_ref: rk_api_autoscaling::CrossVersionObjectReference {
                    kind: "Deployment".into(),
                    name: "web".into(),
                    api_version: "apps/v1".into(),
                },
                min_replicas: Some(1),
                max_replicas: 5,
                target_cpu_utilization_percentage: None,
            },
            ..HorizontalPodAutoscaler::default()
        };
        let t = horizontal_pod_autoscaler(&[default_hpa], None, &opts).unwrap();
        assert_eq!(
            row_cells(&t),
            [
                "\"hpa-default\"",
                "\"Deployment/web\"",
                "\"cpu: \\u003cunknown\\u003e/80%\"",
                "\"1\"",
                "5",
                "0",
                "\"60s\"",
            ]
        );

        // Annotation-backed v2/v1 round-trip metrics + explicit CPU target (3 metrics -> "+ 1 more...").
        let mut annotations = std::collections::BTreeMap::new();
        annotations.insert(
            HPA_METRIC_SPECS_ANNOTATION.to_owned(),
            r#"[{"type":"Resource","resource":{"name":"memory","targetAverageValue":"500Mi"}},{"type":"Pods","pods":{"metricName":"qps","targetAverageValue":"100"}}]"#.to_owned(),
        );
        annotations.insert(
            HPA_METRIC_STATUSES_ANNOTATION.to_owned(),
            r#"[{"type":"Resource","resource":{"name":"memory","currentAverageValue":"250Mi"}},{"type":"Pods","pods":{"metricName":"qps","currentAverageValue":"50"}},{"type":"Resource","resource":{"name":"cpu","currentAverageUtilization":40}}]"#.to_owned(),
        );
        let ann_hpa = HorizontalPodAutoscaler {
            metadata: ObjectMeta {
                name: "hpa-ann".into(),
                creation_timestamp: ts,
                annotations: Some(annotations),
                ..ObjectMeta::default()
            },
            spec: rk_api_autoscaling::HorizontalPodAutoscalerSpec {
                scale_target_ref: rk_api_autoscaling::CrossVersionObjectReference {
                    kind: "Deployment".into(),
                    name: "web".into(),
                    api_version: "apps/v1".into(),
                },
                min_replicas: Some(2),
                max_replicas: 10,
                target_cpu_utilization_percentage: Some(75),
            },
            status: rk_api_autoscaling::HorizontalPodAutoscalerStatus {
                current_replicas: 3,
                ..Default::default()
            },
            ..HorizontalPodAutoscaler::default()
        };
        let t = horizontal_pod_autoscaler(&[ann_hpa], None, &opts).unwrap();
        assert_eq!(
            row_cells(&t),
            [
                "\"hpa-ann\"",
                "\"Deployment/web\"",
                "\"memory: 250Mi/500Mi, 50/100 + 1 more...\"",
                "\"2\"",
                "10",
                "3",
                "\"60s\"",
            ]
        );
    }

    #[test]
    fn csr_and_scale_table_printers_match_upstream() {
        let opts = TableOptions::at(1000);
        let ts = Time::from_unix(940, 0);
        let csr = CertificateSigningRequest {
            metadata: ObjectMeta {
                name: "csr-1".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_certificates::CertificateSigningRequestSpec {
                signer_name: "kubernetes.io/kube-apiserver-client".into(),
                username: "system:admin".into(),
                expiration_seconds: Some(3600),
                ..Default::default()
            },
            status: rk_api_certificates::CertificateSigningRequestStatus {
                conditions: vec![rk_api_certificates::CertificateSigningRequestCondition {
                    type_: "Approved".into(),
                    status: "True".into(),
                    ..Default::default()
                }],
                certificate: Some(b"cert-bytes".to_vec()),
            },
            ..CertificateSigningRequest::default()
        };
        let t = certificate_signing_request(&[csr], None, &opts).unwrap();
        assert_eq!(
            col_summary(&t),
            [
                ("Name", "string", 0),
                ("Age", "string", 0),
                ("SignerName", "string", 0),
                ("Requestor", "string", 0),
                ("RequestedDuration", "string", 0),
                ("Condition", "string", 0),
            ]
        );
        assert_eq!(
            row_cells(&t),
            [
                "\"csr-1\"",
                "\"60s\"",
                "\"kubernetes.io/kube-apiserver-client\"",
                "\"system:admin\"",
                "\"60m\"",
                "\"Approved,Issued\"",
            ]
        );

        let sc = Scale {
            metadata: ObjectMeta {
                name: "web".into(),
                creation_timestamp: ts,
                ..ObjectMeta::default()
            },
            spec: rk_api_autoscaling::ScaleSpec { replicas: 5 },
            status: rk_api_autoscaling::ScaleStatus {
                replicas: 3,
                ..Default::default()
            },
            ..Scale::default()
        };
        let st = scale(&sc, &opts).unwrap();
        assert_eq!(
            col_summary(&st),
            [
                ("Name", "string", 0),
                ("Desired", "integer", 0),
                ("Available", "integer", 0),
                ("Age", "string", 0),
            ]
        );
        assert_eq!(row_cells(&st), ["\"web\"", "5", "3", "\"60s\""]);
    }
}
