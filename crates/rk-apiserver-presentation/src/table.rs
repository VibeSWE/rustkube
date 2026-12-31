//! Upstream v1.37 `meta.k8s.io/v1` `Table` printers for Phase-1 kinds whose
//! API groups live outside `rk-wire`'s minimal dependency set (`events.k8s.io`,
//! `networking.k8s.io`, `policy`, `autoscaling`, `batch`, `scheduling.k8s.io`,
//! `flowcontrol.apiserver.k8s.io`).
//!
//! Column names, types, formats, priorities and cell formatting mirror
//! `k8s.io/kubernetes/pkg/printers/internalversion/printers.go` (`v1.37.3`).

use std::borrow::Borrow;
use std::fmt::Write as _;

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

use rk_wire::table::{
    AGE, Column, EVENT_COLUMNS, EventRow, NAME, Row, col, human_duration, since,
    table_for_list_with, table_for_object_with, wide,
};
use rk_wire::{TableOptions, WireError};

mod admission;
mod resources;
mod storage;
pub use admission::*;
pub use resources::{resource_claim_template, resource_slice, storage_version_migration};
pub use storage::{
    csi_driver, csi_node, csi_storage_capacity, storage_class, volume_attachment,
    volume_attributes_class,
};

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
    row.push_age(&csr.metadata.creation_timestamp, now_unix);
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
    row.push_age(&s.metadata.creation_timestamp, now_unix);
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

fn print_event_v1(e: &EventV1, now_unix: i64, row: &mut Row) {
    EventRow {
        first: &e.deprecated_first_timestamp,
        last: &e.deprecated_last_timestamp,
        event_time: &e.event_time,
        count: e.deprecated_count,
        series: e
            .series
            .as_deref()
            .map(|s| (s.count, &s.last_observed_time)),
        object: &e.regarding,
        source: &e.deprecated_source,
        controller: &e.reporting_controller,
        instance: &e.reporting_instance,
        type_: &e.type_,
        reason: &e.reason,
        message: &e.note,
        name: &e.metadata.name,
    }
    .print(now_unix, row);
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

fn push_ingress_hosts(row: &mut Row, ing: &Ingress) {
    let rules = &ing.spec.rules;
    let mut hosts = rules.iter().enumerate().filter(|(_, r)| !r.host.is_empty());
    // Upstream counts all rules (even wildcard entries) for the suffix,
    // but only emits it if another rule follows the third named host.
    match (hosts.next(), hosts.next(), hosts.next()) {
        (Some((_, a)), Some((_, b)), Some((i, c))) => {
            let (a, b, c) = (&a.host, &b.host, &c.host);
            if i + 1 < rules.len() {
                row.push_formatted(format_args!("{a},{b},{c} + {} more...", rules.len() - 3));
            } else {
                row.push_formatted(format_args!("{a},{b},{c}"));
            }
        }
        (Some((_, a)), Some((_, b)), _) => {
            row.push_formatted(format_args!("{},{}", a.host, b.host));
        }
        (Some((_, a)), _, _) => row.push_str(&a.host),
        _ => row.push_str("*"),
    }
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
        push_ingress_hosts(row, ing);
        let addresses = ing
            .status
            .load_balancer
            .ingress
            .iter()
            .map(|i| (i.ip.as_str(), i.hostname.as_str()));
        row.push_load_balancer(addresses, &[], "");
        row.push_str(ports);
        row.push_age(&ing.metadata.creation_timestamp, now);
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
        row.push_label_selector(Some(&np.spec.pod_selector));
        row.push_age(&np.metadata.creation_timestamp, now);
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
        if is_default {
            row.push_formatted(format_args!("{} (default)", ic.metadata.name));
        } else {
            row.push_str(&ic.metadata.name);
        }
        row.push_str(&ic.spec.controller);
        match ic.spec.parameters.as_deref() {
            None => row.push_str("<none>"),
            Some(p) => match p.api_group.as_deref() {
                Some(g) => row.push_formatted(format_args!("{}.{g}/{}", p.kind, p.name)),
                None => row.push_formatted(format_args!("{}/{}", p.kind, p.name)),
            },
        }
        row.push_age(&ic.metadata.creation_timestamp, now);
    })
}

struct ParentRef<'a>(&'a rk_api_networking::ParentReference);

impl std::fmt::Display for ParentRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = self.0;
        // Go strings.ToLower uses simple mappings on the group-resource
        // only. Namespace and name retain their original spelling.
        fn lower(f: &mut std::fmt::Formatter<'_>, part: &str) -> std::fmt::Result {
            if part.is_ascii() && !part.bytes().any(|b| b.is_ascii_uppercase()) {
                return f.write_str(part);
            }
            for ch in part.chars().filter_map(|c| c.to_lowercase().next()) {
                f.write_char(ch)?;
            }
            Ok(())
        }
        lower(f, &p.resource)?;
        if !p.group.is_empty() {
            f.write_char('.')?;
            lower(f, &p.group)?;
        }
        if !p.namespace.is_empty() {
            write!(f, "/{}", p.namespace)?;
        }
        write!(f, "/{}", p.name)
    }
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
        row.push_str(&ip.metadata.name);
        if let Some(parent) = ip.spec.parent_ref.as_deref() {
            row.push_formatted(format_args!("{}", ParentRef(parent)));
        } else {
            row.push_str("<none>");
        }
        row.push_age(&ip.metadata.creation_timestamp, now);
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
        match sc.spec.cidrs.as_slice() {
            [] => row.push_str(""),
            [one] => row.push_str(one),
            [first, second] => row.push_formatted(format_args!("{first},{second}")),
            other => row.push_str(&other.join(",")),
        }
        row.push_age(&sc.metadata.creation_timestamp, now);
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
        row.push_age(&pdb.metadata.creation_timestamp, now);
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

use crate::hpa::{METRIC_SPECS_ANNOTATION, METRIC_STATUSES_ANNOTATION};

fn format_hpa_targets(hpa: &HorizontalPodAutoscaler) -> String {
    if let Some(annotations) = hpa.metadata.annotations.as_ref().filter(|a| {
        a.contains_key(METRIC_SPECS_ANNOTATION) || a.contains_key(METRIC_STATUSES_ANNOTATION)
    }) {
        let (specs, statuses) = crate::hpa::metrics_from_v1(hpa, annotations);
        return format_hpa_v2_targets(&specs, statuses.as_deref().unwrap_or_default());
    }
    // A plain v1 HPA needs no intermediate metric objects.
    let target = hpa
        .spec
        .target_cpu_utilization_percentage
        .unwrap_or(rk_api_autoscaling::defaults::DEFAULT_CPU_UTILIZATION);
    let mut out = String::with_capacity(32);
    write_utilization(
        &mut out,
        "cpu",
        hpa.status.current_cpu_utilization_percentage,
        Some(target),
    );
    out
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
        row.push_age(&hpa.metadata.creation_timestamp, now);
    })
}

// ===========================================================================
// autoscaling/v2 HorizontalPodAutoscaler
// ===========================================================================

fn quantity_text(q: Option<&rk_api_meta::Quantity>) -> &str {
    // `(*resource.Quantity)(nil).String()`.
    q.map_or("<nil>", rk_api_meta::Quantity::as_str)
}

fn write_utilization(out: &mut String, name: &str, current: Option<i32>, target: Option<i32>) {
    out.push_str(name);
    out.push_str(": ");
    if let Some(n) = current {
        let _written = write!(out, "{n}%");
    } else {
        out.push_str("<unknown>");
    }
    out.push('/');
    if let Some(n) = target {
        let _written = write!(out, "{n}%");
    } else {
        out.push_str("<auto>");
    }
}

/// `formatHPAMetrics` (v1.38 printers.go): preserve the original status
/// indices, but render only the two entries visible in the Targets column.
fn format_hpa_v2_targets(
    specs: &[autoscaling_v2::MetricSpec],
    statuses: &[autoscaling_v2::MetricStatus],
) -> String {
    const UNKNOWN: &str = "<unknown>";
    const MAX: usize = 2;
    if specs.is_empty() {
        return "<none>".to_owned();
    }
    let mut out = String::with_capacity(32 * specs.len().min(MAX));
    for (i, spec) in specs.iter().enumerate().take(MAX) {
        if i != 0 {
            out.push_str(", ");
        }
        let status = statuses.get(i);
        let (name, target, current) = match spec.type_.as_str() {
            "External" => (
                None,
                spec.external.as_deref().map(|r| &r.target),
                status
                    .and_then(|s| s.external.as_deref())
                    .map(|s| &s.current),
            ),
            "Object" => (
                None,
                spec.object.as_deref().map(|r| &r.target),
                status.and_then(|s| s.object.as_deref()).map(|s| &s.current),
            ),
            "Pods" => (
                None,
                spec.pods.as_deref().map(|r| &r.target),
                status.and_then(|s| s.pods.as_deref()).map(|s| &s.current),
            ),
            "Resource" => (
                spec.resource.as_deref().map(|r| r.name.as_str()),
                spec.resource.as_deref().map(|r| &r.target),
                status
                    .and_then(|s| s.resource.as_deref())
                    .map(|s| &s.current),
            ),
            "ContainerResource" => (
                spec.container_resource.as_deref().map(|r| r.name.as_str()),
                spec.container_resource.as_deref().map(|r| &r.target),
                status
                    .and_then(|s| s.container_resource.as_deref())
                    .map(|s| &s.current),
            ),
            _ => (None, None, None),
        };
        let Some(target) = target else {
            out.push_str("<unknown type>");
            continue;
        };
        if let Some(name) = name {
            if target.average_value.is_none() {
                write_utilization(
                    &mut out,
                    name,
                    current.and_then(|c| c.average_utilization),
                    target.average_utilization,
                );
                continue;
            }
            out.push_str(name);
            out.push_str(": ");
        }
        if name.is_some() || spec.type_ == "Pods" {
            out.push_str(current.map_or(UNKNOWN, |c| quantity_text(c.average_value.as_ref())));
            out.push('/');
            out.push_str(quantity_text(target.average_value.as_ref()));
        } else if let Some(avg) = target.average_value.as_ref() {
            out.push_str(
                current
                    .and_then(|c| c.average_value.as_ref())
                    .map_or(UNKNOWN, rk_api_meta::Quantity::as_str),
            );
            out.push('/');
            out.push_str(avg.as_str());
            out.push_str(" (avg)");
        } else {
            out.push_str(current.map_or(UNKNOWN, |c| quantity_text(c.value.as_ref())));
            out.push('/');
            out.push_str(quantity_text(target.value.as_ref()));
        }
    }
    if specs.len() > MAX {
        let _written = write!(out, " + {} more...", specs.len() - MAX);
    }
    out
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
        row.push_age(&hpa.metadata.creation_timestamp, now);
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
    row.push_containers(containers);
    row.push_label_selector(spec.selector.as_deref());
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
        match job.spec.completions {
            Some(c) => row.push_formatted(format_args!("{succeeded}/{c}")),
            None => match job.spec.parallelism.unwrap_or(0) {
                p if p > 1 => row.push_formatted(format_args!("{succeeded}/1 of {p}")),
                _ => row.push_formatted(format_args!("{succeeded}/1")),
            },
        }
        if let Some(start) = job.status.start_time {
            let end = job
                .status
                .completion_time
                .unwrap_or_else(|| rk_api_meta::Time::from_unix_seconds(now));
            row.push_duration(&start, &end);
        } else {
            row.push_str("");
        }
        row.push_age(&job.metadata.creation_timestamp, now);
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
        if let Some(t) = cj.status.last_schedule_time {
            row.push_age(&t, now);
        } else {
            row.push_str("<none>");
        }
        row.push_age(&cj.metadata.creation_timestamp, now);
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
        row.push_age(&pc.metadata.creation_timestamp, now);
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
        row.push_age(&fs.metadata.creation_timestamp, now);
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
        row.push_age(&pl.metadata.creation_timestamp, now);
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
            row.push_age(&ctb.metadata.creation_timestamp, now);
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
            row.push_age(&pcr.metadata.creation_timestamp, now);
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
        row.push_age(&a.metadata.creation_timestamp, now);
    })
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
        row.push_age(&rc.metadata.creation_timestamp, now);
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
        row.push_age(&c.metadata.creation_timestamp, now);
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
            row.push_age(&r.metadata.creation_timestamp, now);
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
    fn job_table_duration_uses_elapsed_time_even_for_zero_start() {
        let mut opts = TableOptions::at(125);
        opts.include_object = rk_wire::url::IncludeObject::None;
        let mut j = rk_api_batch::Job::default();
        j.spec.parallelism = Some(4);
        j.status.succeeded = 2;
        let cells =
            |j: &rk_api_batch::Job| row_cells(&job(std::slice::from_ref(j), None, &opts).unwrap());
        let printed = cells(&j);
        assert_eq!(printed.get(2).unwrap(), r#""2/1 of 4""#);
        assert_eq!(printed.get(3).unwrap(), r#""""#);
        j.status.start_time = Some(Time::from_unix(65, 750_000_000));
        assert_eq!(cells(&j).get(3).unwrap(), r#""59s""#);
        j.status.completion_time = Some(Time::from_unix(185, 500_000_000));
        assert_eq!(cells(&j).get(3).unwrap(), r#""119s""#);
        j.status.completion_time = Some(Time::from_unix(63, 900_000_000));
        assert_eq!(cells(&j).get(3).unwrap(), r#""0s""#);
        j.status.start_time = Some(Time::ZERO);
        j.status.completion_time = None;
        assert_eq!(cells(&j).get(3).unwrap(), r#""292y""#);
        j.status.start_time = Some(Time::from_unix_seconds(i64::MIN));
        j.status.completion_time = Some(Time::from_unix_seconds(i64::MAX));
        assert_eq!(cells(&j).get(3).unwrap(), r#""292y""#);
    }

    #[test]
    fn cron_job_table_preserves_empty_and_long_container_fields() {
        let mut cj = rk_api_batch::CronJob::default();
        let image = "é".repeat(40);
        let containers = cj
            .spec
            .job_template
            .spec
            .template
            .spec
            .containers
            .get_or_insert_default();
        containers.resize_with(2, Default::default);
        let worker = containers.last_mut().unwrap();
        worker.name = "worker".into();
        worker.image.clone_from(&image);
        let cells = row_cells(&cron_job(&[cj], None, &TableOptions::at(125)).unwrap());
        assert_eq!(cells.get(7).unwrap(), r#"",worker""#);
        assert_eq!(cells.get(8).unwrap(), &format!(r#"",{image}""#));
        assert_eq!(cells.get(9).unwrap(), r#""\u003cnone\u003e""#);
    }

    #[test]
    fn event_v1_uses_core_target_source_and_time_rules() {
        use rk_api_meta::MicroTime;
        let opts = TableOptions::at(1000);
        let mut e = EventV1 {
            event_time: MicroTime::from_unix(940, 0),
            reporting_controller: "controller".into(),
            reporting_instance: "node".into(),
            note: "  note\n".into(),
            ..Default::default()
        };
        e.regarding.kind = "PÖDİ".into();
        e.regarding.name = "demo".into();
        e.deprecated_source.component = "legacy".into();
        let cells =
            |e: &EventV1| row_cells(&event_v1(std::slice::from_ref(e), None, &opts).unwrap());
        assert_eq!(
            cells(&e),
            [
                r#""60s""#,
                r#""""#,
                r#""""#,
                r#""pödi/demo""#,
                r#""""#,
                r#""legacy, node""#,
                r#""note""#,
                r#""60s""#,
                "1",
                r#""""#
            ]
        );
        e.deprecated_first_timestamp = Time::from_unix(970, 0);
        e.deprecated_last_timestamp = Time::from_unix(980, 0);
        e.deprecated_count = 2;
        e.series = Some(Box::new(rk_api_events::EventSeries {
            count: 4,
            last_observed_time: MicroTime::from_unix(990, 0),
        }));
        e.regarding.name.clear();
        e.deprecated_source.component.clear();
        e.reporting_instance.clear();
        assert_eq!(
            cells(&e),
            [
                r#""10s""#,
                r#""""#,
                r#""""#,
                r#""pödi""#,
                r#""""#,
                r#""controller""#,
                r#""note""#,
                r#""30s""#,
                "4",
                r#""""#
            ]
        );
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
    fn ingress_table_counts_wildcards_and_sorts_unique_addresses() {
        use rk_api_networking::{IngressLoadBalancerIngress, IngressRule};
        let opts = TableOptions::at(1000);
        let mut ing = Ingress::default();
        let cells =
            |ing: &Ingress| row_cells(&ingress(std::slice::from_ref(ing), None, &opts).unwrap());
        assert_eq!(cells(&ing).get(2).unwrap(), r#""*""#);
        ing.spec.rules = ["a", "", "b", "c"]
            .into_iter()
            .map(|host| IngressRule {
                host: host.into(),
                ..Default::default()
            })
            .collect();
        ing.status.load_balancer.ingress = ["b", "a"]
            .into_iter()
            .map(|hostname| IngressLoadBalancerIngress {
                hostname: hostname.into(),
                ..Default::default()
            })
            .collect();
        let first = cells(&ing);
        assert_eq!(first.get(2).unwrap(), r#""a,b,c""#);
        assert_eq!(first.get(3).unwrap(), r#""a,b""#);
        ing.spec.rules.push(IngressRule::default());
        ing.status
            .load_balancer
            .ingress
            .push(IngressLoadBalancerIngress {
                ip: "a".into(),
                hostname: "ignored".into(),
                ..Default::default()
            });
        let second = cells(&ing);
        assert_eq!(second.get(2).unwrap(), r#""a,b,c + 2 more...""#);
        assert_eq!(second.get(3).unwrap(), r#""a,b""#);
    }

    #[test]
    fn ip_address_table_lowercases_only_group_resource() {
        let mut ip = IPAddress::default();
        ip.spec.parent_ref = Some(Box::new(rk_api_networking::ParentReference {
            resource: "PÖDİ".into(),
            group: "API.EXAMPLE".into(),
            namespace: "Test".into(),
            name: "Web".into(),
        }));
        let cells = row_cells(&ip_address(&[ip], None, &TableOptions::at(1000)).unwrap());
        assert_eq!(cells.get(1).unwrap(), r#""pödi.api.example/Test/Web""#);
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
    fn hpa_table_pairs_metrics_by_index_and_distinguishes_average_targets() {
        for (specs, statuses, expected) in [
            (
                r#"[{"type":"External","external":{"targetAverageValue":"8"}},{"type":"Object","object":{"targetValue":"6"}}]"#,
                r#"[{"type":"External","external":{"currentAverageValue":"3"}},{"type":"Object","object":{"currentValue":"2"}}]"#,
                "3/8 (avg), 2/6",
            ),
            (
                r#"[{"type":"Object","object":{"averageValue":"4"}},{"type":"External","external":{"targetValue":"7"}}]"#,
                r#"[{"type":"External","external":{"currentValue":"1"}},{"type":"Object","object":{"averageValue":"2"}}]"#,
                "<unknown>/4 (avg), <unknown>/7",
            ),
            (
                r#"[{"type":"ContainerResource","containerResource":{"name":"cpu","targetAverageUtilization":65}},{"type":"Other"},{"type":"Pods"}]"#,
                r#"[{"type":"ContainerResource","containerResource":{"name":"cpu","currentAverageUtilization":32}}]"#,
                "cpu: 32%/65%, <unknown type> + 1 more...",
            ),
        ] {
            let mut hpa = HorizontalPodAutoscaler::default();
            hpa.metadata.annotations = Some(
                [
                    (METRIC_SPECS_ANNOTATION.to_owned(), specs.to_owned()),
                    (METRIC_STATUSES_ANNOTATION.to_owned(), statuses.to_owned()),
                ]
                .into(),
            );
            assert_eq!(format_hpa_targets(&hpa), expected);
        }
    }

    #[test]
    fn hpa_table_and_conversion_ignore_invalid_metric_annotations_together() {
        let mut hpa = HorizontalPodAutoscaler::default();
        hpa.spec.target_cpu_utilization_percentage = Some(60);
        hpa.status.current_cpu_utilization_percentage = Some(25);
        hpa.metadata.annotations = Some([
            (METRIC_SPECS_ANNOTATION.to_owned(), r#"[{"type":"Pods","pods":{"targetAverageValue":"10"}},{"type":"Pods","pods":{"targetAverageValue":"bad"}}]"#.to_owned()),
            (METRIC_STATUSES_ANNOTATION.to_owned(), r#"[{"type":"Resource","resource":{"currentAverageUtilization":"bad"}}]"#.to_owned()),
        ].into());
        assert_eq!(format_hpa_targets(&hpa), "cpu: 25%/60%");
        // Explicit null is a successful decode into an empty status slice.
        hpa.metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(METRIC_STATUSES_ANNOTATION.to_owned(), "null".to_owned());
        assert_eq!(format_hpa_targets(&hpa), "cpu: <unknown>/60%");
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
            METRIC_SPECS_ANNOTATION.to_owned(),
            r#"[{"type":"Resource","resource":{"name":"memory","targetAverageValue":"500Mi"}},{"type":"Pods","pods":{"metricName":"qps","targetAverageValue":"100"}}]"#.to_owned(),
        );
        annotations.insert(
            METRIC_STATUSES_ANNOTATION.to_owned(),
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
