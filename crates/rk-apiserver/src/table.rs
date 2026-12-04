//! Upstream v1.37 `meta.k8s.io/v1` `Table` printers for Phase-1 kinds whose
//! API groups live outside `rk-wire`'s minimal dependency set (`events.k8s.io`,
//! `networking.k8s.io`, `policy`, `autoscaling`, `scheduling.k8s.io`).
//!
//! Column names, types, formats, priorities and cell formatting mirror
//! `k8s.io/kubernetes/pkg/printers/internalversion/printers.go` (`v1.37.3`).

use rk_api_autoscaling::HorizontalPodAutoscaler;
use rk_api_events::Event as EventV1;
use rk_api_meta::{ListMeta, Table};
use rk_api_networking::{IPAddress, Ingress, IngressClass, NetworkPolicy, ServiceCIDR};
use rk_api_policy::PodDisruptionBudget;
use rk_api_scheduling::PriorityClass;
use rk_wire::table::{
    AGE, Column, EVENT_COLUMNS, NAME, Row, col, format_label_selector, since, since_micro,
    table_for_list_with, table_for_object_with,
};
use rk_wire::{TableOptions, WireError};

fn dispatch<M: rk_api_meta::schema::Message>(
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
pub(crate) fn event_v1(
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
pub(crate) fn ingress(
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
pub(crate) fn network_policy(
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
pub(crate) fn ingress_class(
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
        "ParentRef references the resource that an IPAddress is attached to. An IPAddress must reference a parent object.",
    ),
];

/// Server-side `Table` for `networking.k8s.io/v1` `IPAddress`.
pub(crate) fn ip_address(
    items: &[IPAddress],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, IP_ADDRESS_COLUMNS, opts, |ip, _now, row| {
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
pub(crate) fn service_cidr(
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
pub(crate) fn pod_disruption_budget(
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

/// Server-side `Table` for `autoscaling/v1` `HorizontalPodAutoscaler`.
pub(crate) fn horizontal_pod_autoscaler(
    items: &[HorizontalPodAutoscaler],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, HPA_COLUMNS, opts, |hpa, now, row| {
        let reference = format!(
            "{}/{}",
            hpa.spec.scale_target_ref.kind, hpa.spec.scale_target_ref.name
        );
        let targets = match hpa.spec.target_cpu_utilization_percentage {
            Some(target) => {
                let current = hpa
                    .status
                    .current_cpu_utilization_percentage
                    .map_or_else(|| "<unknown>".to_owned(), |v| format!("{v}%"));
                format!("cpu: {current}/{target}%")
            }
            None => "<none>".to_owned(),
        };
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
// scheduling.k8s.io/v1 PriorityClass
// ===========================================================================

const PRIORITY_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Value",
        "integer",
        "value represents the integer value of this priority class. This is the actual priority that pods receive when they have the name of this class in their spec.",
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
pub(crate) fn priority_class(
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
    }
}
