//! Downward API resolution shared by `env[].valueFrom` and `downwardAPI`
//! volumes: `fieldRef` (`metadata.*`, `spec.*`, `status.*`) and
//! `resourceFieldRef` (`limits.*` / `requests.*` with `divisor`).

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Quantity;

use crate::error::{ErrorKind, Result, err};

/// Pod-level facts not present in the pod object yet (IPs assigned by this kubelet).
#[derive(Clone, Debug, Default)]
pub struct PodRuntimeFacts {
    /// `status.hostIP`.
    pub host_ip: String,
    /// Secondary host IP on a dual-stack node.
    pub secondary_host_ip: Option<String>,
    /// `status.podIPs` (first = `podIP`).
    pub pod_ips: Vec<String>,
    /// Node allocatable CPU millicores (default for unset `limits.cpu`).
    pub node_cpu_millis: i64,
    /// Node allocatable memory bytes (default for unset `limits.memory`).
    pub node_memory_bytes: i64,
    /// Node allocatable ephemeral storage bytes (default for unset
    /// `limits.ephemeral-storage`).
    pub node_ephemeral_storage_bytes: i64,
}

fn bracket_key<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    let inner = rest.strip_prefix("['")?.strip_suffix("']")?;
    Some(inner)
}

/// Resolves a `fieldRef.fieldPath` for env vars (labels/annotations maps are
/// rendered upstream-style, `key="value"` lines sorted by key).
///
/// # Errors
/// [`ErrorKind::Config`] for unsupported paths.
pub fn field_ref_value(pod: &v1::Pod, path: &str, facts: &PodRuntimeFacts) -> Result<String> {
    let m = &pod.metadata;
    let empty = std::collections::BTreeMap::new();
    let labels = m.labels.as_ref().unwrap_or(&empty);
    let annotations = m.annotations.as_ref().unwrap_or(&empty);
    if let Some(k) = bracket_key(path, "metadata.labels") {
        return Ok(labels.get(k).cloned().unwrap_or_default());
    }
    if let Some(k) = bracket_key(path, "metadata.annotations") {
        return Ok(annotations.get(k).cloned().unwrap_or_default());
    }
    Ok(match path {
        "metadata.name" => m.name.clone(),
        "metadata.namespace" => m.namespace.clone(),
        "metadata.uid" => m.uid.clone(),
        "metadata.labels" => rk_projected::format_map(labels),
        "metadata.annotations" => rk_projected::format_map(annotations),
        "spec.nodeName" => pod.spec.node_name.clone(),
        "spec.serviceAccountName" => pod.spec.service_account_name.clone(),
        "status.hostIP" => facts.host_ip.clone(),
        "status.hostIPs" => facts.secondary_host_ip.as_ref().map_or_else(
            || facts.host_ip.clone(),
            |ip| format!("{},{ip}", facts.host_ip),
        ),
        "status.podIP" => facts.pod_ips.first().cloned().unwrap_or_default(),
        "status.podIPs" => facts.pod_ips.join(","),
        other => {
            return Err(err(
                ErrorKind::Config,
                format!("unsupported fieldRef fieldPath {other:?}"),
            ));
        }
    })
}

fn container_named<'a>(pod: &'a v1::Pod, name: &str) -> Option<&'a v1::Container> {
    pod.spec
        .containers
        .iter()
        .flatten()
        .chain(pod.spec.init_containers.iter())
        .find(|c| c.name == name)
}

fn quantity_of(rr: &v1::ResourceRequirements, which: &str, res: &str) -> Option<Quantity> {
    let map = if which == "limits" {
        rr.limits.as_ref()
    } else {
        rr.requests.as_ref()
    };
    map.and_then(|m| m.get(res)).cloned()
}

fn ceil_div(a: i128, b: i128) -> i128 {
    if b <= 0 {
        return a;
    }
    (a + b - 1).div_euclid(b)
}

/// Resolves a `resourceFieldRef` (`limits.cpu`, `requests.memory`,
/// `limits.ephemeral-storage`, …) for `container_name`, scaled by `divisor`
/// and rounded up like upstream `ExtractContainerResourceValue`.
///
/// # Errors
/// [`ErrorKind::Config`] for unknown containers / resources.
pub fn resource_field_value(
    pod: &v1::Pod,
    default_container: &str,
    sel: &v1::ResourceFieldSelector,
    facts: &PodRuntimeFacts,
) -> Result<String> {
    let cname = if sel.container_name.is_empty() {
        default_container
    } else {
        sel.container_name.as_str()
    };
    let c = container_named(pod, cname)
        .ok_or_else(|| err(ErrorKind::Config, format!("container {cname:?} not found")))?;
    let (which, res) = sel.resource.split_once('.').ok_or_else(|| {
        err(
            ErrorKind::Config,
            format!("bad resource {:?}", sel.resource),
        )
    })?;
    if which != "limits" && which != "requests" {
        return Err(err(
            ErrorKind::Config,
            format!("bad resource {:?}", sel.resource),
        ));
    }
    let q = if which == "limits" {
        quantity_of(&c.resources, "limits", res)
            .filter(|q| !q.is_zero())
            .or_else(|| {
                matches!(res, "cpu" | "memory" | "ephemeral-storage")
                    .then(|| {
                        pod.spec
                            .resources
                            .as_deref()
                            .and_then(|r| quantity_of(r, "limits", res))
                            .filter(|q| !q.is_zero())
                    })
                    .flatten()
            })
    } else {
        quantity_of(&c.resources, which, res)
    };
    match res {
        "cpu" => {
            let milli = q
                .and_then(|q| q.as_milli_i64())
                .unwrap_or(if which == "limits" {
                    facts.node_cpu_millis
                } else {
                    0
                });
            let div = sel
                .divisor
                .as_milli_i64()
                .filter(|d| *d > 0)
                .unwrap_or(1000);
            Ok(ceil_div(i128::from(milli), i128::from(div)).to_string())
        }
        // Hugepages are never overcommitted, so upstream gives them no default.
        _ if matches!(res, "memory" | "ephemeral-storage") || res.starts_with("hugepages-") => {
            let default = match (which, res) {
                ("limits", "memory") => facts.node_memory_bytes,
                ("limits", "ephemeral-storage") => facts.node_ephemeral_storage_bytes,
                _ => 0,
            };
            let bytes = q.and_then(|q| q.as_bytes_i64()).unwrap_or(default);
            let div = sel.divisor.as_bytes_i64().filter(|d| *d > 0).unwrap_or(1);
            Ok(ceil_div(i128::from(bytes), i128::from(div)).to_string())
        }
        other => Err(err(
            ErrorKind::Config,
            format!("unsupported resource {other:?}"),
        )),
    }
}

/// `$(VAR)` expansion (upstream `expansion.Expand`): `$$` escapes, unknown
/// references are left verbatim.
#[must_use]
pub fn expand(input: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let rest = input.get(i..).unwrap_or_default();
        if rest.starts_with("$$") {
            out.push('$');
            i += 2;
            continue;
        }
        if rest.starts_with("$(") {
            if let Some(end) = rest.find(')') {
                let name = rest.get(2..end).unwrap_or_default();
                if let Some(v) = lookup(name) {
                    out.push_str(&v);
                } else {
                    out.push_str(rest.get(..=end).unwrap_or_default());
                }
                i += end + 1;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8().max(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expansion_matches_upstream() {
        let lookup = |k: &str| (k == "A").then(|| "x".to_owned());
        assert_eq!(expand("$(A)-$(B)-$$(A)-é", &lookup), "x-$(B)-$(A)-é");
        assert_eq!(expand("$(A", &lookup), "$(A");
    }

    #[test]
    fn dual_stack_host_fields() {
        let pod = v1::Pod::default();
        let mut facts = PodRuntimeFacts {
            host_ip: "192.0.2.1".into(),
            ..Default::default()
        };
        assert_eq!(
            field_ref_value(&pod, "status.hostIPs", &facts).unwrap(),
            "192.0.2.1"
        );
        facts.secondary_host_ip = Some("fd77:1::1".into());
        assert_eq!(
            field_ref_value(&pod, "status.hostIP", &facts).unwrap(),
            "192.0.2.1"
        );
        assert_eq!(
            field_ref_value(&pod, "status.hostIPs", &facts).unwrap(),
            "192.0.2.1,fd77:1::1"
        );
    }

    #[test]
    fn field_refs() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.metadata.labels = Some([("app".to_owned(), "web".to_owned())].into());
        let facts = PodRuntimeFacts {
            pod_ips: vec!["10.0.0.2".to_owned()],
            ..PodRuntimeFacts::default()
        };
        assert_eq!(field_ref_value(&pod, "metadata.name", &facts).unwrap(), "p");
        assert_eq!(
            field_ref_value(&pod, "metadata.labels['app']", &facts).unwrap(),
            "web"
        );
        assert_eq!(
            field_ref_value(&pod, "status.podIP", &facts).unwrap(),
            "10.0.0.2"
        );
        assert!(field_ref_value(&pod, "spec.bogus", &facts).is_err());
    }

    #[test]
    fn resource_field_falls_back_to_pod_level_limits_then_node_allocatable() {
        let mut pod = v1::Pod::default();
        pod.spec.containers = Some(vec![v1::Container {
            name: "app".to_owned(),
            ..v1::Container::default()
        }]);
        pod.spec.resources = Some(Box::new(v1::ResourceRequirements {
            limits: Some(
                [(
                    "cpu".to_owned(),
                    Quantity::parse("2").expect("cpu quantity"),
                )]
                .into(),
            ),
            ..v1::ResourceRequirements::default()
        }));
        let facts = PodRuntimeFacts {
            node_cpu_millis: 4_000,
            node_memory_bytes: 16_000_000_000,
            ..PodRuntimeFacts::default()
        };
        let cpu_sel = v1::ResourceFieldSelector {
            resource: "limits.cpu".to_owned(),
            ..v1::ResourceFieldSelector::default()
        };
        let mem_sel = v1::ResourceFieldSelector {
            resource: "limits.memory".to_owned(),
            ..v1::ResourceFieldSelector::default()
        };
        assert_eq!(
            resource_field_value(&pod, "app", &cpu_sel, &facts).unwrap(),
            "2"
        );
        assert_eq!(
            resource_field_value(&pod, "app", &mem_sel, &facts).unwrap(),
            "16000000000"
        );
    }

    #[test]
    fn ephemeral_storage_defaults_like_memory_and_hugepages_have_no_default() {
        let list = |res: &str, q: &str| {
            Some([(res.to_owned(), Quantity::parse(q).expect("quantity"))].into())
        };
        let mut pod = v1::Pod::default();
        let mut hugepages = v1::Container {
            name: "huge".to_owned(),
            ..v1::Container::default()
        };
        hugepages.resources.limits = list("hugepages-2Mi", "5Mi");
        hugepages.resources.requests = list("hugepages-2Mi", "4Mi");
        let mut stored = v1::Container {
            name: "stored".to_owned(),
            ..v1::Container::default()
        };
        stored.resources.limits = list("ephemeral-storage", "64Mi");
        pod.spec.containers = Some(vec![hugepages, stored]);
        let facts = PodRuntimeFacts {
            node_memory_bytes: 7,
            node_ephemeral_storage_bytes: 20 << 30,
            ..PodRuntimeFacts::default()
        };
        let value = |pod: &v1::Pod, container: &str, resource: &str, divisor: &str| {
            let sel = v1::ResourceFieldSelector {
                resource: resource.to_owned(),
                divisor: Quantity::parse(divisor).expect("divisor"),
                ..v1::ResourceFieldSelector::default()
            };
            resource_field_value(pod, container, &sel, &facts).expect("supported")
        };
        for (container, resource, divisor, want) in [
            ("stored", "limits.ephemeral-storage", "1Mi", "64"),
            ("huge", "limits.ephemeral-storage", "1Gi", "20"),
            ("huge", "requests.ephemeral-storage", "1", "0"),
            ("huge", "limits.hugepages-2Mi", "1Mi", "5"),
            ("huge", "limits.hugepages-2Mi", "2Mi", "3"), // rounded up
            ("huge", "requests.hugepages-2Mi", "0", "4194304"),
            ("stored", "limits.hugepages-2Mi", "1", "0"),
            ("stored", "requests.hugepages-1Gi", "1", "0"),
        ] {
            let got = value(&pod, container, resource, divisor);
            assert_eq!(got, want, "{container} {resource} / {divisor}");
        }
        pod.spec.resources = Some(Box::new(v1::ResourceRequirements {
            limits: list("ephemeral-storage", "2Gi"),
            ..v1::ResourceRequirements::default()
        }));
        assert_eq!(value(&pod, "huge", "limits.ephemeral-storage", "1Gi"), "2");
    }

    #[test]
    fn resource_field_limit_fallback_matrix_filters_explicit_zero() {
        let facts = PodRuntimeFacts {
            node_cpu_millis: 4_000,
            node_memory_bytes: 16_000_000_000,
            ..PodRuntimeFacts::default()
        };
        let cpu_sel = v1::ResourceFieldSelector {
            resource: "limits.cpu".to_owned(),
            ..v1::ResourceFieldSelector::default()
        };
        let mem_sel = v1::ResourceFieldSelector {
            resource: "limits.memory".to_owned(),
            ..v1::ResourceFieldSelector::default()
        };
        let req_cpu_sel = v1::ResourceFieldSelector {
            resource: "requests.cpu".to_owned(),
            ..v1::ResourceFieldSelector::default()
        };

        let make_pod = |ctr_cpu: Option<&str>,
                        pod_cpu: Option<&str>,
                        ctr_mem: Option<&str>,
                        pod_mem: Option<&str>| {
            let mut ctr_limits = std::collections::BTreeMap::new();
            if let Some(v) = ctr_cpu {
                ctr_limits.insert("cpu".to_owned(), Quantity::parse(v).unwrap());
            }
            if let Some(v) = ctr_mem {
                ctr_limits.insert("memory".to_owned(), Quantity::parse(v).unwrap());
            }
            let mut pod_limits = std::collections::BTreeMap::new();
            if let Some(v) = pod_cpu {
                pod_limits.insert("cpu".to_owned(), Quantity::parse(v).unwrap());
            }
            if let Some(v) = pod_mem {
                pod_limits.insert("memory".to_owned(), Quantity::parse(v).unwrap());
            }
            let mut pod = v1::Pod::default();
            pod.spec.containers = Some(vec![v1::Container {
                name: "app".to_owned(),
                resources: v1::ResourceRequirements {
                    limits: (!ctr_limits.is_empty()).then_some(ctr_limits),
                    requests: Some([("cpu".to_owned(), Quantity::parse("0").unwrap())].into()),
                    ..v1::ResourceRequirements::default()
                },
                ..v1::Container::default()
            }]);
            if !pod_limits.is_empty() {
                pod.spec.resources = Some(Box::new(v1::ResourceRequirements {
                    limits: Some(pod_limits),
                    ..v1::ResourceRequirements::default()
                }));
            }
            pod
        };

        // Complete 3x3 matrix: container in {absent, 0, positive} x pod in {absent, 0, positive}.
        let cpu_cases = [
            (None, None, "4"),
            (None, Some("0"), "4"),
            (None, Some("0m"), "4"),
            (None, Some("2"), "2"),
            (Some("0"), None, "4"),
            (Some("0m"), Some("0"), "4"),
            (Some("0"), Some("2"), "2"),
            (Some("1"), None, "1"),
            (Some("1"), Some("0"), "1"),
            (Some("1"), Some("2"), "1"),
        ];
        for (ctr_cpu, pod_cpu, want) in cpu_cases {
            let pod = make_pod(ctr_cpu, pod_cpu, None, None);
            assert_eq!(
                resource_field_value(&pod, "app", &cpu_sel, &facts).unwrap(),
                want,
                "limits.cpu for ctr={ctr_cpu:?} pod={pod_cpu:?}"
            );
            // requests.cpu=0 never falls back to pod limit or node allocatable.
            assert_eq!(
                resource_field_value(&pod, "app", &req_cpu_sel, &facts).unwrap(),
                "0",
                "requests.cpu for ctr={ctr_cpu:?} pod={pod_cpu:?}"
            );
        }

        let mem_cases = [
            (None, None, "16000000000"),
            (None, Some("0"), "16000000000"),
            (None, Some("0Mi"), "16000000000"),
            (None, Some("512Mi"), "536870912"),
            (Some("0"), None, "16000000000"),
            (Some("0Mi"), Some("0"), "16000000000"),
            (Some("0"), Some("512Mi"), "536870912"),
            (Some("256Mi"), None, "268435456"),
            (Some("256Mi"), Some("0"), "268435456"),
            (Some("256Mi"), Some("512Mi"), "268435456"),
        ];
        for (ctr_mem, pod_mem, want) in mem_cases {
            let pod = make_pod(None, None, ctr_mem, pod_mem);
            assert_eq!(
                resource_field_value(&pod, "app", &mem_sel, &facts).unwrap(),
                want,
                "limits.memory for ctr={ctr_mem:?} pod={pod_mem:?}"
            );
        }
    }
}
