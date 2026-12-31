//! Defaulting properties: every `apply_defaults_*` is idempotent, never
//! overrides a set field, and agrees with the literal rows of the
//! generated `DEFAULTS` table.

#[path = "support/fixtures.rs"]
mod fixtures;
#[path = "support/wire.rs"]
mod wire;
// Pod defaulting / update allocation probes and byte-identity goldens (this
// binary's global allocator lives there).
mod probes;

use proptest::prelude::*;
use rk_api_core::core_v1::{
    self, ConfigMap, Container, ContainerPort, HTTPGetAction, Pod, PodSpec, Probe, ProbeHandler,
    Secret, Service, ServicePort, Volume, VolumeSource,
};
use rk_api_core::defaults::{
    apply_defaults_config_map, apply_defaults_limit_range, apply_defaults_persistent_volume,
    apply_defaults_persistent_volume_claim, apply_defaults_pod, apply_defaults_pod_status,
    apply_defaults_pod_template, apply_defaults_secret, apply_defaults_service,
    apply_service_ip_family_policy_default,
};
use rk_api_meta::IntOrString;

fn tables() -> wire::Tables {
    wire::Tables {
        defaults: &core_v1::DEFAULTS,
        name: core_v1::name,
    }
}

fn opt_str() -> impl Strategy<Value = String> {
    prop_oneof![Just(String::new()), "[A-Za-z]{1,10}"]
}

/// Pods with a mix of set and unset defaultable fields.
fn arb_pod() -> impl Strategy<Value = Pod> {
    (
        opt_str(),
        opt_str(),
        prop::option::of(-5_i64..120),
        prop::option::of(any::<bool>()),
        "[a-z]{1,8}(:[a-z0-9.]{1,6})?(@sha256:[0-9a-f]{8})?",
        prop::option::of(1_i32..65_535),
        any::<bool>(),
    )
        .prop_map(|(restart, dns, grace, links, image, port, host_net)| {
            let container = Container {
                name: "c".to_owned(),
                image,
                ports: port
                    .map(|p| ContainerPort {
                        container_port: p,
                        ..ContainerPort::default()
                    })
                    .into_iter()
                    .collect(),
                resources: rk_api_core::core_v1::ResourceRequirements {
                    limits: Some(fixtures::resources(&[("cpu", "1500u"), ("memory", "1Gi")])),
                    ..Default::default()
                },
                readiness_probe: Some(Box::new(Probe {
                    probe_handler: ProbeHandler {
                        http_get: Some(Box::new(HTTPGetAction {
                            port: IntOrString::from(80),
                            ..HTTPGetAction::default()
                        })),
                        ..ProbeHandler::default()
                    },
                    ..Probe::default()
                })),
                ..Container::default()
            };
            Pod {
                spec: PodSpec {
                    containers: Some(vec![container]),
                    volumes: vec![Volume {
                        name: "v".to_owned(),
                        volume_source: VolumeSource::default(),
                    }],
                    restart_policy: restart,
                    dns_policy: dns,
                    termination_grace_period_seconds: grace,
                    enable_service_links: links,
                    host_network: host_net,
                    ..PodSpec::default()
                },
                ..Pod::default()
            }
        })
}

fn arb_service() -> impl Strategy<Value = Service> {
    (
        prop::sample::select(vec![
            "",
            "ClusterIP",
            "NodePort",
            "LoadBalancer",
            "ExternalName",
        ]),
        opt_str(),
        prop::option::of(1_i32..65_535),
        prop::sample::select(vec!["", "None", "ClientIP"]),
    )
        .prop_map(|(ty, proto, target, affinity)| {
            let mut svc = Service::default();
            ty.clone_into(&mut svc.spec.type_);
            affinity.clone_into(&mut svc.spec.session_affinity);
            svc.spec.ports = vec![ServicePort {
                port: 80,
                protocol: proto,
                target_port: target.map_or_else(IntOrString::default, IntOrString::from),
                ..ServicePort::default()
            }];
            svc
        })
}

fn idempotent<T: Clone + PartialEq + std::fmt::Debug>(
    mut v: T,
    f: fn(&mut T),
) -> Result<T, TestCaseError> {
    f(&mut v);
    let once = v.clone();
    f(&mut v);
    prop_assert_eq!(&v, &once);
    Ok(once)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn pod_defaulting_is_idempotent(pod in arb_pod()) {
        let restart = pod.spec.restart_policy.clone();
        let d = idempotent(pod, apply_defaults_pod)?;
        if !restart.is_empty() {
            prop_assert_eq!(&d.spec.restart_policy, &restart);
        }
        prop_assert!(d.spec.termination_grace_period_seconds.is_some_and(|g| g >= 0));
    }

    #[test]
    fn service_defaulting_is_idempotent(svc in arb_service()) {
        let d = idempotent(svc, apply_defaults_service)?;
        prop_assert!(!d.spec.type_.is_empty());
        prop_assert!(d.spec.ports.iter().all(|p| !p.protocol.is_empty()));
    }

    #[test]
    fn secret_and_config_map_defaulting_is_idempotent(ty in opt_str()) {
        let s = idempotent(Secret { type_: ty.clone(), ..Secret::default() }, apply_defaults_secret)?;
        prop_assert_eq!(s.type_, if ty.is_empty() { "Opaque".to_owned() } else { ty });
        let cm = idempotent(ConfigMap::default(), apply_defaults_config_map)?;
        prop_assert!(cm.data.is_some());
    }
}

/// A defaulted skeleton pod reaches the messages most `DEFAULTS` literal
/// rows target; every one of them must hold.
#[test]
fn pod_defaults_agree_with_generated_table() {
    let mut pod = fixtures::pod();
    pod.spec = PodSpec {
        containers: pod.spec.containers.clone(),
        ..PodSpec::default()
    };
    for c in pod.spec.containers.iter_mut().flatten() {
        c.termination_message_path.clear();
        c.termination_message_policy.clear();
        c.liveness_probe = Some(Box::new(Probe {
            probe_handler: ProbeHandler {
                http_get: Some(Box::new(HTTPGetAction {
                    port: IntOrString::from(8080),
                    ..HTTPGetAction::default()
                })),
                ..ProbeHandler::default()
            },
            ..Probe::default()
        }));
    }
    pod.spec.volumes = [
        "secret",
        "configMap",
        "rbd",
        "azureDisk",
        "iscsi",
        "scaleIO",
        "downwardAPI",
        "projected",
        "hostPath",
    ]
    .iter()
    .map(|kind| Volume {
        name: (*kind).to_lowercase(),
        volume_source: volume_of(kind),
    })
    .collect();
    apply_defaults_pod(&mut pod);
    let audit = wire::audit_defaults(&pod, tables());
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert!(audit.checked.len() >= 25, "{:#?}", audit.checked);
}

fn volume_of(kind: &str) -> VolumeSource {
    let mut s = VolumeSource::default();
    match kind {
        "secret" => s.secret = Some(Box::default()),
        "configMap" => s.config_map = Some(Box::default()),
        "rbd" => s.rbd = Some(Box::default()),
        "azureDisk" => s.azure_disk = Some(Box::default()),
        "iscsi" => s.iscsi = Some(Box::default()),
        "scaleIO" => s.scale_io = Some(Box::default()),
        "downwardAPI" => s.downward_api = Some(Box::default()),
        "projected" => s.projected = Some(Box::default()),
        _ => s.host_path = Some(Box::default()),
    }
    s
}

#[test]
fn service_defaults_agree_with_generated_table() {
    let mut svc = Service::default();
    svc.spec.ports = vec![ServicePort {
        port: 443,
        ..ServicePort::default()
    }];
    apply_defaults_service(&mut svc);
    let audit = wire::audit_defaults(&svc, tables());
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert_eq!(
        svc.spec.ports.first().map(|p| p.target_port.int_val()),
        Some(443)
    );
}

#[test]
fn service_ip_family_policy_is_not_stamped_by_defaulting() {
    let mut svc = Service::default();
    svc.spec.cluster_ip = "None".into();
    apply_defaults_service(&mut svc);
    assert_eq!(svc.spec.ip_family_policy, None);
    // The allocator's `initIPFamilyFields`: headless + selectorless is
    // `RequireDualStack`, ...
    apply_service_ip_family_policy_default(&mut svc, None);
    assert_eq!(
        svc.spec.ip_family_policy.as_deref(),
        Some("RequireDualStack")
    );
    // ... a ClusterIP Service `SingleStack`, ...
    let mut plain = fixtures::service();
    plain.spec.ip_family_policy = None;
    apply_service_ip_family_policy_default(&mut plain, None);
    assert_eq!(plain.spec.ip_family_policy.as_deref(), Some("SingleStack"));
    // ... an update inherits the stored policy, ...
    let mut old = fixtures::service();
    old.spec.ip_family_policy = Some("PreferDualStack".into());
    let mut new = old.clone();
    new.spec.ip_family_policy = None;
    apply_service_ip_family_policy_default(&mut new, Some(&old));
    assert_eq!(
        new.spec.ip_family_policy.as_deref(),
        Some("PreferDualStack")
    );
    // ... and ExternalName Services never get one.
    let mut ext = Service::default();
    ext.spec.type_ = "ExternalName".into();
    apply_service_ip_family_policy_default(&mut ext, None);
    assert_eq!(ext.spec.ip_family_policy, None);
}

#[test]
fn pod_status_pod_ip_is_authoritative() {
    let mut st = core_v1::PodStatus {
        pod_ip: "10.0.0.1".into(),
        pod_ips: vec![core_v1::PodIP {
            ip: "10.0.0.2".into(),
        }],
        ..core_v1::PodStatus::default()
    };
    apply_defaults_pod_status(&mut st);
    assert_eq!(
        st.pod_ips.iter().map(|p| p.ip.as_str()).collect::<Vec<_>>(),
        ["10.0.0.1"]
    );
    let mut only_list = core_v1::PodStatus {
        pod_ips: vec![core_v1::PodIP {
            ip: "fd00::1".into(),
        }],
        ..core_v1::PodStatus::default()
    };
    apply_defaults_pod_status(&mut only_list);
    assert_eq!(only_list.pod_ip, "fd00::1");
    let mut only_ip = core_v1::PodStatus {
        pod_ip: "10.0.0.3".into(),
        ..core_v1::PodStatus::default()
    };
    apply_defaults_pod_status(&mut only_ip);
    assert_eq!(only_ip.pod_ips.len(), 1);
}

#[test]
fn image_pull_policy_digest_forms() {
    let policy = |image: &str| {
        let mut pod = fixtures::pod();
        if let Some(c) = pod.spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.image = image.into();
            c.image_pull_policy.clear();
        }
        apply_defaults_pod(&mut pod);
        pod.spec
            .containers
            .and_then(|c| c.into_iter().next())
            .map(|c| c.image_pull_policy)
            .unwrap_or_default()
    };
    let hex64 = "0123456789abcdef".repeat(4);
    // `ParseImageName` keeps an explicit `latest` tag next to a digest.
    assert_eq!(policy(&format!("nginx:latest@sha256:{hex64}")), "Always");
    assert_eq!(policy(&format!("nginx@sha256:{hex64}")), "IfNotPresent");
    // A malformed digest leaves the reference unparseable: `IfNotPresent`
    // without the `:latest` → `Always` rule.
    assert_eq!(
        policy(&format!("nginx:latest@sha256:{}", &hex64[..32])),
        "IfNotPresent"
    );
    assert_eq!(policy("nginx:latest"), "Always");
}

#[test]
fn persistent_volume_claim_defaults() {
    let mut pvc = core_v1::PersistentVolumeClaim::default();
    apply_defaults_persistent_volume_claim(&mut pvc);
    assert_eq!(pvc.spec.volume_mode.as_deref(), Some("Filesystem"));
    assert_eq!(pvc.status.phase, "Pending");
    let once = pvc.clone();
    apply_defaults_persistent_volume_claim(&mut pvc);
    assert_eq!(pvc, once);
    let audit = wire::audit_defaults(&pvc, tables());
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
}

#[test]
fn limit_range_defaults() {
    let mut lr = core_v1::LimitRange {
        spec: core_v1::LimitRangeSpec {
            limits: Some(vec![
                // Container max-only: default <- max, defaultRequest <- default (== max).
                core_v1::LimitRangeItem {
                    type_: "Container".into(),
                    max: Some(fixtures::resources(&[("cpu", "500m"), ("memory", "256Mi")])),
                    ..core_v1::LimitRangeItem::default()
                },
                // Container with explicit default + min + sub-milli quantity:
                // explicit values preserved; missing defaultRequest inherits default, then min.
                core_v1::LimitRangeItem {
                    type_: "Container".into(),
                    max: Some(fixtures::resources(&[("cpu", "1")])),
                    default: Some(fixtures::resources(&[("cpu", "250m")])),
                    min: Some(fixtures::resources(&[("memory", "1500u")])),
                    ..core_v1::LimitRangeItem::default()
                },
                // Pod item: never populates default/defaultRequest, still rounds sub-milli.
                core_v1::LimitRangeItem {
                    type_: "Pod".into(),
                    max: Some(fixtures::resources(&[("cpu", "1500u")])),
                    ..core_v1::LimitRangeItem::default()
                },
            ]),
        },
        ..core_v1::LimitRange::default()
    };

    apply_defaults_limit_range(&mut lr);
    let items = lr.spec.limits.as_ref().expect("limits");
    let c0 = &items[0];
    assert_eq!(c0.default, c0.max);
    assert_eq!(c0.default_request, c0.max);

    let c1 = &items[1];
    assert_eq!(
        c1.default
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("250m")
    );
    assert_eq!(
        c1.default_request
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("250m")
    );
    assert_eq!(
        c1.default_request
            .as_ref()
            .and_then(|m| m.get("memory"))
            .map(rk_api_meta::Quantity::as_str),
        Some("2m")
    );
    assert!(
        c1.default
            .as_ref()
            .is_none_or(|m| !m.contains_key("memory"))
    );

    let pod_item = &items[2];
    assert!(pod_item.default.is_none());
    assert!(pod_item.default_request.is_none());
    assert_eq!(
        pod_item
            .max
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("2m")
    );

    // Idempotent.
    let once = lr.clone();
    apply_defaults_limit_range(&mut lr);
    assert_eq!(lr, once);
}

#[test]
fn persistent_volume_defaults() {
    let mut pv = core_v1::PersistentVolume::default();
    pv.spec.persistent_volume_source.host_path = Some(Box::new(core_v1::HostPathVolumeSource {
        path: "/tmp/pv".to_owned(),
        type_: None,
    }));
    apply_defaults_persistent_volume(&mut pv);
    assert_eq!(pv.spec.volume_mode.as_deref(), Some("Filesystem"));
    assert_eq!(pv.spec.persistent_volume_reclaim_policy, "Retain");
    assert_eq!(pv.status.phase, "Pending");
    assert_eq!(
        pv.spec
            .persistent_volume_source
            .host_path
            .as_deref()
            .and_then(|h| h.type_.as_deref()),
        Some("")
    );
    let once = pv.clone();
    apply_defaults_persistent_volume(&mut pv);
    assert_eq!(pv, once);
    let audit = wire::audit_defaults(&pv, tables());
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
}

#[test]
fn pod_template_defaults() {
    let mut pt = core_v1::PodTemplate::default();
    pt.template.spec.containers = Some(vec![core_v1::Container {
        name: "app".to_owned(),
        image: "nginx".to_owned(),
        ..core_v1::Container::default()
    }]);
    apply_defaults_pod_template(&mut pt);
    assert_eq!(pt.template.spec.dns_policy, "ClusterFirst");
    assert_eq!(pt.template.spec.restart_policy, "Always");
    assert_eq!(pt.template.spec.termination_grace_period_seconds, Some(30));
    assert_eq!(
        pt.template
            .spec
            .containers
            .as_ref()
            .and_then(|cs| cs.first())
            .map(|c| c.image_pull_policy.as_str()),
        Some("Always")
    );
    let once = pt.clone();
    apply_defaults_pod_template(&mut pt);
    assert_eq!(pt, once);
}

#[test]
fn pod_template_ephemeral_pvc_quantities_normalised() {
    use std::collections::BTreeMap;

    let mut reqs = BTreeMap::new();
    reqs.insert(
        "storage".to_owned(),
        rk_api_meta::Quantity::parse("1.0001").expect("qty"),
    );
    let mut lims = BTreeMap::new();
    lims.insert(
        "storage".to_owned(),
        rk_api_meta::Quantity::parse("2.0001").expect("qty"),
    );
    let mut pt = core_v1::PodTemplate::default();
    pt.template.spec.volumes = vec![core_v1::Volume {
        name: "scratch".to_owned(),
        volume_source: core_v1::VolumeSource {
            ephemeral: Some(Box::new(core_v1::EphemeralVolumeSource {
                volume_claim_template: Some(Box::new(core_v1::PersistentVolumeClaimTemplate {
                    metadata: rk_api_meta::ObjectMeta::default(),
                    spec: core_v1::PersistentVolumeClaimSpec {
                        resources: core_v1::VolumeResourceRequirements {
                            limits: Some(lims),
                            requests: Some(reqs),
                        },
                        ..Default::default()
                    },
                })),
            })),
            ..Default::default()
        },
    }];
    apply_defaults_pod_template(&mut pt);
    let pvc_spec = &pt
        .template
        .spec
        .volumes
        .first()
        .and_then(|v| v.volume_source.ephemeral.as_deref())
        .and_then(|e| e.volume_claim_template.as_deref())
        .expect("ephemeral pvc template")
        .spec;
    assert_eq!(pvc_spec.volume_mode.as_deref(), Some("Filesystem"));
    assert_eq!(
        pvc_spec
            .resources
            .requests
            .as_ref()
            .and_then(|m| m.get("storage"))
            .map(rk_api_meta::Quantity::as_str),
        Some("1001m")
    );
    assert_eq!(
        pvc_spec
            .resources
            .limits
            .as_ref()
            .and_then(|m| m.get("storage"))
            .map(rk_api_meta::Quantity::as_str),
        Some("2001m")
    );
}

/// Upstream `PodLevelResourcesFixDefaulting`: a partial pod-level request
/// (`cpu: 50m` only) gets missing requests from aggregated container
/// requests and missing limits from container limits (max with request), and
/// a second defaulting pass is stable.
#[test]
fn pod_level_resources_default_missing_requests_and_limits_idempotent() {
    use std::collections::BTreeMap;

    let q = |s: &str| rk_api_meta::Quantity::parse(s).expect("qty");
    let one = |k: &str, v: &str| BTreeMap::from([(k.to_owned(), q(v))]);
    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![Container {
        name: "c1".to_owned(),
        image: "img".to_owned(),
        resources: core_v1::ResourceRequirements {
            requests: Some(BTreeMap::from([
                ("cpu".to_owned(), q("50m")),
                ("memory".to_owned(), q("50Mi")),
            ])),
            limits: Some(BTreeMap::from([
                ("cpu".to_owned(), q("50m")),
                ("memory".to_owned(), q("50Mi")),
            ])),
            ..Default::default()
        },
        ..Container::default()
    }]);
    pod.spec.resources = Some(Box::new(core_v1::ResourceRequirements {
        requests: Some(one("cpu", "50m")),
        limits: None,
        ..Default::default()
    }));
    rk_api_core::defaults::default_pod_level_resources(&mut pod);
    let res = pod.spec.resources.as_deref().expect("pod resources");
    let reqs = res.requests.as_ref().expect("requests");
    let lims = res.limits.as_ref().expect("limits");
    assert_eq!(
        reqs.get("cpu").map(rk_api_meta::Quantity::as_str),
        Some("50m")
    );
    assert_eq!(
        reqs.get("memory").map(rk_api_meta::Quantity::as_str),
        Some("50Mi")
    );
    assert_eq!(
        lims.get("cpu").map(rk_api_meta::Quantity::as_str),
        Some("50m")
    );
    assert_eq!(
        lims.get("memory").map(rk_api_meta::Quantity::as_str),
        Some("50Mi")
    );
    let once = pod.clone();
    rk_api_core::defaults::default_pod_level_resources(&mut pod);
    assert_eq!(pod, once);
}

/// `namespaceStrategy.PrepareForCreate` (v1.38.0) replaces the whole status
/// with `{phase: Active}`, and appends the `kubernetes` finalizer once.
#[test]
fn namespace_create_resets_client_status() {
    let mut ns = core_v1::Namespace::default();
    ns.spec.finalizers = vec!["example.com/hold".to_owned()];
    ns.status.phase = "Terminating".to_owned();
    ns.status.conditions = vec![core_v1::NamespaceCondition {
        type_: "NamespaceContentRemaining".to_owned(),
        status: "True".to_owned(),
        ..Default::default()
    }];
    rk_api_core::defaults::prepare_namespace_for_create(&mut ns);
    assert_eq!(
        ns.status,
        core_v1::NamespaceStatus {
            phase: "Active".to_owned(),
            ..Default::default()
        }
    );
    assert_eq!(ns.spec.finalizers, ["example.com/hold", "kubernetes"]);
    let once = ns.clone();
    rk_api_core::defaults::prepare_namespace_for_create(&mut ns);
    assert_eq!(ns, once);
}
