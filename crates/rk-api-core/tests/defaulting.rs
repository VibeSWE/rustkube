//! Defaulting properties: every `apply_defaults_*` is idempotent, never
//! overrides a set field, and agrees with the literal rows of the
//! generated `DEFAULTS` table.

#[path = "support/fixtures.rs"]
mod fixtures;
#[path = "support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_core::core_v1::{
    self, ConfigMap, Container, ContainerPort, HTTPGetAction, Pod, PodSpec, Probe, ProbeHandler,
    Secret, Service, ServicePort, Volume, VolumeSource,
};
use rk_api_core::defaults::{
    apply_defaults_config_map, apply_defaults_limit_range, apply_defaults_persistent_volume_claim,
    apply_defaults_pod, apply_defaults_pod_status, apply_defaults_secret, apply_defaults_service,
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
            svc.spec.type_ = ty.to_owned();
            svc.spec.session_affinity = affinity.to_owned();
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
