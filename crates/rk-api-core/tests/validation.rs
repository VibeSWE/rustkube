//! Validation invariants: valid fixtures pass, each boundary fails with the
//! exact upstream field path and error type, the 422 `Status` is
//! upstream-shaped, and no input panics.

#[path = "support/fixtures.rs"]
mod fixtures;

use proptest::prelude::*;
use rk_api_core::core_v1::{
    Binding, ConfigMap, Container, ContainerPort, EndpointAddress, EndpointPort, EndpointSubset,
    Endpoints, Namespace, Node, NodeSpec, ObjectReference, Secret, ServiceAccount,
    SessionAffinityConfig, Taint, VolumeMount,
};
use rk_api_core::core_v1::{
    ConfigMapEnvSource, ContainerRestartRule, EnvFromSource, LocalObjectReference, NodeAddress,
    PodDNSConfig, PodSchedulingGate, PodSecurityContext, ProjectedVolumeSource,
    ResourceRequirements, SeccompProfile, SecurityContext, Service, ServiceAccountTokenProjection,
    Volume, VolumeDevice, VolumeProjection, VolumeSource,
};
use rk_api_core::validation::{
    ErrorList, FieldError, FieldErrorType as T, MIRROR_POD_ANNOTATION_KEY, POD_DELETION_COST,
    PodValidationOptions, ServiceValidationOptions, validate_binding, validate_config_map,
    validate_config_map_update, validate_endpoints, validate_namespace, validate_node,
    validate_node_update, validate_pod, validate_pod_specific_annotation_updates,
    validate_pod_template_spec, validate_pod_template_spec_with_options, validate_pod_update,
    validate_secret, validate_secret_update, validate_service, validate_service_account,
    validate_service_update, validate_service_update_with_options, validate_service_with_options,
};
use rk_api_meta::validation::FieldPath;
use rk_api_meta::{GroupResource, ObjectMeta, Quantity};

#[track_caller]
fn assert_only(errs: &ErrorList, ty: T, field: &str) {
    assert!(errs.contains(ty, field), "missing {ty:?} {field} in {errs}");
    assert!(
        errs.iter().all(|e| e.field == field),
        "unexpected extra errors: {errs}"
    );
}

#[track_caller]
fn assert_valid(errs: &ErrorList) {
    assert!(errs.is_empty(), "{errs}");
}

fn cluster_meta(name: &str) -> ObjectMeta {
    ObjectMeta {
        namespace: String::new(),
        ..fixtures::meta(name, "", &[])
    }
}

#[test]
fn fixtures_are_valid() {
    assert_valid(&validate_pod(&fixtures::pod()));
    assert_valid(&validate_service(&fixtures::service()));
    assert_valid(&validate_config_map(&ConfigMap {
        metadata: fixtures::meta("c", "default", &[]),
        ..ConfigMap::default()
    }));
    assert_valid(&validate_secret(&Secret {
        metadata: fixtures::meta("s", "default", &[]),
        type_: "Opaque".to_owned(),
        ..Secret::default()
    }));
    assert_valid(&validate_namespace(&Namespace {
        metadata: cluster_meta("team-a"),
        ..Namespace::default()
    }));
    assert_valid(&validate_node(&Node {
        metadata: cluster_meta("node-1.example.com"),
        spec: NodeSpec {
            pod_cidrs: vec!["10.244.1.0/24".to_owned(), "fd00:1::/64".to_owned()],
            ..NodeSpec::default()
        },
        ..Node::default()
    }));
    assert_valid(&validate_service_account(&ServiceAccount {
        metadata: fixtures::meta("web", "default", &[]),
        ..ServiceAccount::default()
    }));
    assert_valid(&validate_binding(&Binding {
        target: ObjectReference {
            kind: "Node".to_owned(),
            name: "node-1".to_owned(),
            ..ObjectReference::default()
        },
        ..Binding::default()
    }));
}

#[test]
fn pod_name_length_boundary() {
    let mut pod = fixtures::pod();
    pod.metadata.name = "a".repeat(253);
    assert_valid(&validate_pod(&pod));
    pod.metadata.name.push('a');
    assert_only(&validate_pod(&pod), T::Invalid, "metadata.name");
}

#[test]
fn container_rules() {
    let with = |f: fn(&mut Container)| {
        let mut pod = fixtures::pod();
        pod.spec.containers.iter_mut().flatten().for_each(f);
        validate_pod(&pod)
    };
    assert_only(
        &with(|c| c.name.clear()),
        T::Required,
        "spec.containers[0].name",
    );
    assert_only(
        &with(|c| c.image.clear()),
        T::Required,
        "spec.containers[0].image",
    );
    assert_only(
        &with(|c| c.image_pull_policy = "Sometimes".into()),
        T::NotSupported,
        "spec.containers[0].imagePullPolicy",
    );
    assert_only(
        &with(|c| {
            c.ports = vec![ContainerPort {
                protocol: "TCP".into(),
                ..ContainerPort::default()
            }];
        }),
        T::Required,
        "spec.containers[0].ports[0].containerPort",
    );
    assert_only(
        &with(|c| {
            c.ports = vec![ContainerPort {
                container_port: 65_536,
                protocol: "TCP".into(),
                ..ContainerPort::default()
            }];
        }),
        T::Invalid,
        "spec.containers[0].ports[0].containerPort",
    );
    assert_valid(&with(|c| {
        c.ports = vec![ContainerPort {
            container_port: 65_535,
            protocol: "TCP".into(),
            ..ContainerPort::default()
        }];
    }));
    assert_only(
        &with(|c| {
            c.volume_mounts.push(VolumeMount {
                name: "nope".into(),
                mount_path: "/x".into(),
                ..VolumeMount::default()
            });
        }),
        T::NotFound,
        "spec.containers[0].volumeMounts[1].name",
    );
    assert_only(
        &with(|c| {
            if let Some(p) = c.liveness_probe.as_deref_mut() {
                p.success_threshold = 2;
            }
        }),
        T::Invalid,
        "spec.containers[0].livenessProbe.successThreshold",
    );
    assert_only(
        &with(|c| c.resources.requests = Some(fixtures::resources(&[("cpu", "501m")]))),
        T::Invalid,
        "spec.containers[0].resources.requests",
    );
    assert_valid(&with(|c| {
        c.resources.requests = Some(fixtures::resources(&[("cpu", "0.5")]));
    }));
}

#[test]
fn duplicate_container_names() {
    let mut pod = fixtures::pod();
    if let Some(cs) = pod.spec.containers.as_mut() {
        let mut second = fixtures::container("web");
        second.ports.clear();
        cs.push(second);
    }
    assert_only(&validate_pod(&pod), T::Duplicate, "spec.containers[1].name");
}

#[test]
fn pod_spec_enums() {
    let mut pod = fixtures::pod();
    pod.spec.restart_policy = "Sometimes".into();
    let errs = validate_pod(&pod);
    assert_only(&errs, T::NotSupported, "spec.restartPolicy");
    let status = errs.to_status(GroupResource::new("", "Pod"), "web-0");
    assert_eq!((status.code, status.reason.as_str()), (422, "Invalid"));
    assert_eq!(
        status.message,
        r#"Pod "web-0" is invalid: spec.restartPolicy: Unsupported value: "Sometimes": supported values: "Always", "OnFailure", "Never""#
    );
    let cause = status
        .details
        .as_ref()
        .and_then(|d| d.causes.first())
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        (cause.reason.as_str(), cause.field.as_str()),
        ("FieldValueNotSupported", "spec.restartPolicy")
    );
}

#[test]
fn pod_update_rules() {
    let old = fixtures::pod();
    let mut new = old.clone();
    if let Some(c) = new.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.example.com/web:1.28".into();
    }
    assert_valid(&validate_pod_update(&new, &old));
    new.spec.node_name = "node-2".into();
    assert_only(&validate_pod_update(&new, &old), T::Forbidden, "spec");
    let mut grown = old.clone();
    if let Some(cs) = grown.spec.containers.as_mut() {
        let mut c = fixtures::container("sidecar");
        c.ports.clear();
        cs.push(c);
    }
    assert!(validate_pod_update(&grown, &old).contains(T::Forbidden, "spec.containers"));
}

#[test]
fn service_rules() {
    let with = |f: fn(&mut rk_api_core::core_v1::Service)| {
        let mut s = fixtures::service();
        f(&mut s);
        validate_service(&s)
    };
    assert_only(
        &with(|s| s.spec.ports[0].port = 0),
        T::Invalid,
        "spec.ports[0].port",
    );
    assert_only(
        &with(|s| s.spec.ports[0].node_port = 30_080),
        T::Forbidden,
        "spec.ports[0].nodePort",
    );
    assert_only(
        &with(|s| {
            let p = s.spec.ports[0].clone();
            s.spec.ports.push(rk_api_core::core_v1::ServicePort {
                name: "other".into(),
                ..p
            });
        }),
        T::Duplicate,
        "spec.ports[1]",
    );
    assert_only(
        &with(|s| s.spec.session_affinity = "ClientIP".into()),
        T::Required,
        "spec.sessionAffinityConfig",
    );
    assert_only(
        &with(|s| s.spec.session_affinity_config = Some(Box::<SessionAffinityConfig>::default())),
        T::Forbidden,
        "spec.sessionAffinityConfig",
    );
    // `RelaxedServiceNameValidation` (GA, locked on): DNS-1123 labels, so
    // a leading digit is fine but a leading dash is not.
    assert_valid(&with(|s| s.metadata.name = "9web".into()));
    assert_only(
        &with(|s| s.metadata.name = "-web".into()),
        T::Invalid,
        "metadata.name",
    );
    let old = fixtures::service();
    let mut new = old.clone();
    new.spec.cluster_ip = "10.96.0.11".into();
    new.spec.cluster_ips = vec!["10.96.0.11".into()];
    assert_only(
        &validate_service_update(&new, &old),
        T::Invalid,
        "spec.clusterIPs[0]",
    );
}

#[test]
fn config_map_rules() {
    let mut cm = ConfigMap {
        metadata: fixtures::meta("c", "default", &[]),
        ..ConfigMap::default()
    };
    cm.data = Some(fixtures::map(&[("bad key", "v")]));
    assert_only(&validate_config_map(&cm), T::Invalid, "data[bad key]");
    cm.data = Some(
        [("big".to_owned(), "x".repeat(1024 * 1024 + 1))]
            .into_iter()
            .collect(),
    );
    assert!(
        validate_config_map(&cm)
            .iter()
            .any(|e| e.type_ == T::TooLong)
    );
    let mut old = ConfigMap {
        metadata: fixtures::meta("c", "default", &[]),
        immutable: Some(true),
        ..ConfigMap::default()
    };
    old.data = Some(fixtures::map(&[("a", "1")]));
    let mut new = old.clone();
    new.data = Some(fixtures::map(&[("a", "2")]));
    assert_only(
        &validate_config_map_update(&new, &old),
        T::Forbidden,
        "data",
    );
}

#[test]
fn secret_rules() {
    let tls = Secret {
        metadata: fixtures::meta("tls", "default", &[]),
        type_: "kubernetes.io/tls".into(),
        string_data: Some(fixtures::map(&[("tls.crt", "c")])),
        ..Secret::default()
    };
    assert_only(&validate_secret(&tls), T::Required, "data[tls.key]");
    let old = Secret {
        metadata: fixtures::meta("s", "default", &[]),
        type_: "Opaque".into(),
        ..Secret::default()
    };
    let new = Secret {
        type_: "kubernetes.io/basic-auth".into(),
        data: Some(
            [("username".to_owned(), Some(b"u".to_vec()))]
                .into_iter()
                .collect(),
        ),
        ..old.clone()
    };
    assert_only(&validate_secret_update(&new, &old), T::Immutable, "type");
}

#[test]
fn namespace_node_endpoints_binding_rules() {
    assert_only(
        &validate_namespace(&Namespace {
            metadata: cluster_meta("Team_A"),
            ..Namespace::default()
        }),
        T::Invalid,
        "metadata.name",
    );
    let taint = Taint {
        key: "k".into(),
        effect: "NoSchedule".into(),
        ..Taint::default()
    };
    let node = Node {
        metadata: cluster_meta("n1"),
        spec: NodeSpec {
            taints: vec![taint.clone(), taint],
            ..NodeSpec::default()
        },
        ..Node::default()
    };
    assert_only(&validate_node(&node), T::Duplicate, "metadata.taints[1]");
    let ep = |ip: &str| Endpoints {
        metadata: fixtures::meta("web", "default", &[]),
        subsets: vec![EndpointSubset {
            addresses: vec![EndpointAddress {
                ip: ip.to_owned(),
                ..EndpointAddress::default()
            }],
            ports: vec![EndpointPort {
                port: 8080,
                protocol: "TCP".into(),
                ..EndpointPort::default()
            }],
            ..EndpointSubset::default()
        }],
        ..Endpoints::default()
    };
    assert_valid(&validate_endpoints(&ep("10.244.1.7")));
    assert_only(
        &validate_endpoints(&ep("127.0.0.1")),
        T::Invalid,
        "subsets[0].addresses[0].ip",
    );
    let mut empty = ep("10.0.0.1");
    empty.subsets[0].addresses.clear();
    assert_only(&validate_endpoints(&empty), T::Required, "subsets[0]");
    let b = Binding {
        target: ObjectReference {
            kind: "Pod".into(),
            name: "x".into(),
            ..ObjectReference::default()
        },
        ..Binding::default()
    };
    assert_only(&validate_binding(&b), T::NotSupported, "target.kind");
}

/// The first error's `ErrorBody`.
fn first_body(errs: &ErrorList) -> Option<String> {
    errs.as_slice().first().map(FieldError::body)
}

fn pod_with(f: impl FnOnce(&mut rk_api_core::core_v1::Pod)) -> ErrorList {
    let mut pod = fixtures::pod();
    f(&mut pod);
    validate_pod(&pod)
}

fn first_container(pod: &mut rk_api_core::core_v1::Pod) -> &mut Container {
    pod.spec
        .containers
        .as_mut()
        .and_then(|c| c.first_mut())
        .expect("fixture container")
}

#[test]
fn service_relaxed_names_and_update_only_checks_meta_update() {
    let mut svc = fixtures::service();
    for name in ["1-api", "1web", "123-abc"] {
        svc.metadata.name = name.into();
        assert_valid(&validate_service(&svc));
    }
    // A legacy name that is no DNS label still passes update validation:
    // `ValidateServiceUpdate` only runs `ValidateObjectMetaUpdate`.
    svc.metadata.name = "web.v1".into();
    assert_only(&validate_service(&svc), T::Invalid, "metadata.name");
    let mut new = svc.clone();
    new.metadata.labels = Some(fixtures::map(&[("tier", "front")]));
    assert_valid(&validate_service_update(&new, &svc));
}

fn load_balancer() -> Service {
    let mut svc = fixtures::service();
    svc.spec.type_ = "LoadBalancer".into();
    svc.spec.external_traffic_policy = "Local".into();
    svc.spec.health_check_node_port = 30_001;
    svc.spec.allocate_load_balancer_node_ports = Some(true);
    if let Some(p) = svc.spec.ports.first_mut() {
        p.node_port = 30_080;
    }
    svc
}

#[test]
fn service_health_check_node_port_is_immutable_and_range_is_configurable() {
    let old = load_balancer();
    assert_valid(&validate_service(&old));
    let mut new = old.clone();
    new.spec.health_check_node_port = 30_002;
    let errs = validate_service_update(&new, &old);
    assert!(
        errs.contains(T::Forbidden, "spec.healthCheckNodePort"),
        "{errs}"
    );
    let narrow = ServiceValidationOptions {
        node_port_range: 31_000..=32_000,
    };
    let errs = validate_service_with_options(&old, &narrow);
    assert!(
        errs.contains(T::Invalid, "spec.ports[0].nodePort"),
        "{errs}"
    );
    assert!(
        errs.iter().any(|e| e.body().contains(
            "provided port is not in the valid range. The range of valid ports is 31000-32000"
        )),
        "{errs}"
    );
    assert_valid(&validate_service_update_with_options(
        &old,
        &old,
        &ServiceValidationOptions::default(),
    ));
}

#[test]
fn service_release_secondary_family_requires_single_stack() {
    let mut old = fixtures::service();
    old.spec.cluster_ips = vec!["10.96.0.10".into(), "fd00::10".into()];
    old.spec.ip_families = vec!["IPv4".into(), "IPv6".into()];
    old.spec.ip_family_policy = Some("PreferDualStack".into());
    assert_valid(&validate_service(&old));
    let mut new = old.clone();
    new.spec.cluster_ips.truncate(1);
    new.spec.ip_families.truncate(1);
    let errs = validate_service_update(&new, &old);
    assert_only(&errs, T::Invalid, "spec.ipFamilyPolicy");
    assert_eq!(
        first_body(&errs).as_deref(),
        Some(
            r#"Invalid value: "PreferDualStack": must be set to 'SingleStack' when releasing the secondary clusterIP"#
        )
    );
    new.spec.ip_family_policy = Some("SingleStack".into());
    assert_valid(&validate_service_update(&new, &old));
}

#[test]
fn host_network_template_allows_host_port_zero() {
    let mut t = fixtures::pod_template();
    t.spec.host_network = true;
    let path = FieldPath::new("spec").child("template");
    // Templates (`ResourceIsPod: false`) may leave `hostPort` 0.
    assert_valid(&validate_pod_template_spec(&t, &path));
    // A pod may not (defaulting copies containerPort into hostPort).
    let mut pod = fixtures::pod();
    pod.spec.host_network = true;
    assert_only(
        &validate_pod(&pod),
        T::Invalid,
        "spec.containers[0].ports[0].hostPort",
    );
    // A mismatch is reported on `hostPort`, for templates too.
    if let Some(p) = t
        .spec
        .containers
        .as_mut()
        .and_then(|c| c.first_mut())
        .and_then(|c| c.ports.first_mut())
    {
        p.host_port = 9090;
    }
    let errs = validate_pod_template_spec(&t, &path);
    assert_only(
        &errs,
        T::Invalid,
        "spec.template.spec.containers[0].ports[0].hostPort",
    );
    assert_eq!(
        first_body(&errs).as_deref(),
        Some("Invalid value: 9090: must match `containerPort` when `hostNetwork` is true")
    );
}

#[test]
fn gated_pod_may_add_node_selector_entries_only() {
    let mut old = fixtures::pod();
    old.spec.scheduling_gates = vec![PodSchedulingGate {
        name: "example.com/gate".into(),
    }];
    assert_valid(&validate_pod(&old));
    let mut added = old.clone();
    if let Some(ns) = added.spec.node_selector.as_mut() {
        ns.insert("topology.kubernetes.io/zone".into(), "a".into());
    }
    assert_valid(&validate_pod_update(&added, &old));
    let mut mutated = old.clone();
    mutated.spec.node_selector = Some(fixtures::map(&[("kubernetes.io/os", "windows")]));
    assert_only(
        &validate_pod_update(&mutated, &old),
        T::Invalid,
        "spec.nodeSelector",
    );
    // Without gates the whole spec stays immutable.
    let mut ungated_old = old.clone();
    ungated_old.spec.scheduling_gates.clear();
    let mut ungated_new = added;
    ungated_new.spec.scheduling_gates.clear();
    assert_only(
        &validate_pod_update(&ungated_new, &ungated_old),
        T::Forbidden,
        "spec",
    );
}

#[test]
fn mirror_and_apparmor_annotations_are_immutable() {
    const MIRROR: &str = "kubernetes.io/config.mirror";
    let mut old = fixtures::pod();
    old.spec.node_name = "node-1".into();
    let mut new = old.clone();
    new.metadata.annotations = Some(fixtures::map(&[(MIRROR, "x")]));
    let errs = validate_pod_update(&new, &old);
    let path = format!("metadata.annotations[{MIRROR}]");
    assert_only(&errs, T::Forbidden, &path);
    assert!(
        errs.iter()
            .any(|e| e.detail == "may not add mirror pod annotation")
    );
    // ... nor removed.
    let errs = validate_pod_update(&old, &new);
    assert_only(&errs, T::Forbidden, &path);
    assert!(
        errs.iter()
            .any(|e| e.detail == "may not remove or update mirror pod annotation")
    );
    let key = "container.apparmor.security.beta.kubernetes.io/web";
    let mut aa = old.clone();
    aa.metadata.annotations = Some(fixtures::map(&[(key, "runtime/default")]));
    assert_only(
        &validate_pod_update(&aa, &old),
        T::Forbidden,
        &format!("metadata.annotations[{key}]"),
    );
}

#[test]
fn container_restart_policies() {
    let init = |policy: Option<&str>| {
        pod_with(|p| {
            let mut c = fixtures::container("init");
            c.ports.clear();
            c.liveness_probe = None;
            c.restart_policy = policy.map(str::to_owned);
            p.spec.init_containers = vec![c];
        })
    };
    // v1.37 (`ContainerRestartRules`): any pod restart policy value is a
    // valid init-container policy.
    for p in [None, Some("Always"), Some("OnFailure"), Some("Never")] {
        // `Always` makes a sidecar, which may keep its liveness probe.
        assert_valid(&init(p));
    }
    assert_only(
        &init(Some("Sometimes")),
        T::NotSupported,
        "spec.initContainers[0].restartPolicy",
    );
    assert_valid(&pod_with(|p| {
        first_container(p).restart_policy = Some("Never".into());
    }));
    assert_only(
        &pod_with(|p| first_container(p).restart_policy = Some("Sometimes".into())),
        T::NotSupported,
        "spec.containers[0].restartPolicy",
    );
    // Rules need an explicit container restart policy and an exit-code
    // matcher.
    let errs = pod_with(|p| {
        first_container(p).restart_policy_rules = vec![ContainerRestartRule {
            action: "Restart".into(),
            ..ContainerRestartRule::default()
        }];
    });
    assert!(
        errs.contains(T::Required, "spec.containers[0].restartPolicy"),
        "{errs}"
    );
    assert!(
        errs.contains(
            T::Required,
            "spec.containers[0].restartPolicyRules[0].exitCodes"
        ),
        "{errs}"
    );
}

#[test]
fn security_context_rules() {
    // Upstream accepts `runAsNonRoot` with `runAsUser: 0`; the kubelet
    // rejects it at container start.
    assert_valid(&pod_with(|p| {
        p.spec.security_context = Some(Box::new(PodSecurityContext {
            run_as_non_root: Some(true),
            run_as_user: Some(0),
            ..PodSecurityContext::default()
        }));
    }));
    assert_only(
        &pod_with(|p| {
            p.spec.security_context = Some(Box::new(PodSecurityContext {
                run_as_user: Some(-1),
                ..PodSecurityContext::default()
            }));
        }),
        T::Invalid,
        "spec.securityContext.runAsUser",
    );
    assert_only(
        &pod_with(|p| {
            p.spec.security_context = Some(Box::new(PodSecurityContext {
                fs_group_change_policy: Some("Sometimes".into()),
                ..PodSecurityContext::default()
            }));
        }),
        T::NotSupported,
        "spec.securityContext.fsGroupChangePolicy",
    );
    assert_only(
        &pod_with(|p| {
            first_container(p).security_context = Some(Box::new(SecurityContext {
                run_as_group: Some(-5),
                ..SecurityContext::default()
            }));
        }),
        T::Invalid,
        "spec.containers[0].securityContext.runAsGroup",
    );
    assert_only(
        &pod_with(|p| {
            first_container(p).security_context = Some(Box::new(SecurityContext {
                proc_mount: Some("Weird".into()),
                ..SecurityContext::default()
            }));
        }),
        T::NotSupported,
        "spec.containers[0].securityContext.procMount",
    );
    // `Unmasked` requires a user namespace (`hostUsers: false`).
    let unmasked = |host_users: Option<bool>| {
        pod_with(move |p| {
            p.spec.host_users = host_users;
            first_container(p).security_context = Some(Box::new(SecurityContext {
                proc_mount: Some("Unmasked".into()),
                ..SecurityContext::default()
            }));
        })
    };
    assert_only(
        &unmasked(None),
        T::Invalid,
        "spec.containers[0].securityContext.procMount",
    );
    assert_valid(&unmasked(Some(false)));
    assert_only(
        &pod_with(|p| {
            first_container(p).security_context = Some(Box::new(SecurityContext {
                seccomp_profile: Some(Box::new(SeccompProfile {
                    type_: "Localhost".into(),
                    localhost_profile: None,
                })),
                ..SecurityContext::default()
            }));
        }),
        T::Required,
        "spec.containers[0].securityContext.seccompProfile.localhostProfile",
    );
}

#[test]
fn dns_policy_none_requires_dns_config() {
    assert_only(
        &pod_with(|p| p.spec.dns_policy = "None".into()),
        T::Required,
        "spec.dnsConfig",
    );
    assert_only(
        &pod_with(|p| {
            p.spec.dns_policy = "None".into();
            p.spec.dns_config = Some(Box::default());
        }),
        T::Required,
        "spec.dnsConfig.nameservers",
    );
    assert_valid(&pod_with(|p| {
        p.spec.dns_policy = "None".into();
        p.spec.dns_config = Some(Box::new(PodDNSConfig {
            nameservers: vec!["10.96.0.53".into()],
            ..PodDNSConfig::default()
        }));
    }));
}

#[test]
fn pod_level_resources() {
    let with = |reqs: &[(&str, &str)], lims: &[(&str, &str)]| {
        pod_with(|p| {
            p.spec.resources = Some(Box::new(ResourceRequirements {
                requests: (!reqs.is_empty()).then(|| fixtures::resources(reqs)),
                limits: (!lims.is_empty()).then(|| fixtures::resources(lims)),
                claims: Vec::new(),
            }));
        })
    };
    assert_valid(&with(&[("cpu", "1"), ("memory", "256Mi")], &[("cpu", "2")]));
    // Upstream reports `requests > limits` on the unkeyed `requests` path.
    assert_only(
        &with(&[("cpu", "2")], &[("cpu", "1")]),
        T::Invalid,
        "spec.resources.requests",
    );
    // Container requests (250m) above the pod-level request.
    assert_only(
        &with(&[("cpu", "100m")], &[]),
        T::Invalid,
        "spec.resources.requests[cpu]",
    );
    // A container limit (500m) above the pod-level limit.
    let errs = with(&[], &[("cpu", "400m")]);
    assert!(
        errs.contains(T::Invalid, "spec.resources.containers[0][cpu].limits"),
        "{errs}"
    );
    let errs = with(&[("nvidia.com/gpu", "1")], &[]);
    assert!(
        errs.contains(T::NotSupported, "spec.resources.requests[nvidia.com/gpu]"),
        "{errs}"
    );
}

#[test]
fn env_from_and_volume_devices() {
    assert_only(
        &pod_with(|p| first_container(p).env_from = vec![EnvFromSource::default()]),
        T::Invalid,
        "spec.containers[0].envFrom",
    );
    assert_valid(&pod_with(|p| {
        first_container(p).env_from = vec![EnvFromSource {
            prefix: "1_CFG.".into(),
            config_map_ref: Some(Box::new(ConfigMapEnvSource {
                local_object_reference: LocalObjectReference { name: "cfg".into() },
                ..ConfigMapEnvSource::default()
            })),
            ..EnvFromSource::default()
        }];
    }));
    // Block devices need a PVC / ephemeral volume, and a volume is either
    // mounted or a device (reported on both sides).
    let errs = pod_with(|p| {
        first_container(p).volume_devices = vec![VolumeDevice {
            name: "config".into(),
            device_path: "/dev/xvda".into(),
        }];
    });
    assert!(
        errs.iter()
            .any(|e| e.field == "spec.containers[0].volumeDevices[0].name"
                && e.detail
                    .starts_with("can only use volume source type of PersistentVolumeClaim")),
        "{errs}"
    );
    assert!(
        errs.contains(T::Invalid, "spec.containers[0].volumeMounts[0].name"),
        "{errs}"
    );
    let errs = pod_with(|p| {
        first_container(p).volume_devices = vec![VolumeDevice {
            name: String::new(),
            device_path: String::new(),
        }];
    });
    assert!(
        errs.contains(T::Required, "spec.containers[0].volumeDevices[0].name"),
        "{errs}"
    );
    assert!(
        errs.contains(
            T::Required,
            "spec.containers[0].volumeDevices[0].devicePath"
        ),
        "{errs}"
    );
}

#[test]
fn projected_service_account_token() {
    let with = |token: ServiceAccountTokenProjection| {
        pod_with(move |p| {
            p.spec.volumes.push(Volume {
                name: "token".into(),
                volume_source: VolumeSource {
                    projected: Some(Box::new(ProjectedVolumeSource {
                        sources: Some(vec![VolumeProjection {
                            service_account_token: Some(Box::new(token)),
                            ..VolumeProjection::default()
                        }]),
                        default_mode: Some(0o644),
                        default_user: None,
                    })),
                    ..VolumeSource::default()
                },
            });
        })
    };
    let ok = ServiceAccountTokenProjection {
        path: "token".into(),
        expiration_seconds: Some(3600),
        ..ServiceAccountTokenProjection::default()
    };
    assert_valid(&with(ok.clone()));
    assert_only(
        &with(ServiceAccountTokenProjection {
            path: String::new(),
            ..ok.clone()
        }),
        T::Required,
        "spec.volumes[1].projected.path",
    );
    assert_only(
        &with(ServiceAccountTokenProjection {
            path: "../token".into(),
            ..ok.clone()
        }),
        T::Invalid,
        "spec.volumes[1].projected.path",
    );
    assert_only(
        &with(ServiceAccountTokenProjection {
            expiration_seconds: Some(599),
            ..ok
        }),
        T::Invalid,
        "spec.volumes[1].projected.sources[0].serviceAccountToken.expirationSeconds",
    );
}

#[test]
fn docker_config_secret_values_are_redacted() {
    let s = rk_api_core::core_v1::Secret {
        metadata: fixtures::meta("pull", "default", &[]),
        type_: "kubernetes.io/dockerconfigjson".into(),
        data: Some(
            [(".dockerconfigjson".to_owned(), Some(b"hunter2".to_vec()))]
                .into_iter()
                .collect(),
        ),
        ..rk_api_core::core_v1::Secret::default()
    };
    let errs = validate_secret(&s);
    assert_only(&errs, T::Invalid, "data[.dockerconfigjson]");
    let body = first_body(&errs).unwrap_or_default();
    assert!(
        body.starts_with(r#"Invalid value: "<secret contents redacted>": "#),
        "{body}"
    );
    assert!(!body.contains("hunter2"), "{body}");
    let ok = rk_api_core::core_v1::Secret {
        data: Some(
            [(
                ".dockerconfigjson".to_owned(),
                Some(br#"{"auths":{}}"#.to_vec()),
            )]
            .into_iter()
            .collect(),
        ),
        ..s
    };
    assert_valid(&validate_secret(&ok));
}

#[test]
fn node_provider_id_and_binding_target_name() {
    let old = Node {
        metadata: cluster_meta("n1"),
        spec: NodeSpec {
            provider_id: "aws:///us-east-1a/i-1".into(),
            ..NodeSpec::default()
        },
        ..Node::default()
    };
    let mut new = old.clone();
    new.spec.provider_id = "aws:///us-east-1a/i-2".into();
    let errs = validate_node_update(&new, &old);
    assert_only(&errs, T::Invalid, "spec.providerID");
    assert_eq!(
        first_body(&errs).as_deref(),
        Some("Invalid value: null: field cannot be modified once set")
    );
    new.spec.provider_id.clear();
    assert_eq!(
        first_body(&validate_node_update(&new, &old)).as_deref(),
        Some("Invalid value: null: field cannot be cleared once set")
    );
    let mut dup = old.clone();
    let addr = NodeAddress {
        type_: "InternalIP".into(),
        address: "10.0.0.1".into(),
    };
    dup.status.addresses = vec![addr.clone(), addr];
    let errs = validate_node_update(&dup, &old);
    assert_only(&errs, T::Duplicate, "status.addresses[1]");
    assert_eq!(
        first_body(&errs).as_deref(),
        Some(r#"Duplicate value: {"Type":"InternalIP","Address":"10.0.0.1"}"#)
    );
    let b = Binding {
        target: ObjectReference {
            kind: "Node".into(),
            name: "Node_1".into(),
            ..ObjectReference::default()
        },
        ..Binding::default()
    };
    assert_only(&validate_binding(&b), T::Invalid, "target.name");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Arbitrary strings and numbers in the validated fields never panic,
    /// and every error names a field.
    #[test]
    fn validation_never_panics(
        name in "\\PC{0,70}",
        image in "\\PC{0,20}",
        port in any::<i32>(),
        quantity in "[0-9]{1,4}(m|Mi|Gi|k)?",
        policy in "\\PC{0,12}",
    ) {
        let mut pod = fixtures::pod();
        pod.metadata.name = name.clone();
        pod.spec.restart_policy = policy;
        if let Some(c) = pod.spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.name = name;
            c.image = image;
            c.ports[0].container_port = port;
            c.ports[0].host_port = port;
            if let Ok(q) = Quantity::parse(&quantity) {
                c.resources.requests = Some([("cpu".to_owned(), q)].into_iter().collect());
            }
        }
        let errs = validate_pod(&pod);
        prop_assert!(errs.iter().all(|e| !e.field.is_empty()));
        let errs = validate_pod_update(&pod, &fixtures::pod());
        prop_assert!(errs.iter().all(|e| !e.field.is_empty()));
    }
}

// ---------------------------------------------------------------------------
// R3 regressions: node affinity, huge-page multiples, projected
// clusterTrustBundle / podCertificate / downwardAPI.resourceFieldRef and
// Windows hostProcess ⇒ hostNetwork.
// ---------------------------------------------------------------------------

use rk_api_core::core_v1::{
    Affinity, ClusterTrustBundleProjection, DownwardAPIProjection, DownwardAPIVolumeFile,
    DownwardAPIVolumeSource, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    Pod, PodCertificateProjection, PreferredSchedulingTerm, ResourceFieldSelector,
    WindowsSecurityContextOptions,
};
use rk_api_meta::meta_v1::LabelSelector;

fn node_req(key: &str, op: &str, values: &[&str]) -> NodeSelectorRequirement {
    NodeSelectorRequirement {
        key: key.to_owned(),
        operator: op.to_owned(),
        values: values.iter().map(|v| (*v).to_owned()).collect(),
    }
}

fn set_node_affinity(
    pod: &mut Pod,
    required: Option<Vec<NodeSelectorTerm>>,
    preferred: Vec<PreferredSchedulingTerm>,
) {
    pod.spec.affinity = Some(Box::new(Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            required_during_scheduling_ignored_during_execution: required.map(|terms| {
                Box::new(NodeSelector {
                    node_selector_terms: Some(terms),
                })
            }),
            preferred_during_scheduling_ignored_during_execution: preferred,
        })),
        ..Affinity::default()
    }));
}

const REQ_TERM: &str =
    "spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms";

#[test]
fn node_affinity_required_match_expressions() {
    let with = |rq: NodeSelectorRequirement| {
        pod_with(move |p| {
            let term = NodeSelectorTerm {
                match_expressions: vec![rq],
                match_fields: Vec::new(),
            };
            set_node_affinity(p, Some(vec![term]), Vec::new());
        })
    };
    let e0 = format!("{REQ_TERM}[0].matchExpressions[0]");
    for ok in [
        node_req("topology.kubernetes.io/zone", "In", &["a", "b"]),
        node_req("topology.kubernetes.io/zone", "NotIn", &["a"]),
        node_req("example.com/gpu", "Exists", &[]),
        node_req("example.com/gpu", "DoesNotExist", &[]),
        node_req("example.com/cores", "Gt", &["4"]),
        node_req("example.com/cores", "Lt", &["64"]),
    ] {
        assert_valid(&with(ok));
    }
    let values = format!("{e0}.values");
    assert_only(&with(node_req("zone", "In", &[])), T::Required, &values);
    assert_only(&with(node_req("zone", "NotIn", &[])), T::Required, &values);
    assert_only(
        &with(node_req("zone", "Exists", &["a"])),
        T::Forbidden,
        &values,
    );
    assert_only(
        &with(node_req("zone", "DoesNotExist", &["a"])),
        T::Forbidden,
        &values,
    );
    assert_only(&with(node_req("cores", "Gt", &[])), T::Required, &values);
    assert_only(
        &with(node_req("cores", "Lt", &["1", "2"])),
        T::Required,
        &values,
    );
    let errs = with(node_req("zone", "Equals", &["a"]));
    assert_only(&errs, T::Invalid, &format!("{e0}.operator"));
    assert_eq!(
        first_body(&errs).as_deref(),
        Some("Invalid value: \"Equals\": not a valid selector operator")
    );
    assert_only(
        &with(node_req("bad key!", "Exists", &[])),
        T::Invalid,
        &format!("{e0}.key"),
    );
    // Required terms check label values on create.
    assert_only(
        &with(node_req("zone", "In", &["not a label value!"])),
        T::Invalid,
        &format!("{e0}.values[0]"),
    );
    // A required node selector needs at least one term.
    let errs = pod_with(|p| set_node_affinity(p, Some(Vec::new()), Vec::new()));
    assert_only(&errs, T::Required, REQ_TERM);
}

#[test]
fn node_affinity_match_fields_and_preferred_terms() {
    let fields = |rq: NodeSelectorRequirement| {
        pod_with(move |p| {
            let term = NodeSelectorTerm {
                match_expressions: Vec::new(),
                match_fields: vec![rq],
            };
            set_node_affinity(p, Some(vec![term]), Vec::new());
        })
    };
    let f0 = format!("{REQ_TERM}[0].matchFields[0]");
    assert_valid(&fields(node_req("metadata.name", "In", &["node-1"])));
    assert_only(
        &fields(node_req("metadata.name", "In", &["a", "b"])),
        T::Required,
        &format!("{f0}.values"),
    );
    assert_only(
        &fields(node_req("metadata.name", "Exists", &[])),
        T::Invalid,
        &format!("{f0}.operator"),
    );
    assert_only(
        &fields(node_req("metadata.uid", "In", &["x"])),
        T::Invalid,
        &format!("{f0}.key"),
    );
    assert_only(
        &fields(node_req("metadata.name", "In", &["Not_A_Node"])),
        T::Invalid,
        &format!("{f0}.values[0]"),
    );

    let preferred = |weight: i32, rq: NodeSelectorRequirement| {
        pod_with(move |p| {
            let pref = PreferredSchedulingTerm {
                weight,
                preference: NodeSelectorTerm {
                    match_expressions: vec![rq],
                    match_fields: Vec::new(),
                },
            };
            set_node_affinity(p, None, vec![pref]);
        })
    };
    let p0 = "spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0]";
    assert_valid(&preferred(1, node_req("zone", "In", &["a"])));
    assert_valid(&preferred(100, node_req("zone", "In", &["a"])));
    // Preferred terms never check label values.
    assert_valid(&preferred(
        50,
        node_req("zone", "In", &["not a label value!"]),
    ));
    assert_only(
        &preferred(0, node_req("zone", "In", &["a"])),
        T::Invalid,
        &format!("{p0}.weight"),
    );
    assert_only(
        &preferred(101, node_req("zone", "In", &["a"])),
        T::Invalid,
        &format!("{p0}.weight"),
    );
    assert_only(
        &preferred(10, node_req("zone", "Exists", &["a"])),
        T::Forbidden,
        &format!("{p0}.preference.matchExpressions[0].values"),
    );
    assert_only(
        &preferred(10, node_req("zone", "In", &[])),
        T::Required,
        &format!("{p0}.preference.matchExpressions[0].values"),
    );
}

#[test]
fn gated_pod_node_affinity_additions_are_validated() {
    let mut old = fixtures::pod();
    old.spec.scheduling_gates = vec![PodSchedulingGate {
        name: "example.com/gate".into(),
    }];
    let term = NodeSelectorTerm {
        match_expressions: vec![node_req("topology.kubernetes.io/zone", "In", &["a"])],
        match_fields: Vec::new(),
    };
    set_node_affinity(&mut old, Some(vec![term]), Vec::new());
    assert_valid(&validate_pod(&old));
    let add = |rq: NodeSelectorRequirement| {
        let mut new = old.clone();
        if let Some(t) = new
            .spec
            .affinity
            .as_deref_mut()
            .and_then(|a| a.node_affinity.as_deref_mut())
            .and_then(|n| {
                n.required_during_scheduling_ignored_during_execution
                    .as_deref_mut()
            })
            .and_then(|r| r.node_selector_terms.as_mut())
            .and_then(|t| t.first_mut())
        {
            t.match_expressions.push(rq);
        }
        validate_pod_update(&new, &old)
    };
    assert_valid(&add(node_req("example.com/rack", "Exists", &[])));
    assert_valid(&add(node_req("example.com/cores", "Gt", &["8"])));
    let e1 = format!("{REQ_TERM}[0].matchExpressions[1]");
    assert_only(
        &add(node_req("example.com/rack", "In", &[])),
        T::Required,
        &format!("{e1}.values"),
    );
    assert_only(
        &add(node_req("example.com/rack", "Exists", &["r1"])),
        T::Forbidden,
        &format!("{e1}.values"),
    );
    assert_only(
        &add(node_req("example.com/cores", "Gt", &["1", "2"])),
        T::Required,
        &format!("{e1}.values"),
    );
    assert_only(
        &add(node_req("example.com/rack", "Near", &["r1"])),
        T::Invalid,
        &format!("{e1}.operator"),
    );
}

#[test]
fn hugepages_must_be_page_size_multiples() {
    let pod_level = |hp: &'static str| {
        pod_with(move |p| {
            let list = fixtures::resources(&[("cpu", "1"), ("hugepages-2Mi", hp)]);
            p.spec.resources = Some(Box::new(ResourceRequirements {
                requests: Some(list.clone()),
                limits: Some(list),
                claims: Vec::new(),
            }));
        })
    };
    assert_valid(&pod_level("4Mi"));
    assert_valid(&pod_level("0"));
    let errs = pod_level("3Mi");
    assert!(
        errs.contains(T::Invalid, "spec.resources.limits[hugepages-2Mi]"),
        "{errs}"
    );
    assert!(
        errs.contains(T::Invalid, "spec.resources.requests[hugepages-2Mi]"),
        "{errs}"
    );
    assert_eq!(errs.len(), 2, "{errs}");
    assert_eq!(
        first_body(&errs).as_deref(),
        Some("Invalid value: \"3Mi\": 3Mi is not positive integer multiple of hugepages-2Mi")
    );
    // Negative values fail the non-negative rule (and stay divisible).
    let errs = pod_level("-2Mi");
    assert!(
        errs.contains(T::Invalid, "spec.resources.limits[hugepages-2Mi]"),
        "{errs}"
    );
    assert!(
        errs.iter()
            .all(|e| !e.body().contains("is not positive integer multiple")),
        "{errs}"
    );
    // A malformed page size can never be divided.
    let errs = pod_with(|p| {
        let list = fixtures::resources(&[("cpu", "1"), ("hugepages-0", "2Mi")]);
        p.spec.resources = Some(Box::new(ResourceRequirements {
            requests: Some(list.clone()),
            limits: Some(list),
            claims: Vec::new(),
        }));
    });
    assert!(
        errs.contains(T::Invalid, "spec.resources.limits[hugepages-0]"),
        "{errs}"
    );
    // The same rule applies to container resources.
    let errs = pod_with(|p| {
        let r = &mut first_container(p).resources;
        for list in [r.limits.as_mut(), r.requests.as_mut()]
            .into_iter()
            .flatten()
        {
            list.insert(
                "hugepages-1Gi".into(),
                Quantity::parse("1536Mi").expect("q"),
            );
        }
    });
    assert!(
        errs.contains(
            T::Invalid,
            "spec.containers[0].resources.limits[hugepages-1Gi]"
        ),
        "{errs}"
    );
    assert!(
        errs.contains(
            T::Invalid,
            "spec.containers[0].resources.requests[hugepages-1Gi]"
        ),
        "{errs}"
    );
    assert_eq!(errs.len(), 2, "{errs}");
}

fn with_projection(src: VolumeProjection) -> ErrorList {
    pod_with(move |p| {
        p.spec.volumes.push(Volume {
            name: "proj".into(),
            volume_source: VolumeSource {
                projected: Some(Box::new(ProjectedVolumeSource {
                    sources: Some(vec![src]),
                    default_mode: Some(0o644),
                    default_user: None,
                })),
                ..VolumeSource::default()
            },
        });
    })
}

const SRC0: &str = "spec.volumes[1].projected.sources[0]";

#[test]
fn projected_downward_api_resource_field_ref() {
    let with = |container: &str, resource: &str| {
        let file = DownwardAPIVolumeFile {
            path: "cpu_limit".into(),
            resource_field_ref: Some(Box::new(ResourceFieldSelector {
                container_name: container.to_owned(),
                resource: resource.to_owned(),
                divisor: Quantity::default(),
            })),
            ..DownwardAPIVolumeFile::default()
        };
        with_projection(VolumeProjection {
            downward_api: Some(Box::new(DownwardAPIProjection { items: vec![file] })),
            ..VolumeProjection::default()
        })
    };
    let rp = format!("{SRC0}.downwardAPI.resourceFieldRef");
    assert_valid(&with("web", "limits.cpu"));
    assert_valid(&with("web", "requests.hugepages-2Mi"));
    assert_only(
        &with("", "limits.cpu"),
        T::Required,
        &format!("{rp}.containerName"),
    );
    assert_only(&with("web", ""), T::Required, &format!("{rp}.resource"));
    assert_only(
        &with("web", "limits.gpu"),
        T::NotSupported,
        &format!("{rp}.resource"),
    );
    // `resourceFieldRef: {}` reports the container name first.
    assert_only(&with("", ""), T::Required, &format!("{rp}.containerName"));

    // A bad divisor and the plain downwardAPI volume use the same rules.
    let errs = pod_with(|p| {
        p.spec.volumes.push(Volume {
            name: "dapi".into(),
            volume_source: VolumeSource {
                downward_api: Some(Box::new(DownwardAPIVolumeSource {
                    items: vec![DownwardAPIVolumeFile {
                        path: "mem".into(),
                        resource_field_ref: Some(Box::new(ResourceFieldSelector {
                            container_name: "web".into(),
                            resource: "limits.memory".into(),
                            divisor: Quantity::parse("3Mi").expect("q"),
                        })),
                        ..DownwardAPIVolumeFile::default()
                    }],
                    default_mode: Some(0o644),
                    default_user: None,
                })),
                ..VolumeSource::default()
            },
        });
    });
    assert_only(
        &errs,
        T::Invalid,
        "spec.volumes[1].downwardAPI.resourceFieldRef.divisor",
    );
    let errs = pod_with(|p| {
        p.spec.volumes.push(Volume {
            name: "dapi".into(),
            volume_source: VolumeSource {
                downward_api: Some(Box::new(DownwardAPIVolumeSource {
                    items: vec![DownwardAPIVolumeFile {
                        path: "mem".into(),
                        resource_field_ref: Some(Box::default()),
                        ..DownwardAPIVolumeFile::default()
                    }],
                    default_mode: Some(0o644),
                    default_user: None,
                })),
                ..VolumeSource::default()
            },
        });
    });
    assert_only(
        &errs,
        T::Required,
        "spec.volumes[1].downwardAPI.resourceFieldRef.containerName",
    );
}

#[test]
fn projected_cluster_trust_bundle() {
    let with = |c: ClusterTrustBundleProjection| {
        with_projection(VolumeProjection {
            cluster_trust_bundle: Some(Box::new(c)),
            ..VolumeProjection::default()
        })
    };
    let cp = format!("{SRC0}.clusterTrustBundle");
    let by_name = ClusterTrustBundleProjection {
        name: Some("example-bundle".into()),
        path: "ca.pem".into(),
        ..ClusterTrustBundleProjection::default()
    };
    let by_signer = ClusterTrustBundleProjection {
        signer_name: Some("example.com/my-signer".into()),
        label_selector: Some(Box::new(LabelSelector {
            match_labels: Some(fixtures::map(&[("bundle", "prod")])),
            match_expressions: Vec::new(),
        })),
        path: "ca.pem".into(),
        ..ClusterTrustBundleProjection::default()
    };
    assert_valid(&with(by_name.clone()));
    assert_valid(&with(by_signer.clone()));
    assert_valid(&with(ClusterTrustBundleProjection {
        name: Some("example.com:my-signer:bundle-1".into()),
        ..by_name.clone()
    }));
    // A signer without a selector selects every bundle of that signer.
    assert_valid(&with(ClusterTrustBundleProjection {
        label_selector: None,
        ..by_signer.clone()
    }));

    // `clusterTrustBundle: {path: ca.pem}`: neither name nor signerName.
    let errs = with(ClusterTrustBundleProjection {
        path: "ca.pem".into(),
        ..ClusterTrustBundleProjection::default()
    });
    assert_only(&errs, T::Required, &cp);
    assert_eq!(
        first_body(&errs).as_deref(),
        Some("Required value: either name or signerName must be specified")
    );
    let errs = with(ClusterTrustBundleProjection {
        name: Some("b".into()),
        ..by_signer.clone()
    });
    assert_only(&errs, T::Invalid, &cp);
    assert_eq!(
        first_body(&errs).as_deref(),
        Some(
            "Invalid value: {\"Name\":\"b\",\"SignerName\":\"example.com/my-signer\",\"LabelSelector\":{\"matchLabels\":{\"bundle\":\"prod\"}},\"Optional\":null,\"Path\":\"ca.pem\",\"User\":null}: only one of name and signerName may be used"
        )
    );
    assert_only(
        &with(ClusterTrustBundleProjection {
            path: String::new(),
            ..by_name.clone()
        }),
        T::Required,
        &format!("{cp}.path"),
    );
    assert_only(
        &with(ClusterTrustBundleProjection {
            path: "../ca.pem".into(),
            ..by_name.clone()
        }),
        T::Invalid,
        &format!("{cp}.path"),
    );
    let errs = with(ClusterTrustBundleProjection {
        name: Some(String::new()),
        ..by_name.clone()
    });
    assert!(errs.contains(T::Required, &format!("{cp}.name")), "{errs}");
    assert_only(
        &with(ClusterTrustBundleProjection {
            name: Some("Bad_Name".into()),
            ..by_name.clone()
        }),
        T::Invalid,
        &format!("{cp}.name"),
    );
    assert_only(
        &with(ClusterTrustBundleProjection {
            label_selector: by_signer.label_selector.clone(),
            ..by_name.clone()
        }),
        T::Invalid,
        &format!("{cp}.labelSelector"),
    );
    assert_only(
        &with(ClusterTrustBundleProjection {
            signer_name: Some("no-slash".into()),
            ..by_signer.clone()
        }),
        T::Invalid,
        &format!("{cp}.signerName"),
    );
    // `":bundle"`: a colon with an empty signer prefix
    // (`ValidateClusterTrustBundleName("")`).
    let errs = with(ClusterTrustBundleProjection {
        name: Some(":bundle".into()),
        ..by_name.clone()
    });
    assert_only(&errs, T::Invalid, &format!("{cp}.name"));
    assert_eq!(
        first_body(&errs).as_deref(),
        Some(
            "Invalid value: \":bundle\": not a valid clustertrustbundlename: ClusterTrustBundle without signer name must not have \":\" in its name"
        )
    );
    let errs = with(ClusterTrustBundleProjection {
        signer_name: Some(String::new()),
        ..by_signer
    });
    assert!(
        errs.contains(T::Required, &format!("{cp}.signerName")),
        "{errs}"
    );
}

#[test]
fn projected_pod_certificate() {
    let with = |c: PodCertificateProjection| {
        with_projection(VolumeProjection {
            pod_certificate: Some(Box::new(c)),
            ..VolumeProjection::default()
        })
    };
    let pp = format!("{SRC0}.podCertificate");
    let ok = PodCertificateProjection {
        signer_name: "example.com/my-signer".into(),
        key_type: "ED25519".into(),
        credential_bundle_path: "creds.pem".into(),
        ..PodCertificateProjection::default()
    };
    assert_valid(&with(ok.clone()));
    assert_valid(&with(PodCertificateProjection {
        credential_bundle_path: String::new(),
        key_path: "tls.key".into(),
        certificate_chain_path: "tls.crt".into(),
        max_expiration_seconds: Some(3600),
        ..ok.clone()
    }));
    assert_only(
        &with(PodCertificateProjection {
            signer_name: String::new(),
            ..ok.clone()
        }),
        T::Required,
        &format!("{pp}.signerName"),
    );
    assert_only(
        &with(PodCertificateProjection {
            signer_name: "example/signer".into(),
            ..ok.clone()
        }),
        T::Invalid,
        &format!("{pp}.signerName"),
    );
    assert_only(
        &with(PodCertificateProjection {
            key_type: String::new(),
            ..ok.clone()
        }),
        T::NotSupported,
        &format!("{pp}.keyType"),
    );
    let errs = with(PodCertificateProjection {
        credential_bundle_path: String::new(),
        ..ok.clone()
    });
    assert_only(&errs, T::Required, &pp);
    assert_eq!(
        first_body(&errs).as_deref(),
        Some(
            "Required value: specify at least one of credentialBundlePath, keyPath, and certificateChainPath"
        )
    );
    assert_only(
        &with(PodCertificateProjection {
            credential_bundle_path: "/abs/creds.pem".into(),
            ..ok.clone()
        }),
        T::Invalid,
        &format!("{pp}.credentialBundlePath"),
    );
    assert_only(
        &with(PodCertificateProjection {
            max_expiration_seconds: Some(60),
            ..ok.clone()
        }),
        T::Invalid,
        &format!("{pp}.maxExpirationSeconds"),
    );
    // kubernetes.io signers are capped at 24h.
    assert_only(
        &with(PodCertificateProjection {
            signer_name: "kubernetes.io/kube-apiserver-client-pod".into(),
            max_expiration_seconds: Some(48 * 3600),
            ..ok.clone()
        }),
        T::Invalid,
        &format!("{pp}.maxExpirationSeconds"),
    );
    // Output paths must not collide.
    assert_only(
        &with(PodCertificateProjection {
            key_path: "creds.pem".into(),
            ..ok
        }),
        T::Invalid,
        "spec.volumes[1].projected",
    );
}

fn windows_options(host_process: Option<bool>) -> Option<Box<WindowsSecurityContextOptions>> {
    Some(Box::new(WindowsSecurityContextOptions {
        host_process,
        ..WindowsSecurityContextOptions::default()
    }))
}

#[test]
fn windows_host_process_requires_host_network() {
    let host_network = |p: &mut Pod, on: bool| {
        p.spec.host_network = on;
        if on {
            for port in &mut first_container(p).ports {
                port.host_port = port.container_port;
            }
        }
    };
    // Pod-level hostProcess, inherited by every container.
    let pod_level = |on: bool| {
        pod_with(move |p| {
            if let Some(sc) = p.spec.security_context.as_deref_mut() {
                sc.windows_options = windows_options(Some(true));
            }
            host_network(p, on);
        })
    };
    assert_valid(&pod_level(true));
    let errs = pod_level(false);
    assert_only(&errs, T::Invalid, "spec.hostNetwork");
    assert_eq!(
        first_body(&errs).as_deref(),
        Some(
            "Invalid value: false: hostNetwork must be true if pod contains any hostProcess containers"
        )
    );
    // Container-level hostProcess.
    let container_level = |on: bool| {
        pod_with(move |p| {
            first_container(p).security_context = Some(Box::new(SecurityContext {
                windows_options: windows_options(Some(true)),
                ..SecurityContext::default()
            }));
            host_network(p, on);
        })
    };
    assert_valid(&container_level(true));
    assert_only(&container_level(false), T::Invalid, "spec.hostNetwork");
    // Mixed HostProcess and regular containers.
    let errs = pod_with(|p| {
        let mut other = first_container(p).clone();
        other.name = "sidecar".into();
        other.ports.clear();
        first_container(p).security_context = Some(Box::new(SecurityContext {
            windows_options: windows_options(Some(true)),
            ..SecurityContext::default()
        }));
        p.spec.containers.get_or_insert_with(Vec::new).push(other);
        host_network(p, true);
    });
    assert_only(&errs, T::Invalid, "spec");
    // Pod and container values must agree when both are set.
    let errs = pod_with(|p| {
        if let Some(sc) = p.spec.security_context.as_deref_mut() {
            sc.windows_options = windows_options(Some(true));
        }
        first_container(p).security_context = Some(Box::new(SecurityContext {
            windows_options: windows_options(Some(false)),
            ..SecurityContext::default()
        }));
    });
    assert_only(
        &errs,
        T::Invalid,
        "spec.containers[0].securityContext.windowsOptions.hostProcess",
    );
    // hostProcess: false needs nothing.
    assert_valid(&pod_with(|p| {
        if let Some(sc) = p.spec.security_context.as_deref_mut() {
            sc.windows_options = windows_options(Some(false));
        }
    }));
}

// ---------------------------------------------------------------------------
// Update-time relaxation derived from the old pod
// (`GetValidationOptionsFromPodSpecAndMeta`).
// ---------------------------------------------------------------------------

fn gated(mut pod: Pod) -> Pod {
    pod.spec.scheduling_gates = vec![PodSchedulingGate {
        name: "example.com/gate".into(),
    }];
    pod
}

fn with_new_image(old: &Pod) -> Pod {
    let mut new = old.clone();
    first_container(&mut new).image = "registry.example.com/web:1.28".into();
    new
}

#[test]
fn legacy_invalid_required_node_affinity_value_is_kept_on_update() {
    let bad = |p: &mut Pod| {
        let term = NodeSelectorTerm {
            match_expressions: vec![node_req("example.com/rack", "In", &["bad/value"])],
            match_fields: Vec::new(),
        };
        set_node_affinity(p, Some(vec![term]), Vec::new());
    };
    // Create stays strict.
    let errs = pod_with(bad);
    assert_only(
        &errs,
        T::Invalid,
        &format!("{REQ_TERM}[0].matchExpressions[0].values[0]"),
    );

    // An existing (gated) pod that already persisted the value can still
    // take an image-only update and a scheduling-gate removal.
    let mut old = gated(fixtures::pod());
    bad(&mut old);
    assert_valid(&validate_pod_update(&with_new_image(&old), &old));
    let mut ungated = old.clone();
    ungated.spec.scheduling_gates.clear();
    assert_valid(&validate_pod_update(&ungated, &old));

    // Without a legacy value in the old pod, introducing one is rejected.
    let mut clean_old = gated(fixtures::pod());
    let term = NodeSelectorTerm {
        match_expressions: vec![node_req("example.com/rack", "In", &["r1"])],
        match_fields: Vec::new(),
    };
    set_node_affinity(&mut clean_old, Some(vec![term]), Vec::new());
    assert_valid(&validate_pod(&clean_old));
    let mut added = clean_old.clone();
    if let Some(t) = added
        .spec
        .affinity
        .as_deref_mut()
        .and_then(|a| a.node_affinity.as_deref_mut())
        .and_then(|n| {
            n.required_during_scheduling_ignored_during_execution
                .as_deref_mut()
        })
        .and_then(|r| r.node_selector_terms.as_mut())
        .and_then(|t| t.first_mut())
    {
        t.match_expressions
            .push(node_req("example.com/row", "In", &["bad/value"]));
    }
    assert_only(
        &validate_pod_update(&added, &clean_old),
        T::Invalid,
        &format!("{REQ_TERM}[0].matchExpressions[1].values[0]"),
    );
}

#[test]
fn legacy_indivisible_hugepages_are_kept_on_update() {
    let container_hp = |p: &mut Pod| {
        let r = &mut first_container(p).resources;
        for list in [r.limits.as_mut(), r.requests.as_mut()]
            .into_iter()
            .flatten()
        {
            list.insert("hugepages-2Mi".into(), Quantity::parse("3Mi").expect("q"));
        }
    };
    let pod_level_hp = |p: &mut Pod| {
        let list = fixtures::resources(&[("cpu", "1"), ("hugepages-2Mi", "3Mi")]);
        p.spec.resources = Some(Box::new(ResourceRequirements {
            requests: Some(list.clone()),
            limits: Some(list),
            claims: Vec::new(),
        }));
    };
    for (where_, legacy) in [
        ("spec.containers[0].resources", container_hp as fn(&mut Pod)),
        ("spec.resources", pod_level_hp),
    ] {
        // Create stays strict.
        let errs = pod_with(legacy);
        assert!(
            errs.contains(T::Invalid, &format!("{where_}.limits[hugepages-2Mi]")),
            "{errs}"
        );
        assert!(
            errs.contains(T::Invalid, &format!("{where_}.requests[hugepages-2Mi]")),
            "{errs}"
        );
        assert!(
            errs.iter()
                .all(|e| e.body().contains("is not positive integer multiple")),
            "{errs}"
        );

        // An existing (gated) pod that already persisted the value can
        // still take an image-only update and a scheduling-gate removal.
        let mut old = gated(fixtures::pod());
        legacy(&mut old);
        assert_valid(&validate_pod_update(&with_new_image(&old), &old));
        let mut ungated = old.clone();
        ungated.spec.scheduling_gates.clear();
        assert_valid(&validate_pod_update(&ungated, &old));
    }

    // Without a legacy value in the old pod, the new one is still checked.
    let old = fixtures::pod();
    let mut new = with_new_image(&old);
    pod_level_hp(&mut new);
    let errs = validate_pod_update(&new, &old);
    assert!(
        errs.contains(T::Invalid, "spec.resources.limits[hugepages-2Mi]"),
        "{errs}"
    );
}

#[test]
fn pod_deletion_cost_strict_grammar_and_legacy_update_compat() {
    let cost_field = format!("metadata.annotations[{POD_DELETION_COST}]");
    let set_cost = |p: &mut Pod, v: &str| {
        p.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(POD_DELETION_COST.to_owned(), v.to_owned());
    };

    // Valid values matching upstream `helper.GetDeletionCostFromPodAnnotations`
    // (`pkg/apis/core/helper/helpers.go:529`) pass on create.
    for valid in ["0", "10", "-5", "-0", "-08", "2147483647", "-2147483648"] {
        let errs = pod_with(|p| set_cost(p, valid));
        assert_valid(&errs);
    }

    // Leading '+', leading zeros, empty, non-integers and int32 overflow are
    // rejected on create with the exact upstream path and message.
    for invalid in [
        "+10",
        "+0",
        "008",
        "00",
        "",
        "-",
        "-+1",
        "text",
        "2147483648",
        "-2147483649",
        " 10",
        "10 ",
    ] {
        let errs = pod_with(|p| set_cost(p, invalid));
        assert_only(&errs, T::Invalid, &cost_field);
        assert!(
            errs.iter()
                .all(|e| e.body().contains("must be a 32bit integer")),
            "{invalid}: {errs}"
        );
    }

    // Update / status-update from a Pod without (or with valid) deletion cost
    // rejects "+10", "008", and "invalid".
    let clean_old = fixtures::pod();
    let mut valid_old = fixtures::pod();
    set_cost(&mut valid_old, "10");
    for old in [&clean_old, &valid_old] {
        for bad in ["+10", "008", "invalid"] {
            let mut new = old.clone();
            set_cost(&mut new, bad);
            assert_only(&validate_pod_update(&new, old), T::Invalid, &cost_field);
            assert_only(
                &validate_pod_specific_annotation_updates(
                    &new,
                    old,
                    &FieldPath::new("metadata").child("annotations"),
                ),
                T::Invalid,
                &cost_field,
            );
        }
    }

    // Pre-existing invalid `pod-deletion-cost` on the old Pod allows both
    // Pod updates and `/status` updates (`pkg/api/pod/util.go:498`), while
    // keeping immutable-annotation guards intact.
    for legacy in ["invalid", "+10", "008"] {
        let mut old = fixtures::pod();
        set_cost(&mut old, legacy);

        let updated = with_new_image(&old);
        assert_valid(&validate_pod_update(&updated, &old));

        let mut status_updated = old.clone();
        status_updated.status.phase = "Running".to_owned();
        assert_valid(&validate_pod_specific_annotation_updates(
            &status_updated,
            &old,
            &FieldPath::new("metadata").child("annotations"),
        ));

        let mut mirror_added = old.clone();
        mirror_added
            .metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(MIRROR_POD_ANNOTATION_KEY.to_owned(), "hash".to_owned());
        let mirror_errs = validate_pod_specific_annotation_updates(
            &mirror_added,
            &old,
            &FieldPath::new("metadata").child("annotations"),
        );
        assert!(
            mirror_errs.contains(
                T::Forbidden,
                &format!("metadata.annotations[{MIRROR_POD_ANNOTATION_KEY}]")
            ),
            "{mirror_errs}"
        );
    }
}

#[test]
fn pod_template_spec_deletion_cost_update_compat() {
    let path = FieldPath::new("spec").child("template");
    let cost_field = format!("spec.template.annotations[{POD_DELETION_COST}]");
    let set_cost = |t: &mut rk_api_core::core_v1::PodTemplateSpec, v: &str| {
        t.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(POD_DELETION_COST.to_owned(), v.to_owned());
    };

    // Create validation stays strict.
    for bad in ["+10", "008", "invalid"] {
        let mut t = fixtures::pod_template();
        set_cost(&mut t, bad);
        assert_only(
            &validate_pod_template_spec(&t, &path),
            T::Invalid,
            &cost_field,
        );
    }

    // Update from a clean or valid old template still rejects invalid values.
    let clean_old = fixtures::pod_template();
    let mut valid_old = fixtures::pod_template();
    set_cost(&mut valid_old, "10");
    for old in [&clean_old, &valid_old] {
        let opts = PodValidationOptions::for_pod_template_update(old);
        assert!(!opts.resource_is_pod);
        assert!(!opts.allow_invalid_pod_deletion_cost);
        for bad in ["+10", "008", "invalid"] {
            let mut new = old.clone();
            set_cost(&mut new, bad);
            assert_only(
                &validate_pod_template_spec_with_options(&new, opts, &path),
                T::Invalid,
                &cost_field,
            );
        }
    }

    // Pre-existing invalid `pod-deletion-cost` on the old template relaxes
    // only that check on update while keeping template rules intact.
    for legacy in ["+10", "008", "invalid"] {
        let mut old = fixtures::pod_template();
        set_cost(&mut old, legacy);
        let opts = PodValidationOptions::for_pod_template_update(&old);
        assert!(!opts.resource_is_pod);
        assert!(opts.allow_invalid_pod_deletion_cost);

        let updated = old.clone();
        assert_valid(&validate_pod_template_spec_with_options(
            &updated, opts, &path,
        ));

        // Unrelated template validation (e.g. forbidden ephemeralContainers)
        // still runs.
        let mut with_ephemeral = old.clone();
        with_ephemeral
            .spec
            .ephemeral_containers
            .push(Default::default());
        let errs = validate_pod_template_spec_with_options(&with_ephemeral, opts, &path);
        assert!(
            errs.contains(T::Forbidden, "spec.template.spec.ephemeralContainers"),
            "{errs}"
        );
    }
}

// ---------------------------------------------------------------------------
// `pods/resize`, `pods/ephemeralcontainers` and `hostUsers`: cases ported by
// name from upstream v1.37.3 `TestValidatePodResize`,
// `TestValidateEphemeralContainers`,
// `TestValidatePodEphemeralContainersUpdate` and `TestValidateHostUsers`
// (`pkg/apis/core/validation/validation_test.go`).
// ---------------------------------------------------------------------------

mod pod_subresources {
    use super::{T, assert_only, assert_valid, first_container, fixtures};
    use rk_api_core::core_v1::{
        Container, ContainerPort, ContainerResizePolicy, ContainerState, ContainerStatus,
        EphemeralContainer, EphemeralContainerCommon, Lifecycle, Pod, PodOS, PodSpec,
        ResourceRequirements, VolumeDevice, VolumeMount,
    };
    use rk_api_core::validation::{
        ErrorList, MIRROR_POD_ANNOTATION_KEY, PodValidationOptions,
        drop_non_ephemeral_container_updates, drop_non_resize_updates, validate_host_users,
        validate_pod_ephemeral_containers_update, validate_pod_resize,
    };
    use rk_api_meta::validation::FieldPath;

    type Kv<'a> = &'a [(&'a str, &'a str)];

    fn res(limits: Kv<'_>, requests: Kv<'_>) -> ResourceRequirements {
        ResourceRequirements {
            limits: (!limits.is_empty()).then(|| fixtures::resources(limits)),
            requests: (!requests.is_empty()).then(|| fixtures::resources(requests)),
            claims: Vec::new(),
        }
    }

    /// The fixture pod whose only container has exactly these resources.
    fn sized(limits: Kv<'_>, requests: Kv<'_>) -> Pod {
        let mut pod = fixtures::pod();
        first_container(&mut pod).resources = res(limits, requests);
        pod
    }

    fn init_container(name: &str, sidecar: bool, r: ResourceRequirements) -> Container {
        Container {
            name: name.to_owned(),
            image: "registry.example.com/init:1".to_owned(),
            termination_message_policy: "File".to_owned(),
            image_pull_policy: "IfNotPresent".to_owned(),
            restart_policy: sidecar.then(|| "Always".to_owned()),
            resources: r,
            ..Container::default()
        }
    }

    /// [`sized`] burstable pod plus one init container with these resources.
    fn with_init(sidecar: bool, limits: Kv<'_>, requests: Kv<'_>) -> Pod {
        let mut pod = sized(&[("cpu", "1"), ("memory", "1Gi")], &[("cpu", "500m")]);
        pod.spec.init_containers = vec![init_container("init", sidecar, res(limits, requests))];
        pod
    }

    fn policy(resource: &str, restart: &str) -> ContainerResizePolicy {
        ContainerResizePolicy {
            resource_name: resource.to_owned(),
            restart_policy: restart.to_owned(),
        }
    }

    /// `errs` holds a `ty` error at `field` whose text contains `detail`.
    #[track_caller]
    fn assert_has(errs: &ErrorList, ty: T, field: &str, detail: &str) {
        assert!(
            errs.contains(ty, field),
            "missing {ty:?} {field:?} in {errs}"
        );
        let text = errs.to_string();
        assert!(text.contains(detail), "missing {detail:?} in {text}");
    }

    /// `field.NewPath("")` renders as `[]`.
    const ROOT: &str = "[]";
    const ONLY_CPU_MEM: &str = "only cpu and memory resources are mutable";
    const QOS: &str = "Pod QOS Class may not change as a result of resizing";

    #[test]
    fn resize_accepts_cpu_and_memory_changes() {
        let c100 = [("cpu", "100m")];
        let m100 = [("memory", "100Mi")];
        let both = [("cpu", "100m"), ("memory", "100Mi")];
        let both2 = [("cpu", "200m"), ("memory", "200Mi")];
        // (upstream case name, old, new)
        let cases: Vec<(&str, Pod, Pod)> = vec![
            (
                "cpu limit change",
                sized(&c100, &[]),
                sized(&[("cpu", "200m")], &[]),
            ),
            (
                "memory limit increase",
                sized(&m100, &[]),
                sized(&[("memory", "200Mi")], &[]),
            ),
            (
                "no restart policy: memory limit decrease",
                sized(&[("memory", "200Mi")], &[]),
                sized(&m100, &[]),
            ),
            (
                "cpu request change",
                sized(&[], &c100),
                sized(&[], &[("cpu", "200m")]),
            ),
            (
                "memory request change",
                sized(&[], &m100),
                sized(&[], &[("memory", "200Mi")]),
            ),
            (
                "Pod QoS unchanged, guaranteed -> guaranteed",
                sized(&both, &both),
                sized(&both2, &both2),
            ),
            (
                "Pod QoS unchanged, burstable -> burstable",
                sized(&both2, &c100),
                sized(&both2, &[("cpu", "150m")]),
            ),
            (
                "Pod QoS unchanged, burstable -> burstable, add limits",
                sized(&[], &both),
                sized(&[("cpu", "200m")], &both),
            ),
            (
                "Pod QoS unchanged, burstable -> burstable, add requests",
                sized(&both2, &[]),
                sized(&both2, &c100),
            ),
        ];
        for (name, old, new) in &cases {
            let errs = validate_pod_resize(new, old);
            assert!(errs.is_empty(), "{name}: {errs}");
        }
    }

    #[test]
    fn resize_restart_policies_and_their_immutability() {
        // "restart NotRequired: memory limit decrease" and
        // "RestartContainer: memory limit decrease".
        for restart in ["NotRequired", "RestartContainer"] {
            let mut old = sized(&[("memory", "200Mi")], &[]);
            first_container(&mut old).resize_policy = vec![policy("memory", restart)];
            let mut new = old.clone();
            first_container(&mut new).resources = res(&[("memory", "100Mi")], &[]);
            assert_valid(&validate_pod_resize(&new, &old));
        }
        // "change resize restart policy".
        let mut old = sized(&[("cpu", "100m")], &[]);
        first_container(&mut old).resize_policy = vec![policy("cpu", "NotRequired")];
        let mut new = old.clone();
        first_container(&mut new).resize_policy = vec![policy("cpu", "RestartContainer")];
        assert_has(
            &validate_pod_resize(&new, &old),
            T::Forbidden,
            "spec",
            ONLY_CPU_MEM,
        );
        // "change sidecar container resize restart policy": the upstream
        // case tweaks the *regular* container of a pod that has a sidecar
        // (same error as above); changing the sidecar's own policy is
        // reported on the init container.
        let mut old = with_init(true, &[("cpu", "100m")], &[]);
        first_container(&mut old).resize_policy = vec![policy("memory", "RestartContainer")];
        let mut new = old.clone();
        first_container(&mut new).resize_policy = vec![policy("memory", "NotRequired")];
        assert_has(
            &validate_pod_resize(&new, &old),
            T::Forbidden,
            "spec",
            ONLY_CPU_MEM,
        );
        let mut old = with_init(true, &[("cpu", "100m")], &[]);
        old.spec.init_containers[0].resize_policy = vec![policy("cpu", "NotRequired")];
        let mut new = old.clone();
        new.spec.init_containers[0].resize_policy = vec![policy("cpu", "RestartContainer")];
        assert_has(
            &validate_pod_resize(&new, &old),
            T::Forbidden,
            "spec.initContainers[0]",
            "only cpu and memory resources for init or sidecar containers are mutable",
        );
    }

    #[test]
    fn resize_rejects_other_resources() {
        let with_storage = |limit: bool, size: &str| {
            let kv = [
                ("cpu", "100m"),
                ("memory", "100Mi"),
                ("ephemeral-storage", size),
            ];
            if limit {
                sized(&kv, &[])
            } else {
                sized(&[], &kv)
            }
        };
        // "storage limit change", "storage request change".
        for limit in [true, false] {
            let errs =
                validate_pod_resize(&with_storage(limit, "1Gi"), &with_storage(limit, "2Gi"));
            assert_has(&errs, T::Forbidden, "spec", ONLY_CPU_MEM);
        }
        // "invalid: adding non-resizable resources to a container without
        // resources" (best-effort -> burstable also trips the QoS rule).
        let errs = validate_pod_resize(&with_storage(true, "1Gi"), &sized(&[], &[]));
        assert_has(&errs, T::Forbidden, "spec", ONLY_CPU_MEM);
        // "storage limit change for sidecar containers", "storage request
        // change for sidecar containers".
        const SIDECAR: &str =
            "only cpu and memory resources for init or sidecar containers are mutable";
        let old = with_init(true, &[("ephemeral-storage", "2Gi")], &[]);
        let new = with_init(true, &[("ephemeral-storage", "1Gi")], &[]);
        let errs = validate_pod_resize(&new, &old);
        assert_has(&errs, T::Forbidden, "spec.initContainers[0]", SIDECAR);
        let old = with_init(true, &[], &[("ephemeral-storage", "2Gi")]);
        let new = with_init(true, &[], &[("ephemeral-storage", "1Gi")]);
        let errs = validate_pod_resize(&new, &old);
        assert_has(&errs, T::Forbidden, "spec.initContainers[0]", SIDECAR);
    }

    #[test]
    fn resize_may_not_change_the_qos_class() {
        let both = [("cpu", "200m"), ("memory", "200Mi")];
        let half = [("cpu", "100m"), ("memory", "100Mi")];
        let cases: Vec<(&str, Pod, Pod)> = vec![
            (
                "Pod QoS change, guaranteed -> burstable",
                sized(&both, &both),
                sized(&both, &half),
            ),
            (
                "Pod QoS change, burstable -> guaranteed",
                sized(&both, &half),
                sized(&both, &both),
            ),
            (
                "Pod QoS change, besteffort -> burstable",
                sized(&[], &[]),
                sized(&both, &half),
            ),
            (
                "Pod QoS change, burstable -> besteffort",
                sized(&both, &half),
                sized(&[], &[]),
            ),
        ];
        for (name, old, new) in &cases {
            let errs = validate_pod_resize(new, old);
            assert!(errs.contains(T::Invalid, "spec"), "{name}: {errs}");
            assert!(errs.to_string().contains(QOS), "{name}: {errs}");
        }
        // `qos.GetPodQOS` trusts the recorded class of the stored pod.
        let mut old = sized(&both, &half);
        old.status.qos_class = "Guaranteed".to_owned();
        let new = sized(&both, &[("cpu", "150m"), ("memory", "100Mi")]);
        assert_has(&validate_pod_resize(&new, &old), T::Invalid, "spec", QOS);
    }

    #[test]
    fn resize_never_removes_requests_or_limits() {
        let lim = [("cpu", "200m"), ("memory", "200Mi")];
        let req = [("cpu", "100m"), ("memory", "100Mi")];
        const LIMITS: &str = "resource limits cannot be removed";
        const REQUESTS: &str = "resource requests cannot be removed";
        // (case suffix, new limits, new requests, field suffix, detail)
        let cases: [(&str, Kv<'_>, Kv<'_>, &str, &str); 6] = [
            (
                "remove cpu limit",
                &[("memory", "200Mi")],
                &req,
                "limits",
                LIMITS,
            ),
            (
                "remove memory limit",
                &[("cpu", "200m")],
                &req,
                "limits",
                LIMITS,
            ),
            (
                "remove cpu request",
                &lim,
                &[("memory", "100Mi")],
                "requests",
                REQUESTS,
            ),
            (
                "remove memory request",
                &lim,
                &[("cpu", "100m")],
                "requests",
                REQUESTS,
            ),
            ("remove cpu and memory limits", &[], &req, "limits", LIMITS),
            (
                "remove cpu and memory requests",
                &lim,
                &[],
                "requests",
                REQUESTS,
            ),
        ];
        for (name, new_lim, new_req, field, detail) in cases {
            // "Pod QoS unchanged, burstable -> burstable, <name>".
            let errs = validate_pod_resize(&sized(new_lim, new_req), &sized(&lim, &req));
            let path = format!("spec.containers[0].resources.{field}");
            assert!(errs.contains(T::Forbidden, &path), "{name}: {errs}");
            assert!(errs.to_string().contains(detail), "{name}: {errs}");
            // The same six cases on a sidecar, and "... from non-sidecar
            // initContainer".
            for sidecar in [true, false] {
                let old = with_init(sidecar, &lim, &req);
                let new = with_init(sidecar, new_lim, new_req);
                let errs = validate_pod_resize(&new, &old);
                let path = format!("spec.initContainers[0].resources.{field}");
                assert!(
                    errs.contains(T::Forbidden, &path),
                    "{name}/{sidecar}: {errs}"
                );
                assert!(
                    errs.to_string().contains(detail),
                    "{name}/{sidecar}: {errs}"
                );
            }
        }
    }

    #[test]
    fn resize_of_init_and_sidecar_containers() {
        let lim = [("cpu", "200m"), ("memory", "200Mi")];
        let lim2 = [("cpu", "300m"), ("memory", "100Mi")];
        // "cpu limit change for sidecar containers", "memory limit decrease
        // for sidecar containers", "cpu request change for sidecar
        // containers", "memory request change for sidecar containers".
        let (old, new) = (with_init(true, &lim, &[]), with_init(true, &lim2, &[]));
        assert_valid(&validate_pod_resize(&new, &old));
        let (old, new) = (with_init(true, &[], &lim), with_init(true, &[], &lim2));
        assert_valid(&validate_pod_resize(&new, &old));
        // "memory limit decrease for sidecar containers, resize policy
        // RestartContainer".
        let mut old = with_init(true, &lim, &[]);
        old.spec.init_containers[0].resize_policy = vec![policy("memory", "RestartContainer")];
        let mut new = old.clone();
        new.spec.init_containers[0].resources = res(&lim2, &[]);
        assert_valid(&validate_pod_resize(&new, &old));
        // "attempt to resize non-sidecar initContainer without resize
        // policy" / "... with NotRequired resize policy".
        let (old, new) = (with_init(false, &lim, &[]), with_init(false, &lim2, &[]));
        assert_valid(&validate_pod_resize(&new, &old));
        let mut old = with_init(false, &lim, &[]);
        old.spec.init_containers[0].resize_policy = vec![policy("cpu", "NotRequired")];
        let mut new = old.clone();
        new.spec.init_containers[0].resources = res(&lim2, &[]);
        assert_valid(&validate_pod_resize(&new, &old));
        // "attempt to resize non-sidecar initContainer with RestartContainer
        // resize policy": only a stored pod can still carry that policy.
        let mut old = with_init(false, &lim, &[]);
        old.spec.init_containers[0].resize_policy = vec![policy("cpu", "RestartContainer")];
        let mut new = old.clone();
        new.spec.init_containers[0].resources = res(&lim2, &[]);
        assert_has(
            &validate_pod_resize(&new, &old),
            T::Forbidden,
            "spec.initContainers[0]",
            "non-sidecar init containers with a resize policy of RestartContainer cannot be resized",
        );
    }

    #[test]
    fn resize_needs_a_node_that_reports_container_resources() {
        const UNSUPPORTED: &str = "Pod running on node without support for resize";
        let old = sized(&[("cpu", "100m")], &[]);
        let new = sized(&[("cpu", "200m")], &[]);
        let status = |running: bool, resources: bool| ContainerStatus {
            name: "web".to_owned(),
            state: ContainerState {
                running: running.then(Box::default),
                waiting: (!running).then(Box::default),
                terminated: None,
            },
            resources: resources.then(Box::default),
            ..ContainerStatus::default()
        };
        // "Pod with nil Resource field in Status".
        let mut stored = old.clone();
        stored.status.container_statuses = vec![status(true, false)];
        assert_has(
            &validate_pod_resize(&new, &stored),
            T::Forbidden,
            "spec",
            UNSUPPORTED,
        );
        // "Pod with non-nil Resources field in Status".
        stored.status.container_statuses = vec![status(true, true)];
        assert_valid(&validate_pod_resize(&new, &stored));
        // "Pod without running containers".
        assert_valid(&validate_pod_resize(&new, &old));
        // "Pod with containers which are not running yet".
        stored.status.container_statuses = vec![status(false, false)];
        assert_valid(&validate_pod_resize(&new, &stored));
    }

    #[test]
    fn resize_keeps_the_container_list_and_volumes() {
        const ADDED: &str = "containers may not be added or removed on resize";
        const RENAMED: &str = "containers may not be renamed or reordered on resize";
        let two = || {
            let mut pod = sized(&[("cpu", "100m")], &[]);
            let mut second = init_container("side", false, res(&[("cpu", "100m")], &[]));
            second.restart_policy = None;
            pod.spec
                .containers
                .as_mut()
                .expect("containers")
                .push(second);
            pod
        };
        // "pod container addition" / "pod container removal".
        let one = sized(&[("cpu", "100m")], &[]);
        assert_has(
            &validate_pod_resize(&two(), &one),
            T::Forbidden,
            "spec.containers",
            ADDED,
        );
        assert_has(
            &validate_pod_resize(&one, &two()),
            T::Forbidden,
            "spec.containers",
            ADDED,
        );
        // "pod container reorder".
        let mut swapped = two();
        swapped
            .spec
            .containers
            .as_mut()
            .expect("containers")
            .reverse();
        let errs = validate_pod_resize(&swapped, &two());
        assert_has(&errs, T::Forbidden, "spec.containers[0].name", RENAMED);
        assert_has(&errs, T::Forbidden, "spec.containers[1].name", RENAMED);
        // "pod container rename".
        let mut renamed = one.clone();
        first_container(&mut renamed).name = "other".to_owned();
        let errs = validate_pod_resize(&renamed, &one);
        assert_has(&errs, T::Forbidden, "spec.containers[0].name", RENAMED);
        // "volumes immutable on resize when FG disabled".
        let mut new = sized(&[("cpu", "200m")], &[]);
        new.spec.volumes.clear();
        first_container(&mut new).volume_mounts.clear();
        let mut old = one.clone();
        first_container(&mut old).volume_mounts.clear();
        assert_has(
            &validate_pod_resize(&new, &old),
            T::Forbidden,
            "spec.volumes",
            "volumes are immutable on resize when InPlacePodVerticalScalingMemoryBackedVolumes feature gate is disabled",
        );
    }

    #[test]
    fn resize_is_refused_for_static_windows_and_pod_level_resource_pods() {
        let old = sized(&[("cpu", "100m")], &[]);
        let new = sized(&[("cpu", "200m")], &[]);
        // "windows pod, no resource change" / "windows pod, resource change".
        let mut windows = old.clone();
        windows.spec.os = Some(Box::new(PodOS {
            name: "windows".to_owned(),
        }));
        for request in [&windows, &new] {
            let errs = validate_pod_resize(request, &windows);
            assert_eq!(errs.len(), 1, "{errs}");
            assert_has(&errs, T::Forbidden, ROOT, "windows pods cannot be resized");
        }
        // Static pods (`ValidatePodResize`: "static pods cannot be resized").
        let mut mirror = old.clone();
        mirror
            .metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(MIRROR_POD_ANNOTATION_KEY.to_owned(), "hash".to_owned());
        let errs = validate_pod_resize(&new, &mirror);
        assert_eq!(errs.len(), 1, "{errs}");
        assert_has(&errs, T::Forbidden, ROOT, "static pods cannot be resized");
        // Upstream `InPlacePodLevelResourcesVerticalScaling` (v1.37 default on):
        // container-only and pod-level cpu/memory resizes are allowed; removing
        // pod-level resources or mutating non-cpu/memory pod-level resources is
        // forbidden.
        let mut pod_level = old.clone();
        pod_level.spec.resources = Some(Box::new(res(
            &[("cpu", "1"), ("memory", "1Gi")],
            &[("cpu", "500m"), ("memory", "512Mi")],
        )));
        let mut ctr_only = pod_level.clone();
        first_container(&mut ctr_only).resources = res(&[("cpu", "200m")], &[]);
        assert_valid(&validate_pod_resize(&ctr_only, &pod_level));

        let mut grow_pod = pod_level.clone();
        grow_pod.spec.resources = Some(Box::new(res(
            &[("cpu", "2"), ("memory", "2Gi")],
            &[("cpu", "1"), ("memory", "1Gi")],
        )));
        assert_valid(&validate_pod_resize(&grow_pod, &pod_level));

        let mut removed_all = pod_level.clone();
        removed_all.spec.resources = None;
        assert_has(
            &validate_pod_resize(&removed_all, &pod_level),
            T::Forbidden,
            "spec.resources",
            "pod-level resources cannot be removed",
        );

        let mut removed_req = pod_level.clone();
        removed_req.spec.resources = Some(Box::new(res(
            &[("cpu", "1"), ("memory", "1Gi")],
            &[("cpu", "500m")],
        )));
        assert_has(
            &validate_pod_resize(&removed_req, &pod_level),
            T::Forbidden,
            "spec.resources.requests",
            "pod-level resource requests cannot be removed",
        );

        let mut bad_non_cpu_mem = pod_level.clone();
        bad_non_cpu_mem.spec.resources = Some(Box::new(res(
            &[
                ("cpu", "1"),
                ("memory", "1Gi"),
                ("ephemeral-storage", "1Gi"),
            ],
            &[("cpu", "500m"), ("memory", "512Mi")],
        )));
        assert_has(
            &validate_pod_resize(&bad_non_cpu_mem, &pod_level),
            T::Forbidden,
            "spec",
            "only cpu and memory resources are mutable at pod-level",
        );
    }

    /// `dropNonResizeUpdates`: a `/resize` request only ever changes
    /// `resources` / `resizePolicy`; every other field is the stored one.
    #[test]
    fn resize_requests_only_carry_resources() {
        let old = sized(&[("cpu", "100m")], &[]);
        let mut request = sized(&[("cpu", "200m")], &[]);
        first_container(&mut request).image = "registry.example.com/other:2".to_owned();
        request.spec.node_name = "elsewhere".to_owned();
        request
            .metadata
            .labels
            .get_or_insert_with(Default::default)
            .insert("extra".to_owned(), "label".to_owned());
        request.status.phase = "Failed".to_owned();
        drop_non_resize_updates(&mut request, &old);
        assert_eq!(request, sized(&[("cpu", "200m")], &[]));
        assert_valid(&validate_pod_resize(&request, &old));
        // Added / renamed containers survive so that validation reports them.
        let mut renamed = old.clone();
        first_container(&mut renamed).name = "other".to_owned();
        let before = renamed.spec.containers.clone();
        drop_non_resize_updates(&mut renamed, &old);
        assert_eq!(renamed.spec.containers, before);
    }

    fn debug(name: &str) -> EphemeralContainer {
        EphemeralContainer {
            ephemeral_container_common: EphemeralContainerCommon {
                name: name.to_owned(),
                image: "image".to_owned(),
                image_pull_policy: "IfNotPresent".to_owned(),
                termination_message_policy: "File".to_owned(),
                ..EphemeralContainerCommon::default()
            },
            target_container_name: String::new(),
        }
    }

    /// The fixture pod (container `web`) with init container `ictr`.
    fn debuggable() -> Pod {
        let mut pod = fixtures::pod();
        pod.spec.init_containers = vec![init_container("ictr", false, res(&[], &[]))];
        pod
    }

    /// Validation of `/ephemeralcontainers` set to `ecs` on [`debuggable`].
    fn ephemeral_errs(ecs: Vec<EphemeralContainer>) -> ErrorList {
        let old = debuggable();
        let mut new = old.clone();
        new.spec.ephemeral_containers = ecs;
        validate_pod_ephemeral_containers_update(&new, &old)
    }

    fn debug_with(f: impl FnOnce(&mut EphemeralContainerCommon)) -> ErrorList {
        let mut ec = debug("debug");
        f(&mut ec.ephemeral_container_common);
        ephemeral_errs(vec![ec])
    }

    #[test]
    fn ephemeral_containers_success_cases() {
        // "Empty Ephemeral Containers", "Single Container", "Multiple
        // Containers", "Single Container with Target".
        assert_valid(&ephemeral_errs(Vec::new()));
        assert_valid(&ephemeral_errs(vec![debug("debug")]));
        assert_valid(&ephemeral_errs(vec![debug("debug1"), debug("debug2")]));
        for target in ["web", "ictr"] {
            let mut ec = debug("debug");
            ec.target_container_name = target.to_owned();
            assert_valid(&ephemeral_errs(vec![ec]));
        }
        // "All allowed fields" (the subset this fixture can express).
        assert_valid(&debug_with(|c| {
            c.command = vec!["bash".to_owned()];
            c.args = vec!["-c".to_owned()];
            c.working_dir = "/".to_owned();
            c.volume_mounts = vec![VolumeMount {
                name: "config".to_owned(),
                mount_path: "/cfg".to_owned(),
                ..VolumeMount::default()
            }];
            c.stdin = true;
            c.tty = true;
            c.security_context = Some(Box::default());
        }));
    }

    #[test]
    fn ephemeral_container_names_and_targets() {
        const E0: &str = "spec.ephemeralContainers[0]";
        // "Name Collision with Container.Containers" / "...InitContainers" /
        // "Name Collision with EphemeralContainers".
        for name in ["web", "ictr"] {
            let errs = ephemeral_errs(vec![debug(name)]);
            assert_only(&errs, T::Duplicate, &format!("{E0}.name"));
        }
        let errs = ephemeral_errs(vec![debug("debug1"), debug("debug1")]);
        assert_only(&errs, T::Duplicate, "spec.ephemeralContainers[1].name");
        // "empty Container".
        let errs = ephemeral_errs(vec![EphemeralContainer::default()]);
        for field in [
            "name",
            "image",
            "terminationMessagePolicy",
            "imagePullPolicy",
        ] {
            assert!(
                errs.contains(T::Required, &format!("{E0}.{field}")),
                "{errs}"
            );
        }
        assert_eq!(errs.len(), 4, "{errs}");
        // "empty Container Name".
        assert_only(
            &debug_with(|c| c.name.clear()),
            T::Required,
            &format!("{E0}.name"),
        );
        // "whitespace padded image name".
        let errs = debug_with(|c| c.image = "  image".to_owned());
        assert_only(&errs, T::Invalid, &format!("{E0}.image"));
        // "invalid image pull policy".
        let errs = debug_with(|c| c.image_pull_policy = "PullThreeTimes".to_owned());
        assert_only(&errs, T::NotSupported, &format!("{E0}.imagePullPolicy"));
        // "TargetContainerName doesn't exist".
        let mut ec = debug("debug");
        ec.target_container_name = "bogus".to_owned();
        let errs = ephemeral_errs(vec![ec]);
        assert_only(&errs, T::NotFound, &format!("{E0}.targetContainerName"));
        // "Targets an ephemeral container".
        let mut second = debug("debugception");
        second.target_container_name = "debug".to_owned();
        let errs = ephemeral_errs(vec![debug("debug"), second]);
        assert_only(
            &errs,
            T::NotFound,
            "spec.ephemeralContainers[1].targetContainerName",
        );
    }

    #[test]
    fn ephemeral_containers_take_only_allow_listed_fields() {
        const E0: &str = "spec.ephemeralContainers[0]";
        let forbidden = |errs: &ErrorList, field: &str| {
            assert_only(errs, T::Forbidden, &format!("{E0}.{field}"));
            assert_eq!(errs.len(), 1, "{errs}");
        };
        // "Container uses disallowed field: Lifecycle" and "Disallowed field
        // with other errors should only return a single Forbidden" (the
        // handler below is itself invalid).
        let errs = debug_with(|c| {
            c.lifecycle = Some(Box::new(Lifecycle {
                pre_stop: Some(Box::default()),
                ..Lifecycle::default()
            }));
        });
        forbidden(&errs, "lifecycle");
        // "... LivenessProbe" / "ReadinessProbe" / "StartupProbe".
        forbidden(
            &debug_with(|c| c.liveness_probe = Some(Box::default())),
            "livenessProbe",
        );
        forbidden(
            &debug_with(|c| c.readiness_probe = Some(Box::default())),
            "readinessProbe",
        );
        forbidden(
            &debug_with(|c| c.startup_probe = Some(Box::default())),
            "startupProbe",
        );
        // "... Ports".
        let errs = debug_with(|c| {
            c.ports = vec![ContainerPort {
                container_port: 80,
                protocol: "TCP".to_owned(),
                ..ContainerPort::default()
            }];
        });
        forbidden(&errs, "ports");
        // "... Resources".
        let errs = debug_with(|c| c.resources = res(&[("cpu", "100m")], &[]));
        forbidden(&errs, "resources");
        // "... ResizePolicy".
        let errs = debug_with(|c| c.resize_policy = vec![policy("cpu", "NotRequired")]);
        forbidden(&errs, "resizePolicy");
        // "Forbidden RestartPolicy: Always" / "OnFailure" / "Never" /
        // "invalid" / "empty".
        for value in ["Always", "OnFailure", "Never", "invalid", ""] {
            let errs = debug_with(|c| c.restart_policy = Some(value.to_owned()));
            assert!(
                errs.contains(T::Forbidden, &format!("{E0}.restartPolicy")),
                "{value}: {errs}"
            );
        }
        // "... VolumeMount.SubPath" / "VolumeMount.SubPathExpr".
        for expr in [false, true] {
            let errs = debug_with(|c| {
                let mount = |path: &str| VolumeMount {
                    name: "config".to_owned(),
                    mount_path: path.to_owned(),
                    ..VolumeMount::default()
                };
                let mut sub = mount("/sub");
                if expr {
                    sub.sub_path_expr = "$(POD_NAME)".to_owned();
                } else {
                    sub.sub_path = "dir".to_owned();
                }
                c.volume_mounts = vec![mount("/cfg"), sub];
            });
            let field = if expr { "subPathExpr" } else { "subPath" };
            forbidden(&errs, &format!("volumeMounts[1].{field}"));
        }
    }

    #[test]
    fn ephemeral_containers_are_append_only() {
        let sp = "spec.ephemeralContainers";
        let with = |ecs: Vec<EphemeralContainer>| {
            let mut pod = debuggable();
            pod.spec.ephemeral_containers = ecs;
            pod
        };
        let update = |new: Vec<EphemeralContainer>, old: Vec<EphemeralContainer>| {
            validate_pod_ephemeral_containers_update(&with(new), &with(old))
        };
        let (d1, d2) = (debug("debugger"), debug("debugger2"));
        // "no ephemeral containers", "No change in Ephemeral Containers",
        // "Ephemeral Container list order changes".
        assert_valid(&update(Vec::new(), Vec::new()));
        assert_valid(&update(
            vec![d1.clone(), d2.clone()],
            vec![d1.clone(), d2.clone()],
        ));
        assert_valid(&update(
            vec![d2.clone(), d1.clone()],
            vec![d1.clone(), d2.clone()],
        ));
        // "Add an Ephemeral Container", "Add two Ephemeral Containers", "Add
        // to an existing Ephemeral Containers" (+ ", list order changes").
        assert_valid(&update(vec![d1.clone()], Vec::new()));
        assert_valid(&update(vec![d1.clone(), d2.clone()], Vec::new()));
        assert_valid(&update(vec![d1.clone(), d2.clone()], vec![d1.clone()]));
        assert_valid(&update(vec![d2.clone(), d1.clone()], vec![d1.clone()]));
        // "Remove an Ephemeral Container" / "Replace an Ephemeral Container".
        let errs = update(Vec::new(), vec![d1.clone()]);
        assert_has(&errs, T::Forbidden, sp, "may not be removed");
        let errs = update(vec![d2.clone()], vec![d1.clone()]);
        assert_has(&errs, T::Forbidden, sp, "may not be removed");
        // "Change an Ephemeral Containers".
        let mut changed = d1.clone();
        changed.ephemeral_container_common.image = "busybox".to_owned();
        let errs = update(vec![changed], vec![d1.clone()]);
        assert_has(&errs, T::Forbidden, sp, "may not be changed");
        // "Add ephemeral container to static pod".
        let mut mirror = with(Vec::new());
        mirror
            .metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(MIRROR_POD_ANNOTATION_KEY.to_owned(), "hash".to_owned());
        let mut request = mirror.clone();
        request.spec.ephemeral_containers = vec![d1.clone()];
        let errs = validate_pod_ephemeral_containers_update(&request, &mirror);
        assert_eq!(errs.len(), 1, "{errs}");
        assert_has(
            &errs,
            T::Forbidden,
            ROOT,
            "static pods do not support ephemeral containers",
        );
        // `dropNonEphemeralContainerUpdates`: nothing else is taken from the
        // request.
        let old = with(Vec::new());
        let mut request = with(vec![d1]);
        first_container(&mut request).image = "registry.example.com/other:2".to_owned();
        request.status.phase = "Failed".to_owned();
        drop_non_ephemeral_container_updates(&mut request, &old);
        assert_eq!(request, with(vec![debug("debugger")]));
    }

    #[test]
    fn host_users_false_excludes_host_namespaces_and_block_devices() {
        let path = FieldPath::new("spec");
        let check = |spec: &PodSpec, opts| validate_host_users(spec, opts, &path);
        let strict = PodValidationOptions::POD;
        let device = || {
            vec![VolumeDevice {
                name: "test-volume".to_owned(),
                device_path: "/dev/test-device".to_owned(),
            }]
        };
        let userns = || PodSpec {
            host_users: Some(false),
            ..PodSpec::default()
        };
        // "hostUsers unset", "hostUsers=false", "hostUsers=true".
        for host_users in [None, Some(false), Some(true)] {
            let spec = PodSpec {
                host_users,
                ..PodSpec::default()
            };
            assert_valid(&check(&spec, strict));
        }
        // "hostUsers=false & volumes": an ordinary pod with a configMap
        // volume is valid in its own user namespace.
        let mut pod = fixtures::pod();
        pod.spec.host_users = Some(false);
        assert_valid(&rk_api_core::validation::validate_pod(&pod));
        // "hostUsers=false & HostNetwork" / "HostPID" / "HostIPC"; the same
        // fields are fine with host users.
        let mut spec = userns();
        spec.host_network = true;
        assert_only(&check(&spec, strict), T::Forbidden, "spec.hostNetwork");
        let mut spec = userns();
        spec.host_pid = true;
        assert_only(&check(&spec, strict), T::Forbidden, "spec.HostPID");
        let mut spec = userns();
        spec.host_ipc = true;
        assert_only(&check(&spec, strict), T::Forbidden, "spec.HostIPC");
        let shared = PodSpec {
            host_users: Some(true),
            host_network: true,
            host_pid: true,
            host_ipc: true,
            ..PodSpec::default()
        };
        assert_valid(&check(&shared, strict));
        // "hostUsers=false & container volumeDevice" / "initContainer
        // volumeDevice" / "ephemeralContainer volumeDevice", then the three
        // "opts: Allow... &" twins.
        let mut in_container = userns();
        let mut c = fixtures::container("test-container");
        c.volume_devices = device();
        in_container.containers = Some(vec![c.clone()]);
        let mut in_init = userns();
        in_init.init_containers = vec![c];
        let mut in_ephemeral = userns();
        let mut ec = debug("test-container");
        ec.ephemeral_container_common.volume_devices = device();
        in_ephemeral.ephemeral_containers = vec![ec];
        let cases = [
            (&in_container, "spec.containers[0].volumeDevices"),
            (&in_init, "spec.initContainers[0].volumeDevices"),
            (&in_ephemeral, "spec.ephemeralContainers[0].volumeDevices"),
        ];
        for (spec, field) in cases {
            assert_only(&check(spec, strict), T::Forbidden, field);
            let relaxed = PodValidationOptions {
                allow_user_namespaces_with_volume_devices: true,
                ..strict
            };
            assert_valid(&check(spec, relaxed));
            // `hasUserNamespacesWithVolumeDevices`: only a stored pod that
            // already combines the two relaxes the rule on update.
            let mut stored = fixtures::pod();
            stored.spec = (*spec).clone();
            let opts = PodValidationOptions::for_pod_update(&stored);
            assert!(opts.allow_user_namespaces_with_volume_devices, "{field}");
            stored.spec.host_users = None;
            let opts = PodValidationOptions::for_pod_update(&stored);
            assert!(!opts.allow_user_namespaces_with_volume_devices, "{field}");
        }
    }
}
