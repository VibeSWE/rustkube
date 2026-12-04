//! Shared test fixtures: valid, fully defaulted objects that also survive
//! the `wire` round trips (no `Some(empty)` nullable collections, no zero
//! optional timestamps). Included by other group crates' tests with
//! `#[path = "../../rk-api-core/tests/support/fixtures.rs"] mod fixtures;`.

#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeMap;

use rk_api_core::core_v1::{
    ConfigMapVolumeSource, Container, ContainerPort, EnvVar, HTTPGetAction, LocalObjectReference,
    Pod, PodSpec, PodTemplateSpec, Probe, ProbeHandler, ResourceRequirements, Service, ServicePort,
    ServiceSpec, Toleration, Volume, VolumeMount, VolumeSource,
};
use rk_api_meta::{IntOrString, ObjectMeta, Quantity, Time};

/// `{k: v, ...}` as an owned map.
pub fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Quantity map (`cpu: 500m`, ...).
pub fn resources(kv: &[(&str, &str)]) -> BTreeMap<String, Quantity> {
    kv.iter()
        .filter_map(|(k, v)| Quantity::parse(v).ok().map(|q| ((*k).to_owned(), q)))
        .collect()
}

/// Namespaced metadata with labels.
pub fn meta(name: &str, namespace: &str, labels: &[(&str, &str)]) -> ObjectMeta {
    ObjectMeta {
        name: name.to_owned(),
        namespace: namespace.to_owned(),
        uid: "5f1c3a8e-0000-4000-8000-000000000001".to_owned(),
        resource_version: "42".to_owned(),
        generation: 1,
        creation_timestamp: Time::from_unix(1_700_000_000, 0),
        labels: (!labels.is_empty()).then(|| map(labels)),
        ..ObjectMeta::default()
    }
}

/// A container exercising ports, env, resources, probes and mounts.
pub fn container(name: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: "registry.example.com/web:1.27".to_owned(),
        args: vec!["--port=8080".to_owned()],
        ports: vec![ContainerPort {
            name: "http".to_owned(),
            container_port: 8080,
            protocol: "TCP".to_owned(),
            ..ContainerPort::default()
        }],
        env: vec![EnvVar {
            name: "MODE".to_owned(),
            value: "prod".to_owned(),
            value_from: None,
        }],
        resources: ResourceRequirements {
            limits: Some(resources(&[("cpu", "500m"), ("memory", "128Mi")])),
            requests: Some(resources(&[("cpu", "250m"), ("memory", "64Mi")])),
            claims: Vec::new(),
        },
        volume_mounts: vec![VolumeMount {
            name: "config".to_owned(),
            mount_path: "/etc/web".to_owned(),
            read_only: true,
            ..VolumeMount::default()
        }],
        liveness_probe: Some(Box::new(Probe {
            probe_handler: ProbeHandler {
                http_get: Some(Box::new(HTTPGetAction {
                    path: "/healthz".to_owned(),
                    port: IntOrString::from("http"),
                    scheme: "HTTP".to_owned(),
                    ..HTTPGetAction::default()
                })),
                ..ProbeHandler::default()
            },
            initial_delay_seconds: 3,
            timeout_seconds: 1,
            period_seconds: 10,
            success_threshold: 1,
            failure_threshold: 3,
            termination_grace_period_seconds: None,
        })),
        termination_message_path: "/dev/termination-log".to_owned(),
        termination_message_policy: "File".to_owned(),
        image_pull_policy: "IfNotPresent".to_owned(),
        ..Container::default()
    }
}

/// A defaulted, valid pod spec with one container and one volume.
pub fn pod_spec() -> PodSpec {
    PodSpec {
        containers: Some(vec![container("web")]),
        volumes: vec![Volume {
            name: "config".to_owned(),
            volume_source: VolumeSource {
                config_map: Some(Box::new(ConfigMapVolumeSource {
                    local_object_reference: LocalObjectReference {
                        name: "web-config".to_owned(),
                    },
                    default_mode: Some(0o644),
                    ..ConfigMapVolumeSource::default()
                })),
                ..VolumeSource::default()
            },
        }],
        restart_policy: "Always".to_owned(),
        termination_grace_period_seconds: Some(30),
        dns_policy: "ClusterFirst".to_owned(),
        node_selector: Some(map(&[("kubernetes.io/os", "linux")])),
        service_account_name: "web".to_owned(),
        service_account: "web".to_owned(),
        scheduler_name: "default-scheduler".to_owned(),
        security_context: Some(Box::default()),
        enable_service_links: Some(true),
        tolerations: vec![Toleration {
            key: "node.kubernetes.io/not-ready".to_owned(),
            operator: "Exists".to_owned(),
            effect: "NoExecute".to_owned(),
            toleration_seconds: Some(300),
            ..Toleration::default()
        }],
        ..PodSpec::default()
    }
}

/// A valid pod.
pub fn pod() -> Pod {
    Pod {
        type_meta: Pod::type_meta(),
        metadata: meta("web-0", "default", &[("app", "web")]),
        spec: pod_spec(),
        ..Pod::default()
    }
}

/// A valid pod template labelled `app=web`.
pub fn pod_template() -> PodTemplateSpec {
    PodTemplateSpec {
        metadata: meta("", "", &[("app", "web")]),
        spec: pod_spec(),
    }
}

/// A valid, defaulted ClusterIP service.
pub fn service() -> Service {
    Service {
        type_meta: Service::type_meta(),
        metadata: meta("web", "default", &[("app", "web")]),
        spec: ServiceSpec {
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from(8080),
                ..ServicePort::default()
            }],
            selector: Some(map(&[("app", "web")])),
            cluster_ip: "10.96.0.10".to_owned(),
            cluster_ips: vec!["10.96.0.10".to_owned()],
            type_: "ClusterIP".to_owned(),
            session_affinity: "None".to_owned(),
            ip_families: vec!["IPv4".to_owned()],
            ip_family_policy: Some("SingleStack".to_owned()),
            internal_traffic_policy: Some("Cluster".to_owned()),
            ..ServiceSpec::default()
        },
        ..Service::default()
    }
}
