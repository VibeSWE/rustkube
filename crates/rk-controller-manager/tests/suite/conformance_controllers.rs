//! Integration tests for the three conformance-required controllers added in
//! round R2 of `rk-controllers-rest`:
//! * `ReplicationController` (`test/e2e/apps/rc.go`)
//! * Selector-backed legacy `v1/Endpoints` (`test/e2e/network/endpoints.go`)
//! * `EndpointSliceMirroring` (`test/e2e/network/endpointslicemirroring.go`)

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::{
    Container, ContainerPort, EndpointAddress, EndpointPort, EndpointSubset, Endpoints, Pod,
    PodCondition, PodTemplateSpec, ReplicationController, Service, ServicePort,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{IntOrString, Time};
use rk_controller_manager::ControllerName;
use rk_controller_manager::endpoints::{CONTROLLER_NAME, LABEL_MANAGED_BY};
use rk_controller_manager::endpointslice::{HEADLESS_LABEL, MANAGED_BY_LABEL, SERVICE_NAME_LABEL};
use rk_controller_manager::endpointslice_mirroring::{
    LABEL_SKIP_MIRROR, MANAGED_BY_VALUE as MIRROR_MANAGED_BY,
};
use rk_controller_manager::replicaset::REPLICA_FAILURE;

use super::fake::FakeServer;
use super::{base_config, eventually, labels, make_ns, meta, set_pod_ready, start, stop};

fn rc_with_replicas(
    ns: &str,
    name: &str,
    lbls: &[(&str, &str)],
    replicas: i32,
) -> ReplicationController {
    let mut rc = ReplicationController {
        metadata: meta(ns, name),
        ..ReplicationController::default()
    };
    rc.metadata.labels = Some(labels(lbls));
    rc.spec.replicas = Some(replicas);
    rc.spec.selector = Some(labels(lbls));
    let mut tmpl = PodTemplateSpec::default();
    tmpl.metadata.labels = Some(labels(lbls));
    tmpl.spec.containers = Some(vec![Container {
        name: "app".to_owned(),
        image: "nginx:1.27".to_owned(),
        ..Container::default()
    }]);
    rc.spec.template = Some(Box::new(tmpl));
    rc
}

fn make_pod(ns: &str, name: &str, lbls: &[(&str, &str)]) -> Pod {
    let mut p = Pod {
        metadata: meta(ns, name),
        ..Pod::default()
    };
    p.metadata.labels = Some(labels(lbls));
    p.spec.containers = Some(vec![Container {
        name: "app".to_owned(),
        image: "nginx:1.27".to_owned(),
        ..Container::default()
    }]);
    p
}

fn ready_pod_with_ports(
    ns: &str,
    name: &str,
    lbls: &[(&str, &str)],
    ip: &str,
    ready: bool,
    ports: &[(&str, i32)],
) -> Pod {
    let mut p = make_pod(ns, name, lbls);
    p.spec.node_name = "node-1".to_owned();
    p.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: "nginx:1.27".to_owned(),
        ports: ports
            .iter()
            .map(|(n, port)| ContainerPort {
                name: (*n).to_owned(),
                container_port: *port,
                protocol: "TCP".to_owned(),
                ..ContainerPort::default()
            })
            .collect(),
        ..Container::default()
    }]);
    p.status.pod_ip = ip.to_owned();
    if ready {
        p.status.conditions = vec![PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_transition_time: Time::from_unix_seconds(100),
            ..PodCondition::default()
        }];
    }
    p
}

#[tokio::test]
async fn replication_controller_creates_scales_adopts_and_releases() {
    let server = FakeServer::new();
    make_ns(&server, "rc-ns").await;
    let handle = start(
        &server,
        base_config(&[ControllerName::ReplicationController]),
    )
    .await;

    // 1. Orphan pod created BEFORE RC -> adopted on RC creation (`testRCAdoptMatchingOrphans`).
    let orphan = make_pod("rc-ns", "orphan-0", &[("app", "demo")]);
    server.create_obj(orphan).await;

    let rc = rc_with_replicas("rc-ns", "demo-rc", &[("app", "demo")], 2);
    let created_rc = server.create_obj(rc).await;
    let rc_uid = created_rc.metadata.uid.clone();

    eventually(
        &server,
        "rc-ns",
        "2 owned pods including adopted orphan",
        || {
            let pods = server.list::<Pod>(Some("rc-ns"));
            let adopted = pods.iter().any(|p| {
                p.metadata.name == "orphan-0"
                    && p.metadata
                        .owner_references
                        .iter()
                        .any(|r| r.uid == rc_uid && r.controller == Some(true))
            });
            let rc_cur = server.get::<ReplicationController>("rc-ns", "demo-rc");
            pods.len() == 2
                && adopted
                && rc_cur
                    .is_some_and(|r| r.status.replicas == 2 && r.status.fully_labeled_replicas == 2)
        },
    )
    .await;

    // 2. Relabel owned pod -> released and replaced (`testRCReleaseControlledNotMatching`).
    let mut cur_orphan = server.get::<Pod>("rc-ns", "orphan-0").unwrap();
    cur_orphan.metadata.labels = Some(labels(&[("app", "other")]));
    server.update_obj(cur_orphan).await.unwrap();

    eventually(&server, "rc-ns", "orphan-0 released and replaced", || {
        let released = server.get::<Pod>("rc-ns", "orphan-0").is_some_and(|p| {
            !p.metadata
                .owner_references
                .iter()
                .any(|r| r.uid == rc_uid && r.controller == Some(true))
        });
        let owned = server
            .list::<Pod>(Some("rc-ns"))
            .into_iter()
            .filter(|p| {
                p.metadata
                    .owner_references
                    .iter()
                    .any(|r| r.uid == rc_uid && r.controller == Some(true))
            })
            .count();
        released && owned == 2
    })
    .await;

    // 3. Scale down from 2 -> 1.
    let mut cur_rc = server
        .get::<ReplicationController>("rc-ns", "demo-rc")
        .unwrap();
    cur_rc.spec.replicas = Some(1);
    server.update_obj(cur_rc).await.unwrap();

    eventually(&server, "rc-ns", "1 owned pod after scale down", || {
        let owned = server
            .list::<Pod>(Some("rc-ns"))
            .into_iter()
            .filter(|p| {
                p.metadata
                    .owner_references
                    .iter()
                    .any(|r| r.uid == rc_uid && r.controller == Some(true))
            })
            .count();
        let rc_cur = server.get::<ReplicationController>("rc-ns", "demo-rc");
        owned == 1 && rc_cur.is_some_and(|r| r.status.replicas == 1)
    })
    .await;

    stop(handle).await;
}

#[tokio::test]
async fn replication_controller_surfaces_and_clears_replica_failure_condition() {
    let server = FakeServer::new();
    make_ns(&server, "rc-fail").await;
    // Forbid Pod creations to simulate quota exhaustion (`testReplicationControllerConditionCheck`).
    server.forbid_create("", "pods", true);

    let handle = start(
        &server,
        base_config(&[ControllerName::ReplicationController]),
    )
    .await;

    let rc = rc_with_replicas("rc-fail", "quota-rc", &[("app", "q")], 2);
    server.create_obj(rc).await;

    eventually(&server, "rc-fail", "ReplicaFailure condition set", || {
        server
            .get::<ReplicationController>("rc-fail", "quota-rc")
            .is_some_and(|r| {
                r.status.conditions.iter().any(|c| {
                    c.type_ == REPLICA_FAILURE && c.status == "True" && c.reason == "FailedCreate"
                })
            })
    })
    .await;

    // Scale to 0 so no creation is needed -> ReplicaFailure condition clears.
    let mut cur_rc = server
        .get::<ReplicationController>("rc-fail", "quota-rc")
        .unwrap();
    cur_rc.spec.replicas = Some(0);
    server.update_obj(cur_rc).await.unwrap();

    eventually(
        &server,
        "rc-fail",
        "ReplicaFailure condition cleared",
        || {
            server
                .get::<ReplicationController>("rc-fail", "quota-rc")
                .is_some_and(|r| r.status.conditions.is_empty() && r.status.replicas == 0)
        },
    )
    .await;

    stop(handle).await;
}

#[tokio::test]
async fn endpoints_controller_reconciles_selector_services_and_preserves_manual_endpoints() {
    let server = FakeServer::new();
    make_ns(&server, "ep-ns").await;

    let handle = start(&server, base_config(&[ControllerName::Endpoints])).await;

    // 1. Standalone manual Endpoints (no Service) must NOT be deleted (`endpoints.go:58`).
    let mut standalone = Endpoints {
        metadata: meta("ep-ns", "standalone-ep"),
        ..Endpoints::default()
    };
    standalone.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.0.0.24".to_owned(),
            ..EndpointAddress::default()
        }],
        ports: vec![EndpointPort {
            name: "http".to_owned(),
            port: 80,
            protocol: "TCP".to_owned(),
            ..EndpointPort::default()
        }],
        ..EndpointSubset::default()
    }];
    server.create_obj(standalone.clone()).await;

    // 2. Selector-less Service + manual Endpoints must stay untouched.
    let mut manual_svc = Service {
        metadata: meta("ep-ns", "manual-svc"),
        ..Service::default()
    };
    manual_svc.spec.cluster_ip = "10.96.0.2".to_owned();
    server.create_obj(manual_svc).await;

    let mut manual_ep = standalone;
    manual_ep.metadata.name = "manual-svc".to_owned();
    server.create_obj(manual_ep).await;

    // 3. Selector-backed Service with empty matching pods creates empty Endpoints,
    //    and deletes it when Service is deleted (`endpoints.go:254`).
    let mut empty_svc = Service {
        metadata: meta("ep-ns", "empty-sel"),
        ..Service::default()
    };
    empty_svc.spec.cluster_ip = "10.96.0.3".to_owned();
    empty_svc.spec.selector = Some(labels(&[("none", "matches")]));
    server.create_obj(empty_svc).await;

    eventually(
        &server,
        "ep-ns",
        "empty Endpoints created for selector svc",
        || {
            server
                .get::<Endpoints>("ep-ns", "empty-sel")
                .is_some_and(|ep| {
                    ep.subsets.is_empty()
                        && ep.metadata.label(LABEL_MANAGED_BY) == Some(CONTROLLER_NAME)
                })
        },
    )
    .await;

    server
        .delete_obj::<Service>("ep-ns", "empty-sel", None)
        .await
        .unwrap();
    eventually(
        &server,
        "ep-ns",
        "Endpoints deleted when Service deleted",
        || server.get::<Endpoints>("ep-ns", "empty-sel").is_none(),
    )
    .await;

    // 4. Selector-backed Service with Ready + NotReady pods + named port (`endpoints.go:307`).
    let p1 = server
        .create_obj(ready_pod_with_ports(
            "ep-ns",
            "pod1",
            &[("app", "web")],
            "10.244.0.10",
            true,
            &[("web-port", 3000)],
        ))
        .await;
    let p2 = server
        .create_obj(ready_pod_with_ports(
            "ep-ns",
            "pod2",
            &[("app", "web")],
            "10.244.0.11",
            false,
            &[("web-port", 3000)],
        ))
        .await;
    set_pod_ready(&server, "ep-ns", "pod2", false).await;
    let ip1 = p1.status.pod_ip;
    let ip2 = p2.status.pod_ip;

    let mut svc = Service {
        metadata: meta("ep-ns", "web-svc"),
        ..Service::default()
    };
    svc.spec.cluster_ip = "10.96.0.10".to_owned();
    svc.spec.selector = Some(labels(&[("app", "web")]));
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from_str("web-port"),
        protocol: "TCP".to_owned(),
        ..ServicePort::default()
    }];
    server.create_obj(svc).await;

    eventually(
        &server,
        "ep-ns",
        "Endpoints has 1 ready + 1 notReady",
        || {
            server
                .get::<Endpoints>("ep-ns", "web-svc")
                .is_some_and(|ep| {
                    ep.subsets.len() == 1
                        && ep.subsets[0].addresses.len() == 1
                        && ep.subsets[0].addresses[0].ip == ip1
                        && ep.subsets[0].not_ready_addresses.len() == 1
                        && ep.subsets[0].not_ready_addresses[0].ip == ip2
                        && ep.subsets[0].ports.len() == 1
                        && ep.subsets[0].ports[0].port == 3000
                })
        },
    )
    .await;

    // 5. Headless Service without ports gets headless label + pod IP.
    let mut headless = Service {
        metadata: meta("ep-ns", "web-hl"),
        ..Service::default()
    };
    headless.spec.cluster_ip = "None".to_owned();
    headless.spec.selector = Some(labels(&[("app", "web")]));
    server.create_obj(headless).await;

    eventually(&server, "ep-ns", "headless Endpoints populated", || {
        server
            .get::<Endpoints>("ep-ns", "web-hl")
            .is_some_and(|ep| {
                ep.metadata.label(HEADLESS_LABEL) == Some("")
                    && ep.subsets.len() == 1
                    && ep.subsets[0].addresses.len() == 1
                    && ep.subsets[0].not_ready_addresses.len() == 1
                    && ep.subsets[0].ports.is_empty()
            })
    })
    .await;

    // Confirm standalone & manual selector-less Endpoints were never disturbed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        server
            .get::<Endpoints>("ep-ns", "standalone-ep")
            .unwrap()
            .subsets[0]
            .addresses[0]
            .ip,
        "10.0.0.24"
    );
    assert_eq!(
        server
            .get::<Endpoints>("ep-ns", "manual-svc")
            .unwrap()
            .subsets[0]
            .addresses[0]
            .ip,
        "10.0.0.24"
    );

    stop(handle).await;
}

#[tokio::test]
async fn endpointslice_mirroring_lifecycle_skip_and_selector_transition() {
    let server = FakeServer::new();
    make_ns(&server, "mirror-ns").await;

    let handle = start(
        &server,
        base_config(&[
            ControllerName::Endpoints,
            ControllerName::EndpointSlice,
            ControllerName::EndpointSliceMirroring,
        ]),
    )
    .await;

    // Selector-less Service + custom Endpoints (`endpointslicemirroring.go:55`).
    let mut svc = Service {
        metadata: meta("mirror-ns", "custom-svc"),
        ..Service::default()
    };
    svc.spec.cluster_ip = "10.96.0.50".to_owned();
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        protocol: "TCP".to_owned(),
        ..ServicePort::default()
    }];
    server.create_obj(svc).await;

    let mut ep = Endpoints {
        metadata: meta("mirror-ns", "custom-svc"),
        ..Endpoints::default()
    };
    ep.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.1.2.3".to_owned(),
            ..EndpointAddress::default()
        }],
        not_ready_addresses: vec![EndpointAddress {
            ip: "10.1.2.4".to_owned(),
            ..EndpointAddress::default()
        }],
        ports: vec![EndpointPort {
            name: "http".to_owned(),
            port: 80,
            protocol: "TCP".to_owned(),
            ..EndpointPort::default()
        }],
    }];
    let created_ep = server.create_obj(ep.clone()).await;

    // 1. Mirrored EndpointSlice appears with managed-by, service-name, ownerRef, ready/notReady.
    eventually(
        &server,
        "mirror-ns",
        "mirrored EndpointSlice created",
        || {
            let slices: Vec<EndpointSlice> = server
                .list::<EndpointSlice>(Some("mirror-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(SERVICE_NAME_LABEL) == Some("custom-svc"))
                .collect();
            if slices.len() != 1 {
                return false;
            }
            let s = &slices[0];
            let eps = s.endpoints.as_deref().unwrap_or_default();
            s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY)
                && s.metadata.owner_references.iter().any(|r| {
                    r.kind == "Endpoints"
                        && r.uid == created_ep.metadata.uid
                        && r.controller == Some(true)
                })
                && s.ports
                    .as_deref()
                    .is_some_and(|p| p.len() == 1 && p[0].port == Some(80))
                && eps.len() == 2
                && eps.iter().any(|e| {
                    e.addresses.as_deref() == Some(&["10.1.2.3".to_owned()])
                        && e.conditions.ready == Some(true)
                })
                && eps.iter().any(|e| {
                    e.addresses.as_deref() == Some(&["10.1.2.4".to_owned()])
                        && e.conditions.ready == Some(false)
                })
        },
    )
    .await;

    // 2. Updating custom Endpoints updates the mirrored EndpointSlice.
    let mut cur_ep = server.get::<Endpoints>("mirror-ns", "custom-svc").unwrap();
    cur_ep.subsets[0].addresses = vec![EndpointAddress {
        ip: "10.2.3.4".to_owned(),
        ..EndpointAddress::default()
    }];
    cur_ep.subsets[0].not_ready_addresses.clear();
    server.update_obj(cur_ep).await.unwrap();

    eventually(
        &server,
        "mirror-ns",
        "mirrored EndpointSlice updated to 10.2.3.4",
        || {
            let slices: Vec<EndpointSlice> = server
                .list::<EndpointSlice>(Some("mirror-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY))
                .collect();
            slices.len() == 1
                && slices[0].endpoints.as_deref().is_some_and(|eps| {
                    eps.len() == 1 && eps[0].addresses.as_deref() == Some(&["10.2.3.4".to_owned()])
                })
        },
    )
    .await;

    // 3. Adding `skip-mirror: "true"` cleans up mirrored slices.
    let mut cur_ep = server.get::<Endpoints>("mirror-ns", "custom-svc").unwrap();
    cur_ep.metadata.labels = Some(BTreeMap::from([(
        LABEL_SKIP_MIRROR.to_owned(),
        "true".to_owned(),
    )]));
    server.update_obj(cur_ep).await.unwrap();

    eventually(
        &server,
        "mirror-ns",
        "skip-mirror deletes mirrored slice",
        || {
            server
                .list::<EndpointSlice>(Some("mirror-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY))
                .count()
                == 0
        },
    )
    .await;

    // 4. Removing `skip-mirror` recreates it; then adding selector to Service cleans it up.
    let mut cur_ep = server.get::<Endpoints>("mirror-ns", "custom-svc").unwrap();
    cur_ep.metadata.labels = None;
    server.update_obj(cur_ep).await.unwrap();

    eventually(&server, "mirror-ns", "mirrored slice recreated", || {
        server
            .list::<EndpointSlice>(Some("mirror-ns"))
            .into_iter()
            .filter(|s| s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY))
            .count()
            == 1
    })
    .await;

    let mut cur_svc = server.get::<Service>("mirror-ns", "custom-svc").unwrap();
    cur_svc.spec.selector = Some(labels(&[("app", "now-selected")]));
    server.update_obj(cur_svc).await.unwrap();

    eventually(
        &server,
        "mirror-ns",
        "service gaining selector cleans mirrored slice",
        || {
            server
                .list::<EndpointSlice>(Some("mirror-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY))
                .count()
                == 0
        },
    )
    .await;

    // 5. Drop selector + restore Endpoints -> mirrored again; delete Endpoints -> cleaned up.
    let mut cur_svc = server.get::<Service>("mirror-ns", "custom-svc").unwrap();
    cur_svc.spec.selector = None;
    server.update_obj(cur_svc).await.unwrap();

    let mut cur_ep = server.get::<Endpoints>("mirror-ns", "custom-svc").unwrap();
    cur_ep.subsets = ep.subsets;
    cur_ep.metadata.labels = None;
    server.update_obj(cur_ep).await.unwrap();

    eventually(
        &server,
        "mirror-ns",
        "mirrored slice present before delete",
        || {
            server
                .list::<EndpointSlice>(Some("mirror-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY))
                .count()
                == 1
        },
    )
    .await;

    server
        .delete_obj::<Endpoints>("mirror-ns", "custom-svc", None)
        .await
        .unwrap();
    eventually(
        &server,
        "mirror-ns",
        "deleting Endpoints cleans mirrored slice",
        || {
            server
                .list::<EndpointSlice>(Some("mirror-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY))
                .count()
                == 0
        },
    )
    .await;

    stop(handle).await;
}
