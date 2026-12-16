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
    "node-1".clone_into(&mut p.spec.node_name);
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
    ip.clone_into(&mut p.status.pod_ip);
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

/// Thin `WriteSink` wrapper around `LiveWriteSink` that records every `delete`
/// call's `(ObjectRef, DeleteOptions)` for exact precondition assertions.
#[derive(Clone)]
struct RecordingDeleteSink<S> {
    inner: S,
    deletes: std::sync::Arc<
        std::sync::Mutex<Vec<(rk_client_api::ObjectRef, rk_api_meta::DeleteOptions)>>,
    >,
}

impl<S: rk_controller_runtime::WriteSink> rk_controller_runtime::WriteSink
    for RecordingDeleteSink<S>
{
    fn preferred_format(&self) -> rk_client_api::ContentFormat {
        self.inner.preferred_format()
    }

    fn create(
        &self,
        ctx: &rk_client_api::RequestContext,
        collection: &rk_client_api::CollectionRef,
        body: rk_client_api::EncodedBody,
        opts: &rk_client_api::CreateOptions,
    ) -> impl std::future::Future<
        Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
    > + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &rk_client_api::RequestContext,
        target: &rk_client_api::ObjectRef,
        body: rk_client_api::EncodedBody,
        opts: &rk_client_api::UpdateOptions,
    ) -> impl std::future::Future<
        Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
    > + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &rk_client_api::RequestContext,
        target: &rk_client_api::ObjectRef,
        patch: rk_client_api::PatchBody,
        opts: &rk_client_api::PatchOptions,
    ) -> impl std::future::Future<
        Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
    > + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &rk_client_api::RequestContext,
        target: &rk_client_api::ObjectRef,
        opts: &rk_api_meta::DeleteOptions,
    ) -> impl std::future::Future<
        Output = Result<
            rk_client_api::DeleteResult<rk_client_api::RawObject>,
            rk_controller_runtime::ControllerError,
        >,
    > + Send {
        self.deletes
            .lock()
            .unwrap()
            .push((target.clone(), opts.clone()));
        self.inner.delete(ctx, target, opts)
    }

    fn create_subresource(
        &self,
        ctx: &rk_client_api::RequestContext,
        target: &rk_client_api::ObjectRef,
        subresource: &rk_client_api::Subresource,
        body: rk_client_api::EncodedBody,
        opts: &rk_client_api::CreateOptions,
    ) -> impl std::future::Future<
        Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
    > + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn update_subresource(
        &self,
        ctx: &rk_client_api::RequestContext,
        target: &rk_client_api::ObjectRef,
        subresource: &rk_client_api::Subresource,
        body: rk_client_api::EncodedBody,
        opts: &rk_client_api::UpdateOptions,
    ) -> impl std::future::Future<
        Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
    > + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &rk_client_api::RequestContext,
        target: &rk_client_api::ObjectRef,
        subresource: &rk_client_api::Subresource,
        patch: rk_client_api::PatchBody,
        opts: &rk_client_api::PatchOptions,
    ) -> impl std::future::Future<
        Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
    > + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }
}

/// R3b P1-7: missing-Service cleanup in `EndpointsController` MUST:
/// (a) send zero DELETE requests when the Endpoints cache is empty,
/// (b) preserve a replacement manual Endpoints under the same `namespace/name`,
/// (c) delete an observed controller-managed Endpoints with exact UID + RV
///     preconditions (protecting against concurrent manual replacement too).
#[tokio::test]
async fn r3b_p1_7_endpoints_cleanup_guards_empty_cache_manual_replacement_and_pins_preconditions() {
    use rk_controller_manager::Kube;
    use rk_controller_manager::endpoints::{EndpointsController, EndpointsInformers};
    use rk_controller_manager::util::ControllerContext;
    use rk_controller_runtime::{LiveWriteSink, RuntimeClock};
    use rk_informer::{ObjectKey, SharedInformerFactory};

    let server = FakeServer::new();
    make_ns(&server, "p17-ns").await;

    // 1. Replacement manual Endpoints (no managed-by label, no Service).
    let mut manual_ep = Endpoints {
        metadata: meta("p17-ns", "replaced-manual"),
        ..Endpoints::default()
    };
    manual_ep.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.99.0.1".to_owned(),
            ..EndpointAddress::default()
        }],
        ..EndpointSubset::default()
    }];
    server.create_obj(manual_ep).await;

    // 2. Observed controller-managed Endpoints (no Service).
    let mut managed_ep = Endpoints {
        metadata: meta("p17-ns", "orphaned-managed"),
        ..Endpoints::default()
    };
    managed_ep.metadata.labels = Some(labels(&[(LABEL_MANAGED_BY, CONTROLLER_NAME)]));
    let created_managed = server.create_obj(managed_ep).await;
    let managed_uid = created_managed.metadata.uid.clone();
    let managed_rv = created_managed.metadata.resource_version.clone();
    assert!(!managed_uid.is_empty() && !managed_rv.is_empty());

    // 3. Observed controller-managed Endpoints that will be concurrently replaced
    //    on the server by a manual Endpoints before DELETE executes (stale cache).
    let mut raced_ep = Endpoints {
        metadata: meta("p17-ns", "raced-manual"),
        ..Endpoints::default()
    };
    raced_ep.metadata.labels = Some(labels(&[(LABEL_MANAGED_BY, CONTROLLER_NAME)]));
    let created_raced = server.create_obj(raced_ep).await;
    let raced_uid = created_raced.metadata.uid.clone();
    let raced_rv = created_raced.metadata.resource_version.clone();

    let factory = SharedInformerFactory::new(server.clone());
    let informers = EndpointsInformers {
        services: factory.informer::<Kube<Service>>().unwrap(),
        pods: factory.informer::<Kube<Pod>>().unwrap(),
        endpoints: factory.informer::<Kube<Endpoints>>().unwrap(),
    };
    let factory_handle = factory.start().unwrap();
    factory_handle
        .wait_for_cache_sync()
        .await
        .expect("informers must sync");

    let deletes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = RecordingDeleteSink {
        inner: LiveWriteSink::new(server.clone()),
        deletes: std::sync::Arc::clone(&deletes),
    };
    let ctx = ControllerContext::new(
        server.clone(),
        sink,
        rk_client_api::RequestContext::default(),
        RuntimeClock::System,
    );
    let ctrl = EndpointsController::new(ctx, &informers);

    // (a) Empty Endpoints cache for "ghost-svc" -> ZERO DELETE requests!
    ctrl.sync(&ObjectKey::namespaced("p17-ns", "ghost-svc"))
        .await
        .unwrap();
    assert!(
        deletes.lock().unwrap().is_empty(),
        "empty Endpoints cache must emit zero DELETE requests, got {:?}",
        deletes.lock().unwrap()
    );

    // (b) Replacement manual Endpoints under "replaced-manual" -> ZERO DELETE requests, preserved!
    ctrl.sync(&ObjectKey::namespaced("p17-ns", "replaced-manual"))
        .await
        .unwrap();
    assert!(
        deletes.lock().unwrap().is_empty(),
        "replacement manual Endpoints must emit zero DELETE requests"
    );
    assert_eq!(
        server
            .get::<Endpoints>("p17-ns", "replaced-manual")
            .expect("replacement manual Endpoints must survive")
            .subsets[0]
            .addresses[0]
            .ip,
        "10.99.0.1"
    );

    // (c) Observed controller-managed Endpoints -> deleted with exact UID + RV preconditions!
    ctrl.sync(&ObjectKey::namespaced("p17-ns", "orphaned-managed"))
        .await
        .unwrap();
    {
        let recorded = deletes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0.name, "orphaned-managed");
        let pre = recorded[0]
            .1
            .preconditions
            .as_deref()
            .expect("DELETE must carry Preconditions");
        assert_eq!(pre.uid.as_deref(), Some(managed_uid.as_str()));
        assert_eq!(pre.resource_version.as_deref(), Some(managed_rv.as_str()));
    }
    assert!(
        server
            .get::<Endpoints>("p17-ns", "orphaned-managed")
            .is_none(),
        "observed managed Endpoints must be deleted"
    );

    // (d) Concurrent replacement race: stop informer so cache stays stale with
    //     old managed Endpoints, replace it on server with a manual Endpoints
    //     (new UID + RV), then reconcile -> DELETE carries old UID+RV -> server
    //     rejects with 409 Conflict -> manual replacement survives untouched!
    let _ = factory_handle.shutdown_and_join().await;
    server
        .delete_obj::<Endpoints>("p17-ns", "raced-manual", None)
        .await
        .unwrap();
    let mut replacement = Endpoints {
        metadata: meta("p17-ns", "raced-manual"),
        ..Endpoints::default()
    };
    replacement.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.99.0.99".to_owned(),
            ..EndpointAddress::default()
        }],
        ..EndpointSubset::default()
    }];
    let created_replacement = server.create_obj(replacement).await;
    assert_ne!(created_replacement.metadata.uid, raced_uid);

    deletes.lock().unwrap().clear();
    let conflict_action = ctrl
        .sync(&ObjectKey::namespaced("p17-ns", "raced-manual"))
        .await
        .unwrap();
    assert_eq!(
        conflict_action,
        rk_controller_runtime::ReconcileAction::Requeue,
        "guarded DELETE 409 Conflict must requeue so controller rechecks ownership"
    );
    {
        let recorded = deletes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let pre = recorded[0]
            .1
            .preconditions
            .as_deref()
            .expect("raced DELETE must carry Preconditions");
        assert_eq!(pre.uid.as_deref(), Some(raced_uid.as_str()));
        assert_eq!(pre.resource_version.as_deref(), Some(raced_rv.as_str()));
    }
    let surviving = server
        .get::<Endpoints>("p17-ns", "raced-manual")
        .expect("replacement manual Endpoints must survive stale-cache DELETE");
    assert_eq!(surviving.metadata.uid, created_replacement.metadata.uid);
    assert_eq!(surviving.subsets[0].addresses[0].ip, "10.99.0.99");
}

/// Astra R3 P1-5 (full FakeServer informer-driven controller test):
/// Deleting a selector-backed Service while its managed Endpoints receives a
/// concurrent update causes the guarded DELETE to return 409 Conflict. The
/// controller must requeue automatically, re-read the fresh Endpoints, and:
/// 1. delete it if still controller-managed (annotation-only update);
/// 2. preserve it if ownership (`endpoints.kubernetes.io/managed-by`) was
///    removed on the concurrent edit.
#[tokio::test]
async fn r4_p1_5_endpoints_delete_conflict_requeues_and_rechecks_ownership_fake_server() {
    use std::sync::{Arc, Mutex};

    use rk_controller_manager::Kube;
    use rk_controller_manager::endpoints::{EndpointsController, EndpointsInformers};
    use rk_controller_manager::util::ControllerContext;
    use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock, WriteSink};
    use rk_informer::{SharedInformerFactory, ShutdownController};

    type DeleteHookMap = Arc<Mutex<BTreeMap<String, (bool, bool, usize)>>>;

    #[derive(Clone)]
    struct MutateBeforeFirstDeleteSink {
        inner: LiveWriteSink<FakeServer>,
        server: FakeServer,
        /// Maps Endpoints name -> `(remove_ownership, mutated_once, delete_attempts)`.
        hooks: DeleteHookMap,
    }

    impl WriteSink for MutateBeforeFirstDeleteSink {
        fn preferred_format(&self) -> rk_client_api::ContentFormat {
            self.inner.preferred_format()
        }

        fn create(
            &self,
            ctx: &rk_client_api::RequestContext,
            collection: &rk_client_api::CollectionRef,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::CreateOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
        > + Send {
            self.inner.create(ctx, collection, body, opts)
        }

        fn update(
            &self,
            ctx: &rk_client_api::RequestContext,
            target: &rk_client_api::ObjectRef,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::UpdateOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
        > + Send {
            self.inner.update(ctx, target, body, opts)
        }

        fn patch(
            &self,
            ctx: &rk_client_api::RequestContext,
            target: &rk_client_api::ObjectRef,
            patch: rk_client_api::PatchBody,
            opts: &rk_client_api::PatchOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
        > + Send {
            self.inner.patch(ctx, target, patch, opts)
        }

        fn delete(
            &self,
            ctx: &rk_client_api::RequestContext,
            target: &rk_client_api::ObjectRef,
            opts: &rk_api_meta::DeleteOptions,
        ) -> impl std::future::Future<
            Output = Result<
                rk_client_api::DeleteResult<rk_client_api::RawObject>,
                rk_controller_runtime::ControllerError,
            >,
        > + Send {
            let inner = self.inner.clone();
            let server = self.server.clone();
            let hooks = Arc::clone(&self.hooks);
            let ctx = ctx.clone();
            let target = target.clone();
            let opts = opts.clone();
            async move {
                let maybe_mutate = {
                    let mut guard = hooks.lock().unwrap();
                    if let Some((remove_ownership, mutated, attempts)) = guard.get_mut(&target.name)
                    {
                        *attempts += 1;
                        if !*mutated {
                            *mutated = true;
                            Some(*remove_ownership)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(remove_ownership) = maybe_mutate {
                    if let Some(mut ep) = server.get::<Endpoints>("p15-ns", &target.name) {
                        if remove_ownership {
                            ep.metadata.labels = None;
                        } else {
                            ep.metadata
                                .annotations
                                .get_or_insert_with(BTreeMap::new)
                                .insert("example.com/concurrent".to_owned(), "true".to_owned());
                        }
                        server.update_obj(ep).await.unwrap();
                    }
                }
                inner.delete(&ctx, &target, &opts).await
            }
        }

        fn create_subresource(
            &self,
            ctx: &rk_client_api::RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::CreateOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
        > + Send {
            self.inner
                .create_subresource(ctx, target, subresource, body, opts)
        }

        fn update_subresource(
            &self,
            ctx: &rk_client_api::RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::UpdateOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
        > + Send {
            self.inner
                .update_subresource(ctx, target, subresource, body, opts)
        }

        fn patch_subresource(
            &self,
            ctx: &rk_client_api::RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            patch: rk_client_api::PatchBody,
            opts: &rk_client_api::PatchOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::RawObject, rk_controller_runtime::ControllerError>,
        > + Send {
            self.inner
                .patch_subresource(ctx, target, subresource, patch, opts)
        }
    }

    let server = FakeServer::new();
    make_ns(&server, "p15-ns").await;

    let factory = SharedInformerFactory::new(server.clone());
    let informers = EndpointsInformers {
        services: factory.informer::<Kube<Service>>().unwrap(),
        pods: factory.informer::<Kube<Pod>>().unwrap(),
        endpoints: factory.informer::<Kube<Endpoints>>().unwrap(),
    };
    let factory_handle = factory.start().unwrap();
    factory_handle
        .wait_for_cache_sync()
        .await
        .expect("informers sync");

    let hooks = Arc::new(Mutex::new(BTreeMap::from([
        ("svc-ann".to_owned(), (false, false, 0usize)),
        ("svc-unowned".to_owned(), (true, false, 0usize)),
    ])));
    let sink = MutateBeforeFirstDeleteSink {
        inner: LiveWriteSink::new(server.clone()),
        server: server.clone(),
        hooks: Arc::clone(&hooks),
    };
    let ctx = ControllerContext::new(
        server.clone(),
        sink,
        rk_client_api::RequestContext::default(),
        RuntimeClock::System,
    );
    let ctrl = EndpointsController::new(ctx, &informers)
        .into_controller(ControllerConfig::new("endpoints-p1-5-fake"), &informers)
        .unwrap();
    let shutdown = ShutdownController::new();
    let sig = shutdown.signal();
    let ctrl_task = tokio::spawn(async move { ctrl.run(sig).await });

    for (name, ip) in [("svc-ann", "10.96.1.1"), ("svc-unowned", "10.96.1.2")] {
        let mut svc = Service {
            metadata: meta("p15-ns", name),
            ..Service::default()
        };
        svc.spec.cluster_ip = ip.to_owned();
        svc.spec.selector = Some(labels(&[("app", name)]));
        server.create_obj(svc).await;
    }

    eventually(
        &server,
        "p15-ns",
        "controller creates both managed Endpoints",
        || {
            ["svc-ann", "svc-unowned"].iter().all(|name| {
                server
                    .get::<Endpoints>("p15-ns", name)
                    .is_some_and(|ep| ep.metadata.label(LABEL_MANAGED_BY) == Some(CONTROLLER_NAME))
            })
        },
    )
    .await;

    // Delete both Services -> first guarded DELETE for each races against a
    // concurrent Endpoints update and receives 409 Conflict from FakeServer.
    for name in ["svc-ann", "svc-unowned"] {
        server
            .delete_obj::<Service>("p15-ns", name, None)
            .await
            .unwrap();
    }

    eventually(
        &server,
        "p15-ns",
        "svc-ann Endpoints deleted after automatic 409 Conflict requeue",
        || server.get::<Endpoints>("p15-ns", "svc-ann").is_none(),
    )
    .await;

    eventually(
        &server,
        "p15-ns",
        "svc-unowned experienced initial 409 conflict and lost managed-by label",
        || {
            hooks.lock().unwrap()["svc-unowned"].2 >= 1
                && server
                    .get::<Endpoints>("p15-ns", "svc-unowned")
                    .is_some_and(|ep| ep.metadata.label(LABEL_MANAGED_BY).is_none())
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    shutdown.shutdown();
    let stats = ctrl_task.await.unwrap().unwrap();
    let _ = factory_handle.shutdown_and_join().await;

    assert!(
        server.get::<Endpoints>("p15-ns", "svc-ann").is_none(),
        "still-managed Endpoints must be deleted on requeue"
    );
    assert!(
        hooks.lock().unwrap()["svc-ann"].2 >= 2,
        "svc-ann must have retried DELETE after initial 409 Conflict"
    );
    assert!(
        server.get::<Endpoints>("p15-ns", "svc-unowned").is_some(),
        "Endpoints whose managed-by label was removed on concurrent edit must survive"
    );
    assert!(
        stats.requeued >= 2,
        "both 409 Conflicts must have requeued: {stats:?}"
    );
}

/// R3b P1-8 (integration): EndpointSliceMirroring preserves two distinct
/// endpoints sharing the same IP and ports with different target Pod UIDs and
/// hostnames (one ready, one not ready).
#[tokio::test]
async fn r3b_p1_8_endpointslice_mirroring_preserves_distinct_endpoints_sharing_ip() {
    use rk_api_core::ObjectReference;

    let server = FakeServer::new();
    make_ns(&server, "shared-ip-ns").await;
    let handle = start(
        &server,
        base_config(&[ControllerName::EndpointSliceMirroring]),
    )
    .await;

    let mut svc = Service {
        metadata: meta("shared-ip-ns", "shared-svc"),
        ..Service::default()
    };
    svc.spec.cluster_ip = "10.96.0.77".to_owned();
    server.create_obj(svc).await;

    let mut ep = Endpoints {
        metadata: meta("shared-ip-ns", "shared-svc"),
        ..Endpoints::default()
    };
    ep.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.10.0.5".to_owned(),
            hostname: "pod-a".to_owned(),
            node_name: Some("node-1".to_owned()),
            target_ref: Some(Box::new(ObjectReference {
                kind: "Pod".to_owned(),
                namespace: "shared-ip-ns".to_owned(),
                name: "pod-a".to_owned(),
                uid: "uid-pod-a".to_owned(),
                ..ObjectReference::default()
            })),
        }],
        not_ready_addresses: vec![EndpointAddress {
            ip: "10.10.0.5".to_owned(),
            hostname: "pod-b".to_owned(),
            node_name: Some("node-1".to_owned()),
            target_ref: Some(Box::new(ObjectReference {
                kind: "Pod".to_owned(),
                namespace: "shared-ip-ns".to_owned(),
                name: "pod-b".to_owned(),
                uid: "uid-pod-b".to_owned(),
                ..ObjectReference::default()
            })),
        }],
        ports: vec![EndpointPort {
            name: "http".to_owned(),
            port: 8080,
            protocol: "TCP".to_owned(),
            ..EndpointPort::default()
        }],
    }];
    server.create_obj(ep).await;

    eventually(
        &server,
        "shared-ip-ns",
        "mirrored slice keeps both shared-IP endpoints with exact readiness",
        || {
            let slices: Vec<EndpointSlice> = server
                .list::<EndpointSlice>(Some("shared-ip-ns"))
                .into_iter()
                .filter(|s| s.metadata.label(SERVICE_NAME_LABEL) == Some("shared-svc"))
                .collect();
            if slices.len() != 1 {
                return false;
            }
            let eps = slices[0].endpoints.as_deref().unwrap_or_default();
            eps.len() == 2
                && eps.iter().any(|e| {
                    e.addresses.as_deref() == Some(&["10.10.0.5".to_owned()])
                        && e.hostname.as_deref() == Some("pod-a")
                        && e.target_ref.as_deref().map(|r| r.uid.as_str()) == Some("uid-pod-a")
                        && e.conditions.ready == Some(true)
                })
                && eps.iter().any(|e| {
                    e.addresses.as_deref() == Some(&["10.10.0.5".to_owned()])
                        && e.hostname.as_deref() == Some("pod-b")
                        && e.target_ref.as_deref().map(|r| r.uid.as_str()) == Some("uid-pod-b")
                        && e.conditions.ready == Some(false)
                })
        },
    )
    .await;

    stop(handle).await;
}

/// R3b P2-1 (integration): a PVC update changing ONLY its
/// `VolumeAttributesClass` (`spec.volumeAttributesClassName` /
/// `status.currentVolumeAttributesClassName`) immediately recalculates scoped
/// `ResourceQuota` usage without waiting for the 5-minute resync.
#[tokio::test]
async fn r3b_p2_1_pvc_vac_only_update_immediately_updates_scoped_resourcequota() {
    use rk_api_core::{
        PersistentVolumeClaim, ResourceQuota, ScopeSelector, ScopedResourceSelectorRequirement,
        VolumeResourceRequirements,
    };
    use rk_api_meta::wellknown::Quantity;

    let server = FakeServer::new();
    make_ns(&server, "vac-ns").await;
    let handle = start(&server, base_config(&[ControllerName::ResourceQuota])).await;

    let mut quota = ResourceQuota {
        metadata: meta("vac-ns", "gold-vac-quota"),
        ..ResourceQuota::default()
    };
    quota.spec.hard = Some(BTreeMap::from([
        (
            "persistentvolumeclaims".to_owned(),
            Quantity::parse("5").unwrap(),
        ),
        (
            "requests.storage".to_owned(),
            Quantity::parse("20Gi").unwrap(),
        ),
    ]));
    quota.spec.scope_selector = Some(Box::new(ScopeSelector {
        match_expressions: vec![ScopedResourceSelectorRequirement {
            scope_name: "VolumeAttributesClass".to_owned(),
            operator: "In".to_owned(),
            values: vec!["gold".to_owned()],
        }],
    }));
    server.create_obj(quota).await;

    // Create PVC initially in "silver" VAC -> gold quota used == 0.
    let mut pvc = PersistentVolumeClaim {
        metadata: meta("vac-ns", "data-0"),
        ..PersistentVolumeClaim::default()
    };
    pvc.spec.volume_attributes_class_name = Some("silver".to_owned());
    pvc.spec.resources = VolumeResourceRequirements {
        requests: Some(BTreeMap::from([(
            "storage".to_owned(),
            Quantity::parse("5Gi").unwrap(),
        )])),
        ..VolumeResourceRequirements::default()
    };
    server.create_obj(pvc).await;

    eventually(&server, "vac-ns", "initial gold quota used is 0", || {
        server
            .get::<ResourceQuota>("vac-ns", "gold-vac-quota")
            .and_then(|q| q.status.used)
            .is_some_and(|u| {
                u.get("persistentvolumeclaims") == Some(&Quantity::parse("0").unwrap())
            })
    })
    .await;

    // Update ONLY `spec.volumeAttributesClassName` to "gold" -> quota MUST recalculate immediately!
    let mut cur_pvc = server
        .get::<PersistentVolumeClaim>("vac-ns", "data-0")
        .unwrap();
    cur_pvc.spec.volume_attributes_class_name = Some("gold".to_owned());
    server.update_obj(cur_pvc).await.unwrap();

    eventually(
        &server,
        "vac-ns",
        "gold quota immediately reflects PVC after spec VAC-only update",
        || {
            server
                .get::<ResourceQuota>("vac-ns", "gold-vac-quota")
                .and_then(|q| q.status.used)
                .is_some_and(|u| {
                    u.get("persistentvolumeclaims") == Some(&Quantity::parse("1").unwrap())
                        && u.get("requests.storage") == Some(&Quantity::parse("5Gi").unwrap())
                })
        },
    )
    .await;

    // Move `spec.volumeAttributesClassName` back to "silver", keeping status empty -> used drops to 0.
    let mut cur_pvc = server
        .get::<PersistentVolumeClaim>("vac-ns", "data-0")
        .unwrap();
    cur_pvc.spec.volume_attributes_class_name = Some("silver".to_owned());
    server.update_obj(cur_pvc).await.unwrap();

    eventually(
        &server,
        "vac-ns",
        "gold quota drops back to 0 when spec VAC changes away from gold",
        || {
            server
                .get::<ResourceQuota>("vac-ns", "gold-vac-quota")
                .and_then(|q| q.status.used)
                .is_some_and(|u| {
                    u.get("persistentvolumeclaims") == Some(&Quantity::parse("0").unwrap())
                })
        },
    )
    .await;

    // Update ONLY `status.currentVolumeAttributesClassName` to "gold" -> quota MUST recalculate immediately!
    let mut cur_pvc = server
        .get::<PersistentVolumeClaim>("vac-ns", "data-0")
        .unwrap();
    cur_pvc.status.current_volume_attributes_class_name = Some("gold".to_owned());
    server.update_status_now(cur_pvc);

    eventually(
        &server,
        "vac-ns",
        "gold quota immediately reflects PVC after status.currentVAC-only update",
        || {
            server
                .get::<ResourceQuota>("vac-ns", "gold-vac-quota")
                .and_then(|q| q.status.used)
                .is_some_and(|u| {
                    u.get("persistentvolumeclaims") == Some(&Quantity::parse("1").unwrap())
                        && u.get("requests.storage") == Some(&Quantity::parse("5Gi").unwrap())
                })
        },
    )
    .await;

    stop(handle).await;
}

/// Post-merge P1: a delayed ConfigMap informer must never let a ResourceQuota
/// reconcile overwrite an atomic admission charge (`used=1`) back to `used=0`,
/// which would let a second create bypass `count/configmaps=1`.
#[tokio::test]
async fn resourcequota_delayed_configmap_informer_does_not_undo_atomic_charge() {
    use rk_api_core::{ConfigMap, ResourceQuota, Secret};
    use rk_api_meta::wellknown::Quantity;

    let server = FakeServer::new();
    make_ns(&server, "rq-lag-ns").await;
    let handle = start(&server, base_config(&[ControllerName::ResourceQuota])).await;

    let mut quota = ResourceQuota {
        metadata: meta("rq-lag-ns", "cm-limit"),
        ..ResourceQuota::default()
    };
    quota.spec.hard = Some(BTreeMap::from([
        ("count/configmaps".to_owned(), Quantity::parse("1").unwrap()),
        ("count/secrets".to_owned(), Quantity::parse("5").unwrap()),
    ]));
    server.create_obj(quota).await;

    // Wait for initial sync so both informers are synced and `status.used == 0`.
    eventually(&server, "rq-lag-ns", "initial quota used is 0", || {
        server
            .get::<ResourceQuota>("rq-lag-ns", "cm-limit")
            .and_then(|q| q.status.used)
            .is_some_and(|u| {
                u.get("count/configmaps") == Some(&Quantity::parse("0").unwrap())
                    && u.get("count/secrets") == Some(&Quantity::parse("0").unwrap())
            })
    })
    .await;

    // Models admission's atomic charge on ConfigMap create: checks
    // `used < hard`, creates the ConfigMap, and bumps `status.used` at the
    // quota's new RV.
    let atomic_create_cm = |name: &str| {
        let server = server.clone();
        let name = name.to_owned();
        async move {
            let mut cur = server
                .get::<ResourceQuota>("rq-lag-ns", "cm-limit")
                .expect("quota exists");
            let hard = cur
                .status
                .hard
                .as_ref()
                .and_then(|m| m.get("count/configmaps"))
                .and_then(|q| q.as_str().parse::<i64>().ok())
                .unwrap_or(0);
            let used = cur
                .status
                .used
                .as_ref()
                .and_then(|m| m.get("count/configmaps"))
                .and_then(|q| q.as_str().parse::<i64>().ok())
                .unwrap_or(0);
            if used >= hard {
                return Err(format!(
                    "exceeded quota: count/configmaps used={used} hard={hard}"
                ));
            }
            let cm = ConfigMap {
                metadata: meta("rq-lag-ns", &name),
                ..ConfigMap::default()
            };
            server.create_obj(cm).await;
            cur.status.used.get_or_insert_with(BTreeMap::new).insert(
                "count/configmaps".to_owned(),
                Quantity::parse(&(used + 1).to_string()).unwrap(),
            );
            server.update_status_now(cur);
            Ok(())
        }
    };

    // Delay ONLY the ConfigMap informer watch while the ResourceQuota informer
    // continues receiving events immediately.
    server.hold_watch_events("", "configmaps");

    // 1. First create succeeds and atomically charges `used=1` on the quota
    //    (visible to the quota informer, while ConfigMap informer still has 0).
    atomic_create_cm("cm-1")
        .await
        .expect("first create admitted");

    // 2. Trigger a full reconcile of `cm-limit` while the ConfigMap informer
    //    is still delayed: creating a Secret replenishes `cm-limit`, and its
    //    `count/secrets=1` status update proves reconcile ran after the charge.
    let trigger = Secret {
        metadata: meta("rq-lag-ns", "trigger-reconcile"),
        ..Secret::default()
    };
    server.create_obj(trigger).await;
    eventually(
        &server,
        "rq-lag-ns",
        "reconcile ran after atomic charge (count/secrets == 1)",
        || {
            server
                .get::<ResourceQuota>("rq-lag-ns", "cm-limit")
                .and_then(|q| q.status.used)
                .is_some_and(|u| u.get("count/secrets") == Some(&Quantity::parse("1").unwrap()))
        },
    )
    .await;

    // 3. The stale ConfigMap informer MUST NOT have overwritten
    //    `count/configmaps` back to 0, and a second ConfigMap create MUST be
    //    rejected by `count/configmaps=1`.
    let after = server
        .get::<ResourceQuota>("rq-lag-ns", "cm-limit")
        .unwrap();
    assert_eq!(
        after
            .status
            .used
            .as_ref()
            .and_then(|u| u.get("count/configmaps")),
        Some(&Quantity::parse("1").unwrap()),
        "stale ConfigMap informer overwrote atomic charge: {after:?}"
    );
    let second = atomic_create_cm("cm-2").await;
    assert!(
        second.is_err(),
        "second ConfigMap bypassed count/configmaps=1 after stale recount"
    );

    // 4. Once the ConfigMap watch catches up and `cm-1` is deleted, usage
    //    releases back to 0 normally.
    server.release_watch_events("", "configmaps");
    server
        .delete_obj::<ConfigMap>("rq-lag-ns", "cm-1", None)
        .await
        .unwrap();
    eventually(
        &server,
        "rq-lag-ns",
        "quota releases count/configmaps back to 0 after delete",
        || {
            server
                .get::<ResourceQuota>("rq-lag-ns", "cm-limit")
                .and_then(|q| q.status.used)
                .is_some_and(|u| u.get("count/configmaps") == Some(&Quantity::parse("0").unwrap()))
        },
    )
    .await;

    stop(handle).await;
}

/// Regression: `ResourceQuota` must not block on a `resource.k8s.io/v1`
/// `ResourceClaim` informer when the server does not serve `resourceclaims`,
/// and when `resource.k8s.io/v1` `ResourceClaim` is registered in the
/// registry, it must immediately track DRA claim object and device counts.
#[tokio::test]
async fn resourcequota_works_without_resourceclaims_and_tracks_dra_when_registered() {
    use rk_api_core::ResourceQuota;
    use rk_api_meta::wellknown::Quantity;
    use rk_api_resource::{
        DeviceClaim, DeviceRequest, ExactDeviceRequest, ResourceClaim, ResourceClaimSpec,
    };

    // 1. Server does not serve `resource.k8s.io/resourceclaims`:
    //    ResourceQuota still starts and resets diverged /status.
    let server = FakeServer::new();
    server.unserve("resource.k8s.io", "resourceclaims");
    make_ns(&server, "rq-nodra").await;
    let handle = tokio::time::timeout(
        Duration::from_secs(10),
        start(&server, base_config(&[ControllerName::ResourceQuota])),
    )
    .await
    .expect("ResourceQuota must not block startup when resourceclaims is unserved");

    let mut quota = ResourceQuota {
        metadata: meta("rq-nodra", "cpu-q"),
        ..ResourceQuota::default()
    };
    quota.spec.hard = Some(BTreeMap::from([(
        "cpu".to_owned(),
        Quantity::parse("500m").unwrap(),
    )]));
    server.create_obj(quota).await;
    eventually(&server, "rq-nodra", "initial cpu status populated", || {
        server
            .get::<ResourceQuota>("rq-nodra", "cpu-q")
            .and_then(|q| q.status.hard)
            .is_some_and(|h| h.get("cpu") == Some(&Quantity::parse("500m").unwrap()))
    })
    .await;

    let mut diverged = server.get::<ResourceQuota>("rq-nodra", "cpu-q").unwrap();
    diverged.status.hard = Some(BTreeMap::from([(
        "cpu".to_owned(),
        Quantity::parse("1").unwrap(),
    )]));
    server.update_status_now(diverged);
    eventually(
        &server,
        "rq-nodra",
        "diverged status.hard reset to spec.hard",
        || {
            server
                .get::<ResourceQuota>("rq-nodra", "cpu-q")
                .and_then(|q| q.status.hard)
                .is_some_and(|h| h.get("cpu") == Some(&Quantity::parse("500m").unwrap()))
        },
    )
    .await;
    stop(handle).await;

    // 2. Even when `resource.k8s.io/v1` `ResourceClaim` IS registered in the
    //    registry, a 403 Forbidden on `resourceclaims` must NOT block core
    //    quota reconciliation (e.g. an imported cluster with narrowed RBAC).
    let server = FakeServer::new();
    server.forbid_list("resource.k8s.io", "resourceclaims", true);
    make_ns(&server, "rq-403").await;
    let cfg = base_config(&[ControllerName::ResourceQuota]);
    cfg.registry
        .register(rk_controller_manager::ResourceInfo::new(
            "resource.k8s.io",
            "v1",
            "resourceclaims",
            "ResourceClaim",
            true,
        ));
    // Start without awaiting `factory.wait_for_cache_sync()` (which waits on
    // every factory informer, including the forbidden secondary informer),
    // matching how `rustkube-server-single` starts the manager.
    let handle = rk_controller_manager::ControllerManager::new(server.clone(), cfg)
        .start()
        .unwrap();

    let mut quota = ResourceQuota {
        metadata: meta("rq-403", "cpu-q"),
        ..ResourceQuota::default()
    };
    quota.spec.hard = Some(BTreeMap::from([(
        "cpu".to_owned(),
        Quantity::parse("500m").unwrap(),
    )]));
    server.create_obj(quota).await;
    eventually(
        &server,
        "rq-403",
        "core quota synced despite 403 on resourceclaims",
        || {
            server
                .get::<ResourceQuota>("rq-403", "cpu-q")
                .and_then(|q| q.status.hard)
                .is_some_and(|h| h.get("cpu") == Some(&Quantity::parse("500m").unwrap()))
        },
    )
    .await;
    let mut diverged = server.get::<ResourceQuota>("rq-403", "cpu-q").unwrap();
    diverged.status.hard = Some(BTreeMap::from([(
        "cpu".to_owned(),
        Quantity::parse("1").unwrap(),
    )]));
    server.update_status_now(diverged);
    eventually(
        &server,
        "rq-403",
        "diverged status.hard reset despite 403 on resourceclaims",
        || {
            server
                .get::<ResourceQuota>("rq-403", "cpu-q")
                .and_then(|q| q.status.hard)
                .is_some_and(|h| h.get("cpu") == Some(&Quantity::parse("500m").unwrap()))
        },
    )
    .await;
    stop(handle).await;

    // 3. When `resource.k8s.io/v1` `ResourceClaim` is registered in the
    //    registry and authorized, ResourceQuota watches it and updates DRA
    //    usage via the watch (well faster than `UNCACHED_RESYNC_PERIOD` = 10s).
    let server = FakeServer::new();
    make_ns(&server, "rq-dra").await;
    let cfg = base_config(&[ControllerName::ResourceQuota]);
    cfg.registry
        .register(rk_controller_manager::ResourceInfo::new(
            "resource.k8s.io",
            "v1",
            "resourceclaims",
            "ResourceClaim",
            true,
        ));
    let handle = tokio::time::timeout(Duration::from_secs(10), start(&server, cfg))
        .await
        .expect("ResourceQuota startup with registered resourceclaims timed out");
    assert!(
        server.watcher_count("resource.k8s.io", "resourceclaims") > 0,
        "expected an active watch on resource.k8s.io/resourceclaims"
    );

    let dev_key = "gpu.example.com.deviceclass.resource.k8s.io/devices";
    let count_key = "count/resourceclaims.resource.k8s.io";
    let mut dra_quota = ResourceQuota {
        metadata: meta("rq-dra", "dra-q"),
        ..ResourceQuota::default()
    };
    dra_quota.spec.hard = Some(BTreeMap::from([
        (count_key.to_owned(), Quantity::parse("5").unwrap()),
        (dev_key.to_owned(), Quantity::parse("8").unwrap()),
    ]));
    server.create_obj(dra_quota).await;
    // Wait for initial zero status before creating the claim so the post-create
    // update must be triggered by the ResourceClaim watch rather than initial add.
    eventually(&server, "rq-dra", "initial zero DRA quota status", || {
        server
            .get::<ResourceQuota>("rq-dra", "dra-q")
            .and_then(|q| q.status.used)
            .is_some_and(|u| {
                u.get(count_key) == Some(&Quantity::parse("0").unwrap())
                    && u.get(dev_key) == Some(&Quantity::parse("0").unwrap())
            })
    })
    .await;

    let mut claim = ResourceClaim {
        metadata: meta("rq-dra", "gpu-0"),
        ..ResourceClaim::default()
    };
    claim.spec = ResourceClaimSpec {
        devices: DeviceClaim {
            requests: Some(vec![DeviceRequest {
                name: "gpu".to_owned(),
                exactly: Some(Box::new(ExactDeviceRequest {
                    device_class_name: "gpu.example.com".to_owned(),
                    allocation_mode: "ExactCount".to_owned(),
                    count: 2,
                    ..ExactDeviceRequest::default()
                })),
                ..DeviceRequest::default()
            }]),
            ..DeviceClaim::default()
        },
    };
    server.create_obj(claim).await;

    // Deadline (3s) is strictly shorter than `UNCACHED_RESYNC_PERIOD` (10s),
    // proving watch-driven replenishment rather than uncached polling.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if server
            .get::<ResourceQuota>("rq-dra", "dra-q")
            .and_then(|q| q.status.used)
            .is_some_and(|u| {
                u.get(count_key) == Some(&Quantity::parse("1").unwrap())
                    && u.get(dev_key) == Some(&Quantity::parse("2").unwrap())
            })
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "DRA claim usage was not updated via watch within 3s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    server
        .delete_obj::<ResourceClaim>("rq-dra", "gpu-0", None)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if server
            .get::<ResourceQuota>("rq-dra", "dra-q")
            .and_then(|q| q.status.used)
            .is_some_and(|u| {
                u.get(count_key) == Some(&Quantity::parse("0").unwrap())
                    && u.get(dev_key) == Some(&Quantity::parse("0").unwrap())
            })
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "DRA claim usage was not replenished via watch within 3s after delete"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop(handle).await;
}
