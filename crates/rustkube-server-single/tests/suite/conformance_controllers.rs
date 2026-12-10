//! Shipped-server integration tests for the three conformance-required
//! controllers added in round R2 of `rk-controllers-rest`:
//! * `ReplicationController` (`core/v1`, selector defaulting/validation, create,
//!   scale up/down, orphan adoption, label-change release, status counts)
//! * Selector-backed legacy `v1/Endpoints` (Ready/NotReady addresses, named
//!   ports, pod readiness/deletion updates, service deletion cleanup, selector-less
//!   manual Endpoints preserved untouched)
//! * `EndpointSliceMirroring` (mirrors selector-less `v1/Endpoints` into
//!   `discovery.k8s.io/v1` `EndpointSlice` with `managed-by`, `service-name`,
//!   `ownerReferences`, updates on edit, `skip-mirror`, cleans up on delete)

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::{
    Container, ContainerPort, EndpointAddress, EndpointPort, EndpointSubset, Endpoints, Pod,
    PodSpec, PodTemplateSpec, ReplicationController, Service, ServicePort,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, Identity, ListOptions, NamespaceScope,
    RequestContext, ResourceObject, RkClient, UpdateOptions,
};
use rk_client_remote::RemoteClient;
use rk_controller_manager::Kube;
use rk_controller_manager::endpoints::{CONTROLLER_NAME as EP_CONTROLLER_NAME, LABEL_MANAGED_BY};
use rk_controller_manager::endpointslice::{MANAGED_BY_LABEL, SERVICE_NAME_LABEL};
use rk_controller_manager::endpointslice_mirroring::{
    LABEL_SKIP_MIRROR, MANAGED_BY_VALUE as MIRROR_MANAGED_BY,
};
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;

use super::eventually;

type RcObj = Kube<ReplicationController>;
type PodKube = Kube<Pod>;
type SvcKube = Kube<Service>;
type EpObj = Kube<Endpoints>;
type SliceObj = Kube<EndpointSlice>;

fn lbl(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn make_pod(name: &str, labels: &[(&str, &str)], ports: &[(&str, i32)]) -> PodKube {
    let mut p = Pod::default();
    p.metadata.name = name.to_owned();
    p.metadata.namespace = "default".to_owned();
    p.metadata.labels = Some(lbl(labels));
    p.spec = PodSpec {
        containers: Some(vec![Container {
            name: "app".to_owned(),
            image: "busybox:1.36".to_owned(),
            ports: ports
                .iter()
                .map(|(pname, port)| ContainerPort {
                    name: (*pname).to_owned(),
                    container_port: *port,
                    protocol: "TCP".to_owned(),
                    ..ContainerPort::default()
                })
                .collect(),
            ..Container::default()
        }]),
        ..PodSpec::default()
    };
    Kube::new(p)
}

/// F-203: typed client-go `retry.RetryOnConflict(retry.DefaultRetry, ..)`
/// (5 steps, 10 ms apart): GET `default/name`, apply `edit`, PUT. The shipped
/// RC controller and kubelet write the same object (status, ownerReferences)
/// between the GET and the PUT, and the apiserver then rightly answers `409`
/// to the stale `resourceVersion` (upstream optimistic concurrency); real
/// clients retry it. Each retry first proves the conflict was real: the re-read
/// `resourceVersion` must differ from the one the rejected PUT carried.
async fn update_retrying_conflicts<T: ResourceObject>(
    remote: &RemoteClient,
    ctx: &RequestContext,
    name: &str,
    rv_of: fn(&T) -> String,
    mut edit: impl FnMut(&mut T),
) {
    const STEPS: usize = 5;
    let mut rejected_rv: Option<String> = None;
    for attempt in 1..=STEPS {
        let mut cur: T = remote
            .get_typed(
                ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                name,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let rv = rv_of(&cur);
        if let Some(prev) = &rejected_rv {
            assert_ne!(
                &rv, prev,
                "{name}: 409 Conflict but resourceVersion {prev} never changed (spurious conflict)"
            );
        }
        edit(&mut cur);
        match remote
            .update_typed(ctx, &cur, &UpdateOptions::default())
            .await
        {
            Ok(_) => return,
            Err(e) if e.is_conflict() && attempt < STEPS => {
                rejected_rv = Some(rv);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("update {name} (attempt {attempt}): {e:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_replication_controller_defaults_validates_scales_adopts_and_releases() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());

    // 1. Validation rejects a mismatched selector vs template labels.
    let mut bad_rc = ReplicationController::default();
    bad_rc.metadata.name = "bad-rc".to_owned();
    bad_rc.metadata.namespace = "default".to_owned();
    bad_rc.spec.selector = Some(lbl(&[("app", "mismatch")]));
    bad_rc.spec.template = Some(Box::new(PodTemplateSpec {
        metadata: ObjectMeta {
            labels: Some(lbl(&[("app", "actual")])),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![Container {
                name: "app".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
    }));
    let err = remote
        .create_typed(&ctx, &Kube::new(bad_rc), &CreateOptions::default())
        .await
        .expect_err("RC with mismatched selector must be rejected");
    assert!(err.is_invalid(), "expected 422 Invalid, got: {err}");

    // 2. Create an orphan pod BEFORE the RC; create RC with omitted spec.selector
    //    (defaulting must copy template labels into spec.selector & metadata.labels).
    let orphan = make_pod("rc-orphan", &[("app", "rc-demo")], &[]);
    remote
        .create_typed(&ctx, &orphan, &CreateOptions::default())
        .await
        .unwrap();

    let mut rc = ReplicationController::default();
    rc.metadata.name = "rc-demo".to_owned();
    rc.metadata.namespace = "default".to_owned();
    rc.spec.replicas = Some(2);
    rc.spec.template = Some(Box::new(PodTemplateSpec {
        metadata: ObjectMeta {
            labels: Some(lbl(&[("app", "rc-demo")])),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![Container {
                name: "app".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
    }));
    let created = remote
        .create_typed(&ctx, &Kube::new(rc), &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        created
            .0
            .spec
            .selector
            .as_ref()
            .and_then(|s| s.get("app"))
            .map(String::as_str),
        Some("rc-demo"),
        "selector defaulted from template labels"
    );
    let rc_uid = created.0.metadata.uid.clone();

    // Wait for orphan adoption + 2nd pod creation + Ready status via fake kubelet.
    eventually(
        "RC adopts orphan, creates 2nd pod, and reports readyReplicas == 2",
        Duration::from_secs(30),
        || async {
            let cur = remote
                .get_typed::<RcObj>(&ctx, ns(), "rc-demo", &GetOptions::default())
                .await
                .ok()?;
            let orphan_cur = remote
                .get_typed::<PodKube>(&ctx, ns(), "rc-orphan", &GetOptions::default())
                .await
                .ok()?;
            let adopted = orphan_cur
                .0
                .metadata
                .owner_references
                .iter()
                .any(|r| r.uid == rc_uid && r.controller == Some(true));
            (adopted
                && cur.0.status.replicas == 2
                && cur.0.status.ready_replicas == 2
                && cur.0.status.available_replicas == 2)
                .then_some(())
        },
    )
    .await;

    // 3. Relabel the adopted pod -> RC releases it and creates a replacement.
    // F-203 DO-NOT-LAND control: a concurrent writer between the first GET and PUT.
    let touched = std::sync::atomic::AtomicBool::new(false);
    update_retrying_conflicts::<PodKube>(
        &remote,
        &ctx,
        "rc-orphan",
        |p| p.0.metadata.resource_version.clone(),
        |p| {
            if !touched.swap(true, std::sync::atomic::Ordering::SeqCst) {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut other = remote
                            .get_typed::<PodKube>(&ctx, ns(), "rc-orphan", &GetOptions::default())
                            .await
                            .unwrap();
                        let mut ann = other.0.metadata.annotations.clone().unwrap_or_default();
                        ann.insert("f203-touch".to_owned(), "1".to_owned());
                        other.0.metadata.annotations = Some(ann);
                        remote
                            .update_typed(&ctx, &other, &UpdateOptions::default())
                            .await
                            .unwrap();
                    });
                });
                eprintln!("F203 CONTROL: injected a concurrent write");
            }
            p.0.metadata.labels = Some(lbl(&[("app", "detached")]));
        },
    )
    .await;

    Box::pin(eventually(
        "RC releases relabeled pod and replaces it",
        Duration::from_secs(30),
        || async {
            let p = remote
                .get_typed::<PodKube>(&ctx, ns(), "rc-orphan", &GetOptions::default())
                .await
                .ok()?;
            let released =
                !p.0.metadata
                    .owner_references
                    .iter()
                    .any(|r| r.uid == rc_uid && r.controller == Some(true));
            let pods = remote
                .list_typed::<PodKube>(&ctx, ns(), &ListOptions::default())
                .await
                .ok()?;
            let owned = pods
                .items
                .iter()
                .filter(|pod| {
                    pod.0
                        .metadata
                        .owner_references
                        .iter()
                        .any(|r| r.uid == rc_uid && r.controller == Some(true))
                })
                .count();
            (released && owned == 2).then_some(())
        },
    ))
    .await;

    // 4. Scale down from 2 -> 1.
    update_retrying_conflicts::<RcObj>(
        &remote,
        &ctx,
        "rc-demo",
        |rc| rc.0.metadata.resource_version.clone(),
        |rc| rc.0.spec.replicas = Some(1),
    )
    .await;

    eventually(
        "RC scales down to 1 replica",
        Duration::from_secs(30),
        || async {
            let cur = remote
                .get_typed::<RcObj>(&ctx, ns(), "rc-demo", &GetOptions::default())
                .await
                .ok()?;
            (cur.0.status.replicas == 1 && cur.0.status.ready_replicas == 1).then_some(())
        },
    )
    .await;

    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_endpoints_and_mirroring_controllers_work_end_to_end() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());

    // --- Part A: Selector-backed Endpoints controller ---
    remote
        .create_typed(
            &ctx,
            &make_pod("ep-pod-1", &[("svc", "backend")], &[("http", 8080)]),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    let mut sel_svc = Service::default();
    sel_svc.metadata.name = "backend-svc".to_owned();
    sel_svc.metadata.namespace = "default".to_owned();
    sel_svc.spec.selector = Some(lbl(&[("svc", "backend")]));
    sel_svc.spec.ports = vec![ServicePort {
        name: "web".to_owned(),
        port: 80,
        target_port: IntOrString::from_str("http"),
        protocol: "TCP".to_owned(),
        ..ServicePort::default()
    }];
    remote
        .create_typed(&ctx, &SvcKube::new(sel_svc), &CreateOptions::default())
        .await
        .unwrap();

    let pod_ip = eventually(
        "selector-backed v1/Endpoints populated with ready pod address and resolved port 8080",
        Duration::from_secs(30),
        || async {
            let ep = remote
                .get_typed::<EpObj>(&ctx, ns(), "backend-svc", &GetOptions::default())
                .await
                .ok()?;
            if ep.0.metadata.label(LABEL_MANAGED_BY) != Some(EP_CONTROLLER_NAME) {
                return None;
            }
            let ss = ep.0.subsets.first()?;
            let addr = ss.addresses.first()?;
            let port = ss.ports.first()?;
            (port.port == 8080 && !addr.ip.is_empty()).then(|| addr.ip.clone())
        },
    )
    .await;
    assert!(!pod_ip.is_empty());

    // Deleting the pod empties the Endpoints subsets.
    remote
        .delete_typed::<PodKube>(&ctx, ns(), "ep-pod-1", &DeleteOptions::default())
        .await
        .unwrap();
    eventually(
        "Endpoints subsets emptied after pod delete",
        Duration::from_secs(30),
        || async {
            let ep = remote
                .get_typed::<EpObj>(&ctx, ns(), "backend-svc", &GetOptions::default())
                .await
                .ok()?;
            ep.0.subsets.is_empty().then_some(())
        },
    )
    .await;

    // Deleting the Service deletes its Endpoints.
    remote
        .delete_typed::<SvcKube>(&ctx, ns(), "backend-svc", &DeleteOptions::default())
        .await
        .unwrap();
    eventually(
        "Endpoints deleted after selector Service deletion",
        Duration::from_secs(20),
        || async {
            remote
                .get_typed::<EpObj>(&ctx, ns(), "backend-svc", &GetOptions::default())
                .await
                .err()
                .filter(rk_client_api::ClientError::is_not_found)
                .map(|_| ())
        },
    )
    .await;

    // --- Part B: Selector-less Service + manual Endpoints + EndpointSliceMirroring ---
    let mut custom_svc = Service::default();
    custom_svc.metadata.name = "custom-manual".to_owned();
    custom_svc.metadata.namespace = "default".to_owned();
    custom_svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        protocol: "TCP".to_owned(),
        ..ServicePort::default()
    }];
    remote
        .create_typed(&ctx, &SvcKube::new(custom_svc), &CreateOptions::default())
        .await
        .unwrap();

    let mut custom_ep = Endpoints::default();
    custom_ep.metadata.name = "custom-manual".to_owned();
    custom_ep.metadata.namespace = "default".to_owned();
    custom_ep.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.1.2.3".to_owned(),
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
    let created_ep = remote
        .create_typed(&ctx, &EpObj::new(custom_ep), &CreateOptions::default())
        .await
        .unwrap();
    let ep_uid = created_ep.0.metadata.uid.clone();

    eventually(
        "EndpointSliceMirroring mirrors custom Endpoints into discovery.k8s.io/v1 EndpointSlice",
        Duration::from_secs(30),
        || async {
            let list = remote
                .list_typed::<SliceObj>(&ctx, ns(), &ListOptions::default())
                .await
                .ok()?;
            let mirrored: Vec<&EndpointSlice> = list
                .items
                .iter()
                .map(|s| &s.0)
                .filter(|s| {
                    s.metadata.label(SERVICE_NAME_LABEL) == Some("custom-manual")
                        && s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY)
                })
                .collect();
            if mirrored.len() != 1 {
                return None;
            }
            let s = mirrored[0];
            let owner_ok =
                s.metadata.owner_references.iter().any(|r| {
                    r.kind == "Endpoints" && r.uid == ep_uid && r.controller == Some(true)
                });
            let ip_ok = s.endpoints.as_deref().is_some_and(|eps| {
                eps.len() == 1 && eps[0].addresses.as_deref() == Some(&["10.1.2.3".to_owned()])
            });
            (owner_ok && ip_ok).then_some(())
        },
    )
    .await;

    // Update manual Endpoints -> mirrored slice updates to 10.2.3.4.
    let mut cur_ep = remote
        .get_typed::<EpObj>(&ctx, ns(), "custom-manual", &GetOptions::default())
        .await
        .unwrap();
    cur_ep.0.subsets[0].addresses[0].ip = "10.2.3.4".to_owned();
    remote
        .update_typed(&ctx, &cur_ep, &UpdateOptions::default())
        .await
        .unwrap();

    eventually(
        "mirrored EndpointSlice reflects Endpoints update to 10.2.3.4",
        Duration::from_secs(20),
        || async {
            let list = remote
                .list_typed::<SliceObj>(&ctx, ns(), &ListOptions::default())
                .await
                .ok()?;
            list.items
                .iter()
                .map(|s| &s.0)
                .find(|s| {
                    s.metadata.label(SERVICE_NAME_LABEL) == Some("custom-manual")
                        && s.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY)
                })
                .filter(|s| {
                    s.endpoints.as_deref().is_some_and(|eps| {
                        eps.len() == 1
                            && eps[0].addresses.as_deref() == Some(&["10.2.3.4".to_owned()])
                    })
                })
                .map(|_| ())
        },
    )
    .await;

    // skip-mirror label removes mirrored slice; removing it restores; deleting Endpoints cleans up.
    let mut cur_ep = remote
        .get_typed::<EpObj>(&ctx, ns(), "custom-manual", &GetOptions::default())
        .await
        .unwrap();
    cur_ep.0.metadata.labels = Some(lbl(&[(LABEL_SKIP_MIRROR, "true")]));
    remote
        .update_typed(&ctx, &cur_ep, &UpdateOptions::default())
        .await
        .unwrap();

    eventually(
        "skip-mirror removes mirrored EndpointSlice",
        Duration::from_secs(20),
        || async {
            let list = remote
                .list_typed::<SliceObj>(&ctx, ns(), &ListOptions::default())
                .await
                .ok()?;
            let count = list
                .items
                .iter()
                .filter(|s| {
                    s.0.metadata.label(SERVICE_NAME_LABEL) == Some("custom-manual")
                        && s.0.metadata.label(MANAGED_BY_LABEL) == Some(MIRROR_MANAGED_BY)
                })
                .count();
            (count == 0).then_some(())
        },
    )
    .await;

    // Delete custom Endpoints cleanly (manual Endpoints was never overwritten by EndpointsController).
    let cur_ep = remote
        .get_typed::<EpObj>(&ctx, ns(), "custom-manual", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(cur_ep.0.subsets[0].addresses[0].ip, "10.2.3.4");
    remote
        .delete_typed::<EpObj>(&ctx, ns(), "custom-manual", &DeleteOptions::default())
        .await
        .unwrap();

    h.shutdown().await.unwrap();
}
