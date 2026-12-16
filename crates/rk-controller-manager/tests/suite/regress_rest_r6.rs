//! Regression tests for the Astra R5 review of `rk-controllers-rest`
//! (P1-3): both EndpointSlice controllers pin every cleanup delete to the
//! observed slice's `uid` AND `resourceVersion`. A slice whose ownership
//! labels (`endpointslice.kubernetes.io/managed-by`,
//! `kubernetes.io/service-name`) are rewritten under the SAME UID between
//! the controller's cache read and its delete gets `409 Conflict`; the
//! controller requeues, re-evaluates ownership from fresh state, and leaves
//! the now-foreign slice alone.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_core::{
    EndpointAddress, EndpointPort, EndpointSubset, Endpoints, Pod, Service, ServicePort,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::IntOrString;
use rk_controller_manager::ControllerName;
use rk_controller_manager::endpointslice::{MANAGED_BY_LABEL, SERVICE_NAME_LABEL};

use super::fake::FakeServer;
use super::{
    base_config, consistently, eventually, labels, make_ns, meta, slices_for, start, stop, template,
};

const FOREIGN_MANAGER: &str = "someone-else";

fn web_service(ns: &str) -> Service {
    let mut svc = Service {
        metadata: meta(ns, "web"),
        ..Service::default()
    };
    svc.spec.selector = Some(labels(&[("app", "web")]));
    "10.96.0.10".clone_into(&mut svc.spec.cluster_ip);
    svc.spec.cluster_ips = vec!["10.96.0.10".to_owned()];
    svc.spec.ip_families = vec!["IPv4".to_owned()];
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from("http"),
        ..ServicePort::default()
    }];
    svc
}

fn web_pod(ns: &str, name: &str) -> Pod {
    let mut p = Pod {
        metadata: meta(ns, name),
        ..Pod::default()
    };
    p.metadata.labels = Some(labels(&[("app", "web")]));
    p.spec = template("web", "v1").spec;
    p
}

/// Installs a one-shot hook on the DELETE of slice `ns/name` that rewrites
/// its `managed-by` label in place (same UID, newer `resourceVersion`) right
/// before the delete is applied — a concurrent writer racing the
/// controller's cleanup. `fired` records that the delete was attempted.
fn relabel_on_delete(server: &FakeServer, ns: &str, name: &str, fired: &Arc<AtomicBool>) {
    let (ns_c, name_c, fired_c) = (ns.to_owned(), name.to_owned(), Arc::clone(fired));
    server.on_write("discovery.k8s.io", "endpointslices", name, move |s| {
        let mut slice = s.get::<EndpointSlice>(&ns_c, &name_c).unwrap();
        slice
            .metadata
            .labels
            .get_or_insert_with(Default::default)
            .insert(MANAGED_BY_LABEL.to_owned(), FOREIGN_MANAGER.to_owned());
        s.update_now(slice);
        fired_c.store(true, Ordering::SeqCst);
    });
}

/// The slice `ns/name` still exists with its original UID and the foreign
/// `managed-by` label.
fn survives_relabeled(server: &FakeServer, ns: &str, name: &str, uid: &str) -> bool {
    server.get::<EndpointSlice>(ns, name).is_some_and(|s| {
        s.metadata.uid == uid && s.metadata.label(MANAGED_BY_LABEL) == Some(FOREIGN_MANAGER)
    })
}

/// R5 P1-3 (`endpointslice`): Service deletion cleanup MUST NOT delete a
/// slice whose `managed-by` label was rewritten (same UID) after the
/// controller observed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_3_endpointslice_cleanup_spares_concurrently_relabeled_slice() {
    let server = FakeServer::new();
    make_ns(&server, "esr6").await;
    let h = start(&server, base_config(&[ControllerName::EndpointSlice])).await;
    server.create_obj(web_pod("esr6", "w0")).await;
    server.create_obj(web_service("esr6")).await;
    eventually(&server, "esr6", "slice published", || {
        slices_for(&server, "esr6", "web").len() == 1
    })
    .await;
    let slice = slices_for(&server, "esr6", "web").remove(0);
    let (name, uid) = (slice.metadata.name.clone(), slice.metadata.uid.clone());
    let fired = Arc::new(AtomicBool::new(false));
    relabel_on_delete(&server, "esr6", &name, &fired);

    server
        .delete_obj::<Service>("esr6", "web", None)
        .await
        .unwrap();
    eventually(&server, "esr6", "cleanup delete attempted", || {
        fired.load(Ordering::SeqCst)
    })
    .await;
    consistently(
        "the relabeled slice (same UID) is never deleted",
        Duration::from_millis(500),
        || survives_relabeled(&server, "esr6", &name, &uid),
    )
    .await;
    stop(h).await;
}

/// R5 P1-3 (`endpointslice_mirroring`): Endpoints deletion cleanup MUST NOT
/// delete a mirrored slice whose `managed-by` label was rewritten (same
/// UID) after the controller observed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_3_endpointslice_mirroring_cleanup_spares_concurrently_relabeled_slice() {
    let server = FakeServer::new();
    make_ns(&server, "mir6").await;
    let h = start(
        &server,
        base_config(&[ControllerName::EndpointSliceMirroring]),
    )
    .await;
    // A selector-less Service: its Endpoints are mirrored.
    let mut svc = Service {
        metadata: meta("mir6", "custom"),
        ..Service::default()
    };
    svc.spec.cluster_ip = "10.96.0.78".to_owned();
    server.create_obj(svc).await;
    let mut ep = Endpoints {
        metadata: meta("mir6", "custom"),
        ..Endpoints::default()
    };
    ep.subsets = vec![EndpointSubset {
        addresses: vec![EndpointAddress {
            ip: "10.10.0.9".to_owned(),
            ..EndpointAddress::default()
        }],
        not_ready_addresses: Vec::new(),
        ports: vec![EndpointPort {
            name: "http".to_owned(),
            port: 8080,
            protocol: "TCP".to_owned(),
            ..EndpointPort::default()
        }],
    }];
    server.create_obj(ep).await;
    eventually(&server, "mir6", "mirrored slice published", || {
        slices_for(&server, "mir6", "custom").len() == 1
    })
    .await;
    let slice = slices_for(&server, "mir6", "custom").remove(0);
    assert_eq!(
        slice.metadata.label(SERVICE_NAME_LABEL),
        Some("custom"),
        "mirrored slice carries the service-name label"
    );
    let (name, uid) = (slice.metadata.name.clone(), slice.metadata.uid.clone());
    let fired = Arc::new(AtomicBool::new(false));
    relabel_on_delete(&server, "mir6", &name, &fired);

    server
        .delete_obj::<Endpoints>("mir6", "custom", None)
        .await
        .unwrap();
    eventually(
        &server,
        "mir6",
        "mirroring cleanup delete attempted",
        || fired.load(Ordering::SeqCst),
    )
    .await;
    consistently(
        "the relabeled mirrored slice (same UID) is never deleted",
        Duration::from_millis(500),
        || survives_relabeled(&server, "mir6", &name, &uid),
    )
    .await;
    stop(h).await;
}
