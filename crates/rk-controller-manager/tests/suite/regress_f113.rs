//! F-113 (rc2 conformance 461/462, upstream `endpointslice.go:776`
//! "Expected 2 addresses, got 1"): the EndpointSlice controller must never act
//! on an informer cache that predates its own writes. A sync that ran before
//! the watch delivered the controller's own create saw the slice missing and
//! created it again: two slices for one Pod, the other Pod's slice not yet
//! there. Upstream's `EndpointSliceTracker` makes such a sync retry instead.

use std::collections::BTreeSet;
use std::time::Duration;

use rk_api_core::{Pod, Service, ServicePort};
use rk_api_meta::IntOrString;
use rk_controller_manager::ControllerName;

use super::fake::FakeServer;
use super::{
    base_config, consistently, eventually, labels, make_ns, meta, slices_for, start, stop, template,
};

const NS: &str = "f113";
const SLICES: (&str, &str) = ("discovery.k8s.io", "endpointslices");

/// `web-{i}` serving its named `http` port on container port `port`: Pods
/// with different port numbers land in different slices (as in the e2e).
fn web_pod(i: u8, port: i32) -> Pod {
    let mut p = Pod {
        metadata: meta(NS, &format!("web-{i}")),
        ..Pod::default()
    };
    p.metadata.labels = Some(labels(&[("app", "web")]));
    p.spec = template("web", "v1").spec;
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.ports[0].container_port = port;
    }
    p
}

fn web_service() -> Service {
    let mut svc = Service {
        metadata: meta(NS, "web"),
        ..Service::default()
    };
    svc.spec.selector = Some(labels(&[("app", "web")]));
    svc.spec.publish_not_ready_addresses = true;
    "10.96.0.113".clone_into(&mut svc.spec.cluster_ip);
    svc.spec.cluster_ips = vec!["10.96.0.113".to_owned()];
    svc.spec.ip_families = vec!["IPv4".to_owned()];
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from("http"),
        ..ServicePort::default()
    }];
    svc
}

/// `(slices, endpoints, distinct addresses)` published for Service `web`.
fn published(server: &FakeServer) -> (usize, usize, usize) {
    let slices = slices_for(server, NS, "web");
    let eps: Vec<_> = slices
        .iter()
        .flat_map(|s| s.endpoints.clone().unwrap_or_default())
        .collect();
    let addrs: BTreeSet<String> = eps
        .iter()
        .filter_map(|e| e.addresses.as_ref()?.first().cloned())
        .collect();
    (slices.len(), eps.len(), addrs.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f113_lagging_slice_cache_never_duplicates_the_controllers_own_slices() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    // F-176: the Pods exist before the controller starts (`start` waits for
    // cache sync), so the Service's first sync sees BOTH. Created after
    // `start`, the Service could sync with one Pod cached; the second Pod's
    // sync then met the held slice cache (`Stale`) and waited out
    // `MAX_STALE_SYNCS` (~20 s, the `eventually` deadline) before creating
    // slice 2 — a test-setup race, not the lag this test is about.
    server.create_obj(web_pod(1, 3000)).await;
    server.create_obj(web_pod(2, 3001)).await;
    let h = start(&server, base_config(&[ControllerName::EndpointSlice])).await;

    // The slice informer lags: the controller's creates reach the server,
    // not its cache.
    server.hold_watch_events(SLICES.0, SLICES.1);
    server.create_obj(web_service()).await;
    eventually(&server, NS, "one slice per Pod created", || {
        published(&server) == (2, 2, 2)
    })
    .await;

    // Another sync of the Service while the cache still shows no slices.
    let mut svc = server.get::<Service>(NS, "web").unwrap();
    svc.metadata
        .annotations
        .get_or_insert_with(Default::default)
        .insert("f113/touch".to_owned(), "1".to_owned());
    server.update_obj(svc).await.unwrap();
    consistently(
        "no slice is re-created while the cache predates the controller's creates",
        Duration::from_millis(600),
        || published(&server) == (2, 2, 2),
    )
    .await;

    server.release_watch_events(SLICES.0, SLICES.1);
    consistently(
        "the caught-up cache keeps the two slices",
        Duration::from_millis(400),
        || published(&server) == (2, 2, 2),
    )
    .await;

    // The e2e step: both slices deleted back to back are re-created once each.
    for s in slices_for(&server, NS, "web") {
        server
            .delete_obj::<rk_api_discovery::EndpointSlice>(NS, &s.metadata.name, None)
            .await
            .unwrap();
    }
    eventually(&server, NS, "both slices re-created", || {
        published(&server) == (2, 2, 2)
    })
    .await;
    consistently(
        "re-created without duplicates",
        Duration::from_millis(400),
        || published(&server) == (2, 2, 2),
    )
    .await;
    stop(h).await;
}

/// F-133 (Astra rc3, F-113 residual): the tracker's retry limit is no proof
/// that the cache caught up. With the slice informer stuck behind the
/// controller's own creates, syncs past the limit must read the Service's
/// slices from the API server (a label-selected LIST) and never create a
/// second generated-name slice for an endpoint group from the stale absence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f133_retry_limit_reads_the_server_instead_of_duplicating_slices() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    // F-176: the Pods exist before the controller starts (`start` waits for
    // cache sync), so the Service's first sync sees BOTH. Created after
    // `start`, the Service could sync with one Pod cached; the second Pod's
    // sync then met the held slice cache (`Stale`) and waited out
    // `MAX_STALE_SYNCS` (~20 s, the `eventually` deadline) before creating
    // slice 2 — a test-setup race, not the lag this test is about.
    server.create_obj(web_pod(1, 3000)).await;
    server.create_obj(web_pod(2, 3001)).await;
    let h = start(&server, base_config(&[ControllerName::EndpointSlice])).await;
    server.hold_watch_events(SLICES.0, SLICES.1);
    server.create_obj(web_service()).await;
    eventually(&server, NS, "one slice per Pod created", || {
        published(&server) == (2, 2, 2)
    })
    .await;

    // Keep the Service syncing while the cache never shows the creates, well
    // past the tracker's 12 stale syncs.
    let deadline = std::time::Instant::now() + Duration::from_secs(40);
    let mut touch = 0u32;
    while server.selector_lists(SLICES.0, SLICES.1) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the retry limit never led to an authoritative list"
        );
        touch += 1;
        let mut svc = server.get::<Service>(NS, "web").unwrap();
        svc.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert("f133/touch".to_owned(), touch.to_string());
        server.update_obj(svc).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            published(&server),
            (2, 2, 2),
            "a stale-cache sync duplicated a slice (touch {touch})"
        );
    }
    consistently(
        "syncs past the retry limit keep one slice per endpoint group",
        Duration::from_millis(800),
        || published(&server) == (2, 2, 2),
    )
    .await;
    server.release_watch_events(SLICES.0, SLICES.1);
    consistently(
        "the caught-up cache keeps the two slices",
        Duration::from_millis(400),
        || published(&server) == (2, 2, 2),
    )
    .await;
    stop(h).await;
}
