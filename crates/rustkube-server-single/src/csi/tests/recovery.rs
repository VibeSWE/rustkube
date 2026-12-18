//! Tests for [`super::reconcile_departed`], background recovery polling, and
//! [`crate::csi_gate::ApiResolver::wanted_handles_with_uids`] deduplication.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rk_api_core::core_v1 as v1;
use rk_csi_local::proto::CreateVolumeRequest;
use rk_csi_local::{DRIVER_NAME, PublicationKind};
use rk_csi_node::csi::{AccessModeKind, CapacityRange, VolumeCapability};
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::{FakeApiServer, FakeVerb};
use rk_kubelet::volumes::{CsiVolumeHost, HostVolumeManager, VolumeManager};
use rk_volume_manager::RecoveredVolume;
use tokio::task::spawn_blocking as blocking;

use super::{
    ApiResolver, Gate, NodeCsi, OpResolver, csi_plan, node_csi_host, node_csi_with_resolver,
    reconcile_departed, recover,
};

struct ListingResolver {
    stall: bool,
    wanted: BTreeSet<(String, String)>,
    lists: AtomicUsize,
}

impl OpResolver for ListingResolver {
    fn resolve<'a>(
        &'a self,
        _driver: &'a str,
        _volume_id: &'a str,
        _entry: &'a crate::csi_gate::GateEntry,
        _op: crate::csi_gate::GateOp,
    ) -> crate::csi_gate::BoxFuture<'a, Result<crate::csi_gate::Fresh, rk_csi_node::Status>> {
        Box::pin(async { Ok(crate::csi_gate::Fresh::for_tests(&["ReadWriteOnce"])) })
    }

    fn wanted_handles<'a>(
        &'a self,
        _candidates: &'a [(String, String)],
    ) -> crate::csi_gate::BoxFuture<'a, Result<BTreeSet<(String, String)>, String>> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        if self.stall {
            Box::pin(std::future::pending())
        } else {
            let wanted = self.wanted.clone();
            Box::pin(async move { Ok(wanted) })
        }
    }

    fn names_volume<'a>(
        &'a self,
        _pv_name: &'a str,
        _pv_uid: &'a str,
        _driver: &'a str,
        _volume_id: &'a str,
    ) -> crate::csi_gate::BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

fn create_local_vol(csi: &NodeCsi, name: &str) {
    csi.driver()
        .expect("built-in driver")
        .create_volume(&CreateVolumeRequest {
            name: name.to_owned(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability::mount(
                "",
                Vec::new(),
                AccessModeKind::SingleNodeWriter,
            )],
            ..CreateVolumeRequest::default()
        })
        .expect("CreateVolume");
}

/// Leaves a cleanly staged global volume on disk with no pod publication left,
/// so the next `NodeCsi` restart reconstructs it as a synced, ownerless stage.
async fn seed_ownerless_stage(data: &Path, kubelet: &Path, handle: &str) {
    let (host, csi) = node_csi_host(data, kubelet, "node-a");
    let csi = csi.expect("node csi start");
    create_local_vol(&csi, handle);
    let mgr = Arc::new(HostVolumeManager::new(kubelet, false).with_csi(host));
    let m = Arc::clone(&mgr);
    let h = handle.to_owned();
    blocking(move || m.setup("uid-seed", &csi_plan(&h)))
        .await
        .expect("join")
        .expect("setup");
    csi.shutdown();
    drop(mgr);
    // Restart without an API resolver and tear down the orphan publication:
    // the publication is removed cleanly while the reconstructed stage stays
    // staged (unconfirmed) for the next process's recovery pass.
    let (host2, csi2) = node_csi_host(data, kubelet, "node-a");
    let csi2 = csi2.expect("node csi restart");
    let mgr2 = Arc::new(HostVolumeManager::new(kubelet, false).with_csi(host2));
    let m2 = Arc::clone(&mgr2);
    blocking(move || m2.teardown("uid-seed"))
        .await
        .expect("join")
        .expect("teardown");
    csi2.shutdown();
}

async fn wait_lists(resolver: &ListingResolver, at_least: usize, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while resolver.lists.load(Ordering::SeqCst) < at_least {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn seed_bound_local_claim(api: &FakeApiServer, ns: &str, claim: &str, pv_name: &str, uid: &str) {
    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.namespace = ns.to_owned();
    pvc.metadata.name = claim.to_owned();
    pvc.metadata.uid = format!("pvc-{uid}");
    pvc.spec.volume_name = pv_name.to_owned();
    let mut pvc = api.create(&pvc).expect("create pvc");
    pvc.status.phase = "Bound".to_owned();
    api.force_update_status(&pvc).expect("bind pvc");

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = pv_name.to_owned();
    pv.metadata.uid = format!("pv-{uid}");
    pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: format!("/var/lib/rustkube/local/{pv_name}"),
        fs_type: None,
    }));
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        namespace: ns.to_owned(),
        name: claim.to_owned(),
        uid: pvc.metadata.uid,
        ..v1::ObjectReference::default()
    }));
    api.create(&pv).expect("create pv");
}

fn seed_pod_with_claim(api: &FakeApiServer, ns: &str, name: &str, node: &str, claim: &str) {
    let mut pod = v1::Pod::default();
    pod.metadata.namespace = ns.to_owned();
    pod.metadata.name = name.to_owned();
    pod.spec.node_name = node.to_owned();
    pod.spec.volumes.push(v1::Volume {
        name: "data".to_owned(),
        volume_source: v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    });
    pod.spec.containers = Some(vec![v1::Container {
        name: "app".to_owned(),
        image: "example.invalid/app:1".to_owned(),
        volume_mounts: vec![v1::VolumeMount {
            name: "data".to_owned(),
            mount_path: "/data".to_owned(),
            ..v1::VolumeMount::default()
        }],
        ..v1::Container::default()
    }]);
    let mut pod = api.create(&pod).expect("create pod");
    pod.status.phase = "Running".to_owned();
    api.force_update_status(&pod).expect("run pod");
}

/// rc17 audit2 RC16FC-05-rate: the background recovery's pod list is suspended
/// (the API never answers) when an ownerless reconstructed stage is present.
/// A publish and its teardown, through the kubelet's volume manager, still
/// complete promptly: the list never holds the recovery lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspended_pod_list_never_delays_foreground_publishes() {
    let tmp = tempfile::tempdir().expect("tmp");
    let data = tmp.path().join("data");
    let kubelet = data.join("kubelet");
    seed_ownerless_stage(&data, &kubelet, "pvc-orphan").await;
    let resolver = Arc::new(ListingResolver {
        stall: true,
        wanted: BTreeSet::new(),
        lists: AtomicUsize::new(0),
    });
    let csi = node_csi_with_resolver(&data, &kubelet, Arc::clone(&resolver));
    wait_lists(&resolver, 1, "the background pod list never started").await;
    create_local_vol(&csi, "pvc-rate");
    let host = Arc::clone(&csi) as Arc<dyn CsiVolumeHost>;
    let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let m = Arc::clone(&mgr);
    std::thread::spawn(move || {
        let setup = m.setup("uid-r", &csi_plan("pvc-rate")).map(drop);
        let teardown = setup.and_then(|()| m.teardown("uid-r"));
        drop(tx.send(teardown.map_err(|e| e.to_string())));
    });
    let done = blocking(move || rx.recv_timeout(Duration::from_secs(30)))
        .await
        .expect("join");
    done.expect("the publish waited on the suspended pod list")
        .expect("publish and teardown");
    assert_eq!(
        resolver.lists.load(Ordering::SeqCst),
        1,
        "the suspended list was not the only one"
    );
    csi.shutdown();
}

/// rc17 audit2 RC16FC-05-D-reconcile (r7 R3): while an ownerless reconstructed
/// stage exists (kept staged because a pod still wants it), the background
/// recovery lists again on every pass, never "reconciled once, forever".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn departed_consumers_are_reconciled_on_every_pass() {
    let tmp = tempfile::tempdir().expect("tmp");
    let data = tmp.path().join("data");
    let kubelet = data.join("kubelet");
    seed_ownerless_stage(&data, &kubelet, "pvc-orphan").await;
    let resolver = Arc::new(ListingResolver {
        stall: false,
        wanted: [("pvc-orphan".to_owned(), "pvc-orphan".to_owned())]
            .into_iter()
            .collect(),
        lists: AtomicUsize::new(0),
    });
    let csi = node_csi_with_resolver(&data, &kubelet, Arc::clone(&resolver));
    wait_lists(&resolver, 1, "the background pod list never ran").await;
    wait_lists(
        &resolver,
        3,
        "the departed-consumer reconciliation ran once and never again",
    )
    .await;
    csi.shutdown();
}

/// Steady-state regression / measurement: with 20 mounted Retain local PV/PVC
/// pairs split across three nodes (10/6/4) and no ownerless reconstructed
/// stages, 120 recovery passes issue zero pod LISTs and zero PVC/PV GETs
/// (versus 1 LIST + N PVC GETs + N PV GETs per pass if `wanted_handles` ran
/// unconditionally).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn steady_state_skips_pod_list_and_claim_reads_without_ownerless_stages() {
    let tmp = tempfile::tempdir().expect("tmp");
    let api = FakeApiServer::new(Arc::new(SystemClock));
    for (node, count) in [("node-a", 10usize), ("node-b", 6), ("node-c", 4)] {
        for i in 0..count {
            let claim = format!("data-{node}-{i}");
            let pv = format!("pv-{node}-{i}");
            seed_bound_local_claim(&api, "default", &claim, &pv, &format!("{node}-{i}"));
            seed_pod_with_claim(&api, "default", &format!("pod-{node}-{i}"), node, &claim);
        }
    }
    let resolver = Arc::new(ApiResolver::new(api.clone(), "node-a").expect("resolver"));
    let data = tmp.path().join("data");
    let kubelet = data.join("kubelet");
    let (_, csi) = node_csi_host(&data, &kubelet, "node-a");
    let csi = csi.expect("node csi");
    let host = Arc::clone(&csi);
    blocking(move || host.ensure_reconstructed())
        .await
        .expect("join")
        .expect("reconstruct");
    let gate = Gate::new(Some(resolver.clone()));
    for _ in 0..120 {
        assert!(reconcile_departed(&csi.manager, &gate).await);
    }
    assert_eq!(api.count(FakeVerb::List, "pods"), 0);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 0);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 0);

    // Baseline: one unguarded pass for node-a reads 1 pod LIST + 10 PVC + 10 PV.
    let wanted = resolver
        .wanted_handles_with_uids(&[])
        .await
        .expect("unguarded pass");
    assert_eq!(wanted.len(), 10);
    assert_eq!(api.count(FakeVerb::List, "pods"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 10);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 10);
    csi.shutdown();
}

/// Negative test: an ownerless reconstructed stage is still queried against
/// the API server, held while a pod references its PVC, unstaged once the pod
/// is deleted, and quiet again once gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_departed_fences_wanted_and_unstages_released_ownerless_stage() {
    let tmp = tempfile::tempdir().expect("tmp");
    let data = tmp.path().join("data");
    let kubelet = data.join("kubelet");
    seed_ownerless_stage(&data, &kubelet, "pvc-held").await;

    let api = FakeApiServer::new(Arc::new(SystemClock));
    seed_bound_local_claim(&api, "default", "claim-held", "pvc-held", "held");
    seed_pod_with_claim(&api, "default", "pod-held", "node-a", "claim-held");

    let resolver = Arc::new(ApiResolver::new(api.clone(), "node-a").expect("resolver"));
    let (_, csi) = node_csi_host(&data, &kubelet, "node-a");
    let csi = csi.expect("node csi");
    {
        let mut rec = csi.recovery.lock().await;
        recover(&csi.manager, &csi.gate, &mut rec, true)
            .await
            .expect("recover");
    }
    let gate = Gate::new(Some(resolver));
    assert_eq!(csi.manager.unowned_stage_candidates().len(), 1);
    assert!(reconcile_departed(&csi.manager, &gate).await);
    assert_eq!(api.count(FakeVerb::List, "pods"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);
    let stages = || {
        csi.driver()
            .expect("driver")
            .publication_records()
            .into_iter()
            .filter(|p| p.kind == PublicationKind::Stage)
            .count()
    };
    assert_eq!(stages(), 1, "wanted stage must stay staged");

    api.delete::<v1::Pod>("default", "pod-held", Some(0))
        .expect("delete pod");
    assert!(reconcile_departed(&csi.manager, &gate).await);
    let deadline = Instant::now() + Duration::from_secs(10);
    while stages() > 0 || !csi.manager.unowned_stage_candidates().is_empty() {
        assert!(Instant::now() < deadline, "released stage did not unstage");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (lists, pvcs, pvs) = (
        api.count(FakeVerb::List, "pods"),
        api.count(FakeVerb::Get, "persistentvolumeclaims"),
        api.count(FakeVerb::Get, "persistentvolumes"),
    );
    for _ in 0..10 {
        assert!(reconcile_departed(&csi.manager, &gate).await);
    }
    assert_eq!(api.count(FakeVerb::List, "pods"), lists);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), pvcs);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), pvs);
    csi.shutdown();
}

/// Negative test: a stage that becomes ownerless after an empty candidate
/// snapshot is never prematurely confirmed unowned or used to complete
/// population; the next `reconcile_departed` pass queries the API server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newly_ownerless_stage_after_empty_inventory_is_not_confirmed_prematurely() {
    let tmp = tempfile::tempdir().expect("tmp");
    let data = tmp.path().join("data");
    let kubelet = data.join("kubelet");
    let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
    let csi = csi.expect("start");
    create_local_vol(&csi, "pvc-race");
    let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
    let m = Arc::clone(&mgr);
    blocking(move || m.setup("uid-a", &csi_plan("pvc-race")))
        .await
        .expect("join")
        .expect("setup");
    csi.shutdown();
    drop(mgr);

    let (host2, csi2) = node_csi_host(&data, &kubelet, "node-a");
    let csi2 = csi2.expect("restart");
    {
        let mut rec = csi2.recovery.lock().await;
        recover(&csi2.manager, &csi2.gate, &mut rec, true)
            .await
            .expect("recover");
    }
    assert!(csi2.manager.unowned_stage_candidates().is_empty());
    let mgr2 = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host2));
    let m2 = Arc::clone(&mgr2);
    blocking(move || m2.teardown("uid-a"))
        .await
        .expect("join")
        .expect("teardown");
    assert!(
        csi2.manager
            .confirm_unowned_stages(&BTreeSet::new())
            .is_empty()
    );
    assert!(csi2.manager.complete_population(&BTreeSet::new()).is_err());

    let api = FakeApiServer::new(Arc::new(SystemClock));
    seed_bound_local_claim(&api, "default", "claim-race", "pvc-race", "race");
    seed_pod_with_claim(&api, "default", "pod-race", "node-a", "claim-race");
    let gate = Gate::new(Some(Arc::new(
        ApiResolver::new(api.clone(), "node-a").expect("resolver"),
    )));
    assert!(reconcile_departed(&csi2.manager, &gate).await);
    assert_eq!(api.count(FakeVerb::List, "pods"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);
    csi2.shutdown();
}

/// Negative test: even with no ownerless stage candidates, `reconcile_departed`
/// still runs `Gate::reverify` for an unverified journaled PV (RC16FC-05-R9-04)
/// without issuing pod LISTs or PVC GETs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_departed_still_reverifies_unverified_pv_when_no_candidates() {
    let tmp = tempfile::tempdir().expect("tmp");
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-unverified".to_owned();
    pv.metadata.uid = "uid-1".to_owned();
    pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: "/var/lib/rustkube/local/pv-unverified".to_owned(),
        fs_type: None,
    }));
    let pv = api.create(&pv).expect("create pv");

    let (_, csi) = node_csi_host(
        &tmp.path().join("data"),
        &tmp.path().join("kubelet"),
        "node-a",
    );
    let csi = csi.expect("start");
    let gate = Gate::new(Some(Arc::new(
        ApiResolver::new(api.clone(), "node-a").expect("resolver"),
    )));
    let rec = RecoveredVolume {
        driver: DRIVER_NAME.to_owned(),
        volume_handle: "pv-unverified".to_owned(),
        pv_names: ["pv-unverified".to_owned()].into_iter().collect(),
        pv_uids: [pv.metadata.uid].into_iter().collect(),
        ..RecoveredVolume::default()
    };
    gate.merge(&[rec], false);

    assert!(reconcile_departed(&csi.manager, &gate).await);
    assert_eq!(api.count(FakeVerb::List, "pods"), 0);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 0);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);

    // Once verified, subsequent passes issue zero PV GETs as well.
    assert!(reconcile_departed(&csi.manager, &gate).await);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);
    csi.shutdown();
}

/// Multiple pods mounting the same PVC in a single `wanted_handles_with_uids`
/// pass read the PVC and PV once instead of once per pod.
#[tokio::test]
async fn wanted_handles_deduplicates_shared_claims_within_a_single_pass() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    seed_bound_local_claim(&api, "default", "shared", "pv-shared", "shared");
    for i in 0..4 {
        seed_pod_with_claim(&api, "default", &format!("pod-{i}"), "node-a", "shared");
    }
    let resolver = ApiResolver::new(api.clone(), "node-a").expect("resolver");
    let wanted = resolver
        .wanted_handles_with_uids(&[("pv-shared".to_owned(), "pv-shared".to_owned())])
        .await
        .expect("wanted");
    assert_eq!(wanted.len(), 1);
    assert_eq!(api.count(FakeVerb::List, "pods"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);
}
