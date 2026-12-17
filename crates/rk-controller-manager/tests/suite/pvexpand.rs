//! End-to-end tests for the volume expand controller
//! ([`rk_controller_manager::storage::expand`]) inside [`ControllerManager`]
//! against [`FakeServer`].

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::{
    AWSElasticBlockStoreVolumeSource, CSIPersistentVolumeSource, Event, ObjectReference,
    PersistentVolume, PersistentVolumeClaim, PersistentVolumeSource,
};
use rk_api_meta::{ObjectMeta, Quantity};
use rk_controller_manager::ControllerName;
use rk_controller_manager::storage::expand::{
    ANN_STORAGE_RESIZER, MSG_WAITING_EXTERNAL, REASON_EXTERNAL_EXPANDING,
};
use rk_volume_binding::ANN_PRE_RESIZE_CAPACITY;

use crate::fake::FakeServer;
use crate::{base_config, consistently, eventually, make_ns, start, stop};

const NS: &str = "grow";

fn size(q: &str) -> Option<BTreeMap<String, Quantity>> {
    Some(BTreeMap::from([(
        "storage".to_owned(),
        Quantity::parse(q).unwrap(),
    )]))
}

fn claim(name: &str, volume: &str, req: &str, cap: &str) -> PersistentVolumeClaim {
    let mut c = PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolumeClaim::default()
    };
    volume.clone_into(&mut c.spec.volume_name);
    c.spec.resources.requests = size(req);
    "Bound".clone_into(&mut c.status.phase);
    c.status.capacity = size(cap);
    c
}

fn volume(
    name: &str,
    claim: &PersistentVolumeClaim,
    src: PersistentVolumeSource,
) -> PersistentVolume {
    let mut pv = PersistentVolume {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolume::default()
    };
    pv.spec.capacity = size("1Gi");
    pv.spec.persistent_volume_source = src;
    pv.spec.claim_ref = Some(Box::new(ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        namespace: NS.to_owned(),
        name: claim.metadata.name.clone(),
        uid: claim.metadata.uid.clone(),
        ..ObjectReference::default()
    }));
    "Bound".clone_into(&mut pv.status.phase);
    pv
}

fn csi() -> PersistentVolumeSource {
    PersistentVolumeSource {
        csi: Some(Box::new(CSIPersistentVolumeSource {
            driver: "local.csi.rustkube.io".to_owned(),
            volume_handle: "h".to_owned(),
            ..CSIPersistentVolumeSource::default()
        })),
        ..PersistentVolumeSource::default()
    }
}

fn ebs() -> PersistentVolumeSource {
    PersistentVolumeSource {
        aws_elastic_block_store: Some(Box::new(AWSElasticBlockStoreVolumeSource {
            volume_id: "vol-1".to_owned(),
            ..AWSElasticBlockStoreVolumeSource::default()
        })),
        ..PersistentVolumeSource::default()
    }
}

fn resizer(server: &FakeServer, name: &str) -> Option<String> {
    server
        .get::<PersistentVolumeClaim>(NS, name)?
        .metadata
        .annotations?
        .get(ANN_STORAGE_RESIZER)
        .cloned()
}

fn expanding_event(server: &FakeServer, claim: &str, message: &str) -> bool {
    server.list::<Event>(Some(NS)).iter().any(|e| {
        e.involved_object.name == claim
            && e.reason == REASON_EXTERNAL_EXPANDING
            && e.type_ == "Normal"
            && e.message == message
    })
}

/// Upstream `syncHandler` for a CSI volume: growing the claim only records
/// that an external resizer must act; no annotation (the resizer matches
/// `spec.csi.driver` itself).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_claim_growth_is_left_to_the_external_resizer() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let c = server
        .create_obj(claim("data", "pv-data", "1Gi", "1Gi"))
        .await;
    server.create_obj(volume("pv-data", &c, csi())).await;
    let h = start(
        &server,
        base_config(&[ControllerName::PersistentVolumeExpander]),
    )
    .await;
    consistently(
        "unchanged claim: no event",
        Duration::from_millis(400),
        || server.list::<Event>(Some(NS)).is_empty(),
    )
    .await;
    let mut grown = server.get::<PersistentVolumeClaim>(NS, "data").unwrap();
    grown.spec.resources.requests = size("2Gi");
    server.update_obj(grown).await.unwrap();
    eventually(&server, NS, "ExternalExpanding event", || {
        expanding_event(&server, "data", MSG_WAITING_EXTERNAL)
    })
    .await;
    assert_eq!(resizer(&server, "data"), None);
    stop(h).await;
}

/// A CSI-migrated in-tree volume: the claim is annotated with the CSI
/// driver's name (upstream `util.SetClaimResizer`) and an Event names the
/// in-tree plugin; a claim not grown, or one whose PV is bound to another
/// claim UID, is never annotated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrated_in_tree_claim_is_handed_to_its_csi_resizer() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let grown = server
        .create_obj(claim("grown", "pv-grown", "2Gi", "1Gi"))
        .await;
    server.create_obj(volume("pv-grown", &grown, ebs())).await;
    let same = server
        .create_obj(claim("same", "pv-same", "1Gi", "1Gi"))
        .await;
    server.create_obj(volume("pv-same", &same, ebs())).await;
    let rebound = server
        .create_obj(claim("rebound", "pv-rebound", "2Gi", "1Gi"))
        .await;
    let mut stale = volume("pv-rebound", &rebound, ebs());
    if let Some(r) = stale.spec.claim_ref.as_mut() {
        r.uid = "previous-claim-uid".to_owned();
    }
    server.create_obj(stale).await;
    let h = start(
        &server,
        base_config(&[ControllerName::PersistentVolumeExpander]),
    )
    .await;
    eventually(&server, NS, "resizer annotation", || {
        resizer(&server, "grown").as_deref() == Some("ebs.csi.aws.com")
    })
    .await;
    // The Event is recorded before the annotation is written, but it reaches
    // the API asynchronously (the recorder), so it may land after it.
    eventually(&server, NS, "migration Event", || {
        expanding_event(
            &server,
            "grown",
            "CSI migration enabled for kubernetes.io/aws-ebs; waiting for external resizer to expand the pvc",
        )
    })
    .await;
    consistently("others untouched", Duration::from_millis(500), || {
        resizer(&server, "same").is_none() && resizer(&server, "rebound").is_none()
    })
    .await;
    stop(h).await;
}

/// Once node expansion is complete (`status.capacity >= requests` and
/// `>= PV capacity`), the expand controller removes
/// `volume.alpha.kubernetes.io/pre-resize-capacity` from the PV even when
/// the claim no longer wants expansion; an incomplete claim leaves it in
/// place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_resize_annotation_is_removed_once_node_expand_completes() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;

    let done_claim = server
        .create_obj(claim("done", "pv-done", "2Gi", "2Gi"))
        .await;
    let mut done_pv = volume("pv-done", &done_claim, csi());
    done_pv.spec.capacity = size("2Gi");
    done_pv.metadata.annotations = Some(BTreeMap::from([(
        ANN_PRE_RESIZE_CAPACITY.to_owned(),
        "1Gi".to_owned(),
    )]));
    server.create_obj(done_pv).await;

    let pending_claim = server
        .create_obj(claim("pending", "pv-pending", "2Gi", "1Gi"))
        .await;
    let mut pending_pv = volume("pv-pending", &pending_claim, csi());
    pending_pv.spec.capacity = size("2Gi");
    pending_pv.metadata.annotations = Some(BTreeMap::from([(
        ANN_PRE_RESIZE_CAPACITY.to_owned(),
        "1Gi".to_owned(),
    )]));
    server.create_obj(pending_pv).await;

    let h = start(
        &server,
        base_config(&[ControllerName::PersistentVolumeExpander]),
    )
    .await;
    eventually(&server, NS, "annotation removed on complete claim", || {
        server
            .get::<PersistentVolume>("", "pv-done")
            .and_then(|pv| pv.metadata.annotations)
            .is_none_or(|a| !a.contains_key(ANN_PRE_RESIZE_CAPACITY))
    })
    .await;
    consistently(
        "incomplete claim keeps the annotation",
        Duration::from_millis(400),
        || {
            server
                .get::<PersistentVolume>("", "pv-pending")
                .and_then(|pv| pv.metadata.annotations)
                .is_some_and(|a| a.get(ANN_PRE_RESIZE_CAPACITY).map(String::as_str) == Some("1Gi"))
        },
    )
    .await;
    stop(h).await;
}

/// RC6-EXPAND-RETRY: a metadata-only write that lands between the
/// controller's cached read and its annotation update makes that update
/// conflict. The write is not a size change (no watch requeue), so the
/// controller must retry the sync itself (upstream re-queues a failed sync
/// through its rate-limited workqueue) and still hand the claim over,
/// without another size edit or a restart, and without clobbering the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resizer_handoff_converges_after_a_metadata_only_conflict() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let raced = server
        .create_obj(claim("raced", "pv-raced", "2Gi", "1Gi"))
        .await;
    server.create_obj(volume("pv-raced", &raced, ebs())).await;
    let hung_before = server.hung_gets.load(Ordering::SeqCst);
    let release = server.pause_get("", "persistentvolumes", "pv-raced");
    let h = start(
        &server,
        base_config(&[ControllerName::PersistentVolumeExpander]),
    )
    .await;
    eventually(&server, NS, "controller parked in the live PV GET", || {
        server.hung_gets.load(Ordering::SeqCst) > hung_before
    })
    .await;
    // A concurrent writer (e.g. a label from another controller) bumps the
    // claim's resourceVersion past the controller's cached copy.
    let mut labelled = server.get::<PersistentVolumeClaim>(NS, "raced").unwrap();
    labelled.metadata.labels = Some(BTreeMap::from([("team".to_owned(), "a".to_owned())]));
    server.update_now(labelled);
    release.notify_one();
    eventually(&server, NS, "resizer annotation after the conflict", || {
        resizer(&server, "raced").as_deref() == Some("ebs.csi.aws.com")
    })
    .await;
    let c = server.get::<PersistentVolumeClaim>(NS, "raced").unwrap();
    assert_eq!(
        c.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("team"))
            .map(String::as_str),
        Some("a"),
        "the concurrent write is kept"
    );
    stop(h).await;
}
