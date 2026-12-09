//! End-to-end tests for the volume expand controller
//! ([`rk_controller_manager::storage::expand`]) inside [`ControllerManager`]
//! against [`FakeServer`].

use std::collections::BTreeMap;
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
    c.spec.volume_name = volume.to_owned();
    c.spec.resources.requests = size(req);
    c.status.phase = "Bound".to_owned();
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
    pv.status.phase = "Bound".to_owned();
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
    assert!(expanding_event(
        &server,
        "grown",
        "CSI migration enabled for kubernetes.io/aws-ebs; waiting for external resizer to expand the pvc"
    ));
    consistently("others untouched", Duration::from_millis(500), || {
        resizer(&server, "same").is_none() && resizer(&server, "rebound").is_none()
    })
    .await;
    stop(h).await;
}
