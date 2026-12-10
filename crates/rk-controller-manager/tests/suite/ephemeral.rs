//! End-to-end tests for the ephemeral volume controller
//! ([`rk_controller_manager::ephemeral`]) inside [`ControllerManager`]
//! against [`FakeServer`].

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::{
    EphemeralVolumeSource, Event, PersistentVolumeClaim, PersistentVolumeClaimTemplate, Pod,
    Volume, VolumeSource,
};
use rk_api_meta::{DeleteOptions, ObjectMeta, OwnerReference};
use rk_client_api::{NamespaceScope, RequestContext, RkClient};
use rk_controller_manager::ephemeral::REASON_FAILED_BINDING;
use rk_controller_manager::{ControllerName, Kube};

use crate::fake::FakeServer;
use crate::{base_config, consistently, eventually, make_ns, start, stop};

const NS: &str = "eph";

fn pod(name: &str, vol: &str) -> Pod {
    let mut t = PersistentVolumeClaimTemplate::default();
    t.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "db".to_owned())]));
    t.spec.storage_class_name = Some("fast".to_owned());
    let mut p = Pod {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    p.spec.volumes.push(Volume {
        name: vol.to_owned(),
        volume_source: VolumeSource {
            ephemeral: Some(Box::new(EphemeralVolumeSource {
                volume_claim_template: Some(Box::new(t)),
            })),
            ..VolumeSource::default()
        },
    });
    p
}

fn claim(server: &FakeServer, name: &str) -> Option<PersistentVolumeClaim> {
    server.get::<PersistentVolumeClaim>(NS, name)
}

fn failed_binding(server: &FakeServer, pod: &str) -> bool {
    server.list::<Event>(Some(NS)).iter().any(|e| {
        e.involved_object.name == pod
            && e.reason == REASON_FAILED_BINDING
            && e.type_ == "Warning"
            && e.message.contains("pod is not owner")
    })
}

/// `handleVolume`: the `<pod>-<volume>` claim is created from the template,
/// controlled by the pod; after the claim is deleted (pod still alive) it
/// is created again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_is_created_owned_by_the_pod_and_recreated() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let h = start(&server, base_config(&[ControllerName::EphemeralVolume])).await;
    let p = server.create_obj(pod("web", "data")).await;
    eventually(&server, NS, "claim web-data created", || {
        claim(&server, "web-data").is_some()
    })
    .await;
    let c = claim(&server, "web-data").unwrap();
    let owner = &c.metadata.owner_references[0];
    assert_eq!(
        (owner.kind.as_str(), owner.uid.as_str(), owner.controller),
        ("Pod", p.metadata.uid.as_str(), Some(true))
    );
    assert_eq!(c.metadata.label("app"), Some("db"));
    assert_eq!(c.spec.storage_class_name.as_deref(), Some("fast"));
    let first_uid = c.metadata.uid.clone();
    server
        .delete_typed::<Kube<PersistentVolumeClaim>>(
            &RequestContext::default(),
            NamespaceScope::namespaced(NS.to_owned()),
            "web-data",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually(&server, NS, "claim web-data recreated", || {
        claim(&server, "web-data").is_some_and(|c| c.metadata.uid != first_uid)
    })
    .await;
    stop(h).await;
}

/// `VolumeIsForPod`: a claim of the generated name that the pod does not
/// control is never adopted or overwritten; the pod gets a `Warning`
/// `FailedBinding` event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreign_claim_is_a_conflict_with_an_event() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let mut foreign = PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: "job-scratch".to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolumeClaim::default()
    };
    foreign.metadata.owner_references.push(OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Pod".to_owned(),
        name: "job".to_owned(),
        uid: "someone-else".to_owned(),
        controller: Some(true),
        ..OwnerReference::default()
    });
    let foreign = server.create_obj(foreign).await;
    let h = start(&server, base_config(&[ControllerName::EphemeralVolume])).await;
    server.create_obj(pod("job", "scratch")).await;
    eventually(&server, NS, "FailedBinding event", || {
        failed_binding(&server, "job")
    })
    .await;
    consistently(
        "foreign claim untouched",
        Duration::from_millis(300),
        || {
            claim(&server, "job-scratch")
                .is_some_and(|c| c.metadata.resource_version == foreign.metadata.resource_version)
        },
    )
    .await;
    stop(h).await;
}

/// A pod already being deleted gets no claim (upstream `syncHandler`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminating_pod_gets_no_claim() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let mut p = pod("gone", "data");
    p.metadata.finalizers.push("example.com/hold".to_owned());
    server.create_obj(p).await;
    server
        .delete_typed::<Kube<Pod>>(
            &RequestContext::default(),
            NamespaceScope::namespaced(NS.to_owned()),
            "gone",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let h = start(&server, base_config(&[ControllerName::EphemeralVolume])).await;
    consistently(
        "no claim for a terminating pod",
        Duration::from_millis(400),
        || claim(&server, "gone-data").is_none(),
    )
    .await;
    stop(h).await;
}
