//! Unit tests for `NodeGraph` / `NodeAuthorizer` `flexVolume.secretRef` edges.

use std::sync::Arc;

use rk_api_core::{
    FlexPersistentVolumeSource, FlexVolumeSource, LocalObjectReference, ObjectReference,
    PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimStatus,
    PersistentVolumeClaimVolumeSource, PersistentVolumeSource, PersistentVolumeSpec, Pod, PodSpec,
    SecretReference, Volume, VolumeSource,
};
use rk_api_meta::ObjectMeta;

use crate::node::{GraphObject, NodeGraph};

fn has_secret(graph: &NodeGraph, node: &str, ns: &str, name: &str) -> bool {
    graph.has_path(
        node,
        GraphObject::Secret {
            namespace: ns,
            name,
        },
    )
}

#[test]
fn flexvolume_secrets_are_readable_by_the_pods_node_only() {
    let graph = Arc::new(NodeGraph::new());
    let pod = Pod {
        metadata: ObjectMeta {
            namespace: "ns".to_owned(),
            name: "p".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            node_name: "a".to_owned(),
            volumes: vec![
                // Visiting the inline secret must continue to the following PVC.
                Volume {
                    name: "inline-flex".to_owned(),
                    volume_source: VolumeSource {
                        flex_volume: Some(Box::new(FlexVolumeSource {
                            driver: "k8s/dummy".to_owned(),
                            secret_ref: Some(Box::new(LocalObjectReference {
                                name: "inline-flex-secret".to_owned(),
                            })),
                            ..FlexVolumeSource::default()
                        })),
                        ..VolumeSource::default()
                    },
                },
                Volume {
                    name: "pvc-flex".to_owned(),
                    volume_source: VolumeSource {
                        persistent_volume_claim: Some(Box::new(
                            PersistentVolumeClaimVolumeSource {
                                claim_name: "claim".to_owned(),
                                read_only: false,
                            },
                        )),
                        ..VolumeSource::default()
                    },
                },
            ],
            ..PodSpec::default()
        },
        ..Pod::default()
    };
    let pvc = PersistentVolumeClaim {
        metadata: ObjectMeta {
            namespace: "ns".to_owned(),
            name: "claim".to_owned(),
            uid: "u1".to_owned(),
            ..ObjectMeta::default()
        },
        spec: rk_api_core::PersistentVolumeClaimSpec {
            volume_name: "pv1".to_owned(),
            ..rk_api_core::PersistentVolumeClaimSpec::default()
        },
        status: PersistentVolumeClaimStatus {
            phase: "Bound".to_owned(),
            ..PersistentVolumeClaimStatus::default()
        },
        ..PersistentVolumeClaim::default()
    };
    let flex_pv = |secret_ns: &str| PersistentVolume {
        metadata: ObjectMeta {
            name: "pv1".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            claim_ref: Some(Box::new(ObjectReference {
                namespace: "ns".to_owned(),
                name: "claim".to_owned(),
                uid: "u1".to_owned(),
                ..ObjectReference::default()
            })),
            persistent_volume_source: PersistentVolumeSource {
                flex_volume: Some(Box::new(FlexPersistentVolumeSource {
                    driver: "k8s/dummy".to_owned(),
                    secret_ref: Some(Box::new(SecretReference {
                        namespace: secret_ns.to_owned(),
                        name: "flex-pv-secret".to_owned(),
                    })),
                    ..FlexPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };

    graph.upsert_pod(&pod);
    graph.upsert_pvc(&pvc);
    graph.upsert_pv(&flex_pv(""));
    assert!(has_secret(&graph, "a", "ns", "flex-pv-secret"));
    assert!(has_secret(&graph, "a", "ns", "inline-flex-secret"));
    assert!(!has_secret(&graph, "b", "ns", "flex-pv-secret"));
    assert!(!has_secret(&graph, "b", "ns", "inline-flex-secret"));

    graph.upsert_pv(&flex_pv("storage"));
    assert!(has_secret(&graph, "a", "storage", "flex-pv-secret"));
    assert!(!has_secret(&graph, "a", "ns", "flex-pv-secret"));
}
