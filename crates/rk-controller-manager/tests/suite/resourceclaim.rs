//! End-to-end tests for [`rk_controller_manager::ResourceClaimController`]
//! running inside [`ControllerManager`] against [`FakeServer`].

use std::collections::BTreeMap;

use rk_api_core::{Pod, PodResourceClaim};
use rk_api_meta::{ObjectMeta, OwnerReference};
use rk_api_resource::{
    AllocatedDeviceStatus, AllocationResult, DeviceAllocationResult, DeviceClaim, DeviceRequest,
    DeviceRequestAllocationResult, ExactDeviceRequest, ResourceClaim,
    ResourceClaimConsumerReference, ResourceClaimSpec, ResourceClaimTemplate,
    ResourceClaimTemplateSpec,
};
use rk_controller_manager::ControllerName;
use rk_controller_manager::resourceclaim::{
    DELETE_PROTECTION_FINALIZER, POD_CLAIM_NAME_ANNOTATION, SUPERSEDED_CLEANUP_FINALIZER,
};

use crate::fake::FakeServer;
use crate::{base_config, consistently, eventually, make_ns, start, stop};

fn template(ns: &str, name: &str) -> ResourceClaimTemplate {
    let mut labels = BTreeMap::new();
    labels.insert("tier".to_owned(), "gpu".to_owned());
    ResourceClaimTemplate {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ResourceClaimTemplateSpec {
            metadata: ObjectMeta {
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            spec: ResourceClaimSpec {
                devices: DeviceClaim {
                    requests: Some(vec![DeviceRequest {
                        name: "gpu".to_owned(),
                        exactly: Some(Box::new(ExactDeviceRequest {
                            device_class_name: "gpu.example.com".to_owned(),
                            allocation_mode: "ExactCount".to_owned(),
                            count: 1,
                            ..ExactDeviceRequest::default()
                        })),
                        ..DeviceRequest::default()
                    }]),
                    ..DeviceClaim::default()
                },
            },
        },
        ..ResourceClaimTemplate::default()
    }
}

fn pod_with_template(ns: &str, name: &str, slot: &str, tpl_name: &str) -> Pod {
    let mut p = Pod {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    p.spec.resource_claims = vec![PodResourceClaim {
        name: slot.to_owned(),
        resource_claim_name: None,
        resource_claim_template_name: Some(tpl_name.to_owned()),
    }];
    p
}

fn pod_with_direct_claim(ns: &str, name: &str, slot: &str, claim_name: &str) -> Pod {
    let mut p = Pod {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    "node-1".clone_into(&mut p.spec.node_name);
    p.spec.resource_claims = vec![PodResourceClaim {
        name: slot.to_owned(),
        resource_claim_name: Some(claim_name.to_owned()),
        resource_claim_template_name: None,
    }];
    p
}

fn sample_allocation() -> AllocationResult {
    AllocationResult {
        devices: DeviceAllocationResult {
            results: vec![DeviceRequestAllocationResult {
                request: "gpu".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool: "node-1".to_owned(),
                device: "gpu-0".to_owned(),
                ..DeviceRequestAllocationResult::default()
            }],
            ..DeviceAllocationResult::default()
        },
        ..AllocationResult::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resourceclaim_template_created_after_pod_triggers_generation_and_status() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    // Pod arrives BEFORE its ResourceClaimTemplate exists.
    let pod = server
        .create_obj(pod_with_template("dra", "late-tpl-pod", "gpu", "late-tpl"))
        .await;

    // Now create the template -> template watch must enqueue the waiting Pod.
    server.create_obj(template("dra", "late-tpl")).await;

    eventually(
        &server,
        "dra",
        "pod.status.resourceClaimStatuses populated",
        || {
            server.get::<Pod>("dra", "late-tpl-pod").is_some_and(|p| {
                p.status
                    .resource_claim_statuses
                    .iter()
                    .any(|s| s.name == "gpu" && s.resource_claim_name.is_some())
            })
        },
    )
    .await;

    let pod_now = server.get::<Pod>("dra", "late-tpl-pod").unwrap();
    let claim_name = pod_now
        .status
        .resource_claim_statuses
        .iter()
        .find(|s| s.name == "gpu")
        .and_then(|s| s.resource_claim_name.as_deref())
        .unwrap()
        .to_owned();
    let claim = server.get::<ResourceClaim>("dra", &claim_name).unwrap();
    assert!(claim.metadata.name.starts_with("late-tpl-pod-gpu-"));
    assert_eq!(
        claim
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
            .map(String::as_str),
        Some("gpu")
    );
    assert_eq!(
        claim
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("tier"))
            .map(String::as_str),
        Some("gpu")
    );
    assert!(claim.metadata.owner_references.iter().any(|o| {
        o.controller == Some(true)
            && o.api_version == "v1"
            && o.kind == "Pod"
            && o.name == "late-tpl-pod"
            && o.uid == pod.metadata.uid
    }));

    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resourceclaim_shared_consumers_deallocate_only_on_last_consumer_removal() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let p1 = server
        .create_obj(pod_with_direct_claim("dra", "p1", "gpu", "shared-claim"))
        .await;
    let p2 = server
        .create_obj(pod_with_direct_claim("dra", "p2", "gpu", "shared-claim"))
        .await;

    let mut claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "shared-claim".to_owned(),
            namespace: "dra".to_owned(),
            finalizers: vec![DELETE_PROTECTION_FINALIZER.to_owned()],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    claim.status.allocation = Some(Box::new(sample_allocation()));
    claim.status.devices = vec![AllocatedDeviceStatus {
        driver: "gpu.example.com".to_owned(),
        pool: "node-1".to_owned(),
        device: "gpu-0".to_owned(),
        ..AllocatedDeviceStatus::default()
    }];
    claim.status.reserved_for = vec![
        ResourceClaimConsumerReference {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: "p1".to_owned(),
            uid: p1.metadata.uid.clone(),
        },
        ResourceClaimConsumerReference {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: "p2".to_owned(),
            uid: p2.metadata.uid.clone(),
        },
    ];
    server.create_obj(claim).await;

    // Delete p1: only p1 is removed; allocation and finalizer must remain while p2 runs.
    server.delete_obj::<Pod>("dra", "p1", None).await.unwrap();
    eventually(&server, "dra", "p1 removed from reservedFor", || {
        server
            .get::<ResourceClaim>("dra", "shared-claim")
            .is_some_and(|c| {
                c.status.reserved_for.len() == 1 && c.status.reserved_for[0].name == "p2"
            })
    })
    .await;
    let after_p1 = server.get::<ResourceClaim>("dra", "shared-claim").unwrap();
    assert!(
        after_p1.status.allocation.is_some(),
        "allocation must stay while p2 is still consuming the claim"
    );
    assert!(
        after_p1
            .metadata
            .finalizers
            .iter()
            .any(|f| f == DELETE_PROTECTION_FINALIZER),
        "delete-protection finalizer must stay while p2 is still consuming"
    );

    // Transition p2 to terminal phase Succeeded: last consumer removed -> deallocate & release finalizer.
    let mut p2_done = server.get::<Pod>("dra", "p2").unwrap();
    p2_done.status.phase = "Succeeded".to_owned();
    server.update_status_now(p2_done);

    eventually(
        &server,
        "dra",
        "claim deallocated and finalizer removed after last consumer terminates",
        || {
            server
                .get::<ResourceClaim>("dra", "shared-claim")
                .is_some_and(|c| {
                    c.status.reserved_for.is_empty()
                        && c.status.allocation.is_none()
                        && c.status.devices.is_empty()
                        && !c
                            .metadata
                            .finalizers
                            .iter()
                            .any(|f| f == DELETE_PROTECTION_FINALIZER)
                })
        },
    )
    .await;

    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resourceclaim_deleting_unreserved_allocated_claim_clears_allocation_and_finalizer() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let mut claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "orphan-allocated".to_owned(),
            namespace: "dra".to_owned(),
            finalizers: vec![DELETE_PROTECTION_FINALIZER.to_owned()],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    claim.status.allocation = Some(Box::new(sample_allocation()));
    server.create_obj(claim).await;

    // Delete the claim: protected by finalizer initially, controller must clear allocation & finalizer.
    server
        .delete_obj::<ResourceClaim>("dra", "orphan-allocated", None)
        .await
        .unwrap();

    eventually(
        &server,
        "dra",
        "deleting unreserved claim finishes deletion",
        || {
            server
                .get::<ResourceClaim>("dra", "orphan-allocated")
                .is_none()
        },
    )
    .await;

    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resourceclaim_terminal_pod_deletes_unused_generated_claim() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let pod = server
        .create_obj(pod_with_template("dra", "job-pod", "gpu", "tpl"))
        .await;
    let mut gen_claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "job-pod-gpu-abcde".to_owned(),
            namespace: "dra".to_owned(),
            finalizers: vec![DELETE_PROTECTION_FINALIZER.to_owned()],
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Pod".to_owned(),
                name: "job-pod".to_owned(),
                uid: pod.metadata.uid.clone(),
                controller: Some(true),
                block_owner_deletion: None,
            }],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    gen_claim.status.allocation = Some(Box::new(sample_allocation()));
    gen_claim.status.reserved_for = vec![ResourceClaimConsumerReference {
        api_group: String::new(),
        resource: "pods".to_owned(),
        name: "job-pod".to_owned(),
        uid: pod.metadata.uid.clone(),
    }];
    server.create_obj(gen_claim).await;

    // Link pod status and fail the pod.
    let mut p = server.get::<Pod>("dra", "job-pod").unwrap();
    p.spec.node_name = "node-1".to_owned();
    p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
        name: "gpu".to_owned(),
        resource_claim_name: Some("job-pod-gpu-abcde".to_owned()),
    }];
    p.status.phase = "Failed".to_owned();
    server.update_status_now(p);

    eventually(
        &server,
        "dra",
        "generated claim for terminal pod deleted after deallocation",
        || {
            server
                .get::<ResourceClaim>("dra", "job-pod-gpu-abcde")
                .is_none()
        },
    )
    .await;

    stop(h).await;
}

/// [Astra R6 P1-9 controller side] `ResourceClaimController` DELETE of an unused
/// generated claim MUST carry `uid` + `resourceVersion` preconditions so a
/// replacement claim created under the same name between the decision and the
/// DELETE is NOT deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_9_delete_generated_claim_uses_uid_and_rv_preconditions() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let old_pod = server
        .create_obj(pod_with_template("dra", "old-pod", "gpu", "tpl"))
        .await;
    let live_pod = server
        .create_obj(pod_with_template("dra", "live-pod", "gpu", "tpl"))
        .await;

    let old_claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "reused-claim-name".to_owned(),
            namespace: "dra".to_owned(),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Pod".to_owned(),
                name: "old-pod".to_owned(),
                uid: old_pod.metadata.uid.clone(),
                controller: Some(true),
                block_owner_deletion: None,
            }],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    server.create_obj(old_claim).await;

    let mut old_p = server.get::<Pod>("dra", "old-pod").unwrap();
    old_p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
        name: "gpu".to_owned(),
        resource_claim_name: Some("reused-claim-name".to_owned()),
    }];
    server.update_status_now(old_p);

    // Wait for initial sync while old-pod is still Pending (non-terminal).
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Right before the controller's DELETE executes, replace `reused-claim-name`
    // with a brand-new claim owned by `live-pod` (new UID + RV).
    let hook_fired = Arc::new(AtomicBool::new(false));
    let replacement_uid = Arc::new(std::sync::Mutex::new(String::new()));
    let hook_fired_c = Arc::clone(&hook_fired);
    let replacement_uid_c = Arc::clone(&replacement_uid);
    let live_uid = live_pod.metadata.uid.clone();
    server.on_write(
        "resource.k8s.io",
        "resourceclaims",
        "reused-claim-name",
        move |srv| {
            srv.delete_now::<ResourceClaim>("dra", "reused-claim-name");
            let replacement = srv.create_now(ResourceClaim {
                metadata: ObjectMeta {
                    name: "reused-claim-name".to_owned(),
                    namespace: "dra".to_owned(),
                    owner_references: vec![OwnerReference {
                        api_version: "v1".to_owned(),
                        kind: "Pod".to_owned(),
                        name: "live-pod".to_owned(),
                        uid: live_uid,
                        controller: Some(true),
                        block_owner_deletion: None,
                    }],
                    ..ObjectMeta::default()
                },
                ..ResourceClaim::default()
            });
            *replacement_uid_c.lock().unwrap() = replacement.metadata.uid;
            hook_fired_c.store(true, Ordering::SeqCst);
        },
    );

    // Terminate `old-pod` to trigger `cleanup_unused_generated_claim`.
    let mut old_p = server.get::<Pod>("dra", "old-pod").unwrap();
    old_p.status.phase = "Failed".to_owned();
    server.update_status_now(old_p);

    eventually(&server, "dra", "delete hook fired", || {
        hook_fired.load(Ordering::SeqCst)
    })
    .await;

    // Let any requeued reconcile settle.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let expected_uid = replacement_uid.lock().unwrap().clone();
    assert!(!expected_uid.is_empty());
    let surviving = server.get::<ResourceClaim>("dra", "reused-claim-name");
    assert!(
        surviving
            .as_ref()
            .is_some_and(|c| c.metadata.uid == expected_uid),
        "replacement claim with same name must NOT be deleted (expected uid={expected_uid}, got {surviving:?})"
    );

    stop(h).await;
}

/// [Astra R6 P1-10] Generated claims must NOT survive their owner indefinitely:
/// (a) Pod deleted before `pod.status.resourceClaimStatuses` is published must
///     still enqueue and delete its owned generated claim;
/// (b) After a controller restart (empty deleted-UID cache, owner Pod absent),
///     confirming owner absence via live API GET cleans up orphaned generated claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_10_generated_claim_cleaned_up_without_pod_status_and_after_restart() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    // (a) Pod disappears BEFORE `pod.status.resourceClaimStatuses` is published.
    // Template `missing-tpl` does not exist, so `status.resourceClaimStatuses`
    // stays empty while an owned generated claim already exists in the namespace.
    let unpub_pod = server
        .create_obj(pod_with_template("dra", "unpub-pod", "gpu", "missing-tpl"))
        .await;
    let unpub_claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "unpub-pod-gpu-11111".to_owned(),
            namespace: "dra".to_owned(),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Pod".to_owned(),
                name: "unpub-pod".to_owned(),
                uid: unpub_pod.metadata.uid.clone(),
                controller: Some(true),
                block_owner_deletion: None,
            }],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    server.create_obj(unpub_claim).await;

    // Let informers observe both objects while `unpub-pod` is alive.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert!(
        server
            .get::<Pod>("dra", "unpub-pod")
            .unwrap()
            .status
            .resource_claim_statuses
            .is_empty(),
        "precondition: pod.status.resourceClaimStatuses must still be empty"
    );

    // Delete `unpub-pod`: controller must scan ownerReferences and delete the claim.
    server
        .delete_obj::<Pod>("dra", "unpub-pod", None)
        .await
        .unwrap();
    eventually(
        &server,
        "dra",
        "unpublished generated claim deleted on owner Pod deletion",
        || {
            server
                .get::<ResourceClaim>("dra", "unpub-pod-gpu-11111")
                .is_none()
        },
    )
    .await;

    // (b) Stop controller, create an already-orphaned generated claim (owner
    // Pod does not exist at all), then restart a fresh controller with an empty
    // deleted-UID cache.
    stop(h).await;

    let orphan_claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "ghost-pod-gpu-22222".to_owned(),
            namespace: "dra".to_owned(),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Pod".to_owned(),
                name: "ghost-pod".to_owned(),
                uid: "ghost-pod-uid-999".to_owned(),
                controller: Some(true),
                block_owner_deletion: None,
            }],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    server.create_obj(orphan_claim).await;

    let h2 = start(&server, base_config(&[ControllerName::ResourceClaim])).await;
    eventually(
        &server,
        "dra",
        "post-restart orphaned generated claim cleaned up after live GET 404",
        || {
            server
                .get::<ResourceClaim>("dra", "ghost-pod-gpu-22222")
                .is_none()
        },
    )
    .await;

    stop(h2).await;
}

/// [Astra R6 P1-11] On a `409 Conflict` retrying `pod.status.resourceClaimStatuses`,
/// the controller MUST re-inspect the fresh Pod and preserve any slot that
/// another writer already resolved or waived (`resourceClaimName: None`), only
/// writing slots still genuinely absent (and cleaning up superseded claims).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_11_conflict_retry_preserves_waived_and_resolved_claim_slots() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    server.create_obj(template("dra", "tpl-b")).await;
    server.create_obj(template("dra", "tpl-c")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    // Case 1: Pod with 3 template slots; right before the controller's first
    // `pods/status` update, another writer waives `"waived"` (`None`) and
    // resolves `"resolved"` to `"external-claim"`, leaving `"pending"` absent.
    let hook1_fired = Arc::new(AtomicBool::new(false));
    let hook1_c = Arc::clone(&hook1_fired);
    server.on_write("", "pods/status", "race-pod", move |srv| {
        let mut p = srv.get::<Pod>("dra", "race-pod").unwrap();
        let ext = srv.create_now(ResourceClaim {
            metadata: ObjectMeta {
                name: "external-claim".to_owned(),
                namespace: "dra".to_owned(),
                owner_references: vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    name: "race-pod".to_owned(),
                    uid: p.metadata.uid.clone(),
                    controller: Some(true),
                    block_owner_deletion: None,
                }],
                ..ObjectMeta::default()
            },
            ..ResourceClaim::default()
        });
        p.status.resource_claim_statuses = vec![
            rk_api_core::PodResourceClaimStatus {
                name: "waived".to_owned(),
                resource_claim_name: None,
            },
            rk_api_core::PodResourceClaimStatus {
                name: "resolved".to_owned(),
                resource_claim_name: Some(ext.metadata.name),
            },
        ];
        srv.update_status_now(p);
        hook1_c.store(true, Ordering::SeqCst);
    });

    let mut race_pod = Pod {
        metadata: ObjectMeta {
            name: "race-pod".to_owned(),
            namespace: "dra".to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    race_pod.spec.resource_claims = vec![
        PodResourceClaim {
            name: "waived".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-a".to_owned()),
        },
        PodResourceClaim {
            name: "resolved".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-b".to_owned()),
        },
        PodResourceClaim {
            name: "pending".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-c".to_owned()),
        },
    ];
    server.create_obj(race_pod).await;

    eventually(
        &server,
        "dra",
        "race-pod status updated with pending slot after 409 retry",
        || {
            hook1_fired.load(Ordering::SeqCst)
                && server.get::<Pod>("dra", "race-pod").is_some_and(|p| {
                    p.status
                        .resource_claim_statuses
                        .iter()
                        .any(|s| s.name == "pending" && s.resource_claim_name.is_some())
                })
        },
    )
    .await;

    let pod_after = server.get::<Pod>("dra", "race-pod").unwrap();
    let by_slot: BTreeMap<String, Option<String>> = pod_after
        .status
        .resource_claim_statuses
        .iter()
        .map(|s| (s.name.clone(), s.resource_claim_name.clone()))
        .collect();
    assert_eq!(
        by_slot.get("waived"),
        Some(&None),
        "waived slot (`resourceClaimName: None`) must NOT be overwritten on 409 retry: {by_slot:?}"
    );
    assert_eq!(
        by_slot.get("resolved").and_then(Option::as_deref),
        Some("external-claim"),
        "externally resolved slot must NOT be overwritten on 409 retry: {by_slot:?}"
    );
    let pending_claim = by_slot
        .get("pending")
        .and_then(Option::as_deref)
        .expect("pending slot must still be populated")
        .to_owned();
    assert!(server.get::<ResourceClaim>("dra", &pending_claim).is_some());

    // Superseded claims created for `"waived"` and `"resolved"` should be cleaned up.
    eventually(
        &server,
        "dra",
        "superseded claims for waived/resolved slots cleaned up",
        || {
            let claims = server.list::<ResourceClaim>(Some("dra"));
            claims.len() == 2
                && claims.iter().any(|c| c.metadata.name == "external-claim")
                && claims.iter().any(|c| c.metadata.name == pending_claim)
        },
    )
    .await;

    // Case 2: All slots waived before 409 retry -> abort update & clean up unneeded claim.
    let hook2_fired = Arc::new(AtomicBool::new(false));
    let hook2_c = Arc::clone(&hook2_fired);
    server.on_write("", "pods/status", "all-waived-pod", move |srv| {
        let mut p = srv.get::<Pod>("dra", "all-waived-pod").unwrap();
        p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: None,
        }];
        srv.update_status_now(p);
        hook2_c.store(true, Ordering::SeqCst);
    });
    server
        .create_obj(pod_with_template("dra", "all-waived-pod", "gpu", "tpl-a"))
        .await;

    eventually(&server, "dra", "all-waived-pod hook fired", || {
        hook2_fired.load(Ordering::SeqCst)
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let waived_pod = server.get::<Pod>("dra", "all-waived-pod").unwrap();
    assert_eq!(
        waived_pod.status.resource_claim_statuses,
        vec![rk_api_core::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: None,
        }],
        "all-waived slot must stay None when no slots remain on 409 retry"
    );
    eventually(
        &server,
        "dra",
        "unneeded claim for all-waived-pod cleaned up",
        || {
            !server
                .list::<ResourceClaim>(Some("dra"))
                .iter()
                .any(|c| c.metadata.name.starts_with("all-waived-pod-gpu-"))
        },
    )
    .await;

    stop(h).await;
}

/// Name of the generated claim the controller created for `pod`'s slot `slot`.
fn generated_claim_for_slot(srv: &FakeServer, ns: &str, slot: &str) -> Option<String> {
    srv.list::<ResourceClaim>(Some(ns))
        .into_iter()
        .find(|c| {
            c.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
                .map(String::as_str)
                == Some(slot)
        })
        .map(|c| c.metadata.name)
}

/// [Astra R7 P1-5] A concurrent writer waives slot `a` and resolves slot `b`
/// to the claim the controller just created for `a`. On the `409` retry,
/// pruning slot `a` must NOT delete that claim: the fresh Pod still
/// references it through slot `b`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_5_conflict_cleanup_preserves_claim_reassigned_to_another_slot() {
    use std::sync::{Arc, Mutex};

    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    server.create_obj(template("dra", "tpl-b")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let reassigned: Arc<Mutex<Option<(String, String)>>> = Arc::default();
    let reassigned_c = Arc::clone(&reassigned);
    server.on_write("", "pods/status", "swap-pod", move |srv| {
        let claim_a = generated_claim_for_slot(srv, "dra", "a").expect("claim for slot a");
        let claim_b = generated_claim_for_slot(srv, "dra", "b").expect("claim for slot b");
        let mut p = srv.get::<Pod>("dra", "swap-pod").unwrap();
        p.status.resource_claim_statuses = vec![
            rk_api_core::PodResourceClaimStatus {
                name: "a".to_owned(),
                resource_claim_name: None,
            },
            rk_api_core::PodResourceClaimStatus {
                name: "b".to_owned(),
                resource_claim_name: Some(claim_a.clone()),
            },
        ];
        srv.update_status_now(p);
        *reassigned_c.lock().unwrap() = Some((claim_a, claim_b));
    });

    let mut swap_pod = Pod {
        metadata: ObjectMeta {
            name: "swap-pod".to_owned(),
            namespace: "dra".to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    swap_pod.spec.resource_claims = vec![
        PodResourceClaim {
            name: "a".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-a".to_owned()),
        },
        PodResourceClaim {
            name: "b".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-b".to_owned()),
        },
    ];
    server.create_obj(swap_pod).await;

    eventually(&server, "dra", "concurrent slot reassignment fired", || {
        reassigned.lock().unwrap().is_some()
    })
    .await;
    let (claim_a, claim_b) = reassigned.lock().unwrap().clone().unwrap();

    // The claim created for slot `b` is genuinely superseded: deleted.
    eventually(&server, "dra", "superseded slot-b claim deleted", || {
        server.get::<ResourceClaim>("dra", &claim_b).is_none()
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    assert!(
        server.get::<ResourceClaim>("dra", &claim_a).is_some(),
        "claim {claim_a} reassigned to slot b must NOT be deleted when slot a is pruned"
    );
    let pod_after = server.get::<Pod>("dra", "swap-pod").unwrap();
    let by_slot: BTreeMap<String, Option<String>> = pod_after
        .status
        .resource_claim_statuses
        .iter()
        .map(|s| (s.name.clone(), s.resource_claim_name.clone()))
        .collect();
    assert_eq!(by_slot.get("a"), Some(&None));
    assert_eq!(
        by_slot.get("b").and_then(Option::as_deref),
        Some(claim_a.as_str())
    );

    stop(h).await;
}

/// [Astra R7 P1-6] A superseded generated claim whose DELETE fails
/// (transient `500`, then `409` because its RV moved) must stay queued and
/// be retried until the DELETE is confirmed — never silently discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_6_failed_superseded_claim_delete_requeues_and_eventually_deletes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::fake::DeleteFault;

    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    /// `(faulted claim name, faulted DELETE counter)`, set by the hook.
    type Faulted = Arc<Mutex<Option<(String, Arc<AtomicUsize>)>>>;
    let faulted: Faulted = Arc::default();
    let faulted_c = Arc::clone(&faulted);
    server.on_write("", "pods/status", "retry-pod", move |srv| {
        let claim = generated_claim_for_slot(srv, "dra", "gpu").expect("generated claim");
        // Its DELETE fails transiently; its RV also moves (a later DELETE at
        // the stale RV gets `409`).
        let hits = srv.fail_deletes_of(
            "resource.k8s.io",
            "resourceclaims",
            &claim,
            DeleteFault::Before,
        );
        let mut c = srv.get::<ResourceClaim>("dra", &claim).unwrap();
        c.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert("touched".to_owned(), "r8".to_owned());
        srv.update_now(c);
        // Another writer waives the slot: the created claim is superseded.
        let mut p = srv.get::<Pod>("dra", "retry-pod").unwrap();
        p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: None,
        }];
        srv.update_status_now(p);
        *faulted_c.lock().unwrap() = Some((claim, hits));
    });
    server
        .create_obj(pod_with_template("dra", "retry-pod", "gpu", "tpl-a"))
        .await;

    eventually(&server, "dra", "superseding waiver fired", || {
        faulted.lock().unwrap().is_some()
    })
    .await;
    let (claim, hits) = faulted.lock().unwrap().clone().unwrap();

    eventually(&server, "dra", "failed superseded DELETE retried", || {
        hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert!(
        server.get::<ResourceClaim>("dra", &claim).is_some(),
        "claim survives while its DELETE keeps failing"
    );

    server.clear_delete_faults();
    eventually(
        &server,
        "dra",
        "superseded claim eventually deleted",
        || server.get::<ResourceClaim>("dra", &claim).is_none(),
    )
    .await;
    let pod_after = server.get::<Pod>("dra", "retry-pod").unwrap();
    assert_eq!(
        pod_after.status.resource_claim_statuses,
        vec![rk_api_core::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: None,
        }]
    );

    stop(h).await;
}

/// [Astra R8 P1-6] On a `pods/status` `409`, the fresh GET shows the **same**
/// Pod terminating (`deletionTimestamp`, still scheduled) and a concurrent
/// writer has waived slot `a` and assigned the claim the controller just
/// created for `a` to slot `b`. The terminating-Pod branch must keep every
/// claim the fresh Pod still references (the informer may still hold the
/// older Pod): the claim reassigned to slot `b` survives; the one created for
/// `b` is genuinely superseded and is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_p1_6_terminating_pod_conflict_keeps_claim_reassigned_to_another_slot() {
    use std::sync::{Arc, Mutex};

    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    server.create_obj(template("dra", "tpl-b")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let reassigned: Arc<Mutex<Option<(String, String)>>> = Arc::default();
    let reassigned_c = Arc::clone(&reassigned);
    server.on_write("", "pods/status", "term-pod", move |srv| {
        let claim_a = generated_claim_for_slot(srv, "dra", "a").expect("claim for slot a");
        let claim_b = generated_claim_for_slot(srv, "dra", "b").expect("claim for slot b");
        let mut p = srv.get::<Pod>("dra", "term-pod").unwrap();
        p.status.resource_claim_statuses = vec![
            rk_api_core::PodResourceClaimStatus {
                name: "a".to_owned(),
                resource_claim_name: None,
            },
            rk_api_core::PodResourceClaimStatus {
                name: "b".to_owned(),
                resource_claim_name: Some(claim_a.clone()),
            },
        ];
        srv.update_status_now(p);
        // The same Pod starts terminating (held by a finalizer): the
        // controller's fresh GET after the `409` sees `deletionTimestamp`.
        srv.delete_now::<Pod>("dra", "term-pod");
        *reassigned_c.lock().unwrap() = Some((claim_a, claim_b));
    });

    let mut term_pod = Pod {
        metadata: ObjectMeta {
            name: "term-pod".to_owned(),
            namespace: "dra".to_owned(),
            finalizers: vec!["example.com/hold".to_owned()],
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    // Scheduled: a terminating scheduled Pod is not done, so its claims are
    // only deleted when superseded.
    term_pod.spec.node_name = "node-1".to_owned();
    term_pod.spec.resource_claims = vec![
        PodResourceClaim {
            name: "a".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-a".to_owned()),
        },
        PodResourceClaim {
            name: "b".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-b".to_owned()),
        },
    ];
    server.create_obj(term_pod).await;

    eventually(&server, "dra", "terminating reassignment fired", || {
        reassigned.lock().unwrap().is_some()
    })
    .await;
    let (claim_a, claim_b) = reassigned.lock().unwrap().clone().unwrap();
    let fresh = server.get::<Pod>("dra", "term-pod").unwrap();
    assert!(
        fresh.metadata.deletion_timestamp.is_some(),
        "precondition: the Pod is terminating"
    );

    eventually(&server, "dra", "superseded slot-b claim deleted", || {
        server.get::<ResourceClaim>("dra", &claim_b).is_none()
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(
        server.get::<ResourceClaim>("dra", &claim_a).is_some(),
        "claim {claim_a} still referenced by slot b of the terminating Pod must NOT be deleted"
    );
    let pod_after = server.get::<Pod>("dra", "term-pod").unwrap();
    let by_slot: BTreeMap<String, Option<String>> = pod_after
        .status
        .resource_claim_statuses
        .iter()
        .map(|s| (s.name.clone(), s.resource_claim_name.clone()))
        .collect();
    assert_eq!(by_slot.get("a"), Some(&None));
    assert_eq!(
        by_slot.get("b").and_then(Option::as_deref),
        Some(claim_a.as_str())
    );

    stop(h).await;
}

/// [Astra R8 P1-7] A superseded generated claim's DELETE fails, then the
/// controller restarts (its in-memory `pending_superseded` retry record is
/// lost) while the owner Pod lives on with the slot waived. Claim
/// reconciliation of the restarted controller must recover the cleanup from
/// persisted Pod and claim state and delete the unused claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_p1_7_superseded_claim_cleanup_survives_controller_restart() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::fake::DeleteFault;

    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    /// `(faulted claim name, faulted DELETE counter)`, set by the hook.
    type Faulted = Arc<Mutex<Option<(String, Arc<AtomicUsize>)>>>;
    let faulted: Faulted = Arc::default();
    let faulted_c = Arc::clone(&faulted);
    server.on_write("", "pods/status", "restart-pod", move |srv| {
        let claim = generated_claim_for_slot(srv, "dra", "gpu").expect("generated claim");
        let hits = srv.fail_deletes_of(
            "resource.k8s.io",
            "resourceclaims",
            &claim,
            DeleteFault::Before,
        );
        // Another writer waives the slot: the created claim is superseded.
        let mut p = srv.get::<Pod>("dra", "restart-pod").unwrap();
        p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: None,
        }];
        srv.update_status_now(p);
        *faulted_c.lock().unwrap() = Some((claim, hits));
    });
    server
        .create_obj(pod_with_template("dra", "restart-pod", "gpu", "tpl-a"))
        .await;

    eventually(&server, "dra", "superseding waiver fired", || {
        faulted.lock().unwrap().is_some()
    })
    .await;
    let (claim, hits) = faulted.lock().unwrap().clone().unwrap();
    eventually(
        &server,
        "dra",
        "superseded DELETE attempted and failed",
        || hits.load(Ordering::SeqCst) >= 1,
    )
    .await;
    assert!(
        server.get::<ResourceClaim>("dra", &claim).is_some(),
        "claim survives while its DELETE fails"
    );

    // Restart: the in-memory retry record is gone; the owner Pod lives.
    stop(h).await;
    server.clear_delete_faults();
    let owner = server.get::<Pod>("dra", "restart-pod").unwrap();
    assert!(owner.metadata.deletion_timestamp.is_none());
    let h2 = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    eventually(
        &server,
        "dra",
        "superseded claim deleted after restart from persisted state",
        || server.get::<ResourceClaim>("dra", &claim).is_none(),
    )
    .await;
    let pod_after = server.get::<Pod>("dra", "restart-pod").unwrap();
    assert_eq!(pod_after.metadata.uid, owner.metadata.uid);
    assert_eq!(
        pod_after.status.resource_claim_statuses,
        vec![rk_api_core::PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: None,
        }]
    );

    stop(h2).await;
}

/// A generated claim for `pod`'s template slot `slot` (controller-owned,
/// annotated with the slot), not reserved.
fn owned_generated_claim(name: &str, pod: &Pod, slot: &str) -> ResourceClaim {
    ResourceClaim {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: pod.metadata.namespace.clone(),
            annotations: Some(BTreeMap::from([(
                POD_CLAIM_NAME_ANNOTATION.to_owned(),
                slot.to_owned(),
            )])),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Pod".to_owned(),
                name: pod.metadata.name.clone(),
                uid: pod.metadata.uid.clone(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            }],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    }
}

/// Replaces Pod `name` (as the controller's Pod informer has observed it)
/// with a **new incarnation** (new UID) while Pod watch events are held: the
/// informer keeps serving the old UID. Returns the live replacement.
async fn replace_pod_behind_informer(server: &FakeServer, replacement: Pod) -> Pod {
    let ns = replacement.metadata.namespace.clone();
    let name = replacement.metadata.name.clone();
    let old = server.get::<Pod>(&ns, &name).expect("old incarnation");
    server.hold_watch_events("", "pods");
    server.delete_now::<Pod>(&ns, &name);
    let live = server.create_obj(replacement).await;
    assert_ne!(live.metadata.uid, old.metadata.uid, "a new incarnation");
    live
}

/// [Astra R9 P1-5, unreserved claim] The Pod informer still holds an old
/// incarnation (another UID) of the owner Pod while the live replacement
/// owns — and references — a generated claim. The claim's cleanup must not
/// treat the owner as gone on that UID mismatch: a live GET finds the owner
/// and the claim is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_5_lagging_pod_informer_never_deletes_live_owners_claim() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    // Old incarnation, observed by the informer (no claims).
    server
        .create_obj(Pod {
            metadata: ObjectMeta {
                name: "lag-pod".to_owned(),
                namespace: "dra".to_owned(),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        })
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let live = Box::pin(replace_pod_behind_informer(
        &server,
        pod_with_template("dra", "lag-pod", "gpu", "missing-tpl"),
    ))
    .await;
    let claim = server
        .create_obj(owned_generated_claim("lag-pod-gpu-r10a", &live, "gpu"))
        .await;
    let mut p = server.get::<Pod>("dra", "lag-pod").unwrap();
    p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
        name: "gpu".to_owned(),
        resource_claim_name: Some(claim.metadata.name.clone()),
    }];
    server.update_status_now(p);

    eventually(
        &server,
        "dra",
        "claim cleanup confirmed the owner live",
        || server.gets_of("", "pods", "lag-pod") >= 1,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let kept = server
        .get::<ResourceClaim>("dra", "lag-pod-gpu-r10a")
        .expect("the live owner's claim must NOT be deleted on a stale informer UID");
    assert_eq!(kept.metadata.uid, claim.metadata.uid);
    assert!(kept.metadata.deletion_timestamp.is_none());
    assert_eq!(
        server.deletes_of("resource.k8s.io", "resourceclaims", "lag-pod-gpu-r10a"),
        0
    );

    server.release_watch_events("", "pods");
    stop(h).await;
}

/// [Astra R9 P1-5, reserved claim] Same lagging informer: a claim allocated
/// and reserved for the live replacement Pod (whose UID the informer does not
/// know yet). The reservation (and allocation) must not be stripped on that
/// UID mismatch: a live GET confirms the consumer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_5_lagging_pod_informer_never_strips_live_consumer_reservation() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    server
        .create_obj(Pod {
            metadata: ObjectMeta {
                name: "lag-user".to_owned(),
                namespace: "dra".to_owned(),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        })
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let live = Box::pin(replace_pod_behind_informer(
        &server,
        pod_with_direct_claim("dra", "lag-user", "gpu", "shared-r10b"),
    ))
    .await;
    let mut claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "shared-r10b".to_owned(),
            namespace: "dra".to_owned(),
            finalizers: vec![DELETE_PROTECTION_FINALIZER.to_owned()],
            ..ObjectMeta::default()
        },
        ..ResourceClaim::default()
    };
    claim.status.allocation = Some(Box::new(sample_allocation()));
    claim.status.reserved_for = vec![ResourceClaimConsumerReference {
        api_group: String::new(),
        resource: "pods".to_owned(),
        name: "lag-user".to_owned(),
        uid: live.metadata.uid.clone(),
    }];
    server.create_obj(claim).await;

    eventually(
        &server,
        "dra",
        "reservation check confirmed the consumer live",
        || server.gets_of("", "pods", "lag-user") >= 1,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let kept = server.get::<ResourceClaim>("dra", "shared-r10b").unwrap();
    assert!(
        kept.status
            .reserved_for
            .iter()
            .any(|r| r.uid == live.metadata.uid),
        "the live consumer's reservation must NOT be stripped on a stale informer UID"
    );
    assert!(
        kept.status.allocation.is_some(),
        "the allocation of a claim in use must be kept"
    );

    server.release_watch_events("", "pods");
    stop(h).await;
}

/// [Astra R9 P1-6, R10 P1-3] The cleanup of a superseded generated claim
/// read the owner Pod (claim unreferenced) — then, before its DELETE lands,
/// another writer assigns that claim to another slot (a Pod status write:
/// the claim's resourceVersion is unchanged, so the DELETE preconditions
/// still hold). The claim is never lost under the slot: the DELETE only
/// makes it terminating under the cleanup hold. But a terminating claim can
/// never be scheduled (the scheduler rejects it as `DraClaimNotFound`), so
/// the controller re-resolves the slot to a fresh, usable claim and only
/// then finishes the terminating claim's deletion: the Pod ends up with a
/// non-terminating, owned claim the scheduler accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_6_slot_reassignment_racing_superseded_delete_never_loses_claim() {
    use std::sync::{Arc, Mutex};

    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    server.create_obj(template("dra", "tpl-b")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let claims: Arc<Mutex<Option<(String, String)>>> = Arc::default();
    let reassigned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (claims_c, reassigned_c) = (Arc::clone(&claims), Arc::clone(&reassigned));
    // 1. The controller's slot publication races a writer that waives slot
    //    `a`: the claim created for `a` becomes superseded.
    server.on_write("", "pods/status", "race-pod", move |srv| {
        let claim_a = generated_claim_for_slot(srv, "dra", "a").expect("claim for slot a");
        let claim_b = generated_claim_for_slot(srv, "dra", "b").expect("claim for slot b");
        let mut p = srv.get::<Pod>("dra", "race-pod").unwrap();
        p.status.resource_claim_statuses = vec![
            rk_api_core::PodResourceClaimStatus {
                name: "a".to_owned(),
                resource_claim_name: None,
            },
            rk_api_core::PodResourceClaimStatus {
                name: "b".to_owned(),
                resource_claim_name: Some(claim_b.clone()),
            },
        ];
        srv.update_status_now(p);
        // 2. Right when the superseded claim's DELETE arrives (after the
        //    cleanup's Pod read), the writer assigns it to slot `b`.
        let claim_a_c = claim_a.clone();
        let reassigned = Arc::clone(&reassigned_c);
        srv.on_delete("resource.k8s.io", "resourceclaims", &claim_a, move |srv| {
            let mut p = srv.get::<Pod>("dra", "race-pod").unwrap();
            p.status.resource_claim_statuses = vec![
                rk_api_core::PodResourceClaimStatus {
                    name: "a".to_owned(),
                    resource_claim_name: None,
                },
                rk_api_core::PodResourceClaimStatus {
                    name: "b".to_owned(),
                    resource_claim_name: Some(claim_a_c),
                },
            ];
            srv.update_status_now(p);
            reassigned.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        *claims_c.lock().unwrap() = Some((claim_a, claim_b));
    });

    let mut race_pod = Pod {
        metadata: ObjectMeta {
            name: "race-pod".to_owned(),
            namespace: "dra".to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    race_pod.spec.resource_claims = vec![
        PodResourceClaim {
            name: "a".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-a".to_owned()),
        },
        PodResourceClaim {
            name: "b".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl-b".to_owned()),
        },
    ];
    server.create_obj(race_pod).await;

    eventually(
        &server,
        "dra",
        "superseded DELETE raced the reassignment",
        || reassigned.load(std::sync::atomic::Ordering::SeqCst),
    )
    .await;
    let (claim_a, _claim_b) = claims.lock().unwrap().clone().unwrap();
    assert!(server.deletes_of("resource.k8s.io", "resourceclaims", &claim_a) >= 1);
    let slot_b = |srv: &FakeServer| {
        srv.get::<Pod>("dra", "race-pod").and_then(|p| {
            p.status
                .resource_claim_statuses
                .iter()
                .find(|s| s.name == "b")
                .and_then(|s| s.resource_claim_name.clone())
        })
    };
    // Exactly what the scheduler's PreFilter requires of a template slot's
    // claim (anything else is `DraClaimNotFound`): it exists, is not
    // terminating, and is controller-owned by the Pod.
    let usable = |srv: &FakeServer, name: &str| {
        let pod_uid = srv
            .get::<Pod>("dra", "race-pod")
            .map(|p| p.metadata.uid)
            .unwrap_or_default();
        srv.get::<ResourceClaim>("dra", name).is_some_and(|c| {
            let input = rk_scheduler::resource_claim_to_input(&c);
            !input.deleting && input.owner_pod_uid.as_deref() == Some(pod_uid.as_str())
        })
    };
    eventually(
        &server,
        "dra",
        "slot b re-resolved to a usable claim and the terminating claim deleted",
        || {
            slot_b(&server).is_some_and(|b| b != claim_a && usable(&server, &b))
                && server.get::<ResourceClaim>("dra", &claim_a).is_none()
        },
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    let pod_after = server.get::<Pod>("dra", "race-pod").unwrap();
    for st in &pod_after.status.resource_claim_statuses {
        if let Some(name) = st.resource_claim_name.as_deref() {
            assert!(
                usable(&server, name),
                "slot {} must name an existing, non-terminating, owned claim, not {name}",
                st.name
            );
        }
    }
    let b = slot_b(&server).expect("slot b stays resolved");
    assert_ne!(b, claim_a, "slot b no longer names the terminating claim");
    assert!(
        server.get::<ResourceClaim>("dra", &claim_a).is_none(),
        "the terminating claim {claim_a} is released once no slot names it"
    );

    stop(h).await;
}

/// [Astra R9 P1-7] The claim of a live Pod was reconciled (and kept) while
/// the Pod referenced it; then another writer waives its slot. Only the Pod
/// changes — no claim event follows — so the Pod watch must enqueue the
/// now superseded generated claim, which is then deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_7_slot_waiver_on_live_pod_enqueues_and_deletes_superseded_claim() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-a")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    server
        .create_obj(pod_with_template("dra", "waive-pod", "gpu", "tpl-a"))
        .await;
    eventually(&server, "dra", "slot published", || {
        server.get::<Pod>("dra", "waive-pod").is_some_and(|p| {
            p.status
                .resource_claim_statuses
                .iter()
                .any(|s| s.name == "gpu" && s.resource_claim_name.is_some())
        })
    })
    .await;
    let claim = generated_claim_for_slot(&server, "dra", "gpu").expect("generated claim");
    // Let the claim's own reconciliation run (and keep it) first.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(server.get::<ResourceClaim>("dra", &claim).is_some());

    let mut p = server.get::<Pod>("dra", "waive-pod").unwrap();
    p.status.resource_claim_statuses = vec![rk_api_core::PodResourceClaimStatus {
        name: "gpu".to_owned(),
        resource_claim_name: None,
    }];
    server.update_status_now(p);

    eventually(&server, "dra", "waived slot's claim deleted", || {
        server.get::<ResourceClaim>("dra", &claim).is_none()
    })
    .await;
    let pod_after = server.get::<Pod>("dra", "waive-pod").unwrap();
    assert!(
        pod_after.metadata.deletion_timestamp.is_none(),
        "the Pod lives on"
    );

    stop(h).await;
}

/// [Astra R9 P1-8] Controller restart: a scheduled Pod held by a finalizer
/// is terminating and its template slot was never published (missing
/// `resourceClaimStatuses` entry) — a terminating Pod's slots never will
/// be. Its generated claim is not `Keep`: the restarted controller deletes
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_8_terminating_pod_with_unpublished_slot_releases_claim_after_restart() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;
    stop(h).await;

    let mut term = pod_with_template("dra", "unpub-term", "gpu", "missing-tpl");
    term.metadata.finalizers = vec!["example.com/hold".to_owned()];
    term.spec.node_name = "node-1".to_owned();
    let term = server.create_obj(term).await;
    server
        .create_obj(owned_generated_claim("unpub-term-gpu-r10e", &term, "gpu"))
        .await;
    server.delete_now::<Pod>("dra", "unpub-term");
    let p = server.get::<Pod>("dra", "unpub-term").unwrap();
    assert!(p.metadata.deletion_timestamp.is_some(), "terminating");
    assert!(
        p.status.resource_claim_statuses.is_empty(),
        "slot unpublished"
    );

    let h2 = start(&server, base_config(&[ControllerName::ResourceClaim])).await;
    eventually(
        &server,
        "dra",
        "unpublished claim of a terminating scheduled Pod deleted",
        || {
            server
                .get::<ResourceClaim>("dra", "unpub-term-gpu-r10e")
                .is_none()
        },
    )
    .await;
    assert!(
        server.get::<Pod>("dra", "unpub-term").is_some(),
        "the Pod itself is still held by its finalizer"
    );

    stop(h2).await;
}

/// The claim slot `gpu` of Pod `dra/pod` names, if any.
fn r12_slot(srv: &FakeServer, pod: &str) -> Option<String> {
    srv.get::<Pod>("dra", pod).and_then(|p| {
        p.status
            .resource_claim_statuses
            .iter()
            .find(|s| s.name == "gpu")
            .and_then(|s| s.resource_claim_name.clone())
    })
}

/// Names of every claim controller-owned by the Pod with UID `uid`.
fn r12_owned_claims(srv: &FakeServer, uid: &str) -> Vec<String> {
    srv.list::<ResourceClaim>(Some("dra"))
        .into_iter()
        .filter(|c| c.metadata.owner_references.iter().any(|o| o.uid == uid))
        .map(|c| c.metadata.name)
        .collect()
}

/// [R12] Creates `pod` (template slot `gpu`) and waits for its published
/// generated claim. Returns the live Pod and the claim name.
async fn r12_published(server: &FakeServer, pod: Pod) -> (Pod, String) {
    let pod = server.create_obj(pod).await;
    let name = pod.metadata.name.clone();
    eventually(server, "dra", "generated claim published", || {
        r12_slot(server, &name).is_some()
    })
    .await;
    let claim = r12_slot(server, &name).unwrap();
    (pod, claim)
}

/// [R12] With claim watch events held (the controller sees the result in
/// one burst), makes `claim` allocated, reserved for `pod` and
/// delete-protected (`held`: also under [`SUPERSEDED_CLEANUP_FINALIZER`]),
/// then deletes it: terminating, but still available to the Pod.
fn r12_make_terminating(server: &FakeServer, pod: &Pod, claim: &str, held: bool) {
    server.hold_watch_events("resource.k8s.io", "resourceclaims");
    let mut c = server.get::<ResourceClaim>("dra", claim).unwrap();
    c.metadata
        .finalizers
        .push(DELETE_PROTECTION_FINALIZER.to_owned());
    if held {
        c.metadata
            .finalizers
            .push(SUPERSEDED_CLEANUP_FINALIZER.to_owned());
    }
    let mut c = server.update_now(c);
    c.status.allocation = Some(Box::new(sample_allocation()));
    c.status.reserved_for = vec![ResourceClaimConsumerReference {
        api_group: String::new(),
        resource: "pods".to_owned(),
        name: pod.metadata.name.clone(),
        uid: pod.metadata.uid.clone(),
    }];
    server.update_status_now(c);
    server.delete_now::<ResourceClaim>("dra", claim);
    let c = server.get::<ResourceClaim>("dra", claim).unwrap();
    assert!(c.metadata.deletion_timestamp.is_some(), "terminating");
    server.release_watch_events("resource.k8s.io", "resourceclaims");
}

/// A template Pod `name` (slot `gpu` on `tpl-r12`), bound to `node-1`.
fn r12_bound_pod(name: &str) -> Pod {
    let mut p = pod_with_template("dra", name, "gpu", "tpl-r12");
    "node-1".clone_into(&mut p.spec.node_name);
    p
}

/// [Astra R11 P1-2, bound Pod] An allocated generated claim reserved for a
/// **bound** Pod gets a `deletionTimestamp` while its protection finalizer
/// keeps it available to that Pod. The controller must not re-resolve the
/// bound Pod's slot to an unallocated replacement: the slot keeps naming the
/// allocated claim and no replacement is created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_p1_2_bound_pod_keeps_terminating_allocated_claim() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-r12")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let (pod, claim) = Box::pin(r12_published(&server, r12_bound_pod("bound-r12"))).await;
    r12_make_terminating(&server, &pod, &claim, false);

    consistently(
        "the bound Pod's slot keeps its allocated (terminating) claim",
        std::time::Duration::from_millis(400),
        || {
            r12_slot(&server, "bound-r12").as_deref() == Some(claim.as_str())
                && r12_owned_claims(&server, &pod.metadata.uid) == std::slice::from_ref(&claim)
        },
    )
    .await;
    let kept = server.get::<ResourceClaim>("dra", &claim).unwrap();
    assert!(kept.status.allocation.is_some(), "still allocated");
    assert!(
        kept.status
            .reserved_for
            .iter()
            .any(|r| r.uid == pod.metadata.uid),
        "still reserved for the bound Pod"
    );

    stop(h).await;
}

/// [Astra R11 P1-2, bound before the `/status` retry] An unbound Pod's
/// allocated generated claim gets a `deletionTimestamp`: the controller
/// creates a replacement and publishes it — but the Pod gets bound right
/// before that `/status` write (`409`). The conflict retry sees the fresh,
/// bound Pod and aborts the replacement: the slot keeps the allocated claim
/// and the unpublished replacement is cleaned up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_p1_2_pod_bound_before_status_retry_keeps_allocated_claim() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-r12")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    let (pod, claim) = Box::pin(r12_published(
        &server,
        pod_with_template("dra", "late-r12", "gpu", "tpl-r12"),
    ))
    .await;
    // The replacement's slot publication races a binding of the Pod.
    let bound = Arc::new(AtomicBool::new(false));
    let bound_c = Arc::clone(&bound);
    server.on_write("", "pods/status", "late-r12", move |srv| {
        let mut p = srv.get::<Pod>("dra", "late-r12").unwrap();
        p.spec.node_name = "node-1".to_owned();
        srv.update_now(p);
        bound_c.store(true, Ordering::SeqCst);
    });
    r12_make_terminating(&server, &pod, &claim, false);

    eventually(
        &server,
        "dra",
        "the replacement raced the binding and was cleaned up",
        || {
            bound.load(Ordering::SeqCst)
                && r12_owned_claims(&server, &pod.metadata.uid) == std::slice::from_ref(&claim)
        },
    )
    .await;
    consistently(
        "the bound Pod's slot keeps its allocated (terminating) claim",
        std::time::Duration::from_millis(300),
        || r12_slot(&server, "late-r12").as_deref() == Some(claim.as_str()),
    )
    .await;
    let p = server.get::<Pod>("dra", "late-r12").unwrap();
    assert_eq!(p.spec.node_name, "node-1", "the Pod is bound");
    assert!(
        server
            .get::<ResourceClaim>("dra", &claim)
            .is_some_and(|c| c.status.allocation.is_some()),
        "the bound Pod's allocated claim is kept"
    );

    stop(h).await;
}

/// [Astra R11 P1-3] A bound Pod's held (superseded-cleanup) generated claim
/// is terminating: kept while the Pod runs. Then the Pod becomes terminal
/// (`Succeeded` / `Failed`) and **stays** in the API, still naming the claim
/// in its slot — `sync_pod` skips it, so the slot never moves. The live-read
/// owner is done: the hold is released and the claim finishes deleting
/// instead of retrying forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_p1_3_retained_terminal_pod_releases_held_claim() {
    let server = FakeServer::new();
    make_ns(&server, "dra").await;
    server.create_obj(template("dra", "tpl-r12")).await;
    let h = start(&server, base_config(&[ControllerName::ResourceClaim])).await;

    for (name, phase) in [("done-ok-r12", "Succeeded"), ("done-err-r12", "Failed")] {
        let (pod, claim) = Box::pin(r12_published(&server, r12_bound_pod(name))).await;
        r12_make_terminating(&server, &pod, &claim, true);
        consistently(
            "the running Pod's held claim is kept",
            std::time::Duration::from_millis(250),
            || server.get::<ResourceClaim>("dra", &claim).is_some(),
        )
        .await;

        let mut p = server.get::<Pod>("dra", name).unwrap();
        p.status.phase = phase.to_owned();
        server.update_status_now(p);
        eventually(
            &server,
            "dra",
            "the terminal Pod's held claim finishes deleting",
            || server.get::<ResourceClaim>("dra", &claim).is_none(),
        )
        .await;
        let p = server
            .get::<Pod>("dra", name)
            .expect("the terminal Pod is retained");
        assert_eq!(p.status.phase, phase);
        assert_eq!(
            r12_slot(&server, name).as_deref(),
            Some(claim.as_str()),
            "the {phase} Pod still names the claim"
        );
    }

    stop(h).await;
}
