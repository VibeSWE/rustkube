//! Node registration, node status and Lease heartbeat (409 / 404 recovery).

use std::sync::Arc;
use std::time::Duration;

use rk_api_coordination::Lease;
use rk_api_core::core_v1 as v1;
use rk_client_api::{ClientError, Identity, RequestContext};
use rk_kubelet::config::TaintSpec;
use rk_kubelet::fake::{FakeApiServer, FakeVerb};
use rk_kubelet::lease::{LeaseController, LeaseOutcome};
use rk_kubelet::node::{HealthSnapshot, NodeStatusOutcome, NodeStatusReporter, register_node};
use rk_kubelet::{ManualClock, SharedClock};

use crate::harness::{Harness, NODE, base_wall, config, wait_until};

fn node_condition(n: &v1::Node, ty: &str) -> Option<(String, String)> {
    n.status
        .conditions
        .iter()
        .find(|c| c.type_ == ty)
        .map(|c| (c.status.clone(), c.reason.clone()))
}

/// F-292 (upstream node e2e `mount_rro_linux_test.go` `supportsRRO` reads
/// `runtimeHandlers[name == ""].features.recursiveReadOnlyMounts`): the
/// node advertises every runtime handler with the recursive read-only and
/// user-namespace support the kubelet enforces for it.
#[tokio::test(start_paused = true)]
async fn node_status_advertises_runtime_handler_features() {
    let h = Harness::start().await;
    h.rt.set_recursive_read_only(true);
    h.rt.set_runtime_handler("kata", true);
    let features = |n: &v1::Node| {
        n.status
            .runtime_handlers
            .iter()
            .map(|r| {
                let f = r.features.as_deref().cloned().unwrap_or_default();
                (
                    r.name.clone(),
                    f.recursive_read_only_mounts,
                    f.user_namespaces,
                )
            })
            .collect::<Vec<_>>()
    };
    let want = [
        (String::new(), Some(true), Some(false)),
        ("kata".to_owned(), Some(false), Some(true)),
    ];
    wait_until("runtimeHandlers", Duration::from_secs(60), || {
        h.api
            .get::<v1::Node>("", NODE)
            .is_some_and(|n| features(&n) == want)
    })
    .await;
    let node = h.api.get::<v1::Node>("", NODE).expect("node status");
    // The API server and the scheduler read what the kubelet can do here.
    let declared = &node.status.declared_features;
    assert!(
        [
            "DRAOptionalNodeOperations",
            "RestartAllContainersOnContainerExits"
        ]
        .iter()
        .all(|f| declared.iter().any(|d| d == f)),
        "{declared:?}"
    );
    // The kubelet endpoint refuses `WebSocket` upgrades, so the API server
    // must keep translating them.
    assert!(
        declared.iter().all(|d| d != "ExtendWebSocketsToKubelet"),
        "{declared:?}"
    );
    assert!(declared.is_sorted(), "{declared:?}");
    assert_eq!(
        node.status
            .features
            .as_deref()
            .and_then(|f| f.supplemental_groups_policy),
        Some(true)
    );
    // Astra 6.3 H5: capability reporting follows the runtime dynamically.
    h.rt.set_supplemental_groups_policy(Some(false));
    wait_until(
        "supplementalGroupsPolicy=false",
        Duration::from_secs(60),
        || {
            h.api.get::<v1::Node>("", NODE).is_some_and(|n| {
                n.status
                    .features
                    .as_deref()
                    .and_then(|f| f.supplemental_groups_policy)
                    == Some(false)
            })
        },
    )
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn registers_node_with_capacity_labels_conditions_and_taints() {
    let mut cfg = config();
    cfg.taints = vec![TaintSpec {
        key: "node.rustkube.io/worker".to_owned(),
        value: "true".to_owned(),
        effect: "NoSchedule".to_owned(),
    }];
    let h = Harness::start_with(cfg).await;
    let n = h.api.get::<v1::Node>("", NODE).expect("node registered");
    let labels = n.metadata.labels.clone().unwrap_or_default();
    assert_eq!(
        labels.get("kubernetes.io/hostname").map(String::as_str),
        Some(NODE)
    );
    assert_eq!(
        labels.get("kubernetes.io/os").map(String::as_str),
        Some("linux")
    );
    assert!(labels.contains_key("kubernetes.io/arch"));
    assert_eq!(n.spec.taints.len(), 1);
    let cap = n.status.capacity.clone().unwrap_or_default();
    for k in ["cpu", "memory", "pods", "ephemeral-storage"] {
        assert!(cap.contains_key(k), "capacity {k}");
    }
    assert!(
        n.status
            .allocatable
            .as_ref()
            .is_some_and(|a| a.contains_key("cpu"))
    );
    assert!(
        n.status
            .addresses
            .iter()
            .any(|a| a.type_ == "InternalIP" && a.address == "192.168.1.10")
    );
    assert!(n.status.addresses.iter().any(|a| a.type_ == "Hostname"));
    assert_eq!(n.status.node_info.kubelet_version, "v1.38.0-rustkube");
    assert_eq!(
        n.status.node_info.running_in_user_namespace,
        rk_kubelet::host_probe::running_in_user_namespace()
    );
    assert_eq!(
        n.status.node_info.running_in_user_namespace.is_some(),
        cfg!(target_os = "linux")
    );
    #[cfg(target_os = "linux")]
    {
        assert!(
            !n.status.node_info.kernel_version.is_empty()
                && n.status.node_info.kernel_version != "<unknown>",
            "expected real kernelVersion, got {:?}",
            n.status.node_info.kernel_version
        );
        assert!(
            !n.status.node_info.os_image.is_empty() && n.status.node_info.os_image != "<unknown>",
            "expected real osImage, got {:?}",
            n.status.node_info.os_image
        );
    }
    assert_eq!(n.status.daemon_endpoints.kubelet_endpoint.port, 10250);
    for ty in [
        "MemoryPressure",
        "DiskPressure",
        "PIDPressure",
        "NetworkUnavailable",
        "Ready",
    ] {
        assert!(node_condition(&n, ty).is_some(), "condition {ty}");
    }
    assert_eq!(
        node_condition(&n, "Ready").map(|c| c.0),
        Some("True".to_owned())
    );
    assert_eq!(
        node_condition(&n, "MemoryPressure"),
        Some(("False".to_owned(), "KubeletHasSufficientMemory".to_owned()))
    );

    // Lease created in kube-node-lease, owned by the Node.
    let lease = h.api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    assert_eq!(lease.spec.holder_identity.as_deref(), Some(NODE));
    assert_eq!(lease.spec.lease_duration_seconds, Some(40));
    assert_eq!(
        lease
            .metadata
            .owner_references
            .first()
            .map(|o| o.uid.clone()),
        Some(n.metadata.uid.clone())
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn node_status_updates_on_condition_transition_and_periodically() {
    let h = Harness::start().await;
    wait_until("initial status", Duration::from_secs(5), || {
        h.kubelet.stats().node_status_updates >= 1
    })
    .await;
    h.kubelet.health().set_memory_pressure(true);
    wait_until("MemoryPressure=True", Duration::from_secs(2), || {
        h.api
            .get::<v1::Node>("", NODE)
            .and_then(|n| node_condition(&n, "MemoryPressure"))
            .is_some_and(|c| c.0 == "True" && c.1 == "KubeletHasInsufficientMemory")
    })
    .await;
    // Runtime readiness comes from the verified health check, not a setter.
    h.rt.set_healthy(false);
    wait_until("Ready=False", Duration::from_secs(30), || {
        h.api
            .get::<v1::Node>("", NODE)
            .and_then(|n| node_condition(&n, "Ready"))
            .is_some_and(|c| c.0 == "False")
    })
    .await;
    // Unchanged status is only re-posted every nodeStatusReportFrequency (5m).
    let before = h.kubelet.stats().node_status_updates;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(h.kubelet.stats().node_status_updates, before);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(h.kubelet.stats().node_status_updates > before);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn node_watch_restores_readiness_after_a_missed_heartbeat() {
    let h = Harness::start().await;
    wait_until("initial status", Duration::from_secs(5), || {
        h.kubelet.stats().node_status_updates >= 1
    })
    .await;
    let mut node = h.api.get::<v1::Node>("", NODE).expect("node");
    let ready = node
        .status
        .conditions
        .iter_mut()
        .find(|c| c.type_ == "Ready")
        .expect("Ready condition");
    assert_eq!(ready.status, "True");
    "Unknown".clone_into(&mut ready.status);
    "NodeStatusUnknown".clone_into(&mut ready.reason);
    h.api.force_update_status(&node).expect("missed heartbeat");
    wait_until("readiness restored", Duration::from_secs(5), || {
        h.api
            .get::<v1::Node>("", NODE)
            .and_then(|n| node_condition(&n, "Ready"))
            .is_some_and(|c| c.0 == "True")
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn lease_is_renewed_every_ten_seconds() {
    let h = Harness::start().await;
    let first = h.api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    tokio::time::sleep(Duration::from_secs(25)).await;
    let later = h.api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    assert!(h.kubelet.stats().lease_renewals >= 3);
    assert_ne!(first.spec.renew_time, later.spec.renew_time);
    assert_eq!(later.metadata.uid, first.metadata.uid);
    h.kubelet.shutdown().await;
}

fn ctx() -> RequestContext {
    RequestContext::new(Identity::node(NODE).expect("id"))
}

#[tokio::test]
async fn lease_advertises_only_a_live_ready_speaker() {
    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let lc = LeaseController::new(NODE, 40, shared);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let normal = Duration::from_secs(10);
    let fast = Duration::from_secs(2);
    assert_eq!(lc.renew_interval(normal), normal);
    lc.track_l2_speaker(rx, fast);
    assert_eq!(lc.renew_interval(normal), fast);
    assert_eq!(lc.renew_interval(fast / 2), fast / 2);
    let ready = || lc.cached().expect("lease").l2_speaker_renewal().is_some();
    lc.renew(&api, &ctx()).await.expect("create");
    assert!(!ready());
    for active in [true, false, true] {
        clock.advance(Duration::from_secs(10));
        tx.send_replace(active);
        lc.renew(&api, &ctx()).await.expect("renew");
        assert_eq!(ready(), active);
    }
    drop(tx);
    assert_eq!(lc.renew_interval(normal), normal);
    clock.advance(Duration::from_secs(10));
    lc.renew(&api, &ctx()).await.expect("speaker exited");
    assert!(!ready());
}

#[tokio::test]
async fn lease_conflict_refetches_and_missing_lease_is_recreated() {
    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let lc = LeaseController::new(NODE, 40, shared);
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("create"),
        LeaseOutcome::Created
    );
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("renew"),
        LeaseOutcome::Renewed
    );

    // Someone else wrote the lease: the cached RV is stale → 409 → refetch.
    let mut other = api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    other
        .metadata
        .labels
        .get_or_insert_with(Default::default)
        .insert("touched".to_owned(), "yes".to_owned());
    api.force_update(&other).expect("out-of-band write");
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("recover"),
        LeaseOutcome::RecoveredConflict
    );
    let l = api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    assert_eq!(
        l.metadata
            .labels
            .as_ref()
            .and_then(|m| m.get("touched"))
            .map(String::as_str),
        Some("yes"),
        "refetch preserves foreign changes"
    );
    assert_eq!(l.spec.holder_identity.as_deref(), Some(NODE));

    // Lease deleted: update → 404 → create.
    api.delete::<Lease>("kube-node-lease", NODE, None)
        .expect("delete");
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("recreate"),
        LeaseOutcome::Created
    );
    assert!(api.get::<Lease>("kube-node-lease", NODE).is_some());

    // Injected transient 409 on compact renew patch is also recovered.
    api.inject_fault(
        FakeVerb::Patch,
        "leases",
        ClientError::from_status(rk_api_meta::Status::conflict(
            rk_api_meta::GroupResource {
                group: "coordination.k8s.io",
                resource: "leases",
            },
            NODE,
            "injected",
        )),
    );
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("recover injected"),
        LeaseOutcome::RecoveredConflict
    );
}

fn forbidden_taint_change() -> ClientError {
    ClientError::from_status(rk_api_meta::Status::forbidden(
        rk_api_meta::GroupResource {
            group: "",
            resource: "nodes",
        },
        NODE,
        "node \"node-1\" is not allowed to modify taints",
    ))
}

/// Upstream `NodeRestriction` admits a `nodes/status` PUT before the
/// resourceVersion check, so a PUT carrying a spec that went stale (the
/// node-lifecycle controller added a taint after our GET) is answered with
/// `403`, not `409`: the reporter refetches and retries it like a conflict,
/// and only a persistent `403` fails after the retry budget.
#[tokio::test]
async fn node_status_put_racing_a_taint_change_refetches_like_a_conflict() {
    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let cfg = config();
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    register_node(&api, &ctx(), &cfg, ready, base_wall())
        .await
        .expect("register");

    api.inject_fault(FakeVerb::UpdateStatus, "nodes", forbidden_taint_change());
    let mut reporter = NodeStatusReporter::default();
    let now = base_wall() + Duration::from_secs(1);
    assert_eq!(
        reporter
            .sync(&api, &ctx(), &cfg, ready, now)
            .await
            .expect("403 on a stale spec is refetched and retried"),
        NodeStatusOutcome::Updated
    );
    let n = api.get::<v1::Node>("", NODE).expect("node");
    assert_eq!(
        node_condition(&n, "Ready").map(|c| c.0),
        Some("True".to_owned())
    );

    for _ in 0..5 {
        api.inject_fault(FakeVerb::UpdateStatus, "nodes", forbidden_taint_change());
    }
    let mut fresh = NodeStatusReporter::default();
    let later = base_wall() + Duration::from_secs(2);
    let e = fresh
        .sync(&api, &ctx(), &cfg, ready, later)
        .await
        .expect_err("a persistent 403 still fails");
    assert!(e.api_error().is_some_and(ClientError::is_forbidden), "{e}");
}

#[tokio::test(start_paused = true)]
async fn node_status_skipped_ticks_issue_zero_gets_and_patch_reduces_bytes() {
    use rk_api_meta::wellknown::{Format, Quantity};
    use rk_client_api::{ContentFormat, ResourceObject};
    use rk_kubelet::Clock as _;
    use rk_kubelet::api::Typed;

    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let cfg = config();
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    let mut node = register_node(&api, &ctx(), &cfg, ready, base_wall())
        .await
        .expect("register");
    // Simulate a realistic node carrying cached container images, annotations,
    // taints, and extended resources.
    node.metadata.annotations = Some(
        (0..15)
            .map(|i| (format!("example.com/annotation-{i}"), "x".repeat(120)))
            .collect(),
    );
    node.spec.taints.push(v1::Taint {
        key: "dedicated".to_owned(),
        value: "gpu".to_owned(),
        effect: "NoSchedule".to_owned(),
        time_added: None,
    });
    api.force_update(&node).expect("add node metadata/taints");
    node.status
        .capacity
        .get_or_insert_with(Default::default)
        .insert(
            "example.com/gpu".to_owned(),
            Quantity::new(4, Format::DecimalSI),
        );
    node.status
        .allocatable
        .get_or_insert_with(Default::default)
        .insert(
            "example.com/gpu".to_owned(),
            Quantity::new(4, Format::DecimalSI),
        );
    node.status.images = (0..40)
        .map(|i| v1::ContainerImage {
            names: Some(vec![
                format!(
                    "registry.example.com/team/service-{i}@sha256:{}",
                    "a".repeat(64)
                ),
                format!("registry.example.com/team/service-{i}:v1.2.{i}"),
            ]),
            size_bytes: 50_000_000,
        })
        .collect();
    let live = api.force_update_status(&node).expect("add node images");
    let full_put_bytes = Typed(live)
        .encode(ContentFormat::Json)
        .expect("encode full node")
        .as_slice()
        .len();

    let mut reporter = NodeStatusReporter::default();
    let vols = vec!["csi-driver/vol-1".to_owned()];
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        reporter
            .sync_with_volumes(&api, &ctx(), &cfg, ready, clock.now(), &vols)
            .await
            .expect("initial sync"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), 0);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 1);
    let patch_bytes = api
        .last_request_bytes(FakeVerb::PatchStatus, "nodes")
        .expect("patch bytes");
    assert!(
        patch_bytes * 5 < full_put_bytes,
        "expected >80% reduction: patch={patch_bytes}B vs full_put={full_put_bytes}B"
    );

    // 29 skipped 10s ticks (< 300s report frequency): ZERO GETs, ZERO PATCHes.
    let gets_before = api.count(FakeVerb::Get, "nodes");
    let patches_before = api.count(FakeVerb::PatchStatus, "nodes");
    for _ in 0..29 {
        tokio::time::sleep(Duration::from_secs(10)).await;
        clock.advance(Duration::from_secs(10));
        assert_eq!(
            reporter
                .sync_with_volumes(&api, &ctx(), &cfg, ready, clock.now(), &vols)
                .await
                .expect("skipped tick"),
            NodeStatusOutcome::Skipped
        );
    }
    assert_eq!(
        api.count(FakeVerb::Get, "nodes"),
        gets_before,
        "skipped NodeStatus ticks must issue 0 GETs"
    );
    assert_eq!(
        api.count(FakeVerb::PatchStatus, "nodes"),
        patches_before,
        "skipped NodeStatus ticks must issue 0 PATCHes"
    );

    // Unmounting the volume triggers an immediate PATCH with 0 GETs and clears volumesInUse
    // while keeping status.images, taints, and extended resources intact.
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        reporter
            .sync_with_volumes(&api, &ctx(), &cfg, ready, clock.now(), &[])
            .await
            .expect("volume unmount sync"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::Get, "nodes"), gets_before);
    assert_eq!(
        api.count(FakeVerb::PatchStatus, "nodes"),
        patches_before + 1
    );
    let after = api.get::<v1::Node>("", NODE).expect("node");
    assert!(after.status.volumes_in_use.is_empty());
    assert_eq!(after.status.images.len(), 40);
    assert_eq!(after.spec.taints.len(), 1);
    assert!(
        after
            .status
            .capacity
            .as_ref()
            .is_some_and(|c| c.contains_key("example.com/gpu"))
    );

    // After 300s (nodeStatusReportFrequency), periodic heartbeat posts with 0 GETs.
    tokio::time::sleep(Duration::from_secs(300)).await;
    clock.advance(Duration::from_secs(300));
    assert_eq!(
        reporter
            .sync_with_volumes(&api, &ctx(), &cfg, ready, clock.now(), &[])
            .await
            .expect("periodic heartbeat"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::Get, "nodes"), gets_before);
    assert_eq!(
        api.count(FakeVerb::PatchStatus, "nodes"),
        patches_before + 2
    );
}

#[tokio::test(start_paused = true)]
async fn compact_node_periodic_heartbeat_uses_typed_put_with_zero_gets_and_zero_patches() {
    use rk_api_meta::wellknown::{Format, Quantity};
    use rk_kubelet::Clock as _;

    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let cfg = config();
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    let mut node = register_node(&api, &ctx(), &cfg, ready, base_wall())
        .await
        .expect("register");
    node.spec.taints.push(v1::Taint {
        key: "role".to_owned(),
        value: "edge".to_owned(),
        effect: "NoSchedule".to_owned(),
        time_added: None,
    });
    api.force_update(&node).expect("add taint");
    node.status
        .capacity
        .get_or_insert_with(Default::default)
        .insert(
            "example.com/fpga".to_owned(),
            Quantity::new(1, Format::DecimalSI),
        );
    node.status
        .allocatable
        .get_or_insert_with(Default::default)
        .insert(
            "example.com/fpga".to_owned(),
            Quantity::new(1, Format::DecimalSI),
        );
    node.status.conditions.push(v1::NodeCondition {
        type_: "KernelDeadlock".to_owned(),
        status: "False".to_owned(),
        reason: "KernelHasNoDeadlock".to_owned(),
        message: "ok".to_owned(),
        ..v1::NodeCondition::default()
    });
    node.status.addresses.push(v1::NodeAddress {
        type_: "ExternalIP".to_owned(),
        address: "198.51.100.5".to_owned(),
    });
    api.force_update_status(&node).expect("seed status");

    let mut reporter = NodeStatusReporter::default();
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        reporter
            .sync(&api, &ctx(), &cfg, ready, clock.now())
            .await
            .expect("initial compact sync"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), 1);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 0);

    let first_ready = api
        .get::<v1::Node>("", NODE)
        .expect("node after first sync")
        .status
        .conditions
        .into_iter()
        .find(|c| c.type_ == "Ready")
        .expect("Ready condition");

    // 29 skipped 10s ticks (< 300s): 0 GETs, 0 PUTs, 0 PATCHes.
    let gets_before = api.count(FakeVerb::Get, "nodes");
    let puts_before = api.count(FakeVerb::UpdateStatus, "nodes");
    for _ in 0..29 {
        tokio::time::sleep(Duration::from_secs(10)).await;
        clock.advance(Duration::from_secs(10));
        assert_eq!(
            reporter
                .sync(&api, &ctx(), &cfg, ready, clock.now())
                .await
                .expect("skipped tick"),
            NodeStatusOutcome::Skipped
        );
    }
    assert_eq!(api.count(FakeVerb::Get, "nodes"), gets_before);
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), puts_before);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 0);

    // At 300s, periodic heartbeat refreshes via typed PUT with 0 GETs and 0 PATCHes.
    tokio::time::sleep(Duration::from_secs(300)).await;
    clock.advance(Duration::from_secs(300));
    assert_eq!(
        reporter
            .sync(&api, &ctx(), &cfg, ready, clock.now())
            .await
            .expect("periodic 300s heartbeat"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::Get, "nodes"), gets_before);
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), puts_before + 1);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 0);

    let after = api.get::<v1::Node>("", NODE).expect("node after 300s sync");
    let second_ready = after
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .expect("Ready condition");
    assert_eq!(second_ready.status, "True");
    assert_eq!(
        second_ready.last_transition_time,
        first_ready.last_transition_time
    );
    assert!(second_ready.last_heartbeat_time > first_ready.last_heartbeat_time);
    assert!(
        after
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "KernelDeadlock")
    );
    assert!(
        after
            .status
            .addresses
            .iter()
            .any(|a| a.type_ == "ExternalIP" && a.address == "198.51.100.5")
    );
    assert_eq!(after.spec.taints.len(), 1);
    assert!(
        after
            .status
            .allocatable
            .as_ref()
            .is_some_and(|a| a.contains_key("example.com/fpga"))
    );
}

#[tokio::test]
async fn lease_steady_state_renewal_uses_compact_patch_and_falls_back_on_owner_change() {
    use rk_client_api::{ContentFormat, ResourceObject};
    use rk_kubelet::api::Typed;

    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let lc = LeaseController::new(NODE, 40, shared);
    lc.set_node_uid("node-uid-1");
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("create"),
        LeaseOutcome::Created
    );
    // Attach realistic metadata (labels + annotations) out-of-band, then refetch once.
    let mut stored = api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    stored.metadata.annotations = Some(
        (0..6)
            .map(|i| (format!("example.com/meta-{i}"), "v".repeat(64)))
            .collect(),
    );
    stored.metadata.labels = Some(std::collections::BTreeMap::from([(
        "kubernetes.io/hostname".to_owned(),
        NODE.to_owned(),
    )]));
    let live = api.force_update(&stored).expect("annotate lease");
    let full_put_bytes = Typed(live)
        .encode(ContentFormat::Json)
        .expect("encode full lease")
        .as_slice()
        .len();

    // Conflict recovery refetches the annotated lease, then steady-state renewals use compact PATCH.
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("recover"),
        LeaseOutcome::RecoveredConflict
    );
    let gets_before = api.count(FakeVerb::Get, "leases");
    let updates_before = api.count(FakeVerb::Update, "leases");
    let patches_before = api.count(FakeVerb::Patch, "leases");

    for _ in 0..3 {
        clock.advance(Duration::from_secs(10));
        assert_eq!(
            lc.renew(&api, &ctx()).await.expect("steady renew"),
            LeaseOutcome::Renewed
        );
    }
    assert_eq!(api.count(FakeVerb::Get, "leases"), gets_before);
    assert_eq!(api.count(FakeVerb::Update, "leases"), updates_before);
    assert_eq!(api.count(FakeVerb::Patch, "leases"), patches_before + 3);
    let patch_bytes = api
        .last_request_bytes(FakeVerb::Patch, "leases")
        .expect("lease patch bytes");
    assert!(
        patch_bytes < 140 && patch_bytes * 5 < full_put_bytes,
        "expected compact renewTime patch: patch={patch_bytes}B vs full_put={full_put_bytes}B"
    );

    // Changing Node UID falls back cleanly to PUT to rewrite ownerReferences,
    // then resumes compact PATCH on subsequent renewals.
    lc.set_node_uid("node-uid-2");
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("rewrite owner"),
        LeaseOutcome::Renewed
    );
    assert_eq!(api.count(FakeVerb::Update, "leases"), updates_before + 1);
    let updated = api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    assert_eq!(
        updated
            .metadata
            .owner_references
            .first()
            .map(|r| r.uid.as_str()),
        Some("node-uid-2")
    );
    assert_eq!(
        updated
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("kubernetes.io/hostname"))
            .map(String::as_str),
        Some(NODE)
    );

    clock.advance(Duration::from_secs(10));
    assert_eq!(
        lc.renew(&api, &ctx()).await.expect("resume patch"),
        LeaseOutcome::Renewed
    );
    assert_eq!(api.count(FakeVerb::Patch, "leases"), patches_before + 4);
}

#[tokio::test(start_paused = true)]
async fn extended_resource_added_to_capacity_propagates_to_allocatable_via_watch() {
    use rk_api_meta::wellknown::{Format, Quantity};

    let h = Harness::build(config());
    h.kubelet.start().await.expect("start");
    wait_until("initial status", Duration::from_secs(30), || {
        h.kubelet.stats().node_status_updates >= 1
    })
    .await;

    // External writer adds an extended resource to status.capacity only
    // (as upstream e2e SchedulerPredicates pod-overhead test does).
    let mut node = h.api.get::<v1::Node>("", NODE).expect("node");
    node.status
        .capacity
        .get_or_insert_with(Default::default)
        .insert(
            "example.com/beardsecond".to_owned(),
            Quantity::new(1000, Format::DecimalSI),
        );
    h.api.force_update_status(&node).expect("set capacity");

    // Must propagate promptly via node watch (well under the 300s report frequency).
    wait_until("allocatable populated", Duration::from_secs(15), || {
        h.api
            .get::<v1::Node>("", NODE)
            .and_then(|n| n.status.allocatable)
            .and_then(|a| a.get("example.com/beardsecond").cloned())
            .and_then(|q| q.as_milli_i64())
            == Some(1_000_000)
    })
    .await;

    // Removing the extended resource from capacity clears it from allocatable.
    let mut node = h.api.get::<v1::Node>("", NODE).expect("node");
    node.status
        .capacity
        .as_mut()
        .expect("capacity")
        .remove("example.com/beardsecond");
    h.api.force_update_status(&node).expect("remove capacity");

    wait_until("allocatable cleared", Duration::from_secs(15), || {
        !h.api
            .get::<v1::Node>("", NODE)
            .and_then(|n| n.status.allocatable)
            .is_some_and(|a| a.contains_key("example.com/beardsecond"))
    })
    .await;

    h.kubelet.shutdown().await;
}
