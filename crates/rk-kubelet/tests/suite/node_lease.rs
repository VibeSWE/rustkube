//! Node registration, node status and Lease heartbeat (409 / 404 recovery).

use std::sync::Arc;
use std::time::Duration;

use rk_api_coordination::Lease;
use rk_api_core::core_v1 as v1;
use rk_client_api::{ClientError, Identity, RequestContext};
use rk_kubelet::config::TaintSpec;
use rk_kubelet::error::ErrorKind;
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
    assert_eq!(n.status.node_info.kubelet_version, "v1.37.3-rustkube");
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

    // Injected transient 409 on update is also recovered.
    api.inject_fault(
        FakeVerb::Update,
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

/// F-326: adopting a `Node` imported from another distribution (K3s) under
/// the same name, as upstream `tryRegisterWithAPIServer` reconciles an
/// existing Node: `spec.providerID` (immutable), taints, `spec.podCIDR`,
/// foreign labels and annotations are kept; only the kubelet's default
/// labels are reconciled, and the status refresh rewrites addresses,
/// capacity / allocatable and `nodeInfo`. A configured pod CIDR that
/// differs from the stored one is refused, never silently ignored.
#[tokio::test]
async fn adopts_an_imported_node_keeping_provider_id_taints_pod_cidr_and_foreign_labels() {
    use std::collections::BTreeMap;
    let clock = ManualClock::new(base_wall());
    let shared: SharedClock = Arc::new(clock.clone());
    let api = FakeApiServer::new(Arc::clone(&shared));
    let mut imported = v1::Node::default();
    imported.metadata.name = NODE.to_owned();
    let labels = BTreeMap::from([
        ("kubernetes.io/hostname".to_owned(), NODE.to_owned()),
        ("kubernetes.io/os".to_owned(), "linux".to_owned()),
        (
            "node.kubernetes.io/instance-type".to_owned(),
            "k3s".to_owned(),
        ),
        (
            "node-role.kubernetes.io/worker".to_owned(),
            "true".to_owned(),
        ),
        ("disk".to_owned(), "ssd".to_owned()),
    ]);
    imported.metadata.labels = Some(labels.clone());
    let annotations = BTreeMap::from([
        ("k3s.io/node-args".to_owned(), "[\"agent\"]".to_owned()),
        (
            "flannel.alpha.coreos.com/backend-type".to_owned(),
            "vxlan".to_owned(),
        ),
    ]);
    imported.metadata.annotations = Some(annotations.clone());
    imported.spec.provider_id = format!("k3s://{NODE}");
    imported.spec.pod_cidr = "10.42.3.0/24".to_owned();
    imported.spec.pod_cidrs = vec!["10.42.3.0/24".to_owned()];
    let taint = v1::Taint {
        key: "dedicated".to_owned(),
        value: "storage".to_owned(),
        effect: "NoSchedule".to_owned(),
        time_added: None,
    };
    imported.spec.taints = vec![taint.clone()];
    imported.status.addresses = vec![v1::NodeAddress {
        type_: "InternalIP".to_owned(),
        address: "10.9.9.9".to_owned(),
    }];
    imported.status.node_info.kubelet_version = "v1.31.4+k3s1".to_owned();
    api.create(&imported).expect("seed imported node");

    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    let mut cfg = config();
    cfg.pod_cidr = Some("10.244.9.0/24".to_owned());
    let e = register_node(&api, &ctx(), &cfg, ready, base_wall())
        .await
        .expect_err("a conflicting pod CIDR is refused");
    assert!(e.to_string().contains("10.42.3.0/24"), "{e}");

    for pod_cidr in [None, Some("10.42.3.0/24".to_owned())] {
        cfg.pod_cidr = pod_cidr;
        let n = register_node(&api, &ctx(), &cfg, ready, base_wall())
            .await
            .expect("adopt the imported node");
        assert_eq!(n.spec.provider_id, format!("k3s://{NODE}"));
        assert_eq!(n.spec.pod_cidr, "10.42.3.0/24");
        assert_eq!(n.spec.taints, vec![taint.clone()]);
        let got = n.metadata.labels.clone().unwrap_or_default();
        for (k, v) in &labels {
            assert_eq!(got.get(k), Some(v), "label {k}");
        }
        assert!(
            got.contains_key("kubernetes.io/arch"),
            "default label added"
        );
        assert_eq!(n.metadata.annotations.as_ref(), Some(&annotations));
    }

    let mut reporter = NodeStatusReporter::default();
    reporter
        .sync(
            &api,
            &ctx(),
            &cfg,
            ready,
            base_wall() + Duration::from_secs(1),
        )
        .await
        .expect("status refresh");
    let n = api.get::<v1::Node>("", NODE).expect("node");
    assert_eq!(n.spec.provider_id, format!("k3s://{NODE}"));
    assert_eq!(n.spec.pod_cidr, "10.42.3.0/24");
    assert_eq!(n.spec.taints, vec![taint]);
    assert!(
        n.status
            .addresses
            .iter()
            .any(|a| a.type_ == "InternalIP" && a.address == crate::harness::HOST_IP),
        "{:?}",
        n.status.addresses
    );
    assert!(!n.status.addresses.iter().any(|a| a.address == "10.9.9.9"));
    assert_ne!(n.status.node_info.kubelet_version, "v1.31.4+k3s1");
    assert!(
        n.status
            .capacity
            .as_ref()
            .is_some_and(|c| c.contains_key("cpu"))
    );
    assert!(
        n.status
            .allocatable
            .as_ref()
            .is_some_and(|c| c.contains_key("memory"))
    );
    assert_eq!(
        node_condition(&n, "Ready").map(|c| c.0),
        Some("True".to_owned())
    );
}

/// A seeded Node for the F-326-D1 pod CIDR matrix (no kubelet default
/// labels, so a successful adoption must UPDATE it).
fn cidr_node(scalar: &str, list: &[&str]) -> v1::Node {
    let mut n = v1::Node::default();
    n.metadata.name = NODE.to_owned();
    n.spec.provider_id = format!("k3s://{NODE}");
    n.spec.pod_cidr = scalar.to_owned();
    n.spec.pod_cidrs = list.iter().map(|c| (*c).to_owned()).collect();
    n
}

/// F-326-D1: the stored PRIMARY pod CIDR is `spec.podCIDRs[0]` (a
/// list-only single- or dual-stack Node included), else `spec.podCIDR`;
/// a configured pod CIDR must match it or be omitted, and a Node whose
/// populated fields disagree is refused. Every refusal happens before any
/// write to the Node.
#[tokio::test]
async fn adoption_compares_the_configured_pod_cidr_with_the_stored_primary() {
    const V4: &str = "10.42.3.0/24";
    const V6: &str = "fd00:42:0:3::/64";
    const OTHER: &str = "10.244.9.0/24";
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    // (scalar, list, configured, expected error fragment)
    type Case = (
        &'static str,
        &'static [&'static str],
        Option<&'static str>,
        Option<&'static str>,
    );
    let cases: [Case; 11] = [
        ("", &[V4], None, None),
        ("", &[V4], Some(V4), None),
        ("", &[V4], Some(OTHER), Some(V4)),
        ("", &[V4, V6], None, None),
        ("", &[V4, V6], Some(V4), None),
        ("", &[V4, V6], Some(V6), Some(V4)),
        ("", &[V4, V6], Some(OTHER), Some(V4)),
        (V4, &[V4, V6], Some(V4), None),
        (V4, &[], Some(OTHER), Some(V4)),
        (V4, &[OTHER], None, Some("inconsistent pod CIDRs")),
        (V4, &[OTHER], Some(V4), Some("inconsistent pod CIDRs")),
    ];
    for (scalar, list, configured, want_err) in cases {
        let clock = ManualClock::new(base_wall());
        let shared: SharedClock = Arc::new(clock.clone());
        let api = FakeApiServer::new(Arc::clone(&shared));
        api.create(&cidr_node(scalar, list)).expect("seed");
        let mut cfg = config();
        cfg.pod_cidr = configured.map(str::to_owned);
        let what = format!("{scalar:?} {list:?} configured {configured:?}");
        let got = register_node(&api, &ctx(), &cfg, ready, base_wall()).await;
        match want_err {
            None => {
                let n = got.unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(n.spec.pod_cidr, scalar, "{what}");
                assert_eq!(n.spec.pod_cidrs, list, "{what}");
                assert_eq!(api.count(FakeVerb::Update, "nodes"), 1, "{what}");
            }
            Some(fragment) => {
                let e = got.expect_err(&what);
                assert_eq!(e.kind(), ErrorKind::PodCidrRefused, "{what}");
                let e = e.to_string();
                assert!(e.contains(fragment), "{what}: {e}");
                assert_eq!(api.count(FakeVerb::Update, "nodes"), 0, "{what}: no write");
                let n = api.get::<v1::Node>("", NODE).expect("node");
                assert_eq!(n.spec, cidr_node(scalar, list).spec, "{what}");
                assert!(n.metadata.labels.is_none(), "{what}: labels untouched");
            }
        }
    }
}

/// F-326-D1: a pod CIDR conflict fails kubelet startup at registration,
/// before the Node is written and before the Lease heartbeat starts.
#[tokio::test(start_paused = true)]
async fn kubelet_start_fails_on_a_pod_cidr_conflict_before_labels_and_lease() {
    let mut cfg = config();
    cfg.pod_cidr = Some("10.244.9.0/24".to_owned());
    let h = Harness::build(cfg);
    h.api
        .create(&cidr_node("", &["10.42.3.0/24", "fd00:42:0:3::/64"]))
        .expect("seed");
    let e = h.kubelet.start().await.expect_err("conflict").to_string();
    assert!(e.contains("10.42.3.0/24"), "{e}");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(h.api.count(FakeVerb::Update, "nodes"), 0);
    assert!(
        h.api.get::<Lease>("kube-node-lease", NODE).is_none(),
        "no Lease"
    );
    assert!(h.api.list::<Lease>().is_empty());
    h.kubelet.shutdown().await;
}
