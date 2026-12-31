use super::*;

#[test]
fn dual_stack_registration_preserves_the_primary_range_and_address_order() {
    let mut cfg = KubeletConfig::new("dual-node");
    cfg.internal_ips = vec!["192.0.2.10".into(), "fd01::10".into()];
    cfg.pod_cidr = Some("10.0.0.0/24".into());
    cfg.secondary_pod_cidr = Some("fd02::/64".into());
    let node = build_node(&cfg, HealthSnapshot::default(), SystemTime::UNIX_EPOCH);
    assert_eq!(node.spec.pod_cidr, "10.0.0.0/24");
    assert_eq!(node.spec.pod_cidrs, ["10.0.0.0/24", "fd02::/64"]);
    let ips = node
        .status
        .addresses
        .iter()
        .filter(|a| a.type_ == "InternalIP")
        .map(|a| &a.address);
    assert!(ips.eq(&cfg.internal_ips));
}

#[test]
fn only_kubelet_owned_resources_and_conditions_are_rewritten() {
    let existing = BTreeMap::from([
        ("cpu".to_owned(), qty(1)),
        ("example.com/gpu".to_owned(), qty(4)),
    ]);
    let ours = BTreeMap::from([("cpu".to_owned(), qty(8)), ("pods".to_owned(), qty(110))]);
    let merged = merge_resources(Some(existing), ours);
    assert_eq!(merged.get("cpu"), Some(&qty(8)));
    assert_eq!(merged.get("pods"), Some(&qty(110)));
    assert_eq!(merged.get("example.com/gpu"), Some(&qty(4)));

    let now = SystemTime::UNIX_EPOCH;
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    let foreign = v1::NodeCondition {
        type_: "NetworkUnavailable".to_owned(),
        status: "True".to_owned(),
        reason: "NoRouteCreated".to_owned(),
        ..v1::NodeCondition::default()
    };
    let out = merge_conditions(std::slice::from_ref(&foreign), ready, now);
    let net = out.iter().find(|c| c.type_ == "NetworkUnavailable");
    assert_eq!(net, Some(&foreign), "route controller condition preserved");
    let own = merge_conditions(&out, HealthSnapshot::default(), now);
    assert_eq!(own.len(), NODE_CONDITIONS.len());
    let ours = node_conditions(&[], ready, now);
    let back = merge_conditions(&ours, HealthSnapshot::default(), now);
    let net = back
        .iter()
        .find(|c| c.type_ == "NetworkUnavailable")
        .expect("net");
    assert_eq!(
        (net.status.as_str(), net.reason.as_str()),
        ("True", "NetworkNotReady")
    );
    assert!(
        !NodeHealth::default().snapshot().runtime_ready,
        "unverified = not ready"
    );
}

/// F-303: `RuntimeAppArmorUnavailable` is owned by the kubelet: one
/// copy, replaced by each definitive answer (so it clears once a
/// restarted runtime applies profiles), kept as is while undecided.
#[test]
fn apparmor_condition_is_replaced_never_duplicated() {
    use crate::runtime::APPARMOR_CONDITION as T;
    let now = SystemTime::UNIX_EPOCH;
    let count = |cs: &[v1::NodeCondition]| cs.iter().filter(|c| c.type_ == T).count();
    let status = |cs: &[v1::NodeCondition]| {
        cs.iter()
            .find(|c| c.type_ == T)
            .map(|c| (c.status.clone(), c.reason.clone()))
    };
    let h = NodeHealth::default();
    h.set_runtime_ready(true);
    h.set_network_ready(true);
    h.set_localhost_apparmor(Some(false));
    let mut cs = merge_conditions(&[], h.snapshot(), now);
    for _ in 0..3 {
        cs = merge_conditions(&cs, h.snapshot(), now);
    }
    assert_eq!(count(&cs), 1, "{cs:?}");
    assert_eq!(
        status(&cs),
        Some((
            "True".to_owned(),
            crate::runtime::APPARMOR_CONDITION_MISSING.to_owned()
        ))
    );
    // A restarted kubelet has no answer yet: the last status stays.
    let fresh = NodeHealth::default();
    fresh.set_runtime_ready(true);
    fresh.set_network_ready(true);
    cs = merge_conditions(&cs, fresh.snapshot(), now);
    assert_eq!(count(&cs), 1, "{cs:?}");
    assert_eq!(status(&cs).map(|s| s.0), Some("True".to_owned()));
    // The restarted runtime applies profiles: cleared, still one copy.
    fresh.set_localhost_apparmor(Some(true));
    for _ in 0..2 {
        cs = merge_conditions(&cs, fresh.snapshot(), now);
    }
    assert_eq!(count(&cs), 1, "{cs:?}");
    assert_eq!(
        status(&cs),
        Some((
            "False".to_owned(),
            crate::runtime::APPARMOR_CONDITION_APPLIES.to_owned()
        ))
    );
}

/// F-301: `DeviceCgroupUnavailable` is kubelet-owned: one copy, replaced
/// by each answer (it follows the runtime both ways), kept while there
/// is none, never reported for a runtime that does not report it.
#[test]
fn device_cgroup_condition_follows_the_runtime_one_copy() {
    use crate::runtime::DEVICE_CGROUP_CONDITION as T;
    let now = SystemTime::UNIX_EPOCH;
    let of = |cs: &[v1::NodeCondition]| {
        let all: Vec<_> = cs
            .iter()
            .filter(|c| c.type_ == T)
            .map(|c| (c.status.clone(), c.reason.clone()))
            .collect();
        assert!(all.len() <= 1, "{cs:?}");
        all.into_iter().next()
    };
    let h = NodeHealth::default();
    h.set_runtime_ready(true);
    h.set_network_ready(true);
    let mut cs = merge_conditions(&[], h.snapshot(), now);
    assert_eq!(of(&cs), None, "not reported: no condition");
    h.set_device_cgroup(Some(false));
    for _ in 0..3 {
        cs = merge_conditions(&cs, h.snapshot(), now);
    }
    assert_eq!(
        of(&cs),
        Some((
            "True".to_owned(),
            crate::runtime::DEVICE_CGROUP_CONDITION_MISSING.to_owned()
        ))
    );
    // No answer this time (or a restarted kubelet): the last one stays.
    h.set_device_cgroup(None);
    let fresh = NodeHealth::default();
    fresh.set_runtime_ready(true);
    fresh.set_network_ready(true);
    cs = merge_conditions(&cs, fresh.snapshot(), now);
    assert_eq!(of(&cs).map(|s| s.0), Some("True".to_owned()));
    fresh.set_device_cgroup(Some(true));
    for _ in 0..2 {
        cs = merge_conditions(&cs, fresh.snapshot(), now);
    }
    assert_eq!(
        of(&cs),
        Some((
            "False".to_owned(),
            crate::runtime::DEVICE_CGROUP_CONDITION_ATTACHED.to_owned()
        ))
    );
    fresh.set_device_cgroup(Some(false));
    cs = merge_conditions(&cs, fresh.snapshot(), now);
    assert_eq!(of(&cs).map(|s| s.0), Some("True".to_owned()));
}

#[test]
fn netpol_degraded_condition_is_reported_only_while_degraded() {
    let now = SystemTime::UNIX_EPOCH;
    let h = NodeHealth::default();
    h.set_runtime_ready(true);
    h.set_network_ready(true);
    h.set_netpol_degraded(true);
    let degraded = merge_conditions(&[], h.snapshot(), now);
    let c = degraded
        .iter()
        .find(|c| c.type_ == NETWORK_POLICY_DEGRADED)
        .expect("degraded condition reported");
    assert_eq!(
        (c.status.as_str(), c.reason.as_str()),
        ("True", "NetworkPolicySyncFailing")
    );
    let ready = degraded.iter().find(|c| c.type_ == "Ready").expect("ready");
    assert_eq!(
        ready.status, "True",
        "a degraded policy sync keeps the node Ready"
    );
    h.set_netpol_degraded(false);
    let healed = merge_conditions(&degraded, h.snapshot(), now);
    assert!(
        healed.iter().all(|c| c.type_ != NETWORK_POLICY_DEGRADED),
        "the kubelet-owned condition is dropped, not kept as foreign: {healed:?}"
    );
    assert_eq!(healed.len(), NODE_CONDITIONS.len());
}

/// F-219: pod addresses outside the gate ranges are reported on the same
/// condition with their own reason and a message naming the fix; the node
/// stays Ready.
#[test]
fn gate_coverage_mismatch_is_a_degraded_condition_naming_the_fix() {
    let now = SystemTime::UNIX_EPOCH;
    let h = NodeHealth::default();
    h.set_runtime_ready(true);
    h.set_network_ready(true);
    h.set_netpol_gate_uncovered(true);
    let out = merge_conditions(&[], h.snapshot(), now);
    let c = out
        .iter()
        .find(|c| c.type_ == NETWORK_POLICY_DEGRADED)
        .expect("mismatch reported");
    assert_eq!(
        (c.status.as_str(), c.reason.as_str(), c.message.as_str()),
        (
            "True",
            "PodAddressesOutsideGate",
            NETPOL_GATE_UNCOVERED_MESSAGE
        )
    );
    for fix in ["--pod-cidr", "--network-policy=off"] {
        assert!(NETPOL_GATE_UNCOVERED_MESSAGE.contains(fix), "{fix}");
    }
    let ready = out.iter().find(|c| c.type_ == "Ready").expect("ready");
    assert_eq!(ready.status, "True");
    h.set_netpol_gate_uncovered(false);
    let healed = merge_conditions(&out, h.snapshot(), now);
    assert!(healed.iter().all(|c| c.type_ != NETWORK_POLICY_DEGRADED));
}

#[test]
fn a_held_pod_network_makes_the_node_not_ready_until_released() {
    let now = SystemTime::UNIX_EPOCH;
    let h = NodeHealth::default();
    h.set_runtime_ready(true);
    h.set_network_ready(true);
    h.hold_pod_network(PodNetworkHold::BridgeFilter);
    let ready = |c: &[v1::NodeCondition]| {
        c.iter()
            .find(|c| c.type_ == "Ready")
            .map(|c| (c.status.clone(), c.message.clone()))
    };
    let held = node_conditions(&[], h.snapshot(), now);
    assert_eq!(
        ready(&held),
        Some(("False".to_owned(), POD_NETWORK_HELD_MESSAGE.to_owned()))
    );
    // Fail with a hint: the operator is told both ways out.
    for fix in ["modprobe", "br_netfilter", "--network-policy=off"] {
        assert!(POD_NETWORK_HELD_MESSAGE.contains(fix), "{fix}");
    }
    h.release_pod_network(PodNetworkHold::BridgeFilter);
    let released = node_conditions(&held, h.snapshot(), now);
    assert_eq!(ready(&released).map(|r| r.0), Some("True".to_owned()));
}

/// F-208 r2: holds are keyed by reason, so releasing one subsystem's
/// hold (the bridge filter) never clears another's (node-network
/// ownership, F-158); the node is Ready only once every hold is gone.
#[test]
fn releasing_one_pod_network_hold_keeps_the_others() {
    let now = SystemTime::UNIX_EPOCH;
    let h = NodeHealth::default();
    h.set_runtime_ready(true);
    h.set_network_ready(true);
    h.hold_pod_network(PodNetworkHold::NodeNetworkOwnership);
    h.hold_pod_network(PodNetworkHold::BridgeFilter);
    h.hold_pod_network(PodNetworkHold::BridgeFilter);
    h.release_pod_network(PodNetworkHold::BridgeFilter);
    let snap = h.snapshot();
    assert!(snap.pod_network_held(), "ownership hold survives");
    assert!(
        snap.pod_network_holds
            .contains(PodNetworkHold::NodeNetworkOwnership)
    );
    assert!(
        !snap
            .pod_network_holds
            .contains(PodNetworkHold::BridgeFilter)
    );
    let ready = node_conditions(&[], snap, now)
        .into_iter()
        .find(|c| c.type_ == "Ready")
        .map(|c| (c.status, c.message));
    assert_eq!(
        ready,
        Some((
            "False".to_owned(),
            PodNetworkHold::NodeNetworkOwnership.message().to_owned()
        ))
    );
    h.release_pod_network(PodNetworkHold::NodeNetworkOwnership);
    assert!(!h.snapshot().pod_network_held());
    assert_eq!(
        PodNetworkHolds(0b11).added_since(PodNetworkHolds(0b10)),
        PodNetworkHolds(0b01)
    );
}

fn report_fixture() -> (crate::fake::FakeApiServer, RequestContext, KubeletConfig) {
    let api = crate::fake::FakeApiServer::new(std::sync::Arc::new(crate::clock::SystemClock));
    let cfg = KubeletConfig::new("node-recovery");
    let ctx = RequestContext::new(rk_client_api::Identity::node(&cfg.node_name).expect("identity"));
    (api, ctx, cfg)
}

#[tokio::test(start_paused = true)]
async fn recovery_patch_remerges_a_concurrently_reported_volume() {
    use crate::fake::FakeVerb;
    let (api, ctx, cfg) = report_fixture();
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);
    let health = HealthSnapshot::default();
    let mut node = register_node(&api, &ctx, &cfg, health, now)
        .await
        .expect("register");
    let mut reporter = NodeStatusReporter::default();
    let first = AtomicBool::new(true);
    node.status.volumes_in_use = vec!["held".into()];
    let gets = api.count(FakeVerb::Get, "nodes");
    // As in unsynced recovery, retain everything seen in the live Node.
    // Another report lands after the initial GET and before our PATCH.
    let (outcome, reported) = reporter
        .sync_filtered(
            &api,
            &ctx,
            &cfg,
            health,
            now,
            &["new".to_owned()],
            |stored, out| {
                if first.swap(false, Ordering::SeqCst) {
                    assert!(stored.is_empty());
                    api.force_update_status(&node).expect("concurrent update");
                }
                out.extend_from_slice(stored);
            },
            false,
        )
        .await
        .expect("sync");
    assert_eq!(outcome, NodeStatusOutcome::Updated);
    assert_eq!(reported, ["held", "new"]);
    let saved = api
        .get::<v1::Node>("", &cfg.node_name)
        .expect("stored node");
    assert_eq!(saved.status.volumes_in_use, reported);
    assert_eq!(api.count(FakeVerb::Get, "nodes") - gets, 2);
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), 2);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 0);
}

#[tokio::test(start_paused = true)]
async fn recovery_read_repairs_lost_report_even_when_local_inputs_match() {
    use crate::fake::FakeVerb;
    let (api, ctx, cfg) = report_fixture();
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);
    let health = HealthSnapshot::default();
    register_node(&api, &ctx, &cfg, health, now)
        .await
        .expect("register");
    let mut reporter = NodeStatusReporter::default();
    let desired = vec!["active".to_owned()];
    let (outcome, reported) = reporter
        .sync_volumes_in_use(&api, &ctx, &cfg, health, now, &desired, false)
        .await
        .expect("first");
    assert_eq!(outcome, NodeStatusOutcome::Updated);
    assert_eq!(reported, desired);
    let mut live = api
        .get::<v1::Node>("", &cfg.node_name)
        .expect("stored node");
    live.status.volumes_in_use.clear();
    api.force_update_status(&live).expect("another update");
    let (outcome, reported) = reporter
        .sync_volumes_in_use(&api, &ctx, &cfg, health, now, &desired, true)
        .await
        .expect("recovery");
    assert_eq!(reported, desired);
    assert_eq!(outcome, NodeStatusOutcome::Updated);
    let gets = api.count(FakeVerb::Get, "nodes");
    let updates = api.count(FakeVerb::UpdateStatus, "nodes");
    let patches = api.count(FakeVerb::PatchStatus, "nodes");
    for keep in [true, false] {
        let (outcome, reported) = reporter
            .sync_volumes_in_use(&api, &ctx, &cfg, health, now, &desired, keep)
            .await
            .expect("unchanged");
        assert_eq!(outcome, NodeStatusOutcome::Skipped);
        assert_eq!(reported, desired);
    }
    assert_eq!(
        api.count(FakeVerb::Get, "nodes") - gets,
        1,
        "only recovery reads the Node"
    );
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), updates);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), patches);
}

#[test]
fn merged_volumes_keep_stored_sorted_and_deduplicated() {
    let base = vec![
        "kubernetes.io/csi/driver^b".to_owned(),
        "kubernetes.io/csi/driver^a".to_owned(),
    ];
    let stored = vec![
        "kubernetes.io/csi/driver^c".to_owned(),
        "kubernetes.io/csi/driver^a".to_owned(),
    ];
    assert_eq!(
        merge_volumes_in_use(&base, &stored, |stored, out| {
            out.extend_from_slice(stored);
        }),
        vec![
            "kubernetes.io/csi/driver^a".to_owned(),
            "kubernetes.io/csi/driver^b".to_owned(),
            "kubernetes.io/csi/driver^c".to_owned(),
        ]
    );
    assert_eq!(
        merge_volumes_in_use(&base, &stored, |_, _| {}),
        vec![
            "kubernetes.io/csi/driver^a".to_owned(),
            "kubernetes.io/csi/driver^b".to_owned(),
        ]
    );
    assert_eq!(
        merge_volumes_in_use(&base, &stored, |stored, out| {
            out.extend(stored.iter().filter(|name| name.ends_with("^c")).cloned());
        }),
        vec![
            "kubernetes.io/csi/driver^a".to_owned(),
            "kubernetes.io/csi/driver^b".to_owned(),
            "kubernetes.io/csi/driver^c".to_owned(),
        ]
    );
}

#[test]
fn monotonic_heartbeat_advances_on_same_second_restart() {
    let t10 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10);
    let t10_mid = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(10_750);
    let t11 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(11);
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    let conds = node_conditions(&[], ready, t10);
    // Same second -> advances by +1s to 11.
    assert_eq!(
        to_time(monotonic_heartbeat_time(&conds, t10_mid)).unix_seconds(),
        11
    );
    // Strictly later second -> keeps now (11).
    assert_eq!(
        to_time(monotonic_heartbeat_time(&conds, t11)).unix_seconds(),
        11
    );
    // Existing heartbeat already ahead (12 vs now=10) -> advances to 13.
    let conds_ahead = node_conditions(
        &[],
        ready,
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(12),
    );
    assert_eq!(
        to_time(monotonic_heartbeat_time(&conds_ahead, t10)).unix_seconds(),
        13
    );
}

#[test]
fn node_features_follows_runtime_supplemental_groups_policy_capability() {
    let cfg = KubeletConfig::new("n1");
    let now = SystemTime::UNIX_EPOCH;
    let h = NodeHealth::default();
    let sgp = |n: &v1::Node| {
        n.status
            .features
            .as_deref()
            .and_then(|f| f.supplemental_groups_policy)
    };

    assert_eq!(build_node(&cfg, h.snapshot(), now).status.features, None);
    for want in [false, true] {
        h.set_supplemental_groups_policy(Some(want));
        assert_eq!(sgp(&build_node(&cfg, h.snapshot(), now)), Some(want));
    }

    let (cap, alloc) = node_resources(&cfg);
    let patch_str = |supported| {
        let snap = HealthSnapshot {
            supplemental_groups_policy: supported,
            ..HealthSnapshot::default()
        };
        let p = build_node_status_patch(
            &cfg,
            "1",
            &[],
            snap,
            now,
            &[],
            cap.clone(),
            alloc.clone(),
            &[],
            None,
            None,
        )
        .unwrap();
        String::from_utf8(p.bytes.to_vec()).unwrap()
    };
    assert!(patch_str(Some(false)).contains(r#""supplementalGroupsPolicy":false"#));
    assert!(patch_str(Some(true)).contains(r#""supplementalGroupsPolicy":true"#));
    assert!(!patch_str(None).contains("supplementalGroupsPolicy"));
}

/// `status.declaredFeatures`: written when known, cleared by an empty list,
/// left alone before the kubelet has computed it.
#[test]
fn the_status_patch_reports_the_declared_features() {
    let cfg = KubeletConfig::new("n1");
    let (cap, alloc) = node_resources(&cfg);
    let patch = |features: Option<&[String]>| {
        let p = build_node_status_patch(
            &cfg,
            "1",
            &[],
            HealthSnapshot::default(),
            SystemTime::UNIX_EPOCH,
            &[],
            cap.clone(),
            alloc.clone(),
            &[],
            None,
            features,
        )
        .unwrap();
        String::from_utf8(p.bytes.to_vec()).unwrap()
    };
    let features = ["A".to_owned(), "B".to_owned()];
    assert!(patch(Some(&features)).contains(r#""declaredFeatures":["A","B"]"#));
    assert!(patch(Some(&[])).contains(r#""declaredFeatures":[]"#));
    assert!(!patch(None).contains("declaredFeatures"));
}

#[test]
fn can_put_status_respects_format_and_size_thresholds() {
    let cfg = KubeletConfig::new("n1");
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
    let mut node = build_node(&cfg, HealthSnapshot::default(), now);
    node.metadata.resource_version = "7".to_owned();

    // Compact node on Protobuf -> eligible for typed PUT.
    assert!(can_put_status(ContentFormat::Protobuf, "n1", &node));
    // JSON transport, mismatched name, or missing RV -> falls back to PATCH.
    assert!(!can_put_status(ContentFormat::Json, "n1", &node));
    assert!(!can_put_status(ContentFormat::Protobuf, "other", &node));
    let mut no_rv = node.clone();
    no_rv.metadata.resource_version.clear();
    assert!(!can_put_status(ContentFormat::Protobuf, "n1", &no_rv));

    // Exceeding images, attached volumes, or annotation thresholds -> falls back to PATCH.
    let mut many_images = node.clone();
    many_images.status.images = vec![v1::ContainerImage::default(); PUT_STATUS_MAX_IMAGES + 1];
    assert!(!can_put_status(ContentFormat::Protobuf, "n1", &many_images));
    let mut many_attached = node.clone();
    many_attached.status.volumes_attached =
        vec![v1::AttachedVolume::default(); PUT_STATUS_MAX_ATTACHED_VOLUMES + 1];
    assert!(!can_put_status(
        ContentFormat::Protobuf,
        "n1",
        &many_attached
    ));
    let mut big_anns = node;
    big_anns.metadata.annotations = Some(BTreeMap::from([(
        "example.com/blob".to_owned(),
        "x".repeat(PUT_STATUS_MAX_ANNOTATION_BYTES),
    )]));
    assert!(!can_put_status(ContentFormat::Protobuf, "n1", &big_anns));
}

#[test]
fn apply_node_status_preserves_non_kubelet_fields() {
    let cfg = KubeletConfig::new("n1");
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
    let mut node = build_node(&cfg, HealthSnapshot::default(), now);
    node.metadata.resource_version = "7".to_owned();

    // Seed non-kubelet fields that apply_node_status must preserve verbatim.
    node.metadata.annotations = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
    node.spec.taints.push(v1::Taint {
        key: "dedicated".to_owned(),
        value: "db".to_owned(),
        effect: "NoSchedule".to_owned(),
        time_added: None,
    });
    node.status.phase = "Running".to_owned();
    node.status.images = vec![v1::ContainerImage {
        names: Some(vec!["busybox:1".to_owned()]),
        size_bytes: 123,
    }];
    node.status.volumes_attached = vec![v1::AttachedVolume {
        name: "vol-1".to_owned(),
        device_path: "/dev/vdb".to_owned(),
    }];
    node.status.addresses.push(v1::NodeAddress {
        type_: "ExternalIP".to_owned(),
        address: "203.0.113.10".to_owned(),
    });
    node.status.conditions.push(v1::NodeCondition {
        type_: "KernelDeadlock".to_owned(),
        status: "False".to_owned(),
        reason: "KernelHasNoDeadlock".to_owned(),
        message: "ok".to_owned(),
        ..v1::NodeCondition::default()
    });
    node.status
        .capacity
        .get_or_insert_with(BTreeMap::new)
        .insert("example.com/gpu".to_owned(), qty(2));
    node.status
        .allocatable
        .get_or_insert_with(BTreeMap::new)
        .extend([
            ("example.com/gpu".to_owned(), qty(2)),
            ("example.com/stale".to_owned(), qty(1)),
        ]);
    node.status.declared_features = vec!["OldFeature".to_owned()];

    let health = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        supplemental_groups_policy: Some(true),
        ..HealthSnapshot::default()
    };
    let (cap, alloc) = node_resources(&cfg);
    apply_node_status(
        &mut node,
        &cfg,
        health,
        now + std::time::Duration::from_secs(10),
        &["csi/vol-a".to_owned()],
        cap,
        alloc,
        &["example.com/stale".to_owned()],
        None,
        Some(&[]),
    );
    assert_eq!(node.status.phase, "Running");
    assert_eq!(node.status.images.len(), 1);
    assert_eq!(node.status.volumes_attached.len(), 1);
    assert_eq!(node.status.volumes_in_use, vec!["csi/vol-a".to_owned()]);
    assert!(node.status.declared_features.is_empty());
    assert_eq!(
        node.status
            .features
            .as_deref()
            .and_then(|f| f.supplemental_groups_policy),
        Some(true)
    );
    assert!(
        node.status
            .addresses
            .iter()
            .any(|a| a.type_ == "ExternalIP" && a.address == "203.0.113.10")
    );
    assert!(
        node.status
            .conditions
            .iter()
            .any(|c| c.type_ == "KernelDeadlock")
    );
    assert!(
        node.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True")
    );
    let alloc_map = node.status.allocatable.as_ref().expect("allocatable");
    assert_eq!(alloc_map.get("example.com/gpu"), Some(&qty(2)));
    assert!(!alloc_map.contains_key("example.com/stale"));
    assert_eq!(node.spec.taints.len(), 1);
    assert_eq!(
        node.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("k"))
            .map(String::as_str),
        Some("v")
    );
}

#[tokio::test(start_paused = true)]
async fn compact_node_falls_back_to_patch_after_conflict_when_images_grow() {
    use crate::fake::FakeVerb;

    let (api, ctx, cfg) = report_fixture();
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);
    let ready = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    register_node(&api, &ctx, &cfg, ready, now)
        .await
        .expect("register");

    let mut reporter = NodeStatusReporter::default();
    assert_eq!(
        reporter
            .sync(
                &api,
                &ctx,
                &cfg,
                ready,
                now + std::time::Duration::from_secs(1)
            )
            .await
            .expect("initial compact sync"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), 1);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 0);

    // Out-of-band update populates > PUT_STATUS_MAX_IMAGES images (bumping RV).
    let mut live = api.get::<v1::Node>("", &cfg.node_name).expect("live node");
    live.status.images = (0..10)
        .map(|i| v1::ContainerImage {
            names: Some(vec![format!("registry.example.com/app:{i}")]),
            size_bytes: 1_000,
        })
        .collect();
    api.force_update_status(&live).expect("populate images");

    // Next report tries optimistic cached PUT (409), refetches live node with 10 images,
    // and falls back cleanly to Strategic Merge Patch without losing the images.
    tokio::time::sleep(cfg.node_status_report_frequency).await;
    assert_eq!(
        reporter
            .sync(
                &api,
                &ctx,
                &cfg,
                ready,
                now + cfg.node_status_report_frequency + std::time::Duration::from_secs(1),
            )
            .await
            .expect("conflict fallback sync"),
        NodeStatusOutcome::Updated
    );
    assert_eq!(api.count(FakeVerb::UpdateStatus, "nodes"), 2);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 1);
    let saved = api.get::<v1::Node>("", &cfg.node_name).expect("saved node");
    assert_eq!(saved.status.images.len(), 10);
}

#[tokio::test(start_paused = true)]
async fn periodic_patch_shares_cached_fields_and_preserves_image_inventory() {
    use crate::fake::FakeVerb;
    let (api, ctx, cfg) = report_fixture();
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);
    let health = HealthSnapshot::default();
    let mut node = register_node(&api, &ctx, &cfg, health, now)
        .await
        .expect("register");
    node.status.images = (0..64)
        .map(|i| v1::ContainerImage {
            names: Some(vec![format!("registry.example.com/workload-{i}:latest")]),
            size_bytes: 50_000_000,
        })
        .collect();
    api.force_update_status(&node).expect("publish images");
    let mut reporter = NodeStatusReporter::default();
    reporter
        .sync(&api, &ctx, &cfg, health, now)
        .await
        .expect("first report");
    let snapshot = &reporter.last.as_ref().expect("acknowledged").node;
    assert!(matches!(snapshot, StoredNode::Patch(_)));
    assert!(snapshot.status().images.is_empty());
    let gets = api.count(FakeVerb::Get, "nodes");
    let patches = api.count(FakeVerb::PatchStatus, "nodes");
    tokio::time::advance(cfg.node_status_report_frequency).await;
    reporter
        .sync(
            &api,
            &ctx,
            &cfg,
            health,
            now + cfg.node_status_report_frequency,
        )
        .await
        .expect("periodic report");
    assert_eq!(api.count(FakeVerb::Get, "nodes"), gets);
    assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), patches + 1);
    let live = api
        .get::<v1::Node>("", &cfg.node_name)
        .expect("stored node");
    assert_eq!(live.status.images, node.status.images);
}
