//! Pod cgroups across an upgrade that renamed them.

use super::*;

/// An upgrade under the same `kubepods` parent: the startup sweep takes both names
/// of an unknown pod's cgroup and leaves both of a known one, whose removal
/// then stays pending until neither is left.
#[test]
fn a_kubepods_upgrade_sweeps_and_removes_both_pod_cgroup_names() {
    let (mut rt, _peer, dir) = crate::rt::testkit::rt("kubepods");
    rt.cfg.isolation = Isolation::Full;
    rt.cfg.cgroup_parent = dir.join("kubepods");
    let cg = rt.cfg.cgroup_parent.clone();
    let known = PodUid::new("known").unwrap();
    rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
        pod_uid: known.clone(),
        name: "n".into(),
        namespace: "ns".into(),
        hostname: "h".into(),
        share_pid: false,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    })))
    .unwrap();
    for name in [
        "pod-gone/ctr-a",
        "podgone/a",
        "pod-known/ctr-a",
        "podknown/a",
    ] {
        std::fs::create_dir_all(cg.join(name)).unwrap();
    }
    std::fs::create_dir(cg.join("podium.slice")).unwrap();
    rt.sweep_orphan_pod_cgroups();
    assert!(!cg.join("pod-gone").exists() && !cg.join("podgone").exists());
    assert!(cg.join("pod-known/ctr-a").exists() && cg.join("podknown/a").exists());
    assert!(cg.join("podium.slice").exists(), "not a pod cgroup");

    let blocker = cg.join("pod-known/ctr-a/cgroup.procs");
    std::fs::write(&blocker, "1").unwrap();
    let path = ids::pod_cgroup(&cg, &known).unwrap();
    assert_eq!(rt.remove_pod_cgroup(known.clone(), &path), "busy(retry)");
    assert!(!cg.join("podknown").exists());
    let parked = rt.busy_pods.get(&known).cloned().unwrap();
    assert_eq!(parked, cg.join("pod-known"));
    std::fs::remove_file(&blocker).unwrap();
    assert_eq!(rt.remove_pod_cgroup(known.clone(), &parked), "removed");
    assert!(!rt.busy_pods.contains_key(&known) && !cg.join("pod-known").exists());
    drop(rt);
    drop(std::fs::remove_dir_all(&dir));
}

/// Astra R6 P1-2: an anchor-adopted container (excluded from the
/// slot-less sweep) with an EMPTY `ctr-<id>` and a POPULATED pre-R2
/// `<id>` leaf retains both; its exit cleanup stays pending — gating
/// `StopContainer` and the pod's running view — until the legacy leaf is
/// empty too.
#[test]
fn adopted_container_drains_both_candidate_leaves() {
    let (mut rt, _peer, dir) = crate::rt::testkit::rt("altadopt");
    let pod = PodUid::new("ap").unwrap();
    rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
        pod_uid: pod.clone(),
        name: "n".into(),
        namespace: "ns".into(),
        hostname: "h".into(),
        share_pid: false,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    })))
    .unwrap();
    let id = ContainerId::new("ac").unwrap();
    rt.create_container(
        ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        },
        Vec::new(),
        api::API_VERSION_V3,
    )
    .unwrap();
    let cur = ids::container_leaf(&rt.cfg.cgroup_parent, &pod, &id).unwrap();
    let legacy = ids::legacy_container_leaf(&rt.cfg.cgroup_parent, &pod, &id).unwrap();
    std::fs::create_dir_all(&cur).unwrap();
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
    std::fs::write(legacy.join("cgroup.kill"), "").unwrap();
    let (p, _pw) = rustix::pipe::pipe().unwrap();
    let (o, _ow) = rustix::pipe::pipe().unwrap();
    let (e, _ew) = rustix::pipe::pipe().unwrap();
    let i = rt
        .adopt(id, 4242, [p, o, e], None, None, false, true)
        .unwrap();
    let live = rt.live(&id).unwrap();
    assert_eq!(live.leaf.as_deref(), Some(cur.as_path()));
    assert_eq!(live.alt_leaf.as_deref(), Some(legacy.as_path()));
    rt.mark_exit_done(i);
    assert!(
        rt.live(&id).unwrap().leaf_cleanup_pending,
        "the populated legacy leaf keeps the exit cleanup pending"
    );
    assert!(rt.pod_has_running(&pod));
    std::fs::write(legacy.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    rt.retry_leaf_cleanup(i);
    assert!(!rt.live(&id).unwrap().leaf_cleanup_pending);
    assert!(!rt.pod_has_running(&pod));
    drop(rt);
    drop(std::fs::remove_dir_all(&dir));
}
