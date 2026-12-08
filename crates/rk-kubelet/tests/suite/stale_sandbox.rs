//! Astra R4 P2-2 / R5 P2-3 (behavioral): a stale sandbox found after a
//! kubelet restart is released by its OBSERVED `hostNetwork` — never the
//! Pod's spec — and Astra R4 P1-1: every container create carries the
//! Pod's requested namespace modes.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::runtime::{
    NetworkAttachment, PodNamespaceModes, PodNetwork, PodRuntime, SandboxConfig,
};

use crate::harness::{Harness, NS, condition, container, pod, wait_until};

/// How the planted leftover sandbox is observed by the runtime.
#[derive(Clone, Copy)]
enum Stale {
    /// `host_network: Some(true)`, never CNI-attached.
    HostNetwork,
    /// `host_network: Some(false)`, CNI-attached.
    PodNetwork,
    /// Pod-network and CNI-attached, but observed `host_network: None`.
    Unobserved,
}

/// Index of the first (`last == false`) or last runtime / CNI op starting
/// with `prefix`.
fn op_at(h: &Harness, prefix: &str, last: bool) -> usize {
    let ops = h.rt.op_names();
    let hit = |o: &String| o.starts_with(prefix);
    let at = if last {
        ops.iter().rposition(hit)
    } else {
        ops.iter().position(hit)
    };
    assert!(at.is_some(), "no {prefix:?} op in {ops:?}");
    at.unwrap_or(0)
}

/// Plants a Ready `stale` sandbox (plus its CNI allocation unless
/// `hostNetwork`) for a Pod `name` requesting `pod_host_network` while the
/// kubelet is down, restarts it and waits until the Pod is Ready on a
/// replacement sandbox. Returns the harness and the Pod UID.
async fn replace_stale(name: &str, pod_host_network: bool, stale: Stale) -> (Harness, String) {
    let mut h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    h.kubelet.shutdown().await;
    let mut p = pod(name, vec![container("app")]);
    p.spec.host_network = pod_host_network;
    p.spec.volumes = vec![v1::Volume {
        name: "scratch".to_owned(),
        volume_source: v1::VolumeSource {
            empty_dir: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    }];
    let uid = h.create_pod(&p).metadata.uid;
    let stale_host_network = matches!(stale, Stale::HostNetwork);
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: name.to_owned(),
        namespace: NS.to_owned(),
        hostname: name.to_owned(),
        host_network: stale_host_network,
        ..SandboxConfig::default()
    })
    .await
    .expect("plant stale sandbox");
    if !stale_host_network {
        h.net
            .setup(&NetworkAttachment {
                pod_uid: uid.clone(),
                name: name.to_owned(),
                namespace: NS.to_owned(),
                netns: h.rt.sandbox_netns(&uid),
                ..NetworkAttachment::default()
            })
            .await
            .expect("plant stale CNI allocation");
        assert!(h.net.attached().contains(&uid));
    }
    if matches!(stale, Stale::Unobserved) {
        h.rt.hide_sandbox_host_network(&uid);
    }
    let want = match stale {
        Stale::HostNetwork => Some(true),
        Stale::PodNetwork => Some(false),
        Stale::Unobserved => None,
    };
    let observed = h.rt.pod_sandbox(&uid, "").await.expect("observe");
    assert_eq!(observed.and_then(|s| s.host_network), want);

    h.restart_kubelet().await;
    wait_until("Ready", Duration::from_secs(60), || {
        h.pod(name)
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    // Settle: the replacement itself is never invalidated again.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let removed = h.ops_matching(&format!("remove_sandbox {uid}")).len();
    assert_eq!(removed, 1, "{:?}", h.rt.op_names());
    let fresh = h.rt.sandbox_config(&uid).expect("replacement sandbox");
    assert_eq!(fresh.host_network, pod_host_network);
    assert!(
        h.vols.plans(&uid).is_some(),
        "volumes stay mounted across a sandbox replacement (upstream parity)"
    );
    (h, uid)
}

/// Deletes the Pod and asserts everything is released: volumes torn down,
/// no CNI allocation and no sandbox left behind.
async fn delete_and_assert_released(h: &Harness, name: &str, uid: &str) {
    h.api
        .delete::<v1::Pod>(NS, name, Some(1))
        .expect("delete pod");
    let released = || {
        h.pod(name).is_none()
            && h.vols.teardowns().iter().any(|u| u == uid)
            && !h.net.attached().contains(uid)
            && !h.rt.sandbox_uids().iter().any(|u| u == uid)
    };
    wait_until("released", Duration::from_secs(60), released).await;
    h.kubelet.shutdown().await;
}

/// Case A: a `hostNetwork` Pod finding a pod-network leftover still runs
/// CNI `DEL` for it (observed `hostNetwork` = `false`) while its netns is
/// pinned — before the stale sandbox is stopped and removed — and never
/// `ADD`s for itself.
#[tokio::test(start_paused = true)]
async fn host_network_pod_dels_a_pod_network_leftover() {
    let (h, uid) = replace_stale("case-a", true, Stale::PodNetwork).await;
    let del = op_at(&h, &format!("cni_del {uid}"), false);
    let stop = op_at(&h, &format!("stop_sandbox {uid}"), false);
    let rm = op_at(&h, &format!("remove_sandbox {uid}"), false);
    let create = op_at(&h, &format!("create_sandbox {uid}"), true);
    assert!(del < stop && stop < rm && rm < create);
    assert_eq!(
        h.net.teardowns(),
        std::slice::from_ref(&uid),
        "exactly one DEL"
    );
    assert_eq!(
        h.net.setups(),
        std::slice::from_ref(&uid),
        "only the planted ADD"
    );
    assert!(!h.net.attached().contains(&uid), "stale CNI kept");
    delete_and_assert_released(&h, "case-a", &uid).await;
}

/// Case B: a pod-network Pod finding a `hostNetwork` leftover removes it
/// WITHOUT a CNI `DEL` (it never was attached), then `ADD`s its own.
#[tokio::test(start_paused = true)]
async fn pod_network_pod_skips_del_for_a_host_network_leftover() {
    let (h, uid) = replace_stale("case-b", false, Stale::HostNetwork).await;
    let rm = op_at(&h, &format!("remove_sandbox {uid}"), false);
    let add = op_at(&h, &format!("cni_add {uid}"), false);
    assert!(rm < add, "{:?}", h.rt.op_names());
    assert!(h.net.teardowns().is_empty(), "no DEL");
    assert!(h.net.attached().contains(&uid), "fresh ADD");
    delete_and_assert_released(&h, "case-b", &uid).await;
}

/// Case C: an unobserved (`None`) leftover network mode keeps the
/// idempotent CNI `DEL` even for a `hostNetwork` Pod — it never falls back
/// to the Pod's own `spec.hostNetwork`.
#[tokio::test(start_paused = true)]
async fn unobserved_leftover_network_mode_keeps_cni_del() {
    let (h, uid) = replace_stale("case-c", true, Stale::Unobserved).await;
    let del = op_at(&h, &format!("cni_del {uid}"), false);
    let rm = op_at(&h, &format!("remove_sandbox {uid}"), false);
    assert!(del < rm, "{:?}", h.rt.op_names());
    assert_eq!(
        h.net.teardowns(),
        std::slice::from_ref(&uid),
        "exactly one DEL"
    );
    assert_eq!(
        h.net.setups(),
        std::slice::from_ref(&uid),
        "only the planted ADD"
    );
    assert!(!h.net.attached().contains(&uid), "stale CNI kept");
    delete_and_assert_released(&h, "case-c", &uid).await;
}

/// Astra R4 P1-1: every container create carries the Pod's namespace modes
/// (`hostNetwork` / `hostPID` / `hostIPC` / `shareProcessNamespace`).
#[tokio::test(start_paused = true)]
async fn container_configs_carry_the_pod_namespace_modes() {
    let cases = [
        ("ns-host", true, true, true, false),
        ("ns-shared", false, false, false, true),
        ("ns-plain", false, false, false, false),
    ];
    for (name, host_network, host_pid, host_ipc, share_pid) in cases {
        let h = Harness::start().await;
        let mut p = pod(name, vec![container("app")]);
        p.spec.host_network = host_network;
        p.spec.host_pid = host_pid;
        p.spec.host_ipc = host_ipc;
        p.spec.share_process_namespace = Some(share_pid);
        let uid = h.create_pod(&p).metadata.uid;
        wait_until("running", Duration::from_secs(60), || {
            h.pod(name).is_some_and(|p| p.status.phase == "Running")
        })
        .await;
        let info = h.containers_named(&uid, "app").pop().expect("container");
        let cfg = h.rt.container_config(&info.id).expect("container config");
        let want = PodNamespaceModes {
            host_network,
            host_pid,
            host_ipc,
            share_pid,
        };
        assert_eq!(cfg.pod_namespaces, Some(want), "{name}");
        h.kubelet.shutdown().await;
    }
}
