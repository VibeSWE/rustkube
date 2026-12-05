//! Regression tests for the R11 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): an unknown-owner record that may be a
//! sandbox's on ANY network is never hidden by that sandbox's valid
//! `.committed` record on another network, and a sandbox whose only journal
//! record has an unknown owner is never reported detached — a terminating
//! pod always runs its `DEL` and never completes while the record remains.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_cni::{CniRuntime, derive_sandbox_container_id};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries_strict};
use rk_kubelet::runtime::{PodNetwork as _, PodRuntime as _};

use crate::harness::{NS, wait_until};
use crate::regressions_r6::CniFixture;
use crate::regressions_r11::{
    a_record_as, attachment, contradict_config_list_name, install_net_b, read,
};

// ------------------------------------------------------------ P1-1

/// `B` has a valid `.committed` record on `net-a`, `net-b` is the default,
/// and `B`'s `.deleting` (or `.pending`) file on `net-b` is malformed with
/// an unknown owner (garbage, or another sandbox's record): `status(B)` is
/// `Err` — never `B`'s `net-a` IP — on a fresh and on a cached network.
/// `A` (whose own record is valid) is unaffected, `B` recovers once the
/// record is gone, and a malformed record whose owner is KNOWN to be `A`
/// still never blocks `B`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_owner_record_on_another_network_is_never_hidden_by_bs_committed_record() {
    let fx = CniFixture::new("r12-other-net");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let ips_a = net.setup(&attachment(&fx, "pod-a")).await.expect("ADD A");
    let ips_b = net.setup(&attachment(&fx, "pod-b")).await.expect("ADD B");
    install_net_b(&fx, true);
    assert_eq!(
        net.status("pod-b").await.expect("B on net-a"),
        Some(ips_b.clone())
    );
    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let a_committed = fx.committed_record("pod-a");

    let cases = [
        (
            cni.journal().deleting_path("net-b", &cid_b, "eth0"),
            "{\"schema_version\":1,\"sta".to_owned(),
        ),
        (
            cni.journal().deleting_path("net-b", &cid_b, "eth0"),
            a_record_as(&a_committed, "deleting"),
        ),
        (
            cni.journal().pending_path("net-b", &cid_b, "eth0"),
            a_record_as(&a_committed, "pending"),
        ),
    ];
    for (path, body) in cases {
        std::fs::write(&path, &body).expect("malformed record of B on net-b");
        let err = sandbox_journal_entries_strict(&cni, &cid_b, "eth0")
            .expect_err("B's unknown-owner record on net-b");
        assert!(err.to_string().contains("unknown owner"), "{err}");
        let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
        match fresh.status("pod-b").await {
            Err(_) => {}
            Ok(v) => panic!(
                "status(B) adopted B's net-a IP over {}: {v:?}",
                path.display()
            ),
        }
        match net.status("pod-b").await {
            Err(_) => {}
            Ok(v) => panic!("cached status(B) hid {}: {v:?}", path.display()),
        }
        assert!(fresh.attached("pod-b").await.expect("attached(B)"));
        assert_eq!(
            fresh.status("pod-a").await.expect("A unaffected"),
            Some(ips_a.clone())
        );
        std::fs::remove_file(&path).expect("repair");
        assert_eq!(
            fresh.status("pod-b").await.expect("B recovers"),
            Some(ips_b.clone())
        );
    }

    // Known owner: `A`'s record with a suffix/state mismatch, stored under
    // `A`'s own key — never blocks `B`.
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    std::fs::rename(
        &a_committed,
        cni.journal().deleting_path("net-a", &cid_a, "eth0"),
    )
    .expect("A suffix mismatch");
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(
        fresh.status("pod-b").await.expect("B unaffected by A"),
        Some(ips_b)
    );
    assert!(fresh.status("pod-a").await.is_err());
    // `C` has no journal state: a known-owner record of `A` proves nothing
    // about `C`, which stays detached.
    assert!(!fresh.attached("pod-c").await.expect("attached(C)"));
}

// ------------------------------------------------------------ P2-2

/// Ready pod `web` (`B`) on `net-a`, kubelet stopped; then its runtime
/// sandbox and containers disappear, its `net-a` `.committed` record's
/// `config_list.name` is rewritten to `net-b` (unknown owner) and the pod
/// is deleted. Returns `B`'s uid and the corrupt record's path.
async fn terminating_pod_with_unknown_owner_record(
    fx: &CniFixture,
) -> (String, std::path::PathBuf) {
    let uid = fx.ready_pod().await;
    install_net_b(fx, false);
    fx.rt
        .stop_sandbox(&uid, Duration::ZERO)
        .await
        .expect("stop sandbox");
    for c in fx.rt.list_containers(Some(&uid)).await.expect("list") {
        fx.rt.remove_container(&c.id).await.expect("rm container");
    }
    fx.rt.remove_sandbox(&uid).await.expect("rm sandbox");
    assert!(!fx.rt.sandbox_uids().contains(&uid));
    let committed = fx.committed_record(&uid);
    contradict_config_list_name(&committed);
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert!(
        fresh.attached(&uid).await.expect("attached(B)"),
        "an unknown-owner record is never \"detached\""
    );
    fx.api
        .delete::<v1::Pod>(NS, "web", None)
        .expect("delete pod");
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    (uid, committed)
}

fn pod_gone(fx: &CniFixture) -> bool {
    fx.api.get::<v1::Pod>(NS, "web").is_none()
}

/// Same default network (`net-a`): the restarted kubelet runs `DEL(B)` on
/// `net-a` for the terminating sandbox-less pod — releasing the lease and
/// retiring the corrupt record — before termination completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminating_pod_with_unknown_owner_record_runs_del_on_default_network() {
    let fx = CniFixture::new("r12-term-same-default");
    let (_uid, committed) = terminating_pod_with_unknown_owner_record(&fx).await;

    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("pod deleted", Duration::from_secs(60), || pod_gone(&fx)).await;
    let trace = read(&fx.dir.join("trace.log"));
    assert!(trace.contains("a:DEL"), "DEL(B) on net-a ran: {trace}");
    assert!(!trace.contains("b:DEL"), "never DEL on net-b: {trace}");
    assert!(
        !committed.exists(),
        "the corrupt record is retired by DEL(B)"
    );
    k.shutdown().await;
}

/// Default switched to `net-b`: the fallback `DEL(B)` runs on `net-b`, but
/// `B`'s unknown-owner record (and lease) on `net-a` survives it, so pod
/// termination never completes (`FailedKillPod`, pod kept). Once `net-a`
/// is the default again, `DEL(B)` there retires the record and the pod is
/// finally deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminating_pod_with_unknown_owner_record_on_older_network_never_completes() {
    let fx = CniFixture::new("r12-term-switched-default");
    let (_uid, committed) = terminating_pod_with_unknown_owner_record(&fx).await;
    let b_conf = install_net_b(&fx, true);

    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("teardown refused", Duration::from_secs(60), || {
        fx.has_event("FailedKillPod", "unknown owner")
    })
    .await;
    let trace = read(&fx.dir.join("trace.log"));
    assert!(
        trace.contains("b:DEL"),
        "fallback DEL(B) on net-b ran: {trace}"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !pod_gone(&fx),
        "termination never completes over a leaked lease"
    );
    assert!(
        committed.exists(),
        "the corrupt net-a record is still on disk"
    );

    // Default back to net-a: the retried teardown releases it.
    std::fs::remove_file(&b_conf).expect("rm 05-b");
    wait_until("pod deleted", Duration::from_secs(120), || pod_gone(&fx)).await;
    assert!(read(&fx.dir.join("trace.log")).contains("a:DEL"));
    assert!(
        !committed.exists(),
        "corrupt record retired by DEL(B) on net-a"
    );
    k.shutdown().await;
}
