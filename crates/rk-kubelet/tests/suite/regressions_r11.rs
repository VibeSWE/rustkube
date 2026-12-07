//! Regression tests for the R10 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): an unknown-owner record at a sandbox's own
//! intent path is never hidden by its valid `.committed` record, teardown
//! never reports success while an unknown-owner corrupt record survives its
//! `DEL`s, and a record whose `network_name` contradicts its embedded
//! `config_list.name` is never replayed against the other network.

use rk_cni::{CniRuntime, derive_sandbox_container_id};
use rk_kubelet::adapters::CniNetwork;
use rk_kubelet::runtime::{NetworkAttachment, PodNetwork as _};

use crate::harness::NS;
use crate::regressions_r5::write_plugin;
use crate::regressions_r6::CniFixture;

pub fn read(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

pub fn attachment(fx: &CniFixture, uid: &str) -> NetworkAttachment {
    NetworkAttachment {
        pod_uid: uid.to_owned(),
        name: format!("web-{uid}"),
        namespace: NS.to_owned(),
        netns: fx.dir.join("netns").join(uid),
        ..NetworkAttachment::default()
    }
}

/// Installs `plug-b` and (optionally) makes `net-b` the default network.
pub fn install_net_b(fx: &CniFixture, make_default: bool) -> std::path::PathBuf {
    write_plugin(
        &fx.dir.join("bin").join("plug-b"),
        "b",
        "10.77.0.7",
        &fx.dir.join("trace.log"),
    );
    let conf = fx.dir.join("net.d").join("05-b.conflist");
    if make_default {
        std::fs::write(
            &conf,
            r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"plug-b"}]}"#,
        )
        .expect("05-b");
    }
    conf
}

/// `A`'s committed record re-stated as `state` (for an intent file).
pub fn a_record_as(a_committed: &std::path::Path, state: &str) -> String {
    let rec = read(a_committed);
    assert!(rec.contains(r#""state":"committed""#), "{rec}");
    rec.replace(r#""state":"committed""#, &format!(r#""state":"{state}""#))
}

/// Rewrites ONLY the embedded `config_list` (its `name` and plugin type) of
/// the `net-a` record at `committed` to name `net-b`: the record then has
/// an unknown owner (its `network_name` / file name and its config list
/// disagree).
pub fn contradict_config_list_name(committed: &std::path::Path) {
    let rec = read(committed);
    assert!(rec.contains(r#""network_name":"net-a""#), "{rec}");
    let at = rec.find(r#""config_list":{"#).expect("config_list");
    let (head, cfg) = rec.split_at(at);
    assert!(cfg.contains(r#""name":"net-a""#), "{cfg}");
    let cfg = cfg
        .replacen(r#""name":"net-a""#, r#""name":"net-b""#, 1)
        .replace("plug-a", "plug-b");
    std::fs::write(committed, format!("{head}{cfg}")).expect("write");
    assert!(read(committed).contains(r#""network_name":"net-a""#));
}

// ------------------------------------------------------------ P1-1

/// `B` has a valid `.committed` record, but `B`'s own `.deleting` (or
/// `.pending`) file on the same network holds `A`'s record (unknown owner):
/// `status(B)` is inconclusive — never `B`'s committed IP — on a fresh and
/// on a cached network; `A` is unaffected, and `B` recovers once the
/// misfiled intent is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn misfiled_intent_at_bs_own_path_is_never_hidden_by_bs_committed_record() {
    let fx = CniFixture::new("r11-own-intent");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let ips_a = net.setup(&attachment(&fx, "pod-a")).await.expect("ADD A");
    let ips_b = net.setup(&attachment(&fx, "pod-b")).await.expect("ADD B");
    assert_eq!(
        net.status("pod-b").await.expect("cached"),
        Some(ips_b.clone())
    );
    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let a_committed = fx.committed_record("pod-a");

    let intents = [
        (
            cni.journal().deleting_path("net-a", &cid_b, "eth0"),
            "deleting",
        ),
        (
            cni.journal().pending_path("net-a", &cid_b, "eth0"),
            "pending",
        ),
    ];
    for (path, state) in intents {
        std::fs::write(&path, a_record_as(&a_committed, state)).expect("misfile");
        let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
        match fresh.status("pod-b").await {
            Err(_) => {}
            Ok(v) => panic!("status(B) hid B's own malformed .{state}: {v:?}"),
        }
        match net.status("pod-b").await {
            Err(_) => {}
            Ok(v) => panic!("cached status(B) hid B's own malformed .{state}: {v:?}"),
        }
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
}

// ------------------------------------------------------------ P2-2

/// `A` and `B` attached on `net-a`; `B`'s `.committed` file is replaced with
/// `A`'s record (unknown owner); the default network switches to `net-b`.
/// `teardown(B)` runs its fallback `DEL` on `net-b`, but the corrupt record
/// (and `B`'s allocation) on `net-a` is still on disk: `Err`, never `Ok`.
/// Once `net-a` is the default again, `DEL(B)` on `net-a` retires it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teardown_never_succeeds_while_unknown_owner_record_remains_on_older_network() {
    let fx = CniFixture::new("r11-unknown-remains");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att_a = attachment(&fx, "pod-a");
    let att_b = attachment(&fx, "pod-b");
    net.setup(&att_a).await.expect("ADD A");
    net.setup(&att_b).await.expect("ADD B");
    let a_path = fx.committed_record("pod-a");
    let b_path = fx.committed_record("pod-b");
    std::fs::copy(&a_path, &b_path).expect("B's file holds A's record");
    let b_conf = install_net_b(&fx, true);
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");

    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let err = fresh
        .teardown(&att_b)
        .await
        .expect_err("never Ok while B's corrupt net-a record remains");
    assert!(err.to_string().contains("unknown owner"), "{err}");
    let trace = read(&fx.dir.join("trace.log"));
    assert!(
        trace.contains("b:DEL"),
        "fallback DEL(B) on net-b ran: {trace}"
    );
    assert!(b_path.exists(), "the corrupt net-a record is still on disk");
    assert!(a_path.exists(), "A's own record is untouched");

    // Default back to net-a: DEL(B) there retires the corrupt record.
    std::fs::remove_file(&b_conf).expect("rm 05-b");
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    fresh.teardown(&att_b).await.expect("teardown(B) on net-a");
    assert!(read(&fx.dir.join("trace.log")).contains("a:DEL"));
    assert!(
        !b_path.exists(),
        "corrupt record retired by DEL(B) on net-a"
    );
    assert!(a_path.exists(), "A's own record is untouched");
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
}

// ------------------------------------------------------------ P2-3

/// `U`'s committed record under `net-a` has top-level `network_name:
/// "net-a"` but an embedded `config_list.name: "net-b"`: it is malformed
/// with an unknown owner — `status(U)` is inconclusive, and teardown never
/// replays `DEL` on `net-b` while marking `net-a` released: it releases
/// `net-a` (the default) and retires the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_whose_config_list_names_another_network_is_never_replayed() {
    let fx = CniFixture::new("r11-cfg-name");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att = attachment(&fx, "pod-u");
    net.setup(&att).await.expect("ADD on net-a");
    install_net_b(&fx, false);
    let committed = fx.committed_record("pod-u");
    contradict_config_list_name(&committed);

    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    match fresh.status("pod-u").await {
        Err(_) => {}
        Ok(ips) => panic!("status(U) trusted a contradictory record: {ips:?}"),
    }
    // Unknown owner (it may be U's): never conclusively detached, so a
    // terminating pod always runs its teardown (`DEL`).
    assert!(fresh.attached("pod-u").await.expect("attached(U)"));

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    fresh.teardown(&att).await.expect("teardown(U)");
    let trace = read(&fx.dir.join("trace.log"));
    assert!(!trace.contains("b:DEL"), "never DEL on net-b: {trace}");
    assert!(trace.contains("a:DEL"), "net-a released: {trace}");
    assert!(!committed.exists(), "the record is retired by DEL on net-a");
    assert_eq!(fresh.status("pod-u").await.expect("status(U)"), None);
}
