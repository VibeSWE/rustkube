//! Regression tests for the R12 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): an unknown-owner journal file is attributed
//! by its **digest** only (a sanitized prefix never names its network) and
//! fails closed when no digest proves its owner, while a file outside the
//! writer's exact journal-key grammar is a stray that never blocks a
//! healthy pod's `status` or `teardown`.

use rk_cni::{CniRuntime, derive_sandbox_container_id, parse_journal_key_filename};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries_strict};
use rk_kubelet::runtime::PodNetwork as _;

use crate::regressions_r6::CniFixture;
use crate::regressions_r11::{attachment, read};

fn file_name(p: &std::path::Path) -> &str {
    p.file_name().and_then(|n| n.to_str()).expect("utf-8 name")
}

// ------------------------------------------------------------ P1

/// `B` has a valid `.committed` record on the default `net-a`, and a
/// malformed (garbage) `.deleting` record on a previous network that no
/// decodable record names:
///
/// * `.net-b` (file prefix `net-b`: its leading dot was stripped) — the
///   digest is `B`'s key on a dot-stripped preimage of the prefix, so it is
///   `B`'s: `status(B)` is `Err`, `teardown(B)` is `Err` (it releases
///   `net-a` but never reports success while `.net-b`'s record remains),
///   and `A` is provably unaffected;
/// * `net/b` (file prefix `net_b`: substituted, not enumerable) — no digest
///   proves the owner: fail closed for `B` (and for `A`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unproven_owner_on_a_lossy_previous_network_fails_closed() {
    let fx = CniFixture::new("r13-lossy-prev-net");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att_a = attachment(&fx, "pod-a");
    let att_b = attachment(&fx, "pod-b");
    let ips_a = net.setup(&att_a).await.expect("ADD A");
    let ips_b = net.setup(&att_b).await.expect("ADD B");
    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let garbage = b"{\"schema_version\":1,\"sta";

    // Unattributable: substituted prefix `net_b`.
    let subst = cni.journal().deleting_path("net/b", &cid_b, "eth0");
    assert!(
        file_name(&subst).starts_with("net_b-"),
        "{}",
        subst.display()
    );
    assert!(parse_journal_key_filename(file_name(&subst)).is_some());
    std::fs::write(&subst, garbage).expect("B's record on net/b");
    let err = sandbox_journal_entries_strict(&cni, &cid_b, "eth0").expect_err("fail closed");
    assert!(err.to_string().contains("unknown owner"), "{err}");
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert!(
        fresh.status("pod-b").await.is_err(),
        "status(B) fails closed"
    );
    assert!(net.status("pod-b").await.is_err(), "cached status(B) too");
    assert!(
        fresh.status("pod-a").await.is_err(),
        "no digest proves the record is not A's"
    );
    std::fs::remove_file(&subst).expect("repair");
    assert_eq!(
        fresh.status("pod-b").await.expect("B recovers"),
        Some(ips_b.clone())
    );

    // Attributable by digest: dot-stripped prefix `net-b` of `.net-b`.
    let dotted = cni.journal().deleting_path(".net-b", &cid_b, "eth0");
    assert!(
        file_name(&dotted).starts_with("net-b-"),
        "{}",
        dotted.display()
    );
    std::fs::write(&dotted, garbage).expect("B's record on .net-b");
    let err = sandbox_journal_entries_strict(&cni, &cid_b, "eth0").expect_err("B's record");
    assert!(err.to_string().contains("unknown owner"), "{err}");
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    match fresh.status("pod-b").await {
        Err(_) => {}
        Ok(v) => panic!("status(B) hid B's .net-b record behind net-a: {v:?}"),
    }
    match net.status("pod-b").await {
        Err(_) => {}
        Ok(v) => panic!("cached status(B) hid B's .net-b record: {v:?}"),
    }
    assert_eq!(
        fresh
            .status("pod-a")
            .await
            .expect("proven B's: A unaffected"),
        Some(ips_a.clone())
    );

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    let err = fresh
        .teardown(&att_b)
        .await
        .expect_err("never Ok while B's .net-b record remains");
    assert!(err.to_string().contains("unknown owner"), "{err}");
    assert!(
        read(&fx.dir.join("trace.log")).contains("a:DEL"),
        "net-a released"
    );
    assert!(dotted.exists(), "the .net-b record is still on disk");
    assert!(
        !fx.committed_record("pod-b").exists(),
        "net-a record retired"
    );
    assert!(fresh.status("pod-b").await.is_err(), "still inconclusive");
    // `B` no longer has a decodable record: nothing proves the `.net-b`
    // record is `B`'s rather than `A`'s ⇒ `A` fails closed too.
    assert!(fresh.status("pod-a").await.is_err(), "unproven owner");

    // Operator repairs the record: the retried teardown completes.
    std::fs::remove_file(&dotted).expect("repair");
    fresh.teardown(&att_b).await.expect("teardown(B)");
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
    assert_eq!(fresh.status("pod-a").await.expect("status(A)"), Some(ips_a));
}

// ------------------------------------------------------------ P2

/// Stray files that only resemble journal records — a backup copy of `A`'s
/// record under a 55-character `backup-<48-char prefix>` prefix, names with
/// a space, a `+`, a non-ASCII character or a leading `.` in the prefix
/// (outside the writer's alphabet), and `00-corrupt.rkcni.committed`
/// (no digest) — are not journal
/// keys: `A`'s `status` still returns its committed IP and `teardown(A)`
/// succeeds cleanly, leaving the strays in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stray_non_journal_files_never_block_a_healthy_pod() {
    let fx = CniFixture::new("r13-strays");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att_a = attachment(&fx, "pod-a");
    let ips_a = net.setup(&att_a).await.expect("ADD A");
    let a_committed = fx.committed_record("pod-a");
    let a_key = parse_journal_key_filename(file_name(&a_committed)).expect("A's key");
    assert_eq!(a_key.prefix, "net-a");
    let digest = a_key.digest.to_owned();
    let p48 = "p".repeat(48);
    let backup_prefix = format!("backup-{p48}");
    assert_eq!(backup_prefix.len(), 55);

    let results = fx.dir.join("results");
    let strays = [
        format!("{backup_prefix}-{digest}.rkcni.committed"),
        format!("net a-{digest}.rkcni.committed"),
        format!("net+a-{digest}.rkcni.deleting"),
        format!("n\u{e9}t-{digest}.rkcni.pending"),
        format!(".net-a-{digest}.rkcni.deleting"),
        "00-corrupt.rkcni.committed".to_owned(),
    ];
    for (i, name) in strays.iter().enumerate() {
        assert!(parse_journal_key_filename(name).is_none(), "{name}");
        let path = results.join(name);
        if i == 0 {
            std::fs::copy(&a_committed, &path).expect("backup copy");
        } else {
            std::fs::write(&path, b"{ not json").expect("stray");
        }
    }

    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    assert_eq!(
        sandbox_journal_entries_strict(&cni, &cid_a, "eth0")
            .expect("strays never block A")
            .len(),
        1
    );
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(
        fresh.status("pod-a").await.expect("status(A)"),
        Some(ips_a.clone())
    );
    assert_eq!(net.status("pod-a").await.expect("cached"), Some(ips_a));

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    fresh.teardown(&att_a).await.expect("teardown(A) succeeds");
    assert!(read(&fx.dir.join("trace.log")).contains("a:DEL"));
    assert!(!a_committed.exists(), "A's record retired");
    for name in &strays {
        assert!(results.join(name).exists(), "stray {name} left in place");
    }
}
