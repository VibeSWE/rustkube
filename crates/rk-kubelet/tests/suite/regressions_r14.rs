//! Regression tests for the R13 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): an unknown-owner journal file is attributed
//! by its parsed **digest** alone (never its whole file name), a stray
//! outside the journal-key grammar is skipped before it is ever opened, and
//! `status` / `attached` of a detached sandbox only fail closed on records
//! that may be its own.

use std::os::unix::fs::PermissionsExt as _;

use rk_cni::{CniRuntime, derive_sandbox_container_id, parse_journal_key_filename};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries_strict};
use rk_kubelet::runtime::PodNetwork as _;

use crate::regressions_r6::CniFixture;
use crate::regressions_r11::{attachment, read};

fn file_name(p: &std::path::Path) -> &str {
    p.file_name().and_then(|n| n.to_str()).expect("utf-8 name")
}

// ------------------------------------------------------------ P2-1

/// `A` and `B` are both committed on `net-a`; `A`'s record is copied to
/// `backup-net-a-<A's digest>.rkcni.committed` — a grammar-valid name
/// (12-character prefix) whose digest is `A`'s key on `net-a`. The file is
/// provably `A`'s by its digest, even though its whole file name is not
/// `A`'s record path: `status(B)` and `teardown(B)` succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_copy_attributed_by_digest_never_blocks_another_pod() {
    let fx = CniFixture::new("r14-backup-digest");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    net.setup(&attachment(&fx, "pod-a")).await.expect("ADD A");
    let att_b = attachment(&fx, "pod-b");
    let ips_b = net.setup(&att_b).await.expect("ADD B");

    let a_committed = fx.committed_record("pod-a");
    let a_key = parse_journal_key_filename(file_name(&a_committed)).expect("A's key");
    assert_eq!(a_key.prefix, "net-a");
    let backup_name = format!("backup-net-a-{}.rkcni.committed", a_key.digest);
    let backup_key = parse_journal_key_filename(&backup_name).expect("grammar-valid");
    assert_eq!(backup_key.prefix, "backup-net-a");
    assert_eq!(backup_key.digest, a_key.digest);
    let backup = fx.dir.join("results").join(&backup_name);
    std::fs::copy(&a_committed, &backup).expect("backup copy of A");

    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    assert_eq!(
        sandbox_journal_entries_strict(&cni, &cid_b, "eth0")
            .expect("A's backup never blocks B")
            .len(),
        1
    );
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(
        fresh.status("pod-b").await.expect("status(B)"),
        Some(ips_b.clone())
    );
    assert_eq!(net.status("pod-b").await.expect("cached"), Some(ips_b));

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    fresh.teardown(&att_b).await.expect("teardown(B) succeeds");
    assert!(read(&fx.dir.join("trace.log")).contains("a:DEL"));
    assert!(!fx.committed_record("pod-b").exists(), "B's record retired");
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
    assert!(!fresh.attached("pod-b").await.expect("attached(B)"));
    assert!(backup.exists(), "A's backup copy left in place");
    assert!(a_committed.exists(), "A's record untouched");
}

// ------------------------------------------------------------ P2-2

/// An unreadable (`chmod 000`) stray `00-corrupt.rkcni.committed` and a
/// FIFO `00-fifo.rkcni.deleting` sit beside `A`'s valid record: both are
/// outside the journal-key grammar and skipped before any `open`, so the
/// scan never reports them, and `status(A)` / `teardown(A)` succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_stray_is_skipped_before_it_is_opened() {
    let fx = CniFixture::new("r14-unreadable-stray");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att_a = attachment(&fx, "pod-a");
    let ips_a = net.setup(&att_a).await.expect("ADD A");

    let results = fx.dir.join("results");
    let stray = results.join("00-corrupt.rkcni.committed");
    std::fs::write(&stray, b"{ not json").expect("stray");
    std::fs::set_permissions(&stray, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let fifo = results.join("00-fifo.rkcni.deleting");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo");

    let cni = CniRuntime::new(fx.cni_cfg());
    let committed = cni.journal().scan_committed().expect("EACCES never aborts");
    assert!(committed.malformed.is_empty(), "{:?}", committed.malformed);
    assert_eq!(committed.entries.len(), 1);
    let deleting = cni.journal().scan_deleting().expect("FIFO never opened");
    assert!(deleting.malformed.is_empty(), "{:?}", deleting.malformed);

    let cid_a = derive_sandbox_container_id("pod-a", 0);
    assert_eq!(
        sandbox_journal_entries_strict(&cni, &cid_a, "eth0")
            .expect("strays never block A")
            .len(),
        1
    );
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(fresh.status("pod-a").await.expect("status(A)"), Some(ips_a));

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    fresh.teardown(&att_a).await.expect("teardown(A) succeeds");
    assert!(read(&fx.dir.join("trace.log")).contains("a:DEL"));
    assert!(!fx.committed_record("pod-a").exists(), "A's record retired");
    assert_eq!(fresh.status("pod-a").await.expect("status(A)"), None);
    assert!(stray.exists() && fifo.exists(), "strays left in place");
    std::fs::set_permissions(&stray, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
}

// ------------------------------------------------------------ P2-3

/// `A` has a valid committed record and malformed JSON at its own,
/// correctly keyed `.deleting` path (provably `A`'s by digest). `B` was
/// torn down: `status(B)` is `Ok(None)` and `attached(B)` is `false` — the
/// record attributed to `A` never makes `B` inconclusive nor triggers an
/// unnecessary `DEL(B)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_attributed_to_another_pod_never_makes_a_detached_pod_attached() {
    let fx = CniFixture::new("r14-detached-b");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let ips_a = net.setup(&attachment(&fx, "pod-a")).await.expect("ADD A");
    let att_b = attachment(&fx, "pod-b");
    net.setup(&att_b).await.expect("ADD B");
    net.teardown(&att_b).await.expect("teardown(B)");

    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let a_deleting = cni.journal().deleting_path("net-a", &cid_a, "eth0");
    std::fs::write(&a_deleting, b"{\"schema_version\":1,\"sta").expect("A's malformed .deleting");

    assert_eq!(
        sandbox_journal_entries_strict(&cni, &cid_b, "eth0").expect("B unaffected by A"),
        Vec::new()
    );
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
    assert!(!fresh.attached("pod-b").await.expect("attached(B)"));
    assert_eq!(net.status("pod-b").await.expect("cached status(B)"), None);
    assert!(!net.attached("pod-b").await.expect("cached attached(B)"));
    // `A`'s own malformed record keeps `A` inconclusive and attached.
    assert!(fresh.status("pod-a").await.is_err());
    assert!(fresh.attached("pod-a").await.expect("attached(A)"));

    std::fs::remove_file(&a_deleting).expect("repair");
    assert_eq!(fresh.status("pod-a").await.expect("status(A)"), Some(ips_a));
}

// ------------------------------------------------------------ R14 P2

/// `A` and `B` are both committed on `net-a`; `A`'s record is copied to
/// `backup-net-a-<A's digest>.rkcni.committed` and `A`'s original record is
/// **removed**, so no decodable record names `A` except the backup itself.
/// The backup's decoded `(net-a, A, eth0)` hashes to exactly the digest in
/// its file name: its owner is digest-verified as `A`, so `status(B)` and
/// `teardown(B)` succeed — while the backup stays malformed: `status(A)`
/// never adopts it, and `A` stays inconclusive and attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_copy_whose_original_is_removed_is_digest_verified_as_its_owners() {
    let fx = CniFixture::new("r14-backup-orphan");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    net.setup(&attachment(&fx, "pod-a")).await.expect("ADD A");
    let att_b = attachment(&fx, "pod-b");
    let ips_b = net.setup(&att_b).await.expect("ADD B");

    let a_committed = fx.committed_record("pod-a");
    let a_key = parse_journal_key_filename(file_name(&a_committed)).expect("A's key");
    let backup_name = format!("backup-net-a-{}.rkcni.committed", a_key.digest);
    let backup = fx.dir.join("results").join(&backup_name);
    std::fs::copy(&a_committed, &backup).expect("backup copy of A");
    std::fs::remove_file(&a_committed).expect("remove A's original record");

    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let scan = cni.journal().scan_committed().expect("scan");
    assert_eq!(scan.entries.len(), 1, "only B's record is valid");
    assert_eq!(scan.entries[0].container_id, cid_b);
    assert_eq!(scan.malformed.len(), 1, "the backup stays malformed");
    assert_eq!(scan.malformed[0].0, backup);
    assert_eq!(scan.digest_owned.len(), 1, "{:?}", scan.digest_owned);
    assert_eq!(scan.digest_owned[0].0, backup);
    assert_eq!(scan.digest_owned[0].1.container_id, cid_a);
    assert!(scan.malformed_entries.is_empty());
    assert!(
        cni.journal()
            .list_committed()
            .expect("list")
            .iter()
            .all(|e| e.container_id != cid_a),
        "the backup is never listed"
    );

    assert_eq!(
        sandbox_journal_entries_strict(&cni, &cid_b, "eth0")
            .expect("A's orphaned backup never blocks B")
            .len(),
        1
    );
    let err = sandbox_journal_entries_strict(&cni, &cid_a, "eth0")
        .expect_err("A's backup is never adopted for A");
    assert!(err.to_string().contains("unknown owner"), "{err}");

    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), Some(ips_b));
    assert!(fresh.status("pod-a").await.is_err(), "backup never adopted");
    assert!(fresh.attached("pod-a").await.expect("attached(A)"));

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    fresh.teardown(&att_b).await.expect("teardown(B) succeeds");
    let trace = read(&fx.dir.join("trace.log"));
    assert_eq!(
        trace.lines().filter(|l| *l == "a:DEL").count(),
        1,
        "only DEL(B) — A's backup is never replayed: {trace}"
    );
    assert!(!fx.committed_record("pod-b").exists(), "B's record retired");
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
    assert!(!fresh.attached("pod-b").await.expect("attached(B)"));
    assert!(backup.exists(), "A's backup left in place");
    assert!(fresh.status("pod-a").await.is_err(), "still never adopted");
}
