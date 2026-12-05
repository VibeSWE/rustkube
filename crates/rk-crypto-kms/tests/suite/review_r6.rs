//! Regression tests for the Astra 6.2 R5 review findings (R6 polish): rotation status
//! witnesses carry a *key epoch* (advanced by every health revocation and every switch
//! to a different key id) and are re-validated once the pre-epoch writers drained,
//! before every rewrite and after the scan; a forced `Status` refresh is only
//! superseded by a revocation, a cache reset or a key switch — never by a concurrent
//! same-key write-path publication — nor (R7) by a delayed reply from a `Status` call
//! issued *before* a newer publication of a different key id, nor (R8) by a delayed
//! reply that disagrees with *any* publication that landed while it was in flight
//! (even one from a call issued earlier whose provider key read was delayed).
//!
//! Unit-level regression next to the code: `transformer.rs`
//! `status_witness_tracks_key_switches` (`A -> B -> A` invalidates a witness without
//! any revocation; same-key republications keep it).

use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;

use rk_crypto_kms::{EncStoreError, KmsEnvelopeOptions, KmsErrorKind, RotationReport, Transformer};
use rk_store_api::{KvStore, StoreError, TxnRequest};

use crate::common::{
    FaultKms, block_on, committed, contains, crypto_kind, key, kms_of, mem_store, secret_key,
    secret_value, secrets,
};
use crate::review_r3::raw;
use crate::review_r5::{GateKms, Store, WAIT, eventually, kms_t, put, spawn_put};

fn fault_t(kms: &Arc<FaultKms>, opts: KmsEnvelopeOptions) -> Transformer {
    Transformer::kms("kms1", Arc::clone(kms) as _, opts).unwrap()
}

fn spawn_rotation_batch(
    store: &Arc<Store>,
    batch: usize,
) -> mpsc::Receiver<Result<RotationReport, EncStoreError>> {
    let (tx, rx) = mpsc::sync_channel(1);
    let store = Arc::clone(store);
    thread::spawn(move || {
        tx.send(block_on(store.rotate_prefix(b"/registry/secrets/", batch)))
            .unwrap();
    });
    rx
}

fn is_conflict<T: std::fmt::Debug>(r: &Result<T, EncStoreError>) -> bool {
    matches!(r, Err(EncStoreError::Store(StoreError::Conflict { .. })))
}

// ---------------------------------------------------------------------------------
// P1-1: witnesses re-validated once every pre-epoch writer drained.

/// P1-1: a pre-epoch writer is already registered and inside `Encrypt` when rotation
/// refreshes provider A (key-2), validates A's witness and opens its epoch. While
/// rotation drains it, the KMS moves to key-3 and the writer's `Encrypt` reports key-3:
/// the key-id mismatch revokes A (key-2 retained). The post-drain validation must
/// catch the revocation — not certify the key-2 row as `already_current` — and
/// re-refresh (key-3), re-fence and rotate the row.
#[test]
fn post_drain_witness_check_catches_a_pre_epoch_writer_revocation() {
    let kms = FaultKms::new("key-2", 2);
    let store = Arc::new(mem_store(secrets(vec![fault_t(
        &kms,
        KmsEnvelopeOptions {
            dek_max_writes: 1,
            ..KmsEnvelopeOptions::default()
        },
    )])));
    let row = secret_key("ns", "row");
    put(&store, &row, 1); // under key-2; the seed's one-write budget is used up
    assert!(contains(&raw(&store, &row), b"key-2"));

    let encrypts = kms.encrypts.load(Ordering::SeqCst);
    kms.encrypt_gate.close();
    let writer = spawn_put(&store, &secret_key("ns", "w"));
    kms.encrypt_gate.wait_entered(encrypts + 1); // registered pre-epoch, wrap held

    let epoch = store.writer_epoch();
    let rotation = spawn_rotation_batch(&store, 10);
    eventually("rotation draining the pre-epoch writer", || {
        store.drain_waiters() == 1
    });
    assert_eq!(store.writer_epoch(), epoch + 1, "A validated, epoch opened");
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert_eq!(t.current_key_id().as_deref(), Some("key-2"));

    kms.inner.add_key("key-3", key(3)).unwrap();
    kms.inner.set_primary("key-3").unwrap();
    kms.encrypt_gate.open();
    assert_eq!(
        crypto_kind(writer.recv_timeout(WAIT).unwrap()),
        KmsErrorKind::ProviderUnhealthy
    );
    assert_eq!(t.stats().key_id_mismatches, 1, "A revoked after its check");

    let report = rotation.recv_timeout(WAIT).unwrap().unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (1, 1, 0),
        "a key-2 row must not be certified after A was revoked: {report:?}"
    );
    assert_eq!(
        store.writer_epoch(),
        epoch + 2,
        "re-refreshed and re-fenced"
    );
    assert_eq!(t.current_key_id().as_deref(), Some("key-3"));
    let at_rest = raw(&store, &row);
    assert!(contains(&at_rest, b"key-3") && !contains(&at_rest, b"key-2"));
    assert_eq!(
        block_on(store.get(&row, None)).unwrap().0.unwrap().value,
        secret_value("v", 1)
    );
}

// ---------------------------------------------------------------------------------
// P1-2: a healthy A -> B -> A switch during the scan fails the rotation.

/// P1-2: rotation (one row per page) witnesses key-A and starts scanning; while it
/// unwraps the first row, the KMS switches to key-B — a writer stores a row under B,
/// after the scan revision — and back to key-A, published by another writer. All
/// healthy: no revocation, no `Encrypt` mismatch, key-A published at both ends. The
/// scan must not report success (it would certify "everything on key-A" while a B
/// row exists): the end-of-scan key-epoch check fails it with `409`. A re-run then
/// rotates the B row.
#[test]
fn key_switch_back_and_forth_during_the_scan_is_a_conflict() {
    let kms = FaultKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![fault_t(
        &kms,
        KmsEnvelopeOptions {
            status_ttl: std::time::Duration::ZERO,
            dek_max_writes: 1,
            // Every row has its own seed and only the newest stays cached, so the
            // scan unwraps (KMS `Decrypt`) the first row.
            dek_cache_capacity: 1,
            ..KmsEnvelopeOptions::default()
        },
    )])));
    let (r1, r2) = (secret_key("ns", "r1"), secret_key("ns", "r2"));
    put(&store, &r1, 1);
    put(&store, &r2, 1);

    let decrypts = kms.decrypts.load(Ordering::SeqCst);
    kms.decrypt_gate.close();
    let rotation = spawn_rotation_batch(&store, 1);
    kms.decrypt_gate.wait_entered(decrypts + 1); // fenced on key-A, unwrapping r1

    let (rb, ra) = (secret_key("ns", "z-b"), secret_key("ns", "z-a"));
    kms.inner.add_key("key-B", key(2)).unwrap();
    kms.inner.set_primary("key-B").unwrap();
    put(&store, &rb, 1);
    assert!(contains(&raw(&store, &rb), b"key-B"));
    kms.inner.set_primary("key-A").unwrap();
    put(&store, &ra, 1);
    assert!(contains(&raw(&store, &ra), b"key-A"));
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));
    assert_eq!(t.stats().key_id_mismatches, 0, "healthy switches only");

    kms.decrypt_gate.open();
    let r = rotation.recv_timeout(WAIT).unwrap();
    assert!(
        is_conflict(&r),
        "A -> B -> A during the scan must not certify mixed-key rows: {r:?}"
    );

    let report = block_on(store.rotate_prefix(b"/registry/secrets/", 1)).unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (4, 1, 3),
        "{report:?}"
    );
    for k in [&r1, &r2, &rb, &ra] {
        let at_rest = raw(&store, k);
        assert!(contains(&at_rest, b"key-A") && !contains(&at_rest, b"key-B"));
        assert_eq!(
            block_on(store.get(k, None)).unwrap().0.unwrap().value,
            secret_value("v", 1)
        );
    }
}

/// P1-2 (rewrite path): a key switch between the fence and a rewrite's CAS fails the
/// rotation with `409` before the rewrite commits, even when the switch is undone.
#[test]
fn key_switch_before_a_rewrite_is_a_conflict() {
    let kms = FaultKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![fault_t(
        &kms,
        KmsEnvelopeOptions {
            status_ttl: std::time::Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        },
    )])));
    let row = secret_key("ns", "row");
    put(&store, &row, 1);
    kms.inner.add_key("key-B", key(2)).unwrap();
    kms.inner.set_primary("key-B").unwrap();
    store.config().clear_dek_caches(); // the rewrite must unwrap + wrap via KMS

    // Rotation witnesses key-B; the row (key-A) needs a rewrite whose `Encrypt` is held.
    let encrypts = kms.encrypts.load(Ordering::SeqCst);
    kms.encrypt_gate.close();
    let rotation = spawn_rotation_batch(&store, 10);
    kms.encrypt_gate.wait_entered(encrypts + 1);
    // B -> A -> B while the rewrite's Encrypt is in flight (healthy publications).
    let cfg = store.config();
    kms.inner.set_primary("key-A").unwrap();
    assert_eq!(kms_of(&cfg).refresh_status().unwrap(), "key-A");
    kms.inner.set_primary("key-B").unwrap();
    assert_eq!(kms_of(&cfg).refresh_status().unwrap(), "key-B");
    assert_eq!(kms_of(&cfg).stats().key_id_mismatches, 0);
    kms.encrypt_gate.open();
    let r = rotation.recv_timeout(WAIT).unwrap();
    assert!(is_conflict(&r), "{r:?}");
    assert!(
        contains(&raw(&store, &row), b"key-A"),
        "the rewrite never committed"
    );
    let report = block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!((report.scanned, report.rotated), (1, 1), "{report:?}");
}

// ---------------------------------------------------------------------------------
// P2-3: same-key write-path polls never supersede a forced refresh.

/// P2-3: with `status_ttl = 0`, a writer polls `Status` and republishes the same
/// healthy key while rotation's forced `Status` RPC is in flight. The forced refresh
/// must publish and return its own reply on attempt 1 (no discard, no re-poll, no
/// `ProviderUnavailable`) and rotation must succeed.
#[test]
fn same_key_write_path_poll_never_supersedes_a_forced_refresh() {
    let kms = GateKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![kms_t(
        "kms1",
        &kms,
        KmsEnvelopeOptions {
            status_ttl: std::time::Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        },
    )])));
    let (k0, k1) = (secret_key("ns", "k0"), secret_key("ns", "k1"));
    put(&store, &k0, 1); // Status call 0
    let calls = kms.status_calls.load(Ordering::SeqCst);
    let refresh_gate = kms.hold_status(calls);

    let rotation = spawn_rotation_batch(&store, 10);
    refresh_gate.wait_entered(1); // rotation's forced Status in flight
    for (i, k) in [&k1, &k0].into_iter().enumerate() {
        // Each write re-polls (ttl 0) and republishes key-A mid-refresh.
        committed(spawn_put(&store, k).recv_timeout(WAIT).unwrap().unwrap());
        assert_eq!(kms.status_calls.load(Ordering::SeqCst), calls + 2 + i);
    }
    refresh_gate.open();

    let report = rotation.recv_timeout(WAIT).unwrap().unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (2, 0, 2),
        "{report:?}"
    );
    assert_eq!(
        kms.status_calls.load(Ordering::SeqCst),
        calls + 3,
        "the forced refresh used exactly one Status call (its reply was not discarded)"
    );
    let cfg = store.config();
    assert_eq!(kms_of(&cfg).current_key_id().as_deref(), Some("key-A"));
}

// ---------------------------------------------------------------------------------
// R6 P1: a delayed older `Status` reply never overwrites a newer publication.

/// R6 P1: the store holds a row under key-B while key-A is published. Rotation's
/// forced `Status` RPC (issued first) observes key-B and is held; the KMS switches
/// back to key-A and a *later* forced poll republishes key-A (same key, so the key
/// epoch does not move). The delayed key-B reply must be rejected as stale and
/// re-polled — never published, never witnessed — so the key-B row is rewritten under
/// key-A instead of being certified `already_current`.
#[test]
fn delayed_older_status_reply_never_overwrites_a_newer_publication() {
    let kms = GateKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![kms_t(
        "kms1",
        &kms,
        KmsEnvelopeOptions::default(),
    )])));
    let row = secret_key("ns", "row");
    kms.rotate_to("key-B", 2);
    put(&store, &row, 1); // Status call 0 (key-B); the row is stored under key-B
    assert!(contains(&raw(&store, &row), b"key-B"));
    kms.set_primary("key-A");
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert_eq!(t.refresh_status().unwrap(), "key-A"); // Status call 1
    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));

    // Rotation's forced Status (call 2) observes key-B and is held.
    kms.set_primary("key-B");
    let calls = kms.status_calls.load(Ordering::SeqCst);
    let refresh_gate = kms.hold_status(calls);
    let rotation = spawn_rotation_batch(&store, 10);
    refresh_gate.wait_entered(1);

    // A later Status (call 3) observes key-A and publishes it (same key as published).
    kms.set_primary("key-A");
    assert_eq!(t.refresh_status().unwrap(), "key-A");
    assert_eq!(kms.status_calls.load(Ordering::SeqCst), calls + 2);
    refresh_gate.open();

    let report = rotation.recv_timeout(WAIT).unwrap().unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (1, 1, 0),
        "the stale key-B reply must not certify the key-B row: {report:?}"
    );
    assert_eq!(
        kms.status_calls.load(Ordering::SeqCst),
        calls + 3,
        "the stale reply was discarded and re-polled exactly once"
    );
    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));
    assert_eq!(t.stats().key_id_mismatches, 0, "no revocation involved");
    let at_rest = raw(&store, &row);
    assert!(contains(&at_rest, b"key-A") && !contains(&at_rest, b"key-B"));
    assert_eq!(
        block_on(store.get(&row, None)).unwrap().0.unwrap().value,
        secret_value("v", 1)
    );
}

/// R6 P1 (write path): a writer's `Status` poll observes key-B and is held while a
/// later forced refresh publishes key-A. The delayed write-path key-B reply must not
/// overwrite the newer key-A publication: the writer re-polls and encrypts under key-A.
#[test]
fn delayed_older_write_path_status_reply_never_overwrites_a_newer_publication() {
    let kms = GateKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![kms_t(
        "kms1",
        &kms,
        KmsEnvelopeOptions {
            status_ttl: std::time::Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        },
    )])));
    let row = secret_key("ns", "row");
    put(&store, &row, 1); // Status call 0 (key-A)
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));

    kms.rotate_to("key-B", 2);
    let calls = kms.status_calls.load(Ordering::SeqCst);
    let poll_gate = kms.hold_status(calls);
    let writer = spawn_put(&store, &row);
    poll_gate.wait_entered(1); // the writer's Status observed key-B and is held

    kms.set_primary("key-A");
    assert_eq!(t.refresh_status().unwrap(), "key-A");
    poll_gate.open();
    committed(writer.recv_timeout(WAIT).unwrap().unwrap());

    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));
    assert_eq!(
        kms.status_calls.load(Ordering::SeqCst),
        calls + 3,
        "the stale write-path reply was discarded and re-polled"
    );
    let at_rest = raw(&store, &row);
    assert!(contains(&at_rest, b"key-A") && !contains(&at_rest, b"key-B"));
}

// ---------------------------------------------------------------------------------
// R7 P1: a reply disagreeing with a publication that landed in flight is stale, even
// when that publication came from an *earlier-issued* call.

/// R7 P1: the store holds a row under key-B while key-A is published. A writer's
/// `Status` RPC is issued first and pauses **before** the KMS reads its key; the KMS
/// switches to key-B and rotation's forced `Status` (issued later) reads key-B and
/// pauses **after** the read. The KMS switches back to key-A; the writer resumes,
/// reads key-A and republishes key-A (same key: the key epoch does not move). The
/// delayed key-B reply must be rejected — a publication landed while it was in flight
/// and disagrees with it — and re-polled, so the key-B row is rewritten under key-A
/// instead of being certified `already_current`. (An issue-order sequence number
/// would accept it: the rotation call was issued *after* the writer's.)
#[test]
fn delayed_status_reply_never_overwrites_an_earlier_issued_later_read_publication() {
    let kms = GateKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![kms_t(
        "kms1",
        &kms,
        KmsEnvelopeOptions::default(),
    )])));
    let (row, wrow) = (secret_key("ns", "row"), secret_key("ns", "writer"));
    kms.rotate_to("key-B", 2);
    put(&store, &row, 1); // Status call 0 (key-B); the row is stored under key-B
    assert!(contains(&raw(&store, &row), b"key-B"));
    kms.set_primary("key-A");
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert_eq!(t.refresh_status().unwrap(), "key-A"); // Status call 1
    // Revoke the cached status so the next write polls `Status` on the write path.
    cfg.clear_dek_caches();

    // 1. The writer's Status (call 2) is issued and pauses before reading the key.
    let calls = kms.status_calls.load(Ordering::SeqCst);
    let writer_gate = kms.hold_status_before_read(calls);
    let writer = spawn_put(&store, &wrow);
    writer_gate.wait_entered(1);

    // 2. KMS -> key-B; rotation's forced Status (call 3) reads key-B and pauses.
    kms.set_primary("key-B");
    let refresh_gate = kms.hold_status(calls + 1);
    let rotation = spawn_rotation_batch(&store, 10);
    refresh_gate.wait_entered(1);

    // 3. KMS -> key-A; the writer reads key-A and republishes it (same key).
    kms.set_primary("key-A");
    writer_gate.open();
    committed(writer.recv_timeout(WAIT).unwrap().unwrap());
    assert!(contains(&raw(&store, &wrow), b"key-A"));
    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));
    // Keep the rotation scan to the key-B row alone (a delete never polls Status).
    committed(block_on(store.txn(TxnRequest::delete(wrow.clone(), None))).unwrap());
    assert_eq!(kms.status_calls.load(Ordering::SeqCst), calls + 2);

    // 4. The delayed key-B reply resumes: superseded, re-polled (call 4, key-A).
    refresh_gate.open();
    let report = rotation.recv_timeout(WAIT).unwrap().unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (1, 1, 0),
        "the stale key-B reply must not certify the key-B row: {report:?}"
    );
    assert_eq!(
        kms.status_calls.load(Ordering::SeqCst),
        calls + 3,
        "the stale reply was discarded and re-polled exactly once"
    );
    assert_eq!(t.current_key_id().as_deref(), Some("key-A"));
    assert_eq!(t.stats().key_id_mismatches, 0, "no revocation involved");
    let at_rest = raw(&store, &row);
    assert!(contains(&at_rest, b"key-A") && !contains(&at_rest, b"key-B"));
    assert_eq!(
        block_on(store.get(&row, None)).unwrap().0.unwrap().value,
        secret_value("v", 1)
    );
}
