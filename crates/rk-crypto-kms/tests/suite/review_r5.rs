//! Regression tests for the Astra 6.2 R4 review findings (R5 polish): health-witnessed
//! rotation epochs, `Status` flights detached at publication, drain-waiter cleanup,
//! read-side annotation compatibility and the per-attempt rotation TTL guard.
//!
//! Unit-level regressions live next to the code: overlapping reapers never losing a
//! backend wakeup and drain wakers released on completion / cancellation
//! (`store.rs`, P1-1 / P2-5), a failed `Status` poll revoking a follower's seed match
//! and witness revocation bookkeeping (`transformer.rs`, P1-3 / P1-2), and the
//! read-vs-write annotation budgets (`envelope.rs`, `kmsv2.rs`, P2-6).

#![allow(clippy::cast_possible_truncation)]
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_crypto_kms::kmsv2::proto;
use rk_crypto_kms::{
    AeadAlgorithm, Annotations, EncStoreError, EncryptedKvStore, EncryptionConfig,
    KmsEncryptResponse, KmsEnvelopeOptions, KmsError, KmsErrorKind, KmsProvider, KmsStatus,
    LocalKms, ResourceRule, RotationReport, Transformer, TransformerChain, envelope,
};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore, TxnOutcome, TxnRequest};
use zeroize::Zeroizing;

use crate::common::{
    BlockGate, Task, aead, block_on, committed, contains, crypto_kind, key, kms_of, local_kms,
    mem_store, secret_key, secret_value, secrets,
};
use crate::review_r3::{Hold, gated, raw};

pub(crate) const WAIT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------
// A KMS whose individual `Status` calls (by call index) can be held, whose `Encrypt`
// can return injected annotations, and whose `Decrypt` records the annotation count.

pub(crate) struct GateKms {
    inner: Arc<LocalKms>,
    pub(crate) status_calls: AtomicUsize,
    status_gates: Mutex<BTreeMap<usize, Arc<BlockGate>>>,
    status_pre_gates: Mutex<BTreeMap<usize, Arc<BlockGate>>>,
    encrypt_annotations: Mutex<Annotations>,
    max_decrypt_annotations: AtomicUsize,
}

impl GateKms {
    pub(crate) fn new(key_id: &str, seed: u8) -> Arc<Self> {
        Arc::new(Self {
            inner: local_kms(key_id, seed),
            status_calls: 0.into(),
            status_gates: Mutex::new(BTreeMap::new()),
            status_pre_gates: Mutex::new(BTreeMap::new()),
            encrypt_annotations: Mutex::new(Annotations::new()),
            max_decrypt_annotations: 0.into(),
        })
    }

    /// KMS-side key rotation: `key_id` becomes the primary.
    pub(crate) fn rotate_to(&self, key_id: &str, seed: u8) {
        self.inner.add_key(key_id, key(seed)).unwrap();
        self.inner.set_primary(key_id).unwrap();
    }

    /// KMS-side switch back to an already-added key: `key_id` becomes the primary.
    pub(crate) fn set_primary(&self, key_id: &str) {
        self.inner.set_primary(key_id).unwrap();
    }

    /// `Status` call number `idx` (0-based) reads its reply, then blocks on the
    /// returned (closed) gate.
    pub(crate) fn hold_status(&self, idx: usize) -> Arc<BlockGate> {
        let g = Arc::new(BlockGate::new());
        g.close();
        self.status_gates
            .lock()
            .unwrap()
            .insert(idx, Arc::clone(&g));
        g
    }

    /// `Status` call number `idx` (0-based) blocks on the returned (closed) gate
    /// **before** reading its reply: the reply reflects the KMS state when the gate
    /// opens, not when the call was issued.
    pub(crate) fn hold_status_before_read(&self, idx: usize) -> Arc<BlockGate> {
        let g = Arc::new(BlockGate::new());
        g.close();
        self.status_pre_gates
            .lock()
            .unwrap()
            .insert(idx, Arc::clone(&g));
        g
    }
}

impl KmsProvider for GateKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        let idx = self.status_calls.fetch_add(1, Ordering::SeqCst);
        let pre = self.status_pre_gates.lock().unwrap().get(&idx).cloned();
        if let Some(g) = pre {
            g.pass();
        }
        // The reply reflects the KMS state when the key is read (after any pre-gate).
        let reply = self.inner.status();
        let gate = self.status_gates.lock().unwrap().get(&idx).cloned();
        if let Some(g) = gate {
            g.pass();
        }
        reply
    }

    fn encrypt(&self, uid: &str, pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        let mut r = self.inner.encrypt(uid, pt)?;
        r.annotations = self.encrypt_annotations.lock().unwrap().clone();
        Ok(r)
    }

    fn decrypt(
        &self,
        uid: &str,
        ct: &[u8],
        key_id: &str,
        ann: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.max_decrypt_annotations
            .fetch_max(ann.len(), Ordering::SeqCst);
        self.inner.decrypt(uid, ct, key_id, ann)
    }
}

pub(crate) type Store = EncryptedKvStore<MvccCacher>;

pub(crate) fn kms_t(name: &str, kms: &Arc<GateKms>, opts: KmsEnvelopeOptions) -> Transformer {
    Transformer::kms(name, Arc::clone(kms) as _, opts).unwrap()
}

pub(crate) fn put(store: &Store, k: &Bytes, version: u32) {
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("v", version)))).unwrap());
}

pub(crate) fn spawn_put(
    store: &Arc<Store>,
    k: &Bytes,
) -> mpsc::Receiver<Result<TxnOutcome, EncStoreError>> {
    let (tx, rx) = mpsc::sync_channel(1);
    let (store, k) = (Arc::clone(store), k.clone());
    thread::spawn(move || {
        tx.send(block_on(
            store.txn_typed(TxnRequest::put(k, secret_value("w", 1))),
        ))
        .unwrap();
    });
    rx
}

fn spawn_rotation(
    store: &Arc<Store>,
    prefix: &'static [u8],
) -> mpsc::Receiver<Result<RotationReport, EncStoreError>> {
    let (tx, rx) = mpsc::sync_channel(1);
    let store = Arc::clone(store);
    thread::spawn(move || {
        tx.send(block_on(store.rotate_prefix(prefix, 10))).unwrap();
    });
    rx
}

/// Waits (bounded) until `cond` holds.
pub(crate) fn eventually(what: &str, cond: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !cond() {
        assert!(t0.elapsed() < WAIT, "timed out waiting for {what}");
        thread::yield_now();
    }
}

// ---------------------------------------------------------------------------------
// P1-2: rotation never opens an epoch on a refresh whose health was revoked.

/// P1-2: rotation refreshes provider A (`kms1`, key-2), then waits on provider B's
/// `Status`. Meanwhile the KMS moves to key-3 and a writer's `Encrypt` reports key-3:
/// the key-id mismatch invalidates A (health revoked, `current_key_id` key-2
/// retained). Rotation must not open its epoch on A's revoked witness — it would
/// count every key-2 row as `already_current` — but re-refresh (publishing key-3) and
/// rotate the key-2 row.
#[test]
fn rotation_rejects_a_refresh_invalidated_while_another_provider_refreshes() {
    let pa = GateKms::new("key-2", 2);
    let pb = GateKms::new("key-pb", 9);
    let store = Arc::new(mem_store(secrets(vec![
        kms_t(
            "kms1",
            &pa,
            KmsEnvelopeOptions {
                dek_max_writes: 1,
                ..KmsEnvelopeOptions::default()
            },
        ),
        kms_t("kms2", &pb, KmsEnvelopeOptions::default()),
    ])));
    let row = secret_key("ns", "row");
    put(&store, &row, 1); // under key-2; the seed's one-write budget is used up
    assert!(contains(&raw(&store, &row), b"key-2"));

    let pb_gate = pb.hold_status(0);
    let rotation = spawn_rotation(&store, b"/registry/secrets/");
    pb_gate.wait_entered(1); // kms1 refreshed (key-2), kms2's Status held
    assert_eq!(
        kms_of(&store.config()).current_key_id().as_deref(),
        Some("key-2")
    );

    pa.rotate_to("key-3", 3);
    let r = spawn_put(&store, &secret_key("ns", "w"))
        .recv_timeout(WAIT)
        .unwrap();
    assert_eq!(crypto_kind(r), KmsErrorKind::ProviderUnhealthy);
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert_eq!(t.stats().key_id_mismatches, 1);
    assert!(!t.write_eligible(), "A's health revoked");
    assert_eq!(
        t.current_key_id().as_deref(),
        Some("key-2"),
        "key id retained"
    );

    pb_gate.open();
    let report = rotation.recv_timeout(WAIT).unwrap().unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (1, 1, 0),
        "a key-2 row must not count as current after A's health was revoked: {report:?}"
    );
    let at_rest = raw(&store, &row);
    assert!(contains(&at_rest, b"key-3") && !contains(&at_rest, b"key-2"));
    assert_eq!(
        block_on(store.get(&row, None)).unwrap().0.unwrap().value,
        secret_value("v", 1)
    );
}

// ---------------------------------------------------------------------------------
// P2-4: a forced refresh detaches the write-path flight again when it publishes.

/// P2-4: with `status_ttl = 0`, a writer starts a slow write-path `Status` flight
/// *after* rotation's forced refresh began (so the entry-time detach missed it). Once
/// rotation publishes key-B and opens its fence, a post-fence writer must not join
/// that pre-publication flight: it commits under key-B while the flight is still
/// held, and the pre-fence writer (superseded) re-resolves and commits under key-B.
#[test]
fn post_fence_writer_never_joins_a_flight_started_during_forced_refresh() {
    let kms = GateKms::new("key-A", 1);
    let store = Arc::new(mem_store(secrets(vec![kms_t(
        "kms1",
        &kms,
        KmsEnvelopeOptions {
            status_ttl: Duration::ZERO,
            kms_wait_timeout: Duration::from_secs(8),
            ..KmsEnvelopeOptions::default()
        },
    )])));
    let (k_pre, k_post) = (secret_key("ns", "pre"), secret_key("ns", "post"));
    kms.rotate_to("key-B", 2);
    let refresh_gate = kms.hold_status(0);
    let slow_gate = kms.hold_status(1);
    let epoch = store.writer_epoch();

    let rotation = spawn_rotation(&store, b"/registry/secrets/");
    refresh_gate.wait_entered(1); // forced refresh in flight (entry detach done)
    let pre = spawn_put(&store, &k_pre);
    slow_gate.wait_entered(1); // the pre-fence writer leads a new, slow flight

    refresh_gate.open();
    eventually("rotation's fence", || store.writer_epoch() == epoch + 1);
    assert_eq!(
        kms_of(&store.config()).current_key_id().as_deref(),
        Some("key-B")
    );

    let r = spawn_put(&store, &k_post)
        .recv_timeout(WAIT)
        .expect("post-fence writer finished");
    committed(r.expect("post-fence writer must not join the pre-publication flight"));
    let at_rest = raw(&store, &k_post);
    assert!(contains(&at_rest, b"key-B") && !contains(&at_rest, b"key-A"));

    slow_gate.open();
    committed(pre.recv_timeout(WAIT).unwrap().unwrap());
    let report = rotation.recv_timeout(WAIT).unwrap().unwrap();
    assert_eq!((report.scanned, report.rotated), (2, 0), "{report:?}");
    for k in [&k_pre, &k_post] {
        let at_rest = raw(&store, k);
        assert!(contains(&at_rest, b"key-B") && !contains(&at_rest, b"key-A"));
    }
}

// ---------------------------------------------------------------------------------
// P2-5: drains never retain task wakers.

/// P2-5: repeated rotations on an idle store and a rotation cancelled while it waits
/// on a live writer leave no drain waker registered.
#[test]
fn completed_and_cancelled_rotations_leave_no_drain_waker() {
    let late = secret_key("ns", "late");
    let (store, gate) = gated(
        &late,
        Hold::PlainWrite,
        secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]),
    );
    for _ in 0..50 {
        block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
        assert_eq!(
            store.drain_waiters(),
            0,
            "completed drain retained its waker"
        );
    }
    let mut writer = Task::new(store.txn(TxnRequest::create(late, secret_value("l", 1))));
    assert!(writer.poll().is_pending(), "held in the backend");
    for _ in 0..10 {
        let mut rotation = Task::new(store.rotate_prefix(b"/registry/secrets/", 10));
        assert!(rotation.poll().is_pending(), "waits on the live writer");
        assert_eq!(store.drain_waiters(), 1);
    } // each rotation cancelled while pending
    assert_eq!(
        store.drain_waiters(),
        0,
        "cancelled drain retained its waker"
    );
    gate.release();
    let Poll::Ready(r) = writer.poll_after_wake("backend released") else {
        panic!("writer pending after release");
    };
    committed(r.unwrap());
    block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!(store.drain_waiters(), 0);
}

// ---------------------------------------------------------------------------------
// P2-6: stored envelopes with more than 256 short annotation keys stay readable.

fn short_keys(prefix: &str, n: usize) -> Annotations {
    (0..n)
        .map(|i| (format!("{prefix}{i}.io"), b"v".to_vec()))
        .collect()
}

/// Appends `ann` as extra field-4 map entries to a stored kms:v2 envelope (any field
/// order is valid protobuf), as an earlier release could have stored them.
fn with_extra_annotations(stored: &[u8], ann: &Annotations) -> Bytes {
    fn varint(out: &mut Vec<u8>, mut v: usize) {
        while v >= 0x80 {
            out.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    let mut out = stored.to_vec();
    for (k, v) in ann {
        let mut e = vec![0x0a];
        varint(&mut e, k.len());
        e.extend_from_slice(k.as_bytes());
        e.push(0x12);
        varint(&mut e, v.len());
        e.extend_from_slice(v);
        out.push(0x22);
        varint(&mut out, e.len());
        out.extend_from_slice(&e);
    }
    Bytes::from(out)
}

/// P2-6: R2 / R3 accepted any number of distinct short FQDN annotation keys within
/// the 32 KiB budget. A stored envelope with 300 (and one with 1 300, beyond even the
/// new write-side cap) such keys must be read warm and cold, its `DecryptRequest`
/// must decode, and rotation must re-encrypt it; only *new* `EncryptResponse`s are
/// capped (at 1024 entries).
#[test]
fn stored_envelopes_with_hundreds_of_short_annotation_keys_read_and_rotate() {
    let kms = GateKms::new("key-v1", 1);
    let ann300 = short_keys("a", 300);
    assert!(ann300.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() <= 32 * 1024);
    *kms.encrypt_annotations.lock().unwrap() = ann300;
    let store = mem_store(secrets(vec![kms_t(
        "kms1",
        &kms,
        KmsEnvelopeOptions::default(),
    )]));

    // 300 keys: written (within the write cap), read warm, read cold.
    let (k1, k2) = (secret_key("ns", "a300"), secret_key("ns", "b1300"));
    put(&store, &k1, 1);
    put(&store, &k2, 1);
    let stored = raw(&store, &k1);
    let body = stored.strip_prefix(&b"k8s:enc:kms:v2:kms1:"[..]).unwrap();
    let o = envelope::decode(body).unwrap();
    assert_eq!(o.annotations.len(), 300);
    assert_eq!(
        block_on(store.get(&k1, None)).unwrap().0.unwrap().value,
        secret_value("v", 1)
    );

    // 1 300 keys (as an earlier release could have stored): rewrite k2's envelope.
    let extra = short_keys("b", 1000);
    let forged = with_extra_annotations(&raw(&store, &k2), &extra);
    committed(
        block_on(
            store
                .inner()
                .txn(TxnRequest::put(k2.clone(), forged.clone())),
        )
        .unwrap(),
    );
    let body = forged.strip_prefix(&b"k8s:enc:kms:v2:kms1:"[..]).unwrap();
    let o = envelope::decode(body).unwrap();
    assert_eq!(o.annotations.len(), 1300);

    // DecryptRequests for both decode (no count cap on the read side).
    for o in [
        envelope::decode(stored.strip_prefix(&b"k8s:enc:kms:v2:kms1:"[..]).unwrap()).unwrap(),
        o,
    ] {
        let ann = o.annotations_map();
        let req = proto::encode_decrypt_request(o.encrypted_dek_source, "uid", o.key_id, &ann);
        assert_eq!(
            proto::decode_decrypt_request(&req).unwrap().annotations,
            ann
        );
    }

    store.config().clear_dek_caches();
    for k in [&k1, &k2] {
        assert_eq!(
            block_on(store.get(k, None)).unwrap().0.unwrap().value,
            secret_value("v", 1),
            "cold read"
        );
    }
    assert_eq!(kms.max_decrypt_annotations.load(Ordering::SeqCst), 1300);

    // Rotation (KMS key rotation) re-encrypts both under key-v2 with 300 annotations.
    kms.rotate_to("key-v2", 2);
    let report = block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!((report.scanned, report.rotated), (2, 2), "{report:?}");
    for k in [&k1, &k2] {
        let at_rest = raw(&store, k);
        assert!(contains(&at_rest, b"key-v2"));
        let o =
            envelope::decode(at_rest.strip_prefix(&b"k8s:enc:kms:v2:kms1:"[..]).unwrap()).unwrap();
        assert_eq!(o.annotations.len(), 300);
        assert_eq!(
            block_on(store.get(k, None)).unwrap().0.unwrap().value,
            secret_value("v", 1)
        );
    }

    // A *new* EncryptResponse beyond the write-side cap is still rejected.
    *kms.encrypt_annotations.lock().unwrap() = short_keys("c", envelope::MAX_ANNOTATION_COUNT + 1);
    store.config().clear_dek_caches();
    assert_eq!(
        crypto_kind(block_on(store.txn_typed(TxnRequest::put(
            secret_key("ns", "new"),
            secret_value("n", 1)
        )))),
        KmsErrorKind::ProtocolError
    );
}

// ---------------------------------------------------------------------------------
// P2-7: the TTL guard runs on every fenced_epoch attempt, before refresh / drain.

/// P2-7: rotation passes the TTL guard on a guarded configuration and starts
/// refreshing it; while that refresh is in flight `set_config` installs a
/// configuration whose `/registry/events/` rule no TTL guard covers. The retry must
/// fail with `InvalidConfig` immediately — before refreshing the new configuration's
/// providers and before opening any epoch or draining writers.
#[test]
fn config_swapped_during_retry_fails_the_ttl_guard_before_refresh() {
    let kms = GateKms::new("key-1", 1);
    let events = Bytes::from_static(b"/registry/events/");
    let cfg = |guarded: bool| {
        let c = EncryptionConfig::new(vec![
            ResourceRule::new(
                events.clone(),
                TransformerChain::single(kms_t("kms1", &kms, KmsEnvelopeOptions::default())),
            )
            .unwrap(),
        ])
        .unwrap();
        if guarded {
            c.with_ttl_guard_prefix(events.clone()).unwrap()
        } else {
            c
        }
    };
    let store = Arc::new(mem_store(cfg(true)));
    let refresh_gate = kms.hold_status(0);
    let rotation = spawn_rotation(&store, b"/registry/events/");
    refresh_gate.wait_entered(1); // the guarded config is being refreshed

    store.set_config(cfg(false));
    let epoch = store.writer_epoch();
    let swapped = store.config();
    refresh_gate.open();

    let r = rotation.recv_timeout(WAIT).unwrap();
    assert_eq!(crypto_kind(r), KmsErrorKind::InvalidConfig);
    assert_eq!(
        store.writer_epoch(),
        epoch,
        "no epoch opened, nothing drained"
    );
    assert_eq!(
        kms_of(&swapped).stats().status_polls,
        0,
        "the unguarded config was never refreshed"
    );
    assert_eq!(kms.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.drain_waiters(), 0);
}
