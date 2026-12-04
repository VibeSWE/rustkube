//! Regression tests for the Astra 6.2 R3 review findings (R4 polish): real-waker
//! drain wakeups across park / multi-drain cancellation, opportunistic reaping of
//! cancelled writes, status-generation fencing of refreshes and write-path polls,
//! per-generation single-flight detachment, one shared write deadline, the exact
//! 32 KiB annotation budget and the TTL guard on rotation.
//!
//! Unit-level regressions live next to the code: per-flight follower isolation
//! (`flight.rs`, P2-9), the exact annotation budget + entry cap while parsing
//! (`envelope.rs`, P1-5) and the `EncryptResponse` pre-insert budget (`kmsv2.rs`,
//! P2-11).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_crypto_kms::{
    AeadAlgorithm, Annotations, EncryptionConfig, KmsEncryptResponse, KmsEnvelopeOptions, KmsError,
    KmsErrorKind, KmsProvider, KmsStatus, LocalKms, ResourceRule, RotationOptions, Transformer,
    TransformerChain, envelope,
};
use rk_store_api::{KvStore, TxnOutcome, TxnRequest};
use zeroize::Zeroizing;

use crate::common::{
    BlockGate, FaultKms, Task, aead, block_on, committed, contains, crypto_kind, key, kms_of,
    local_kms, mem_store, secret_key, secret_value, secrets,
};
use crate::review_r3::{Hold, NEW, OLD, gated, raw};

const WAIT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------
// A scriptable KMS: switchable primary key, one-shot held Status / Encrypt calls,
// injected Status failure and Encrypt protocol errors.

struct ScriptKms {
    inner: Arc<LocalKms>,
    /// The next `Status` call reads its reply, then blocks on `status_gate`.
    hold_next_status: AtomicBool,
    status_gate: BlockGate,
    /// The next `Encrypt` call blocks on `encrypt_gate` before wrapping.
    hold_next_encrypt: AtomicBool,
    encrypt_gate: BlockGate,
    status_broken: AtomicBool,
    encrypt_protocol_error: AtomicBool,
    encrypts: AtomicUsize,
}

impl ScriptKms {
    fn new(key_id: &str, seed: u8) -> Arc<Self> {
        Arc::new(Self {
            inner: local_kms(key_id, seed),
            hold_next_status: false.into(),
            status_gate: BlockGate::new(),
            hold_next_encrypt: false.into(),
            encrypt_gate: BlockGate::new(),
            status_broken: false.into(),
            encrypt_protocol_error: false.into(),
            encrypts: 0.into(),
        })
    }

    /// KMS-side key rotation: `key_id` becomes the primary.
    fn rotate_to(&self, key_id: &str, seed: u8) {
        self.inner.add_key(key_id, key(seed)).unwrap();
        self.inner.set_primary(key_id).unwrap();
    }

    fn hold_status(&self) {
        self.status_gate.close();
        self.hold_next_status.store(true, Ordering::SeqCst);
    }

    fn hold_encrypt(&self) {
        self.encrypt_gate.close();
        self.hold_next_encrypt.store(true, Ordering::SeqCst);
    }
}

impl KmsProvider for ScriptKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        if self.status_broken.load(Ordering::SeqCst) {
            return Err(KmsError::new(
                KmsErrorKind::ProviderUnavailable,
                "status down",
            ));
        }
        // The reply reflects the KMS state when the call was *issued*.
        let reply = self.inner.status();
        if self.hold_next_status.swap(false, Ordering::SeqCst) {
            self.status_gate.pass();
        }
        reply
    }

    fn encrypt(&self, uid: &str, pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        if self.hold_next_encrypt.swap(false, Ordering::SeqCst) {
            self.encrypt_gate.pass();
        }
        self.encrypts.fetch_add(1, Ordering::SeqCst);
        if self.encrypt_protocol_error.load(Ordering::SeqCst) {
            return Err(KmsError::new(
                KmsErrorKind::ProtocolError,
                "malformed EncryptResponse",
            ));
        }
        self.inner.encrypt(uid, pt)
    }

    fn decrypt(
        &self,
        uid: &str,
        ct: &[u8],
        key_id: &str,
        ann: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.inner.decrypt(uid, ct, key_id, ann)
    }
}

fn script_store(
    kms: &Arc<ScriptKms>,
    opts: KmsEnvelopeOptions,
) -> Arc<rk_crypto_kms::EncryptedKvStore<rk_mvcc_cacher::MvccCacher>> {
    Arc::new(mem_store(secrets(vec![
        Transformer::kms("kms1", Arc::clone(kms) as _, opts).unwrap(),
    ])))
}

/// Runs one blocking write on its own thread; the result (and its latency) arrives on
/// the returned channel.
fn spawn_put(
    store: &Arc<rk_crypto_kms::EncryptedKvStore<rk_mvcc_cacher::MvccCacher>>,
    k: &Bytes,
) -> mpsc::Receiver<(Result<TxnOutcome, rk_crypto_kms::EncStoreError>, Duration)> {
    let (tx, rx) = mpsc::sync_channel(1);
    let (store, k) = (Arc::clone(store), k.clone());
    thread::spawn(move || {
        let t0 = Instant::now();
        let r = block_on(store.txn_typed(TxnRequest::put(k, secret_value("w", 1))));
        tx.send((r, t0.elapsed())).unwrap();
    });
    rx
}

fn wrapped_dek(stored: &[u8]) -> Vec<u8> {
    let body = stored
        .strip_prefix(&b"k8s:enc:kms:v2:kms1:"[..])
        .expect("kms envelope");
    envelope::decode(body)
        .unwrap()
        .encrypted_dek_source
        .to_vec()
}

// ---------------------------------------------------------------------------------
// P1-3 / P1-4 / P2-6: cancelled-writer parking, multi-drain wakeups, reaping.

fn cancelled_writer(
    late: &Bytes,
) -> (
    rk_crypto_kms::EncryptedKvStore<crate::review_r3::GatedStore>,
    Arc<crate::review_r3::Gate>,
) {
    gated(
        late,
        Hold::PlainWrite,
        secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]),
    )
}

/// P1-3: a rotation that found no parked writer and is sleeping on the live one is
/// woken — through its real waker, without any manual re-poll — when that writer's
/// caller is cancelled and the write is parked, and again when the parked backend
/// call completes.
#[test]
fn parking_a_cancelled_writer_wakes_the_sleeping_rotation() {
    let late = secret_key("ns", "late");
    let (store, gate) = cancelled_writer(&late);
    let mut writer = Task::new(store.txn(TxnRequest::create(late.clone(), secret_value("l", 1))));
    assert!(writer.poll().is_pending(), "submitted, held in the backend");

    store.set_config(secrets(vec![
        aead("new", AeadAlgorithm::Aes256Gcm, 2),
        aead("old", AeadAlgorithm::Aes256Gcm, 1),
    ]));
    let mut rotation = Task::new(store.rotate_prefix(b"/registry/secrets/", 10));
    assert!(
        rotation.poll().is_pending(),
        "no orphan yet, one live old-epoch writer"
    );
    assert!(!rotation.wait_woken(Duration::from_millis(50)));

    drop(writer); // cancelled after submission: parked
    assert_eq!(store.writes_in_flight(), 1);
    assert!(
        rotation
            .poll_after_wake("park must wake the sleeping drain")
            .is_pending(),
        "the parked backend call is still held"
    );

    gate.release();
    let Poll::Ready(report) = rotation.poll_after_wake("parked backend completion") else {
        panic!("rotation still pending after the parked write resolved");
    };
    let report = report.unwrap();
    assert_eq!((report.scanned, report.rotated), (1, 1), "{report:?}");
    let at_rest = raw(&store, &late);
    assert!(contains(&at_rest, NEW) && !contains(&at_rest, OLD));
    assert_eq!(store.writes_in_flight(), 0);
}

/// P1-4: two rotations drain the same parked write; the second one (whose poll was
/// the last to reach the backend) is cancelled. The backend's completion must still
/// wake the first rotation: parked futures are only polled with the shared fan-out
/// waker, never with one rotation's own waker.
#[test]
fn cancelling_one_rotation_never_strands_another() {
    let late = secret_key("ns", "late");
    let (store, gate) = cancelled_writer(&late);
    {
        let mut writer =
            Task::new(store.txn(TxnRequest::create(late.clone(), secret_value("l", 1))));
        assert!(writer.poll().is_pending());
    } // cancelled: parked
    store.set_config(secrets(vec![
        aead("new", AeadAlgorithm::Aes256Gcm, 2),
        aead("old", AeadAlgorithm::Aes256Gcm, 1),
    ]));
    let mut r1 = Task::new(store.rotate_prefix(b"/registry/secrets/", 10));
    assert!(r1.poll().is_pending());
    {
        let mut r2 = Task::new(store.rotate_prefix(b"/registry/secrets/", 10));
        assert!(r2.poll().is_pending(), "r2 polled the parked write last");
    } // rotation 2 cancelled
    gate.release();
    let Poll::Ready(report) = r1.poll_after_wake("rotation 1 after rotation 2 was cancelled")
    else {
        panic!("rotation 1 still pending");
    };
    assert_eq!(report.unwrap().rotated, 1);
    assert_eq!(store.writes_in_flight(), 0);
}

/// P2-6: cancelled writes are reaped without any rotation — at once when the backend
/// call already completed before the writer was parked, otherwise by the next write.
#[test]
fn cancelled_writes_are_reaped_without_a_rotation() {
    // Backend completes while parked: the next (unrelated) write reaps it.
    let late = secret_key("ns", "late");
    let (store, gate) = cancelled_writer(&late);
    {
        let mut writer =
            Task::new(store.txn(TxnRequest::create(late.clone(), secret_value("l", 1))));
        assert!(writer.poll().is_pending());
    }
    assert_eq!(store.writes_in_flight(), 1);
    gate.release(); // completes; no rotation is driving it
    assert_eq!(store.writes_in_flight(), 1, "not driven by anyone yet");
    committed(
        block_on(store.txn(TxnRequest::put(
            secret_key("ns", "other"),
            secret_value("o", 1),
        )))
        .unwrap(),
    );
    assert_eq!(store.writes_in_flight(), 0, "reaped by the next write");
    assert!(
        contains(&raw(&store, &late), OLD),
        "the cancelled write committed"
    );
    assert!(store.into_inner().is_ok());

    // Backend completed before the caller was dropped: reaped by `park` itself.
    let (store, gate) = cancelled_writer(&late);
    {
        let mut writer =
            Task::new(store.txn(TxnRequest::create(late.clone(), secret_value("l", 1))));
        assert!(writer.poll().is_pending());
        gate.release(); // the caller never re-polls
    }
    assert_eq!(store.writes_in_flight(), 0, "reaped when parked");
    assert!(store.into_inner().is_ok());
}

// ---------------------------------------------------------------------------------
// P1-1 / P1-2 / P2-7 / P2-8 / P2-10: status generations and single-flight detachment.

/// P1-1: `clear_dek_cache` while rotation's own `Status` refresh is in flight discards
/// that reply (key B is not published). Rotation must not proceed on it — comparing
/// rows against the retained key A would mark them `already_current` — but re-poll,
/// publish B, and rotate every A row.
#[test]
fn rotation_never_proceeds_on_a_discarded_status_refresh() {
    let kms = ScriptKms::new("key-A", 1);
    let store = script_store(&kms, KmsEnvelopeOptions::default());
    let ks: Vec<Bytes> = (0..3).map(|i| secret_key("ns", &format!("s{i}"))).collect();
    for k in &ks {
        committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
        assert!(contains(&raw(&store, k), b"key-A"));
    }
    kms.rotate_to("key-B", 2);
    kms.hold_status();
    let rotation = {
        let store = Arc::clone(&store);
        thread::spawn(move || block_on(store.rotate_prefix(b"/registry/secrets/", 10)))
    };
    kms.status_gate.wait_entered(1);
    let cfg = store.config();
    let polls = kms_of(&cfg).stats().status_polls;
    cfg.clear_dek_caches(); // e.g. a KEK-compromise drill while the refresh is in flight
    kms.status_gate.open();
    let report = rotation.join().unwrap().unwrap();
    assert_eq!(
        (report.scanned, report.rotated, report.already_current),
        (3, 3, 0),
        "{report:?}"
    );
    assert_eq!(kms_of(&cfg).current_key_id().as_deref(), Some("key-B"));
    assert_eq!(
        kms_of(&cfg).stats().status_polls,
        polls + 1,
        "the discarded reply was re-polled"
    );
    for k in &ks {
        let at_rest = raw(&store, k);
        assert!(contains(&at_rest, b"key-B") && !contains(&at_rest, b"key-A"));
    }
}

/// P1-2: with `status_ttl = 0`, a pre-fence write-path `Status` flight answering key A
/// is still in flight when rotation refreshes B and opens its fence. A post-fence
/// writer must neither join that flight nor accept A: it commits under B without
/// waiting for the held call, and the pre-fence writer (whose A reply was superseded)
/// re-resolves and also commits under B.
#[test]
fn post_fence_writer_never_uses_a_pre_fence_status_flight() {
    let kms = ScriptKms::new("key-A", 1);
    let store = script_store(
        &kms,
        KmsEnvelopeOptions {
            status_ttl: Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        },
    );
    let (k1, k2) = (secret_key("ns", "pre"), secret_key("ns", "post"));
    kms.hold_status();
    let pre = spawn_put(&store, &k1);
    kms.status_gate.wait_entered(1); // its Status read key A and is held

    kms.rotate_to("key-B", 2);
    let epoch = store.writer_epoch();
    let mut rotation = Task::new(store.rotate_prefix(b"/registry/secrets/", 10));
    assert!(
        rotation.poll().is_pending(),
        "draining the pre-fence writer"
    );
    assert_eq!(store.writer_epoch(), epoch + 1, "fence opened");
    assert_eq!(
        kms_of(&store.config()).current_key_id().as_deref(),
        Some("key-B")
    );

    let (r, _) = spawn_put(&store, &k2)
        .recv_timeout(WAIT)
        .expect("post-fence writer must not wait on the pre-fence Status flight");
    committed(r.unwrap());
    let at_rest = raw(&store, &k2);
    assert!(contains(&at_rest, b"key-B") && !contains(&at_rest, b"key-A"));

    kms.status_gate.open();
    let (r, _) = pre.recv_timeout(WAIT).unwrap();
    committed(r.unwrap());
    let Poll::Ready(report) = rotation.poll_after_wake("pre-fence writer released") else {
        panic!("rotation pending after the pre-fence writer committed");
    };
    let report = report.unwrap();
    assert_eq!((report.scanned, report.rotated), (2, 0), "{report:?}");
    for k in [&k1, &k2] {
        let at_rest = raw(&store, k);
        assert!(contains(&at_rest, b"key-B") && !contains(&at_rest, b"key-A"));
    }
}

/// P2-7: `clear_dek_cache` while a seed wrap (`Encrypt`) is in flight detaches it. A
/// writer arriving afterwards starts a fresh wrap instead of joining (and inheriting
/// the pre-reset seed of) the held one, and the detached leader's seed is never
/// installed nor used: its writer re-wraps after the reset too.
#[test]
fn cache_clear_detaches_an_in_flight_encrypt() {
    let kms = ScriptKms::new("key-A", 1);
    let store = script_store(&kms, KmsEnvelopeOptions::default());
    let k0 = secret_key("ns", "k0");
    committed(block_on(store.txn(TxnRequest::put(k0.clone(), secret_value("s", 1)))).unwrap());
    let cfg = store.config();
    cfg.clear_dek_caches();

    kms.hold_encrypt();
    let (k1, k2) = (secret_key("ns", "k1"), secret_key("ns", "k2"));
    let pre = spawn_put(&store, &k1);
    kms.encrypt_gate.wait_entered(1); // pre-reset wrap held inside Encrypt
    cfg.clear_dek_caches();

    let (r, _) = spawn_put(&store, &k2)
        .recv_timeout(WAIT)
        .expect("a post-reset writer must not join the pre-reset Encrypt");
    committed(r.unwrap());
    kms.encrypt_gate.open();
    let (r, _) = pre.recv_timeout(WAIT).unwrap();
    committed(r.unwrap());

    assert_eq!(kms.encrypts.load(Ordering::SeqCst), 3);
    assert_eq!(kms_of(&cfg).stats().dek_generations, 3);
    let (d0, d1, d2) = (
        wrapped_dek(&raw(&store, &k0)),
        wrapped_dek(&raw(&store, &k1)),
        wrapped_dek(&raw(&store, &k2)),
    );
    assert_eq!(d1, d2, "the detached writer re-used the post-reset seed");
    assert_ne!(d0, d2);
    for k in [&k0, &k1, &k2] {
        assert_eq!(
            block_on(store.get(k, None)).unwrap().0.unwrap().value,
            secret_value(if *k == k0 { "s" } else { "w" }, 1)
        );
    }
}

/// P2-8: an `Encrypt` protocol error invalidates status while an older forced
/// `Status` poll (which read a healthy reply) is still in flight. That older reply
/// must not publish — i.e. restore — healthy status afterwards: the refresh re-polls,
/// and here the re-poll fails.
#[test]
fn invalidation_beats_an_older_in_flight_status_poll() {
    let kms = ScriptKms::new("key-A", 1);
    let store = script_store(&kms, KmsEnvelopeOptions::default());
    let cfg = store.config();
    let t = kms_of(&cfg);
    t.refresh_status().unwrap();
    assert!(t.write_eligible());

    kms.hold_status();
    let poller = {
        let cfg = Arc::clone(&cfg);
        thread::spawn(move || kms_of(&cfg).refresh_status())
    };
    kms.status_gate.wait_entered(1); // healthy reply read, held

    kms.encrypt_protocol_error.store(true, Ordering::SeqCst);
    assert_eq!(
        crypto_kind(block_on(store.txn_typed(TxnRequest::put(
            secret_key("ns", "s"),
            secret_value("s", 1)
        )))),
        KmsErrorKind::ProtocolError
    );
    assert!(!t.write_eligible(), "invalidated by the malformed Encrypt");

    kms.status_broken.store(true, Ordering::SeqCst);
    kms.status_gate.open();
    assert_eq!(
        poller.join().unwrap().unwrap_err().kind(),
        KmsErrorKind::ProviderUnavailable,
        "the pre-invalidation reply was superseded; the re-poll failed"
    );
    assert!(
        !t.write_eligible(),
        "an older poll must never restore healthy status after an invalidation"
    );
}

/// P2-10: one absolute deadline bounds a write across every retry. A writer whose
/// seed wrap was invalidated by a cache reset retries, joins a stalled `Status` flight
/// and must give up at its *original* deadline, not a renewed `kms_wait_timeout`.
#[test]
fn retries_share_one_kms_wait_deadline() {
    const BUDGET: Duration = Duration::from_millis(500);
    let kms = ScriptKms::new("key-A", 1);
    let store = script_store(
        &kms,
        KmsEnvelopeOptions {
            status_ttl: Duration::ZERO,
            dek_max_writes: 1,
            kms_wait_timeout: BUDGET,
            ..KmsEnvelopeOptions::default()
        },
    );
    let cfg = store.config();
    kms.hold_encrypt();
    let w = spawn_put(&store, &secret_key("ns", "w"));
    kms.encrypt_gate.wait_entered(1); // W leads a wrap, held
    cfg.clear_dek_caches(); // W's seed will be unusable: W must retry

    kms.hold_status();
    let y = spawn_put(&store, &secret_key("ns", "y"));
    kms.status_gate.wait_entered(1); // Y leads a Status poll, held

    thread::sleep(BUDGET / 2);
    kms.encrypt_gate.open(); // W retries and joins Y's stalled Status flight
    let (r, took) = w.recv_timeout(WAIT).unwrap();
    assert_eq!(crypto_kind(r), KmsErrorKind::Timeout);
    assert!(
        took < BUDGET + Duration::from_millis(200),
        "the retry renewed the wait budget: {took:?} (budget {BUDGET:?})"
    );
    kms.status_gate.open();
    let (r, _) = y.recv_timeout(WAIT).unwrap();
    committed(r.unwrap());
}

// ---------------------------------------------------------------------------------
// P1-5: exact 32 KiB annotation budget, end to end.

/// P1-5: a plugin whose annotations total exactly 32 KiB of key + value bytes (valid
/// upstream / R2) round-trips — written, then read back warm and cold (`Decrypt` with
/// the exact annotations) — instead of failing as `CorruptEnvelope`.
#[test]
fn exact_32_kib_annotations_round_trip() {
    let plugin = FaultKms::new("key-v1", 1);
    let key_name = "big.example.com";
    let mut ann = Annotations::new();
    ann.insert(
        key_name.into(),
        vec![b'a'; envelope::MAX_ANNOTATIONS_LEN - key_name.len()],
    );
    *plugin.encrypt_annotations.lock().unwrap() = ann;
    let store = mem_store(secrets(vec![
        Transformer::kms(
            "kms1",
            Arc::clone(&plugin) as _,
            KmsEnvelopeOptions::default(),
        )
        .unwrap(),
    ]));
    let k = secret_key("ns", "big");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("big", 1)))).unwrap());
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("big", 1)
    );
    store.config().clear_dek_caches();
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("big", 1),
        "cold read: Decrypt with the exact 32 KiB annotations"
    );
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------------
// P2-12: rotation refuses prefixes whose encrypted rows no TTL guard covers.

/// P2-12: `KvEntry` carries no TTL, so rotation cannot preserve one. Rotating an
/// encrypted resource no TTL guard covers (directly or through a broader prefix)
/// fails with `InvalidConfig` before any status refresh or epoch; guarded prefixes
/// (and the explicit opt-in) rotate.
#[test]
fn rotation_refuses_unguarded_encrypted_prefixes() {
    let rule = |prefix: &'static str| {
        ResourceRule::new(
            Bytes::from_static(prefix.as_bytes()),
            TransformerChain::single(aead("new", AeadAlgorithm::Aes256Gcm, 2)),
        )
        .unwrap()
    };
    let cfg = || {
        EncryptionConfig::new(vec![
            rule("/registry/events/"),
            rule(rk_crypto_kms::DEFAULT_SECRETS_PREFIX),
        ])
        .unwrap()
    };
    let store = mem_store(cfg());
    let ev = Bytes::from_static(b"/registry/events/ns/e");
    committed(block_on(store.txn(TxnRequest::put(ev.clone(), &b"event"[..]))).unwrap());
    let epoch = store.writer_epoch();
    for prefix in [
        &b"/registry/events/"[..],
        &b"/registry/"[..],
        &b"/registry/events/ns/"[..],
    ] {
        assert_eq!(
            crypto_kind(block_on(store.rotate_prefix(prefix, 10))),
            KmsErrorKind::InvalidConfig,
            "{prefix:?}"
        );
    }
    assert_eq!(store.writer_epoch(), epoch, "no epoch opened");
    // Secrets are guarded by default; an unrelated prefix touches no rule.
    block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    block_on(store.rotate_prefix(b"/registry/configmaps/", 10)).unwrap();
    // Explicit opt-in (caller asserts no TTL-bearing rows exist).
    let r = block_on(store.rotate_prefix_with(
        b"/registry/events/",
        10,
        RotationOptions {
            allow_unguarded_prefixes: true,
        },
    ))
    .unwrap();
    assert_eq!(r.already_current, 1);
    // Guarded from the start: rotates.
    store.set_config(
        cfg()
            .with_ttl_guard_prefix(&b"/registry/events/"[..])
            .unwrap(),
    );
    let r = block_on(store.rotate_prefix(b"/registry/", 10)).unwrap();
    assert_eq!(r.scanned, 1);
}
