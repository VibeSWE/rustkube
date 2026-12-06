//! Regression tests for the R3 review findings: cancellation-safe writer fence,
//! fenced rotation rewrites, refresh-before-epoch, passthrough checks on every txn
//! result, deadline-bounded single-flight KMS calls, `Encrypt` failure invalidation,
//! `Status` publication / DEK cache bookkeeping, and the TTL guard.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_crypto_kms::kmsv2::proto;
use rk_crypto_kms::{
    AeadAlgorithm, EncStoreError, EncryptedKvStore, EncryptionConfig, KmsEncryptResponse,
    KmsEnvelopeOptions, KmsEnvelopeTransformer, KmsError, KmsErrorKind, KmsMethod, KmsProvider,
    KmsStatus, KmsTransport, KmsV2Client, LocalKms, MAX_ROTATION_EPOCH_ATTEMPTS, RotationReport,
    Transformer, TransformerChain,
};
use rk_mvcc_cacher::{MvccCacher, MvccWatch};
use rk_store_api::{
    BatchOp, BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision,
    StoreError, TxnOutcome, TxnRequest, WriteOp,
};
use zeroize::Zeroizing;

use crate::common::{
    BlockGate, FaultKms, Task, aead, block_on, committed, contains, crypto_kind, kms_of, local_kms,
    mem_store, secret_key, secret_value, secrets,
};

// ---------------------------------------------------------------------------------
// A store whose txn / batch_txn can be held inside the backend.

pub(crate) struct Gate {
    open: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            open: AtomicBool::new(false),
            waker: Mutex::new(None),
        })
    }

    pub(crate) fn release(&self) {
        self.open.store(true, Ordering::SeqCst);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}

struct GateWait(Arc<Gate>);

impl Future for GateWait {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0.open.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Which backend calls the gate holds.
#[derive(Clone, Copy)]
pub(crate) enum Hold {
    /// Non-CAS writes of `key` (a client create / put / delete).
    PlainWrite,
    /// CAS (`ExpectRev::Exact`) writes of `key` (a rotation rewrite).
    CasWrite,
    /// Every `batch_txn` touching `key`.
    Batch,
}

pub(crate) struct GatedStore {
    inner: MvccCacher,
    key: Bytes,
    hold: Hold,
    gate: Arc<Gate>,
}

impl KvStore for GatedStore {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        self.inner.get(key, at)
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        self.inner.list_page(prefix, start_after, limit, at)
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        let cas = matches!(req.expect, ExpectRev::Exact(_));
        let held = req.key == self.key
            && match self.hold {
                Hold::PlainWrite => !cas,
                Hold::CasWrite => cas,
                Hold::Batch => false,
            };
        if held {
            GateWait(Arc::clone(&self.gate)).await;
        }
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        if matches!(self.hold, Hold::Batch) && req.ops.iter().any(|o| o.key == self.key) {
            GateWait(Arc::clone(&self.gate)).await;
        }
        self.inner.batch_txn(req).await
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<MvccWatch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<MvccWatch, StoreError> {
        self.inner.watch_list(prefix)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<MvccWatch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

pub(crate) fn gated(
    key: &Bytes,
    hold: Hold,
    cfg: EncryptionConfig,
) -> (EncryptedKvStore<GatedStore>, Arc<Gate>) {
    let gate = Gate::new();
    let store = EncryptedKvStore::new(
        GatedStore {
            inner: MvccCacher::new(),
            key: key.clone(),
            hold,
            gate: Arc::clone(&gate),
        },
        cfg,
    );
    (store, gate)
}

pub(crate) fn raw<S: KvStore>(store: &EncryptedKvStore<S>, k: &Bytes) -> Bytes {
    block_on(store.inner().get(k, None))
        .unwrap()
        .0
        .unwrap()
        .value
}

fn noop_cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

pub(crate) const OLD: &[u8] = b"k8s:enc:rk-aead:v1:old:";
pub(crate) const NEW: &[u8] = b"k8s:enc:rk-aead:v1:new:";

// ---------------------------------------------------------------------------------
// P1.1a

/// P1.1a: a writer whose caller future is dropped while the backend call (e.g. a
/// `RaftStore` proposal) is still in flight keeps its fence registration: rotation
/// still waits for that backend call to resolve before scanning, then re-encrypts the
/// old-key value it committed. Covers `txn` and `batch_txn`.
#[test]
fn cancelled_writer_keeps_the_fence_until_the_backend_call_resolves() {
    for hold in [Hold::PlainWrite, Hold::Batch] {
        let late = secret_key("ns", "late");
        let (store, gate) = gated(
            &late,
            hold,
            secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]),
        );
        {
            let mut writer: Pin<Box<dyn Future<Output = bool> + '_>> = match hold {
                Hold::Batch => Box::pin(async {
                    store
                        .batch_txn(BatchTxnRequest::new(vec![BatchOp::put(
                            late.clone(),
                            secret_value("late", 1),
                        )]))
                        .await
                        .is_ok()
                }),
                _ => Box::pin(async {
                    store
                        .txn(TxnRequest::create(late.clone(), secret_value("late", 1)))
                        .await
                        .is_ok()
                }),
            };
            assert!(
                writer.as_mut().poll(&mut noop_cx()).is_pending(),
                "submitted"
            );
            assert_eq!(store.writes_in_flight(), 1);
        } // caller cancelled: the outer future is dropped mid-flight
        assert_eq!(
            store.writes_in_flight(),
            1,
            "the backend call is still pending: the writer stays registered"
        );

        store.set_config(secrets(vec![
            aead("new", AeadAlgorithm::Aes256Gcm, 2),
            aead("old", AeadAlgorithm::Aes256Gcm, 1),
        ]));
        let report: RotationReport = {
            // Driven by a real, strict waker: it is only re-polled once woken.
            let mut rotation = Task::new(store.rotate_prefix(b"/registry/secrets/", 10));
            assert!(
                rotation.poll().is_pending(),
                "rotation must wait for the cancelled writer's backend call"
            );
            assert!(
                !rotation.wait_woken(Duration::from_millis(50)),
                "nothing resolved yet: no wakeup expected"
            );
            // The backend now commits the old-key value the cancelled writer submitted;
            // the completion must wake the sleeping rotation by itself.
            gate.release();
            let Poll::Ready(report) = rotation.poll_after_wake("backend completion") else {
                panic!("rotation still pending after the backend call resolved");
            };
            report.unwrap()
        };
        assert_eq!((report.scanned, report.rotated), (1, 1), "{report:?}");
        assert_eq!(store.writes_in_flight(), 0);
        let at_rest = raw(&store, &late);
        assert!(contains(&at_rest, NEW) && !contains(&at_rest, OLD));
        assert_eq!(
            block_on(store.get(&late, None)).unwrap().0.unwrap().value,
            secret_value("late", 1)
        );
        // Nothing pending any more: the raw store can be unwrapped again.
        assert!(store.into_inner().is_ok());
    }
}

/// P1.1a: a writer dropped *before* its backend call was ever polled submitted
/// nothing and releases its registration at once.
#[test]
fn writer_dropped_before_submission_releases_immediately() {
    let k = secret_key("ns", "never");
    let (store, _gate) = gated(
        &k,
        Hold::PlainWrite,
        secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]),
    );
    drop(store.txn(TxnRequest::create(k.clone(), secret_value("never", 1))));
    assert_eq!(store.writes_in_flight(), 0);
    let report = block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!(report.scanned, 0);
}

// ---------------------------------------------------------------------------------
// P1.1b

/// P1.1b: rotation A (config `[A, B]`) prepares a B→A rewrite and is held just before
/// its CAS commits; the config switches to `[B, A]` and rotation B runs. B must drain
/// A's in-flight rewrite before scanning (otherwise B sees the row "already current"
/// under B and A's late CAS flips it back to A), and A must not start further
/// rewrites under a configuration it was not fenced for.
#[test]
fn concurrent_rotation_rewrites_are_fenced() {
    let (ka, kb) = (secret_key("ns", "a"), secret_key("ns", "b"));
    let (store, gate) = gated(
        &ka,
        Hold::CasWrite,
        secrets(vec![aead("new", AeadAlgorithm::Aes256Gcm, 2)]),
    );
    for k in [&ka, &kb] {
        committed(
            block_on(store.txn(TxnRequest::create(k.clone(), secret_value("v", 1)))).unwrap(),
        );
        assert!(contains(&raw(&store, k), NEW));
    }
    // Config A: primary "old", "new" readable.
    store.set_config(secrets(vec![
        aead("old", AeadAlgorithm::Aes256Gcm, 1),
        aead("new", AeadAlgorithm::Aes256Gcm, 2),
    ]));
    let mut cx = noop_cx();
    let mut rot_a = pin!(store.rotate_prefix(b"/registry/secrets/", 10));
    assert!(
        rot_a.as_mut().poll(&mut cx).is_pending(),
        "A held at its CAS"
    );
    assert_eq!(
        store.writes_in_flight(),
        1,
        "A's rewrite is a fenced writer"
    );

    // Config B: primary "new" again; rotation B starts.
    store.set_config(secrets(vec![
        aead("new", AeadAlgorithm::Aes256Gcm, 2),
        aead("old", AeadAlgorithm::Aes256Gcm, 1),
    ]));
    let mut rot_b = pin!(store.rotate_prefix(b"/registry/secrets/", 10));
    for _ in 0..3 {
        assert!(
            rot_b.as_mut().poll(&mut cx).is_pending(),
            "rotation B must drain rotation A's in-flight rewrite"
        );
    }

    gate.release();
    // A's held CAS lands (row `a` under "old"); its next rewrite would start under
    // config B, which A never fenced: A stops with 409 instead.
    let Poll::Ready(a) = rot_a.as_mut().poll(&mut cx) else {
        panic!("rotation A still pending");
    };
    assert!(
        matches!(
            a,
            Err(EncStoreError::Store(StoreError::Conflict { current: None }))
        ),
        "{a:?}"
    );
    assert!(contains(&raw(&store, &ka), OLD));

    let Poll::Ready(b) = rot_b.as_mut().poll(&mut cx) else {
        panic!("rotation B still pending after A resolved");
    };
    let b = b.unwrap();
    assert_eq!(
        (b.scanned, b.rotated, b.already_current),
        (2, 1, 1),
        "{b:?}"
    );
    for k in [&ka, &kb] {
        let at_rest = raw(&store, k);
        assert!(contains(&at_rest, NEW) && !contains(&at_rest, OLD));
    }
    assert_eq!(store.writes_in_flight(), 0);
}

// ---------------------------------------------------------------------------------
// P1.1c

/// A KMS whose `Status` runs a hook (here: a concurrent `set_config`).
struct HookKms {
    inner: Arc<LocalKms>,
    hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    remaining: AtomicUsize,
}

impl KmsProvider for HookKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        let n = self.remaining.load(Ordering::SeqCst);
        let fire = n > 0;
        if fire {
            self.remaining.store(n - 1, Ordering::SeqCst);
        }
        if fire {
            if let Some(h) = self.hook.lock().unwrap().as_ref() {
                h();
            }
        }
        self.inner.status()
    }
    fn encrypt(&self, uid: &str, pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        self.inner.encrypt(uid, pt)
    }
    fn decrypt(
        &self,
        uid: &str,
        ct: &[u8],
        key_id: &str,
        ann: &rk_crypto_kms::Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.inner.decrypt(uid, ct, key_id, ann)
    }
}

/// P1.1c: rotation refreshes KMS status *before* opening its epoch, never opens one
/// when the refresh fails, and fails with `409` (instead of fencing an unrefreshed
/// epoch) when the configuration keeps changing under it.
#[test]
fn rotation_refreshes_before_opening_an_epoch_and_fails_on_exhaustion() {
    // (a) Refresh fails: no epoch is opened.
    let plugin = FaultKms::new("key-v1", 1);
    let store = mem_store(secrets(vec![
        Transformer::kms(
            "kms1",
            Arc::clone(&plugin) as _,
            KmsEnvelopeOptions::default(),
        )
        .unwrap(),
    ]));
    let epoch = store.writer_epoch();
    plugin.status_broken.store(true, Ordering::SeqCst);
    assert_eq!(
        crypto_kind(block_on(store.rotate_prefix(b"/registry/secrets/", 10))),
        KmsErrorKind::ProviderUnavailable
    );
    assert_eq!(
        store.writer_epoch(),
        epoch,
        "no epoch before a successful refresh"
    );

    // (b) Every refresh races a `set_config`: rotation gives up with 409 without
    // opening an epoch, so it never waits behind (nor certifies) a paused writer.
    for churn in [usize::MAX, 1] {
        let hook = Arc::new(HookKms {
            inner: local_kms("key-v1", 1),
            hook: Mutex::new(None),
            remaining: AtomicUsize::new(0),
        });
        let cfg_of = {
            let hook = Arc::clone(&hook);
            move || {
                secrets(vec![
                    Transformer::kms(
                        "kms1",
                        Arc::clone(&hook) as _,
                        KmsEnvelopeOptions::default(),
                    )
                    .unwrap(),
                ])
            }
        };
        let paused = secret_key("ns", "paused");
        let (store, gate) = gated(&paused, Hold::PlainWrite, cfg_of());
        let store = Arc::new(store);
        let mut cx = noop_cx();
        let mut writer = pin!(store.txn(TxnRequest::create(paused.clone(), secret_value("p", 1))));
        assert!(writer.as_mut().poll(&mut cx).is_pending());

        // From now on `churn` Status calls each race a concurrent `set_config`.
        let weak: Weak<EncryptedKvStore<GatedStore>> = Arc::downgrade(&store);
        let next_cfg = cfg_of.clone();
        *hook.hook.lock().unwrap() = Some(Box::new(move || {
            if let Some(s) = weak.upgrade() {
                s.set_config(next_cfg());
            }
        }));
        hook.remaining.store(churn, Ordering::SeqCst);
        let before = store.writer_epoch();
        let mut rotation = pin!(store.rotate_prefix(b"/registry/secrets/", 10));
        match churn {
            usize::MAX => {
                let Poll::Ready(r) = rotation.as_mut().poll(&mut cx) else {
                    panic!("exhausted rotation must fail, not wait on a fence");
                };
                assert!(
                    matches!(
                        r,
                        Err(EncStoreError::Store(StoreError::Conflict { current: None }))
                    ),
                    "{r:?}"
                );
                assert_eq!(
                    store.writer_epoch(),
                    before + u64::from(MAX_ROTATION_EPOCH_ATTEMPTS),
                    "only the concurrent set_config calls bumped the epoch"
                );
            }
            _ => {
                // One race: the second attempt refreshes the *new* configuration, then
                // fences (and waits for) the paused writer.
                assert!(rotation.as_mut().poll(&mut cx).is_pending());
                assert_eq!(store.writer_epoch(), before + 2);
                assert!(
                    kms_of(&store.config()).write_eligible(),
                    "new config refreshed"
                );
                gate.release();
                assert!(writer.as_mut().poll(&mut cx).is_ready());
                let Poll::Ready(r) = rotation.as_mut().poll(&mut cx) else {
                    panic!("rotation pending after the writer committed");
                };
                assert_eq!(r.unwrap().scanned, 1);
            }
        }
        *hook.hook.lock().unwrap() = None;
    }
}

// ---------------------------------------------------------------------------------
// P1.5

/// P1.5: after an encryption rule is removed, raw `k8s:enc:` bytes are rejected in
/// every returned entry of `txn` (conflicting create → `current`, delete → `prev`)
/// and `batch_txn` (put / delete → `prev`), exactly as on `get` and watch.
#[test]
fn txn_and_batch_results_never_return_raw_envelopes_after_rule_removal() {
    let store = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    let ks: Vec<Bytes> = (0..4).map(|i| secret_key("ns", &format!("s{i}"))).collect();
    for k in &ks {
        committed(
            block_on(store.txn(TxnRequest::create(k.clone(), secret_value("s", 1)))).unwrap(),
        );
    }
    store.set_config(EncryptionConfig::default()); // the secrets rule is gone

    // txn: conflicting create returns the stored envelope as `current`.
    let r = block_on(store.txn_typed(TxnRequest::create(ks[0].clone(), &b"x"[..])));
    assert!(
        matches!(&r, Err(EncStoreError::Crypto { error, committed: None })
            if error.kind() == KmsErrorKind::UnknownPrefix),
        "{r:?}"
    );
    assert_eq!(
        block_on(store.txn(TxnRequest::create(ks[0].clone(), &b"x"[..]))),
        Err(StoreError::Transient("encryption: unknown storage prefix"))
    );
    // txn: delete returns it as `prev` (the delete committed: 504, re-read).
    let r = block_on(store.txn_typed(TxnRequest::delete(ks[1].clone(), None)));
    assert!(
        matches!(&r, Err(EncStoreError::Crypto { error, committed: Some(_) })
            if error.kind() == KmsErrorKind::UnknownPrefix),
        "{r:?}"
    );
    // batch: put and delete return it as `prev`.
    for (k, op) in [
        (&ks[2], BatchOp::put(ks[2].clone(), &b"plain"[..])),
        (&ks[3], BatchOp::delete(ks[3].clone())),
    ] {
        let r = block_on(store.batch_txn_typed(BatchTxnRequest::new(vec![op])));
        assert!(
            matches!(&r, Err(EncStoreError::Crypto { error, committed: Some(_) })
                if error.kind() == KmsErrorKind::UnknownPrefix),
            "{k:?}: {r:?}"
        );
    }
    // Plain values under unconfigured keys still pass.
    let cm = Bytes::from_static(b"/registry/configmaps/ns/cm");
    committed(block_on(store.txn(TxnRequest::create(cm.clone(), &b"v1"[..]))).unwrap());
    let o = block_on(store.txn(TxnRequest::put(cm.clone(), &b"v2"[..]))).unwrap();
    let TxnOutcome::Committed { prev, current, .. } = o else {
        panic!("conflict")
    };
    assert_eq!(prev.unwrap().value, Bytes::from_static(b"v1"));
    assert_eq!(current.unwrap().value, Bytes::from_static(b"v2"));
    let resp = block_on(store.batch_txn(BatchTxnRequest::new(vec![BatchOp::delete(cm)]))).unwrap();
    assert_eq!(
        resp.results[0].prev.as_ref().unwrap().value,
        Bytes::from_static(b"v2")
    );
}

// ---------------------------------------------------------------------------------
// KMS v2 client over a scriptable in-process transport.

struct MockTransport {
    kms: Arc<LocalKms>,
    stall: Mutex<Option<KmsMethod>>,
    encrypt_override: Mutex<Option<(String, Vec<u8>)>>,
    calls: Mutex<Vec<KmsMethod>>,
}

impl MockTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            kms: local_kms("key-v1", 1),
            stall: Mutex::new(None),
            encrypt_override: Mutex::new(None),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn count(&self, m: KmsMethod) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|&&c| c == m)
            .count()
    }
}

/// [`KmsTransport`] handle over a shared [`MockTransport`].
struct Tr(Arc<MockTransport>);

impl KmsTransport for Tr {
    fn call(
        &self,
        method: KmsMethod,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let this = &*self.0;
        this.calls.lock().unwrap().push(method);
        if *this.stall.lock().unwrap() == Some(method) {
            // A stalled plugin: the transport's own deadline fires.
            thread::sleep(timeout);
            return Err(KmsError::new(KmsErrorKind::Timeout, "plugin deadline"));
        }
        let out = match method {
            KmsMethod::Status => proto::encode_status_response(&this.kms.status()?),
            KmsMethod::Encrypt => {
                let (pt, uid) = proto::decode_encrypt_request(request)?;
                let mut r = this.kms.encrypt(&uid, &pt)?;
                if let Some((kid, ct)) = this.encrypt_override.lock().unwrap().clone() {
                    r.key_id = kid;
                    r.ciphertext = ct;
                }
                proto::encode_encrypt_response(&r)
            }
            KmsMethod::Decrypt => {
                let r = proto::decode_decrypt_request(request)?;
                let pt = this
                    .kms
                    .decrypt(&r.uid, &r.ciphertext, &r.key_id, &r.annotations)?;
                return Ok(proto::encode_decrypt_response(&pt));
            }
        };
        Ok(Zeroizing::new(out))
    }
}

const DEADLINE: Duration = Duration::from_millis(300);

fn client_store(
    t: &Arc<MockTransport>,
    opts: KmsEnvelopeOptions,
) -> Arc<EncryptedKvStore<MvccCacher>> {
    let client = KmsV2Client::new(Tr(Arc::clone(t)), DEADLINE);
    Arc::new(mem_store(secrets(vec![
        Transformer::kms("kms1", Arc::new(client) as _, opts).unwrap(),
    ])))
}

/// Runs `f` on 3 threads released together; returns each result and its latency.
fn three_at_once<T: Send + 'static>(
    f: impl Fn(usize) -> T + Send + Sync + 'static,
) -> Vec<(T, Duration)> {
    let f = Arc::new(f);
    let start = Arc::new(Barrier::new(3));
    let mut hs = Vec::new();
    for i in 0..3 {
        let (f, start) = (Arc::clone(&f), Arc::clone(&start));
        hs.push(thread::spawn(move || {
            start.wait();
            let t0 = Instant::now();
            let r = f(i);
            (r, t0.elapsed())
        }));
    }
    let mut out = Vec::new();
    for h in hs {
        out.push(h.join().unwrap());
    }
    out
}

/// ~1× the deadline plus scheduling slack, far below the 2× / 3× a serialized
/// single-flight would take.
const ONE_DEADLINE_BOUND: Duration = Duration::from_millis(650);

// ---------------------------------------------------------------------------------
// P1.6

/// P1.6: three concurrent callers during a 300 ms stalled KMS `Status` / `Encrypt`
/// all time out within ~1× the deadline: waiters share the in-flight call bounded by
/// their own deadline instead of queueing behind each other's full timeouts.
#[test]
fn concurrent_kms_callers_time_out_within_one_deadline() {
    let opts = KmsEnvelopeOptions {
        dek_max_writes: 1,
        kms_wait_timeout: DEADLINE,
        ..KmsEnvelopeOptions::default()
    };

    // Stalled Status on the write path (single-flight).
    let t = MockTransport::new();
    let store = client_store(&t, opts.clone());
    *t.stall.lock().unwrap() = Some(KmsMethod::Status);
    let s = Arc::clone(&store);
    let rs = three_at_once(move |i| {
        crypto_kind(block_on(s.txn_typed(TxnRequest::put(
            secret_key("ns", &format!("w{i}")),
            secret_value("w", 1),
        ))))
    });
    for (kind, took) in &rs {
        assert_eq!(*kind, KmsErrorKind::Timeout);
        assert!(*took < ONE_DEADLINE_BOUND, "status waiter took {took:?}");
    }
    assert_eq!(t.count(KmsMethod::Status), 1, "one shared Status call");

    // Forced refreshes never queue behind each other either.
    let s = Arc::clone(&store);
    let rs = three_at_once(move |_| kms_of(&s.config()).refresh_status().unwrap_err().kind());
    for (kind, took) in &rs {
        assert_eq!(*kind, KmsErrorKind::Timeout);
        assert!(*took < ONE_DEADLINE_BOUND, "refresh took {took:?}");
    }

    // Stalled Encrypt (seed wrap, single-flight) with a healthy cached status.
    *t.stall.lock().unwrap() = None;
    committed(
        block_on(store.txn(TxnRequest::put(
            secret_key("ns", "ok"),
            secret_value("ok", 1),
        )))
        .unwrap(),
    );
    let encrypts = t.count(KmsMethod::Encrypt);
    *t.stall.lock().unwrap() = Some(KmsMethod::Encrypt);
    let s = Arc::clone(&store);
    let rs = three_at_once(move |i| {
        crypto_kind(block_on(s.txn_typed(TxnRequest::put(
            secret_key("ns", &format!("e{i}")),
            secret_value("e", 1),
        ))))
    });
    for (kind, took) in &rs {
        assert_eq!(*kind, KmsErrorKind::Timeout);
        assert!(*took < ONE_DEADLINE_BOUND, "encrypt waiter took {took:?}");
    }
    assert_eq!(
        t.count(KmsMethod::Encrypt) - encrypts,
        1,
        "one shared Encrypt"
    );
}

// ---------------------------------------------------------------------------------
// P1.3

/// A provider whose `Encrypt` answers with another key id *and* an empty wrapped
/// seed (both malformed and from the wrong key).
struct MalformedKms(Arc<LocalKms>);

impl KmsProvider for MalformedKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        self.0.status()
    }
    fn encrypt(&self, _uid: &str, _pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        Ok(KmsEncryptResponse {
            ciphertext: Vec::new(),
            key_id: "key-other".into(),
            annotations: rk_crypto_kms::Annotations::new(),
        })
    }
    fn decrypt(
        &self,
        uid: &str,
        ct: &[u8],
        key_id: &str,
        ann: &rk_crypto_kms::Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.0.decrypt(uid, ct, key_id, ann)
    }
}

/// P1.3: any `Encrypt` key-id mismatch or protocol error invalidates the cached
/// healthy status — the key id is checked before the payload, and a protocol error
/// raised by the KMS v2 client itself counts too — so the next attempt re-polls.
#[test]
fn encrypt_protocol_or_key_id_failure_invalidates_cached_status() {
    // Wrong key id + empty seed from the provider: classified as a mismatch.
    let store = mem_store(secrets(vec![
        Transformer::kms(
            "kms1",
            Arc::new(MalformedKms(local_kms("key-v1", 1))) as _,
            KmsEnvelopeOptions::default(),
        )
        .unwrap(),
    ]));
    let k = secret_key("ns", "s");
    assert_eq!(
        crypto_kind(block_on(
            store.txn_typed(TxnRequest::put(k.clone(), secret_value("s", 1)))
        )),
        KmsErrorKind::ProviderUnhealthy
    );
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert!(!t.write_eligible(), "status invalidated");
    assert_eq!(t.stats().key_id_mismatches, 1);

    // The same response through the real KMS v2 client: the client rejects the empty
    // seed (ProtocolError) before the transformer sees the key id; still invalidated.
    let tr = MockTransport::new();
    *tr.encrypt_override.lock().unwrap() = Some(("key-other".into(), Vec::new()));
    let store = client_store(&tr, KmsEnvelopeOptions::default());
    assert_eq!(
        crypto_kind(block_on(
            store.txn_typed(TxnRequest::put(k.clone(), secret_value("s", 1)))
        )),
        KmsErrorKind::ProtocolError
    );
    let cfg = store.config();
    let t = kms_of(&cfg);
    assert!(!t.write_eligible(), "protocol error invalidates status");
    assert_eq!(t.stats().status_polls, 1);

    // Plugin fixed: the next write re-polls Status before trusting it again.
    *tr.encrypt_override.lock().unwrap() = None;
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    assert_eq!(
        t.stats().status_polls,
        2,
        "fresh Status on the next attempt"
    );
    assert_eq!(tr.count(KmsMethod::Status), 2);
}

// ---------------------------------------------------------------------------------
// P2.7

/// `Status` held on a gate.
struct GatedStatusKms {
    inner: Arc<LocalKms>,
    gate: BlockGate,
}

impl KmsProvider for GatedStatusKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        self.gate.pass();
        self.inner.status()
    }
    fn encrypt(&self, uid: &str, pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        self.inner.encrypt(uid, pt)
    }
    fn decrypt(
        &self,
        uid: &str,
        ct: &[u8],
        key_id: &str,
        ann: &rk_crypto_kms::Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.inner.decrypt(uid, ct, key_id, ann)
    }
}

/// P2.7 + Astra R3 P1-1: a `Status` reply in flight across `clear_dek_cache` is never
/// published (it predates the reset) **and never returned as a successful refresh**:
/// `refresh_status` re-polls into the current generation and only returns the reply
/// it actually published.
#[test]
fn status_poll_in_flight_across_a_cache_clear_is_not_published() {
    let plugin = Arc::new(GatedStatusKms {
        inner: local_kms("key-v1", 1),
        gate: BlockGate::new(),
    });
    let t = Arc::new(
        KmsEnvelopeTransformer::new(
            "kms1",
            Arc::clone(&plugin) as _,
            KmsEnvelopeOptions::default(),
        )
        .unwrap(),
    );
    t.refresh_status().unwrap();
    assert!(t.write_eligible());

    plugin.gate.close();
    let poller = {
        let t = Arc::clone(&t);
        thread::spawn(move || t.refresh_status())
    };
    plugin.gate.wait_entered(2);
    let polls = t.stats().status_polls;
    t.clear_dek_cache();
    assert!(!t.write_eligible());
    plugin.gate.open();
    assert_eq!(poller.join().unwrap().unwrap(), "key-v1");
    assert_eq!(
        t.stats().status_polls,
        polls + 1,
        "the straddling reply was discarded and re-polled after the reset"
    );
    assert!(t.write_eligible(), "the post-reset re-poll was published");
    assert_eq!(t.current_key_id().as_deref(), Some("key-v1"));
}

/// P2.7: at capacity 1, an expired seed dropped on lookup leaves a stale eviction
/// queue entry; re-inserting the same seed must not be evicted by that stale entry.
#[test]
fn dek_cache_reinsert_after_expiry_is_not_evicted_by_a_stale_queue_entry() {
    let plugin = FaultKms::new("key-v1", 1);
    let store = mem_store(secrets(vec![
        Transformer::kms(
            "kms1",
            Arc::clone(&plugin) as _,
            KmsEnvelopeOptions {
                dek_cache_capacity: 1,
                dek_cache_ttl: Duration::from_millis(150),
                ..KmsEnvelopeOptions::default()
            },
        )
        .unwrap(),
    ]));
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    thread::sleep(Duration::from_millis(250)); // the cached seed expires

    let read = || block_on(store.get(&k, None)).unwrap().0.unwrap().value;
    assert_eq!(read(), secret_value("s", 1));
    assert_eq!(
        plugin.decrypts.load(Ordering::SeqCst),
        1,
        "expired: re-unwrapped"
    );
    let hits = kms_of(&store.config()).stats().cache_hits;
    assert_eq!(read(), secret_value("s", 1));
    assert_eq!(
        plugin.decrypts.load(Ordering::SeqCst),
        1,
        "the re-inserted seed must still be cached"
    );
    assert_eq!(kms_of(&store.config()).stats().cache_hits, hits + 1);
}

// ---------------------------------------------------------------------------------
// P2.5

fn with_ttl(k: Bytes, v: &'static [u8]) -> TxnRequest {
    let mut req = TxnRequest::put(k, v);
    if let WriteOp::Put { ttl_secs, .. } = &mut req.op {
        *ttl_secs = Some(60);
    }
    req
}

/// P2.5: TTLs are rejected under TTL-guarded prefixes (`/registry/secrets/` by
/// default) even while they are not encrypted, so migrating such a resource to
/// encryption and rotating it can never silently strip an expiry.
#[test]
fn ttl_guard_rejects_ttls_on_not_yet_encrypted_resources() {
    let store = mem_store(EncryptionConfig::default());
    let s = secret_key("ns", "lease");
    let rev = store.current_revision();
    assert_eq!(
        crypto_kind(block_on(store.txn_typed(with_ttl(s.clone(), b"v")))),
        KmsErrorKind::UnsupportedWrite
    );
    assert_eq!(
        crypto_kind(block_on(store.batch_txn_typed(BatchTxnRequest::new(vec![
            BatchOp {
                key: s.clone(),
                op: with_ttl(s.clone(), b"v").op,
                expect: ExpectRev::Any,
            }
        ])))),
        KmsErrorKind::UnsupportedWrite
    );
    assert_eq!(store.current_revision(), rev, "nothing committed");
    // Unguarded, unencrypted resources keep their TTLs.
    let ev = Bytes::from_static(b"/registry/events/ns/e");
    committed(block_on(store.txn(with_ttl(ev.clone(), b"e"))).unwrap());

    // Opt-in guard for another resource that may be encrypted later.
    let cfg = EncryptionConfig::default()
        .with_ttl_guard_prefix(&b"/registry/configmaps/"[..])
        .unwrap();
    assert_eq!(cfg.ttl_guard_prefixes().len(), 2);
    store.set_config(cfg);
    assert_eq!(
        crypto_kind(block_on(store.txn_typed(with_ttl(
            Bytes::from_static(b"/registry/configmaps/ns/c"),
            b"c"
        )))),
        KmsErrorKind::UnsupportedWrite
    );
    committed(block_on(store.txn(with_ttl(ev, b"e2"))).unwrap());
    assert_eq!(
        EncryptionConfig::default()
            .with_ttl_guard_prefix(&b"configmaps"[..])
            .unwrap_err()
            .kind(),
        KmsErrorKind::InvalidConfig
    );

    // Migration of the (TTL-free) unconfigured secret to encryption.
    committed(block_on(store.txn(TxnRequest::put(s.clone(), secret_value("lease", 1)))).unwrap());
    store.set_config(EncryptionConfig::secrets(
        TransformerChain::new(vec![
            aead("new", AeadAlgorithm::Aes256Gcm, 2),
            Transformer::identity(),
        ])
        .unwrap(),
    ));
    let report = block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!(report.rotated, 1);
    assert!(contains(&raw(&store, &s), NEW));
}
