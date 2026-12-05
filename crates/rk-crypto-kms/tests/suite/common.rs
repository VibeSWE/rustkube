//! Shared fixtures.

use std::fmt::Debug;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use bytes::Bytes;
use rk_crypto_kms::{
    AeadAlgorithm, EncStoreError, EncryptedKvStore, EncryptionConfig, KmsEnvelopeOptions,
    KmsErrorKind, LocalKms, SecretKey, Transformer, TransformerChain,
};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{Revision, TxnOutcome};

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Minimal executor: poll, park until woken.
pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        thread::park();
    }
}

/// The plaintext marker every test Secret carries.
pub(crate) const MARKER: &str = "hunter2-PLAINTEXT-MARKER";

pub(crate) fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes([seed; 32])
}

pub(crate) fn aead(name: &str, alg: AeadAlgorithm, seed: u8) -> Transformer {
    Transformer::aead(name, alg, key(seed)).unwrap()
}

pub(crate) fn local_kms(key_id: &str, seed: u8) -> Arc<LocalKms> {
    Arc::new(LocalKms::new(key_id, key(seed), AeadAlgorithm::Aes256Gcm).unwrap())
}

pub(crate) fn kms(name: &str, provider: Arc<LocalKms>) -> Transformer {
    Transformer::kms(name, provider, KmsEnvelopeOptions::default()).unwrap()
}

pub(crate) fn kms_with(
    name: &str,
    provider: Arc<LocalKms>,
    opts: KmsEnvelopeOptions,
) -> Transformer {
    Transformer::kms(name, provider, opts).unwrap()
}

pub(crate) fn secrets(providers: Vec<Transformer>) -> EncryptionConfig {
    EncryptionConfig::secrets(TransformerChain::new(providers).unwrap())
}

pub(crate) fn mem_store(cfg: EncryptionConfig) -> EncryptedKvStore<MvccCacher> {
    EncryptedKvStore::new(MvccCacher::new(), cfg)
}

pub(crate) fn secret_key(ns: &str, name: &str) -> Bytes {
    Bytes::from(format!("/registry/secrets/{ns}/{name}"))
}

pub(crate) fn secret_value(name: &str, version: u32) -> Bytes {
    Bytes::from(format!(
        r#"{{"apiVersion":"v1","kind":"Secret","metadata":{{"name":"{name}"}},"stringData":{{"password":"{MARKER}-{name}-{version}"}}}}"#
    ))
}

pub(crate) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

pub(crate) fn committed(o: TxnOutcome) -> Revision {
    match o {
        TxnOutcome::Committed { rev, .. } => rev,
        TxnOutcome::Conflict { .. } => panic!("unexpected conflict"),
    }
}

pub(crate) fn crypto_kind<T: Debug>(r: Result<T, EncStoreError>) -> KmsErrorKind {
    r.unwrap_err().crypto_kind().expect("crypto error")
}

/// A thread gate: `pass()` blocks while closed; `wait_entered(n)` waits until `n`
/// callers have reached it.
pub(crate) struct BlockGate {
    state: std::sync::Mutex<(bool, usize)>,
    cv: std::sync::Condvar,
}

impl BlockGate {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new((false, 0)),
            cv: std::sync::Condvar::new(),
        }
    }

    pub(crate) fn close(&self) {
        self.state.lock().unwrap().0 = true;
    }

    pub(crate) fn open(&self) {
        self.state.lock().unwrap().0 = false;
        self.cv.notify_all();
    }

    pub(crate) fn pass(&self) {
        let mut st = self.state.lock().unwrap();
        st.1 += 1;
        self.cv.notify_all();
        while st.0 {
            st = self.cv.wait(st).unwrap();
        }
    }

    /// Waits (at most 10 s) until `n` callers have entered `pass`.
    pub(crate) fn wait_entered(&self, n: usize) {
        let st = self.state.lock().unwrap();
        let (st, res) = self
            .cv
            .wait_timeout_while(st, std::time::Duration::from_secs(10), |s| s.1 < n)
            .unwrap();
        assert!(!res.timed_out(), "gate entered {} < {n} times", st.1);
    }
}

/// [`LocalKms`] with fault injection: broken `Status` / `Decrypt`, an `Encrypt` that
/// reports another key id or extra annotations, gates that stall `Encrypt` / `Decrypt`,
/// and a plugin that authenticates annotations (only the ones it issued unwrap).
pub(crate) struct FaultKms {
    pub(crate) inner: Arc<LocalKms>,
    pub(crate) status_broken: std::sync::atomic::AtomicBool,
    pub(crate) decrypt_broken: std::sync::atomic::AtomicBool,
    pub(crate) encrypt_key_id: std::sync::Mutex<Option<String>>,
    pub(crate) encrypt_annotations: std::sync::Mutex<rk_crypto_kms::Annotations>,
    pub(crate) encrypt_gate: BlockGate,
    pub(crate) decrypt_gate: BlockGate,
    pub(crate) encrypts: std::sync::atomic::AtomicUsize,
    pub(crate) decrypts: std::sync::atomic::AtomicUsize,
}

impl FaultKms {
    pub(crate) fn new(key_id: &str, seed: u8) -> Arc<Self> {
        Arc::new(Self {
            inner: local_kms(key_id, seed),
            status_broken: false.into(),
            decrypt_broken: false.into(),
            encrypt_key_id: std::sync::Mutex::new(None),
            encrypt_annotations: std::sync::Mutex::new(rk_crypto_kms::Annotations::new()),
            encrypt_gate: BlockGate::new(),
            decrypt_gate: BlockGate::new(),
            encrypts: 0.into(),
            decrypts: 0.into(),
        })
    }
}

impl rk_crypto_kms::KmsProvider for FaultKms {
    fn status(&self) -> Result<rk_crypto_kms::KmsStatus, rk_crypto_kms::KmsError> {
        if self.status_broken.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(rk_crypto_kms::KmsError::new(
                KmsErrorKind::ProviderUnavailable,
                "status down",
            ));
        }
        self.inner.status()
    }

    fn encrypt(
        &self,
        uid: &str,
        plaintext: &[u8],
    ) -> Result<rk_crypto_kms::KmsEncryptResponse, rk_crypto_kms::KmsError> {
        self.encrypt_gate.pass();
        self.encrypts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut r = self.inner.encrypt(uid, plaintext)?;
        if let Some(k) = self.encrypt_key_id.lock().unwrap().clone() {
            r.key_id = k;
        }
        r.annotations = self.encrypt_annotations.lock().unwrap().clone();
        Ok(r)
    }

    fn decrypt(
        &self,
        uid: &str,
        ciphertext: &[u8],
        key_id: &str,
        annotations: &rk_crypto_kms::Annotations,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, rk_crypto_kms::KmsError> {
        self.decrypt_gate.pass();
        self.decrypts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self
            .decrypt_broken
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(rk_crypto_kms::KmsError::new(
                KmsErrorKind::ProviderUnavailable,
                "decrypt unauthorized",
            ));
        }
        if *annotations != *self.encrypt_annotations.lock().unwrap() {
            return Err(rk_crypto_kms::KmsError::new(
                KmsErrorKind::AuthenticationFailed,
                "annotations were not issued by this plugin",
            ));
        }
        self.inner.decrypt(uid, ciphertext, key_id, annotations)
    }
}

/// The KMS transformer of the (single) secrets rule.
pub(crate) fn kms_of(cfg: &EncryptionConfig) -> &rk_crypto_kms::KmsEnvelopeTransformer {
    cfg.rules()[0].chain().write_transformer().as_kms().unwrap()
}

/// Wake record of one [`Task`]: set by its waker, which also unparks the test thread.
pub(crate) struct WakeFlag {
    woken: std::sync::atomic::AtomicBool,
    thread: Thread,
}

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, std::sync::atomic::Ordering::SeqCst);
        self.thread.unpark();
    }
}

/// A future driven by a real, *strict* waker: tests only re-poll it after its own
/// waker fired ([`Task::wait_woken`]), so a lost wakeup fails the test instead of
/// being papered over by a manual re-poll.
pub(crate) struct Task<F: Future> {
    fut: std::pin::Pin<Box<F>>,
    flag: Arc<WakeFlag>,
    waker: Waker,
}

impl<F: Future> Task<F> {
    pub(crate) fn new(fut: F) -> Self {
        let flag = Arc::new(WakeFlag {
            woken: false.into(),
            thread: thread::current(),
        });
        let waker = Waker::from(Arc::clone(&flag));
        Self {
            fut: Box::pin(fut),
            flag,
            waker,
        }
    }

    /// Polls once (clearing the wake record first).
    pub(crate) fn poll(&mut self) -> Poll<F::Output> {
        self.flag
            .woken
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut cx = Context::from_waker(&self.waker);
        self.fut.as_mut().poll(&mut cx)
    }

    /// `true` once this task's waker fired since the last poll.
    pub(crate) fn woken(&self) -> bool {
        self.flag.woken.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits (at most `timeout`) for this task's waker to fire.
    pub(crate) fn wait_woken(&self, timeout: std::time::Duration) -> bool {
        let t0 = std::time::Instant::now();
        loop {
            if self.woken() {
                return true;
            }
            let left = timeout.saturating_sub(t0.elapsed());
            if left.is_zero() {
                return false;
            }
            thread::park_timeout(left);
        }
    }

    /// Waits for a wake, then polls; panics if no wake arrives within 10 s.
    pub(crate) fn poll_after_wake(&mut self, what: &str) -> Poll<F::Output> {
        assert!(
            self.wait_woken(std::time::Duration::from_secs(10)),
            "lost wakeup: {what}"
        );
        self.poll()
    }
}
