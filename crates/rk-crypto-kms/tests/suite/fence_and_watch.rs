//! The in-flight writer fence behind rotation, and watch cursors that follow the live
//! configuration and never drop an event on a decrypt error.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use rk_crypto_kms::{AeadAlgorithm, EncryptedKvStore, EncryptionConfig, KmsErrorKind};
use rk_mvcc_cacher::{MvccCacher, MvccWatch};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};

use crate::common::{
    MARKER, aead, block_on, committed, contains, kms, local_kms, mem_store, secret_key,
    secret_value, secrets,
};

/// Holds the first non-CAS write to `key` *inside* the inner store (after the
/// encryption layer has already encrypted it) until opened.
struct Gate {
    key: Bytes,
    open: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Gate {
    fn release(&self) {
        self.open.store(true, Ordering::SeqCst);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}

struct GateWait<'a>(&'a Gate);

impl Future for GateWait<'_> {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0.open.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct GatedStore {
    inner: MvccCacher,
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
        if req.key == self.gate.key && !matches!(req.expect, ExpectRev::Exact(_)) {
            GateWait(&self.gate).await;
        }
        self.inner.txn(req).await
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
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

fn raw(store: &EncryptedKvStore<GatedStore>, k: &Bytes) -> Bytes {
    block_on(store.inner().get(k, None))
        .unwrap()
        .0
        .unwrap()
        .value
}

/// P1.1: a create that encrypted under the old key and is paused between encryption
/// and the inner commit while `set_config` / a KMS-side key rotation and
/// `rotate_prefix` run: rotation must wait for it, then re-encrypt it.
#[test]
fn rotation_drains_old_key_writer_paused_between_encrypt_and_commit() {
    for variant in ["set_config", "kms_primary"] {
        let late = secret_key("ns", "late");
        let gate = Arc::new(Gate {
            key: late.clone(),
            open: AtomicBool::new(false),
            waker: Mutex::new(None),
        });
        let plugin = local_kms("key-v1", 7);
        let initial = match variant {
            "set_config" => secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]),
            _ => secrets(vec![kms("kms1", plugin.clone())]),
        };
        let store = EncryptedKvStore::new(
            GatedStore {
                inner: MvccCacher::new(),
                gate: Arc::clone(&gate),
            },
            initial,
        );
        let early = secret_key("ns", "early");
        committed(
            block_on(store.txn(TxnRequest::create(early.clone(), secret_value("early", 1))))
                .unwrap(),
        );

        let mut cx = Context::from_waker(Waker::noop());
        let mut writer = pin!(store.txn(TxnRequest::create(late.clone(), secret_value("late", 1))));
        assert!(
            writer.as_mut().poll(&mut cx).is_pending(),
            "{variant}: paused"
        );
        assert_eq!(store.writes_in_flight(), 1);

        let (old_prefix, new_prefix): (&[u8], &[u8]) = match variant {
            "set_config" => {
                store.set_config(secrets(vec![
                    aead("new", AeadAlgorithm::Aes256Gcm, 2),
                    aead("old", AeadAlgorithm::Aes256Gcm, 1),
                ]));
                (b"k8s:enc:rk-aead:v1:old:", b"k8s:enc:rk-aead:v1:new:")
            }
            _ => {
                plugin.add_key("key-v2", crate::common::key(8)).unwrap();
                plugin.set_primary("key-v2").unwrap();
                (b"key-v1", b"key-v2")
            }
        };

        let mut rotation = pin!(store.rotate_prefix(b"/registry/secrets/", 10));
        for _ in 0..3 {
            assert!(
                rotation.as_mut().poll(&mut cx).is_pending(),
                "{variant}: rotation must wait for the old-key writer"
            );
        }

        gate.release();
        let Poll::Ready(Ok(TxnOutcome::Committed { rev: late_rev, .. })) =
            writer.as_mut().poll(&mut cx)
        else {
            panic!("{variant}: writer did not commit");
        };
        assert!(
            contains(&raw(&store, &late), old_prefix),
            "{variant}: old key at rest"
        );
        assert_eq!(store.writes_in_flight(), 0);

        let Poll::Ready(report) = rotation.as_mut().poll(&mut cx) else {
            panic!("{variant}: rotation still pending after the writer committed");
        };
        let report = report.unwrap();
        assert_eq!(
            (report.scanned, report.rotated),
            (2, 2),
            "{variant}: {report:?}"
        );
        assert!(
            report.scan_revision >= late_rev,
            "{variant}: scan pinned after drain"
        );
        assert_eq!(report.rotation_revision, store.current_revision());
        for k in [&early, &late] {
            let v = raw(&store, k);
            assert!(contains(&v, new_prefix), "{variant}: rotated");
            assert!(!contains(&v, old_prefix), "{variant}: no old key left");
        }
        assert_eq!(
            block_on(store.get(&late, None)).unwrap().0.unwrap().value,
            secret_value("late", 1)
        );
    }
}

fn next(w: &mut rk_crypto_kms::EncryptedWatch<MvccWatch>) -> Result<WatchEvent, KmsErrorKind> {
    let mut cx = Context::from_waker(Waker::noop());
    match w.poll_event_typed(&mut cx) {
        Poll::Ready(Ok(ev)) => Ok(ev),
        Poll::Ready(Err(e)) => Err(e.crypto_kind().expect("crypto error")),
        Poll::Pending => panic!("no event"),
    }
}

fn added_value(ev: WatchEvent) -> Bytes {
    match ev {
        WatchEvent::Added { entry } => entry.value,
        other => panic!("{other:?}"),
    }
}

/// P1.5: a watch opened before Secret encryption was enabled decrypts events written
/// after it was enabled (and never hands out raw `k8s:enc:` bytes).
#[test]
fn existing_watch_follows_live_config_and_never_leaks_ciphertext() {
    let store = mem_store(EncryptionConfig::default());
    let r0 = store.current_revision();
    let mut typed = store.subscribe_typed(b"/registry/", r0).unwrap();
    let mut plain = store.subscribe(b"/registry/", r0).unwrap();

    store.set_config(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::create(k.clone(), secret_value("s", 1)))).unwrap());
    let at_rest = block_on(store.inner().get(&k, None))
        .unwrap()
        .0
        .unwrap()
        .value;
    assert!(at_rest.starts_with(b"k8s:enc:rk-aead:v1:key1:"));

    let v = added_value(next(&mut typed).unwrap());
    assert_eq!(v, secret_value("s", 1));
    let v = added_value(plain.try_next().unwrap().unwrap());
    assert_eq!(v, secret_value("s", 1));
    assert!(contains(&v, MARKER.as_bytes()));

    // The reverse boundary: encryption dropped from the config while ciphertext is
    // still queued. The event fails closed; raw envelope bytes are never delivered.
    committed(
        block_on(store.txn(TxnRequest::update(
            k.clone(),
            store.current_revision(),
            secret_value("s", 2),
        )))
        .unwrap(),
    );
    store.set_config(EncryptionConfig::default());
    assert_eq!(next(&mut typed).unwrap_err(), KmsErrorKind::UnknownPrefix);
    assert_eq!(
        plain.try_next(),
        Err(StoreError::Transient("encryption: unknown storage prefix"))
    );
    // Restoring the key lets the very same event through.
    store.set_config(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    match next(&mut typed).unwrap() {
        WatchEvent::Modified { entry, prev } => {
            assert_eq!(entry.value, secret_value("s", 2));
            assert_eq!(prev.value, secret_value("s", 1));
        }
        other => panic!("{other:?}"),
    }
}

/// P2.3: a retryable decrypt failure (KMS down while the seed cache is cold) keeps the
/// raw event; the retry delivers exactly that event, then the following ones.
#[test]
fn watch_retries_the_same_event_after_a_transient_kms_failure() {
    let plugin = local_kms("key-v1", 3);
    let store = mem_store(secrets(vec![kms("kms1", plugin.clone())]));
    let mut w = store
        .subscribe_typed(b"/registry/secrets/", store.current_revision())
        .unwrap();
    let (a, b) = (secret_key("ns", "a"), secret_key("ns", "b"));
    committed(block_on(store.txn(TxnRequest::create(a.clone(), secret_value("a", 1)))).unwrap());
    committed(block_on(store.txn(TxnRequest::create(b.clone(), secret_value("b", 1)))).unwrap());

    store.config().clear_dek_caches();
    plugin.set_available(false);
    for _ in 0..3 {
        assert_eq!(next(&mut w).unwrap_err(), KmsErrorKind::ProviderUnavailable);
        assert!(w.has_pending());
    }
    plugin.set_available(true);
    let ev = next(&mut w).unwrap();
    assert!(!w.has_pending());
    match &ev {
        WatchEvent::Added { entry } => {
            assert_eq!(entry.key, a, "the retained event, not a later one");
            assert_eq!(entry.value, secret_value("a", 1));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(added_value(next(&mut w).unwrap()), secret_value("b", 1));
}
