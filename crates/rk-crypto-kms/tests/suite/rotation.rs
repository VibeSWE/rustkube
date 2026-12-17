//! Exit criterion 2: online rotation re-encrypts in place (across keys and providers),
//! old keys can then be destroyed, and concurrent writers never lose an update.

#![allow(clippy::cast_possible_truncation)]
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::thread;

use bytes::Bytes;
use rk_crypto_kms::{AeadAlgorithm, EncryptedKvStore, RotationReport, Transformer, rotate_prefix};
use rk_mvcc_cacher::{MvccCacher, MvccWatch};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};

use crate::common::{
    MARKER, aead, block_on, committed, contains, kms, local_kms, mem_store, secret_key,
    secret_value, secrets,
};

fn read_all<S: KvStore>(store: &EncryptedKvStore<S>) -> BTreeMap<Bytes, Bytes> {
    let page = block_on(store.list_page(b"/registry/secrets/", None, 10_000, None)).unwrap();
    page.entries.into_iter().map(|e| (e.key, e.value)).collect()
}

fn raw_prefixes<S: KvStore>(store: &EncryptedKvStore<S>) -> Vec<Bytes> {
    let page = block_on(
        store
            .inner()
            .list_page(b"/registry/secrets/", None, 10_000, None),
    )
    .unwrap();
    page.entries.into_iter().map(|e| e.value).collect()
}

#[test]
fn rotation_across_keys_and_providers_then_old_keys_are_destroyed() {
    let kms_plugin = local_kms("key-v1", 0x31);
    // Stage A: encryption disabled for secrets (explicit identity): plaintext at rest.
    let store = mem_store(secrets(vec![Transformer::identity()]));
    let mut expected = BTreeMap::new();
    for i in 0..12u32 {
        let (k, v) = (
            secret_key("ns", &format!("s{i:02}")),
            secret_value(&format!("s{i:02}"), i),
        );
        committed(block_on(store.txn(TxnRequest::create(k.clone(), v.clone()))).unwrap());
        expected.insert(k, v);
    }
    let cm = Bytes::from_static(b"/registry/configmaps/ns/cm");
    committed(block_on(store.txn(TxnRequest::put(cm.clone(), Bytes::from_static(b"cm")))).unwrap());
    assert!(
        raw_prefixes(&store)
            .iter()
            .all(|v| contains(v, MARKER.as_bytes()))
    );

    // Stage B: enable a local AEAD key (identity kept for reading old values) + rotate.
    store.set_config(secrets(vec![
        aead("key-v1", AeadAlgorithm::Aes256Gcm, 0x11),
        Transformer::identity(),
    ]));
    let before = store.current_revision();
    let r = block_on(store.rotate_prefix(b"/registry/", 5)).unwrap();
    assert_eq!(
        r,
        RotationReport {
            scanned: 13,
            rotated: 12,
            unconfigured: 1,
            scan_revision: before,
            rotation_revision: Revision(before.0 + 12),
            ..RotationReport::default()
        }
    );
    assert_eq!(r.rotation_revision, store.current_revision());
    assert!(
        raw_prefixes(&store).iter().all(
            |v| v.starts_with(b"k8s:enc:rk-aead:v1:key-v1:") && !contains(v, MARKER.as_bytes())
        )
    );
    for i in 12..16u32 {
        let (k, v) = (
            secret_key("ns", &format!("s{i:02}")),
            secret_value(&format!("s{i:02}"), i),
        );
        committed(block_on(store.txn(TxnRequest::create(k.clone(), v.clone()))).unwrap());
        expected.insert(k, v);
    }
    assert_eq!(read_all(&store), expected);

    // Stage C: move to KMS v2 envelope encryption (across providers).
    store.set_config(secrets(vec![
        kms("kms1", kms_plugin.clone()),
        aead("key-v1", AeadAlgorithm::Aes256Gcm, 0x11),
    ]));
    let r = block_on(rotate_prefix(&store, b"/registry/secrets/", 3)).unwrap();
    assert_eq!((r.scanned, r.rotated, r.already_current), (16, 16, 0));
    assert!(
        raw_prefixes(&store)
            .iter()
            .all(|v| v.starts_with(b"k8s:enc:kms:v2:kms1:"))
    );
    assert_eq!(read_all(&store), expected);

    // Stage D: KMS-side KEK rotation key-v1 → key-v2 (no config change at all).
    kms_plugin
        .add_key("key-v2", crate::common::key(0x32))
        .unwrap();
    kms_plugin.set_primary("key-v2").unwrap();
    let r = block_on(store.rotate_prefix(b"/registry/secrets/", 7)).unwrap();
    assert_eq!((r.scanned, r.rotated, r.already_current), (16, 16, 0));
    let r = block_on(store.rotate_prefix(b"/registry/secrets/", 7)).unwrap();
    assert_eq!(
        (r.scanned, r.rotated, r.already_current),
        (16, 0, 16),
        "idempotent"
    );
    assert!(
        raw_prefixes(&store)
            .iter()
            .all(|v| contains(v, b"key-v2") && !contains(v, b"key-v1"))
    );

    // Stage E: destroy every old key: KMS KEK key-v1, the local AEAD key-v1 and
    // identity. Fresh transformers (cold DEK caches, as after a restart).
    kms_plugin.remove_key("key-v1").unwrap();
    assert_eq!(kms_plugin.key_ids(), vec!["key-v2".to_owned()]);
    store.set_config(secrets(vec![kms("kms1", kms_plugin)]));
    store.config().self_test().unwrap();
    assert_eq!(
        read_all(&store),
        expected,
        "all secrets read back identically"
    );
    for (k, v) in &expected {
        assert_eq!(&block_on(store.get(k, None)).unwrap().0.unwrap().value, v);
    }
    assert_eq!(
        block_on(store.get(&cm, None)).unwrap().0.unwrap().value,
        Bytes::from_static(b"cm"),
        "non-secret keys untouched"
    );
    let t = store.config();
    let stats = t.rules()[0]
        .chain()
        .write_transformer()
        .as_kms()
        .unwrap()
        .stats();
    assert_eq!(
        stats.dek_generations, 1,
        "self-test wrapped exactly one DEK"
    );
}

/// Injects one concurrent write right before the first CAS on chosen keys.
enum Interference {
    Put(Bytes),
    Delete,
}

struct InterferingStore {
    inner: MvccCacher,
    pending: Mutex<BTreeMap<Bytes, Interference>>,
}

impl KvStore for InterferingStore {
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
        if matches!(req.expect, ExpectRev::Exact(_)) {
            let injected = self.pending.lock().unwrap().remove(&req.key);
            match injected {
                Some(Interference::Put(v)) => {
                    committed(self.inner.txn(TxnRequest::put(req.key.clone(), v)).await?);
                }
                Some(Interference::Delete) => {
                    committed(
                        self.inner
                            .txn(TxnRequest::delete(req.key.clone(), None))
                            .await?,
                    );
                }
                None => {}
            }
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

#[test]
fn rotation_cas_never_overwrites_a_concurrent_write() {
    let store = EncryptedKvStore::new(
        InterferingStore {
            inner: MvccCacher::new(),
            pending: Mutex::new(BTreeMap::new()),
        },
        secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]),
    );
    let names = ["s1", "s2", "s3", "s4", "s5", "s6"];
    for (i, n) in names.iter().enumerate() {
        committed(
            block_on(store.txn(TxnRequest::create(
                secret_key("ns", n),
                secret_value(n, i as u32),
            )))
            .unwrap(),
        );
    }
    let old_cfg = store.config();
    store.set_config(secrets(vec![
        aead("new", AeadAlgorithm::Aes256Gcm, 2),
        aead("old", AeadAlgorithm::Aes256Gcm, 1),
    ]));
    let new_cfg = store.config();
    let (k1, k2, k3) = (
        secret_key("ns", "s1"),
        secret_key("ns", "s2"),
        secret_key("ns", "s3"),
    );
    let racing_old = secret_value("s1", 100);
    let racing_new = secret_value("s2", 200);
    {
        let mut p = store.inner().pending.lock().unwrap();
        // s1: a slow writer still on the old key → rotation must retry and rotate the
        // *new* value; s2: a writer already on the new key → nothing left to do;
        // s3: deleted concurrently.
        p.insert(
            k1.clone(),
            Interference::Put(old_cfg.encrypt_value(&k1, &racing_old).unwrap()),
        );
        p.insert(
            k2.clone(),
            Interference::Put(new_cfg.encrypt_value(&k2, &racing_new).unwrap()),
        );
        p.insert(k3.clone(), Interference::Delete);
    }
    let before = store.current_revision();
    let r = block_on(store.rotate_prefix(b"/registry/secrets/", 2)).unwrap();
    assert_eq!(
        r,
        RotationReport {
            scanned: 6,
            rotated: 4,
            already_current: 1,
            conflicts_retried: 2,
            vanished: 1,
            unconfigured: 0,
            scan_revision: before,
            // 4 rotations + 3 injected concurrent writes.
            rotation_revision: Revision(before.0 + 7),
        }
    );
    // The concurrent values survived (rotation never wrote back its stale plaintext).
    assert_eq!(
        block_on(store.get(&k1, None)).unwrap().0.unwrap().value,
        racing_old
    );
    assert_eq!(
        block_on(store.get(&k2, None)).unwrap().0.unwrap().value,
        racing_new
    );
    assert!(block_on(store.get(&k3, None)).unwrap().0.is_none());
    for v in raw_prefixes(&store) {
        assert!(v.starts_with(b"k8s:enc:rk-aead:v1:new:"));
    }
    // The old key can go.
    store.set_config(secrets(vec![aead("new", AeadAlgorithm::Aes256Gcm, 2)]));
    assert_eq!(read_all(&store).len(), 5);
}

#[test]
fn rotation_races_real_writer_threads_without_lost_updates() {
    const WRITERS: usize = 4;
    const KEYS_PER_WRITER: usize = 16;
    const ROUNDS: u32 = 25;
    let store = Arc::new(mem_store(secrets(vec![aead(
        "v1",
        AeadAlgorithm::Aes256Gcm,
        1,
    )])));
    let name = |w: usize, i: usize| format!("w{w}-k{i:02}");
    for w in 0..WRITERS {
        for i in 0..KEYS_PER_WRITER {
            let n = name(w, i);
            committed(
                block_on(store.txn(TxnRequest::create(
                    secret_key("ns", &n),
                    secret_value(&n, 0),
                )))
                .unwrap(),
            );
        }
    }
    store.set_config(secrets(vec![
        aead("v2", AeadAlgorithm::Aes256Gcm, 2),
        aead("v1", AeadAlgorithm::Aes256Gcm, 1),
    ]));
    let writers: Vec<_> = (0..WRITERS)
        .map(|w| {
            let store = Arc::clone(&store);
            thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    for round in 1..=ROUNDS {
                        for i in 0..KEYS_PER_WRITER {
                            let n = name(w, i);
                            committed(
                                block_on(store.txn(TxnRequest::put(
                                    secret_key("ns", &n),
                                    secret_value(&n, round),
                                )))
                                .unwrap(),
                            );
                        }
                    }
                })
                .unwrap()
        })
        .collect();
    // Rotate concurrently with the writers until they are done (every pass must succeed:
    // CAS conflicts are retried internally, never surfaced).
    let mut passes = 0u32;
    while writers.iter().any(|h| !h.is_finished()) || passes == 0 {
        let r = block_on(store.rotate_prefix(b"/registry/secrets/", 8)).unwrap();
        assert_eq!(r.scanned, (WRITERS * KEYS_PER_WRITER) as u64);
        assert_eq!(r.rotated + r.already_current, r.scanned);
        passes += 1;
    }
    for h in writers {
        h.join().unwrap();
    }
    let r = block_on(store.rotate_prefix(b"/registry/secrets/", 8)).unwrap();
    assert_eq!(
        r.rotated, 0,
        "writers already wrote with v2; nothing stale remains"
    );
    assert_eq!(r.already_current, (WRITERS * KEYS_PER_WRITER) as u64);
    // No lost update: every key holds its writer's last round.
    store.set_config(secrets(vec![aead("v2", AeadAlgorithm::Aes256Gcm, 2)]));
    let all = read_all(&store);
    assert_eq!(all.len(), WRITERS * KEYS_PER_WRITER);
    for w in 0..WRITERS {
        for i in 0..KEYS_PER_WRITER {
            let n = name(w, i);
            assert_eq!(all[&secret_key("ns", &n)], secret_value(&n, ROUNDS), "{n}");
        }
    }
}
