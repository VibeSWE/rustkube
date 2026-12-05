//! KMS envelope transformer semantics: cold self-test, `Encrypt` key-id
//! consistency, keyring hygiene, lock-free provider I/O, DEK cache keying,
//! invalidation, generation guard and TTL.

use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_crypto_kms::{KmsEnvelopeOptions, KmsErrorKind, Transformer};
use rk_store_api::{KvStore, TxnRequest};

use crate::common::{
    FaultKms, block_on, committed, crypto_kind, key, kms_of, mem_store, secret_key, secret_value,
    secrets,
};

fn fault_store(
    kms: &Arc<FaultKms>,
    opts: KmsEnvelopeOptions,
) -> rk_crypto_kms::EncryptedKvStore<rk_mvcc_cacher::MvccCacher> {
    mem_store(secrets(vec![
        Transformer::kms("kms1", Arc::clone(kms) as _, opts).unwrap(),
    ]))
}

/// P1.2: a plugin with working `Status` + `Encrypt` but a broken / unauthorized
/// `Decrypt` must fail the startup self-test even though the DEK cache would serve
/// every read of what was just written.
#[test]
fn self_test_forces_a_cold_kms_decrypt() {
    let plugin = FaultKms::new("key-v1", 1);
    plugin.decrypt_broken.store(true, Ordering::SeqCst);
    let store = fault_store(&plugin, KmsEnvelopeOptions::default());
    // Caching is on and a warm round trip works: only a cold unwrap can notice.
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s", 1)
    );
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 0);
    let e = store.config().self_test().unwrap_err();
    assert_eq!(e.kind(), KmsErrorKind::ProviderUnavailable, "{e}");
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 1);

    // Healthy plugin: the self-test performs exactly one real Decrypt of the wrapped
    // seed Encrypt returned, and leaves the cache untouched.
    plugin.decrypt_broken.store(false, Ordering::SeqCst);
    store.config().self_test().unwrap();
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 2);
    let stats = kms_of(&store.config()).stats();
    assert_eq!(stats.kms_decrypts, 2, "both cold self-test unwraps hit KMS");
}

/// P1.3: an `Encrypt` answered by a lagging replica with an older key id is rejected,
/// status and the active DEK are invalidated, and `current_key_id` is never
/// downgraded.
#[test]
fn encrypt_key_id_mismatch_is_rejected_and_invalidates_status() {
    let plugin = FaultKms::new("key-v1", 1);
    plugin.inner.add_key("key-v2", key(2)).unwrap();
    plugin.inner.set_primary("key-v2").unwrap();
    *plugin.encrypt_key_id.lock().unwrap() = Some("key-v1".into()); // lagging replica
    let store = fault_store(&plugin, KmsEnvelopeOptions::default());
    let t_cfg = store.config();
    let t = kms_of(&t_cfg);
    let k = secret_key("ns", "s");
    let rev = store.current_revision();
    assert_eq!(
        crypto_kind(block_on(
            store.txn_typed(TxnRequest::put(k.clone(), secret_value("s", 1)))
        )),
        KmsErrorKind::ProviderUnhealthy
    );
    assert_eq!(store.current_revision(), rev, "nothing written");
    assert_eq!(
        t.current_key_id().as_deref(),
        Some("key-v2"),
        "never downgraded"
    );
    assert!(!t.write_eligible(), "status invalidated");
    let s = t.stats();
    assert_eq!(
        (s.key_id_mismatches, s.status_polls, s.dek_generations),
        (1, 1, 0)
    );

    // Replica caught up: the next write re-polls Status and succeeds with key-v2.
    *plugin.encrypt_key_id.lock().unwrap() = None;
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    let s = t.stats();
    assert_eq!((s.status_polls, s.dek_generations), (2, 1));
    let raw = block_on(store.inner().get(&k, None)).unwrap().0.unwrap();
    assert!(crate::common::contains(&raw.value, b"key-v2"));
}

/// P1.4: a live KEK can never be replaced under the same key id.
#[test]
fn local_kms_refuses_to_replace_a_live_key_id() {
    let plugin = crate::common::local_kms("key-v1", 1);
    let store = mem_store(secrets(vec![crate::common::kms("kms1", plugin.clone())]));
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    for material in [key(9), key(1)] {
        assert_eq!(
            plugin.add_key("key-v1", material).unwrap_err().kind(),
            KmsErrorKind::InvalidConfig
        );
    }
    // The original KEK still unwraps the live seed after a restart.
    store.config().clear_dek_caches();
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s", 1)
    );
}

/// P1.6: a stalled `Encrypt` (seed re-wrap) never blocks warm reads, stats or a
/// concurrent cold read: provider I/O runs without the transformer state lock.
#[test]
fn stalled_kms_encrypt_never_blocks_warm_reads() {
    let plugin = FaultKms::new("key-v1", 1);
    let store = Arc::new(fault_store(
        &plugin,
        KmsEnvelopeOptions {
            dek_max_writes: 1,
            ..KmsEnvelopeOptions::default()
        },
    ));
    let (k1, k2) = (secret_key("ns", "warm"), secret_key("ns", "blocked"));
    committed(block_on(store.txn(TxnRequest::put(k1.clone(), secret_value("warm", 1)))).unwrap());

    plugin.encrypt_gate.close();
    let writer = {
        let store = Arc::clone(&store);
        let k2 = k2.clone();
        thread::spawn(move || {
            committed(
                block_on(store.txn(TxnRequest::put(k2, secret_value("blocked", 1)))).unwrap(),
            );
        })
    };
    plugin.encrypt_gate.wait_entered(2); // the second Encrypt is now stalled

    let (tx, rx) = mpsc::sync_channel(1);
    let reader = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            let t0 = Instant::now();
            let v = block_on(store.get(&k1, None)).unwrap().0.unwrap().value;
            let cfg = store.config();
            let t = kms_of(&cfg);
            let stats = t.stats();
            let kid = t.current_key_id();
            tx.send((v, stats, kid, t0.elapsed())).unwrap();
        })
    };
    let (v, stats, kid, took) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("warm read blocked behind a stalled KMS Encrypt");
    assert_eq!(v, secret_value("warm", 1));
    assert!(stats.cache_hits >= 1);
    assert_eq!(kid.as_deref(), Some("key-v1"));
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(
        !writer.is_finished(),
        "the stalled write is still waiting on Encrypt"
    );

    plugin.encrypt_gate.open();
    writer.join().unwrap();
    reader.join().unwrap();
    assert_eq!(
        block_on(store.get(&k2, None)).unwrap().0.unwrap().value,
        secret_value("blocked", 1)
    );
}

/// P2.1: the DEK cache key covers the annotations, so a stored envelope whose
/// annotations were altered (same key id and wrapped seed) cannot ride on the seed
/// cached for the original: the plugin, which authenticates annotations, rejects it.
#[test]
fn dek_cache_key_includes_annotations() {
    let plugin = FaultKms::new("key-v1", 1);
    plugin
        .encrypt_annotations
        .lock()
        .unwrap()
        .insert("region.example.com".into(), b"a".to_vec());
    let store = fault_store(&plugin, KmsEnvelopeOptions::default());
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    // Warm: served by the cached seed.
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s", 1)
    );
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 0);

    let raw = block_on(store.inner().get(&k, None))
        .unwrap()
        .0
        .unwrap()
        .value;
    let needle = b"region.example.com\x12\x01a";
    let pos = raw.windows(needle.len()).position(|w| w == needle).unwrap();
    let mut forged = raw.to_vec();
    forged[pos + needle.len() - 1] = b'b';
    committed(
        block_on(
            store
                .inner()
                .txn(TxnRequest::put(k.clone(), Bytes::from(forged))),
        )
        .unwrap(),
    );
    assert_eq!(
        crypto_kind(block_on(store.get_typed(&k, None))),
        KmsErrorKind::AuthenticationFailed,
        "cache miss → the plugin sees (and rejects) the altered annotations"
    );
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 1);
}

/// P2.2 (a): a failed status refresh revokes write eligibility immediately, even
/// within the status TTL and with an active DEK.
#[test]
fn failed_status_refresh_revokes_write_eligibility() {
    let plugin = FaultKms::new("key-v1", 1);
    let store = fault_store(&plugin, KmsEnvelopeOptions::default()); // 60 s TTL
    let cfg = store.config();
    let t = kms_of(&cfg);
    committed(
        block_on(store.txn(TxnRequest::put(secret_key("ns", "a"), secret_value("a", 1)))).unwrap(),
    );
    assert!(t.write_eligible());
    plugin.status_broken.store(true, Ordering::SeqCst);
    assert_eq!(
        t.refresh_status().unwrap_err().kind(),
        KmsErrorKind::ProviderUnavailable
    );
    assert!(!t.write_eligible());
    assert_eq!(
        crypto_kind(block_on(store.txn_typed(TxnRequest::put(
            secret_key("ns", "b"),
            secret_value("b", 1)
        )))),
        KmsErrorKind::ProviderUnavailable,
        "an active DEK is not enough once health failed"
    );
    plugin.status_broken.store(false, Ordering::SeqCst);
    committed(
        block_on(store.txn(TxnRequest::put(secret_key("ns", "b"), secret_value("b", 1)))).unwrap(),
    );
    assert!(t.write_eligible());
}

/// P2.2 (b): an unwrap already in flight when `clear_dek_cache` runs must not
/// repopulate the cache afterwards.
#[test]
fn clear_dek_cache_generation_guard_blocks_in_flight_repopulation() {
    let plugin = FaultKms::new("key-v1", 1);
    let store = Arc::new(fault_store(&plugin, KmsEnvelopeOptions::default()));
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    store.config().clear_dek_caches();

    plugin.decrypt_gate.close();
    let reader = {
        let store = Arc::clone(&store);
        let k = k.clone();
        thread::spawn(move || block_on(store.get(&k, None)).unwrap().0.unwrap().value)
    };
    plugin.decrypt_gate.wait_entered(1);
    store.config().clear_dek_caches(); // e.g. KEK compromise drill while unwrapping
    plugin.decrypt_gate.open();
    assert_eq!(reader.join().unwrap(), secret_value("s", 1));
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 1);

    // The seed unwrapped before the clear was not cached: the next read unwraps again.
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s", 1)
    );
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 2);
    // ...and that one (after the clear) is cached.
    block_on(store.get(&k, None)).unwrap();
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 2);
}

/// P2.2 (c): unwrapped seeds expire after `dek_cache_ttl`; zero disables the cache.
#[test]
fn dek_cache_ttl_expires_unwrapped_seeds() {
    let plugin = FaultKms::new("key-v1", 1);
    let store = fault_store(
        &plugin,
        KmsEnvelopeOptions {
            dek_cache_ttl: Duration::from_millis(150),
            ..KmsEnvelopeOptions::default()
        },
    );
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    block_on(store.get(&k, None)).unwrap();
    assert_eq!(plugin.decrypts.load(Ordering::SeqCst), 0, "fresh: cached");
    thread::sleep(Duration::from_millis(300));
    block_on(store.get(&k, None)).unwrap();
    assert_eq!(
        plugin.decrypts.load(Ordering::SeqCst),
        1,
        "expired: re-unwrapped"
    );

    let plugin = FaultKms::new("key-v1", 1);
    let store = fault_store(
        &plugin,
        KmsEnvelopeOptions {
            dek_cache_ttl: Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        },
    );
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    for i in 1..=3 {
        block_on(store.get(&k, None)).unwrap();
        assert_eq!(plugin.decrypts.load(Ordering::SeqCst), i);
    }
}
