//! Exit criterion 3: every unrecognized or damaged value, and every KMS failure,
//! fails closed with a typed error — never ciphertext as plaintext, never identity.

#![allow(clippy::cast_possible_truncation)]
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rk_crypto_kms::{
    AeadAlgorithm, Annotations, KmsEncryptResponse, KmsEnvelopeOptions, KmsError, KmsErrorKind,
    KmsProvider, KmsStatus, LocalKms, Transformer,
};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore, StoreError, TxnRequest, WatchCursor};
use zeroize::Zeroizing;

use crate::common::{
    aead, block_on, committed, crypto_kind, kms, kms_with, local_kms, mem_store, secret_key,
    secret_value, secrets,
};

type Store = rk_crypto_kms::EncryptedKvStore<MvccCacher>;

fn raw_put(store: &Store, key: &Bytes, value: impl Into<Bytes>) {
    committed(
        block_on(
            store
                .inner()
                .txn(TxnRequest::put(key.clone(), value.into())),
        )
        .unwrap(),
    );
}

fn raw_value(store: &Store, key: &Bytes) -> Bytes {
    block_on(store.inner().get(key, None))
        .unwrap()
        .0
        .unwrap()
        .value
}

fn read_kind(store: &Store, key: &Bytes) -> KmsErrorKind {
    crypto_kind(block_on(store.get_typed(key, None)))
}

fn kms_store(provider: Arc<LocalKms>) -> Store {
    mem_store(secrets(vec![kms("kms1", provider)]))
}

#[test]
fn unknown_key_id_fails_closed() {
    let provider = local_kms("key-v1", 1);
    let store = kms_store(provider.clone());
    let k = secret_key("default", "db");
    committed(block_on(store.txn(TxnRequest::create(k.clone(), secret_value("db", 1)))).unwrap());

    // Tampered key_id (same length) → DEK cache miss → KMS rejects the unknown id.
    let raw = raw_value(&store, &k);
    let pos = raw
        .windows(b"key-v1".len())
        .position(|w| w == b"key-v1")
        .unwrap();
    let mut forged = raw.to_vec();
    forged[pos + 5] = b'9';
    let k2 = secret_key("default", "forged");
    raw_put(&store, &k2, forged);
    assert_eq!(read_kind(&store, &k2), KmsErrorKind::UnknownKeyId);

    // KEK destroyed at the KMS after a key rotation, cold cache (restart) → unknown id.
    provider.add_key("key-v2", crate::common::key(2)).unwrap();
    provider.set_primary("key-v2").unwrap();
    provider.remove_key("key-v1").unwrap();
    store.config().clear_dek_caches();
    assert_eq!(read_kind(&store, &k), KmsErrorKind::UnknownKeyId);
    // Through the KvStore trait: 503 with a static reason, never the ciphertext.
    assert_eq!(
        block_on(store.get(&k, None)),
        Err(StoreError::Transient("encryption: unknown key id"))
    );
    // A range read containing it fails as a whole.
    assert_eq!(
        crypto_kind(block_on(store.list_page_typed(
            b"/registry/secrets/",
            None,
            10,
            None
        ))),
        KmsErrorKind::UnknownKeyId
    );
}

#[test]
fn unknown_prefix_fails_closed_even_with_identity_configured() {
    let old = mem_store(secrets(vec![aead("old", AeadAlgorithm::Aes256Gcm, 1)]));
    let k = secret_key("ns", "s");
    committed(block_on(old.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    let ciphertext = raw_value(&old, &k);

    // New config forgot the `old` key but has identity: must NOT return the ciphertext.
    let store = mem_store(secrets(vec![
        aead("new", AeadAlgorithm::Aes256Gcm, 2),
        Transformer::identity(),
    ]));
    raw_put(&store, &k, ciphertext);
    assert_eq!(read_kind(&store, &k), KmsErrorKind::UnknownPrefix);

    for foreign in [
        &b"k8s:enc:secretbox:v1:key1:\x01\x02\x03"[..],
        b"k8s:enc:aesgcm:v1:key1:0123456789abcdef0123",
        b"k8s:enc:kms:v2:other-plugin:\xa7RK\x01\x01",
        b"k8s:enc:",
    ] {
        let fk = secret_key("ns", "foreign");
        raw_put(&store, &fk, Bytes::copy_from_slice(foreign));
        assert_eq!(read_kind(&store, &fk), KmsErrorKind::UnknownPrefix);
    }
}

#[test]
fn unsupported_frame_version_and_foreign_envelopes_fail_closed() {
    // rk-aead frame version bump.
    let store = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    let prefix_len = b"k8s:enc:rk-aead:v1:key1:".len();
    let mut bumped = raw_value(&store, &k).to_vec();
    bumped[prefix_len + 3] = 2; // frame version
    raw_put(&store, &k, bumped);
    assert_eq!(read_kind(&store, &k), KmsErrorKind::UnsupportedFormat);

    // Under the upstream kms:v2 prefix: a pre-release RustKube frame, an unknown
    // encryptedDEKSourceType, and an upstream object whose wrapped DEK the plugin
    // cannot unwrap.
    let store = kms_store(local_kms("key-v1", 1));
    let mut rk_frame = b"k8s:enc:kms:v2:kms1:".to_vec();
    rk_frame.extend_from_slice(&[0xA7, b'R', b'K', 1, 1]);
    rk_frame.extend_from_slice(&[0; 80]);
    raw_put(&store, &k, rk_frame);
    assert_eq!(read_kind(&store, &k), KmsErrorKind::UnsupportedFormat);

    let mut upstream = b"k8s:enc:kms:v2:kms1:".to_vec();
    upstream.extend_from_slice(&[0x0a, 0x20]);
    upstream.extend_from_slice(&[0x55; 32]);
    upstream.extend_from_slice(b"\x12\x06key-v1\x1a\x20");
    upstream.extend_from_slice(&[0x66; 32]);
    let mut unknown_type = upstream.clone();
    unknown_type.extend_from_slice(&[0x28, 0x07]);
    raw_put(&store, &k, unknown_type);
    assert_eq!(read_kind(&store, &k), KmsErrorKind::UnsupportedFormat);
    raw_put(&store, &k, upstream);
    assert_eq!(read_kind(&store, &k), KmsErrorKind::CorruptEnvelope);
}

#[test]
fn truncated_envelopes_fail_closed_at_every_length() {
    for store in [
        mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)])),
        kms_store(local_kms("key-v1", 2)),
    ] {
        let k = secret_key("ns", "s");
        committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
        let full = raw_value(&store, &k);
        let t = secret_key("ns", "truncated");
        for cut in 0..full.len() {
            raw_put(&store, &t, full.slice(..cut));
            let kind = read_kind(&store, &t);
            assert!(
                matches!(
                    kind,
                    KmsErrorKind::CorruptEnvelope
                        | KmsErrorKind::AuthenticationFailed
                        | KmsErrorKind::UnknownPrefix
                        | KmsErrorKind::UnsupportedFormat
                        | KmsErrorKind::UnencryptedValue
                ),
                "cut {cut}: {kind:?}"
            );
        }
        // Trailing garbage: caught by the rk-aead tag, or by the strict protobuf parser
        // (field number 0) for the upstream envelope.
        let mut longer = full.to_vec();
        longer.push(0);
        raw_put(&store, &t, longer);
        let expect = if full.starts_with(b"k8s:enc:kms:v2:") {
            KmsErrorKind::CorruptEnvelope
        } else {
            KmsErrorKind::AuthenticationFailed
        };
        assert_eq!(read_kind(&store, &t), expect);
    }
}

#[test]
fn every_tampered_byte_fails_closed() {
    for (store, prefix_len, upstream) in [
        (
            mem_store(secrets(vec![aead(
                "key1",
                AeadAlgorithm::ChaCha20Poly1305,
                1,
            )])),
            b"k8s:enc:rk-aead:v1:key1:".len(),
            false,
        ),
        (
            kms_store(local_kms("key-v1", 2)),
            b"k8s:enc:kms:v2:kms1:".len(),
            true,
        ),
    ] {
        let k = secret_key("ns", "s");
        committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
        let good = raw_value(&store, &k);
        for i in 0..good.len() {
            let mut bad = good.to_vec();
            bad[i] ^= 0x01;
            raw_put(&store, &k, bad);
            // Every single-bit flip anywhere fails closed.
            let kind = read_kind(&store, &k);
            if i >= prefix_len {
                // rk-aead: header, salt, nonce, ciphertext, tag. Upstream envelope: the
                // strict protobuf parser, the KMS unwrap (key id / wrapped seed) or the
                // AEAD tag (info, nonce, ciphertext, tag; AAD = storage key).
                assert!(
                    matches!(
                        kind,
                        KmsErrorKind::AuthenticationFailed
                            | KmsErrorKind::UnknownKeyId
                            | KmsErrorKind::CorruptEnvelope
                            | KmsErrorKind::UnsupportedFormat
                    ),
                    "byte {i}: {kind:?}"
                );
            }
            if !upstream && i >= good.len() - 16 {
                assert_eq!(kind, KmsErrorKind::AuthenticationFailed, "tag byte {i}");
            }
        }
        raw_put(&store, &k, good);
        assert_eq!(
            block_on(store.get(&k, None)).unwrap().0.unwrap().value,
            secret_value("s", 1)
        );
    }
}

#[test]
fn ciphertext_transplant_between_storage_keys_fails_authentication() {
    for store in [
        mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)])),
        kms_store(local_kms("key-v1", 2)),
    ] {
        let a = secret_key("team-a", "db-password");
        committed(block_on(store.txn(TxnRequest::put(a.clone(), secret_value("db", 1)))).unwrap());
        let stolen = raw_value(&store, &a);
        for victim in [
            secret_key("team-a", "other"),
            secret_key("team-b", "db-password"),
            secret_key("team-a", "db-passwor"),
        ] {
            raw_put(&store, &victim, stolen.clone());
            assert_eq!(
                read_kind(&store, &victim),
                KmsErrorKind::AuthenticationFailed
            );
        }
        assert_eq!(
            block_on(store.get(&a, None)).unwrap().0.unwrap().value,
            secret_value("db", 1)
        );
    }
}

#[test]
fn unavailable_kms_fails_writes_and_cold_reads_closed() {
    let provider = local_kms("key-v1", 1);
    let store = mem_store(secrets(vec![kms_with(
        "kms1",
        provider.clone(),
        KmsEnvelopeOptions {
            status_ttl: Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        },
    )]));
    let k = secret_key("ns", "s");
    committed(block_on(store.txn(TxnRequest::put(k.clone(), secret_value("s", 1)))).unwrap());
    let rev = store.current_revision();

    provider.set_available(false);
    let k2 = secret_key("ns", "new");
    assert_eq!(
        crypto_kind(block_on(
            store.txn_typed(TxnRequest::create(k2.clone(), secret_value("new", 1)))
        )),
        KmsErrorKind::ProviderUnavailable
    );
    assert_eq!(
        block_on(store.txn(TxnRequest::create(k2.clone(), secret_value("new", 1)))),
        Err(StoreError::Transient(
            "encryption: kms provider unavailable"
        ))
    );
    // Nothing was written: no plaintext fallback, no revision burnt.
    assert_eq!(store.current_revision(), rev);
    assert!(block_on(store.inner().get(&k2, None)).unwrap().0.is_none());

    // Warm DEK cache still serves reads; a cold cache (restart) cannot.
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s", 1)
    );
    store.config().clear_dek_caches();
    assert_eq!(read_kind(&store, &k), KmsErrorKind::ProviderUnavailable);

    provider.set_available(true);
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s", 1)
    );
    committed(block_on(store.txn(TxnRequest::create(k2, secret_value("new", 1)))).unwrap());
}

/// A plugin reporting itself unhealthy (or a wrong API version).
struct SickKms {
    inner: LocalKms,
    status: KmsStatus,
}

impl KmsProvider for SickKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        Ok(self.status.clone())
    }

    fn encrypt(&self, uid: &str, plaintext: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        self.inner.encrypt(uid, plaintext)
    }

    fn decrypt(
        &self,
        uid: &str,
        ciphertext: &[u8],
        key_id: &str,
        annotations: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.inner.decrypt(uid, ciphertext, key_id, annotations)
    }
}

#[test]
fn unhealthy_or_wrong_version_kms_fails_closed() {
    for (status, expect) in [
        (
            KmsStatus {
                healthz: "kms unreachable".into(),
                ..KmsStatus::ok("key-v1")
            },
            KmsErrorKind::ProviderUnhealthy,
        ),
        (
            KmsStatus {
                version: "v1beta1".into(),
                ..KmsStatus::ok("key-v1")
            },
            KmsErrorKind::ProviderUnhealthy,
        ),
        (KmsStatus::ok(""), KmsErrorKind::ProtocolError),
    ] {
        let sick = SickKms {
            inner: LocalKms::new("key-v1", crate::common::key(1), AeadAlgorithm::Aes256Gcm)
                .unwrap(),
            status,
        };
        let t = Transformer::kms("sick", Arc::new(sick), KmsEnvelopeOptions::default()).unwrap();
        let store = mem_store(secrets(vec![t]));
        assert_eq!(store.config().self_test().unwrap_err().kind(), expect);
        let k = secret_key("ns", "s");
        assert_eq!(
            crypto_kind(block_on(
                store.txn_typed(TxnRequest::put(k.clone(), secret_value("s", 1)))
            )),
            expect
        );
        assert!(block_on(store.inner().get(&k, None)).unwrap().0.is_none());
    }
}

#[test]
fn plaintext_under_encrypted_prefix_requires_explicit_identity() {
    let k = secret_key("ns", "legacy");
    let plain = secret_value("legacy", 1);

    let strict = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    raw_put(&strict, &k, plain.clone());
    assert_eq!(read_kind(&strict, &k), KmsErrorKind::UnencryptedValue);

    let migrating = mem_store(secrets(vec![
        aead("key1", AeadAlgorithm::Aes256Gcm, 1),
        Transformer::identity(),
    ]));
    raw_put(&migrating, &k, plain.clone());
    let d = migrating
        .config()
        .decrypt_value(&k, &raw_value(&migrating, &k))
        .unwrap();
    assert_eq!(d.value, plain);
    assert!(d.stale, "identity is not the write provider");
}

#[test]
fn watch_fails_closed_on_an_undecryptable_event() {
    let store = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    let mut typed = store
        .subscribe_typed(b"/registry/", store.current_revision())
        .unwrap();
    let mut plain = store
        .subscribe(b"/registry/", store.current_revision())
        .unwrap();
    raw_put(
        &store,
        &secret_key("ns", "evil"),
        &b"k8s:enc:rk-aead:v1:nope:xxxx"[..],
    );
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match typed.poll_event_typed(&mut cx) {
        std::task::Poll::Ready(Err(e)) => {
            assert_eq!(e.crypto_kind(), Some(KmsErrorKind::UnknownPrefix));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        plain.try_next(),
        Err(StoreError::Transient("encryption: unknown storage prefix"))
    );
}

/// P2.5 / P2.6: writes the encryption layer cannot honor are rejected before commit
/// (nothing written, no revision consumed) instead of being silently altered.
#[test]
fn ttl_and_rv_offset_on_encrypted_writes_are_rejected() {
    use rk_store_api::{BatchOp, BatchTxnRequest, WriteOp};
    let store = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    let with_ttl = |k: Bytes, v: Bytes| {
        let mut req = TxnRequest::put(k, v);
        if let WriteOp::Put { ttl_secs, .. } = &mut req.op {
            *ttl_secs = Some(60);
        }
        req
    };
    let rev = store.current_revision();
    let k = secret_key("ns", "lease");
    assert_eq!(
        crypto_kind(block_on(
            store.txn_typed(with_ttl(k.clone(), secret_value("lease", 1)))
        )),
        KmsErrorKind::UnsupportedWrite
    );
    let mut batch = BatchTxnRequest::new(vec![BatchOp::put(k.clone(), secret_value("lease", 1))]);
    if let WriteOp::Put { ttl_secs, .. } = &mut batch.ops[0].op {
        *ttl_secs = Some(60);
    }
    assert_eq!(
        crypto_kind(block_on(store.batch_txn_typed(batch))),
        KmsErrorKind::UnsupportedWrite
    );
    let batch = BatchTxnRequest::new(vec![
        BatchOp::put(
            Bytes::from_static(b"/registry/configmaps/ns/a"),
            &b"plain"[..],
        ),
        BatchOp::put(k.clone(), secret_value("lease", 1)).with_rv_offset(4),
    ]);
    assert_eq!(
        crypto_kind(block_on(store.batch_txn_typed(batch))),
        KmsErrorKind::UnsupportedWrite,
        "rv_offset into ciphertext"
    );
    assert_eq!(store.current_revision(), rev, "nothing committed");
    assert!(block_on(store.inner().get(&k, None)).unwrap().0.is_none());

    // Unencrypted resources keep TTLs and rv_offset.
    let cm = Bytes::from_static(b"/registry/configmaps/ns/ttl");
    committed(block_on(store.txn(with_ttl(cm, Bytes::from_static(b"v")))).unwrap());
    let batch = BatchTxnRequest::new(vec![
        BatchOp::put(
            Bytes::from_static(b"/registry/configmaps/ns/rv"),
            &b"0000000000000"[..],
        )
        .with_rv_offset(0),
    ]);
    block_on(store.batch_txn_typed(batch)).unwrap();
}

/// P2.7: plaintext that would masquerade as an envelope is never stored as-is: not
/// through identity, not for unconfigured resources, not by rotation to identity.
#[test]
fn reserved_enc_prefix_is_never_stored_as_plaintext() {
    let spoof = Bytes::from_static(b"k8s:enc:rk-aead:v1:key1:not-really");
    let identity = mem_store(secrets(vec![Transformer::identity()]));
    let s = secret_key("ns", "spoof");
    assert_eq!(
        crypto_kind(block_on(
            identity.txn_typed(TxnRequest::create(s.clone(), spoof.clone()))
        )),
        KmsErrorKind::ReservedPrefix
    );
    let cm = Bytes::from_static(b"/registry/configmaps/ns/spoof");
    assert_eq!(
        crypto_kind(block_on(
            identity.txn_typed(TxnRequest::create(cm.clone(), spoof.clone()))
        )),
        KmsErrorKind::ReservedPrefix,
        "unconfigured resources too"
    );
    assert_eq!(
        identity
            .config()
            .encrypt_value(&cm, &spoof)
            .unwrap_err()
            .kind(),
        KmsErrorKind::ReservedPrefix
    );
    // A raw (pre-existing) unconfigured value that looks like an envelope fails closed.
    raw_put(&identity, &cm, spoof.clone());
    assert_eq!(read_kind(&identity, &cm), KmsErrorKind::UnknownPrefix);

    // Encrypted at rest fine (AEAD carries any bytes) ...
    let store = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    committed(block_on(store.txn(TxnRequest::create(s.clone(), spoof.clone()))).unwrap());
    assert_eq!(
        block_on(store.get(&s, None)).unwrap().0.unwrap().value,
        spoof
    );
    // ... but rotating it to identity would store it raw: refused, value untouched.
    let before = raw_value(&store, &s);
    store.set_config(secrets(vec![
        Transformer::identity(),
        aead("key1", AeadAlgorithm::Aes256Gcm, 1),
    ]));
    assert_eq!(
        crypto_kind(block_on(store.rotate_prefix(b"/registry/secrets/", 10))),
        KmsErrorKind::ReservedPrefix
    );
    assert_eq!(raw_value(&store, &s), before);
}

/// Minimal proto3 writer for hand-built envelopes.
fn pb_len(out: &mut Vec<u8>, field: u8, data: &[u8]) {
    out.push(field << 3 | 2);
    let mut n = data.len();
    while n >= 0x80 {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(data);
}

/// P2.8: the 32 KiB annotation budget is enforced while parsing, before any KMS call;
/// a plugin returning oversized annotations is a protocol error.
#[test]
fn oversized_annotations_fail_closed_without_a_kms_call() {
    let fault = crate::common::FaultKms::new("key-v1", 4);
    let store = mem_store(secrets(vec![
        Transformer::kms("kms1", fault.clone(), KmsEnvelopeOptions::default()).unwrap(),
    ]));
    let mut body = Vec::new();
    pb_len(&mut body, 1, &[0u8; 64]);
    pb_len(&mut body, 2, b"key-v1");
    pb_len(&mut body, 3, &[1u8; 48]);
    for i in 0..3 {
        let mut entry = Vec::new();
        pb_len(&mut entry, 1, format!("a{i}.example.com").as_bytes());
        pb_len(&mut entry, 2, &[0u8; 11 * 1024]);
        pb_len(&mut body, 4, &entry);
    }
    body.extend_from_slice(&[0x28, 0x01]);
    let mut stored = b"k8s:enc:kms:v2:kms1:".to_vec();
    stored.extend_from_slice(&body);
    let k = secret_key("ns", "huge");
    raw_put(&store, &k, stored);
    assert_eq!(read_kind(&store, &k), KmsErrorKind::CorruptEnvelope);
    assert_eq!(fault.decrypts.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Plugin side: an EncryptResponse with > 32 KiB of annotations.
    struct Oversized;
    impl rk_crypto_kms::KmsTransport for Oversized {
        fn call(
            &self,
            _m: rk_crypto_kms::KmsMethod,
            _req: &[u8],
            _t: Duration,
        ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
            let mut ann = Annotations::new();
            ann.insert("big.example.com".into(), vec![0; 33 * 1024]);
            Ok(Zeroizing::new(
                rk_crypto_kms::kmsv2::proto::encode_encrypt_response(&KmsEncryptResponse {
                    ciphertext: vec![1; 32],
                    key_id: "key-v1".into(),
                    annotations: ann,
                }),
            ))
        }
    }
    let client = rk_crypto_kms::KmsV2Client::new(Oversized, Duration::from_secs(1));
    assert_eq!(
        client.encrypt("uid", &[0; 32]).unwrap_err().kind(),
        KmsErrorKind::ProtocolError
    );
}

/// P2.9: `Decrypted` never prints plaintext.
#[test]
fn decrypted_debug_prints_only_the_length() {
    let store = mem_store(secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]));
    let k = secret_key("ns", "dbg");
    committed(block_on(store.txn(TxnRequest::create(k.clone(), secret_value("dbg", 1)))).unwrap());
    let d = store
        .config()
        .decrypt_value(&k, &raw_value(&store, &k))
        .unwrap();
    let s = format!("{d:?} {d:#?}");
    assert!(!s.contains(crate::common::MARKER), "{s}");
    assert!(
        s.contains(&format!("value_len: {}", secret_value("dbg", 1).len())),
        "{s}"
    );
}
