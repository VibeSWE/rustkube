//! `rk-crypto-kms` encrypted Secrets: saved, verified and restored as opaque `k8s:enc:`
//! envelopes — zero plaintext bytes in the archive or the restored data dir, no key
//! needed by the tool — and they decrypt identically on the restored node with the same
//! encryption configuration.

use std::fs;
use std::sync::Arc;

use bytes::Bytes;
use rk_crypto_kms::{
    AeadAlgorithm, EncryptedKvStore, EncryptionConfig, KmsEnvelopeOptions, LocalKms, SecretKey,
    Transformer, TransformerChain,
};
use rk_raft_store_snapshot::{
    RestoreOptions, SaveOptions, parse_initial_cluster, restore_all_voters, save_data_dir,
    verify_file,
};
use rk_store_api::{KvStore, TxnRequest};

use crate::common::{block_on, committed, contains, dopts, dump, files, open, put, test_dir};

const MARKER: &str = "hunter2-SNAPSHOT-PLAINTEXT-MARKER";

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes([seed; 32])
}

fn kms_cfg() -> EncryptionConfig {
    let kms = Arc::new(LocalKms::new("kek-1", key(7), AeadAlgorithm::Aes256Gcm).unwrap());
    EncryptionConfig::secrets(
        TransformerChain::new(vec![
            Transformer::kms("vault", kms, KmsEnvelopeOptions::default()).unwrap(),
        ])
        .unwrap(),
    )
}

fn aead_cfg() -> EncryptionConfig {
    EncryptionConfig::secrets(
        TransformerChain::new(vec![
            Transformer::aead("key1", AeadAlgorithm::ChaCha20Poly1305, key(9)).unwrap(),
        ])
        .unwrap(),
    )
}

fn secret_key(i: u32) -> Bytes {
    Bytes::from(format!("/registry/secrets/prod/s{i:03}"))
}

fn secret_value(i: u32, v: u32) -> Bytes {
    Bytes::from(format!(
        r#"{{"kind":"Secret","metadata":{{"name":"s{i:03}"}},"stringData":{{"password":"{MARKER}-{i}-{v}"}}}}"#
    ))
}

fn scenario(label: &str, cfg: fn() -> EncryptionConfig, provider_prefix: &str) {
    let root = test_dir(label);
    let src = root.join("src");
    let store = EncryptedKvStore::new(open(&src).0, cfg());
    store.config().self_test().unwrap();
    for i in 0..30u32 {
        let r = committed(
            block_on(store.txn(TxnRequest::create(secret_key(i), secret_value(i, 1)))).unwrap(),
        );
        if i % 2 == 0 {
            committed(
                block_on(store.txn(TxnRequest::update(secret_key(i), r, secret_value(i, 2))))
                    .unwrap(),
            );
        }
        if i == 15 {
            block_on(store.inner().checkpoint()).unwrap();
        }
    }
    put(
        store.inner(),
        "/registry/configmaps/prod/control",
        "CONTROL-PLAINTEXT",
    );
    let raw_before = dump(store.inner());
    store.inner().shutdown();
    drop(store);

    let snap = root.join("enc.rksnap");
    let rep = save_data_dir(&src, &snap, &dopts(), &SaveOptions::default()).unwrap();
    let inv = &rep.header.inventory;
    assert_eq!(inv.encrypted_values, 30, "{label}");
    assert_eq!(inv.plaintext_secret_values, 0, "{label}");
    assert_eq!(inv.providers.len(), 1, "{label}: {inv:?}");
    assert!(inv.providers[0].0.starts_with(provider_prefix), "{inv:?}");
    assert_eq!(inv.providers[0].1, 30);

    let bytes = fs::read(&snap).unwrap();
    assert!(
        !contains(&bytes, MARKER.as_bytes()),
        "{label}: plaintext in archive"
    );
    assert!(
        !contains(&bytes, b"\"password\""),
        "{label}: plaintext field in archive"
    );
    assert!(contains(&bytes, b"k8s:enc:"), "{label}: ciphertext missing");
    assert!(
        contains(&bytes, b"CONTROL-PLAINTEXT"),
        "{label}: positive control"
    );
    // Verification needs no key either.
    assert_eq!(verify_file(&snap).unwrap().sha256, rep.sha256);

    let voters = parse_initial_cluster("a=http://a:1,b=http://b:1,c=http://c:1").unwrap();
    let cluster = root.join("cluster");
    restore_all_voters(&snap, &voters, &cluster, &RestoreOptions::default()).unwrap();
    for (p, b) in files(&cluster) {
        assert!(
            !contains(&b, MARKER.as_bytes()),
            "{label}: plaintext in {}",
            p.display()
        );
    }
    for n in ["a", "b", "c"] {
        let (raw, _) = open(&cluster.join(n));
        // Ciphertext envelopes are bit-identical …
        assert_eq!(dump(&raw), raw_before, "{label}/{n}");
        // … and decrypt to the original plaintext with the same configuration.
        let enc = EncryptedKvStore::new(raw, cfg());
        for i in 0..30u32 {
            let (got, _) = block_on(enc.get(&secret_key(i), None)).unwrap();
            let want = secret_value(i, if i % 2 == 0 { 2 } else { 1 });
            assert_eq!(got.unwrap().value, want, "{label}/{n}/s{i}");
        }
        enc.inner().shutdown();
    }
    // A node with a different key fails closed instead of returning ciphertext.
    let (raw, _) = open(&cluster.join("a"));
    let wrong = EncryptedKvStore::new(
        raw,
        if label == "kms" {
            aead_cfg()
        } else {
            kms_cfg()
        },
    );
    assert!(block_on(wrong.get(&secret_key(1), None)).is_err());
    wrong.inner().shutdown();
}

#[test]
fn kms_v2_envelopes_round_trip_without_plaintext() {
    scenario("kms", kms_cfg, "k8s:enc:kms:v2:vault:");
}

#[test]
fn local_aead_envelopes_round_trip_without_plaintext() {
    scenario("aead", aead_cfg, "k8s:enc:rk-aead:v1:key1:");
}
