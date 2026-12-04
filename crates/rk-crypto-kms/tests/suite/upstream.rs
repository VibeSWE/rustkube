//! Bidirectional compatibility with the upstream kube-apiserver KMS v2 on-disk
//! format (`k8s:enc:kms:v2:<provider>:` + protobuf `EncryptedObject`).
//!
//! The two objects below were produced by the genuine upstream code
//! (`k8s.io/apiserver@v0.37.3` `kmsv2.NewEnvelopeTransformer` over
//! `aestransformer.NewHKDFExtendedNonceGCMTransformer` / `NewGCMTransformer`) for
//! storage key `/registry/secrets/default/upstream`, DEK source `[0x5e; 32]` wrapped
//! as `upstream-wrapped-dek-source-0001` under `key-v1`, with two plugin annotations.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rk_crypto_kms::envelope::{self, DekSourceType};
use rk_crypto_kms::{
    Annotations, EncryptedKvStore, KmsEncryptResponse, KmsEnvelopeOptions, KmsError, KmsErrorKind,
    KmsProvider, KmsStatus, Transformer,
};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore, TxnRequest};
use zeroize::Zeroizing;

use crate::common::{block_on, committed, mem_store, secrets};

const UPSTREAM_SEED_OBJECT: &[&str] = &[
    "0a70a6ade32bcbaf308aedd7674098c78b4c083e2a2ee3b47eaf5eb14a994a5e7239d009e811426e54715db9",
    "a518c53a79bf1308e29ad879c11350ae04bda82ba48d104cd3a9eec45f448448edf06b7b56a125ecd255af17",
    "f50ff291949ee467a044e154485246822efae57c63c8d9705ced12066b65792d76311a20757073747265616d",
    "2d777261707065642d64656b2d736f757263652d3030303122210a1c76657273696f6e2e656e637279707469",
    "6f6e2e72656d6f74652e696f12013122130a0d612e6578616d706c652e636f6d12027a7a2801",
];

const UPSTREAM_LEGACY_OBJECT: &[&str] = &[
    "0a50fbfdd3f224d1463dcd4da95241ec8ea47faef18d8de4304600de8be1c4966aa7e9fadac2e232fe7469f3",
    "18230c1ce2c105bd4a3fe6a3b660f66edd18e7b8fbaa9fb2c03a94d042a7368202b89ada304212066b65792d",
    "76311a20757073747265616d2d777261707065642d64656b2d736f757263652d3030303122210a1c76657273",
    "696f6e2e656e6372797074696f6e2e72656d6f74652e696f12013122130a0d612e6578616d706c652e636f6d",
    "12027a7a",
];

const STORAGE_KEY: &[u8] = b"/registry/secrets/default/upstream";
const PLAINTEXT: &[u8] = br#"{"kind":"Secret","data":{"password":"dXBzdHJlYW0="}}"#;
const WRAPPED: &[u8] = b"upstream-wrapped-dek-source-0001";
const SEED: [u8; 32] = [0x5e; 32];
const PREFIX: &[u8] = b"k8s:enc:kms:v2:upstream-kms:";

fn unhex(parts: &[&str]) -> Vec<u8> {
    let s: String = parts.concat();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn upstream_annotations() -> Annotations {
    let mut a = Annotations::new();
    a.insert("version.encryption.remote.io".into(), b"1".to_vec());
    a.insert("a.example.com".into(), b"zz".to_vec());
    a
}

/// The plugin the upstream objects were written with: it unwraps exactly
/// `WRAPPED` under `key-v1` with the issued annotations, and wraps new seeds the same
/// way (remembering the seed so the layout test can re-derive keys independently).
struct UpstreamPlugin {
    seed: Mutex<[u8; 32]>,
}

impl KmsProvider for UpstreamPlugin {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        Ok(KmsStatus::ok("key-v1"))
    }

    fn encrypt(&self, _uid: &str, plaintext: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        self.seed.lock().unwrap().copy_from_slice(plaintext);
        Ok(KmsEncryptResponse {
            ciphertext: WRAPPED.to_vec(),
            key_id: "key-v1".into(),
            annotations: upstream_annotations(),
        })
    }

    fn decrypt(
        &self,
        _uid: &str,
        ciphertext: &[u8],
        key_id: &str,
        annotations: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        if ciphertext != WRAPPED || key_id != "key-v1" || *annotations != upstream_annotations() {
            return Err(KmsError::new(KmsErrorKind::UnknownKeyId, "not ours"));
        }
        Ok(Zeroizing::new(self.seed.lock().unwrap().to_vec()))
    }
}

fn upstream_store() -> (EncryptedKvStore<MvccCacher>, Arc<UpstreamPlugin>) {
    let plugin = Arc::new(UpstreamPlugin {
        seed: Mutex::new(SEED),
    });
    let store = mem_store(secrets(vec![
        Transformer::kms(
            "upstream-kms",
            Arc::clone(&plugin) as _,
            KmsEnvelopeOptions::default(),
        )
        .unwrap(),
    ]));
    (store, plugin)
}

fn raw_put(store: &EncryptedKvStore<MvccCacher>, key: &[u8], value: Vec<u8>) {
    committed(
        block_on(
            store
                .inner()
                .txn(TxnRequest::put(Bytes::copy_from_slice(key), value)),
        )
        .unwrap(),
    );
}

#[test]
fn genuine_upstream_seed_envelope_decrypts() {
    let (store, _plugin) = upstream_store();
    let mut stored = PREFIX.to_vec();
    stored.extend_from_slice(&unhex(UPSTREAM_SEED_OBJECT));
    let o = envelope::decode(&stored[PREFIX.len()..]).unwrap();
    assert_eq!(o.dek_source_type, DekSourceType::HkdfSha256XNonceAesGcmSeed);
    assert_eq!((o.key_id, o.encrypted_dek_source), ("key-v1", WRAPPED));
    assert_eq!(o.annotations_map(), upstream_annotations());

    raw_put(&store, STORAGE_KEY, stored.clone());
    let d = store
        .config()
        .decrypt_value(STORAGE_KEY, &Bytes::from(stored.clone()))
        .unwrap();
    assert_eq!(d.value, PLAINTEXT);
    assert!(!d.stale, "same key id, seed mode: current");
    assert_eq!(
        block_on(store.get(STORAGE_KEY, None))
            .unwrap()
            .0
            .unwrap()
            .value,
        PLAINTEXT
    );
    // AAD = storage key: the upstream object fails authentication anywhere else.
    let other = b"/registry/secrets/default/other";
    raw_put(&store, other, stored);
    assert_eq!(
        block_on(store.get_typed(other, None))
            .unwrap_err()
            .crypto_kind(),
        Some(KmsErrorKind::AuthenticationFailed)
    );
}

#[test]
fn genuine_upstream_legacy_aes_gcm_key_envelope_decrypts_and_rotates() {
    let (store, _plugin) = upstream_store();
    let mut stored = PREFIX.to_vec();
    stored.extend_from_slice(&unhex(UPSTREAM_LEGACY_OBJECT));
    raw_put(&store, STORAGE_KEY, stored.clone());
    let d = store
        .config()
        .decrypt_value(STORAGE_KEY, &Bytes::from(stored))
        .unwrap();
    assert_eq!(d.value, PLAINTEXT);
    assert!(
        d.stale,
        "AES_GCM_KEY objects are stale (upstream semantics)"
    );
    let r = block_on(store.rotate_prefix(b"/registry/secrets/", 10)).unwrap();
    assert_eq!((r.scanned, r.rotated), (1, 1));
    let raw = block_on(store.inner().get(STORAGE_KEY, None))
        .unwrap()
        .0
        .unwrap()
        .value;
    let o = envelope::decode(&raw[PREFIX.len()..]).unwrap();
    assert_eq!(o.dek_source_type, DekSourceType::HkdfSha256XNonceAesGcmSeed);
    assert_eq!(
        block_on(store.get(STORAGE_KEY, None))
            .unwrap()
            .0
            .unwrap()
            .value,
        PLAINTEXT
    );
}

/// Reads one protobuf varint.
fn varint(b: &[u8], i: &mut usize) -> usize {
    let mut v = 0usize;
    let mut shift = 0;
    loop {
        let byte = b[*i];
        *i += 1;
        v |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

#[test]
fn rustkube_envelope_matches_upstream_protobuf_layout() {
    let (store, plugin) = upstream_store();
    committed(
        block_on(store.txn(TxnRequest::create(
            Bytes::from_static(STORAGE_KEY),
            Bytes::from_static(PLAINTEXT),
        )))
        .unwrap(),
    );
    let raw = block_on(store.inner().get(STORAGE_KEY, None))
        .unwrap()
        .0
        .unwrap()
        .value;
    assert!(raw.starts_with(PREFIX));
    let body = &raw[PREFIX.len()..];

    // Independent walk: fields strictly ascending 1, 2, 3, 4 (sorted map), 5.
    let mut i = 0;
    let mut fields = Vec::new();
    while i < body.len() {
        let tag = body[i];
        i += 1;
        if tag == 0x28 {
            fields.push((tag, vec![body[i]]));
            i += 1;
            continue;
        }
        let len = varint(body, &mut i);
        fields.push((tag, body[i..i + len].to_vec()));
        i += len;
    }
    let tags: Vec<u8> = fields.iter().map(|f| f.0).collect();
    assert_eq!(tags, [0x0a, 0x12, 0x1a, 0x22, 0x22, 0x28]);
    assert_eq!(fields[1].1, b"key-v1");
    assert_eq!(fields[2].1, WRAPPED);
    assert_eq!(fields[3].1, b"\x0a\x0da.example.com\x12\x02zz");
    assert_eq!(
        fields[4].1,
        b"\x0a\x1cversion.encryption.remote.io\x12\x011"
    );
    assert_eq!(fields[5].1, [1], "HKDF_SHA256_XNONCE_AES_GCM_SEED");

    // encryptedData = info[32] || nonce[12] || AES-256-GCM(HKDF-Expand(seed, info)).
    let data = &fields[0].1;
    assert_eq!(data.len(), 32 + 12 + PLAINTEXT.len() + 16);
    let seed = *plugin.seed.lock().unwrap();
    let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &seed);
    let info = [&data[..32]];
    let okm = prk.expand(&info, &ring::aead::AES_256_GCM).unwrap();
    let key = ring::aead::LessSafeKey::new(ring::aead::UnboundKey::from(okm));
    let nonce = ring::aead::Nonce::try_assume_unique_for_key(&data[32..44]).unwrap();
    let mut ct = data[44..].to_vec();
    let pt = key
        .open_in_place(nonce, ring::aead::Aad::from(STORAGE_KEY), &mut ct)
        .unwrap();
    assert_eq!(pt, PLAINTEXT);

    // Hand the object to the upstream Go implementation for the reverse direction:
    // `RK_KMS_DUMP_UPSTREAM=1` prints `<storage key> <hex object> <hex seed>` for
    // `kmsv2.NewEnvelopeTransformer(...).TransformFromStorage`.
    if std::env::var_os("RK_KMS_DUMP_UPSTREAM").is_some() {
        let hex = |b: &[u8]| {
            b.iter().fold(String::new(), |mut s, x| {
                use std::fmt::Write as _;
                write!(s, "{x:02x}").unwrap();
                s
            })
        };
        println!(
            "RK_KMS_UPSTREAM {} {} {}",
            String::from_utf8_lossy(STORAGE_KEY),
            hex(body),
            hex(&seed)
        );
    }
}
