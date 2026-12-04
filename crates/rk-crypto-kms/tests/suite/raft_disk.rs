//! Exit criterion 1: Secrets written through `EncryptedKvStore<RaftStore>` leave zero
//! plaintext bytes in the WAL segments (`.wal`) and checkpoints (`.chk`) on disk.

use std::fs;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use rk_crypto_kms::{AeadAlgorithm, EncryptedKvStore, EncryptionConfig, KmsEnvelopeOptions};
use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{BatchOp, BatchTxnRequest, KvStore, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};

use crate::common::{
    MARKER, aead, block_on, committed, contains, kms_with, local_kms, secret_key, secret_value,
    secrets,
};

const CONTROL: &[u8] = b"CONFIGMAP-CONTROL-PLAINTEXT";

fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-crypto-kms-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    d
}

fn open(root: &Path) -> RaftStore {
    let wal = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 256 * 1024,
            slots: 4,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(root.join("wal"))
    };
    RaftStore::open_linux(wal, root.join("ckpt"), RaftConfig::default())
        .unwrap()
        .0
}

/// Every regular file under `root` with its bytes.
fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let bytes = fs::read(&p).unwrap();
                out.push((p, bytes));
            }
        }
    }
    out
}

fn has_ext(p: &Path, ext: &str) -> bool {
    p.extension().is_some_and(|e| e == ext)
}

fn write_secrets(store: &EncryptedKvStore<RaftStore>, from: u32, to: u32) {
    for i in from..to {
        let n = format!("s{i:03}");
        let k = secret_key("prod", &n);
        let r = committed(
            block_on(store.txn(TxnRequest::create(k.clone(), secret_value(&n, 1)))).unwrap(),
        );
        committed(block_on(store.txn(TxnRequest::update(k, r, secret_value(&n, 2)))).unwrap());
    }
}

fn scenario(label: &str, cfg: impl Fn() -> EncryptionConfig) {
    let root = test_dir(label);
    let store = EncryptedKvStore::new(open(&root), cfg());
    store.config().self_test().unwrap();

    write_secrets(&store, 0, 40);
    let resp = block_on(store.batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put(secret_key("prod", "batch-a"), secret_value("batch-a", 1)),
        BatchOp::put(
            Bytes::from_static(b"/registry/configmaps/prod/control"),
            Bytes::from_static(CONTROL),
        ),
    ])))
    .unwrap();
    assert!(resp.mutated);
    // Checkpoint the state machine, then keep writing so the WAL tail also holds
    // post-checkpoint Secret entries.
    block_on(store.inner().checkpoint()).unwrap();
    write_secrets(&store, 40, 60);
    let k = secret_key("prod", "s007");
    assert_eq!(
        block_on(store.get(&k, None)).unwrap().0.unwrap().value,
        secret_value("s007", 2)
    );
    store.inner().shutdown();
    drop(store);

    let all = files(&root);
    let wal: Vec<_> = all.iter().filter(|(p, _)| has_ext(p, "wal")).collect();
    let chk: Vec<_> = all.iter().filter(|(p, _)| has_ext(p, "chk")).collect();
    assert!(
        !wal.is_empty(),
        "{label}: no .wal segments in {all:?}",
        all = all.iter().map(|(p, _)| p).collect::<Vec<_>>()
    );
    assert!(!chk.is_empty(), "{label}: no .chk checkpoint");
    let mut scanned = 0usize;
    for (p, bytes) in &all {
        scanned += bytes.len();
        assert!(
            !contains(bytes, MARKER.as_bytes()),
            "{label}: plaintext secret bytes in {}",
            p.display()
        );
        assert!(
            !contains(bytes, b"\"password\""),
            "{label}: plaintext field name in {}",
            p.display()
        );
    }
    assert!(scanned > 0);
    // Positive controls: the scan sees unencrypted keys and the ciphertext prefixes.
    let everywhere =
        |needle: &[u8], set: &[&(PathBuf, Vec<u8>)]| set.iter().any(|(_, b)| contains(b, needle));
    assert!(
        everywhere(CONTROL, &chk),
        "{label}: control ConfigMap missing from checkpoint"
    );
    assert!(
        everywhere(CONTROL, &wal),
        "{label}: control ConfigMap missing from WAL"
    );
    assert!(
        everywhere(b"k8s:enc:", &chk),
        "{label}: no ciphertext in checkpoint"
    );
    assert!(
        everywhere(b"k8s:enc:", &wal),
        "{label}: no ciphertext in WAL"
    );

    // Restart: recovery replays ciphertext; reads decrypt it again.
    let store = EncryptedKvStore::new(open(&root), cfg());
    let page = block_on(store.list_page(b"/registry/secrets/prod/", None, 1000, None)).unwrap();
    assert_eq!(page.entries.len(), 61);
    for e in &page.entries {
        let name = std::str::from_utf8(&e.key)
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();
        let version = if name == "batch-a" { 1 } else { 2 };
        assert_eq!(e.value, secret_value(&name, version));
    }
    store.inner().shutdown();
    drop(fs::remove_dir_all(&root));
}

#[test]
fn no_plaintext_secret_bytes_in_wal_or_checkpoint_local_aead() {
    scenario("aead", || {
        secrets(vec![aead("disk-key", AeadAlgorithm::Aes256Gcm, 0x5a)])
    });
}

#[test]
fn no_plaintext_secret_bytes_in_wal_or_checkpoint_kms_envelope() {
    let plugin = local_kms("kek-2026-12", 0x6b);
    scenario("kms", move || {
        secrets(vec![kms_with(
            "homelab-kms",
            plugin.clone(),
            KmsEnvelopeOptions {
                dek_max_writes: 16,
                ..KmsEnvelopeOptions::default()
            },
        )])
    });
}
