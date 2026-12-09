//! F-060: `ctl snapshot restore <FILE> --ha-seed` on a KMS-encrypted archive: a missing
//! or wrong KMS key, and an envelope the KMS configuration cannot decrypt (an `aescbc`
//! value), are refused (exit 4) with nothing written; with the cluster key every voter
//! seeded one host at a time is byte-identical to the one-machine `--data-dirs` seed;
//! usage errors exit 2.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use rk_raft_store_snapshot::{MANIFEST_FILE, SEED_FILE};
use rk_store_api::{TxnOutcome, TxnRequest};
use rustkube_server_single::store::{
    KEY_SECRETS_ENCRYPTION_MARKER, KmsConfig, build_encryption_config, encryption_marker_value,
};

use super::{Out, SAVE_FLAGS, cli, open, s, test_dir};

const IC: &str = "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003";

fn key_file(root: &Path, name: &str, byte: u8) -> PathBuf {
    let p = root.join(name);
    fs::write(&p, [byte; 32]).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// A saved store with a plaintext ConfigMap, a KMS-encrypted Secret and the KMS
/// encryption marker (plus, with `aescbc`, a value no RustKube KMS can decrypt).
fn kms_archive(root: &Path, key: &Path, aescbc: bool) -> PathBuf {
    let enc = build_encryption_config(&KmsConfig::key_file(key)).unwrap();
    let dir = root.join("src");
    let store = open(&dir);
    let sec = "/registry/secrets/default/s";
    let ct = enc
        .encrypt_value(sec.as_bytes(), &Bytes::from_static(b"secret-bytes"))
        .unwrap();
    let mut puts = vec![
        (
            "/registry/configmaps/default/c".to_owned(),
            b"plain".to_vec(),
        ),
        (sec.to_owned(), ct.to_vec()),
        (
            String::from_utf8(KEY_SECRETS_ENCRYPTION_MARKER.to_vec()).unwrap(),
            encryption_marker_value(Some(&enc)).unwrap(),
        ),
    ];
    if aescbc {
        puts.push((
            "/registry/secrets/default/from-k3s".to_owned(),
            b"k8s:enc:aescbc:v1:key1:\x01\x02\x03\x04".to_vec(),
        ));
    }
    for (k, v) in puts {
        let o = store.txn_blocking(TxnRequest::put(k, v)).unwrap();
        assert!(matches!(o, TxnOutcome::Committed { .. }));
    }
    store.shutdown();
    let snap = root.join("kms.rksnap");
    let mut args = vec!["ctl", "snapshot", "save", s(&snap), "--data-dir", s(&dir)];
    args.extend(SAVE_FLAGS);
    let o = cli(&args);
    assert_eq!(o.code, 0, "{o:?}");
    snap
}

fn seed(snap: &Path, extra: &[&str]) -> Out {
    let mut args = vec![
        "ctl",
        "snapshot",
        "restore",
        s(snap),
        "--ha-seed",
        "--initial-cluster",
        IC,
        "--cluster-token",
        "f060",
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ];
    args.extend(extra);
    cli(&args)
}

fn snapshot_files(data_dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = fs::read_dir(data_dir.join("ha").join("checkpoints"))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn ha_seed_checks_every_envelope_before_writing_and_seeds_identical_voters() {
    let root = test_dir("ha-seed");
    let key = key_file(&root, "kms.key", 0x42);
    let snap = kms_archive(&root, &key, false);
    let target = root.join("refused");
    let one = ["--voter-id", "1", "--data-dir", s(&target)];

    // No key, then the wrong key: refused before anything exists.
    let o = seed(&snap, &one);
    assert_eq!(o.code, 4, "{o:?}");
    assert!(o.stdout.contains("--kms-key-file"), "{o:?}");
    let wrong = key_file(&root, "wrong.key", 0x24);
    let mut args = one.to_vec();
    args.extend(["--kms-key-file", s(&wrong)]);
    let o = seed(&snap, &args);
    assert_eq!(o.code, 4, "{o:?}");
    assert!(
        !target.exists(),
        "a refused seed wrote {}",
        target.display()
    );

    // The cluster key: one host at a time, then every voter on one machine.
    let hosts: Vec<PathBuf> = (1..=3).map(|v| root.join(format!("host{v}"))).collect();
    for (v, dir) in (1..=3).zip(&hosts) {
        let id = v.to_string();
        let o = seed(
            &snap,
            &[
                "--voter-id",
                &id,
                "--data-dir",
                s(dir),
                "--kms-key-file",
                s(&key),
            ],
        );
        assert_eq!(o.code, 0, "{o:?}");
        assert!(o.stdout.contains(r#""mode":"ha-seed""#), "{o:?}");
        assert!(dir.join(SEED_FILE).is_file());
        assert!(!dir.join(MANIFEST_FILE).exists());
    }
    let local: Vec<PathBuf> = (1..=3).map(|v| root.join(format!("local{v}"))).collect();
    let list = local
        .iter()
        .map(|p| p.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(",");
    let o = seed(&snap, &["--data-dirs", &list, "--kms-key-file", s(&key)]);
    assert_eq!(o.code, 0, "{o:?}");
    let first = snapshot_files(&hosts[0]);
    assert!(!first.is_empty());
    for (h, l) in hosts.iter().zip(&local) {
        assert_eq!(snapshot_files(h), first);
        assert_eq!(snapshot_files(l), first);
    }

    // Usage errors (exit 2), nothing written.
    let fresh = root.join("usage");
    for extra in [
        vec!["--voter-id", "1", "--data-dir", s(&fresh), "--force"],
        vec!["--voter-id", "1"],
        vec!["--data-dirs", "a,b"],
        vec!["--voter-id", "x", "--data-dir", s(&fresh)],
        vec!["--voter-id", "9", "--data-dir", s(&fresh)],
    ] {
        let mut args = extra.clone();
        args.extend(["--kms-key-file", s(&key)]);
        let o = seed(&snap, &args);
        assert_eq!(o.code, 2, "{extra:?}: {o:?}");
    }
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir",
        s(&fresh),
        "--voter-id",
        "1",
    ]);
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("only valid with --ha-seed"), "{o:?}");
    assert!(!fresh.exists());
}

#[test]
fn ha_seed_refuses_an_envelope_the_kms_cannot_decrypt() {
    let root = test_dir("ha-seed-aescbc");
    let key = key_file(&root, "kms.key", 0x42);
    let snap = kms_archive(&root, &key, true);
    let target = root.join("t");
    let o = seed(
        &snap,
        &[
            "--voter-id",
            "1",
            "--data-dir",
            s(&target),
            "--kms-key-file",
            s(&key),
        ],
    );
    assert_eq!(o.code, 4, "{o:?}");
    assert!(o.stdout.contains("k8s:enc:aescbc:v1:key1:"), "{o:?}");
    assert!(!target.exists());
}
