//! `rustkube ctl snapshot` CLI suite (one test binary): exit codes, JSON output, and the
//! full save → verify → restore (1 and 3 voters) drill against real data dirs.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    unreachable_pub
)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rk_raft_store::{RaftConfig, RaftStore};
use rk_raft_store_snapshot::{ClusterManifest, SyncChoice, SyncMode, open_data_dir};
use rk_store_api::{KvEntry, Revision, TxnOutcome, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig};

fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rustkube-cli-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    d
}

fn open(dir: &Path) -> RaftStore {
    if !dir.exists() {
        fs::create_dir_all(dir).unwrap();
    }
    let wal = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 256 * 1024,
            slots: 4,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new("unused")
    };
    open_data_dir(dir, wal, RaftConfig::default()).unwrap().0
}

fn dump(store: &RaftStore) -> (Revision, Vec<KvEntry>) {
    let snap = store.mvcc().snapshot();
    (
        snap.revision(),
        snap.iter_prefix(b"").map(|e| (**e).clone()).collect(),
    )
}

/// A stopped source data dir with a few objects; returns its expected state.
fn source(root: &Path) -> (PathBuf, (Revision, Vec<KvEntry>)) {
    let dir = root.join("src");
    let store = open(&dir);
    for i in 0..12 {
        let k = format!("/registry/pods/default/p{i}");
        let o = store
            .txn_blocking(TxnRequest::put(k.clone(), format!("v{i}")))
            .unwrap();
        assert!(matches!(o, TxnOutcome::Committed { .. }));
        if i % 4 == 0 {
            store.txn_blocking(TxnRequest::delete(k, None)).unwrap();
        }
    }
    let expected = dump(&store);
    store.shutdown();
    (dir, expected)
}

struct Out {
    code: u8,
    stdout: String,
    stderr: String,
}

fn cli(args: &[&str]) -> Out {
    let mut argv: Vec<OsString> = vec!["rustkube".into()];
    argv.extend(args.iter().map(OsString::from));
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = rustkube::run(&argv, &mut o, &mut e);
    Out {
        code,
        stdout: String::from_utf8(o).unwrap(),
        stderr: String::from_utf8(e).unwrap(),
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

const SAVE_FLAGS: [&str; 3] = [
    "--wal-sync=buffered-fdatasync",
    "--unsafe-allow-volatile",
    "--created-unix-secs=1700000000",
];

#[test]
fn drill_save_verify_restore_one_and_three_voters() {
    let root = test_dir("drill");
    let (src, expected) = source(&root);
    let snap = root.join("backup.rksnap");

    let mut args = vec![
        "ctl",
        "snapshot",
        "save",
        s(&snap),
        "--data-dir",
        s(&src),
        "-o",
        "json",
    ];
    args.extend(SAVE_FLAGS);
    let o = cli(&args);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.starts_with(r#"{"ok":true,"command":"save""#),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout
            .contains(&format!(r#""head_rev":{}"#, expected.0.get()))
    );
    assert!(o.stderr.is_empty());

    let o = cli(&["ctl", "snapshot", "verify", s(&snap)]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.starts_with("verified"));
    let o = cli(&["ctl", "snapshot", "status", s(&snap), "--output=json"]);
    assert_eq!(o.code, 0);
    assert!(
        o.stdout.contains(r#""prefix":"/registry/pods/","keys":9"#),
        "{}",
        o.stdout
    );
    let o = cli(&["ctl", "snapshot", "status", s(&snap)]);
    assert!(o.stdout.contains("compacted never"), "{}", o.stdout);

    // One voter.
    let one = root.join("one");
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir",
        s(&one),
        "--name",
        "n1",
        "--initial-cluster",
        "n1=https://10.0.0.1:2380",
    ]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("1 voter(s)"));
    let st = open(&one);
    assert_eq!(dump(&st), expected);
    st.shutdown();
    // Again: refused (4); with --force: moved aside.
    let again = [
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir",
        s(&one),
        "--node-id",
        "n1",
        "--voters",
        "n1=https://10.0.0.1:2380",
        "-o",
        "json",
    ];
    let o = cli(&again);
    assert_eq!(o.code, 4, "{}", o.stdout);
    assert!(o.stdout.contains(r#""kind":"refused""#));
    let mut forced = again.to_vec();
    forced.push("--force");
    let o = cli(&forced);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.contains(".pre-restore-"), "{}", o.stdout);

    // Three voters on one host.
    let cluster = root.join("cluster");
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir-root",
        s(&cluster),
        "--initial-cluster",
        "a=https://a:2380,b=https://b:2380,c=https://c:2380",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let mut ids = Vec::new();
    for n in ["a", "b", "c"] {
        let d = cluster.join(n);
        let m = ClusterManifest::load(&d).unwrap();
        assert_eq!(m.node_id, n);
        assert_eq!(m.voters.len(), 3);
        ids.push(m.cluster_id);
        let st = open(&d);
        assert_eq!(dump(&st), expected);
        st.shutdown();
    }
    assert!(ids.iter().all(|i| *i == ids[0]));
    assert!(o.stdout.contains(&format!(r#""cluster_id":"{}""#, ids[0])));
}

#[test]
fn exit_codes_are_stable() {
    let root = test_dir("codes");
    let (src, _) = source(&root);
    let snap = root.join("x.rksnap");
    let mut args = vec!["ctl", "snapshot", "save", s(&snap), "--data-dir", s(&src)];
    args.extend(SAVE_FLAGS);
    assert_eq!(cli(&args).code, 0);
    // Existing output: refused unless --force.
    assert_eq!(cli(&args).code, 4);
    args.push("--force");
    assert_eq!(cli(&args).code, 0);

    // Corrupt (3).
    let mut bytes = fs::read(&snap).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x40;
    let bad = root.join("bad.rksnap");
    fs::write(&bad, &bytes).unwrap();
    let o = cli(&["ctl", "snapshot", "verify", s(&bad), "-o", "json"]);
    assert_eq!(o.code, 3);
    assert!(
        o.stdout.contains(r#""kind":"corrupt","exit_code":3"#),
        "{}",
        o.stdout
    );
    let o = cli(&["ctl", "snapshot", "verify", s(&bad)]);
    assert!(o.stderr.contains("hint:"));

    // Unsupported (5): a future format version with a valid header CRC.
    let mut future = fs::read(&snap).unwrap();
    future[8..10].copy_from_slice(&9u16.to_le_bytes());
    let n = 16 + u32::from_le_bytes(future[12..16].try_into().unwrap()) as usize;
    let crc = rk_wal::crc32c(&future[..n]);
    future[n..n + 4].copy_from_slice(&crc.to_le_bytes());
    let fut = root.join("future.rksnap");
    fs::write(&fut, future).unwrap();
    assert_eq!(cli(&["ctl", "snapshot", "status", s(&fut)]).code, 5);

    // I/O (1): missing file.
    assert_eq!(
        cli(&["ctl", "snapshot", "verify", s(&root.join("nope"))]).code,
        1
    );

    // Usage (2).
    for bad in [
        &["ctl", "snapshot"][..],
        &["ctl", "snapshot", "frobnicate", "f"],
        &["ctl", "snapshot", "verify"],
        &["ctl", "snapshot", "verify", "a", "b"],
        &["ctl", "snapshot", "verify", "f", "--bogus"],
        &["ctl", "snapshot", "verify", "f", "-o", "yaml"],
        &["ctl", "snapshot", "save", "f"],
        &["ctl", "snapshot", "restore", "f"],
        &[
            "ctl",
            "snapshot",
            "restore",
            "f",
            "--data-dir",
            "a",
            "--data-dir-root",
            "b",
        ],
        &[
            "ctl",
            "snapshot",
            "restore",
            "f",
            "--data-dir",
            "a",
            "--initial-cluster",
            "../x=u",
        ],
        &["nope"],
    ] {
        assert_eq!(cli(bad).code, 2, "{bad:?}");
    }
    assert_eq!(cli(&["--help"]).code, 0);
    assert_eq!(cli(&["ctl", "snapshot", "--help"]).code, 0);
}

#[test]
fn the_real_binary_reports_exit_codes() {
    let root = test_dir("bin");
    let (src, _) = source(&root);
    let snap = root.join("b.rksnap");
    let bin = env!("CARGO_BIN_EXE_rustkube");
    let mut args = vec!["ctl", "snapshot", "save", s(&snap), "--data-dir", s(&src)];
    args.extend(SAVE_FLAGS);
    let st = Command::new(bin).args(&args).output().unwrap();
    assert_eq!(st.status.code(), Some(0), "{st:?}");
    let st = Command::new(bin)
        .args(["ctl", "snapshot", "verify", s(&snap), "-o", "json"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&st.stdout).contains(r#""verified":true"#));
    fs::write(root.join("junk"), b"definitely not a snapshot").unwrap();
    let st = Command::new(bin)
        .args(["ctl", "snapshot", "verify", s(&root.join("junk"))])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(3));
    let st = Command::new(bin).arg("--help").output().unwrap();
    assert_eq!(st.status.code(), Some(0));
}
