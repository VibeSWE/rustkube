//! `rustkube` suite (one test binary): `ctl snapshot` exit codes, JSON output, and the
//! full save → verify → restore (1 and 3 voters) drill against real data dirs; plus the
//! two-node `rustkube agent` join e2e ([`agent_join`]); `migrate import-snapshot` from
//! synthetic etcd / kine / bundle sources ([`import_snapshot`]); `ctl pods|ps|logs|exec`
//! against a fake `rustkube-rt` socket ([`native_ctl`]); the HA cold save of stopped
//! voters at a rollback fence through the real binary ([`ha_save`]); `restore --ha-seed`
//! encryption prechecks and identical per-host seeds ([`ha_seed`]).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    unreachable_pub
)]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{PoisonError, RwLock, RwLockWriteGuard};

use rk_raft_store::{RaftConfig, RaftStore};
use rk_raft_store_snapshot::{
    CHECKPOINT_SUBDIR, ClusterManifest, ErrorKind, HA_SUBDIR, STORE_SUBDIR, SyncChoice, SyncMode,
    WAL_SUBDIR, open_data_dir, open_restored_single_voter,
};
use rk_store_api::{KvEntry, Revision, TxnOutcome, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig};

mod agent_join;
mod dual_stack_flags;
mod export_live;
mod export_snapshot;
mod f320_legacy_crd_roundtrip;
mod f333_format_roundtrip;
#[path = "../../../rk-raft-store-snapshot/tests/suite/ha_fixture.rs"]
mod ha_fixture;
mod ha_save;
mod ha_seed;
mod import_snapshot;
mod migrate_preflight;
mod native_ctl;
mod persisted_roundtrip;

fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rustkube-cli-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    d
}

fn wal() -> LinuxStoreConfig {
    LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 256 * 1024,
            slots: 4,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new("unused")
    }
}

fn open(dir: &Path) -> RaftStore {
    if !dir.exists() {
        fs::create_dir_all(dir).unwrap();
    }
    open_data_dir(dir, wal(), RaftConfig::default()).unwrap().0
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

#[derive(Debug)]
struct Out {
    code: u8,
    stdout: String,
    stderr: String,
}

/// F-329 (lock race): a child forked while an in-process command holds a lock keeps
/// a copy of that lock's fd until it execs (`O_CLOEXEC` closes it only at exec), so
/// an in-process import re-taking a lock it just released could find it busy. In-process
/// commands ([`cli`]) run under the read side of this gate and children are spawned
/// under the write side; `Command::spawn` returns only once the child has exec'd, so
/// no in-process command holds or takes a lock inside a fork window. The fake
/// runtime's spawns, which an in-process `ctl exec` waits on, take the write side
/// too; its `ctl` callers ([`cli_ungated`]) take no lock and hold no read side, so
/// they never wait on a writer that waits on them (F-329-A2-R8-7).
static FORK_GATE: RwLock<()> = RwLock::new(());

/// The write side of [`FORK_GATE`], for a spawn [`Gated`] cannot wrap.
fn fork_gate() -> RwLockWriteGuard<'static, ()> {
    FORK_GATE.write().unwrap_or_else(PoisonError::into_inner)
}

/// `Command::spawn`, `output` and `status`, each spawn behind [`FORK_GATE`].
trait Gated {
    fn gated_spawn(&mut self) -> io::Result<Child>;
    /// As `Command::output`: stdin null, stdout and stderr captured.
    fn gated_output(&mut self) -> io::Result<Output>;
    fn gated_status(&mut self) -> io::Result<ExitStatus>;
}

impl Gated for Command {
    fn gated_spawn(&mut self) -> io::Result<Child> {
        let _gate = fork_gate();
        self.spawn()
    }

    fn gated_output(&mut self) -> io::Result<Output> {
        self.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.gated_spawn()?.wait_with_output()
    }

    fn gated_status(&mut self) -> io::Result<ExitStatus> {
        self.gated_spawn()?.wait()
    }
}

fn cli(args: &[&str]) -> Out {
    let _gate = FORK_GATE.read().unwrap_or_else(PoisonError::into_inner);
    cli_ungated(args)
}

/// [`cli`] without the read side of [`FORK_GATE`]: only for in-process commands
/// that take no file lock (`ctl` against a runtime socket) and may wait on a gated
/// spawn, which a held read side would deadlock.
fn cli_ungated(args: &[&str]) -> Out {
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
    assert!(
        o.stdout.contains("start the single-voter store"),
        "{}",
        o.stdout
    );
    let (_, st, _) = open_restored_single_voter(&one, wal(), RaftConfig::default()).unwrap();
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
    assert!(
        o.stdout.contains(r#""startup":"ha-bootstrap-only""#)
            && o.stdout
                .contains(r#""startup_notice":"these are OFFLINE BOOTSTRAP DIRECTORIES"#),
        "{}",
        o.stdout
    );
    let mut ids = Vec::new();
    for n in ["a", "b", "c"] {
        let d = cluster.join(n);
        let m = ClusterManifest::load(&d).unwrap();
        assert_eq!(m.node_id, n);
        assert_eq!(m.voters.len(), 3);
        ids.push(m.cluster_id);
        // Offline HA bootstrap directories: the single-voter opener refuses them.
        let e = open_restored_single_voter(&d, wal(), RaftConfig::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
    }
    assert!(ids.iter().all(|i| *i == ids[0]));
    assert!(o.stdout.contains(&format!(r#""cluster_id":"{}""#, ids[0])));
    let ck = |n: &str| {
        fs::read(
            cluster
                .join(n)
                .join(CHECKPOINT_SUBDIR)
                .join("checkpoint-00000000000000000001.chk"),
        )
        .unwrap()
    };
    assert_eq!(ck("a"), ck("b"));
    assert_eq!(ck("a"), ck("c"));
    let c = rk_raft_store::decode_checkpoint(&ck("a")).unwrap();
    assert_eq!((c.meta.current_rev, c.entries), expected);
    // The text output states the boundary too.
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir",
        s(&root.join("solo-b")),
        "--name",
        "b",
        "--initial-cluster",
        "a=https://a:2380,b=https://b:2380,c=https://c:2380",
    ]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout.contains("OFFLINE BOOTSTRAP DIRECTORIES"),
        "{}",
        o.stdout
    );
    // Astra 6.2 R2 P2-15: accurate — ready for multi-voter HA startup, never a claim
    // that this build ships the multi-voter server.
    assert!(
        o.stdout.contains("ready for multi-voter HA Raft startup")
            && o.stdout.contains("does not include a multi-voter server"),
        "{}",
        o.stdout
    );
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
    let st = Command::new(bin).args(&args).gated_output().unwrap();
    assert_eq!(st.status.code(), Some(0), "{st:?}");
    let st = Command::new(bin)
        .args(["ctl", "snapshot", "verify", s(&snap), "-o", "json"])
        .gated_output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&st.stdout).contains(r#""verified":true"#));
    fs::write(root.join("junk"), b"definitely not a snapshot").unwrap();
    let st = Command::new(bin)
        .args(["ctl", "snapshot", "verify", s(&root.join("junk"))])
        .gated_output()
        .unwrap();
    assert_eq!(st.status.code(), Some(3));
    let st = Command::new(bin).arg("--help").gated_output().unwrap();
    assert_eq!(st.status.code(), Some(0));
}

#[test]
fn usage_errors_honor_json_and_never_swallow_options() {
    // A flag value that is really the next option is a usage error.
    let o = cli(&["ctl", "snapshot", "save", "f", "--data-dir", "--force"]);
    assert_eq!(o.code, 2);
    assert!(o.stderr.contains("needs a value"), "{}", o.stderr);
    assert!(o.stdout.is_empty());
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        "f",
        "--data-dir",
        "d",
        "--name",
        "--force",
    ]);
    assert_eq!(o.code, 2);
    // JSON callers get exactly one JSON object for every usage error, nothing on stderr.
    for args in [
        &[
            "ctl",
            "snapshot",
            "save",
            "f",
            "--data-dir",
            "--force",
            "-o",
            "json",
        ][..],
        &[
            "ctl", "snapshot", "verify", "f", "--bogus", "--output", "json",
        ],
        &["ctl", "snapshot", "verify", "--output=json"],
        &["ctl", "snapshot", "frobnicate", "f", "-o", "json"],
        &["ctl", "snapshot", "save", "f", "-o", "json"],
        &["ctl", "nope", "-o", "json"],
        &["nope", "-o=json"],
    ] {
        let o = cli(args);
        assert_eq!(o.code, 2, "{args:?}");
        assert!(o.stderr.is_empty(), "{args:?}: {}", o.stderr);
        assert!(
            o.stdout.starts_with(r#"{"ok":false,"#)
                && o.stdout
                    .contains(r#""error":{"kind":"usage","exit_code":2,"#)
                && o.stdout.ends_with("}\n")
                && o.stdout.lines().count() == 1,
            "{args:?}: {}",
            o.stdout
        );
    }
    // Astra 6.2 R2 P2-14: library-detected usage errors (bad --initial-cluster, bad
    // cluster ID) are `"kind":"usage"` with exit 2 too.
    for args in [
        &[
            "ctl",
            "snapshot",
            "restore",
            "f",
            "--data-dir",
            "d",
            "--initial-cluster",
            "no-equals-sign",
            "-o",
            "json",
        ][..],
        &[
            "ctl",
            "snapshot",
            "restore",
            "f",
            "--data-dir",
            "d",
            "--cluster-id",
            "bad id!",
            "--output=json",
        ],
    ] {
        let o = cli(args);
        assert_eq!(o.code, 2, "{args:?}");
        assert!(o.stderr.is_empty(), "{args:?}: {}", o.stderr);
        assert!(
            o.stdout
                .contains(r#""error":{"kind":"usage","exit_code":2,"#),
            "{args:?}: {}",
            o.stdout
        );
    }
    // A non-UTF-8 argument with `-o json`: still exactly one valid JSON object.
    {
        use std::os::unix::ffi::OsStringExt;
        let argv: Vec<OsString> = vec![
            "rustkube".into(),
            "ctl".into(),
            "snapshot".into(),
            "verify".into(),
            OsString::from_vec(b"bad-\xff-name.rksnap".to_vec()),
            "-o".into(),
            "json".into(),
        ];
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(rustkube::run(&argv, &mut out, &mut err), 2);
        let out = String::from_utf8(out).unwrap();
        assert!(err.is_empty());
        assert!(
            out.starts_with(r#"{"ok":false,"#)
                && out.contains(r#""error":{"kind":"usage","exit_code":2,"#)
                && out.contains("not valid UTF-8")
                && out.lines().count() == 1,
            "{out}"
        );
        // Without JSON: text on stderr, nothing on stdout.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(rustkube::run(&argv[..5], &mut out, &mut err), 2);
        assert!(out.is_empty());
        assert!(String::from_utf8_lossy(&err).contains("not valid UTF-8"));
    }
    // `--flag=-value` passes a dash-leading value deliberately.
    let o = cli(&["ctl", "snapshot", "verify", "f", "--output=-x"]);
    assert_eq!(o.code, 2);
    assert!(
        o.stderr.contains("unknown output format `-x`"),
        "{}",
        o.stderr
    );
}

#[test]
fn save_identity_flags_merge_with_the_data_dir_manifest() {
    let root = test_dir("identity");
    let (src, _) = source(&root);
    let seed = root.join("seed.rksnap");
    let mut args = vec!["ctl", "snapshot", "save", s(&seed), "--data-dir", s(&src)];
    args.extend(SAVE_FLAGS);
    assert_eq!(cli(&args).code, 0);
    // A "prod" cluster member restored from it, then run once (creates its WAL).
    let prod = root.join("prod");
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&seed),
        "--data-dir",
        s(&prod),
        "--name",
        "n0",
        "--initial-cluster",
        "n0=https://10.0.0.9:2380",
        "--cluster-id",
        "prod",
    ]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    open(&prod).shutdown();
    // Only --node-id given: the manifest's cluster_id and voters are kept.
    let snap = root.join("prod.rksnap");
    let mut args = vec![
        "ctl",
        "snapshot",
        "save",
        s(&snap),
        "--data-dir",
        s(&prod),
        "--node-id",
        "n1",
        "-o",
        "json",
    ];
    args.extend(SAVE_FLAGS);
    let o = cli(&args);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(
        o.stdout.contains(
            r#""source_identity":{"cluster_id":"prod","node_id":"n1","voters":["n0=https://10.0.0.9:2380"]}"#
        ),
        "{}",
        o.stdout
    );
    // So restoring it under the source's own cluster ID is refused (split brain).
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir",
        s(&root.join("again")),
        "--name",
        "n0",
        "--initial-cluster",
        "n0=https://10.0.0.9:2380",
        "--cluster-id",
        "prod",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 4, "{}", o.stdout);
    assert!(!root.join("again").exists());
}

/// Astra 6.2 R4 P1-3: a restored voter whose first startup stopped right after
/// allocating its WAL ring (zero committed entries) and whose bootstrap checkpoint then
/// became unreadable (corrupt; or `chmod 000`) must never be cold-saved as a
/// checksummed **empty** archive carrying the restored cluster's identity: `save
/// --data-dir` runs the restored-manifest checks and fails closed, writing no archive.
/// With the checkpoint intact, the same voter saves every restored key.
#[test]
fn cold_save_of_a_restored_voter_with_an_unreadable_checkpoint_writes_nothing() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use rk_wal::BlockStore as _;
    let root = test_dir("restored-cold-save");
    let (src, expected) = source(&root);
    let snap = root.join("backup.rksnap");
    let mut args = vec!["ctl", "snapshot", "save", s(&snap), "--data-dir", s(&src)];
    args.extend(SAVE_FLAGS);
    assert_eq!(cli(&args).code, 0);
    let d = root.join("restored");
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&snap),
        "--data-dir",
        s(&d),
        "--name",
        "n1",
        "--initial-cluster",
        "n1=https://10.0.0.1:2380",
    ]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    // The interrupted first startup: the WAL ring is allocated, nothing committed.
    {
        let mut w = rk_wal::LinuxDirectStore::open(LinuxStoreConfig {
            dir: d.join(WAL_SUBDIR),
            ..wal()
        })
        .unwrap();
        w.prepare_for_writes().unwrap();
    }
    assert_eq!(fs::read_dir(d.join(WAL_SUBDIR)).unwrap().count(), 4);
    let ck = d
        .join(CHECKPOINT_SUBDIR)
        .join("checkpoint-00000000000000000001.chk");
    let good = fs::read(&ck).unwrap();
    let save = |out: &Path| {
        let mut args = vec!["ctl", "snapshot", "save", s(out), "--data-dir", s(&d)];
        args.extend(SAVE_FLAGS);
        cli(&args)
    };
    // 1. Corrupt bootstrap checkpoint: refused as corrupt, no archive.
    let mut bad = good.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x40;
    fs::write(&ck, &bad).unwrap();
    let out = root.join("corrupt.rksnap");
    let o = save(&out);
    assert_eq!(o.code, 3, "{}{}", o.stdout, o.stderr);
    assert!(
        !out.exists(),
        "no archive for a restored voter that lost its state"
    );
    assert_eq!(fs::read(&ck).unwrap(), bad, "checkpoint left as it was");
    // 2. Unreadable (`chmod 000`) bootstrap checkpoint: fails, no archive (not as root).
    fs::write(&ck, &good).unwrap();
    let root_user = fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if !root_user {
        fs::set_permissions(&ck, fs::Permissions::from_mode(0o000)).unwrap();
        let out = root.join("unreadable.rksnap");
        let o = save(&out);
        fs::set_permissions(&ck, fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(o.code, 0, "{}{}", o.stdout, o.stderr);
        assert!(!out.exists());
        assert_eq!(fs::read(&ck).unwrap(), good, "checkpoint untouched");
    }
    let manifest = d.join("rk-cluster.manifest");
    let m = ClusterManifest::load(&d).unwrap();
    let text = fs::read_to_string(&manifest).unwrap();
    // 3. Intact: every restored key at the restored head (the manifest is untouched).
    let out = root.join("ok.rksnap");
    let o = save(&out);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    let (st, _) = {
        let restored = root.join("again");
        let o = cli(&[
            "ctl",
            "snapshot",
            "restore",
            s(&out),
            "--data-dir",
            s(&restored),
            "--name",
            "n1",
            "--initial-cluster",
            "n1=https://10.0.0.1:2380",
        ]);
        assert_eq!(o.code, 0, "{}", o.stderr);
        let (_, st, rep) =
            open_restored_single_voter(&restored, wal(), RaftConfig::default()).unwrap();
        (st, rep)
    };
    assert_eq!(dump(&st), expected);
    st.shutdown();
    assert_eq!(ClusterManifest::load(&d).unwrap(), m);
    assert_eq!(fs::read_to_string(&manifest).unwrap(), text);
}

/// F-031 real-binary round trip + negative layout checks:
/// 1. Start `SingleNodeServer` on a temp data dir (`<dir>/store/{wal,checkpoints}`),
///    write a ConfigMap and Secret over real mTLS, verify cold save is refused while
///    running, fence (stop) the server, run the real `rustkube` binary (`ctl snapshot
///    save`, `verify`, `restore`) into a fresh dir, boot `SingleNodeServer` directly on
///    the restored dir, and read both objects back with identical UIDs and values.
/// 2. Negative CLI checks against the real `rustkube` binary: no store layout,
///    ambiguous `store/`+`ha/`, ambiguous `store/`+shim `rk-wal/`,
///    symlinked `store/` (`O_NOFOLLOW`), and HA cold save all exit 4 with a clear error
///    and write nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_single_snapshot_save_restore_roundtrip_and_negative_layouts() {
    use rk_client_api::{
        CollectionRef, ContentFormat, CreateOptions, EncodedBody, GroupVersionResource,
        NamespaceScope, RequestContext, RkClient,
    };
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::{ServerConfig, SingleNodeServer};
    use serde_json::Value;

    let bin = env!("CARGO_BIN_EXE_rustkube");
    let root = test_dir("f031-roundtrip");
    let src_dir = root.join("src-server");

    // 1. Start real single-node server and write objects over mTLS.
    let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&src_dir)))
        .await
        .expect("start source SingleNodeServer");
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let ctx = RequestContext::default();

    let cm_body = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"f031-cm","namespace":"default"},"data":{"k":"from-server-single"}}"#;
    let cm_created = admin
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("", "v1", "configmaps"),
                NamespaceScope::Namespaced("default".into()),
            ),
            EncodedBody::new(ContentFormat::Json, cm_body.to_vec()),
            &CreateOptions::default(),
        )
        .await
        .expect("create ConfigMap");
    let cm_val: Value = serde_json::from_slice(&cm_created.body.bytes).unwrap();
    let cm_uid = cm_val["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!cm_uid.is_empty());

    let sec_body = br#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"f031-sec","namespace":"default"},"type":"Opaque","data":{"pw":"c2VjcmV0LXYx"}}"#;
    let sec_created = admin
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("", "v1", "secrets"),
                NamespaceScope::Namespaced("default".into()),
            ),
            EncodedBody::new(ContentFormat::Json, sec_body.to_vec()),
            &CreateOptions::default(),
        )
        .await
        .expect("create Secret");
    let sec_val: Value = serde_json::from_slice(&sec_created.body.bytes).unwrap();
    let sec_uid = sec_val["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!sec_uid.is_empty());

    // Live safety check: cold save while server runs must be refused (exit 4), nothing written.
    let live_snap = root.join("while-running.rksnap");
    let live_out = Command::new(bin)
        .args([
            "ctl",
            "snapshot",
            "save",
            s(&live_snap),
            "--data-dir",
            s(&src_dir),
            "--wal-sync=buffered-fdatasync",
            "--unsafe-allow-volatile",
        ])
        .gated_output()
        .unwrap();
    assert_eq!(
        live_out.status.code(),
        Some(4),
        "cold save on running server should be refused: stdout={} stderr={}",
        String::from_utf8_lossy(&live_out.stdout),
        String::from_utf8_lossy(&live_out.stderr),
    );
    assert!(!live_snap.exists());

    // 2. Fence (stop) source server cleanly.
    server.shutdown().await.expect("shutdown source server");

    // 3. Real binary `ctl snapshot save` directly on `<src_dir>` (no stage-move!).
    let snap = root.join("fenced.rksnap");
    let save_out = Command::new(bin)
        .args([
            "ctl",
            "snapshot",
            "save",
            s(&snap),
            "--data-dir",
            s(&src_dir),
            "--wal-sync=buffered-fdatasync",
            "--unsafe-allow-volatile",
        ])
        .gated_output()
        .unwrap();
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "ctl snapshot save failed: stdout={} stderr={}",
        String::from_utf8_lossy(&save_out.stdout),
        String::from_utf8_lossy(&save_out.stderr),
    );

    let verify_out = Command::new(bin)
        .args(["ctl", "snapshot", "verify", s(&snap)])
        .gated_output()
        .unwrap();
    assert_eq!(verify_out.status.code(), Some(0));

    // 4. Real binary `ctl snapshot restore` into a fresh data dir.
    let restored_dir = root.join("restored-server");
    let restore_out = Command::new(bin)
        .args([
            "ctl",
            "snapshot",
            "restore",
            s(&snap),
            "--data-dir",
            s(&restored_dir),
            "--name",
            "n1",
            "--initial-cluster",
            "n1=https://127.0.0.1:2380",
        ])
        .gated_output()
        .unwrap();
    assert_eq!(
        restore_out.status.code(),
        Some(0),
        "ctl snapshot restore failed: stdout={} stderr={}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr),
    );
    assert!(restored_dir.join(WAL_SUBDIR).is_dir());
    assert!(restored_dir.join(CHECKPOINT_SUBDIR).is_dir());
    assert!(!restored_dir.join("rk-wal").exists());
    assert!(!restored_dir.join("rk-checkpoints").exists());

    // 5. Boot a fresh SingleNodeServer directly on `<restored_dir>` and read objects back.
    let restored_server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(
        &restored_dir,
    )))
    .await
    .expect("start restored SingleNodeServer");
    let admin2 = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(restored_server.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();

    let (_fmt, got_cm_bytes) = admin2
        .get_path(&ctx, "/api/v1/namespaces/default/configmaps/f031-cm")
        .await
        .expect("GET restored ConfigMap");
    let got_cm: Value = serde_json::from_slice(&got_cm_bytes).unwrap();
    assert_eq!(got_cm["metadata"]["uid"], cm_uid);
    assert_eq!(got_cm["data"]["k"], "from-server-single");

    let (_fmt, got_sec_bytes) = admin2
        .get_path(&ctx, "/api/v1/namespaces/default/secrets/f031-sec")
        .await
        .expect("GET restored Secret");
    let got_sec: Value = serde_json::from_slice(&got_sec_bytes).unwrap();
    assert_eq!(got_sec["metadata"]["uid"], sec_uid);
    assert_eq!(got_sec["data"]["pw"], "c2VjcmV0LXYx");

    // Restored server continues accepting new writes cleanly.
    let post_cm = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"f031-post","namespace":"default"},"data":{"after":"restore"}}"#;
    admin2
        .create(
            &ctx,
            &CollectionRef::new(
                GroupVersionResource::new("", "v1", "configmaps"),
                NamespaceScope::Namespaced("default".into()),
            ),
            EncodedBody::new(ContentFormat::Json, post_cm.to_vec()),
            &CreateOptions::default(),
        )
        .await
        .expect("create post-restore ConfigMap");
    restored_server
        .shutdown()
        .await
        .expect("shutdown restored server");

    // 6. Negative CLI tests: wrong/ambiguous/symlinked/HA-cold layouts refused (exit 4),
    //    nothing written.
    // No store layout at all (neither `store/`, `ha/` nor the shim's `rk-wal/`).
    let empty_dir = root.join("neg-empty");
    fs::create_dir_all(empty_dir.join("unrelated")).unwrap();

    let ambig_ha_dir = root.join("neg-ambig-ha");
    fs::create_dir_all(ambig_ha_dir.join(WAL_SUBDIR)).unwrap();
    fs::create_dir_all(ambig_ha_dir.join(CHECKPOINT_SUBDIR)).unwrap();
    fs::create_dir_all(ambig_ha_dir.join(HA_SUBDIR).join("wal")).unwrap();
    fs::create_dir_all(ambig_ha_dir.join(HA_SUBDIR).join("checkpoints")).unwrap();

    let ambig_legacy_dir = root.join("neg-ambig-legacy");
    fs::create_dir_all(ambig_legacy_dir.join(WAL_SUBDIR)).unwrap();
    fs::create_dir_all(ambig_legacy_dir.join(CHECKPOINT_SUBDIR)).unwrap();
    fs::create_dir_all(ambig_legacy_dir.join("rk-wal")).unwrap();

    let symlink_dir = root.join("neg-symlink");
    fs::create_dir_all(&symlink_dir).unwrap();
    std::os::unix::fs::symlink(src_dir.join(STORE_SUBDIR), symlink_dir.join(STORE_SUBDIR)).unwrap();

    let ha_only_dir = root.join("neg-ha-only");
    fs::create_dir_all(ha_only_dir.join(HA_SUBDIR).join("wal")).unwrap();
    fs::create_dir_all(ha_only_dir.join(HA_SUBDIR).join("checkpoints")).unwrap();

    let cases: [(&str, &Path, &str); 5] = [
        ("empty", &empty_dir, "not an rk-raft-store data dir"),
        ("ambig-ha", &ambig_ha_dir, "ambiguous"),
        ("ambig-legacy", &ambig_legacy_dir, "ambiguous"),
        ("symlink", &symlink_dir, "not a directory"),
        ("ha-cold", &ha_only_dir, "--from-checkpoint"),
    ];
    for (label, dir, needle) in cases {
        let out_file = root.join(format!("neg-{label}.rksnap"));
        let res = Command::new(bin)
            .args([
                "ctl",
                "snapshot",
                "save",
                s(&out_file),
                "--data-dir",
                s(dir),
                "--wal-sync=buffered-fdatasync",
                "--unsafe-allow-volatile",
            ])
            .gated_output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(
            res.status.code(),
            Some(4),
            "{label}: expected exit 4, got {:?}; stderr={stderr}",
            res.status.code()
        );
        assert!(
            stderr.contains(needle),
            "{label}: expected `{needle}` in stderr, got: {stderr}"
        );
        assert!(!out_file.exists(), "{label}: must write nothing on refusal");
    }
}

/// Runs `test`, an `#[ignore]`d test of this binary, alone in a fresh process
/// and requires it to pass. For tests that reopen a WAL right after closing
/// it: in this shared `cargo test` process another test's child, forked but
/// not yet exec'd, holds a copy of the fd table and with it the WAL directory
/// `flock` (`O_CLOEXEC` only closes it at exec), so the reopen would see the
/// WAL as locked. (`cargo nextest` already runs each test in its own process.)
fn in_own_process(test: &str) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--ignored", "--test-threads=1"])
        .gated_output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{test}: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}
