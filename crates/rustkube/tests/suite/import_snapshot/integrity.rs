//! RC16FA-03/04: every incomplete, ambiguous or corrupt source is refused with nothing
//! written and the source media untouched.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};

mod first_boot;

use super::{
    PS, etcd_snapshot, history, import, kine_rows, s, sqlite_db, test_dir, wal_cksum, write_fixture,
};

/// Imports `args` and asserts a refusal (`code`) that wrote nothing and left the
/// source files byte-identical.
fn assert_refused(root: &Path, name: &str, src: &[&Path], args: &[&str], code: u8) -> Value {
    let before: Vec<Vec<u8>> = src.iter().map(|p| fs::read(p).unwrap()).collect();
    let dd = root.join(format!("dd-{name}"));
    let mut a = vec![s(src[0]), "--data-dir", s(&dd)];
    a.extend_from_slice(args);
    let (got, v, err) = import(&a);
    assert_eq!(got, code, "{name}: {v} {err}");
    assert!(!dd.exists(), "{name}: nothing written");
    let after: Vec<Vec<u8>> = src.iter().map(|p| fs::read(p).unwrap()).collect();
    assert!(before == after, "{name}: source media untouched");
    v
}

/// The salts of the fixture WALs' current generation.
const SALTS: (u32, u32) = (0x1234_5678, 0x9abc_def0);

/// A WAL frame: `(pgno, page, commit size)`.
type WalFrame = (u32, Vec<u8>, u32);

/// The frames of one transaction from `from` to `to`, the last one its commit.
fn txn(from: &[u8], to: &[u8]) -> Vec<WalFrame> {
    let pages = to.len() / PS;
    let mut frames: Vec<WalFrame> = (0..pages)
        .filter(|&i| from.get(i * PS..(i + 1) * PS) != Some(&to[i * PS..(i + 1) * PS]))
        .map(|i| ((i + 1) as u32, to[i * PS..(i + 1) * PS].to_vec(), 0))
        .collect();
    assert!(!frames.is_empty());
    frames.last_mut().unwrap().2 = pages as u32;
    frames
}

/// Appends `frames` with `salts`, continuing the running checksum `sum`; returns the
/// frame offsets.
fn push_frames(
    w: &mut Vec<u8>,
    salts: (u32, u32),
    sum: &mut (u32, u32),
    frames: Vec<WalFrame>,
) -> Vec<usize> {
    let mut offs = Vec::new();
    for (pgno, data, commit) in frames {
        offs.push(w.len());
        let mut fh = Vec::new();
        fh.extend_from_slice(&pgno.to_be_bytes());
        fh.extend_from_slice(&commit.to_be_bytes());
        fh.extend_from_slice(&salts.0.to_be_bytes());
        fh.extend_from_slice(&salts.1.to_be_bytes());
        *sum = wal_cksum(&data, wal_cksum(&fh[..8], *sum));
        fh.extend_from_slice(&sum.0.to_be_bytes());
        fh.extend_from_slice(&sum.1.to_be_bytes());
        w.extend_from_slice(&fh);
        w.extend_from_slice(&data);
    }
    offs
}

/// A WAL header for [`SALTS`] (checkpoint sequence 1: it has restarted once) followed
/// by `frames`; returns the bytes, the running checksum after the last frame and the
/// frame offsets.
fn wal_frames(frames: Vec<WalFrame>) -> (Vec<u8>, (u32, u32), Vec<usize>) {
    wal_frames_seq(1, frames)
}

/// [`wal_frames`] with the header's checkpoint sequence `seq`.
fn wal_frames_seq(seq: u32, frames: Vec<WalFrame>) -> (Vec<u8>, (u32, u32), Vec<usize>) {
    let mut w = Vec::new();
    w.extend_from_slice(&0x377f_0682u32.to_be_bytes());
    w.extend_from_slice(&3_007_000u32.to_be_bytes());
    w.extend_from_slice(&(PS as u32).to_be_bytes());
    w.extend_from_slice(&seq.to_be_bytes());
    w.extend_from_slice(&SALTS.0.to_be_bytes());
    w.extend_from_slice(&SALTS.1.to_be_bytes());
    let mut sum = wal_cksum(&w[..24], (0, 0));
    w.extend_from_slice(&sum.0.to_be_bytes());
    w.extend_from_slice(&sum.1.to_be_bytes());
    let offs = push_frames(&mut w, SALTS, &mut sum, frames);
    (w, sum, offs)
}

/// A WAL with one committed transaction per `(from, to)` step; returns the bytes and
/// the frame offsets.
fn wal_of(steps: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<usize>) {
    let (w, _, offs) = wal_frames(steps.iter().flat_map(|(f, t)| txn(f, t)).collect());
    (w, offs)
}

/// RC16FA-03: a non-empty sidecar with a bad header, or interior corruption with intact
/// later commits, is refused (exit 3) instead of silently importing an older state; a
/// genuinely torn tail is what SQLite's own recovery discards and still imports the
/// last complete commit.
#[test]
fn kine_wal_damage_is_refused_and_a_torn_tail_is_not() {
    let root = test_dir("integrity-kine-wal");
    let h = history(false);
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let (code, e, _) = import(&[s(&etcd), "--data-dir", s(&root.join("e")), "--dry-run"]);
    assert_eq!(code, 0, "{e}");
    let want = e["checkpoint_sha256"].clone();

    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let mid = sqlite_db(&rows[..rows.len() - 1]);
    let full = sqlite_db(&rows);
    assert_eq!((base.len(), mid.len()), (full.len(), full.len()));
    let (wal, offs) = wal_of(&[(&base, &mid), (&mid, &full)]);
    assert!(offs.len() >= 2, "two transactions: {offs:?}");

    let case = |name: &str, wal_bytes: &[u8]| {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let db = write_fixture(&dir, "state.db", &base);
        let w = write_fixture(&dir, "state.db-wal", wal_bytes);
        (db, w)
    };

    // The intact pair is the etcd keyspace.
    let (db, _) = case("intact", &wal);
    let (code, k, _) = import(&[s(&db), "--data-dir", s(&root.join("k")), "--dry-run"]);
    assert_eq!(code, 0, "{k}");
    assert_eq!(k["checkpoint_sha256"], want, "{k}");

    // 1. Bad header checksum on a non-empty sidecar.
    let mut bad_header = wal.clone();
    bad_header[24] ^= 0xff;
    let (db, w) = case("bad-header", &bad_header);
    let v = assert_refused(&root, "bad-header", &[&db, &w], &[], 3);
    assert_eq!(v["error"]["kind"], "corrupt", "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("header"),
        "{v}"
    );
    // ... a header for another page size, and a header-only fragment.
    let mut other_ps = wal.clone();
    other_ps[8..12].copy_from_slice(&(PS as u32 * 2).to_be_bytes());
    let (db, w) = case("bad-page-size", &other_ps);
    assert_refused(&root, "bad-page-size", &[&db, &w], &[], 3);
    let (db, w) = case("short-header", &wal[..20]);
    assert_refused(&root, "short-header", &[&db, &w], &[], 3);

    // 2. Interior checksum failure (first transaction) with a later intact commit.
    let mut interior = wal.clone();
    interior[offs[0] + 24 + 100] ^= 0x5a;
    let (db, w) = case("interior", &interior);
    let v = assert_refused(&root, "interior", &[&db, &w], &[], 3);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("interior corruption"),
        "{v}"
    );

    // 3. A torn tail: the last frame of the WAL half written. SQLite discards it; so
    //    does import (the newest commit never completed, so the previous commit is the
    //    database's state). A complete commit frame that fails its checksum is not
    //    a torn write that recovery may drop: it is refused (RC16FA-03-A).
    let last = *offs.last().unwrap();
    let (db, _) = case("torn-partial", &wal[..last + 24 + PS / 2]);
    let (code, t, _) = import(&[s(&db), "--data-dir", s(&root.join("t1"))]);
    assert_eq!(code, 0, "{t}");
    let mut bad_commit = wal.clone();
    bad_commit[last + 20] ^= 0x01;
    let (db, w) = case("damaged-commit", &bad_commit);
    let v = assert_refused(&root, "damaged-commit", &[&db, &w], &[], 3);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("commit frame"),
        "{v}"
    );
    // Only the second transaction is lost: the first (rows[..n-1]) is applied.
    let (db, _) = case("first-only", &wal[..last]);
    let (code, f, _) = import(&[s(&db), "--data-dir", s(&root.join("f")), "--dry-run"]);
    assert_eq!(code, 0, "{f}");
    assert_eq!(t["checkpoint_sha256"], f["checkpoint_sha256"], "{t} {f}");
    // A complete, valid trailing frame after the last commit is uncommitted: ignored.
    let mut tail = wal.clone();
    let mut fh = Vec::new();
    let prev = (
        u32::from_be_bytes(wal[last + 16..last + 20].try_into().unwrap()),
        u32::from_be_bytes(wal[last + 20..last + 24].try_into().unwrap()),
    );
    let data = vec![0xee; PS];
    fh.extend_from_slice(&1u32.to_be_bytes());
    fh.extend_from_slice(&0u32.to_be_bytes());
    fh.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    fh.extend_from_slice(&0x9abc_def0u32.to_be_bytes());
    let sum = wal_cksum(&data, wal_cksum(&fh[..8], prev));
    fh.extend_from_slice(&sum.0.to_be_bytes());
    fh.extend_from_slice(&sum.1.to_be_bytes());
    tail.extend_from_slice(&fh);
    tail.extend_from_slice(&data);
    let (db, _) = case("uncommitted", &tail);
    let (code, u, _) = import(&[s(&db), "--data-dir", s(&root.join("u")), "--dry-run"]);
    assert_eq!(code, 0, "{u}");
    assert_eq!(u["checkpoint_sha256"], want, "{u}");

    // An empty sidecar (SQLite truncated it after a checkpoint) adds nothing.
    let (db, _) = case("empty-wal", &[]);
    let (code, z, _) = import(&[s(&db), "--data-dir", s(&root.join("z")), "--dry-run"]);
    assert_eq!(code, 0, "{z}");
}

/// RC16FA-03-A: damage after the checksum chain breaks is refused unless SQLite's own
/// recovery would discard exactly that frame and nothing else explains it. A damaged
/// stored checksum on a non-commit frame must not hide the commit frame after it, a
/// damaged salt must not pass for a pre-restart leftover, while an unfinished
/// uncommitted frame and genuine leftovers of an older generation still import.
#[test]
fn kine_wal_ambiguous_tail_is_refused() {
    let root = test_dir("integrity-kine-wal-tail");
    let h = history(false);
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let (code, e, _) = import(&[s(&etcd), "--data-dir", s(&root.join("e")), "--dry-run"]);
    assert_eq!(code, 0, "{e}");
    let want = e["checkpoint_sha256"].clone();
    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let mid = sqlite_db(&rows[..rows.len() - 1]);
    let full = sqlite_db(&rows);
    let case = |name: &str, wal_bytes: &[u8]| {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let db = write_fixture(&dir, "state.db", &base);
        let w = write_fixture(&dir, "state.db-wal", wal_bytes);
        (db, w)
    };
    let dry = |name: &str, wal_bytes: &[u8]| {
        let (db, _) = case(name, wal_bytes);
        let (code, v, _) = import(&[
            s(&db),
            "--data-dir",
            s(&root.join(name).join("dd")),
            "--dry-run",
        ]);
        assert_eq!(code, 0, "{name}: {v}");
        v["checkpoint_sha256"].clone()
    };
    let first_only = dry("first-only", &wal_of(&[(&base, &mid)]).0);

    // The final transaction starts with a non-commit frame (page 1, rewritten as is).
    let mut frames = txn(&base, &mid);
    let first = frames.len();
    frames.push((1, full[..PS].to_vec(), 0));
    frames.extend(txn(&mid, &full));
    let (wal, sum, offs) = wal_frames(frames);
    assert_eq!(dry("two-frame-intact", &wal), want);

    // 1. The penultimate frame's stored checksum only: the intact commit after it
    //    still carries the current salts, so this is interior damage, not a torn tail.
    let mut pen = wal.clone();
    pen[offs[first] + 19] ^= 0x01;
    let (db, w) = case("penultimate-sum", &pen);
    let v = assert_refused(&root, "penultimate-sum", &[&db, &w], &[], 3);
    let msg = v["error"]["message"].as_str().unwrap().to_owned();
    assert!(msg.contains("interior corruption"), "{v}");

    // 1b. Only the final commit frame's commit-size word cleared: its page and stored
    //     checksum still imply a commit frame, so the last transaction must not vanish.
    let last = *offs.last().unwrap();
    let mut word = wal.clone();
    word[last + 4..last + 8].fill(0);
    let (db, w) = case("commit-word", &word);
    let v = assert_refused(&root, "commit-word", &[&db, &w], &[], 3);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("commit-size"),
        "{v}"
    );

    // 2. A damaged salt on the final commit frame (salt-2, salt-1, which the checksum
    //    does not cover, or salt-1 one higher) is not a leftover of an older generation.
    let up = (SALTS.0 + 1).to_be_bytes();
    for (name, at, bytes) in [
        ("salt2", 12, None),
        ("salt1", 8, None),
        ("salt1-up", 8, Some(up)),
    ] {
        let mut b = wal.clone();
        match bytes {
            Some(x) => {
                // ... with a failing checksum too, so the chain alone cannot tell.
                b[last + at..last + at + 4].copy_from_slice(&x);
                b[last + 24 + 3] ^= 0x40;
            }
            None => b[last + at] ^= 0x01,
        }
        let (db, w) = case(name, &b);
        let v = assert_refused(&root, name, &[&db, &w], &[], 3);
        assert!(
            v["error"]["message"].as_str().unwrap().contains("salts"),
            "{name}: {v}"
        );
    }

    // 3. An unfinished uncommitted frame after the last commit (complete, but its
    //    checksum fails, and nothing follows): discarded, as SQLite's recovery does.
    let mut tail = wal.clone();
    let mut s2 = sum;
    let at = push_frames(&mut tail, SALTS, &mut s2, vec![(1, vec![0xee; PS], 0)])[0];
    tail[at + 24 + 7] ^= 0x10;
    assert_eq!(dry("unfinished-uncommitted", &tail), want);

    // 4. Frames of an older generation (salt-1 one lower, as a WAL restart leaves
    //    them, with their own chain) after the first commit: not part of this log.
    let (mut old, _, _) = wal_frames(txn(&base, &mid));
    let mut stale = (7, 11);
    push_frames(
        &mut old,
        (SALTS.0 - 1, 0x0bad_cafe),
        &mut stale,
        txn(&mid, &full),
    );
    assert_eq!(dry("recycled", &old), first_only);
    // ... but a header that never restarted (checkpoint sequence 0) draws random salts,
    // so other-salt frames after it prove no earlier generation: refused.
    let (mut fresh, _, _) = wal_frames_seq(0, txn(&base, &mid));
    let mut stale = (7, 11);
    push_frames(
        &mut fresh,
        (SALTS.0 - 1, 0x0bad_cafe),
        &mut stale,
        txn(&mid, &full),
    );
    let (db, w) = case("recycled-fresh-header", &fresh);
    assert_refused(&root, "recycled-fresh-header", &[&db, &w], &[], 3);
}

/// RC16FA-04-A: pagination metadata of the wrong type or range (typed and nested
/// Lists) is refused, not read as a complete collection, even with --skip-rejects.
#[test]
fn malformed_pagination_is_refused() {
    let root = test_dir("integrity-bundle-meta");
    let args = ["--format", "bundle", "--skip-rejects"];
    let typed = |meta: Value| {
        let o = json!({"apiVersion": "v1", "kind": "ConfigMapList", "metadata": meta,
            "items": [cm_doc("11", "v")]});
        list(vec![ns_doc(), o], json!({}))
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("typed-continue-array", typed(json!({"continue": ["x"]}))),
        ("typed-continue-object", typed(json!({"continue": {}}))),
        (
            "nested-remaining-string",
            typed(json!({"remainingItemCount": "7"})),
        ),
        (
            "remaining-negative",
            list(vec![ns_doc()], json!({"remainingItemCount": -1})),
        ),
        (
            "remaining-fraction",
            list(vec![ns_doc()], json!({"remainingItemCount": 0.5})),
        ),
        (
            "remaining-bool",
            list(vec![ns_doc()], json!({"remainingItemCount": false})),
        ),
        (
            "meta-string",
            list(vec![ns_doc(), secret_doc()], json!("x")),
        ),
        ("meta-array", typed(json!([]))),
    ];
    for (name, bytes) in cases {
        let p = write_fixture(&root, &format!("{name}.json"), &bytes);
        let v = assert_refused(&root, name, &[&p], &args, 3);
        assert_eq!(v["error"]["kind"], "corrupt", "{name}: {v}");
    }
    // Supported empty values of a completed page still import.
    let done = json!({"continue": "", "remainingItemCount": 0, "selfLink": null});
    for (name, meta) in [("done", done), ("nulls", json!({"continue": null}))] {
        let p = write_fixture(&root, &format!("{name}.json"), &typed(meta));
        let dd = root.join(name);
        let (code, v, err) = import(&[s(&p), "--data-dir", s(&dd), "--dry-run", args[0], args[1]]);
        assert_eq!(code, 0, "{name}: {v} {err}");
    }
}

/// RC16FA-04-A: raw JSON that a map cannot represent — a duplicate key (in list
/// metadata or in an object) — and a List envelope whose `items` is null, missing or
/// not an array are judged on the envelope's own metadata, before any item: refused
/// as incomplete even with --skip-rejects, next to a valid document. A complete List
/// with `items: null` is an empty page.
#[test]
fn duplicate_keys_and_malformed_list_envelopes_are_refused() {
    let root = test_dir("integrity-bundle-raw");
    let args = ["--format", "bundle", "--skip-rejects"];
    let ns = serde_json::to_string(&ns_doc()).unwrap();
    let cm = serde_json::to_string(&cm_doc("11", "v")).unwrap();
    let env = |meta: &str, items: &str| {
        format!(r#"{ns} {{"apiVersion":"v1","kind":"List","metadata":{meta}{items}}}"#)
    };
    let cases: Vec<(&str, String)> = vec![
        (
            "dup-continue",
            env(
                r#"{"continue":"next","continue":""}"#,
                &format!(r#","items":[{cm}]"#),
            ),
        ),
        (
            "dup-remaining",
            env(
                r#"{"remainingItemCount":3,"remainingItemCount":0}"#,
                &format!(r#","items":[{cm}]"#),
            ),
        ),
        (
            "dup-metadata",
            env(
                r#"{"continue":"next"},"metadata":{}"#,
                &format!(r#","items":[{cm}]"#),
            ),
        ),
        (
            "dup-item-rv",
            env(
                "{}",
                &format!(
                    r#","items":[{}]"#,
                    cm.replacen(
                        r#""resourceVersion":"11""#,
                        r#""resourceVersion":"99","resourceVersion":"11""#,
                        1
                    )
                ),
            ),
        ),
        (
            "null-items-continue",
            env(r#"{"continue":"next"}"#, r#","items":null"#),
        ),
        ("missing-items-continue", env(r#"{"continue":"next"}"#, "")),
        ("missing-items", env("{}", "")),
        ("object-items", env("{}", r#","items":{"a":1}"#)),
        ("string-items", env("{}", r#","items":"x""#)),
    ];
    for (name, text) in &cases {
        let p = write_fixture(&root, &format!("{name}.json"), text.as_bytes());
        let v = assert_refused(&root, name, &[&p], &args, 3);
        assert_eq!(v["error"]["kind"], "corrupt", "{name}: {v}");
    }
    assert!(
        cases[3]
            .1
            .contains(r#""resourceVersion":"99","resourceVersion":"11""#)
    );
    // A complete List with `items: null` next to a valid document: an empty page.
    let p = write_fixture(
        &root,
        "null-items.json",
        env("{}", r#","items":null"#).as_bytes(),
    );
    let (code, v, err) = import(&[
        s(&p),
        "--data-dir",
        s(&root.join("ok")),
        "--dry-run",
        args[0],
        args[1],
    ]);
    assert_eq!(code, 0, "{v} {err}");
}

/// RC16FA-04-B: a collection revision that leaves no writable revisions, or no
/// revision for an unversioned object, is refused before anything is written.
#[test]
fn exhausted_revisions_are_refused() {
    let root = test_dir("integrity-bundle-revs");
    let args = ["--format", "bundle", "--skip-rejects"];
    // 9000000000000 + the 10^12 offset is past the store's revision space.
    let p = write_fixture(
        &root,
        "high.json",
        &list(
            vec![ns_doc(), secret_doc()],
            json!({"resourceVersion": "9000000000000"}),
        ),
    );
    let v = assert_refused(&root, "high", &[&p], &args, 4);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("revisions"),
        "{v}"
    );
    // One revision too many for the headroom kept above the head.
    let p = write_fixture(
        &root,
        "edge.json",
        &list(
            vec![ns_doc(), secret_doc()],
            json!({"resourceVersion": "8000000000000"}),
        ),
    );
    assert_refused(&root, "edge", &[&p], &args, 4);
    // u64::MAX with an object that needs a synthetic revision after it.
    let mut unversioned = cm_doc("11", "v");
    unversioned["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    let p = write_fixture(
        &root,
        "exhausted.json",
        &list(
            vec![ns_doc(), unversioned],
            json!({"resourceVersion": u64::MAX.to_string()}),
        ),
    );
    let v = assert_refused(&root, "exhausted", &[&p], &args, 3);
    assert!(
        v["error"]["message"].as_str().unwrap().contains("revision"),
        "{v}"
    );
}

/// RC16FA-03 (etcd): a damaged SHA-256 trailer is refused through the binary, with
/// nothing written and the snapshot untouched.
#[test]
fn damaged_etcd_trailer_is_refused() {
    let root = test_dir("integrity-etcd-trailer");
    let mut snap = etcd_snapshot(&history(false));
    let n = snap.len();
    snap[n - 1] ^= 0x80;
    let p = write_fixture(&root, "etcd.db", &snap);
    let v = assert_refused(&root, "trailer", &[&p], &[], 3);
    assert!(
        v["error"]["message"].as_str().unwrap().contains("trailer"),
        "{v}"
    );
}

fn ns_doc() -> Value {
    json!({"apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": "demo", "uid": "d0000000-0000-4000-8000-000000000001",
            "resourceVersion": "10", "creationTimestamp": "2026-01-02T03:04:05Z"},
        "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}})
}

fn cm_doc(rv: &str, data: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "c1", "namespace": "demo", "uid": "d0000000-0000-4000-8000-000000000002",
            "resourceVersion": rv, "creationTimestamp": "2026-01-02T03:04:05Z"},
        "data": {"k": data}})
}

fn secret_doc() -> Value {
    json!({"apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "s1", "namespace": "demo", "uid": "d0000000-0000-4000-8000-000000000003",
            "resourceVersion": "12", "creationTimestamp": "2026-01-02T03:04:05Z"},
        "type": "Opaque", "data": {"pw": "c2VudGluZWw="}})
}

fn list(items: Vec<Value>, meta: Value) -> Vec<u8> {
    let mut o = serde_json::Map::new();
    o.insert("apiVersion".to_owned(), json!("v1"));
    o.insert("kind".to_owned(), json!("List"));
    o.insert("metadata".to_owned(), meta);
    o.insert("items".to_owned(), Value::Array(items));
    serde_json::to_vec(&Value::Object(o)).unwrap()
}

/// RC16FA-04: an unfinished List page, a stream without any document or object and a
/// malformed resourceVersion are refused; a complete List carries its collection
/// revision into the head.
#[test]
fn partial_or_malformed_bundles_are_refused() {
    let root = test_dir("integrity-bundle");
    let bundle = ["--format", "bundle"];
    let items = || vec![ns_doc(), cm_doc("11", "v"), secret_doc()];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "continue",
            list(
                items(),
                json!({"resourceVersion": "20", "continue": "eyJ2IjoibWV0YS5rOHMuaW8vdjEifQ"}),
            ),
        ),
        (
            "remaining",
            list(
                items(),
                json!({"resourceVersion": "20", "remainingItemCount": 7}),
            ),
        ),
        ("zero-docs", Vec::new()),
        ("whitespace", b"  \n\t ".to_vec()),
        (
            "empty-list",
            list(Vec::new(), json!({"resourceVersion": "20"})),
        ),
        (
            "rv-alpha",
            list(vec![ns_doc(), cm_doc("12a", "v")], json!({})),
        ),
        ("rv-zero", list(vec![ns_doc(), cm_doc("0", "v")], json!({}))),
        (
            "rv-signed",
            list(vec![ns_doc(), cm_doc("+11", "v")], json!({})),
        ),
        (
            "rv-negative",
            list(vec![ns_doc(), cm_doc("-11", "v")], json!({})),
        ),
        ("list-rv", list(items(), json!({"resourceVersion": "x"}))),
        (
            "item-above-list",
            list(items(), json!({"resourceVersion": "11"})),
        ),
    ];
    for (name, bytes) in cases {
        let p = write_fixture(&root, &format!("{name}.json"), &bytes);
        let v = assert_refused(&root, name, &[&p], &bundle, 3);
        assert_eq!(v["error"]["kind"], "corrupt", "{name}: {v}");
    }
    // A non-string resourceVersion too.
    let mut cm = cm_doc("11", "v");
    cm["metadata"]["resourceVersion"] = json!(11);
    let p = write_fixture(
        &root,
        "rv-number.json",
        &list(vec![ns_doc(), cm], json!({})),
    );
    assert_refused(&root, "rv-number", &[&p], &bundle, 3);

    // The complete List: its collection revision (above every item) is the head.
    let p = write_fixture(
        &root,
        "ok.json",
        &list(items(), json!({"resourceVersion": "20"})),
    );
    let (code, v, err) = import(&[
        s(&p),
        "--data-dir",
        s(&root.join("ok")),
        "--format",
        "bundle",
    ]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["source_head_rev"], 20, "{v}");
}

/// RC16FA-03-B: a healthy SQLite rollback tail — a committed WAL followed by two
/// leftover spill frames of a rolled-back transaction (the header's salts, stale
/// checksums, commit size 0) — is no dead end: like any WAL holding frames it is
/// refused (exit 4) with the checkpoint-a-copy hint, nothing written and the source
/// untouched.
#[test]
fn rc16fa_03_b_a_rollback_tail_gets_the_checkpoint_hint() {
    let root = super::test_dir("integrity-kine-rollback-tail");
    let rows = super::kine_rows(&super::history(false));
    let base = super::sqlite_db(&rows[..rows.len() - 2]);
    let full = super::sqlite_db(&rows);
    let mut wal = super::sqlite_wal(&base, &full);
    let salts = wal[16..24].to_vec();
    for pgno in [2_u32, 3] {
        wal.extend_from_slice(&pgno.to_be_bytes());
        wal.extend_from_slice(&0_u32.to_be_bytes());
        wal.extend_from_slice(&salts);
        wal.extend_from_slice(&[0xa5; 8]);
        wal.extend_from_slice(&full[..super::PS]);
    }
    let db = super::write_fixture(&root, "state.db", &base);
    let side = super::write_fixture(&root, "state.db-wal", &wal);
    let read = || (fs::read(&db).unwrap(), fs::read(&side).unwrap());
    let before = read();
    let dd = root.join("dd");
    let (code, v, err) = super::import(&[super::s(&db), "--data-dir", super::s(&dd)]);
    let msg = v["error"]["message"].as_str().unwrap_or_default();
    let hint = msg.contains("PRAGMA wal_checkpoint(TRUNCATE)");
    assert!(
        code == 4 && v["error"]["kind"] == "refused" && hint && !dd.exists() && read() == before,
        "a rollback tail is refused with the checkpoint hint: {code} {v} {err}"
    );
}
