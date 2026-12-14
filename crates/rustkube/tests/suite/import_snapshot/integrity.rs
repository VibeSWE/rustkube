//! RC16FA-03/04: every incomplete, ambiguous or corrupt source is refused with nothing
//! written and the source media untouched.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};

mod first_boot;
// Verification only (migrate-integrity-proof workflow, never lands).
mod proof;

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

/// A WAL with one committed transaction per `(from, to)` step, each followed by
/// nothing else; frames are `(pgno, page, commit)`.
fn wal_of(steps: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<usize>) {
    let mut w = Vec::new();
    w.extend_from_slice(&0x377f_0682u32.to_be_bytes());
    w.extend_from_slice(&3_007_000u32.to_be_bytes());
    w.extend_from_slice(&(PS as u32).to_be_bytes());
    w.extend_from_slice(&0u32.to_be_bytes());
    w.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    w.extend_from_slice(&0x9abc_def0u32.to_be_bytes());
    let mut sum = wal_cksum(&w[..24], (0, 0));
    w.extend_from_slice(&sum.0.to_be_bytes());
    w.extend_from_slice(&sum.1.to_be_bytes());
    let mut frame_offsets = Vec::new();
    for (from, to) in steps {
        let pages = to.len() / PS;
        let mut frames: Vec<(u32, Vec<u8>, u32)> = (0..pages)
            .filter(|&i| from.get(i * PS..(i + 1) * PS) != Some(&to[i * PS..(i + 1) * PS]))
            .map(|i| ((i + 1) as u32, to[i * PS..(i + 1) * PS].to_vec(), 0))
            .collect();
        assert!(!frames.is_empty());
        frames.last_mut().unwrap().2 = pages as u32;
        for (pgno, data, commit) in frames {
            frame_offsets.push(w.len());
            let mut fh = Vec::new();
            fh.extend_from_slice(&pgno.to_be_bytes());
            fh.extend_from_slice(&commit.to_be_bytes());
            fh.extend_from_slice(&0x1234_5678u32.to_be_bytes());
            fh.extend_from_slice(&0x9abc_def0u32.to_be_bytes());
            sum = wal_cksum(&data, wal_cksum(&fh[..8], sum));
            fh.extend_from_slice(&sum.0.to_be_bytes());
            fh.extend_from_slice(&sum.1.to_be_bytes());
            w.extend_from_slice(&fh);
            w.extend_from_slice(&data);
        }
    }
    (w, frame_offsets)
}

/// RC16FA-03: a non-empty sidecar with a bad header, or interior corruption with intact
/// later commits, is refused (exit 3) instead of silently importing an older state; a
/// genuinely torn tail is what SQLite's own recovery discards and still imports the
/// committed state, identical to the etcd source.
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

    // 3. A torn, uncommitted tail: the last frame of the WAL half written, or with a
    //    damaged checksum. SQLite discards it; so does import (the newest commit was
    //    never complete, so the previous commit is the database's state).
    let last = *offs.last().unwrap();
    let (db, _) = case("torn-partial", &wal[..last + 24 + PS / 2]);
    let (code, t, _) = import(&[s(&db), "--data-dir", s(&root.join("t1"))]);
    assert_eq!(code, 0, "{t}");
    let mut torn_sum = wal.clone();
    torn_sum[last + 20] ^= 0x01;
    let (db, _) = case("torn-sum", &torn_sum);
    let (code, t2, _) = import(&[s(&db), "--data-dir", s(&root.join("t2")), "--dry-run"]);
    assert_eq!(code, 0, "{t2}");
    assert_eq!(t["checkpoint_sha256"], t2["checkpoint_sha256"]);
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
