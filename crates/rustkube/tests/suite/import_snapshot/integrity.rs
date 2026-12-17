//! RC16FA-03/04: every incomplete, ambiguous or corrupt source is refused with nothing
//! written and the source media untouched.

#![allow(clippy::cast_possible_truncation)]
use std::fs;
use std::path::Path;

use serde_json::{Value, json};

mod api_service_keys;
mod bundle_kinds;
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

/// A WAL header (page size [`PS`], checkpoint sequence 1) with no frame.
fn wal_header() -> Vec<u8> {
    let mut w = Vec::new();
    for word in [
        0x377f_0682u32,
        3_007_000,
        PS as u32,
        1,
        0x1234_5678,
        0x9abc_def0,
    ] {
        w.extend_from_slice(&word.to_be_bytes());
    }
    let sum = wal_cksum(&w[..24], (0, 0));
    w.extend_from_slice(&sum.0.to_be_bytes());
    w.extend_from_slice(&sum.1.to_be_bytes());
    w
}

/// [`wal_header`] plus one checksummed frame for page `pgno` (`commit` its commit size).
fn wal_one_frame(pgno: u32, commit: u32, page: &[u8]) -> Vec<u8> {
    let mut w = wal_header();
    let mut sum = (
        u32::from_be_bytes(w[24..28].try_into().unwrap()),
        u32::from_be_bytes(w[28..32].try_into().unwrap()),
    );
    let mut fh = Vec::new();
    for word in [pgno, commit, 0x1234_5678, 0x9abc_def0] {
        fh.extend_from_slice(&word.to_be_bytes());
    }
    sum = wal_cksum(page, wal_cksum(&fh[..8], sum));
    fh.extend_from_slice(&sum.0.to_be_bytes());
    fh.extend_from_slice(&sum.1.to_be_bytes());
    w.extend_from_slice(&fh);
    w.extend_from_slice(page);
    w
}

/// RC16FA-03 (rc17): the kine `-wal` sidecar is never applied. An absent, empty or
/// header-only sidecar (no complete frame) imports exactly the database; any sidecar
/// that can hold a frame — committed or not, valid or damaged — is refused (exit 4,
/// with the checkpoint hint), nothing is written and neither file is modified.
#[test]
fn kine_wal_frames_are_refused_and_an_empty_sidecar_is_not() {
    let root = test_dir("integrity-kine-wal");
    let h = history(false);
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let (code, e, _) = import(&[s(&etcd), "--data-dir", s(&root.join("e")), "--dry-run"]);
    assert_eq!(code, 0, "{e}");
    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let full = sqlite_db(&rows);
    let header = wal_header();
    let mut partial = header.clone();
    partial.extend_from_slice(&[0x5a; WAL_FRAME_HEADER + 400]);
    let mut fails = Vec::new();
    let case = |name: &str, db: &[u8], wal: Option<&[u8]>| {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let db = write_fixture(&dir, "state.db", db);
        let mut src = vec![db];
        if let Some(w) = wal {
            src.push(write_fixture(&dir, "state.db-wal", w));
        }
        let before: Vec<Vec<u8>> = src.iter().map(|p| fs::read(p).unwrap()).collect();
        let dd = dir.join("dd");
        let (code, v, err) = import(&[s(&src[0]), "--data-dir", s(&dd)]);
        let after: Vec<Vec<u8>> = src.iter().map(|p| fs::read(p).unwrap()).collect();
        (code, v, err, before == after, dd.exists())
    };
    for (name, wal) in [
        ("absent", None),
        ("empty", Some(&[][..])),
        ("header-only", Some(&header[..])),
        ("partial-frame", Some(&partial[..])),
    ] {
        let (code, v, err, same, _) = case(name, &full, wal);
        if code != 0 || v["checkpoint_sha256"] != e["checkpoint_sha256"] || !same {
            fails.push(format!(
                "{name}: accepted as the db alone: {code} {v} {err}"
            ));
        }
    }
    let committed = super::sqlite_wal(&base, &full);
    let mut damaged = committed.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    let page1 = full[..PS].to_vec();
    for (name, wal) in [
        ("committed", committed),
        ("damaged", damaged),
        ("uncommitted-only", wal_one_frame(1, 0, &page1)),
        (
            "one-commit",
            wal_one_frame(1, (full.len() / PS) as u32, &page1),
        ),
        ("garbage-frame", vec![0; MIN_WAL_WITH_FRAME]),
    ] {
        let (code, v, err, same, written) = case(name, &base, Some(&wal));
        let msg = v["error"]["message"].as_str().unwrap_or_default();
        if code != 4 || v["error"]["kind"] != "refused" || !same || written {
            fails.push(format!("{name}: refused, untouched: {code} {v} {err}"));
        }
        // RC16FA-03-E: the sidecar *may* hold frames (a persistent WAL can be long and
        // fully checkpointed): copy both files together, checkpoint the copy.
        if !msg.contains("may contain frames")
            || !msg.contains("copy BOTH state.db and state.db-wal together")
            || !msg.contains("PRAGMA wal_checkpoint(TRUNCATE)")
        {
            fails.push(format!("{name}: hint: {msg}"));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-03-D: SQLite derives the `-wal` name from the symlink-resolved database
/// path, so a symlinked `state.db` is read with the REAL file's sidecar: one holding
/// frames is refused (autodetected, `--format sqlite` and `--precheck`) though the
/// alias has no `-wal`. Ambiguous names are refused too: an alias with its own
/// sidecar (a different file, or a dangling link), a dangling sidecar link and a hard-
/// linked database. Every refusal is exit 4 with nothing created and every source file
/// unchanged; a symlinked database whose real sidecar holds no frame still imports
/// the database (the positive control), also through a symlinked directory.
#[test]
fn a_symlinked_database_uses_the_real_wal_and_ambiguous_names_are_refused() {
    use std::os::unix::fs::symlink;
    let root = test_dir("integrity-kine-alias");
    let h = history(false);
    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let full = sqlite_db(&rows);
    let committed = super::sqlite_wal(&base, &full);
    let header = wal_header();
    let mut fails = Vec::new();
    let mut hints = Vec::new();
    // `<case>/real/state.db` (+ its sidecar) and the alias `<case>/latest.db`.
    let pair = |name: &str, db: &[u8], wal: Option<&[u8]>| {
        let dir = root.join(name);
        let real = dir.join("real");
        fs::create_dir_all(&real).unwrap();
        let db = write_fixture(&real, "state.db", db);
        let mut src = vec![db.clone()];
        if let Some(w) = wal {
            src.push(write_fixture(&real, "state.db-wal", w));
        }
        let alias = dir.join("latest.db");
        symlink(&db, &alias).unwrap();
        (dir, alias, src)
    };
    let run = |name: &str, path: &Path, src: &[std::path::PathBuf], args: &[&str]| {
        let before: Vec<Vec<u8>> = src.iter().map(|p| fs::read(p).unwrap()).collect();
        let dd = root.join(format!("dd-{name}"));
        let mut a = vec![s(path), "--data-dir", s(&dd)];
        a.extend_from_slice(args);
        let (code, v, err) = import(&a);
        let after: Vec<Vec<u8>> = src.iter().map(|p| fs::read(p).unwrap()).collect();
        (code, v, err, before == after, dd.exists())
    };
    let mut refused =
        |name: &str, path: &Path, src: &[std::path::PathBuf], args: &[&str], hint: &str| {
            let (code, v, err, same, created) = run(name, path, src, args);
            if code != 4 || v["error"]["kind"] != "refused" || !same || created {
                fails.push(format!("{name}: refused (4), untouched: {code} {v} {err}"));
            }
            let msg = v["error"]["message"].as_str().unwrap_or_default();
            if !msg.contains(hint) {
                hints.push(format!("{name}: hint `{hint}`: {msg}"));
            }
        };
    // The real sidecar holds frames; the alias has none.
    let (_, alias, src) = pair("frames", &base, Some(&committed));
    for (mode, args) in [
        ("autodetect", &[][..]),
        ("format-sqlite", &["--format", "sqlite"][..]),
        ("precheck", &["--precheck"][..]),
    ] {
        refused(
            &format!("frames-{mode}"),
            &alias,
            &src,
            args,
            "may contain frames",
        );
    }
    // An alias with its own sidecar: a different file (real one with frames, or none).
    for (name, real_wal) in [
        ("own-wal-frames", Some(&committed[..])),
        ("own-wal-only", None),
    ] {
        let (dir, alias, mut src) = pair(name, &base, real_wal);
        src.push(write_fixture(&dir, "latest.db-wal", &header));
        refused(name, &alias, &src, &[], "not that file's -wal sidecar");
    }
    // An alias whose `-wal` is a dangling link.
    let (dir, alias, src) = pair("alias-dangling", &full, None);
    symlink(dir.join("nowhere"), dir.join("latest.db-wal")).unwrap();
    refused(
        "alias-dangling",
        &alias,
        &src,
        &[],
        "not that file's -wal sidecar",
    );
    // The real database's own `-wal` is a dangling link.
    let (dir, alias, src) = pair("real-dangling", &full, None);
    symlink(dir.join("nowhere"), dir.join("real").join("state.db-wal")).unwrap();
    refused("real-dangling", &alias, &src, &[], "symlink");
    // A hard-linked database (no sidecar anywhere).
    let (dir, _, src) = pair("hard-link", &full, None);
    let hard = dir.join("hard.db");
    fs::hard_link(&src[0], &hard).unwrap();
    refused("hard-link", &hard, &src, &[], "hard links");
    // Positive control: the real sidecar holds no frame (no alias sidecar, and the
    // same sidecar reached through a symlinked directory).
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let (_, e, _) = import(&[s(&etcd), "--data-dir", s(&root.join("e")), "--dry-run"]);
    let (dir, alias, src) = pair("clean", &full, Some(&header));
    symlink(dir.join("real"), dir.join("linked")).unwrap();
    for (name, path) in [
        ("clean-alias", alias),
        ("clean-dir-link", dir.join("linked").join("state.db")),
    ] {
        let (code, v, err, same, _) = run(name, &path, &src, &["--dry-run"]);
        if code != 0 || v["checkpoint_sha256"] != e["checkpoint_sha256"] || !same {
            fails.push(format!("{name}: imports the database: {code} {v} {err}"));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
    assert!(hints.is_empty(), "{hints:#?}");
}

/// RC16FA-03-F: rotating the snapshot directory while the database is being read —
/// `current/` (the older base with its committed WAL, or with an empty header-only
/// one) renamed to `previous/` and a checkpointed directory without a WAL moved to
/// `current/`, exactly when the input is open and identified (`opened`) or when its
/// directory and sidecar are pinned (`pinned`) — is refused (exit 4) in every mode
/// (autodetected, `--format sqlite`, `--precheck`), with nothing created and both
/// offline pairs unchanged. So is the first rename alone at `opened` (RC16FA-03-H: the
/// directory disappears after the input was opened), while a source missing from the
/// outset stays an I/O error (exit 1).
#[test]
fn rotating_the_database_directory_during_the_read_is_refused() {
    use rustkube::migrate::source::{Observer, observe_sqlite_read};
    use std::cell::Cell;
    use std::rc::Rc;
    let root = test_dir("integrity-kine-rotate");
    let h = history(false);
    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let full = sqlite_db(&rows);
    let committed = super::sqlite_wal(&base, &full);
    let header = wal_header();
    let mut fails = Vec::new();
    for (stage, wal_label, wal, replaced) in [
        ("opened", "committed", &committed, true),
        ("opened", "header-only", &header, true),
        ("pinned", "header-only", &header, true),
        ("opened", "gone", &header, false),
    ] {
        for (mode, args) in [
            ("autodetect", &[][..]),
            ("format-sqlite", &["--format", "sqlite"][..]),
            ("precheck", &["--precheck"][..]),
        ] {
            let name = format!("{stage}-{wal_label}-{mode}");
            let dir = root.join(&name);
            let (current, previous, next) =
                (dir.join("current"), dir.join("previous"), dir.join("next"));
            fs::create_dir_all(&current).unwrap();
            fs::create_dir_all(&next).unwrap();
            write_fixture(&current, "state.db", &base);
            write_fixture(&current, "state.db-wal", wal);
            write_fixture(&next, "state.db", &full);
            let fired = Rc::new(Cell::new(false));
            let hook: Observer = {
                let (fired, current, previous, next) = (
                    Rc::clone(&fired),
                    current.clone(),
                    previous.clone(),
                    next.clone(),
                );
                Box::new(move |at: &str| {
                    if at == stage && !fired.get() {
                        fired.set(true);
                        fs::rename(&current, &previous).unwrap();
                        if replaced {
                            fs::rename(&next, &current).unwrap();
                        }
                    }
                })
            };
            let dd = dir.join("dd");
            let input = current.join("state.db");
            let mut a = vec![s(&input), "--data-dir", s(&dd)];
            a.extend_from_slice(args);
            drop(observe_sqlite_read(Some(hook)));
            let (code, v, err) = import(&a);
            drop(observe_sqlite_read(None));
            let bytes = |p: std::path::PathBuf| fs::read(p).unwrap_or_default();
            let (now, later) = if replaced {
                (&current, &next)
            } else {
                (&next, &current)
            };
            let kept = bytes(previous.join("state.db")) == base
                && bytes(previous.join("state.db-wal")) == *wal
                && bytes(now.join("state.db")) == full
                && !now.join("state.db-wal").exists()
                && !later.exists();
            if !fired.get() {
                fails.push(format!("{name}: the rotation happened"));
            }
            if code != 4 || v["error"]["kind"] != "refused" || dd.exists() || !kept {
                fails.push(format!(
                    "{name}: refused (4), nothing written: {code} {v} {err}"
                ));
            }
        }
    }
    let missing = root.join("missing").join("state.db");
    let dd = root.join("missing-dd");
    let (code, v, err) = import(&[s(&missing), "--data-dir", s(&dd), "--format", "sqlite"]);
    if code != 1 || v["error"]["kind"] != "io" || dd.exists() {
        fails.push(format!("missing from the outset: io (1): {code} {v} {err}"));
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// A WAL frame header's size.
const WAL_FRAME_HEADER: usize = 24;
/// The smallest sidecar that can hold a frame (header + frame header + 512-byte page).
const MIN_WAL_WITH_FRAME: usize = 32 + WAL_FRAME_HEADER + 512;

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
