//! Verification only (migrate-integrity-proof workflow, never lands): the RC16FA-03/04
//! source refusals of [`super`], one case per test with the same fixtures and
//! assertions, so the release-binary pair (`RUSTKUBE_BIN`) reports each case alone.

use std::fs;
use std::path::PathBuf;

use serde_json::json;

use super::{
    PS, assert_refused, cm_doc, history, import, kine_rows, list, ns_doc, s, secret_doc,
    sqlite_db, test_dir, wal_of, write_fixture,
};

/// The kine fixture of `kine_wal_damage_is_refused_and_a_torn_tail_is_not`: a base
/// database and a two-transaction WAL over it.
struct Kine {
    root: PathBuf,
    base: Vec<u8>,
    wal: Vec<u8>,
    offs: Vec<usize>,
}

fn kine(name: &str) -> Kine {
    let root = test_dir(name);
    let rows = kine_rows(&history(false));
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let mid = sqlite_db(&rows[..rows.len() - 1]);
    let full = sqlite_db(&rows);
    assert_eq!((base.len(), mid.len()), (full.len(), full.len()));
    let (wal, offs) = wal_of(&[(&base, &mid), (&mid, &full)]);
    assert!(offs.len() >= 2, "two transactions: {offs:?}");
    Kine {
        root,
        base,
        wal,
        offs,
    }
}

impl Kine {
    fn case(&self, name: &str, wal_bytes: &[u8]) -> (PathBuf, PathBuf) {
        let dir = self.root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let db = write_fixture(&dir, "state.db", &self.base);
        let w = write_fixture(&dir, "state.db-wal", wal_bytes);
        (db, w)
    }
}

/// Case 1: a bad header checksum on a non-empty sidecar is refused (exit 3).
#[test]
fn proof_kine_bad_wal_header_is_refused() {
    let k = kine("proof-kine-header");
    let mut bad_header = k.wal.clone();
    bad_header[24] ^= 0xff;
    let (db, w) = k.case("bad-header", &bad_header);
    let v = assert_refused(&k.root, "bad-header", &[&db, &w], &[], 3);
    assert_eq!(v["error"]["kind"], "corrupt", "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("header"),
        "{v}"
    );
}

/// Case 2: an interior checksum failure (first transaction) with a later intact commit
/// is refused (exit 3).
#[test]
fn proof_kine_interior_wal_corruption_is_refused() {
    let k = kine("proof-kine-interior");
    let mut interior = k.wal.clone();
    interior[k.offs[0] + 24 + 100] ^= 0x5a;
    let (db, w) = k.case("interior", &interior);
    let v = assert_refused(&k.root, "interior", &[&db, &w], &[], 3);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("interior corruption"),
        "{v}"
    );
}

/// Case 3: a genuinely torn, uncommitted tail is allowed: the import succeeds with the
/// previous commit's state.
#[test]
fn proof_kine_torn_uncommitted_tail_imports() {
    let k = kine("proof-kine-torn");
    let last = *k.offs.last().unwrap();
    let (db, _) = k.case("torn-partial", &k.wal[..last + 24 + PS / 2]);
    let (code, t, err) = import(&[s(&db), "--data-dir", s(&k.root.join("t1"))]);
    assert_eq!(code, 0, "{t} {err}");
    let mut torn_sum = k.wal.clone();
    torn_sum[last + 20] ^= 0x01;
    let (db, _) = k.case("torn-sum", &torn_sum);
    let (code, t2, err) = import(&[s(&db), "--data-dir", s(&k.root.join("t2")), "--dry-run"]);
    assert_eq!(code, 0, "{t2} {err}");
    assert_eq!(t["checkpoint_sha256"], t2["checkpoint_sha256"]);
    let (db, _) = k.case("first-only", &k.wal[..last]);
    let (code, f, err) = import(&[s(&db), "--data-dir", s(&k.root.join("f")), "--dry-run"]);
    assert_eq!(code, 0, "{f} {err}");
    assert_eq!(t["checkpoint_sha256"], f["checkpoint_sha256"], "{t} {f}");
}

/// Case 4a: a List page with `metadata.continue` set is refused (exit 3, corrupt).
#[test]
fn proof_bundle_with_continue_is_refused() {
    let root = test_dir("proof-bundle-continue");
    let bytes = list(
        vec![ns_doc(), cm_doc("11", "v"), secret_doc()],
        json!({"resourceVersion": "20", "continue": "eyJ2IjoibWV0YS5rOHMuaW8vdjEifQ"}),
    );
    let p = write_fixture(&root, "continue.json", &bytes);
    let v = assert_refused(&root, "continue", &[&p], &["--format", "bundle"], 3);
    assert_eq!(v["error"]["kind"], "corrupt", "{v}");
}

/// Case 4b: a List with zero items is refused (exit 3, corrupt).
#[test]
fn proof_bundle_with_zero_items_is_refused() {
    let root = test_dir("proof-bundle-empty");
    let bytes = list(Vec::new(), json!({"resourceVersion": "20"}));
    let p = write_fixture(&root, "empty-list.json", &bytes);
    let v = assert_refused(&root, "empty-list", &[&p], &["--format", "bundle"], 3);
    assert_eq!(v["error"]["kind"], "corrupt", "{v}");
}
