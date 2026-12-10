//! `cargo xtask migration-ledger`: collision-free IDs for numbered, durable
//! migration sequences (`migrations/ledger.toml`).
//!
//! # The problem
//!
//! The RBAC migration table
//! (`crates/rustkube-server-single/src/rbac_migration.rs` `MIGRATIONS`)
//! records ONE marker in the store: the last row applied. A start applies
//! every row after it. Two branches that both append "the next" row (the
//! double `v10` of DRA and `controllers-rest`) collide on the number, and —
//! worse — whichever lands second is placed AFTER a row some store may
//! already have recorded, so that store would skip it forever.
//!
//! # The contract (no runtime change: existing stores are untouched)
//!
//! * `migrations/ledger.toml` holds one table per sequence (`[rbac]`), each
//!   entry `<id> = "v<id>-<slug>"`, ids strictly increasing, markers unique.
//!   An abandoned reservation is rewritten as `<id> = "withdrawn"`; an id is
//!   never reused.
//! * **Reserve first.** A branch that needs a migration appends its entry in a
//!   one-line reservation commit that the merge queue lands immediately. Two
//!   branches racing for the same id conflict on that single line, before
//!   any code depends on the number.
//! * **Land in ledger order.** The markers of `MIGRATIONS`, in table order,
//!   must be exactly a PREFIX of the ledger's non-withdrawn `[rbac]` entries:
//!   later reservations may still be pending, but a row can never land before
//!   an earlier reservation (withdraw that one, or wait). So every store only
//!   ever sees table prefixes in one global order, and the single-marker
//!   semantics stay sound.
//! * The `MIGRATION_V<id>_*` constant name of a row carries the same `<id>`
//!   as its marker.
//!
//! [`check`] enforces this from the sources (fast, no build); the unit test
//! `rbac_migration::tests::migrations_follow_the_reserved_ledger` enforces it
//! again against the compiled table.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Repo-relative path of the ledger.
pub const LEDGER_PATH: &str = "migrations/ledger.toml";
/// Source of the RBAC marker constants.
pub const AUTHZ_PATH: &str = "crates/rustkube-server-single/src/authz.rs";
/// Source of the RBAC migration table.
pub const TABLE_PATH: &str = "crates/rustkube-server-single/src/rbac_migration.rs";
/// Value of a withdrawn reservation.
pub const WITHDRAWN: &str = "withdrawn";

/// One parsed ledger: `{table: [(id, marker)]}` in file order.
pub type Ledger = BTreeMap<String, Vec<(u32, String)>>;

/// Parses the restricted TOML of the ledger (tables of
/// `<integer> = "<string>"`, `#` comments).
///
/// # Errors
/// Syntax errors, or a broken id / marker rule (see the module docs).
pub fn parse_ledger(text: &str) -> Result<Ledger, String> {
    let mut out = Ledger::new();
    let mut table: Option<String> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split_once(" #").map_or(raw, |(l, _)| l).trim();
        let at = || format!("{LEDGER_PATH}:{}", n + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = name.trim().to_owned();
            if out.contains_key(&name) {
                return Err(format!("{}: table [{name}] repeated", at()));
            }
            out.insert(name.clone(), Vec::new());
            table = Some(name);
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("{}: expected `<id> = \"<marker>\"`", at()))?;
        let id: u32 = key.trim().parse().map_err(|e| {
            format!(
                "{}: id `{}` is not a non-negative integer ({e})",
                at(),
                key.trim()
            )
        })?;
        let value = value
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| format!("{}: marker must be a \"quoted\" string", at()))?;
        let name = table
            .as_ref()
            .ok_or_else(|| format!("{}: entry outside a [table]", at()))?;
        let entries = out.entry(name.clone()).or_default();
        if let Some(&(last, _)) = entries.last() {
            let expected = last
                .checked_add(1)
                .ok_or_else(|| format!("{}: [{name}] id {id} overflows after {last}", at()))?;
            if id != expected {
                return Err(format!(
                    "{}: [{name}] id {id} after {last}: ids must be consecutive (expected {expected}) and never skipped or reused",
                    at(),
                ));
            }
        }
        if value != WITHDRAWN {
            let slug = value.strip_prefix(&format!("v{id}-")).unwrap_or("");
            if slug.is_empty()
                || !slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(format!(
                    "{}: [{name}] {id} = {value:?}: a marker is `v{id}-<lowercase-slug>` or {WITHDRAWN:?}",
                    at()
                ));
            }
            if entries.iter().any(|(_, m)| m == value) {
                return Err(format!("{}: [{name}] marker {value:?} reused", at()));
            }
        }
        entries.push((id, value.to_owned()));
    }
    Ok(out)
}

/// `pub const NAME: &[u8] = b"VALUE";` byte-string constants of a source.
fn byte_consts(src: &str) -> BTreeMap<&str, &str> {
    src.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("pub const ")?;
            let (name, rest) = rest.split_once(": &[u8] = b\"")?;
            let value = rest.strip_suffix("\";")?;
            Some((name.trim(), value))
        })
        .collect()
}

/// `(constant name, marker)` of every row of `MIGRATIONS`, in table order.
///
/// # Errors
/// The table or one of its marker constants cannot be found.
pub fn table_markers(table_src: &str, authz_src: &str) -> Result<Vec<(String, String)>, String> {
    let consts = byte_consts(authz_src);
    let start = table_src
        .find("pub const MIGRATIONS: &[Row] = &[")
        .ok_or_else(|| format!("{TABLE_PATH}: `pub const MIGRATIONS: &[Row] = &[` not found"))?;
    let body = table_src.get(start..).unwrap_or("");
    let end = body
        .find("\n];")
        .ok_or_else(|| format!("{TABLE_PATH}: end of `MIGRATIONS` (`];`) not found"))?;
    let mut out = Vec::new();
    for line in body.get(..end).unwrap_or("").lines() {
        let Some(m) = line.trim().strip_prefix("marker:") else {
            continue;
        };
        let m = m.trim().trim_end_matches(',');
        if let Some(lit) = m.strip_prefix("b\"").and_then(|v| v.strip_suffix('"')) {
            out.push((String::new(), lit.to_owned()));
        } else {
            let value = consts.get(m).ok_or_else(|| {
                format!("{TABLE_PATH}: marker `{m}` is not a `pub const {m}: &[u8] = b\"..\";` of {AUTHZ_PATH}")
            })?;
            out.push((m.to_owned(), (*value).to_owned()));
        }
    }
    if out.is_empty() {
        return Err(format!("{TABLE_PATH}: no `marker:` rows in `MIGRATIONS`"));
    }
    Ok(out)
}

/// Checks the ledger against the migration table (see the module docs).
///
/// # Errors
/// Every violation, one per line.
pub fn check_against(ledger: &Ledger, rows: &[(String, String)]) -> Result<usize, String> {
    let rbac = ledger
        .get("rbac")
        .ok_or_else(|| format!("{LEDGER_PATH}: no [rbac] table"))?;
    let live: Vec<&(u32, String)> = rbac.iter().filter(|(_, m)| m != WITHDRAWN).collect();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, (name, marker)) in rows.iter().enumerate() {
        if !seen.insert(marker) {
            errors.push(format!(
                "MIGRATIONS row {}: marker {marker:?} used twice",
                i + 1
            ));
        }
        match live.get(i) {
            Some((id, want)) if want == marker => {
                if !name.is_empty() && !name.starts_with(&format!("MIGRATION_V{id}_")) {
                    errors.push(format!(
                        "{name} = {marker:?}: the constant must be named `MIGRATION_V{id}_*` (ledger id {id})"
                    ));
                }
            }
            Some((id, want)) => errors.push(format!(
                "MIGRATIONS row {} is {marker:?}, but the next reserved [rbac] id is {id} = {want:?}: rows land in ledger order (reserve a new id at the end of {LEDGER_PATH}, or withdraw {id})",
                i + 1
            )),
            None => errors.push(format!(
                "MIGRATIONS row {} ({marker:?}) has no reservation: append `<next id> = \"v<next id>-<slug>\"` to [rbac] in {LEDGER_PATH} in its own commit first",
                i + 1
            )),
        }
    }
    if errors.is_empty() {
        Ok(live.len().saturating_sub(rows.len()))
    } else {
        Err(errors.join("\n"))
    }
}

/// Checks that `current` is an append-only evolution of `base`:
/// - every `(id, marker)` present in `base` stays present in `current`;
/// - a `withdrawn` entry can never be reused for a different marker;
/// - a live reservation may transition to `withdrawn` ONLY if it is not
///   already applied in `applied_rows`, and may never be renamed in place.
///
/// # Errors
/// Every append-only violation, one per line.
pub fn check_append_only(
    base: &Ledger,
    current: &Ledger,
    applied_rows: &[(String, String)],
) -> Result<(), String> {
    let applied: BTreeSet<&str> = applied_rows.iter().map(|(_, m)| m.as_str()).collect();
    let mut errors = Vec::new();
    for (table, base_entries) in base {
        let cur_entries = current.get(table).map_or(&[][..], Vec::as_slice);
        if let (Some(&(base_first, _)), Some(&(cur_first, _))) =
            (base_entries.first(), cur_entries.first())
        {
            if cur_first < base_first {
                errors.push(format!(
                    "[{table}] id {cur_first} prepended before historical first id {base_first}: ledger is append-only"
                ));
            }
        }
        let cur_map: BTreeMap<u32, &str> = cur_entries
            .iter()
            .map(|(id, m)| (*id, m.as_str()))
            .collect();
        for (id, base_marker) in base_entries {
            match cur_map.get(id).copied() {
                None => errors.push(format!(
                    "[{table}] id {id} ({base_marker:?}) was removed from {LEDGER_PATH}: reservations are append-only"
                )),
                Some(cur) if cur == base_marker => {}
                Some(cur) if base_marker == WITHDRAWN => errors.push(format!(
                    "[{table}] id {id} was {WITHDRAWN:?} and cannot be reused as {cur:?}"
                )),
                Some(cur) if cur == WITHDRAWN => {
                    if table == "rbac" && applied.contains(base_marker.as_str()) {
                        errors.push(format!(
                            "[{table}] id {id} ({base_marker:?}) is already applied in MIGRATIONS and cannot be withdrawn"
                        ));
                    }
                }
                Some(cur) => errors.push(format!(
                    "[{table}] id {id} changed from {base_marker:?} to {cur:?}: reservations cannot be renamed or reused"
                )),
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// Reads a file at a git revision if it exists there.
fn git_file_at(root: &Path, rev: &str, rel: &str) -> Result<Option<String>, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["show", &format!("{rev}:{rel}")])
        .output();
    let Ok(out) = out else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    String::from_utf8(out.stdout)
        .map(Some)
        .map_err(|e| format!("{rev}:{rel} is not valid UTF-8: {e}"))
}

/// Historical `(ledger, applied_rows)` pair read from a git ancestor.
type LedgerSnapshot = (Ledger, Vec<(String, String)>);

/// Reads `migrations/ledger.toml` (and its historical `MIGRATIONS` rows) at a git revision.
fn git_ledger_at(root: &Path, rev: &str) -> Result<Option<LedgerSnapshot>, String> {
    let Some(text) = git_file_at(root, rev, LEDGER_PATH)? else {
        return Ok(None);
    };
    let ledger = parse_ledger(&text)?;
    let base_rows = match (
        git_file_at(root, rev, TABLE_PATH)?,
        git_file_at(root, rev, AUTHZ_PATH)?,
    ) {
        (Some(t), Some(a)) => table_markers(&t, &a).unwrap_or_default(),
        _ => Vec::new(),
    };
    Ok(Some((ledger, base_rows)))
}

/// Resolves ancestor revisions (`HEAD~1` and the merge-base with `main` /
/// `origin/main` / `t3/wave5-batch` if present) to enforce append-only history.
fn ancestor_ledgers(root: &Path) -> Result<Vec<LedgerSnapshot>, String> {
    let mut revs = Vec::new();
    for candidate in ["origin/main", "main", "t3/wave5-batch"] {
        if let Ok(out) = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["merge-base", "HEAD", candidate])
            .output()
        {
            if out.status.success() {
                let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !sha.is_empty() && !revs.contains(&sha) {
                    revs.push(sha);
                }
            }
        }
    }
    if let Ok(out) = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "HEAD~1"])
        .output()
    {
        if out.status.success() {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !sha.is_empty() && !revs.contains(&sha) {
                revs.push(sha);
            }
        }
    }
    let mut out = Vec::new();
    for rev in revs {
        if let Some(entry) = git_ledger_at(root, &rev)? {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Runs the check over the repository at `root`; returns a one-line report.
///
/// # Errors
/// Any violation.
pub fn check(root: &Path) -> Result<String, String> {
    let read =
        |rel: &str| std::fs::read_to_string(root.join(rel)).map_err(|e| format!("read {rel}: {e}"));
    let ledger = parse_ledger(&read(LEDGER_PATH)?)?;
    let rows = table_markers(&read(TABLE_PATH)?, &read(AUTHZ_PATH)?)?;
    for (base, base_rows) in ancestor_ledgers(root)? {
        let mut applied = rows.clone();
        applied.extend(base_rows);
        check_append_only(&base, &ledger, &applied)?;
    }
    let pending = check_against(&ledger, &rows)?;
    Ok(format!(
        "{LEDGER_PATH}: {} RBAC migration row(s) follow the ledger; {pending} reservation(s) pending",
        rows.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEDGER: &str =
        "# c\n[rbac]\n3 = \"v3-a\"\n4 = \"v4-b\" # note\n5 = \"withdrawn\"\n6 = \"v6-c\"\n";

    fn rows(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn ledger_parses_and_enforces_ids_and_markers() {
        let l = parse_ledger(LEDGER).unwrap();
        assert_eq!(l["rbac"].len(), 4);
        for bad in [
            "[rbac]\n4 = \"v4-a\"\n4 = \"v4-b\"\n",
            "[rbac]\n4 = \"v4-a\"\n3 = \"v3-b\"\n",
            "[rbac]\n3 = \"v3-a\"\n5 = \"v5-b\"\n",
            "[rbac]\n4 = \"v5-a\"\n",
            "[rbac]\n4 = \"v4-\"\n",
            "[rbac]\n4 = \"v4-Up\"\n",
            "4 = \"v4-a\"\n",
            "[rbac]\n4 = v4-a\n",
            "[rbac]\n[rbac]\n",
        ] {
            assert!(parse_ledger(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rows_must_be_a_prefix_of_the_live_ledger() {
        let l = parse_ledger(LEDGER).unwrap();
        // Pending reservations at the end are fine; withdrawn ids are skipped.
        assert_eq!(
            check_against(&l, &rows(&[("MIGRATION_V3_A", "v3-a")])),
            Ok(2)
        );
        assert_eq!(
            check_against(
                &l,
                &rows(&[
                    ("MIGRATION_V3_A", "v3-a"),
                    ("MIGRATION_V4_B", "v4-b"),
                    ("MIGRATION_V6_C", "v6-c")
                ])
            ),
            Ok(0)
        );
        // The double-v10 case: a second row with an unreserved / colliding marker.
        let e = check_against(
            &l,
            &rows(&[
                ("MIGRATION_V3_A", "v3-a"),
                ("MIGRATION_V4_B", "v4-b"),
                ("MIGRATION_V6_C", "v6-c"),
                ("MIGRATION_V6_D", "v6-d"),
            ]),
        )
        .unwrap_err();
        assert!(e.contains("has no reservation"), "{e}");
        // Landing out of order (v6 before v4).
        let e = check_against(
            &l,
            &rows(&[("MIGRATION_V3_A", "v3-a"), ("MIGRATION_V6_C", "v6-c")]),
        )
        .unwrap_err();
        assert!(e.contains("next reserved [rbac] id is 4"), "{e}");
        // Constant name must carry the id.
        let e = check_against(&l, &rows(&[("MIGRATION_V9_A", "v3-a")])).unwrap_err();
        assert!(e.contains("MIGRATION_V3_*"), "{e}");
    }

    #[test]
    fn table_markers_resolve_constants() {
        let authz = "pub const MIGRATION_V3_A: &[u8] = b\"v3-a\";\n";
        let table = "pub const MIGRATIONS: &[Row] = &[\n    Row {\n        marker: MIGRATION_V3_A,\n    },\n    Row {\n        marker: b\"v4-b\",\n    },\n];\n";
        assert_eq!(
            table_markers(table, authz).unwrap(),
            rows(&[("MIGRATION_V3_A", "v3-a"), ("", "v4-b")])
        );
        assert!(
            table_markers(&table.replace("MIGRATION_V3_A,", "MIGRATION_V3_X,"), authz).is_err()
        );
    }

    #[test]
    fn append_only_blocks_reuse_and_applied_withdrawals() {
        let base =
            parse_ledger("[rbac]\n3 = \"v3-a\"\n4 = \"withdrawn\"\n5 = \"v5-pending\"\n").unwrap();
        let applied = rows(&[("MIGRATION_V3_A", "v3-a")]);
        // Appending v6 is allowed.
        let ok_append = parse_ledger(
            "[rbac]\n3 = \"v3-a\"\n4 = \"withdrawn\"\n5 = \"v5-pending\"\n6 = \"v6-next\"\n",
        )
        .unwrap();
        assert!(check_append_only(&base, &ok_append, &applied).is_ok());
        // Withdrawing an unapplied pending reservation is allowed.
        let ok_withdraw =
            parse_ledger("[rbac]\n3 = \"v3-a\"\n4 = \"withdrawn\"\n5 = \"withdrawn\"\n").unwrap();
        assert!(check_append_only(&base, &ok_withdraw, &applied).is_ok());
        // Reusing a withdrawn id is rejected.
        let bad_reuse =
            parse_ledger("[rbac]\n3 = \"v3-a\"\n4 = \"v4-reused\"\n5 = \"v5-pending\"\n").unwrap();
        assert!(
            check_append_only(&base, &bad_reuse, &applied)
                .unwrap_err()
                .contains("cannot be reused")
        );
        // Renaming a pending reservation in place is rejected.
        let bad_rename =
            parse_ledger("[rbac]\n3 = \"v3-a\"\n4 = \"withdrawn\"\n5 = \"v5-other\"\n").unwrap();
        assert!(
            check_append_only(&base, &bad_rename, &applied)
                .unwrap_err()
                .contains("cannot be renamed")
        );
        // Withdrawing an already-applied row is rejected.
        let bad_withdraw_applied =
            parse_ledger("[rbac]\n3 = \"withdrawn\"\n4 = \"withdrawn\"\n5 = \"v5-pending\"\n")
                .unwrap();
        assert!(
            check_append_only(&base, &bad_withdraw_applied, &applied)
                .unwrap_err()
                .contains("already applied")
        );
        // Prepending a row before the historical first id is rejected.
        let bad_prepend = parse_ledger(
            "[rbac]\n2 = \"withdrawn\"\n3 = \"v3-a\"\n4 = \"withdrawn\"\n5 = \"v5-pending\"\n",
        )
        .unwrap();
        assert!(
            check_append_only(&base, &bad_prepend, &applied)
                .unwrap_err()
                .contains("prepended")
        );
        // Duplicate u32::MAX id overflows and is rejected.
        let bad_max = format!("[rbac]\n{0} = \"v{0}-a\"\n{0} = \"v{0}-b\"\n", u32::MAX);
        assert!(parse_ledger(&bad_max).is_err());
    }

    #[test]
    fn live_workspace_follows_the_ledger() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let report = check(&root).unwrap();
        assert!(report.contains("follow the ledger"), "{report}");
    }
}
