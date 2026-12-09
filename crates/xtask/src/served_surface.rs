//! `cargo xtask regen-surface`: the `missing` list of
//! `tools/served-surface/surface.json` is GENERATED, never hand-merged.
//!
//! # Why
//!
//! `missing` is one sorted JSON array that every branch serving a new
//! resource edits (it deletes that resource's lines). Two branches deleting
//! adjacent lines produce a textual merge conflict on a file nobody should
//! have to resolve by hand. Every entry point here derives the list instead.
//!
//! # Contract (the upstream regression ratchet is preserved)
//!
//! * **Prune-only.** Regeneration only ever REMOVES keys from `missing`: a key
//!   that is served ([`prune_served`]) or that both sides of a merge deleted.
//!   It never ADDS a key, so a resource that stops being served is never
//!   silently moved out of the served baseline: the served-surface tests
//!   (`crates/rustkube-server-single/tests/suite/served_surface.rs`,
//!   `tools/served-surface/test_served_surface.py`) keep failing on it.
//!   Re-opening a resource (adding a line) stays a deliberate hand edit.
//! * **Set-wise 3-way merge** ([`merge3`]). `missing` is a set: the merge of
//!   base `O`, ours `A` and theirs `B` is `(A ∩ B) ∪ (A − O) ∪ (B − O)` — a
//!   key either side deleted (it serves it now) is gone, a key either side
//!   added (a deliberate reopen) is kept. Everything above `missing`
//!   (`upstream`, `owners`, `addons`) is merged as text (`git merge-file`), so a real
//!   conflict there still stops the merge.
//! * **Canonical bytes.** The output is byte-identical to Python's
//!   `json.dumps(doc, indent=2) + "\n"` (`tools/served-surface/surface.py`
//!   `dump`): only the trailing `missing` block is rewritten, the bytes above
//!   it are kept verbatim.
//!
//! # Merge-queue workflow
//!
//! 1. Once per clone: `cargo xtask regen-surface --install-merge-driver`
//!    (registers the `rk-served-surface` driver that `.gitattributes` names
//!    for `surface.json`; without it git falls back to its text merge).
//!    From then on `git merge` / `rebase` / `cherry-pick` never conflict on
//!    `missing`.
//! 2. A conflict left by a clone without the driver:
//!    `cargo xtask regen-surface --resolve`, then `git add` the file.
//! 3. After landing, if the served-surface test reports
//!    `served but listed in missing`: `cargo xtask regen-surface --boot`
//!    (boots the server exactly like the tier-1 test and prunes what it
//!    serves), or `--served <snapshot.json>` with a snapshot written by
//!    `RK_SERVED_SURFACE_OUT=<file>` (Rust test) or
//!    `tools/served-surface/run.sh --served-out <file>` (release binary).
//! 4. `cargo xtask regen-surface --check` (part of `ci-fast`) fails when the
//!    committed file is not the canonical regeneration of itself (unsorted,
//!    duplicated or unknown keys, leftover conflict markers).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// Repo-relative path of the fixture.
pub const SURFACE_PATH: &str = "tools/served-surface/surface.json";

/// Name of the git merge driver `.gitattributes` assigns to [`SURFACE_PATH`].
pub const MERGE_DRIVER: &str = "rk-served-surface";

/// Command git runs for [`MERGE_DRIVER`] (from the work-tree root).
pub const MERGE_DRIVER_COMMAND: &str = "cargo xtask regen-surface --merge %O %A %B";

/// Env var the Rust served-surface test writes its served snapshot to.
pub const SERVED_OUT_ENV: &str = "RK_SERVED_SURFACE_OUT";

/// The line that opens the trailing `missing` block of a canonical fixture.
const MISSING_OPEN: &str = "\n  \"missing\": ";

/// A fixture split into its verbatim head and its `missing` set.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    /// Everything before [`MISSING_OPEN`] (ends with `  },`).
    head: String,
    /// The `missing` keys as written (order and duplicates kept).
    missing: Vec<String>,
    /// `<group/version>/<name>` of every upstream resource.
    upstream: BTreeSet<String>,
}

fn parse(text: &str, what: &str) -> Result<Parsed, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| {
        format!("{what}: not valid JSON ({e}); leftover conflict markers? run `cargo xtask regen-surface --resolve`")
    })?;
    let obj = doc
        .as_object()
        .ok_or_else(|| format!("{what}: top level is not an object"))?;
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    // `addons` (the expected RustKube add-on group-versions, e.g. the
    // built-in `metrics.k8s.io/v1beta1`) is optional and kept verbatim.
    if keys != ["missing", "owners", "upstream"]
        && keys != ["addons", "missing", "owners", "upstream"]
    {
        return Err(format!(
            "{what}: top-level keys must be exactly `upstream`, `owners`, optional `addons`, `missing` (got {keys:?})"
        ));
    }
    let missing = obj
        .get("missing")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{what}: `missing` is not an array"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{what}: `missing` holds a non-string {v}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut upstream = BTreeSet::new();
    let resources = obj
        .get("upstream")
        .and_then(|u| u.get("resources"))
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{what}: `upstream.resources` is not an object"))?;
    for (gv, rs) in resources {
        let rs = rs
            .as_object()
            .ok_or_else(|| format!("{what}: `upstream.resources.{gv}` is not an object"))?;
        upstream.extend(rs.keys().map(|name| format!("{gv}/{name}")));
    }
    let at = text.rfind(MISSING_OPEN).ok_or_else(|| {
        format!("{what}: `\"missing\"` is not the last top-level key at indent 2 (not canonical)")
    })?;
    let head = text
        .get(..at)
        .ok_or_else(|| format!("{what}: bad split"))?
        .to_owned();
    Ok(Parsed {
        head,
        missing,
        upstream,
    })
}

/// Python `json.dumps` of an ASCII string (what `surface.py` writes).
fn json_str(s: &str) -> Result<String, String> {
    if !s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(format!(
            "`missing` key {s:?} is not printable ASCII (not canonical)"
        ));
    }
    serde_json::to_string(s).map_err(|e| e.to_string())
}

fn render(head: &str, missing: &BTreeSet<String>) -> Result<String, String> {
    let mut out = String::with_capacity(head.len() + 64 + missing.len() * 64);
    out.push_str(head);
    out.push_str(MISSING_OPEN);
    if missing.is_empty() {
        out.push_str("[]");
    } else {
        out.push('[');
        for (i, key) in missing.iter().enumerate() {
            out.push_str(if i == 0 { "\n    " } else { ",\n    " });
            out.push_str(&json_str(key)?);
        }
        out.push_str("\n  ]");
    }
    out.push_str("\n}\n");
    Ok(out)
}

/// Canonical regeneration of `text`, minus every key in `served`.
///
/// # Errors
/// The fixture is not valid / not canonical JSON, or `missing` names a key
/// that is not an upstream resource.
pub fn regen(text: &str, served: Option<&BTreeSet<String>>) -> Result<String, String> {
    let p = parse(text, SURFACE_PATH)?;
    let unknown: Vec<&String> = p
        .missing
        .iter()
        .filter(|k| !p.upstream.contains(*k))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "{SURFACE_PATH}: `missing` lists keys that are not upstream resources: {unknown:?}"
        ));
    }
    let mut set: BTreeSet<String> = p.missing.into_iter().collect();
    if let Some(served) = served {
        prune_served(&mut set, served);
    }
    let out = render(&p.head, &set)?;
    // The rewritten document must still be the same document above `missing`.
    let before: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let after: Value = serde_json::from_str(&out).map_err(|e| format!("regenerated JSON: {e}"))?;
    if before.get("upstream") != after.get("upstream")
        || before.get("owners") != after.get("owners")
        || before.get("addons") != after.get("addons")
    {
        return Err(format!(
            "{SURFACE_PATH}: regeneration changed `upstream`/`owners`/`addons` (bug)"
        ));
    }
    Ok(out)
}

/// Removes every served key from `missing` (never adds one).
pub fn prune_served(missing: &mut BTreeSet<String>, served: &BTreeSet<String>) {
    missing.retain(|k| !served.contains(k));
}

/// `<group/version>/<name>` of every resource of a served snapshot
/// (`{"resources": {"<gv>": {"<name>": {..}}}}`, the shape both served-surface
/// tests produce).
///
/// # Errors
/// The snapshot is not JSON of that shape.
pub fn served_keys(snapshot: &str) -> Result<BTreeSet<String>, String> {
    let doc: Value = serde_json::from_str(snapshot).map_err(|e| format!("served snapshot: {e}"))?;
    let resources = doc
        .get("resources")
        .and_then(Value::as_object)
        .ok_or("served snapshot: `resources` is not an object")?;
    let mut out = BTreeSet::new();
    for (gv, rs) in resources {
        let rs = rs
            .as_object()
            .ok_or_else(|| format!("served snapshot: `resources.{gv}` is not an object"))?;
        out.extend(rs.keys().map(|name| format!("{gv}/{name}")));
    }
    if out.is_empty() {
        return Err("served snapshot serves nothing (refusing to trust it)".to_owned());
    }
    Ok(out)
}

/// Outcome of [`merge3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// The merged file (with `git merge-file` conflict markers above
    /// `missing` when `conflicts > 0`).
    pub text: String,
    /// Number of unresolved conflicts above `missing` (0: clean).
    pub conflicts: usize,
}

/// Set-wise 3-way merge of the fixture (see the module documentation).
/// `base` may be empty (the file was added on both sides).
///
/// # Errors
/// `ours` / `theirs` are not canonical fixtures, or `git merge-file` failed.
pub fn merge3(base: &str, ours: &str, theirs: &str) -> Result<Merged, String> {
    let a = parse(ours, "ours")?;
    let b = parse(theirs, "theirs")?;
    let o = if base.trim().is_empty() {
        None
    } else {
        Some(parse(base, "base")?)
    };
    let o_head = o.as_ref().map_or("", |o| o.head.as_str());
    let o_set: BTreeSet<&String> = o.iter().flat_map(|o| o.missing.iter()).collect();
    let a_set: BTreeSet<&String> = a.missing.iter().collect();
    let b_set: BTreeSet<&String> = b.missing.iter().collect();
    let missing: BTreeSet<String> = a_set
        .iter()
        .filter(|k| b_set.contains(*k) || !o_set.contains(*k))
        .chain(b_set.iter().filter(|k| !o_set.contains(*k)))
        .map(|k| (*k).clone())
        .collect();

    let (head, conflicts) = if a.head == b.head || b.head == o_head {
        (a.head, 0)
    } else if a.head == o_head {
        (b.head, 0)
    } else {
        // Both branches edited content outside `missing` (`upstream` or
        // `owners`): always signal a conflict so metadata divergence requires
        // explicit review even when line edits do not overlap.
        let (merged_head, c) = merge_file_text(o_head, &a.head, &b.head)?;
        (merged_head, c.max(1))
    };
    if conflicts > 0 {
        return Ok(Merged {
            text: render(&head, &missing)?,
            conflicts,
        });
    }
    let text = render(&head, &missing)?;
    // Validate and canonicalize the merged document (keys ⊂ upstream).
    Ok(Merged {
        text: regen(&text, None)?,
        conflicts: 0,
    })
}

/// RAII guard for an atomically created private (`0o700`) temporary directory.
struct PrivateTempDir(PathBuf);

impl PrivateTempDir {
    fn new(prefix: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        for attempt in 0u32..1024 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = base.join(format!("{prefix}-{pid}-{nanos}-{attempt}"));
            match builder.create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create private temp dir {}: {e}", dir.display())),
            }
        }
        Err(format!("exhausted private temp dir attempts for {prefix}"))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// `git merge-file -p` of three texts; returns `(merged, conflicts)`.
fn merge_file_text(base: &str, ours: &str, theirs: &str) -> Result<(String, usize), String> {
    let dir = PrivateTempDir::new("rk-served-surface-merge")?;
    merge_file_in(dir.path(), base, ours, theirs)
}

fn merge_file_in(
    dir: &Path,
    base: &str,
    ours: &str,
    theirs: &str,
) -> Result<(String, usize), String> {
    let mut paths = Vec::with_capacity(3);
    for (name, text) in [("ours", ours), ("base", base), ("theirs", theirs)] {
        let p = dir.join(name);
        // `git merge-file` merges lines: end every side with a newline.
        std::fs::write(&p, format!("{text}\n"))
            .map_err(|e| format!("write {}: {e}", p.display()))?;
        paths.push(p);
    }
    let out = Command::new("git")
        .arg("merge-file")
        .arg("-p")
        .args(["-L", "ours", "-L", "base", "-L", "theirs"])
        .args(&paths)
        .output()
        .map_err(|e| format!("run git merge-file: {e}"))?;
    // Exit status: the number of conflicts (capped at 127), negative
    // (255) on error.
    let code = out.status.code().ok_or("git merge-file was killed")?;
    if !(0..128).contains(&code) {
        return Err(format!(
            "git merge-file failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut text = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
    if text.ends_with('\n') {
        text.pop();
    }
    Ok((text, usize::try_from(code).unwrap_or(usize::MAX)))
}

/// Options of `cargo xtask regen-surface`.
#[derive(Debug, Default)]
pub struct Options {
    /// Repository root (default: current directory).
    pub root: Option<PathBuf>,
    /// Compare instead of writing.
    pub check: bool,
    /// Served snapshot to prune with.
    pub served: Option<PathBuf>,
    /// Boot the server (Rust served-surface test) to get the snapshot.
    pub boot: bool,
    /// `--merge <base> <ours> <theirs>` (git merge driver mode).
    pub merge: Option<[PathBuf; 3]>,
    /// Resolve a conflicted fixture from the git index stages.
    pub resolve: bool,
    /// Register the git merge driver in the clone's config.
    pub install_merge_driver: bool,
}

/// Usage of `cargo xtask regen-surface`.
pub const USAGE: &str = "\
Usage: cargo xtask regen-surface [--check] [--served <snapshot.json> | --boot] [--root <dir>]
       cargo xtask regen-surface --merge <base> <ours> <theirs>
       cargo xtask regen-surface --resolve [--root <dir>]
       cargo xtask regen-surface --install-merge-driver [--root <dir>]

Regenerates the `missing` list of tools/served-surface/surface.json
(canonical: sorted, unique, upstream keys only). Prune-only: --served /
--boot drop every served key; nothing is ever added. --check fails instead
of writing when the file is not its own regeneration. --merge is the git
merge driver (set-wise 3-way merge of `missing`); --resolve does the same
from the index stages of a conflicted merge; --install-merge-driver
registers the driver in this clone (`git config`).
";

/// Parses `regen-surface` arguments (`Ok(None)`: help requested).
///
/// # Errors
/// Unknown flag or missing value.
pub fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match a.as_str() {
            "--check" => o.check = true,
            "--boot" => o.boot = true,
            "--resolve" => o.resolve = true,
            "--install-merge-driver" => o.install_merge_driver = true,
            "--served" => o.served = Some(value("--served")?),
            "--root" => o.root = Some(value("--root")?),
            "--merge" => {
                let base = value("--merge")?;
                let ours = value("--merge")?;
                let theirs = value("--merge")?;
                o.merge = Some([base, ours, theirs]);
            }
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown option `{other}` for `regen-surface`")),
        }
    }
    if o.boot && o.served.is_some() {
        return Err("`--boot` and `--served` are exclusive".to_owned());
    }
    let modes = usize::from(o.merge.is_some())
        + usize::from(o.resolve)
        + usize::from(o.install_merge_driver);
    if modes > 1 || (modes == 1 && (o.check || o.boot || o.served.is_some())) {
        return Err("`--merge`, `--resolve` and `--install-merge-driver` stand alone".to_owned());
    }
    Ok(Some(o))
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn git(root: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("run git {args:?}: {e}"))
}

/// Runs the Rust served-surface test with [`SERVED_OUT_ENV`] set and returns
/// the snapshot it wrote (its pass/fail status is irrelevant here: a fixture
/// that still lists a served key fails it by design).
fn boot_snapshot(root: &Path) -> Result<String, String> {
    let dir = PrivateTempDir::new("rk-served-surface-boot")?;
    let out = dir.path().join("snapshot.json");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .current_dir(root)
        .env(SERVED_OUT_ENV, &out)
        .args([
            "test",
            "--locked",
            "-p",
            "rustkube-server-single",
            "--test",
            "suite",
            "--",
            "served_surface::served_surface_matches_upstream_for_done_nodes",
            "--exact",
        ])
        .status()
        .map_err(|e| format!("run cargo test: {e}"))?;
    let snapshot = std::fs::read_to_string(&out).map_err(|e| {
        format!(
            "the served-surface test (exit {status}) wrote no snapshot to {}: {e}",
            out.display()
        )
    })?;
    Ok(snapshot)
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

/// `--merge <base> <ours> <theirs>`: the git merge driver (writes `ours`).
fn run_merge(base: &Path, ours: &Path, theirs: &Path) -> Result<String, String> {
    let m = merge3(&read(base)?, &read(ours)?, &read(theirs)?)?;
    write(ours, &m.text)?;
    if m.conflicts > 0 {
        return Err(format!(
            "{SURFACE_PATH}: {} conflict(s) above `missing` (upstream/owners); resolve them by hand",
            m.conflicts
        ));
    }
    Ok(format!(
        "{SURFACE_PATH}: merged (`missing` merged set-wise)"
    ))
}

/// `--install-merge-driver`: registers [`MERGE_DRIVER`] in the clone.
fn run_install(root: &Path) -> Result<String, String> {
    let entries = [
        (
            "name",
            "RustKube served-surface fixture (set-wise `missing`)",
        ),
        ("driver", MERGE_DRIVER_COMMAND),
    ];
    for (key, value) in entries {
        let cfg = format!("merge.{MERGE_DRIVER}.{key}");
        let out = git(root, &["config", &cfg, value])?;
        if !out.status.success() {
            return Err(format!(
                "git config {cfg}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    Ok(format!(
        "installed git merge driver `{MERGE_DRIVER}` ({MERGE_DRIVER_COMMAND})"
    ))
}

/// One index stage of the fixture (stage 1, the base, may be absent).
fn index_stage(root: &Path, n: u8) -> Result<String, String> {
    let out = git(root, &["show", &format!(":{n}:{SURFACE_PATH}")])?;
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    } else if n == 1 {
        Ok(String::new())
    } else {
        Err(format!(
            "{SURFACE_PATH} has no index stage {n}: not in a conflicted merge ({})",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// `--resolve`: merges the index stages of a conflicted fixture.
fn run_resolve(root: &Path) -> Result<String, String> {
    let m = merge3(
        &index_stage(root, 1)?,
        &index_stage(root, 2)?,
        &index_stage(root, 3)?,
    )?;
    write(&root.join(SURFACE_PATH), &m.text)?;
    if m.conflicts > 0 {
        return Err(format!(
            "{SURFACE_PATH}: `missing` merged, but {} conflict(s) above it need a hand resolution",
            m.conflicts
        ));
    }
    Ok(format!(
        "{SURFACE_PATH}: resolved; now `git add {SURFACE_PATH}`"
    ))
}

/// Regeneration in place (or `--check`).
fn run_regen(root: &Path, o: &Options) -> Result<String, String> {
    let path = root.join(SURFACE_PATH);
    let text = read(&path)?;
    let served = if o.boot {
        Some(served_keys(&boot_snapshot(root)?)?)
    } else if let Some(p) = &o.served {
        Some(served_keys(&read(p)?)?)
    } else {
        None
    };
    let out = regen(&text, served.as_ref())?;
    let before = parse(&text, SURFACE_PATH)?.missing;
    let after = parse(&out, SURFACE_PATH)?.missing;
    let removed: Vec<&String> = before.iter().filter(|k| !after.contains(*k)).collect();
    if out == text {
        return Ok(format!(
            "{SURFACE_PATH}: up to date ({} missing)",
            after.len()
        ));
    }
    if o.check {
        let how = if served.is_some() {
            "cargo xtask regen-surface --boot` (or `--served <snapshot>`)"
        } else {
            "cargo xtask regen-surface`"
        };
        return Err(format!(
            "{SURFACE_PATH} is not its own regeneration (would drop {removed:?}); run `{how}"
        ));
    }
    write(&path, &out)?;
    Ok(format!(
        "{SURFACE_PATH}: regenerated ({} missing; dropped {removed:?})",
        after.len()
    ))
}

/// Runs `cargo xtask regen-surface` and returns a one-line report.
///
/// # Errors
/// Any failure; with `check`, a fixture that differs from its regeneration.
pub fn run(o: &Options) -> Result<String, String> {
    let root = o.root.clone().unwrap_or_else(|| PathBuf::from("."));
    if let Some([base, ours, theirs]) = &o.merge {
        run_merge(base, ours, theirs)
    } else if o.install_merge_driver {
        run_install(&root)
    } else if o.resolve {
        run_resolve(&root)
    } else {
        run_regen(&root, o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(missing: &[&str], owners: &str) -> String {
        let doc = format!(
            "{{\n  \"upstream\": {{\n    \"resources\": {{\n      \"v1\": {{\n        \"pods\": {{}},\n        \"pods/log\": {{}},\n        \"services\": {{}}\n      }},\n      \"batch/v1\": {{\n        \"cronjobs\": {{}},\n        \"jobs\": {{}}\n      }}\n    }}\n  }},\n  \"owners\": {{\n    \"v1\": {{\n      \"*\": \"{owners}\"\n    }}\n  }},"
        );
        let set: BTreeSet<String> = missing.iter().map(|s| (*s).to_owned()).collect();
        render(&doc, &set).unwrap()
    }

    fn missing_of(text: &str) -> Vec<String> {
        parse(text, "t").unwrap().missing
    }

    #[test]
    fn render_matches_python_json_dumps_layout() {
        let t = fixture(&["v1/pods/log", "batch/v1/cronjobs"], "n");
        assert!(t.ends_with(
            "  },\n  \"missing\": [\n    \"batch/v1/cronjobs\",\n    \"v1/pods/log\"\n  ]\n}\n"
        ));
        assert!(fixture(&[], "n").ends_with("  },\n  \"missing\": []\n}\n"));
        assert_eq!(regen(&t, None).unwrap(), t);
    }

    #[test]
    fn regen_canonicalizes_and_rejects_unknown_keys() {
        let t = fixture(&["v1/pods/log"], "n").replace(
            "\"v1/pods/log\"",
            "\"v1/services\",\n    \"v1/pods/log\",\n    \"v1/services\"",
        );
        assert_eq!(
            missing_of(&regen(&t, None).unwrap()),
            ["v1/pods/log", "v1/services"]
        );
        let bad = fixture(&["v1/pods/log"], "n").replace("v1/pods/log", "v1/widgets");
        assert!(regen(&bad, None).unwrap_err().contains("v1/widgets"));
        let conflicted = fixture(&["v1/pods/log"], "n").replace(
            "    \"v1/pods/log\"\n",
            "<<<<<<< ours\n    \"v1/pods/log\"\n=======\n>>>>>>> theirs\n",
        );
        assert!(regen(&conflicted, None).unwrap_err().contains("--resolve"));
    }

    #[test]
    fn an_addons_section_is_kept_verbatim_and_other_keys_are_refused() {
        let t = fixture(&["v1/pods/log"], "n").replace(
            "  \"owners\": {",
            "  \"addons\": {\n    \"metrics.k8s.io/v1beta1\": {\n      \"reason\": \"r\"\n    }\n  },\n  \"owners\": {",
        );
        let served: BTreeSet<String> = ["v1/pods/log", "metrics.k8s.io/v1beta1/nodes"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let out = regen(&t, Some(&served)).unwrap();
        assert!(out.contains("\"addons\": {\n    \"metrics.k8s.io/v1beta1\""));
        assert!(missing_of(&out).is_empty());
        let other = t.replace("\"addons\"", "\"ledger\"");
        assert!(
            regen(&other, None)
                .unwrap_err()
                .contains("optional `addons`")
        );
    }

    #[test]
    fn served_prune_only_removes() {
        let t = fixture(&["batch/v1/cronjobs", "v1/pods/log"], "n");
        let served: BTreeSet<String> = ["v1/pods", "v1/pods/log", "v1/services", "batch/v1/jobs"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        // `batch/v1/jobs` is served and not missing; `v1/pods/log` is served
        // and was missing: dropped. Nothing is ever added — even though
        // `batch/v1/cronjobs` and no other key are unserved.
        assert_eq!(
            missing_of(&regen(&t, Some(&served)).unwrap()),
            ["batch/v1/cronjobs"]
        );
        let served_less: BTreeSet<String> = ["v1/pods"].iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            missing_of(&regen(&t, Some(&served_less)).unwrap()),
            ["batch/v1/cronjobs", "v1/pods/log"]
        );
    }

    #[test]
    fn served_keys_reads_both_snapshot_shapes() {
        let snap = r#"{"coreVersions":["v1"],"groups":[],"resources":{"v1":{"pods":{},"pods/log":{}},"batch/v1":{"jobs":{}}}}"#;
        let k = served_keys(snap).unwrap();
        assert_eq!(k.len(), 3);
        assert!(k.contains("v1/pods/log") && k.contains("batch/v1/jobs"));
        assert!(served_keys(r#"{"resources":{}}"#).is_err());
    }

    #[test]
    fn merge_drops_lines_deleted_on_either_side() {
        let o = fixture(&["batch/v1/cronjobs", "v1/pods/log", "v1/services"], "n");
        let a = fixture(&["batch/v1/cronjobs", "v1/services"], "n");
        let b = fixture(&["batch/v1/cronjobs", "v1/pods/log"], "n");
        let m = merge3(&o, &a, &b).unwrap();
        assert_eq!(m.conflicts, 0);
        assert_eq!(m.text, fixture(&["batch/v1/cronjobs"], "n"));
        // Both delete the same line, and adjacent lines: still clean.
        let m = merge3(
            &o,
            &fixture(&["v1/services"], "n"),
            &fixture(&["batch/v1/cronjobs"], "n"),
        )
        .unwrap();
        assert_eq!(m.text, fixture(&[], "n"));
    }

    #[test]
    fn merge_keeps_a_deliberate_reopen() {
        let o = fixture(&["batch/v1/cronjobs"], "n");
        let a = fixture(&["batch/v1/cronjobs", "v1/pods/log"], "n");
        let b = fixture(&[], "n");
        assert_eq!(
            merge3(&o, &a, &b).unwrap().text,
            fixture(&["v1/pods/log"], "n")
        );
        // Added on both sides from an absent base.
        assert_eq!(merge3("", &a, &b).unwrap().text, a);
    }

    #[test]
    fn merge_takes_the_one_sided_head_change_and_reports_real_conflicts() {
        let o = fixture(&["v1/pods/log"], "old");
        let a = fixture(&[], "old");
        let b = fixture(&["v1/pods/log"], "new");
        assert_eq!(merge3(&o, &a, &b).unwrap().text, fixture(&[], "new"));
        let c = fixture(&["v1/pods/log"], "other");
        let m = merge3(&o, &b, &c).unwrap();
        assert_eq!(m.conflicts, 1);
        assert!(m.text.contains("<<<<<<< ours"));
        // Even non-overlapping two-sided edits outside `missing` (`upstream`
        // vs `owners`) must conflict rather than silently auto-merge.
        let upstream_edit = o.replace("\"jobs\": {}", "\"jobs\": {},\n        \"extra\": {}");
        let m2 = merge3(&o, &upstream_edit, &b).unwrap();
        assert!(m2.conflicts >= 1, "divergent metadata must conflict");
    }

    #[test]
    fn args_are_validated() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(parse_args(&s(&["--check"])).unwrap().unwrap().check);
        assert!(parse_args(&s(&["--boot", "--served", "x"])).is_err());
        assert!(parse_args(&s(&["--merge", "a", "b"])).is_err());
        assert!(parse_args(&s(&["--merge", "a", "b", "c", "--check"])).is_err());
        assert!(parse_args(&s(&["--help"])).unwrap().is_none());
        assert!(parse_args(&s(&["--nope"])).is_err());
    }
}
