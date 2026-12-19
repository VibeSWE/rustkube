//! Strict no-markdown guardrail (`cargo xtask doc-lint`).
//!
//! Enforces RustKube's root-only Markdown policy:
//! * **ONLY** exact root `AGENTS.md`, exact root `README.md`, and Markdown under
//!   the GitHub Pages content root [`GITHUB_PAGES_MARKDOWN_ROOT`] may ever be
//!   created, modified, or renamed.
//! * All existing historical `docs/**/*.md` files are frozen in place (error if
//!   modified, renamed, or deleted).
//! * Any newly created `*.md` or `*.markdown` file (case-insensitive) anywhere
//!   else in the repository is rejected with a blocking ERROR.
//!
//! Inspects git diff against `--base-ref` / `CI_BASE_REF` when provided
//! (`git diff --name-status <base>...HEAD` + staged + unstaged + untracked
//! files), falling back cleanly to `HEAD` (`HEAD^1..HEAD` when a parent exists)
//! + staged + unstaged + untracked files when running locally without a base ref.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Exact root-relative Markdown paths allowed to be created or modified.
pub const ALLOWED_MARKDOWN_PATHS: &[&str] = &["AGENTS.md", "README.md"];

/// Repository directory published to GitHub Pages by
/// `.github/workflows/dashboard.yml`.
///
/// Markdown under this prefix is site content, not a standalone repository
/// document, so it may be created or edited freely.
pub const GITHUB_PAGES_MARKDOWN_ROOT: &str = "dashboard/";

/// Options controlling a `cargo xtask doc-lint` run.
#[derive(Clone, Debug)]
pub struct DocLintOptions {
    /// Repository root directory (or any subdirectory inside the git repo).
    pub root: PathBuf,
    /// Optional base git ref (e.g. PR base SHA or `origin/main`).
    ///
    /// When `Some`, inspects `<base>...HEAD` plus staged, unstaged, and
    /// untracked files. When `None`, inspects `HEAD` (`HEAD^1..HEAD` if a
    /// parent commit exists) plus staged, unstaged, and untracked files.
    pub base_ref: Option<String>,
}

impl Default for DocLintOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            base_ref: None,
        }
    }
}

/// Where a changed path was observed by `doc-lint`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ChangeSource {
    /// Committed diff (`<base>...HEAD` or `HEAD^1..HEAD`).
    Committed,
    /// Staged index diff (`git diff --cached`).
    Staged,
    /// Unstaged working-tree diff (`git diff`).
    Unstaged,
    /// Untracked working-tree file (`git ls-files --others --exclude-standard`).
    Untracked,
}

impl fmt::Display for ChangeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Committed => f.write_str("committed"),
            Self::Staged => f.write_str("staged"),
            Self::Unstaged => f.write_str("unstaged"),
            Self::Untracked => f.write_str("untracked"),
        }
    }
}

/// A single changed path observed from git.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ChangedFile {
    /// Where the change was observed.
    pub source: ChangeSource,
    /// Raw git status token (e.g. `A`, `M`, `D`, `R100`, `C100`, `??`).
    pub status: String,
    /// Normalized repo-relative path (new path for renames/copies).
    pub path: String,
    /// Original normalized repo-relative path for renames (`R*`) and copies (`C*`).
    pub old_path: Option<String>,
}

/// A blocking no-markdown policy violation.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DocViolation {
    /// Where the violation was observed.
    pub source: ChangeSource,
    /// Raw git status code (`A`, `M`, `D`, `R100`, `??`, ...).
    pub status: String,
    /// Offending normalized repo-relative path.
    pub path: String,
    /// Original normalized repo-relative path for renames/copies, if any.
    pub old_path: Option<String>,
    /// Human-readable explanation and remediation guidance.
    pub message: String,
}

impl fmt::Display for DocViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(old) = self.old_path.as_deref() {
            write!(
                f,
                "[{}:{}] {} -> {}: {}",
                self.source, self.status, old, self.path, self.message
            )
        } else {
            write!(
                f,
                "[{}:{}] {}: {}",
                self.source, self.status, self.path, self.message
            )
        }
    }
}

/// Complete report produced by [`run_doc_lint`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DocLintReport {
    /// Resolved git repository root.
    pub repo_root: PathBuf,
    /// Effective base ref checked, if any.
    pub base_ref: Option<String>,
    /// Total distinct changed-file entries inspected across git sources.
    pub checked_changes: usize,
    /// Blocking violations found (empty when clean).
    pub violations: Vec<DocViolation>,
}

impl DocLintReport {
    /// Returns `true` when zero violations were found.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }

    /// Formats a concise human-readable summary for stdout/stderr.
    #[must_use]
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        let scope = self.base_ref.as_deref().map_or_else(
            || "HEAD + working tree".to_owned(),
            |b| format!("{b}...HEAD + working tree"),
        );
        if self.violations.is_empty() {
            let _ = writeln!(
                out,
                "doc-lint OK ({scope}): {} change(s) checked, 0 markdown policy violation(s) (allowed: AGENTS.md, README.md, dashboard/**/*.md)",
                self.checked_changes
            );
        } else {
            let _ = writeln!(
                out,
                "doc-lint FAILED ({scope}) with {} violation(s):",
                self.violations.len()
            );
            for v in &self.violations {
                let _ = writeln!(out, "  - {v}");
            }
            let _ = writeln!(
                out,
                "policy: ONLY root `AGENTS.md`, root `README.md`, and GitHub Pages content under `dashboard/` may be created or modified; historical `docs/**/*.md` files are frozen in place"
            );
        }
        out
    }
}

/// Normalizes a repo-relative path to forward slashes (`/`) with any leading
/// `./` segments stripped.
#[must_use]
pub fn normalize_repo_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_owned();
    }
    s
}

/// Returns `true` when `path` has a case-insensitive `.md` or `.markdown` suffix.
#[must_use]
pub fn is_markdown_path(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    let lower = norm.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".markdown")
}

/// Returns `true` for exact root `AGENTS.md`, exact root `README.md`, or
/// Markdown published as GitHub Pages content under
/// [`GITHUB_PAGES_MARKDOWN_ROOT`].
#[must_use]
pub fn is_allowed_markdown_path(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    if !is_markdown_path(&norm) {
        return false;
    }
    ALLOWED_MARKDOWN_PATHS.contains(&norm.as_str()) || is_under_pages_root(&norm)
}

/// Returns `true` when `norm` is a non-empty path below
/// [`GITHUB_PAGES_MARKDOWN_ROOT`] with no `.` or `..` component.
fn is_under_pages_root(norm: &str) -> bool {
    let Some(rest) = norm.strip_prefix(GITHUB_PAGES_MARKDOWN_ROOT) else {
        return false;
    };
    !rest.is_empty()
        && !rest
            .split('/')
            .any(|component| matches!(component, "." | ".."))
}

/// Returns `true` when `path` is a Lean 4, Lake, Charon, or Aeneas file
/// forbidden inside this public repository.
#[must_use]
pub fn is_forbidden_lean_path(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    if norm.split('/').any(|component| component == ".lake") {
        return true;
    }
    let file_name = norm.rsplit('/').next().unwrap_or("");
    if matches!(
        file_name,
        "lean-toolchain" | "lakefile.lean" | "lakefile.toml" | "lake-manifest.json"
    ) {
        return true;
    }
    let lower = norm.to_ascii_lowercase();
    lower.ends_with(".lean")
        || lower.ends_with(".olean")
        || lower.ends_with(".ilean")
        || lower.ends_with(".llbc")
        || lower.ends_with(".ullbc")
}

/// Checks a single [`ChangedFile`] against the strict no-markdown and no-Lean policies.
#[must_use]
pub fn check_changed_file(change: &ChangedFile) -> Option<DocViolation> {
    let path = normalize_repo_path(&change.path);
    let old_path = change.old_path.as_deref().map(normalize_repo_path);
    let status_code = change.status.chars().next().unwrap_or('?');

    if status_code != 'D' && is_forbidden_lean_path(&path) {
        return Some(DocViolation {
            source: change.source,
            status: change.status.clone(),
            path,
            old_path,
            message: "Lean 4 / Lake / Charon / Aeneas files are forbidden in the public repository; keep all Lean code in the private external repo".to_owned(),
        });
    }

    let new_disallowed = is_markdown_path(&path) && !is_allowed_markdown_path(&path);
    let old_disallowed = old_path
        .as_deref()
        .is_some_and(|old| is_markdown_path(old) && !is_allowed_markdown_path(old));

    if !new_disallowed && !old_disallowed {
        return None;
    }

    let message = match (status_code, old_disallowed, new_disallowed) {
        ('R', true, true) => {
            "frozen markdown file cannot be renamed and target markdown path is forbidden (only root `AGENTS.md`, `README.md`, and `dashboard/` Pages content are allowed)".to_owned()
        }
        ('R', true, false) => {
            "frozen markdown file cannot be renamed or moved (historical `docs/**/*.md` files must remain in place)".to_owned()
        }
        ('R' | 'C', false, true) => {
            "creating or renaming into a markdown file outside root `AGENTS.md` / `README.md` / `dashboard/` is forbidden".to_owned()
        }
        ('D', _, true) => {
            "deleting a frozen markdown file is forbidden (historical `docs/**/*.md` files must remain in place)".to_owned()
        }
        ('M' | 'T', _, true) => {
            "modifying a frozen markdown file is forbidden (only root `AGENTS.md`, `README.md`, and `dashboard/` Pages content may be edited)".to_owned()
        }
        ('A' | '?', _, true) => {
            "creating new markdown files is forbidden (only root `AGENTS.md`, `README.md`, and `dashboard/` Pages content are allowed; express contracts in Rust types, const asserts, tests, and doc-comments)".to_owned()
        }
        _ => {
            "markdown path violates root-only policy (only root `AGENTS.md`, `README.md`, and `dashboard/` Pages content may be created or modified)".to_owned()
        }
    };

    Some(DocViolation {
        source: change.source,
        status: change.status.clone(),
        path,
        old_path,
        message,
    })
}

/// Evaluates a slice of [`ChangedFile`] entries and returns sorted, deduplicated
/// blocking [`DocViolation`]s.
#[must_use]
pub fn evaluate_changes(changes: &[ChangedFile]) -> Vec<DocViolation> {
    let mut seen: BTreeSet<(ChangeSource, String, Option<String>, String)> = BTreeSet::new();
    let mut violations = Vec::new();
    for change in changes {
        if let Some(v) = check_changed_file(change) {
            let key = (
                v.source,
                v.path.clone(),
                v.old_path.clone(),
                v.status.clone(),
            );
            if seen.insert(key) {
                violations.push(v);
            }
        }
    }
    violations.sort();
    violations
}

/// Runs `doc-lint` against the git repository enclosing `opts.root`.
pub fn run_doc_lint(opts: &DocLintOptions) -> Result<DocLintReport, String> {
    let repo_root = resolve_git_toplevel(&opts.root)?;
    let base_ref = opts
        .base_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(ref b) = base_ref {
        if b.starts_with('-') {
            return Err(format!(
                "invalid `--base-ref` value `{b}` (must not start with `-`)"
            ));
        }
    }

    let mut changes = Vec::new();
    let has_head = git_ref_exists(&repo_root, "HEAD");

    if let Some(ref base) = base_ref {
        if !git_ref_exists(&repo_root, base) {
            return Err(format!(
                "`--base-ref` `{base}` does not resolve to a commit in `{}`",
                repo_root.display()
            ));
        }
        if has_head {
            let range = format!("{base}...HEAD");
            let out = run_git_bytes(&repo_root, &["diff", "--name-status", "-z", &range, "--"])?;
            changes.extend(parse_name_status_z(&out, ChangeSource::Committed));
        }
    } else if has_head && git_ref_exists(&repo_root, "HEAD^1") {
        let out = run_git_bytes(
            &repo_root,
            &["diff", "--name-status", "-z", "HEAD^1..HEAD", "--"],
        )?;
        changes.extend(parse_name_status_z(&out, ChangeSource::Committed));
    }

    // Staged changes (index vs HEAD, or empty tree on unborn branch).
    let staged_out = run_git_bytes(
        &repo_root,
        &["diff", "--cached", "--name-status", "-z", "--"],
    )?;
    changes.extend(parse_name_status_z(&staged_out, ChangeSource::Staged));

    // Unstaged working-tree changes (working tree vs index).
    let unstaged_out = run_git_bytes(&repo_root, &["diff", "--name-status", "-z", "--"])?;
    changes.extend(parse_name_status_z(&unstaged_out, ChangeSource::Unstaged));

    // Untracked non-ignored files.
    let untracked_out = run_git_bytes(
        &repo_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?;
    changes.extend(parse_nul_paths(&untracked_out, ChangeSource::Untracked));

    let checked_changes = changes.len();
    let violations = evaluate_changes(&changes);

    Ok(DocLintReport {
        repo_root,
        base_ref,
        checked_changes,
        violations,
    })
}

fn resolve_git_toplevel(root: &Path) -> Result<PathBuf, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|err| format!("failed to execute `git rev-parse --show-toplevel`: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "`git -C {} rev-parse --show-toplevel` failed ({}): {}",
            root.display(),
            out.status,
            stderr.trim()
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|err| format!("git toplevel path is not valid UTF-8: {err}"))?;
    Ok(PathBuf::from(text.trim()))
}

fn git_ref_exists(repo_root: &Path, git_ref: &str) -> bool {
    let commit_spec = format!("{git_ref}^{{commit}}");
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", "--quiet", &commit_spec])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_git_bytes(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .map_err(|err| format!("failed to execute `git {}`: {err}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "`git {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        ));
    }
    Ok(out.stdout)
}

/// Parses NUL-delimited `git diff --name-status -z` output.
#[must_use]
pub fn parse_name_status_z(raw: &[u8], source: ChangeSource) -> Vec<ChangedFile> {
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < parts.len() {
        let status_bytes = parts[i];
        if status_bytes.is_empty() {
            i += 1;
            continue;
        }
        let status = String::from_utf8_lossy(status_bytes).into_owned();
        let first = status.chars().next().unwrap_or('?');
        if matches!(first, 'R' | 'C') {
            if let (Some(old_b), Some(new_b)) = (parts.get(i + 1), parts.get(i + 2)) {
                out.push(ChangedFile {
                    source,
                    status,
                    path: normalize_repo_path(&String::from_utf8_lossy(new_b)),
                    old_path: Some(normalize_repo_path(&String::from_utf8_lossy(old_b))),
                });
                i += 3;
                continue;
            }
            break;
        }
        if let Some(path_b) = parts.get(i + 1) {
            out.push(ChangedFile {
                source,
                status,
                path: normalize_repo_path(&String::from_utf8_lossy(path_b)),
                old_path: None,
            });
            i += 2;
        } else {
            break;
        }
    }

    out
}

/// Parses NUL-delimited `git ls-files -z` path output.
#[must_use]
pub fn parse_nul_paths(raw: &[u8], source: ChangeSource) -> Vec<ChangedFile> {
    raw.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|b| ChangedFile {
            source,
            status: "??".to_owned(),
            path: normalize_repo_path(&String::from_utf8_lossy(b)),
            old_path: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_and_markdown_detection() {
        assert!(is_markdown_path("AGENTS.md"));
        assert!(is_markdown_path("README.md"));
        assert!(is_markdown_path("docs/foo.MD"));
        assert!(is_markdown_path("docs\\nested\\bar.Markdown"));
        assert!(is_markdown_path("./notes.MARKDOWN"));
        assert!(!is_markdown_path("docs/build-graph/graph.yaml"));
        assert!(!is_markdown_path("crates/xtask/src/doc_lint.rs"));

        assert!(is_allowed_markdown_path("AGENTS.md"));
        assert!(is_allowed_markdown_path("./AGENTS.md"));
        assert!(is_allowed_markdown_path("README.md"));
        assert!(is_allowed_markdown_path("./README.md"));

        assert!(is_allowed_markdown_path("dashboard/docs/quickstart.md"));
        assert!(is_allowed_markdown_path("./dashboard/README.MD"));
        assert!(!is_allowed_markdown_path("dashboard"));
        assert!(!is_allowed_markdown_path("dashboard/app.js"));
        assert!(!is_allowed_markdown_path("dashboard/../notes.md"));
        assert!(!is_allowed_markdown_path("dashboardx/notes.md"));
        assert!(!is_allowed_markdown_path("site/dashboard/notes.md"));

        assert!(!is_allowed_markdown_path("agents.md"));
        assert!(!is_allowed_markdown_path("readme.md"));
        assert!(!is_allowed_markdown_path("AGENTS.MD"));
        assert!(!is_allowed_markdown_path("crates/foo/README.md"));
        assert!(!is_allowed_markdown_path("docs/architecture/decisions.md"));
        assert!(!is_allowed_markdown_path("notes.md"));
    }

    #[test]
    fn parses_name_status_z_including_renames() {
        let raw = b"A\0docs/x.md\0M\0README.md\0R100\0docs/old.md\0docs/new.txt\0";
        let parsed = parse_name_status_z(raw, ChangeSource::Committed);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].status, "A");
        assert_eq!(parsed[0].path, "docs/x.md");
        assert_eq!(parsed[0].old_path, None);
        assert_eq!(parsed[1].status, "M");
        assert_eq!(parsed[1].path, "README.md");
        assert_eq!(parsed[2].status, "R100");
        assert_eq!(parsed[2].old_path.as_deref(), Some("docs/old.md"));
        assert_eq!(parsed[2].path, "docs/new.txt");

        let violations = evaluate_changes(&parsed);
        assert_eq!(violations.len(), 2);
        assert!(violations.iter().any(|v| v.path == "docs/x.md"));
        assert!(
            violations
                .iter()
                .any(|v| v.old_path.as_deref() == Some("docs/old.md"))
        );
    }

    #[test]
    fn github_pages_markdown_is_allowed_but_frozen_docs_stay_frozen() {
        let allowed = [
            ChangedFile {
                source: ChangeSource::Untracked,
                status: "??".to_owned(),
                path: "dashboard/docs/index.md".to_owned(),
                old_path: None,
            },
            ChangedFile {
                source: ChangeSource::Staged,
                status: "M".to_owned(),
                path: "dashboard/README.md".to_owned(),
                old_path: None,
            },
            ChangedFile {
                source: ChangeSource::Committed,
                status: "R100".to_owned(),
                path: "dashboard/docs/renamed.md".to_owned(),
                old_path: Some("dashboard/docs/original.md".to_owned()),
            },
        ];
        assert!(evaluate_changes(&allowed).is_empty());

        let blocked = [
            ChangedFile {
                source: ChangeSource::Committed,
                status: "A".to_owned(),
                path: "notes/guide.md".to_owned(),
                old_path: None,
            },
            ChangedFile {
                source: ChangeSource::Committed,
                status: "R100".to_owned(),
                path: "dashboard/old.md".to_owned(),
                old_path: Some("docs/architecture/overview.md".to_owned()),
            },
        ];
        let violations = evaluate_changes(&blocked);
        assert_eq!(violations.len(), 2);
        assert!(violations.iter().any(|v| v.path == "notes/guide.md"));
        assert!(
            violations
                .iter()
                .any(|v| v.old_path.as_deref() == Some("docs/architecture/overview.md"))
        );
    }
}
