//! CNCF Conformance Ratchet Ledger (`conformance/ledger.toml`) parser & validator.
//!
//! Enforces ADR-012 / Track 10 §3:
//! * Schema integrity (`schema_version == 1`, pinned `kubernetes_version`,
//!   native Protobuf `wire_content_type`, unique test IDs, valid statuses).
//! * Monotonic pass-only ratcheting: once a test reaches `status = "pass"`, no
//!   subsequent PR may regress it to `"pending"` or `"fail"`, or remove it.
//! * Zero `"fail"` entries allowed in a checked-in ledger.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Supported `schema_version` of `conformance/ledger.toml`.
pub const EXPECTED_SCHEMA_VERSION: u32 = 1;

/// Required Kubernetes wire content type for conformance runs (Track 10 §3).
pub const REQUIRED_WIRE_CONTENT_TYPE: &str = "application/vnd.kubernetes.protobuf";

/// Status of an upstream CNCF Conformance test in `conformance/ledger.toml`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TestStatus {
    /// Test passes on RustKube; locked by the monotonic pass-only ratchet.
    Pass,
    /// Test is not yet implemented/passing.
    Pending,
    /// Test failed a run; forbidden in any merged ledger and always a failure.
    Fail,
}

impl TestStatus {
    /// Parses a ledger status string (`"pass"`, `"pending"`, `"fail"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "pass" => Ok(Self::Pass),
            "pending" => Ok(Self::Pending),
            "fail" => Ok(Self::Fail),
            other => Err(format!(
                "invalid test status `{other}` (expected \"pass\", \"pending\", or \"fail\")"
            )),
        }
    }
}

impl fmt::Display for TestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => f.write_str("pass"),
            Self::Pending => f.write_str("pending"),
            Self::Fail => f.write_str("fail"),
        }
    }
}

/// Single test entry under `[[tests]]` in `conformance/ledger.toml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestEntry {
    /// Upstream CNCF Conformance test name/ID.
    pub id: String,
    /// Current conformance status.
    pub status: TestStatus,
    /// Optional owning architecture track or crate name.
    pub track: String,
    /// Optional owner for triage.
    pub owner: String,
    /// Optional commit SHA or ISO date when the test first passed.
    pub since: String,
    /// Optional short human note.
    pub notes: String,
}

/// Parsed representation of `conformance/ledger.toml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceLedger {
    /// Ledger format schema version (currently `1`).
    pub schema_version: u32,
    /// Target upstream Kubernetes version (e.g., `"v1.37.3"`).
    pub kubernetes_version: String,
    /// Wire content type enforced for Sonobuoy/e2e runs.
    pub wire_content_type: String,
    /// Ordered list of conformance test entries.
    pub tests: Vec<TestEntry>,
}

/// A single validation or ratchet regression error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerViolation {
    /// Human-readable error message.
    pub message: String,
}

impl fmt::Display for LedgerViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Summary statistics from a successful ratchet comparison.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RatchetSummary {
    /// Total entries in the candidate ledger.
    pub total: usize,
    /// Number of passing tests in the candidate ledger.
    pub passed: usize,
    /// Number of pending tests in the candidate ledger.
    pub pending: usize,
    /// Number of tests newly promoted to `pass` relative to baseline.
    pub newly_passed: usize,
}

/// Reads and parses a ledger file from disk.
pub fn load_ledger(path: &Path) -> Result<ConformanceLedger, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read ledger `{}`: {err}", path.display()))?;
    parse_ledger(&raw)
}

/// Default header comment block emitted at the top of `conformance/ledger.toml`.
pub const DEFAULT_LEDGER_HEADER: &str = "\
# RustKube CNCF Conformance Ratchet Ledger (ADR-012 / Track 10 §3)
#
# Monotonic pass-only invariant:
#   Once a test reaches status = \"pass\", no subsequent PR may regress it to
#   \"pending\" or \"fail\", or delete its entry. Enforced on every PR by:
#     cargo xtask ledger-check   (alias: cargo xtask conformance-check)
#
# Wire transport:
#   All conformance runs MUST use native Kubernetes Protobuf
#   (`application/vnd.kubernetes.protobuf`); forcing JSON is prohibited.";

/// Formats a string as a TOML basic string literal (`"..."`), escaping all
/// quotes, backslashes, and control characters so arbitrary upstream Ginkgo
/// test names round-trip losslessly through [`parse_ledger`].
pub fn format_toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Serializes a [`ConformanceLedger`] into canonical deterministic TOML.
///
/// Every non-empty optional metadata field (`track`, `owner`, `since`, `notes`)
/// is written in stable field order so diffs stay minimal and readable.
pub fn format_ledger(ledger: &ConformanceLedger, header_comments: Option<&str>) -> String {
    let mut out = String::new();
    let header = header_comments.unwrap_or(DEFAULT_LEDGER_HEADER);
    for line in header.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            out.push('\n');
        } else if trimmed.starts_with('#') {
            out.push_str(trimmed);
            out.push('\n');
        } else {
            out.push_str("# ");
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    if !header.is_empty() {
        out.push('\n');
    }

    let _ = writeln!(out, "schema_version = {}", ledger.schema_version);
    let _ = writeln!(
        out,
        "kubernetes_version = {}",
        format_toml_string(&ledger.kubernetes_version)
    );
    let _ = writeln!(
        out,
        "wire_content_type = {}",
        format_toml_string(&ledger.wire_content_type)
    );

    if ledger.tests.is_empty() {
        out.push_str("\ntests = []\n");
        return out;
    }

    for entry in &ledger.tests {
        out.push_str("\n[[tests]]\n");
        let _ = writeln!(out, "id = {}", format_toml_string(&entry.id));
        let _ = writeln!(
            out,
            "status = {}",
            format_toml_string(&entry.status.to_string())
        );
        if !entry.track.is_empty() {
            let _ = writeln!(out, "track = {}", format_toml_string(&entry.track));
        }
        if !entry.owner.is_empty() {
            let _ = writeln!(out, "owner = {}", format_toml_string(&entry.owner));
        }
        if !entry.since.is_empty() {
            let _ = writeln!(out, "since = {}", format_toml_string(&entry.since));
        }
        if !entry.notes.is_empty() {
            let _ = writeln!(out, "notes = {}", format_toml_string(&entry.notes));
        }
    }

    out
}

/// Extracts the leading comment header block (lines preceding the first
/// non-blank, non-comment TOML statement) from a raw ledger file.
///
/// Returns `None` if the ledger has no leading `#` comment lines.
pub fn extract_leading_comments(raw: &str) -> Option<String> {
    let mut lines: Vec<&str> = Vec::new();
    let mut saw_comment = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if saw_comment {
                lines.push("");
            }
            continue;
        }
        if trimmed.starts_with('#') {
            saw_comment = true;
            lines.push(line.trim_end());
        } else {
            break;
        }
    }

    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }

    if saw_comment {
        Some(lines.join("\n"))
    } else {
        None
    }
}

/// Reads the leading comment header block from an existing ledger file on disk.
///
/// Returns `None` if the file does not exist, cannot be read, or has no leading
/// `#` comment header.
pub fn read_leading_comments(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    extract_leading_comments(&raw)
}

/// Formats, round-trip verifies, and atomically writes a [`ConformanceLedger`]
/// to `path` (unique sibling temp file + `sync_all` + `rename`).
///
/// When `header_comments` is `None` and `path` already exists with a leading
/// comment header block (such as an upstream tarball SHA-256 provenance block),
/// that existing header is preserved verbatim.
pub fn write_ledger(
    path: &Path,
    ledger: &ConformanceLedger,
    header_comments: Option<&str>,
) -> Result<(), String> {
    let preserved_header = if header_comments.is_none() {
        read_leading_comments(path)
    } else {
        None
    };
    let effective_header = header_comments.or(preserved_header.as_deref());
    let rendered = format_ledger(ledger, effective_header);
    let reparsed = parse_ledger(&rendered).map_err(|err| {
        format!("internal error: serialized ledger failed round-trip parse: {err}")
    })?;
    if &reparsed != ledger {
        return Err("internal error: serialized ledger did not round-trip identically".to_owned());
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create parent directory `{}`: {err}",
            parent.display()
        )
    })?;

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ledger.toml");
    let pid = std::process::id();

    let (tmp_path, mut tmp_file) = create_unique_sibling_file(parent, base_name, pid)?;

    let write_res = (|| -> Result<(), String> {
        tmp_file.write_all(rendered.as_bytes()).map_err(|err| {
            format!(
                "failed to write temporary ledger `{}`: {err}",
                tmp_path.display()
            )
        })?;
        tmp_file.sync_all().map_err(|err| {
            format!(
                "failed to fsync temporary ledger `{}`: {err}",
                tmp_path.display()
            )
        })?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace ledger `{}`: {err}",
            path.display()
        ));
    }

    // Best-effort parent directory fsync for crash durability on Unix.
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn create_unique_sibling_file(
    parent: &Path,
    base_name: &str,
    pid: u32,
) -> Result<(PathBuf, fs::File), String> {
    for _ in 0..1000 {
        let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{base_name}.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temporary ledger file `{}`: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted unique temporary ledger filenames in `{}`",
        parent.display()
    ))
}

/// Loads a baseline ledger from a git ref (`git show <git_ref>:<rel_path>`).
///
/// Normalizes absolute `rel_path` values against the enclosing repository root
/// so `--base-ref` cannot silently become a no-op. Returns `Ok(None)` only if
/// the file genuinely did not exist at `<git_ref>` yet.
pub fn load_ledger_from_git_ref(
    git_ref: &str,
    rel_path: &Path,
) -> Result<Option<ConformanceLedger>, String> {
    if git_ref.trim().is_empty() {
        return Err("`--base-ref` must not be empty".to_owned());
    }

    let probe_dir = rel_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists());
    let mut top_cmd = Command::new("git");
    if let Some(dir) = probe_dir {
        top_cmd.arg("-C").arg(dir);
    }
    let top_out = top_cmd
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|err| format!("failed to invoke `git rev-parse --show-toplevel`: {err}"))?;
    if !top_out.status.success() {
        let stderr = String::from_utf8_lossy(&top_out.stderr);
        return Err(format!(
            "`git rev-parse --show-toplevel` failed ({}): {}",
            top_out.status,
            stderr.trim()
        ));
    }
    let repo_root_str = String::from_utf8(top_out.stdout)
        .map_err(|err| format!("git toplevel is not valid UTF-8: {err}"))?;
    let repo_root = Path::new(repo_root_str.trim());

    let normalized_rel = if rel_path.is_absolute() {
        let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let canon_file = fs::canonicalize(rel_path).unwrap_or_else(|_| rel_path.to_path_buf());
        canon_file
            .strip_prefix(&canon_root)
            .map(Path::to_path_buf)
            .map_err(|_| {
                format!(
                    "ledger path `{}` is outside git repository `{}`",
                    rel_path.display(),
                    canon_root.display()
                )
            })?
    } else {
        rel_path.to_path_buf()
    };

    let spec = format!("{git_ref}:{}", normalized_rel.display());
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", "--end-of-options", &spec])
        .output()
        .map_err(|err| format!("failed to invoke `git show {spec}`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("does not exist")
            || stderr.contains("exists on disk, but not in")
            || stderr.contains("Path '")
            || stderr.contains("Not a valid object name")
        {
            return Ok(None);
        }
        return Err(format!(
            "`git show {spec}` failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let raw = String::from_utf8(output.stdout)
        .map_err(|err| format!("ledger at `{spec}` is not valid UTF-8: {err}"))?;
    parse_ledger(&raw).map(Some)
}

/// Parses a `conformance/ledger.toml` document without external TOML crates.
///
/// Supports top-level key/value pairs (`schema_version`, `kubernetes_version`,
/// `wire_content_type`, optional empty `tests = []`) and `[[tests]]` array-of-
/// tables entries with `#` comments and standard TOML basic/literal strings.
pub fn parse_ledger(input: &str) -> Result<ConformanceLedger, String> {
    #[derive(Default)]
    struct RawTest {
        id: Option<String>,
        status: Option<String>,
        track: Option<String>,
        owner: Option<String>,
        since: Option<String>,
        notes: Option<String>,
        line: usize,
    }

    let mut schema_version: Option<u32> = None;
    let mut kubernetes_version: Option<String> = None;
    let mut wire_content_type: Option<String> = None;
    let mut saw_empty_tests_array = false;
    let mut saw_tests_table = false;
    let mut raw_tests: Vec<RawTest> = Vec::new();
    let mut in_test_table = false;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line == "[[tests]]" {
            if saw_empty_tests_array {
                return Err(format!(
                    "line {line_no}: duplicate key `tests` (cannot combine `tests = []` with `[[tests]]`)"
                ));
            }
            saw_tests_table = true;
            in_test_table = true;
            raw_tests.push(RawTest {
                line: line_no,
                ..RawTest::default()
            });
            continue;
        }

        if line.starts_with('[') {
            return Err(format!(
                "line {line_no}: unsupported TOML section `{line}` (only `[[tests]]` is allowed)"
            ));
        }

        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(format!(
                "line {line_no}: expected `key = value`, got `{line}`"
            ));
        };
        let key = key_raw.trim();
        let val = val_raw.trim();

        if !in_test_table {
            match key {
                "schema_version" => {
                    if schema_version.is_some() {
                        return Err(format!("line {line_no}: duplicate key `schema_version`"));
                    }
                    if val.len() > 1 && val.starts_with('0') {
                        return Err(format!(
                            "line {line_no}: TOML integers must not have leading zeros (`{val}`)"
                        ));
                    }
                    let parsed = val.parse::<u32>().map_err(|_| {
                        format!("line {line_no}: `schema_version` must be a positive integer")
                    })?;
                    schema_version = Some(parsed);
                }
                "kubernetes_version" => {
                    if kubernetes_version.is_some() {
                        return Err(format!(
                            "line {line_no}: duplicate key `kubernetes_version`"
                        ));
                    }
                    kubernetes_version = Some(parse_toml_string(val, line_no)?);
                }
                "wire_content_type" => {
                    if wire_content_type.is_some() {
                        return Err(format!("line {line_no}: duplicate key `wire_content_type`"));
                    }
                    wire_content_type = Some(parse_toml_string(val, line_no)?);
                }
                "tests" => {
                    if saw_empty_tests_array || saw_tests_table {
                        return Err(format!("line {line_no}: duplicate key `tests`"));
                    }
                    if val == "[]" {
                        saw_empty_tests_array = true;
                    } else {
                        return Err(format!(
                            "line {line_no}: inline `tests` only supports empty `[]`; use `[[tests]]` tables for entries"
                        ));
                    }
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown top-level ledger field `{other}`"
                    ));
                }
            }
        } else {
            let current = raw_tests
                .last_mut()
                .expect("in_test_table implies non-empty raw_tests");
            match key {
                "id" => {
                    if current.id.is_some() {
                        return Err(format!("line {line_no}: duplicate `id` in `[[tests]]`"));
                    }
                    current.id = Some(parse_toml_string(val, line_no)?);
                }
                "status" => {
                    if current.status.is_some() {
                        return Err(format!("line {line_no}: duplicate `status` in `[[tests]]`"));
                    }
                    current.status = Some(parse_toml_string(val, line_no)?);
                }
                "track" => {
                    if current.track.is_some() {
                        return Err(format!("line {line_no}: duplicate `track` in `[[tests]]`"));
                    }
                    current.track = Some(parse_toml_string(val, line_no)?);
                }
                "owner" => {
                    if current.owner.is_some() {
                        return Err(format!("line {line_no}: duplicate `owner` in `[[tests]]`"));
                    }
                    current.owner = Some(parse_toml_string(val, line_no)?);
                }
                "since" => {
                    if current.since.is_some() {
                        return Err(format!("line {line_no}: duplicate `since` in `[[tests]]`"));
                    }
                    current.since = Some(parse_toml_string(val, line_no)?);
                }
                "notes" => {
                    if current.notes.is_some() {
                        return Err(format!("line {line_no}: duplicate `notes` in `[[tests]]`"));
                    }
                    current.notes = Some(parse_toml_string(val, line_no)?);
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown `[[tests]]` field `{other}`"
                    ));
                }
            }
        }
    }

    let schema_version =
        schema_version.ok_or_else(|| "missing required field `schema_version`".to_owned())?;
    let kubernetes_version = kubernetes_version
        .ok_or_else(|| "missing required field `kubernetes_version`".to_owned())?;
    let wire_content_type =
        wire_content_type.ok_or_else(|| "missing required field `wire_content_type`".to_owned())?;

    let mut tests = Vec::with_capacity(raw_tests.len());
    for entry in raw_tests {
        let id = entry
            .id
            .ok_or_else(|| format!("line {}: `[[tests]]` entry missing `id`", entry.line))?;
        let status_raw = entry
            .status
            .ok_or_else(|| format!("line {}: `[[tests]]` entry missing `status`", entry.line))?;
        let status =
            TestStatus::parse(&status_raw).map_err(|err| format!("line {}: {err}", entry.line))?;
        tests.push(TestEntry {
            id,
            status,
            track: entry.track.unwrap_or_default(),
            owner: entry.owner.unwrap_or_default(),
            since: entry.since.unwrap_or_default(),
            notes: entry.notes.unwrap_or_default(),
        });
    }

    Ok(ConformanceLedger {
        schema_version,
        kubernetes_version,
        wire_content_type,
        tests,
    })
}

/// Strips a trailing `#` TOML comment outside quoted strings.
fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

/// Parses a single-line TOML basic (`"..."`) or literal (`'...'`) string.
fn parse_toml_string(val: &str, line_no: usize) -> Result<String, String> {
    if let Some(inner) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner.contains('\'') {
            return Err(format!(
                "line {line_no}: unexpected single quote inside literal string"
            ));
        }
        return Ok(inner.to_owned());
    }

    let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!(
            "line {line_no}: expected quoted TOML string, got `{val}`"
        ));
    };

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if ch == '"' {
                return Err(format!(
                    "line {line_no}: unescaped quote inside string literal"
                ));
            }
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(format!("line {line_no}: trailing backslash in string"));
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            'u' | 'U' => {
                let digits = if esc == 'u' { 4 } else { 8 };
                let mut hex = String::with_capacity(digits);
                for _ in 0..digits {
                    let Some(h) = chars.next() else {
                        return Err(format!(
                            "line {line_no}: truncated `\\{esc}` unicode escape"
                        ));
                    };
                    hex.push(h);
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("line {line_no}: invalid hex in `\\{esc}{hex}` escape"))?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    format!("line {line_no}: invalid unicode scalar `\\{esc}{hex}`")
                })?;
                out.push(ch);
            }
            other => {
                return Err(format!(
                    "line {line_no}: unsupported escape sequence `\\{other}`"
                ));
            }
        }
    }
    Ok(out)
}

/// Validates schema and internal invariants of a single [`ConformanceLedger`].
pub fn validate_ledger(ledger: &ConformanceLedger) -> Vec<LedgerViolation> {
    let mut violations = Vec::new();

    if ledger.schema_version != EXPECTED_SCHEMA_VERSION {
        violations.push(LedgerViolation {
            message: format!(
                "unsupported schema_version {} (expected {EXPECTED_SCHEMA_VERSION})",
                ledger.schema_version
            ),
        });
    }

    if !is_valid_k8s_version(&ledger.kubernetes_version) {
        violations.push(LedgerViolation {
            message: format!(
                "invalid kubernetes_version `{}` (expected semver tag like `v1.37.3`)",
                ledger.kubernetes_version
            ),
        });
    }

    if ledger.wire_content_type != REQUIRED_WIRE_CONTENT_TYPE {
        violations.push(LedgerViolation {
            message: format!(
                "wire_content_type must be `{REQUIRED_WIRE_CONTENT_TYPE}`, got `{}` (Track 10 §3 forbids forcing JSON)",
                ledger.wire_content_type
            ),
        });
    }

    let mut seen = BTreeMap::new();
    for entry in &ledger.tests {
        if entry.id.trim().is_empty() {
            violations.push(LedgerViolation {
                message: "conformance test entry has empty `id`".to_owned(),
            });
            continue;
        }
        if seen.insert(entry.id.as_str(), entry.status).is_some() {
            violations.push(LedgerViolation {
                message: format!("duplicate conformance test id `{}`", entry.id),
            });
        }
        if entry.status == TestStatus::Fail {
            violations.push(LedgerViolation {
                message: format!(
                    "conformance test `{}` has status `fail` (failing entries cannot be checked in)",
                    entry.id
                ),
            });
        }
    }

    violations
}

/// Validates `candidate` against an optional `baseline` ledger to enforce the
/// monotonic pass-only ratchet (ADR-012 / Track 10 §3).
///
/// Any test that was `pass` in `baseline` MUST remain present and `pass` in
/// `candidate`.
pub fn check_ratchet(
    baseline: Option<&ConformanceLedger>,
    candidate: &ConformanceLedger,
) -> Result<RatchetSummary, Vec<LedgerViolation>> {
    let mut violations = validate_ledger(candidate);

    let mut candidate_map: BTreeMap<&str, TestStatus> = BTreeMap::new();
    for t in &candidate.tests {
        candidate_map.entry(t.id.as_str()).or_insert(t.status);
    }

    let mut newly_passed = 0usize;

    if let Some(base) = baseline {
        let mut base_seen = BTreeMap::new();
        for t in &base.tests {
            if base_seen.insert(t.id.as_str(), t.status).is_some() {
                violations.push(LedgerViolation {
                    message: format!(
                        "baseline ledger has duplicate conformance test id `{}`",
                        t.id
                    ),
                });
            }
        }
        if candidate.schema_version < base.schema_version {
            violations.push(LedgerViolation {
                message: format!(
                    "schema_version regressed from {} to {}",
                    base.schema_version, candidate.schema_version
                ),
            });
        }

        let base_map = base_seen;

        for (id, base_status) in &base_map {
            if *base_status == TestStatus::Pass {
                match candidate_map.get(id) {
                    Some(TestStatus::Pass) => {}
                    Some(new_status) => {
                        violations.push(LedgerViolation {
                            message: format!(
                                "conformance ratchet regression: `{id}` regressed from `pass` to `{new_status}`"
                            ),
                        });
                    }
                    None => {
                        violations.push(LedgerViolation {
                            message: format!(
                                "conformance ratchet regression: passing test `{id}` was removed from ledger"
                            ),
                        });
                    }
                }
            }
        }

        for (id, cand_status) in &candidate_map {
            if *cand_status == TestStatus::Pass && base_map.get(id) != Some(&TestStatus::Pass) {
                newly_passed += 1;
            }
        }
    }

    if !violations.is_empty() {
        return Err(violations);
    }

    let passed = candidate
        .tests
        .iter()
        .filter(|t| t.status == TestStatus::Pass)
        .count();
    let pending = candidate
        .tests
        .iter()
        .filter(|t| t.status == TestStatus::Pending)
        .count();

    Ok(RatchetSummary {
        total: candidate.tests.len(),
        passed,
        pending,
        newly_passed,
    })
}

/// Checks that a Kubernetes version tag matches `v<major>.<minor>.<patch>`.
fn is_valid_k8s_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [major, minor, patch]
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_LEDGER: &str = r#"
# Empty initial ledger
schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"
tests = []
"#;

    const BASELINE_LEDGER: &str = r#"
schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-api-machinery] Aggregator Should be able to support the 1.17 Sample API Server"
status = "pass"
since = "2026-12-03"

[[tests]]
id = "[sig-apps] Deployment deployment should support proportional scaling"
status = "pending"
"#;

    #[test]
    fn parses_and_validates_empty_ledger() {
        let ledger = parse_ledger(EMPTY_LEDGER).expect("parse empty ledger");
        assert_eq!(ledger.schema_version, 1);
        assert_eq!(ledger.kubernetes_version, "v1.37.3");
        assert!(ledger.tests.is_empty());

        let summary = check_ratchet(None, &ledger).expect("valid empty ledger");
        assert_eq!(summary.total, 0);
        assert_eq!(summary.passed, 0);
    }

    #[test]
    fn allows_ratchet_advance_pending_to_pass() {
        let base = parse_ledger(BASELINE_LEDGER).expect("parse baseline");
        let cand_raw = BASELINE_LEDGER.replace("status = \"pending\"", "status = \"pass\"");
        let cand = parse_ledger(&cand_raw).expect("parse candidate");

        let summary = check_ratchet(Some(&base), &cand).expect("ratchet advance should pass");
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 2);
        assert_eq!(summary.newly_passed, 1);
    }

    #[test]
    fn rejects_pass_to_pending_regression() {
        let base = parse_ledger(BASELINE_LEDGER).expect("parse baseline");
        let cand_raw = BASELINE_LEDGER.replacen("status = \"pass\"", "status = \"pending\"", 1);
        let cand = parse_ledger(&cand_raw).expect("parse candidate");

        let errs = check_ratchet(Some(&base), &cand).expect_err("must reject pass -> pending");
        assert!(
            errs.iter()
                .any(|e| e.message.contains("regressed from `pass` to `pending`"))
        );
    }

    #[test]
    fn rejects_pass_to_fail_regression() {
        let base = parse_ledger(BASELINE_LEDGER).expect("parse baseline");
        let cand_raw = BASELINE_LEDGER.replacen("status = \"pass\"", "status = \"fail\"", 1);
        let cand = parse_ledger(&cand_raw).expect("parse candidate");

        let errs = check_ratchet(Some(&base), &cand).expect_err("must reject pass -> fail");
        assert!(
            errs.iter()
                .any(|e| e.message.contains("regressed from `pass` to `fail`"))
        );
    }

    #[test]
    fn rejects_deleting_passing_test() {
        let base = parse_ledger(BASELINE_LEDGER).expect("parse baseline");
        let cand = parse_ledger(EMPTY_LEDGER).expect("parse empty candidate");

        let errs = check_ratchet(Some(&base), &cand).expect_err("must reject removed pass test");
        assert!(
            errs.iter()
                .any(|e| e.message.contains("was removed from ledger"))
        );
    }

    #[test]
    fn rejects_json_wire_content_type() {
        let bad = EMPTY_LEDGER.replace("application/vnd.kubernetes.protobuf", "application/json");
        let ledger = parse_ledger(&bad).expect("parses syntactically");
        let errs = check_ratchet(None, &ledger).expect_err("must reject JSON wire type");
        assert!(errs.iter().any(|e| e.message.contains("wire_content_type")));
    }

    #[test]
    fn round_trips_special_characters_in_ginkgo_test_ids() {
        let ledger = ConformanceLedger {
            schema_version: EXPECTED_SCHEMA_VERSION,
            kubernetes_version: "v1.37.3".to_owned(),
            wire_content_type: REQUIRED_WIRE_CONTENT_TYPE.to_owned(),
            tests: vec![
                TestEntry {
                    id: r#"[sig-api-machinery] CustomResourceDefinition "quoted" #hash [brackets] \backslash = equals 'single' [Conformance]"#.to_owned(),
                    status: TestStatus::Pending,
                    track: "03-type-system".to_owned(),
                    owner: "sig-api-machinery".to_owned(),
                    since: String::new(),
                    notes: "line1\t\"quoted\" # not a comment".to_owned(),
                },
                TestEntry {
                    id: "[sig-node] Pods should handle control char \u{001B} and unicode π [Conformance]".to_owned(),
                    status: TestStatus::Pass,
                    track: "07-kubelet-runtime".to_owned(),
                    owner: "sig-node".to_owned(),
                    since: "abc1234".to_owned(),
                    notes: String::new(),
                },
            ],
        };

        let rendered = format_ledger(&ledger, None);
        let reparsed = parse_ledger(&rendered).expect("round-trip parse must succeed");
        assert_eq!(reparsed, ledger);
        let summary = check_ratchet(None, &reparsed).expect("round-tripped ledger must validate");
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.pending, 1);
    }
}
