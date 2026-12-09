//! RustKube Tier-1 performance guardrail scanner (`cargo xtask perf-lint`).
//!
//! Zero external crate dependencies: pure-Rust lexer, balanced-delimiter scope
//! scanner, workspace `Cargo.toml` hot-crate auto-discovery, targeted
//! `// PERF-ALLOW(<rule-id>): <reason>` / `// BCE: <reason>` suppression engine,
//! and optional `--asm` / `--llvm-lines` / `--type-sizes` deep checks.
//!
//! ## Severity model
//! * **ERROR (blocks Tier-1 CI, non-zero exit):**
//!   * `unjustified-indexing-allow`
//!   * `unhoisted-multi-index-loop`
//!   * `siphash-internal-key`
//!   * `hot-loop-alloc`
//!   * `unbounded-tls-scratch`
//!   * `tokio-builder-uncapped`
//!   * `blocking-io-in-async`
//!   * `vec-front-shift`
//! * **WARN (advisory, but ratcheted for hot crates):** a plain run exits `0`
//!   on WARNs outside hot crates. For hot `opt-level = 3` crates, the per-crate,
//!   per-rule WARN count may not exceed [`crate::perf_lint_baseline::HOT_WARN_BASELINE`]
//!   (the ratchet; `--no-ratchet` disables it, `--write-baseline` regenerates it,
//!   `--strict` makes every WARN fatal):
//!   * `inline-cold-error-format`
//!   * `dyn-in-hot-loop`
//!   * `large-generic-fn`
//!   * `self-field-aliasing-loop`
//!   * `repr-c-field-order`
//!   * `missed-int-niche`
//!   * `unpacked-bool-fields`
//!   * `missing-size-assert`
//!   * `tokio-sync-lock`
//!   * `arc-clone-in-loop`
//!   * `alloc-under-lock`
//!   * `inline-misuse`
//!   * `hot-crate-missing-alloc-test`
//!   * `hot-crate-missing-size-guard`
//!   * `agents-md-line-budget`
//!   * `fast-polling-timer`
//!   * `spawn-in-loop`
//!   * `timeout-in-loop`
//!   * `unbounded-os-thread-stack`
//!   * `large-enum-allow-without-size-assert`
//!   * `bytes-slice-retention`
//!   * `macro-and-log-bloat`

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Maximum permitted line count for root `AGENTS.md` before `agents-md-line-budget` warns.
pub const AGENTS_MD_MAX_LINES: usize = 80;

/// Diagnostic severity level.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Severity {
    /// Blocking violation (non-zero exit in Tier-1 CI).
    Error,
    /// Advisory performance warning (exits 0 unless `--strict` is passed).
    Warn,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error => f.write_str("ERROR"),
            Self::Warn => f.write_str("WARN"),
        }
    }
}

/// Stable identifier for every static `perf-lint` rule.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PerfRuleId {
    /// `#[allow(clippy::indexing_slicing)]` without a `// BCE: <reason>` comment.
    UnjustifiedIndexingAllow,
    /// `for i in 0..` indexing 2+ distinct slices in a hot crate without a hoisted `.min(`.
    UnhoistedMultiIndexLoop,
    /// Inline `format!` or multi-field error struct inside a non-`#[cold]` hot-crate function.
    InlineColdErrorFormat,
    /// `&dyn`, `&mut dyn`, or `Box<dyn ...>` inside a loop body in a hot crate.
    DynInHotLoop,
    /// Generic function `> 40` lines in a shipped crate without delegating to a non-generic core.
    LargeGenericFn,
    /// Default SipHash `HashMap`/`HashSet` keyed by a trusted integer/interned ID type.
    SiphashInternalKey,
    /// Hidden allocation (`.to_string()`, `.to_owned()`, `.to_vec()`, `format!`, `Vec::new()`, `String::new()`) in a hot loop.
    HotLoopAlloc,
    /// `thread_local! { ... RefCell<Vec<...>> }` without a capacity-cap / shrink guard.
    UnboundedTlsScratch,
    /// Hot loop reading `self.a` while mutating a distinct `self.b` (aliasing barrier).
    SelfFieldAliasingLoop,
    /// `#[repr(C)]` struct with avoidable internal padding due to non-descending field alignment.
    ReprCFieldOrder,
    /// `Option<u32|u64|usize|i32|i64>` struct field in a hot crate (missed `NonZero*` niche).
    MissedIntNiche,
    /// Struct in a hot crate with `>= 3` separate `bool` fields (pack into bitflags).
    UnpackedBoolFields,
    /// Non-unit struct (any visibility: `pub`, `pub(crate)`, private) in a hot crate
    /// lacking a compile-time `size_of::<Name>()` guard in the same file.
    MissingSizeAssert,
    /// `tokio::sync::{Mutex, RwLock}` usage without `// PERF-ALLOW(tokio-sync-lock): <reason>`.
    TokioSyncLock,
    /// `Arc::clone(` inside a loop body in a hot crate.
    ArcCloneInLoop,
    /// Allocation (`format!`, `.to_string()`, `Vec::with_capacity`) while holding a lock guard.
    AllocUnderLock,
    /// `#[inline(always)]` or `#[inline]` on a function `> 30` lines.
    InlineMisuse,
    /// Hot crate lacking a zero-alloc / allocation-budget test (`GlobalAlloc` / `CountingAlloc` / `alloc_count`),
    /// or exposing a bare `pub fn decode*` that no alloc-gated test calls (a warmed
    /// decode-into gate is required, not just encode).
    HotCrateMissingAllocTest,
    /// Hot crate lacking any compile-time `size_of` assertion across its `src/` files.
    HotCrateMissingSizeGuard,
    /// Root `AGENTS.md` missing or exceeding the 80-line budget.
    AgentsMdLineBudget,
    /// `Builder::new_multi_thread()` without both `.worker_threads(...)` and `.max_blocking_threads(...)`.
    TokioBuilderUncapped,
    /// Blocking `std::fs::`, `std::thread::sleep`, `.sync_all()`, or `.sync_data()` inside `async fn` / `async` block.
    BlockingIoInAsync,
    /// O(N) front-shift `.remove(0)` or `.insert(0, ...)` in production code.
    VecFrontShift,
    /// Sub-second `interval(` / `sleep(` (`from_millis(<1000)`, `from_micros(`, `from_nanos(`) polling timer.
    FastPollingTimer,
    /// `tokio::spawn(` inside a `for`/`while`/`loop` body.
    SpawnInLoop,
    /// `.set_read_timeout(` / `.set_write_timeout(` inside a loop body (one
    /// `setsockopt` syscall per iteration instead of once per socket).
    TimeoutInLoop,
    /// Bare `std::thread::spawn` / `thread::spawn` without explicit `.stack_size(...)` via `thread::Builder`.
    UnboundedOsThreadStack,
    /// `#[allow(clippy::large_enum_variant)]` (or `expect`) whose enum has no
    /// compile-time `size_of::<Enum>()` assert in the same file, or that is not
    /// attached to an enum at all (module / crate-level allow).
    LargeEnumAllowWithoutSizeAssert,
    /// `Bytes::slice` / `Bytes::slice_ref` in a storage/cache/index crate without a detach or capacity check.
    BytesSliceRetention,
    /// `#[derive(Serialize/Deserialize)]` or `tracing::*!(...?...)` Debug-formatting in a hot `opt-level = 3` crate.
    MacroAndLogBloat,
    /// Optional `--asm` check finding bounds-check panic calls inside hot release kernels.
    AsmBoundsCheck,
    /// Optional `--llvm-lines` check finding bloated generic families.
    LlvmLinesBloat,
    /// Optional `--type-sizes` check finding padding, cache-line overhang, or oversized hot errors.
    TypeSizeAudit,
}

impl PerfRuleId {
    /// Kebab-case rule ID used in diagnostics and `// PERF-ALLOW(<id>): <reason>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnjustifiedIndexingAllow => "unjustified-indexing-allow",
            Self::UnhoistedMultiIndexLoop => "unhoisted-multi-index-loop",
            Self::InlineColdErrorFormat => "inline-cold-error-format",
            Self::DynInHotLoop => "dyn-in-hot-loop",
            Self::LargeGenericFn => "large-generic-fn",
            Self::SiphashInternalKey => "siphash-internal-key",
            Self::HotLoopAlloc => "hot-loop-alloc",
            Self::UnboundedTlsScratch => "unbounded-tls-scratch",
            Self::SelfFieldAliasingLoop => "self-field-aliasing-loop",
            Self::ReprCFieldOrder => "repr-c-field-order",
            Self::MissedIntNiche => "missed-int-niche",
            Self::UnpackedBoolFields => "unpacked-bool-fields",
            Self::MissingSizeAssert => "missing-size-assert",
            Self::TokioSyncLock => "tokio-sync-lock",
            Self::ArcCloneInLoop => "arc-clone-in-loop",
            Self::AllocUnderLock => "alloc-under-lock",
            Self::InlineMisuse => "inline-misuse",
            Self::HotCrateMissingAllocTest => "hot-crate-missing-alloc-test",
            Self::HotCrateMissingSizeGuard => "hot-crate-missing-size-guard",
            Self::AgentsMdLineBudget => "agents-md-line-budget",
            Self::TokioBuilderUncapped => "tokio-builder-uncapped",
            Self::BlockingIoInAsync => "blocking-io-in-async",
            Self::VecFrontShift => "vec-front-shift",
            Self::FastPollingTimer => "fast-polling-timer",
            Self::SpawnInLoop => "spawn-in-loop",
            Self::TimeoutInLoop => "timeout-in-loop",
            Self::UnboundedOsThreadStack => "unbounded-os-thread-stack",
            Self::LargeEnumAllowWithoutSizeAssert => "large-enum-allow-without-size-assert",
            Self::BytesSliceRetention => "bytes-slice-retention",
            Self::MacroAndLogBloat => "macro-and-log-bloat",
            Self::AsmBoundsCheck => "asm-bounds-check",
            Self::LlvmLinesBloat => "llvm-lines-bloat",
            Self::TypeSizeAudit => "type-size-audit",
        }
    }

    /// Default severity of this rule.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::UnjustifiedIndexingAllow
            | Self::UnhoistedMultiIndexLoop
            | Self::SiphashInternalKey
            | Self::HotLoopAlloc
            | Self::UnboundedTlsScratch
            | Self::TokioBuilderUncapped
            | Self::BlockingIoInAsync
            | Self::VecFrontShift => Severity::Error,
            Self::InlineColdErrorFormat
            | Self::DynInHotLoop
            | Self::LargeGenericFn
            | Self::SelfFieldAliasingLoop
            | Self::ReprCFieldOrder
            | Self::MissedIntNiche
            | Self::UnpackedBoolFields
            | Self::MissingSizeAssert
            | Self::TokioSyncLock
            | Self::ArcCloneInLoop
            | Self::AllocUnderLock
            | Self::InlineMisuse
            | Self::HotCrateMissingAllocTest
            | Self::HotCrateMissingSizeGuard
            | Self::AgentsMdLineBudget
            | Self::FastPollingTimer
            | Self::SpawnInLoop
            | Self::TimeoutInLoop
            | Self::UnboundedOsThreadStack
            | Self::LargeEnumAllowWithoutSizeAssert
            | Self::BytesSliceRetention
            | Self::MacroAndLogBloat
            | Self::AsmBoundsCheck
            | Self::LlvmLinesBloat
            | Self::TypeSizeAudit => Severity::Warn,
        }
    }
}

impl fmt::Display for PerfRuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single diagnostic emitted by `perf-lint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    /// Rule identifier.
    pub rule: PerfRuleId,
    /// Blocking error vs advisory warning.
    pub severity: Severity,
    /// Workspace crate name.
    pub crate_name: String,
    /// Path relative to the workspace root (or tool label for optional checks).
    pub file: PathBuf,
    /// 1-based source line number (`0` for tool-level reports).
    pub line: usize,
    /// Human-readable description and remediation guidance.
    pub message: String,
}

/// Options controlling a `cargo xtask perf-lint` run.
#[derive(Clone, Debug)]
pub struct PerfLintOptions {
    /// Workspace root directory containing root `Cargo.toml`.
    pub root: PathBuf,
    /// Treat advisory warnings as fatal errors.
    pub strict: bool,
    /// Run `objdump -d` bounds-check inspection on release artifacts.
    pub asm: bool,
    /// Build hot crates in release mode before `--asm`.
    pub build_for_asm: bool,
    /// Run `cargo-llvm-lines` generic monomorphization check when installed.
    pub llvm_lines: bool,
    /// Run nightly `-Z print-type-sizes` audit when nightly is available.
    pub type_sizes: bool,
    /// Enforce the hot-crate WARN ratchet against [`crate::perf_lint_baseline::HOT_WARN_BASELINE`].
    pub ratchet: bool,
}

impl Default for PerfLintOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            strict: false,
            asm: false,
            build_for_asm: false,
            llvm_lines: false,
            type_sizes: false,
            ratchet: true,
        }
    }
}

/// Metadata discovered for one workspace crate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrateMeta {
    /// Package name from `[package] name`.
    pub name: String,
    /// Crate root directory (absolute or relative to workspace root).
    pub dir: PathBuf,
    /// Auto-discovered from `[profile.release.package.<name>] opt-level = 3`.
    pub is_hot: bool,
    /// Shipped runtime crate (excludes spikes, test harnesses, and `xtask`).
    pub is_shipped: bool,
}

/// Complete report from running `perf-lint`.
#[derive(Clone, Debug, Default)]
pub struct PerfLintReport {
    /// All discovered workspace crates scanned.
    pub crates: Vec<CrateMeta>,
    /// Auto-discovered hot crate names (`opt-level = 3`).
    pub hot_crates: BTreeSet<String>,
    /// Number of `.rs` files scanned.
    pub files_scanned: usize,
    /// All findings (sorted deterministically by severity, rule, crate, file, line).
    pub findings: Vec<Finding>,
    /// Informational notes from optional `--asm` / `--llvm-lines` / `--type-sizes` passes.
    pub notes: Vec<String>,
    /// Hot-crate WARN ratchet violations (each one blocks CI).
    pub ratchet_violations: Vec<String>,
}

impl PerfLintReport {
    /// Count of blocking `ERROR` findings.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    /// Count of advisory `WARN` findings.
    #[must_use]
    pub fn warn_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .count()
    }

    /// Returns `true` if the run should exit `0`.
    #[must_use]
    pub fn is_ok(&self, strict: bool) -> bool {
        self.error_count() == 0
            && self.ratchet_violations.is_empty()
            && (!strict || self.warn_count() == 0)
    }

    /// Formats a grouped human-readable summary sorted by severity, rule ID, and crate.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        let errors: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .collect();
        let warns: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .collect();

        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        {
            if !errors.is_empty() {
                let _ = writeln!(out, "perf-lint ERRORS ({} blocking):", errors.len());
                write_grouped_findings(&mut out, &errors);
            }

            if !warns.is_empty() {
                let _ = writeln!(
                    out,
                    "perf-lint WARNINGS ({} advisory, non-blocking unless --strict):",
                    warns.len()
                );
                write_grouped_findings(&mut out, &warns);
            }

            for note in &self.notes {
                let _ = writeln!(out, "perf-lint note: {note}");
            }

            if !self.ratchet_violations.is_empty() {
                let _ = writeln!(
                    out,
                    "perf-lint HOT-CRATE RATCHET ({} blocking; fix the new WARNs, or justify them with `// PERF-ALLOW(<rule>): <reason>`):",
                    self.ratchet_violations.len()
                );
                for v in &self.ratchet_violations {
                    let _ = writeln!(out, "  {v}");
                }
            }

            let hot_list: Vec<&str> = self.hot_crates.iter().map(String::as_str).collect();
            let _ = writeln!(
                out,
                "perf-lint summary: {} error(s), {} warning(s) across {} file(s) in {} crate(s) (hot crates: [{}])",
                errors.len(),
                warns.len(),
                self.files_scanned,
                self.crates.len(),
                hot_list.join(", "),
            );
        }
        out
    }
}

// `fmt::Write` on `String` is infallible.
#[allow(clippy::let_underscore_must_use)]
fn write_grouped_findings(out: &mut String, findings: &[&Finding]) {
    let mut by_rule: BTreeMap<PerfRuleId, BTreeMap<&str, Vec<&Finding>>> = BTreeMap::new();
    for f in findings {
        by_rule
            .entry(f.rule)
            .or_default()
            .entry(f.crate_name.as_str())
            .or_default()
            .push(*f);
    }
    for (rule, by_crate) in by_rule {
        let total: usize = by_crate.values().map(Vec::len).sum();
        let _ = writeln!(out, "  [{rule}] ({total} finding(s)):");
        for (crate_name, items) in by_crate {
            let _ = writeln!(out, "    crate `{crate_name}` ({}):", items.len());
            for item in items {
                if item.line > 0 {
                    let _ = writeln!(
                        out,
                        "      {}:{} — {}",
                        item.file.display(),
                        item.line,
                        item.message
                    );
                } else {
                    let _ = writeln!(out, "      {} — {}", item.file.display(), item.message);
                }
            }
        }
    }
}

// ============================================================================
// Workspace & Hot-Crate Discovery
// ============================================================================

/// Discovers hot crates from `[profile.release.package.<name>]` entries with
/// `opt-level = 3` (or `"3"`) in a workspace `Cargo.toml` string.
#[must_use]
pub fn parse_hot_crates_from_cargo_toml(cargo_toml: &str) -> BTreeSet<String> {
    let mut hot = BTreeSet::new();
    let mut current_pkg: Option<String> = None;
    let mut in_pkg_table = false;

    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            if header == "profile.release.package" {
                current_pkg = None;
                in_pkg_table = true;
            } else if let Some(rest) = header.strip_prefix("profile.release.package.") {
                let pkg = rest.trim().trim_matches('"').trim_matches('\'');
                if !pkg.is_empty() && pkg != "*" {
                    current_pkg = Some(pkg.to_owned());
                } else {
                    current_pkg = None;
                }
                in_pkg_table = false;
            } else {
                current_pkg = None;
                in_pkg_table = false;
            }
            continue;
        }

        if let Some(pkg) = current_pkg.as_deref() {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "opt-level" && is_opt_level_3(v.trim()) {
                    hot.insert(pkg.to_owned());
                }
            }
        } else if in_pkg_table {
            // Support inline table form: `rk-metrics = { opt-level = 3 }`
            if let Some((k, v)) = line.split_once('=') {
                let pkg = k.trim().trim_matches('"').trim_matches('\'');
                if !pkg.is_empty() && pkg != "*" && inline_table_has_opt_level_3(v.trim()) {
                    hot.insert(pkg.to_owned());
                }
            }
        }
    }
    hot
}

fn is_opt_level_3(val: &str) -> bool {
    let cleaned = val.trim().trim_matches('"').trim_matches('\'');
    cleaned == "3"
}

fn inline_table_has_opt_level_3(val: &str) -> bool {
    let trimmed = val.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == "opt-level" && is_opt_level_3(v.trim()) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_workspace_members(cargo_toml: &str) -> Vec<String> {
    let mut in_workspace = false;
    let mut collecting = false;
    let mut members = Vec::new();
    let mut buf = String::new();

    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !collecting && line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            in_workspace = header == "workspace";
            continue;
        }
        if !in_workspace {
            continue;
        }
        if !collecting {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "members" {
                    buf.push_str(v);
                    if v.contains(']') {
                        extract_quoted_strings(&buf, &mut members);
                        buf.clear();
                    } else {
                        collecting = true;
                    }
                }
            }
        } else {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                extract_quoted_strings(&buf, &mut members);
                buf.clear();
                collecting = false;
            }
        }
    }
    members
}

fn extract_quoted_strings(s: &str, out: &mut Vec<String>) {
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut item = String::new();
            for next in chars.by_ref() {
                if next == quote {
                    break;
                }
                item.push(next);
            }
            if !item.is_empty() {
                out.push(item);
            }
        }
    }
}

fn parse_package_name(cargo_toml: &str) -> Option<String> {
    let mut in_package = false;
    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line[1..line.len() - 1].trim() == "package";
            continue;
        }
        if in_package {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "name" {
                    let name = v.trim().trim_matches('"').trim_matches('\'');
                    if !name.is_empty() {
                        return Some(name.to_owned());
                    }
                }
            }
        }
    }
    None
}

/// Discovers workspace crates and auto-detected hot crates from `<root>/Cargo.toml`.
pub fn discover_workspace(root: &Path) -> Result<(Vec<CrateMeta>, BTreeSet<String>), String> {
    let root_manifest = root.join("Cargo.toml");
    let raw = fs::read_to_string(&root_manifest)
        .map_err(|e| format!("failed to read `{}`: {e}", root_manifest.display()))?;
    let hot_crates = parse_hot_crates_from_cargo_toml(&raw);
    let members = parse_workspace_members(&raw);

    let mut crates = Vec::new();
    if members.is_empty() {
        if let Some(name) = parse_package_name(&raw) {
            let is_hot = hot_crates.contains(&name);
            let is_shipped = is_shipped_crate(&name);
            crates.push(CrateMeta {
                name,
                dir: root.to_path_buf(),
                is_hot,
                is_shipped,
            });
        }
        return Ok((crates, hot_crates));
    }

    for member in members {
        let dir = root.join(&member);
        let manifest_path = dir.join("Cargo.toml");
        let Ok(pkg_raw) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Some(name) = parse_package_name(&pkg_raw) else {
            continue;
        };
        if is_phase0_spike(&name) {
            // Explicitly allowlisted, non-shipped Phase-0 spike crates are excluded from
            // perf-lint. A `-spike` suffix alone grants nothing.
            continue;
        }
        let is_hot = hot_crates.contains(&name);
        let is_shipped = is_shipped_crate(&name);
        crates.push(CrateMeta {
            name,
            dir,
            is_hot,
            is_shipped,
        });
    }
    crates.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((crates, hot_crates))
}

/// Phase-0 throwaway evidence crates exempt from `perf-lint` (never linked into shipped
/// binaries; `scripts/build-release.sh` excludes them). This list is the only way to be
/// exempt: naming a crate `*-spike` does **not** bypass the lint.
pub const PHASE0_SPIKE_ALLOWLIST: &[&str] = &[
    "rk-apigen-spike",
    "rk-runtime-spike",
    "rk-proxy-spike",
    "rk-raft-spike",
    "rk-wal-spike",
];

/// `true` only for crates named in [`PHASE0_SPIKE_ALLOWLIST`].
#[must_use]
pub fn is_phase0_spike(name: &str) -> bool {
    PHASE0_SPIKE_ALLOWLIST.contains(&name)
}

fn is_shipped_crate(name: &str) -> bool {
    !(is_phase0_spike(name) || matches!(name, "rk-dst" | "xtask"))
}

// ============================================================================
// Pure-Rust Lexer & Delimiter Matcher
// ============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum TokKind {
    Ident,
    Lifetime,
    Number,
    Str,
    Char,
    OpenBrace,
    CloseBrace,
    OpenParen,
    CloseParen,
    OpenBracket,
    CloseBracket,
    Punct,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    text: String,
    line: usize,
}

struct LexedFile {
    tokens: Vec<Token>,
    /// Matching closing index for `{`, `(`, `[` (and opening index for `}`, `)`, `]`).
    matching: Vec<Option<usize>>,
    /// 1-based line number -> line comments (`//...`) and block comments on that line.
    comments_by_line: BTreeMap<usize, Vec<String>>,
    /// Raw source lines (0-indexed: line `L` is `lines[L - 1]`).
    lines: Vec<String>,
    /// True for tokens inside `#[cfg(test)]` / `#[test]` items or `#![cfg(test)]` files.
    in_test: Vec<bool>,
    /// External module names declared under `#[cfg(test)] mod <name>;`.
    cfg_test_mod_decls: BTreeSet<String>,
}

fn lex_rust(source: &str) -> LexedFile {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();
    let mut comments_by_line: BTreeMap<usize, Vec<String>> = BTreeMap::new();

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next_i) = try_lex_comment(source, bytes, i, &mut line, &mut comments_by_line) {
            i = next_i;
            continue;
        }
        if let Some((tok, next_i)) = try_lex_literal_or_lifetime(source, bytes, i, &mut line) {
            tokens.push(tok);
            i = next_i;
            continue;
        }
        let (tok, next_i) = lex_ident_num_or_punct(source, bytes, i, line);
        tokens.push(tok);
        i = next_i;
    }

    let matching = compute_matching_delims(&tokens);
    let (in_test, cfg_test_mod_decls) = compute_test_mask(&tokens, &matching);
    let lines = source.lines().map(ToOwned::to_owned).collect();

    LexedFile {
        tokens,
        matching,
        comments_by_line,
        lines,
        in_test,
        cfg_test_mod_decls,
    }
}

fn try_lex_comment(
    source: &str,
    bytes: &[u8],
    start: usize,
    line: &mut usize,
    comments_by_line: &mut BTreeMap<usize, Vec<String>>,
) -> Option<usize> {
    let len = bytes.len();
    if bytes[start] != b'/' {
        return None;
    }
    if bytes.get(start + 1) == Some(&b'/') {
        let comment_line = *line;
        let mut i = start + 2;
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
        comments_by_line
            .entry(comment_line)
            .or_default()
            .push(source[start..i].to_owned());
        return Some(i);
    }
    if bytes.get(start + 1) == Some(&b'*') {
        let start_line = *line;
        let mut i = start + 2;
        let mut depth = 1usize;
        while i < len && depth > 0 {
            if bytes[i] == b'\n' {
                *line += 1;
                i += 1;
            } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                depth += 1;
                i += 2;
            } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
        }
        comments_by_line
            .entry(start_line)
            .or_default()
            .push(source[start..i].to_owned());
        return Some(i);
    }
    None
}

fn try_lex_literal_or_lifetime(
    source: &str,
    bytes: &[u8],
    i: usize,
    line: &mut usize,
) -> Option<(Token, usize)> {
    let b = bytes[i];
    if let Some(end) = try_lex_raw_string(bytes, i, line) {
        return Some((
            Token {
                kind: TokKind::Str,
                text: source[i..end].to_owned(),
                line: *line,
            },
            end,
        ));
    }
    if matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
        let start_line = *line;
        let end = lex_quoted(bytes, i + 1, b'"', line);
        return Some((
            Token {
                kind: TokKind::Str,
                text: source[i..end].to_owned(),
                line: start_line,
            },
            end,
        ));
    }
    if b == b'"' {
        let start_line = *line;
        let end = lex_quoted(bytes, i, b'"', line);
        return Some((
            Token {
                kind: TokKind::Str,
                text: source[i..end].to_owned(),
                line: start_line,
            },
            end,
        ));
    }
    if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
        let start_line = *line;
        let end = lex_quoted(bytes, i + 1, b'\'', line);
        return Some((
            Token {
                kind: TokKind::Char,
                text: source[i..end].to_owned(),
                line: start_line,
            },
            end,
        ));
    }
    if b == b'\'' {
        let start_line = *line;
        if let Some(end) = try_lex_char_literal(source, i, line) {
            return Some((
                Token {
                    kind: TokKind::Char,
                    text: source[i..end].to_owned(),
                    line: start_line,
                },
                end,
            ));
        }
        let mut end = i + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        return Some((
            Token {
                kind: TokKind::Lifetime,
                text: source[i..end].to_owned(),
                line: start_line,
            },
            end,
        ));
    }
    None
}

fn lex_ident_num_or_punct(source: &str, bytes: &[u8], i: usize, line: usize) -> (Token, usize) {
    let b = bytes[i];
    if b == b'r'
        && bytes.get(i + 1) == Some(&b'#')
        && bytes
            .get(i + 2)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
    {
        let mut end = i + 2;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        return (
            Token {
                kind: TokKind::Ident,
                text: source[i..end].to_owned(),
                line,
            },
            end,
        );
    }
    if b.is_ascii_alphabetic() || b == b'_' {
        let mut end = i + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        return (
            Token {
                kind: TokKind::Ident,
                text: source[i..end].to_owned(),
                line,
            },
            end,
        );
    }
    if b.is_ascii_digit() {
        let mut end = i + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        return (
            Token {
                kind: TokKind::Number,
                text: source[i..end].to_owned(),
                line,
            },
            end,
        );
    }
    if let Some(delim) = match b {
        b'{' => Some(TokKind::OpenBrace),
        b'}' => Some(TokKind::CloseBrace),
        b'(' => Some(TokKind::OpenParen),
        b')' => Some(TokKind::CloseParen),
        b'[' => Some(TokKind::OpenBracket),
        b']' => Some(TokKind::CloseBracket),
        _ => None,
    } {
        return (
            Token {
                kind: delim,
                text: source[i..i + 1].to_owned(),
                line,
            },
            i + 1,
        );
    }
    let punct_len = match_multi_punct(bytes, i);
    (
        Token {
            kind: TokKind::Punct,
            text: source[i..i + punct_len].to_owned(),
            line,
        },
        i + punct_len,
    )
}

fn try_lex_raw_string(bytes: &[u8], start: usize, line: &mut usize) -> Option<usize> {
    let mut pos = start;
    if matches!(bytes.get(pos), Some(b'b' | b'c')) && bytes.get(pos + 1) == Some(&b'r') {
        pos += 2;
    } else if bytes.get(pos) == Some(&b'r') {
        pos += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while bytes.get(pos) == Some(&b'#') {
        hashes += 1;
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() {
        if bytes[pos] == b'\n' {
            *line += 1;
            pos += 1;
            continue;
        }
        if bytes[pos] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(pos + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(pos + 1 + hashes);
            }
        }
        pos += 1;
    }
    Some(bytes.len())
}

fn lex_quoted(bytes: &[u8], quote_pos: usize, quote: u8, line: &mut usize) -> usize {
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                *line += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\n' {
            *line += 1;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn try_lex_char_literal(source: &str, start: usize, line: &mut usize) -> Option<usize> {
    let rest = &source[start + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // Escaped char literal: '\n', '\'', '\x7f', '\u{1234}'
        let end = lex_quoted(source.as_bytes(), start, b'\'', line);
        return Some(end);
    }
    if first == '\n' || first == '\'' {
        return None;
    }
    if let Some((idx, '\'')) = chars.next() {
        return Some(start + 1 + idx + 1);
    }
    None
}

fn match_multi_punct(bytes: &[u8], i: usize) -> usize {
    let rem = &bytes[i..];
    if rem.len() >= 3 && matches!(&rem[..3], b"..=" | b"<<=" | b">>=") {
        return 3;
    }
    if rem.len() >= 2
        && matches!(
            &rem[..2],
            b"::"
                | b"->"
                | b"=>"
                | b".."
                | b"+="
                | b"-="
                | b"*="
                | b"/="
                | b"%="
                | b"&="
                | b"|="
                | b"^="
                | b"=="
                | b"!="
                | b"<="
                | b">="
                | b"&&"
                | b"||"
                | b"<<"
                | b">>"
        )
    {
        return 2;
    }
    1
}

fn compute_matching_delims(tokens: &[Token]) -> Vec<Option<usize>> {
    let mut matching = vec![None; tokens.len()];
    let mut stack: Vec<(TokKind, usize)> = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            TokKind::OpenBrace | TokKind::OpenParen | TokKind::OpenBracket => {
                stack.push((tok.kind, idx));
            }
            TokKind::CloseBrace | TokKind::CloseParen | TokKind::CloseBracket => {
                let expected = match tok.kind {
                    TokKind::CloseBrace => TokKind::OpenBrace,
                    TokKind::CloseParen => TokKind::OpenParen,
                    TokKind::CloseBracket => TokKind::OpenBracket,
                    _ => continue,
                };
                if let Some(&(open_kind, open_idx)) = stack.last() {
                    if open_kind == expected {
                        stack.pop();
                        matching[open_idx] = Some(idx);
                        matching[idx] = Some(open_idx);
                    }
                }
            }
            _ => {}
        }
    }
    matching
}

/// Computes `in_test` mask covering `#![cfg(test)]` files, `#[cfg(test)]` items/blocks,
/// `#[test]` functions, and records `#[cfg(test)] mod foo;` external module declarations.
fn compute_test_mask(
    tokens: &[Token],
    matching: &[Option<usize>],
) -> (Vec<bool>, BTreeSet<String>) {
    let mut in_test = vec![false; tokens.len()];
    let mut cfg_test_mods = BTreeSet::new();
    let mut i = 0usize;

    while i < tokens.len() {
        // Inner attribute `#![cfg(test)]` marks the whole file as test-only.
        if is_inner_attr_start(tokens, i) {
            if let Some(close) = matching[i + 2] {
                if attr_is_cfg_test(&tokens[i + 3..close]) {
                    in_test.fill(true);
                    return (in_test, cfg_test_mods);
                }
                i = close + 1;
                continue;
            }
        }

        // Outer attribute `#[...]`
        if is_outer_attr_start(tokens, i) {
            if let Some(close) = matching[i + 1] {
                if attr_is_cfg_test(&tokens[i + 2..close]) || attr_is_test(&tokens[i + 2..close]) {
                    // Advance past any chained outer attributes to the attached item.
                    let mut cur = close + 1;
                    while is_outer_attr_start(tokens, cur) {
                        if let Some(c) = matching[cur + 1] {
                            cur = c + 1;
                        } else {
                            break;
                        }
                    }
                    // Detect `#[cfg(test)] [pub(...)] mod <name>;`
                    if let Some(mod_name) = detect_external_mod_decl(tokens, matching, cur) {
                        cfg_test_mods.insert(mod_name);
                    }
                    let end = find_item_or_stmt_end(tokens, matching, cur);
                    for slot in &mut in_test[i..=end.min(tokens.len().saturating_sub(1))] {
                        *slot = true;
                    }
                    i = end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    (in_test, cfg_test_mods)
}

fn is_outer_attr_start(tokens: &[Token], i: usize) -> bool {
    tokens.get(i).is_some_and(|t| t.text == "#")
        && tokens
            .get(i + 1)
            .is_some_and(|t| t.kind == TokKind::OpenBracket)
}

fn is_inner_attr_start(tokens: &[Token], i: usize) -> bool {
    tokens.get(i).is_some_and(|t| t.text == "#")
        && tokens.get(i + 1).is_some_and(|t| t.text == "!")
        && tokens
            .get(i + 2)
            .is_some_and(|t| t.kind == TokKind::OpenBracket)
}

fn attr_is_cfg_test(inner: &[Token]) -> bool {
    if inner.first().is_none_or(|t| t.text != "cfg") {
        return false;
    }
    // Look for `test` identifier inside `cfg(...)`, ignoring `not(test)`.
    let mut i = 1usize;
    while i < inner.len() {
        if inner[i].kind == TokKind::Ident && inner[i].text == "not" {
            // Skip `not(...)`
            if inner
                .get(i + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                let mut depth = 0usize;
                i += 1;
                while i < inner.len() {
                    if inner[i].kind == TokKind::OpenParen {
                        depth += 1;
                    } else if inner[i].kind == TokKind::CloseParen {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
            }
        } else if inner[i].kind == TokKind::Ident && inner[i].text == "test" {
            return true;
        }
        i += 1;
    }
    false
}

fn attr_is_test(inner: &[Token]) -> bool {
    // Matches `#[test]` or `#[tokio::test]` or `#[core::prelude::v1::test]`
    if inner.is_empty() {
        return false;
    }
    let last_before_paren = inner
        .iter()
        .take_while(|t| t.kind != TokKind::OpenParen)
        .last();
    last_before_paren.is_some_and(|t| t.kind == TokKind::Ident && t.text == "test")
}

fn detect_external_mod_decl(
    tokens: &[Token],
    matching: &[Option<usize>],
    start: usize,
) -> Option<String> {
    let mut i = start;
    if tokens.get(i).is_some_and(|t| t.text == "pub") {
        i += 1;
        if tokens.get(i).is_some_and(|t| t.kind == TokKind::OpenParen) {
            i = matching[i]? + 1;
        }
    }
    if tokens.get(i).is_some_and(|t| t.text == "mod")
        && tokens.get(i + 1).is_some_and(|t| t.kind == TokKind::Ident)
        && tokens.get(i + 2).is_some_and(|t| t.text == ";")
    {
        return Some(tokens[i + 1].text.clone());
    }
    None
}

fn find_item_or_stmt_end(tokens: &[Token], matching: &[Option<usize>], start: usize) -> usize {
    let mut i = start;
    while i < tokens.len() {
        match tokens[i].kind {
            TokKind::OpenBrace => {
                if let Some(close) = matching[i] {
                    // For `macro! { ... };` consume optional trailing semicolon.
                    if tokens.get(close + 1).is_some_and(|t| t.text == ";") {
                        return close + 1;
                    }
                    return close;
                }
                return i;
            }
            TokKind::OpenParen | TokKind::OpenBracket => {
                if let Some(close) = matching[i] {
                    i = close + 1;
                    continue;
                }
            }
            TokKind::Punct if tokens[i].text == ";" => return i,
            TokKind::CloseBrace => return i.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    tokens.len().saturating_sub(1)
}

// ============================================================================
// Suppression Handling (`// PERF-ALLOW(<id>): <reason>` & `// BCE: <reason>`)
// ============================================================================

impl LexedFile {
    fn is_suppressed(&self, line: usize, rule: PerfRuleId, item_line: Option<usize>) -> bool {
        if self.line_or_above_has_suppression(line, rule) {
            return true;
        }
        if let Some(anchor) = item_line {
            if anchor != line && self.line_or_above_has_suppression(anchor, rule) {
                return true;
            }
        }
        false
    }

    fn line_or_above_has_suppression(&self, line: usize, rule: PerfRuleId) -> bool {
        if self.line_comments_match(line, rule) {
            return true;
        }
        let mut cur = line.saturating_sub(1);
        while cur >= 1 {
            if self.line_comments_match(cur, rule) {
                return true;
            }
            let Some(raw) = self.lines.get(cur - 1) else {
                break;
            };
            let trimmed = raw.trim();
            if trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("#[")
                || trimmed.starts_with("#![")
            {
                cur -= 1;
                continue;
            }
            break;
        }
        false
    }

    fn line_comments_match(&self, line: usize, rule: PerfRuleId) -> bool {
        let Some(comments) = self.comments_by_line.get(&line) else {
            return false;
        };
        let rule_name = rule.as_str();
        for comment in comments {
            if comment_has_perf_allow(comment, rule_name) {
                return true;
            }
            if rule == PerfRuleId::UnjustifiedIndexingAllow && comment_has_bce_reason(comment) {
                return true;
            }
        }
        false
    }
}

fn comment_has_perf_allow(comment: &str, rule_name: &str) -> bool {
    let mut search = comment;
    while let Some(pos) = search.find("PERF-ALLOW(") {
        let after_open = &search[pos + "PERF-ALLOW(".len()..];
        let Some(close) = after_open.find(')') else {
            break;
        };
        let id = after_open[..close].trim();
        let after_close = after_open[close + 1..].trim_start();
        if id == rule_name {
            if let Some(reason_raw) = after_close.strip_prefix(':') {
                let reason = reason_raw.trim().trim_end_matches("*/").trim();
                if !reason.is_empty() {
                    return true;
                }
            }
        }
        search = &after_open[close + 1..];
    }
    false
}

fn comment_has_bce_reason(comment: &str) -> bool {
    let stripped = comment
        .trim()
        .trim_start_matches("//")
        .trim_start_matches("/*")
        .trim_end_matches("*/")
        .trim();
    if let Some(pos) = stripped.find("BCE:") {
        let before = &stripped[..pos];
        let ok_boundary = before.is_empty()
            || before
                .chars()
                .next_back()
                .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_');
        if ok_boundary {
            let reason = stripped[pos + "BCE:".len()..].trim();
            if !reason.is_empty() {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// High-Level Entry Points
// ============================================================================

/// Runs `perf-lint` across a workspace root according to `opts`.
pub fn run_perf_lint(opts: &PerfLintOptions) -> Result<PerfLintReport, String> {
    let (crates, hot_crates) = discover_workspace(&opts.root)?;
    let mut report = PerfLintReport {
        crates: crates.clone(),
        hot_crates,
        files_scanned: 0,
        findings: Vec::new(),
        notes: Vec::new(),
        ratchet_violations: Vec::new(),
    };

    for krate in &crates {
        let src_dir = krate.dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let files = collect_rs_files(&src_dir)?;
        let mut lexed_map: BTreeMap<PathBuf, LexedFile> = BTreeMap::new();
        let mut skipped_test_files: BTreeSet<PathBuf> = BTreeSet::new();

        for path in &files {
            if is_skipped_path(path) {
                skipped_test_files.insert(path.clone());
                continue;
            }
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
            let lexed = lex_rust(&raw);
            if let Some(parent) = path.parent() {
                for mod_name in &lexed.cfg_test_mod_decls {
                    skipped_test_files.insert(parent.join(format!("{mod_name}.rs")));
                    skipped_test_files.insert(parent.join(mod_name).join("mod.rs"));
                }
            }
            lexed_map.insert(path.clone(), lexed);
        }

        let mut crate_has_size_guard = false;
        let mut decoders: Vec<PubDecoder> = Vec::new();
        for (path, lexed) in &lexed_map {
            if skipped_test_files.contains(path) {
                continue;
            }
            // Skip files whose entire contents are marked `#![cfg(test)]`.
            if !lexed.tokens.is_empty() && lexed.in_test.iter().all(|&t| t) {
                continue;
            }
            let rel = path.strip_prefix(&opts.root).unwrap_or(path).to_path_buf();
            report.files_scanned += 1;
            if krate.is_hot && !crate_has_size_guard && file_has_compile_time_size_guard(lexed) {
                crate_has_size_guard = true;
            }
            if krate.is_hot {
                collect_pub_decoders(lexed, &rel, &mut decoders);
            }
            analyze_lexed_file(lexed, krate, &rel, &mut report.findings);
        }

        if krate.is_hot {
            check_hot_crate_contracts(
                &opts.root,
                krate,
                crate_has_size_guard,
                &decoders,
                &mut report.findings,
            )?;
        }
    }

    check_agents_md_line_budget(&opts.root, &mut report.findings)?;

    let hot_crates_snapshot = report.hot_crates.clone();
    if opts.asm {
        run_asm_check(opts, &hot_crates_snapshot, &mut report);
    }
    if opts.llvm_lines {
        run_llvm_lines_check(opts, &hot_crates_snapshot, &mut report);
    }
    if opts.type_sizes {
        run_type_sizes_check(opts, &hot_crates_snapshot, &mut report);
    }

    report.findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.crate_name.cmp(&b.crate_name))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    if opts.ratchet {
        let (violations, notes) = apply_hot_warn_ratchet(
            &report.findings,
            &report.hot_crates,
            crate::perf_lint_baseline::HOT_WARN_BASELINE,
        );
        report.ratchet_violations = violations;
        report.notes.extend(notes);
    }

    Ok(report)
}

// ============================================================================
// Hot-crate WARN ratchet
// ============================================================================

/// Counts WARN findings per `(hot crate, rule)` pair.
#[must_use]
pub fn hot_warn_counts(
    findings: &[Finding],
    hot_crates: &BTreeSet<String>,
) -> BTreeMap<(String, &'static str), usize> {
    let mut counts = BTreeMap::new();
    for f in findings {
        if f.severity == Severity::Warn && hot_crates.contains(&f.crate_name) {
            *counts
                .entry((f.crate_name.clone(), f.rule.as_str()))
                .or_insert(0usize) += 1;
        }
    }
    counts
}

/// Compares hot-crate WARN counts against `baseline` (`(crate, rule, max)`;
/// pairs absent from it allow 0). Returns `(blocking violations, notes)`:
/// a count above its baseline is a violation, a count below it is a note
/// asking for the baseline to be tightened with `--write-baseline`.
#[must_use]
pub fn apply_hot_warn_ratchet(
    findings: &[Finding],
    hot_crates: &BTreeSet<String>,
    baseline: &[(&str, &str, usize)],
) -> (Vec<String>, Vec<String>) {
    let counts = hot_warn_counts(findings, hot_crates);
    let allowed: BTreeMap<(&str, &str), usize> =
        baseline.iter().map(|&(c, r, n)| ((c, r), n)).collect();
    let mut violations = Vec::new();
    let mut notes = Vec::new();
    for ((krate, rule), &n) in &counts {
        let max = allowed.get(&(krate.as_str(), *rule)).copied().unwrap_or(0);
        if n > max {
            violations.push(format!(
                "hot crate `{krate}` [{rule}]: {n} WARN finding(s) > ratchet baseline {max}"
            ));
        }
    }
    for (&(krate, rule), &max) in &allowed {
        let n = counts.get(&(krate.to_owned(), rule)).copied().unwrap_or(0);
        if n < max {
            notes.push(format!(
                "ratchet: hot crate `{krate}` [{rule}] is down to {n} (baseline {max}); tighten with `cargo xtask perf-lint --write-baseline`"
            ));
        }
    }
    (violations, notes)
}

/// Workspace-relative path of the generated ratchet baseline module.
pub const HOT_WARN_BASELINE_PATH: &str = "crates/xtask/src/perf_lint_baseline.rs";

/// Renders the `perf_lint_baseline.rs` module for the current hot-crate WARN counts.
#[must_use]
pub fn render_hot_warn_baseline(counts: &BTreeMap<(String, &'static str), usize>) -> String {
    let mut out = String::from(
        "//! Hot-crate `perf-lint` WARN ratchet baseline.\n\
         //!\n\
         //! GENERATED by `cargo xtask perf-lint --write-baseline`; do not hand-edit\n\
         //! except to LOWER a count. `perf-lint` fails when a hot `opt-level = 3`\n\
         //! crate has more WARN findings for a rule than listed here (absent = 0).\n\
         \n\
         /// `(hot crate, perf-lint rule id, max allowed WARN findings)`.\n\
         pub const HOT_WARN_BASELINE: &[(&str, &str, usize)] = &[\n",
    );
    for ((krate, rule), n) in counts {
        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        let _ = writeln!(out, "    (\"{krate}\", \"{rule}\", {n}),");
    }
    out.push_str("];\n");
    out
}

/// Scans a single in-memory Rust source snippet as if it lived in `crate_meta`.
///
/// Useful for unit tests and targeted inspection without creating files on disk.
#[must_use]
pub fn lint_source_snippet(source: &str, crate_meta: &CrateMeta, rel_path: &Path) -> Vec<Finding> {
    let lexed = lex_rust(source);
    let mut findings = Vec::new();
    analyze_lexed_file(&lexed, crate_meta, rel_path, &mut findings);
    findings
}

fn collect_rs_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    collect_rs_files_inner(dir, true)
}

fn collect_all_rs_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    collect_rs_files_inner(dir, false)
}

fn collect_rs_files_inner(dir: &Path, skip_aux_dirs: bool) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = fs::read_dir(&cur)
            .map_err(|e| format!("failed to read directory `{}`: {e}", cur.display()))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| format!("dir entry error in `{}`: {e}", cur.display()))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("file_type error for `{}`: {e}", path.display()))?;
            if ft.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    let skip = if skip_aux_dirs {
                        matches!(name, "tests" | "examples" | "benches" | "target")
                    } else {
                        name == "target"
                    };
                    if skip {
                        continue;
                    }
                }
                stack.push(path);
            } else if ft.is_file() && path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

// ============================================================================
// Advisory Contract Checks: Hot Crate Alloc Test, Hot Crate Size Guard, AGENTS.md
// ============================================================================

/// A bare `pub fn decode*` entry point in a hot crate's non-test `src/`.
struct PubDecoder {
    name: String,
    file: PathBuf,
    line: usize,
}

/// Collects bare-`pub` (not `pub(crate)`) `fn decode*` items outside test code,
/// skipping ones carrying `// PERF-ALLOW(hot-crate-missing-alloc-test): <reason>`.
fn collect_pub_decoders(lexed: &LexedFile, rel: &Path, out: &mut Vec<PubDecoder>) {
    let tokens = &lexed.tokens;
    for i in 0..tokens.len() {
        if lexed.in_test[i] || tokens[i].text != "pub" {
            continue;
        }
        let mut j = i + 1;
        while tokens
            .get(j)
            .is_some_and(|t| matches!(t.text.as_str(), "const" | "async" | "unsafe"))
        {
            j += 1;
        }
        if tokens.get(j).is_none_or(|t| t.text != "fn") {
            continue;
        }
        let Some(name_tok) = tokens.get(j + 1) else {
            continue;
        };
        if name_tok.kind != TokKind::Ident || !name_tok.text.starts_with("decode") {
            continue;
        }
        let line = tokens[i].line;
        if lexed.is_suppressed(line, PerfRuleId::HotCrateMissingAllocTest, Some(line)) {
            continue;
        }
        out.push(PubDecoder {
            name: name_tok.text.clone(),
            file: rel.to_path_buf(),
            line,
        });
    }
}

fn check_hot_crate_contracts(
    root: &Path,
    krate: &CrateMeta,
    has_size_guard: bool,
    decoders: &[PubDecoder],
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    let manifest_abs = krate.dir.join("Cargo.toml");
    let manifest_rel = manifest_abs
        .strip_prefix(root)
        .unwrap_or(&manifest_abs)
        .to_path_buf();

    if !has_size_guard {
        findings.push(Finding {
            rule: PerfRuleId::HotCrateMissingSizeGuard,
            severity: PerfRuleId::HotCrateMissingSizeGuard.severity(),
            crate_name: krate.name.clone(),
            file: manifest_rel.clone(),
            line: 0,
            message: format!(
                "hot crate `{}` has zero compile-time `const _: () = assert!(...size_of::<T>()...)` guards across `src/` (see AGENTS.md template 3)",
                krate.name
            ),
        });
    }

    let Some(gated_idents) = crate_alloc_gate_idents(krate)? else {
        findings.push(Finding {
            rule: PerfRuleId::HotCrateMissingAllocTest,
            severity: PerfRuleId::HotCrateMissingAllocTest.severity(),
            crate_name: krate.name.clone(),
            file: manifest_rel,
            line: 0,
            message: format!(
                "hot crate `{}` lacks a zero-alloc / allocation-budget test in `tests/` or `src/` (add a `CountingAlloc` / `GlobalAlloc` gate; see AGENTS.md template 5)",
                krate.name
            ),
        });
        return Ok(());
    };

    for d in decoders {
        if !gated_idents.contains(&d.name) {
            findings.push(Finding {
                rule: PerfRuleId::HotCrateMissingAllocTest,
                severity: PerfRuleId::HotCrateMissingAllocTest.severity(),
                crate_name: krate.name.clone(),
                file: d.file.clone(),
                line: d.line,
                message: format!(
                    "public decoder `{}` is never called by an alloc-gated test; add a `CountingAlloc` gate that decodes into a warmed (reused) target and asserts 0 steady-state allocations (encode-only gates do not cover decode)",
                    d.name
                ),
            });
        }
    }

    Ok(())
}

/// Identifiers referenced by the crate's alloc-gated test code, or `None` when
/// the crate has no alloc gate at all.
///
/// * A file installing a counting allocator (`GlobalAlloc` / `global_allocator`)
///   counts whole, since every call in that test binary runs under the counter.
/// * A file matched only by a marker name (`zero_alloc`, `alloc_count`, ...)
///   counts only the `fn` items whose name or body mentions `alloc`, so one
///   `*_zero_alloc_*` test does not turn a whole proptest suite into a gate.
/// * In `src/`, only `#[cfg(test)]` tokens count, so a decoder's own definition
///   next to a gate never satisfies the decode-gate requirement.
fn crate_alloc_gate_idents(krate: &CrateMeta) -> Result<Option<BTreeSet<String>>, String> {
    let mut found = false;
    let mut idents = BTreeSet::new();
    for sub in ["tests", "src"] {
        let dir = krate.dir.join(sub);
        if !dir.is_dir() {
            continue;
        }
        for path in collect_all_rs_files(&dir)? {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
            let lexed = lex_rust(&raw);
            if !lexed_file_has_alloc_marker(&lexed) {
                continue;
            }
            found = true;
            let tokens = &lexed.tokens;
            let in_scope = |i: usize| sub == "tests" || lexed.in_test.get(i).copied() == Some(true);
            let installs_counter = tokens.iter().any(|t| {
                t.kind == TokKind::Ident
                    && matches!(t.text.as_str(), "GlobalAlloc" | "global_allocator")
            });
            if installs_counter {
                for (i, tok) in tokens.iter().enumerate() {
                    if tok.kind == TokKind::Ident && in_scope(i) {
                        idents.insert(tok.text.clone());
                    }
                }
                continue;
            }
            for i in 0..tokens.len() {
                if tokens[i].text != "fn" || !in_scope(i) {
                    continue;
                }
                let Some((open, close)) = find_fn_body_braces(tokens, &lexed.matching, i) else {
                    continue;
                };
                let Some(item) = tokens.get(i + 1..=close) else {
                    continue;
                };
                let mentions_alloc = item.iter().any(|t| {
                    t.kind == TokKind::Ident && t.text.to_ascii_lowercase().contains("alloc")
                });
                if mentions_alloc {
                    idents.extend(
                        tokens[open..close]
                            .iter()
                            .filter(|t| t.kind == TokKind::Ident)
                            .map(|t| t.text.clone()),
                    );
                }
            }
        }
    }
    Ok(found.then_some(idents))
}

fn lexed_file_has_alloc_marker(lexed: &LexedFile) -> bool {
    for tok in &lexed.tokens {
        if tok.kind != TokKind::Ident {
            continue;
        }
        let text = tok.text.as_str();
        if matches!(text, "GlobalAlloc" | "CountingAlloc" | "global_allocator") {
            return true;
        }
        let lower = text.to_ascii_lowercase();
        if lower.contains("alloc_count")
            || lower.contains("alloc_budget")
            || lower.contains("zero_alloc")
            || lower.contains("alloc_calls")
        {
            return true;
        }
    }
    false
}

fn file_has_compile_time_size_guard(lexed: &LexedFile) -> bool {
    let tokens = &lexed.tokens;
    let matching = &lexed.matching;
    let mut i = 0usize;
    while i < tokens.len() {
        if lexed.in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident {
            let text = tokens[i].text.as_str();
            let valid_item_start = i == 0
                || matches!(
                    tokens[i - 1].text.as_str(),
                    ";" | "}" | "{" | "]" | "pub" | ")"
                );
            if text == "const" && valid_item_start {
                if tokens
                    .get(i + 1)
                    .is_some_and(|t| t.kind == TokKind::OpenBrace)
                {
                    if let Some(close) = matching[i + 1] {
                        if slice_has_size_of_assert(&tokens[i..=close]) {
                            return true;
                        }
                        i = close + 1;
                        continue;
                    }
                } else if tokens.get(i + 1).is_some_and(|t| {
                    t.kind == TokKind::Ident
                        && !matches!(t.text.as_str(), "fn" | "unsafe" | "extern")
                }) && tokens.get(i + 2).is_some_and(|t| t.text == ":")
                {
                    let end = find_item_or_stmt_end(tokens, matching, i + 1);
                    let last = end.min(tokens.len().saturating_sub(1));
                    if slice_has_size_of_assert(&tokens[i..=last]) {
                        return true;
                    }
                    i = end + 1;
                    continue;
                }
            }
            if matches!(
                text,
                "const_assert" | "const_assert_eq" | "const_assert_ne" | "assert_eq_size"
            ) && tokens.get(i + 1).is_some_and(|t| t.text == "!")
            {
                let end = find_item_or_stmt_end(tokens, matching, i + 2);
                let last = end.min(tokens.len().saturating_sub(1));
                if text == "assert_eq_size"
                    || tokens[i..=last]
                        .iter()
                        .any(|t| t.kind == TokKind::Ident && t.text == "size_of")
                {
                    return true;
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn slice_has_size_of_assert(slice: &[Token]) -> bool {
    let has_size_of = slice
        .iter()
        .any(|t| t.kind == TokKind::Ident && t.text == "size_of");
    let has_assert = slice.iter().any(|t| {
        t.kind == TokKind::Ident
            && matches!(
                t.text.as_str(),
                "assert" | "assert_eq" | "assert_ne" | "panic"
            )
    });
    has_size_of && has_assert
}

fn check_agents_md_line_budget(root: &Path, findings: &mut Vec<Finding>) -> Result<(), String> {
    let agents_path = root.join("AGENTS.md");
    if !agents_path.is_file() {
        findings.push(Finding {
            rule: PerfRuleId::AgentsMdLineBudget,
            severity: PerfRuleId::AgentsMdLineBudget.severity(),
            crate_name: "workspace".to_owned(),
            file: PathBuf::from("AGENTS.md"),
            line: 0,
            message: format!(
                "root `AGENTS.md` is missing (create a concise root `AGENTS.md` within <= {AGENTS_MD_MAX_LINES} lines)"
            ),
        });
        return Ok(());
    }

    let raw = fs::read_to_string(&agents_path)
        .map_err(|e| format!("failed to read `{}`: {e}", agents_path.display()))?;
    let line_count = raw.lines().count();
    if line_count > AGENTS_MD_MAX_LINES {
        findings.push(Finding {
            rule: PerfRuleId::AgentsMdLineBudget,
            severity: PerfRuleId::AgentsMdLineBudget.severity(),
            crate_name: "workspace".to_owned(),
            file: PathBuf::from("AGENTS.md"),
            line: line_count,
            message: format!(
                "root `AGENTS.md` has {line_count} lines (budget: <= {AGENTS_MD_MAX_LINES} lines); tighten prose and keep templates compact"
            ),
        });
    }
    Ok(())
}

fn is_skipped_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name == "build.rs" || name == "tests.rs" {
            return true;
        }
    }
    for comp in path.components() {
        if let Some(s) = comp.as_os_str().to_str() {
            if matches!(s, "tests" | "examples" | "benches") {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// Per-File Analysis Dispatcher (All 17 Static Rules)
// ============================================================================

struct FileCtx<'a> {
    lexed: &'a LexedFile,
    krate: &'a CrateMeta,
    rel_path: &'a Path,
    findings: &'a mut Vec<Finding>,
}

impl FileCtx<'_> {
    fn emit(&mut self, rule: PerfRuleId, line: usize, item_line: Option<usize>, message: String) {
        if self.lexed.is_suppressed(line, rule, item_line) {
            return;
        }
        self.findings.push(Finding {
            rule,
            severity: rule.severity(),
            crate_name: self.krate.name.clone(),
            file: self.rel_path.to_path_buf(),
            line,
            message,
        });
    }
}

fn analyze_lexed_file(
    lexed: &LexedFile,
    krate: &CrateMeta,
    rel_path: &Path,
    findings: &mut Vec<Finding>,
) {
    let mut ctx = FileCtx {
        lexed,
        krate,
        rel_path,
        findings,
    };

    check_unjustified_indexing_allow(&mut ctx);
    check_large_enum_allow_without_size_assert(&mut ctx);
    check_siphash_internal_key(&mut ctx);
    check_unbounded_tls_scratch(&mut ctx);
    check_tokio_sync_lock(&mut ctx);
    check_tokio_builder_uncapped(&mut ctx);
    check_blocking_io_in_async(&mut ctx);
    check_vec_front_shift(&mut ctx);
    check_fast_polling_timer(&mut ctx);
    check_unbounded_os_thread_stack(&mut ctx);
    check_bytes_slice_retention(&mut ctx);
    check_macro_and_log_bloat(&mut ctx);
    check_functions(&mut ctx);
    check_structs(&mut ctx);
    check_loops(&mut ctx);
    check_alloc_under_lock(&mut ctx);
}

// ============================================================================
// Rule 1a: unjustified-indexing-allow (ERROR)
// ============================================================================

fn check_unjustified_indexing_allow(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        let open_bracket = if is_outer_attr_start(tokens, i) {
            Some(i + 1)
        } else if is_inner_attr_start(tokens, i) {
            Some(i + 2)
        } else {
            None
        };
        let Some(ob) = open_bracket else {
            i += 1;
            continue;
        };
        let Some(cb) = matching[ob] else {
            i += 1;
            continue;
        };
        let inner = &tokens[ob + 1..cb];
        if attr_allows_indexing_slicing(inner) {
            let attr_line = tokens[i].line;
            ctx.emit(
                PerfRuleId::UnjustifiedIndexingAllow,
                attr_line,
                None,
                "`#[allow(clippy::indexing_slicing)]` requires a `// BCE: <reason>` comment proving bounds-check elimination or safety".to_owned(),
            );
        }
        i = cb + 1;
    }
}

fn attr_allows_indexing_slicing(inner: &[Token]) -> bool {
    let is_allow = inner
        .first()
        .is_some_and(|t| t.kind == TokKind::Ident && matches!(t.text.as_str(), "allow" | "expect"));
    if !is_allow {
        return false;
    }
    for w in inner.windows(3) {
        if w[0].text == "clippy" && w[1].text == "::" && w[2].text == "indexing_slicing" {
            return true;
        }
    }
    false
}

// ============================================================================
// Rule 1c: large-enum-allow-without-size-assert (WARN, all crates)
// ============================================================================

/// Every `clippy::large_enum_variant` escape must pin the enum's size with a
/// `const _: () = assert!(size_of::<Enum>() ...)` in the same file, so the
/// accepted inline payload cannot silently grow.
fn check_large_enum_allow_without_size_assert(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        let (ob, is_inner) = if is_outer_attr_start(tokens, i) {
            (i + 1, false)
        } else if is_inner_attr_start(tokens, i) {
            (i + 2, true)
        } else {
            i += 1;
            continue;
        };
        let Some(cb) = matching[ob] else {
            i += 1;
            continue;
        };
        if !attr_allows_clippy_lint(&tokens[ob + 1..cb], "large_enum_variant") {
            i = cb + 1;
            continue;
        }
        let attr_line = tokens[i].line;
        let target = if is_inner {
            None
        } else {
            attributed_enum_name(tokens, matching, cb + 1)
        };
        match target {
            Some(name) if file_has_size_assert(tokens, name) => {}
            Some(name) => ctx.emit(
                PerfRuleId::LargeEnumAllowWithoutSizeAssert,
                attr_line,
                Some(attr_line),
                format!(
                    "`#[allow(clippy::large_enum_variant)]` on `enum {name}` needs an adjacent `const _: () = assert!(core::mem::size_of::<{name}>() <= N);` pinning the accepted size"
                ),
            ),
            None => ctx.emit(
                PerfRuleId::LargeEnumAllowWithoutSizeAssert,
                attr_line,
                Some(attr_line),
                "`clippy::large_enum_variant` allowed outside a single `enum` item; attach it to each enum together with a `const` `size_of::<Enum>()` assert".to_owned(),
            ),
        }
        i = cb + 1;
    }
}

/// `allow(...)` / `expect(...)` / `cfg_attr(..., allow(...))` naming `clippy::<lint>`.
fn attr_allows_clippy_lint(inner: &[Token], lint: &str) -> bool {
    let is_allow = inner.first().is_some_and(|t| {
        t.kind == TokKind::Ident && matches!(t.text.as_str(), "allow" | "expect" | "cfg_attr")
    });
    is_allow
        && inner
            .windows(3)
            .any(|w| w[0].text == "clippy" && w[1].text == "::" && w[2].text == lint)
}

/// Skips further outer attributes and a visibility after an attribute ending at
/// `start - 1`, returning the enum name when the attributed item is an `enum`.
fn attributed_enum_name<'t>(
    tokens: &'t [Token],
    matching: &[Option<usize>],
    mut start: usize,
) -> Option<&'t str> {
    while is_outer_attr_start(tokens, start) {
        start = matching[start + 1]? + 1;
    }
    if tokens.get(start).is_some_and(|t| t.text == "pub") {
        start += 1;
        if tokens
            .get(start)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            start = matching[start]? + 1;
        }
    }
    if tokens.get(start).is_some_and(|t| t.text == "enum") {
        tokens
            .get(start + 1)
            .filter(|t| t.kind == TokKind::Ident)
            .map(|t| t.text.as_str())
    } else {
        None
    }
}

// ============================================================================
// Rule 4a: siphash-internal-key (ERROR)
// ============================================================================

const TRUSTED_INTERNAL_KEYS: &[&str] = &[
    "SymId", "SlotId", "Revision", "u32", "u64", "usize", "i32", "i64",
];

fn check_siphash_internal_key(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let (imports_std_map, imports_std_set) = detect_std_hash_imports(tokens, &ctx.lexed.in_test);

    for i in 0..tokens.len() {
        if ctx.lexed.in_test[i] {
            continue;
        }
        if tokens[i].kind != TokKind::Ident {
            continue;
        }
        let is_map = tokens[i].text == "HashMap";
        let is_set = tokens[i].text == "HashSet";
        if !is_map && !is_set {
            continue;
        }
        // Skip `use ...` lines themselves and type aliases `type HashMap = ...`.
        if is_in_use_or_type_alias_lhs(tokens, i) {
            continue;
        }
        let explicitly_std = is_std_collections_path(tokens, i);
        let explicitly_other = !explicitly_std
            && i >= 1
            && tokens[i - 1].text == "::"
            && !is_bare_global_std(tokens, i);
        if explicitly_other {
            continue;
        }
        if !explicitly_std && ((is_map && !imports_std_map) || (is_set && !imports_std_set)) {
            continue;
        }

        // Find `<...>` or `::<...>` after `HashMap`/`HashSet`.
        let angle_start = if tokens.get(i + 1).is_some_and(|t| t.text == "<") {
            Some(i + 1)
        } else if tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.text == "<")
        {
            Some(i + 2)
        } else {
            None
        };
        let Some(a_start) = angle_start else {
            continue;
        };
        let Some(a_end) = find_matching_angle(tokens, a_start) else {
            continue;
        };
        let args = split_top_level_commas(&tokens[a_start + 1..a_end]);
        // Only default-SipHash instantiations: HashMap<K, V> (2 args) or HashSet<K> (1 arg).
        let is_default_siphash = (is_map && args.len() == 2) || (is_set && args.len() == 1);
        if !is_default_siphash {
            continue;
        }
        let Some(key_tokens) = args.first() else {
            continue;
        };
        if is_trusted_internal_key(key_tokens) {
            let key_desc = join_tokens(key_tokens);
            let coll = tokens[i].text.as_str();
            ctx.emit(
                PerfRuleId::SiphashInternalKey,
                tokens[i].line,
                None,
                format!(
                    "`std::collections::{coll}<{key_desc}, ...>` uses SipHash on trusted internal key `{key_desc}`; use a fast non-cryptographic hasher (`BuildHasherDefault<...>`) or flat/open-addressed index"
                ),
            );
        }
    }
}

fn detect_std_hash_imports(tokens: &[Token], in_test: &[bool]) -> (bool, bool) {
    let mut std_map = false;
    let mut std_set = false;
    let mut i = 0usize;
    while i < tokens.len() {
        if in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let stmt_end = find_semi(tokens, i);
            let slice = &tokens[i + 1..stmt_end];
            if slice_imports_from_std_collections(slice, "HashMap") {
                std_map = true;
            }
            if slice_imports_from_std_collections(slice, "HashSet") {
                std_set = true;
            }
            i = stmt_end + 1;
            continue;
        }
        i += 1;
    }
    (std_map, std_set)
}

fn slice_imports_from_std_collections(slice: &[Token], target: &str) -> bool {
    let has_std_collections = slice.windows(3).any(|w| {
        (w[0].text == "std" || w[0].text == "alloc")
            && w[1].text == "::"
            && w[2].text == "collections"
    });
    if !has_std_collections {
        return false;
    }
    // Check `target` appears and is not renamed away via `as SomethingElse` (unless `as HashMap`).
    for (idx, tok) in slice.iter().enumerate() {
        if tok.kind == TokKind::Punct && tok.text == "*" {
            return true;
        }
        if tok.kind == TokKind::Ident && tok.text == target {
            let renamed_away = slice.get(idx + 1).is_some_and(|t| t.text == "as")
                && slice.get(idx + 2).is_some_and(|t| t.text != target);
            if !renamed_away {
                return true;
            }
        }
    }
    false
}

fn is_in_use_or_type_alias_lhs(tokens: &[Token], idx: usize) -> bool {
    let mut j = idx;
    while j > 0 {
        j -= 1;
        let t = &tokens[j];
        if t.text == ";" || t.kind == TokKind::OpenBrace || t.kind == TokKind::CloseBrace {
            return false;
        }
        if t.kind == TokKind::Ident && t.text == "use" {
            return true;
        }
        if t.text == "=" {
            return false;
        }
        if t.kind == TokKind::Ident && t.text == "type" {
            return true;
        }
    }
    false
}

fn is_std_collections_path(tokens: &[Token], idx: usize) -> bool {
    idx >= 4
        && tokens[idx - 1].text == "::"
        && tokens[idx - 2].text == "collections"
        && tokens[idx - 3].text == "::"
        && matches!(tokens[idx - 4].text.as_str(), "std" | "alloc")
}

fn is_bare_global_std(tokens: &[Token], idx: usize) -> bool {
    idx >= 2 && tokens[idx - 1].text == "::" && tokens[idx - 2].text == "collections"
}

fn is_trusted_internal_key(key_tokens: &[Token]) -> bool {
    if key_tokens.is_empty() {
        return false;
    }
    // Tuple of trusted keys, e.g. `(u32, u32)` or `(SymId, SymId)`
    if key_tokens
        .first()
        .is_some_and(|t| t.kind == TokKind::OpenParen)
        && key_tokens
            .last()
            .is_some_and(|t| t.kind == TokKind::CloseParen)
    {
        let inner = &key_tokens[1..key_tokens.len() - 1];
        if inner.is_empty() {
            return false;
        }
        let parts = split_top_level_commas(inner);
        return !parts.is_empty() && parts.iter().all(|p| is_trusted_internal_key(p));
    }
    // Reject references/slices/generic wrappers like `&str`, `Vec<u8>`, `Option<u32>`.
    if key_tokens
        .iter()
        .any(|t| matches!(t.text.as_str(), "&" | "<" | "[" | "*"))
    {
        return false;
    }
    let Some(last) = key_tokens.last() else {
        return false;
    };
    last.kind == TokKind::Ident && TRUSTED_INTERNAL_KEYS.contains(&last.text.as_str())
}

// ============================================================================
// Rule 4c: unbounded-tls-scratch (ERROR)
// ============================================================================

fn check_unbounded_tls_scratch(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let has_cap_guard = file_has_scratch_cap_guard(tokens);

    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "thread_local"
            && tokens.get(i + 1).is_some_and(|t| t.text == "!")
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::OpenBrace)
        {
            if let Some(close) = matching[i + 2] {
                let tls_line = tokens[i].line;
                if let Some(refcell_line) = find_refcell_vec_in_slice(&tokens[i + 3..close]) {
                    if !has_cap_guard {
                        ctx.emit(
                            PerfRuleId::UnboundedTlsScratch,
                            refcell_line,
                            Some(tls_line),
                            "`thread_local!` `RefCell<Vec<...>>` scratch buffer lacks a capacity-cap/shrink guard (`shrink_to` / `64 * 1024` / `MAX_SCRATCH`)".to_owned(),
                        );
                    }
                }
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn find_refcell_vec_in_slice(slice: &[Token]) -> Option<usize> {
    for i in 0..slice.len() {
        if slice[i].kind == TokKind::Ident && slice[i].text == "RefCell" {
            let mut j = i + 1;
            if slice.get(j).is_some_and(|t| t.text == "<") {
                j += 1;
                // Walk path prefix like `std::vec::Vec`
                while slice.get(j + 1).is_some_and(|t| t.text == "::") {
                    j += 2;
                }
                if slice.get(j).is_some_and(|t| t.text == "Vec")
                    && slice.get(j + 1).is_some_and(|t| t.text == "<")
                {
                    return Some(slice[i].line);
                }
            }
        }
    }
    None
}

fn file_has_scratch_cap_guard(tokens: &[Token]) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Ident
            && (tok.text == "shrink_to"
                || tok.text == "shrink_to_fit"
                || tok.text.contains("MAX_SCRATCH"))
        {
            return true;
        }
        if tok.kind == TokKind::Number && matches!(tok.text.as_str(), "65536" | "65_536") {
            return true;
        }
        if tok.kind == TokKind::Number
            && tok.text == "64"
            && tokens.get(i + 1).is_some_and(|t| t.text == "*")
            && tokens.get(i + 2).is_some_and(|t| t.text == "1024")
        {
            return true;
        }
        if tok.kind == TokKind::Ident
            && tok.text == "capacity"
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::CloseParen)
            && tokens
                .get(i + 3)
                .is_some_and(|t| matches!(t.text.as_str(), ">" | ">="))
        {
            return true;
        }
    }
    false
}

// ============================================================================
// Rule 6a: tokio-sync-lock (WARN)
// ============================================================================

fn check_tokio_sync_lock(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        // `use tokio::sync::{Mutex, RwLock}` or `use tokio::sync::Mutex`
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let use_line = tokens[i].line;
            let end = find_semi(tokens, i);
            let slice = &tokens[i + 1..end];
            if slice
                .windows(3)
                .any(|w| w[0].text == "tokio" && w[1].text == "::" && w[2].text == "sync")
            {
                for tok in slice {
                    if tok.kind == TokKind::Ident && matches!(tok.text.as_str(), "Mutex" | "RwLock")
                    {
                        ctx.emit(
                            PerfRuleId::TokioSyncLock,
                            tok.line,
                            Some(use_line),
                            format!(
                                "`tokio::sync::{}` is heavy for short critical sections; prefer `std::sync::{}` unless held across `.await`",
                                tok.text, tok.text
                            ),
                        );
                    }
                }
            }
            i = end + 1;
            continue;
        }

        // Direct path `tokio::sync::Mutex` / `tokio::sync::RwLock`
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "tokio"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.text == "sync")
            && tokens.get(i + 3).is_some_and(|t| t.text == "::")
            && tokens
                .get(i + 4)
                .is_some_and(|t| matches!(t.text.as_str(), "Mutex" | "RwLock"))
        {
            let lock_ty = tokens[i + 4].text.as_str();
            ctx.emit(
                PerfRuleId::TokioSyncLock,
                tokens[i].line,
                None,
                format!(
                    "`tokio::sync::{lock_ty}` is heavy for short critical sections; prefer `std::sync::{lock_ty}` unless held across `.await`"
                ),
            );
            i += 5;
            continue;
        }
        let _ = matching;
        i += 1;
    }
}

// ============================================================================
// Functions: Rules 2 (`inline-cold-error-format`), 3b (`large-generic-fn`), 6d (`inline-misuse`)
// ============================================================================

struct FnAttrInfo {
    is_cold: bool,
    inline_bare_line: Option<usize>,
    inline_always_line: Option<usize>,
    first_attr_line: Option<usize>,
}

fn check_functions(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }

        // Check bare `#[inline(always)]` even on non-fn items, and gather fn attrs.
        if is_outer_attr_start(tokens, i) {
            let (attrs, next_idx) = collect_outer_attrs(tokens, matching, i);
            if let Some(always_line) = attrs.inline_always_line {
                ctx.emit(
                    PerfRuleId::InlineMisuse,
                    always_line,
                    attrs.first_attr_line,
                    "`#[inline(always)]` forces inlining even on cold paths and bloats `.text`; prefer `#[inline]` or PGO".to_owned(),
                );
            }
            if let Some(fn_idx) = skip_fn_qualifiers(tokens, matching, next_idx) {
                inspect_function(ctx, fn_idx, &attrs);
                i = fn_idx + 1;
                continue;
            }
            i = next_idx.max(i + 1);
            continue;
        }

        // Function without outer attributes
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "fn" {
            // Skip `fn(...)` function pointer types.
            if tokens.get(i + 1).is_some_and(|t| t.kind == TokKind::Ident) {
                let empty_attrs = FnAttrInfo {
                    is_cold: false,
                    inline_bare_line: None,
                    inline_always_line: None,
                    first_attr_line: None,
                };
                inspect_function(ctx, i, &empty_attrs);
            }
        }
        i += 1;
    }
}

fn collect_outer_attrs(
    tokens: &[Token],
    matching: &[Option<usize>],
    start: usize,
) -> (FnAttrInfo, usize) {
    let mut info = FnAttrInfo {
        is_cold: false,
        inline_bare_line: None,
        inline_always_line: None,
        first_attr_line: Some(tokens[start].line),
    };
    let mut i = start;
    while is_outer_attr_start(tokens, i) {
        let Some(close) = matching[i + 1] else {
            break;
        };
        let inner = &tokens[i + 2..close];
        if inner.len() == 1 && inner[0].text == "cold" {
            info.is_cold = true;
        } else if inner.first().is_some_and(|t| t.text == "inline") {
            if inner.len() == 1 {
                info.inline_bare_line = Some(tokens[i].line);
            } else if inner.get(1).is_some_and(|t| t.kind == TokKind::OpenParen)
                && inner.get(2).is_some_and(|t| t.text == "always")
            {
                info.inline_always_line = Some(tokens[i].line);
            }
        }
        i = close + 1;
    }
    (info, i)
}

fn skip_fn_qualifiers(tokens: &[Token], matching: &[Option<usize>], start: usize) -> Option<usize> {
    let mut i = start;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind != TokKind::Ident {
            return None;
        }
        match tok.text.as_str() {
            "pub" => {
                i += 1;
                if tokens.get(i).is_some_and(|t| t.kind == TokKind::OpenParen) {
                    i = matching[i]? + 1;
                }
            }
            "default" | "const" | "async" | "unsafe" => i += 1,
            "extern" => {
                i += 1;
                if tokens.get(i).is_some_and(|t| t.kind == TokKind::Str) {
                    i += 1;
                }
            }
            "fn" => {
                if tokens.get(i + 1).is_some_and(|t| t.kind == TokKind::Ident) {
                    return Some(i);
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

fn inspect_function(ctx: &mut FileCtx<'_>, fn_idx: usize, attrs: &FnAttrInfo) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let fn_name = tokens[fn_idx + 1].text.as_str();
    let fn_line = tokens[fn_idx].line;
    let anchor_line = attrs.first_attr_line.unwrap_or(fn_line);

    let mut cur = fn_idx + 2;
    let mut has_bounded_type_param = false;
    let mut has_type_param = false;
    if tokens.get(cur).is_some_and(|t| t.text == "<") {
        let Some(end_gen) = find_matching_angle(tokens, cur) else {
            return;
        };
        let (tp, bounded) = analyze_generic_params(&tokens[cur + 1..end_gen]);
        has_type_param = tp;
        has_bounded_type_param = bounded;
        cur = end_gen + 1;
    }

    if !tokens
        .get(cur)
        .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return;
    }
    let Some(close_paren) = matching[cur] else {
        return;
    };
    let has_impl_trait_param = params_have_impl_trait(&tokens[cur + 1..close_paren]);
    cur = close_paren + 1;

    // Scan return type and optional `where` clause until `{` or `;`.
    let mut has_where = false;
    let mut body_open = None;
    while cur < tokens.len() {
        match tokens[cur].kind {
            TokKind::OpenBrace => {
                body_open = Some(cur);
                break;
            }
            TokKind::Punct if tokens[cur].text == ";" => return,
            TokKind::Ident if tokens[cur].text == "where" => {
                has_where = true;
                cur += 1;
            }
            TokKind::OpenParen | TokKind::OpenBracket => {
                if let Some(c) = matching[cur] {
                    cur = c + 1;
                    continue;
                }
                cur += 1;
            }
            _ => cur += 1,
        }
    }
    let Some(open_b) = body_open else {
        return;
    };
    let Some(close_b) = matching[open_b] else {
        return;
    };

    let fn_span_lines = tokens[close_b].line.saturating_sub(fn_line) + 1;

    // Rule 6d: `#[inline]` on function > 30 lines.
    if let Some(inline_line) = attrs.inline_bare_line {
        if fn_span_lines > 30 {
            ctx.emit(
                PerfRuleId::InlineMisuse,
                inline_line,
                Some(anchor_line),
                format!(
                    "`#[inline]` on `{fn_name}` ({fn_span_lines} lines > 30) risks `.text` bloat; remove `#[inline]` and let LLVM/PGO decide"
                ),
            );
        }
    }

    // Rule 3b: `large-generic-fn` (> 40 lines in shipped crates).
    let is_generic_monomorph =
        has_bounded_type_param || (has_type_param && has_where) || has_impl_trait_param;
    if ctx.krate.is_shipped && is_generic_monomorph && fn_span_lines > 40 {
        ctx.emit(
            PerfRuleId::LargeGenericFn,
            fn_line,
            Some(anchor_line),
            format!(
                "generic function `{fn_name}` is {fn_span_lines} lines (> 40); delegate body to a non-generic inner kernel (momo pattern) to curb monomorphization bloat"
            ),
        );
    }

    // Rule 2: `inline-cold-error-format` (hot crates, non-`#[cold]` functions).
    if ctx.krate.is_hot && !attrs.is_cold {
        check_inline_cold_error_format_in_body(ctx, open_b + 1, close_b, anchor_line);
    }
}

fn analyze_generic_params(params: &[Token]) -> (bool, bool) {
    let parts = split_top_level_commas(params);
    let mut has_type_param = false;
    let mut has_bounded = false;
    for part in parts {
        let Some(first) = part.first() else {
            continue;
        };
        if first.kind == TokKind::Lifetime || first.text == "const" {
            continue;
        }
        if first.kind == TokKind::Ident {
            has_type_param = true;
            if part.iter().any(|t| t.text == ":") {
                has_bounded = true;
            }
        }
    }
    (has_type_param, has_bounded)
}

fn params_have_impl_trait(params: &[Token]) -> bool {
    params
        .windows(2)
        .any(|w| w[0].kind == TokKind::Ident && w[0].text == "impl" && w[1].kind == TokKind::Ident)
}

fn check_inline_cold_error_format_in_body(
    ctx: &mut FileCtx<'_>,
    start: usize,
    end: usize,
    fn_anchor: usize,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = start;

    while i < end {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        // Skip nested `#[cold] fn ...` inside the body.
        if is_outer_attr_start(tokens, i) {
            let (attrs, next_idx) = collect_outer_attrs(tokens, matching, i);
            if attrs.is_cold {
                if let Some(fn_idx) = skip_fn_qualifiers(tokens, matching, next_idx) {
                    let fn_end = find_item_or_stmt_end(tokens, matching, fn_idx);
                    i = fn_end + 1;
                    continue;
                }
            }
        }

        // Pattern A: `Err(...format!(...))` or multi-field `Err(SomeError { a, b })`
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "Err"
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            if let Some(close) = matching[i + 1] {
                let inner = &tokens[i + 2..close];
                let line = tokens[i].line;
                if contains_format_macro(inner) {
                    ctx.emit(
                        PerfRuleId::InlineColdErrorFormat,
                        line,
                        Some(fn_anchor),
                        "inline `Err(...format!(...))` in hot-crate function; outline into a `#[cold] #[inline(never)] fn err_*()` helper and keep `Result<T, E>` <= 24 B".to_owned(),
                    );
                } else if contains_multifield_struct_literal(tokens, matching, i + 2, close) {
                    ctx.emit(
                        PerfRuleId::InlineColdErrorFormat,
                        line,
                        Some(fn_anchor),
                        "multi-field `Err(Error { ... })` constructed inline in hot-crate function; outline into `#[cold] #[inline(never)]` and box rich error payloads".to_owned(),
                    );
                }
            }
        }

        // Pattern B: `.ok_or_else(|| ... format!(...))`
        if tokens[i].text == "."
            && tokens.get(i + 1).is_some_and(|t| t.text == "ok_or_else")
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            if let Some(close) = matching[i + 2] {
                let inner = &tokens[i + 3..close];
                if contains_format_macro(inner) {
                    ctx.emit(
                        PerfRuleId::InlineColdErrorFormat,
                        tokens[i + 1].line,
                        Some(fn_anchor),
                        "inline `.ok_or_else(|| ... format!(...))` in hot-crate function; outline into a `#[cold] #[inline(never)] fn err_*()` helper".to_owned(),
                    );
                }
            }
        }

        i += 1;
    }
}

fn contains_format_macro(slice: &[Token]) -> bool {
    slice.windows(3).any(|w| {
        w[0].kind == TokKind::Ident
            && w[0].text == "format"
            && w[1].text == "!"
            && w[2].kind == TokKind::OpenParen
    })
}

fn contains_multifield_struct_literal(
    tokens: &[Token],
    matching: &[Option<usize>],
    start: usize,
    end: usize,
) -> bool {
    for i in start..end {
        if tokens[i].kind == TokKind::Ident
            && tokens[i]
                .text
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.kind == TokKind::OpenBrace)
        {
            if let Some(close) = matching[i + 1] {
                if close < end {
                    let fields = split_top_level_commas(&tokens[i + 2..close]);
                    let non_empty = fields.iter().filter(|f| !f.is_empty()).count();
                    if non_empty >= 2 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

// ============================================================================
// Structs: Rules 5a (`repr-c-field-order`), 5b (`missed-int-niche`),
//          5c (`unpacked-bool-fields`), 5d (`missing-size-assert`)
// ============================================================================

fn check_structs(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        let mut is_repr_c = false;
        let mut first_attr_line = None;
        let mut cur = i;
        if is_outer_attr_start(tokens, cur) {
            first_attr_line = Some(tokens[cur].line);
            while is_outer_attr_start(tokens, cur) {
                let Some(close) = matching[cur + 1] else {
                    break;
                };
                if attr_is_repr_c(&tokens[cur + 2..close]) {
                    is_repr_c = true;
                }
                cur = close + 1;
            }
        }

        // Check `[pub[(...)]] struct <Name>`. Every visibility is hot state:
        // `pub(crate)` / private kernels (`Reader`, `PathStack`, `Seen`) sit on
        // the same hot paths as the public API.
        let mut vis = "";
        let mut s = cur;
        if tokens.get(s).is_some_and(|t| t.text == "pub") {
            vis = "pub ";
            s += 1;
            if tokens.get(s).is_some_and(|t| t.kind == TokKind::OpenParen) {
                vis = match tokens.get(s + 1).map(|t| t.text.as_str()) {
                    Some("crate") => "pub(crate) ",
                    Some("super") => "pub(super) ",
                    _ => "pub(in ..) ",
                };
                if let Some(close) = matching[s] {
                    s = close + 1;
                }
            }
        }

        if tokens.get(s).is_some_and(|t| t.text == "struct")
            && tokens.get(s + 1).is_some_and(|t| t.kind == TokKind::Ident)
        {
            let name = tokens[s + 1].text.as_str();
            let struct_line = tokens[s].line;
            let anchor = first_attr_line.unwrap_or(struct_line);
            let mut body_idx = s + 2;
            if tokens.get(body_idx).is_some_and(|t| t.text == "<") {
                if let Some(end_gen) = find_matching_angle(tokens, body_idx) {
                    body_idx = end_gen + 1;
                }
            }
            // Skip optional `where ...` before `{`
            while body_idx < tokens.len()
                && !matches!(
                    tokens[body_idx].kind,
                    TokKind::OpenBrace | TokKind::OpenParen
                )
                && tokens[body_idx].text != ";"
            {
                body_idx += 1;
            }

            let is_unit = tokens.get(body_idx).is_some_and(|t| t.text == ";");

            if ctx.krate.is_hot && !is_unit && !file_has_size_assert(tokens, name) {
                ctx.emit(
                    PerfRuleId::MissingSizeAssert,
                    struct_line,
                    Some(anchor),
                    format!(
                        "`{vis}struct {name}` in hot crate lacks a compile-time `const _: () = assert!(...size_of::<{name}>()...)` layout guard"
                    ),
                );
            }

            if let Some(body_tok) = tokens.get(body_idx) {
                if body_tok.kind == TokKind::OpenBrace {
                    if let Some(close) = matching[body_idx] {
                        let fields = parse_named_struct_fields(&tokens[body_idx + 1..close]);
                        check_struct_fields(ctx, name, struct_line, anchor, is_repr_c, &fields);
                        i = close + 1;
                        continue;
                    }
                } else if body_tok.kind == TokKind::OpenParen {
                    if let Some(close) = matching[body_idx] {
                        let fields = parse_tuple_struct_fields(&tokens[body_idx + 1..close]);
                        check_struct_fields(ctx, name, struct_line, anchor, is_repr_c, &fields);
                        i = close + 1;
                        continue;
                    }
                }
            }
            i = body_idx + 1;
            continue;
        }
        i += 1;
    }
}

fn attr_is_repr_c(inner: &[Token]) -> bool {
    if inner.first().is_none_or(|t| t.text != "repr") {
        return false;
    }
    inner
        .iter()
        .any(|t| t.kind == TokKind::Ident && t.text == "C")
}

struct StructField<'a> {
    line: usize,
    ty: &'a [Token],
}

fn parse_named_struct_fields(body: &[Token]) -> Vec<StructField<'_>> {
    let mut fields = Vec::new();
    for part in split_top_level_commas(body) {
        if part.is_empty() {
            continue;
        }
        // Skip leading field attributes `#[...]`
        let mut p = 0usize;
        while p < part.len() && part[p].text == "#" {
            if part
                .get(p + 1)
                .is_some_and(|t| t.kind == TokKind::OpenBracket)
            {
                let mut depth = 0usize;
                p += 1;
                while p < part.len() {
                    if part[p].kind == TokKind::OpenBracket {
                        depth += 1;
                    } else if part[p].kind == TokKind::CloseBracket {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            p += 1;
                            break;
                        }
                    }
                    p += 1;
                }
            } else {
                break;
            }
        }
        // Find top-level `:` separating field name from type.
        if let Some(colon) = part[p..].iter().position(|t| t.text == ":") {
            let ty = &part[p + colon + 1..];
            if !ty.is_empty() {
                fields.push(StructField {
                    line: ty[0].line,
                    ty,
                });
            }
        }
    }
    fields
}

fn parse_tuple_struct_fields(body: &[Token]) -> Vec<StructField<'_>> {
    let mut fields = Vec::new();
    for part in split_top_level_commas(body) {
        if part.is_empty() {
            continue;
        }
        let mut p = 0usize;
        // Skip field attributes and `pub[(...)]`
        while p < part.len() {
            if part[p].text == "#"
                && part
                    .get(p + 1)
                    .is_some_and(|t| t.kind == TokKind::OpenBracket)
            {
                let mut depth = 0usize;
                p += 1;
                while p < part.len() {
                    if part[p].kind == TokKind::OpenBracket {
                        depth += 1;
                    } else if part[p].kind == TokKind::CloseBracket {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            p += 1;
                            break;
                        }
                    }
                    p += 1;
                }
            } else if part[p].text == "pub" {
                p += 1;
                if part.get(p).is_some_and(|t| t.kind == TokKind::OpenParen) {
                    let mut depth = 0usize;
                    while p < part.len() {
                        if part[p].kind == TokKind::OpenParen {
                            depth += 1;
                        } else if part[p].kind == TokKind::CloseParen {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                p += 1;
                                break;
                            }
                        }
                        p += 1;
                    }
                }
            } else {
                break;
            }
        }
        let ty = &part[p..];
        if !ty.is_empty() {
            fields.push(StructField {
                line: ty[0].line,
                ty,
            });
        }
    }
    fields
}

fn check_struct_fields(
    ctx: &mut FileCtx<'_>,
    name: &str,
    struct_line: usize,
    anchor: usize,
    is_repr_c: bool,
    fields: &[StructField<'_>],
) {
    // Rule 5a: `repr-c-field-order`
    if is_repr_c && fields.len() >= 2 {
        let layouts: Option<Vec<(usize, usize)>> =
            fields.iter().map(|f| estimate_type_layout(f.ty)).collect();
        if let Some(layouts) = layouts {
            let (actual_size, internal_pad) = simulate_c_layout(&layouts);
            let mut optimal = layouts;
            optimal.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
            let (optimal_size, _) = simulate_c_layout(&optimal);
            if internal_pad > 0 || actual_size > optimal_size {
                ctx.emit(
                    PerfRuleId::ReprCFieldOrder,
                    struct_line,
                    Some(anchor),
                    format!(
                        "`#[repr(C)] struct {name}` has {internal_pad} B internal padding (size {actual_size} B vs optimal {optimal_size} B); reorder fields by descending alignment"
                    ),
                );
            }
        }
    }

    if !ctx.krate.is_hot {
        return;
    }

    // Rule 5b: `missed-int-niche` and Rule 5c: `unpacked-bool-fields`
    let mut bool_count = 0usize;
    for field in fields {
        if let Some(int_ty) = match_option_int_niche(field.ty) {
            ctx.emit(
                PerfRuleId::MissedIntNiche,
                field.line,
                Some(anchor),
                format!(
                    "`Option<{int_ty}>` in hot-crate struct `{name}` doubles field size; consider `Option<NonZero{}>` or a sentinel value",
                    int_to_nonzero_suffix(int_ty)
                ),
            );
        }
        if field.ty.len() == 1 && field.ty[0].text == "bool" {
            bool_count += 1;
        }
    }

    if bool_count >= 3 {
        ctx.emit(
            PerfRuleId::UnpackedBoolFields,
            struct_line,
            Some(anchor),
            format!(
                "hot-crate struct `{name}` has {bool_count} separate `bool` fields (>= 3); pack flags into a `u8`/`u16` bitfield"
            ),
        );
    }
}

fn estimate_type_layout(ty: &[Token]) -> Option<(usize, usize)> {
    if ty.is_empty() {
        return None;
    }
    // Array `[T; N]`
    if ty.first().is_some_and(|t| t.kind == TokKind::OpenBracket)
        && ty.last().is_some_and(|t| t.kind == TokKind::CloseBracket)
    {
        let inner = &ty[1..ty.len() - 1];
        let semi = inner.iter().position(|t| t.text == ";")?;
        let elem = estimate_type_layout(&inner[..semi])?;
        let count_tok = inner.get(semi + 1)?;
        if count_tok.kind == TokKind::Number {
            let n: usize = count_tok.text.replace('_', "").parse().ok()?;
            return Some((elem.0.checked_mul(n)?, elem.1));
        }
        return None;
    }
    // References and raw pointers
    if ty[0].text == "*" {
        return Some((8, 8));
    }
    if ty[0].text == "&" {
        let is_fat = ty
            .iter()
            .any(|t| t.text == "str" || t.kind == TokKind::OpenBracket || t.text == "dyn");
        return Some((if is_fat { 16 } else { 8 }, 8));
    }
    // Strip path prefix to final ident before `<`
    let base_end = ty.iter().position(|t| t.text == "<").unwrap_or(ty.len());
    let base = ty[..base_end].last()?;
    if base.kind != TokKind::Ident {
        return None;
    }
    match base.text.as_str() {
        "bool" | "u8" | "i8" | "AtomicBool" | "AtomicU8" | "AtomicI8" | "NonZeroU8"
        | "NonZeroI8" => Some((1, 1)),
        "u16" | "i16" | "AtomicU16" | "AtomicI16" | "NonZeroU16" | "NonZeroI16" => Some((2, 2)),
        "u32" | "i32" | "f32" | "char" | "SymId" | "SlotId" | "AtomicU32" | "AtomicI32"
        | "NonZeroU32" | "NonZeroI32" => Some((4, 4)),
        "u64" | "i64" | "f64" | "usize" | "isize" | "Revision" | "AtomicU64" | "AtomicI64"
        | "AtomicUsize" | "AtomicIsize" | "NonZeroU64" | "NonZeroI64" | "NonZeroUsize"
        | "NonZeroIsize" | "Box" | "Arc" | "Rc" | "AtomicPtr" => Some((8, 8)),
        "u128" | "i128" | "NonZeroU128" | "NonZeroI128" => Some((16, 16)),
        "Vec" | "String" => Some((24, 8)),
        _ => None,
    }
}

fn simulate_c_layout(fields: &[(usize, usize)]) -> (usize, usize) {
    let mut offset = 0usize;
    let mut internal_pad = 0usize;
    let mut max_align = 1usize;
    for &(size, align) in fields {
        let a = align.max(1);
        max_align = max_align.max(a);
        let aligned = (offset + a - 1) & !(a - 1);
        internal_pad += aligned - offset;
        offset = aligned + size;
    }
    let total = (offset + max_align - 1) & !(max_align - 1);
    (total, internal_pad)
}

fn match_option_int_niche(ty: &[Token]) -> Option<&'static str> {
    // Match `Option<u32>` / `core::option::Option<u64>` / `std::option::Option<usize>`
    let angle = ty.iter().position(|t| t.text == "<")?;
    let opt_ident = ty[..angle].last()?;
    if opt_ident.text != "Option" || ty.last().is_none_or(|t| t.text != ">") {
        return None;
    }
    let inner = &ty[angle + 1..ty.len() - 1];
    if inner.len() != 1 || inner[0].kind != TokKind::Ident {
        return None;
    }
    match inner[0].text.as_str() {
        "u32" => Some("u32"),
        "u64" => Some("u64"),
        "usize" => Some("usize"),
        "i32" => Some("i32"),
        "i64" => Some("i64"),
        _ => None,
    }
}

fn int_to_nonzero_suffix(ty: &str) -> &'static str {
    match ty {
        "u32" => "U32",
        "u64" => "U64",
        "usize" => "Usize",
        "i32" => "I32",
        "i64" => "I64",
        _ => "Int",
    }
}

fn file_has_size_assert(tokens: &[Token], struct_name: &str) -> bool {
    for i in 0..tokens.len() {
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "size_of"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.text == "<")
        {
            // Match `size_of::<Name>` or `size_of::<Name<...>>` or `size_of::<path::Name>`
            if let Some(end) = find_matching_angle(tokens, i + 2) {
                let inner = &tokens[i + 3..end];
                if inner
                    .iter()
                    .any(|t| t.kind == TokKind::Ident && t.text == struct_name)
                {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// Loops: `spawn-in-loop` (all crates) + Hot-Crate Loop Rules:
//   1b (`unhoisted-multi-index-loop`), 3a (`dyn-in-hot-loop`),
//   4b (`hot-loop-alloc`), 4d (`self-field-aliasing-loop`), 6b (`arc-clone-in-loop`)
// ============================================================================

fn check_loops(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    // Track enclosing block start for hoisted `.min(` lookup before `for` loops.
    let mut block_stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        match tokens[i].kind {
            TokKind::OpenBrace => block_stack.push(i),
            TokKind::CloseBrace => {
                block_stack.pop();
            }
            TokKind::Ident if matches!(tokens[i].text.as_str(), "for" | "while" | "loop") => {
                // Distinguish `for` loop from `impl Trait for Type` / `for<'a>` HRTB.
                if tokens[i].text == "for" && is_impl_or_hrtb_for(tokens, i) {
                    i += 1;
                    continue;
                }
                let kw = tokens[i].text.as_str();
                let loop_line = tokens[i].line;
                let Some(body_open) = find_loop_body_open(tokens, matching, i) else {
                    i += 1;
                    continue;
                };
                let Some(body_close) = matching[body_open] else {
                    i += 1;
                    continue;
                };

                // System Rule 6: `spawn-in-loop` (all crates, advisory WARN)
                check_spawn_in_loop_body(ctx, loop_line, body_open, body_close);
                // System Rule 6d: `timeout-in-loop` (all crates, advisory WARN)
                check_timeout_in_loop_body(ctx, loop_line, body_open, body_close);

                if ctx.krate.is_hot {
                    // Rule 1b: `unhoisted-multi-index-loop` for `for <var> in 0..`
                    if kw == "for" {
                        let enclosing_start = block_stack.last().copied().unwrap_or(0);
                        check_unhoisted_multi_index_loop(
                            ctx,
                            i,
                            body_open,
                            body_close,
                            enclosing_start,
                        );
                    }

                    // Rules 3a, 4b, 4d, 6b inside the loop body
                    check_hot_loop_body(ctx, loop_line, body_open, body_close);
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn check_spawn_in_loop_body(
    ctx: &mut FileCtx<'_>,
    loop_line: usize,
    body_open: usize,
    body_close: usize,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = body_open + 1;

    while i < body_close {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        // Skip nested loops — each loop is checked in its own outer pass to avoid duplicates.
        if tokens[i].kind == TokKind::Ident
            && matches!(tokens[i].text.as_str(), "for" | "while" | "loop")
            && !(tokens[i].text == "for" && is_impl_or_hrtb_for(tokens, i))
        {
            if let Some(nested_open) = find_loop_body_open(tokens, matching, i) {
                if let Some(nested_close) = matching[nested_open] {
                    i = nested_close + 1;
                    continue;
                }
            }
        }
        if let Some(advance) = match_tokio_spawn_call(tokens, i) {
            ctx.emit(
                PerfRuleId::SpawnInLoop,
                tokens[i].line,
                Some(loop_line),
                "`tokio::spawn(...)` inside a loop risks unbounded task storms; bound concurrency with a `JoinSet`/worker pool or suppress TCP accept loops with `// PERF-ALLOW(spawn-in-loop): <reason>`".to_owned(),
            );
            i += advance;
            continue;
        }
        i += 1;
    }
}

/// Flags per-iteration socket timeout syscalls. Nested loops are skipped here and
/// reported by their own outer-pass visit, mirroring [`check_spawn_in_loop_body`].
fn check_timeout_in_loop_body(
    ctx: &mut FileCtx<'_>,
    loop_line: usize,
    body_open: usize,
    body_close: usize,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = body_open + 1;

    while i < body_close {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident
            && matches!(tokens[i].text.as_str(), "for" | "while" | "loop")
            && !(tokens[i].text == "for" && is_impl_or_hrtb_for(tokens, i))
        {
            if let Some(nested_open) = find_loop_body_open(tokens, matching, i) {
                if let Some(nested_close) = matching[nested_open] {
                    i = nested_close + 1;
                    continue;
                }
            }
        }
        if tokens[i].kind == TokKind::Ident
            && matches!(
                tokens[i].text.as_str(),
                "set_read_timeout" | "set_write_timeout"
            )
            && i > 0
            && tokens[i - 1].text == "."
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            ctx.emit(
                PerfRuleId::TimeoutInLoop,
                tokens[i].line,
                Some(loop_line),
                format!(
                    "`.{}(...)` inside a loop issues one `setsockopt` syscall per iteration; set the timeout once per socket before the loop (or only when the deadline changes), or justify with `// PERF-ALLOW(timeout-in-loop): <reason>`",
                    tokens[i].text
                ),
            );
        }
        i += 1;
    }
}

fn match_tokio_spawn_call(tokens: &[Token], i: usize) -> Option<usize> {
    if tokens[i].kind != TokKind::Ident || tokens[i].text != "tokio" {
        return None;
    }
    if tokens.get(i + 1).is_none_or(|t| t.text != "::") {
        return None;
    }
    let spawn_idx = if tokens.get(i + 2).is_some_and(|t| t.text == "spawn") {
        i + 2
    } else if tokens.get(i + 2).is_some_and(|t| t.text == "task")
        && tokens.get(i + 3).is_some_and(|t| t.text == "::")
        && tokens.get(i + 4).is_some_and(|t| t.text == "spawn")
    {
        i + 4
    } else {
        return None;
    };
    let after_spawn = skip_optional_turbofish(tokens, spawn_idx + 1);
    if tokens
        .get(after_spawn)
        .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        Some(after_spawn - i + 1)
    } else {
        None
    }
}

fn is_impl_or_hrtb_for(tokens: &[Token], idx: usize) -> bool {
    if tokens.get(idx + 1).is_some_and(|t| t.text == "<") {
        return true;
    }
    // Look backwards within the current item header for `impl`.
    let mut j = idx;
    let mut depth = 0usize;
    while j > 0 {
        j -= 1;
        match tokens[j].kind {
            TokKind::CloseBrace | TokKind::OpenBrace if depth == 0 => return false,
            TokKind::Punct if tokens[j].text == ";" && depth == 0 => return false,
            TokKind::CloseParen | TokKind::CloseBracket => depth += 1,
            TokKind::OpenParen | TokKind::OpenBracket => depth = depth.saturating_sub(1),
            TokKind::Ident if depth == 0 && tokens[j].text == "impl" => return true,
            _ => {}
        }
    }
    false
}

fn find_loop_body_open(
    tokens: &[Token],
    matching: &[Option<usize>],
    kw_idx: usize,
) -> Option<usize> {
    let mut i = kw_idx + 1;
    while i < tokens.len() {
        match tokens[i].kind {
            TokKind::OpenBrace => {
                // Skip struct literal braces in `while let Foo { .. } = ...`
                let prev_is_upper_ident = i > kw_idx + 1
                    && tokens[i - 1].kind == TokKind::Ident
                    && tokens[i - 1]
                        .text
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_uppercase());
                if prev_is_upper_ident {
                    if let Some(close) = matching[i] {
                        i = close + 1;
                        continue;
                    }
                }
                return Some(i);
            }
            TokKind::OpenParen | TokKind::OpenBracket => {
                if let Some(close) = matching[i] {
                    i = close + 1;
                    continue;
                }
            }
            TokKind::Punct if tokens[i].text == ";" => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

fn check_unhoisted_multi_index_loop(
    ctx: &mut FileCtx<'_>,
    for_idx: usize,
    body_open: usize,
    body_close: usize,
    enclosing_start: usize,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    // Match `for <var> in 0..` or `for <var> in 0..=`
    let Some(var_tok) = tokens.get(for_idx + 1) else {
        return;
    };
    if var_tok.kind != TokKind::Ident {
        return;
    }
    let var_name = var_tok.text.as_str();
    if tokens.get(for_idx + 2).is_none_or(|t| t.text != "in") {
        return;
    }
    let is_zero_range = tokens
        .get(for_idx + 3)
        .is_some_and(|t| t.kind == TokKind::Number && t.text == "0")
        && tokens
            .get(for_idx + 4)
            .is_some_and(|t| matches!(t.text.as_str(), ".." | "..="));
    if !is_zero_range {
        return;
    }

    // Check if `.min(` was hoisted in the loop header or in preceding statements of the same block.
    if slice_has_dot_min(&tokens[for_idx..body_open])
        || slice_has_dot_min(&tokens[enclosing_start..for_idx])
    {
        return;
    }

    // Collect distinct slice/vec base expressions indexed by `var_name`.
    let mut bases = BTreeSet::new();
    for idx in body_open + 1..body_close {
        if ctx.lexed.in_test[idx] || tokens[idx].kind != TokKind::OpenBracket {
            continue;
        }
        let Some(close_br) = matching[idx] else {
            continue;
        };
        if close_br >= body_close {
            continue;
        }
        let index_expr = &tokens[idx + 1..close_br];
        if index_expr.iter().any(|t| t.text == ";") {
            continue;
        }
        if !expr_uses_ident(index_expr, var_name) {
            continue;
        }
        if let Some(base) = extract_index_base(tokens, idx) {
            bases.insert(base);
        }
    }

    if bases.len() >= 2 {
        let base_list: Vec<&str> = bases.iter().map(String::as_str).collect();
        ctx.emit(
            PerfRuleId::UnhoistedMultiIndexLoop,
            tokens[for_idx].line,
            None,
            format!(
                "`for {var_name} in 0..` indexes {} distinct slices/vecs ([{}]) without a hoisted `.min(` clamp; use `.iter().zip(...)` or clamp slices with `let n = a.len().min(b.len());`",
                bases.len(),
                base_list.join(", ")
            ),
        );
    }
}

fn slice_has_dot_min(slice: &[Token]) -> bool {
    slice
        .windows(3)
        .any(|w| w[0].text == "." && w[1].text == "min" && w[2].kind == TokKind::OpenParen)
}

fn expr_uses_ident(expr: &[Token], ident: &str) -> bool {
    for (k, tok) in expr.iter().enumerate() {
        if tok.kind == TokKind::Ident && tok.text == ident {
            let preceded_by_dot_or_colon = k > 0 && matches!(expr[k - 1].text.as_str(), "." | "::");
            if !preceded_by_dot_or_colon {
                return true;
            }
        }
    }
    false
}

fn extract_index_base(tokens: &[Token], open_bracket: usize) -> Option<String> {
    if open_bracket == 0 {
        return None;
    }
    let prev = &tokens[open_bracket - 1];
    // Reject attributes `#[...]`, keywords `let [a, b]`, operators `= [1, 2]`, etc.
    if prev.kind != TokKind::Ident {
        return None;
    }
    if is_rust_keyword(&prev.text) {
        return None;
    }
    let mut parts = vec![prev.text.as_str()];
    let mut j = open_bracket - 1;
    while j >= 2 && tokens[j - 1].text == "." && tokens[j - 2].kind == TokKind::Ident {
        parts.push(tokens[j - 2].text.as_str());
        j -= 2;
    }
    parts.reverse();
    Some(parts.join("."))
}

fn check_hot_loop_body(
    ctx: &mut FileCtx<'_>,
    loop_line: usize,
    body_open: usize,
    body_close: usize,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    let mut read_or_used_self_fields = BTreeSet::new();
    let mut mutated_self_fields = BTreeSet::new();

    let mut i = body_open + 1;
    while i < body_close {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        // Skip nested loops here — they are checked in their own outer pass to avoid duplicate findings.
        if tokens[i].kind == TokKind::Ident
            && matches!(tokens[i].text.as_str(), "for" | "while" | "loop")
            && !(tokens[i].text == "for" && is_impl_or_hrtb_for(tokens, i))
        {
            if let Some(nested_open) = find_loop_body_open(tokens, matching, i) {
                if let Some(nested_close) = matching[nested_open] {
                    i = nested_close + 1;
                    continue;
                }
            }
        }

        // Rule 3a: `dyn-in-hot-loop` (`&dyn`, `&mut dyn`, `Box<dyn ...>`)
        if is_dyn_trait_usage(tokens, i) {
            ctx.emit(
                PerfRuleId::DynInHotLoop,
                tokens[i].line,
                Some(loop_line),
                "dynamic dispatch (`&dyn` / `&mut dyn` / `Box<dyn ...>`) inside hot loop inhibits inlining and vectorization; prefer batch dispatch or a closed `enum`".to_owned(),
            );
        }

        // Rule 4b: `hot-loop-alloc`
        if let Some(alloc_kind) = match_hot_loop_alloc(tokens, i) {
            ctx.emit(
                PerfRuleId::HotLoopAlloc,
                tokens[i].line,
                Some(loop_line),
                format!(
                    "heap allocation `{alloc_kind}` inside hot-crate loop; hoist/reuse a scratch buffer outside the loop"
                ),
            );
        }

        // Rule 6b: `arc-clone-in-loop`
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "Arc"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.text == "clone")
            && tokens
                .get(i + 3)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            ctx.emit(
                PerfRuleId::ArcCloneInLoop,
                tokens[i].line,
                Some(loop_line),
                "`Arc::clone(...)` inside hot-crate loop causes atomic refcount churn; borrow `&T` inside the loop or clone once outside".to_owned(),
            );
        }

        // Rule 4d: `self-field-aliasing-loop` tracking
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "self"
            && tokens.get(i + 1).is_some_and(|t| t.text == ".")
            && tokens.get(i + 2).is_some_and(|t| t.kind == TokKind::Ident)
        {
            let field = tokens[i + 2].text.as_str();
            let after_field = i + 3;
            let is_method_call = tokens
                .get(after_field)
                .is_some_and(|t| t.kind == TokKind::OpenParen || t.text == "::");
            if !is_method_call {
                read_or_used_self_fields.insert(field.to_owned());
                if is_self_field_mutated(tokens, matching, i, after_field) {
                    mutated_self_fields.insert(field.to_owned());
                }
            }
        }

        i += 1;
    }

    // Rule 4d: emit if at least one `self.<mut_field>` is mutated while another distinct `self.<other>` is accessed.
    if let Some(mut_f) = mutated_self_fields.iter().next() {
        if let Some(other_f) = read_or_used_self_fields.iter().find(|f| *f != mut_f) {
            ctx.emit(
                PerfRuleId::SelfFieldAliasingLoop,
                loop_line,
                None,
                format!(
                    "hot loop accesses `self.{other_f}` while mutating `self.{mut_f}`; destructure `let Self {{ {mut_f}, {other_f}, .. }} = self;` before the loop so LLVM can prove `noalias`"
                ),
            );
        }
    }
}

fn is_dyn_trait_usage(tokens: &[Token], i: usize) -> bool {
    // `&dyn`, `&'a dyn`, `&mut dyn`, `&'a mut dyn`
    if tokens[i].text == "&" {
        let mut j = i + 1;
        if tokens.get(j).is_some_and(|t| t.kind == TokKind::Lifetime) {
            j += 1;
        }
        if tokens.get(j).is_some_and(|t| t.text == "mut") {
            j += 1;
        }
        if tokens.get(j).is_some_and(|t| t.text == "dyn") {
            return true;
        }
    }
    // `Box<dyn ...>` or `Box::<dyn ...>`
    if tokens[i].kind == TokKind::Ident && tokens[i].text == "Box" {
        let mut j = i + 1;
        if tokens.get(j).is_some_and(|t| t.text == "::") {
            j += 1;
        }
        if tokens.get(j).is_some_and(|t| t.text == "<")
            && tokens.get(j + 1).is_some_and(|t| t.text == "dyn")
        {
            return true;
        }
    }
    false
}

fn match_hot_loop_alloc(tokens: &[Token], i: usize) -> Option<&'static str> {
    if tokens[i].text == "." {
        let method = tokens.get(i + 1)?;
        let paren = tokens.get(i + 2)?;
        if method.kind == TokKind::Ident && paren.kind == TokKind::OpenParen {
            return match method.text.as_str() {
                "to_string" => Some(".to_string()"),
                "to_owned" => Some(".to_owned()"),
                "to_vec" => Some(".to_vec()"),
                _ => None,
            };
        }
    }
    if tokens[i].kind == TokKind::Ident
        && tokens[i].text == "format"
        && tokens.get(i + 1).is_some_and(|t| t.text == "!")
        && tokens
            .get(i + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return Some("format!(...)");
    }
    if tokens[i].kind == TokKind::Ident && matches!(tokens[i].text.as_str(), "Vec" | "String") {
        let label = if tokens[i].text == "Vec" {
            "Vec::new()"
        } else {
            "String::new()"
        };
        let mut j = i + 1;
        if tokens.get(j).is_some_and(|t| t.text == "::") {
            j += 1;
            if tokens.get(j).is_some_and(|t| t.text == "<") {
                if let Some(end_angle) = find_matching_angle(tokens, j) {
                    j = end_angle + 1;
                    if tokens.get(j).is_some_and(|t| t.text == "::") {
                        j += 1;
                    }
                }
            }
            if tokens.get(j).is_some_and(|t| t.text == "new")
                && tokens
                    .get(j + 1)
                    .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                return Some(label);
            }
        }
    }
    None
}

fn is_self_field_mutated(
    tokens: &[Token],
    matching: &[Option<usize>],
    self_idx: usize,
    after_field: usize,
) -> bool {
    // `&mut self.field`
    if self_idx >= 2 && tokens[self_idx - 1].text == "mut" && tokens[self_idx - 2].text == "&" {
        return true;
    }
    let mut cur = after_field;
    // Skip indexing `self.field[i]`
    if tokens
        .get(cur)
        .is_some_and(|t| t.kind == TokKind::OpenBracket)
    {
        if let Some(close) = matching[cur] {
            cur = close + 1;
        }
    }
    // Direct assignment `self.field = ...` or `self.field[i] += ...`
    if let Some(tok) = tokens.get(cur) {
        if matches!(
            tok.text.as_str(),
            "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "|=" | "&=" | "^=" | "<<=" | ">>="
        ) {
            return true;
        }
        // Mutating method call `self.field.push(...)`, `self.field.clear()`, etc.
        if tok.text == "." {
            if let Some(method) = tokens.get(cur + 1) {
                if matches!(
                    method.text.as_str(),
                    "push"
                        | "pop"
                        | "insert"
                        | "remove"
                        | "swap_remove"
                        | "clear"
                        | "extend"
                        | "extend_from_slice"
                        | "truncate"
                        | "resize"
                        | "retain"
                        | "dedup"
                        | "sort"
                        | "sort_unstable"
                        | "get_mut"
                        | "iter_mut"
                        | "entry"
                        | "push_str"
                        | "push_back"
                        | "push_front"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// Rule 6c: alloc-under-lock (WARN)
// ============================================================================

fn check_alloc_under_lock(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    // Maintain a stack of active lock-guard variable names per lexical `{ ... }` scope.
    let mut scope_guards: Vec<BTreeSet<String>> = vec![BTreeSet::new()];
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        match tokens[i].kind {
            TokKind::OpenBrace => {
                scope_guards.push(BTreeSet::new());
            }
            TokKind::CloseBrace => {
                if scope_guards.len() > 1 {
                    scope_guards.pop();
                }
            }
            TokKind::Ident if tokens[i].text == "let" => {
                // Parse `let [mut] <ident> [: ...] = <rhs>;`
                if let Some((guard_name, stmt_end)) = parse_lock_guard_binding(tokens, matching, i)
                {
                    if let Some(top) = scope_guards.last_mut() {
                        top.insert(guard_name);
                    }
                    i = stmt_end + 1;
                    continue;
                }
            }
            TokKind::Ident
                if tokens[i].text == "drop"
                    && tokens
                        .get(i + 1)
                        .is_some_and(|t| t.kind == TokKind::OpenParen) =>
            {
                // Detect `drop(guard)` / `mem::drop(guard)`
                if let Some(close) = matching[i + 1] {
                    if close == i + 3 && tokens[i + 2].kind == TokKind::Ident {
                        let dropped = tokens[i + 2].text.as_str();
                        for scope in scope_guards.iter_mut().rev() {
                            if scope.remove(dropped) {
                                break;
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        let holding_lock = scope_guards.iter().any(|s| !s.is_empty());
        if holding_lock {
            if let Some(alloc_kind) = match_lock_scope_alloc(tokens, i) {
                ctx.emit(
                    PerfRuleId::AllocUnderLock,
                    tokens[i].line,
                    None,
                    format!(
                        "`{alloc_kind}` allocates while holding a lock guard; allocate or format outside the critical section (or `drop(guard)` first)"
                    ),
                );
            }
        }
        i += 1;
    }
}

fn parse_lock_guard_binding(
    tokens: &[Token],
    matching: &[Option<usize>],
    let_idx: usize,
) -> Option<(String, usize)> {
    let mut j = let_idx + 1;
    if tokens.get(j).is_some_and(|t| t.text == "mut") {
        j += 1;
    }
    let name_tok = tokens.get(j)?;
    if name_tok.kind != TokKind::Ident {
        return None;
    }
    let name = name_tok.text.clone();
    let stmt_end = find_stmt_semi_respecting_delims(tokens, matching, j)?;
    let eq_pos = (j + 1..stmt_end).find(|&k| tokens[k].text == "=")?;
    let rhs = &tokens[eq_pos + 1..stmt_end];
    if rhs_binds_lock_guard(rhs) {
        Some((name, stmt_end))
    } else {
        None
    }
}

fn find_stmt_semi_respecting_delims(
    tokens: &[Token],
    matching: &[Option<usize>],
    start: usize,
) -> Option<usize> {
    let mut i = start;
    while i < tokens.len() {
        match tokens[i].kind {
            TokKind::OpenBrace | TokKind::OpenParen | TokKind::OpenBracket => {
                i = matching[i]? + 1;
                continue;
            }
            TokKind::Punct if tokens[i].text == ";" => return Some(i),
            TokKind::CloseBrace => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

fn rhs_binds_lock_guard(rhs: &[Token]) -> bool {
    // Look for `.lock()`, `.read()`, `.write()`, `.try_lock()`, `.try_read()`, `.try_write()`
    // with 0 arguments, followed ONLY by unwrap/expect/unwrap_or_else/`?`/`.await` (not `.field`
    // or `.clone()` which would mean the guard was a temporary dropped at `;`).
    for i in 0..rhs.len() {
        if rhs[i].text == "."
            && rhs.get(i + 1).is_some_and(|t| {
                matches!(
                    t.text.as_str(),
                    "lock" | "read" | "write" | "try_lock" | "try_read" | "try_write"
                )
            })
            && rhs.get(i + 2).is_some_and(|t| t.kind == TokKind::OpenParen)
            && rhs
                .get(i + 3)
                .is_some_and(|t| t.kind == TokKind::CloseParen)
        {
            let tail = &rhs[i + 4..];
            if tail_preserves_guard(tail) {
                return true;
            }
        }
    }
    false
}

fn tail_preserves_guard(tail: &[Token]) -> bool {
    let mut i = 0usize;
    while i < tail.len() {
        if tail[i].text == "?" {
            i += 1;
            continue;
        }
        if tail[i].text == "." {
            let Some(m) = tail.get(i + 1) else {
                return false;
            };
            if m.text == "await" {
                i += 2;
                continue;
            }
            if matches!(
                m.text.as_str(),
                "unwrap" | "expect" | "unwrap_or_else" | "ok" | "map_err"
            ) && tail
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                let mut depth = 0usize;
                i += 2;
                while i < tail.len() {
                    if tail[i].kind == TokKind::OpenParen {
                        depth += 1;
                    } else if tail[i].kind == TokKind::CloseParen {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
            // Any other `.field` or `.method(...)` consumes the temporary guard.
            return false;
        }
        return false;
    }
    true
}

fn match_lock_scope_alloc(tokens: &[Token], i: usize) -> Option<&'static str> {
    if tokens[i].kind == TokKind::Ident
        && tokens[i].text == "format"
        && tokens.get(i + 1).is_some_and(|t| t.text == "!")
        && tokens
            .get(i + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return Some("format!(...)");
    }
    if tokens[i].text == "."
        && tokens.get(i + 1).is_some_and(|t| t.text == "to_string")
        && tokens
            .get(i + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return Some(".to_string()");
    }
    if tokens[i].kind == TokKind::Ident
        && tokens[i].text == "Vec"
        && tokens.get(i + 1).is_some_and(|t| t.text == "::")
    {
        let mut j = i + 2;
        if tokens.get(j).is_some_and(|t| t.text == "<") {
            if let Some(end_angle) = find_matching_angle(tokens, j) {
                j = end_angle + 1;
                if tokens.get(j).is_some_and(|t| t.text == "::") {
                    j += 1;
                }
            }
        }
        if tokens.get(j).is_some_and(|t| t.text == "with_capacity")
            && tokens
                .get(j + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            return Some("Vec::with_capacity(...)");
        }
    }
    None
}

// ============================================================================
// System Rule 2: tokio-builder-uncapped (ERROR)
// ============================================================================

fn check_tokio_builder_uncapped(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "Builder"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.text == "new_multi_thread")
            && tokens
                .get(i + 3)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            let Some(close_paren) = matching[i + 3] else {
                i += 1;
                continue;
            };
            let (has_workers, has_max_blocking, chain_end) =
                scan_tokio_builder_chain(tokens, matching, close_paren + 1);
            let missing = match (has_workers, has_max_blocking) {
                (false, false) => Some("`.worker_threads(...)` and `.max_blocking_threads(...)`"),
                (false, true) => Some("`.worker_threads(...)`"),
                (true, false) => Some("`.max_blocking_threads(...)`"),
                (true, true) => None,
            };
            if let Some(missing) = missing {
                let stmt_line = find_stmt_start_line(tokens, i);
                ctx.emit(
                    PerfRuleId::TokioBuilderUncapped,
                    tokens[i].line,
                    Some(stmt_line),
                    format!(
                        "`Builder::new_multi_thread()` must explicitly chain {missing} (avoids Tokio's uncapped 512-thread blocking pool default)"
                    ),
                );
            }
            i = chain_end.max(close_paren + 1);
            continue;
        }
        i += 1;
    }
}

fn scan_tokio_builder_chain(
    tokens: &[Token],
    matching: &[Option<usize>],
    start: usize,
) -> (bool, bool, usize) {
    let mut has_workers = false;
    let mut has_max_blocking = false;
    let mut j = start;
    while j < tokens.len() {
        match tokens[j].kind {
            TokKind::OpenParen | TokKind::OpenBracket | TokKind::OpenBrace => {
                if let Some(close) = matching[j] {
                    j = close + 1;
                    continue;
                }
                break;
            }
            TokKind::CloseParen | TokKind::CloseBracket | TokKind::CloseBrace => break,
            TokKind::Punct if matches!(tokens[j].text.as_str(), ";" | ",") => break,
            TokKind::Punct if tokens[j].text == "." => {
                if let Some(method) = tokens.get(j + 1) {
                    if tokens
                        .get(j + 2)
                        .is_some_and(|t| t.kind == TokKind::OpenParen)
                    {
                        if method.text == "worker_threads" {
                            has_workers = true;
                        } else if method.text == "max_blocking_threads" {
                            has_max_blocking = true;
                        }
                    }
                }
            }
            _ => {}
        }
        j += 1;
    }
    (has_workers, has_max_blocking, j)
}

// ============================================================================
// System Rule 3: blocking-io-in-async (ERROR)
// ============================================================================

fn check_blocking_io_in_async(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let (imports_std_fs, imports_std_thread) =
        detect_std_module_imports(tokens, &ctx.lexed.in_test);
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        let mut first_attr_line = None;
        let mut cur = i;
        if is_outer_attr_start(tokens, cur) {
            first_attr_line = Some(tokens[cur].line);
            while is_outer_attr_start(tokens, cur) {
                let Some(close) = matching[cur + 1] else {
                    break;
                };
                cur = close + 1;
            }
        }
        if let Some((fn_idx, is_async)) = skip_fn_qualifiers_with_async(tokens, matching, cur) {
            if is_async {
                if let Some((body_open, body_close)) = find_fn_body_braces(tokens, matching, fn_idx)
                {
                    let anchor = first_attr_line.unwrap_or(tokens[fn_idx].line);
                    scan_blocking_io_in_async_body(
                        ctx,
                        body_open + 1,
                        body_close,
                        anchor,
                        imports_std_fs,
                        imports_std_thread,
                    );
                    i = body_close + 1;
                    continue;
                }
            }
            i = fn_idx + 1;
            continue;
        }
        // Also catch `async { ... }` / `async move { ... }` blocks outside an `async fn`.
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "async" {
            let brace_idx = if tokens.get(i + 1).is_some_and(|t| t.text == "move") {
                i + 2
            } else {
                i + 1
            };
            if tokens
                .get(brace_idx)
                .is_some_and(|t| t.kind == TokKind::OpenBrace)
            {
                if let Some(body_close) = matching[brace_idx] {
                    let anchor = first_attr_line.unwrap_or(tokens[i].line);
                    scan_blocking_io_in_async_body(
                        ctx,
                        brace_idx + 1,
                        body_close,
                        anchor,
                        imports_std_fs,
                        imports_std_thread,
                    );
                    i = body_close + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn scan_blocking_io_in_async_body(
    ctx: &mut FileCtx<'_>,
    start: usize,
    end: usize,
    anchor: usize,
    imports_std_fs: bool,
    imports_std_thread: bool,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut k = start;

    while k < end {
        if ctx.lexed.in_test[k] {
            k += 1;
            continue;
        }
        // Skip nested non-async `fn` bodies inside the `async fn`.
        if tokens[k].kind == TokKind::Ident
            && tokens[k].text == "fn"
            && tokens.get(k + 1).is_some_and(|t| t.kind == TokKind::Ident)
            && !is_fn_preceded_by_async(tokens, k)
        {
            if let Some((_, fn_close)) = find_fn_body_braces(tokens, matching, k) {
                k = fn_close + 1;
                continue;
            }
        }
        // Skip `spawn_blocking(...)` closures — offloading to the blocking pool is the intended fix.
        if tokens[k].kind == TokKind::Ident && tokens[k].text == "spawn_blocking" {
            let paren = skip_optional_turbofish(tokens, k + 1);
            if tokens
                .get(paren)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                if let Some(close) = matching[paren] {
                    k = close + 1;
                    continue;
                }
            }
        }
        if let Some((label, line, step)) =
            match_blocking_io_op(tokens, k, imports_std_fs, imports_std_thread)
        {
            ctx.emit(
                PerfRuleId::BlockingIoInAsync,
                line,
                Some(anchor),
                format!(
                    "blocking operation `{label}` inside `async` context stalls Tokio worker threads; offload to a dedicated WAL thread or bounded `spawn_blocking` pool"
                ),
            );
            k += step;
            continue;
        }
        k += 1;
    }
}

fn match_blocking_io_op(
    tokens: &[Token],
    k: usize,
    imports_std_fs: bool,
    imports_std_thread: bool,
) -> Option<(&'static str, usize, usize)> {
    // `std::fs::...`
    if tokens[k].kind == TokKind::Ident
        && tokens[k].text == "std"
        && tokens.get(k + 1).is_some_and(|t| t.text == "::")
        && tokens.get(k + 2).is_some_and(|t| t.text == "fs")
        && tokens.get(k + 3).is_some_and(|t| t.text == "::")
    {
        return Some(("std::fs::*", tokens[k].line, 4));
    }
    // `fs::...` when `use std::fs` is imported (not preceded by `::` or `.`)
    if imports_std_fs
        && tokens[k].kind == TokKind::Ident
        && tokens[k].text == "fs"
        && tokens.get(k + 1).is_some_and(|t| t.text == "::")
        && (k == 0 || !matches!(tokens[k - 1].text.as_str(), "::" | "."))
    {
        return Some(("std::fs::*", tokens[k].line, 2));
    }
    // `std::thread::sleep(`
    if tokens[k].kind == TokKind::Ident
        && tokens[k].text == "std"
        && tokens.get(k + 1).is_some_and(|t| t.text == "::")
        && tokens.get(k + 2).is_some_and(|t| t.text == "thread")
        && tokens.get(k + 3).is_some_and(|t| t.text == "::")
        && tokens.get(k + 4).is_some_and(|t| t.text == "sleep")
        && tokens
            .get(k + 5)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return Some(("std::thread::sleep", tokens[k].line, 5));
    }
    // `thread::sleep(` when `use std::thread` is imported
    if imports_std_thread
        && tokens[k].kind == TokKind::Ident
        && tokens[k].text == "thread"
        && tokens.get(k + 1).is_some_and(|t| t.text == "::")
        && tokens.get(k + 2).is_some_and(|t| t.text == "sleep")
        && tokens
            .get(k + 3)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && (k == 0 || !matches!(tokens[k - 1].text.as_str(), "::" | "."))
    {
        return Some(("std::thread::sleep", tokens[k].line, 3));
    }
    // `.sync_all()` / `.sync_data()` unless immediately `.await`-ed (async `tokio::fs::File`)
    if tokens[k].text == "."
        && tokens
            .get(k + 1)
            .is_some_and(|t| matches!(t.text.as_str(), "sync_all" | "sync_data"))
        && tokens
            .get(k + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && tokens
            .get(k + 3)
            .is_some_and(|t| t.kind == TokKind::CloseParen)
    {
        let awaited = tokens.get(k + 4).is_some_and(|t| t.text == ".")
            && tokens.get(k + 5).is_some_and(|t| t.text == "await");
        if !awaited {
            let label = if tokens[k + 1].text == "sync_all" {
                ".sync_all()"
            } else {
                ".sync_data()"
            };
            return Some((label, tokens[k + 1].line, 4));
        }
    }
    None
}

fn detect_std_module_imports(tokens: &[Token], in_test: &[bool]) -> (bool, bool) {
    let mut std_fs = false;
    let mut std_thread = false;
    let mut i = 0usize;
    while i < tokens.len() {
        if in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let end = find_semi(tokens, i);
            let slice = &tokens[i + 1..end];
            if slice_imports_std_module(slice, "fs") {
                std_fs = true;
            }
            if slice_imports_std_module(slice, "thread") {
                std_thread = true;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    (std_fs, std_thread)
}

fn slice_imports_std_module(slice: &[Token], module: &str) -> bool {
    if !slice
        .windows(2)
        .any(|w| w[0].kind == TokKind::Ident && w[0].text == "std" && w[1].text == "::")
    {
        return false;
    }
    for (idx, tok) in slice.iter().enumerate() {
        if tok.kind == TokKind::Ident && tok.text == module {
            let next = slice.get(idx + 1).map(|t| t.text.as_str());
            let renamed_away =
                next == Some("as") && slice.get(idx + 2).is_some_and(|t| t.text != module);
            if renamed_away {
                continue;
            }
            // Matches `use std::fs;`, `use std::{fs, ...};`, or `use std::fs::{self, ...};`
            if matches!(next, None | Some("," | "}" | "as")) {
                return true;
            }
            if next == Some("::")
                && slice
                    .get(idx + 2)
                    .is_some_and(|t| t.kind == TokKind::OpenBrace)
            {
                let rest = &slice[idx + 3..];
                if rest
                    .iter()
                    .any(|t| t.kind == TokKind::Ident && t.text == "self")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn skip_fn_qualifiers_with_async(
    tokens: &[Token],
    matching: &[Option<usize>],
    start: usize,
) -> Option<(usize, bool)> {
    let mut i = start;
    let mut is_async = false;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind != TokKind::Ident {
            return None;
        }
        match tok.text.as_str() {
            "pub" => {
                i += 1;
                if tokens.get(i).is_some_and(|t| t.kind == TokKind::OpenParen) {
                    i = matching[i]? + 1;
                }
            }
            "async" => {
                is_async = true;
                i += 1;
            }
            "default" | "const" | "unsafe" => i += 1,
            "extern" => {
                i += 1;
                if tokens.get(i).is_some_and(|t| t.kind == TokKind::Str) {
                    i += 1;
                }
            }
            "fn" => {
                if tokens.get(i + 1).is_some_and(|t| t.kind == TokKind::Ident) {
                    return Some((i, is_async));
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

fn is_fn_preceded_by_async(tokens: &[Token], fn_idx: usize) -> bool {
    let mut j = fn_idx;
    while j > 0 {
        j -= 1;
        let t = &tokens[j];
        if t.kind == TokKind::Ident && t.text == "async" {
            return true;
        }
        if t.kind == TokKind::Ident && matches!(t.text.as_str(), "unsafe" | "const" | "extern") {
            continue;
        }
        if t.kind == TokKind::Str && j > 0 && tokens[j - 1].text == "extern" {
            continue;
        }
        break;
    }
    false
}

fn find_fn_body_braces(
    tokens: &[Token],
    matching: &[Option<usize>],
    fn_idx: usize,
) -> Option<(usize, usize)> {
    let mut cur = fn_idx + 2;
    if tokens.get(cur).is_some_and(|t| t.text == "<") {
        cur = find_matching_angle(tokens, cur)? + 1;
    }
    if !tokens
        .get(cur)
        .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return None;
    }
    cur = matching[cur]? + 1;
    while cur < tokens.len() {
        match tokens[cur].kind {
            TokKind::OpenBrace => {
                let close = matching[cur]?;
                return Some((cur, close));
            }
            TokKind::Punct if tokens[cur].text == ";" => return None,
            TokKind::OpenParen | TokKind::OpenBracket => {
                cur = matching[cur]? + 1;
            }
            _ => cur += 1,
        }
    }
    None
}

// ============================================================================
// System Rule 4: vec-front-shift (ERROR)
// ============================================================================

fn check_vec_front_shift(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    for i in 0..tokens.len() {
        if ctx.lexed.in_test[i] || tokens[i].text != "." {
            continue;
        }
        let Some(method) = tokens.get(i + 1) else {
            continue;
        };
        if method.kind != TokKind::Ident || !matches!(method.text.as_str(), "remove" | "insert") {
            continue;
        }
        if !tokens
            .get(i + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            continue;
        }
        let Some(close) = matching[i + 2] else {
            continue;
        };
        let inner = &tokens[i + 3..close];
        let is_front_shift = if method.text == "remove" {
            inner.len() == 1 && is_zero_int_literal(&inner[0])
        } else {
            inner.len() >= 2 && is_zero_int_literal(&inner[0]) && inner[1].text == ","
        };
        if is_front_shift {
            let op = if method.text == "remove" {
                ".remove(0)"
            } else {
                ".insert(0, ...)"
            };
            let stmt_line = find_stmt_start_line(tokens, i);
            ctx.emit(
                PerfRuleId::VecFrontShift,
                method.line,
                Some(stmt_line),
                format!(
                    "`{op}` shifts every remaining element in O(N); use `VecDeque` or `swap_remove(0)` (for map keys `0`, suppress with `// PERF-ALLOW(vec-front-shift): <reason>`)"
                ),
            );
        }
    }
}

fn is_zero_int_literal(tok: &Token) -> bool {
    tok.kind == TokKind::Number && parse_u128_literal(&tok.text) == Some(0)
}

fn parse_u128_literal(raw: &str) -> Option<u128> {
    let mut s = raw;
    for suffix in [
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped;
            break;
        }
    }
    let clean = s.replace('_', "");
    if clean.is_empty() {
        return None;
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        u128::from_str_radix(bin, 2).ok()
    } else if let Some(oct) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        u128::from_str_radix(oct, 8).ok()
    } else {
        clean.parse::<u128>().ok()
    }
}

// ============================================================================
// System Rule 5: fast-polling-timer (WARN)
// ============================================================================

fn check_fast_polling_timer(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    for i in 0..tokens.len() {
        if ctx.lexed.in_test[i] {
            continue;
        }
        if tokens[i].kind != TokKind::Ident
            || !matches!(
                tokens[i].text.as_str(),
                "interval" | "interval_at" | "sleep"
            )
        {
            continue;
        }
        if i > 0 && matches!(tokens[i - 1].text.as_str(), "fn" | ".") {
            continue;
        }
        if !tokens
            .get(i + 1)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            continue;
        }
        let Some(close) = matching[i + 1] else {
            continue;
        };
        let call_name = tokens[i].text.as_str();
        let stmt_line = find_stmt_start_line(tokens, i);
        for k in i + 2..close {
            if tokens[k].kind != TokKind::Ident {
                continue;
            }
            let ctor = tokens[k].text.as_str();
            if !matches!(ctor, "from_millis" | "from_micros" | "from_nanos") {
                continue;
            }
            if !tokens
                .get(k + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                continue;
            }
            let Some(arg_close) = matching[k + 1] else {
                continue;
            };
            let arg = &tokens[k + 2..arg_close];
            if is_sub_second_duration(ctor, arg) {
                ctx.emit(
                    PerfRuleId::FastPollingTimer,
                    tokens[k].line,
                    Some(stmt_line),
                    format!(
                        "`{call_name}(...{ctor}(...))` uses a sub-second timer (< 1s) that wakes the CPU and degrades idle C-states; prefer event-driven notifications or >= 1s intervals"
                    ),
                );
                break;
            }
        }
    }
}

fn is_sub_second_duration(ctor: &str, arg: &[Token]) -> bool {
    let literal = if arg.len() == 1 && arg[0].kind == TokKind::Number {
        parse_u128_literal(&arg[0].text)
    } else {
        None
    };
    match ctor {
        "from_millis" => literal.is_some_and(|v| v < 1_000),
        "from_micros" => literal.is_none_or(|v| v < 1_000_000),
        "from_nanos" => literal.is_none_or(|v| v < 1_000_000_000),
        _ => false,
    }
}

// ============================================================================
// System Rule 7: unbounded-os-thread-stack (WARN)
// ============================================================================

fn check_unbounded_os_thread_stack(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        let match_info = if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "std"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.text == "thread")
            && tokens.get(i + 3).is_some_and(|t| t.text == "::")
            && tokens.get(i + 4).is_some_and(|t| t.text == "spawn")
        {
            Some((i + 4, "std::thread::spawn"))
        } else if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "thread"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.text == "spawn")
            && (i == 0 || !matches!(tokens[i - 1].text.as_str(), "::" | "."))
        {
            Some((i + 2, "thread::spawn"))
        } else {
            None
        };

        if let Some((spawn_idx, label)) = match_info {
            let after = skip_optional_turbofish(tokens, spawn_idx + 1);
            if tokens
                .get(after)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                let stmt_line = find_stmt_start_line(tokens, i);
                ctx.emit(
                    PerfRuleId::UnboundedOsThreadStack,
                    tokens[spawn_idx].line,
                    Some(stmt_line),
                    format!(
                        "`{label}(...)` allocates Linux's default 8 MiB OS thread stack; use `std::thread::Builder::new().name(...).stack_size(...).spawn(...)`"
                    ),
                );
                i = after + 1;
                continue;
            }
        }
        i += 1;
    }
}

// ============================================================================
// System Rule 8: bytes-slice-retention (WARN)
// ============================================================================

fn is_storage_cache_index_crate(name: &str) -> bool {
    name.starts_with("rk-store-")
        || name == "rk-wal"
        || name.starts_with("rk-wal-")
        || name.starts_with("rk-mvcc")
        || name == "rk-cacher"
        || name.starts_with("rk-raft-store")
        || name == "rk-meta-soa"
        || name == "rk-etcd-shim"
}

fn check_bytes_slice_retention(ctx: &mut FileCtx<'_>) {
    if !is_storage_cache_index_crate(&ctx.krate.name) {
        return;
    }
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;

    let has_any_slice = tokens.iter().enumerate().any(|(idx, t)| {
        !ctx.lexed.in_test[idx]
            && t.kind == TokKind::Ident
            && matches!(t.text.as_str(), "slice" | "slice_ref")
    });
    if !has_any_slice {
        return;
    }

    let fn_bodies = collect_fn_body_ranges(tokens, matching, &ctx.lexed.in_test);

    for i in 0..tokens.len() {
        if ctx.lexed.in_test[i] || tokens[i].text != "." {
            continue;
        }
        let Some(method) = tokens.get(i + 1) else {
            continue;
        };
        if method.kind != TokKind::Ident || !matches!(method.text.as_str(), "slice" | "slice_ref") {
            continue;
        }
        if !tokens
            .get(i + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            continue;
        }
        let Some(close) = matching[i + 2] else {
            continue;
        };

        if slice_call_immediately_detaches(tokens, close) {
            continue;
        }
        if let Some((body_open, body_close)) = enclosing_fn_body(&fn_bodies, i) {
            if body_has_bytes_detach_or_capacity_check(&tokens[body_open + 1..body_close]) {
                continue;
            }
        }

        let op = if method.text == "slice" {
            ".slice(...)"
        } else {
            ".slice_ref(...)"
        };
        let stmt_line = find_stmt_start_line(tokens, i);
        ctx.emit(
            PerfRuleId::BytesSliceRetention,
            method.line,
            Some(stmt_line),
            format!(
                "`Bytes::{op}` in `{}` can pin a large backing buffer (e.g. 512 KiB WAL/frame slab) in memory; detach via `Bytes::copy_from_slice` / `.to_vec()`, guard on capacity, or justify with `// PERF-ALLOW(bytes-slice-retention): <reason>`",
                ctx.krate.name
            ),
        );
    }
}

fn collect_fn_body_ranges(
    tokens: &[Token],
    matching: &[Option<usize>],
    in_test: &[bool],
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for i in 0..tokens.len() {
        if in_test[i] {
            continue;
        }
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "fn"
            && tokens.get(i + 1).is_some_and(|t| t.kind == TokKind::Ident)
        {
            if let Some(pair) = find_fn_body_braces(tokens, matching, i) {
                ranges.push(pair);
            }
        }
    }
    ranges
}

fn enclosing_fn_body(ranges: &[(usize, usize)], idx: usize) -> Option<(usize, usize)> {
    // Pick the innermost enclosing function body containing `idx`.
    ranges
        .iter()
        .copied()
        .filter(|&(open, close)| open < idx && idx < close)
        .min_by_key(|&(open, close)| close - open)
}

fn slice_call_immediately_detaches(tokens: &[Token], close_paren: usize) -> bool {
    let mut cur = close_paren + 1;
    // Skip optional `.as_ref()` before `.to_vec()`
    if tokens.get(cur).is_some_and(|t| t.text == ".")
        && tokens.get(cur + 1).is_some_and(|t| t.text == "as_ref")
        && tokens
            .get(cur + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && tokens
            .get(cur + 3)
            .is_some_and(|t| t.kind == TokKind::CloseParen)
    {
        cur += 4;
    }
    tokens.get(cur).is_some_and(|t| t.text == ".")
        && tokens.get(cur + 1).is_some_and(|t| t.text == "to_vec")
        && tokens
            .get(cur + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
}

fn body_has_bytes_detach_or_capacity_check(body: &[Token]) -> bool {
    for (idx, tok) in body.iter().enumerate() {
        if tok.kind != TokKind::Ident {
            continue;
        }
        if tok.text == "copy_from_slice" || tok.text == "is_unique" {
            return true;
        }
        if tok.text.to_ascii_lowercase().contains("detach") {
            return true;
        }
        if tok.text == "capacity"
            && idx > 0
            && body[idx - 1].text == "."
            && body
                .get(idx + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            return true;
        }
    }
    false
}

// ============================================================================
// System Rule 9: macro-and-log-bloat (WARN)
// ============================================================================

fn check_macro_and_log_bloat(ctx: &mut FileCtx<'_>) {
    if !ctx.krate.is_hot {
        return;
    }
    check_hot_crate_serde_derive(ctx);
    check_hot_crate_tracing_debug(ctx);
}

fn check_hot_crate_serde_derive(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] || !is_outer_attr_start(tokens, i) {
            i += 1;
            continue;
        }
        let first_attr_line = tokens[i].line;
        let mut cur = i;
        while is_outer_attr_start(tokens, cur) {
            let Some(close) = matching[cur + 1] else {
                break;
            };
            let inner = &tokens[cur + 2..close];
            let (has_ser, has_de) = attr_derives_serde(inner, tokens, matching, cur + 2);
            let traits = match (has_ser, has_de) {
                (true, true) => Some("Serialize, Deserialize"),
                (true, false) => Some("Serialize"),
                (false, true) => Some("Deserialize"),
                (false, false) => None,
            };
            if let Some(traits) = traits {
                ctx.emit(
                    PerfRuleId::MacroAndLogBloat,
                    tokens[cur].line,
                    Some(first_attr_line),
                    format!(
                        "`#[derive({traits})]` in hot `opt-level = 3` crate `{}` inflates compile time and `.text` size; keep serde derives in cold wire/adapter crates",
                        ctx.krate.name
                    ),
                );
            }
            cur = close + 1;
        }
        i = cur.max(i + 1);
    }
}

fn attr_derives_serde(
    inner: &[Token],
    all_tokens: &[Token],
    matching: &[Option<usize>],
    inner_offset: usize,
) -> (bool, bool) {
    let mut has_ser = false;
    let mut has_de = false;
    for (rel, tok) in inner.iter().enumerate() {
        if tok.kind == TokKind::Ident
            && tok.text == "derive"
            && inner
                .get(rel + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            let abs_open = inner_offset + rel + 1;
            if let Some(abs_close) = matching[abs_open] {
                for item in &all_tokens[abs_open + 1..abs_close] {
                    if item.kind == TokKind::Ident {
                        if item.text == "Serialize" {
                            has_ser = true;
                        } else if item.text == "Deserialize" {
                            has_de = true;
                        }
                    }
                }
            }
        }
    }
    (has_ser, has_de)
}

fn check_hot_crate_tracing_debug(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let imports_tracing = detect_tracing_imports(tokens, &ctx.lexed.in_test);
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        let matched = if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "tracing"
            && tokens.get(i + 1).is_some_and(|t| t.text == "::")
            && tokens.get(i + 2).is_some_and(|t| t.kind == TokKind::Ident)
            && tokens.get(i + 3).is_some_and(|t| t.text == "!")
        {
            Some((i + 2, i + 4))
        } else if imports_tracing
            && tokens[i].kind == TokKind::Ident
            && matches!(
                tokens[i].text.as_str(),
                "trace" | "debug" | "info" | "warn" | "error" | "event"
            )
            && (i == 0 || !matches!(tokens[i - 1].text.as_str(), "::" | "."))
            && tokens.get(i + 1).is_some_and(|t| t.text == "!")
        {
            Some((i, i + 2))
        } else {
            None
        };

        if let Some((macro_idx, open_idx)) = matched {
            if tokens.get(open_idx).is_some_and(|t| {
                matches!(
                    t.kind,
                    TokKind::OpenParen | TokKind::OpenBracket | TokKind::OpenBrace
                )
            }) {
                if let Some(close_idx) = matching[open_idx] {
                    let args = &tokens[open_idx + 1..close_idx];
                    if tracing_args_use_debug_fmt(args) {
                        let macro_name = tokens[macro_idx].text.as_str();
                        let stmt_line = find_stmt_start_line(tokens, i);
                        ctx.emit(
                            PerfRuleId::MacroAndLogBloat,
                            tokens[macro_idx].line,
                            Some(stmt_line),
                            format!(
                                "`tracing::{macro_name}!(...?...)` pulls `fmt::Debug` formatting into hot `opt-level = 3` crate `{}`; log scalar fields (`id = ...`, `%name`) instead",
                                ctx.krate.name
                            ),
                        );
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn detect_tracing_imports(tokens: &[Token], in_test: &[bool]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        if in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let end = find_semi(tokens, i);
            let slice = &tokens[i + 1..end];
            if slice
                .windows(2)
                .any(|w| w[0].kind == TokKind::Ident && w[0].text == "tracing" && w[1].text == "::")
            {
                return true;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn tracing_args_use_debug_fmt(args: &[Token]) -> bool {
    let mut depth = 0usize;
    for (idx, tok) in args.iter().enumerate() {
        match tok.kind {
            TokKind::OpenParen | TokKind::OpenBracket | TokKind::OpenBrace => depth += 1,
            TokKind::CloseParen | TokKind::CloseBracket | TokKind::CloseBrace => {
                depth = depth.saturating_sub(1);
            }
            TokKind::Punct if depth == 0 && tok.text == "?" => {
                let valid_before = idx == 0 || matches!(args[idx - 1].text.as_str(), "," | "=");
                let valid_after = args.get(idx + 1).is_some_and(|t| {
                    t.kind == TokKind::Ident
                        || t.kind == TokKind::OpenParen
                        || matches!(t.text.as_str(), "&" | "*")
                });
                if valid_before && valid_after {
                    return true;
                }
            }
            TokKind::Str
                if depth == 0 && (tok.text.contains(":?}") || tok.text.contains(":#?}")) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

// ============================================================================
// Optional Deep Checks: `--asm`, `--llvm-lines`, `--type-sizes`
// ============================================================================

fn run_asm_check(
    opts: &PerfLintOptions,
    hot_crates: &BTreeSet<String>,
    report: &mut PerfLintReport,
) {
    if !command_available("objdump", &["--version"]) {
        report
            .notes
            .push("--asm skipped: `objdump` not found on PATH".to_owned());
        return;
    }

    if opts.build_for_asm && !hot_crates.is_empty() {
        let mut cmd = Command::new("cargo");
        cmd.arg("build").arg("--release").arg("--lib");
        for krate in hot_crates {
            cmd.arg("-p").arg(krate);
        }
        cmd.current_dir(&opts.root);
        match cmd.output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                report.notes.push(format!(
                    "--asm --build failed: {}",
                    err.lines().last().unwrap_or("cargo build --release failed")
                ));
                return;
            }
            Err(e) => {
                report
                    .notes
                    .push(format!("--asm --build failed to spawn cargo: {e}"));
                return;
            }
        }
    }

    let artifacts = find_release_hot_artifacts(&opts.root, hot_crates);
    if artifacts.is_empty() {
        report.notes.push(
            "--asm: no release artifacts found under `target/release/`; build with `cargo build --release` or pass `--asm --build`".to_owned(),
        );
        return;
    }

    let mut inspected = 0usize;
    for (crate_name, artifact) in artifacts {
        let Ok(out) = Command::new("objdump")
            .args(["-d", "--demangle"])
            .arg(&artifact)
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        inspected += 1;
        let stdout = String::from_utf8_lossy(&out.stdout);
        for (sym, panic_fn) in parse_objdump_bounds_checks(&stdout, &crate_name) {
            report.findings.push(Finding {
                rule: PerfRuleId::AsmBoundsCheck,
                severity: Severity::Warn,
                crate_name: crate_name.clone(),
                file: artifact
                    .strip_prefix(&opts.root)
                    .unwrap_or(&artifact)
                    .to_path_buf(),
                line: 0,
                message: format!(
                    "release symbol `{sym}` still calls `{panic_fn}`; verify bounds-check elimination"
                ),
            });
        }
    }
    report
        .notes
        .push(format!("--asm inspected {inspected} release artifact(s)"));
}

fn find_release_hot_artifacts(
    root: &Path,
    hot_crates: &BTreeSet<String>,
) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    let deps_dir = root.join("target/release/deps");
    let Ok(entries) = fs::read_dir(&deps_dir) else {
        return found;
    };
    let mut by_crate: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "rlib") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        for krate in hot_crates {
            let prefix = format!("lib{}-", krate.replace('-', "_"));
            if stem.starts_with(&prefix) {
                by_crate.insert(krate.clone(), path.clone());
            }
        }
    }
    for (k, p) in by_crate {
        found.push((k, p));
    }
    found
}

/// Parses `objdump -d --demangle` output and returns `(symbol, panic_fn)` pairs where a
/// symbol belonging to `crate_name` calls `panic_bounds_check` or `slice_index_order_fail`.
#[must_use]
pub fn parse_objdump_bounds_checks(disasm: &str, crate_name: &str) -> Vec<(String, String)> {
    let crate_prefix = crate_name.replace('-', "_");
    let mut current_sym: Option<String> = None;
    let mut hits = BTreeSet::new();

    for line in disasm.lines() {
        if line.ends_with(">:") {
            if let Some(open) = line.find('<') {
                let sym = &line[open + 1..line.len() - 2];
                if sym.contains(&crate_prefix) && !sym.contains("::tests::") {
                    current_sym = Some(sym.to_owned());
                } else {
                    current_sym = None;
                }
            }
            continue;
        }
        let Some(sym) = current_sym.as_deref() else {
            continue;
        };
        for panic_fn in ["panic_bounds_check", "slice_index_order_fail"] {
            if line.contains(panic_fn) {
                hits.insert((sym.to_owned(), panic_fn.to_owned()));
            }
        }
    }
    hits.into_iter().collect()
}

fn run_llvm_lines_check(
    opts: &PerfLintOptions,
    hot_crates: &BTreeSet<String>,
    report: &mut PerfLintReport,
) {
    if !command_available("cargo", &["llvm-lines", "--version"]) {
        report.notes.push(
            "--llvm-lines skipped: `cargo-llvm-lines` is not installed (install via `cargo install cargo-llvm-lines`)".to_owned(),
        );
        return;
    }

    for krate in hot_crates {
        let Ok(out) = Command::new("cargo")
            .args(["llvm-lines", "--lib", "-p", krate])
            .current_dir(&opts.root)
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let families = parse_llvm_lines_output(&stdout);
        let top10: Vec<String> = families
            .iter()
            .take(10)
            .map(|(name, lines, copies)| format!("{name} ({lines} lines, {copies} copies)"))
            .collect();
        if !top10.is_empty() {
            report.notes.push(format!(
                "--llvm-lines top generic families in `{krate}`: {}",
                top10.join("; ")
            ));
        }
        for (name, lines, copies) in families {
            if lines > 5_000 || copies > 10 {
                report.findings.push(Finding {
                    rule: PerfRuleId::LlvmLinesBloat,
                    severity: Severity::Warn,
                    crate_name: krate.clone(),
                    file: PathBuf::from("llvm-lines"),
                    line: 0,
                    message: format!(
                        "generic family `{name}` has {lines} IR lines across {copies} instantiations (limits: <= 5,000 lines, <= 10 copies)"
                    ),
                });
            }
        }
    }
}

/// Parses `cargo llvm-lines` tabular output into `(family_name, total_lines, total_copies)`
/// sorted by descending IR line count.
#[must_use]
pub fn parse_llvm_lines_output(output: &str) -> Vec<(String, usize, usize)> {
    let mut by_family: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        // Format: `<lines> (<pct>%) <copies> (<pct>%) <function_name...>`
        if parts.len() < 5 {
            continue;
        }
        let Ok(ir_lines) = parts[0].parse::<usize>() else {
            continue;
        };
        let Ok(copies) = parts[2].parse::<usize>() else {
            continue;
        };
        let fn_name = parts[4..].join(" ");
        if fn_name == "(TOTAL)" {
            continue;
        }
        let family = fn_name
            .split('<')
            .next()
            .unwrap_or(&fn_name)
            .trim()
            .to_owned();
        let entry = by_family.entry(family).or_insert((0, 0));
        entry.0 += ir_lines;
        entry.1 += copies;
    }
    let mut ranked: Vec<(String, usize, usize)> = by_family
        .into_iter()
        .map(|(name, (lines, copies))| (name, lines, copies))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    ranked
}

fn run_type_sizes_check(
    opts: &PerfLintOptions,
    hot_crates: &BTreeSet<String>,
    report: &mut PerfLintReport,
) {
    if !command_available("cargo", &["+nightly", "--version"]) {
        report.notes.push(
            "--type-sizes skipped: nightly toolchain unavailable (install via `rustup toolchain install nightly`)".to_owned(),
        );
        return;
    }

    let target_dir = opts.root.join("target/perf-lint-type-sizes");
    let Ok(out) = Command::new("cargo")
        .args(["+nightly", "check", "--workspace", "--lib", "--target-dir"])
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Z print-type-sizes")
        .current_dir(&opts.root)
        .output()
    else {
        report
            .notes
            .push("--type-sizes failed to invoke `cargo +nightly check`".to_owned());
        return;
    };

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_print_type_sizes(&combined, hot_crates);
    let count = parsed.len();
    for item in parsed {
        report.findings.push(item);
    }
    report
        .notes
        .push(format!("--type-sizes reported {count} layout warning(s)"));
}

/// Parses `rustc -Z print-type-sizes` output and flags:
/// * `padding > 16` bytes
/// * `padding > 25%` of total size
/// * structs sitting just over a 64 B cache line (`65..=80` bytes)
/// * hot-crate `*Error` types `> 24` bytes
#[must_use]
pub fn parse_print_type_sizes(output: &str, hot_crates: &BTreeSet<String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current: Option<(String, usize, usize)> = None;

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("print-type-size type: `") {
            if let Some((ty, size, pad)) = current.take() {
                emit_type_size_finding(&ty, size, pad, hot_crates, &mut seen, &mut findings);
            }
            if let Some(end_tick) = rest.find("`: ") {
                let ty = rest[..end_tick].to_owned();
                let after = &rest[end_tick + 3..];
                if let Some(bytes_str) = after.split_whitespace().next() {
                    if let Ok(size) = bytes_str.parse::<usize>() {
                        current = Some((ty, size, 0));
                    }
                }
            }
        } else if let Some((_, _, pad)) = current.as_mut() {
            let trimmed = line.trim();
            if let Some(p) = trimmed
                .strip_prefix("print-type-size")
                .map(str::trim)
                .and_then(|s| s.strip_prefix("padding:"))
                .or_else(|| trimmed.strip_prefix("end padding:"))
            {
                if let Some(n_str) = p.split_whitespace().next() {
                    if let Ok(n) = n_str.parse::<usize>() {
                        *pad += n;
                    }
                }
            }
        }
    }
    if let Some((ty, size, pad)) = current.take() {
        emit_type_size_finding(&ty, size, pad, hot_crates, &mut seen, &mut findings);
    }
    findings
}

fn emit_type_size_finding(
    ty: &str,
    size: usize,
    pad: usize,
    hot_crates: &BTreeSet<String>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<Finding>,
) {
    let crate_prefix = ty.split("::").next().unwrap_or("");
    let crate_kebab = crate_prefix.replace('_', "-");
    if !crate_kebab.starts_with("rk-") {
        return;
    }
    if !seen.insert(ty.to_owned()) {
        return;
    }

    let mut reasons = Vec::new();
    if pad > 16 {
        reasons.push(format!("{pad} B padding (> 16 B)"));
    }
    if size > 0 && pad * 4 > size {
        let pct = (pad * 100) / size;
        reasons.push(format!("{pct}% padding ratio (> 25%)"));
    }
    if (65..=80).contains(&size) {
        reasons.push(format!("size {size} B sits just over a 64 B cache line"));
    }
    let short_name = ty.split('<').next().unwrap_or(ty);
    if hot_crates.contains(&crate_kebab) && short_name.ends_with("Error") && size > 24 {
        reasons.push(format!(
            "hot-crate Error type is {size} B (> 24 B); box cold payload"
        ));
    }

    if !reasons.is_empty() {
        out.push(Finding {
            rule: PerfRuleId::TypeSizeAudit,
            severity: Severity::Warn,
            crate_name: crate_kebab,
            file: PathBuf::from("print-type-sizes"),
            line: 0,
            message: format!("`{ty}` ({size} B, {pad} B padding): {}", reasons.join("; ")),
        });
    }
}

fn command_available(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

// ============================================================================
// Token Utility Helpers
// ============================================================================

fn find_matching_angle(tokens: &[Token], start: usize) -> Option<usize> {
    if tokens.get(start).is_none_or(|t| t.text != "<") {
        return None;
    }
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    for (i, tok) in tokens.iter().enumerate().skip(start) {
        match tok.kind {
            TokKind::OpenParen => paren_depth += 1,
            TokKind::CloseParen => paren_depth = paren_depth.saturating_sub(1),
            TokKind::OpenBracket => bracket_depth += 1,
            TokKind::CloseBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokKind::OpenBrace | TokKind::CloseBrace => return None,
            TokKind::Punct if paren_depth == 0 && bracket_depth == 0 => {
                if tok.text == "<" {
                    depth += 1;
                } else if tok.text == ">" {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                } else if tok.text == ">>" {
                    if depth <= 2 {
                        return Some(i);
                    }
                    depth -= 2;
                } else if tok.text == ";" {
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_commas(slice: &[Token]) -> Vec<&[Token]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;

    for (i, tok) in slice.iter().enumerate() {
        match tok.kind {
            TokKind::OpenParen => paren += 1,
            TokKind::CloseParen => paren = paren.saturating_sub(1),
            TokKind::OpenBracket => bracket += 1,
            TokKind::CloseBracket => bracket = bracket.saturating_sub(1),
            TokKind::OpenBrace => brace += 1,
            TokKind::CloseBrace => brace = brace.saturating_sub(1),
            TokKind::Punct => match tok.text.as_str() {
                "<" if paren == 0 && bracket == 0 && brace == 0 => angle += 1,
                ">" if paren == 0 && bracket == 0 && brace == 0 => angle = angle.saturating_sub(1),
                ">>" if paren == 0 && bracket == 0 && brace == 0 => {
                    angle = angle.saturating_sub(2);
                }
                "," if angle == 0 && paren == 0 && bracket == 0 && brace == 0 => {
                    parts.push(&slice[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
            _ => {}
        }
    }
    if start < slice.len() {
        parts.push(&slice[start..]);
    }
    parts
}

fn find_semi(tokens: &[Token], start: usize) -> usize {
    for (i, tok) in tokens.iter().enumerate().skip(start) {
        if tok.text == ";" {
            return i;
        }
    }
    tokens.len()
}

fn join_tokens(tokens: &[Token]) -> String {
    let mut out = String::new();
    for tok in tokens {
        out.push_str(&tok.text);
    }
    out
}

fn skip_optional_turbofish(tokens: &[Token], mut idx: usize) -> usize {
    if tokens.get(idx).is_some_and(|t| t.text == "::")
        && tokens.get(idx + 1).is_some_and(|t| t.text == "<")
    {
        if let Some(end) = find_matching_angle(tokens, idx + 1) {
            idx = end + 1;
        }
    }
    idx
}

fn find_stmt_start_line(tokens: &[Token], idx: usize) -> usize {
    let mut j = idx;
    while j > 0 {
        let prev = &tokens[j - 1];
        if prev.text == ";" || prev.kind == TokKind::OpenBrace || prev.kind == TokKind::CloseBrace {
            return tokens[j].line;
        }
        j -= 1;
    }
    tokens.first().map_or(1, |t| t.line)
}

fn is_rust_keyword(s: &str) -> bool {
    matches!(
        s,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(name: &str, is_hot: bool) -> CrateMeta {
        CrateMeta {
            name: name.to_owned(),
            dir: PathBuf::from(format!("crates/{name}")),
            is_hot,
            is_shipped: true,
        }
    }

    fn has(findings: &[Finding], rule: PerfRuleId) -> bool {
        findings.iter().any(|f| f.rule == rule)
    }

    #[test]
    fn parse_u128_literal_handles_radix_suffixes_and_underscores() {
        assert_eq!(parse_u128_literal("0"), Some(0));
        assert_eq!(parse_u128_literal("0_usize"), Some(0));
        assert_eq!(parse_u128_literal("0x00"), Some(0));
        assert_eq!(parse_u128_literal("999u64"), Some(999));
        assert_eq!(parse_u128_literal("1_000"), Some(1_000));
        assert_eq!(parse_u128_literal("0b1010"), Some(10));
        assert_eq!(parse_u128_literal("0o10"), Some(8));
        assert_eq!(parse_u128_literal("not_a_num"), None);
    }

    #[test]
    fn storage_cache_index_crate_classification() {
        for matched in [
            "rk-store-api",
            "rk-store-raft",
            "rk-wal",
            "rk-wal-nvme",
            "rk-mvcc-cacher",
            "rk-cacher",
            "rk-raft-store",
            "rk-raft-store-v2",
            "rk-meta-soa",
            "rk-etcd-shim",
        ] {
            assert!(
                is_storage_cache_index_crate(matched),
                "expected `{matched}` to be classified as storage/cache/index crate"
            );
        }
        for other in [
            "rk-stream",
            "rk-metrics",
            "rk-cni",
            "rk-mount",
            "rk-projected",
            "xtask",
        ] {
            assert!(
                !is_storage_cache_index_crate(other),
                "expected `{other}` NOT to be classified as storage/cache/index crate"
            );
        }
    }

    #[test]
    fn hot_warn_ratchet_blocks_growth_and_notes_shrinkage() {
        let hot: BTreeSet<String> = ["rk-hot".to_owned()].into_iter().collect();
        let f = |krate: &str, rule: PerfRuleId| Finding {
            rule,
            severity: rule.severity(),
            crate_name: krate.to_owned(),
            file: PathBuf::from("x.rs"),
            line: 1,
            message: String::new(),
        };
        let findings = vec![
            f("rk-hot", PerfRuleId::MissingSizeAssert),
            f("rk-hot", PerfRuleId::MissingSizeAssert),
            f("rk-hot", PerfRuleId::InlineMisuse),
            f("rk-cold", PerfRuleId::InlineMisuse),
            f("rk-hot", PerfRuleId::HotLoopAlloc), // ERROR: not ratcheted
        ];
        let (v, n) = apply_hot_warn_ratchet(
            &findings,
            &hot,
            &[
                ("rk-hot", "missing-size-assert", 2),
                ("rk-hot", "inline-misuse", 3),
            ],
        );
        assert!(v.is_empty(), "{v:?}");
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("inline-misuse") && n[0].contains("down to 1"));

        let (v, _) =
            apply_hot_warn_ratchet(&findings, &hot, &[("rk-hot", "missing-size-assert", 1)]);
        assert_eq!(v.len(), 2, "{v:?}"); // 2 > 1, and inline-misuse absent = 0
        assert!(
            v.iter()
                .any(|m| m.contains("missing-size-assert") && m.contains("2"))
        );

        let rendered = render_hot_warn_baseline(&hot_warn_counts(&findings, &hot));
        assert!(rendered.contains("(\"rk-hot\", \"missing-size-assert\", 2),"));
        assert!(rendered.contains("(\"rk-hot\", \"inline-misuse\", 1),"));
        assert!(!rendered.contains("rk-cold"));
        assert!(!rendered.contains("hot-loop-alloc"));
    }

    #[test]
    fn large_enum_allow_without_size_assert_rule() {
        let rule = PerfRuleId::LargeEnumAllowWithoutSizeAssert;
        assert_eq!(rule.severity(), Severity::Warn);
        assert_eq!(rule.as_str(), "large-enum-allow-without-size-assert");
        let cold = meta("rk-cold", false);
        let path = Path::new("src/lib.rs");
        let lint = |src: &str| lint_source_snippet(src, &cold, path);

        // Positive: allow on an enum without any size assert (all crates).
        let bad = "#[derive(Debug)]\n#[allow(clippy::large_enum_variant)]\npub enum E { A([u8; 512]), B }\n";
        let f = lint(bad);
        assert!(has(&f, rule), "{f:?}");
        assert!(
            f.iter()
                .any(|x| x.rule == rule && x.line == 2 && x.message.contains("size_of::<E>"))
        );
        // Positive: `expect`, `cfg_attr`, and a size assert for a DIFFERENT type.
        assert!(has(
            &lint("#[expect(clippy::large_enum_variant)]\nenum E { A([u8; 512]), B }\n"),
            rule
        ));
        assert!(has(
            &lint(
                "#[cfg_attr(feature = \"x\", allow(clippy::large_enum_variant))]\npub(crate) enum E { A([u8; 512]), B }\n"
            ),
            rule
        ));
        assert!(has(
            &lint(
                "#[allow(clippy::large_enum_variant)]\nenum E { A([u8; 512]), B }\nconst _: () = assert!(core::mem::size_of::<F>() <= 8);\n"
            ),
            rule
        ));
        // Positive: crate/module-level allow cannot be tied to one enum.
        assert!(has(
            &lint(
                "#![allow(clippy::large_enum_variant)]\nenum E { A([u8; 512]), B }\nconst _: () = assert!(core::mem::size_of::<E>() <= 520);\n"
            ),
            rule
        ));
        assert!(has(
            &lint(
                "#[allow(clippy::large_enum_variant)]\nmod m { pub enum E { A([u8; 512]), B } }\n"
            ),
            rule
        ));

        // Negative: size assert present (after or before the enum, other attrs between).
        assert!(!has(
            &lint(
                "#[allow(clippy::large_enum_variant)]\n#[derive(Copy, Clone)]\npub enum E { A([u8; 512]), B }\nconst _: () = assert!(core::mem::size_of::<E>() <= 520);\n"
            ),
            rule
        ));
        assert!(!has(
            &lint(
                "const _: () = assert!(size_of::<E>() <= 520);\n#[allow(clippy::large_enum_variant)]\nenum E { A([u8; 512]), B }\n"
            ),
            rule
        ));
        // Negative: other clippy allows, test code, explicit PERF-ALLOW.
        assert!(!has(
            &lint("#[allow(clippy::too_many_lines)]\nenum E { A, B }\n"),
            rule
        ));
        assert!(!has(
            &lint(
                "#[cfg(test)]\nmod tests {\n    #[allow(clippy::large_enum_variant)]\n    enum E { A([u8; 512]), B }\n}\n"
            ),
            rule
        ));
        assert!(!has(
            &lint(
                "// PERF-ALLOW(large-enum-allow-without-size-assert): generated decoder state\n#[allow(clippy::large_enum_variant)]\nenum E { A([u8; 512]), B }\n"
            ),
            rule
        ));
    }

    #[test]
    fn timeout_in_loop_rule() {
        let rule = PerfRuleId::TimeoutInLoop;
        assert_eq!(rule.severity(), Severity::Warn);
        assert_eq!(rule.as_str(), "timeout-in-loop");
        let cold = meta("rk-cold", false);
        let path = Path::new("src/lib.rs");
        let lint = |src: &str| lint_source_snippet(src, &cold, path);

        // Positive: read and write timeouts in `for` / `loop` / `while` bodies.
        let f = lint(
            "fn f(s: &TcpStream, d: Duration) {\n    loop {\n        s.set_read_timeout(Some(d)).ok();\n    }\n}\n",
        );
        assert!(f.iter().any(|x| x.rule == rule && x.line == 3), "{f:?}");
        assert!(has(
            &lint("fn f(ss: &[TcpStream]) { for s in ss { s.set_write_timeout(None).ok(); } }"),
            rule
        ));
        assert!(has(
            &lint("fn f(s: &UdpSocket) { while go() { let _ = s.set_read_timeout(dl()); } }"),
            rule
        ));
        // Positive: nested loop is reported once, by its own visit.
        let nested = lint(
            "fn f(s: &TcpStream) { loop { for _ in 0..2 { s.set_read_timeout(None).ok(); } } }",
        );
        assert_eq!(
            nested.iter().filter(|x| x.rule == rule).count(),
            1,
            "{nested:?}"
        );

        // Negative: set once before the loop; definitions / paths; test code; PERF-ALLOW.
        assert!(!has(
            &lint(
                "fn f(s: &TcpStream) { s.set_read_timeout(None).ok(); loop { s.read(&mut []).ok(); } }"
            ),
            rule
        ));
        assert!(!has(
            &lint(
                "impl S { fn set_read_timeout(&self) {} }\nfn g() { loop { let f = TcpStream::set_read_timeout; } }"
            ),
            rule
        ));
        assert!(!has(
            &lint(
                "#[cfg(test)]\nmod t { fn f(s: &TcpStream) { loop { s.set_read_timeout(None).ok(); } } }"
            ),
            rule
        ));
        assert!(!has(
            &lint(
                "fn f(s: &TcpStream) {\n    loop {\n        // PERF-ALLOW(timeout-in-loop): deadline shrinks every read\n        s.set_read_timeout(dl()).ok();\n    }\n}\n"
            ),
            rule
        ));
    }

    #[test]
    fn system_perf_rules_unit_smoke() {
        let cold = meta("rk-cold", false);
        let hot = meta("rk-meta-soa", true);
        let path = Path::new("src/lib.rs");

        // 2. tokio-builder-uncapped
        assert_eq!(PerfRuleId::TokioBuilderUncapped.severity(), Severity::Error);
        assert!(has(
            &lint_source_snippet(
                "fn f() { let _ = tokio::runtime::Builder::new_multi_thread().build(); }",
                &cold,
                path,
            ),
            PerfRuleId::TokioBuilderUncapped
        ));
        assert!(!has(
            &lint_source_snippet(
                "fn f() { let _ = Builder::new_multi_thread().worker_threads(2).max_blocking_threads(8).build(); }",
                &cold,
                path,
            ),
            PerfRuleId::TokioBuilderUncapped
        ));

        // 3. blocking-io-in-async
        assert_eq!(PerfRuleId::BlockingIoInAsync.severity(), Severity::Error);
        assert!(has(
            &lint_source_snippet(
                "async fn f() { let _ = std::fs::read(\"x\"); }",
                &cold,
                path
            ),
            PerfRuleId::BlockingIoInAsync
        ));
        assert!(!has(
            &lint_source_snippet(
                "async fn f(file: tokio::fs::File) { let _ = file.sync_all().await; }",
                &cold,
                path,
            ),
            PerfRuleId::BlockingIoInAsync
        ));

        // 4. vec-front-shift
        assert_eq!(PerfRuleId::VecFrontShift.severity(), Severity::Error);
        assert!(has(
            &lint_source_snippet("fn f(v: &mut Vec<u8>) { v.remove(0); }", &cold, path),
            PerfRuleId::VecFrontShift
        ));
        assert!(!has(
            &lint_source_snippet("fn f(v: &mut Vec<u8>) { v.swap_remove(0); }", &cold, path),
            PerfRuleId::VecFrontShift
        ));

        // 5. fast-polling-timer
        assert_eq!(PerfRuleId::FastPollingTimer.severity(), Severity::Warn);
        assert!(has(
            &lint_source_snippet(
                "async fn f() { tokio::time::sleep(Duration::from_millis(50)).await; }",
                &cold,
                path,
            ),
            PerfRuleId::FastPollingTimer
        ));
        assert!(!has(
            &lint_source_snippet(
                "async fn f() { tokio::time::sleep(Duration::from_millis(1000)).await; }",
                &cold,
                path,
            ),
            PerfRuleId::FastPollingTimer
        ));

        // 6. spawn-in-loop
        assert_eq!(PerfRuleId::SpawnInLoop.severity(), Severity::Warn);
        assert!(has(
            &lint_source_snippet(
                "fn f() { for _ in 0..4 { tokio::spawn(async {}); } }",
                &cold,
                path,
            ),
            PerfRuleId::SpawnInLoop
        ));

        // 7. unbounded-os-thread-stack
        assert_eq!(
            PerfRuleId::UnboundedOsThreadStack.severity(),
            Severity::Warn
        );
        assert!(has(
            &lint_source_snippet("fn f() { std::thread::spawn(|| {}); }", &cold, path),
            PerfRuleId::UnboundedOsThreadStack
        ));

        // 8. bytes-slice-retention
        assert_eq!(PerfRuleId::BytesSliceRetention.severity(), Severity::Warn);
        assert!(has(
            &lint_source_snippet(
                "fn f(b: &Bytes) -> Bytes { b.slice(0..4) }",
                &meta("rk-wal", false),
                path,
            ),
            PerfRuleId::BytesSliceRetention
        ));

        // 9. macro-and-log-bloat
        assert_eq!(PerfRuleId::MacroAndLogBloat.severity(), Severity::Warn);
        assert!(has(
            &lint_source_snippet("#[derive(Serialize)]\nstruct S { x: u32 }\n", &hot, path,),
            PerfRuleId::MacroAndLogBloat
        ));
        assert!(has(
            &lint_source_snippet(
                "fn f(pod: &Pod) { tracing::debug!(?pod, \"ok\"); }",
                &hot,
                path,
            ),
            PerfRuleId::MacroAndLogBloat
        ));
    }
}
