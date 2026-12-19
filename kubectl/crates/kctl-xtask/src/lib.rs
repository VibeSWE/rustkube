//! Workspace guardrails for the independent Rust `kubectl` (`kctl`) workspace.
//!
//! Zero external crate dependencies so `./dev xtask ci-fast` compiles in under a
//! second under Forge and enforces:
//! * `doc-lint`: strict no-markdown policy inside `kubectl/`.
//! * `dep-lint`: zero `rk-*`/`rustkube*` crate dependencies, zero `common` god
//!   crate, strict 4-tier DAG ordering, hot `opt-level = 3` purity, and
//!   `[lints] workspace = true` on every member.
//! * `perf-lint`: zero `unsafe` in production `src/`, justified BCE comments on
//!   `#[allow(clippy::indexing_slicing)]`, `<= 2` integration test binaries per
//!   crate, and `CountingAlloc` + `size_of` guards on hot crates.
//! * `conformance-check`: pure-stdlib validation of `tools/conformance/ledger.toml`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Hot `opt-level = 3` crates must never pull heavy/cold normal dependencies.
pub const HOT_FORBIDDEN_DEPS: &[&str] = &[
    "tokio",
    "serde_json",
    "serde_yaml",
    "regex",
    "hyper",
    "tonic",
    "prost",
    "reqwest",
    "clap",
    "rayon",
];

/// Maximum top-level integration-test binaries (`tests/*.rs`) per crate.
pub const MAX_INTEGRATION_TEST_BINARIES: usize = 2;

/// Summary of a validated `tools/conformance/ledger.toml` ledger.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ConformanceSummary {
    /// Total number of `[[tests]]` entries.
    pub total: usize,
    /// Number of tests with `status = "pass"`.
    pub pass: usize,
    /// Number of tests with `status = "pending"`.
    pub pending: usize,
}

#[derive(Default)]
struct LedgerTestEntry {
    id: Option<String>,
    status: Option<String>,
    track: Option<String>,
    suite: Option<String>,
}

/// Architectural tier in the independent `kubectl/` 4-tier DAG.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Tier {
    /// Tier 0: Pure data & hot kernels (zero async, zero I/O).
    Tier0 = 0,
    /// Tier 1: Domain & protocol engines.
    Tier1 = 1,
    /// Tier 2: Command families (`opt-level = "z"`).
    Tier2 = 2,
    /// Tier 3: Shipped binary and workspace guardrails.
    Tier3 = 3,
}

/// Maps a `kubectl/` workspace package name to its enforced tier.
#[must_use]
pub fn tier_for_crate(name: &str) -> Option<Tier> {
    match name {
        "kctl-dyndoc" | "kctl-yaml" | "kctl-wire" | "kctl-patch" | "kctl-query" | "kctl-table" => {
            Some(Tier::Tier0)
        }
        "kctl-openapi" | "kctl-kustomize" | "kctl-kubeconfig" | "kctl-client"
        | "kctl-discovery" | "kctl-stream" | "kctl-gotemplate" => Some(Tier::Tier1),
        "kctl-cmd-core" | "kctl-cmd-stream" | "kctl-cmd-workloads" => Some(Tier::Tier2),
        "kctl" | "kctl-xtask" => Some(Tier::Tier3),
        _ => None,
    }
}

/// Designated hot `opt-level = 3` data-plane kernel crate names.
#[must_use]
pub fn is_designated_hot_crate(name: &str) -> bool {
    matches!(
        name,
        "kctl-dyndoc"
            | "kctl-yaml"
            | "kctl-wire"
            | "kctl-patch"
            | "kctl-query"
            | "kctl-table"
            | "kctl-kustomize"
            | "kctl-stream"
    )
}

/// Returns `true` when `path` is a Lean 4, Lake, Charon, or Aeneas artifact
/// forbidden inside the public repository.
#[must_use]
pub fn is_forbidden_lean_path(path: &Path) -> bool {
    if path.components().any(|c| c.as_os_str() == ".lake") {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if matches!(
            name,
            "lean-toolchain" | "lakefile.lean" | "lakefile.toml" | "lake-manifest.json"
        ) {
            return true;
        }
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("lean")
                || ext.eq_ignore_ascii_case("olean")
                || ext.eq_ignore_ascii_case("ilean")
                || ext.eq_ignore_ascii_case("llbc")
                || ext.eq_ignore_ascii_case("ullbc")
        })
}

/// Enforces that no stray `.md`/`.markdown` files or Lean/Aeneas artifacts exist
/// under `kubectl/`.
///
/// # Errors
/// Returns a list of offending paths if any forbidden files are found or I/O fails.
pub fn run_doc_lint(root: &Path) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    walk_files(root, &mut |path| {
        if is_forbidden_lean_path(path) {
            let rel = path.strip_prefix(root).unwrap_or(path);
            violations.push(format!(
                "doc-lint: Lean/Aeneas file forbidden in public kubectl/ repo (keep in private Lean repo): {}",
                rel.display()
            ));
            return;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return;
        };
        if ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown") {
            let rel = path.strip_prefix(root).unwrap_or(path);
            violations.push(format!(
                "doc-lint: stray markdown file forbidden in kubectl/: {}",
                rel.display()
            ));
        }
    })
    .map_err(|e| vec![format!("doc-lint I/O error: {e}")])?;

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Enforces the 4-tier DAG, zero `rk-*`/`rustkube*` boundary, hot-crate purity,
/// and workspace lint inheritance across `kubectl/Cargo.toml` and all members.
///
/// # Errors
/// Returns all blocking violations discovered.
pub fn run_dep_lint(root: &Path) -> Result<usize, Vec<String>> {
    let root_manifest = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| vec![format!("dep-lint: cannot read kubectl/Cargo.toml: {e}")])?;
    let members = parse_workspace_members(&root_manifest);
    let opt3_crates = parse_opt_level_3_packages(&root_manifest);

    let mut violations = Vec::new();
    let mut member_names = BTreeSet::new();
    let mut member_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for rel in &members {
        let manifest_path = root.join(rel).join("Cargo.toml");
        let text = match fs::read_to_string(&manifest_path) {
            Ok(t) => t,
            Err(e) => {
                violations.push(format!(
                    "dep-lint: cannot read {}: {e}",
                    manifest_path.display()
                ));
                continue;
            }
        };
        let Some(name) = parse_package_name(&text) else {
            violations.push(format!(
                "dep-lint: missing [package].name in {}",
                manifest_path.display()
            ));
            continue;
        };
        if name == "common" || name.ends_with("-common") {
            violations.push(format!("dep-lint: banned god-crate `{name}`"));
        }
        if !has_workspace_lints(&text) {
            violations.push(format!(
                "dep-lint: crate `{name}` must declare `[lints] workspace = true`"
            ));
        }
        if is_designated_hot_crate(&name) && !opt3_crates.contains(&name) {
            violations.push(format!(
                "dep-lint: hot kernel `{name}` missing `[profile.release.package.{name}] opt-level = 3` in kubectl/Cargo.toml"
            ));
        }

        let normal_deps = parse_normal_dependencies(&text);
        let all_deps = parse_all_dependencies(&text);
        for dep in &all_deps {
            if dep.starts_with("rk-") || dep == "rustkube" || dep.starts_with("rustkube-") {
                violations.push(format!(
                    "dep-lint: `{name}` depends on `{dep}` — kubectl/ must stay independent of rustkube"
                ));
            }
        }
        if opt3_crates.contains(&name) || is_designated_hot_crate(&name) {
            for dep in &normal_deps {
                if HOT_FORBIDDEN_DEPS.contains(&dep.as_str()) {
                    violations.push(format!(
                        "dep-lint: hot opt-level=3 kernel `{name}` must not pull cold normal dep `{dep}`"
                    ));
                }
            }
        }
        member_names.insert(name.clone());
        member_deps.insert(name, normal_deps);
    }

    for (name, deps) in &member_deps {
        let Some(src_tier) = tier_for_crate(name) else {
            violations.push(format!(
                "dep-lint: unclassified crate `{name}` — assign its tier in kctl-xtask"
            ));
            continue;
        };
        for dep in deps {
            if !member_names.contains(dep) {
                continue;
            }
            if let Some(dst_tier) = tier_for_crate(dep) {
                if dst_tier > src_tier {
                    violations.push(format!(
                        "dep-lint: tier DAG violation `{name}` ({src_tier:?}) -> `{dep}` ({dst_tier:?})"
                    ));
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(members.len())
    } else {
        Err(violations)
    }
}

/// Scans `kubectl/crates/` for performance and safety hygiene hazards.
///
/// # Errors
/// Returns blocking `perf-lint` errors.
pub fn run_perf_lint(root: &Path) -> Result<usize, Vec<String>> {
    let root_manifest = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| vec![format!("perf-lint: cannot read kubectl/Cargo.toml: {e}")])?;
    let members = parse_workspace_members(&root_manifest);
    let opt3_crates = parse_opt_level_3_packages(&root_manifest);

    let mut violations = Vec::new();
    let mut files_scanned = 0usize;

    for rel in &members {
        let crate_dir = root.join(rel);
        let crate_name = fs::read_to_string(crate_dir.join("Cargo.toml"))
            .ok()
            .and_then(|t| parse_package_name(&t))
            .unwrap_or_else(|| rel.clone());
        let is_hot = opt3_crates.contains(&crate_name) || is_designated_hot_crate(&crate_name);

        let src_dir = crate_dir.join("src");
        let mut saw_size_guard = false;
        if src_dir.is_dir() {
            walk_files(&src_dir, &mut |path| {
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    return;
                }
                files_scanned += 1;
                let Ok(content) = fs::read_to_string(path) else {
                    return;
                };
                if content.contains("size_of::<") {
                    saw_size_guard = true;
                }
                check_source_file(root, path, &content, &mut violations);
            })
            .map_err(|e| vec![format!("perf-lint I/O error: {e}")])?;
        }

        let tests_dir = crate_dir.join("tests");
        if tests_dir.is_dir() {
            let mut top_level_rs = 0usize;
            if let Ok(entries) = fs::read_dir(&tests_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rs") {
                        top_level_rs += 1;
                    }
                }
            }
            if top_level_rs > MAX_INTEGRATION_TEST_BINARIES {
                violations.push(format!(
                    "perf-lint: `{crate_name}` has {top_level_rs} integration test binaries (max {MAX_INTEGRATION_TEST_BINARIES}; consolidate into tests/suite/mod.rs)"
                ));
            }
        }

        if is_hot {
            if !crate_dir.join("tests/alloc.rs").is_file() {
                violations.push(format!(
                    "perf-lint: hot kernel `{crate_name}` missing tests/alloc.rs (CountingAlloc steady-state test)"
                ));
            }
            if !saw_size_guard {
                violations.push(format!(
                    "perf-lint: hot kernel `{crate_name}` missing compile-time `size_of::<...>()` guard"
                ));
            }
        }
    }

    if violations.is_empty() {
        Ok(files_scanned)
    } else {
        Err(violations)
    }
}

fn check_source_file(root: &Path, path: &Path, content: &str, violations: &mut Vec<String>) {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut prev_line = "";
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let line_no = idx + 1;
        if trimmed.starts_with("//") {
            prev_line = trimmed;
            continue;
        }
        let is_attr = trimmed.starts_with("#[") || trimmed.starts_with("#![");
        if is_attr
            && trimmed.contains("allow(")
            && trimmed.contains("clippy::indexing_slicing")
            && !trimmed.contains("BCE:")
            && !prev_line.contains("BCE:")
        {
            violations.push(format!(
                "perf-lint: {}:{line_no}: `allow(clippy::indexing_slicing)` requires a `// BCE: <reason>` comment",
                rel.display()
            ));
        }
        if is_attr && trimmed.contains("allow(") && trimmed.contains("unsafe_code") {
            violations.push(format!(
                "perf-lint: {}:{line_no}: production `src/` must not allow `unsafe_code`",
                rel.display()
            ));
        }
        prev_line = trimmed;
    }
}

fn walk_files(dir: &Path, on_file: &mut impl FnMut(&Path)) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| matches!(n, "target" | ".git"));
            if !skip {
                walk_files(&path, on_file)?;
            }
        } else {
            on_file(&path);
        }
    }
    Ok(())
}

fn parse_workspace_members(toml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_workspace = false;
    let mut in_members = false;
    for raw in toml.lines() {
        let line = strip_comment(raw).trim();
        if line.starts_with('[') {
            in_workspace = line == "[workspace]";
            in_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if line.starts_with("members") && line.contains('[') {
            in_members = true;
        }
        if in_members {
            extract_quoted_strings(line, &mut out);
            if line.contains(']') {
                in_members = false;
            }
        }
    }
    out
}

fn parse_opt_level_3_packages(toml: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut current_pkg: Option<String> = None;
    for raw in toml.lines() {
        let line = strip_comment(raw).trim();
        if line.starts_with('[') && line.ends_with(']') {
            current_pkg = line
                .strip_prefix("[profile.release.package.")
                .and_then(|s| s.strip_suffix(']'))
                .map(|s| s.trim_matches('"').to_owned());
            continue;
        }
        if let Some(pkg) = current_pkg.as_deref() {
            if line.replace(' ', "") == "opt-level=3" {
                out.insert(pkg.to_owned());
            }
        }
    }
    out
}

fn parse_package_name(toml: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw in toml.lines() {
        let line = strip_comment(raw).trim();
        if line.starts_with('[') {
            in_pkg = line == "[package]";
            continue;
        }
        if in_pkg {
            if let Some(rest) = line.strip_prefix("name") {
                let rest = rest.trim();
                if let Some(val) = rest.strip_prefix('=') {
                    let mut found = Vec::new();
                    extract_quoted_strings(val, &mut found);
                    if let Some(name) = found.into_iter().next() {
                        return Some(name);
                    }
                }
            }
        }
    }
    None
}

fn has_workspace_lints(toml: &str) -> bool {
    let mut in_lints = false;
    for raw in toml.lines() {
        let line = strip_comment(raw).trim();
        if line.starts_with('[') {
            in_lints = line == "[lints]";
            continue;
        }
        if in_lints && line.replace(' ', "") == "workspace=true" {
            return true;
        }
    }
    false
}

fn parse_normal_dependencies(toml: &str) -> Vec<String> {
    parse_dep_sections(toml, &["[dependencies]"])
}

fn parse_all_dependencies(toml: &str) -> Vec<String> {
    parse_dep_sections(
        toml,
        &[
            "[dependencies]",
            "[dev-dependencies]",
            "[build-dependencies]",
        ],
    )
}

fn parse_dep_sections(toml: &str, sections: &[&str]) -> Vec<String> {
    let mut deps = Vec::new();
    let mut active = false;
    for raw in toml.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            active = sections.contains(&line);
            continue;
        }
        if !active {
            continue;
        }
        if let Some((lhs, _)) = line.split_once('=') {
            let key = lhs.trim().trim_matches('"');
            if !key.is_empty() {
                deps.push(key.to_owned());
            }
        }
    }
    deps
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_str = !in_str;
        } else if ch == '#' && !in_str {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn extract_quoted_strings(s: &str, out: &mut Vec<String>) {
    let mut rest = s;
    while let Some((_, after_open)) = rest.split_once('"') {
        let Some((inner, after_close)) = after_open.split_once('"') else {
            break;
        };
        out.push(inner.to_owned());
        rest = after_close;
    }
}

/// Validates `tools/conformance/ledger.toml` under the `kubectl/` workspace.
///
/// # Errors
/// Returns all schema, status, duplicate-ID, or I/O violations discovered.
pub fn run_conformance_check(root: &Path) -> Result<ConformanceSummary, Vec<String>> {
    let path = root.join("tools/conformance/ledger.toml");
    let text = fs::read_to_string(&path).map_err(|e| {
        vec![format!(
            "conformance-check: cannot read {}: {e}",
            path.display()
        )]
    })?;
    parse_conformance_ledger(&text).map_err(|errs| {
        errs.into_iter()
            .map(|e| format!("conformance-check: {e}"))
            .collect()
    })
}

#[derive(Default)]
struct LedgerHeader {
    schema_version: Option<i64>,
    kubernetes_version: Option<String>,
    kustomize_version: Option<String>,
}

fn parse_conformance_ledger(text: &str) -> Result<ConformanceSummary, Vec<String>> {
    let mut errors = Vec::new();
    let mut header = LedgerHeader::default();
    let mut tests: Vec<LedgerTestEntry> = Vec::new();
    let mut current: Option<LedgerTestEntry> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[tests]]" {
            if let Some(entry) = current.take() {
                tests.push(entry);
            }
            current = Some(LedgerTestEntry::default());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            errors.push(format!("line {line_no}: unsupported table header `{line}`"));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            errors.push(format!("line {line_no}: expected `key = value`"));
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.is_empty() {
            errors.push(format!("line {line_no}: missing key before `=`"));
        } else if let Some(entry) = current.as_mut() {
            parse_ledger_test_field(entry, key, value, line_no, &mut errors);
        } else {
            parse_ledger_header_field(&mut header, key, value, line_no, &mut errors);
        }
    }
    if let Some(entry) = current.take() {
        tests.push(entry);
    }
    validate_conformance_ledger(&header, &tests, &mut errors)
}

fn parse_ledger_header_field(
    header: &mut LedgerHeader,
    key: &str,
    value: &str,
    line_no: usize,
    errors: &mut Vec<String>,
) {
    match key {
        "schema_version" => match value.parse::<i64>() {
            Ok(version) => header.schema_version = Some(version),
            Err(_) => errors.push(format!(
                "line {line_no}: schema_version must be an integer, got `{value}`"
            )),
        },
        "kubernetes_version" | "kustomize_version" => match parse_toml_string(value) {
            Ok(parsed) if key == "kubernetes_version" => {
                header.kubernetes_version = Some(parsed);
            }
            Ok(parsed) => header.kustomize_version = Some(parsed),
            Err(_) => errors.push(format!(
                "line {line_no}: {key} must be a quoted string, got `{value}`"
            )),
        },
        _ => {}
    }
}

fn parse_ledger_test_field(
    entry: &mut LedgerTestEntry,
    key: &str,
    value: &str,
    line_no: usize,
    errors: &mut Vec<String>,
) {
    let slot = match key {
        "id" => &mut entry.id,
        "status" => &mut entry.status,
        "track" => &mut entry.track,
        "suite" => &mut entry.suite,
        _ => return,
    };
    match parse_toml_string(value) {
        Ok(parsed) => *slot = Some(parsed),
        Err(_) => errors.push(format!(
            "line {line_no}: `{key}` must be a quoted string, got `{value}`"
        )),
    }
}

fn validate_conformance_ledger(
    header: &LedgerHeader,
    tests: &[LedgerTestEntry],
    errors: &mut Vec<String>,
) -> Result<ConformanceSummary, Vec<String>> {
    if header.schema_version != Some(1) {
        errors.push(format!(
            "schema_version must be 1, got {}",
            header
                .schema_version
                .map_or_else(|| "<missing>".to_owned(), |v| v.to_string())
        ));
    }
    for (name, value) in [
        ("kubernetes_version", &header.kubernetes_version),
        ("kustomize_version", &header.kustomize_version),
    ] {
        if value.as_deref().is_none_or(|v| v.trim().is_empty()) {
            errors.push(format!("{name} must be a non-empty string"));
        }
    }
    if tests.is_empty() {
        errors.push("ledger must declare at least one [[tests]] entry".to_owned());
    }

    let mut seen = BTreeSet::new();
    let (mut pass, mut pending) = (0usize, 0usize);
    for (index, entry) in tests.iter().enumerate() {
        validate_test_entry(entry, index, &mut seen, errors, &mut pass, &mut pending);
    }
    if errors.is_empty() {
        Ok(ConformanceSummary {
            total: tests.len(),
            pass,
            pending,
        })
    } else {
        Err(errors.clone())
    }
}

fn validate_test_entry(
    entry: &LedgerTestEntry,
    index: usize,
    seen: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
    pass: &mut usize,
    pending: &mut usize,
) {
    let label = entry
        .id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .map_or_else(|| format!("tests[{index}]"), |id| format!("`{id}`"));
    match entry.id.as_deref() {
        Some(id) if !id.trim().is_empty() => {
            if !seen.insert(id.to_owned()) {
                errors.push(format!("duplicate test id `{id}`"));
            }
        }
        _ => errors.push(format!("{label} is missing a non-empty string id")),
    }
    if entry
        .track
        .as_deref()
        .is_some_and(|track| track.trim().is_empty())
    {
        errors.push(format!("{label} has an empty track"));
    }
    if entry
        .suite
        .as_deref()
        .is_some_and(|suite| suite.trim().is_empty())
    {
        errors.push(format!("{label} has an empty suite"));
    }
    match entry.status.as_deref() {
        Some("pass") => *pass += 1,
        Some("pending") => *pending += 1,
        Some(other) => errors.push(format!(
            "{label} has invalid status `{other}`; expected `pass` or `pending`"
        )),
        None => errors.push(format!("{label} is missing a status")),
    }
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => return Err(format!("unsupported escape `\\{other}`")),
                    None => return Err("unterminated escape".to_owned()),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        Ok(inner.to_owned())
    } else {
        Err(format!("expected a quoted string, got `{raw}`"))
    }
}

/// Resolves the `kubectl/` workspace root from an optional CLI `--root` override.
#[must_use]
pub fn default_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workspace_members_and_hot_overrides() {
        let sample = r#"
[workspace]
members = [
    "crates/kctl",
    "crates/kctl-dyndoc",
]
[profile.release.package.kctl-dyndoc]
opt-level = 3
"#;
        assert_eq!(
            parse_workspace_members(sample),
            vec!["crates/kctl", "crates/kctl-dyndoc"]
        );
        let hot = parse_opt_level_3_packages(sample);
        assert!(hot.contains("kctl-dyndoc"));
        assert!(!hot.contains("kctl"));
    }

    #[test]
    fn workspace_guardrails_pass_on_current_kubectl_tree() {
        let root = default_workspace_root();
        assert!(run_doc_lint(&root).is_ok());
        assert!(run_dep_lint(&root).is_ok());
        assert!(run_perf_lint(&root).is_ok());
    }

    #[test]
    fn conformance_check_accepts_shipped_ledger() {
        let root = default_workspace_root();
        let summary =
            run_conformance_check(&root).expect("shipped conformance ledger must validate");
        assert!(summary.total >= 43);
        assert_eq!(summary.total, summary.pass + summary.pending);
        assert_eq!(summary.pass, 43);
    }

    #[test]
    fn conformance_check_parses_valid_counts() {
        let text = r#"
# sample ledger
schema_version = 1
kubernetes_version = "v1.37.2"
kustomize_version = "v5.8.1"

[[tests]]
id = "suite/a"
status = "pass"
track = "e2e"
suite = "suite"

[[tests]]
id = 'suite/b'
status = "pending"
track = "e2e"
"#;
        let summary = parse_conformance_ledger(text).expect("valid ledger");
        assert_eq!(
            summary,
            ConformanceSummary {
                total: 2,
                pass: 1,
                pending: 1
            }
        );
    }

    #[test]
    fn conformance_check_rejects_duplicates_and_bad_entries() {
        let duplicate = r#"
schema_version = 1
kubernetes_version = "v1.37.2"
kustomize_version = "v5.8.1"
[[tests]]
id = "suite/a"
status = "pass"
[[tests]]
id = "suite/a"
status = "pending"
"#;
        let errs = parse_conformance_ledger(duplicate).expect_err("duplicate id must fail");
        assert!(errs.iter().any(|e| e.contains("duplicate test id")));

        let unknown_status = r#"
schema_version = 1
kubernetes_version = "v1.37.2"
kustomize_version = "v5.8.1"
[[tests]]
id = "suite/a"
status = "fail"
"#;
        let errs = parse_conformance_ledger(unknown_status).expect_err("bad status must fail");
        assert!(errs.iter().any(|e| e.contains("invalid status")));

        let bad_schema = r#"
schema_version = 2
kubernetes_version = "v1.37.2"
kustomize_version = "v5.8.1"
[[tests]]
id = "suite/a"
status = "pass"
"#;
        let errs = parse_conformance_ledger(bad_schema).expect_err("bad schema must fail");
        assert!(errs.iter().any(|e| e.contains("schema_version must be 1")));

        let empty = r#"
schema_version = 1
kubernetes_version = "v1.37.2"
kustomize_version = "v5.8.1"
"#;
        let errs = parse_conformance_ledger(empty).expect_err("empty ledger must fail");
        assert!(errs.iter().any(|e| e.contains("at least one")));

        let missing_pins = r#"
schema_version = 1
[[tests]]
id = "suite/a"
status = "pass"
"#;
        let errs = parse_conformance_ledger(missing_pins).expect_err("missing pins must fail");
        assert!(errs.iter().any(|e| e.contains("kubernetes_version")));
        assert!(errs.iter().any(|e| e.contains("kustomize_version")));
    }

    #[test]
    fn conformance_check_missing_file_errors() {
        let missing = Path::new("/nonexistent-kctl-xtask-root");
        let errs = run_conformance_check(missing).expect_err("missing ledger must fail");
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("cannot read"));
    }
}
