//! Integration tests for `cargo xtask dep-lint` and `cargo xtask ledger-check`.
//!
//! Runs real `cargo metadata --format-version 1` against both the live RustKube
//! workspace and synthetic offline temporary Cargo workspaces on disk.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use xtask::dep_lint::{self, RuleId};
use xtask::doc_lint::{self, DocLintOptions};
use xtask::ledger;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary workspace directory cleaned up on drop.
struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("rustkube-xtask-test-{label}-{pid}-{seq}"));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create temp workspace dir");
        Self { root }
    }

    fn write_file(&self, rel: &str, contents: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, contents).expect("write file");
        path
    }

    fn add_stub_crate(&self, dir: &str, manifest_body: &str) {
        self.write_file(&format!("{dir}/Cargo.toml"), manifest_body);
        self.write_file(&format!("{dir}/src/lib.rs"), "");
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("Cargo.toml")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn dep_lint_passes_on_current_workspace() {
    let manifest = repo_root().join("Cargo.toml");
    let metadata = dep_lint::load_cargo_metadata(Some(&manifest)).expect("load workspace metadata");
    let report = dep_lint::check_metadata(&metadata).expect("check workspace metadata");
    assert!(
        report.is_ok(),
        "expected current workspace to pass dep-lint, got violations: {:?}",
        report.violations
    );
    let names: BTreeSet<&str> = report.inspected.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains("rk-store-api"));
    assert!(names.contains("rk-meta-soa"));
    assert!(names.contains("rk-dst"));
    assert!(names.contains("xtask"));
}

#[test]
fn dep_lint_rejects_synthetic_tier2_importing_rk_store_api() {
    let ws = TempWorkspace::new("tier2-store");
    ws.write_file(
        "Cargo.toml",
        r#"[workspace]
resolver = "3"
members = [
    "crates/rk-store-api",
    "crates/rk-leaf-helper",
    "crates/rk-scheduler",
    "crates/rk-kubelet-core",
    "crates/rk-apiserver",
]
"#,
    );

    ws.add_stub_crate(
        "crates/rk-store-api",
        r#"[package]
name = "rk-store-api"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws.add_stub_crate(
        "crates/rk-leaf-helper",
        r#"[package]
name = "rk-leaf-helper"
version = "0.1.0"
edition = "2024"

[dependencies]
rk-store-api = { path = "../rk-store-api" }
"#,
    );
    ws.add_stub_crate(
        "crates/rk-scheduler",
        r#"[package]
name = "rk-scheduler"
version = "0.1.0"
edition = "2024"

[dependencies]
rk-store-api = { path = "../rk-store-api" }
"#,
    );
    ws.add_stub_crate(
        "crates/rk-kubelet-core",
        r#"[package]
name = "rk-kubelet-core"
version = "0.1.0"
edition = "2024"

[dependencies]
rk-leaf-helper = { path = "../rk-leaf-helper" }
"#,
    );
    ws.add_stub_crate(
        "crates/rk-apiserver",
        r#"[package]
name = "rk-apiserver"
version = "0.1.0"
edition = "2024"

[dependencies]
rk-store-api = { path = "../rk-store-api" }
"#,
    );

    let metadata = dep_lint::load_cargo_metadata(Some(&ws.manifest_path()))
        .expect("cargo metadata on synthetic tier2 workspace");
    let report = dep_lint::check_metadata(&metadata).expect("run dep_lint");

    // Direct Tier-2 -> rk-store-api must be rejected.
    let sched_violation = report
        .violations
        .iter()
        .find(|v| v.crate_name == "rk-scheduler" && v.rule == RuleId::Tier2StoreIsolation)
        .expect("rk-scheduler importing rk-store-api must be rejected");
    assert_eq!(sched_violation.path, vec!["rk-scheduler", "rk-store-api"]);

    // Transitive Tier-2 -> Tier-1 -> rk-store-api must also be rejected.
    let kubelet_violation = report
        .violations
        .iter()
        .find(|v| v.crate_name == "rk-kubelet-core" && v.rule == RuleId::Tier2StoreIsolation)
        .expect("rk-kubelet-core transitively importing rk-store-api must be rejected");
    assert_eq!(
        kubelet_violation.path,
        vec!["rk-kubelet-core", "rk-leaf-helper", "rk-store-api"]
    );

    // rk-apiserver is the ONLY Tier-2 crate permitted to depend on rk-store-api.
    assert!(
        !report
            .violations
            .iter()
            .any(|v| v.crate_name == "rk-apiserver"),
        "rk-apiserver should be allowed to depend on rk-store-api"
    );

    // Also prove the CLI binary itself exits non-zero on this synthetic workspace.
    let status = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["dep-lint", "--manifest-path"])
        .arg(ws.manifest_path())
        .output()
        .expect("run xtask dep-lint");
    assert!(
        !status.status.success(),
        "xtask dep-lint CLI must fail on synthetic Tier-2 -> rk-store-api workspace"
    );
}

#[test]
fn dep_lint_rejects_synthetic_banned_crates_and_features() {
    let ws = TempWorkspace::new("adr020-banned");
    ws.write_file(
        "Cargo.toml",
        r#"[workspace]
resolver = "3"
members = [
    "crates/common",
    "crates/rk-api-core",
    "crates/rk-scheduler",
    "crates/rustkube",
]
"#,
    );

    // Local stub crates mimicking banned external crates so `cargo metadata`
    // resolves completely offline.
    ws.add_stub_crate(
        "vendor/tokio",
        "[package]\nname = \"tokio\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.add_stub_crate(
        "vendor/rayon",
        "[package]\nname = \"rayon\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.add_stub_crate(
        "vendor/tonic",
        "[package]\nname = \"tonic\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.add_stub_crate(
        "vendor/hickory-server",
        "[package]\nname = \"hickory-server\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.add_stub_crate(
        "vendor/aws-lc-rs",
        "[package]\nname = \"aws-lc-rs\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.add_stub_crate(
        "vendor/serde_json",
        r#"[package]
name = "serde_json"
version = "0.1.0"
edition = "2024"

[features]
preserve_order = []
"#,
    );

    ws.add_stub_crate(
        "crates/common",
        "[package]\nname = \"common\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.add_stub_crate(
        "crates/rk-api-core",
        r#"[package]
name = "rk-api-core"
version = "0.1.0"
edition = "2024"

[dependencies]
tokio = { path = "../../vendor/tokio" }
"#,
    );
    ws.add_stub_crate(
        "crates/rk-scheduler",
        r#"[package]
name = "rk-scheduler"
version = "0.1.0"
edition = "2024"

[dependencies]
rayon = { path = "../../vendor/rayon" }
tonic = { path = "../../vendor/tonic" }
aws-lc-rs = { path = "../../vendor/aws-lc-rs" }
serde_json = { path = "../../vendor/serde_json", features = ["preserve_order"] }
"#,
    );
    ws.add_stub_crate(
        "crates/rustkube",
        r#"[package]
name = "rustkube"
version = "0.1.0"
edition = "2024"

[dependencies]
hickory-server = { path = "../../vendor/hickory-server" }
"#,
    );

    let metadata = dep_lint::load_cargo_metadata(Some(&ws.manifest_path()))
        .expect("cargo metadata on banned deps workspace");
    let report = dep_lint::check_metadata(&metadata).expect("run dep_lint");

    let rules: BTreeSet<RuleId> = report.violations.iter().map(|v| v.rule).collect();
    assert!(rules.contains(&RuleId::BannedGodCrate));
    assert!(rules.contains(&RuleId::Tier0AsyncRuntime));
    assert!(rules.contains(&RuleId::Adr020BannedCrate));
    assert!(rules.contains(&RuleId::Adr020SerdeJsonPreserveOrder));
    assert!(rules.contains(&RuleId::Adr020AwsLcWithoutFips));
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.crate_name == "rustkube" && v.message.contains("hickory-server"))
    );
}

#[test]
fn ledger_check_passes_on_checked_in_ledger_and_rejects_regressions() {
    let checked_in = repo_root().join("conformance/ledger.toml");
    let loaded = ledger::load_ledger(&checked_in).expect("checked-in ledger must parse");
    assert_eq!(loaded.schema_version, 1);
    assert_eq!(loaded.kubernetes_version, "v1.37.3");
    let summary = ledger::check_ratchet(None, &loaded).expect("checked-in ledger must validate");
    assert_eq!(summary.total, summary.passed + summary.pending);

    // Verify empty-ledger fixture parses cleanly without tying live ledger to 0 entries.
    let empty_fixture = ledger::parse_ledger(
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"
tests = []
"#,
    )
    .expect("empty fixture must parse");
    assert_eq!(
        ledger::check_ratchet(None, &empty_fixture)
            .expect("empty fixture must validate")
            .total,
        0
    );

    // Verify CLI works for both `ledger-check` and `conformance-check` alias.
    for subcmd in ["ledger-check", "conformance-check"] {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args([subcmd, "--ledger"])
            .arg(&checked_in)
            .output()
            .expect("run xtask ledger-check");
        assert!(
            out.status.success(),
            "`xtask {subcmd}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify CLI rejects a pass -> pending regression against a baseline file.
    let ws = TempWorkspace::new("ledger-ratchet");
    let baseline = ws.write_file(
        "baseline.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-node] Pods should be submitted and removed"
status = "pass"
"#,
    );
    let regressed = ws.write_file(
        "candidate.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-node] Pods should be submitted and removed"
status = "pending"
"#,
    );

    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["ledger-check", "--baseline"])
        .arg(&baseline)
        .arg("--ledger")
        .arg(&regressed)
        .output()
        .expect("run xtask ledger-check regression test");
    assert!(
        !out.status.success(),
        "xtask ledger-check must reject pass -> pending regression"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("regressed from `pass` to `pending`"),
        "expected regression diagnostic, got: {stderr}"
    );
}

#[test]
fn dep_lint_enforces_hot_cold_crate_boundaries_on_synthetic_workspace() {
    let ws = TempWorkspace::new("hot-cold-bounds");
    ws.write_file(
        "Cargo.toml",
        r#"[workspace]
resolver = "3"
members = [
    "crates/rk-metrics",
    "crates/rk-wire",
    "crates/rk-mvcc-cacher",
    "crates/rk-leaf-bridge",
]

[profile.release]
opt-level = "s"

[profile.release.package.rk-metrics]
opt-level = 3

[profile.release.package.rk-mvcc-cacher]
opt-level = 3
"#,
    );

    for stub in ["tokio", "serde_json", "regex", "clap"] {
        ws.add_stub_crate(
            &format!("vendor/{stub}"),
            &format!("[package]\nname = \"{stub}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        );
    }

    // Clean hot crate: opt-level = 3, zero normal deps, heavy dev-dep is allowed.
    ws.add_stub_crate(
        "crates/rk-metrics",
        r#"[package]
name = "rk-metrics"
version = "0.1.0"
edition = "2024"

[dev-dependencies]
serde_json = { path = "../../vendor/serde_json" }
"#,
    );
    // Designated hot kernel missing opt-level = 3 in root Cargo.toml.
    ws.add_stub_crate(
        "crates/rk-wire",
        "[package]\nname = \"rk-wire\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    // Intermediate leaf crate pulling serde_json + regex.
    ws.add_stub_crate(
        "crates/rk-leaf-bridge",
        r#"[package]
name = "rk-leaf-bridge"
version = "0.1.0"
edition = "2024"

[dependencies]
serde_json = { path = "../../vendor/serde_json" }
regex = { path = "../../vendor/regex" }
"#,
    );
    // Hot Tier-1 crate pulling tokio directly and serde_json/regex transitively.
    ws.add_stub_crate(
        "crates/rk-mvcc-cacher",
        r#"[package]
name = "rk-mvcc-cacher"
version = "0.1.0"
edition = "2024"

[dependencies]
tokio = { path = "../../vendor/tokio" }
clap = { path = "../../vendor/clap" }
rk-leaf-bridge = { path = "../rk-leaf-bridge" }
"#,
    );

    let metadata = dep_lint::load_cargo_metadata(Some(&ws.manifest_path()))
        .expect("cargo metadata on hot-cold workspace");
    let report = dep_lint::check_metadata(&metadata).expect("check hot-cold metadata");

    assert!(
        report
            .violations
            .iter()
            .any(|v| v.rule == RuleId::HotCrateMissingOptLevel3 && v.crate_name == "rk-wire"),
        "expected HotCrateMissingOptLevel3 for rk-wire, got: {:?}",
        report.violations
    );

    let hot_cold_deps: BTreeSet<&str> = report
        .violations
        .iter()
        .filter(|v| v.rule == RuleId::HotCrateColdDep && v.crate_name == "rk-mvcc-cacher")
        .filter_map(|v| v.path.last().map(String::as_str))
        .collect();
    assert_eq!(
        hot_cold_deps,
        BTreeSet::from(["clap", "regex", "serde_json", "tokio"])
    );

    assert!(
        !report
            .violations
            .iter()
            .any(|v| v.crate_name == "rk-metrics"),
        "rk-metrics with dev-only serde_json must stay clean, got: {:?}",
        report.violations
    );

    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["dep-lint", "--manifest-path"])
        .arg(ws.manifest_path())
        .output()
        .expect("run xtask dep-lint CLI");
    assert!(
        !out.status.success(),
        "xtask dep-lint CLI must fail on hot-cold boundary violations"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("hot-crate-missing-opt-level-3"));
    assert!(stderr.contains("hot-crate-cold-dep"));
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_doc_lint_repo(label: &str) -> (TempWorkspace, String) {
    let ws = TempWorkspace::new(label);
    git_ok(&ws.root, &["init"]);
    git_ok(&ws.root, &["config", "user.name", "RustKube Test"]);
    git_ok(&ws.root, &["config", "user.email", "test@rustkube.local"]);

    ws.write_file("README.md", "# RustKube\n");
    ws.write_file("docs/architecture/decisions.md", "# Frozen ADR\n");
    ws.write_file("src/lib.rs", "pub fn ok() {}\n");
    git_ok(&ws.root, &["add", "."]);
    git_ok(&ws.root, &["commit", "-m", "initial baseline"]);
    let base_sha = git_ok(&ws.root, &["rev-parse", "HEAD"]);
    (ws, base_sha)
}

#[test]
fn doc_lint_enforces_strict_no_markdown_working_tree_and_allows_root_docs() {
    let (ws, base_sha) = init_doc_lint_repo("doc-lint-wt");

    // 1. Clean repo passes.
    let clean = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: None,
    })
    .expect("run doc-lint clean");
    assert!(
        clean.is_ok(),
        "clean repo should pass: {:?}",
        clean.violations
    );

    // 2. Creating root AGENTS.md and editing root README.md are explicitly allowed.
    ws.write_file("AGENTS.md", "# Agent Rules\n");
    ws.write_file("README.md", "# RustKube\nUpdated.\n");
    let allowed_untracked = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: None,
    })
    .expect("run doc-lint allowed working tree");
    assert!(
        allowed_untracked.is_ok(),
        "root AGENTS.md + README.md should pass: {:?}",
        allowed_untracked.violations
    );

    git_ok(&ws.root, &["add", "AGENTS.md", "README.md"]);
    git_ok(
        &ws.root,
        &["commit", "-m", "allow root AGENTS.md and README.md"],
    );
    let allowed_committed = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: Some(base_sha),
    })
    .expect("run doc-lint allowed committed");
    assert!(
        allowed_committed.is_ok(),
        "committed root AGENTS.md + README.md should pass: {:?}",
        allowed_committed.violations
    );

    // 3. Untracked `notes.md` is rejected.
    ws.write_file("notes.md", "scratch\n");
    let untracked_rep = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: None,
    })
    .expect("run doc-lint untracked notes.md");
    assert!(
        untracked_rep
            .violations
            .iter()
            .any(|v| v.path == "notes.md"),
        "untracked notes.md must be rejected, got: {:?}",
        untracked_rep.violations
    );
    fs::remove_file(ws.root.join("notes.md")).expect("remove notes.md");

    // 4. Modifying frozen `docs/architecture/decisions.md` is rejected.
    ws.write_file("docs/architecture/decisions.md", "# Edited ADR\n");
    let mod_rep = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: None,
    })
    .expect("run doc-lint modified decisions.md");
    assert!(
        mod_rep
            .violations
            .iter()
            .any(|v| v.path == "docs/architecture/decisions.md"),
        "modified docs/architecture/decisions.md must be rejected, got: {:?}",
        mod_rep.violations
    );
}

#[test]
fn doc_lint_enforces_staged_committed_base_ref_and_renames() {
    let (ws, base_sha) = init_doc_lint_repo("doc-lint-git");

    // 1. Newly staged `docs/x.md` and `crates/foo/README.md` are rejected.
    ws.write_file("docs/x.md", "# forbidden\n");
    ws.write_file("crates/foo/README.md", "# forbidden nested readme\n");
    git_ok(&ws.root, &["add", "docs/x.md", "crates/foo/README.md"]);
    let staged_rep = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: None,
    })
    .expect("run doc-lint staged forbidden md");
    let staged_paths: BTreeSet<&str> = staged_rep
        .violations
        .iter()
        .map(|v| v.path.as_str())
        .collect();
    assert_eq!(
        staged_paths,
        BTreeSet::from(["crates/foo/README.md", "docs/x.md"])
    );

    // 2. Commit forbidden files + a subsequent clean .rs commit, then verify
    //    `--base-ref <base_sha>` and `CI_BASE_REF` CLI both catch them.
    git_ok(&ws.root, &["commit", "-m", "bad md commit"]);
    ws.write_file("src/lib.rs", "pub fn ok2() {}\n");
    git_ok(&ws.root, &["add", "src/lib.rs"]);
    git_ok(&ws.root, &["commit", "-m", "follow-up rust commit"]);

    let cli_base_ref = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["doc-lint", "--root"])
        .arg(&ws.root)
        .args(["--base-ref", &base_sha])
        .env_remove("CI_BASE_REF")
        .output()
        .expect("run xtask doc-lint --base-ref");
    assert!(
        !cli_base_ref.status.success(),
        "xtask doc-lint --base-ref must reject historical branch md additions"
    );
    let stderr = String::from_utf8_lossy(&cli_base_ref.stderr);
    assert!(stderr.contains("docs/x.md"));
    assert!(stderr.contains("crates/foo/README.md"));

    let cli_env = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["doc-lint", "--root"])
        .arg(&ws.root)
        .env("CI_BASE_REF", &base_sha)
        .output()
        .expect("run xtask doc-lint with CI_BASE_REF");
    assert!(
        !cli_env.status.success(),
        "xtask doc-lint must honor CI_BASE_REF env var"
    );

    // 3. Deleting or renaming a frozen docs/**/*.md file is also rejected.
    git_ok(
        &ws.root,
        &[
            "mv",
            "docs/architecture/decisions.md",
            "docs/architecture/decisions.txt",
        ],
    );
    let rename_rep = doc_lint::run_doc_lint(&DocLintOptions {
        root: ws.root.clone(),
        base_ref: None,
    })
    .expect("run doc-lint rename frozen md");
    assert!(
        rename_rep
            .violations
            .iter()
            .any(|v| v.old_path.as_deref() == Some("docs/architecture/decisions.md")),
        "renaming frozen markdown must be rejected, got: {:?}",
        rename_rep.violations
    );
}

#[test]
fn doc_lint_passes_on_live_workspace() {
    let root = repo_root();
    let report = doc_lint::run_doc_lint(&DocLintOptions {
        root,
        base_ref: None,
    })
    .expect("run doc-lint on live workspace");
    assert!(
        report.is_ok(),
        "live workspace must pass doc-lint, got: {:?}",
        report.violations
    );
}

#[test]
fn ci_fast_passes_on_live_workspace_and_rejects_unknown_flag() {
    let root = repo_root();
    let ok = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["ci-fast", "--root"])
        .arg(&root)
        .env_remove("CI_BASE_REF")
        .output()
        .expect("run xtask ci-fast");
    assert!(
        ok.status.success(),
        "xtask ci-fast must pass on live workspace:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr),
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("ci-fast OK: 5/5 gates passed"));

    let bad = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["ci-fast", "--no-such-flag"])
        .output()
        .expect("run xtask ci-fast with bad flag");
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("unknown option `--no-such-flag` for `ci-fast`"));
}
