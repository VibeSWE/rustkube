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
        let _ = fs::remove_dir_all(&root);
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
        let _ = fs::remove_dir_all(&self.root);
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
