//! End-to-end integration tests for `cargo xtask conformance-ratchet`.
//!
//! Exercises:
//! * `sync` / `--from-e2e-dry-run` (Ginkgo JSON, JUnit XML, and dry-run text)
//! * `verify` / `apply-report` (promotions, `pass -> fail/skipped/missing`
//!   regressions, and immutable 4-file artifact archiving)
//! * `run` with mock `e2e.test` and `sonobuoy` runners enforcing native
//!   `application/vnd.kubernetes.protobuf` (and rejecting JSON overrides)
//! * Structural verification of the checked-in `conformance/ledger.toml`

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use xtask::conformance_ratchet::{
    self, ConformanceRunner, LedgerDiff, LedgerPromotion, ObservedOutcome, RunConfig, RunSummary,
};
use xtask::ledger::{self, REQUIRED_WIRE_CONTENT_TYPE, TestStatus};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("rustkube-ratchet-test-{label}-{pid}-{seq}"));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create temp test dir");
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn write_file(&self, rel: &str, contents: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, contents).expect("write test file");
        path
    }

    #[cfg(unix)]
    fn write_executable(&self, rel: &str, contents: &str) -> PathBuf {
        let path = self.write_file(rel, contents);
        let mut perms = fs::metadata(&path).expect("stat script").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod +x script");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        make_tree_writable(&self.root);
        drop(fs::remove_dir_all(&self.root));
    }
}

#[cfg(unix)]
fn make_tree_writable(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() {
            drop(fs::set_permissions(path, fs::Permissions::from_mode(0o755)));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_tree_writable(&entry.path());
                }
            }
        } else {
            drop(fs::set_permissions(path, fs::Permissions::from_mode(0o644)));
        }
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

fn xtask_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xtask")
}

fn assert_immutable_archive(run_dir: &Path) -> (RunSummary, LedgerDiff) {
    let report_json = run_dir.join("report.json");
    let junit_xml = run_dir.join("junit.xml");
    let summary_json = run_dir.join("summary.json");
    let ledger_diff_json = run_dir.join("ledger-diff.json");

    for artifact in [&report_json, &junit_xml, &summary_json, &ledger_diff_json] {
        assert!(
            artifact.exists(),
            "expected archived artifact `{}` to exist",
            artifact.display()
        );
        let meta = fs::metadata(artifact).expect("stat artifact");
        assert!(
            meta.len() > 0,
            "archived artifact `{}` must be non-empty",
            artifact.display()
        );
        assert!(
            meta.permissions().readonly(),
            "archived artifact `{}` must be marked read-only for immutability",
            artifact.display()
        );
        #[cfg(unix)]
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o444,
            "archived artifact `{}` must have explicit mode 0444",
            artifact.display()
        );
    }

    #[cfg(unix)]
    {
        let dir_meta = fs::metadata(run_dir).expect("stat archive run dir");
        assert_eq!(
            dir_meta.permissions().mode() & 0o777,
            0o555,
            "finalized archive run dir `{}` must have explicit mode 0555",
            run_dir.display()
        );
    }

    // Verify JSON/XML files are valid and parseable.
    let report_raw = fs::read_to_string(&report_json).expect("read report.json");
    let _: serde_json::Value =
        serde_json::from_str(&report_raw).expect("report.json must be valid JSON");
    let junit_raw = fs::read_to_string(&junit_xml).expect("read junit.xml");
    assert!(
        junit_raw.contains("<testsuite"),
        "junit.xml must contain <testsuite>"
    );

    let summary_raw = fs::read_to_string(&summary_json).expect("read summary.json");
    let summary: RunSummary =
        serde_json::from_str(&summary_raw).expect("summary.json must deserialize");
    let diff_raw = fs::read_to_string(&ledger_diff_json).expect("read ledger-diff.json");
    let diff: LedgerDiff =
        serde_json::from_str(&diff_raw).expect("ledger-diff.json must deserialize");

    (summary, diff)
}

#[test]
fn sync_from_dry_run_populates_ledger_preserves_pass_and_passes_ledger_check() {
    let tmp = TempDir::new("sync");
    let dry_run_json = tmp.write_file(
        "dry-run.json",
        r#"[
  {
    "SuiteDescription": "Kubernetes e2e suite",
    "SuiteSucceeded": true,
    "SpecReports": [
      {
        "ContainerHierarchyTexts": ["[sig-node]", "Pods"],
        "LeafNodeType": "It",
        "LeafNodeText": "should support \"quoted\" #tags & [brackets] \\path [Conformance]",
        "State": "passed",
        "RunTime": 0
      },
      {
        "ContainerHierarchyTexts": ["[sig-apps]", "Deployment"],
        "LeafNodeType": "It",
        "LeafNodeText": "deployment should support proportional scaling [Conformance]",
        "State": "passed",
        "RunTime": 0
      },
      {
        "ContainerHierarchyTexts": ["[sig-storage]", "Volumes"],
        "LeafNodeType": "It",
        "LeafNodeText": "unfocused non-conformance test [Slow]",
        "State": "skipped",
        "RunTime": 0
      }
    ]
  }
]"#,
    );
    let ledger_path = tmp.path("ledger.toml");

    // Exercise shorthand `--from-e2e-dry-run`.
    let out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "--from-e2e-dry-run"])
        .arg(&dry_run_json)
        .arg("--ledger")
        .arg(&ledger_path)
        .arg("--kubernetes-version")
        .arg("v1.37.3")
        .output()
        .expect("run conformance-ratchet --from-e2e-dry-run");
    assert!(
        out.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let loaded = ledger::load_ledger(&ledger_path).expect("synced ledger must parse");
    assert_eq!(loaded.kubernetes_version, "v1.37.3");
    assert_eq!(loaded.wire_content_type, REQUIRED_WIRE_CONTENT_TYPE);
    assert_eq!(loaded.tests.len(), 2);
    assert_eq!(
        loaded.tests[0].id,
        "[sig-apps] Deployment deployment should support proportional scaling [Conformance]"
    );
    assert_eq!(loaded.tests[0].status, TestStatus::Pending);
    assert_eq!(loaded.tests[0].track, "06-controllers");
    assert_eq!(loaded.tests[0].owner, "sig-apps");
    assert_eq!(
        loaded.tests[1].id,
        r#"[sig-node] Pods should support "quoted" #tags & [brackets] \path [Conformance]"#
    );
    assert_eq!(loaded.tests[1].track, "07-kubelet-runtime");
    assert_eq!(loaded.tests[1].owner, "sig-node");

    // Must pass `cargo xtask ledger-check`.
    let check = Command::new(xtask_bin())
        .args(["ledger-check", "--ledger"])
        .arg(&ledger_path)
        .output()
        .expect("run ledger-check");
    assert!(
        check.status.success(),
        "ledger-check failed on synced ledger: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    // Promote one test to `pass`, then verify `sync` preserves `pass` and refuses dropping it.
    let mut promoted = loaded.clone();
    promoted.tests[0].status = TestStatus::Pass;
    promoted.tests[0].since = "deadbeef".to_owned();
    ledger::write_ledger(&ledger_path, &promoted, None).expect("write promoted ledger");

    let resync = Command::new(xtask_bin())
        .args(["conformance-ratchet", "sync", "--ginkgo-json"])
        .arg(&dry_run_json)
        .arg("--ledger")
        .arg(&ledger_path)
        .output()
        .expect("re-run sync");
    assert!(resync.status.success());
    let after_resync = ledger::load_ledger(&ledger_path).expect("reload ledger");
    assert_eq!(after_resync.tests[0].status, TestStatus::Pass);
    assert_eq!(after_resync.tests[0].since, "deadbeef");

    // Dropping a `pass` test in a smaller dry-run must be rejected.
    let shrunk_dry_run = tmp.write_file(
        "shrunk.txt",
        r#"[sig-node] Pods should support "quoted" #tags & [brackets] \path [Conformance]"#,
    );
    let reject = Command::new(xtask_bin())
        .args(["conformance-ratchet", "sync", "--from-e2e-dry-run"])
        .arg(&shrunk_dry_run)
        .arg("--ledger")
        .arg(&ledger_path)
        .output()
        .expect("run shrunk sync");
    assert!(
        !reject.status.success(),
        "sync must refuse dropping a `pass` test"
    );
    let reject_stderr = String::from_utf8_lossy(&reject.stderr);
    assert!(
        reject_stderr.contains("passing test(s) missing from upstream dry-run"),
        "expected shrunk `[sig-...]` text file to parse as dry-run text and fail specifically for missing pass test, got: {reject_stderr}"
    );
}

#[test]
fn verify_and_apply_report_promote_reject_regressions_and_archive_artifacts() {
    let tmp = TempDir::new("verify");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pass"
track = "06-controllers"
owner = "sig-apps"
since = "abc1234"

[[tests]]
id = "[sig-node] Pods lifecycle [Conformance]"
status = "pending"
track = "07-kubelet-runtime"
owner = "sig-node"
"#,
    );

    let archive_root = tmp.path("archives");

    // 1. Apply a clean JUnit XML report with `--promote` via the `apply-report` alias.
    let passing_junit = tmp.write_file(
        "passing.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="2" failures="0">
    <testcase name="[It] [sig-apps] Deployment scaling [Conformance]" time="1.100" />
    <testcase name="[It] [sig-node] Pods lifecycle [Conformance]" time="2.200" />
  </testsuite>
</testsuites>
"#,
    );

    let promote_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "apply-report", "--ledger"])
        .arg(&ledger_path)
        .arg("--junit-xml")
        .arg(&passing_junit)
        .arg("--promote")
        .arg("--since")
        .arg("2026-12-03")
        .arg("--archive-dir")
        .arg(&archive_root)
        .arg("--run-id")
        .arg("20261203T120000Z-abc1234")
        .output()
        .expect("run apply-report --promote");
    assert!(
        promote_out.status.success(),
        "apply-report --promote failed: {}",
        String::from_utf8_lossy(&promote_out.stderr)
    );

    let updated = ledger::load_ledger(&ledger_path).expect("reload promoted ledger");
    assert_eq!(updated.tests[0].status, TestStatus::Pass);
    assert_eq!(updated.tests[1].status, TestStatus::Pass);
    assert_eq!(updated.tests[1].since, "2026-12-03");

    let (summary, diff) = assert_immutable_archive(&archive_root.join("20261203T120000Z-abc1234"));
    assert!(summary.ratchet_ok);
    assert!(summary.promoted);
    assert_eq!(summary.ledger_passed_before, 1);
    assert_eq!(summary.ledger_passed_after, 2);
    assert_eq!(diff.promotions.len(), 1);
    assert!(diff.regressions.is_empty());

    // 2. Now feed a Ginkgo JSON report where test[0] FAILS and test[1] is MISSING.
    //    Must exit 1, keep ledger intact, and archive failure evidence into a
    //    non-clobbering directory (`-1` suffix on colliding run-id).
    let regressed_json = tmp.write_file(
        "regressed.json",
        r#"[
  {
    "SuiteDescription": "Kubernetes e2e suite",
    "SuiteSucceeded": false,
    "SpecReports": [
      {
        "ContainerHierarchyTexts": ["[sig-apps]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Deployment scaling [Conformance]",
        "State": "failed",
        "RunTime": 500000000,
        "Failure": { "Message": "replica count mismatch" }
      }
    ]
  }
]"#,
    );

    let reg_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--ledger"])
        .arg(&ledger_path)
        .arg("--report")
        .arg(&regressed_json)
        .arg("--archive-dir")
        .arg(&archive_root)
        .arg("--run-id")
        .arg("20261203T120000Z-abc1234")
        .output()
        .expect("run verify on regressed report");
    assert!(
        !reg_out.status.success(),
        "verify must exit non-zero on pass -> fail and pass -> missing regressions"
    );
    let stderr = String::from_utf8_lossy(&reg_out.stderr);
    assert!(
        stderr.contains("regressed from `pass` to `failed`"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("was missing from conformance report"),
        "stderr: {stderr}"
    );

    // Original archive untouched; new collision-avoided archive holds failure summary.
    let (fail_summary, fail_diff) =
        assert_immutable_archive(&archive_root.join("20261203T120000Z-abc1234-1"));
    assert!(!fail_summary.ratchet_ok);
    assert_eq!(fail_summary.regression_count, 2);
    assert_eq!(fail_diff.regressions.len(), 2);

    // Ledger must remain completely unchanged.
    let still_passing = ledger::load_ledger(&ledger_path).expect("ledger unchanged");
    assert_eq!(still_passing, updated);
}

#[cfg(unix)]
#[test]
fn run_enforces_native_protobuf_rejects_json_and_archives_e2e_and_sonobuoy() {
    let tmp = TempDir::new("run");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-api-machinery] Discovery serves protobuf [Conformance]"
status = "pass"
track = "02-apiserver"
owner = "sig-api-machinery"
since = "abc1234"

[[tests]]
id = "[sig-apps] Deployment rollout [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"

[[tests]]
id = "[sig-node] Still pending test [Conformance]"
status = "pending"
track = "07-kubelet-runtime"
owner = "sig-node"
"#,
    );

    let marker_file = tmp.path("runner-invoked.marker");
    let mock_e2e = tmp.write_executable(
        "mock-e2e.test",
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
touch "{marker}"
seen_proto=0
json_out=""
junit_out=""
for arg in "$@"; do
  case "$arg" in
    --kube-api-content-type=application/vnd.kubernetes.protobuf) seen_proto=1 ;;
    --ginkgo.json-report=*) json_out="${{arg#--ginkgo.json-report=}}" ;;
    --ginkgo.junit-report=*) junit_out="${{arg#--ginkgo.junit-report=}}" ;;
  esac
done
if [[ "$seen_proto" != "1" ]]; then
  echo "ERROR: missing protobuf content type flag" >&2
  exit 2
fi
cat > "$json_out" <<'JSON'
[
  {{
    "SuiteDescription": "Kubernetes e2e suite",
    "SuiteSucceeded": false,
    "SpecReports": [
      {{
        "ContainerHierarchyTexts": ["[sig-api-machinery]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Discovery serves protobuf [Conformance]",
        "State": "passed",
        "RunTime": 250000000
      }},
      {{
        "ContainerHierarchyTexts": ["[sig-apps]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Deployment rollout [Conformance]",
        "State": "passed",
        "RunTime": 400000000
      }},
      {{
        "ContainerHierarchyTexts": ["[sig-node]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Still pending test [Conformance]",
        "State": "failed",
        "RunTime": 100000000,
        "Failure": {{ "Message": "not yet implemented" }}
      }}
    ]
  }}
]
JSON
cat > "$junit_out" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="3" failures="1">
    <testcase name="[It] [sig-api-machinery] Discovery serves protobuf [Conformance]" time="0.250" />
    <testcase name="[It] [sig-apps] Deployment rollout [Conformance]" time="0.400" />
    <testcase name="[It] [sig-node] Still pending test [Conformance]" time="0.100">
      <failure message="not yet implemented">not yet implemented</failure>
    </testcase>
  </testsuite>
</testsuites>
XML
# Exit 1 like real e2e.test when a still-pending test fails, while 0 passing tests regressed.
exit 1
"#,
            marker = marker_file.display()
        ),
    );

    let archive_root = tmp.path("run-archives");

    // 1. Attempting to force JSON via flag OR --extra-arg must fail BEFORE runner executes.
    for bad_args in [
        vec!["--kube-api-content-type=application/json"],
        vec!["--extra-arg", "--kube-api-content-type=application/json"],
    ] {
        let mut cmd = Command::new(xtask_bin());
        cmd.args(["conformance-ratchet", "run", "--e2e-bin"])
            .arg(&mock_e2e)
            .arg("--ledger")
            .arg(&ledger_path)
            .arg("--archive-dir")
            .arg(&archive_root)
            .args(&bad_args);
        let out = cmd.output().expect("run json-rejection check");
        assert!(
            !out.status.success(),
            "run must reject JSON wire content type for {bad_args:?}"
        );
        assert!(
            !marker_file.exists(),
            "runner must never be invoked when JSON wire content type is requested"
        );
    }

    // 2. Valid native-Protobuf run with --promote succeeds (0 regressions despite pending failure).
    let run_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "run", "--e2e-bin"])
        .arg(&mock_e2e)
        .arg("--ledger")
        .arg(&ledger_path)
        .arg("--archive-dir")
        .arg(&archive_root)
        .arg("--promote")
        .arg("--since")
        .arg("cafebabe")
        .output()
        .expect("run mock e2e");
    assert!(
        run_out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(marker_file.exists(), "mock e2e runner should have executed");

    // Verify timestamped/SHA-named directory was created under archive_root.
    let mut archived_dirs: Vec<PathBuf> = fs::read_dir(&archive_root)
        .expect("read archive root")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    assert_eq!(archived_dirs.len(), 1);
    let run_dir = archived_dirs.pop().expect("one archive dir");
    let dir_name = run_dir
        .file_name()
        .and_then(|n| n.to_str())
        .expect("dir name");
    assert!(
        dir_name.contains('T') && dir_name.contains("Z-"),
        "expected timestamped/SHA run dir name, got `{dir_name}`"
    );

    let (summary, diff) = assert_immutable_archive(&run_dir);
    assert!(summary.ratchet_ok);
    assert_eq!(summary.wire_content_type, REQUIRED_WIRE_CONTENT_TYPE);
    assert_eq!(summary.runner, "e2e");
    assert_eq!(summary.runner_exit_code, Some(1));
    assert_eq!(summary.ledger_passed_before, 1);
    assert_eq!(summary.ledger_passed_after, 2);
    assert_eq!(summary.newly_passed_count, 1);
    assert!(summary.promoted);
    assert_eq!(diff.promotions.len(), 1);

    let updated = ledger::load_ledger(&ledger_path).expect("reload ledger");
    assert_eq!(updated.tests[1].status, TestStatus::Pass);
    assert_eq!(updated.tests[1].since, "cafebabe");
    assert_eq!(updated.tests[2].status, TestStatus::Pending);

    // 3. Exercise `--runner sonobuoy` with a mock sonobuoy binary producing a tarball.
    let mock_sonobuoy = tmp.write_executable(
        "mock-sonobuoy",
        r#"#!/usr/bin/env bash
set -euo pipefail
sub="$1"
shift
if [[ "$sub" == "run" ]]; then
  seen_proto=0
  for arg in "$@"; do
    if [[ "$arg" == "--plugin-env=e2e.E2E_EXTRA_ARGS=--kube-api-content-type=application/vnd.kubernetes.protobuf" ]]; then
      seen_proto=1
    fi
  done
  if [[ "$seen_proto" != "1" ]]; then
    echo "ERROR: sonobuoy missing protobuf E2E_EXTRA_ARGS" >&2
    exit 2
  fi
  exit 0
elif [[ "$sub" == "retrieve" ]]; then
  out_name="results.tar.gz"
  out_dir="."
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --filename) out_name="$2"; shift 2 ;;
      --kubeconfig=*) shift ;;
      *) out_dir="$1"; shift ;;
    esac
  done
  stage="$(mktemp -d)"
  mkdir -p "$stage/plugins/e2e/results/global"
  cat > "$stage/plugins/e2e/results/global/junit_01.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="3" failures="0">
    <testcase name="[It] [sig-api-machinery] Discovery serves protobuf [Conformance]" time="0.200" />
    <testcase name="[It] [sig-apps] Deployment rollout [Conformance]" time="0.300" />
    <testcase name="[It] [sig-node] Still pending test [Conformance]" time="0.400" />
  </testsuite>
</testsuites>
XML
  tar -czf "$out_dir/$out_name" -C "$stage" plugins
  rm -rf "$stage"
  exit 0
fi
exit 2
"#,
    );

    let sonobuoy_archive = tmp.path("sonobuoy-archives");
    let sb_out = Command::new(xtask_bin())
        .args([
            "conformance-ratchet",
            "run",
            "--runner",
            "sonobuoy",
            "--sonobuoy-bin",
        ])
        .arg(&mock_sonobuoy)
        .arg("--ledger")
        .arg(&ledger_path)
        .arg("--archive-dir")
        .arg(&sonobuoy_archive)
        .arg("--run-id")
        .arg("20261203T130000Z-sonobuoy")
        .output()
        .expect("run mock sonobuoy");
    assert!(
        sb_out.status.success(),
        "sonobuoy run failed: {}",
        String::from_utf8_lossy(&sb_out.stderr)
    );
    let (sb_summary, sb_diff) =
        assert_immutable_archive(&sonobuoy_archive.join("20261203T130000Z-sonobuoy"));
    assert!(sb_summary.ratchet_ok);
    assert_eq!(sb_summary.runner, "sonobuoy");
    assert_eq!(sb_summary.newly_passed_count, 1);
    assert!(!sb_summary.promoted, "--promote was not passed");
    assert_eq!(sb_diff.promotions.len(), 1);
}

#[test]
fn checked_in_conformance_ledger_contains_real_v1_37_3_conformance_suite() {
    let checked_in = repo_root().join("conformance/ledger.toml");
    let ledger = ledger::load_ledger(&checked_in).expect("checked-in ledger must parse");
    assert_eq!(ledger.schema_version, 1);
    assert_eq!(ledger.kubernetes_version, "v1.37.3");
    assert_eq!(ledger.wire_content_type, REQUIRED_WIRE_CONTENT_TYPE);
    assert!(
        ledger.tests.len() >= 350,
        "expected full v1.37.3 CNCF Conformance suite (>= 350 tests), found {}",
        ledger.tests.len()
    );

    // Every entry must be deterministically ordered, tagged `[Conformance]`,
    // and carry owning track & SIG metadata.
    for pair in ledger.tests.windows(2) {
        assert!(
            pair[0].id < pair[1].id,
            "conformance/ledger.toml must be strictly sorted by id: `{}` >= `{}`",
            pair[0].id,
            pair[1].id
        );
    }
    for entry in &ledger.tests {
        assert!(
            entry.id.contains("[Conformance]"),
            "non-conformance entry found in ledger: `{}`",
            entry.id
        );
        assert!(
            !entry.track.is_empty(),
            "missing `track` metadata for `{}`",
            entry.id
        );
        assert!(
            !entry.owner.is_empty(),
            "missing `owner` SIG metadata for `{}`",
            entry.id
        );
    }

    // Full round-trip serialization & ratchet check must succeed.
    let reparsed = ledger::parse_ledger(&ledger::format_ledger(&ledger, None))
        .expect("re-serialized checked-in ledger must parse");
    assert_eq!(reparsed, ledger);
    ledger::check_ratchet(None, &ledger).expect("checked-in ledger must pass check_ratchet");
}

#[cfg(unix)]
#[test]
fn run_rejects_dry_run_reserved_flags_nodes_on_e2e_and_leaves_no_stray_archive_dirs() {
    let tmp = TempDir::new("reject-flags");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"
"#,
    );

    let marker = tmp.path("should-not-run.marker");
    let mock_bin = tmp.write_executable(
        "mock-runner",
        &format!(
            "#!/usr/bin/env bash\ntouch \"{}\"\nexit 0\n",
            marker.display()
        ),
    );
    let archive_root = tmp.path("archives");

    let rejected_e2e_cases: &[&[&str]] = &[
        &["--extra-arg=--ginkgo.dry-run", "--promote"],
        &["--extra-arg=-ginkgo.dry-run", "--promote"],
        &["--extra-arg=--ginkgo.json-report=/tmp/hijack.json"],
        &["--extra-arg=--ginkgo.junit-report=/tmp/hijack.xml"],
        &["--extra-arg=--kube-api-content-type=application/json"],
        &["--nodes", "4"],
    ];

    for extra in rejected_e2e_cases {
        let out = Command::new(xtask_bin())
            .args(["conformance-ratchet", "run", "--e2e-bin"])
            .arg(&mock_bin)
            .arg("--ledger")
            .arg(&ledger_path)
            .arg("--archive-dir")
            .arg(&archive_root)
            .args(*extra)
            .output()
            .expect("invoke run with rejected e2e args");
        assert!(!out.status.success(), "e2e run must reject {extra:?}");
        assert!(
            !marker.exists(),
            "runner must not be invoked for rejected e2e args {extra:?}"
        );
        assert!(
            !archive_root.exists(),
            "rejected e2e args {extra:?} must not create stray archive directory"
        );
    }

    // Check `--nodes` error message clearly explains direct e2e.test limitation.
    let nodes_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "run", "--e2e-bin"])
        .arg(&mock_bin)
        .arg("--ledger")
        .arg(&ledger_path)
        .arg("--archive-dir")
        .arg(&archive_root)
        .args(["--nodes", "4"])
        .output()
        .expect("run --nodes on e2e");
    let nodes_stderr = String::from_utf8_lossy(&nodes_out.stderr);
    assert!(
        nodes_stderr.contains("--ginkgo.nodes"),
        "expected clear --ginkgo.nodes error message, got: {nodes_stderr}"
    );

    // Sonobuoy rejects --plugin-env, e2e.E2E_EXTRA_ARGS, and --mode via --extra-arg.
    let rejected_sonobuoy_cases: &[&[&str]] = &[
        &["--extra-arg=--plugin-env=e2e.E2E_EXTRA_ARGS="],
        &["--extra-arg=-plugin-env=e2e.E2E_EXTRA_ARGS=--kube-api-content-type=application/json"],
        &["--extra-arg=--plugin-env", "--extra-arg=e2e.E2E_FOCUS=foo"],
        &["--extra-arg=--mode=quick"],
        &["--extra-arg=-mode=quick"],
    ];

    for extra in rejected_sonobuoy_cases {
        let out = Command::new(xtask_bin())
            .args([
                "conformance-ratchet",
                "run",
                "--runner",
                "sonobuoy",
                "--sonobuoy-bin",
            ])
            .arg(&mock_bin)
            .arg("--ledger")
            .arg(&ledger_path)
            .arg("--archive-dir")
            .arg(&archive_root)
            .args(*extra)
            .output()
            .expect("invoke run with rejected sonobuoy args");
        assert!(!out.status.success(), "sonobuoy run must reject {extra:?}");
        assert!(
            !marker.exists(),
            "sonobuoy must not be invoked for rejected args {extra:?}"
        );
        assert!(
            !archive_root.exists(),
            "rejected sonobuoy args {extra:?} must not create stray archive directory"
        );
    }
}

#[test]
fn verify_rejects_dry_run_json_junit_and_dry_run_text_without_promoting_or_archiving() {
    let tmp = TempDir::new("reject-dry-run");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"
"#,
    );
    let archive_root = tmp.path("archives");

    // 1. Ginkgo JSON with SuiteConfig.DryRun = true.
    let dry_json = tmp.write_file(
        "dry-run.json",
        r#"[
  {
    "SuiteDescription": "Kubernetes e2e suite",
    "SuiteSucceeded": true,
    "SuiteConfig": { "DryRun": true },
    "SpecReports": [
      {
        "ContainerHierarchyTexts": ["[sig-apps]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Deployment scaling [Conformance]",
        "State": "passed",
        "RunTime": 0
      }
    ]
  }
]"#,
    );

    // 2. JUnit XML with <property name="DryRun" value="true" />.
    let dry_xml = tmp.write_file(
        "dry-run.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="1" failures="0">
    <properties>
      <property name="DryRun" value="true" />
    </properties>
    <testcase name="[It] [sig-apps] Deployment scaling [Conformance]" time="0.000" />
  </testsuite>
</testsuites>
"#,
    );

    // 3. Dry-run plaintext file starting with `[sig-...`.
    let dry_txt = tmp.write_file(
        "dry-run.txt",
        "[sig-apps] Deployment scaling [Conformance]\n",
    );

    for path in [&dry_json, &dry_xml, &dry_txt] {
        let out = Command::new(xtask_bin())
            .args(["conformance-ratchet", "verify", "--ledger"])
            .arg(&ledger_path)
            .arg("--report")
            .arg(path)
            .arg("--promote")
            .arg("--archive-dir")
            .arg(&archive_root)
            .output()
            .expect("run verify on dry-run input");
        assert!(
            !out.status.success(),
            "verify must reject dry-run input `{}`",
            path.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("dry-run"),
            "expected dry-run rejection message for `{}`, got: {stderr}",
            path.display()
        );
    }

    assert!(
        !archive_root.exists(),
        "rejected dry-run verify calls must not leave stray archive dirs"
    );
    let after = ledger::load_ledger(&ledger_path).expect("reload ledger");
    assert_eq!(
        after.tests[0].status,
        TestStatus::Pending,
        "dry-run report must never promote pending test to pass"
    );
}

#[cfg(unix)]
#[test]
fn failed_sonobuoy_run_never_calls_retrieve_or_promotes() {
    let tmp = TempDir::new("sonobuoy-launch-fail");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"
"#,
    );

    let retrieve_marker = tmp.path("retrieve-called.marker");
    let mock_sonobuoy = tmp.write_executable(
        "mock-sonobuoy-fail",
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
sub="$1"
shift
if [[ "$sub" == "run" ]]; then
  echo "simulated launch failure" >&2
  exit 1
elif [[ "$sub" == "retrieve" ]]; then
  touch "{marker}"
  exit 0
fi
exit 2
"#,
            marker = retrieve_marker.display()
        ),
    );

    let archive_root = tmp.path("archives");
    let out = Command::new(xtask_bin())
        .args([
            "conformance-ratchet",
            "run",
            "--runner",
            "sonobuoy",
            "--sonobuoy-bin",
        ])
        .arg(&mock_sonobuoy)
        .arg("--ledger")
        .arg(&ledger_path)
        .arg("--archive-dir")
        .arg(&archive_root)
        .arg("--promote")
        .output()
        .expect("run failing sonobuoy");

    assert!(
        !out.status.success(),
        "failed sonobuoy run must exit non-zero"
    );
    assert!(
        !retrieve_marker.exists(),
        "sonobuoy retrieve must NEVER be called when `sonobuoy run` fails"
    );
    let after = ledger::load_ledger(&ledger_path).expect("reload ledger");
    assert_eq!(after.tests[0].status, TestStatus::Pending);
}

#[test]
fn sonobuoy_args_pin_k8s_version_forward_focus_skip_nodes_and_emit_protobuf_last() {
    let config = RunConfig {
        runner: ConformanceRunner::Sonobuoy,
        e2e_bin: PathBuf::from("e2e.test"),
        sonobuoy_bin: PathBuf::from("sonobuoy"),
        kubeconfig: Some(PathBuf::from("/tmp/kubeconfig")),
        wire_content_type: REQUIRED_WIRE_CONTENT_TYPE.to_owned(),
        focus: r"\[sig-node\].*\[Conformance\]".to_owned(),
        skip: Some(r"\[Slow\]".to_owned()),
        nodes: Some(4),
        extra_args: vec!["--timeout=7200".to_owned()],
        ledger_path: PathBuf::from("conformance/ledger.toml"),
        archive_dir: PathBuf::from("target/conformance-runs"),
        promote: false,
        since: None,
        run_id: None,
        scoped: true,
    };

    let args =
        conformance_ratchet::build_sonobuoy_args(&config, "v1.37.3").expect("build sonobuoy args");
    assert!(args.contains(&"--kubernetes-version=v1.37.3".to_owned()));
    assert!(args.contains(&r"--plugin-env=e2e.E2E_FOCUS=\[sig-node\].*\[Conformance\]".to_owned()));
    assert!(args.contains(&r"--plugin-env=e2e.E2E_SKIP=\[Slow\]".to_owned()));
    assert!(
        args.contains(&"--plugin-env=e2e.E2E_PARALLEL=y".to_owned()),
        "K8s v1.37.3 go-runner requires boolean E2E_PARALLEL=y for --nodes > 1, got: {args:?}"
    );
    assert!(
        !args.iter().any(|a| a == "--plugin-env=e2e.E2E_PARALLEL=4"),
        "numeric E2E_PARALLEL=4 is ignored by K8s v1.37.3 go-runner"
    );
    assert!(args.contains(&"--timeout=7200".to_owned()));
    assert_eq!(
        args.last().map(String::as_str),
        Some(
            "--plugin-env=e2e.E2E_EXTRA_ARGS=--kube-api-content-type=application/vnd.kubernetes.protobuf"
        ),
        "protobuf E2E_EXTRA_ARGS must be emitted LAST in build_sonobuoy_args"
    );

    // --nodes 1 emits E2E_PARALLEL=false.
    let mut nodes_one = config.clone();
    nodes_one.nodes = Some(1);
    let args_one =
        conformance_ratchet::build_sonobuoy_args(&nodes_one, "v1.37.3").expect("nodes=1 args");
    assert!(args_one.contains(&"--plugin-env=e2e.E2E_PARALLEL=false".to_owned()));

    // --nodes None omits E2E_PARALLEL.
    let mut nodes_none = config.clone();
    nodes_none.nodes = None;
    let args_none =
        conformance_ratchet::build_sonobuoy_args(&nodes_none, "v1.37.3").expect("nodes=None args");
    assert!(!args_none.iter().any(|a| a.contains("E2E_PARALLEL")));

    // --nodes 0 is rejected.
    let mut nodes_zero = config;
    nodes_zero.nodes = Some(0);
    assert!(
        conformance_ratchet::build_sonobuoy_args(&nodes_zero, "v1.37.3").is_err(),
        "sonobuoy must reject --nodes 0"
    );
}

#[test]
fn rejects_empty_unrecognized_json_and_missing_state() {
    let tmp = TempDir::new("malformed-reports");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"
"#,
    );

    // Direct parser checks for unrecognized objects and missing/empty State.
    assert!(conformance_ratchet::parse_ginkgo_json("{}").is_err());
    assert!(conformance_ratchet::parse_ginkgo_json("[]").is_err());
    assert!(conformance_ratchet::parse_ginkgo_json("[{}]").is_err());
    assert!(conformance_ratchet::parse_ginkgo_json(r#"{"foo":"bar"}"#).is_err());

    let missing_state = r#"[{
      "SuiteDescription": "Kubernetes e2e suite",
      "SpecReports": [{
        "ContainerHierarchyTexts": ["[sig-apps]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Deployment scaling [Conformance]"
      }]
    }]"#;
    assert!(
        conformance_ratchet::parse_ginkgo_json(missing_state).is_err(),
        "missing State must be rejected"
    );

    let empty_state = r#"[{
      "SuiteDescription": "Kubernetes e2e suite",
      "SpecReports": [{
        "ContainerHierarchyTexts": ["[sig-apps]"],
        "LeafNodeType": "It",
        "LeafNodeText": "Deployment scaling [Conformance]",
        "State": ""
      }]
    }]"#;
    assert!(
        conformance_ratchet::parse_ginkgo_json(empty_state).is_err(),
        "empty State must be rejected"
    );

    // Empty SpecReports and `{}` must both exit non-zero in `verify`.
    let empty_specs_file = tmp.write_file(
        "empty-specs.json",
        r#"[{"SuiteDescription":"Kubernetes e2e suite","SuiteSucceeded":true,"SpecReports":[]}]"#,
    );
    let empty_obj_file = tmp.write_file("empty-obj.json", "{}");
    let missing_state_file = tmp.write_file("missing-state.json", missing_state);

    for path in [&empty_specs_file, &empty_obj_file, &missing_state_file] {
        let out = Command::new(xtask_bin())
            .args(["conformance-ratchet", "verify", "--ledger"])
            .arg(&ledger_path)
            .arg("--report")
            .arg(path)
            .output()
            .expect("run verify on malformed/empty report");
        assert!(
            !out.status.success(),
            "verify must reject `{}`",
            path.display()
        );
    }
}

#[test]
fn duplicate_outcomes_aggregate_deterministically_regardless_of_order() {
    let tmp = TempDir::new("dup-outcomes");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-node] Pods lifecycle [Conformance]"
status = "pass"
track = "07-kubelet-runtime"
owner = "sig-node"
since = "abc1234"
"#,
    );

    let passed_then_skipped = tmp.write_file(
        "passed-then-skipped.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-node]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Pods lifecycle [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    },
    {
      "ContainerHierarchyTexts": ["[sig-node]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Pods lifecycle [Conformance]",
      "State": "skipped",
      "RunTime": 0
    }
  ]
}]"#,
    );

    let skipped_then_passed = tmp.write_file(
        "skipped-then-passed.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-node]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Pods lifecycle [Conformance]",
      "State": "skipped",
      "RunTime": 0
    },
    {
      "ContainerHierarchyTexts": ["[sig-node]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Pods lifecycle [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );

    for path in [&passed_then_skipped, &skipped_then_passed] {
        let out = Command::new(xtask_bin())
            .args(["conformance-ratchet", "verify", "--ledger"])
            .arg(&ledger_path)
            .arg("--report")
            .arg(path)
            .output()
            .expect("verify duplicate outcome report");
        assert!(
            !out.status.success(),
            "duplicate (passed, skipped) in either order must fail ratchet for `{}`",
            path.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("regressed from `pass` to `skipped`"),
            "expected skipped regression for `{}`, got: {stderr}",
            path.display()
        );
    }

    // Verify full severity lattice: Failed > Aborted > Skipped > Pending > Passed.
    assert!(ObservedOutcome::Failed.severity() > ObservedOutcome::Aborted.severity());
    assert!(ObservedOutcome::Aborted.severity() > ObservedOutcome::Skipped.severity());
    assert!(ObservedOutcome::Skipped.severity() > ObservedOutcome::Pending.severity());
    assert!(ObservedOutcome::Pending.severity() > ObservedOutcome::Passed.severity());
}

#[test]
fn sync_parses_sig_bracket_text_file_and_rejects_existing_fail_entries() {
    let tmp = TempDir::new("sync-bracket-text");
    let dry_txt = tmp.write_file(
        "dry-run-list.txt",
        "[sig-node] Pods should start cleanly [Conformance]\n\
[sig-apps] Deployment should scale [Conformance]\n",
    );
    let ledger_path = tmp.path("ledger.toml");

    let out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "sync", "--from-e2e-dry-run"])
        .arg(&dry_txt)
        .arg("--ledger")
        .arg(&ledger_path)
        .output()
        .expect("sync from [sig-...] dry-run text");
    assert!(
        out.status.success(),
        "`[sig-...]` dry-run text must parse cleanly in sync: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let loaded = ledger::load_ledger(&ledger_path).expect("load synced ledger");
    assert_eq!(loaded.tests.len(), 2);

    // Explicit `.json` extension must NOT fall back to DryRunText.
    let fake_json = tmp.write_file(
        "not-json.json",
        "[sig-node] Pods should start cleanly [Conformance]\n",
    );
    assert!(
        conformance_ratchet::parse_report_auto(
            "[sig-node] Pods should start cleanly [Conformance]\n",
            Some(&fake_json)
        )
        .is_err(),
        "explicit .json extension must not fall back to DryRunText"
    );

    // Existing ledger containing a `fail` entry (even one absent from upstream dry-run)
    // must be rejected by sync rather than silently dropped.
    let bad_ledger_path = tmp.write_file(
        "bad-ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-storage] Disappeared failing test [Conformance]"
status = "fail"
track = "09-storage"
owner = "sig-storage"
"#,
    );
    let bad_sync = Command::new(xtask_bin())
        .args(["conformance-ratchet", "sync", "--from-e2e-dry-run"])
        .arg(&dry_txt)
        .arg("--ledger")
        .arg(&bad_ledger_path)
        .output()
        .expect("sync against ledger with fail entry");
    assert!(
        !bad_sync.status.success(),
        "sync must reject existing ledger containing a `fail` entry"
    );
    let stderr = String::from_utf8_lossy(&bad_sync.stderr);
    assert!(
        stderr.contains("status `fail`"),
        "expected validation error mentioning status `fail`, got: {stderr}"
    );
}

#[test]
fn junit_xml_preserves_cdata_entities_without_double_unescaping() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="2" failures="2">
    <testcase name="[It] [sig-node] CDATA test [Conformance]" time="0.100">
      <failure><![CDATA[literal &lt;tag&gt; and &amp; entity]]></failure>
    </testcase>
    <testcase name="[It] [sig-node] Mixed text and CDATA [Conformance]" time="0.100">
      <failure>escaped &lt;a&gt; + <![CDATA[raw &lt;b&gt;]]> + &amp;</failure>
    </testcase>
  </testsuite>
</testsuites>
"#;
    let rep = conformance_ratchet::parse_junit_xml(xml).expect("parse junit xml");
    assert_eq!(rep.tests.len(), 2);
    assert_eq!(
        rep.tests[0].failure_message.as_deref(),
        Some("literal &lt;tag&gt; and &amp; entity"),
        "CDATA content must not be double-unescaped"
    );
    assert_eq!(
        rep.tests[1].failure_message.as_deref(),
        Some("escaped <a> + raw &lt;b&gt; + &"),
        "regular text chunks must unescape while CDATA stays raw"
    );
}

#[test]
fn promote_preserves_sha256_header_and_unions_concurrent_promotions() {
    let tmp = TempDir::new("header-and-merge");
    let custom_sha = "57a065c5e43fb40a7cc8976290dee761b5563921f5b6641fe774814d28ba9b33";
    let ledger_path = tmp.write_file(
        "ledger.toml",
        &format!(
            r#"# RustKube CNCF Conformance Ratchet Ledger (ADR-012 / Track 10 §3)
#
# Upstream test suite source:
#   Kubernetes v1.37.3 kubernetes-test-linux-amd64.tar.gz
#   SHA256: {custom_sha}

schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Test A [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"

[[tests]]
id = "[sig-node] Test B [Conformance]"
status = "pending"
track = "07-kubelet-runtime"
owner = "sig-node"
"#
        ),
    );

    // Promote Test A via CLI `verify --promote` and verify SHA256 header stays intact.
    let report_a = tmp.write_file(
        "report-a.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Test A [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );

    let out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--ledger"])
        .arg(&ledger_path)
        .arg("--report")
        .arg(&report_a)
        .arg("--promote")
        .arg("--since")
        .arg("sha-run-a")
        .output()
        .expect("verify --promote Test A");
    assert!(
        out.status.success(),
        "verify --promote failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let raw_after_a = fs::read_to_string(&ledger_path).expect("read promoted ledger");
    assert!(
        raw_after_a.contains(&format!("#   SHA256: {custom_sha}")),
        "SHA256 provenance header must be preserved after --promote, got:\n{raw_after_a}"
    );

    // Now simulate a concurrent runner that only promoted Test B (while Test A was
    // already promoted on disk): apply_promotions_to_ledger must union both passes
    // without reverting Test A back to pending.
    let merged = conformance_ratchet::apply_promotions_to_ledger(
        &ledger_path,
        &[LedgerPromotion {
            id: "[sig-node] Test B [Conformance]".to_owned(),
            track: "07-kubelet-runtime".to_owned(),
            owner: "sig-node".to_owned(),
            from_status: "pending".to_owned(),
            to_status: "pass".to_owned(),
            since: "sha-run-b".to_owned(),
        }],
    )
    .expect("union concurrent promotion");

    assert_eq!(merged.tests[0].status, TestStatus::Pass);
    assert_eq!(merged.tests[0].since, "sha-run-a");
    assert_eq!(merged.tests[1].status, TestStatus::Pass);
    assert_eq!(merged.tests[1].since, "sha-run-b");

    let raw_after_b = fs::read_to_string(&ledger_path).expect("read merged ledger");
    assert!(raw_after_b.contains(&format!("#   SHA256: {custom_sha}")));
}

#[test]
fn scoped_vs_full_runs_handle_unobserved_pass_tests_and_require_ledger_coverage() {
    let tmp = TempDir::new("scoped-vs-full");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Test A [Conformance]"
status = "pass"
track = "06-controllers"
owner = "sig-apps"
since = "abc1234"

[[tests]]
id = "[sig-node] Test B [Conformance]"
status = "pass"
track = "07-kubelet-runtime"
owner = "sig-node"
since = "abc1234"
"#,
    );

    let partial_report = tmp.write_file(
        "partial.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Test A [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );

    // Default full-suite run must FAIL because Test B (`pass`) is missing.
    let full_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--ledger"])
        .arg(&ledger_path)
        .arg("--report")
        .arg(&partial_report)
        .output()
        .expect("full verify on partial report");
    assert!(!full_out.status.success());

    // Explicit `--scoped` run succeeds because all observed tests passed and >= 1 ledger test ran.
    let scoped_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--scoped", "--ledger"])
        .arg(&ledger_path)
        .arg("--report")
        .arg(&partial_report)
        .output()
        .expect("scoped verify on partial report");
    assert!(
        scoped_out.status.success(),
        "scoped verify should pass when observed pass tests pass: {}",
        String::from_utf8_lossy(&scoped_out.stderr)
    );

    // Even with `--scoped`, a report matching 0 tracked ledger tests must be rejected.
    let unrelated_report = tmp.write_file(
        "unrelated.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-storage]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Untracked test [Slow]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );
    let zero_cov_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--scoped", "--ledger"])
        .arg(&ledger_path)
        .arg("--report")
        .arg(&unrelated_report)
        .output()
        .expect("scoped verify on unrelated report");
    assert!(
        !zero_cov_out.status.success(),
        "scoped verify must reject report with 0 tracked ledger tests"
    );
}

#[test]
fn twenty_concurrent_scoped_promotions_persist_all_updates_via_lockfile() {
    let tmp = TempDir::new("concurrent-20-promote");

    let mut ledger_toml = String::from(
        "schema_version = 1\n\
kubernetes_version = \"v1.37.3\"\n\
wire_content_type = \"application/vnd.kubernetes.protobuf\"\n",
    );
    for idx in 0..20usize {
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(
            ledger_toml,
            "\n[[tests]]\n\
id = \"[sig-node] Concurrent promotion test {idx:02} [Conformance]\"\n\
status = \"pending\"\n\
track = \"07-kubelet-runtime\"\n\
owner = \"sig-node\"\n"
        );
    }
    let ledger_path = tmp.write_file("ledger.toml", &ledger_toml);

    let mut report_paths = Vec::with_capacity(20);
    for idx in 0..20usize {
        let report_json = format!(
            r#"[{{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {{
      "ContainerHierarchyTexts": ["[sig-node]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Concurrent promotion test {idx:02} [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }}
  ]
}}]"#
        );
        report_paths.push(tmp.write_file(&format!("report-{idx:02}.json"), &report_json));
    }

    // Spawn all 20 `--scoped --promote` child processes concurrently.
    let mut children = Vec::with_capacity(20);
    for (idx, report_path) in report_paths.iter().enumerate() {
        let child = Command::new(xtask_bin())
            .args([
                "conformance-ratchet",
                "verify",
                "--scoped",
                "--promote",
                "--ledger",
            ])
            .arg(&ledger_path)
            .arg("--report")
            .arg(report_path)
            .arg("--since")
            .arg(format!("sha-{idx:02}"))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn concurrent promote child");
        children.push((idx, child));
    }

    for (idx, child) in children {
        let out = child
            .wait_with_output()
            .expect("wait on concurrent promote child");
        assert!(
            out.status.success(),
            "concurrent child {idx:02} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let final_ledger = ledger::load_ledger(&ledger_path).expect("load final concurrent ledger");
    assert_eq!(final_ledger.tests.len(), 20);
    for (idx, entry) in final_ledger.tests.iter().enumerate() {
        assert_eq!(
            entry.status,
            TestStatus::Pass,
            "promotion for test {idx:02} (`{}`) was lost under concurrency",
            entry.id
        );
        assert_eq!(entry.since, format!("sha-{idx:02}"));
    }

    let lock_path = conformance_ratchet::ledger_lock_path(&ledger_path);
    assert!(
        !lock_path.exists(),
        "sibling lockfile `{}` must be cleaned up after promotions complete",
        lock_path.display()
    );
}

#[cfg(unix)]
#[test]
fn sonobuoy_and_e2e_reject_help_and_all_overriding_extra_args_before_spawning() {
    let tmp = TempDir::new("harden-extra-args");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pending"
track = "06-controllers"
owner = "sig-apps"
"#,
    );

    let marker = tmp.path("runner-spawned.marker");
    let mock_bin = tmp.write_executable(
        "mock-bin",
        &format!(
            "#!/usr/bin/env bash\ntouch \"{}\"\nexit 0\n",
            marker.display()
        ),
    );
    let archive_root = tmp.path("archives");

    // Both e2e.test and sonobuoy must reject help tokens before spawning.
    for help_arg in ["-h", "--help", "-help", "help"] {
        let out_e2e = Command::new(xtask_bin())
            .args(["conformance-ratchet", "run", "--e2e-bin"])
            .arg(&mock_bin)
            .arg("--ledger")
            .arg(&ledger_path)
            .arg("--archive-dir")
            .arg(&archive_root)
            .arg(format!("--extra-arg={help_arg}"))
            .output()
            .expect("invoke e2e with help extra-arg");
        assert!(
            !out_e2e.status.success(),
            "e2e.test must reject `{help_arg}`"
        );
        assert!(!marker.exists(), "e2e.test must not spawn on `{help_arg}`");
    }

    // Sonobuoy must reject help and all overriding flags/short aliases before spawning.
    let forbidden_sonobuoy_args: &[&str] = &[
        "-h",
        "--help",
        "-help",
        "help",
        "--namespace=custom",
        "-namespace=custom",
        "-n=custom",
        "-ncustom",
        "--mode=quick",
        "-m=quick",
        "-mquick",
        "--kubernetes-version=v1.36.0",
        "--kube-conformance-image=example.com/fake:v1",
        "--kube-conformance-image-version=v1.36.0",
        "--e2e-focus=foo",
        "--e2e-skip=bar",
        "--e2e-parallel=y",
        "--plugin=e2e",
        "-p=e2e",
        "--plugin-env=e2e.E2E_FOCUS=foo",
        "--config=/tmp/cfg.json",
        "--dry-run",
        "--wait=0",
        "--kubeconfig=/tmp/kubeconfig",
        "--context=other",
        "--dns-namespace=other",
        "--dns-pod-labels=app=fake",
        "E2E_FOCUS=foo",
        "E2E_SKIP=bar",
        "E2E_PARALLEL=false",
        "E2E_DRYRUN=true",
    ];

    for bad_arg in forbidden_sonobuoy_args {
        let out = Command::new(xtask_bin())
            .args([
                "conformance-ratchet",
                "run",
                "--runner",
                "sonobuoy",
                "--sonobuoy-bin",
            ])
            .arg(&mock_bin)
            .arg("--ledger")
            .arg(&ledger_path)
            .arg("--archive-dir")
            .arg(&archive_root)
            .arg(format!("--extra-arg={bad_arg}"))
            .output()
            .expect("invoke sonobuoy with forbidden extra-arg");
        assert!(
            !out.status.success(),
            "sonobuoy must reject `{bad_arg}` before spawning"
        );
        assert!(
            !marker.exists(),
            "sonobuoy must never spawn for `{bad_arg}`"
        );
        assert!(
            !archive_root.exists(),
            "rejected sonobuoy arg `{bad_arg}` must not leave archive dir"
        );
    }
}

#[test]
fn junit_xml_rejects_truncated_and_unbalanced_elements() {
    // Completed pass followed by an unclosed `<testcase>...<failure>` truncated at EOF.
    let truncated_failure = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="2" failures="1">
    <testcase name="[It] [sig-node] Passing test [Conformance]" time="0.200" />
    <testcase name="[It] [sig-apps] Failing test [Conformance]" time="0.500">
      <failure message="boom">truncated mid-element"#;

    let err = conformance_ratchet::parse_junit_xml(truncated_failure)
        .expect_err("truncated JUnit XML with unclosed <testcase><failure> must error");
    assert!(
        err.contains("unclosed") || err.contains("truncated"),
        "expected truncation error, got: {err}"
    );

    // Other unbalanced/truncated XML forms must all error.
    let bad_xml_cases = [
        // Unclosed <testsuites>
        r#"<testsuites><testsuite name="s"><testcase name="[sig-node] A [Conformance]" /></testsuite>"#,
        // Unclosed <testsuite>
        r#"<testsuite name="s"><testcase name="[sig-node] A [Conformance]" />"#,
        // Mismatched </testcase> closing <failure>
        r#"<testsuite name="s"><testcase name="[sig-node] A [Conformance]"><failure>boom</testcase></testsuite>"#,
        // Unclosed <skipped>
        r#"<testsuite name="s"><testcase name="[sig-node] A [Conformance]"><skipped>reason"#,
        // Unexpected closing tag
        r#"<testsuite name="s"><testcase name="[sig-node] A [Conformance]" /></testcase></testsuite>"#,
    ];
    for xml in bad_xml_cases {
        assert!(
            conformance_ratchet::parse_junit_xml(xml).is_err(),
            "expected error for malformed JUnit XML: {xml}"
        );
    }

    // CLI verify must reject truncated JUnit XML and not promote the preceding passing test.
    let tmp = TempDir::new("truncated-junit");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Failing test [Conformance]"
status = "pass"
track = "06-controllers"
owner = "sig-apps"
since = "abc1234"

[[tests]]
id = "[sig-node] Passing test [Conformance]"
status = "pending"
track = "07-kubelet-runtime"
owner = "sig-node"
"#,
    );
    let truncated_path = tmp.write_file("truncated.xml", truncated_failure);
    let out = Command::new(xtask_bin())
        .args([
            "conformance-ratchet",
            "verify",
            "--scoped",
            "--promote",
            "--ledger",
        ])
        .arg(&ledger_path)
        .arg("--junit-xml")
        .arg(&truncated_path)
        .output()
        .expect("run verify on truncated junit xml");
    assert!(
        !out.status.success(),
        "truncated JUnit XML must fail verify"
    );
    let after = ledger::load_ledger(&ledger_path).expect("reload ledger");
    assert_eq!(
        after.tests[1].status,
        TestStatus::Pending,
        "truncated JUnit XML must never promote"
    );
}

#[test]
fn verify_rejects_conflicting_report_flags_and_merges_json_with_junit_worst_severity() {
    let tmp = TempDir::new("multi-report-verify");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pass"
track = "06-controllers"
owner = "sig-apps"
since = "abc1234"

[[tests]]
id = "[sig-node] Pods lifecycle [Conformance]"
status = "pending"
track = "07-kubelet-runtime"
owner = "sig-node"
"#,
    );

    let passing_json = tmp.write_file(
        "pass.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Deployment scaling [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    },
    {
      "ContainerHierarchyTexts": ["[sig-node]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Pods lifecycle [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );

    let failing_junit = tmp.write_file(
        "fail.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="2" failures="1">
    <testcase name="[It] [sig-apps] Deployment scaling [Conformance]" time="0.500">
      <failure message="junit failure overrides json pass">failed in junit</failure>
    </testcase>
    <testcase name="[It] [sig-node] Pods lifecycle [Conformance]" time="0.500" />
  </testsuite>
</testsuites>
"#,
    );

    // 1. Combining `--report` with `--ginkgo-json` or `--junit-xml` must return a clear CLI error.
    for extra_flag in [
        ("--ginkgo-json", &passing_json),
        ("--junit-xml", &failing_junit),
    ] {
        let out = Command::new(xtask_bin())
            .args(["conformance-ratchet", "verify", "--ledger"])
            .arg(&ledger_path)
            .arg("--report")
            .arg(&passing_json)
            .arg(extra_flag.0)
            .arg(extra_flag.1)
            .output()
            .expect("verify conflicting flags");
        assert!(
            !out.status.success(),
            "combining --report with {} must fail",
            extra_flag.0
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--report") && stderr.contains("cannot be combined"),
            "expected clear conflict error, got: {stderr}"
        );
    }

    // 2. Passing JSON paired with failing JUnit MUST fail via worst-severity merge and NOT promote.
    let mixed_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--promote", "--ledger"])
        .arg(&ledger_path)
        .arg("--ginkgo-json")
        .arg(&passing_json)
        .arg("--junit-xml")
        .arg(&failing_junit)
        .output()
        .expect("verify passing json + failing junit");
    assert!(
        !mixed_out.status.success(),
        "passing JSON paired with failing JUnit must ALWAYS fail"
    );
    let mixed_stderr = String::from_utf8_lossy(&mixed_out.stderr);
    assert!(
        mixed_stderr.contains("regressed from `pass` to `failed`"),
        "expected regression from failing JUnit, got: {mixed_stderr}"
    );
    let after_fail = ledger::load_ledger(&ledger_path).expect("reload ledger");
    assert_eq!(after_fail.tests[1].status, TestStatus::Pending);

    // 3. Passing JSON paired with DryRun=true JUnit MUST be rejected as dry-run.
    let dry_junit = tmp.write_file(
        "dry.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="2" failures="0">
    <properties>
      <property name="DryRun" value="true" />
    </properties>
    <testcase name="[It] [sig-apps] Deployment scaling [Conformance]" time="0.000" />
    <testcase name="[It] [sig-node] Pods lifecycle [Conformance]" time="0.000" />
  </testsuite>
</testsuites>
"#,
    );
    let dry_mixed = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--promote", "--ledger"])
        .arg(&ledger_path)
        .arg("--ginkgo-json")
        .arg(&passing_json)
        .arg("--junit-xml")
        .arg(&dry_junit)
        .output()
        .expect("verify passing json + dry-run junit");
    assert!(
        !dry_mixed.status.success(),
        "passing JSON paired with dry-run JUnit must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&dry_mixed.stderr).contains("dry-run"),
        "expected dry-run rejection error"
    );

    // 4. Complementary passing JSON (test A) + passing JUnit (test B) merge cleanly and promote.
    let json_a = tmp.write_file(
        "only-a.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Deployment scaling [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );
    let junit_b = tmp.write_file(
        "only-b.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="1" failures="0">
    <testcase name="[It] [sig-node] Pods lifecycle [Conformance]" time="0.500" />
  </testsuite>
</testsuites>
"#,
    );
    let ok_merged = Command::new(xtask_bin())
        .args(["conformance-ratchet", "verify", "--promote", "--ledger"])
        .arg(&ledger_path)
        .arg("--ginkgo-json")
        .arg(&json_a)
        .arg("--junit-xml")
        .arg(&junit_b)
        .output()
        .expect("verify merged passing reports");
    assert!(
        ok_merged.status.success(),
        "merged passing JSON + JUnit should pass and promote: {}",
        String::from_utf8_lossy(&ok_merged.stderr)
    );
    let after_ok = ledger::load_ledger(&ledger_path).expect("reload promoted ledger");
    assert_eq!(after_ok.tests[1].status, TestStatus::Pass);
}

#[test]
fn extensionless_malformed_json_array_fails_sync_instead_of_corrupting_ledger() {
    let tmp = TempDir::new("malformed-extensionless-json");
    let malformed_payload =
        r#"[{"SpecReports":[{"FullText":"[sig-apps] Deployment scaling [Conformance]"}]}]"#;
    let extensionless_path = tmp.write_file("malformed_report", malformed_payload);
    let ledger_path = tmp.path("ledger.toml");

    // Direct auto-parser must fail with a JSON error and NEVER fall back to DryRunText.
    let err = conformance_ratchet::parse_report_auto(malformed_payload, Some(&extensionless_path))
        .expect_err("malformed JSON array must not fall back to DryRunText");
    assert!(
        err.contains("State") || err.contains("JSON"),
        "expected JSON parser error, got: {err}"
    );
    for other_json in [
        "[]",
        "  [\n  {\"SpecReports\": [{\"FullText\": \"[sig-apps] Foo [Conformance]\"}]}\n]",
        "[\"[sig-apps] Foo [Conformance]\"]",
    ] {
        assert!(
            conformance_ratchet::parse_report_auto(other_json, None).is_err(),
            "JSON syntax `{other_json}` must never fall back to DryRunText"
        );
    }

    // CLI `sync` must fail and leave no corrupted ledger behind.
    let sync_out = Command::new(xtask_bin())
        .args(["conformance-ratchet", "sync", "--from-e2e-dry-run"])
        .arg(&extensionless_path)
        .arg("--ledger")
        .arg(&ledger_path)
        .output()
        .expect("run sync on extensionless malformed json");
    assert!(
        !sync_out.status.success(),
        "sync must fail on extensionless malformed JSON array instead of corrupting ledger"
    );
    assert!(
        !ledger_path.exists(),
        "failed sync must not write a corrupted ledger"
    );
}

#[test]
fn empty_baseline_ledger_is_rejected_in_both_full_and_scoped_modes() {
    let tmp = TempDir::new("empty-ledger");
    let empty_ledger_path = tmp.write_file(
        "empty-ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

tests = []
"#,
    );
    let passing_json = tmp.write_file(
        "pass.json",
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Deployment scaling [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    );
    let archive_root = tmp.path("archives");

    for scoped_args in [vec![], vec!["--scoped"]] {
        let mut cmd = Command::new(xtask_bin());
        cmd.args(["conformance-ratchet", "verify", "--ledger"])
            .arg(&empty_ledger_path)
            .arg("--report")
            .arg(&passing_json)
            .arg("--archive-dir")
            .arg(&archive_root)
            .args(&scoped_args);
        let out = cmd.output().expect("verify against empty ledger");
        assert!(
            !out.status.success(),
            "empty baseline ledger must be rejected (scoped_args={scoped_args:?})"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("baseline ledger has 0 conformance tests"),
            "expected empty baseline ledger error for {scoped_args:?}, got: {stderr}"
        );
    }

    assert!(
        !archive_root.exists(),
        "rejected empty-ledger verify calls must not create stray archive dirs"
    );
}

#[test]
fn verify_archive_write_failure_cleans_up_partial_run_directory() {
    let tmp = TempDir::new("archive-cleanup");
    let ledger_path = tmp.write_file(
        "ledger.toml",
        r#"schema_version = 1
kubernetes_version = "v1.37.3"
wire_content_type = "application/vnd.kubernetes.protobuf"

[[tests]]
id = "[sig-apps] Deployment scaling [Conformance]"
status = "pass"
track = "06-controllers"
owner = "sig-apps"
since = "abc1234"
"#,
    );
    let baseline = ledger::load_ledger(&ledger_path).expect("load ledger");
    let report = conformance_ratchet::parse_ginkgo_json(
        r#"[{
  "SuiteDescription": "Kubernetes e2e suite",
  "SuiteSucceeded": true,
  "SpecReports": [
    {
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Deployment scaling [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }
  ]
}]"#,
    )
    .expect("parse report");
    let eval = conformance_ratchet::evaluate_report(
        &baseline,
        &report,
        &conformance_ratchet::EvaluationContext {
            promote: false,
            since_stamp: "abc1234",
            run_id: "partial-fail-test",
            timestamp_utc: "2026-12-03T00:00:00Z",
            git_sha: "abc1234",
            runner_label: "verify",
            runner_exit_code: None,
            scoped: false,
        },
    )
    .expect("evaluate report");

    // 1. Direct guard test: cause write_archived_run to fail AFTER writing read-only
    //    report.json and junit.xml (by placing a colliding directory at summary.json).
    let archive_root = tmp.path("guard-archives");
    let (_run_id, run_dir) =
        conformance_ratchet::create_unique_run_dir(&archive_root, "partial-fail-test")
            .expect("create run dir");
    fs::create_dir(run_dir.join("summary.json")).expect("create colliding dir");

    {
        let _guard = conformance_ratchet::ArchiveDirGuard::new(run_dir.clone());
        let err = conformance_ratchet::write_archived_run(&run_dir, &report, None, None, &eval)
            .expect_err("write_archived_run must fail when summary.json is a directory");
        assert!(err.contains("summary.json"), "unexpected error: {err}");
        // report.json was written before the failure; guard will clean up on drop.
        assert!(run_dir.join("report.json").exists());
    }

    assert!(
        !run_dir.exists(),
        "ArchiveDirGuard must remove partially written run directory `{}` on failure",
        run_dir.display()
    );

    // 2. End-to-end CLI verify test under RLIMIT_FSIZE (`ulimit -f 1` with SIGXFSZ ignored)
    //    so `create_unique_run_dir` succeeds and `write_archived_run` fails mid-write with EFBIG.
    #[cfg(unix)]
    {
        let cli_archive_root = tmp.path("cli-fsize-archives");
        let padding = "x".repeat(4096);
        let big_report = tmp.write_file(
            "big-report.json",
            &format!(
                r#"[{{
  "SuiteDescription": "Kubernetes e2e suite {padding}",
  "SuiteSucceeded": true,
  "SpecReports": [
    {{
      "ContainerHierarchyTexts": ["[sig-apps]"],
      "LeafNodeType": "It",
      "LeafNodeText": "Deployment scaling [Conformance]",
      "State": "passed",
      "RunTime": 1000000
    }}
  ]
}}]"#
            ),
        );

        let out = Command::new("bash")
            .args([
                "-c",
                r#"trap '' XFSZ; ulimit -f 1; exec "$@""#,
                "bash",
                xtask_bin(),
                "conformance-ratchet",
                "verify",
                "--ledger",
            ])
            .arg(&ledger_path)
            .arg("--report")
            .arg(&big_report)
            .arg("--archive-dir")
            .arg(&cli_archive_root)
            .arg("--run-id")
            .arg("fsize-fail-run")
            .output()
            .expect("run verify under ulimit -f 1");

        assert!(
            !out.status.success(),
            "verify must fail when archive write exceeds file size limit"
        );
        let leftover: Vec<PathBuf> = if cli_archive_root.exists() {
            fs::read_dir(&cli_archive_root)
                .expect("read cli archive root")
                .flatten()
                .map(|e| e.path())
                .collect()
        } else {
            Vec::new()
        };
        assert!(
            leftover.is_empty(),
            "verify must clean up partial archive run dir on write failure; found leftover: {leftover:?}"
        );
    }
}

#[test]
fn ci_workflow_forwards_conformance_scoped_alongside_report() {
    let ci_yml = fs::read_to_string(repo_root().join(".github/workflows/ci.yml"))
        .expect("read .github/workflows/ci.yml");
    assert!(
        ci_yml.contains("CI_CONFORMANCE_REPORT:"),
        "ci.yml must expose CI_CONFORMANCE_REPORT"
    );
    assert!(
        ci_yml.contains("CI_CONFORMANCE_SCOPED:"),
        "ci.yml must expose and forward CI_CONFORMANCE_SCOPED"
    );
    assert!(
        ci_yml.contains("conformance_scoped:"),
        "ci.yml workflow_dispatch must expose conformance_scoped input"
    );
}
