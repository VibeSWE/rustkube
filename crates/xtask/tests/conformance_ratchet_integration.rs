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

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use xtask::conformance_ratchet::{LedgerDiff, RunSummary};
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
        let _ = fs::remove_dir_all(&root);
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
