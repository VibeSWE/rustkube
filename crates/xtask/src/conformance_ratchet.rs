//! CNCF Conformance Ratchet automation (`cargo xtask conformance-ratchet`).
//!
//! Implements Track 10 §3 and ADR-012:
//! * Populating and synchronizing `conformance/ledger.toml` from unmodified
//!   upstream Kubernetes `e2e.test --ginkgo.dry-run` (or Ginkgo JSON / JUnit
//!   XML reports) with deterministic ordering and owning track/SIG metadata.
//! * Running unmodified upstream `e2e.test` or `sonobuoy` while strictly
//!   enforcing native Kubernetes Protobuf
//!   (`--kube-api-content-type=application/vnd.kubernetes.protobuf`) — forcing
//!   JSON is rejected before execution.
//! * Applying the monotonic pass-only conformance ratchet against
//!   `conformance/ledger.toml`, failing non-zero on any `pass -> fail`,
//!   `pass -> pending/skipped`, or `pass -> missing` regression, and promoting
//!   newly passing tests when `--promote` is requested.
//! * Writing immutable archived run artifacts (`report.json`, `junit.xml`,
//!   `summary.json`, `ledger-diff.json`) into a timestamped/SHA-named
//!   directory under `--archive-dir`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::ledger::{
    self, ConformanceLedger, EXPECTED_SCHEMA_VERSION, REQUIRED_WIRE_CONTENT_TYPE, TestEntry,
    TestStatus,
};

static DRY_RUN_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default pinned upstream Kubernetes version tracked in `conformance/ledger.toml`.
pub const DEFAULT_KUBERNETES_VERSION: &str = "v1.38.0";

/// Default Ginkgo focus regex matching all upstream CNCF Conformance tests.
pub const DEFAULT_CONFORMANCE_FOCUS: &str = r"\[Conformance\]";

/// Default root directory for archived conformance run artifacts.
pub const DEFAULT_ARCHIVE_DIR: &str = "target/conformance-runs";

/// Pinned upstream download URL for Kubernetes `v1.38.0` `kubernetes-test-linux-amd64.tar.gz`.
pub const PINNED_KUBERNETES_TEST_TARBALL_URL: &str =
    "https://dl.k8s.io/v1.38.0/kubernetes-test-linux-amd64.tar.gz";

/// Pinned SHA-256 digest of upstream Kubernetes `v1.38.0` `kubernetes-test-linux-amd64.tar.gz`.
pub const PINNED_KUBERNETES_TEST_TARBALL_SHA256: &str =
    "89e7fd9a555575ac5a2ba9a093474fbb094ba2692d41ecffbe179ab067487b29";

/// Format of an ingested conformance test report.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportFormat {
    /// Ginkgo v2 JSON report (`--ginkgo.json-report`).
    GinkgoJson,
    /// JUnit XML report (`--ginkgo.junit-report` or Sonobuoy `junit_01.xml`).
    JunitXml,
    /// Plaintext stdout captured from `e2e.test --ginkgo.dry-run`.
    DryRunText,
}

/// Execution outcome of a single observed conformance test spec.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObservedOutcome {
    /// Test passed.
    Passed,
    /// Test failed, panicked, timed out, or errored.
    Failed,
    /// Test was aborted or interrupted before completion.
    Aborted,
    /// Test was skipped at runtime.
    Skipped,
    /// Test was marked pending (not executed).
    Pending,
}

impl ObservedOutcome {
    /// Returns the canonical lowercase label for diagnostics and JSON artifacts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
            Self::Skipped => "skipped",
            Self::Pending => "pending",
        }
    }

    /// Returns the deterministic severity rank used to aggregate duplicate
    /// outcomes independently of encounter order (`Failed` > `Aborted` >
    /// `Skipped` > `Pending` > `Passed`).
    pub fn severity(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Pending => 1,
            Self::Skipped => 2,
            Self::Aborted => 3,
            Self::Failed => 4,
        }
    }
}

/// Single test spec parsed from a Ginkgo JSON, JUnit XML, or dry-run report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObservedTest {
    /// Full canonical Ginkgo test name.
    pub id: String,
    /// Observed execution outcome.
    pub outcome: ObservedOutcome,
    /// Observed runtime in milliseconds (`0` when not reported).
    pub duration_ms: u64,
    /// Optional failure/error message captured from the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_message: Option<String>,
}

/// Parsed conformance report independent of source wire format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedReport {
    /// Source report format.
    pub format: ReportFormat,
    /// Suite description/name reported by Ginkgo or JUnit.
    pub suite_name: String,
    /// Whether the report was produced by a Ginkgo dry-run (accepted only by `sync`).
    pub dry_run: bool,
    /// Observed test specs in encounter order.
    pub tests: Vec<ObservedTest>,
}

/// Runner backend used by `cargo xtask conformance-ratchet run`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConformanceRunner {
    /// Direct invocation of unmodified upstream `e2e.test`.
    E2e,
    /// Invocation via unmodified upstream `sonobuoy`.
    Sonobuoy,
}

impl ConformanceRunner {
    /// Parses a CLI `--runner` value (`e2e` or `sonobuoy`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "e2e" | "e2e.test" => Ok(Self::E2e),
            "sonobuoy" => Ok(Self::Sonobuoy),
            other => Err(format!(
                "unsupported runner `{other}` (expected `e2e` or `sonobuoy`)"
            )),
        }
    }

    /// Returns the canonical lowercase runner name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::E2e => "e2e",
            Self::Sonobuoy => "sonobuoy",
        }
    }
}

/// A single conformance ratchet regression detected during report evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RatchetRegression {
    /// Upstream conformance test ID.
    pub id: String,
    /// Status recorded in the baseline ledger (always `"pass"` for ratchet regressions).
    pub baseline_status: String,
    /// Observed outcome in the candidate run (`"failed"`, `"skipped"`, `"pending"`, or `"missing"`).
    pub observed_status: String,
    /// Human-readable reason / failure excerpt.
    pub reason: String,
}

/// A single test newly promoted (or eligible for promotion) from `pending` to `pass`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LedgerPromotion {
    /// Upstream conformance test ID.
    pub id: String,
    /// Owning architecture track.
    pub track: String,
    /// Owning Kubernetes SIG.
    pub owner: String,
    /// Previous ledger status (`"pending"`).
    pub from_status: String,
    /// New status (`"pass"`).
    pub to_status: String,
    /// Commit SHA or ISO date attached to `since`.
    pub since: String,
}

/// Structured summary archived as `summary.json` for every conformance run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    /// Schema version of the summary/ledger format.
    pub schema_version: u32,
    /// Unique identifier of this archived run directory.
    pub run_id: String,
    /// UTC ISO-8601 timestamp when the evaluation completed.
    pub timestamp_utc: String,
    /// Git commit short SHA (or `"nogit"`).
    pub git_sha: String,
    /// Target Kubernetes version from `conformance/ledger.toml`.
    pub kubernetes_version: String,
    /// Wire content type enforced for the run (`application/vnd.kubernetes.protobuf`).
    pub wire_content_type: String,
    /// Runner or ingest mode (`"e2e"`, `"sonobuoy"`, or `"verify"`).
    pub runner: String,
    /// Process exit code of the runner when executed (`None` for `verify`/`apply-report`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_exit_code: Option<i32>,
    /// Total conformance tests tracked in the ledger.
    pub ledger_total: usize,
    /// Number of `pass` entries before this run.
    pub ledger_passed_before: usize,
    /// Number of `pass` entries after this run (equals before unless `--promote` was applied).
    pub ledger_passed_after: usize,
    /// Number of `pending` entries after this run.
    pub ledger_pending_after: usize,
    /// Total test specs observed in the report.
    pub observed_total: usize,
    /// Number of tracked ledger tests observed in the report.
    #[serde(default)]
    pub observed_ledger_total: usize,
    /// Whether evaluation ran in explicit `--scoped` partial-focus mode.
    #[serde(default)]
    pub scoped: bool,
    /// Observed passed test count.
    pub observed_passed: usize,
    /// Observed failed test count.
    pub observed_failed: usize,
    /// Observed skipped/pending test count.
    pub observed_skipped: usize,
    /// Number of `pending` ledger tests that passed in this run.
    pub newly_passed_count: usize,
    /// Whether `--promote` was enabled and applied.
    pub promoted: bool,
    /// Number of ratchet regressions detected (`0` required for merge).
    pub regression_count: usize,
    /// `true` iff zero regressions occurred and ledger validation succeeded.
    pub ratchet_ok: bool,
    /// Detailed regression list (empty when `ratchet_ok == true`).
    pub regressions: Vec<RatchetRegression>,
    /// Test IDs newly passing in this run.
    pub newly_passed: Vec<String>,
}

/// Structured ledger diff archived as `ledger-diff.json` for every conformance run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LedgerDiff {
    /// Unique identifier of this archived run.
    pub run_id: String,
    /// Whether `--promote` mutated the ledger.
    pub applied_promotions: bool,
    /// Tests that remained `pass`.
    pub unchanged_pass: usize,
    /// Tests that remained `pending`.
    pub unchanged_pending: usize,
    /// Pending tests observed passing (promoted when `applied_promotions == true`).
    pub promotions: Vec<LedgerPromotion>,
    /// Ratchet regressions (`pass` -> `failed`/`skipped`/`pending`/`missing`).
    pub regressions: Vec<RatchetRegression>,
    /// Test IDs present in the report but not tracked in `conformance/ledger.toml`.
    pub untracked_in_report: Vec<String>,
}

/// Complete result of evaluating a conformance report against a baseline ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RatchetEvaluation {
    /// Candidate ledger (with newly passing tests promoted if `promote == true` and zero regressions).
    pub updated_ledger: ConformanceLedger,
    /// Summary metadata for `summary.json`.
    pub summary: RunSummary,
    /// Structured diff for `ledger-diff.json`.
    pub diff: LedgerDiff,
}

impl RatchetEvaluation {
    /// Returns `true` when zero ratchet regressions occurred.
    pub fn is_ok(&self) -> bool {
        self.summary.ratchet_ok
    }
}

/// Summary returned by [`sync_ledger`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncResult {
    /// Updated deterministically-ordered ledger.
    pub ledger: ConformanceLedger,
    /// Count of newly added `pending` conformance tests.
    pub added: usize,
    /// Count of previously `pending` tests no longer in the upstream list.
    pub removed_pending: usize,
    /// Count of existing `pass` tests preserved intact.
    pub preserved_pass: usize,
    /// Count of existing `pending` tests preserved intact.
    pub preserved_pending: usize,
}

/// Paths of the 4 immutable artifact files created inside an archived run directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchivedRun {
    /// Run directory path (`<archive-dir>/<run-id>`).
    pub run_dir: PathBuf,
    /// Archived Ginkgo JSON report path (`report.json`).
    pub report_json: PathBuf,
    /// Archived JUnit XML report path (`junit.xml`).
    pub junit_xml: PathBuf,
    /// Archived run summary path (`summary.json`).
    pub summary_json: PathBuf,
    /// Archived ledger diff path (`ledger-diff.json`).
    pub ledger_diff_json: PathBuf,
}

/// Configuration for invoking unmodified upstream `e2e.test` or `sonobuoy`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunConfig {
    /// Runner backend (`e2e` or `sonobuoy`).
    pub runner: ConformanceRunner,
    /// Path or executable name for `e2e.test`.
    pub e2e_bin: PathBuf,
    /// Path or executable name for `sonobuoy`.
    pub sonobuoy_bin: PathBuf,
    /// Optional kubeconfig path passed to the runner.
    pub kubeconfig: Option<PathBuf>,
    /// Wire content type — MUST equal [`REQUIRED_WIRE_CONTENT_TYPE`].
    pub wire_content_type: String,
    /// Ginkgo focus regex (defaults to `\[Conformance\]`).
    pub focus: String,
    /// Optional Ginkgo skip regex.
    pub skip: Option<String>,
    /// Optional Ginkgo parallel node count.
    pub nodes: Option<u32>,
    /// Extra runner arguments (audited to forbid overriding wire content type to JSON).
    pub extra_args: Vec<String>,
    /// Path to `conformance/ledger.toml`.
    pub ledger_path: PathBuf,
    /// Directory where timestamped/SHA-named run archives are written.
    pub archive_dir: PathBuf,
    /// Whether to promote newly passing `pending` tests to `pass` when zero regressions occur.
    pub promote: bool,
    /// Optional `since` metadata stamp for promotions.
    pub since: Option<String>,
    /// Optional explicit run ID for the archive directory name.
    pub run_id: Option<String>,
    /// Whether to evaluate in explicit `--scoped` partial-focus mode.
    pub scoped: bool,
}

/// Validates that `content_type` strictly matches native Kubernetes Protobuf
/// (`application/vnd.kubernetes.protobuf`).
pub fn validate_wire_content_type(content_type: &str) -> Result<(), String> {
    if content_type != REQUIRED_WIRE_CONTENT_TYPE {
        return Err(format!(
            "refusing to run conformance with wire content type `{content_type}`: \
             Track 10 §3 / ADR-012 strictly require `{REQUIRED_WIRE_CONTENT_TYPE}` (forcing JSON is prohibited)"
        ));
    }
    Ok(())
}

/// Default maximum duration to wait when acquiring an exclusive sibling
/// `<ledger>.lock` lockfile during concurrent ledger promotions.
const DEFAULT_LEDGER_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Audits user-supplied extra runner arguments for the selected `runner` to
/// block help invocations, dry-run promotion, report-path hijacking, mode /
/// image / version / focus / namespace overrides, and wire content-type
/// bypasses.
pub fn audit_extra_args(runner: ConformanceRunner, extra_args: &[String]) -> Result<(), String> {
    for arg in extra_args {
        let arg_lower = arg.to_ascii_lowercase();
        let trimmed = arg.trim_start_matches('-');
        let flag_name = trimmed.split_once('=').map_or(trimmed, |(k, _)| k);
        let flag_lower = flag_name.to_ascii_lowercase();

        if arg_lower == "help"
            || (arg.starts_with('-') && matches!(flag_lower.as_str(), "h" | "help"))
        {
            return Err(format!(
                "refusing extra runner argument `{arg}`: help flags/subcommands are prohibited \
                 in `run` (a help invocation exits 0 without running conformance tests)"
            ));
        }

        if arg_lower.contains("kube-api-content-type") {
            return Err(format!(
                "refusing extra runner argument `{arg}`: `--kube-api-content-type` is managed by \
                 conformance-ratchet and cannot be overridden via `--extra-arg` (Track 10 §3 / ADR-012)"
            ));
        }

        if arg_lower.contains("ginkgo.dry-run") || arg_lower.contains("ginkgo.dryrun") {
            return Err(format!(
                "refusing extra runner argument `{arg}`: `--ginkgo.dry-run` is prohibited in `run` \
                 (dry-run output cannot satisfy or promote the conformance ratchet)"
            ));
        }

        match runner {
            ConformanceRunner::E2e => {
                if arg.starts_with('-') {
                    match flag_lower.as_str() {
                        "ginkgo.json-report" | "ginkgo.jsonreport" => {
                            return Err(format!(
                                "refusing extra runner argument `{arg}`: `--ginkgo.json-report` is \
                                 reserved and managed by conformance-ratchet"
                            ));
                        }
                        "ginkgo.junit-report" | "ginkgo.junitreport" => {
                            return Err(format!(
                                "refusing extra runner argument `{arg}`: `--ginkgo.junit-report` is \
                                 reserved and managed by conformance-ratchet"
                            ));
                        }
                        "ginkgo.nodes" => {
                            return Err(format!(
                                "refusing extra runner argument `{arg}`: direct `e2e.test` does not \
                                 support `--ginkgo.nodes` (use `--runner sonobuoy --nodes <N>` instead)"
                            ));
                        }
                        _ => {}
                    }
                }
            }
            ConformanceRunner::Sonobuoy => {
                if arg.starts_with('-') {
                    let is_single_dash_short = arg.starts_with('-') && !arg.starts_with("--");
                    let single_dash_forbidden_short = is_single_dash_short
                        && matches!(flag_lower.chars().next(), Some('h' | 'm' | 'n' | 'p'));
                    if single_dash_forbidden_short
                        || matches!(
                            flag_lower.as_str(),
                            "mode"
                                | "m"
                                | "namespace"
                                | "n"
                                | "kubernetes-version"
                                | "kube-conformance-image"
                                | "kube-conformance-image-version"
                                | "e2e-focus"
                                | "e2e-skip"
                                | "e2e-parallel"
                                | "plugin"
                                | "p"
                                | "plugin-env"
                                | "config"
                                | "dry-run"
                                | "dryrun"
                                | "wait"
                                | "kubeconfig"
                                | "context"
                                | "dns-namespace"
                                | "dns-pod-labels"
                        )
                    {
                        return Err(format!(
                            "refusing extra runner argument `{arg}`: flag is reserved or would \
                             override sonobuoy conformance run settings managed by conformance-ratchet"
                        ));
                    }
                }
                if arg_lower.contains("e2e_extra_args")
                    || arg_lower.contains("e2e_dryrun")
                    || arg_lower.contains("e2e_focus")
                    || arg_lower.contains("e2e_skip")
                    || arg_lower.contains("e2e_parallel")
                {
                    return Err(format!(
                        "refusing extra runner argument `{arg}`: `E2E_EXTRA_ARGS` / `E2E_DRYRUN` / \
                         `E2E_FOCUS` / `E2E_SKIP` / `E2E_PARALLEL` cannot be overridden via `--extra-arg`"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Builds the exact command-line arguments for invoking unmodified `e2e.test`,
/// always enforcing `--kube-api-content-type=application/vnd.kubernetes.protobuf`.
pub fn build_e2e_args(
    config: &RunConfig,
    report_json_path: &Path,
    junit_xml_path: &Path,
) -> Result<Vec<String>, String> {
    validate_wire_content_type(&config.wire_content_type)?;
    audit_extra_args(ConformanceRunner::E2e, &config.extra_args)?;

    if config.nodes.is_some() {
        return Err(
            "direct `e2e.test` does not support `--nodes` (`--ginkgo.nodes` is a `ginkgo` CLI \
             flag, not supported by the compiled `e2e.test` binary); omit `--nodes` or use \
             `--runner sonobuoy`"
                .to_owned(),
        );
    }

    let mut args = vec![
        format!("--kube-api-content-type={REQUIRED_WIRE_CONTENT_TYPE}"),
        format!("--ginkgo.focus={}", config.focus),
        "--ginkgo.no-color".to_owned(),
        format!("--ginkgo.json-report={}", report_json_path.display()),
        format!("--ginkgo.junit-report={}", junit_xml_path.display()),
    ];

    if let Some(ref skip) = config.skip {
        if !skip.is_empty() {
            args.push(format!("--ginkgo.skip={skip}"));
        }
    }
    if let Some(ref kubeconfig) = config.kubeconfig {
        args.push(format!("--kubeconfig={}", kubeconfig.display()));
    }
    args.extend(config.extra_args.iter().cloned());
    Ok(args)
}

/// Builds the exact command-line arguments for invoking unmodified `sonobuoy run`,
/// pinning `--kubernetes-version`, forwarding `--focus`/`--skip`/`--nodes` via
/// `E2E_FOCUS`/`E2E_SKIP`/`E2E_PARALLEL` (`y` for `--nodes > 1`, `false` for
/// `--nodes == 1`, matching K8s v1.38.0 `go-runner` boolean semantics), and
/// always emitting
/// `--plugin-env=e2e.E2E_EXTRA_ARGS=--kube-api-content-type=application/vnd.kubernetes.protobuf`
/// last.
pub fn build_sonobuoy_args(
    config: &RunConfig,
    kubernetes_version: &str,
) -> Result<Vec<String>, String> {
    validate_wire_content_type(&config.wire_content_type)?;
    audit_extra_args(ConformanceRunner::Sonobuoy, &config.extra_args)?;

    let mut args = vec![
        "run".to_owned(),
        "--mode=certified-conformance".to_owned(),
        "--wait".to_owned(),
        format!("--kubernetes-version={kubernetes_version}"),
    ];

    if !config.focus.is_empty() {
        args.push(format!("--plugin-env=e2e.E2E_FOCUS={}", config.focus));
    }
    if let Some(ref skip) = config.skip {
        if !skip.is_empty() {
            args.push(format!("--plugin-env=e2e.E2E_SKIP={skip}"));
        }
    }
    if let Some(nodes) = config.nodes {
        match nodes {
            0 => {
                return Err("`--nodes` must be >= 1 for sonobuoy runs (got `0`)".to_owned());
            }
            1 => {
                args.push("--plugin-env=e2e.E2E_PARALLEL=false".to_owned());
            }
            _ => {
                args.push("--plugin-env=e2e.E2E_PARALLEL=y".to_owned());
            }
        }
    }
    if let Some(ref kubeconfig) = config.kubeconfig {
        args.push(format!("--kubeconfig={}", kubeconfig.display()));
    }
    args.extend(config.extra_args.iter().cloned());
    args.push(format!(
        "--plugin-env=e2e.E2E_EXTRA_ARGS=--kube-api-content-type={REQUIRED_WIRE_CONTENT_TYPE}"
    ));
    Ok(args)
}

/// Extracts the Kubernetes SIG (`owner`) and RustKube architecture `track`
/// deterministically from an upstream conformance test name.
pub fn classify_test(test_id: &str) -> (String, String) {
    let owner = extract_sig_tag(test_id).unwrap_or_else(|| "sig-architecture".to_owned());
    let track = match owner.as_str() {
        "sig-api-machinery" => {
            if test_id.contains("CustomResource")
                || test_id.contains("CRD")
                || test_id.contains("OpenAPI")
                || test_id.contains("ServerSideApply")
                || test_id.contains("Apply")
            {
                "03-type-system"
            } else if test_id.contains("Admission")
                || test_id.contains("Webhook")
                || test_id.contains("ValidatingAdmission")
            {
                "04-auth-admission"
            } else {
                "02-apiserver"
            }
        }
        "sig-auth" => "04-auth-admission",
        "sig-scheduling" => "05-scheduler",
        "sig-apps" => "06-controllers",
        "sig-node" => "07-kubelet-runtime",
        "sig-network" => "08-networking",
        "sig-storage" => "09-storage",
        // `sig-cli`, `sig-instrumentation`, `sig-architecture`, and any other SIGs
        // map to `10-ops-conformance`.
        _ => "10-ops-conformance",
    };

    (track.to_owned(), owner)
}

/// Extracts the first `[sig-<name>]` tag from a Ginkgo test ID, if present.
fn extract_sig_tag(test_id: &str) -> Option<String> {
    let mut rest = test_id;
    while let Some(open) = rest.find("[sig-") {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            break;
        };
        let tag = &after[..close];
        if !tag.is_empty()
            && tag
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Some(tag.to_owned());
        }
        rest = &after[close + 1..];
    }
    None
}

fn looks_like_json_payload(trimmed: &str) -> bool {
    if trimmed.starts_with('{') {
        return true;
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let next = after_bracket.trim_start();
        return next.starts_with('{')
            || next.starts_with(']')
            || next.starts_with('"')
            || next.starts_with('[');
    }
    false
}

/// Auto-detects and parses a Ginkgo JSON, JUnit XML, or `e2e.test --ginkgo.dry-run`
/// text report.
///
/// Inputs beginning with JSON object/array syntax (`{`, `[{`, `[]`, `["`, `[[`)
/// are parsed strictly as Ginkgo JSON and never fall back to `DryRunText`.
pub fn parse_report_auto(raw: &str, hint_path: Option<&Path>) -> Result<ParsedReport, String> {
    let ext = hint_path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str());
    let is_explicit_json = ext.is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let is_explicit_xml = ext.is_some_and(|e| e.eq_ignore_ascii_case("xml"));

    if is_explicit_json {
        return parse_ginkgo_json(raw);
    }
    if is_explicit_xml {
        return parse_junit_xml(raw);
    }

    let trimmed = raw.trim_start();
    if looks_like_json_payload(trimmed) {
        return parse_ginkgo_json(raw);
    }
    if trimmed.starts_with('<') {
        return parse_junit_xml(raw);
    }
    parse_e2e_dry_run_text(raw)
}

#[derive(Deserialize)]
struct GinkgoFailure {
    #[serde(rename = "Message", default)]
    message: String,
}

#[derive(Deserialize, Default)]
struct GinkgoSuiteConfig {
    #[serde(rename = "DryRun", default)]
    dry_run: bool,
}

#[derive(Deserialize)]
struct GinkgoSpecReport {
    #[serde(rename = "ContainerHierarchyTexts", default)]
    container_hierarchy_texts: Option<Vec<String>>,
    #[serde(rename = "LeafNodeType", default)]
    leaf_node_type: String,
    #[serde(rename = "LeafNodeText", default)]
    leaf_node_text: String,
    #[serde(rename = "FullText", default)]
    full_text: String,
    #[serde(rename = "State", default)]
    state: Option<String>,
    #[serde(rename = "RunTime", default)]
    run_time_ns: u64,
    #[serde(rename = "Failure", default)]
    failure: Option<GinkgoFailure>,
}

#[derive(Deserialize)]
struct GinkgoSuiteReport {
    #[serde(rename = "SuiteDescription", default)]
    suite_description: Option<String>,
    #[serde(rename = "SuiteSucceeded", default)]
    suite_succeeded: Option<bool>,
    #[serde(rename = "SuiteConfig", default)]
    suite_config: Option<GinkgoSuiteConfig>,
    #[serde(rename = "DryRun", default)]
    dry_run: Option<bool>,
    #[serde(rename = "SpecReports", default)]
    spec_reports: Option<Vec<GinkgoSpecReport>>,
}

/// Parses a Ginkgo v2 JSON report (`--ginkgo.json-report`).
///
/// Accepts both the standard top-level array of suite reports (`[Report, ...]`)
/// produced by Ginkgo v2 and a single suite report object (`Report`).
pub fn parse_ginkgo_json(raw: &str) -> Result<ParsedReport, String> {
    let trimmed = raw.trim_start();
    let suites: Vec<GinkgoSuiteReport> = if trimmed.starts_with('[') {
        serde_json::from_str(raw)
            .map_err(|err| format!("failed to parse Ginkgo JSON array: {err}"))?
    } else if trimmed.starts_with('{') {
        let single: GinkgoSuiteReport = serde_json::from_str(raw)
            .map_err(|err| format!("failed to parse Ginkgo JSON suite object: {err}"))?;
        vec![single]
    } else {
        return Err("input is not valid Ginkgo JSON (expected `[` or `{`)".to_owned());
    };

    if suites.is_empty() {
        return Err("Ginkgo JSON report contains no suite objects".to_owned());
    }

    let mut suite_name = String::new();
    let mut dry_run = false;
    let mut tests = Vec::new();

    for suite in suites {
        let has_suite_shape = suite.spec_reports.is_some()
            || (suite.suite_description.is_some()
                && (suite.suite_succeeded.is_some() || suite.suite_config.is_some()));
        if !has_suite_shape {
            return Err(
                "unrecognized JSON object: missing Ginkgo v2 suite fields (`SpecReports`, `SuiteDescription`, `SuiteSucceeded`, or `SuiteConfig`)"
                    .to_owned(),
            );
        }

        if suite.suite_config.as_ref().is_some_and(|cfg| cfg.dry_run)
            || suite.dry_run.unwrap_or(false)
        {
            dry_run = true;
        }

        if suite_name.is_empty() {
            if let Some(desc) = suite.suite_description {
                if !desc.is_empty() {
                    suite_name = desc;
                }
            }
        }
        let specs = suite.spec_reports.unwrap_or_default();
        for spec in specs {
            if is_ginkgo_suite_hook(&spec.leaf_node_type) {
                continue;
            }
            let containers = spec.container_hierarchy_texts.as_deref().unwrap_or(&[]);
            let id = build_ginkgo_full_text(containers, &spec.leaf_node_text, &spec.full_text);
            if id.is_empty() || is_hook_name(&id) {
                continue;
            }
            let raw_state = spec.state.as_deref().map_or("", str::trim);
            if raw_state.is_empty() {
                return Err(format!(
                    "missing or empty Ginkgo spec `State` for test `{id}`"
                ));
            }
            let outcome = match raw_state.to_ascii_lowercase().as_str() {
                "passed" | "pass" => ObservedOutcome::Passed,
                "failed" | "fail" | "panicked" | "timedout" => ObservedOutcome::Failed,
                "aborted" | "interrupted" => ObservedOutcome::Aborted,
                "skipped" | "skip" => ObservedOutcome::Skipped,
                "pending" => ObservedOutcome::Pending,
                other => {
                    return Err(format!(
                        "unsupported Ginkgo spec state `{other}` for test `{id}`"
                    ));
                }
            };
            let failure_message = spec
                .failure
                .map(|f| f.message.trim().to_owned())
                .filter(|m| !m.is_empty());

            tests.push(ObservedTest {
                id,
                outcome,
                duration_ms: spec.run_time_ns / 1_000_000,
                failure_message,
            });
        }
    }

    if suite_name.is_empty() {
        "Kubernetes e2e suite".clone_into(&mut suite_name);
    }

    Ok(ParsedReport {
        format: ReportFormat::GinkgoJson,
        suite_name,
        dry_run,
        tests,
    })
}

fn is_ginkgo_suite_hook(leaf_node_type: &str) -> bool {
    matches!(
        leaf_node_type,
        "BeforeSuite"
            | "AfterSuite"
            | "SynchronizedBeforeSuite"
            | "SynchronizedAfterSuite"
            | "ReportBeforeSuite"
            | "ReportAfterSuite"
            | "BeforeEach"
            | "AfterEach"
            | "JustBeforeEach"
            | "JustAfterEach"
            | "DeferCleanup"
    )
}

fn is_hook_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.starts_with("[BeforeSuite]")
        || trimmed.starts_with("[AfterSuite]")
        || trimmed.starts_with("[SynchronizedBeforeSuite]")
        || trimmed.starts_with("[SynchronizedAfterSuite]")
        || trimmed.starts_with("[ReportBeforeSuite]")
        || trimmed.starts_with("[ReportAfterSuite]")
}

fn build_ginkgo_full_text(
    containers: &[String],
    leaf_text: &str,
    full_text_fallback: &str,
) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(containers.len() + 1);
    for c in containers {
        let t = c.trim();
        if !t.is_empty() {
            parts.push(t);
        }
    }
    let leaf = leaf_text.trim();
    if !leaf.is_empty() {
        parts.push(leaf);
    }
    if parts.is_empty() {
        return normalize_test_id(full_text_fallback);
    }
    normalize_test_id(&parts.join(" "))
}

/// Normalizes a raw Ginkgo/JUnit test name:
/// * strips outer whitespace,
/// * strips an optional leading `[It] ` prefix emitted by Ginkgo v2's JUnit
///   reporter, and
/// * strips an optional trailing Ginkgo v2 comma-separated label list such as
///   `[sig-apps, Slow, Conformance]` emitted in JUnit XML and verbose dry-run
///   output so Ginkgo JSON, JUnit XML, and verbose stdout all yield identical
///   canonical test IDs.
pub fn normalize_test_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_it = trimmed.strip_prefix("[It] ").unwrap_or(trimmed).trim();
    strip_trailing_ginkgo_labels(without_it).to_owned()
}

fn strip_trailing_ginkgo_labels(s: &str) -> &str {
    if !s.ends_with(']') {
        return s;
    }
    let Some(idx) = s.rfind(" [") else {
        return s;
    };
    let inner = &s[idx + 2..s.len() - 1];
    if inner.contains(", ")
        && !inner.contains('[')
        && !inner.contains(']')
        && inner
            .split(", ")
            .any(|tok| tok == "Conformance" || tok.starts_with("sig-"))
    {
        return s[..idx].trim_end();
    }
    s
}

struct ActiveJunitCase {
    id: String,
    duration_ms: u64,
    outcome: ObservedOutcome,
    failure_message: Option<String>,
    in_failure_tag: Option<String>,
    failure_body: String,
}

#[derive(Default)]
struct JunitXmlState {
    suite_name: String,
    dry_run: bool,
    tests: Vec<ObservedTest>,
    saw_junit_root: bool,
    active_case: Option<ActiveJunitCase>,
    open_tags: Vec<String>,
}

impl JunitXmlState {
    fn push_text(&mut self, chunk: &str, unescape: bool) {
        if let Some(ref mut tc) = self.active_case {
            if tc.in_failure_tag.is_some() && !chunk.is_empty() {
                if unescape {
                    tc.failure_body.push_str(&unescape_xml(chunk));
                } else {
                    tc.failure_body.push_str(chunk);
                }
            }
        }
    }

    fn handle_closing_tag(&mut self, closing_raw: &str) -> Result<(), String> {
        let closing_name = closing_raw.trim();
        if closing_name.is_empty() {
            return Err("empty XML closing tag `</>` in JUnit report".to_owned());
        }
        match self.open_tags.pop() {
            Some(expected) if expected == closing_name => {}
            Some(expected) => {
                return Err(format!(
                    "mismatched closing tag `</{closing_name}>` in JUnit XML (expected `</{expected}>`)"
                ));
            }
            None => {
                return Err(format!(
                    "unexpected closing tag `</{closing_name}>` with no matching opening tag in JUnit XML"
                ));
            }
        }
        if closing_name == "testcase" {
            if let Some(tc) = self.active_case.take() {
                if !tc.id.is_empty() && !is_hook_name(&tc.id) {
                    self.tests.push(ObservedTest {
                        id: tc.id,
                        outcome: tc.outcome,
                        duration_ms: tc.duration_ms,
                        failure_message: tc.failure_message,
                    });
                }
            }
        } else if let Some(ref mut tc) = self.active_case {
            if tc.in_failure_tag.as_deref() == Some(closing_name) {
                let body = tc.failure_body.trim().to_owned();
                if tc.failure_message.is_none() && !body.is_empty() {
                    tc.failure_message = Some(body);
                }
                tc.in_failure_tag = None;
                tc.failure_body.clear();
            }
        }
        Ok(())
    }

    fn handle_opening_tag(&mut self, tag_inner: &str) -> Result<(), String> {
        let (self_closing, body) = match tag_inner.strip_suffix('/') {
            Some(stripped) => (true, stripped.trim()),
            None => (false, tag_inner),
        };

        let (tag_name, attr_str) = split_xml_tag_name(body);
        if tag_name.is_empty() {
            return Err("missing XML element name in JUnit report".to_owned());
        }
        let attrs = parse_xml_attributes(attr_str)?;

        if !self_closing {
            if tag_name == "testcase" && self.active_case.is_some() {
                return Err(
                    "nested `<testcase>` element inside unclosed `<testcase>` in JUnit XML"
                        .to_owned(),
                );
            }
            self.open_tags.push(tag_name.to_owned());
        }

        match tag_name {
            "testsuites" => {
                self.saw_junit_root = true;
            }
            "testsuite" => {
                self.saw_junit_root = true;
                if self.suite_name.is_empty() {
                    if let Some(name) = attrs.get("name") {
                        self.suite_name.clone_from(name);
                    }
                }
            }
            "testcase" => self.start_testcase(&attrs, self_closing),
            "failure" | "error" => self.mark_failure(tag_name, &attrs, self_closing),
            "skipped" => {
                if let Some(ref mut tc) = self.active_case {
                    if !matches!(
                        tc.outcome,
                        ObservedOutcome::Failed | ObservedOutcome::Aborted
                    ) {
                        tc.outcome = ObservedOutcome::Skipped;
                    }
                }
            }
            "property"
                if attrs.get("name").map(String::as_str) == Some("DryRun")
                    && attrs
                        .get("value")
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) =>
            {
                self.dry_run = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn start_testcase(&mut self, attrs: &BTreeMap<String, String>, self_closing: bool) {
        self.saw_junit_root = true;
        let raw_name = attrs.get("name").cloned().unwrap_or_default();
        let id = normalize_test_id(&raw_name);
        let duration_ms = attrs
            .get("time")
            .and_then(|t| t.trim().parse::<f64>().ok())
            .filter(|secs| secs.is_finite() && *secs >= 0.0)
            .map_or(0, |secs| {
                #[allow(
                    clippy::cast_sign_loss,
                    clippy::cast_possible_truncation,
                    reason = "filtered finite and >= 0.0 immediately above"
                )]
                let ms = (secs * 1000.0).round() as u64;
                ms
            });

        let initial_outcome = match attrs.get("status").map(String::as_str) {
            Some("failed" | "error" | "panicked" | "timedout") => ObservedOutcome::Failed,
            Some("aborted" | "interrupted") => ObservedOutcome::Aborted,
            Some("skipped") => ObservedOutcome::Skipped,
            Some("pending") => ObservedOutcome::Pending,
            _ => ObservedOutcome::Passed,
        };

        if self_closing {
            if !id.is_empty() && !is_hook_name(&id) {
                self.tests.push(ObservedTest {
                    id,
                    outcome: initial_outcome,
                    duration_ms,
                    failure_message: None,
                });
            }
        } else {
            self.active_case = Some(ActiveJunitCase {
                id,
                duration_ms,
                outcome: initial_outcome,
                failure_message: None,
                in_failure_tag: None,
                failure_body: String::new(),
            });
        }
    }

    fn mark_failure(
        &mut self,
        tag_name: &str,
        attrs: &BTreeMap<String, String>,
        self_closing: bool,
    ) {
        if let Some(ref mut tc) = self.active_case {
            tc.outcome = ObservedOutcome::Failed;
            if let Some(msg) = attrs.get("message") {
                if !msg.trim().is_empty() {
                    tc.failure_message = Some(msg.trim().to_owned());
                }
            }
            if !self_closing {
                tc.in_failure_tag = Some(tag_name.to_owned());
                tc.failure_body.clear();
            }
        }
    }
}

fn try_consume_special_xml(
    raw: &str,
    pos: usize,
    state: &mut JunitXmlState,
) -> Result<Option<usize>, String> {
    let slice = &raw[pos..];
    if slice.starts_with("<!--") {
        let Some(end_rel) = raw[pos + 4..].find("-->") else {
            return Err("unterminated XML comment in JUnit report".to_owned());
        };
        return Ok(Some(pos + 4 + end_rel + 3));
    }
    if slice.starts_with("<![CDATA[") {
        let Some(end_rel) = raw[pos + 9..].find("]]>") else {
            return Err("unterminated CDATA section in JUnit report".to_owned());
        };
        let cdata = &raw[pos + 9..pos + 9 + end_rel];
        state.push_text(cdata, false);
        return Ok(Some(pos + 9 + end_rel + 3));
    }
    if slice.starts_with("<?") {
        let Some(end_rel) = raw[pos + 2..].find("?>") else {
            return Err("unterminated XML processing instruction".to_owned());
        };
        return Ok(Some(pos + 2 + end_rel + 2));
    }
    if slice.starts_with("<!") {
        let Some(end_rel) = raw[pos + 2..].find('>') else {
            return Err("unterminated XML declaration".to_owned());
        };
        return Ok(Some(pos + 2 + end_rel + 1));
    }
    Ok(None)
}

/// Parses a JUnit XML report (`--ginkgo.junit-report` or Sonobuoy `junit_01.xml`)
/// without external XML crates.
pub fn parse_junit_xml(raw: &str) -> Result<ParsedReport, String> {
    let len = raw.len();
    let mut pos = 0usize;
    let mut state = JunitXmlState::default();

    while pos < len {
        let Some(lt_rel) = raw[pos..].find('<') else {
            state.push_text(&raw[pos..], true);
            break;
        };

        state.push_text(&raw[pos..pos + lt_rel], true);
        pos += lt_rel;

        if let Some(next_pos) = try_consume_special_xml(raw, pos, &mut state)? {
            pos = next_pos;
            continue;
        }

        let tag_end = find_xml_tag_end(raw, pos + 1)?;
        let tag_inner = raw[pos + 1..tag_end].trim();
        pos = tag_end + 1;

        if tag_inner.is_empty() {
            return Err("empty XML tag `<>` in JUnit report".to_owned());
        }

        if let Some(closing_raw) = tag_inner.strip_prefix('/') {
            state.handle_closing_tag(closing_raw)?;
        } else {
            state.handle_opening_tag(tag_inner)?;
        }
    }

    if let Some(unclosed) = state.open_tags.last() {
        return Err(format!(
            "truncated JUnit XML report: unclosed `<{unclosed}>` element at end of file"
        ));
    }

    if !state.saw_junit_root {
        return Err(
            "XML document does not contain a JUnit `<testsuites>`, `<testsuite>`, or `<testcase>` element"
                .to_owned(),
        );
    }

    if state.suite_name.is_empty() {
        "Kubernetes e2e suite".clone_into(&mut state.suite_name);
    }

    Ok(ParsedReport {
        format: ReportFormat::JunitXml,
        suite_name: state.suite_name,
        dry_run: state.dry_run,
        tests: state.tests,
    })
}

fn find_xml_tag_end(raw: &str, start: usize) -> Result<usize, String> {
    let mut quote: Option<char> = None;
    for (rel, ch) in raw[start..].char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '>' {
            return Ok(start + rel);
        }
    }
    Err("unterminated XML element tag".to_owned())
}

fn split_xml_tag_name(body: &str) -> (&str, &str) {
    match body.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&body[..idx], body[idx..].trim()),
        None => (body, ""),
    }
}

fn parse_xml_attributes(attr_str: &str) -> Result<BTreeMap<String, String>, String> {
    let mut attrs = BTreeMap::new();
    let mut rest = attr_str.trim();

    while !rest.is_empty() {
        let Some(eq_idx) = rest.find('=') else {
            return Err(format!("malformed XML attribute near `{rest}`"));
        };
        let key = rest[..eq_idx].trim();
        rest = rest[eq_idx + 1..].trim_start();

        let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            return Err(format!(
                "XML attribute `{key}` missing opening quote near `{rest}`"
            ));
        };
        rest = &rest[quote.len_utf8()..];
        let Some(end_q) = rest.find(quote) else {
            return Err(format!("XML attribute `{key}` has unterminated quote"));
        };
        let raw_val = &rest[..end_q];
        attrs.insert(key.to_owned(), unescape_xml(raw_val));
        rest = rest[end_q + quote.len_utf8()..].trim_start();
    }

    Ok(attrs)
}

/// Unescapes standard XML character references and numeric entities.
pub fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&num[2..], 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            num if num.starts_with('#') => {
                if let Ok(code) = num[1..].parse::<u32>() {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Escapes text or attribute content for canonical JUnit XML emission.
pub fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Strips ANSI CSI escape sequences (e.g. Ginkgo colored terminal output).
pub fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn collect_dry_run_segments<'a>(slice: &[&'a str]) -> Vec<&'a str> {
    let mut segs = Vec::new();
    for line in slice {
        let l = line.trim();
        if l.is_empty() || is_ginkgo_source_location(l) || l.starts_with("Begin Captured") {
            continue;
        }
        let seg = l.strip_prefix("[It] ").unwrap_or(l).trim();
        if !seg.is_empty() {
            segs.push(seg);
        }
    }
    segs
}

fn flush_dry_run_block(
    block: &[&str],
    tests: &mut Vec<ObservedTest>,
    seen: &mut BTreeSet<String>,
    found: &mut bool,
) {
    let mut bullet_idx: Option<usize> = None;
    let mut is_skipped = false;
    for (idx, line) in block.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('•') && t.contains('[') && t.contains("seconds]") {
            bullet_idx = Some(idx);
            break;
        }
        if (t.starts_with("S [") || t.starts_with("P [")) && t.contains("seconds]") {
            is_skipped = true;
            break;
        }
    }
    if is_skipped {
        *found = true;
        return;
    }
    let Some(b_idx) = bullet_idx else {
        return;
    };
    *found = true;

    let mut segments = collect_dry_run_segments(&block[..b_idx]);
    if segments.is_empty() && b_idx + 1 < block.len() {
        segments = collect_dry_run_segments(&block[b_idx + 1..]);
    }

    if !segments.is_empty() {
        let joined = segments.join(" ").replace(" [It] ", " ");
        let id = normalize_test_id(&joined);
        if !id.is_empty() && !is_hook_name(&id) && seen.insert(id.clone()) {
            tests.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Passed,
                duration_ms: 0,
                failure_message: None,
            });
        }
    }
}

/// Parses stdout captured from `e2e.test --ginkgo.dry-run` (supports real
/// Ginkgo v2 `--ginkgo.dry-run --ginkgo.v` separator-delimited blocks,
/// bullet-prefixed multi-line blocks, and single-line test name lists).
pub fn parse_e2e_dry_run_text(raw: &str) -> Result<ParsedReport, String> {
    let clean = strip_ansi_escapes(raw);
    let mut tests = Vec::new();
    let mut seen = BTreeSet::new();
    let lines: Vec<&str> = clean.lines().collect();

    // Strategy 1: Real Ginkgo v2 `--ginkgo.dry-run --ginkgo.v` blocks separated
    // by `------------------------------`.
    let mut found_separator_blocks = false;
    let mut block_lines: Vec<&str> = Vec::new();

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("----") && trimmed.chars().all(|c| c == '-') {
            if !block_lines.is_empty() {
                flush_dry_run_block(
                    &block_lines,
                    &mut tests,
                    &mut seen,
                    &mut found_separator_blocks,
                );
                block_lines.clear();
            }
        } else {
            block_lines.push(line);
        }
    }
    if !block_lines.is_empty() {
        flush_dry_run_block(
            &block_lines,
            &mut tests,
            &mut seen,
            &mut found_separator_blocks,
        );
    }

    // Strategy 2: Fallback to single-line dry-run output where each test line
    // is an actual Ginkgo test name (e.g. `[sig-...]` / `[k8s.io]`), never JSON syntax.
    if !found_separator_blocks {
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("----")
                || trimmed.starts_with('}')
                || trimmed.starts_with('"')
                || looks_like_json_payload(trimmed)
                || is_ginkgo_source_location(trimmed)
            {
                continue;
            }
            let stripped = trimmed
                .strip_prefix("• ")
                .or_else(|| trimmed.strip_prefix("- "))
                .unwrap_or(trimmed)
                .trim();
            if stripped.starts_with('"') || looks_like_json_payload(stripped) {
                continue;
            }
            let cleaned = stripped.replace(" [It] ", " ");
            let id = normalize_test_id(&cleaned);
            let looks_like_test_name = id.starts_with("[sig-")
                || id.starts_with("[k8s.io]")
                || (id.starts_with('[')
                    && !looks_like_json_payload(&id)
                    && id.contains("[Conformance]"));
            if looks_like_test_name && !is_hook_name(&id) && seen.insert(id.clone()) {
                tests.push(ObservedTest {
                    id,
                    outcome: ObservedOutcome::Passed,
                    duration_ms: 0,
                    failure_message: None,
                });
            }
        }
    }

    if tests.is_empty() {
        return Err("no conformance test names found in dry-run text output".to_owned());
    }

    Ok(ParsedReport {
        format: ReportFormat::DryRunText,
        suite_name: "Kubernetes e2e dry-run".to_owned(),
        dry_run: true,
        tests,
    })
}

fn is_ginkgo_source_location(line: &str) -> bool {
    // Matches lines like `/go/src/k8s.io/kubernetes/test/e2e/apps/deployment.go:123`
    // or `k8s.io/kubernetes/test/e2e/apps/deployment.go:123`.
    if let Some((path_part, line_part)) = line.rsplit_once(':') {
        if !line_part.is_empty()
            && line_part.chars().all(|c| c.is_ascii_digit())
            && path_part.ends_with(".go")
            && !path_part.contains(' ')
        {
            return true;
        }
    }
    false
}

fn collect_sync_discovered_ids(
    report: &ParsedReport,
    conformance_only: bool,
) -> Result<BTreeSet<String>, String> {
    let mut discovered_ids = BTreeSet::new();
    for test in &report.tests {
        // In Ginkgo v2 `--ginkgo.dry-run --ginkgo.focus='\[Conformance\]'`,
        // unfocused specs are emitted with state `skipped`/`pending` in both
        // Ginkgo JSON and JUnit XML while focused specs have state `passed`.
        if matches!(
            report.format,
            ReportFormat::GinkgoJson | ReportFormat::JunitXml
        ) && matches!(
            test.outcome,
            ObservedOutcome::Skipped | ObservedOutcome::Pending
        ) {
            continue;
        }
        let id = normalize_test_id(&test.id);
        if id.is_empty() || is_hook_name(&id) {
            continue;
        }
        if conformance_only && !id.contains("[Conformance]") {
            continue;
        }
        discovered_ids.insert(id);
    }

    if discovered_ids.is_empty() {
        return Err(
            "upstream report yielded zero matching `[Conformance]` tests; refusing to write empty ledger"
                .to_owned(),
        );
    }
    Ok(discovered_ids)
}

/// Synchronizes `conformance/ledger.toml` from a parsed upstream dry-run or
/// test report.
///
/// * Filters to tests containing `[Conformance]` (when `conformance_only` is
///   `true`) and excludes specs skipped/unfocused in a Ginkgo dry-run report.
/// * Preserves all existing `pass` statuses, `since`, `notes`, and non-empty
///   custom `track`/`owner` metadata.
/// * Rejects removing any test that already reached `status = "pass"`.
/// * Sorts all entries deterministically by `id`.
pub fn sync_ledger(
    existing: Option<&ConformanceLedger>,
    report: &ParsedReport,
    kubernetes_version: &str,
    conformance_only: bool,
) -> Result<SyncResult, String> {
    if let Some(base) = existing {
        let base_violations = ledger::validate_ledger(base);
        if !base_violations.is_empty() {
            let msgs: Vec<String> = base_violations.into_iter().map(|v| v.message).collect();
            return Err(format!(
                "existing ledger failed validation before sync:\n  - {}",
                msgs.join("\n  - ")
            ));
        }
    }

    let discovered_ids = collect_sync_discovered_ids(report, conformance_only)?;

    let mut existing_map: BTreeMap<&str, &TestEntry> = BTreeMap::new();
    if let Some(base) = existing {
        for entry in &base.tests {
            existing_map.insert(entry.id.as_str(), entry);
        }
    }

    // Monotonic pass-only guard: never allow sync to drop a passing test.
    let mut dropped_pass = Vec::new();
    let mut removed_pending = 0usize;
    for (id, entry) in &existing_map {
        if !discovered_ids.contains(*id) {
            if entry.status == TestStatus::Pass {
                dropped_pass.push((*id).to_owned());
            } else {
                removed_pending += 1;
            }
        }
    }
    if !dropped_pass.is_empty() {
        return Err(format!(
            "sync rejected: {} passing test(s) missing from upstream dry-run (first: `{}`)",
            dropped_pass.len(),
            dropped_pass[0]
        ));
    }

    let mut added = 0usize;
    let mut preserved_pass = 0usize;
    let mut preserved_pending = 0usize;
    let mut entries = Vec::with_capacity(discovered_ids.len());

    for id in discovered_ids {
        let (default_track, default_owner) = classify_test(&id);
        if let Some(prev) = existing_map.get(id.as_str()) {
            match prev.status {
                TestStatus::Pass => preserved_pass += 1,
                TestStatus::Pending => preserved_pending += 1,
                TestStatus::Fail => {
                    return Err(format!(
                        "existing ledger contains forbidden `fail` entry `{id}`"
                    ));
                }
            }
            entries.push(TestEntry {
                id,
                status: prev.status,
                track: if prev.track.is_empty() {
                    default_track
                } else {
                    prev.track.clone()
                },
                owner: if prev.owner.is_empty() {
                    default_owner
                } else {
                    prev.owner.clone()
                },
                since: prev.since.clone(),
                notes: prev.notes.clone(),
            });
        } else {
            added += 1;
            entries.push(TestEntry {
                id,
                status: TestStatus::Pending,
                track: default_track,
                owner: default_owner,
                since: String::new(),
                notes: String::new(),
            });
        }
    }

    let updated = ConformanceLedger {
        schema_version: EXPECTED_SCHEMA_VERSION,
        kubernetes_version: kubernetes_version.to_owned(),
        wire_content_type: REQUIRED_WIRE_CONTENT_TYPE.to_owned(),
        tests: entries,
    };

    if let Err(violations) = ledger::check_ratchet(existing, &updated) {
        let msgs: Vec<String> = violations.into_iter().map(|v| v.message).collect();
        return Err(format!(
            "synced ledger failed ratchet validation:\n  - {}",
            msgs.join("\n  - ")
        ));
    }

    Ok(SyncResult {
        ledger: updated,
        added,
        removed_pending,
        preserved_pass,
        preserved_pending,
    })
}

/// Metadata context for a single conformance report evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationContext<'a> {
    /// Whether to promote newly passing `pending` tests to `pass` on a clean run.
    pub promote: bool,
    /// Commit SHA or ISO date stamped onto newly promoted entries' `since` field.
    pub since_stamp: &'a str,
    /// Unique identifier for the run / archive directory.
    pub run_id: &'a str,
    /// UTC ISO-8601 timestamp string.
    pub timestamp_utc: &'a str,
    /// Short git commit SHA (`"nogit"` outside git).
    pub git_sha: &'a str,
    /// Runner or ingest label (`"e2e"`, `"sonobuoy"`, `"verify"`).
    pub runner_label: &'a str,
    /// Optional runner process exit code.
    pub runner_exit_code: Option<i32>,
    /// Whether this evaluation is an explicit `--scoped` partial-focus run.
    ///
    /// When `false` (default full-suite run), any baseline `pass` test missing
    /// from the report is recorded as a regression. When `true`, only observed
    /// baseline `pass` tests can regress, while requiring at least one tracked
    /// ledger test to be observed.
    pub scoped: bool,
}

fn should_replace_outcome(existing: &ObservedTest, candidate: &ObservedTest) -> bool {
    match candidate
        .outcome
        .severity()
        .cmp(&existing.outcome.severity())
    {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (
            existing.failure_message.as_deref(),
            candidate.failure_message.as_deref(),
        ) {
            (None, Some(_)) => true,
            (Some(a), Some(b)) => b < a,
            _ => false,
        },
    }
}

/// Merges two parsed conformance reports (for example a Ginkgo JSON report and
/// a companion JUnit XML report) into a single [`ParsedReport`].
///
/// * Sets `dry_run = primary.dry_run || secondary.dry_run` so dry-run in either
///   report is preserved and rejected by [`evaluate_report`].
/// * Aggregates overlapping test IDs deterministically using worst-severity
///   ordering (`Failed > Aborted > Skipped > Pending > Passed`), so a passing
///   entry in one report paired with a failing/skipped entry in the other
///   always surfaces the worst outcome.
pub fn merge_parsed_reports(primary: ParsedReport, secondary: ParsedReport) -> ParsedReport {
    let format = primary.format;
    let suite_name = if !primary.suite_name.is_empty() {
        primary.suite_name
    } else {
        secondary.suite_name
    };
    let dry_run = primary.dry_run || secondary.dry_run;

    let mut aggregated: BTreeMap<String, ObservedTest> = BTreeMap::new();
    for test in primary.tests.into_iter().chain(secondary.tests) {
        match aggregated.get_mut(&test.id) {
            None => {
                aggregated.insert(test.id.clone(), test);
            }
            Some(existing) => {
                if should_replace_outcome(existing, &test) {
                    *existing = test;
                }
            }
        }
    }

    ParsedReport {
        format,
        suite_name,
        dry_run,
        tests: aggregated.into_values().collect(),
    }
}

struct EvaluatedEntries {
    regressions: Vec<RatchetRegression>,
    promotions: Vec<LedgerPromotion>,
    newly_passed: Vec<String>,
    unchanged_pass: usize,
    unchanged_pending: usize,
    ledger_passed_before: usize,
    observed_ledger_total: usize,
    untracked_in_report: Vec<String>,
    updated_entries: Vec<TestEntry>,
}

fn validate_evaluation_inputs(
    baseline: &ConformanceLedger,
    report: &ParsedReport,
) -> Result<(), String> {
    if report.format == ReportFormat::DryRunText {
        return Err(
            "refusing to evaluate dry-run plaintext report: `run` and `verify`/`apply-report` \
             require a real Ginkgo JSON or JUnit XML execution report (only `sync` accepts dry-run text)"
                .to_owned(),
        );
    }
    if report.dry_run {
        return Err(
            "refusing to evaluate dry-run report (`DryRun=true`): dry-run output cannot satisfy \
             the conformance ratchet or promote ledger entries (only `sync` accepts dry-run reports)"
                .to_owned(),
        );
    }
    if report.tests.is_empty() {
        return Err(
            "refusing to evaluate empty conformance report (0 observed tests): \
             an empty report or zero-match focus cannot satisfy the conformance ratchet"
                .to_owned(),
        );
    }
    let base_violations = ledger::validate_ledger(baseline);
    if !base_violations.is_empty() {
        let msgs: Vec<String> = base_violations.into_iter().map(|v| v.message).collect();
        return Err(format!(
            "baseline ledger is invalid:\n  - {}",
            msgs.join("\n  - ")
        ));
    }
    if baseline.tests.is_empty() {
        return Err(
            "baseline ledger has 0 conformance tests: refusing to evaluate against an empty \
             ledger (run `cargo xtask conformance-ratchet sync` first)"
                .to_owned(),
        );
    }
    Ok(())
}

fn evaluate_ledger_entries(
    baseline: &ConformanceLedger,
    observed: &BTreeMap<&str, &ObservedTest>,
    ctx: &EvaluationContext<'_>,
) -> Result<EvaluatedEntries, String> {
    let mut regressions = Vec::new();
    let mut promotions = Vec::new();
    let mut newly_passed = Vec::new();
    let mut unchanged_pass = 0usize;
    let mut unchanged_pending = 0usize;
    let mut ledger_passed_before = 0usize;
    let mut observed_ledger_total = 0usize;
    let mut tracked_ids = BTreeSet::new();
    let mut updated_entries = Vec::with_capacity(baseline.tests.len());

    for entry in &baseline.tests {
        tracked_ids.insert(entry.id.as_str());
        let obs = observed.get(entry.id.as_str()).copied();
        if obs.is_some() {
            observed_ledger_total += 1;
        }

        match entry.status {
            TestStatus::Pass => {
                ledger_passed_before += 1;
                match obs {
                    Some(t) if t.outcome == ObservedOutcome::Passed => {
                        unchanged_pass += 1;
                    }
                    Some(t) => {
                        let detail = t
                            .failure_message
                            .as_deref()
                            .unwrap_or("test did not pass in conformance report");
                        regressions.push(RatchetRegression {
                            id: entry.id.clone(),
                            baseline_status: "pass".to_owned(),
                            observed_status: t.outcome.as_str().to_owned(),
                            reason: format!(
                                "conformance ratchet regression: `{}` regressed from `pass` to `{}` ({detail})",
                                entry.id,
                                t.outcome.as_str()
                            ),
                        });
                    }
                    None if ctx.scoped => {
                        unchanged_pass += 1;
                    }
                    None => {
                        regressions.push(RatchetRegression {
                            id: entry.id.clone(),
                            baseline_status: "pass".to_owned(),
                            observed_status: "missing".to_owned(),
                            reason: format!(
                                "conformance ratchet regression: passing test `{}` was missing from conformance report",
                                entry.id
                            ),
                        });
                    }
                }
                updated_entries.push(entry.clone());
            }
            TestStatus::Pending => match obs {
                Some(t) if t.outcome == ObservedOutcome::Passed => {
                    newly_passed.push(entry.id.clone());
                    promotions.push(LedgerPromotion {
                        id: entry.id.clone(),
                        track: entry.track.clone(),
                        owner: entry.owner.clone(),
                        from_status: "pending".to_owned(),
                        to_status: "pass".to_owned(),
                        since: ctx.since_stamp.to_owned(),
                    });
                    let mut next = entry.clone();
                    if ctx.promote {
                        next.status = TestStatus::Pass;
                        if next.since.is_empty() {
                            ctx.since_stamp.clone_into(&mut next.since);
                        }
                    } else {
                        unchanged_pending += 1;
                    }
                    updated_entries.push(next);
                }
                _ => {
                    unchanged_pending += 1;
                    updated_entries.push(entry.clone());
                }
            },
            TestStatus::Fail => {
                return Err(format!(
                    "baseline ledger contains forbidden `fail` entry `{}`",
                    entry.id
                ));
            }
        }
    }

    if observed_ledger_total == 0 {
        return Err(
            "conformance report matched 0 tests from ledger: refusing to accept a report \
             with zero ledger coverage"
                .to_owned(),
        );
    }

    let untracked_in_report = observed
        .keys()
        .filter(|id| !tracked_ids.contains(**id))
        .map(|id| (*id).to_owned())
        .collect();

    Ok(EvaluatedEntries {
        regressions,
        promotions,
        newly_passed,
        unchanged_pass,
        unchanged_pending,
        ledger_passed_before,
        observed_ledger_total,
        untracked_in_report,
        updated_entries,
    })
}

/// Evaluates an observed conformance report against `baseline`, enforcing the
/// monotonic pass-only ratchet.
///
/// Rejects dry-run reports (`report.dry_run == true` or
/// [`ReportFormat::DryRunText`]), empty reports (`report.tests.is_empty()`),
/// and empty baseline ledgers (`baseline.tests.is_empty()`).
/// Any `pass` entry in `baseline` that is observed as `Failed`, `Aborted`,
/// `Skipped`, `Pending`, or (in full-suite mode) is **missing** from `report`
/// is recorded as a regression and sets `summary.ratchet_ok = false`.
pub fn evaluate_report(
    baseline: &ConformanceLedger,
    report: &ParsedReport,
    ctx: &EvaluationContext<'_>,
) -> Result<RatchetEvaluation, String> {
    validate_evaluation_inputs(baseline, report)?;

    // Aggregate observed outcomes by test ID deterministically regardless of
    // encounter order (`Failed` > `Aborted` > `Skipped` > `Pending` > `Passed`)
    // so neither `(passed, skipped)` nor `(skipped, passed)` can hide a regression.
    let mut observed: BTreeMap<&str, &ObservedTest> = BTreeMap::new();
    for test in &report.tests {
        match observed.get(test.id.as_str()) {
            None => {
                observed.insert(test.id.as_str(), test);
            }
            Some(existing) => {
                if should_replace_outcome(existing, test) {
                    observed.insert(test.id.as_str(), test);
                }
            }
        }
    }

    let eval = evaluate_ledger_entries(baseline, &observed, ctx)?;
    let ratchet_ok = eval.regressions.is_empty();
    let applied_promotions = ctx.promote && ratchet_ok && !eval.promotions.is_empty();

    // Never mutate the ledger when regressions occurred.
    let updated_ledger = if ratchet_ok && ctx.promote {
        ConformanceLedger {
            schema_version: baseline.schema_version,
            kubernetes_version: baseline.kubernetes_version.clone(),
            wire_content_type: baseline.wire_content_type.clone(),
            tests: eval.updated_entries,
        }
    } else {
        baseline.clone()
    };

    let ledger_passed_after = updated_ledger
        .tests
        .iter()
        .filter(|t| t.status == TestStatus::Pass)
        .count();
    let ledger_pending_after = updated_ledger
        .tests
        .iter()
        .filter(|t| t.status == TestStatus::Pending)
        .count();

    let observed_passed = observed
        .values()
        .filter(|t| t.outcome == ObservedOutcome::Passed)
        .count();
    let observed_failed = observed
        .values()
        .filter(|t| {
            matches!(
                t.outcome,
                ObservedOutcome::Failed | ObservedOutcome::Aborted
            )
        })
        .count();
    let observed_skipped = observed
        .values()
        .filter(|t| {
            matches!(
                t.outcome,
                ObservedOutcome::Skipped | ObservedOutcome::Pending
            )
        })
        .count();

    let summary = RunSummary {
        schema_version: baseline.schema_version,
        run_id: ctx.run_id.to_owned(),
        timestamp_utc: ctx.timestamp_utc.to_owned(),
        git_sha: ctx.git_sha.to_owned(),
        kubernetes_version: baseline.kubernetes_version.clone(),
        wire_content_type: baseline.wire_content_type.clone(),
        runner: ctx.runner_label.to_owned(),
        runner_exit_code: ctx.runner_exit_code,
        ledger_total: baseline.tests.len(),
        ledger_passed_before: eval.ledger_passed_before,
        ledger_passed_after,
        ledger_pending_after,
        observed_total: observed.len(),
        observed_ledger_total: eval.observed_ledger_total,
        scoped: ctx.scoped,
        observed_passed,
        observed_failed,
        observed_skipped,
        newly_passed_count: eval.newly_passed.len(),
        promoted: applied_promotions,
        regression_count: eval.regressions.len(),
        ratchet_ok,
        regressions: eval.regressions.clone(),
        newly_passed: eval.newly_passed,
    };

    let diff = LedgerDiff {
        run_id: ctx.run_id.to_owned(),
        applied_promotions,
        unchanged_pass: eval.unchanged_pass,
        unchanged_pending: eval.unchanged_pending,
        promotions: eval.promotions,
        regressions: eval.regressions,
        untracked_in_report: eval.untracked_in_report,
    };

    Ok(RatchetEvaluation {
        updated_ledger,
        summary,
        diff,
    })
}

/// Computes the sibling lockfile path `<ledger_path>.lock` used to serialize
/// concurrent cross-process promotions.
pub fn ledger_lock_path(ledger_path: &Path) -> PathBuf {
    let mut os = ledger_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Exclusive cross-process lockfile guard backed by an atomic sibling
/// `<ledger>.lock` file (`O_CREAT | O_EXCL` via `OpenOptions::create_new`).
struct LedgerLockGuard {
    path: PathBuf,
}

impl LedgerLockGuard {
    fn acquire(ledger_path: &Path, timeout: Duration) -> Result<Self, String> {
        let lock_path = ledger_lock_path(ledger_path);
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    format!(
                        "failed to ensure parent directory `{}` for ledger lock: {err}",
                        parent.display()
                    )
                })?;
            }
        }

        let start = Instant::now();
        let pid = std::process::id();
        let mut backoff_ms: u64 = 2;
        let mut attempt: u64 = 0;

        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    // Best-effort diagnostic PID marker inside the newly created lockfile.
                    drop(writeln!(file, "pid={pid}"));
                    return Ok(Self { path: lock_path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if start.elapsed() >= timeout {
                        return Err(format!(
                            "timed out after {}ms waiting for exclusive ledger lock `{}` \
                             (if no other conformance-ratchet process is running, remove the stale lockfile)",
                            timeout.as_millis(),
                            lock_path.display()
                        ));
                    }
                    let jitter_ms = (u64::from(pid).wrapping_add(attempt)) % 5;
                    std::thread::sleep(Duration::from_millis(backoff_ms + jitter_ms));
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(25);
                    attempt = attempt.saturating_add(1);
                }
                Err(err) => {
                    return Err(format!(
                        "failed to acquire exclusive ledger lock `{}`: {err}",
                        lock_path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for LedgerLockGuard {
    fn drop(&mut self) {
        drop(fs::remove_file(&self.path));
    }
}

/// Acquires an exclusive cross-process sibling lockfile (`<ledger>.lock`),
/// re-reads `ledger_path` immediately before writing, unions `promotions` with
/// any intervening `pass` promotions already on disk (so concurrent runners can
/// never revert a `pass` to `pending` or drop each other's updates), preserves
/// the existing leading comment header block (defaulting to
/// [`build_ledger_header`]), verifies the ratchet, and atomically replaces
/// `ledger_path`.
pub fn apply_promotions_to_ledger(
    ledger_path: &Path,
    promotions: &[LedgerPromotion],
) -> Result<ConformanceLedger, String> {
    let _lock = LedgerLockGuard::acquire(ledger_path, DEFAULT_LEDGER_LOCK_TIMEOUT)?;

    let latest = ledger::load_ledger(ledger_path)?;
    let latest_violations = ledger::validate_ledger(&latest);
    if !latest_violations.is_empty() {
        let msgs: Vec<String> = latest_violations.into_iter().map(|v| v.message).collect();
        return Err(format!(
            "ledger `{}` failed validation immediately before writing promotions:\n  - {}",
            ledger_path.display(),
            msgs.join("\n  - ")
        ));
    }

    let promo_map: BTreeMap<&str, &str> = promotions
        .iter()
        .map(|p| (p.id.as_str(), p.since.as_str()))
        .collect();

    let mut merged = latest.clone();
    for entry in &mut merged.tests {
        if entry.status == TestStatus::Pending {
            if let Some(since_stamp) = promo_map.get(entry.id.as_str()) {
                entry.status = TestStatus::Pass;
                if entry.since.is_empty() {
                    entry.since = (*since_stamp).to_owned();
                }
            }
        }
    }

    if let Err(violations) = ledger::check_ratchet(Some(&latest), &merged) {
        let msgs: Vec<String> = violations.into_iter().map(|v| v.message).collect();
        return Err(format!(
            "promoted ledger failed ratchet self-check:\n  - {}",
            msgs.join("\n  - ")
        ));
    }

    let header = ledger::read_leading_comments(ledger_path)
        .unwrap_or_else(|| build_ledger_header(&merged.kubernetes_version, None));
    ledger::write_ledger(ledger_path, &merged, Some(&header))?;
    Ok(merged)
}

/// Renders a canonical Ginkgo v2-compatible JSON report from a [`ParsedReport`].
///
/// Used when an archived run originated from JUnit XML so the immutable archive
/// always includes a complete `report.json`.
pub fn render_canonical_ginkgo_json(report: &ParsedReport) -> Result<String, String> {
    #[derive(Serialize)]
    struct SyntheticFailure<'a> {
        #[serde(rename = "Message")]
        message: &'a str,
    }

    #[derive(Serialize)]
    struct SyntheticSpec<'a> {
        #[serde(rename = "ContainerHierarchyTexts")]
        container_hierarchy_texts: Vec<&'a str>,
        #[serde(rename = "LeafNodeType")]
        leaf_node_type: &'static str,
        #[serde(rename = "LeafNodeText")]
        leaf_node_text: &'a str,
        #[serde(rename = "State")]
        state: &'static str,
        #[serde(rename = "RunTime")]
        run_time: u64,
        #[serde(rename = "Failure", skip_serializing_if = "Option::is_none")]
        failure: Option<SyntheticFailure<'a>>,
    }

    #[derive(Serialize)]
    struct SyntheticSuiteConfig {
        #[serde(rename = "DryRun")]
        dry_run: bool,
    }

    #[derive(Serialize)]
    struct SyntheticSuite<'a> {
        #[serde(rename = "SuiteDescription")]
        suite_description: &'a str,
        #[serde(rename = "SuiteSucceeded")]
        suite_succeeded: bool,
        #[serde(rename = "SuiteConfig")]
        suite_config: SyntheticSuiteConfig,
        #[serde(rename = "SpecReports")]
        spec_reports: Vec<SyntheticSpec<'a>>,
    }

    let suite_succeeded = report.tests.iter().all(|t| {
        !matches!(
            t.outcome,
            ObservedOutcome::Failed | ObservedOutcome::Aborted
        )
    });
    let specs: Vec<SyntheticSpec<'_>> = report
        .tests
        .iter()
        .map(|t| SyntheticSpec {
            container_hierarchy_texts: Vec::new(),
            leaf_node_type: "It",
            leaf_node_text: &t.id,
            state: t.outcome.as_str(),
            run_time: t.duration_ms.saturating_mul(1_000_000),
            failure: t
                .failure_message
                .as_deref()
                .map(|message| SyntheticFailure { message }),
        })
        .collect();

    let suites = vec![SyntheticSuite {
        suite_description: &report.suite_name,
        suite_succeeded,
        suite_config: SyntheticSuiteConfig {
            dry_run: report.dry_run,
        },
        spec_reports: specs,
    }];

    serde_json::to_string_pretty(&suites)
        .map_err(|err| format!("failed to serialize canonical Ginkgo JSON report: {err}"))
}

/// Renders a canonical JUnit XML report from a [`ParsedReport`].
///
/// Used when an archived run originated from Ginkgo JSON so the immutable
/// archive always includes a complete `junit.xml`.
// `fmt::Write` on `String` is infallible.
#[allow(clippy::let_underscore_must_use)]
pub fn render_canonical_junit_xml(report: &ParsedReport) -> String {
    let failures = report
        .tests
        .iter()
        .filter(|t| {
            matches!(
                t.outcome,
                ObservedOutcome::Failed | ObservedOutcome::Aborted
            )
        })
        .count();
    let skipped = report
        .tests
        .iter()
        .filter(|t| {
            matches!(
                t.outcome,
                ObservedOutcome::Skipped | ObservedOutcome::Pending
            )
        })
        .count();

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites tests=\"{}\" failures=\"{failures}\" skipped=\"{skipped}\">",
        report.tests.len()
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{failures}\" skipped=\"{skipped}\">",
        escape_xml(&report.suite_name),
        report.tests.len()
    );
    if report.dry_run {
        out.push_str("    <properties>\n");
        out.push_str("      <property name=\"DryRun\" value=\"true\" />\n");
        out.push_str("    </properties>\n");
    }

    for test in &report.tests {
        let secs = (test.duration_ms as f64) / 1000.0;
        let escaped_name = escape_xml(&test.id);
        match test.outcome {
            ObservedOutcome::Passed => {
                let _ = writeln!(
                    out,
                    "    <testcase name=\"{escaped_name}\" time=\"{secs:.3}\" />"
                );
            }
            ObservedOutcome::Failed | ObservedOutcome::Aborted => {
                let msg = test
                    .failure_message
                    .as_deref()
                    .unwrap_or("conformance test failed");
                let escaped_msg = escape_xml(msg);
                let _ = writeln!(
                    out,
                    "    <testcase name=\"{escaped_name}\" time=\"{secs:.3}\">"
                );
                let _ = writeln!(
                    out,
                    "      <failure message=\"{escaped_msg}\">{escaped_msg}</failure>"
                );
                out.push_str("    </testcase>\n");
            }
            ObservedOutcome::Skipped | ObservedOutcome::Pending => {
                let _ = writeln!(
                    out,
                    "    <testcase name=\"{escaped_name}\" time=\"{secs:.3}\">"
                );
                out.push_str("      <skipped />\n");
                out.push_str("    </testcase>\n");
            }
        }
    }

    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

/// Allocates a fresh, never-clobbered directory `<archive_dir>/<run_id>` (or
/// `<archive_dir>/<run_id>-<n>` on collision).
pub fn create_unique_run_dir(
    archive_dir: &Path,
    base_run_id: &str,
) -> Result<(String, PathBuf), String> {
    fs::create_dir_all(archive_dir).map_err(|err| {
        format!(
            "failed to create archive root `{}`: {err}",
            archive_dir.display()
        )
    })?;

    let sanitized: String = base_run_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let stem = if sanitized.is_empty() {
        "run".to_owned()
    } else {
        sanitized
    };

    for attempt in 0u32..1000 {
        let candidate_id = if attempt == 0 {
            stem.clone()
        } else {
            format!("{stem}-{attempt}")
        };
        let candidate_path = archive_dir.join(&candidate_id);
        match fs::create_dir(&candidate_path) {
            Ok(()) => return Ok((candidate_id, candidate_path)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create run archive directory `{}`: {err}",
                    candidate_path.display()
                ));
            }
        }
    }

    Err(format!(
        "exhausted unique archive directory attempts under `{}` for `{stem}`",
        archive_dir.display()
    ))
}

/// Writes the 4 immutable archived run artifacts (`report.json`, `junit.xml`,
/// `summary.json`, `ledger-diff.json`) into `run_dir` and marks each artifact
/// file read-only.
pub fn write_archived_run(
    run_dir: &Path,
    report: &ParsedReport,
    raw_ginkgo_json: Option<&str>,
    raw_junit_xml: Option<&str>,
    evaluation: &RatchetEvaluation,
) -> Result<ArchivedRun, String> {
    fs::create_dir_all(run_dir).map_err(|err| {
        format!(
            "failed to ensure archive directory `{}`: {err}",
            run_dir.display()
        )
    })?;

    let report_json_path = run_dir.join("report.json");
    let junit_xml_path = run_dir.join("junit.xml");
    let summary_json_path = run_dir.join("summary.json");
    let ledger_diff_json_path = run_dir.join("ledger-diff.json");

    let json_content = match raw_ginkgo_json {
        Some(raw) => raw.to_owned(),
        None => render_canonical_ginkgo_json(report)?,
    };
    let junit_content = match raw_junit_xml {
        Some(raw) => raw.to_owned(),
        None => render_canonical_junit_xml(report),
    };
    let summary_content = serde_json::to_string_pretty(&evaluation.summary)
        .map_err(|err| format!("failed to serialize summary.json: {err}"))?;
    let diff_content = serde_json::to_string_pretty(&evaluation.diff)
        .map_err(|err| format!("failed to serialize ledger-diff.json: {err}"))?;

    write_immutable_file(&report_json_path, &json_content)?;
    write_immutable_file(&junit_xml_path, &junit_content)?;
    write_immutable_file(&summary_json_path, &summary_content)?;
    write_immutable_file(&ledger_diff_json_path, &diff_content)?;
    lock_archive_dir(run_dir)?;

    Ok(ArchivedRun {
        run_dir: run_dir.to_path_buf(),
        report_json: report_json_path,
        junit_xml: junit_xml_path,
        summary_json: summary_json_path,
        ledger_diff_json: ledger_diff_json_path,
    })
}

fn write_immutable_file(path: &Path, contents: &str) -> Result<(), String> {
    fs::write(path, contents)
        .map_err(|err| format!("failed to write artifact `{}`: {err}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).map_err(|err| {
            format!(
                "failed to set mode 0444 on artifact `{}`: {err}",
                path.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)
            .map_err(|err| format!("failed to stat artifact `{}`: {err}", path.display()))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).map_err(|err| {
            format!(
                "failed to mark artifact `{}` read-only: {err}",
                path.display()
            )
        })?;
    }
    Ok(())
}

fn lock_archive_dir(run_dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(run_dir, fs::Permissions::from_mode(0o555)).map_err(|err| {
            format!(
                "failed to set mode 0555 on archive directory `{}`: {err}",
                run_dir.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(run_dir)
            .map_err(|err| {
                format!(
                    "failed to stat archive directory `{}`: {err}",
                    run_dir.display()
                )
            })?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(run_dir, perms).map_err(|err| {
            format!(
                "failed to mark archive directory `{}` read-only: {err}",
                run_dir.display()
            )
        })?;
    }
    Ok(())
}

/// RAII guard that removes a newly created temporary or archive directory (and
/// any partially written read-only files inside it) unless explicitly disarmed
/// via [`ArchiveDirGuard::disarm`].
pub struct ArchiveDirGuard {
    path: PathBuf,
    armed: bool,
}

impl ArchiveDirGuard {
    /// Creates an armed cleanup guard for `path`.
    pub fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    /// Disarms the guard so `path` is preserved on drop.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Returns the guarded directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ArchiveDirGuard {
    fn drop(&mut self) {
        if self.armed {
            make_tree_writable_best_effort(&self.path);
            drop(fs::remove_dir_all(&self.path));
        }
    }
}

fn make_tree_writable_best_effort(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            drop(fs::set_permissions(path, fs::Permissions::from_mode(0o755)));
        }
        #[cfg(not(unix))]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            drop(fs::set_permissions(path, perms));
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_tree_writable_best_effort(&entry.path());
            }
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            drop(fs::set_permissions(path, fs::Permissions::from_mode(0o644)));
        }
        #[cfg(not(unix))]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            drop(fs::set_permissions(path, perms));
        }
    }
}

fn create_unique_temp_dir(prefix: &str) -> Result<ArchiveDirGuard, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let ts = current_unix_secs();
    for _ in 0..1000 {
        let seq = DRY_RUN_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("{prefix}-{pid}-{ts}-{seq}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(ArchiveDirGuard::new(candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temp dir `{}`: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted unique temp dir attempts under `{}`",
        base.display()
    ))
}

/// Runs unmodified upstream `e2e.test --ginkgo.dry-run` to capture a Ginkgo
/// JSON report of all `[Conformance]` tests.
pub fn run_e2e_dry_run(e2e_bin: &Path, focus: &str) -> Result<(ParsedReport, String), String> {
    let tmp_guard = create_unique_temp_dir("rustkube-e2e-dryrun")?;
    let json_path = tmp_guard.path().join("dry-run.json");
    let output = Command::new(e2e_bin)
        .args([
            "--ginkgo.dry-run",
            "--ginkgo.no-color",
            &format!("--ginkgo.focus={focus}"),
            &format!("--ginkgo.json-report={}", json_path.display()),
        ])
        .output()
        .map_err(|err| {
            format!(
                "failed to invoke `{}` for dry-run: {err}",
                e2e_bin.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "`{}` --ginkgo.dry-run failed ({}):\nstdout: {}\nstderr: {}",
            e2e_bin.display(),
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }

    if json_path.exists() {
        let raw_json = fs::read_to_string(&json_path).map_err(|err| {
            format!(
                "failed to read dry-run Ginkgo JSON `{}`: {err}",
                json_path.display()
            )
        })?;
        parse_ginkgo_json(&raw_json).map(|rep| (rep, raw_json))
    } else {
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        parse_e2e_dry_run_text(&stdout).map(|rep| (rep, stdout))
    }
}

type RunnerOutput = (Option<i32>, Option<String>, Option<String>);

fn run_e2e_backend(config: &RunConfig, run_dir: &Path) -> Result<RunnerOutput, String> {
    let raw_report_json_path = run_dir.join(".runner-report.json");
    let raw_junit_xml_path = run_dir.join(".runner-junit.xml");
    let args = build_e2e_args(config, &raw_report_json_path, &raw_junit_xml_path)?;
    let status = Command::new(&config.e2e_bin)
        .args(&args)
        .status()
        .map_err(|err| format!("failed to invoke `{}`: {err}", config.e2e_bin.display()))?;

    let json_raw = fs::read_to_string(&raw_report_json_path).ok();
    let junit_raw = fs::read_to_string(&raw_junit_xml_path).ok();
    // Best-effort cleanup of raw runner outputs (archived copies are written separately).
    drop(fs::remove_file(&raw_report_json_path));
    drop(fs::remove_file(&raw_junit_xml_path));

    Ok((status.code(), json_raw, junit_raw))
}

fn run_sonobuoy_backend(
    config: &RunConfig,
    args: &[String],
    run_dir: &Path,
) -> Result<RunnerOutput, String> {
    let status = Command::new(&config.sonobuoy_bin)
        .args(args)
        .status()
        .map_err(|err| {
            format!(
                "failed to invoke `{}`: {err}",
                config.sonobuoy_bin.display()
            )
        })?;

    if !status.success() {
        return Err(format!(
            "`{} run` exited with non-zero status {status}; refusing to invoke \
             `sonobuoy retrieve` to avoid ingesting stale artifacts from a prior run",
            config.sonobuoy_bin.display()
        ));
    }

    let tarball = run_dir.join("sonobuoy-results.tar.gz");
    let mut retrieve = Command::new(&config.sonobuoy_bin);
    retrieve.args(["retrieve", "--filename", "sonobuoy-results.tar.gz"]);
    if let Some(ref kubeconfig) = config.kubeconfig {
        retrieve.arg(format!("--kubeconfig={}", kubeconfig.display()));
    }
    retrieve.arg(run_dir);
    let retrieve_status = retrieve.status().map_err(|err| {
        format!(
            "failed to invoke `{} retrieve`: {err}",
            config.sonobuoy_bin.display()
        )
    })?;
    if !retrieve_status.success() {
        return Err(format!(
            "`sonobuoy retrieve` exited with status {retrieve_status}"
        ));
    }

    let extract_dir = run_dir.join(".sonobuoy-extract");
    fs::create_dir_all(&extract_dir).map_err(|err| {
        format!(
            "failed to create sonobuoy extract dir `{}`: {err}",
            extract_dir.display()
        )
    })?;
    let tar_status = Command::new("tar")
        .args(["-xzf"])
        .arg(&tarball)
        .arg("-C")
        .arg(&extract_dir)
        .status()
        .map_err(|err| format!("failed to extract sonobuoy tarball: {err}"))?;
    if !tar_status.success() {
        return Err(format!(
            "`tar -xzf` failed extracting sonobuoy results ({tar_status})"
        ));
    }

    let junit_raw = find_sonobuoy_junit(&extract_dir).and_then(|p| fs::read_to_string(p).ok());
    let json_raw = find_sonobuoy_json(&extract_dir).and_then(|p| fs::read_to_string(p).ok());
    // Best-effort cleanup of extracted Sonobuoy scratch files.
    drop(fs::remove_dir_all(&extract_dir));
    drop(fs::remove_file(&tarball));

    Ok((status.code(), json_raw, junit_raw))
}

/// Executes an end-to-end conformance run using unmodified `e2e.test` or
/// `sonobuoy`, enforces native Protobuf wire transport, evaluates the ratchet,
/// archives all 4 immutable run artifacts, and optionally promotes passing tests.
pub fn execute_conformance_run(
    config: &RunConfig,
) -> Result<(RatchetEvaluation, ArchivedRun), String> {
    validate_wire_content_type(&config.wire_content_type)?;
    audit_extra_args(config.runner, &config.extra_args)?;

    let baseline = ledger::load_ledger(&config.ledger_path)?;
    let base_violations = ledger::validate_ledger(&baseline);
    if !base_violations.is_empty() {
        let msgs: Vec<String> = base_violations.into_iter().map(|v| v.message).collect();
        return Err(format!(
            "ledger `{}` failed validation before run:\n  - {}",
            config.ledger_path.display(),
            msgs.join("\n  - ")
        ));
    }
    if baseline.tests.is_empty() {
        return Err(
            "baseline ledger has 0 conformance tests: refusing to run against an empty ledger \
             (run `cargo xtask conformance-ratchet sync` first)"
                .to_owned(),
        );
    }

    // Validate all runner arguments BEFORE creating any archive directory so
    // rejected invocations leave zero stray directories behind.
    let validated_sonobuoy_args = match config.runner {
        ConformanceRunner::E2e => {
            let _ = build_e2e_args(
                config,
                Path::new(".runner-report.json"),
                Path::new(".runner-junit.xml"),
            )?;
            None
        }
        ConformanceRunner::Sonobuoy => {
            Some(build_sonobuoy_args(config, &baseline.kubernetes_version)?)
        }
    };

    let unix_secs = current_unix_secs();
    let compact_ts = format_utc_compact(unix_secs);
    let iso_ts = format_utc_iso(unix_secs);
    let git_sha = detect_git_short_sha(&config.ledger_path);
    let default_run_id = format!("{compact_ts}-{git_sha}");
    let requested_run_id = config.run_id.as_deref().unwrap_or(&default_run_id);
    let (run_id, run_dir) = create_unique_run_dir(&config.archive_dir, requested_run_id)?;
    let mut run_dir_guard = ArchiveDirGuard::new(run_dir.clone());

    let (runner_exit_code, raw_ginkgo_json, raw_junit_xml) = match config.runner {
        ConformanceRunner::E2e => run_e2e_backend(config, &run_dir)?,
        ConformanceRunner::Sonobuoy => {
            let args = validated_sonobuoy_args
                .as_deref()
                .ok_or_else(|| "missing validated sonobuoy args".to_owned())?;
            run_sonobuoy_backend(config, args, &run_dir)?
        }
    };

    let parsed = match (raw_ginkgo_json.as_deref(), raw_junit_xml.as_deref()) {
        (Some(json), Some(xml)) => {
            let json_rep = parse_ginkgo_json(json)?;
            let junit_rep = parse_junit_xml(xml)?;
            merge_parsed_reports(json_rep, junit_rep)
        }
        (Some(json), None) => parse_ginkgo_json(json)?,
        (None, Some(xml)) => parse_junit_xml(xml)?,
        (None, None) => {
            return Err(format!(
                "conformance runner `{}` produced neither Ginkgo JSON nor JUnit XML (exit code {:?})",
                config.runner.as_str(),
                runner_exit_code
            ));
        }
    };

    let since_default = if git_sha != "nogit" {
        git_sha.clone()
    } else {
        format_utc_date(unix_secs)
    };
    let since_stamp = config.since.as_deref().unwrap_or(&since_default);

    let mut evaluation = evaluate_report(
        &baseline,
        &parsed,
        &EvaluationContext {
            promote: config.promote,
            since_stamp,
            run_id: &run_id,
            timestamp_utc: &iso_ts,
            git_sha: &git_sha,
            runner_label: config.runner.as_str(),
            runner_exit_code,
            scoped: config.scoped,
        },
    )?;

    let archived = write_archived_run(
        &run_dir,
        &parsed,
        raw_ginkgo_json.as_deref(),
        raw_junit_xml.as_deref(),
        &evaluation,
    )?;
    run_dir_guard.disarm();

    if evaluation.is_ok() && config.promote && evaluation.summary.promoted {
        let merged = apply_promotions_to_ledger(&config.ledger_path, &evaluation.diff.promotions)?;
        evaluation.updated_ledger = merged;
    }

    Ok((evaluation, archived))
}

fn find_sonobuoy_junit(root: &Path) -> Option<PathBuf> {
    let canonical = root.join("plugins/e2e/results/global/junit_01.xml");
    if canonical.exists() {
        return Some(canonical);
    }
    find_file_recursive(root, |p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("junit") && n.ends_with(".xml"))
    })
}

fn find_sonobuoy_json(root: &Path) -> Option<PathBuf> {
    let canonical = root.join("plugins/e2e/results/global/report.json");
    if canonical.exists() {
        return Some(canonical);
    }
    find_file_recursive(root, |p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "report.json")
    })
}

fn find_file_recursive<F>(dir: &Path, predicate: F) -> Option<PathBuf>
where
    F: Fn(&Path) -> bool + Copy,
{
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, predicate) {
                return Some(found);
            }
        } else if predicate(&path) {
            return Some(path);
        }
    }
    None
}

/// Builds the header comment block for a synced `conformance/ledger.toml`.
///
/// When `tarball_sha256` is `None` (or empty) and `kubernetes_version` matches
/// [`DEFAULT_KUBERNETES_VERSION`], defaults to
/// [`PINNED_KUBERNETES_TEST_TARBALL_SHA256`].
// `fmt::Write` on `String` is infallible.
#[allow(clippy::let_underscore_must_use)]
pub fn build_ledger_header(kubernetes_version: &str, tarball_sha256: Option<&str>) -> String {
    let mut header = ledger::DEFAULT_LEDGER_HEADER.to_owned();
    let _ = write!(
        header,
        "\n#\n# Upstream test suite source:\n#   Kubernetes {kubernetes_version} kubernetes-test-linux-amd64.tar.gz"
    );
    let effective_sha = tarball_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (kubernetes_version == DEFAULT_KUBERNETES_VERSION)
                .then_some(PINNED_KUBERNETES_TEST_TARBALL_SHA256)
        });
    if let Some(sha) = effective_sha {
        let _ = write!(header, "\n#   SHA256: {sha}");
    }
    header
}

/// Returns current UNIX epoch seconds (falls back to `0` if clock precedes epoch).
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Detects the short git commit SHA (`HEAD`) near `anchor_path`, returning `"nogit"` on failure.
pub fn detect_git_short_sha(anchor_path: &Path) -> String {
    let mut cmd = Command::new("git");
    if let Some(parent) = anchor_path.parent() {
        if !parent.as_os_str().is_empty() && parent.exists() {
            cmd.arg("-C").arg(parent);
        }
    }
    cmd.args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nogit".to_owned())
}

/// Formats UNIX seconds as compact UTC timestamp `YYYYMMDDTHHMMSSZ` (safe for directory names).
pub fn format_utc_compact(unix_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = split_utc_components(unix_secs);
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Formats UNIX seconds as ISO-8601 UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc_iso(unix_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = split_utc_components(unix_secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Formats UNIX seconds as ISO-8601 UTC date `YYYY-MM-DD`.
pub fn format_utc_date(unix_secs: u64) -> String {
    let (y, m, d, _, _, _) = split_utc_components(unix_secs);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Converts UNIX epoch seconds to UTC `(year, month, day, hour, minute, second)`
/// using Howard Hinnant's civil-from-days algorithm (zero external date crates).
fn split_utc_components(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let secs_of_day = (unix_secs % 86_400) as u32;
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;

    let z = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX - 719_468) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    if m <= 2 {
        y += 1;
    }
    (y, m, d, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_GINKGO_JSON: &str = r#"[
      {
        "SuiteDescription": "Kubernetes e2e suite",
        "SuiteSucceeded": false,
        "SpecReports": [
          {
            "ContainerHierarchyTexts": [],
            "LeafNodeType": "SynchronizedBeforeSuite",
            "LeafNodeText": "",
            "State": "passed",
            "RunTime": 5000000
          },
          {
            "ContainerHierarchyTexts": ["[sig-node]", "Pods"],
            "LeafNodeType": "It",
            "LeafNodeText": "should be submitted and removed [Conformance]",
            "State": "passed",
            "RunTime": 1250000000
          },
          {
            "ContainerHierarchyTexts": ["[sig-apps]", "Deployment"],
            "LeafNodeType": "It",
            "LeafNodeText": "deployment should support proportional scaling [Conformance]",
            "State": "failed",
            "RunTime": 300000000,
            "Failure": {
              "Message": "expected 3 replicas, got 2"
            }
          },
          {
            "ContainerHierarchyTexts": ["[sig-storage]", "Volumes"],
            "LeafNodeType": "It",
            "LeafNodeText": "non-conformance storage test [Slow]",
            "State": "skipped",
            "RunTime": 0
          }
        ]
      }
    ]"#;

    const SAMPLE_JUNIT_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Kubernetes e2e suite" tests="3" failures="1" skipped="1">
    <testcase name="[SynchronizedBeforeSuite]" time="0.100" />
    <testcase name="[It] [sig-node] Pods should be submitted and removed [Conformance]" time="1.250" />
    <testcase name="[It] [sig-apps] Deployment deployment should support proportional scaling &quot;v1&quot; [Conformance]" time="0.500">
      <failure message="assertion &lt;failed&gt;">expected 3 &amp; got 2</failure>
    </testcase>
    <testcase name="[It] [sig-network] Services should serve a basic endpoint [Conformance]" time="0.000">
      <skipped />
    </testcase>
  </testsuite>
</testsuites>
"#;

    #[test]
    fn parses_ginkgo_v2_json_and_filters_hooks() {
        let report = parse_ginkgo_json(SAMPLE_GINKGO_JSON).expect("parse ginkgo json");
        assert_eq!(report.format, ReportFormat::GinkgoJson);
        assert_eq!(report.suite_name, "Kubernetes e2e suite");
        assert_eq!(report.tests.len(), 3);
        assert_eq!(
            report.tests[0].id,
            "[sig-node] Pods should be submitted and removed [Conformance]"
        );
        assert_eq!(report.tests[0].outcome, ObservedOutcome::Passed);
        assert_eq!(report.tests[0].duration_ms, 1250);
        assert_eq!(report.tests[1].outcome, ObservedOutcome::Failed);
        assert_eq!(
            report.tests[1].failure_message.as_deref(),
            Some("expected 3 replicas, got 2")
        );
        assert_eq!(report.tests[2].outcome, ObservedOutcome::Skipped);
    }

    #[test]
    fn parses_junit_xml_with_entities_and_it_prefix() {
        let report = parse_junit_xml(SAMPLE_JUNIT_XML).expect("parse junit xml");
        assert_eq!(report.format, ReportFormat::JunitXml);
        assert_eq!(report.tests.len(), 3);
        assert_eq!(
            report.tests[0].id,
            "[sig-node] Pods should be submitted and removed [Conformance]"
        );
        assert_eq!(report.tests[0].outcome, ObservedOutcome::Passed);
        assert_eq!(
            report.tests[1].id,
            "[sig-apps] Deployment deployment should support proportional scaling \"v1\" [Conformance]"
        );
        assert_eq!(report.tests[1].outcome, ObservedOutcome::Failed);
        assert_eq!(
            report.tests[1].failure_message.as_deref(),
            Some("assertion <failed>")
        );
        assert_eq!(report.tests[2].outcome, ObservedOutcome::Skipped);
    }

    #[test]
    fn parses_dry_run_text_with_ansi_and_go_locations() {
        let dry_run = "\x1b[32m• [0.000 seconds]\x1b[0m\n\
[sig-api-machinery] CustomResourceDefinition\n\
/go/src/k8s.io/kubernetes/test/e2e/apimachinery/crd.go:42\n\
  should publish OpenAPI schema [Conformance]\n\
  /go/src/k8s.io/kubernetes/test/e2e/apimachinery/crd.go:88\n\
------------------------------\n\
S [0.000 seconds]\n\
[sig-node] Skipped Test\n\
  should be skipped\n\
------------------------------\n";

        let report = parse_e2e_dry_run_text(dry_run).expect("parse dry run text");
        assert_eq!(report.tests.len(), 1);
        assert_eq!(
            report.tests[0].id,
            "[sig-api-machinery] CustomResourceDefinition should publish OpenAPI schema [Conformance]"
        );
    }

    #[test]
    fn sync_populates_pending_with_deterministic_order_and_metadata() {
        let report = parse_ginkgo_json(SAMPLE_GINKGO_JSON).expect("parse ginkgo");
        let sync = sync_ledger(None, &report, "v1.38.0", true).expect("sync ledger");
        assert_eq!(sync.added, 2);
        assert_eq!(sync.ledger.tests.len(), 2);
        // Lexicographically sorted: `[sig-apps]` before `[sig-node]`
        assert_eq!(sync.ledger.tests[0].owner, "sig-apps");
        assert_eq!(sync.ledger.tests[0].track, "06-controllers");
        assert_eq!(sync.ledger.tests[0].status, TestStatus::Pending);
        assert_eq!(sync.ledger.tests[1].owner, "sig-node");
        assert_eq!(sync.ledger.tests[1].track, "07-kubelet-runtime");
        assert_eq!(sync.ledger.tests[1].status, TestStatus::Pending);
    }

    #[test]
    fn evaluate_detects_fail_skipped_and_missing_regressions() {
        let baseline = ConformanceLedger {
            schema_version: EXPECTED_SCHEMA_VERSION,
            kubernetes_version: "v1.38.0".to_owned(),
            wire_content_type: REQUIRED_WIRE_CONTENT_TYPE.to_owned(),
            tests: vec![
                TestEntry {
                    id: "[sig-apps] Deployment fails [Conformance]".to_owned(),
                    status: TestStatus::Pass,
                    track: "06-controllers".to_owned(),
                    owner: "sig-apps".to_owned(),
                    since: "abc1234".to_owned(),
                    notes: String::new(),
                },
                TestEntry {
                    id: "[sig-network] Service skipped [Conformance]".to_owned(),
                    status: TestStatus::Pass,
                    track: "08-networking".to_owned(),
                    owner: "sig-network".to_owned(),
                    since: "abc1234".to_owned(),
                    notes: String::new(),
                },
                TestEntry {
                    id: "[sig-node] Pod missing [Conformance]".to_owned(),
                    status: TestStatus::Pass,
                    track: "07-kubelet-runtime".to_owned(),
                    owner: "sig-node".to_owned(),
                    since: "abc1234".to_owned(),
                    notes: String::new(),
                },
                TestEntry {
                    id: "[sig-storage] Volume newly passing [Conformance]".to_owned(),
                    status: TestStatus::Pending,
                    track: "09-storage".to_owned(),
                    owner: "sig-storage".to_owned(),
                    since: String::new(),
                    notes: String::new(),
                },
            ],
        };

        let report = ParsedReport {
            format: ReportFormat::GinkgoJson,
            suite_name: "test".to_owned(),
            dry_run: false,
            tests: vec![
                ObservedTest {
                    id: "[sig-apps] Deployment fails [Conformance]".to_owned(),
                    outcome: ObservedOutcome::Failed,
                    duration_ms: 10,
                    failure_message: Some("boom".to_owned()),
                },
                ObservedTest {
                    id: "[sig-network] Service skipped [Conformance]".to_owned(),
                    outcome: ObservedOutcome::Skipped,
                    duration_ms: 0,
                    failure_message: None,
                },
                ObservedTest {
                    id: "[sig-storage] Volume newly passing [Conformance]".to_owned(),
                    outcome: ObservedOutcome::Passed,
                    duration_ms: 50,
                    failure_message: None,
                },
            ],
        };

        let eval = evaluate_report(
            &baseline,
            &report,
            &EvaluationContext {
                promote: true,
                since_stamp: "deadbeef",
                run_id: "20261203T000000Z-deadbeef",
                timestamp_utc: "2026-12-03T00:00:00Z",
                git_sha: "deadbeef",
                runner_label: "verify",
                runner_exit_code: None,
                scoped: false,
            },
        )
        .expect("evaluate");

        assert!(!eval.is_ok());
        assert_eq!(eval.summary.regression_count, 3);
        assert!(
            !eval.summary.promoted,
            "must not promote when regressions exist"
        );
        assert_eq!(
            eval.updated_ledger, baseline,
            "ledger must remain unmodified on regression"
        );
        assert!(
            eval.summary
                .regressions
                .iter()
                .any(|r| r.observed_status == "failed")
        );
        assert!(
            eval.summary
                .regressions
                .iter()
                .any(|r| r.observed_status == "skipped")
        );
        assert!(
            eval.summary
                .regressions
                .iter()
                .any(|r| r.observed_status == "missing")
        );
    }

    #[test]
    fn enforces_native_protobuf_and_rejects_reserved_extra_args() {
        assert!(validate_wire_content_type(REQUIRED_WIRE_CONTENT_TYPE).is_ok());
        assert!(validate_wire_content_type("application/json").is_err());

        // Direct e2e.test rejects help, wire overrides, dry-run, report-path hijacks, and --ginkgo.nodes.
        for bad in [
            vec!["-h"],
            vec!["--help"],
            vec!["-help"],
            vec!["help"],
            vec!["--kube-api-content-type=application/json"],
            vec!["--kube-api-content-type", "application/json"],
            vec!["--kube-api-content-type=application/vnd.kubernetes.protobuf"],
            vec!["--ginkgo.dry-run"],
            vec!["-ginkgo.dry-run"],
            vec!["--ginkgo.dry-run=true"],
            vec!["--ginkgo.json-report=/tmp/hijack.json"],
            vec!["--ginkgo.junit-report=/tmp/hijack.xml"],
            vec!["--ginkgo.nodes=4"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(str::to_owned).collect();
            assert!(
                audit_extra_args(ConformanceRunner::E2e, &owned).is_err(),
                "e2e must reject {owned:?}"
            );
        }
        assert!(
            audit_extra_args(
                ConformanceRunner::E2e,
                &["--provider=skeleton".to_owned(), "--ginkgo.v".to_owned()]
            )
            .is_ok()
        );

        // Sonobuoy rejects help, all overriding flags & short aliases, and E2E_* / wire tokens.
        for bad in [
            vec!["-h"],
            vec!["--help"],
            vec!["-help"],
            vec!["help"],
            vec!["--plugin-env=e2e.E2E_EXTRA_ARGS="],
            vec!["-plugin-env=e2e.E2E_EXTRA_ARGS=--kube-api-content-type=application/json"],
            vec!["--plugin-env", "e2e.E2E_FOCUS=foo"],
            vec!["--mode=quick"],
            vec!["-mode=quick"],
            vec!["--mode", "quick"],
            vec!["-m", "quick"],
            vec!["-m=quick"],
            vec!["-mquick"],
            vec!["--namespace=sonobuoy-test"],
            vec!["-namespace=sonobuoy-test"],
            vec!["-n", "sonobuoy-test"],
            vec!["-nsonobuoy-test"],
            vec!["--kubernetes-version=v1.36.0"],
            vec!["--kube-conformance-image=example.com/fake:latest"],
            vec!["--kube-conformance-image-version=v1.36.0"],
            vec!["--e2e-focus=foo"],
            vec!["--e2e-skip=bar"],
            vec!["--e2e-parallel=y"],
            vec!["--plugin=e2e"],
            vec!["-p=e2e"],
            vec!["--config=/tmp/evil.json"],
            vec!["--dry-run"],
            vec!["--wait=0"],
            vec!["--kubeconfig=/tmp/other"],
            vec!["--context=evil"],
            vec!["--dns-namespace=other"],
            vec!["--dns-pod-labels=app=evil"],
            vec!["e2e.E2E_EXTRA_ARGS=--foo"],
            vec!["E2E_DRYRUN=true"],
            vec!["E2E_FOCUS=foo"],
            vec!["E2E_SKIP=bar"],
            vec!["E2E_PARALLEL=false"],
            vec!["--kube-api-content-type=application/json"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(str::to_owned).collect();
            assert!(
                audit_extra_args(ConformanceRunner::Sonobuoy, &owned).is_err(),
                "sonobuoy must reject {owned:?}"
            );
        }
        assert!(
            audit_extra_args(ConformanceRunner::Sonobuoy, &["--timeout=7200".to_owned()]).is_ok()
        );
    }

    #[test]
    fn formats_utc_timestamps_accurately() {
        // 2026-12-03T19:45:30Z
        // Days from 1970-01-01 to 2026-12-03 = 20790
        let secs = 20_790 * 86_400 + 19 * 3600 + 45 * 60 + 30;
        assert_eq!(format_utc_compact(secs), "20261203T194530Z");
        assert_eq!(format_utc_iso(secs), "2026-12-03T19:45:30Z");
        assert_eq!(format_utc_date(secs), "2026-12-03");
    }
}
