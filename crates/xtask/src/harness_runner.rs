//! Parallel native-Rust runner for RustKube Tier-1 script, syntax, JSON, and
//! Python/shell harness verification suites.
//!
//! Replaces 80+ sequential subprocess launches in `scripts/ci-tier1.sh` with:
//! * Native in-process JSON validation via `serde_json` (zero Python spawns).
//! * A single batched `python3 -m py_compile` call per part (1 interpreter boot
//!   instead of ~28).
//! * Parallel `bash -n` checks across worker threads.
//! * A bounded multi-threaded worker pool (`std::thread::scope`) for all
//!   independent Python `unittest`, `--self-test`, and shell test suites,
//!   collecting output per job and printing results in deterministic
//!   declaration order.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Help text for `xtask harness-check`.
pub const USAGE: &str = "\
Usage: ./dev xtask harness-check [--part <lint|harness|all>] [--jobs <N>] [--root <dir>]

Runs all Tier-1 Python/shell/JSON harness checks in parallel across CPU cores:
  --part <lint|harness|all>  Which Tier-1 partition to run (default: all)
  --jobs <N>                 Max concurrent worker threads (default: available CPUs)
  --root <dir>               Repository root (default: .)
";

/// Which Tier-1 partition of harness checks to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessPart {
    /// Lightweight offline syntax/unit checks that run inside Tier-1 `lint`.
    Lint,
    /// Slower offline Python/shell harnesses that run inside Tier-1 `harness`.
    Harness,
    /// Both `lint` and `harness` suites in one parallel wave.
    All,
}

/// Parsed CLI options for `xtask harness-check`.
#[derive(Debug, Clone)]
pub struct Options {
    /// Partition to run.
    pub part: HarnessPart,
    /// Worker concurrency limit.
    pub jobs: usize,
    /// Repository root directory.
    pub root: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
        Self {
            part: HarnessPart::All,
            jobs: cpus.clamp(1, 16),
            root: PathBuf::from("."),
        }
    }
}

/// Parse CLI arguments for `xtask harness-check`. Returns `Ok(None)` on `--help`.
pub fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut opts = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args
            .get(i)
            .ok_or_else(|| "unexpected end of arguments".to_owned())?;
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg.as_str(), None),
        };
        let take_val =
            |idx: &mut usize, inline_v: Option<&str>, name: &str| -> Result<String, String> {
                if let Some(v) = inline_v {
                    *idx += 1;
                    return Ok(v.to_owned());
                }
                let next = args
                    .get(*idx + 1)
                    .ok_or_else(|| format!("{name} requires a value"))?;
                *idx += 2;
                Ok(next.clone())
            };
        match flag {
            "--part" => {
                let v = take_val(&mut i, inline, "--part")?;
                opts.part = match v.as_str() {
                    "lint" => HarnessPart::Lint,
                    "harness" => HarnessPart::Harness,
                    "all" => HarnessPart::All,
                    other => {
                        return Err(format!(
                            "invalid --part `{other}` (expected lint, harness, or all)"
                        ));
                    }
                };
            }
            "--jobs" | "-j" => {
                let v = take_val(&mut i, inline, "--jobs")?;
                let n: usize = v
                    .parse()
                    .map_err(|err| format!("invalid --jobs value `{v}`: {err}"))?;
                if n == 0 {
                    return Err("--jobs must be >= 1".to_owned());
                }
                opts.jobs = n;
            }
            "--root" => {
                opts.root = PathBuf::from(take_val(&mut i, inline, "--root")?);
            }
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown option `{other}` for `harness-check`")),
        }
    }
    Ok(Some(opts))
}

#[derive(Debug, Clone)]
enum JobKind {
    /// Validate JSON files directly in Rust via `serde_json`.
    JsonFiles(Vec<&'static str>),
    /// Run a single `python3 -m py_compile` across all listed `.py` files.
    PyCompileBatch(Vec<&'static str>),
    /// Run `bash -n` on a shell script.
    BashSyntax(String),
    /// Run an arbitrary command with optional extra env vars.
    Command {
        program: &'static str,
        args: Vec<String>,
        envs: Vec<(String, String)>,
        use_pycache: bool,
    },
}

#[derive(Debug, Clone)]
struct JobSpec {
    label: String,
    kind: JobKind,
    /// Heavier jobs are scheduled first (LPT scheduling) to minimize makespan.
    weight: u8,
}

#[derive(Debug)]
struct JobOutcome {
    index: usize,
    label: String,
    elapsed: Duration,
    exit_code: i32,
    output: String,
}

type LintCmdRow = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [(&'static str, &'static str)],
    u8,
);

type HarnessCmdRow = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [(&'static str, &'static str)],
    bool,
    u8,
);

const LINT_PY_FILES: &[&str] = &[
    "scripts/record-golden.py",
    "tools/kubectl-discovery/test_discovery.py",
    "tools/kubectl-crud/test_crud.py",
    "tools/kubectl-patch-edit/test_patch_edit.py",
    "tools/kubectl-watch/test_watch.py",
    "tools/kubectl-apply-client/test_apply_client.py",
    "tools/kubectl-apply-ssa/test_apply_ssa.py",
    "tools/kubectl-auth/test_auth.py",
    "tools/kubectl-table-and-negotiation/test_table_negotiation.py",
    "tools/kubectl-logs/test_logs.py",
    "tools/kubectl-krew-plugins/test_krew_plugins.py",
    "tools/kubectl-port-forward-proxy/test_port_forward_proxy.py",
    "tools/kubectl-rollout-scale-events/test_rollout_scale_events.py",
    "tools/kubectl-exec-attach-cp/test_exec_attach_cp.py",
    "tools/kubectl-core-green/run_core_green.py",
    "tools/kubectl-crd/test_crd.py",
    "tools/kubectl-top/test_top.py",
    "tools/kubectl-drain-cordon/test_kubectl_drain_cordon.py",
    "tools/kubectl-drain-cordon/test_unit.py",
    "tools/kubectl-top/test_release_server.py",
    "tools/kubectl-top/test_release_unit.py",
    "tools/kubectl-debug/test_kubectl_debug.py",
    "tools/kubectl-debug/test_unit.py",
    "tools/served-surface/test_served_surface.py",
    "tools/served-surface/record_upstream.py",
    "tools/metrics-server-apiservice/test_metrics_server_apiservice.py",
    "tools/metrics-server-apiservice/test_unit.py",
    "tools/metrics-server-apiservice/mutation_check.py",
    "tools/first-pod-single-node/oci_registry.py",
    "tools/single-node-crash-recovery/harness.py",
    "tools/single-node-crash-recovery/node_agent.py",
    "tools/single-node-crash-recovery/test_harness.py",
    "tools/coredns-stock/test_coredns_stock.py",
    "tools/coredns-stock/test_unit.py",
    "tools/helm-chart-installs/test_helm_chart_installs.py",
    "tools/helm-chart-installs/test_unit.py",
    "tools/kube-state-metrics/test_kube_state_metrics.py",
    "tools/kube-state-metrics/test_unit.py",
    "tools/apiserver-aggregation/test_apiserver_aggregation.py",
];

const LINT_BASH_SCRIPTS: &[&str] = &[
    "tools/e2e-extended/run-upstream-kind.sh",
    "tools/lib/build-rk.sh",
    "scripts/record-golden.sh",
    "tools/kubectl-discovery/run.sh",
    "tools/kubectl-crud/run.sh",
    "tools/kubectl-patch-edit/run.sh",
    "tools/kubectl-watch/run.sh",
    "tools/kubectl-apply-client/run.sh",
    "tools/kubectl-apply-ssa/run.sh",
    "tools/kubectl-auth/run.sh",
    "tools/kubectl-table-and-negotiation/run.sh",
    "tools/kubectl-logs/run.sh",
    "tools/kubectl-krew-plugins/run.sh",
    "tools/kubectl-port-forward-proxy/run.sh",
    "tools/kubectl-rollout-scale-events/run.sh",
    "tools/kubectl-exec-attach-cp/run.sh",
    "tools/kubectl-core-green/run.sh",
    "tools/kubectl-crd/run.sh",
    "tools/kubectl-top/run.sh",
    "tools/kubectl-debug/run.sh",
    "tools/served-surface/run.sh",
    "tools/controllers-workloads/run.sh",
    "tools/metrics-server-apiservice/run.sh",
    "tools/admission-psa-quota/run.sh",
    "tools/dra-device-taints/run.sh",
    "tools/first-pod-single-node/run.sh",
    "tools/single-node-crash-recovery/run.sh",
    "tools/coredns-stock/run.sh",
    "tools/helm-chart-installs/run.sh",
    "tools/kube-state-metrics/run.sh",
    "tools/apiserver-aggregation/run.sh",
];

const LINT_UNIT_CMDS: &[LintCmdRow] = &[
    (
        "baseline-harness unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/baseline-harness/test_measure.py",
        ],
        &[],
        5,
    ),
    (
        "quickstart-gate unit tests",
        "python3",
        &["-m", "unittest", "tools/quickstart-gate/test_unit.py"],
        &[],
        5,
    ),
    (
        "e2e-extended unit tests",
        "python3",
        &["-m", "unittest", "tools/e2e-extended/test_unit.py"],
        &[],
        5,
    ),
    (
        "e2e-node unit tests",
        "python3",
        &["-m", "unittest", "tools/e2e-node/test_unit.py"],
        &[],
        5,
    ),
    (
        "F-300 device-plugin fixture offline tests",
        "python3",
        &[
            "-m",
            "unittest",
            "tools/f300-device-plugin-e2e/test_unit.py",
        ],
        &[],
        5,
    ),
    (
        "mutants ratchet unit tests",
        "python3",
        &["-m", "unittest", "tools/mutants/test_unit.py"],
        &[],
        5,
    ),
    (
        "build-rk helper unit tests (fake cargo)",
        "python3",
        &["-m", "unittest", "-v", "tools/lib/test_build_rk.py"],
        &[],
        5,
    ),
    (
        "kubectl-krew-plugins self-test",
        "python3",
        &[
            "tools/kubectl-krew-plugins/test_krew_plugins.py",
            "--self-test",
        ],
        &[],
        5,
    ),
    (
        "kubectl-krew-plugins self-test (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "tools/kubectl-krew-plugins/test_krew_plugins.py",
            "--self-test",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "kubectl-core-green unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-core-green/test_core_green.py",
        ],
        &[],
        6,
    ),
    (
        "kubectl-core-green unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-core-green/test_core_green.py",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        6,
    ),
    (
        "kubectl-drain-cordon unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-drain-cordon/test_unit.py",
        ],
        &[],
        5,
    ),
    (
        "kubectl-drain-cordon unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-drain-cordon/test_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "kubectl-top release unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-top/test_release_unit.py",
        ],
        &[],
        5,
    ),
    (
        "kubectl-top release unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-top/test_release_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "kubectl-top release unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubectl-top/test_release_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "2")],
        5,
    ),
    (
        "kubectl-debug unit tests",
        "python3",
        &["-m", "unittest", "-v", "tools/kubectl-debug/test_unit.py"],
        &[],
        5,
    ),
    (
        "kubectl-debug unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &["-m", "unittest", "-v", "tools/kubectl-debug/test_unit.py"],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "served-surface unit tests (fixture + comparison)",
        "python3",
        &["-m", "unittest", "-v", "tools/served-surface/test_unit.py"],
        &[],
        5,
    ),
    (
        "controllers-workloads self-test",
        "python3",
        &[
            "tools/controllers-workloads/test_controllers_workloads.py",
            "--self-test",
        ],
        &[],
        5,
    ),
    (
        "controllers-workloads self-test (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "tools/controllers-workloads/test_controllers_workloads.py",
            "--self-test",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "metrics-server-apiservice unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-v",
            "-s",
            "tools/metrics-server-apiservice",
            "-p",
            "test_unit.py",
        ],
        &[],
        6,
    ),
    (
        "metrics-server-apiservice unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-v",
            "-s",
            "tools/metrics-server-apiservice",
            "-p",
            "test_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "2")],
        6,
    ),
    (
        "metrics-server-apiservice mutation check",
        "python3",
        &["tools/metrics-server-apiservice/mutation_check.py"],
        &[],
        7,
    ),
    (
        "admission-psa-quota self-test",
        "tools/admission-psa-quota/run.sh",
        &["--self-test"],
        &[],
        5,
    ),
    (
        "admission-psa-quota self-test (PYTHONOPTIMIZE=1)",
        "tools/admission-psa-quota/run.sh",
        &["--self-test"],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "dra-device-taints self-test",
        "tools/dra-device-taints/run.sh",
        &["--self-test"],
        &[],
        5,
    ),
    (
        "dra-device-taints self-test (PYTHONOPTIMIZE=1)",
        "tools/dra-device-taints/run.sh",
        &["--self-test"],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "single-node-crash-recovery unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/single-node-crash-recovery/test_harness.py",
        ],
        &[],
        5,
    ),
    (
        "coredns-stock unit tests",
        "python3",
        &["-m", "unittest", "-v", "tools/coredns-stock/test_unit.py"],
        &[],
        5,
    ),
    (
        "coredns-stock unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &["-m", "unittest", "-v", "tools/coredns-stock/test_unit.py"],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "helm-chart-installs unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/helm-chart-installs/test_unit.py",
        ],
        &[],
        5,
    ),
    (
        "helm-chart-installs unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/helm-chart-installs/test_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "kube-state-metrics unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/kube-state-metrics",
            "-p",
            "test_unit.py",
            "-v",
        ],
        &[],
        6,
    ),
    (
        "kube-state-metrics unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/kube-state-metrics",
            "-p",
            "test_unit.py",
            "-v",
        ],
        &[("PYTHONOPTIMIZE", "2")],
        6,
    ),
    (
        "apiserver-aggregation self-test",
        "python3",
        &[
            "tools/apiserver-aggregation/test_apiserver_aggregation.py",
            "--self-test",
        ],
        &[],
        5,
    ),
    (
        "apiserver-aggregation self-test (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "tools/apiserver-aggregation/test_apiserver_aggregation.py",
            "--self-test",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        5,
    ),
    (
        "apiserver-aggregation self-test (PYTHONOPTIMIZE=2)",
        "python3",
        &[
            "tools/apiserver-aggregation/test_apiserver_aggregation.py",
            "--self-test",
        ],
        &[("PYTHONOPTIMIZE", "2")],
        5,
    ),
];

fn lint_jobs() -> Vec<JobSpec> {
    let mut jobs = vec![
        JobSpec {
            label: "lint JSON manifests (native serde_json)".to_owned(),
            kind: JobKind::JsonFiles(vec!["tools/kubectl-krew-plugins/pins.json"]),
            weight: 1,
        },
        JobSpec {
            label: format!("lint python syntax batch ({} files)", LINT_PY_FILES.len()),
            kind: JobKind::PyCompileBatch(LINT_PY_FILES.to_vec()),
            weight: 3,
        },
    ];

    for s in LINT_BASH_SCRIPTS {
        jobs.push(JobSpec {
            label: format!("{s} syntax check"),
            kind: JobKind::BashSyntax((*s).to_owned()),
            weight: 1,
        });
    }

    for (label, prog, args, envs, weight) in LINT_UNIT_CMDS {
        jobs.push(JobSpec {
            label: (*label).to_owned(),
            kind: JobKind::Command {
                program: prog,
                args: args.iter().map(|s| (*s).to_owned()).collect(),
                envs: envs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                use_pycache: true,
            },
            weight: *weight,
        });
    }
    jobs
}

struct ShardedSuite<'a> {
    label_prefix: &'a str,
    rel_dir: &'a str,
    extra_envs: &'a [(&'a str, &'a str)],
    num_shards: usize,
    mutation_shards: usize,
    weight: u8,
}

/// Discover top-level `unittest.TestCase` subclasses in `<dir>/test_unit.py`.
fn discover_unittest_classes(test_file: &Path, split_mutations: bool) -> (Vec<String>, bool) {
    let mut classes = Vec::new();
    let mut has_test_mutations = false;
    if let Ok(src) = fs::read_to_string(test_file) {
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("class ") else {
                continue;
            };
            let Some((name, bases_rest)) = rest.split_once('(') else {
                continue;
            };
            let name = name.trim();
            let bases = bases_rest.split(')').next().unwrap_or("");
            if name != "TmpCase"
                && !name.starts_with('_')
                && (bases.contains("TestCase") || bases.contains("TmpCase"))
            {
                if split_mutations && name == "TestMutations" {
                    has_test_mutations = true;
                } else {
                    classes.push(name.to_owned());
                }
            }
        }
    }
    (classes, has_test_mutations)
}

/// Discover top-level `unittest.TestCase` subclasses in `<dir>/test_unit.py`
/// and shard them into `num_shards` parallel `python3 -m unittest` jobs so
/// multi-minute serial Python suites run across all CPU cores without
/// over-sharding low-core CI runners.
fn push_sharded_unittest_jobs(
    jobs: &mut Vec<JobSpec>,
    root: &Path,
    suite: &ShardedSuite<'_>,
    max_workers: usize,
) {
    let ShardedSuite {
        label_prefix,
        rel_dir,
        extra_envs,
        num_shards,
        mutation_shards,
        weight,
    } = *suite;
    let shard_cap = (max_workers / 2).max(1);
    let num_shards = num_shards.min(shard_cap);
    let mutation_shards = if mutation_shards > 1 {
        mutation_shards.min(shard_cap.max(2))
    } else {
        mutation_shards
    };
    let suite_dir = root.join(rel_dir);
    let (classes, has_test_mutations) =
        discover_unittest_classes(&suite_dir.join("test_unit.py"), mutation_shards > 1);

    let py_path = suite_dir.to_string_lossy().into_owned();
    if has_test_mutations {
        for shard_idx in 0..mutation_shards {
            let mut envs: Vec<(String, String)> = extra_envs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            envs.push(("PYTHONPATH".to_owned(), py_path.clone()));
            envs.push((
                "RK_MUTATION_SHARD".to_owned(),
                format!("{shard_idx}/{mutation_shards}"),
            ));
            jobs.push(JobSpec {
                label: format!(
                    "{label_prefix} [TestMutations {}/{mutation_shards}]",
                    shard_idx + 1
                ),
                kind: JobKind::Command {
                    program: "python3",
                    args: vec![
                        "-m".to_owned(),
                        "unittest".to_owned(),
                        "-v".to_owned(),
                        "test_unit.TestMutations".to_owned(),
                    ],
                    envs,
                    use_pycache: true,
                },
                weight: weight.saturating_add(4),
            });
        }
    }

    if classes.is_empty() && has_test_mutations {
        return;
    }

    if classes.len() <= 1 || num_shards <= 1 {
        let mut envs: Vec<(String, String)> = extra_envs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        envs.shrink_to_fit();
        jobs.push(JobSpec {
            label: label_prefix.to_owned(),
            kind: JobKind::Command {
                program: "python3",
                args: vec![
                    "-m".to_owned(),
                    "unittest".to_owned(),
                    "discover".to_owned(),
                    "-v".to_owned(),
                    "-s".to_owned(),
                    rel_dir.to_owned(),
                    "-p".to_owned(),
                    "test_unit.py".to_owned(),
                ],
                envs,
                use_pycache: true,
            },
            weight,
        });
        return;
    }

    let shards = num_shards.min(classes.len());
    let mut buckets: Vec<Vec<String>> = vec![Vec::new(); shards];
    for (idx, cls) in classes.into_iter().enumerate() {
        if let Some(bucket) = buckets.get_mut(idx % shards) {
            bucket.push(format!("test_unit.{cls}"));
        }
    }
    for (shard_idx, targets) in buckets.into_iter().enumerate() {
        if targets.is_empty() {
            continue;
        }
        let mut args = vec!["-m".to_owned(), "unittest".to_owned(), "-v".to_owned()];
        args.extend(targets);
        let mut envs: Vec<(String, String)> = extra_envs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        envs.push(("PYTHONPATH".to_owned(), py_path.clone()));
        jobs.push(JobSpec {
            label: format!("{label_prefix} [shard {}/{shards}]", shard_idx + 1),
            kind: JobKind::Command {
                program: "python3",
                args,
                envs,
                use_pycache: true,
            },
            weight,
        });
    }
}

const HARNESS_PY_FILES: &[&str] = &[
    "tools/quickstart-gate/recovery.py",
    "tools/forge-pgo/forge_pgo.py",
    "tools/idle-layout/trace_idle.py",
    "tools/idle-layout/test_trace_idle.py",
    "tools/forge-pgo/test_unit.py",
    "tools/bench-cargo-vs-forge/bench.py",
    "tools/bench-cargo-vs-forge/report.py",
    "tools/bench-cargo-vs-forge/test_unit.py",
    "tools/sonobuoy-quick/test_sonobuoy_quick.py",
    "tools/sonobuoy-quick/test_unit.py",
    "tools/seaweedfs-csi/test_seaweedfs_csi.py",
    "tools/seaweedfs-csi/test_unit.py",
    "tools/ha-chaos/test_ha_chaos.py",
    "tools/ha-chaos/test_unit.py",
    "tools/ha-disk-soak/guard.py",
    "tools/ha-disk-soak/soak.py",
    "tools/ha-disk-soak/test_unit.py",
    "tools/ha-dr-rehearsal/helpers.py",
    "tools/ha-dr-rehearsal/rehearse.py",
    "tools/ha-dr-rehearsal/test_unit.py",
    "tools/server-ha/test_server_ha.py",
    "tools/csi-local/test_csi_local.py",
    "tools/csi-local/test_unit.py",
    "tools/kubelet-advanced/test_kubelet_advanced.py",
    "tools/kubelet-advanced/test_unit.py",
    "tools/upgrade-rollback-format/test_upgrade_rollback.py",
    "tools/upgrade-rollback-format/format_inspect.py",
    "tools/upgrade-rollback-format/test_unit.py",
    "tools/apf/test_apf.py",
    "tools/apiserver-node-proxy/test_apiserver_node_proxy.py",
    "tools/release-artifact-qualify/qualify_artifact.py",
    "tools/release-artifact-qualify/test_unit.py",
    "tools/release-artifact-qualify/fake_server_single.py",
    "tools/release-artifact-qualify/mutation_check.py",
];

const HARNESS_BASH_SCRIPTS: &[&str] = &[
    "tools/sonobuoy-quick/run.sh",
    "tools/certify/build.sh",
    "tools/certify/freeze.sh",
    "tools/certify/certify-2n.sh",
    "tools/seaweedfs-csi/run.sh",
    "tools/ha-chaos/run.sh",
    "tools/ha-disk-soak/run.sh",
    "tools/ha-dr-rehearsal/run.sh",
    "tools/server-ha/run.sh",
    "tools/csi-local/run.sh",
    "tools/kubelet-advanced/run.sh",
    "tools/upgrade-rollback-format/run.sh",
    "tools/apf/run.sh",
    "tools/k3s-corpus-roundtrip/run.sh",
    "tools/k3s-crd-corpus-offline/run.sh",
    "tools/etcd-robustness-k8s/run.sh",
    "tools/controller-runtime-operator/run.sh",
    "tools/apiserver-node-proxy/run.sh",
    "scripts/verify-crate.sh",
    "tools/release-artifact-qualify/run.sh",
];

const HARNESS_UNIT_CMDS: &[HarnessCmdRow] = &[
    (
        "operator docs and links",
        "python3",
        &["-m", "unittest", "tools/dashboard/test_render_docs.py"],
        &[],
        true,
        6,
    ),
    (
        "dashboard collector and bench publisher tests",
        "python3",
        &[
            "-m",
            "unittest",
            "tools/dashboard/test_collect.py",
            "tools/dashboard/test_fetch_bench_report.py",
        ],
        &[],
        true,
        6,
    ),
    (
        "isolated CI phase and budget tests",
        "bash",
        &["scripts/test-ci-tier1.sh"],
        &[],
        false,
        7,
    ),
    (
        "load-test unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/load-test",
            "-p",
            "test_load_test.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "ha-disk-soak unit tests",
        "python3",
        &["-m", "unittest", "-v", "tools/ha-disk-soak/test_unit.py"],
        &[],
        true,
        5,
    ),
    (
        "ha-disk-soak unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &["-m", "unittest", "-v", "tools/ha-disk-soak/test_unit.py"],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        5,
    ),
    (
        "forge-pgo unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/forge-pgo",
            "-p",
            "test_unit.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "idle-layout unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/idle-layout",
            "-p",
            "test_trace_idle.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "bench-cargo-vs-forge unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/bench-cargo-vs-forge",
            "-p",
            "test_unit.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "Colab job routing and result tests",
        "python3",
        &[
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/colab-offload",
            "-p",
            "test_unit.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "ClusterLoader2 unit tests",
        "python3",
        &["-IB", "tools/clusterloader2/test_unit.py"],
        &[],
        false,
        5,
    ),
    (
        "serial conformance evidence and release gates",
        "python3",
        &["-IB", "tools/certify/test_unit.py"],
        &[],
        false,
        6,
    ),
    (
        "serial conformance evidence under -OO",
        "python3",
        &["-IBOO", "tools/certify/test_unit.py"],
        &[],
        false,
        6,
    ),
    (
        "ha-chaos unit tests",
        "python3",
        &["-m", "unittest", "-v", "tools/ha-chaos/test_unit.py"],
        &[],
        true,
        6,
    ),
    (
        "ha-chaos unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &["-m", "unittest", "-v", "tools/ha-chaos/test_unit.py"],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        6,
    ),
    (
        "ha-dr-rehearsal unit tests",
        "python3",
        &["-m", "unittest", "-v", "tools/ha-dr-rehearsal/test_unit.py"],
        &[],
        true,
        4,
    ),
    (
        "ha-dr-rehearsal unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &["-m", "unittest", "-v", "tools/ha-dr-rehearsal/test_unit.py"],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        4,
    ),
    (
        "server-ha self-test",
        "python3",
        &["tools/server-ha/test_server_ha.py", "--self-test"],
        &[],
        true,
        5,
    ),
    (
        "server-ha self-test (PYTHONOPTIMIZE=2)",
        "python3",
        &["tools/server-ha/test_server_ha.py", "--self-test"],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        5,
    ),
    (
        "csi-local unit tests",
        "python3",
        &["-m", "unittest", "-v", "tools/csi-local/test_unit.py"],
        &[],
        true,
        6,
    ),
    (
        "csi-local unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &["-m", "unittest", "-v", "tools/csi-local/test_unit.py"],
        &[("PYTHONOPTIMIZE", "1")],
        true,
        6,
    ),
    (
        "csi-local unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &["-m", "unittest", "-v", "tools/csi-local/test_unit.py"],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        6,
    ),
    (
        "kubelet-advanced unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubelet-advanced/test_unit.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "kubelet-advanced unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/kubelet-advanced/test_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        true,
        5,
    ),
    (
        "import-snapshot self-test",
        "tools/import-snapshot/run.sh",
        &["--self-test"],
        &[],
        true,
        5,
    ),
    (
        "upgrade-rollback-format unit tests",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/upgrade-rollback-format/test_unit.py",
        ],
        &[],
        true,
        5,
    ),
    (
        "upgrade-rollback-format unit tests (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/upgrade-rollback-format/test_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        true,
        5,
    ),
    (
        "upgrade-rollback-format unit tests (PYTHONOPTIMIZE=2)",
        "python3",
        &[
            "-m",
            "unittest",
            "-v",
            "tools/upgrade-rollback-format/test_unit.py",
        ],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        5,
    ),
    (
        "apf gate self-test",
        "python3",
        &["tools/apf/test_apf.py", "--self-test"],
        &[],
        true,
        5,
    ),
    (
        "apf gate self-test (PYTHONOPTIMIZE=1)",
        "python3",
        &["tools/apf/test_apf.py", "--self-test"],
        &[("PYTHONOPTIMIZE", "1")],
        true,
        5,
    ),
    (
        "apiserver-node-proxy self-test",
        "python3",
        &[
            "tools/apiserver-node-proxy/test_apiserver_node_proxy.py",
            "--self-test",
        ],
        &[],
        true,
        5,
    ),
    (
        "apiserver-node-proxy self-test (PYTHONOPTIMIZE=1)",
        "python3",
        &[
            "tools/apiserver-node-proxy/test_apiserver_node_proxy.py",
            "--self-test",
        ],
        &[("PYTHONOPTIMIZE", "1")],
        true,
        5,
    ),
    (
        "apiserver-node-proxy self-test (PYTHONOPTIMIZE=2)",
        "python3",
        &[
            "tools/apiserver-node-proxy/test_apiserver_node_proxy.py",
            "--self-test",
        ],
        &[("PYTHONOPTIMIZE", "2")],
        true,
        5,
    ),
    (
        "development and release tool routing",
        "bash",
        &["scripts/test-dev.sh"],
        &[],
        false,
        7,
    ),
    (
        "development toolchain setup",
        "bash",
        &["scripts/test-dev-setup.sh"],
        &[],
        false,
        7,
    ),
];

const SHARDED_HARNESS_SUITES: &[ShardedSuite<'static>] = &[
    ShardedSuite {
        label_prefix: "sonobuoy-quick unit tests (PYTHONOPTIMIZE=0)",
        rel_dir: "tools/sonobuoy-quick",
        extra_envs: &[("PYTHONOPTIMIZE", "0")],
        num_shards: 8,
        mutation_shards: 0,
        weight: 12,
    },
    ShardedSuite {
        label_prefix: "sonobuoy-quick unit tests (PYTHONOPTIMIZE=1)",
        rel_dir: "tools/sonobuoy-quick",
        extra_envs: &[("PYTHONOPTIMIZE", "1")],
        num_shards: 8,
        mutation_shards: 0,
        weight: 12,
    },
    ShardedSuite {
        label_prefix: "seaweedfs-csi unit + mutation tests (PYTHONOPTIMIZE=0)",
        rel_dir: "tools/seaweedfs-csi",
        extra_envs: &[("PYTHONOPTIMIZE", "0")],
        num_shards: 4,
        mutation_shards: 6,
        weight: 12,
    },
    ShardedSuite {
        label_prefix: "seaweedfs-csi unit + mutation tests (PYTHONOPTIMIZE=2)",
        rel_dir: "tools/seaweedfs-csi",
        extra_envs: &[("PYTHONOPTIMIZE", "2")],
        num_shards: 4,
        mutation_shards: 6,
        weight: 12,
    },
    ShardedSuite {
        label_prefix: "release-artifact-qualify unit tests",
        rel_dir: "tools/release-artifact-qualify",
        extra_envs: &[("RK_QUALIFY_SKIP_MUTATION", "1")],
        num_shards: 6,
        mutation_shards: 0,
        weight: 11,
    },
];

fn harness_jobs(root: &Path, max_workers: usize) -> Vec<JobSpec> {
    let mut jobs = vec![
        JobSpec {
            label: "harness JSON manifests (native serde_json)".to_owned(),
            kind: JobKind::JsonFiles(vec![
                "tools/etcd-robustness-k8s/versions.json",
                "tools/etcd-robustness-k8s/failpoints_manifest.json",
            ]),
            weight: 1,
        },
        JobSpec {
            label: format!(
                "harness python syntax batch ({} files)",
                HARNESS_PY_FILES.len()
            ),
            kind: JobKind::PyCompileBatch(HARNESS_PY_FILES.to_vec()),
            weight: 3,
        },
    ];

    for s in HARNESS_BASH_SCRIPTS {
        jobs.push(JobSpec {
            label: format!("{s} syntax check"),
            kind: JobKind::BashSyntax((*s).to_owned()),
            weight: 1,
        });
    }

    let cl2_dir = root.join("tools/clusterloader2");
    if let Ok(entries) = fs::read_dir(&cl2_dir) {
        let mut sh_paths: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("sh") {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| format!("tools/clusterloader2/{n}"))
                } else {
                    None
                }
            })
            .collect();
        sh_paths.sort();
        for p in sh_paths {
            jobs.push(JobSpec {
                label: format!("{p} syntax check"),
                kind: JobKind::BashSyntax(p),
                weight: 1,
            });
        }
    }

    for suite in SHARDED_HARNESS_SUITES {
        push_sharded_unittest_jobs(&mut jobs, root, suite, max_workers);
    }

    for (label, prog, args, envs, use_pycache, weight) in HARNESS_UNIT_CMDS {
        jobs.push(JobSpec {
            label: (*label).to_owned(),
            kind: JobKind::Command {
                program: prog,
                args: args.iter().map(|s| (*s).to_owned()).collect(),
                envs: envs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                use_pycache: *use_pycache,
            },
            weight: *weight,
        });
    }
    jobs
}

fn execute_job(root: &Path, cache_root: &Path, index: usize, spec: &JobSpec) -> JobOutcome {
    let start = Instant::now();
    match &spec.kind {
        JobKind::JsonFiles(files) => {
            let mut errs = Vec::new();
            for rel in files {
                let p = root.join(rel);
                match fs::read_to_string(&p) {
                    Ok(txt) => {
                        if let Err(e) = serde_json::from_str::<serde_json::Value>(&txt) {
                            errs.push(format!("{rel}: invalid JSON: {e}"));
                        }
                    }
                    Err(e) => errs.push(format!("{rel}: read error: {e}")),
                }
            }
            JobOutcome {
                index,
                label: spec.label.clone(),
                elapsed: start.elapsed(),
                exit_code: if errs.is_empty() { 0 } else { 1 },
                output: errs.join("\n"),
            }
        }
        JobKind::PyCompileBatch(files) => {
            let pycache = cache_root.join(format!("job-{index}"));
            let mut cmd = Command::new("python3");
            cmd.current_dir(root)
                .env("PYTHONPYCACHEPREFIX", &pycache)
                .args(["-m", "py_compile"]);
            for f in files {
                cmd.arg(f);
            }
            run_capture(index, &spec.label, start, cmd)
        }
        JobKind::BashSyntax(script) => {
            let mut cmd = Command::new("bash");
            cmd.current_dir(root).args(["-n", script.as_str()]);
            run_capture(index, &spec.label, start, cmd)
        }
        JobKind::Command {
            program,
            args,
            envs,
            use_pycache,
        } => {
            let mut cmd = Command::new(program);
            cmd.current_dir(root).args(args);
            if *use_pycache {
                let pycache = cache_root.join(format!("job-{index}"));
                cmd.env("PYTHONPYCACHEPREFIX", &pycache);
            }
            for (k, v) in envs {
                cmd.env(k, v);
            }
            run_capture(index, &spec.label, start, cmd)
        }
    }
}

fn run_capture(index: usize, label: &str, start: Instant, mut cmd: Command) -> JobOutcome {
    match cmd.output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(1);
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            JobOutcome {
                index,
                label: label.to_owned(),
                elapsed: start.elapsed(),
                exit_code: code,
                output: combined,
            }
        }
        Err(e) => JobOutcome {
            index,
            label: label.to_owned(),
            elapsed: start.elapsed(),
            exit_code: 127,
            output: format!("failed to spawn command: {e}"),
        },
    }
}

/// Execute the selected Tier-1 harness partition in parallel and return a summary.
pub fn run(opts: &Options) -> Result<String, String> {
    let root = fs::canonicalize(&opts.root)
        .map_err(|e| format!("failed to resolve root `{}`: {e}", opts.root.display()))?;

    let mut jobs = Vec::new();
    match opts.part {
        HarnessPart::Lint => jobs.extend(lint_jobs()),
        HarnessPart::Harness => jobs.extend(harness_jobs(&root, opts.jobs)),
        HarnessPart::All => {
            jobs.extend(lint_jobs());
            jobs.extend(harness_jobs(&root, opts.jobs));
        }
    }

    let total_jobs = jobs.len();
    // Longest-processing-time-first (LPT) schedule order for minimal wall-clock tail.
    let mut schedule: Vec<usize> = (0..total_jobs).collect();
    schedule.sort_by(|&a, &b| {
        let wa = jobs.get(a).map_or(0, |j| j.weight);
        let wb = jobs.get(b).map_or(0, |j| j.weight);
        wb.cmp(&wa).then_with(|| a.cmp(&b))
    });

    let unique = format!(
        "rk-harness-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let cache_root = env::temp_dir().join(unique);
    fs::create_dir_all(&cache_root).map_err(|e| {
        format!(
            "failed to create pycache dir `{}`: {e}",
            cache_root.display()
        )
    })?;

    let wall_start = Instant::now();
    let cursor = AtomicUsize::new(0);
    let outcomes: Mutex<Vec<JobOutcome>> = Mutex::new(Vec::with_capacity(total_jobs));
    let workers = opts.jobs.min(total_jobs).max(1);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let pos = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some(&job_idx) = schedule.get(pos) else {
                        break;
                    };
                    let Some(spec) = jobs.get(job_idx) else {
                        break;
                    };
                    let out = execute_job(&root, &cache_root, job_idx, spec);
                    if let Ok(mut guard) = outcomes.lock() {
                        guard.push(out);
                    }
                }
            });
        }
    });

    drop(fs::remove_dir_all(&cache_root));

    let mut results = outcomes
        .into_inner()
        .map_err(|err| format!("harness worker mutex poisoned: {err}"))?;
    results.sort_by_key(|r| r.index);

    let mut failures = Vec::new();
    let mut cpu_ms: u128 = 0;
    let mut stderr = std::io::stderr().lock();
    for r in &results {
        cpu_ms = cpu_ms.saturating_add(r.elapsed.as_millis());
        if r.exit_code != 0 {
            drop(writeln!(
                stderr,
                "FAIL [harness-check] {} (exit {}, {} ms)",
                r.label,
                r.exit_code,
                r.elapsed.as_millis()
            ));
            if !r.output.is_empty() {
                drop(writeln!(stderr, "{}", r.output.trim_end()));
            }
            failures.push(format!("{} (exit {})", r.label, r.exit_code));
        }
    }

    let wall_ms = wall_start.elapsed().as_millis();
    if failures.is_empty() {
        Ok(format!(
            "harness-check ({:?}) OK: {total_jobs}/{total_jobs} suites passed in {wall_ms} ms ({workers} workers, {cpu_ms} ms aggregate CPU)",
            opts.part
        ))
    } else {
        Err(format!(
            "harness-check FAILED: {}/{total_jobs} suite(s) failed in {wall_ms} ms: {}",
            failures.len(),
            failures.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_part_jobs_root() {
        let args: Vec<String> = ["--part", "harness", "--jobs", "8", "--root", "/tmp"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let opts = parse_args(&args).expect("parse ok").expect("not help");
        assert_eq!(opts.part, HarnessPart::Harness);
        assert_eq!(opts.jobs, 8);
        assert_eq!(opts.root, PathBuf::from("/tmp"));
    }

    #[test]
    fn parse_args_rejects_zero_jobs() {
        let args = vec!["--jobs".to_owned(), "0".to_owned()];
        assert!(parse_args(&args).is_err());
    }
}
