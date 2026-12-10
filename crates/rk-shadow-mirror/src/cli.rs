//! Hand-rolled CLI argument parser for the `rk-shadow-mirror` binary
//! (zero external CLI crate dependencies).

use core::time::Duration;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::discovery::DiscoveryFilter;
use crate::engine::{
    DEFAULT_LIST_PAGE_LIMIT, DEFAULT_MAX_CONCURRENCY, MirrorConfig, TargetIsolation,
};
use crate::error::MirrorError;
use crate::source::SourceRateLimit;

/// `--source-burst` when only `--source-qps` is given.
pub const DEFAULT_SOURCE_BURST: u32 = 10;

/// Help text printed for `-h` / `--help`.
pub const USAGE: &str = "\
Usage: rk-shadow-mirror [verify] [options]

One-way K3s-to-RustKube shadow mirror. Source cluster is accessed strictly via
read-only HTTP GET discovery, list, and watch requests.

WARNING - both mutating modes (the default continuous mode and --once) make
the selected TARGET equal to the source for every mirrored GVR: they
OVERWRITE target objects that share a name with a source object and PRUNE
(delete) target objects that have no source counterpart, whoever created
them. Use a dedicated shadow target. Objects that must survive on the target
belong to a GVR excluded with --exclude-gvr: the mirror never creates,
updates or deletes anything of an excluded GVR. `verify` writes nothing.

An exclusion never ends at a version: every version of a resource is one
stored collection, so `--exclude-gvr autoscaling/v1/horizontalpodautoscalers`
also excludes autoscaling/v2, a CRD's exclusion covers all its served
versions, and `<group>/<version>` excludes the whole group. Core v1 events
and events.k8s.io events are one collection too; the built-in events.k8s.io
exclusion only avoids replaying it twice - exclude v1/events to protect
Events.

Exclusions also stop deletes that would reach an excluded object by cascade.
The mirror then HOLDS the object instead of deleting it (reported: /readyz
503, held_objects metric, --once exits non-zero naming it) until you resolve
it on the target:
  * a CRD whose resource is excluded is never deleted;
  * while an exclusion may select namespaced objects (anything but built-in
    cluster-scoped resources), no Namespace is ever deleted;
  * an object named in the owner chain of an excluded object is not deleted.

The target must be a passive shadow cluster (API server and storage only; no
kubelet, scheduler or controllers) whose Service ClusterIP range is the
source's (RustKube server: --service-cidr): it must accept every source
address and keep default/kubernetes and cluster DNS at the source's address.
The mirror refuses to start otherwise, unless v1/services (range) or both
v1/nodes and coordination.k8s.io/v1/leases (node agent) are excluded. The
node-agent check is a start-up observation of the target's node Leases (one
renew interval): an agent started later is not detected.

Options:
  --source-kubeconfig <path>       Path to source K3s/Kubernetes kubeconfig (required)
  --target-kubeconfig <path>       Path to target RustKube kubeconfig (required)
  --source-context <name>          Optional kubeconfig context name for source
  --target-context <name>          Optional kubeconfig context name for target
  --once                           Run one phased mirror pass (overwrites and prunes
                                   like continuous mode) and exit 0 when converged
  --verify                         Run read-only equality check (exit 0 equal, 1 drift)
  --json                           Emit JSON report for --verify / --once
  --exclude-gvr <pattern>          Exclude a group or a resource in all its versions
                                   (repeatable; <group>, <group>/<version>,
                                   <group>/<version>/<resource>, v1/<resource>): never
                                   written, overwritten or pruned on the target
  --include-gvr <pattern>          Include a group or resource (same patterns; overrides
                                   defaults and exclusions that match it)
  --status-addr <ip:port>          Optional HTTP bind address for /healthz, /readyz, /metrics
  --max-concurrency <N>            Max concurrent GVR sync workers (default: 16)
  --list-page-size <N>             LIST page size (default: 500; halved automatically on
                                   response-too-large errors down to 1)
  --reconcile-interval-secs <N>    Periodic full relist + prune seconds (default: 300, 0=off)
  --source-qps <F>                 Pace every source GET (discovery, get, LIST page, watch
                                   open) to F per second (default: unpaced)
  --source-burst <N>               Source GETs allowed back-to-back before pacing
                                   (default: 10; requires --source-qps)
  --exclusive-passive-target       Attest that the target is an isolated passive shadow cluster
                                   (no active GC, no concurrent CRD/ownerReference writers);
                                   without this flag, cross-object CRD child writes and
                                   excluded-GVR cascade deletes are held fail-closed
  -h, --help                       Show this help
";

/// Execution mode selected via CLI flags or subcommand.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RunMode {
    /// Continuous phased bootstrap + live watch mirroring until SIGINT/SIGTERM.
    Continuous,
    /// Single phased mirror pass then exit.
    Once,
    /// Read-only equality verification across all mirrored GVRs.
    Verify,
}

/// Parsed CLI options for `rk-shadow-mirror`.
#[derive(Clone, Debug)]
pub struct CliOptions {
    /// Selected execution mode.
    pub mode: RunMode,
    /// Path to source kubeconfig YAML file.
    pub source_kubeconfig: PathBuf,
    /// Path to target kubeconfig YAML file.
    pub target_kubeconfig: PathBuf,
    /// Optional kubeconfig context override for source.
    pub source_context: Option<String>,
    /// Optional kubeconfig context override for target.
    pub target_context: Option<String>,
    /// Emit JSON output for `--verify` / `--once`.
    pub json_output: bool,
    /// Constructed engine configuration.
    pub mirror_config: MirrorConfig,
    /// Source `GET` pacing (`--source-qps` / `--source-burst`).
    pub source_rate_limit: Option<SourceRateLimit>,
}

#[derive(Default)]
struct ParseBuilder {
    mode: Option<RunMode>,
    source_kubeconfig: Option<PathBuf>,
    target_kubeconfig: Option<PathBuf>,
    source_context: Option<String>,
    target_context: Option<String>,
    json_output: bool,
    filter: DiscoveryFilter,
    max_concurrency: usize,
    list_page_limit: i64,
    reconcile_interval: Option<Duration>,
    status_addr: Option<SocketAddr>,
    target_isolation: TargetIsolation,
    source_qps: Option<f64>,
    source_burst: Option<u32>,
}

/// Parses CLI arguments (excluding `argv[0]`). Returns `Ok(None)` for `--help`.
pub fn parse_args(args: &[String]) -> Result<Option<CliOptions>, MirrorError> {
    let mut b = ParseBuilder {
        max_concurrency: DEFAULT_MAX_CONCURRENCY,
        list_page_limit: DEFAULT_LIST_PAGE_LIMIT,
        reconcile_interval: MirrorConfig::default().reconcile_interval,
        ..ParseBuilder::default()
    };

    let mut idx = 0usize;
    if let Some(first) = args.first() {
        match first.as_str() {
            "verify" => {
                b.mode = Some(RunMode::Verify);
                idx = 1;
            }
            "mirror" | "run" => {
                idx = 1;
            }
            "-h" | "--help" | "help" => return Ok(None),
            _ => {}
        }
    }

    while idx < args.len() {
        let Some(raw) = args.get(idx) else {
            break;
        };
        if !apply_flag(args, &mut idx, raw, &mut b)? {
            return Ok(None);
        }
    }

    let source_kubeconfig = b
        .source_kubeconfig
        .ok_or_else(|| MirrorError::config("missing required --source-kubeconfig <path>"))?;
    let target_kubeconfig = b
        .target_kubeconfig
        .ok_or_else(|| MirrorError::config("missing required --target-kubeconfig <path>"))?;
    b.filter.validate()?;
    let source_rate_limit = match (b.source_qps, b.source_burst) {
        (Some(qps), burst) => Some(SourceRateLimit::new(
            qps,
            burst.unwrap_or(DEFAULT_SOURCE_BURST),
        )?),
        (None, Some(_)) => {
            return Err(MirrorError::config("--source-burst requires --source-qps"));
        }
        (None, None) => None,
    };

    Ok(Some(CliOptions {
        mode: b.mode.unwrap_or(RunMode::Continuous),
        source_kubeconfig,
        target_kubeconfig,
        source_context: b.source_context,
        target_context: b.target_context,
        json_output: b.json_output,
        mirror_config: MirrorConfig {
            filter: b.filter,
            max_concurrency: b.max_concurrency,
            list_page_limit: b.list_page_limit,
            reconcile_interval: b.reconcile_interval,
            status_addr: b.status_addr,
            target_isolation: b.target_isolation,
            ..MirrorConfig::default()
        },
        source_rate_limit,
    }))
}

fn apply_flag(
    args: &[String],
    idx: &mut usize,
    raw: &str,
    b: &mut ParseBuilder,
) -> Result<bool, MirrorError> {
    let (flag, inline) = split_flag(raw);
    match flag {
        "-h" | "--help" => return Ok(false),
        "--once" => {
            if b.mode == Some(RunMode::Verify) {
                return Err(MirrorError::config(
                    "--once and --verify are mutually exclusive",
                ));
            }
            b.mode = Some(RunMode::Once);
            *idx += 1;
        }
        "--verify" => {
            if b.mode == Some(RunMode::Once) {
                return Err(MirrorError::config(
                    "--once and --verify are mutually exclusive",
                ));
            }
            b.mode = Some(RunMode::Verify);
            *idx += 1;
        }
        "--json" => {
            b.json_output = true;
            *idx += 1;
        }
        "--source-kubeconfig" => {
            b.source_kubeconfig = Some(PathBuf::from(take_value(args, idx, inline, flag)?));
        }
        "--target-kubeconfig" => {
            b.target_kubeconfig = Some(PathBuf::from(take_value(args, idx, inline, flag)?));
        }
        "--source-context" => {
            b.source_context = Some(take_value(args, idx, inline, flag)?);
        }
        "--target-context" => {
            b.target_context = Some(take_value(args, idx, inline, flag)?);
        }
        "--exclude-gvr" => b.filter.exclude(take_value(args, idx, inline, flag)?),
        "--include-gvr" => b.filter.include(take_value(args, idx, inline, flag)?),
        "--status-addr" => {
            let val = take_value(args, idx, inline, flag)?;
            let parsed: SocketAddr = val
                .parse()
                .map_err(|e| MirrorError::config(format!("invalid --status-addr {val:?}: {e}")))?;
            b.status_addr = Some(parsed);
        }
        "--max-concurrency" => {
            let val = take_value(args, idx, inline, flag)?;
            let n: usize = val.parse().map_err(|e| {
                MirrorError::config(format!("invalid --max-concurrency {val:?}: {e}"))
            })?;
            if n == 0 {
                return Err(MirrorError::config("--max-concurrency must be >= 1"));
            }
            b.max_concurrency = n;
        }
        "--list-page-size" => {
            let val = take_value(args, idx, inline, flag)?;
            let n: i64 = val.parse().map_err(|e| {
                MirrorError::config(format!("invalid --list-page-size {val:?}: {e}"))
            })?;
            if n < 1 {
                return Err(MirrorError::config("--list-page-size must be >= 1"));
            }
            b.list_page_limit = n;
        }
        "--reconcile-interval-secs" => {
            let val = take_value(args, idx, inline, flag)?;
            let secs: u64 = val.parse().map_err(|e| {
                MirrorError::config(format!("invalid --reconcile-interval-secs {val:?}: {e}"))
            })?;
            b.reconcile_interval = (secs > 0).then(|| Duration::from_secs(secs));
        }
        "--source-qps" => {
            let val = take_value(args, idx, inline, flag)?;
            let qps: f64 = val
                .parse()
                .map_err(|e| MirrorError::config(format!("invalid --source-qps {val:?}: {e}")))?;
            b.source_qps = Some(qps);
        }
        "--source-burst" => {
            let val = take_value(args, idx, inline, flag)?;
            let burst: u32 = val
                .parse()
                .map_err(|e| MirrorError::config(format!("invalid --source-burst {val:?}: {e}")))?;
            b.source_burst = Some(burst);
        }
        "--exclusive-passive-target" => {
            match inline {
                None | Some("true") => {
                    b.target_isolation = TargetIsolation::ExclusivePassive;
                }
                Some("false") => {
                    b.target_isolation = TargetIsolation::Unverified;
                }
                Some(other) => {
                    return Err(MirrorError::config(format!(
                        "invalid --exclusive-passive-target={other:?}: expected \"true\" or \"false\""
                    )));
                }
            }
            *idx += 1;
        }
        other => return Err(MirrorError::config(format!("unknown flag {other:?}"))),
    }
    Ok(true)
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (arg, None),
    }
}

fn take_value(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, MirrorError> {
    if let Some(v) = inline {
        *idx += 1;
        return Ok(v.to_owned());
    }
    let next_idx = idx.saturating_add(1);
    let val = args
        .get(next_idx)
        .ok_or_else(|| MirrorError::config(format!("{flag} requires a value")))?;
    *idx = next_idx + 1;
    Ok(val.clone())
}

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;

    use crate::cli::{RunMode, parse_args};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parses_source_rate_limit_flags() {
        let base = [
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig=/tmp/tgt.yaml",
        ];
        let parse = |extra: &[&str]| parse_args(&s(&[&base[..], extra].concat()));
        let none = parse(&[]).expect("parses").expect("not help");
        assert_eq!(none.source_rate_limit, None);
        let paced = parse(&["--source-qps", "5", "--source-burst=20"])
            .expect("parses")
            .expect("not help");
        let limit = paced.source_rate_limit.expect("paced");
        assert!((limit.qps - 5.0).abs() < f64::EPSILON);
        assert_eq!(limit.burst, 20);
        let default_burst = parse(&["--source-qps=2.5"])
            .expect("parses")
            .expect("not help");
        assert_eq!(
            default_burst.source_rate_limit.map(|l| l.burst),
            Some(crate::cli::DEFAULT_SOURCE_BURST)
        );
        for bad in [
            &["--source-burst", "5"][..],
            &["--source-qps", "0"],
            &["--source-qps", "NaN"],
            &["--source-qps", "1", "--source-burst", "0"],
            &["--source-qps", "fast"],
            // F-054: below the floor (an interval past `Duration::MAX`, or an
            // infinite one) is a config error, never a startup panic.
            &["--source-qps", "1e-20"],
            &["--source-qps", "5e-324"],
            &["--source-qps", "0.0009"],
            &["--source-qps", "10000.5"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn parses_verify_and_filters() {
        let parsed = parse_args(&s(&[
            "verify",
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig",
            "/tmp/tgt.yaml",
            "--source-context",
            "k3s",
            "--exclude-gvr",
            "v1/secrets",
            "--include-gvr",
            "events.k8s.io",
            "--max-concurrency=8",
            "--list-page-size",
            "25",
            "--reconcile-interval-secs=0",
            "--json",
        ]))
        .expect("parse ok")
        .expect("not help");

        assert_eq!(parsed.mode, RunMode::Verify);
        assert_eq!(parsed.source_context.as_deref(), Some("k3s"));
        assert!(parsed.json_output);
        assert_eq!(parsed.mirror_config.max_concurrency, 8);
        assert_eq!(parsed.mirror_config.list_page_limit, 25);
        assert_eq!(parsed.mirror_config.reconcile_interval, None);
        assert!(
            parsed
                .mirror_config
                .filter
                .is_excluded(&GroupVersionResource::core_v1("secrets"))
        );
        assert!(
            !parsed
                .mirror_config
                .filter
                .is_excluded(&GroupVersionResource::new("events.k8s.io", "v1", "events"))
        );
    }

    #[test]
    fn rejects_conflicting_once_and_verify() {
        let err = parse_args(&s(&[
            "--source-kubeconfig",
            "/tmp/src.yaml",
            "--target-kubeconfig",
            "/tmp/tgt.yaml",
            "--once",
            "--verify",
        ]))
        .expect_err("mutually exclusive");
        assert!(err.message().contains("mutually exclusive"));
    }

    #[test]
    fn rejects_zero_list_page_size() {
        let err = parse_args(&s(&[
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig=/tmp/tgt.yaml",
            "--list-page-size=0",
        ]))
        .expect_err("page size 0 rejected");
        assert!(err.message().contains("--list-page-size"));
    }

    /// R20 P0-1: `--exclusive-passive-target=false` must stay `Unverified`
    /// (never silently enable exclusive mode), and invalid inline values must
    /// be rejected.
    #[test]
    fn r20_p0_01_exclusive_passive_target_inline_false_stays_unverified() {
        use crate::engine::TargetIsolation;

        let parsed = parse_args(&s(&[
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig=/tmp/tgt.yaml",
            "--exclusive-passive-target=false",
        ]))
        .expect("parse =false")
        .expect("not help");
        assert_eq!(
            parsed.mirror_config.target_isolation,
            TargetIsolation::Unverified,
            "--exclusive-passive-target=false must stay Unverified"
        );

        let overridden = parse_args(&s(&[
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig=/tmp/tgt.yaml",
            "--exclusive-passive-target",
            "--exclusive-passive-target=false",
        ]))
        .expect("parse override")
        .expect("not help");
        assert_eq!(
            overridden.mirror_config.target_isolation,
            TargetIsolation::Unverified
        );

        let enabled = parse_args(&s(&[
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig=/tmp/tgt.yaml",
            "--exclusive-passive-target=true",
        ]))
        .expect("parse =true")
        .expect("not help");
        assert_eq!(
            enabled.mirror_config.target_isolation,
            TargetIsolation::ExclusivePassive
        );

        let bad = parse_args(&s(&[
            "--source-kubeconfig=/tmp/src.yaml",
            "--target-kubeconfig=/tmp/tgt.yaml",
            "--exclusive-passive-target=maybe",
        ]))
        .expect_err("invalid inline boolean rejected");
        assert!(bad.message().contains("--exclusive-passive-target"));
    }
}
