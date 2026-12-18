//! `rustkube migrate import-snapshot`: imports a K3s / upstream cluster's state into a
//! fresh `rustkube-server-single` data dir.
//!
//! Sources ([`source`]): an etcd v3 snapshot (`etcdctl snapshot save`,
//! `k3s etcd-snapshot save`; bbolt, SHA-256 trailer verified when present —
//! [`bolt`]), a K3s / kine SQLite `state.db` without WAL frames ([`sqlite`]), or a
//! JSON bundle of `kubectl get -o json` Lists ([`bundle`]). The planner ([`plan`])
//! orders CRDs before custom resources, validates every object with the API server's
//! own codecs and the CRDs' structural schemas, preserves `uid`s / owner references /
//! labels / specs / statuses byte-for-byte and maps revisions deterministically; the
//! writer ([`write`]) installs the result as the server's checkpoint.
//!
//! The plan is **deterministic**, and so is a **plaintext** import (no `--kms-*`
//! flags): the same source always yields the byte-identical checkpoint (its SHA-256 is
//! reported, also by `--dry-run`), so a re-import is idempotent and an etcd snapshot
//! and a kine database holding the same history yield the same store. A KMS import
//! seals Secrets and its canary with fresh encryption randomness (RC16FA-05), so its
//! reported SHA-256 covers that one encoding only: a dry run or a repeat import
//! reports a different digest (RC16FA-11-R11-03).
//!
//! Every write is fail-safe: the checkpoint must fit the server's own
//! `max_checkpoint_bytes`, a non-forced import never replaces a `store/` (even one
//! that appears concurrently), a forced one never deletes the previous store, and a
//! fresh data dir (with every directory created on the way to it) is `fsync`ed before
//! success is reported (see [`write`]).

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::json::{self, Obj};
use crate::snapshot::{Parsed, Spec, parse};
use crate::{help, usage_or_json, wants_json};

pub mod adopted_pv;
pub mod bolt;
pub mod bundle;
pub mod crd_v1beta1;
pub mod ctb;
pub mod dra;
pub mod export;
pub mod export_bolt;
pub mod export_cli;
pub mod export_convert;
pub mod export_manifest;
mod export_rbac;
pub mod export_secrets;
pub mod hpa;
pub mod import_baseline;
pub mod import_kms;
pub mod plan;
pub mod preflight;
pub mod source;
pub mod sqlite;
pub mod write;

/// `rustkube migrate --help`.
pub const USAGE: &str = "\
usage:
  rustkube migrate preflight       [SOURCE] [flags]
  rustkube migrate import-snapshot <SOURCE> [--data-dir DIR] [flags]
  rustkube migrate export-snapshot <RKSNAP> [--out FILE] [flags]
  rustkube migrate verify-export   <SNAPSHOT> [--manifest FILE] [flags]

  `preflight` runs a strictly read-only, offline-capable cutover readiness check
  (preserved Node identities, aggregated APIServices, CNI, registries, local-path
  PVs, ownership handoff, hostPath inventory, legacy SA tokens, K3s HelmCharts,
  duplicate provisioners, and backup coverage). Run `rustkube migrate preflight --help`
  for details.

  Imports a cluster snapshot into a fresh rustkube-server-single data dir
  (<DIR>/store plus a sealed <DIR>/rk-cluster.manifest binding its checkpoint), then
  start the server with `--data-dir DIR`: its first start verifies the imported
  checkpoint exactly as after `ctl snapshot restore`, and an HA start refuses DIR.

  SOURCE is one of (detected from its contents, or --format):
    etcd     etcd v3 snapshot (etcdctl snapshot save, k3s etcd-snapshot save);
             an appended SHA-256 trailer is verified
    sqlite   K3s / kine state.db; refused while state.db-wal may contain frames
             (stop K3s, copy state.db with state.db-wal, checkpoint the COPY)
    bundle   JSON: objects, arrays or Lists (kubectl get <types> -A -o json)

  CustomResourceDefinitions are imported before custom resources; every object is
  validated (built-ins with the API server's storage codecs, custom resources against
  their CRD's structural schema). uids, labels, specs and statuses are preserved;
  revisions keep their order (resourceVersion = 1000000000000 + source revision).
  Events, lease-bound keys, allocator state, server-owned default/kubernetes,
  server-managed local APIServices and unserved built-in resources are skipped
  (listed; unleased remote APIServices are imported); DRA (resource.k8s.io) objects
  are not yet supported by import and fail closed as mandatory rejects (exit 6).

      --data-dir DIR            target data dir: absent or empty unless --force
                                (optional when --precheck is set)
      --format F                auto (default) | etcd | sqlite | bundle
      --precheck                read and validate the snapshot, print per-kind counts,
                                every skipped/rejected key, and every PersistentVolume
                                failing the local-path Retain/adoption guard; write
                                nothing (exit 0 if clean, 6 if any check fails)
      --dry-run                 read, validate and report (incl. the checkpoint SHA-256);
                                write nothing
      --force                   only finish an interrupted import: DIR may then hold just
                                its rk-import.pending marker (and the manifest it placed)
                                and .rk-import-* staging dirs (left in place and listed:
                                inspect and remove them); never replaces a store or any
                                other content (move DIR aside or pass a fresh
                                --data-dir); refused while busy
      --skip-rejects            import even when some keys are rejected (default: refuse);
                                never overrides mandatory rejects or PersistentVolume
                                adoption failures
      --node-name NODE          the node this import runs on: an exported RustKube volume
                                (rustkube.io/exported-local-pv) pinned to NODE must exist
                                here as a directory; one pinned to another node (every
                                one, without this flag) is restored and listed as pending:
                                its node's local.csi.rustkube.io serves it only from its
                                own record of that volume at that path
      --network-policy M        who enforces the imported NetworkPolicies on the target:
                                native (default, like the server: its own enforcer) |
                                external (an enforcing CNI such as Cilium or Calico) |
                                off; `off` with NetworkPolicies in the source is
                                refused (4)
      --kms-key-file PATH       the target server's Secrets KMS, exactly as it will be
      --kms-config PATH         started (also --kms-provider-name, --kms-key-id): every
      --kms-socket PATH         imported Secret is stored KMS-encrypted (verified by a
                                byte-exact decrypt) and the cluster encryption marker is
                                bound to that key; without them Secrets are stored in
                                plaintext and a server started with --kms-* refuses the
                                data dir. Encrypted source values (k8s:enc:) are always
                                refused: decrypt the source first. Downgrading the
                                imported data dir to an older RustKube release: start
                                it with an identical KMS provider, key(s) and mode,
                                verify Secret reads before cutover, and take a backup
                                (ctl snapshot save) first
      --reissue-legacy-sa-tokens
                                import populated legacy ServiceAccount token Secrets
                                with their token cleared, so RustKube signs new ones
                                (consumers must re-read them); without it they are
                                refused (6): the source-signed tokens cannot
                                authenticate against RustKube
      --unsafe-allow-volatile   permit a tmpfs data dir (tests only)
  -o, --output text|json        output format (default text)

exit codes: 0 ok, 1 I/O, 2 usage, 3 corrupt source, 4 refused, 5 unsupported,
            6 rejected keys (see the report)
";

/// `--precheck`: read-only snapshot compatibility precheck flag for
/// `rustkube migrate import-snapshot`. Reads and validates every key in the
/// source snapshot, lists per-kind counts plus every skipped or rejected key
/// with its reason (beta DRA encoding, unknown kind, unknown field/tag, orphan
/// CR, ...), writes nothing (no checkpoint, no store dir), and exits 0 if the
/// import would succeed or 6 if any keys would fail.
pub const FLAG_PRECHECK: &str = "--precheck";

const IMPORT: Spec = &[
    ("--data-dir", &[], true),
    ("--format", &[], true),
    (FLAG_PRECHECK, &[], false),
    ("--dry-run", &[], false),
    ("--force", &[], false),
    ("--skip-rejects", &[], false),
    ("--node-name", &[], true),
    ("--unsafe-allow-volatile", &[], false),
    (FLAG_NETWORK_POLICY, &[], true),
    // RC16FA-05: the target server's KMS flags (see [`import_kms`]).
    ("--kms-key-file", &[], true),
    ("--kms-config", &[], true),
    ("--kms-socket", &[], true),
    ("--kms-provider-name", &[], true),
    ("--kms-key-id", &[], true),
    ("--reissue-legacy-sa-tokens", &[], false),
];

/// `--network-policy native|external|off`: who will enforce the source's
/// NetworkPolicies once the imported data dir is served.
pub const FLAG_NETWORK_POLICY: &str = "--network-policy";

/// The registry resource the NetworkPolicy preflight counts.
pub const NETWORK_POLICY_RESOURCE: &str = "networkpolicies.networking.k8s.io";

/// Who enforces NetworkPolicy on the target cluster (`--network-policy`).
///
/// The cutover preflight refuses ([`ErrorKind::Refused`]) to import a source holding
/// NetworkPolicies when the target is [`Self::Off`]: those objects would be served
/// but silently unenforced, which fails *open* (every isolated pod becomes
/// reachable). The default mirrors `rustkube-server-single`'s: [`Self::Native`]
/// (the server's `--network-policy=native`, which itself fails closed when it
/// cannot program the kernel); [`Self::External`] vouches for an enforcing CNI,
/// and a target started with `--network-policy=off` must say so here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkPolicyTarget {
    /// The server's native enforcer (default, as on the server).
    #[default]
    Native,
    /// An enforcing CNI (Cilium, Calico, …) the operator vouches for.
    External,
    /// Nothing enforces NetworkPolicy.
    Off,
}

impl NetworkPolicyTarget {
    /// Parses a `--network-policy` value.
    ///
    /// # Errors
    /// An unknown value.
    pub fn parse(v: &str) -> Result<Self, String> {
        match v {
            "native" => Ok(Self::Native),
            "external" => Ok(Self::External),
            "off" => Ok(Self::Off),
            _ => Err(format!(
                "{FLAG_NETWORK_POLICY} must be native, external or off (got `{v}`)"
            )),
        }
    }

    /// Stable name (as parsed).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::External => "external",
            Self::Off => "off",
        }
    }
}

/// Failure category (stable exit codes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// I/O or store failure (`1`).
    Io,
    /// The source is damaged (`3`).
    Corrupt,
    /// Refused for safety (`4`).
    Refused,
    /// Unsupported source (`5`).
    Unsupported,
    /// Keys were rejected (`6`).
    Rejected,
}

impl ErrorKind {
    /// Process exit code.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Io => 1,
            Self::Corrupt => 3,
            Self::Refused => 4,
            Self::Unsupported => 5,
            Self::Rejected => 6,
        }
    }

    /// Stable JSON name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Corrupt => "corrupt",
            Self::Refused => "refused",
            Self::Unsupported => "unsupported",
            Self::Rejected => "rejected",
        }
    }
}

/// An import failure (boxed: one pointer on the `Result` path).
#[derive(Debug)]
pub struct Error(Box<ErrorInner>);

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    msg: String,
}

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

impl Error {
    /// A new error.
    #[cold]
    #[inline(never)]
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Self(Box::new(ErrorInner {
            kind,
            msg: msg.into(),
        }))
    }

    /// Its category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0.msg)
    }
}

impl std::error::Error for Error {}

/// Everything one run produced.
#[derive(Debug)]
pub struct Outcome {
    /// The source's reader.
    pub format: source::Format,
    /// Reader notes.
    pub notes: Vec<String>,
    /// The planned keyspace.
    pub plan: plan::Plan,
    /// The encoded checkpoint.
    pub encoded: write::Encoded,
    /// `None` for a dry run.
    pub written: Option<write::Written>,
    /// RC16FA-05: how the checkpoint stores Secrets.
    pub sealed: import_kms::Sealed,
}

/// Import options.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Forced source format.
    pub format: Option<source::Format>,
    /// Validate and report only (write nothing).
    pub dry_run: bool,
    /// Read-only precheck (`--precheck`): validate every key, report per-kind
    /// counts plus every skipped/rejected key with its reason, write nothing
    /// (no checkpoint, no store dir), and exit 0 if clean or 6 if any key fails.
    pub precheck: bool,
    /// Replace a non-empty data dir's store.
    pub force: bool,
    /// Import despite rejects.
    pub skip_rejects: bool,
    /// Permit a tmpfs data dir.
    pub allow_volatile: bool,
    /// F-077: the node this import runs on (`--node-name`); see
    /// [`plan::plan_on_node`].
    pub node_name: Option<String>,
    /// Who enforces the imported NetworkPolicies (cutover preflight).
    pub network_policy: NetworkPolicyTarget,
    /// RC16FA-05: the target server's Secrets KMS configuration; imported
    /// Secrets are sealed with it (see [`import_kms`]).
    pub kms: Option<rustkube_server_single::store::KmsConfig>,
    /// RC16FA-07: clear source-signed legacy ServiceAccount tokens for
    /// RustKube to reissue (`--reissue-legacy-sa-tokens`).
    pub reissue_legacy_sa_tokens: bool,
}

/// Imported NetworkPolicy objects in a report.
#[must_use]
pub fn network_policy_count(r: &plan::Report) -> u64 {
    r.resources
        .get(NETWORK_POLICY_RESOURCE)
        .copied()
        .unwrap_or(0)
}

/// Reads, plans and (unless `dry_run` or `precheck`) installs `source_path` into
/// `data_dir`.
///
/// Rejected keys fail the import ([`ErrorKind::Rejected`]) unless `skip_rejects`;
/// the returned outcome still carries the full report.
pub fn import(
    source_path: &Path,
    data_dir: &Path,
    opts: &Options,
) -> Result<Outcome, (Error, Option<Box<Outcome>>)> {
    let src = source::read(source_path, opts.format).map_err(|e| (e, None))?;
    let mut plan = plan::plan_with(
        &src,
        opts.node_name.as_deref(),
        opts.reissue_legacy_sa_tokens,
    );
    // RC16FA-05: Secrets are sealed with the target's KMS (and the durable
    // encryption marker bound) before the checkpoint is encoded. Sealing is
    // randomized, so a KMS checkpoint digest covers this one encoding only.
    let enc = import_kms::build(opts.kms.as_ref()).map_err(|e| (e, None))?;
    let sealed = import_kms::seal(&mut plan, enc.as_ref()).map_err(|e| (e, None))?;
    let encoded = write::encode(&plan).map_err(|e| (e, None))?;
    let mut outcome = Outcome {
        format: src.format,
        notes: src.notes,
        plan,
        encoded,
        written: None,
        sealed,
    };
    let mandatory = outcome
        .plan
        .report
        .rejects
        .iter()
        .filter(|r| r.mandatory)
        .count();
    if mandatory > 0 {
        let e = Error::new(
            ErrorKind::Rejected,
            format!(
                "{mandatory} mandatory data-integrity reject(s) cannot be overridden by --skip-rejects; nothing was written"
            ),
        );
        return Err((e, Some(Box::new(outcome))));
    }
    if !outcome.plan.report.rejects.is_empty() && !opts.skip_rejects {
        let n = outcome.plan.report.rejects.len();
        let e = Error::new(
            ErrorKind::Rejected,
            format!(
                "{n} key(s) rejected; nothing was written (fix the source or pass --skip-rejects)"
            ),
        );
        return Err((e, Some(Box::new(outcome))));
    }
    // RC16FA-10: never overridable. A PV that failed the guard (a
    // non-local-path hostPath, a Delete reclaim, a missing or unverifiable
    // exported directory) would be served as stored: a `DirectoryOrCreate`
    // source missing on its node becomes an empty directory under a bound
    // workload. `--skip-rejects` does not apply.
    if !outcome.plan.report.pv_adoption_issues.is_empty() {
        let n = outcome.plan.report.pv_adoption_issues.len();
        let e = Error::new(
            ErrorKind::Rejected,
            format!(
                "{n} PersistentVolume(s) failed local-path adoption precheck (must be Retain and \
                 adoptable before cutover; --skip-rejects cannot override this: fix or remove \
                 them in the source); nothing was written"
            ),
        );
        return Err((e, Some(Box::new(outcome))));
    }
    let policies = network_policy_count(&outcome.plan.report);
    if policies > 0 && opts.network_policy == NetworkPolicyTarget::Off {
        let e = Error::new(
            ErrorKind::Refused,
            format!(
                "{policies} NetworkPolicy object(s) would be served unenforced with \
                 {FLAG_NETWORK_POLICY}=off (every isolated pod would become reachable); \
                 use native (the server's enforcer) or external (an enforcing CNI); \
                 nothing was written"
            ),
        );
        return Err((e, Some(Box::new(outcome))));
    }
    if !opts.dry_run && !opts.precheck {
        match write::install(data_dir, &outcome.encoded, opts.force, opts.allow_volatile) {
            Ok(w) => outcome.written = Some(w),
            Err(e) => return Err((e, Some(Box::new(outcome)))),
        }
    }
    Ok(outcome)
}

/// Runs `migrate <args>`.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = wants_json(args);
    let Some((cmd, rest)) = args.split_first() else {
        return usage_or_json(
            out,
            err,
            as_json,
            "migrate",
            "missing migrate command",
            USAGE,
        );
    };
    if cmd == "preflight" {
        return preflight::run(rest, out, err);
    }
    if cmd == "export-snapshot" {
        return export_cli::run_export(rest, out, err);
    }
    if cmd == "verify-export" {
        return export_cli::run_verify_export(rest, out, err);
    }
    if cmd == "-h" || cmd == "--help" || rest.iter().any(|a| a == "-h" || a == "--help") {
        return help(out, USAGE);
    }
    if cmd != "import-snapshot" {
        let msg = format!(
            "unknown migrate command `{cmd}` (expected `preflight`, `import-snapshot`, `export-snapshot`, or `verify-export`)"
        );
        return usage_or_json(out, err, as_json, "migrate", &msg, USAGE);
    }
    let parsed = parse(rest, IMPORT).and_then(|p| options(&p).map(|o| (p, o)));
    let (p, opts, data_dir) = match parsed {
        Ok((p, (o, d))) => (p, o, d),
        Err(msg) => {
            return usage_or_json(
                out,
                err,
                as_json,
                cmd,
                &format!("migrate import-snapshot: {msg}"),
                USAGE,
            );
        }
    };
    let file = p.file.clone().unwrap_or_default();
    let ctx = OutputCtx {
        file: &file,
        data_dir: &data_dir,
        as_json: p.json,
        precheck: opts.precheck,
        network_policy: opts.network_policy,
    };
    let code = match import(&file, &data_dir, &opts) {
        Ok(o) => print_outcome(out, &ctx, &o, None)
            .and_then(|()| {
                write_value_findings(err, "import-snapshot", &o.plan.report.value_findings)
            })
            .map(|()| 0),
        Err((e, Some(o))) => print_outcome(out, &ctx, &o, Some(&e))
            .and_then(|()| {
                write_value_findings(err, "import-snapshot", &o.plan.report.value_findings)
            })
            .and_then(|()| print_error(out, err, &e, p.json, true))
            .map(|()| e.kind().exit_code()),
        Err((e, None)) => print_error(out, err, &e, p.json, false).map(|()| e.kind().exit_code()),
    };
    code.unwrap_or(1)
}

fn options(p: &Parsed) -> Result<(Options, PathBuf), String> {
    let precheck = p.has(FLAG_PRECHECK);
    let data_dir = match p.get("--data-dir") {
        Some(d) => {
            if d.is_empty() {
                return Err("--data-dir must not be empty".to_owned());
            }
            PathBuf::from(d)
        }
        None if precheck => PathBuf::new(),
        None => return Err("missing --data-dir DIR".to_owned()),
    };
    let opts = Options {
        format: p
            .get("--format")
            .map(source::Format::parse)
            .transpose()?
            .flatten(),
        dry_run: p.has("--dry-run") || precheck,
        precheck,
        force: p.has("--force"),
        skip_rejects: p.has("--skip-rejects"),
        allow_volatile: p.has("--unsafe-allow-volatile"),
        node_name: match p.get("--node-name") {
            Some("") => return Err("--node-name must not be empty".to_owned()),
            n => n.map(str::to_owned),
        },
        network_policy: p
            .get(FLAG_NETWORK_POLICY)
            .map(NetworkPolicyTarget::parse)
            .transpose()?
            .unwrap_or_default(),
        kms: import_kms::kms_config(p)?,
        reissue_legacy_sa_tokens: p.has("--reissue-legacy-sa-tokens"),
    };
    Ok((opts, data_dir))
}

fn items_json(items: &[plan::Item], include_mandatory: bool) -> String {
    json::array(items.iter().map(|i| {
        let obj = Obj::new().str("key", &i.key).str("reason", &i.reason);
        if include_mandatory {
            obj.bool("mandatory", i.mandatory).finish()
        } else {
            obj.finish()
        }
    }))
}

fn converted_ctbs_json(items: &[plan::ConvertedClusterTrustBundle]) -> String {
    json::array(items.iter().map(|c| {
        Obj::new()
            .str("key", &c.key)
            .str("name", &c.name)
            .str("signer_name", &c.signer_name)
            .str("from_version", &c.from_version)
            .finish()
    }))
}

/// The report-only value findings ([`plan::ValueFinding`]) as JSON.
pub(crate) fn value_findings_json(f: &plan::ValueFindings) -> String {
    json::array(f.items.iter().map(|v| {
        Obj::new()
            .str("kind", &v.kind)
            .str("resource", &v.resource)
            .str("namespace", &v.namespace)
            .str("name", &v.name)
            .str("field", &v.field)
            .str("reason", &v.reason)
            .finish()
    }))
}

/// Writes the report-only value findings to `w` (stderr), with their count;
/// nothing when there are none. The exit status never depends on them.
pub(crate) fn write_value_findings(
    w: &mut dyn Write,
    command: &str,
    f: &plan::ValueFindings,
) -> std::io::Result<()> {
    if f.total == 0 {
        return Ok(());
    }
    writeln!(
        w,
        "rustkube migrate {command}: warning: {} value check finding(s) in custom resources \
         copied unchanged (report-only: upstream serves them as stored, and refuses only a \
         later write that changes such a value):",
        f.total
    )?;
    for v in &f.items {
        writeln!(
            w,
            "  {} {} {}/{} {}: {}",
            v.kind, v.resource, v.namespace, v.name, v.field, v.reason
        )?;
    }
    Ok(())
}

fn helm_charts_json(items: &[plan::HelmChartItem]) -> String {
    json::array(items.iter().map(|h| {
        Obj::new()
            .str("kind", &h.kind)
            .str("namespace", &h.namespace)
            .str("name", &h.name)
            .str("chart", &h.chart)
            .str("version", &h.version)
            .str("repo", &h.repo)
            .finish()
    }))
}

/// The cutover warning for imported K3s Helm controller objects (exit code
/// unchanged).
pub const HELM_CHART_WARNING: &str = "nothing processes helm.cattle.io HelmChart/HelmChartConfig \
objects after cutover: installed releases keep running, but upgrades through HelmChart stop; \
upgrade them with `helm` directly";

fn write_helm_charts(out: &mut dyn Write, charts: &[plan::HelmChartItem]) -> std::io::Result<()> {
    if charts.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "  WARNING: {} K3s Helm object(s): {HELM_CHART_WARNING}",
        charts.len()
    )?;
    for h in charts {
        write!(out, "    {} {}/{}", h.kind, h.namespace, h.name)?;
        for (k, v) in [
            ("chart", &h.chart),
            ("version", &h.version),
            ("repo", &h.repo),
        ] {
            if !v.is_empty() {
                write!(out, " {k}={v}")?;
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

fn pv_issues_json(items: &[plan::PvAdoptionIssue]) -> String {
    json::array(items.iter().map(|i| {
        Obj::new()
            .str("name", &i.name)
            .str("storage_class", &i.storage_class)
            .str("reclaim_policy", &i.reclaim_policy)
            .str("source_form", &i.source_form)
            .str("path", &i.path)
            .str("reason", &i.reason)
            .finish()
    }))
}

fn pending_pvs_json(items: &[plan::PendingExportedPv]) -> String {
    json::array(items.iter().map(|i| {
        Obj::new()
            .str("name", &i.name)
            .str("node", &i.node)
            .str("path", &i.path)
            .finish()
    }))
}

fn resource_counts_json(resources: &std::collections::BTreeMap<String, u64>) -> String {
    let mut counts = Obj::new();
    for (name, count) in resources {
        counts = counts.num(name, *count);
    }
    counts.finish()
}

fn outcome_json(file: &Path, data_dir: &Path, o: &Outcome, failed: Option<&Error>) -> String {
    let r = &o.plan.report;
    let written = o.written.as_ref();
    let replaced = written.and_then(|w| w.replaced.as_ref()).map_or_else(
        || "null".to_owned(),
        |p| json::string(&p.display().to_string()),
    );
    let replaced_manifest = written
        .and_then(|w| w.replaced_manifest.as_ref())
        .map_or_else(
            || "null".to_owned(),
            |p| json::string(&p.display().to_string()),
        );
    Obj::new()
        .bool("ok", failed.is_none())
        .str("command", "import-snapshot")
        .bool("dry_run", written.is_none())
        .str("source", &file.display().to_string())
        .str("format", o.format.name())
        .str("data_dir", &data_dir.display().to_string())
        .num("source_keys", r.source_keys)
        .num("source_head_rev", o.plan.source_head_rev)
        .num("revision_offset", r.revision_offset)
        .num("head_rev", o.plan.head_rev)
        .num("compacted_rev", o.plan.compacted_rev)
        .num(
            "store_keys",
            u64::try_from(o.plan.entries.len()).unwrap_or(u64::MAX),
        )
        .num("builtin_objects", r.builtin_objects)
        .num("custom_resources", r.custom_resources)
        .num("crds", u64::try_from(r.crds.len()).unwrap_or(u64::MAX))
        .num("reservations", r.reservations)
        .num("passthrough", r.passthrough)
        .num("transcoded", r.transcoded)
        .num(
            "skipped",
            u64::try_from(r.skipped.len()).unwrap_or(u64::MAX),
        )
        .num(
            "rejected",
            u64::try_from(r.rejects.len()).unwrap_or(u64::MAX),
        )
        .str(
            "checkpoint_sha256",
            &rk_raft_store_snapshot::hex(&o.encoded.sha256),
        )
        .num(
            "checkpoint_bytes",
            u64::try_from(o.encoded.bytes.len()).unwrap_or(u64::MAX),
        )
        .str("bootstrap_marker", &r.bootstrap_marker)
        .str("secrets_encryption", o.sealed.mode())
        .num("secrets_encrypted", o.sealed.secrets)
        .raw(
            "preserved_markers",
            &json::array(r.preserved_markers.iter().map(|c| json::string(c))),
        )
        .raw("replaced_store", &replaced)
        .raw("replaced_manifest", &replaced_manifest)
        .raw(
            "leftover_staging",
            &json::array(
                written
                    .iter()
                    .flat_map(|w| &w.leftover_staging)
                    .map(|p| json::string(&p.display().to_string())),
            ),
        )
        .bool(
            "previous_identical",
            written.is_some_and(|w| w.previous_identical),
        )
        .raw("resources", &resource_counts_json(&r.resources))
        .num("network_policies", network_policy_count(r))
        .raw(
            "crd_names",
            &json::array(r.crds.iter().map(|c| json::string(c))),
        )
        .raw(
            "notes",
            &json::array(o.notes.iter().map(|c| json::string(c))),
        )
        .raw(
            "converted_crds",
            &json::array(r.converted_crds.iter().map(|c| json::string(c))),
        )
        .raw(
            "converted_cluster_trust_bundles",
            &converted_ctbs_json(&r.converted_cluster_trust_bundles),
        )
        .raw("skipped_keys", &items_json(&r.skipped, false))
        .raw("rejects", &items_json(&r.rejects, true))
        .raw("pv_adoption_issues", &pv_issues_json(&r.pv_adoption_issues))
        .raw("helm_charts", &helm_charts_json(&r.helm_charts))
        .raw("value_findings", &value_findings_json(&r.value_findings))
        .num("value_findings_total", r.value_findings.total)
        .raw(
            "restored_exported_pvs",
            &json::array(r.restored_exported_pvs.iter().map(|n| json::string(n))),
        )
        .raw(
            "adopted_pv_records",
            &json::array(r.adopted_pv_records.iter().map(|n| json::string(n))),
        )
        .int(
            "import_baseline_records",
            i64::try_from(r.import_baseline_records).unwrap_or(i64::MAX),
        )
        .raw(
            "reissued_legacy_sa_tokens",
            &json::array(r.reissued_legacy_sa_tokens.iter().map(|n| json::string(n))),
        )
        .raw(
            "exported_pvs_pending_node_verification",
            &pending_pvs_json(&r.exported_pvs_pending_node_verification),
        )
        .finish()
}

struct OutputCtx<'a> {
    file: &'a Path,
    data_dir: &'a Path,
    as_json: bool,
    precheck: bool,
    network_policy: NetworkPolicyTarget,
}

/// F-329: under the CRD count, how many came from upstream's v1beta1 storage.
fn write_converted_crds(
    out: &mut dyn Write,
    resource: &str,
    converted: &[String],
) -> std::io::Result<()> {
    if resource != "customresourcedefinitions.apiextensions.k8s.io" || converted.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "      {} converted from {}",
        converted.len(),
        crd_v1beta1::API_VERSION_V1BETA1
    )
}

fn write_converted_ctbs(
    out: &mut dyn Write,
    converted: &[plan::ConvertedClusterTrustBundle],
) -> std::io::Result<()> {
    write!(
        out,
        "      {} converted from {}: ",
        converted.len(),
        ctb::API_VERSION_V1BETA1,
    )?;
    for (idx, c) in converted.iter().enumerate() {
        if idx > 0 {
            write!(out, ", ")?;
        }
        if c.signer_name.is_empty() {
            write!(out, "{} (signerName=<none>)", c.name)?;
        } else {
            write!(out, "{} (signerName={})", c.name, c.signer_name)?;
        }
    }
    writeln!(out)
}

/// Where a forced import kept the previous store and manifest.
fn write_kept(out: &mut dyn Write, w: &write::Written) -> std::io::Result<()> {
    if let Some(p) = &w.replaced {
        writeln!(out, "  previous store kept as {}", p.display())?;
    }
    if let Some(p) = &w.replaced_manifest {
        writeln!(out, "  previous manifest kept as {}", p.display())?;
    }
    for p in &w.leftover_staging {
        writeln!(
            out,
            "  left in place: {} (an interrupted attempt's staging dir: inspect and remove it)",
            p.display()
        )?;
    }
    Ok(())
}

fn write_preserved_nodes_note(out: &mut dyn Write, r: &plan::Report) -> std::io::Result<()> {
    let nodes = r.resources.get("nodes").copied().unwrap_or(0);
    if nodes > 0 {
        writeln!(
            out,
            "  note: {nodes} preserved Node(s) keep snapshot status/heartbeats verbatim (may show \
             Ready before any RustKube worker joins); normal bootstrap-token enrollment for those \
             names is denied with NodeIdentityAlreadyClaimed — run `rustkube migrate preflight` \
             for the operator-approved CSR, rotation, and fresh post-join verification procedure"
        )?;
    }
    Ok(())
}

fn write_insecure_apiservices_note(out: &mut dyn Write, p: &plan::Plan) -> std::io::Result<()> {
    let (names, has_default_k3s_metrics) = preflight::insecure_remote_apiservices(p);
    if names.is_empty() {
        return Ok(());
    }
    let metrics_hint = if has_default_k3s_metrics {
        "; K3s's default v1beta1.metrics.k8s.io overrides RustKube's local metrics API and breaks \
         `kubectl top` until that registration alone is backed up and removed (or given a verified \
         spec.caBundle)"
    } else {
        ""
    };
    writeln!(
        out,
        "  note: {} external APIService(s) ({}) set insecureSkipTLSVerify=true and will be \
         rejected by default strict TLS (Available=False / FailedDiscoveryCheck, 503); imported \
         unchanged without relaxing TLS{metrics_hint} — run `rustkube migrate preflight` for \
         exact remediation",
        names.len(),
        names.join(", "),
    )
}

fn print_outcome(
    out: &mut dyn Write,
    ctx: &OutputCtx<'_>,
    o: &Outcome,
    failed: Option<&Error>,
) -> std::io::Result<()> {
    if ctx.as_json {
        // A failed run with a report prints the report (with `ok: false`) only; the
        // error object is merged in by `print_error`'s JSON branch being skipped.
        let mut s = outcome_json(ctx.file, ctx.data_dir, o, failed);
        if let Some(e) = failed {
            s.pop();
            s.push_str(",\"error\":");
            s.push_str(&error_obj(e));
            s.push('}');
        }
        return writeln!(out, "{s}");
    }
    let r = &o.plan.report;
    let mode = if o.written.is_some() {
        "imported"
    } else if ctx.precheck {
        "precheck (nothing written)"
    } else {
        "dry run (nothing written)"
    };
    if ctx.data_dir.as_os_str().is_empty() {
        writeln!(out, "{mode}: {} ({})", ctx.file.display(), o.format.name())?;
    } else {
        writeln!(
            out,
            "{mode}: {} ({}) -> {}",
            ctx.file.display(),
            o.format.name(),
            ctx.data_dir.display()
        )?;
    }
    for n in &o.notes {
        writeln!(out, "  note: {n}")?;
    }
    writeln!(
        out,
        "  {} source keys: {} CRDs, {} built-in objects, {} custom resources, {} reservations; {} skipped, {} rejected",
        r.source_keys,
        r.crds.len(),
        r.builtin_objects,
        r.custom_resources,
        r.reservations,
        r.skipped.len(),
        r.rejects.len()
    )?;
    if !r.resources.is_empty() {
        writeln!(out, "  per-kind counts:")?;
        for (res, count) in &r.resources {
            writeln!(out, "    {res}: {count}")?;
            write_converted_crds(out, res, &r.converted_crds)?;
            if res == "clustertrustbundles.certificates.k8s.io"
                && !r.converted_cluster_trust_bundles.is_empty()
            {
                write_converted_ctbs(out, &r.converted_cluster_trust_bundles)?;
            }
        }
    }
    write_preserved_nodes_note(out, r)?;
    write_insecure_apiservices_note(out, &o.plan)?;
    let policies = network_policy_count(r);
    if policies > 0 {
        writeln!(
            out,
            "  network policies: {policies} (enforcer: {FLAG_NETWORK_POLICY}={})",
            ctx.network_policy.name()
        )?;
    }
    writeln!(
        out,
        "  revisions: source head {} -> store head {} (offset {}), compaction floor {}",
        o.plan.source_head_rev, o.plan.head_rev, r.revision_offset, o.plan.compacted_rev
    )?;
    writeln!(
        out,
        "  checkpoint sha256 {} ({} bytes)",
        rk_raft_store_snapshot::hex(&o.encoded.sha256),
        o.encoded.bytes.len()
    )?;
    write_secrets(out, o)?;
    if let Some(w) = o.written.as_ref() {
        write_kept(out, w)?;
    }
    for i in &r.skipped {
        writeln!(out, "  skipped {}: {}", i.key, i.reason)?;
    }
    for i in &r.rejects {
        if i.mandatory {
            writeln!(out, "  REJECTED [mandatory] {}: {}", i.key, i.reason)?;
        } else {
            writeln!(out, "  REJECTED {}: {}", i.key, i.reason)?;
        }
    }
    write_helm_charts(out, &r.helm_charts)?;
    for pv in &r.restored_exported_pvs {
        writeln!(
            out,
            "  PV {pv}: restored from its rustkube.io/exported-local-pv marker to local.csi.rustkube.io"
        )?;
    }
    for pv in &r.exported_pvs_pending_node_verification {
        writeln!(
            out,
            "  PV {}: directory {} on node {} NOT verified by this import; that node's \
             local.csi.rustkube.io serves it only from its own record of this volume at this path",
            pv.name, pv.path, pv.node
        )?;
    }
    if !r.pv_adoption_issues.is_empty() {
        writeln!(
            out,
            "  PV adoption precheck failures ({}):",
            r.pv_adoption_issues.len()
        )?;
        for pv in &r.pv_adoption_issues {
            writeln!(
                out,
                "    PV {} storageClassName={} reclaimPolicy={} source={} path={} reason={}",
                pv.name, pv.storage_class, pv.reclaim_policy, pv.source_form, pv.path, pv.reason
            )?;
        }
    }
    Ok(())
}

/// How this import stored Secrets (RC16FA-05) and which legacy token Secrets
/// it cleared for reissue (RC16FA-07).
fn write_secrets(out: &mut dyn Write, o: &Outcome) -> std::io::Result<()> {
    writeln!(
        out,
        "  secrets at rest: {} ({} encrypted by this import)",
        o.sealed.mode(),
        o.sealed.secrets
    )?;
    for t in &o.plan.report.reissued_legacy_sa_tokens {
        writeln!(
            out,
            "  legacy ServiceAccount token Secret {t}: source token cleared; RustKube reissues it \
             (roll its consumers)"
        )?;
    }
    Ok(())
}

fn error_obj(e: &Error) -> String {
    Obj::new()
        .str("kind", e.kind().name())
        .num("exit_code", u64::from(e.kind().exit_code()))
        .str("message", &e.to_string())
        .finish()
}

fn print_error(
    out: &mut dyn Write,
    err: &mut dyn Write,
    e: &Error,
    as_json: bool,
    reported: bool,
) -> std::io::Result<()> {
    if as_json {
        if reported {
            return Ok(());
        }
        let o = Obj::new()
            .bool("ok", false)
            .str("command", "import-snapshot")
            .raw("error", &error_obj(e))
            .finish();
        return writeln!(out, "{o}");
    }
    writeln!(err, "rustkube migrate import-snapshot: {e}")
}
