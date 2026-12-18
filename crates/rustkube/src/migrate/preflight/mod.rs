//! `rustkube migrate preflight`: strictly read-only, offline-capable preflight
//! for a K3s to bare-metal RustKube cutover.
//!
//! Reuses `migrate import-snapshot`'s source reader ([`super::source`]),
//! planner ([`super::plan`]), KMS validator ([`super::import_kms`]), read-only
//! target layout check ([`super::write::check_target`]), plus
//! `rustkube_server_single`'s CNI config decision (`default_cni`), CSI
//! preflight (`csi`), and optional local host preflight (`diagnose`).
//!
//! **Offline & read-only guarantees:**
//! - Never creates, modifies, locks, or deletes files or directories.
//! - Never inspects host paths (`/etc/cni/net.d`, `/opt/cni/bin`,
//!   `/var/lib/rancher/k3s/storage`, `/etc/rancher/k3s/registries.yaml`) unless
//!   explicitly passed by flag (or `--check-local-host`).
//! - Never follows untrusted hosts from snapshots or `registries.yaml`; the
//!   only network activity is an explicit opt-in `--probe-registry` against a
//!   loopback HTTP `host:port` (read-only `GET /v2/`, no credentials, no
//!   redirects, status line only).
//! - Never outputs Secret data, token values, `registries.yaml` credentials, or
//!   the contents of backup/key/token files; free-text fields pass through
//!   `rustkube_server_single::redact`.
//! - Never claims a backup has been restored by checking its presence
//!   (`restore_verified: false` everywhere, plus explicit `offline_limits`).
//! - Never advises applying `local.csi.rustkube.io/ownership-handoff=true`
//!   unless the operator explicitly attests `--old-writers-stopped`.

mod backup;
mod cni;
mod k3s_runtime;
mod kernel_mounts;
mod registry;
mod storage;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rk_apiserver::aggregation::BUILTIN_METRICS_API_SERVICE;
use rk_apiserver::kind::types::APIService;
use rk_apiserver::registry as apiserver_registry;
use rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET;
use rk_authn::csr::{NODE_CN_PREFIX, NODES_GROUP, usages};
use rk_controller_manager::csr::{
    CLAIM_NAME_PREFIX, CLAIM_NAMESPACE, REASON_NODE_IDENTITY_CLAIMED,
};
use rk_kubelet::config::{default_kubelet_version, defaults::NODE_LEASE_NAMESPACE};
use rustkube_server_single::config::{DEFAULT_DATA_DIR, DEFAULT_NODE_NAME, ServerConfig};
use rustkube_server_single::csi::{
    K3S_LOCAL_PATH_ROOT, check_no_driver_csi_preflight, run_node_csi_preflight,
};
use rustkube_server_single::diagnose::{self, HostFacts, Severity};
use rustkube_server_single::redact::{redact_text, redact_value};
use rustkube_server_single::store::KmsConfig;
use serde_json::{Value, json};

use crate::agent::{CLIENT_CERT_FILE, DEFAULT_AGENT_DATA_DIR};
use crate::{help, usage_or_json, wants_json};

use super::import_kms::{self, KmsFlags};
use super::plan::{self, Plan};
use super::source::{self, Source};
use super::{FLAG_NETWORK_POLICY, NetworkPolicyTarget, network_policy_count, write};

/// Stable JSON schema version for `rustkube migrate preflight -o json`.
pub const SCHEMA_VERSION: u32 = 1;

/// Exit code when one or more blocker checks fail (matches `import-snapshot --precheck`).
pub const EXIT_BLOCKED: u8 = 6;

/// `rustkube migrate preflight --help`.
pub const USAGE: &str = "\
usage: rustkube migrate preflight [SOURCE] [flags]

  Strictly read-only, offline-capable preflight for a K3s to bare-metal
  RustKube cutover. Writes nothing, never touches live host paths unless
  explicitly passed (or --check-local-host), and never probes registries
  automatically.

  SOURCE (optional) is an etcd v3 snapshot, K3s/kine state.db, or JSON bundle.
  Omitted inputs are reported as `unverified` rather than silently passing.

  Snapshot & target:
      --format F                  auto (default) | etcd | sqlite | bundle
      --data-dir DIR              target RustKube data dir (must be absent/empty
                                  unless --force finishes an interrupted import)
      --force                     allow an interrupted import's leftovers in --data-dir
      --node-name NODE            target node name (for PV affinity & path checks)
      --network-policy M          native (default) | external | off
      --skip-rejects              treat non-mandatory snapshot rejects as warnings
      --reissue-legacy-sa-tokens  plan clearing mutable legacy SA tokens (note:
                                  rollback via export-snapshot stays BLOCKED)
      --kms-key-file PATH         target server KMS key file (never printed)
      --kms-config PATH           target server KMS config JSON
      --kms-socket PATH           target server KMS v2 Unix socket
      --kms-provider-name NAME    KMS provider name (with --kms-key-file/--kms-socket)
      --kms-key-id ID             KMS key ID (with --kms-key-file)
      --no-local-csi              target disables built-in local.csi.rustkube.io
      --disable-agent             target is control-plane-only (no kubelet/CSI)
      --check-local-host          opt in to running server diagnose::preflight and
                                  read-only K3s runtime/mount visibility checks on
                                  this host (and defaulting CNI dirs if omitted)

  CNI:
      --cni-conf-dir DIR          CNI config dir to inspect (e.g. /etc/cni/net.d)
      --cni-bin-dir DIR           CNI plugin dir to inspect (repeatable)
      --no-default-cni            target disables RustKube's default 10-rustkube.conflist

  Image registries:
      --registries-config PATH    K3s registries.yaml (metadata only; no creds printed)
      --insecure-registry H:P     loopback HTTP registry configured on target (repeatable)
      --probe-registry H:P        explicit safe read-only GET /v2/ probe against a
                                  loopback HTTP host:port (repeatable; never follows
                                  untrusted hosts from snapshots or registries.yaml)

  Local-path PVs & fencing:
      --adopt-k3s-local-path      target starts with --adopt-k3s-local-path
      --k3s-storage-root DIR      K3s local-path storage root to inspect on disk
      --local-path-root DIR       additional local-path root to allow (repeatable)
      --old-writers-stopped       operator attestation that K3s/k3s-agent, containerd,
                                  and all old pod writers are stopped and fenced
                                  (ownership-handoff advice is withheld without this)

  Backups & restore prerequisites (presence/checksums only; NEVER claims restored):
      --backup-snapshot PATH      control-plane backup snapshot (repeatable)
      --pv-backup PV=PATH         separate PV data backup file/dir (repeatable)
      --node-local-pv-backups     scope partial PV backup blocking to --node-name (and
                                  unpinned PVs); other nodes' unprovided PVs are reported
                                  as unverified remote volumes instead of blocking
      --k3s-token-file PATH       K3s server token backup (existence only; unread)
      --k3s-tls-backup PATH       K3s server TLS/PKI backup (existence only; unread)
      --k3s-encryption-config P   K3s encryption config backup (existence only; unread)

  Preserved Node identities:
      Imported Nodes keep their UID, spec, and status verbatim, so they may show
      Ready with stale K3s heartbeats even before any RustKube worker joins.
      Normal bootstrap-token enrollment for those names is denied with
      NodeIdentityAlreadyClaimed. Pass SOURCE to inspect preserved Nodes and
      view the operator-authorized client CSR, pre-seed/rotation, and fresh
      post-join verification procedure (also summarized in `rustkube agent --help`).

  Aggregated APIServices:
      External apiregistration.k8s.io/v1 APIServices are imported unchanged and
      never automatically deleted or mutated. RustKube's strict TLS policy
      rejects insecureSkipTLSVerify=true by default (Available=False /
      FailedDiscoveryCheck, 503). K3s's default v1beta1.metrics.k8s.io pointing
      at kube-system/metrics-server with insecureSkipTLSVerify=true overrides
      RustKube's built-in local metrics API and breaks `kubectl top` until the
      old registration alone is backed up and removed (or given a verified
      spec.caBundle). Custom verified aggregation providers are preserved.

  Output:
  -o, --output text|json          output format (default text)
  -h, --help                      print this help and exit 0

exit codes:
  0  no blockers (inspect verdict/counts to distinguish pass, warn, and unverified)
  1  I/O failure writing output
  2  usage error
  6  blocked (one or more blocker checks failed)
";

/// Outcome status of a single preflight check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Check passed with no issues.
    Pass,
    /// Non-blocking warning requiring operator attention.
    Warn,
    /// Could not be verified (missing input or offline-only limit).
    Unverified,
    /// Blocking issue that must be resolved before cutover.
    Block,
}

impl Status {
    /// Stable lowercase JSON name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Unverified => "unverified",
            Self::Block => "block",
        }
    }

    /// Short uppercase tag for human-readable output.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Unverified => "UNVERIFIED",
            Self::Block => "BLOCK",
        }
    }
}

/// One structured, deterministic preflight check result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Stable dotted check identifier (e.g. `cni.plugins`).
    pub id: &'static str,
    /// Logical category (`snapshot`, `target`, `cni`, `registry`, `storage`, `workloads`, `secrets`, `backup`).
    pub category: &'static str,
    /// Check outcome status.
    pub status: Status,
    /// Concise, redacted summary message.
    pub message: String,
    /// Actionable, redacted remediation (empty when none is needed).
    pub remediation: String,
    /// Structured, deterministic, secret-free details.
    pub details: Value,
}

impl Check {
    pub(super) fn new(
        status: Status,
        id: &'static str,
        category: &'static str,
        message: impl Into<String>,
        remediation: impl Into<String>,
        details: Value,
    ) -> Self {
        let msg = message.into();
        let rem = remediation.into();
        Self {
            id,
            category,
            status,
            message: redact_text(&msg).into_owned(),
            remediation: redact_text(&rem).into_owned(),
            details,
        }
    }

    pub(super) fn block(
        id: &'static str,
        category: &'static str,
        message: impl Into<String>,
        remediation: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::new(Status::Block, id, category, message, remediation, details)
    }

    pub(super) fn unverified(
        id: &'static str,
        category: &'static str,
        message: impl Into<String>,
        remediation: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::new(
            Status::Unverified,
            id,
            category,
            message,
            remediation,
            details,
        )
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "category": self.category,
            "status": self.status.as_str(),
            "message": self.message,
            "remediation": self.remediation,
            "details": self.details,
        })
    }
}

/// Per-status counts across a [`Report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Checks with [`Status::Pass`].
    pub pass: u64,
    /// Checks with [`Status::Warn`].
    pub warn: u64,
    /// Checks with [`Status::Unverified`].
    pub unverified: u64,
    /// Checks with [`Status::Block`].
    pub block: u64,
}

impl Counts {
    /// Total number of checks.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.pass + self.warn + self.unverified + self.block
    }
}

/// Complete preflight report.
#[derive(Clone, Debug)]
pub struct Report {
    /// Ordered, deterministic list of check results.
    pub checks: Vec<Check>,
    /// Summary counts by status.
    pub counts: Counts,
    /// Overall verdict: `"blocked"`, `"unverified"`, `"warn"`, or `"pass"`.
    pub verdict: &'static str,
    /// `true` when every input-driven check was verified (only offline-only
    /// limits remain `unverified`).
    pub all_inputs_verified: bool,
    /// `true` when `counts.block == 0`.
    pub ok: bool,
    /// Process exit code (`0` or [`EXIT_BLOCKED`]).
    pub exit_code: u8,
}

impl Report {
    fn from_checks(checks: Vec<Check>) -> Self {
        let mut counts = Counts::default();
        let mut input_unverified = false;
        for c in &checks {
            match c.status {
                Status::Pass => counts.pass += 1,
                Status::Warn => counts.warn += 1,
                Status::Unverified => {
                    counts.unverified += 1;
                    if c.id != "backup.offline_evidence" {
                        input_unverified = true;
                    }
                }
                Status::Block => counts.block += 1,
            }
        }
        let verdict = if counts.block > 0 {
            "blocked"
        } else if counts.unverified > 0 {
            "unverified"
        } else if counts.warn > 0 {
            "warn"
        } else {
            "pass"
        };
        let ok = counts.block == 0;
        Self {
            checks,
            counts,
            verdict,
            all_inputs_verified: !input_unverified,
            ok,
            exit_code: if ok { 0 } else { EXIT_BLOCKED },
        }
    }

    /// Encodes the report as a single deterministic JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let checks: Vec<Value> = self.checks.iter().map(Check::to_json).collect();
        let mut obj = serde_json::Map::new();
        obj.insert("schema_version".to_owned(), json!(SCHEMA_VERSION));
        obj.insert("ok".to_owned(), json!(self.ok));
        obj.insert("command".to_owned(), json!("preflight"));
        obj.insert("exit_code".to_owned(), json!(self.exit_code));
        obj.insert("verdict".to_owned(), json!(self.verdict));
        obj.insert("has_blockers".to_owned(), json!(self.counts.block > 0));
        obj.insert("has_warnings".to_owned(), json!(self.counts.warn > 0));
        obj.insert(
            "has_unverified".to_owned(),
            json!(self.counts.unverified > 0),
        );
        obj.insert(
            "all_inputs_verified".to_owned(),
            json!(self.all_inputs_verified),
        );
        obj.insert("restore_verified".to_owned(), json!(false));
        obj.insert(
            "counts".to_owned(),
            json!({
                "total": self.counts.total(),
                "pass": self.counts.pass,
                "warn": self.counts.warn,
                "unverified": self.counts.unverified,
                "block": self.counts.block,
            }),
        );
        obj.insert("offline_limits".to_owned(), json!(backup::OFFLINE_LIMITS));
        obj.insert("checks".to_owned(), Value::Array(checks));
        if !self.ok {
            obj.insert(
                "error".to_owned(),
                json!({
                    "kind": "blocked",
                    "exit_code": self.exit_code,
                    "message": format!(
                        "preflight blocked by {} check(s); resolve blockers before cutover",
                        self.counts.block
                    ),
                }),
            );
        }
        Value::Object(obj)
    }
}

/// Parsed options for `rustkube migrate preflight`.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Optional K3s snapshot source path.
    pub source: Option<PathBuf>,
    /// Optional forced source format.
    pub format: Option<source::Format>,
    /// Optional target RustKube data dir.
    pub data_dir: Option<PathBuf>,
    /// Allow interrupted import leftovers in `data_dir`.
    pub force: bool,
    /// Optional target node name.
    pub node_name: Option<String>,
    /// Who enforces NetworkPolicies on the target.
    pub network_policy: NetworkPolicyTarget,
    /// Treat non-mandatory snapshot rejects as warnings.
    pub skip_rejects: bool,
    /// Plan clearing mutable legacy SA tokens (rollback remains blocked).
    pub reissue_legacy_sa_tokens: bool,
    /// Optional target KMS configuration.
    pub kms: Option<KmsConfig>,
    /// Target disables built-in `local.csi.rustkube.io`.
    pub no_local_csi: bool,
    /// Target is control-plane-only.
    pub disable_agent: bool,
    /// Opt in to running local `diagnose::preflight`.
    pub check_local_host: bool,
    /// Optional CNI config directory.
    pub cni_conf_dir: Option<PathBuf>,
    /// Repeatable CNI plugin directories.
    pub cni_bin_dirs: Vec<PathBuf>,
    /// Target disables RustKube's default CNI config.
    pub no_default_cni: bool,
    /// Optional K3s `registries.yaml` path.
    pub registries_config: Option<PathBuf>,
    /// Repeatable loopback HTTP insecure registries.
    pub insecure_registries: Vec<String>,
    /// Repeatable explicit opt-in loopback HTTP `/v2/` probe targets.
    pub probe_registries: Vec<String>,
    /// Target enables `--adopt-k3s-local-path`.
    pub adopt_k3s_local_path: bool,
    /// Optional K3s local-path storage root to inspect.
    pub k3s_storage_root: Option<PathBuf>,
    /// Repeatable additional local-path roots.
    pub local_path_roots: Vec<PathBuf>,
    /// Operator attestation that old writers are stopped and fenced.
    pub old_writers_stopped: bool,
    /// Repeatable control-plane backup snapshot paths.
    pub backup_snapshots: Vec<PathBuf>,
    /// Separate PV data backup paths keyed by PV name.
    pub pv_backups: BTreeMap<String, PathBuf>,
    /// Scope partial PV backup coverage blocking to `node_name` (and unpinned PVs),
    /// reporting unsupplied PVs pinned to other nodes as `unverified`.
    pub node_local_pv_backups: bool,
    /// Optional K3s token file backup path.
    pub k3s_token_file: Option<PathBuf>,
    /// Optional K3s TLS/PKI backup path.
    pub k3s_tls_backup: Option<PathBuf>,
    /// Optional K3s encryption config backup path.
    pub k3s_encryption_config: Option<PathBuf>,
    /// Emit JSON on stdout.
    pub json: bool,
}

/// Runs `rustkube migrate preflight <args>`.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = wants_json(args);
    let opts = match parse_args(args) {
        Ok(Some(o)) => o,
        Ok(None) => return help(out, USAGE),
        Err(msg) => {
            let safe = redact_text(&msg);
            return usage_or_json(
                out,
                err,
                as_json,
                "preflight",
                &format!("migrate preflight: {safe}"),
                USAGE,
            );
        }
    };
    let report = evaluate(&opts);
    let write_res = if opts.json {
        writeln!(out, "{}", report.to_json_value())
    } else {
        write_human(out, &report)
    };
    match write_res {
        Ok(()) => report.exit_code,
        Err(e) => {
            if !opts.json {
                drop(writeln!(
                    err,
                    "rustkube migrate preflight: write failed: {e}"
                ));
            }
            1
        }
    }
}

/// Evaluates all preflight checks for `opts` without mutating any state.
#[must_use]
pub fn evaluate(opts: &Options) -> Report {
    let mut checks = Vec::new();

    let loaded = evaluate_snapshot(opts, &mut checks);
    checks.push(evaluate_target_data_dir(opts));
    checks.push(evaluate_target_csi_state(opts));
    checks.push(evaluate_target_host_preflight(opts));
    checks.push(k3s_runtime::evaluate(opts.check_local_host));

    checks.extend(cni::evaluate(&cni::CniInput {
        conf_dir: opts.cni_conf_dir.as_deref(),
        bin_dirs: &opts.cni_bin_dirs,
        no_default_cni: opts.no_default_cni,
        data_dir: opts.data_dir.as_deref(),
        check_local_host: opts.check_local_host,
    }));

    let inv_ref = loaded.as_ref().map(|(_, inv)| inv);
    checks.extend(registry::evaluate(&registry::RegistryInput {
        images: inv_ref.map(|i| i.images.as_slice()),
        node_name: opts.node_name.as_deref(),
        registries_config: opts.registries_config.as_deref(),
        insecure_registries: &opts.insecure_registries,
        probe_targets: &opts.probe_registries,
    }));

    if let Some((plan, inv)) = loaded.as_ref() {
        checks.extend(storage::evaluate(&storage::StorageInput {
            plan,
            inv,
            node_name: opts.node_name.as_deref(),
            data_dir: opts.data_dir.as_deref(),
            adopt_k3s_local_path: opts.adopt_k3s_local_path,
            k3s_storage_root: opts.k3s_storage_root.as_deref(),
            local_path_roots: &opts.local_path_roots,
            no_local_csi: opts.no_local_csi,
            old_writers_stopped: opts.old_writers_stopped,
            reissue_legacy_sa_tokens: opts.reissue_legacy_sa_tokens,
            check_local_host: opts.check_local_host,
        }));
    } else {
        checks.extend(storage::unverified_without_snapshot());
    }

    checks.extend(backup::evaluate(&backup::BackupInput {
        source: opts.source.as_deref(),
        data_dir: opts.data_dir.as_deref(),
        k3s_storage_root: opts.k3s_storage_root.as_deref(),
        node_name: opts.node_name.as_deref(),
        node_local_pv_backups: opts.node_local_pv_backups,
        inv: inv_ref,
        backup_snapshots: &opts.backup_snapshots,
        pv_backups: &opts.pv_backups,
        k3s_token_file: opts.k3s_token_file.as_deref(),
        k3s_tls_backup: opts.k3s_tls_backup.as_deref(),
        k3s_encryption_config: opts.k3s_encryption_config.as_deref(),
        has_target_kms: opts.kms.is_some(),
    }));

    Report::from_checks(checks)
}

fn evaluate_snapshot(
    opts: &Options,
    checks: &mut Vec<Check>,
) -> Option<(Plan, storage::SnapshotInventory)> {
    let Some(src_path) = opts.source.as_deref() else {
        checks.push(Check::unverified(
            "snapshot.source",
            "snapshot",
            "no source snapshot supplied; snapshot compatibility and cluster objects were not checked",
            "pass a K3s etcd snapshot, kine state.db, or JSON bundle as <SOURCE>",
            json!({ "supplied": false }),
        ));
        checks.push(Check::unverified(
            "snapshot.plan",
            "snapshot",
            "source snapshot not supplied; import compatibility plan was not run",
            "pass <SOURCE> to validate every object with RustKube's storage codecs",
            json!({ "supplied": false }),
        ));
        checks.push(unverified_preserved_nodes(
            "source snapshot not supplied; preserved Node identities were not checked",
            "pass <SOURCE> to inspect preserved Node identities and stale snapshot status",
            json!({ "supplied": false }),
        ));
        checks.push(unverified_api_services(
            "source snapshot not supplied; external APIService TLS settings were not checked",
            "pass <SOURCE> to inspect aggregated APIServices for insecureSkipTLSVerify=true",
            json!({ "supplied": false }),
        ));
        return None;
    };

    let src = match source::read(src_path, opts.format) {
        Ok(s) => s,
        Err(e) => {
            let safe = redact_text(&e.to_string()).into_owned();
            checks.push(Check::block(
                "snapshot.source",
                "snapshot",
                format!(
                    "failed to read source snapshot `{}`: {safe}",
                    src_path.display()
                ),
                "verify the snapshot path, permissions, format (--format), and integrity \
                 (for SQLite, stop K3s, copy state.db with state.db-wal, and checkpoint the copy)",
                json!({
                    "source": src_path.display().to_string(),
                    "error_kind": e.kind().name(),
                    "error_exit_code": e.kind().exit_code(),
                }),
            ));
            checks.push(Check::unverified(
                "snapshot.plan",
                "snapshot",
                "import compatibility plan skipped because the source snapshot could not be read",
                "resolve the snapshot.source blocker first",
                json!({ "source_loaded": false }),
            ));
            checks.push(unverified_preserved_nodes(
                "preserved Node check skipped because the source snapshot could not be read",
                "resolve the snapshot.source blocker first",
                json!({ "source_loaded": false }),
            ));
            checks.push(unverified_api_services(
                "external APIService check skipped because the source snapshot could not be read",
                "resolve the snapshot.source blocker first",
                json!({ "source_loaded": false }),
            ));
            return None;
        }
    };

    checks.push(build_source_ok_check(src_path, &src));

    let mut plan = plan::plan_with(
        &src,
        opts.node_name.as_deref(),
        opts.reissue_legacy_sa_tokens,
    );
    let inv = storage::extract_inventory(&src, &plan);
    evaluate_snapshot_plan(opts, &mut plan, checks);
    checks.push(evaluate_preserved_nodes(opts, &inv));
    checks.push(evaluate_stale_pods(&inv));
    checks.push(evaluate_api_services(&inv));
    Some((plan, inv))
}

fn build_source_ok_check(src_path: &Path, src: &Source) -> Check {
    let notes: Vec<String> = src
        .notes
        .iter()
        .map(|n| redact_text(n).into_owned())
        .collect();
    Check::new(
        Status::Pass,
        "snapshot.source",
        "snapshot",
        format!(
            "read {} source `{}` ({} live key(s), head_rev={})",
            src.format.name(),
            src_path.display(),
            src.kvs.len(),
            src.head_rev
        ),
        "",
        json!({
            "source": src_path.display().to_string(),
            "format": src.format.name(),
            "live_keys": src.kvs.len(),
            "head_rev": src.head_rev,
            "compacted_rev": src.compacted_rev,
            "reader_rejects": src.rejects.len(),
            "notes": notes,
        }),
    )
}

#[allow(clippy::too_many_lines)]
fn evaluate_snapshot_plan(opts: &Options, plan: &mut Plan, checks: &mut Vec<Check>) {
    let (sealed_mode, encode_bytes, kms_or_encode_err) = seal_and_encode_check(opts, plan);
    let r = &plan.report;
    let mandatory_rejects: Vec<Value> = r
        .rejects
        .iter()
        .filter(|i| i.mandatory)
        .map(|i| json!({ "key": i.key, "reason": redact_text(&i.reason), "mandatory": true }))
        .collect();
    let other_rejects: Vec<Value> = r
        .rejects
        .iter()
        .filter(|i| !i.mandatory)
        .map(|i| json!({ "key": i.key, "reason": redact_text(&i.reason), "mandatory": false }))
        .collect();
    let netpol_count = network_policy_count(r);
    let netpol_blocked = netpol_count > 0 && opts.network_policy == NetworkPolicyTarget::Off;

    let details = json!({
        "source_keys": r.source_keys,
        "builtin_objects": r.builtin_objects,
        "custom_resources": r.custom_resources,
        "crds": r.crds.len(),
        "reservations": r.reservations,
        "skipped": r.skipped.len(),
        "rejected": r.rejects.len(),
        "mandatory_rejects": mandatory_rejects,
        "other_rejects": other_rejects,
        "converted_crds": r.converted_crds,
        "network_policies": netpol_count,
        "network_policy_target": opts.network_policy.name(),
        "head_rev": plan.head_rev,
        "compacted_rev": plan.compacted_rev,
        "revision_offset": r.revision_offset,
        "bootstrap_marker": r.bootstrap_marker,
        "secrets_encryption": sealed_mode,
        "checkpoint_bytes": encode_bytes,
        "resources": r.resources,
    });

    if let Some(err) = kms_or_encode_err {
        checks.push(Check::block(
            "snapshot.plan",
            "snapshot",
            format!("checkpoint sealing/encoding failed: {err}"),
            "fix the --kms-* configuration or reduce snapshot size below max_checkpoint_bytes",
            details,
        ));
    } else if !mandatory_rejects.is_empty() {
        checks.push(Check::block(
            "snapshot.plan",
            "snapshot",
            format!(
                "{} mandatory snapshot reject(s) cannot be overridden by --skip-rejects",
                mandatory_rejects.len()
            ),
            "resolve every mandatory reject listed in details (e.g. decrypt k8s:enc: values, \
             remove unsupported DRA objects, fix legacy SA tokens or invalid CRDs/APIServices)",
            details,
        ));
    } else if !other_rejects.is_empty() && !opts.skip_rejects {
        checks.push(Check::block(
            "snapshot.plan",
            "snapshot",
            format!(
                "{} key(s) rejected by RustKube import planner",
                other_rejects.len()
            ),
            "fix the rejected objects in the source snapshot, or pass --skip-rejects if skipping \
             non-mandatory keys is acceptable",
            details,
        ));
    } else if netpol_blocked {
        checks.push(Check::block(
            "snapshot.plan",
            "snapshot",
            format!(
                "{netpol_count} NetworkPolicy object(s) would be served unenforced with \
                 {FLAG_NETWORK_POLICY}=off (isolated pods would fail open)"
            ),
            "use --network-policy=native (RustKube's enforcer) or --network-policy=external \
             (with an enforcing CNI)",
            details,
        ));
    } else if !other_rejects.is_empty() {
        checks.push(Check::new(
            Status::Warn,
            "snapshot.plan",
            "snapshot",
            format!(
                "{} non-mandatory key(s) will be skipped under --skip-rejects",
                other_rejects.len()
            ),
            "review the skipped non-mandatory rejects before cutover",
            details,
        ));
    } else if netpol_count > 0 && opts.network_policy == NetworkPolicyTarget::External {
        checks.push(Check::new(
            Status::Warn,
            "snapshot.plan",
            "snapshot",
            format!(
                "import plan passed ({} built-ins, {} CRs, {} skipped); {netpol_count} \
                 NetworkPolicy object(s) rely on an external enforcing CNI",
                r.builtin_objects,
                r.custom_resources,
                r.skipped.len()
            ),
            "confirm your chosen CNI enforces Kubernetes NetworkPolicy on the target cluster",
            details,
        ));
    } else {
        checks.push(Check::new(
            Status::Pass,
            "snapshot.plan",
            "snapshot",
            format!(
                "import plan passed ({} built-ins, {} CRs, {} CRDs, {} skipped, 0 rejected)",
                r.builtin_objects,
                r.custom_resources,
                r.crds.len(),
                r.skipped.len()
            ),
            "",
            details,
        ));
    }

    if r.value_findings.total > 0 {
        checks.push(Check::new(
            Status::Warn,
            "snapshot.value_findings",
            "snapshot",
            format!(
                "{} report-only custom resource value finding(s) (copied unchanged; future \
                 mutations to those fields will be validated)",
                r.value_findings.total
            ),
            "review value findings via `rustkube migrate import-snapshot --precheck`",
            json!({ "total": r.value_findings.total }),
        ));
    }

    let secret_count = r.resources.get("secrets").copied().unwrap_or(0);
    if secret_count > 0 && opts.kms.is_none() {
        checks.push(Check::new(
            Status::Warn,
            "snapshot.secrets_encryption",
            "secrets",
            format!(
                "{secret_count} Secret(s) would be imported in plaintext (no --kms-* flags supplied)"
            ),
            "pass the target server's --kms-key-file, --kms-config, or --kms-socket if the \
             target cluster encrypts Secrets at rest",
            json!({ "secret_count": secret_count, "mode": "plaintext" }),
        ));
    }
}

fn unverified_preserved_nodes(message: &str, remediation: &str, details: Value) -> Check {
    Check::unverified(
        "snapshot.preserved_nodes",
        "snapshot",
        message,
        remediation,
        details,
    )
}

fn format_node_names(nodes: &[storage::NodeInfo]) -> String {
    const MAX_LISTED: usize = 8;
    let shown: Vec<&str> = nodes
        .iter()
        .take(MAX_LISTED)
        .map(|n| n.name.as_str())
        .collect();
    let extra = nodes.len().saturating_sub(shown.len());
    if extra > 0 {
        format!("{} (+{extra} more)", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_preserved_nodes(opts: &Options, inv: &storage::SnapshotInventory) -> Check {
    if inv.nodes.is_empty() {
        return Check::new(
            Status::Pass,
            "snapshot.preserved_nodes",
            "snapshot",
            "no preserved Node objects in snapshot",
            "",
            json!({
                "preserved_count": 0,
                "stale_ready_count": 0,
                "nodes": [],
            }),
        );
    }

    let stale_ready_nodes: Vec<&str> = inv
        .nodes
        .iter()
        .filter(|n| n.ready_status.as_deref() == Some("True"))
        .map(|n| n.name.as_str())
        .collect();
    let target_node_preserved = opts
        .node_name
        .as_deref()
        .is_some_and(|target| inv.nodes.iter().any(|n| n.name == target));
    let nodes_json: Vec<Value> = inv
        .nodes
        .iter()
        .map(|n| {
            json!({
                "name": n.name,
                "uid": n.uid,
                "ready_status": n.ready_status,
                "last_heartbeat_time": n.last_heartbeat_time,
                "kubelet_version": n.kubelet_version,
            })
        })
        .collect();
    let names = format_node_names(&inv.nodes);
    let message = if stale_ready_nodes.is_empty() {
        format!(
            "{} preserved Node object(s) ({names}) will be imported verbatim (status and \
             heartbeats come from the snapshot, not a live RustKube worker); normal agent \
             bootstrap-token enrollment for these names will be denied with \
             {REASON_NODE_IDENTITY_CLAIMED}",
            inv.nodes.len(),
        )
    } else {
        format!(
            "{} preserved Node object(s) ({names}) will be imported verbatim ({} show Ready=True \
             with stale snapshot heartbeats even before any RustKube worker joins); normal agent \
             bootstrap-token enrollment for these names will be denied with \
             {REASON_NODE_IDENTITY_CLAIMED}",
            inv.nodes.len(),
            stale_ready_nodes.len(),
        )
    };

    let subject_fmt = format!("CN={NODE_CN_PREFIX}<node>, O={NODES_GROUP}");
    let cert_path_fmt = format!("<agent-data-dir>/pki/{CLIENT_CERT_FILE}");
    let claim_fmt = format!("{CLAIM_NAMESPACE}/{CLAIM_NAME_PREFIX}<node>");
    let expected_kubelet_version = default_kubelet_version();
    let signals = [
        "Node metadata.uid matches the preserved snapshot UID (not deleted or recreated)".to_owned(),
        "Node Ready condition lastHeartbeatTime is strictly newer than the snapshot timestamp and cutover start".to_owned(),
        format!(
            "Node status.nodeInfo.kubeletVersion updated from the source cluster to RustKube (e.g. {expected_kubelet_version})"
        ),
        format!(
            "Lease {NODE_LEASE_NAMESPACE}/<node> holderIdentity is <node> with spec.renewTime strictly newer than the snapshot timestamp"
        ),
        format!("durable node-claim ConfigMap {claim_fmt} exists after operator CSR issuance"),
    ];
    let remediation = format!(
        "do not delete or recreate Nodes, relax identity protection, or approve bootstrap-token \
         CSRs; for each worker keeping its preserved Node name <node>: \
         (1) generate a private key and PKCS#10 CSR with subject {subject_fmt}; \
         (2) as an operator (system:masters), submit a certificates.k8s.io/v1 \
         CertificateSigningRequest with signerName={SIGNER_KUBE_APISERVER_CLIENT_KUBELET} and \
         usages [{}, {}], then approve it (`kubectl certificate approve <csr>`) so the signer \
         issues the certificate and records {claim_fmt}; \
         (3) pre-seed {cert_path_fmt} (default {DEFAULT_AGENT_DATA_DIR}/pki/{CLIENT_CERT_FILE}, \
         mode 0600, non-symlink, pki dir 0700) with the signed certificate PEM followed by its \
         private key PEM, then start `rustkube agent` in bootstrap mode (`--server`, `--ca-cert`, \
         `--bootstrap-token-file` — unread once the cert exists; avoid `--kubeconfig` if you want \
         automatic rotation) so it reuses the cert, preserves the Node UID, and rotates via \
         selfnodeclient; \
         (4) do not trust imported Ready status: verify unchanged metadata.uid, Ready \
         lastHeartbeatTime strictly newer than the snapshot timestamp, \
         status.nodeInfo.kubeletVersion updated to RustKube ({expected_kubelet_version}), and a \
         fresh {NODE_LEASE_NAMESPACE}/<node> renewTime",
        usages::DIGITAL_SIGNATURE,
        usages::CLIENT_AUTH,
    );

    Check::new(
        Status::Warn,
        "snapshot.preserved_nodes",
        "snapshot",
        message,
        remediation,
        json!({
            "preserved_count": inv.nodes.len(),
            "stale_ready_count": stale_ready_nodes.len(),
            "stale_ready_nodes": stale_ready_nodes,
            "target_node_preserved": target_node_preserved,
            "nodes": nodes_json,
            "bootstrap_denial_reason": REASON_NODE_IDENTITY_CLAIMED,
            "signer_name": SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
            "subject_format": subject_fmt,
            "usages": [usages::DIGITAL_SIGNATURE, usages::CLIENT_AUTH],
            "client_cert_path": cert_path_fmt,
            "default_agent_data_dir": DEFAULT_AGENT_DATA_DIR,
            "claim_configmap_format": claim_fmt,
            "expected_kubelet_version": expected_kubelet_version,
            "post_join_verification_signals": signals,
        }),
    )
}

fn unverified_api_services(message: &str, remediation: &str, details: Value) -> Check {
    Check::unverified(
        "snapshot.api_services",
        "snapshot",
        message,
        remediation,
        details,
    )
}

fn is_default_k3s_metrics_api_service(a: &storage::ApiServiceInfo) -> bool {
    a.name == BUILTIN_METRICS_API_SERVICE
        && a.service_namespace == storage::K3S_METRICS_SERVER_NAMESPACE
        && a.service_name == storage::K3S_METRICS_SERVER_NAME
}

fn format_service_ref(a: &storage::ApiServiceInfo) -> String {
    match a.service_port {
        Some(port) if port != 443 => format!("{}/{}:{port}", a.service_namespace, a.service_name),
        _ => format!("{}/{}", a.service_namespace, a.service_name),
    }
}

fn api_service_json(a: &storage::ApiServiceInfo) -> Value {
    json!({
        "name": a.name,
        "group": a.group,
        "version": a.version,
        "service": format!("{}/{}", a.service_namespace, a.service_name),
        "port": a.service_port,
        "insecure_skip_tls_verify": a.insecure_skip_tls_verify,
        "has_ca_bundle": a.has_ca_bundle,
        "overrides_builtin_metrics": a.name == BUILTIN_METRICS_API_SERVICE,
        "is_default_k3s_metrics_server": is_default_k3s_metrics_api_service(a),
    })
}

fn format_api_service_names(items: &[&storage::ApiServiceInfo]) -> String {
    const MAX_LISTED: usize = 8;
    let shown: Vec<&str> = items
        .iter()
        .take(MAX_LISTED)
        .map(|a| a.name.as_str())
        .collect();
    let extra = items.len().saturating_sub(shown.len());
    if extra > 0 {
        format!("{} (+{extra} more)", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

fn evaluate_stale_pods(inv: &storage::SnapshotInventory) -> Check {
    const SAMPLE_LIMIT: usize = 20;
    if inv.stale_pods.is_empty() {
        return Check::new(
            Status::Pass,
            "snapshot.stale_pods",
            "snapshot",
            "no stale or stuck Pods (Failed, Unknown, ContainerCreating, ContainerStatusUnknown) in snapshot",
            "",
            json!({
                "stale_count": 0,
                "by_reason": {},
                "samples": [],
            }),
        );
    }
    let mut by_reason: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for p in &inv.stale_pods {
        *by_reason.entry(p.reason.as_str()).or_insert(0) += 1;
    }
    let mut sorted: Vec<&storage::StalePodInfo> = inv.stale_pods.iter().collect();
    sorted.sort_by(|a, b| a.namespace.cmp(&b.namespace).then(a.name.cmp(&b.name)));
    let samples: Vec<Value> = sorted
        .iter()
        .take(SAMPLE_LIMIT)
        .map(|p| {
            json!({
                "namespace": p.namespace,
                "name": p.name,
                "phase": p.phase,
                "reason": p.reason,
                "node_name": p.node_name,
            })
        })
        .collect();
    let breakdown = by_reason
        .iter()
        .map(|(r, c)| format!("{c} {r}"))
        .collect::<Vec<_>>()
        .join(", ");
    Check::new(
        Status::Warn,
        "snapshot.stale_pods",
        "snapshot",
        format!(
            "{} stale or stuck Pod(s) ({breakdown}) will be imported verbatim; \
             RustKube preserves imported Pod objects and PodGC only sweeps terminal Pods \
             above 12,500, while Pending/ContainerCreating Pods without \
             activeDeadlineSeconds retry indefinitely",
            inv.stale_pods.len(),
        ),
        "review and delete unwanted terminal (Failed/Error), ContainerStatusUnknown, or \
         long-stuck ContainerCreating Pods before or after cutover (e.g. \
         `kubectl delete pod -n <ns> <name>`); for Pods pinned to un-rejoined legacy \
         Nodes, remove them explicitly once the replacement workload is verified",
        json!({
            "stale_count": inv.stale_pods.len(),
            "by_reason": by_reason,
            "samples": samples,
            "truncated": inv.stale_pods.len() > SAMPLE_LIMIT,
        }),
    )
}

#[allow(clippy::too_many_lines)]
fn evaluate_api_services(inv: &storage::SnapshotInventory) -> Check {
    let default_k3s_insecure = inv
        .api_services
        .iter()
        .find(|a| a.insecure_skip_tls_verify && is_default_k3s_metrics_api_service(a));
    let other_metrics_insecure = inv.api_services.iter().find(|a| {
        a.insecure_skip_tls_verify
            && a.name == BUILTIN_METRICS_API_SERVICE
            && !is_default_k3s_metrics_api_service(a)
    });
    let other_insecure: Vec<&storage::ApiServiceInfo> = inv
        .api_services
        .iter()
        .filter(|a| a.insecure_skip_tls_verify && a.name != BUILTIN_METRICS_API_SERVICE)
        .collect();
    let preserved: Vec<&storage::ApiServiceInfo> = inv
        .api_services
        .iter()
        .filter(|a| !a.insecure_skip_tls_verify)
        .collect();
    let insecure_all: Vec<&storage::ApiServiceInfo> = inv
        .api_services
        .iter()
        .filter(|a| a.insecure_skip_tls_verify)
        .collect();
    let with_ca_count = preserved.iter().filter(|a| a.has_ca_bundle).count();

    let details = json!({
        "remote_count": inv.api_services.len(),
        "insecure_count": insecure_all.len(),
        "verified_count": preserved.len(),
        "verified_with_ca_bundle_count": with_ca_count,
        "default_k3s_metrics_server_insecure": default_k3s_insecure.is_some(),
        "overrides_builtin_metrics_insecure": default_k3s_insecure.is_some() || other_metrics_insecure.is_some(),
        "metrics_server_deployment_present": inv.metrics_server_deployment,
        "strict_tls_default": true,
        "insecure_apiservices": insecure_all.iter().map(|a| api_service_json(a)).collect::<Vec<_>>(),
        "preserved_apiservices": preserved.iter().map(|a| api_service_json(a)).collect::<Vec<_>>(),
    });

    if inv.api_services.is_empty() {
        return Check::new(
            Status::Pass,
            "snapshot.api_services",
            "snapshot",
            "no external APIService registrations in snapshot",
            "",
            details,
        );
    }
    if insecure_all.is_empty() {
        return Check::new(
            Status::Pass,
            "snapshot.api_services",
            "snapshot",
            format!(
                "no external APIService sets insecureSkipTLSVerify=true ({} external \
                 registration(s) preserved; {with_ca_count} with caBundle set)",
                preserved.len(),
            ),
            "",
            details,
        );
    }

    let mut msg_parts = Vec::new();
    let mut rem_parts = vec![
        "keep RustKube's strict aggregation TLS policy enabled (do not pass \
         --allow-insecure-apiservice-tls); RustKube imports APIServices unchanged and never \
         automatically deletes or mutates them"
            .to_owned(),
    ];

    if let Some(m) = default_k3s_insecure {
        let svc = format_service_ref(m);
        let deploy_note = if inv.metrics_server_deployment {
            format!(
                " (Deployment {}/{} is also present in the snapshot)",
                storage::K3S_METRICS_SERVER_NAMESPACE,
                storage::K3S_METRICS_SERVER_NAME
            )
        } else {
            String::new()
        };
        msg_parts.push(format!(
            "apiregistration.k8s.io/v1 APIService {BUILTIN_METRICS_API_SERVICE} points at \
             {svc}{deploy_note} with insecureSkipTLSVerify=true; it overrides RustKube's built-in \
             local metrics API but is rejected by default strict TLS \
             (allow_insecure_apiservice_tls=false, Available=False / FailedDiscoveryCheck, 503, \
             without presenting the front-proxy client certificate), breaking `kubectl top` until \
             the old registration alone is backed up and removed"
        ));
        rem_parts.push(format!(
            "to use RustKube's built-in local metrics API after cutover, back up and remove only \
             the {BUILTIN_METRICS_API_SERVICE} APIService registration (do not delete the \
             {}/{} Deployment or Service): \
             (1) `kubectl get apiservice {BUILTIN_METRICS_API_SERVICE} -o yaml > \
             {BUILTIN_METRICS_API_SERVICE}.backup.yaml`; \
             (2) `kubectl delete apiservice {BUILTIN_METRICS_API_SERVICE}`; \
             (3) verify the local controller re-registers {BUILTIN_METRICS_API_SERVICE} as \
             Available=True (Local, spec.service unset) via \
             `kubectl get apiservice {BUILTIN_METRICS_API_SERVICE}` and confirm `kubectl top \
             nodes` / `kubectl top pods` succeed; alternatively, to keep an external \
             metrics-server, configure a verified spec.caBundle with insecureSkipTLSVerify=false",
            storage::K3S_METRICS_SERVER_NAMESPACE,
            storage::K3S_METRICS_SERVER_NAME,
        ));
    } else if let Some(m) = other_metrics_insecure {
        let svc = format_service_ref(m);
        msg_parts.push(format!(
            "non-default apiregistration.k8s.io/v1 APIService {BUILTIN_METRICS_API_SERVICE} \
             points at {svc} with insecureSkipTLSVerify=true; it overrides RustKube's built-in \
             local metrics API but is rejected by default strict TLS \
             (allow_insecure_apiservice_tls=false, Available=False / FailedDiscoveryCheck, 503), \
             breaking `kubectl top`"
        ));
        rem_parts.push(format!(
            "for {BUILTIN_METRICS_API_SERVICE} ({svc}), either configure a verified spec.caBundle \
             with insecureSkipTLSVerify=false to keep that custom provider, or to switch to \
             RustKube's built-in local metrics API back up and delete only the APIService \
             registration (`kubectl get apiservice {BUILTIN_METRICS_API_SERVICE} -o yaml > \
             {BUILTIN_METRICS_API_SERVICE}.backup.yaml` then \
             `kubectl delete apiservice {BUILTIN_METRICS_API_SERVICE}`) and verify Available=True \
             (Local) and `kubectl top`"
        ));
    }

    if !other_insecure.is_empty() {
        let listed = other_insecure
            .iter()
            .take(8)
            .map(|a| format!("{} ({})", a.name, format_service_ref(a)))
            .collect::<Vec<_>>()
            .join(", ");
        let extra = other_insecure.len().saturating_sub(8);
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        msg_parts.push(format!(
            "{} other external APIService registration(s) ({listed}{suffix}) set \
             insecureSkipTLSVerify=true and will be rejected by default strict TLS \
             (Available=False / FailedDiscoveryCheck, 503)",
            other_insecure.len(),
        ));
        rem_parts.push(format!(
            "for {}, configure a verified spec.caBundle with insecureSkipTLSVerify=false (do not \
             delete custom aggregation providers; no local controller will re-register them)",
            format_api_service_names(&other_insecure),
        ));
    }

    if !preserved.is_empty() {
        let names = format_api_service_names(&preserved);
        msg_parts.push(format!(
            "{} external APIService registration(s) ({names}) do not set \
             insecureSkipTLSVerify=true and are preserved as imported",
            preserved.len(),
        ));
        rem_parts.push(format!(
            "leave custom verified aggregation provider(s) ({names}) untouched (never run \
             wildcard deletes against APIServices)"
        ));
    }

    Check::new(
        Status::Warn,
        "snapshot.api_services",
        "snapshot",
        msg_parts.join("; "),
        rem_parts.join("; "),
        details,
    )
}

/// Returns `(names, has_default_k3s_metrics)` for all remote `APIService`
/// entries in `plan` that set `insecureSkipTLSVerify: true`.
#[must_use]
pub(super) fn insecure_remote_apiservices(plan: &Plan) -> (Vec<String>, bool) {
    let mut names = Vec::new();
    let mut has_default_k3s_metrics = false;
    for entry in &plan.entries {
        let Ok(key) = core::str::from_utf8(&entry.key) else {
            continue;
        };
        if !key.starts_with(apiserver_registry::APISERVICES.prefix) {
            continue;
        }
        let Ok((api_svc, _)) = plan::decode_typed::<APIService>(&entry.value) else {
            continue;
        };
        let Some(svc) = api_svc.spec.service.as_deref() else {
            continue;
        };
        if !api_svc.spec.insecure_skip_tls_verify {
            continue;
        }
        if api_svc.metadata.name == BUILTIN_METRICS_API_SERVICE
            && svc.namespace == storage::K3S_METRICS_SERVER_NAMESPACE
            && svc.name == storage::K3S_METRICS_SERVER_NAME
        {
            has_default_k3s_metrics = true;
        }
        names.push(api_svc.metadata.name);
    }
    names.sort();
    (names, has_default_k3s_metrics)
}

/// Concise operator-facing hint appended when a kubelet client CSR is denied
/// with [`REASON_NODE_IDENTITY_CLAIMED`]; empty for all other reasons.
#[must_use]
pub(crate) fn preserved_node_denial_hint(reason: &str, node: &str) -> String {
    if reason != REASON_NODE_IDENTITY_CLAIMED {
        return String::new();
    }
    format!(
        " (if `{node}` is a preserved/imported Node, do not delete/recreate it or approve \
         bootstrap-token CSRs; as system:masters submit and approve a \
         {SIGNER_KUBE_APISERVER_CLIENT_KUBELET} CSR for CN={NODE_CN_PREFIX}{node}, \
         O={NODES_GROUP}, pre-seed <data-dir>/pki/{CLIENT_CERT_FILE} (0600, cert+key PEM), \
         and restart the agent; see `rustkube migrate preflight`)"
    )
}

fn seal_and_encode_check(opts: &Options, plan: &mut Plan) -> (String, Option<u64>, Option<String>) {
    let enc = match import_kms::build(opts.kms.as_ref()) {
        Ok(e) => e,
        Err(e) => {
            return (
                "error".to_owned(),
                None,
                Some(redact_text(&e.to_string()).into_owned()),
            );
        }
    };
    let sealed = match import_kms::seal(plan, enc.as_ref()) {
        Ok(s) => s,
        Err(e) => {
            return (
                "error".to_owned(),
                None,
                Some(redact_text(&e.to_string()).into_owned()),
            );
        }
    };
    match write::encode(plan) {
        Ok(encoded) => (
            sealed.mode().to_owned(),
            Some(u64::try_from(encoded.bytes.len()).unwrap_or(u64::MAX)),
            None,
        ),
        Err(e) => (
            sealed.mode().to_owned(),
            None,
            Some(redact_text(&e.to_string()).into_owned()),
        ),
    }
}

fn evaluate_target_data_dir(opts: &Options) -> Check {
    let Some(dir) = opts.data_dir.as_deref() else {
        return Check::unverified(
            "target.data_dir",
            "target",
            "no --data-dir supplied; target data directory readiness was not checked",
            "pass --data-dir DIR (e.g. /var/lib/rustkube) to verify it is absent/empty and writable",
            json!({ "supplied": false }),
        );
    };
    let dir_str = dir.display().to_string();
    match write::check_target(dir, opts.force) {
        Err(e) => Check::block(
            "target.data_dir",
            "target",
            format!("target data dir `{dir_str}` is not ready: {e}"),
            "move the existing directory aside or pass a fresh --data-dir (pass --force only to \
             finish an interrupted import)",
            json!({ "data_dir": dir_str, "force": opts.force, "exists": dir.exists() }),
        ),
        Ok(leftovers) => {
            if let Some(blocked) = unwritable_ancestor(dir) {
                return Check::block(
                    "target.data_dir",
                    "target",
                    format!(
                        "target data dir `{dir_str}` is not writable (ancestor `{}` lacks write access)",
                        blocked.display()
                    ),
                    "fix directory ownership/permissions or choose a writable --data-dir",
                    json!({
                        "data_dir": dir_str,
                        "unwritable_ancestor": blocked.display().to_string(),
                    }),
                );
            }
            if leftovers.marker || leftovers.manifest || !leftovers.staging.is_empty() {
                Check::new(
                    Status::Warn,
                    "target.data_dir",
                    "target",
                    format!(
                        "target data dir `{dir_str}` holds interrupted-import leftovers \
                         (accepted because --force is set)"
                    ),
                    "inspect and remove leftover .rk-import-* staging directories after import completes",
                    json!({
                        "data_dir": dir_str,
                        "force": opts.force,
                        "has_pending_marker": leftovers.marker,
                        "has_manifest": leftovers.manifest,
                        "leftover_staging": leftovers.staging,
                    }),
                )
            } else {
                Check::new(
                    Status::Pass,
                    "target.data_dir",
                    "target",
                    format!(
                        "target data dir `{dir_str}` is {} and writable",
                        if dir.exists() { "empty" } else { "absent" }
                    ),
                    "",
                    json!({
                        "data_dir": dir_str,
                        "exists": dir.exists(),
                        "force": opts.force,
                    }),
                )
            }
        }
    }
}

fn evaluate_target_csi_state(opts: &Options) -> Check {
    if opts.disable_agent {
        return Check::new(
            Status::Pass,
            "target.csi_state",
            "target",
            "--disable-agent is set; no local CSI driver state applies",
            "",
            json!({ "disable_agent": true }),
        );
    }
    let Some(dir) = opts.data_dir.as_deref() else {
        return Check::unverified(
            "target.csi_state",
            "target",
            "no --data-dir supplied; existing local CSI publication state was not checked",
            "pass --data-dir DIR to check for outstanding adopted local-path CSI publications",
            json!({ "supplied": false }),
        );
    };
    if opts.no_local_csi {
        return match check_no_driver_csi_preflight(dir, "--no-local-csi is set") {
            Ok(()) => Check::new(
                Status::Pass,
                "target.csi_state",
                "target",
                "no outstanding local CSI publications recorded under --data-dir",
                "",
                json!({ "data_dir": dir.display().to_string(), "no_local_csi": true }),
            ),
            Err(msg) => Check::block(
                "target.csi_state",
                "target",
                msg,
                "drain recorded CSI consumers or clear stale publications only after verifying \
                 all consumers are stopped",
                json!({ "data_dir": dir.display().to_string(), "no_local_csi": true }),
            ),
        };
    }
    let abs = match clean_abs(dir) {
        Ok(p) => p,
        Err(e) => {
            return Check::block(
                "target.csi_state",
                "target",
                format!("cannot resolve --data-dir `{}`: {e}", dir.display()),
                "pass an absolute --data-dir path",
                json!({ "data_dir": dir.display().to_string() }),
            );
        }
    };
    let node = opts.node_name.as_deref().unwrap_or(DEFAULT_NODE_NAME);
    let k3s_root = opts
        .k3s_storage_root
        .as_deref()
        .unwrap_or_else(|| Path::new(K3S_LOCAL_PATH_ROOT));
    match run_node_csi_preflight(&abs, node, opts.adopt_k3s_local_path, k3s_root) {
        Ok(active) if active.is_empty() => Check::new(
            Status::Pass,
            "target.csi_state",
            "target",
            "no outstanding adopted local-path publications outside enabled roots",
            "",
            json!({ "data_dir": abs.display().to_string(), "active_count": 0 }),
        ),
        Ok(active) => {
            let msg = rk_csi_local::format_adopted_publications_refusal(&active, Some(&abs));
            Check::block(
                "target.csi_state",
                "target",
                msg,
                "drain active workloads before changing --adopt-k3s-local-path, or clear stale \
                 publications offline only after confirming every consumer is stopped",
                json!({
                    "data_dir": abs.display().to_string(),
                    "active_count": active.len(),
                }),
            )
        }
        Err(msg) => Check::block(
            "target.csi_state",
            "target",
            format!("failed to read local CSI state: {msg}"),
            "verify <data-dir>/csi-local/state is a readable, non-symlink directory",
            json!({ "data_dir": abs.display().to_string() }),
        ),
    }
}

fn evaluate_target_host_preflight(opts: &Options) -> Check {
    if !opts.check_local_host {
        return Check::unverified(
            "target.host_preflight",
            "target",
            "local host kernel/capability/port checks skipped (offline mode)",
            "run on the target node with --check-local-host to execute server diagnose::preflight",
            json!({ "checked": false }),
        );
    }
    let data_dir = opts
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    let mut cfg = ServerConfig::new(data_dir);
    cfg.disable_agent = opts.disable_agent;
    cfg.local_csi = !opts.no_local_csi;
    cfg.adopt_k3s_local_path = opts.adopt_k3s_local_path;
    if let Some(n) = &opts.node_name {
        cfg.node_name.clone_from(n);
    }
    if let Some(c) = &opts.cni_conf_dir {
        cfg.cni.conf_dir.clone_from(c);
    }
    if !opts.cni_bin_dirs.is_empty() {
        cfg.cni.bin_dirs.clone_from(&opts.cni_bin_dirs);
    }
    cfg.cni.default_config = !opts.no_default_cni;
    if let Some(k) = &opts.k3s_storage_root {
        cfg.k3s_storage_root.clone_from(k);
    }

    let facts = HostFacts::probe();
    let findings = diagnose::preflight(&cfg, facts);
    let mut fatal = 0usize;
    let mut warn = 0usize;
    let items: Vec<Value> = findings
        .iter()
        .map(|d| {
            let sev = match d.severity {
                Severity::Fatal => {
                    fatal += 1;
                    "fatal"
                }
                Severity::Warning => {
                    warn += 1;
                    "warning"
                }
            };
            json!({
                "code": d.code,
                "severity": sev,
                "message": redact_text(&d.message),
                "cause": d.cause.as_deref().map(redact_text),
                "fix": d.fix.as_deref().map(redact_text),
            })
        })
        .collect();
    let details = json!({
        "checked": true,
        "fatal": fatal,
        "warning": warn,
        "findings": items,
    });
    if fatal > 0 {
        Check::block(
            "target.host_preflight",
            "target",
            format!("local host preflight reported {fatal} fatal issue(s) and {warn} warning(s)"),
            "resolve every fatal finding listed in details (e.g. stop K3s holding port 6443, \
             enable cgroup v2 cpu controller, run with CAP_NET_ADMIN)",
            details,
        )
    } else if warn > 0 {
        Check::new(
            Status::Warn,
            "target.host_preflight",
            "target",
            format!("local host preflight reported {warn} warning(s)"),
            "review each warning in details before starting RustKube",
            details,
        )
    } else {
        Check::new(
            Status::Pass,
            "target.host_preflight",
            "target",
            "local host preflight passed with no findings",
            "",
            details,
        )
    }
}

fn clean_abs(dir: &Path) -> std::io::Result<PathBuf> {
    let joined = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    let mut clean = PathBuf::new();
    for c in joined.components() {
        if !matches!(c, Component::CurDir) {
            clean.push(c.as_os_str());
        }
    }
    Ok(clean)
}

fn unwritable_ancestor(dir: &Path) -> Option<PathBuf> {
    let abs = clean_abs(dir).ok()?;
    let existing = abs.ancestors().find(|p| p.exists())?;
    if is_writable(existing) {
        None
    } else {
        Some(existing.to_path_buf())
    }
}

#[cfg(unix)]
fn is_writable(p: &Path) -> bool {
    rustix::fs::access(p, rustix::fs::Access::WRITE_OK).is_ok()
}

#[cfg(not(unix))]
fn is_writable(_p: &Path) -> bool {
    true
}

fn write_human(out: &mut dyn Write, r: &Report) -> std::io::Result<()> {
    writeln!(
        out,
        "rustkube migrate preflight: verdict={} (pass={}, warn={}, unverified={}, block={}, \
         all_inputs_verified={}, restore_verified=false)",
        r.verdict,
        r.counts.pass,
        r.counts.warn,
        r.counts.unverified,
        r.counts.block,
        r.all_inputs_verified
    )?;
    for c in &r.checks {
        writeln!(out, "  [{:<10}] {:<34} {}", c.status.tag(), c.id, c.message)?;
        if !c.remediation.is_empty() {
            writeln!(out, "               fix: {}", c.remediation)?;
        }
    }
    writeln!(out, "  offline limits (cannot be established offline):")?;
    for limit in backup::OFFLINE_LIMITS {
        writeln!(out, "    - {limit}")?;
    }
    Ok(())
}

/// Parses `rustkube migrate preflight` CLI arguments. Returns `Ok(None)` for `--help`.
#[allow(clippy::too_many_lines)]
fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut opts = Options::default();
    let mut singles: BTreeMap<&'static str, String> = BTreeMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        }
        if !arg.starts_with('-') || arg == "-" {
            if opts.source.is_some() {
                return Err(format!("unexpected extra argument `{}`", redact_value(arg)));
            }
            opts.source = Some(PathBuf::from(arg));
            continue;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v.to_owned())),
            None => (arg.as_str(), None),
        };
        let mut take_val = |name: &str| -> Result<String, String> {
            match inline.as_ref() {
                Some(v) => Ok(v.clone()),
                None => match it.next() {
                    Some(v) if v.starts_with('-') && v != "-" => Err(format!(
                        "`{name}` needs a value (got the option `{}`; use `{name}={}` if meant literally)",
                        redact_value(v),
                        redact_value(v)
                    )),
                    Some(v) => Ok(v.clone()),
                    None => Err(format!("`{name}` needs a value")),
                },
            }
        };
        let reject_inline = |name: &str| -> Result<(), String> {
            if inline.is_some() {
                return Err(format!("`{name}` does not take a value"));
            }
            Ok(())
        };
        match flag {
            "-o" | "--output" => {
                let v = take_val(flag)?;
                match v.as_str() {
                    "json" => opts.json = true,
                    "text" => opts.json = false,
                    _ => {
                        return Err(format!(
                            "unknown output format `{}` (text|json)",
                            redact_value(&v)
                        ));
                    }
                }
            }
            "--skip-rejects" => {
                reject_inline(flag)?;
                opts.skip_rejects = true;
            }
            "--reissue-legacy-sa-tokens" => {
                reject_inline(flag)?;
                opts.reissue_legacy_sa_tokens = true;
            }
            "--force" => {
                reject_inline(flag)?;
                opts.force = true;
            }
            "--no-default-cni" => {
                reject_inline(flag)?;
                opts.no_default_cni = true;
            }
            "--no-local-csi" => {
                reject_inline(flag)?;
                opts.no_local_csi = true;
            }
            "--disable-agent" => {
                reject_inline(flag)?;
                opts.disable_agent = true;
            }
            "--adopt-k3s-local-path" => {
                reject_inline(flag)?;
                opts.adopt_k3s_local_path = true;
            }
            "--old-writers-stopped" => {
                reject_inline(flag)?;
                opts.old_writers_stopped = true;
            }
            "--check-local-host" => {
                reject_inline(flag)?;
                opts.check_local_host = true;
            }
            "--node-local-pv-backups" => {
                reject_inline(flag)?;
                opts.node_local_pv_backups = true;
            }
            "--cni-bin-dir" => opts
                .cni_bin_dirs
                .push(PathBuf::from(non_empty(flag, take_val(flag)?)?)),
            "--local-path-root" => opts
                .local_path_roots
                .push(PathBuf::from(non_empty(flag, take_val(flag)?)?)),
            "--backup-snapshot" => opts
                .backup_snapshots
                .push(PathBuf::from(non_empty(flag, take_val(flag)?)?)),
            "--insecure-registry" => {
                let v = non_empty(flag, take_val(flag)?)?;
                rustkube_oci::RegistryConfig::for_loopback_http(core::slice::from_ref(&v))
                    .map_err(|_err| {
                        format!(
                            "--insecure-registry `{}` must be a bare loopback `host:port`",
                            redact_value(&v)
                        )
                    })?;
                let norm = v.to_ascii_lowercase();
                if !opts.insecure_registries.contains(&norm) {
                    opts.insecure_registries.push(norm);
                }
            }
            "--probe-registry" => {
                let v = take_val(flag)?;
                let norm = registry::validate_probe_target(&v)?;
                if !opts.probe_registries.contains(&norm) {
                    opts.probe_registries.push(norm);
                }
            }
            "--pv-backup" => {
                let v = take_val(flag)?;
                let Some((pv, path)) = v.split_once('=') else {
                    return Err("--pv-backup must be `PV_NAME=PATH`".to_owned());
                };
                if pv.trim().is_empty() || path.trim().is_empty() {
                    return Err(
                        "--pv-backup must be `PV_NAME=PATH` with non-empty name and path"
                            .to_owned(),
                    );
                }
                if opts
                    .pv_backups
                    .insert(pv.to_owned(), PathBuf::from(path))
                    .is_some()
                {
                    return Err(format!("duplicate --pv-backup for PV `{pv}`"));
                }
            }
            _ => {
                let Some(canon) = single_value_flag(flag) else {
                    return Err(format!("unknown flag `{}`", redact_value(flag)));
                };
                let v = take_val(flag)?;
                if singles.insert(canon, v).is_some() {
                    return Err(format!("duplicate flag `{canon}`"));
                }
            }
        }
    }
    apply_single_flags(&singles, &mut opts)?;
    if opts.node_local_pv_backups && opts.node_name.is_none() {
        return Err("--node-local-pv-backups requires --node-name NODE".to_owned());
    }
    opts.cni_bin_dirs.sort();
    opts.cni_bin_dirs.dedup();
    opts.local_path_roots.sort();
    opts.local_path_roots.dedup();
    opts.insecure_registries.sort();
    opts.probe_registries.sort();
    Ok(Some(opts))
}

fn single_value_flag(flag: &str) -> Option<&'static str> {
    match flag {
        "--format" => Some("--format"),
        "--data-dir" => Some("--data-dir"),
        "--node-name" => Some("--node-name"),
        FLAG_NETWORK_POLICY => Some(FLAG_NETWORK_POLICY),
        "--cni-conf-dir" => Some("--cni-conf-dir"),
        "--k3s-storage-root" => Some("--k3s-storage-root"),
        "--registries-config" => Some("--registries-config"),
        "--k3s-token-file" => Some("--k3s-token-file"),
        "--k3s-tls-backup" => Some("--k3s-tls-backup"),
        "--k3s-encryption-config" => Some("--k3s-encryption-config"),
        "--kms-key-file" => Some("--kms-key-file"),
        "--kms-config" => Some("--kms-config"),
        "--kms-socket" => Some("--kms-socket"),
        "--kms-provider-name" => Some("--kms-provider-name"),
        "--kms-key-id" => Some("--kms-key-id"),
        _ => None,
    }
}

fn non_empty(flag: &str, v: String) -> Result<String, String> {
    if v.is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    Ok(v)
}

fn apply_single_flags(
    singles: &BTreeMap<&'static str, String>,
    opts: &mut Options,
) -> Result<(), String> {
    let get = |k: &str| singles.get(k).map(String::as_str);
    if let Some(f) = get("--format") {
        opts.format = source::Format::parse(f)?;
    }
    if let Some(d) = get("--data-dir") {
        opts.data_dir = Some(PathBuf::from(non_empty("--data-dir", d.to_owned())?));
    }
    if let Some(n) = get("--node-name") {
        opts.node_name = Some(non_empty("--node-name", n.to_owned())?);
    }
    if let Some(np) = get(FLAG_NETWORK_POLICY) {
        opts.network_policy = NetworkPolicyTarget::parse(np)?;
    }
    if let Some(c) = get("--cni-conf-dir") {
        opts.cni_conf_dir = Some(PathBuf::from(non_empty("--cni-conf-dir", c.to_owned())?));
    }
    if let Some(k) = get("--k3s-storage-root") {
        opts.k3s_storage_root = Some(PathBuf::from(non_empty(
            "--k3s-storage-root",
            k.to_owned(),
        )?));
    }
    if let Some(r) = get("--registries-config") {
        opts.registries_config = Some(PathBuf::from(non_empty(
            "--registries-config",
            r.to_owned(),
        )?));
    }
    if let Some(t) = get("--k3s-token-file") {
        opts.k3s_token_file = Some(PathBuf::from(non_empty("--k3s-token-file", t.to_owned())?));
    }
    if let Some(t) = get("--k3s-tls-backup") {
        opts.k3s_tls_backup = Some(PathBuf::from(non_empty("--k3s-tls-backup", t.to_owned())?));
    }
    if let Some(e) = get("--k3s-encryption-config") {
        opts.k3s_encryption_config = Some(PathBuf::from(non_empty(
            "--k3s-encryption-config",
            e.to_owned(),
        )?));
    }
    opts.kms = import_kms::kms_config_from_flags(KmsFlags {
        key_file: get("--kms-key-file"),
        config: get("--kms-config"),
        socket: get("--kms-socket"),
        provider_name: get("--kms-provider-name"),
        key_id: get("--kms-key-id"),
    })?;
    Ok(())
}

#[cfg(test)]
mod stale_pod_tests {
    use super::*;

    #[test]
    fn evaluate_stale_pods_warns_and_breaks_down_reasons() {
        let empty = storage::SnapshotInventory::default();
        let pass = evaluate_stale_pods(&empty);
        assert_eq!(pass.status, Status::Pass);
        assert_eq!(pass.id, "snapshot.stale_pods");

        let mut inv = storage::SnapshotInventory::default();
        inv.stale_pods.push(storage::StalePodInfo {
            namespace: "ns-a".to_owned(),
            name: "pod-stuck".to_owned(),
            phase: "Pending".to_owned(),
            reason: "ContainerCreating".to_owned(),
            node_name: "node-1".to_owned(),
        });
        inv.stale_pods.push(storage::StalePodInfo {
            namespace: "ns-b".to_owned(),
            name: "pod-unknown".to_owned(),
            phase: "Unknown".to_owned(),
            reason: "ContainerStatusUnknown".to_owned(),
            node_name: "node-2".to_owned(),
        });
        inv.stale_pods.push(storage::StalePodInfo {
            namespace: "ns-a".to_owned(),
            name: "pod-failed".to_owned(),
            phase: "Failed".to_owned(),
            reason: "Failed".to_owned(),
            node_name: "node-1".to_owned(),
        });
        let warn = evaluate_stale_pods(&inv);
        assert_eq!(warn.status, Status::Warn);
        assert_eq!(warn.details["stale_count"], 3);
        assert_eq!(warn.details["by_reason"]["ContainerCreating"], 1);
        assert_eq!(warn.details["by_reason"]["ContainerStatusUnknown"], 1);
        assert_eq!(warn.details["by_reason"]["Failed"], 1);
    }
}
