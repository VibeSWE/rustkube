//! CLI layer for `rustkube migrate export-snapshot` and
//! `rustkube migrate verify-export` (F-023, zero-loss rollback to K3s).

use std::io::Write;
use std::path::{Path, PathBuf};

use rustkube_server_single::store::KmsConfig;

use crate::json::Obj;
use crate::snapshot::{Parsed, Spec, parse};
use crate::{help, usage_or_json, wants_json};

use super::export::{
    ExportedSnapshot, SecretPolicy, check_fence, encode_and_verify, plan_export,
    read_k3s_bootstrap_keys, read_rksnap,
};
use super::export_convert::ConvertedLocalPv;
use super::export_manifest::{
    VerifiedExport, default_manifest_path, finish_publication, verify_export_files,
    write_export_files,
};
use super::export_secrets::{K3sEncryptionConfig, K3sSecretTarget, KeyEncoding, SecretPipeline};
use super::rollback_nodes::{
    NodeGate, VerifiedVolume, check_evidence, evidence_json, node_command, read_evidence,
    verify_node, write_evidence,
};
use super::{Error, ErrorKind};

/// `rustkube migrate export-snapshot --help` / `verify-export --help`.
pub const EXPORT_USAGE: &str = "\
usage:
  rustkube migrate export-snapshot <RKSNAP> [--out FILE] [flags]
  rustkube migrate verify-export   <SNAPSHOT> [--manifest FILE] [--finish-publication]
                                   [--node-evidence FILE|DIR] [-o text|json]
  rustkube migrate verify-rollback-node <MANIFEST> --node-name NODE --data-dir DIR
                                   --evidence-out FILE [-o text|json]

  export-snapshot converts a verified RustKube RKSNAP archive into a K3s-restorable
  etcd v3 bbolt snapshot (with 32-byte SHA-256 trailer) plus a sidecar integrity
  manifest (<FILE>.manifest.json) for `k3s server --cluster-reset
  --cluster-reset-restore-path <FILE>`. Both are published as one generation in
  <FILE>.d/ (single commit point: the <FILE>.d/current link); <FILE> and the
  manifest are symlinks through it, so they always name the same pair (copy
  with `cp -L` / `rsync -L`).

      --out FILE                    target etcd v3 snapshot path (required unless --dry-run)
      --fence-rev R                 REQUIRED: the API revision fenced before the snapshot was
                                    saved; refused (nothing written) unless the snapshot's
                                    head revision is >= R
      --manifest FILE               integrity manifest path (default: <FILE>.manifest.json)
      --kms-key-file PATH           RustKube local KMS 0600 key file to decrypt k8s:enc: Secrets
      --kms-config PATH             RustKube JSON KMS config (incl. previousKeys / kmsv2 socket)
      --kms-socket PATH             RustKube KMS v2 Unix socket path
      --k3s-encryption-config PATH  K3s apiserver.config.k8s.io/v1 EncryptionConfiguration JSON: every
                                    exported resource (CRs included) uses its FIRST matching rule
                                    (`secrets`, `widgets.example.com`, `*.` core, `*.<group>`, `*.*`);
                                    a resource no rule selects (Secrets too) is written identity, like
                                    the target kube-apiserver; each rule's write provider must be
                                    identity, aescbc, secretbox or aesgcm; masked or invalid rules are
                                    refused; excludes --target-provider/--target-key-*
      --target-provider PROVIDER    explicit K3s Secrets target: identity|aescbc|secretbox|aesgcm
                                    (required if --k3s-encryption-config is omitted and any Secret is exported)
      --target-key-file PATH        0600 key file for --target-provider != identity
      --target-key-encoding E       raw|hex|base64: how --target-key-file encodes the key; required
                                    when the file is a valid key in more than one encoding
      --target-key-name NAME        key name in k8s:enc:<provider>:v1:<NAME>: prefix (default: key1)
      --k3s-bootstrap-from FILE     optional pre-cutover K3s etcd snapshot to copy /bootstrap/* keys
      --dry-run                     read, convert, encode and self-check; write nothing
      --force                       republish over an existing --out / --manifest (atomically)
      --skip-rejects                export despite non-mandatory rejects (mandatory rejects always fail)
  -o, --output text|json            output format (default text)

  Interrupted export (killed, out of space, power loss): the previous pair, or
  the new complete pair, stays published; nothing half-written is ever named
  by <FILE>. Re-run the same command. A run interrupted before <FILE> was
  linked never exposed a database, so a plain retry finishes it even though
  encrypted output differs on every run (fresh nonces). A database link whose
  manifest link is missing (e.g. left by an older release) is finished by an
  identical retry; otherwise keep it as is with `verify-export <FILE>
  [--manifest M] --finish-publication` (verifies the published generation, then
  adds only the manifest link; nothing is re-exported or re-encrypted), or
  replace it with --force. Run verify-export on the result before handing it
  to K3s. One export per
  destination at a time (a second one is refused, exit 4).

  verify-export runs the restore-prep integrity check (manifest schema + exported_keys,
  byte length, whole-file SHA-256, 32-byte bbolt trailer, bbolt structure, live key
  count, revisions, Secrets and encrypted-resource prefixes, Event leases) before passing <SNAPSHOT> to K3s cluster-reset.
      --finish-publication          finish an interrupted publication as is: verify the generation
                                    <SNAPSHOT> links to, then add the missing manifest link (under the
                                    publisher lock; never replaces a file, never re-exports)
      --node-evidence FILE|DIR      evidence written by verify-rollback-node (a file, or a directory
                                    of *.json files); required while the export lists node-local
                                    volumes

  Node-local volumes (RC16FA-11-B): every hostPath/local PV the export hands K3s names a
  directory only its node holds. The manifest lists them and verify-export exits 4
  (\"pending node verification\") until evidence covers each one: run the printed
  verify-rollback-node command on each owning node (it reads <DIR>/csi-local/state and
  compares each live directory's st_dev, inode, fsid and subvolume UUID with the volume's
  durable identity record), copy each evidence file back, and pass them with
  --node-evidence. A missing, replaced or unverifiable directory is refused on the node,
  writes no evidence, and cannot be overridden.

exit codes: 0 ok, 1 I/O, 2 usage, 3 corrupt, 4 refused, 5 unsupported, 6 rejected
";

const EXPORT_SPEC: Spec = &[
    ("--out", &[], true),
    ("--manifest", &[], true),
    ("--fence-rev", &[], true),
    ("--kms-key-file", &[], true),
    ("--kms-config", &[], true),
    ("--kms-socket", &[], true),
    ("--k3s-encryption-config", &[], true),
    ("--target-provider", &[], true),
    ("--target-key-file", &[], true),
    ("--target-key-name", &[], true),
    ("--target-key-encoding", &[], true),
    ("--k3s-bootstrap-from", &[], true),
    ("--dry-run", &[], false),
    ("--force", &[], false),
    ("--skip-rejects", &[], false),
];

const VERIFY_SPEC: Spec = &[
    ("--manifest", &[], true),
    ("--finish-publication", &[], false),
    ("--node-evidence", &[], true),
];

const NODE_SPEC: Spec = &[
    ("--node-name", &[], true),
    ("--data-dir", &[], true),
    ("--evidence-out", &[], true),
];

struct ExportCliOpts {
    rksnap: PathBuf,
    out_path: PathBuf,
    manifest_path: PathBuf,
    fence_rev: u64,
    kms_key_file: Option<PathBuf>,
    kms_config: Option<PathBuf>,
    kms_socket: Option<PathBuf>,
    k3s_enc_config: Option<PathBuf>,
    target_provider: Option<String>,
    target_key_file: Option<PathBuf>,
    target_key_name: Option<String>,
    target_key_encoding: Option<String>,
    k3s_bootstrap_from: Option<PathBuf>,
    dry_run: bool,
    force: bool,
    skip_rejects: bool,
    as_json: bool,
}

fn parse_export_opts(p: &Parsed) -> Result<ExportCliOpts, String> {
    let rksnap = p
        .file
        .clone()
        .filter(|f| !f.as_os_str().is_empty())
        .ok_or_else(|| "missing <RKSNAP> input path".to_owned())?;
    let dry_run = p.has("--dry-run");
    let out_path = match p.get("--out") {
        Some(s) if !s.is_empty() => PathBuf::from(s),
        Some(_) => return Err("--out must not be empty".to_owned()),
        None if dry_run => PathBuf::new(),
        None => return Err("missing --out FILE (or pass --dry-run)".to_owned()),
    };
    let manifest_path = match p.get("--manifest") {
        Some(s) if !s.is_empty() => PathBuf::from(s),
        Some(_) => return Err("--manifest must not be empty".to_owned()),
        None if out_path.as_os_str().is_empty() => PathBuf::new(),
        None => default_manifest_path(&out_path),
    };
    let fence_rev = match p.get("--fence-rev").map(str::parse::<u64>) {
        Some(Ok(r)) if r > 0 => r,
        Some(_) => return Err("--fence-rev needs a positive revision".to_owned()),
        None => {
            return Err(
                "missing --fence-rev R: the API revision fenced before the snapshot was saved (a rollback export must prove the snapshot covers it)"
                    .to_owned(),
            );
        }
    };
    let kms_key_file = p.get("--kms-key-file").map(PathBuf::from);
    let kms_config = p.get("--kms-config").map(PathBuf::from);
    let kms_socket = p.get("--kms-socket").map(PathBuf::from);
    let kms_flags = usize::from(kms_key_file.is_some())
        + usize::from(kms_config.is_some())
        + usize::from(kms_socket.is_some());
    if kms_flags > 1 {
        return Err("pass at most one of --kms-key-file, --kms-config, or --kms-socket".to_owned());
    }
    let k3s_enc_config = p.get("--k3s-encryption-config").map(PathBuf::from);
    let target_provider = p.get("--target-provider").map(str::to_owned);
    let target_key_file = p.get("--target-key-file").map(PathBuf::from);
    let target_key_name = p.get("--target-key-name").map(str::to_owned);
    let target_key_encoding = p.get("--target-key-encoding").map(str::to_owned);
    let key_flags =
        target_key_file.is_some() || target_key_name.is_some() || target_key_encoding.is_some();
    if k3s_enc_config.is_some() && (target_provider.is_some() || key_flags) {
        // F-101: the configuration is authoritative for every resource,
        // Secrets included (no rule selecting `secrets` = upstream identity),
        // so a second Secrets source could only contradict it.
        return Err(
            "cannot combine --k3s-encryption-config with --target-provider/--target-key-file/--target-key-name/--target-key-encoding: the encryption config alone decides every resource's target (Secrets that no rule selects are written identity, like the target kube-apiserver); pass only the config"
                .to_owned(),
        );
    }
    if target_provider.is_none() && key_flags {
        return Err(
            "--target-key-file, --target-key-name and --target-key-encoding require --target-provider"
                .to_owned(),
        );
    }
    Ok(ExportCliOpts {
        rksnap,
        out_path,
        manifest_path,
        fence_rev,
        kms_key_file,
        kms_config,
        kms_socket,
        k3s_enc_config,
        target_provider,
        target_key_file,
        target_key_name,
        target_key_encoding,
        k3s_bootstrap_from: p.get("--k3s-bootstrap-from").map(PathBuf::from),
        dry_run,
        force: p.has("--force"),
        skip_rejects: p.has("--skip-rejects"),
        as_json: p.json,
    })
}

/// `secrets_target_source`: the first `--k3s-encryption-config` rule
/// selecting `secrets`.
const SRC_CONFIG_RULE: &str = "encryption-config-rule";
/// `secrets_target_source`: no rule selects `secrets`, so they keep the
/// upstream default identity transformer (F-101).
const SRC_CONFIG_DEFAULT: &str = "encryption-config-default-identity";
/// `secrets_target_source`: explicit `--target-provider`.
const SRC_PROVIDER: &str = "target-provider";
/// `secrets_target_source`: no target given (any Secret is refused).
const SRC_NONE: &str = "none";

fn build_secret_policy(opts: &ExportCliOpts) -> Result<(SecretPolicy, &'static str), Error> {
    // F-048: the whole target rule set is parsed and validated before
    // anything is read or written; every exported resource uses its first
    // matching rule. F-101: that includes Secrets no rule selects (identity).
    let config = opts
        .k3s_enc_config
        .as_deref()
        .map(K3sEncryptionConfig::from_file)
        .transpose()?;
    let source = match (&config, &opts.target_provider) {
        (Some(c), _) if c.selects_secrets() => SRC_CONFIG_RULE,
        (Some(_), _) => SRC_CONFIG_DEFAULT,
        (None, Some(_)) => SRC_PROVIDER,
        (None, None) => SRC_NONE,
    };
    let target = if let Some(c) = &config {
        Some(c.secrets_target().clone())
    } else if let Some(prov) = &opts.target_provider {
        Some(K3sSecretTarget::from_provider_and_key_file(
            prov,
            opts.target_key_file.as_deref(),
            opts.target_key_name.as_deref(),
            opts.target_key_encoding
                .as_deref()
                .map(KeyEncoding::parse)
                .transpose()?,
        )?)
    } else {
        None
    };
    let Some(target) = target else {
        // Fail closed if any Secret is encountered during planning.
        return Ok((SecretPolicy::NoTarget, source));
    };
    let kms_cfg = if let Some(p) = &opts.kms_config {
        Some(SecretPipeline::load_kms_config(p)?)
    } else if let Some(p) = &opts.kms_key_file {
        Some(KmsConfig::key_file(p))
    } else {
        opts.kms_socket.as_ref().map(KmsConfig::unix_socket)
    };
    let pipe = match config {
        Some(c) => SecretPipeline::with_encryption_config(kms_cfg.as_ref(), c)?,
        None => SecretPipeline::new(kms_cfg.as_ref(), target)?,
    };
    Ok((SecretPolicy::Configured(Box::new(pipe)), source))
}

/// One successful export: the result, whether it was written (not a dry
/// run), where the Secrets target came from, and why old generations were
/// not pruned (F-129; the published pair verified either way).
type ExportRun = (ExportedSnapshot, bool, &'static str, Option<String>);

fn run_export_core(opts: &ExportCliOpts) -> Result<ExportRun, Error> {
    let src = read_rksnap(&opts.rksnap)?;
    check_fence(src.head_rev, opts.fence_rev)?;
    let bootstrap = match &opts.k3s_bootstrap_from {
        Some(p) => read_k3s_bootstrap_keys(p)?,
        None => Vec::new(),
    };
    let (mut policy, source) = build_secret_policy(opts)?;
    let plan = plan_export(&src, &bootstrap, &mut policy);
    let exported = encode_and_verify(plan, opts.skip_rejects)?;
    if !opts.dry_run {
        let verified = write_export_files(
            &opts.out_path,
            &opts.manifest_path,
            &exported.bytes,
            &exported.manifest,
            opts.force,
        )?;
        return Ok((exported, true, source, verified.prune_error));
    }
    Ok((exported, false, source, None))
}

fn err_obj(e: &Error) -> String {
    Obj::new()
        .str("kind", e.kind().name())
        .num("exit_code", u64::from(e.kind().exit_code()))
        .str("message", &e.to_string())
        .finish()
}

fn print_cli_error(
    out: &mut dyn Write,
    err: &mut dyn Write,
    command: &str,
    e: &Error,
    as_json: bool,
) -> u8 {
    if as_json {
        let o = Obj::new()
            .bool("ok", false)
            .str("command", command)
            .raw("error", &err_obj(e))
            .finish();
        drop(writeln!(out, "{o}"));
    } else {
        drop(writeln!(err, "rustkube migrate {command}: {e}"));
    }
    e.kind().exit_code()
}

fn print_export_ok(
    out: &mut dyn Write,
    opts: &ExportCliOpts,
    (exp, written, source, _): &ExportRun,
) -> std::io::Result<()> {
    let (written, source) = (*written, *source);
    let r = &exp.plan.report;
    let m = &exp.manifest;
    if opts.as_json {
        let mut res = Obj::new();
        for (k, v) in &r.resources {
            res = res.num(k, *v);
        }
        let o = Obj::new()
            .bool("ok", true)
            .str("command", "export-snapshot")
            .bool("dry_run", !written)
            .str("source", &opts.rksnap.display().to_string())
            .str("out", &opts.out_path.display().to_string())
            .str("manifest", &opts.manifest_path.display().to_string())
            .num("fence_rev", opts.fence_rev)
            .num("source_head_rev", r.source_head_rev)
            .num("source_keys", r.source_keys)
            .num("exported_keys", m.exported_keys)
            .num("builtin_objects", r.builtin_objects)
            .num("custom_resources", r.custom_resources)
            .num("k3s_bootstrap_keys", r.k3s_bootstrap_keys)
            .num("secrets_decrypted", r.secrets_decrypted)
            .num("leased_events", r.leased_events)
            .str("secrets_encryption_mode", &m.secrets_encryption_mode)
            .str("secrets_target_source", source)
            .num(
                "converted_ctbs",
                u64::try_from(r.converted_ctbs.len()).unwrap_or(u64::MAX),
            )
            .num(
                "converted_hpas",
                u64::try_from(r.converted_hpas.len()).unwrap_or(u64::MAX),
            )
            .num(
                "converted_local_pvs",
                u64::try_from(r.converted_local_pvs.len()).unwrap_or(u64::MAX),
            )
            .num(
                "skipped",
                u64::try_from(r.skipped.len()).unwrap_or(u64::MAX),
            )
            .num("head_rev", m.head_rev)
            .num("compacted_rev", m.compacted_rev)
            .num("snapshot_bytes", m.snapshot_bytes)
            .str("snapshot_sha256", &m.snapshot_sha256)
            .str("snapshot_db_sha256", &m.snapshot_db_sha256)
            .raw("resources", &res.finish())
            .raw(
                "rollback_volumes",
                &crate::json::array(r.converted_local_pvs.iter().map(|v| {
                    Obj::new()
                        .str("name", &v.name)
                        .str("uid", &v.uid)
                        .str("kind", &v.target_kind)
                        .str("path", &v.path)
                        .str("node", &v.node)
                        .bool("rancher_local_path", v.rancher)
                        .finish()
                })),
            )
            .str("node_verification", node_state(&r.converted_local_pvs))
            .raw(
                "node_commands",
                &node_commands_json(&opts.manifest_path, &r.converted_local_pvs),
            )
            .finish();
        return writeln!(out, "{o}");
    }
    let verb = if written {
        "exported"
    } else {
        "dry run (nothing written)"
    };
    if written {
        writeln!(
            out,
            "{verb}: {} -> {} (manifest {})",
            opts.rksnap.display(),
            opts.out_path.display(),
            opts.manifest_path.display()
        )?;
    } else {
        writeln!(out, "{verb}: {}", opts.rksnap.display())?;
    }
    writeln!(
        out,
        "  {} source keys -> {} exported ({} built-in, {} custom resources, {} K3s bootstrap); {} skipped",
        r.source_keys,
        m.exported_keys,
        r.builtin_objects,
        r.custom_resources,
        r.k3s_bootstrap_keys,
        r.skipped.len()
    )?;
    writeln!(
        out,
        "  conversions: {} CTBs (v1->v1beta1), {} HPAs (v1->v2), {} local-path PVs; secrets: {} decrypted, target {} ({source})",
        r.converted_ctbs.len(),
        r.converted_hpas.len(),
        r.converted_local_pvs.len(),
        r.secrets_decrypted,
        m.secrets_encryption_mode
    )?;
    writeln!(
        out,
        "  revisions: head {}, compacted {}; {} bytes, sha256 {}",
        m.head_rev, m.compacted_rev, m.snapshot_bytes, m.snapshot_sha256
    )?;
    // RC16FA-11-B: the export cannot see the nodes; each directory is
    // checked on the one node it names before verify-export passes.
    write_pending(out, &opts.manifest_path, &r.converted_local_pvs)
}

fn node_state(vols: &[ConvertedLocalPv]) -> &'static str {
    if vols.is_empty() { "none" } else { "pending" }
}

/// Owning nodes, each once, in order.
fn nodes_of(vols: &[ConvertedLocalPv]) -> Vec<&str> {
    let set: std::collections::BTreeSet<&str> = vols.iter().map(|v| v.node.as_str()).collect();
    set.into_iter().collect()
}

fn node_commands_json(manifest: &Path, vols: &[ConvertedLocalPv]) -> String {
    crate::json::array(nodes_of(vols).into_iter().map(|n| {
        Obj::new()
            .str("node", n)
            .str("command", &node_command(manifest, n))
            .finish()
    }))
}

/// The "pending node verification" runbook lines for `vols`.
fn write_pending(
    out: &mut dyn Write,
    manifest: &Path,
    vols: &[ConvertedLocalPv],
) -> std::io::Result<()> {
    if vols.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "  PENDING NODE VERIFICATION: {} node-local volume(s); K3s must not use them until \
         verify-export --node-evidence passes:",
        vols.len()
    )?;
    for v in vols {
        writeln!(
            out,
            "    PV {} (uid {}): {} {} on node {}",
            v.name, v.uid, v.target_kind, v.path, v.node
        )?;
    }
    writeln!(
        out,
        "  run on each node (with that node's --data-dir), then copy the evidence back:"
    )?;
    for n in nodes_of(vols) {
        writeln!(out, "    {}", node_command(manifest, n))?;
    }
    Ok(())
}

fn print_verify_ok(
    out: &mut dyn Write,
    snap: &Path,
    manifest: &Path,
    (v, gate): (&VerifiedExport, &NodeGate),
    as_json: bool,
) -> std::io::Result<()> {
    let ok = gate.pending.is_empty();
    let state = if v.manifest.node_volumes.is_empty() {
        "none"
    } else if ok {
        "verified"
    } else {
        "pending"
    };
    if as_json {
        let verified = crate::json::array(gate.verified.iter().map(|g| {
            Obj::new()
                .str("name", &g.volume.name)
                .str("uid", &g.volume.uid)
                .str("node", &g.volume.node)
                .str("path", &g.volume.path)
                .num("dev", g.identity.dev)
                .num("ino", g.identity.ino)
                .num("fsid", g.fsid)
                .finish()
        }));
        let pending =
            crate::json::array(gate.pending.iter().map(super::rollback_nodes::volume_json));
        let mut o = Obj::new()
            .bool("ok", ok)
            .str("command", "verify-export")
            .str("snapshot", &snap.display().to_string())
            .str("manifest", &manifest.display().to_string())
            .num("exported_keys", v.manifest.exported_keys)
            .num("head_rev", v.head_rev)
            .num("compacted_rev", v.compacted_rev)
            .num("snapshot_bytes", v.manifest.snapshot_bytes)
            .str("snapshot_sha256", &v.manifest.snapshot_sha256)
            .str("snapshot_db_sha256", &v.manifest.snapshot_db_sha256)
            .str(
                "secrets_encryption_mode",
                &v.manifest.secrets_encryption_mode,
            )
            .num(
                "secret_count",
                u64::try_from(v.secret_count).unwrap_or(u64::MAX),
            )
            .str("node_verification", state)
            .raw("verified_volumes", &verified)
            .raw("pending_volumes", &pending)
            .raw(
                "node_commands",
                &node_commands_json(manifest, &gate.pending),
            );
        if !ok {
            o = o.num("exit_code", u64::from(ErrorKind::Refused.exit_code()));
        }
        return writeln!(out, "{}", o.finish());
    }
    writeln!(
        out,
        "verified export: {} (manifest {})",
        snap.display(),
        manifest.display()
    )?;
    writeln!(
        out,
        "  {} live keys (incl. {} secrets, mode {}), head rev {}, compacted {}, {} bytes, sha256 {}",
        v.key_count,
        v.secret_count,
        v.manifest.secrets_encryption_mode,
        v.head_rev,
        v.compacted_rev,
        v.manifest.snapshot_bytes,
        v.manifest.snapshot_sha256
    )?;
    for g in &gate.verified {
        writeln!(
            out,
            "  PV {} (uid {}): {} verified on node {} (dev {}, inode {}, fsid {:#x})",
            g.volume.name,
            g.volume.uid,
            g.volume.path,
            g.volume.node,
            g.identity.dev,
            g.identity.ino,
            g.fsid
        )?;
    }
    write_pending(out, manifest, &gate.pending)
}

/// Runs `rustkube migrate export-snapshot <args>`.
pub fn run_export(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = wants_json(args);
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return help(out, EXPORT_USAGE);
    }
    let opts = match parse(args, EXPORT_SPEC).and_then(|p| parse_export_opts(&p)) {
        Ok(o) => o,
        Err(msg) => {
            return usage_or_json(
                out,
                err,
                as_json,
                "export-snapshot",
                &format!("migrate export-snapshot: {msg}"),
                EXPORT_USAGE,
            );
        }
    };
    match run_export_core(&opts) {
        Ok(run) => {
            if let Some(why) = &run.3 {
                drop(writeln!(
                    err,
                    "rustkube migrate export-snapshot: warning: the export is published and verified, but cleanup is incomplete: {why}"
                ));
            }
            if run.2 == SRC_CONFIG_DEFAULT {
                drop(writeln!(
                    err,
                    "rustkube migrate export-snapshot: note: no --k3s-encryption-config rule selects `secrets`; Secrets are written with the default identity transformer (unencrypted), exactly as the target kube-apiserver stores them under this config"
                ));
            }
            print_export_ok(out, &opts, &run).map_or(1, |()| 0)
        }
        Err(e) => print_cli_error(out, err, "export-snapshot", &e, opts.as_json),
    }
}

/// Runs `rustkube migrate verify-export <args>`.
pub fn run_verify_export(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = wants_json(args);
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return help(out, EXPORT_USAGE);
    }
    let parsed = match parse(args, VERIFY_SPEC) {
        Ok(p) => p,
        Err(msg) => {
            return usage_or_json(
                out,
                err,
                as_json,
                "verify-export",
                &format!("migrate verify-export: {msg}"),
                EXPORT_USAGE,
            );
        }
    };
    let Some(snap) = parsed.file.clone().filter(|f| !f.as_os_str().is_empty()) else {
        return usage_or_json(
            out,
            err,
            as_json,
            "verify-export",
            "migrate verify-export: missing <SNAPSHOT> path",
            EXPORT_USAGE,
        );
    };
    let manifest = match parsed.get("--manifest") {
        Some(s) if !s.is_empty() => PathBuf::from(s),
        Some(_) => {
            return usage_or_json(
                out,
                err,
                as_json,
                "verify-export",
                "migrate verify-export: --manifest must not be empty",
                EXPORT_USAGE,
            );
        }
        None => default_manifest_path(&snap),
    };
    let res = if parsed.has("--finish-publication") {
        finish_publication(&snap, &manifest)
    } else {
        verify_export_files(&snap, &manifest)
    };
    let res = res.and_then(|v| {
        let files = match parsed.get("--node-evidence") {
            Some(p) => read_evidence(Path::new(p))?,
            None => Vec::new(),
        };
        let gate = check_evidence(&v.manifest, &files)?;
        Ok((v, gate))
    });
    match res {
        Ok((v, gate)) => {
            let code = if gate.pending.is_empty() {
                0
            } else {
                ErrorKind::Refused.exit_code()
            };
            print_verify_ok(out, &snap, &manifest, (&v, &gate), parsed.json).map_or(1, |()| code)
        }
        Err(e) => print_cli_error(out, err, "verify-export", &e, parsed.json),
    }
}

/// Runs `rustkube migrate verify-rollback-node <args>` (RC16FA-11-B).
pub fn run_verify_rollback_node(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    const CMD: &str = "verify-rollback-node";
    let as_json = wants_json(args);
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return help(out, EXPORT_USAGE);
    }
    let parsed = match parse(args, NODE_SPEC) {
        Ok(p) => p,
        Err(msg) => {
            let msg = format!("migrate {CMD}: {msg}");
            return usage_or_json(out, err, as_json, CMD, &msg, EXPORT_USAGE);
        }
    };
    let flag = |k: &str| parsed.get(k).filter(|v| !v.is_empty());
    let (Some(manifest), Some(node), Some(data_dir), Some(evidence)) = (
        parsed.file.clone(),
        flag("--node-name"),
        flag("--data-dir"),
        flag("--evidence-out"),
    ) else {
        let msg = format!(
            "migrate {CMD}: <MANIFEST>, --node-name, --data-dir and --evidence-out are required"
        );
        return usage_or_json(out, err, as_json, CMD, &msg, EXPORT_USAGE);
    };
    let res = super::export_manifest::read_manifest(&manifest).and_then(|m| {
        let vols = verify_node(&m, node, Path::new(data_dir))?;
        write_evidence(Path::new(evidence), &evidence_json(&m, node, &vols))?;
        Ok(vols)
    });
    match res {
        Ok(vols) => print_node_ok(out, node, evidence, &vols, parsed.json).map_or(1, |()| 0),
        Err(e) => print_cli_error(out, err, CMD, &e, parsed.json),
    }
}

fn print_node_ok(
    out: &mut dyn Write,
    node: &str,
    evidence: &str,
    vols: &[VerifiedVolume],
    as_json: bool,
) -> std::io::Result<()> {
    if as_json {
        let o = Obj::new()
            .bool("ok", true)
            .str("command", "verify-rollback-node")
            .str("node", node)
            .str("evidence", evidence)
            .num("verified", u64::try_from(vols.len()).unwrap_or(u64::MAX))
            .finish();
        return writeln!(out, "{o}");
    }
    for g in vols {
        writeln!(
            out,
            "verified PV {} (uid {}): {} (dev {}, inode {}, fsid {:#x})",
            g.volume.name, g.volume.uid, g.volume.path, g.identity.dev, g.identity.ino, g.fsid
        )?;
    }
    writeln!(
        out,
        "evidence written: {evidence} (pass it to verify-export --node-evidence)"
    )
}
