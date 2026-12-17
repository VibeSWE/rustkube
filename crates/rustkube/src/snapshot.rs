//! `rustkube ctl snapshot save|restore|verify|status`.
//!
//! Thin argv / output layer over [`rk_raft_store_snapshot`]: every safety property
//! (atomic writes, refusals, verification, identical voter state) lives in the library,
//! so the CLI and in-process callers behave identically.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rk_raft_store_snapshot::{
    DEFAULT_MAX_CHECKPOINT_BYTES, DataDirOptions, Error, ErrorKind, HaSaveOptions, RestoreOptions,
    RestoreReport, RestoreTarget, SaveOptions, SaveReport, SnapshotHeader, SourceIdentity,
    SyncChoice, SyncMode, VerifyReport, Voter, hex, parse_initial_cluster, restore,
    restore_all_voters, save_checkpoint_only, save_data_dir, save_ha_data_dirs, verify_file,
};
use rk_store_api::Revision;

use crate::json::{self, Obj};
use crate::{help, usage_or_json, wants_json};

mod online;
mod seed;

/// `rustkube ctl snapshot --help`.
pub const USAGE: &str = "\
usage: rustkube ctl snapshot <save|restore|verify|status> <FILE> [flags]
       rustkube ctl snapshot voter-id <DATA_DIR> --voter-id N --cluster-token T

  save <FILE> --kubeconfig FILE [--endpoint URL] [--consistency MODE] [--fence-rev R]
        Online save: streams a live, point-in-time RKSNAP archive from POST /raft/snapshot
        on a running single-node or HA server (no outage; works against a follower via
        Raft ReadIndex), verifies header/record CRC32C, SHA-256, EOF and optional --fence-rev
        in a staged temp file, fsyncs it, and only then atomically publishes FILE.
      --kubeconfig FILE            admin kubeconfig for TLS/auth (or set KUBECONFIG with --endpoint)
      --endpoint URL               override the kubeconfig server URL (e.g. target a follower voter)
      --consistency MODE           linearizable (default, quorum ReadIndex) | serializable
                                   (local applied state; break-glass rescue during quorum loss)
      --timeout SECS               capture and stream idle timeout in seconds (default 300)
  save <FILE> --data-dir DIR
        Cold save: opens DIR (`store/wal/` + `store/checkpoints/`, or rk-etcd-shim's
        `rk-wal/` + `rk-checkpoints/`) exclusively, recovers it like a restart and writes
        a portable RKSNAP archive (refused while a store runs, for an HA voter, and for
        a DIR with no or more than one store layout).
      --from-checkpoint            read-only save of the newest valid checkpoint under
                                   `store/checkpoints/`, `ha/checkpoints/` or
                                   `rk-checkpoints/` (safe next to a running store or
                                   HA voter; excludes the WAL tail after it)
      --max-checkpoint-bytes N     bound for --from-checkpoint (default 8 GiB)
  save <FILE> --ha-data-dirs D1,D2,D3 --fence-rev R [--ha-voter-count N]
        HA cold save: reads every given STOPPED HA voter (`ha/wal/` + `ha/checkpoints/`)
        read-only and saves the cluster's quorum-committed state (newest snapshot plus
        the committed WAL tail proven across voters). Refused (4, nothing written) while
        a voter runs, for fewer than a majority of the voters, mixed cluster histories,
        or a head revision below R (RKSNAP head_rev units); 3 when the committed state
        cannot be proven.
      --ha-voter-count N           the cluster's voter count: required when no voter
                                   holds an HA snapshot, checked against it otherwise
      --force                      replace an existing FILE
      --wal-sync MODE              probe (default) | buffered-fdatasync | direct-fdatasync |
                                   direct-odsync | direct-rwf-dsync
      --unsafe-allow-volatile      permit a tmpfs data dir (tests only)
      --cluster-id ID --node-id NAME --voters n1=URL,…
                                   source identity overrides: start from DIR/rk-cluster.manifest
                                   (when present) and replace only the fields given
        FILE must not lie inside DIR (or hard-link to a file in it), even with --force.

  restore <FILE> --data-dir DIR [--name NODE]
  restore <FILE> --data-dir-root ROOT          (every voter, into ROOT/<name>)
        Verifies FILE completely, then stages and atomically swaps in a fresh data dir
        (exact keys, values, revisions, compaction floor) plus rk-cluster.manifest.
      --name, --node-id NODE       this node (default `default`)
      --initial-cluster, --voters  n1=URL,n2=URL,n3=URL (default NODE=http://localhost:2380)
      --cluster-id ID              new cluster ID (default: derived from FILE's SHA-256,
                                   the voters and the token: identical on every node)
      --initial-cluster-token T    mixed into the derived cluster ID
      --max-checkpoint-bytes N     the destination store's checkpoint read bound (default
                                   8 GiB): a larger restored checkpoint is refused up front
      --force                      atomically exchange a non-empty data dir (kept as
                                   DIR.pre-restore-*); refused while a store runs on it
        1 voter: DIR opens immediately as a single-voter store.
        N > 1 voters: every DIR is an offline bootstrap directory (RKCK v2 checkpoint +
        CRC-sealed rk-cluster.manifest) ready for a multi-voter HA Raft server, which is
        not part of this build; never start one as a standalone single-voter store.

  restore <FILE> --ha-seed --voter-id N --data-dir DIR --initial-cluster 1=H:P,… --cluster-token T
  restore <FILE> --ha-seed --data-dirs D1,D2,D3 --initial-cluster 1=H:P,… --cluster-token T
        Seeds offline HA voter data dirs (`ha/` snapshot of FILE's exact state + CRC-sealed
        rk-ha-seed record, no rk-cluster.manifest) from a single-node or HA save, one host
        at a time (--voter-id) or every voter on one machine (--data-dirs, in id order).
        Voters seeded from the same FILE, ids and token are byte-identical; start each with
        `server --ha-cluster --cluster-id T --node-id N`: the first start refuses another
        token, voter set or node id. DIR must be absent or empty; PKI is not seeded.
      --cluster-token T            the HA servers' --cluster-id value (required)
      --kms-key-file F | --kms-config F | --kms-socket S
                                   the cluster's KMS configuration: the archive's encryption
                                   marker must verify and EVERY k8s:enc: value must decrypt
                                   with it before anything is written (refused, exit 4)
      --unsafe-allow-volatile      permit a tmpfs data dir (tests only)

  voter-id <DATA_DIR> --voter-id N --cluster-token T
        Records which member of which cluster the STOPPED HA voter in DATA_DIR is, once,
        for a store from a release before rc3 (no ha/rk-voter-id): the server refuses to
        start such a store rather than guess, since a copied data dir would count as a
        second member. Checked against the store first: an established voter whose
        snapshot names this cluster and whose membership includes N. Refused (4, nothing
        written) while the voter runs or when the store records another identity.
      --unsafe-allow-volatile      permit a tmpfs data dir (tests only)

  verify <FILE>     full integrity check (CRC32C per header/record, SHA-256, order, EOF)
  status <FILE>     verify + header, encryption inventory and per-resource key counts

  -o, --output text|json           output format (default text)

exit codes: 0 ok, 1 I/O or store, 2 usage, 3 corrupt, 4 refused, 5 unsupported
";

/// Flag specification: `(canonical, aliases, takes_value)`.
pub(crate) type Spec = &'static [(&'static str, &'static [&'static str], bool)];

const COMMON: Spec = &[("--output", &["-o"], true)];
const SAVE: Spec = &[
    ("--data-dir", &[], true),
    ("--from-checkpoint", &[], false),
    ("--max-checkpoint-bytes", &[], true),
    ("--force", &[], false),
    ("--wal-sync", &[], true),
    ("--unsafe-allow-volatile", &[], false),
    ("--cluster-id", &[], true),
    ("--node-id", &[], true),
    ("--voters", &[], true),
    ("--created-unix-secs", &[], true),
    ("--ha-data-dirs", &[], true),
    ("--fence-rev", &[], true),
    ("--ha-voter-count", &[], true),
    ("--kubeconfig", &[], true),
    ("--endpoint", &[], true),
    ("--consistency", &[], true),
    ("--timeout", &[], true),
];
const VOTER_ID: Spec = &[
    ("--voter-id", &[], true),
    ("--cluster-token", &[], true),
    ("--unsafe-allow-volatile", &[], false),
];
const RESTORE: Spec = &[
    ("--data-dir", &[], true),
    ("--data-dir-root", &[], true),
    ("--name", &["--node-id"], true),
    ("--initial-cluster", &["--voters"], true),
    ("--cluster-id", &[], true),
    ("--initial-cluster-token", &[], true),
    ("--max-checkpoint-bytes", &[], true),
    ("--force", &[], false),
    ("--ha-seed", &[], false),
    ("--voter-id", &[], true),
    ("--data-dirs", &[], true),
    ("--cluster-token", &[], true),
    ("--kms-key-file", &[], true),
    ("--kms-config", &[], true),
    ("--kms-socket", &[], true),
    ("--unsafe-allow-volatile", &[], false),
];

#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub(crate) file: Option<PathBuf>,
    vals: BTreeMap<&'static str, String>,
    pub(crate) json: bool,
}

impl Parsed {
    pub(crate) fn get(&self, k: &str) -> Option<&str> {
        self.vals.get(k).map(String::as_str)
    }
    pub(crate) fn has(&self, k: &str) -> bool {
        self.vals.contains_key(k)
    }
}

fn lookup(spec: Spec, flag: &str) -> Option<(&'static str, bool)> {
    spec.iter()
        .chain(COMMON.iter())
        .find(|(c, aliases, _)| *c == flag || aliases.contains(&flag))
        .map(|&(c, _, v)| (c, v))
}

pub(crate) fn parse(args: &[String], spec: Spec) -> Result<Parsed, String> {
    let mut p = Parsed::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !a.starts_with('-') || a == "-" {
            if p.file.is_some() {
                return Err(format!("unexpected extra argument `{a}`"));
            }
            p.file = Some(PathBuf::from(a));
            continue;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_owned())),
            None => (a.as_str(), None),
        };
        let (canon, takes) = lookup(spec, flag).ok_or_else(|| format!("unknown flag `{flag}`"))?;
        let val = match (takes, inline) {
            (true, Some(v)) => v,
            (true, None) => match it.next() {
                // `--data-dir --force` is a missing value, never a directory named
                // `--force` (pass `--flag=-odd-value` to mean it literally).
                Some(v) if v.starts_with('-') && v != "-" => {
                    return Err(format!(
                        "`{flag}` needs a value (got the option `{v}`; use `{flag}={v}` if meant literally)"
                    ));
                }
                Some(v) => v.clone(),
                None => return Err(format!("`{flag}` needs a value")),
            },
            (false, None) => String::new(),
            (false, Some(_)) => return Err(format!("`{flag}` takes no value")),
        };
        if p.vals.insert(canon, val).is_some() {
            return Err(format!("`{canon}` given twice"));
        }
    }
    match p.get("--output") {
        None | Some("text") => {}
        Some("json") => p.json = true,
        Some(o) => return Err(format!("unknown output format `{o}` (text|json)")),
    }
    if p.file.is_none() {
        return Err("missing <FILE>".to_owned());
    }
    Ok(p)
}

/// Runs `ctl snapshot <args>`.
///
/// With `-o json` / `--output json` anywhere in `args`, even a usage error (exit `2`)
/// is reported as the one JSON object on stdout.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = wants_json(args);
    let Some((cmd, rest)) = args.split_first() else {
        return usage_or_json(
            out,
            err,
            as_json,
            "snapshot",
            "missing snapshot command",
            USAGE,
        );
    };
    if rest.iter().any(|a| a == "-h" || a == "--help") || cmd == "-h" || cmd == "--help" {
        return help(out, USAGE);
    }
    let spec: Spec = match cmd.as_str() {
        "save" => SAVE,
        "restore" => RESTORE,
        "voter-id" => VOTER_ID,
        "verify" | "status" => &[],
        other => {
            return usage_or_json(
                out,
                err,
                as_json,
                "snapshot",
                &format!("unknown snapshot command `{other}`"),
                USAGE,
            );
        }
    };
    let p = match parse(rest, spec) {
        Ok(p) => p,
        Err(msg) => {
            return usage_or_json(
                out,
                err,
                as_json,
                cmd,
                &format!("snapshot {cmd}: {msg}"),
                USAGE,
            );
        }
    };
    let file = p.file.clone().unwrap_or_default();
    let result = match cmd.as_str() {
        "save" => cmd_save(&p, &file),
        "restore" => cmd_restore(&p, &file),
        "voter-id" => cmd_voter_id(&p, &file),
        "verify" => verify_file(&file)
            .map(|r| Done::Verify(r, false))
            .map_err(Failure::Lib),
        _ => verify_file(&file)
            .map(|r| Done::Verify(r, true))
            .map_err(Failure::Lib),
    };
    let printed = match result {
        Ok(done) => print_done(out, &file, &done, p.json).map(|()| 0),
        Err(Failure::Usage(msg)) => {
            return usage_or_json(
                out,
                err,
                p.json,
                cmd,
                &format!("snapshot {cmd}: {msg}"),
                USAGE,
            );
        }
        Err(Failure::Lib(e)) => {
            print_error(out, err, cmd, &e, p.json).map(|()| e.kind().exit_code())
        }
    };
    printed.unwrap_or(1)
}

enum Done {
    Save(SaveReport),
    Restore(RestoreReport),
    /// `restore --ha-seed`: the report, cluster ID and voter set.
    Seed(Box<(rk_raft_store_snapshot::HaSeedReport, u64, Vec<u64>)>),
    Verify(VerifyReport, bool),
    /// `voter-id`: the recorded member and cluster ID.
    VoterId(u64, u64),
}

enum Failure {
    Usage(String),
    Lib(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::Lib(e)
    }
}

/// `voter-id <DATA_DIR>` (F-120).
fn cmd_voter_id(p: &Parsed, data_dir: &Path) -> Result<Done, Failure> {
    let node_id = num(p, "--voter-id")?
        .filter(|&n| n != 0)
        .ok_or_else(|| Failure::Usage("voter-id needs --voter-id N (nonzero)".to_owned()))?;
    let token = p.get("--cluster-token").ok_or_else(|| {
        Failure::Usage(
            "voter-id needs --cluster-token (the HA servers' --cluster-id value)".to_owned(),
        )
    })?;
    let cluster_id = rustkube_server_single::ha_voter::fnv1a_64_nonzero(token.as_bytes());
    rk_raft_store_snapshot::record_voter_identity(
        data_dir,
        rk_raft_store::ha::identity::VoterIdentity {
            node_id,
            cluster_id,
        },
        p.has("--unsafe-allow-volatile"),
    )?;
    Ok(Done::VoterId(node_id, cluster_id))
}

fn num(p: &Parsed, k: &str) -> Result<Option<u64>, Failure> {
    p.get(k)
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_nan| Failure::Usage(format!("`{k}` needs a non-negative integer")))
        })
        .transpose()
}

fn wal_sync(p: &Parsed) -> Result<SyncChoice, Failure> {
    let d = DataDirOptions::default().sync;
    Ok(match p.get("--wal-sync") {
        None | Some("probe") => d,
        Some("buffered-fdatasync") => SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        Some("direct-fdatasync") => SyncChoice::Fixed(SyncMode::DirectFdatasync),
        Some("direct-odsync") => SyncChoice::Fixed(SyncMode::DirectODsync),
        Some("direct-rwf-dsync") => SyncChoice::Fixed(SyncMode::DirectRwfDsync),
        Some(o) => return Err(Failure::Usage(format!("unknown --wal-sync mode `{o}`"))),
    })
}

/// `save --ha-data-dirs D1,D2,… --fence-rev R`: the HA cold save of every stopped voter.
fn save_ha(p: &Parsed, dirs: &str, file: &Path, opts: &SaveOptions) -> Result<SaveReport, Failure> {
    for conflicting in ["--data-dir", "--from-checkpoint", "--wal-sync"] {
        if p.has(conflicting) {
            return Err(Failure::Usage(format!(
                "--ha-data-dirs cannot be combined with {conflicting}"
            )));
        }
    }
    let data_dirs: Vec<PathBuf> = dirs
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .collect();
    if data_dirs.is_empty() {
        return Err(Failure::Usage(
            "--ha-data-dirs needs at least one directory".to_owned(),
        ));
    }
    let fence = num(p, "--fence-rev")?
        .ok_or_else(|| Failure::Usage("--ha-data-dirs needs --fence-rev".to_owned()))?;
    let voter_count = num(p, "--ha-voter-count")?
        .map(|n| {
            usize::try_from(n).ok().filter(|&n| n > 0).ok_or_else(|| {
                Failure::Usage("`--ha-voter-count` needs a positive integer".to_owned())
            })
        })
        .transpose()?;
    let mut hopts = HaSaveOptions::new(Revision(fence));
    hopts.voter_count = voter_count;
    hopts.allow_volatile = p.has("--unsafe-allow-volatile");
    if let Some(max) = num(p, "--max-checkpoint-bytes")? {
        hopts.max_snapshot_bytes = max;
    }
    Ok(save_ha_data_dirs(&data_dirs, file, &hopts, opts)?)
}

fn cmd_save(p: &Parsed, file: &Path) -> Result<Done, Failure> {
    let is_online = p.has("--kubeconfig") || p.has("--endpoint");
    let data_dir = p.get("--data-dir").map(PathBuf::from);
    if is_online {
        if data_dir.is_some()
            || p.has("--ha-data-dirs")
            || p.has("--from-checkpoint")
            || p.has("--wal-sync")
            || p.has("--ha-voter-count")
            || p.has("--max-checkpoint-bytes")
            || p.has("--unsafe-allow-volatile")
            || p.has("--cluster-id")
            || p.has("--node-id")
            || p.has("--voters")
            || p.has("--created-unix-secs")
        {
            return Err(Failure::Usage(
                "--kubeconfig / --endpoint cannot be combined with local data-dir flags".to_owned(),
            ));
        }
        return Ok(Done::Save(online::save_online(p, file)?));
    }
    if let Some(f) = online::ONLINE_ONLY.into_iter().find(|f| p.has(f)) {
        return Err(Failure::Usage(format!("{f} requires --kubeconfig")));
    }
    if data_dir.is_none() && !p.has("--ha-data-dirs") {
        return Err(Failure::Usage(
            "save needs --kubeconfig, --data-dir, or --ha-data-dirs".to_owned(),
        ));
    }
    let data_dir = data_dir.unwrap_or_default();
    let identity = if p.has("--cluster-id") || p.has("--node-id") || p.has("--voters") {
        let voters = match p.get("--voters") {
            Some(v) => parse_initial_cluster(v)?
                .iter()
                .map(ToString::to_string)
                .collect(),
            None => Vec::new(),
        };
        Some(SourceIdentity {
            cluster_id: p.get("--cluster-id").unwrap_or_default().to_owned(),
            node_id: p.get("--node-id").unwrap_or_default().to_owned(),
            voters,
        })
    } else {
        None
    };
    let opts = SaveOptions {
        created_unix_secs: num(p, "--created-unix-secs")?,
        identity,
        overwrite: p.has("--force"),
    };
    let rep = if let Some(dirs) = p.get("--ha-data-dirs") {
        save_ha(p, dirs, file, &opts)?
    } else if p.has("--fence-rev") || p.has("--ha-voter-count") {
        return Err(Failure::Usage(
            "--fence-rev / --ha-voter-count need --ha-data-dirs".to_owned(),
        ));
    } else if p.has("--from-checkpoint") {
        let max = num(p, "--max-checkpoint-bytes")?.unwrap_or(DEFAULT_MAX_CHECKPOINT_BYTES);
        save_checkpoint_only(&data_dir, file, max, &opts)?
    } else {
        if p.has("--max-checkpoint-bytes") {
            return Err(Failure::Usage(
                "--max-checkpoint-bytes needs --from-checkpoint".to_owned(),
            ));
        }
        let dopts = DataDirOptions {
            sync: wal_sync(p)?,
            allow_volatile: p.has("--unsafe-allow-volatile"),
            ..DataDirOptions::default()
        };
        save_data_dir(&data_dir, file, &dopts, &opts)?
    };
    Ok(Done::Save(rep))
}

fn cmd_restore(p: &Parsed, file: &Path) -> Result<Done, Failure> {
    if p.has("--ha-seed") {
        return seed::cmd_seed(p, file);
    }
    if let Some(f) = seed::SEED_ONLY.into_iter().find(|f| p.has(f)) {
        return Err(Failure::Usage(format!("{f} is only valid with --ha-seed")));
    }
    let name = p.get("--name").unwrap_or("default");
    let voters: Vec<Voter> = match p.get("--initial-cluster") {
        Some(v) => parse_initial_cluster(v)?,
        None => parse_initial_cluster(&format!("{name}=http://localhost:2380"))?,
    };
    let opts = RestoreOptions {
        force: p.has("--force"),
        cluster_id: p.get("--cluster-id").map(str::to_owned),
        cluster_token: p.get("--initial-cluster-token").map(str::to_owned),
        max_checkpoint_bytes: num(p, "--max-checkpoint-bytes")?
            .unwrap_or(DEFAULT_MAX_CHECKPOINT_BYTES),
    };
    let rep = match (p.get("--data-dir"), p.get("--data-dir-root")) {
        (Some(dir), None) => {
            let target = RestoreTarget {
                node: name.to_owned(),
                data_dir: PathBuf::from(dir),
            };
            restore(file, &voters, &[target], &opts)?
        }
        (None, Some(root)) => {
            if p.has("--name") {
                return Err(Failure::Usage(
                    "--data-dir-root restores every voter; drop --name".to_owned(),
                ));
            }
            restore_all_voters(file, &voters, Path::new(root), &opts)?
        }
        _ => {
            return Err(Failure::Usage(
                "restore needs exactly one of --data-dir or --data-dir-root".to_owned(),
            ));
        }
    };
    Ok(Done::Restore(rep))
}

fn header_json(h: &SnapshotHeader) -> String {
    let providers = json::array(
        h.inventory
            .providers
            .iter()
            .map(|(p, n)| Obj::new().str("prefix", p).num("values", *n).finish()),
    );
    let voters = json::array(
        h.identity
            .voters
            .iter()
            .map(String::as_str)
            .map(json::string),
    );
    Obj::new()
        .num("format_version", u64::from(h.format_version))
        .num("created_unix_secs", h.created_unix_secs)
        .num("head_rev", h.head_rev.get())
        .num("compacted_rev", h.compacted_rev.get())
        .num("key_count", h.key_count)
        .num("value_bytes", h.value_bytes)
        .str("source", h.source.as_str())
        .num("source_term", h.source_term)
        .num("source_applied_index", h.source_applied_index)
        .raw(
            "source_identity",
            &Obj::new()
                .str("cluster_id", &h.identity.cluster_id)
                .str("node_id", &h.identity.node_id)
                .raw("voters", &voters)
                .finish(),
        )
        .str("tool", &h.tool)
        .raw(
            "encryption",
            &Obj::new()
                .num("encrypted_values", h.inventory.encrypted_values)
                .num(
                    "plaintext_secret_values",
                    h.inventory.plaintext_secret_values,
                )
                .raw("providers", &providers)
                .finish(),
        )
        .finish()
}

fn print_done(out: &mut dyn Write, file: &Path, done: &Done, as_json: bool) -> io::Result<()> {
    let path = file.display().to_string();
    if as_json {
        let o =
            match done {
                Done::Save(r) => Obj::new()
                    .bool("ok", true)
                    .str("command", "save")
                    .str("path", &path)
                    .str("sha256", &hex(&r.sha256))
                    .num("file_len", r.file_len)
                    .raw("header", &header_json(&r.header)),
                Done::Verify(r, status) => {
                    let o = Obj::new()
                        .bool("ok", true)
                        .str("command", if *status { "status" } else { "verify" })
                        .str("path", &path)
                        .bool("verified", true)
                        .str("sha256", &hex(&r.sha256))
                        .num("file_len", r.file_len)
                        .raw("header", &header_json(&r.header));
                    if *status {
                        o.raw(
                            "resources",
                            &json::array(r.resources.iter().map(|(k, n)| {
                                Obj::new().str("prefix", k).num("keys", *n).finish()
                            })),
                        )
                    } else {
                        o
                    }
                }
                Done::Restore(r) => restore_json(&path, r),
                Done::Seed(seeded) => return seed::print(out, &path, seeded, true),
                Done::VoterId(node, cluster) => Obj::new()
                    .bool("ok", true)
                    .str("command", "voter-id")
                    .str("data_dir", &path)
                    .num("voter_id", *node)
                    .str("cluster_id", &format!("{cluster:016x}")),
            };
        return writeln!(out, "{}", o.finish());
    }
    match done {
        Done::Seed(seeded) => seed::print(out, &path, seeded, false),
        Done::VoterId(node, cluster) => writeln!(
            out,
            "recorded  {path}  voter {node} of cluster {cluster:016x}"
        ),
        Done::Save(r) => {
            writeln!(out, "saved     {path}")?;
            writeln!(out, "sha256    {}", hex(&r.sha256))?;
            writeln!(out, "size      {} bytes", r.file_len)?;
            print_header(out, &r.header)
        }
        Done::Verify(r, status) => {
            writeln!(
                out,
                "verified  {path}  (header CRC32C, {} record CRC32Cs, SHA-256, EOF)",
                r.header.key_count
            )?;
            writeln!(out, "sha256    {}", hex(&r.sha256))?;
            writeln!(out, "size      {} bytes", r.file_len)?;
            if *status {
                print_header(out, &r.header)?;
                writeln!(out, "resources")?;
                for (k, n) in &r.resources {
                    writeln!(out, "  {n:>8}  {k}")?;
                }
            } else {
                writeln!(
                    out,
                    "keys      {}  head_rev {}",
                    r.header.key_count, r.header.head_rev
                )?;
            }
            Ok(())
        }
        Done::Restore(r) => {
            writeln!(out, "restored  {path}  (sha256 {})", hex(&r.sha256))?;
            writeln!(
                out,
                "cluster   {}  ({} voter(s))",
                r.cluster_id,
                r.voters.len()
            )?;
            for v in &r.voters {
                writeln!(out, "  voter   {v}")?;
            }
            for d in &r.restored {
                writeln!(
                    out,
                    "data dir  {}  node {}",
                    d.data_dir.display(),
                    d.node_id
                )?;
                if let Some(b) = &d.replaced {
                    writeln!(out, "  previous contents moved to {}", b.display())?;
                }
            }
            writeln!(
                out,
                "state     {} keys, head_rev {}, compacted_rev {}",
                r.header.key_count, r.header.head_rev, r.header.compacted_rev
            )?;
            if r.opens_as_single_voter() {
                writeln!(
                    out,
                    "next      start the single-voter store on its data dir; it resumes at revision {}",
                    r.header.head_rev.get().saturating_add(1)
                )
            } else {
                writeln!(out, "next      {}", ha_notice(r))
            }
        }
    }
}

/// The N-voter startup notice: what the directories are and what they are ready for —
/// never a claim that a multi-voter server ships in this build.
fn ha_notice(r: &RestoreReport) -> String {
    format!(
        "these are OFFLINE BOOTSTRAP DIRECTORIES (RKCK v2 checkpoint + CRC-sealed rk-cluster.manifest) for a {}-voter cluster, ready for multi-voter HA Raft startup; this rustkube build does not include a multi-voter server, so start every voter only with one that reads rk-cluster.manifest (rk-raft-store-ha) once deployed. Never open one as a standalone single-voter store (it would fork the cluster). The cluster resumes at revision {}",
        r.voters.len(),
        r.header.head_rev.get().saturating_add(1)
    )
}

fn restore_json(path: &str, r: &RestoreReport) -> Obj {
    let voters = json::array(r.voters.iter().map(|v| {
        Obj::new()
            .str("name", &v.name)
            .str("peer_url", &v.peer_url)
            .finish()
    }));
    let restored = json::array(r.restored.iter().map(|d| {
        let replaced = d.replaced.as_ref().map_or_else(
            || "null".to_owned(),
            |b| json::string(&b.display().to_string()),
        );
        Obj::new()
            .str("node_id", &d.node_id)
            .str("data_dir", &d.data_dir.display().to_string())
            .raw("replaced", &replaced)
            .finish()
    }));
    let o = Obj::new()
        .bool("ok", true)
        .str("command", "restore")
        .str("path", path)
        .str("sha256", &hex(&r.sha256))
        .str("cluster_id", &r.cluster_id)
        .raw("voters", &voters)
        .raw("restored", &restored)
        .num("head_rev", r.header.head_rev.get())
        .num("compacted_rev", r.header.compacted_rev.get())
        .num("key_count", r.header.key_count)
        .num("checkpoint_bytes", r.checkpoint_bytes);
    let o = o.str(
        "startup",
        if r.opens_as_single_voter() {
            "single-voter-store"
        } else {
            "ha-bootstrap-only"
        },
    );
    if r.opens_as_single_voter() {
        o
    } else {
        o.str("startup_notice", &ha_notice(r))
    }
}

fn print_header(out: &mut dyn Write, h: &SnapshotHeader) -> io::Result<()> {
    writeln!(out, "format    v{}  ({})", h.format_version, h.tool)?;
    writeln!(out, "created   {} (unix seconds)", h.created_unix_secs)?;
    writeln!(
        out,
        "source    {}  term {}  index {}",
        h.source.as_str(),
        h.source_term,
        h.source_applied_index
    )?;
    if !h.identity.cluster_id.is_empty() || !h.identity.node_id.is_empty() {
        writeln!(
            out,
            "cluster   {}  node {}",
            h.identity.cluster_id, h.identity.node_id
        )?;
        for v in &h.identity.voters {
            writeln!(out, "  voter   {v}")?;
        }
    }
    let compacted = if h.compacted_rev.get() == 0 {
        "never".to_owned()
    } else {
        h.compacted_rev.to_string()
    };
    writeln!(out, "revision  head {}  compacted {compacted}", h.head_rev)?;
    writeln!(
        out,
        "keys      {}  ({} value bytes)",
        h.key_count, h.value_bytes
    )?;
    writeln!(
        out,
        "encrypted {} value(s) at rest; {} plaintext Secret value(s)",
        h.inventory.encrypted_values, h.inventory.plaintext_secret_values
    )?;
    for (prefix, n) in &h.inventory.providers {
        writeln!(out, "  {n:>8}  {prefix}")?;
    }
    Ok(())
}

fn print_error(
    out: &mut dyn Write,
    err: &mut dyn Write,
    cmd: &str,
    e: &Error,
    as_json: bool,
) -> io::Result<()> {
    if as_json {
        // Every exit-2 failure is a usage error, whichever layer found it.
        let kind = if e.kind() == ErrorKind::InvalidArgument {
            "usage"
        } else {
            e.kind().as_str()
        };
        let body = Obj::new()
            .str("kind", kind)
            .num("exit_code", u64::from(e.kind().exit_code()))
            .str("message", &e.to_string())
            .finish();
        let o = Obj::new()
            .bool("ok", false)
            .str("command", cmd)
            .raw("error", &body)
            .finish();
        return writeln!(out, "{o}");
    }
    writeln!(err, "rustkube: snapshot {cmd}: {e}")?;
    let hint = match e.kind() {
        ErrorKind::Corrupt => Some("the archive is damaged: use another copy"),
        ErrorKind::Refused => {
            Some("refused for safety; see the message (or --force where offered)")
        }
        ErrorKind::Unsupported => Some("written by a newer rustkube: upgrade this binary"),
        _ => None,
    };
    if let Some(h) = hint {
        writeln!(err, "hint: {h}")?;
    }
    Ok(())
}
