//! Standalone `rk-etcd-shim` server binary.
//!
//! Accepts standard `etcd` v3 CLI flags (`--listen-client-urls`,
//! `--advertise-client-urls`, `--name`, `--data-dir`, `--max-request-bytes`,
//! etc.) so unmodified `kube-apiserver` scripts and upstream Go storage
//! harnesses can launch it directly as an `etcd` drop-in.
//!
//! Two storage backends are selectable with `--backend memory|raft` (or the
//! `RK_ETCD_SHIM_BACKEND` environment variable, which lets a stock-flag `etcd`
//! wrapper pick one transparently; the flag wins):
//!
//! * `memory` (default): a fresh in-memory [`rk_mvcc_cacher::MvccCacher`].
//! * `raft`: the durable single-voter [`rk_raft_store::RaftStore`]
//!   (`rk-raft-store-single`) rooted at `--data-dir` (`<data-dir>/rk-wal` and
//!   `<data-dir>/rk-checkpoints`). Reopening the same `--data-dir` recovers every
//!   acknowledged write; `SIGTERM`/`SIGINT` stops accepting, ends watch and lease
//!   keep-alive streams, drains in-flight RPCs (bounded by
//!   [`rk_etcd_shim::SHUTDOWN_DRAIN_DEADLINE`]), then flushes and joins the store's
//!   writer and checkpoint threads, and only then removes a Unix socket file
//!   (`--unsafe-no-fsync[=true|false|1|0]` overrides
//!   `RK_ETCD_SHIM_ALLOW_VOLATILE` in both directions). Leases live in the
//!   shim's in-memory lease table and are not persisted: after a restart the
//!   keys survive, but lease IDs granted before it are unknown.
//!
//! `--listen-client-urls` accepts `http://host:port` and `unix://<path>` (the
//! form the upstream Kubernetes integration framework uses). Revisions are
//! etcd-native (an empty store is revision `1`); see [`rk_etcd_shim::revision`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_etcd_shim::backend::{DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_TXN_OPS};
use rk_etcd_shim::compaction::{
    CompactionConfig, CompactionEvent, CompactionHooks, CompactionObserver,
    MAX_COMPACTION_DURATION, periodic_auto_compaction, spawn_compactor, spawn_ha_compactor,
};
use rk_etcd_shim::ha::{
    ClusterMemberInfo, DelayBlockStore, FaultTelemetry, HaClusterHook, dump_ha_wal,
    fnv1a_64_nonzero, load_tls_identity,
};
use rk_etcd_shim::lease::MAX_LEASE_TTL;
use rk_etcd_shim::revision::to_etcd;
use rk_etcd_shim::{ETCD_SERVER_VERSION, EtcdShim, ListenerGuard, ShimConfig};
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use rk_raft_store::ha::tls::{TlsTransport, TlsTransportConfig};
use rk_raft_store::ha::{HaConfig, HaRaftStore, HaStoreConfig, NodeId, ReadConsistency};
use rk_raft_store::{DirCheckpointOptions, DirCheckpointStore, RaftConfig, RaftStore};
use rk_store_api::KvStore;
use rk_wal::{Geometry, LinuxDirectStore, LinuxStoreConfig, SyncChoice, SyncMode};
use tokio::net::TcpListener;

/// Environment variable selecting the storage backend (`memory`, `raft`, or `raft-ha`).
const BACKEND_ENV: &str = "RK_ETCD_SHIM_BACKEND";
/// Environment variable that, when `1`/`true`, permits a volatile (`tmpfs`)
/// `--data-dir` for the `raft` / `raft-ha` backend (same effect as `--unsafe-no-fsync`).
const ALLOW_VOLATILE_ENV: &str = "RK_ETCD_SHIM_ALLOW_VOLATILE";
/// Environment variable mapping cluster member names to client URLs (`n1=http://...,n2=http://...`).
const CLUSTER_CLIENT_URLS_ENV: &str = "RK_ETCD_SHIM_CLUSTER_CLIENT_URLS";
/// Environment variable locating DER mTLS credentials for `raft-ha` (`ca.der`, `node-<id>.{cert,key}.der`).
const TLS_DIR_ENV: &str = "RK_ETCD_SHIM_TLS_DIR";
/// Environment variable locating the slow-disk control directory (`<name>.ms`).
const SLOW_DISK_DIR_ENV: &str = "RK_ETCD_SHIM_SLOW_DISK_DIR";
/// WAL directory below `--data-dir`.
const WAL_SUBDIR: &str = "rk-wal";
/// Checkpoint directory below `--data-dir`.
const CHECKPOINT_SUBDIR: &str = "rk-checkpoints";
/// Default SAN DNS suffix for `TlsTransport`.
const RAFT_TLS_DNS_SUFFIX: &str = "raft.rustkube.local";
/// Base etcd member ID prefix for HA replicas (`MEMBER_ID_BASE | node_id`).
const HA_MEMBER_ID_BASE: u64 = 0x2000_0000_0000_0000;

/// Storage engine behind the etcd v3 front end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackendKind {
    /// In-memory `rk-mvcc-cacher` (nothing survives a restart).
    Memory,
    /// Durable single-voter `rk-raft-store` rooted at `--data-dir`.
    Raft,
    /// Durable multi-voter `rk-raft-store` HA replica (`HaRaftStore` + mTLS peer transport).
    RaftHa,
}

impl BackendKind {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "memory" | "mem" | "mvcc" | "rk-mvcc-cacher" => Ok(Self::Memory),
            "raft" | "durable" | "rk-raft-store" | "rk-raft-store-single" => Ok(Self::Raft),
            "raft-ha" | "ha" | "rk-raft-store-ha" => Ok(Self::RaftHa),
            other => Err(format!(
                "unknown backend `{other}` (expected `memory`, `raft`, or `raft-ha`)"
            )),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Memory => "rk-mvcc-cacher",
            Self::Raft => "rk-raft-store-single",
            Self::RaftHa => "rk-raft-store-ha",
        }
    }
}

fn env_truthy(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
}

/// Strict boolean flag value: `true`/`1` or `false`/`0`, anything else is an error.
fn parse_bool_value(flag: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(format!(
            "invalid {flag} `{other}`: expected one of true, false, 1, 0"
        )),
    }
}

#[derive(PartialEq, Eq)]
struct CliOptions {
    listen_client_urls: Vec<String>,
    advertise_client_urls: Vec<String>,
    listen_peer_urls: Vec<String>,
    initial_advertise_peer_urls: Vec<String>,
    initial_cluster: Option<String>,
    initial_cluster_token: String,
    cluster_client_urls: Option<String>,
    tls_dir: Option<PathBuf>,
    slow_disk_dir: Option<PathBuf>,
    snapshot_count: Option<u64>,
    snapshot_catchup_entries: Option<u64>,
    heartbeat_interval_ms: u64,
    election_timeout_ms: u64,
    dump_ha_wal_dirs: Option<Vec<PathBuf>>,
    /// Client-facing TLS settings seen on the command line (`--client-cert-auth`,
    /// `--cert-file`, `--key-file`, `--trusted-ca-file`, `--auto-tls`, an
    /// `https://` / `unixs://` client URL). The shim serves client gRPC in plaintext
    /// only, so `raft-ha` refuses to start with any of them ([`check_client_tls`]).
    client_tls: Vec<String>,
    name: String,
    ring_max_bytes: usize,
    ring_max_events: usize,
    watch_queue_capacity: usize,
    watch_progress_interval: Duration,
    min_lease_ttl_secs: i64,
    max_request_bytes: usize,
    max_txn_ops: usize,
    quiet: bool,
    show_version: bool,
    show_help: bool,
    backend: BackendKind,
    data_dir: Option<PathBuf>,
    allow_volatile: bool,
    wal_segment_bytes: u64,
    wal_slots: u32,
    checkpoint_every_entries: u64,
    /// Raw `--auto-compaction-mode` (`periodic` or `revision`).
    auto_compaction_mode: String,
    /// Raw `--auto-compaction-retention` (etcd default `0`: off).
    auto_compaction_retention: Option<String>,
    /// Raw `--auto-compaction-interval` override (RustKube extension).
    auto_compaction_interval: Option<String>,
    /// Resolved periodic auto-compaction policy ([`resolve_auto_compaction`]).
    auto_compaction: CompactionConfig,
    /// `--auto-compaction-mode=revision` with a non-zero retention was requested
    /// (unsupported: compaction stays off and a warning is printed).
    auto_compaction_revision_mode: bool,
}

impl std::fmt::Debug for CliOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliOptions")
            .field("name", &self.name)
            .field("backend", &self.backend)
            .field("listen_client_urls", &self.listen_client_urls)
            .field("advertise_client_urls", &self.advertise_client_urls)
            .field("listen_peer_urls", &self.listen_peer_urls)
            .field(
                "initial_advertise_peer_urls",
                &self.initial_advertise_peer_urls,
            )
            .field("initial_cluster", &self.initial_cluster)
            .field("initial_cluster_token", &"<redacted>")
            .field("cluster_client_urls", &self.cluster_client_urls)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            listen_client_urls: vec!["http://127.0.0.1:2379".to_owned()],
            advertise_client_urls: Vec::new(),
            listen_peer_urls: Vec::new(),
            initial_advertise_peer_urls: Vec::new(),
            initial_cluster: None,
            initial_cluster_token: "etcd-cluster".to_owned(),
            cluster_client_urls: None,
            tls_dir: None,
            slow_disk_dir: None,
            snapshot_count: None,
            snapshot_catchup_entries: None,
            heartbeat_interval_ms: 100,
            election_timeout_ms: 1000,
            dump_ha_wal_dirs: None,
            client_tls: Vec::new(),
            name: "default".to_owned(),
            ring_max_bytes: 32 << 20,
            ring_max_events: 131_072,
            watch_queue_capacity: 4096,
            watch_progress_interval: Duration::from_secs(10),
            min_lease_ttl_secs: 1,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_txn_ops: DEFAULT_MAX_TXN_OPS,
            quiet: false,
            show_version: false,
            show_help: false,
            backend: BackendKind::Memory,
            data_dir: None,
            allow_volatile: false,
            wal_segment_bytes: rk_wal::DEFAULT_SEGMENT_LEN,
            wal_slots: 4,
            checkpoint_every_entries: RaftConfig::default().checkpoint_every_entries,
            auto_compaction_mode: "periodic".to_owned(),
            auto_compaction_retention: None,
            auto_compaction_interval: None,
            auto_compaction: CompactionConfig::disabled(),
            auto_compaction_revision_mode: false,
        }
    }
}

/// Parses a compaction duration: a Go duration (`500ms`, `30s`, `5m`) or whole
/// hours (`1h`), capped at [`MAX_COMPACTION_DURATION`].
fn parse_compaction_duration(flag: &str, raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let d = match s.strip_suffix('h') {
        Some(hours) => {
            let v: u64 = hours
                .parse()
                .map_err(|e| format!("invalid {flag} `{raw}`: {e}"))?;
            Duration::from_secs(v.saturating_mul(3600))
        }
        None => parse_go_duration(s).map_err(|e| format!("invalid {flag}: {e}"))?,
    };
    if d > MAX_COMPACTION_DURATION {
        return Err(format!(
            "{flag} `{raw}` exceeds the maximum supported duration (365d)"
        ));
    }
    Ok(d)
}

/// Resolves `--auto-compaction-{mode,retention,interval}` independent of flag
/// order. etcd `periodic` semantics: a bare integer retention is hours, `0` (the
/// default) disables, and the compactor runs every `min(retention, 1h)` unless
/// `--auto-compaction-interval` overrides it (`0` disables).
fn resolve_auto_compaction(opts: &mut CliOptions) -> Result<(), String> {
    const FLAG: &str = "--auto-compaction-retention";
    let retention_raw = opts
        .auto_compaction_retention
        .as_deref()
        .map_or("0", str::trim);
    match opts.auto_compaction_mode.trim() {
        "" | "periodic" => {}
        "revision" => {
            // Revision-count retention is not implemented: keep compaction off
            // rather than misreading the revision count as hours.
            opts.auto_compaction = CompactionConfig::disabled();
            opts.auto_compaction_revision_mode = retention_raw != "0";
            return Ok(());
        }
        other => {
            return Err(format!(
                "invalid --auto-compaction-mode `{other}`: expected `periodic` or `revision`"
            ));
        }
    }
    let retention = match retention_raw.parse::<u64>() {
        Ok(hours) => {
            let d = Duration::from_secs(hours.saturating_mul(3600));
            if d > MAX_COMPACTION_DURATION {
                return Err(format!(
                    "{FLAG} `{retention_raw}` exceeds the maximum supported duration (365d)"
                ));
            }
            d
        }
        Err(_not_hours) => parse_compaction_duration(FLAG, retention_raw)?,
    };
    let mut cfg = periodic_auto_compaction(retention);
    if let Some(raw) = opts.auto_compaction_interval.as_deref() {
        let interval = parse_compaction_duration("--auto-compaction-interval", raw)?;
        if cfg.is_enabled() {
            cfg.interval = interval;
        }
    }
    if cfg.retention_shorter_than_interval() {
        // F-062: at least one interval of history is always kept, so a shorter
        // retention would be silently raised; refuse it instead.
        return Err(format!(
            "{FLAG} ({:?}) is shorter than --auto-compaction-interval ({:?}): at least one \
             interval of history is always kept; raise the retention or shorten the interval",
            cfg.retention, cfg.interval,
        ));
    }
    opts.auto_compaction = cfg;
    opts.auto_compaction_revision_mode = false;
    Ok(())
}

/// Parse a Go-style duration string (`100ms`, `1s`, `1m`, `500us`).
fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        let v: u64 = ms
            .parse()
            .map_err(|e| format!("invalid duration `{raw}`: {e}"))?;
        return Ok(Duration::from_millis(v));
    }
    if let Some(us) = s.strip_suffix("us").or_else(|| s.strip_suffix("µs")) {
        let v: u64 = us
            .parse()
            .map_err(|e| format!("invalid duration `{raw}`: {e}"))?;
        return Ok(Duration::from_micros(v));
    }
    if let Some(ns) = s.strip_suffix("ns") {
        let v: u64 = ns
            .parse()
            .map_err(|e| format!("invalid duration `{raw}`: {e}"))?;
        return Ok(Duration::from_nanos(v));
    }
    if let Some(secs) = s.strip_suffix('s') {
        let v: u64 = secs
            .parse()
            .map_err(|e| format!("invalid duration `{raw}`: {e}"))?;
        return Ok(Duration::from_secs(v));
    }
    if let Some(mins) = s.strip_suffix('m') {
        let v: u64 = mins
            .parse()
            .map_err(|e| format!("invalid duration `{raw}`: {e}"))?;
        return Ok(Duration::from_secs(v.saturating_mul(60)));
    }
    Err(format!("invalid duration `{raw}`"))
}

fn is_ignored_bool_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--enable-v2"
            | "--experimental-initial-corrupt-check"
            | "--peer-client-cert-auth"
            | "--peer-auto-tls"
            | "--force-new-cluster"
            | "--strict-reconfig-check"
            | "--enable-distributed-tracing"
            | "--enable-pprof"
    )
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_flag_value<T: std::str::FromStr>(flag: &str, raw: &str) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    raw.parse()
        .map_err(|e| format!("invalid {flag} `{raw}`: {e}"))
}

fn is_ignored_value_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--wal-dir"
            | "--listen-metrics-urls"
            | "--initial-cluster-state"
            | "--logger"
            | "--log-outputs"
            | "--quota-backend-bytes"
            | "--grpc-keepalive-min-time"
            | "--grpc-keepalive-interval"
            | "--grpc-keepalive-timeout"
            | "--peer-cert-file"
            | "--peer-key-file"
            | "--peer-trusted-ca-file"
            | "--experimental-compaction-batch-limit"
            | "--feature-gates"
    )
}

/// Process environment consulted by [`parse_args`] (injected for tests).
#[derive(Debug, Default)]
struct CliEnv {
    backend: Option<String>,
    allow_volatile: Option<String>,
    cluster_client_urls: Option<String>,
    tls_dir: Option<String>,
    slow_disk_dir: Option<String>,
}

impl CliEnv {
    fn from_process() -> Self {
        Self {
            backend: std::env::var(BACKEND_ENV).ok(),
            allow_volatile: std::env::var(ALLOW_VOLATILE_ENV).ok(),
            cluster_client_urls: std::env::var(CLUSTER_CLIENT_URLS_ENV).ok(),
            tls_dir: std::env::var(TLS_DIR_ENV).ok(),
            slow_disk_dir: std::env::var(SLOW_DISK_DIR_ENV).ok(),
        }
    }
}

/// Applies a storage-backend flag; `Ok(false)` when `flag` is not one.
fn parse_storage_flag(
    opts: &mut CliOptions,
    flag: &str,
    next_val: &mut impl FnMut(&str) -> Result<String, String>,
) -> Result<bool, String> {
    match flag {
        "--backend" => {
            opts.backend = BackendKind::parse(&next_val(flag)?)?;
        }
        "--data-dir" => {
            let dir = next_val(flag)?;
            if dir.is_empty() {
                return Err("--data-dir must not be empty".to_owned());
            }
            opts.data_dir = Some(PathBuf::from(dir));
        }
        "--wal-segment-bytes" => {
            opts.wal_segment_bytes = parse_flag_value(flag, &next_val(flag)?)?;
        }
        "--wal-slots" => {
            opts.wal_slots = parse_flag_value(flag, &next_val(flag)?)?;
            if opts.wal_slots < 2 {
                return Err("--wal-slots must be >= 2".to_owned());
            }
        }
        "--checkpoint-every-entries" => {
            opts.checkpoint_every_entries = parse_flag_value(flag, &next_val(flag)?)?;
        }
        "--snapshot-count" => {
            opts.snapshot_count = Some(parse_flag_value(flag, &next_val(flag)?)?);
        }
        // etcd >= 3.6 renamed the flag; upstream e2e passes the new name to a 3.7 binary.
        "--snapshot-catchup-entries" | "--experimental-snapshot-catchup-entries" => {
            opts.snapshot_catchup_entries = Some(parse_flag_value(flag, &next_val(flag)?)?);
        }
        "--heartbeat-interval" => {
            opts.heartbeat_interval_ms = parse_flag_value(flag, &next_val(flag)?)?;
        }
        "--election-timeout" => {
            opts.election_timeout_ms = parse_flag_value(flag, &next_val(flag)?)?;
        }
        "--listen-peer-urls" => {
            opts.listen_peer_urls = split_csv(&next_val(flag)?);
        }
        "--initial-advertise-peer-urls" => {
            opts.initial_advertise_peer_urls = split_csv(&next_val(flag)?);
        }
        "--initial-cluster" => {
            opts.initial_cluster = Some(next_val(flag)?);
        }
        "--initial-cluster-token" => {
            opts.initial_cluster_token = next_val(flag)?;
        }
        "--rk-cluster-client-urls" => {
            opts.cluster_client_urls = Some(next_val(flag)?);
        }
        "--rk-tls-dir" => {
            opts.tls_dir = Some(PathBuf::from(next_val(flag)?));
        }
        "--rk-slow-disk-dir" => {
            opts.slow_disk_dir = Some(PathBuf::from(next_val(flag)?));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn apply_cli_env(opts: &mut CliOptions, env: &CliEnv) -> Result<(), String> {
    if let Some(raw) = env.backend.as_deref().filter(|v| !v.trim().is_empty()) {
        opts.backend = BackendKind::parse(raw).map_err(|e| format!("{BACKEND_ENV}: {e}"))?;
    }
    opts.allow_volatile = env_truthy(env.allow_volatile.as_deref());
    if let Some(raw) = env
        .cluster_client_urls
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    {
        opts.cluster_client_urls = Some(raw.to_owned());
    }
    if let Some(raw) = env.tls_dir.as_deref().filter(|v| !v.trim().is_empty()) {
        opts.tls_dir = Some(PathBuf::from(raw));
    }
    if let Some(raw) = env
        .slow_disk_dir
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    {
        opts.slow_disk_dir = Some(PathBuf::from(raw));
    }
    Ok(())
}

fn parse_tuning_flag(
    opts: &mut CliOptions,
    flag: &str,
    next_val: &mut impl FnMut(&str) -> Result<String, String>,
) -> Result<bool, String> {
    match flag {
        "--ring-max-bytes" => opts.ring_max_bytes = parse_flag_value(flag, &next_val(flag)?)?,
        "--ring-max-events" => opts.ring_max_events = parse_flag_value(flag, &next_val(flag)?)?,
        "--watch-queue-capacity" => {
            opts.watch_queue_capacity = parse_flag_value(flag, &next_val(flag)?)?;
        }
        "--watch-progress-interval-ms" => {
            let ms: u64 = parse_flag_value(flag, &next_val(flag)?)?;
            opts.watch_progress_interval = Duration::from_millis(ms);
        }
        "--watch-progress-notify-interval" | "--experimental-watch-progress-notify-interval" => {
            opts.watch_progress_interval = parse_go_duration(&next_val(flag)?)?;
        }
        "--min-lease-ttl" => {
            let secs: i64 = parse_flag_value(flag, &next_val(flag)?)?;
            if !(1..=MAX_LEASE_TTL).contains(&secs) {
                return Err(format!(
                    "--min-lease-ttl must be in 1..={MAX_LEASE_TTL}, got {secs}"
                ));
            }
            opts.min_lease_ttl_secs = secs;
        }
        "--max-request-bytes" => {
            let bytes: usize = parse_flag_value(flag, &next_val(flag)?)?;
            if bytes == 0 {
                return Err("--max-request-bytes must be > 0".to_owned());
            }
            opts.max_request_bytes = bytes;
        }
        "--max-txn-ops" => {
            let ops: usize = parse_flag_value(flag, &next_val(flag)?)?;
            if ops == 0 {
                return Err("--max-txn-ops must be > 0".to_owned());
            }
            opts.max_txn_ops = ops;
        }
        "--auto-compaction-mode" => opts.auto_compaction_mode = next_val(flag)?,
        "--auto-compaction-retention" => opts.auto_compaction_retention = Some(next_val(flag)?),
        "--auto-compaction-interval" | "--rk-auto-compaction-interval" => {
            opts.auto_compaction_interval = Some(next_val(flag)?);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_args(args: Vec<String>, env: &CliEnv) -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    apply_cli_env(&mut opts, env)?;
    let mut iter = args.into_iter().skip(1).peekable();

    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" {
            opts.show_help = true;
            return Ok(opts);
        }
        // Like Go's `flag` package (etcd), `-flag` and `--flag` are the same flag:
        // normalize once so every match below (notably the fail-closed client-TLS
        // checks) sees one spelling.
        let arg = normalize_flag_dashes(arg);
        if arg == "--version" {
            opts.show_version = true;
            return Ok(opts);
        }
        if arg == "--dump-ha-wal" {
            let mut dirs = Vec::new();
            while iter.peek().is_some_and(|next| !next.starts_with('-')) {
                if let Some(d) = iter.next() {
                    dirs.push(PathBuf::from(d));
                }
            }
            opts.dump_ha_wal_dirs = Some(dirs);
            continue;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
            None => (arg, None),
        };

        let mut next_val = |flag_name: &str| -> Result<String, String> {
            match inline_val.clone() {
                Some(v) => Ok(v),
                None => iter
                    .next()
                    .ok_or_else(|| format!("missing value for flag `{flag_name}`")),
            }
        };

        if parse_storage_flag(&mut opts, &flag, &mut next_val)?
            || parse_tuning_flag(&mut opts, &flag, &mut next_val)?
        {
            continue;
        }
        match flag.as_str() {
            "--listen-client-urls" => {
                opts.listen_client_urls = split_csv(&next_val(&flag)?);
            }
            "--advertise-client-urls" => {
                opts.advertise_client_urls = split_csv(&next_val(&flag)?);
            }
            "--name" => {
                opts.name = next_val(&flag)?;
            }
            "--log-level" => {
                if matches!(next_val(&flag)?.as_str(), "error" | "fatal" | "panic") {
                    opts.quiet = true;
                }
            }
            "--client-cert-auth" | "--auto-tls" => {
                let on = match inline_val.as_deref() {
                    Some(v) => parse_bool_value(&flag, v)?,
                    None => match iter
                        .next_if(|next| matches!(next.as_str(), "true" | "false" | "1" | "0"))
                    {
                        Some(v) => parse_bool_value(&flag, &v)?,
                        None => true,
                    },
                };
                if on {
                    opts.client_tls.push(flag.clone());
                }
            }
            "--cert-file" | "--key-file" | "--trusted-ca-file" | "--client-crl-file" => {
                if !next_val(&flag)?.trim().is_empty() {
                    opts.client_tls.push(flag.clone());
                }
            }
            "--unsafe-no-fsync" => {
                // Bare flag = `true`; `=<v>` (or a following `true|false|1|0`) is
                // parsed strictly. An explicit flag overrides
                // `RK_ETCD_SHIM_ALLOW_VOLATILE` in both directions.
                opts.allow_volatile = match inline_val.as_deref() {
                    Some(v) => parse_bool_value(&flag, v)?,
                    None => match iter
                        .next_if(|next| matches!(next.as_str(), "true" | "false" | "1" | "0"))
                    {
                        Some(v) => parse_bool_value(&flag, &v)?,
                        None => true,
                    },
                };
            }
            other if is_ignored_bool_flag(other) => {
                // Accepted for etcd flag compatibility; no effect.
                if inline_val.is_none() {
                    let _ = iter.next_if(|next| matches!(next.as_str(), "true" | "false"));
                }
            }
            other
                if (is_ignored_value_flag(other) || other.starts_with('-'))
                    && inline_val.is_none()
                    && iter.peek().is_some_and(|next| !next.starts_with('-')) =>
            {
                let _ = iter.next();
            }
            _ => {}
        }
    }

    if opts.listen_client_urls.is_empty() {
        return Err("at least one --listen-client-urls entry is required".to_owned());
    }
    if opts.listen_client_urls.len() > 1 {
        return Err(format!(
            "only one --listen-client-urls endpoint is supported, got {}",
            opts.listen_client_urls.len()
        ));
    }
    collect_tls_client_urls(&mut opts);
    check_client_tls(&opts)?;
    resolve_auto_compaction(&mut opts)?;
    Ok(opts)
}

/// Records every `https://` / `unixs://` client URL (listen AND advertise) as a
/// client-TLS setting, which `raft-ha` refuses ([`check_client_tls`]).
fn collect_tls_client_urls(opts: &mut CliOptions) {
    for (flag, urls) in [
        ("--listen-client-urls", &opts.listen_client_urls),
        ("--advertise-client-urls", &opts.advertise_client_urls),
    ] {
        for url in urls {
            let u = url.trim();
            if u.starts_with("https://") || u.starts_with("unixs://") {
                opts.client_tls.push(format!("{flag}={u}"));
            }
        }
    }
}

/// Rewrites a single-dash flag (`-client-cert-auth[=v]`) to its double-dash spelling;
/// `--flag`, a lone `-`, and non-flag arguments are returned unchanged.
fn normalize_flag_dashes(arg: String) -> String {
    if arg.len() > 1 && arg.starts_with('-') && !arg.starts_with("--") {
        format!("-{arg}")
    } else {
        arg
    }
}

/// `raft-ha` fails closed on client TLS: serving the requested TLS / client-cert
/// authentication as plaintext, unauthenticated gRPC would silently drop the security
/// the operator asked for. (The offline `--dump-ha-wal` mode serves nothing.)
fn check_client_tls(opts: &CliOptions) -> Result<(), String> {
    if opts.backend == BackendKind::RaftHa
        && opts.dump_ha_wal_dirs.is_none()
        && !opts.client_tls.is_empty()
    {
        return Err(format!(
            "--backend=raft-ha serves client gRPC in plaintext only and refuses client TLS \
             settings instead of silently ignoring them: {}",
            opts.client_tls.join(", ")
        ));
    }
    Ok(())
}

/// Parsed `--listen-client-urls` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ListenSpec {
    /// `http://host:port` (or `https://`, served as plaintext).
    Tcp(SocketAddr),
    /// `unix://<path>` / `unix:<path>` Unix-domain socket.
    Unix(PathBuf),
}

fn resolve_tcp_url(url: &str) -> Result<SocketAddr, String> {
    let trimmed = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .unwrap_or_else(|| url.trim());
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    let addrs: Vec<SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve address `{url}`: {e}"))?
        .collect();
    // Prefer IPv4 when `localhost` resolves to both 127.0.0.1 and ::1 so Rust
    // listeners and Go peer proxies always agree on loopback family.
    addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| format!("no socket address resolved for `{url}`"))
}

fn parse_listen_url(url: &str) -> Result<ListenSpec, String> {
    let url = url.trim();
    if let Some(path) = url
        .strip_prefix("unix://")
        .or_else(|| url.strip_prefix("unixs://"))
        .or_else(|| url.strip_prefix("unix:"))
    {
        if path.is_empty() {
            return Err(format!("empty Unix socket path in `{url}`"));
        }
        return Ok(ListenSpec::Unix(PathBuf::from(path)));
    }
    resolve_tcp_url(url).map(ListenSpec::Tcp)
}

fn parse_name_url_map(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((name, url)) = entry.split_once('=') else {
            return Err(format!("expected `name=url` entry, got `{entry}`"));
        };
        let name = name.trim();
        let url = url.trim();
        if name.is_empty() || url.is_empty() {
            return Err(format!("empty name or url in `{entry}`"));
        }
        out.insert(name.to_owned(), url.to_owned());
    }
    Ok(out)
}

fn print_help() {
    println!(
        "rk-etcd-shim (etcd v{ETCD_SERVER_VERSION} wire-compatible gRPC shim over rk-mvcc-cacher / rk-raft-store)\n\
         \n\
         Options:\n\
           --listen-client-urls URL              Client listen URL (default: http://127.0.0.1:2379)\n\
           --advertise-client-urls URL[,URL...]  Advertised client URLs for MemberList\n\
           --name NAME                           Member name (default: default)\n\
           --backend memory|raft|raft-ha         Storage backend (default: ${BACKEND_ENV} or memory)\n\
           --listen-peer-urls URL                raft-ha: peer mTLS listen URL\n\
           --initial-cluster SPEC                raft-ha: name=peer_url,... cluster topology\n\
           --initial-cluster-token TOKEN         raft-ha: cluster identity token\n\
           --snapshot-count N                    raft-ha: snapshot cadence in applied entries\n\
           --snapshot-catchup-entries N          raft-ha: entries retained before snapshot transfer\n\
                                                 (alias: --experimental-snapshot-catchup-entries)\n\
           --rk-cluster-client-urls SPEC         raft-ha: name=client_url,... peer client map\n\
           --rk-tls-dir DIR                      raft-ha: DER mTLS credentials dir\n\
           --rk-slow-disk-dir DIR                raft-ha: optional slow-disk delay control dir\n\
           --dump-ha-wal DIR [DIR...]            Read-only merge/dump of HA WALs as JSON\n\
           --data-dir DIR                        raft: durable store root (default: NAME.etcd); memory: ignored\n\
           --unsafe-no-fsync                     raft: permit a volatile (tmpfs) data dir (also ${ALLOW_VOLATILE_ENV}=1)\n\
           --wal-segment-bytes BYTES             raft: WAL segment size (default: {wal_seg})\n\
           --wal-slots N                         raft: WAL ring slots, >= 2 (default: 4)\n\
           --checkpoint-every-entries N          raft: periodic checkpoint cadence, 0 = off (default: {ckpt_every})\n\
           --ring-max-bytes BYTES                DeltaRing byte budget (default: 33554432)\n\
           --ring-max-events N                   DeltaRing event cap (default: 131072)\n\
           --watch-queue-capacity N              Per-watcher queue cap (default: 4096)\n\
           --watch-progress-interval-ms MS       Progress notify interval (default: 10000)\n\
           --watch-progress-notify-interval DUR  Progress notify interval as a Go duration\n\
                                                 (alias: --experimental-watch-progress-notify-interval)\n\
           --min-lease-ttl SECS                  Minimum lease TTL clamp in 1..={MAX_LEASE_TTL} (default: 1)\n\
           --max-request-bytes BYTES             Max request size in bytes (default: {DEFAULT_MAX_REQUEST_BYTES})\n\
           --max-txn-ops N                       Max operations per Txn (default: {DEFAULT_MAX_TXN_OPS})\n\
           --auto-compaction-mode periodic       Auto-compaction mode (`revision` is accepted but stays off)\n\
           --auto-compaction-retention DUR|HOURS Periodic MVCC history retention; 0 = off (default: 0)\n\
           --auto-compaction-interval DUR        Compaction cadence override (default: min(retention, 1h));\n\
                                                 raft-ha: only the Raft leader proposes Compact\n\
           --version                             Print etcd-compatible version line\n\
           -h, --help                            Print this help",
        wal_seg = rk_wal::DEFAULT_SEGMENT_LEN,
        ckpt_every = RaftConfig::default().checkpoint_every_entries,
    );
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::select! {
            _ = ctrl_c => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        drop(tokio::signal::ctrl_c().await);
    }
}

/// Opens the durable single-voter store rooted at `data_dir`.
fn open_raft_store(
    opts: &CliOptions,
    data_dir: &Path,
    mvcc: MvccConfig,
) -> Result<RaftStore, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create --data-dir `{}`: {e}", data_dir.display()))?;
    let mut wal = LinuxStoreConfig::new(data_dir.join(WAL_SUBDIR));
    wal.geometry = Geometry {
        segment_len: opts.wal_segment_bytes,
        slots: opts.wal_slots,
    };
    if opts.allow_volatile {
        // A volatile data dir has no durable sync mode to probe for; buffered writes
        // + `fdatasync` keep the exact same ordering semantics.
        wal.allow_volatile = true;
        wal.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    }
    let cfg = RaftConfig {
        mvcc,
        checkpoint_every_entries: opts.checkpoint_every_entries,
        ..RaftConfig::default()
    };
    let (store, report) = RaftStore::open_linux(wal, data_dir.join(CHECKPOINT_SUBDIR), cfg)
        .map_err(|e| format!("open rk-raft-store at `{}`: {e}", data_dir.display()))?;
    if !opts.quiet {
        eprintln!(
            "rk-etcd-shim: rk-raft-store opened `{}` (term={}, checkpoint={:?}, replayed={}, last_index={}, revision={})",
            data_dir.display(),
            report.term,
            report.checkpoint_index,
            report.replayed_entries,
            report.last_replayed_index,
            store.current_revision().get(),
        );
    }
    Ok(store)
}

/// Opened 3-voter HA store plus its live cluster hook and resolved `ShimConfig` identity.
struct OpenedHa {
    store: Arc<HaRaftStore>,
    cluster: Arc<HaClusterHook>,
    cluster_id: u64,
    member_id: u64,
    advertise_peer_urls: Vec<String>,
}

struct HaTopology {
    cluster_id: u64,
    self_node_id: NodeId,
    self_member_id: u64,
    voters: Vec<NodeId>,
    peer_addrs: BTreeMap<NodeId, SocketAddr>,
    members: Vec<ClusterMemberInfo>,
    peer_listen_addr: SocketAddr,
}

fn resolve_ha_topology(opts: &CliOptions) -> Result<HaTopology, String> {
    let initial_cluster = opts
        .initial_cluster
        .as_deref()
        .ok_or_else(|| "--initial-cluster is required for --backend=raft-ha".to_owned())?;
    let peer_map = parse_name_url_map(initial_cluster)?;
    if peer_map.is_empty() {
        return Err("--initial-cluster must not be empty".to_owned());
    }
    let client_map = match &opts.cluster_client_urls {
        Some(raw) => parse_name_url_map(raw)?,
        None => BTreeMap::new(),
    };
    let peer_listen_url = opts
        .listen_peer_urls
        .first()
        .ok_or_else(|| "--listen-peer-urls is required for --backend=raft-ha".to_owned())?;
    let peer_listen_addr = resolve_tcp_url(peer_listen_url)?;

    let cluster_id = fnv1a_64_nonzero(opts.initial_cluster_token.as_bytes());
    let mut voters = Vec::with_capacity(peer_map.len());
    let mut peer_addrs = BTreeMap::new();
    let mut members = Vec::with_capacity(peer_map.len());
    let mut self_node_id = None;

    for (idx, (name, peer_url)) in peer_map.iter().enumerate() {
        let node_id = (idx + 1) as NodeId;
        let member_id = HA_MEMBER_ID_BASE | node_id;
        voters.push(node_id);
        peer_addrs.insert(node_id, resolve_tcp_url(peer_url)?);
        let client_urls = if let Some(u) = client_map.get(name) {
            vec![u.clone()]
        } else if name == &opts.name {
            if opts.advertise_client_urls.is_empty() {
                opts.listen_client_urls.clone()
            } else {
                opts.advertise_client_urls.clone()
            }
        } else {
            Vec::new()
        };
        if name == &opts.name {
            self_node_id = Some(node_id);
        }
        members.push(ClusterMemberInfo {
            member_id,
            node_id,
            name: name.clone(),
            peer_urls: vec![peer_url.clone()],
            client_urls,
        });
    }

    let self_node_id = self_node_id.ok_or_else(|| {
        format!(
            "member --name `{}` not found in --initial-cluster `{initial_cluster}`",
            opts.name
        )
    })?;
    Ok(HaTopology {
        cluster_id,
        self_node_id,
        self_member_id: HA_MEMBER_ID_BASE | self_node_id,
        voters,
        peer_addrs,
        members,
        peer_listen_addr,
    })
}

/// Opens one durable multi-voter [`HaRaftStore`] replica with real mTLS peer transport.
fn open_raft_ha_store(
    opts: &CliOptions,
    data_dir: &Path,
    mvcc: MvccConfig,
) -> Result<OpenedHa, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create --data-dir `{}`: {e}", data_dir.display()))?;

    let topo = resolve_ha_topology(opts)?;
    let tls_dir = opts.tls_dir.as_deref().ok_or_else(|| {
        format!("--rk-tls-dir (or {TLS_DIR_ENV}) is required for --backend=raft-ha")
    })?;
    let identity = load_tls_identity(tls_dir, topo.self_node_id)?;
    let peer_listener = std::net::TcpListener::bind(topo.peer_listen_addr)
        .map_err(|e| format!("bind peer listener `{}`: {e}", topo.peer_listen_addr))?;

    let mut wal_cfg = LinuxStoreConfig::new(data_dir.join(WAL_SUBDIR));
    wal_cfg.geometry = Geometry {
        segment_len: opts.wal_segment_bytes,
        slots: opts.wal_slots.max(8),
    };
    if opts.allow_volatile {
        wal_cfg.allow_volatile = true;
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    }
    let raw_wal = LinuxDirectStore::open(wal_cfg)
        .map_err(|e| format!("open HA WAL at `{}`: {e}", data_dir.display()))?;
    let slow_file = opts
        .slow_disk_dir
        .as_ref()
        .map(|d| d.join(format!("{}.ms", opts.name)));
    let telemetry = Arc::new(FaultTelemetry::default());
    let wal_store = DelayBlockStore::with_telemetry(raw_wal, slow_file, Arc::clone(&telemetry));

    let ckpts = DirCheckpointStore::open_with(
        data_dir.join(CHECKPOINT_SUBDIR),
        DirCheckpointOptions {
            allow_volatile: opts.allow_volatile,
        },
    )
    .map_err(|e| format!("open HA checkpoints at `{}`: {e}", data_dir.display()))?;

    let tick_ms: u64 = 10;
    let heartbeat_ticks = (opts.heartbeat_interval_ms / tick_ms).clamp(1, 50) as u32;
    let election_ticks = (opts.election_timeout_ms / tick_ms)
        .max(u64::from(heartbeat_ticks) + 2)
        .clamp(6, 200) as u32;

    let mut ha = HaConfig::new(topo.cluster_id, topo.self_node_id, &topo.voters);
    ha.mvcc = mvcc;
    ha.checkpoint_every_entries = opts.snapshot_count.unwrap_or(1000);
    ha.log_retain_entries = opts.snapshot_catchup_entries.unwrap_or(100);
    ha.node.heartbeat_ticks = heartbeat_ticks;
    ha.node.election_ticks = election_ticks;
    ha.node.snapshot_chunk_bytes = 64 * 1024;
    // Use Design-C in-place mark slots (1 pwrite + fdatasync, 0 directory fsyncs)
    // instead of a 4-step tmp-file/rename/dir-fsync sidecar republish per Raft batch.
    ha.mark_slots_from_start = true;
    // Forward follower fast-path writes natively over the multiplexed mTLS Raft
    // peer stream instead of an extra gRPC/HTTP2/protobuf hop through `peer_client`.
    ha.forward_writes = true;
    ha.node.seed = topo.cluster_id
        ^ topo.self_node_id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ u64::from(std::process::id()).wrapping_mul(0x517c_c1b7_2722_0a95);

    let mut store_cfg = HaStoreConfig::new(ha);
    store_cfg.tick = Duration::from_millis(tick_ms);
    // `EtcdBackend` invokes `read_index()` explicitly for linearizable reads/writes,
    // allowing `Range(serializable=true)` and `Status` to remain local and non-blocking.
    store_cfg.read_consistency = ReadConsistency::Serializable;

    let mut tcfg = TlsTransportConfig::new(topo.cluster_id, topo.self_node_id, identity);
    RAFT_TLS_DNS_SUFFIX.clone_into(&mut tcfg.dns_suffix);
    tcfg.peers = topo
        .peer_addrs
        .into_iter()
        .filter(|(id, _)| *id != topo.self_node_id)
        .collect();
    tcfg.connect_timeout = Duration::from_millis(500);
    tcfg.io_timeout = Duration::from_millis(1000);
    tcfg.backoff_min = Duration::from_millis(20);
    tcfg.backoff_max = Duration::from_millis(200);
    tcfg.thread_stack_bytes = 512 * 1024;

    let store = HaRaftStore::open(store_cfg, wal_store, ckpts, move |inbound| {
        TlsTransport::start(tcfg, peer_listener, inbound)
    })
    .map_err(|e| format!("open HaRaftStore at `{}`: {e}", data_dir.display()))?;
    let store = Arc::new(store);
    let cluster = Arc::new(
        HaClusterHook::new(Arc::clone(&store), topo.self_member_id, topo.members)
            .with_telemetry(telemetry),
    );
    let advertise_peer_urls = if opts.initial_advertise_peer_urls.is_empty() {
        opts.listen_peer_urls.clone()
    } else {
        opts.initial_advertise_peer_urls.clone()
    };

    if !opts.quiet {
        eprintln!(
            "rk-etcd-shim: rk-raft-store-ha opened `{}` (node_id={}, cluster_id={:#x}, voters={:?}, revision={})",
            data_dir.display(),
            topo.self_node_id,
            topo.cluster_id,
            topo.voters,
            store.current_revision().get(),
        );
    }

    Ok(OpenedHa {
        store,
        cluster,
        cluster_id: topo.cluster_id,
        member_id: topo.self_member_id,
        advertise_peer_urls,
    })
}

/// Serves an HA replica until `SIGTERM`/`SIGINT`, printing etcd's expected ready line
/// once the listener is bound and the cluster has observed a leader.
async fn serve_ha_until_signal(
    store: Arc<HaRaftStore>,
    cluster: Arc<HaClusterHook>,
    mut shim_cfg: ShimConfig,
    listen: ListenSpec,
    quiet: bool,
) -> std::io::Result<ListenerGuard> {
    let ListenSpec::Tcp(addr) = listen else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "raft-ha requires a TCP --listen-client-urls endpoint",
        ));
    };
    let listener = TcpListener::bind(addr).await?;
    if shim_cfg.advertise_client_urls.is_empty() {
        shim_cfg.advertise_client_urls = vec![format!("http://{}", listener.local_addr()?)];
    }
    let (backend_state, handle) =
        EtcdShim::new(store, shim_cfg).serve_on_with_cluster(listener, Arc::clone(&cluster))?;

    // Wait briefly for cluster leadership and one linearizable `read_index` barrier so
    // upstream `e2e.EtcdProcessCluster` only observes `"ready to serve client requests"`
    // once the leader has committed `term_start` and quorum contact is live.
    if cluster
        .resolve_leader_node(Duration::from_secs(15))
        .await
        .is_some()
    {
        let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < ready_deadline {
            if cluster.store().read_index().await.is_ok() {
                break;
            }
            // PERF-ALLOW(fast-polling-timer): one-shot startup readiness retry until term_start commits
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    if !quiet {
        eprintln!(
            "rk-etcd-shim listening on {} (etcd v{ETCD_SERVER_VERSION} compat, backend={}, advertise={:?}) - ready to serve client requests",
            handle.endpoint_url(),
            BackendKind::RaftHa.label(),
            backend_state.config().advertise_client_urls,
        );
    }
    wait_shutdown_signal().await;
    if !quiet {
        eprintln!("rk-etcd-shim: shutting down (draining connections)");
    }
    let guard = handle.shutdown_retaining_listener().await;
    drop(backend_state);
    Ok(guard)
}

/// Serves `store` until `SIGTERM`/`SIGINT`, then shuts the gRPC server down
/// gracefully: stop accepting, end watch / keep-alive streams, drain in-flight
/// connections for at most [`rk_etcd_shim::SHUTDOWN_DRAIN_DEADLINE`], abort the rest.
///
/// Returns the endpoint's [`ListenerGuard`]: a Unix socket file stays in place until
/// the caller drops it (after the durable store finished shutting down).
async fn serve_until_signal<S: KvStore>(
    store: Arc<S>,
    mut shim_cfg: ShimConfig,
    listen: ListenSpec,
    backend: BackendKind,
    quiet: bool,
) -> std::io::Result<ListenerGuard> {
    let shim = |cfg| EtcdShim::new(store, cfg);
    let (backend_state, handle) = match listen {
        ListenSpec::Tcp(addr) => {
            let listener = TcpListener::bind(addr).await?;
            if shim_cfg.advertise_client_urls.is_empty() {
                // Only advertise the endpoint we actually listen on unless explicitly set.
                shim_cfg.advertise_client_urls = vec![format!("http://{}", listener.local_addr()?)];
            }
            shim(shim_cfg).serve_on(listener)?
        }
        ListenSpec::Unix(path) => shim(shim_cfg).serve_on_unix(&path).await?,
    };
    if !quiet {
        eprintln!(
            "rk-etcd-shim listening on {} (etcd v{ETCD_SERVER_VERSION} compat, backend={}, advertise={:?}) - ready to serve client requests",
            handle.endpoint_url(),
            backend.label(),
            backend_state.config().advertise_client_urls,
        );
    }
    wait_shutdown_signal().await;
    if !quiet {
        eprintln!("rk-etcd-shim: shutting down (draining connections)");
    }
    let guard = handle.shutdown_retaining_listener().await;
    drop(backend_state);
    Ok(guard)
}

/// Logs each periodic compaction attempt (etcd-native revisions) unless `quiet`.
fn compaction_hooks(quiet: bool) -> CompactionHooks {
    if quiet {
        return CompactionHooks::default();
    }
    let observer: CompactionObserver = Arc::new(|event: &CompactionEvent| match event {
        CompactionEvent::Compacted {
            target, duration, ..
        } => eprintln!(
            "rk-etcd-shim: finished scheduled compaction at revision {} (took {}ms)",
            to_etcd(*target).get(),
            duration.as_millis()
        ),
        CompactionEvent::Failed {
            target,
            error,
            duration,
        } => eprintln!(
            "rk-etcd-shim: scheduled compaction at revision {} failed after {}ms (retrying next tick): {error}",
            to_etcd(*target).get(),
            duration.as_millis()
        ),
    });
    CompactionHooks {
        observer: Some(observer),
        ..CompactionHooks::default()
    }
}

/// Prints the resolved auto-compaction policy (and the unsupported-mode warning).
fn announce_auto_compaction(opts: &CliOptions) {
    if opts.quiet {
        return;
    }
    if opts.auto_compaction_revision_mode {
        eprintln!(
            "rk-etcd-shim: warning: --auto-compaction-mode=revision is not supported; auto-compaction stays disabled"
        );
    }
    let cfg = opts.auto_compaction;
    if cfg.is_enabled() {
        eprintln!(
            "rk-etcd-shim: periodic auto-compaction enabled (retention={:?}, interval={:?})",
            cfg.retention, cfg.interval
        );
    }
}

async fn run_backend(
    opts: CliOptions,
    listen: ListenSpec,
    mut shim_cfg: ShimConfig,
    mvcc_cfg: MvccConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = opts
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.etcd", opts.name)));
    let compaction = opts.auto_compaction;
    announce_auto_compaction(&opts);
    match opts.backend {
        BackendKind::Memory => {
            let store = Arc::new(MvccCacher::with_config(mvcc_cfg));
            let compactor =
                spawn_compactor(Arc::clone(&store), compaction, compaction_hooks(opts.quiet));
            let served =
                serve_until_signal(store, shim_cfg, listen, opts.backend, opts.quiet).await;
            let _stats = compactor.shutdown().await;
            drop(served?);
        }
        BackendKind::Raft => {
            let store = Arc::new(
                open_raft_store(&opts, &data_dir, mvcc_cfg).map_err(std::io::Error::other)?,
            );
            let compactor =
                spawn_compactor(Arc::clone(&store), compaction, compaction_hooks(opts.quiet));
            let served = serve_until_signal(
                Arc::clone(&store),
                shim_cfg,
                listen,
                opts.backend,
                opts.quiet,
            )
            .await;
            // The compactor exits before the writer threads are joined.
            let _stats = compactor.shutdown().await;
            tokio::task::spawn_blocking(move || store.shutdown()).await?;
            if !opts.quiet {
                eprintln!("rk-etcd-shim: rk-raft-store shut down cleanly");
            }
            drop(served?);
        }
        BackendKind::RaftHa => {
            let opened =
                open_raft_ha_store(&opts, &data_dir, mvcc_cfg).map_err(std::io::Error::other)?;
            shim_cfg.cluster_id = opened.cluster_id;
            shim_cfg.member_id = opened.member_id;
            shim_cfg.advertise_peer_urls = opened.advertise_peer_urls;
            let store = opened.store;
            // Every replica samples; only the current Raft leader (also after a
            // failover) proposes the replicated `Compact` entry.
            let compactor =
                spawn_ha_compactor(Arc::clone(&store), compaction, compaction_hooks(opts.quiet));
            let served = serve_ha_until_signal(
                Arc::clone(&store),
                opened.cluster,
                shim_cfg,
                listen,
                opts.quiet,
            )
            .await;
            // The compactor exits before the replica's threads are joined.
            let _stats = compactor.shutdown().await;
            tokio::task::spawn_blocking(move || store.shutdown()).await?;
            if !opts.quiet {
                eprintln!("rk-etcd-shim: rk-raft-store-ha shut down cleanly");
            }
            drop(served?);
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = match parse_args(std::env::args().collect(), &CliEnv::from_process()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rk-etcd-shim: {e}");
            std::process::exit(2);
        }
    };

    if opts.show_help {
        print_help();
        return Ok(());
    }
    if opts.show_version {
        println!("etcd Version: {ETCD_SERVER_VERSION}");
        println!("Git SHA: rustkube-rk-etcd-shim");
        println!("Go Version: rust-{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Some(dirs) = &opts.dump_ha_wal_dirs {
        match dump_ha_wal(
            dirs,
            opts.wal_segment_bytes,
            opts.wal_slots.max(8),
            opts.allow_volatile,
        ) {
            Ok(json) => {
                println!("{json}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("rk-etcd-shim --dump-ha-wal: {e}");
                std::process::exit(1);
            }
        }
    }

    let mvcc_cfg = MvccConfig {
        ring_max_bytes: opts.ring_max_bytes,
        ring_max_events: opts.ring_max_events,
        watch_queue_capacity: opts.watch_queue_capacity,
        ..MvccConfig::default()
    };
    let listen = match opts.listen_client_urls.first().map(|u| parse_listen_url(u)) {
        Some(Ok(spec)) => spec,
        Some(Err(e)) => {
            eprintln!("rk-etcd-shim: {e}");
            std::process::exit(2);
        }
        None => {
            eprintln!("rk-etcd-shim: at least one --listen-client-urls entry is required");
            std::process::exit(2);
        }
    };
    let shim_cfg = ShimConfig {
        member_name: opts.name.clone(),
        advertise_client_urls: opts.advertise_client_urls.clone(),
        advertise_peer_urls: Vec::new(),
        min_lease_ttl_secs: opts.min_lease_ttl_secs,
        watch_progress_interval: opts.watch_progress_interval,
        max_txn_ops: opts.max_txn_ops,
        max_request_bytes: opts.max_request_bytes,
        ..ShimConfig::default()
    };

    run_backend(opts, listen, shim_cfg, mvcc_cfg).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parse_args_test(a: Vec<String>) -> Result<CliOptions, String> {
        parse_args(a, &CliEnv::default())
    }

    #[test]
    fn backend_defaults_to_memory_and_env_selects_raft() {
        let parsed = parse_args_test(args(&["rk-etcd-shim"])).unwrap();
        assert_eq!(parsed.backend, BackendKind::Memory);
        assert_eq!(parsed.data_dir, None);

        let env = CliEnv {
            backend: Some("raft".to_owned()),
            allow_volatile: Some("1".to_owned()),
            ..CliEnv::default()
        };
        let parsed = parse_args(
            args(&[
                "etcd",
                "--data-dir",
                "/tmp/x",
                "--listen-peer-urls",
                "http://127.0.0.1:0",
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(parsed.backend, BackendKind::Raft);
        assert_eq!(parsed.data_dir, Some(PathBuf::from("/tmp/x")));
        assert!(parsed.allow_volatile);

        // The flag wins over the environment.
        let parsed = parse_args(args(&["etcd", "--backend=memory"]), &env).unwrap();
        assert_eq!(parsed.backend, BackendKind::Memory);

        let bad = CliEnv {
            backend: Some("sqlite".to_owned()),
            allow_volatile: None,
            ..CliEnv::default()
        };
        assert!(parse_args(args(&["etcd"]), &bad).is_err());
    }

    #[test]
    fn auto_compaction_flags_follow_etcd_periodic_semantics() {
        // etcd default: retention `0` = off.
        let off = parse_args_test(args(&["etcd"])).unwrap();
        assert!(!off.auto_compaction.is_enabled());

        // Bare integer = hours; >= 1h runs hourly.
        let hours = parse_args_test(args(&[
            "etcd",
            "--auto-compaction-retention",
            "72",
            "--auto-compaction-mode=periodic",
        ]))
        .unwrap();
        assert_eq!(
            hours.auto_compaction.retention,
            Duration::from_secs(72 * 3600)
        );
        assert_eq!(hours.auto_compaction.interval, Duration::from_secs(3600));

        // Go durations; a short retention runs every `retention`; flag order does
        // not matter and the RustKube interval override applies.
        let short = parse_args_test(args(&[
            "etcd",
            "--auto-compaction-interval=250ms",
            "--auto-compaction-retention=5m",
        ]))
        .unwrap();
        assert_eq!(short.auto_compaction.retention, Duration::from_secs(300));
        assert_eq!(short.auto_compaction.interval, Duration::from_millis(250));
        let default_interval =
            parse_args_test(args(&["etcd", "--auto-compaction-retention", "30s"])).unwrap();
        assert_eq!(
            default_interval.auto_compaction.interval,
            Duration::from_secs(30)
        );
        let hour_suffix =
            parse_args_test(args(&["etcd", "--auto-compaction-retention=2h"])).unwrap();
        assert_eq!(
            hour_suffix.auto_compaction.retention,
            Duration::from_secs(7200)
        );
        let interval_off = parse_args_test(args(&[
            "etcd",
            "--auto-compaction-retention=1",
            "--auto-compaction-interval=0",
        ]))
        .unwrap();
        assert!(!interval_off.auto_compaction.is_enabled());

        // Revision mode is accepted but leaves compaction off (with a warning).
        let rev = parse_args_test(args(&[
            "etcd",
            "--auto-compaction-mode",
            "revision",
            "--auto-compaction-retention",
            "1000",
        ]))
        .unwrap();
        assert!(!rev.auto_compaction.is_enabled());
        assert!(rev.auto_compaction_revision_mode);

        for bad in [
            &["etcd", "--auto-compaction-mode=hourly"][..],
            &["etcd", "--auto-compaction-retention=forever"][..],
            &["etcd", "--auto-compaction-retention=9000000"][..],
            &[
                "etcd",
                "--auto-compaction-retention=1",
                "--auto-compaction-interval=x",
            ][..],
            // F-062: retention below the interval is refused, never ignored.
            &[
                "etcd",
                "--auto-compaction-retention=1m",
                "--auto-compaction-interval=10m",
            ][..],
        ] {
            assert!(parse_args_test(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stock_etcd_flags_are_accepted_for_raft_backend() {
        let parsed = parse_args_test(args(&[
            "etcd",
            "--backend",
            "raft",
            "--data-dir=/var/lib/etcd",
            "--listen-client-urls=http://127.0.0.1:2379",
            "--advertise-client-urls",
            "http://127.0.0.1:2379",
            "--listen-peer-urls",
            "http://127.0.0.1:0",
            "--unsafe-no-fsync",
            "--log-level",
            "warn",
            "--wal-segment-bytes",
            "1048576",
            "--wal-slots",
            "3",
        ]))
        .unwrap();
        assert_eq!(parsed.backend, BackendKind::Raft);
        assert_eq!(parsed.data_dir, Some(PathBuf::from("/var/lib/etcd")));
        assert!(parsed.allow_volatile);
        assert_eq!(parsed.wal_segment_bytes, 1_048_576);
        assert_eq!(parsed.wal_slots, 3);
        assert_eq!(parsed.listen_client_urls, vec!["http://127.0.0.1:2379"]);

        let parsed = parse_args_test(args(&["etcd", "--unsafe-no-fsync=false"])).unwrap();
        assert!(!parsed.allow_volatile);
        let parsed = parse_args_test(args(&["etcd", "--unsafe-no-fsync", "false"])).unwrap();
        assert!(!parsed.allow_volatile);
        assert!(parse_args_test(args(&["etcd", "--wal-slots", "1"])).is_err());
        assert!(parse_args_test(args(&["etcd", "--data-dir="])).is_err());
    }

    #[test]
    fn unsafe_no_fsync_is_parsed_strictly_and_overrides_env() {
        let volatile = |a: &[&str], env: Option<&str>| {
            let env = CliEnv {
                backend: None,
                allow_volatile: env.map(ToOwned::to_owned),
                ..CliEnv::default()
            };
            parse_args(args(a), &env).map(|o| o.allow_volatile)
        };
        // Bare flag and explicit truthy values.
        assert_eq!(volatile(&["etcd", "--unsafe-no-fsync"], None), Ok(true));
        assert_eq!(
            volatile(&["etcd", "--unsafe-no-fsync=true"], None),
            Ok(true)
        );
        assert_eq!(volatile(&["etcd", "--unsafe-no-fsync=1"], None), Ok(true));
        assert_eq!(volatile(&["etcd", "-unsafe-no-fsync", "1"], None), Ok(true));
        // Explicit falsy values.
        assert_eq!(volatile(&["etcd", "--unsafe-no-fsync=0"], None), Ok(false));
        assert_eq!(
            volatile(&["etcd", "--unsafe-no-fsync", "0"], None),
            Ok(false)
        );
        // The flag overrides RK_ETCD_SHIM_ALLOW_VOLATILE in both directions.
        assert_eq!(volatile(&["etcd"], Some("1")), Ok(true));
        assert_eq!(
            volatile(&["etcd", "--unsafe-no-fsync=false"], Some("1")),
            Ok(false)
        );
        assert_eq!(
            volatile(&["etcd", "--unsafe-no-fsync=0"], Some("1")),
            Ok(false)
        );
        assert_eq!(
            volatile(&["etcd", "--unsafe-no-fsync"], Some("0")),
            Ok(true)
        );
        assert_eq!(
            volatile(&["etcd", "--unsafe-no-fsync=true"], Some("false")),
            Ok(true)
        );
        // Anything else is a CLI error, never silently `true`.
        for bad in ["maybe", "yes", "", "TRUE", "2"] {
            let flag = format!("--unsafe-no-fsync={bad}");
            let err = volatile(&["etcd", &flag], Some("1")).unwrap_err();
            assert!(err.contains("--unsafe-no-fsync"), "{err}");
        }
        // A following non-boolean argument is not consumed as the value.
        let parsed = parse_args_test(args(&["etcd", "--unsafe-no-fsync", "--name", "n1"])).unwrap();
        assert!(parsed.allow_volatile);
        assert_eq!(parsed.name, "n1");
    }

    #[test]
    fn flags_do_not_swallow_following_flags() {
        let parsed = parse_args_test(args(&[
            "rk-etcd-shim",
            "--enable-v2",
            "--listen-client-urls",
            "http://127.0.0.1:2479",
            "--unknown-flag",
            "--max-request-bytes",
            "2097152",
            "--experimental-initial-corrupt-check",
            "--name",
            "node-a",
        ]))
        .unwrap();
        assert_eq!(parsed.listen_client_urls, vec!["http://127.0.0.1:2479"]);
        assert_eq!(parsed.max_request_bytes, 2_097_152);
        assert_eq!(parsed.name, "node-a");
    }

    #[test]
    fn min_lease_ttl_rejects_out_of_range() {
        assert!(parse_args_test(args(&["rk-etcd-shim", "--min-lease-ttl", "0"])).is_err());
        assert!(parse_args_test(args(&["rk-etcd-shim", "--min-lease-ttl", "-5"])).is_err());
        assert!(parse_args_test(args(&["rk-etcd-shim", "--min-lease-ttl", "9000000001"])).is_err());
        let ok = parse_args_test(args(&["rk-etcd-shim", "--min-lease-ttl", "9000000000"])).unwrap();
        assert_eq!(ok.min_lease_ttl_secs, MAX_LEASE_TTL);
    }

    #[test]
    fn listen_urls_parse_tcp_and_unix() {
        assert_eq!(
            parse_listen_url("http://127.0.0.1:2379").unwrap(),
            ListenSpec::Tcp("127.0.0.1:2379".parse().unwrap())
        );
        assert_eq!(
            parse_listen_url("unix:///tmp/etcd-data/etcd.sock").unwrap(),
            ListenSpec::Unix(PathBuf::from("/tmp/etcd-data/etcd.sock"))
        );
        assert_eq!(
            parse_listen_url("unix:relative.sock").unwrap(),
            ListenSpec::Unix(PathBuf::from("relative.sock"))
        );
        assert!(parse_listen_url("unix://").is_err());
    }

    #[test]
    fn multiple_listen_urls_rejected() {
        assert!(
            parse_args_test(args(&[
                "rk-etcd-shim",
                "--listen-client-urls",
                "http://127.0.0.1:2379,http://127.0.0.1:2389",
            ]))
            .is_err()
        );
    }

    #[test]
    fn raft_ha_flags_and_dump_wal_parse() {
        let env = CliEnv {
            backend: Some("raft-ha".to_owned()),
            tls_dir: Some("/tmp/tls".to_owned()),
            cluster_client_urls: Some(
                "n0=http://127.0.0.1:20000,n1=http://127.0.0.1:20005".to_owned(),
            ),
            slow_disk_dir: Some("/tmp/slow".to_owned()),
            ..CliEnv::default()
        };
        let parsed = parse_args(
            args(&[
                "etcd",
                "--name=n0",
                "--listen-client-urls=http://127.0.0.1:20000",
                "--listen-peer-urls=https://127.0.0.1:20001",
                "--initial-cluster=n0=https://127.0.0.1:20003,n1=https://127.0.0.1:20008",
                "--initial-cluster-token=tok-1",
                "--snapshot-count=50",
                "--experimental-snapshot-catchup-entries=20",
                "--heartbeat-interval=29",
                "--election-timeout=271",
                "--experimental-watch-progress-notify-interval=100ms",
                "--peer-client-cert-auth",
                "--data-dir=/tmp/d0",
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(parsed.backend, BackendKind::RaftHa);
        assert_eq!(parsed.snapshot_count, Some(50));
        assert_eq!(parsed.snapshot_catchup_entries, Some(20));
        assert_eq!(parsed.heartbeat_interval_ms, 29);
        assert_eq!(parsed.election_timeout_ms, 271);
        assert_eq!(parsed.watch_progress_interval, Duration::from_millis(100));
        assert_eq!(parsed.tls_dir, Some(PathBuf::from("/tmp/tls")));
        assert_eq!(parsed.slow_disk_dir, Some(PathBuf::from("/tmp/slow")));
        assert_eq!(parsed.data_dir, Some(PathBuf::from("/tmp/d0")));

        let dump = parse_args_test(args(&[
            "rk-etcd-shim",
            "--dump-ha-wal",
            "/tmp/m0",
            "/tmp/m1",
            "/tmp/m2",
            "--unsafe-no-fsync",
        ]))
        .unwrap();
        assert_eq!(
            dump.dump_ha_wal_dirs,
            Some(vec![
                PathBuf::from("/tmp/m0"),
                PathBuf::from("/tmp/m1"),
                PathBuf::from("/tmp/m2"),
            ])
        );
        assert!(dump.allow_volatile);
    }

    fn ha_env() -> CliEnv {
        CliEnv {
            backend: Some("raft-ha".to_owned()),
            tls_dir: Some("/tmp/tls".to_owned()),
            ..CliEnv::default()
        }
    }

    /// P1-4 (R2): upstream e2e passes the etcd >= 3.6 flag names to a 3.7 binary; both
    /// the current and the `--experimental-` spellings must be honored (an unknown
    /// flag would otherwise be skipped silently with its value).
    #[test]
    fn snapshot_catchup_and_progress_interval_accept_both_spellings() {
        for (catchup, progress) in [
            (
                "--snapshot-catchup-entries",
                "--watch-progress-notify-interval",
            ),
            (
                "--experimental-snapshot-catchup-entries",
                "--experimental-watch-progress-notify-interval",
            ),
        ] {
            for inline in [true, false] {
                let mut a = vec!["etcd".to_owned()];
                if inline {
                    a.push(format!("{catchup}=20"));
                    a.push(format!("{progress}=150ms"));
                } else {
                    a.extend([catchup.to_owned(), "20".to_owned()]);
                    a.extend([progress.to_owned(), "150ms".to_owned()]);
                }
                a.push("--data-dir=/tmp/d0".to_owned());
                let parsed = parse_args(a, &ha_env()).unwrap();
                assert_eq!(parsed.snapshot_catchup_entries, Some(20), "{catchup}");
                assert_eq!(
                    parsed.watch_progress_interval,
                    Duration::from_millis(150),
                    "{progress}"
                );
                assert_eq!(parsed.data_dir, Some(PathBuf::from("/tmp/d0")));
            }
        }
    }

    /// P1-8 (R2): `raft-ha` refuses client TLS settings instead of silently serving
    /// plaintext, unauthenticated gRPC; peer TLS flags and other backends are unaffected.
    #[test]
    fn raft_ha_fails_closed_on_client_tls() {
        for bad in [
            vec!["--client-cert-auth"],
            vec!["--client-cert-auth=true"],
            vec!["--client-cert-auth", "true"],
            vec!["--auto-tls"],
            vec!["--cert-file=/tmp/server.crt"],
            vec!["--key-file", "/tmp/server.key"],
            vec!["--trusted-ca-file=/tmp/ca.crt"],
            vec!["--listen-client-urls=https://127.0.0.1:2379"],
            // P1-4 (R3): Go-style single-dash spellings and TLS advertise URLs.
            vec!["-client-cert-auth"],
            vec!["-client-cert-auth=true"],
            vec!["-auto-tls"],
            vec!["-cert-file=/tmp/server.crt"],
            vec!["-key-file", "/tmp/server.key"],
            vec!["-trusted-ca-file", "/tmp/ca.crt"],
            vec!["-listen-client-urls=https://127.0.0.1:2379"],
            vec!["--advertise-client-urls=https://127.0.0.1:2379"],
            vec!["-advertise-client-urls", "unixs:///tmp/etcd.sock"],
            vec!["--advertise-client-urls=http://a:2379,https://b:2379"],
        ] {
            let mut a = vec!["etcd"];
            a.extend(bad.iter().copied());
            let err = parse_args(args(&a), &ha_env()).unwrap_err();
            assert!(err.contains("refuses client TLS"), "{bad:?}: {err}");
        }
        // Explicitly disabled client auth and peer-only TLS are fine.
        let ok = parse_args(
            args(&[
                "etcd",
                "--client-cert-auth=false",
                "--peer-client-cert-auth",
                "--peer-cert-file=/tmp/p.crt",
                "--peer-key-file=/tmp/p.key",
                "--listen-client-urls=http://127.0.0.1:2379",
            ]),
            &ha_env(),
        )
        .unwrap();
        assert!(ok.client_tls.is_empty());
        let ok = parse_args(
            args(&[
                "etcd",
                "-client-cert-auth=false",
                "-advertise-client-urls=http://127.0.0.1:2379",
                "-listen-client-urls",
                "http://127.0.0.1:2379",
            ]),
            &ha_env(),
        )
        .unwrap();
        assert!(ok.client_tls.is_empty());
        assert_eq!(ok.advertise_client_urls, ["http://127.0.0.1:2379"]);
        // The other backends keep their historical plaintext-compat behavior.
        let mem = parse_args_test(args(&["etcd", "--cert-file=/tmp/server.crt"])).unwrap();
        assert_eq!(mem.backend, BackendKind::Memory);
        // `--dump-ha-wal` serves nothing.
        let dump = parse_args(
            args(&["etcd", "--dump-ha-wal", "/tmp/m0", "--cert-file=/tmp/c"]),
            &ha_env(),
        );
        assert!(dump.is_ok());
    }
}
