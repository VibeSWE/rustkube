//! `rustkube-server-single server --ha-voter`: one durable voter of a multi-voter
//! `rk-raft-store-ha` cluster (ADR-001), run as its own OS process.
//!
//! Each voter process owns:
//!
//! * a [`HaRaftStore`] over a Linux `rk-wal` ring (`<data-dir>/ha/wal`) and atomic
//!   checkpoints (`<data-dir>/ha/checkpoints`): elections, parallel leader WAL write,
//!   quorum-durable commit, ReadIndex reads and snapshot catch-up all come from the
//!   crate unchanged;
//! * a TCP + rustls TLS 1.3 **mutual-auth** peer transport ([`TlsTransport`]) whose
//!   certificates are minted once per cluster by `rustkube-server-single ha-pki`
//!   ([`write_ha_pki`]): `ca.der`, `node-<id>.cert.der`, `node-<id>.key.der`, each leaf
//!   bound to the SAN `node-<id>.<dns-suffix>`;
//! * a loopback-only, plain HTTP/1.1 client API ([`HaVoter::client_addr`]) used by the
//!   `tools/ha-chaos` gate and the integration suite:
//!
//! | request | answer |
//! | :--- | :--- |
//! | `GET /healthz` | `200 ok` while the replica is open and not poisoned |
//! | `GET /raft/status` | JSON `{id, role, term, leader, commit, applied, revision, voters, wal_stalls}` |
//! | `PUT /kv/<key>` (body = UTF-8 value) | `200 {"revision"}` only once the write is quorum-durable and applied; `400` on invalid UTF-8; `503 {"error","leader"}` on a follower; `504` when the outcome is unknown |
//! | `PUT /kv/<key>?if_mod_rev=<n>` | RV-guarded write (`0` = create iff absent, `n > 0` = update iff the key's `mod_rev == n`): `409 {"error","revision","mod_rev"}` when the precondition fails — the fencing primitive behind `coordination.k8s.io/v1` Lease acquire / renew / takeover |
//! | `PUT /kv/<key>?[if_mod_rev=<n>&]fence_key=<lease>&fence_mod_rev=<t>` | Lease-fenced write: ONE atomic `batch_txn` of a compare-only check (`<lease>` exists with `mod_rev == t`, the holder's fencing token) and the put (with its own optional `if_mod_rev`): `409 {"error","fenced","mod_rev"}` when either precondition fails, so a deposed holder's delayed write is rejected the moment its Lease was taken over, even before the new holder touched `<key>` |
//! | `GET /kv/<key>[?consistency=serializable]` | linearizable (ReadIndex) by default; `404` when absent |
//! | `GET /kv?prefix=<p>[&consistency=serializable]` | JSON `{revision, count, items}` of every key under `<p>` at one revision |
//!
//! The client API is unauthenticated, so [`HaVoterConfig::validate`] refuses any
//! non-loopback bind address. The `--single-node` server is untouched by this mode.
//!
//! `--fault-wal-stall-file <PATH>` is a fault-injection hook for chaos tests: while
//! `<PATH>` exists every durable WAL write of this voter blocks (bounded by
//! [`MAX_WAL_STALL`]), modelling a stalled NVMe without stopping the process.
//! F-170 (Astra rc5, accepted P3 by design): it stays in the release binary because
//! the `test-ha-chaos` gate must qualify on that binary, but it is hidden from
//! `--help` ([`crate::cli::HIDDEN_FLAGS`]), refused unless `<PATH>` lies inside the
//! node's data dir (outside its `ha/` store), and announced by a `WARN ha
//! fault_injection_enabled` line at every start.

use core::convert::Infallible;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener as StdTcpListener, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::rand::{SecureRandom as _, SystemRandom};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, LeafKeyUsage, SystemClock};
use rk_raft_store::ha::identity::{
    VOTER_ID_FILE, VoterIdentity, is_voter_identity_temp, read_voter_identity, write_voter_identity,
};
use rk_raft_store::ha::tls::{TlsIdentity, TlsTransport, TlsTransportConfig, peer_dns_name};
use rk_raft_store::ha::{
    HaConfig, HaRaftStore, HaStatus, HaStoreConfig, NodeConfig, NodeId, RaftObservation,
    RaftObserver, ReadConsistency, Role,
};
use rk_raft_store::{DirCheckpointOptions, DirCheckpointStore};
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, KvEntry, KvStore, Revision, StoreError, TxnOutcome,
    TxnRequest,
};
use rk_wal::{
    BlockStore, Geometry, LinuxDirectStore, LinuxStoreConfig, ProbeConfig, SyncChoice, SyncMode,
};
use serde_json::json;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::config::{DEFAULT_DATA_DIR, WalSync, WalTuning};
use crate::error::{ServerError, err_config, err_io, err_pki, err_server, err_storage};
use crate::pki::{acquire_init_lock, ensure_private_dir};

/// Default SAN suffix of the peer certificates (`node-<id>.<suffix>`).
pub const DEFAULT_RAFT_DNS_SUFFIX: &str = "raft.rustkube.local";
/// Default `--cluster-id` token (hashed into the 64-bit Raft cluster identity).
pub const DEFAULT_CLUSTER_TOKEN: &str = "rustkube-ha";
/// Default loopback client API address.
pub const DEFAULT_CLIENT_BIND_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 2379);
/// Upper bound of one `--fault-wal-stall-file` stall (a forgotten control file never
/// wedges a voter forever).
pub const MAX_WAL_STALL: Duration = Duration::from_secs(30);
/// Largest cluster the CLI accepts.
pub const MAX_VOTERS: usize = 7;
/// Default HA WAL ring: 8 segments (the HA log keeps a snapshot-gated suffix).
pub const DEFAULT_HA_WAL_SLOTS: u32 = 8;
/// Default `--raft-election-ticks`: at a 100 ms tick, wait at least 2 s.
/// Established three-voter PreVote followers campaign after 2.0–2.4 or 3.0–3.4 s.
pub const DEFAULT_HA_ELECTION_TICKS: u32 = 20;
/// Heartbeat interval of every HA voter, in ticks.
pub const HA_HEARTBEAT_TICKS: u32 = 2;
/// Largest `--raft-election-ticks` accepted.
pub const MAX_HA_ELECTION_TICKS: u32 = 600;

const MAX_KEY_BYTES: usize = 512;
const MAX_VALUE_BYTES: usize = 256 * 1024;
const LIST_PAGE: usize = 1000;
const MAX_LIST_ENTRIES: usize = 200_000;
const MAX_CLIENT_CONNECTIONS: usize = 256;
const STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const STALL_POLL: Duration = Duration::from_millis(5);

/// Checks `--raft-election-ticks`: above the heartbeat interval (a follower must hear
/// at least one heartbeat per election window) and at most [`MAX_HA_ELECTION_TICKS`].
///
/// # Errors
/// [`crate::ErrorKind::Config`] naming `--raft-election-ticks`.
pub fn validate_election_ticks(ticks: u32) -> Result<(), ServerError> {
    let min = HA_HEARTBEAT_TICKS + 1;
    if !(min..=MAX_HA_ELECTION_TICKS).contains(&ticks) {
        return Err(err_config(format!(
            "--raft-election-ticks {ticks} must be within {min}..={MAX_HA_ELECTION_TICKS} \
             (above the {HA_HEARTBEAT_TICKS}-tick heartbeat interval)"
        )));
    }
    Ok(())
}

/// Configuration of one `--ha-voter` process.
#[derive(Clone, PartialEq, Eq)]
pub struct HaVoterConfig {
    /// Data root; the replica lives in `<data-dir>/ha/{wal,checkpoints}`.
    pub data_dir: PathBuf,
    /// This voter (`--node-id`, 1-based, a key of [`Self::initial_cluster`]).
    pub node_id: NodeId,
    /// Cluster identity token (`--cluster-id`); peers of another token are refused.
    pub cluster_token: String,
    /// `--initial-cluster id=host:port,...`: every voter's peer address **as seen by this
    /// voter** (a chaos proxy may sit in between).
    pub initial_cluster: BTreeMap<NodeId, SocketAddr>,
    /// Peer listener (`--raft-bind-addr`; default: this voter's `--initial-cluster` entry).
    pub raft_bind_addr: Option<SocketAddr>,
    /// Loopback-only client API (`--client-bind-addr`).
    pub client_bind_addr: SocketAddr,
    /// DER mTLS material (`--raft-tls-dir`; default `<data-dir>/raft-tls`).
    pub tls_dir: Option<PathBuf>,
    /// SAN suffix of the peer certificates (`--raft-dns-suffix`).
    pub dns_suffix: String,
    /// WAL geometry and sync mode (`--wal-*`).
    pub wal: WalTuning,
    /// Raft tick (`--raft-tick-ms`): heartbeats every [`HA_HEARTBEAT_TICKS`], proposals
    /// time out after 100 ticks.
    pub tick: Duration,
    /// Base election timeout in ticks (`--raft-election-ticks`, randomized up to twice
    /// that; default [`DEFAULT_HA_ELECTION_TICKS`]).
    pub election_ticks: u32,
    /// Client write deadline (`--write-timeout-ms`); expiry answers `504` (unknown outcome).
    pub write_timeout: Duration,
    /// `--fault-wal-stall-file`: see the module docs.
    pub fault_wal_stall_file: Option<PathBuf>,
    /// A follower forwards writes to the Raft leader instead of answering `503`
    /// ([`rk_raft_store::ha::HaConfig::forward_writes`]). Off for `--ha-voter` (its
    /// client API documents the follower `503` the chaos gate relies on); on for
    /// every `server --ha-cluster` control-plane voter, so any voter serves the
    /// full Kubernetes API through a rolling restart.
    pub forward_writes: bool,
    /// MVCC history budget of this replica (`--history-*`, F-075); a control-plane
    /// voter inherits the server's, with the minimum age already capped at its
    /// compaction retention.
    pub history: crate::history::HistoryBudget,
    /// Memory-footprint tuning preset (`--memory-profile <default|low>`).
    pub memory_profile: crate::config::MemoryProfile,
}

impl std::fmt::Debug for HaVoterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaVoterConfig")
            .field("data_dir", &self.data_dir)
            .field("node_id", &self.node_id)
            .field("cluster_token", &"<redacted>")
            .field("initial_cluster", &self.initial_cluster)
            .field("raft_bind_addr", &self.raft_bind_addr)
            .field("client_bind_addr", &self.client_bind_addr)
            .field("tls_dir", &self.tls_dir)
            .field("dns_suffix", &self.dns_suffix)
            .field("wal", &self.wal)
            .field("tick", &self.tick)
            .field("election_ticks", &self.election_ticks)
            .field("write_timeout", &self.write_timeout)
            .field("fault_wal_stall_file", &self.fault_wal_stall_file)
            .field("forward_writes", &self.forward_writes)
            .field("history", &self.history)
            .field("memory_profile", &self.memory_profile)
            .finish()
    }
}

impl Default for HaVoterConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            node_id: 0,
            cluster_token: DEFAULT_CLUSTER_TOKEN.to_owned(),
            initial_cluster: BTreeMap::new(),
            raft_bind_addr: None,
            client_bind_addr: DEFAULT_CLIENT_BIND_ADDR,
            tls_dir: None,
            dns_suffix: DEFAULT_RAFT_DNS_SUFFIX.to_owned(),
            wal: WalTuning {
                slots: DEFAULT_HA_WAL_SLOTS,
                ..WalTuning::default()
            },
            tick: Duration::from_millis(100),
            election_ticks: DEFAULT_HA_ELECTION_TICKS,
            write_timeout: Duration::from_secs(5),
            fault_wal_stall_file: None,
            forward_writes: false,
            history: crate::history::HistoryBudget::default(),
            memory_profile: crate::config::MemoryProfile::Default,
        }
    }
}

impl HaVoterConfig {
    /// Checks the flag combination.
    ///
    /// # Errors
    /// [`crate::ErrorKind::Config`] naming the offending flag.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.initial_cluster.is_empty() || self.initial_cluster.len() > MAX_VOTERS {
            return Err(err_config(format!(
                "--initial-cluster needs 1..={MAX_VOTERS} voters"
            )));
        }
        if self.node_id == 0 || !self.initial_cluster.contains_key(&self.node_id) {
            return Err(err_config(format!(
                "--node-id {} is not a voter of --initial-cluster",
                self.node_id
            )));
        }
        if !self.client_bind_addr.ip().is_loopback() {
            return Err(err_config(
                "--client-bind-addr must be a loopback address: the HA voter client API is \
                 unauthenticated plain HTTP",
            ));
        }
        if self.cluster_token.trim().is_empty() {
            return Err(err_config("--cluster-id must not be empty"));
        }
        if !is_dns_suffix(&self.dns_suffix) {
            return Err(err_config(format!(
                "invalid --raft-dns-suffix {:?}",
                self.dns_suffix
            )));
        }
        if self.tick < Duration::from_millis(5) || self.tick > Duration::from_secs(1) {
            return Err(err_config("--raft-tick-ms must be within 5..=1000"));
        }
        validate_election_ticks(self.election_ticks)?;
        if self.write_timeout < Duration::from_millis(100)
            || self.write_timeout > Duration::from_secs(120)
        {
            return Err(err_config("--write-timeout-ms must be within 100..=120000"));
        }
        if self.wal.slots < 2 || self.wal.segment_bytes < (1 << 20) {
            return Err(err_config(
                "WAL ring needs >= 2 segments of >= 1 MiB (--wal-slots / --wal-segment-mib)",
            ));
        }
        if self.wal.segment_bytes > rk_wal::MAX_SEGMENT_LEN {
            return Err(err_config(format!(
                "--wal-segment-mib must be <= {} (rk-wal MAX_SEGMENT_LEN)",
                rk_wal::MAX_SEGMENT_LEN >> 20
            )));
        }
        self.history.validate()
    }

    /// The 64-bit Raft cluster identity derived from [`Self::cluster_token`].
    #[must_use]
    pub fn cluster_id(&self) -> u64 {
        fnv1a_64_nonzero(self.cluster_token.as_bytes())
    }

    /// Where the DER mTLS material is read from.
    #[must_use]
    pub fn tls_dir(&self) -> PathBuf {
        self.tls_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("raft-tls"))
    }

    /// The peer listener address.
    #[must_use]
    pub fn raft_listen_addr(&self) -> Option<SocketAddr> {
        self.raft_bind_addr
            .or_else(|| self.initial_cluster.get(&self.node_id).copied())
    }

    /// Voter IDs in ascending order.
    #[must_use]
    pub fn voters(&self) -> Vec<NodeId> {
        self.initial_cluster.keys().copied().collect()
    }

    fn ha_dir(&self) -> PathBuf {
        self.data_dir.join("ha")
    }
}

fn is_dns_suffix(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Deterministic non-zero 64-bit FNV-1a (the cluster identity of a token; the same
/// derivation `rk-etcd-shim --initial-cluster-token` uses).
#[must_use]
pub fn fnv1a_64_nonzero(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

/// Parses `--initial-cluster 1=127.0.0.1:2380,2=10.0.0.2:2380,...` (IDs `>= 1`, unique;
/// a `host:port` that is not an IP literal is resolved once, first address wins).
///
/// # Errors
/// [`crate::ErrorKind::Config`] on a malformed, duplicate or unresolvable entry.
pub fn parse_initial_cluster(spec: &str) -> Result<BTreeMap<NodeId, SocketAddr>, ServerError> {
    let mut out = BTreeMap::new();
    for raw in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let shown = crate::redact::redact_value(raw);
        let Some((id, addr)) = raw.split_once('=') else {
            return Err(err_config(format!(
                "--initial-cluster entry {shown:?} is not `<id>=<host:port>`"
            )));
        };
        let id: NodeId = id.trim().parse().ok().filter(|id| *id > 0).ok_or_else(|| {
            err_config(format!("--initial-cluster: invalid node id in {shown:?}"))
        })?;
        // F-108: never resolve (or echo) userinfo; a peer is a bare host:port.
        if addr.contains(['@', '/', '?']) {
            return Err(err_config(format!(
                "--initial-cluster entry {shown:?}: peer must be a bare host:port \
                 (no scheme, path, or user:password@)"
            )));
        }
        let addr = resolve_addr(addr.trim())?;
        if out.insert(id, addr).is_some() {
            return Err(err_config(format!(
                "--initial-cluster: duplicate node id {id}"
            )));
        }
    }
    if out.is_empty() {
        return Err(err_config("--initial-cluster must not be empty"));
    }
    Ok(out)
}

fn resolve_addr(raw: &str) -> Result<SocketAddr, ServerError> {
    if let Ok(a) = raw.parse::<SocketAddr>() {
        return Ok(a);
    }
    raw.to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .ok_or_else(|| err_config(format!("cannot resolve peer address {raw:?}")))
}

// ---------------------------------------------------------------------------------- PKI

fn path_exists_no_follow(path: &Path) -> Result<bool, ServerError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(err_io(format!("stat {}: {e}", path.display()))),
    }
}

fn hex_suffix_8() -> Result<String, ServerError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut raw = [0u8; 8];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_err| err_pki("failed to sample random temp filename"))?;
    let mut out = String::with_capacity(16);
    for b in raw {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    Ok(out)
}

/// Atomically writes `data` to `dir/file_name` with no-overwrite semantics:
/// creates an `O_CREAT | O_EXCL` temp file with `mode`, writes and `fsync`s it,
/// publishes it via `hard_link` (atomic `EEXIST` if `dest` already exists),
/// unlinks the temp file, and `fsync`s `dir`.
fn write_file_exclusive_atomic(
    dir: &Path,
    file_name: &str,
    data: &[u8],
    mode: u32,
) -> Result<(), ServerError> {
    let dest = dir.join(file_name);
    let tmp = dir.join(format!(".{file_name}.{}.tmp", hex_suffix_8()?));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(fs::remove_file(&tmp));
        return Err(err_io(format!("write temp file {}: {e}", tmp.display())));
    }

    // POSIX `link(2)` is atomic and never replaces an existing `dest`.
    let link_res = fs::hard_link(&tmp, &dest);
    drop(fs::remove_file(&tmp));
    match link_res {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(err_pki(format!(
                "{} already exists; refusing to overwrite existing PKI file",
                dest.display()
            )));
        }
        Err(e) => {
            return Err(err_io(format!("publish {}: {e}", dest.display())));
        }
    }

    #[cfg(unix)]
    {
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| err_io(format!("fsync directory {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// Mints a fresh Raft peer CA plus one `clientAuth + serverAuth` leaf per voter
/// (`ca.der` `0644`, `node-<id>.cert.der` `0644`, `node-<id>.key.der` `0600`) **and**
/// the shared Kubernetes cluster PKI (`ca.crt`/`ca.key`, `apiserver.crt`/`apiserver.key`,
/// `admin.crt`/`admin.key`, `sa.key`) into `out`. The Raft peer CA private key is never
/// written: adding a voter later means re-running this command for the whole cluster.
/// Serialized under `<out>/.init.lock` and published with no-overwrite semantics so an
/// existing CA or voter leaf is never silently replaced.
///
/// # Errors
/// [`crate::ErrorKind::Pki`] / [`crate::ErrorKind::Io`] on failure.
pub fn write_ha_pki(out: &Path, voters: &[NodeId], dns_suffix: &str) -> Result<(), ServerError> {
    write_ha_pki_with_sans(out, voters, dns_suffix, &[])
}

/// Same as [`write_ha_pki`], adding `extra_sans` (DNS names or IP addresses) to
/// the shared `apiserver.crt` serving certificate.
///
/// # Errors
/// [`crate::ErrorKind::Pki`] / [`crate::ErrorKind::Io`] on failure.
pub fn write_ha_pki_with_sans(
    out: &Path,
    voters: &[NodeId],
    dns_suffix: &str,
    extra_sans: &[String],
) -> Result<(), ServerError> {
    if voters.is_empty() || voters.len() > MAX_VOTERS || voters.contains(&0) {
        return Err(err_config(format!(
            "ha-pki needs 1..={MAX_VOTERS} non-zero voter ids"
        )));
    }
    let mut unique = voters.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != voters.len() {
        return Err(err_config("ha-pki voter ids must be unique"));
    }
    if !is_dns_suffix(dns_suffix) {
        return Err(err_config(format!("invalid --dns-suffix {dns_suffix:?}")));
    }
    let _lock = acquire_init_lock(out)?;
    let ca_path = out.join("ca.der");
    if path_exists_no_follow(&ca_path)? {
        return Err(err_pki(format!(
            "{} already exists; refusing to replace a cluster's peer CA",
            ca_path.display()
        )));
    }
    for &id in voters {
        for name in [format!("node-{id}.cert.der"), format!("node-{id}.key.der")] {
            let p = out.join(name);
            if path_exists_no_follow(&p)? {
                return Err(err_pki(format!(
                    "{} already exists; refusing to overwrite peer identity",
                    p.display()
                )));
            }
        }
    }
    crate::pki::write_shared_cluster_pki(out, extra_sans)?;
    let cfg = CaBootstrapConfig {
        common_name: "rustkube-raft-ca".to_owned(),
        ..CaBootstrapConfig::default()
    };
    let ca = ClusterCa::generate(&cfg, &SystemClock)
        .map_err(|e| err_pki(format!("generate raft CA: {e}")))?;
    let mut leaves = Vec::with_capacity(voters.len());
    for &id in voters {
        let mut spec = LeafCertSpec::server(
            format!("node-{id}"),
            vec![peer_dns_name(id, dns_suffix)],
            Vec::new(),
        );
        spec.usages = LeafKeyUsage::ClientAndServerAuth;
        let leaf = ca
            .sign_leaf(&spec, &SystemClock)
            .map_err(|e| err_pki(format!("sign raft peer cert for node {id}: {e}")))?;
        leaves.push((id, leaf));
    }
    for (id, leaf) in &leaves {
        write_file_exclusive_atomic(out, &format!("node-{id}.cert.der"), &leaf.cert_der, 0o644)?;
        write_file_exclusive_atomic(
            out,
            &format!("node-{id}.key.der"),
            &leaf.key_pkcs8_der,
            0o600,
        )?;
    }
    // The CA certificate last (no-replace): its presence marks a complete directory.
    write_file_exclusive_atomic(out, "ca.der", ca.cert_der(), 0o644)
}

/// Loads voter `id`'s DER identity from `dir` (the [`write_ha_pki`] layout). The key
/// file must not be group/other accessible.
///
/// # Errors
/// [`crate::ErrorKind::Pki`] on a missing / unreadable / over-permissive file.
pub fn load_ha_identity(dir: &Path, id: NodeId) -> Result<TlsIdentity, ServerError> {
    let read = |name: &str| {
        let p = dir.join(name);
        std::fs::read(&p).map_err(|e| err_pki(format!("read {}: {e}", p.display())))
    };
    let key_name = format!("node-{id}.key.der");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let p = dir.join(&key_name);
        let meta =
            std::fs::metadata(&p).map_err(|e| err_pki(format!("stat {}: {e}", p.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(err_pki(format!(
                "{} must not be accessible by group/other (chmod 600)",
                p.display()
            )));
        }
    }
    Ok(TlsIdentity {
        ca_der: read("ca.der")?,
        cert_chain_der: vec![read(&format!("node-{id}.cert.der"))?],
        key_pkcs8_der: read(&key_name)?,
    })
}

// ------------------------------------------------------------------- WAL stall injector

/// F-170: `--fault-wal-stall-file` is accepted only inside the node's data dir
/// (lexically, after making both paths absolute; no `.`/`..` components; never the
/// data dir itself or anything under its `ha/` store), and every start that uses it
/// logs a loud `WARN` naming the flag as a fault-injection control. Checked before
/// anything is read or written.
fn check_fault_wal_stall_file(cfg: &HaVoterConfig) -> Result<(), ServerError> {
    use std::path::Component;
    let Some(path) = cfg.fault_wal_stall_file.as_deref() else {
        return Ok(());
    };
    let absolute = |p: &Path| {
        std::path::absolute(p)
            .map_err(|e| err_config(format!("--fault-wal-stall-file {}: {e}", p.display())))
    };
    let (file, data) = (absolute(path)?, absolute(&cfg.data_dir)?);
    let dotted = |p: &Path| {
        p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    };
    let inside = !dotted(&file)
        && !dotted(&data)
        && file != data
        && file.starts_with(&data)
        && !file.starts_with(data.join("ha"));
    if !inside {
        return Err(err_config(format!(
            "--fault-wal-stall-file {} refused: this fault-injection control must name a \
             file inside the data dir {} (not its ha/ store, no `..`)",
            path.display(),
            cfg.data_dir.display()
        )));
    }
    crate::log::warn(
        "ha",
        "fault_injection_enabled",
        format!(
            "flag=--fault-wal-stall-file path={} node_id={}: FAULT-INJECTION CONTROL for chaos \
             testing; every durable WAL write of this voter blocks (up to {} s) while the file \
             exists; never set it on a production voter",
            file.display(),
            cfg.node_id,
            MAX_WAL_STALL.as_secs()
        ),
    );
    Ok(())
}

/// A [`BlockStore`] whose durable writes block while a control file exists
/// (`--fault-wal-stall-file`); a pass-through when no control file is configured.
#[derive(Debug)]
pub struct StallControlStore<S> {
    inner: S,
    control: Option<PathBuf>,
    stalls: Arc<AtomicU64>,
}

impl<S> StallControlStore<S> {
    /// Wraps `inner`; `stalls` counts the writes that were held back (incremented when
    /// a hold starts).
    pub fn new(inner: S, control: Option<PathBuf>, stalls: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            control,
            stalls,
        }
    }

    fn wait_while_stalled(&self) {
        let Some(path) = &self.control else {
            return;
        };
        if std::fs::symlink_metadata(path).is_err() {
            return;
        }
        // Counted when the hold starts, so a status read during the stall sees it.
        self.stalls.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        while std::fs::symlink_metadata(path).is_ok() && started.elapsed() < MAX_WAL_STALL {
            std::thread::sleep(STALL_POLL);
        }
    }
}

impl<S: BlockStore> BlockStore for StallControlStore<S> {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
        self.wait_while_stalled();
        self.inner.write_durable(slot, offset, data)
    }

    fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
        self.inner.prepare_for_writes()
    }
}

// -------------------------------------------------------------------------- the voter

struct Shared {
    store: Arc<HaRaftStore>,
    voters: Vec<NodeId>,
    write_timeout: Duration,
    wal_stalls: Arc<AtomicU64>,
}

/// One running voter: the replica plus its client API.
pub struct HaVoter {
    shared: Arc<Shared>,
    cluster_id: u64,
    raft_addr: SocketAddr,
    client_addr: SocketAddr,
    stop: watch::Sender<bool>,
    accept: JoinHandle<()>,
}

impl core::fmt::Debug for HaVoter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HaVoter")
            .field("id", &self.shared.store.id())
            .field("raft_addr", &self.raft_addr)
            .field("client_addr", &self.client_addr)
            .finish_non_exhaustive()
    }
}

/// Opens a durable [`HaRaftStore`] replica (reused by both `--ha-voter` and HA
/// control-plane mode).
pub(crate) fn open_ha_replica_store(
    cfg: &HaVoterConfig,
    stalls: &Arc<AtomicU64>,
) -> Result<(HaRaftStore, SocketAddr), ServerError> {
    open_replica(cfg, stalls).map(|o| (o.store, o.raft_addr))
}

struct Opened {
    store: HaRaftStore,
    raft_addr: SocketAddr,
}

/// Applies `--raft-election-ticks` (and the fixed heartbeat) to the replica's Raft timing.
fn apply_raft_timing(node: &mut NodeConfig, election_ticks: u32) {
    node.election_ticks = election_ticks;
    node.heartbeat_ticks = HA_HEARTBEAT_TICKS;
    // A ReadIndex barrier never times out before a full (randomized) election window.
    node.read_timeout_ticks = node
        .read_timeout_ticks
        .max(election_ticks.saturating_mul(2));
}

/// F-100: the store records which member of which cluster it is (an offline save
/// counts each member once); never open it as another one. Returns this voter's
/// identity and whether the store already records it.
///
/// F-120 legacy rule: a store that records no identity is adopted only when it holds
/// no replica state yet ([`replica_state_entry`]) or is a pending offline seed made for
/// this voter (`seeded_for_me`, checked by [`crate::restore_gate::check_ha_seed`]).
/// Since F-120 the identity is durable before any replica state is created, so state
/// without one comes from an older release (or a deleted file): the server never
/// guesses which member that store is and refuses it until the operator records it
/// offline (`rustkube ctl snapshot voter-id`).
fn check_voter_identity(
    cfg: &HaVoterConfig,
    ha_dir: &Path,
    seeded_for_me: bool,
) -> Result<(VoterIdentity, bool), ServerError> {
    let me = VoterIdentity {
        node_id: cfg.node_id,
        cluster_id: cfg.cluster_id(),
    };
    let recorded = read_voter_identity(ha_dir)
        .map_err(|e| err_storage(format!("read HA voter identity: {e}")))?;
    match recorded {
        None if seeded_for_me => Ok((me, false)),
        None => match replica_state_entry(ha_dir)? {
            None => Ok((me, false)),
            Some(entry) => Err(err_config(format!(
                "refusing to start HA voter {} of cluster {:016x} on {}: its store holds \
                 replica state ({entry}) but records no member identity ({VOTER_ID_FILE}, \
                 written before the first open since rc3), so it may be a copy of another \
                 voter; if it is this voter's own store, record that once while the voter is \
                 stopped with `rustkube ctl snapshot voter-id {} --voter-id {} --cluster-token <the \
                 --cluster-id value>`; nothing was written",
                me.node_id,
                me.cluster_id,
                cfg.data_dir.display(),
                cfg.data_dir.display(),
                me.node_id
            ))),
        },
        Some(id) if id == me => Ok((me, true)),
        Some(id) => Err(err_config(format!(
            "refusing to start HA voter {} of cluster {:016x} on {}: its store belongs to \
             voter {} of cluster {:016x} (a copied or reassigned data dir); nothing was written",
            me.node_id,
            me.cluster_id,
            cfg.data_dir.display(),
            id.node_id,
            id.cluster_id
        ))),
    }
}

/// F-163 (Astra rc5): publishes `me` unless already `recorded`, then re-reads it.
/// Callers hold `<data-dir>/.init.lock` from before the first identity read until the
/// WAL `flock` is held (every server entry point: the HA cluster server, the
/// standalone `--ha-voter`, reseal). The record is published without replacement
/// ([`write_voter_identity`]) and must name exactly `me` before the WAL opens or the
/// transport starts, so a racing writer (an offline `ctl snapshot voter-id`) can
/// never leave this process serving as a member the store does not record.
fn publish_voter_identity(
    ha_dir: &Path,
    me: &VoterIdentity,
    recorded: bool,
    data_dir: &Path,
) -> Result<(), ServerError> {
    if !recorded {
        match write_voter_identity(ha_dir, me) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err_storage(format!("write HA voter identity: {e}"))),
        }
    }
    match read_voter_identity(ha_dir)
        .map_err(|e| err_storage(format!("re-read HA voter identity: {e}")))?
    {
        Some(id) if id == *me => Ok(()),
        Some(id) => Err(err_config(format!(
            "refusing to start HA voter {} of cluster {:016x} on {}: another writer recorded \
             voter {} of cluster {:016x} for this store first; nothing else was written",
            me.node_id,
            me.cluster_id,
            data_dir.display(),
            id.node_id,
            id.cluster_id
        ))),
        None => Err(err_storage(format!(
            "HA voter identity for {} vanished after it was published",
            data_dir.display()
        ))),
    }
}

/// F-120: the first entry of the replica store `ha_dir` that is replica state:
/// anything but the identity file, its temp files and empty `wal/` / `checkpoints/`
/// directories. `None` for a missing or stateless store.
fn replica_state_entry(ha_dir: &Path) -> Result<Option<String>, ServerError> {
    let inspect =
        |e: std::io::Error| err_storage(format!("inspect HA store {}: {e}", ha_dir.display()));
    let entries = match fs::read_dir(ha_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(inspect(e)),
    };
    for entry in entries {
        let entry = entry.map_err(inspect)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == VOTER_ID_FILE || is_voter_identity_temp(&name) {
            continue;
        }
        let is_dir = entry.file_type().map_err(inspect)?.is_dir();
        if is_dir && (name == "wal" || name == "checkpoints") {
            if fs::read_dir(entry.path())
                .map_err(inspect)?
                .next()
                .is_none()
            {
                continue;
            }
            return Ok(Some(format!("a non-empty {name}/")));
        }
        return Ok(Some(name));
    }
    Ok(None)
}

fn open_replica(cfg: &HaVoterConfig, stalls: &Arc<AtomicU64>) -> Result<Opened, ServerError> {
    check_fault_wal_stall_file(cfg)?;
    // F-043: never create an empty `ha/` replica over a restored data dir.
    crate::restore_gate::refuse_restored_for_ha(&cfg.data_dir)?;
    // F-060: a seeded dir opens only as the voter of the cluster it was seeded for, and
    // (F-098) only on the checkpoint it was sealed with, fenced against empty media.
    let seeded = crate::restore_gate::check_ha_seed(
        &cfg.data_dir,
        cfg.cluster_id(),
        &cfg.voters(),
        cfg.node_id,
    )?;
    let ha_dir = cfg.ha_dir();
    let (me, recorded) = check_voter_identity(cfg, &ha_dir, seeded.is_some_and(|g| g.pending))?;
    let configured_geo = Geometry {
        segment_len: cfg.wal.segment_bytes,
        slots: cfg.wal.slots,
    };
    let existing_sidecar = crate::store_repair::read_wal_geometry_sidecar(&ha_dir)?;
    if let Some(recorded) = existing_sidecar {
        if recorded != configured_geo {
            return Err(err_storage(format!(
                "HA WAL geometry sidecar {} records {} slots x {} bytes, which disagrees with configured {} slots x {} bytes",
                ha_dir
                    .join(crate::store_repair::WAL_GEOMETRY_SIDECAR)
                    .display(),
                recorded.slots,
                recorded.segment_len,
                configured_geo.slots,
                configured_geo.segment_len,
            )));
        }
    }
    let identity = load_ha_identity(&cfg.tls_dir(), cfg.node_id)?;
    let listen = cfg
        .raft_listen_addr()
        .ok_or_else(|| err_config("no --raft-bind-addr for this voter"))?;
    let listener = StdTcpListener::bind(listen)
        .map_err(|e| err_io(format!("bind raft peer listener {listen}: {e}")))?;
    let raft_addr = listener
        .local_addr()
        .map_err(|e| err_io(format!("raft listener address: {e}")))?;

    ensure_private_dir(&cfg.data_dir)?;
    ensure_private_dir(&ha_dir)?;
    // F-120: this voter's identity is durable before any replica state exists and
    // before the transport starts (the first start's votes are cast as `me`), after
    // the read-only preflight (seed, identity, geometry sidecar, TLS identity, listener).
    publish_voter_identity(&ha_dir, &me, recorded, &cfg.data_dir)?;
    ensure_private_dir(&ha_dir.join("wal"))?;
    ensure_private_dir(&ha_dir.join("checkpoints"))?;

    let mut wal_cfg = LinuxStoreConfig::new(ha_dir.join("wal"));
    wal_cfg.geometry = configured_geo;
    wal_cfg.sync = match cfg.wal.sync {
        WalSync::Probe => SyncChoice::Probe(ProbeConfig::default()),
        WalSync::Fdatasync => SyncChoice::Fixed(SyncMode::BufferedFdatasync),
    };
    wal_cfg.allow_volatile = cfg.wal.allow_volatile;
    let wal = LinuxDirectStore::open(wal_cfg)
        .map_err(|e| err_storage(format!("open HA WAL in {}: {e}", ha_dir.display())))?;
    let wal = StallControlStore::new(wal, cfg.fault_wal_stall_file.clone(), Arc::clone(stalls));
    let ckpts = DirCheckpointStore::open_with(
        ha_dir.join("checkpoints"),
        DirCheckpointOptions {
            allow_volatile: cfg.wal.allow_volatile,
        },
    )
    .map_err(|e| err_storage(format!("open HA checkpoints in {}: {e}", ha_dir.display())))?;

    let cluster_id = cfg.cluster_id();
    let mut ha = HaConfig::new(cluster_id, cfg.node_id, &cfg.voters());
    cfg.history.install("ha-replica", None);
    let low_mem = cfg.memory_profile.is_low();
    ha.mvcc = cfg.history.mvcc_for_profile(None, low_mem);
    if low_mem {
        ha.log_retain_entries = 1_024;
        ha.log_retain_bytes = 8 * 1024 * 1024;
        ha.checkpoint_every_entries = 4_096;
        ha.checkpoint_every_bytes = 16 * 1024 * 1024;
    }
    ha.node.seed = election_seed(cluster_id, cfg.node_id);
    apply_raft_timing(&mut ha.node, cfg.election_ticks);
    ha.forward_writes = cfg.forward_writes;
    ha.seed_fence = seeded.map(|g| g.fence);
    ha.secondary_index = Some(crate::store::default_secondary_index_config());
    let mut store_cfg = HaStoreConfig::new(ha);
    store_cfg.tick = cfg.tick;
    store_cfg.read_consistency = ReadConsistency::Linearizable;
    store_cfg.observer = Some(raft_log_observer());
    store_cfg.on_poison = Some(log_replica_stopped);

    let mut tcfg = TlsTransportConfig::new(cluster_id, cfg.node_id, identity);
    tcfg.dns_suffix.clone_from(&cfg.dns_suffix);
    tcfg.peers = cfg
        .initial_cluster
        .iter()
        .filter(|(id, _)| **id != cfg.node_id)
        .map(|(id, a)| (*id, *a))
        .collect();
    tcfg.connect_timeout = Duration::from_millis(500);
    tcfg.io_timeout = Duration::from_secs(1);
    tcfg.backoff_min = Duration::from_millis(20);
    tcfg.backoff_max = Duration::from_millis(250);
    // Frames of another cluster ID are rejected with a `foreign_peer_rejected` line.
    tcfg.observer = Some(raft_log_observer());

    let store = HaRaftStore::open(store_cfg, wal, ckpts, move |inbound| {
        TlsTransport::start(tcfg, listener, inbound)
    })
    .map_err(|e| err_storage(format!("open HA replica in {}: {e}", ha_dir.display())))?;
    if existing_sidecar.is_none() {
        let write_res = crate::store_repair::write_wal_geometry_sidecar(&ha_dir, configured_geo);
        if let Err(e) = write_res {
            store.shutdown();
            return Err(e);
        }
    }
    if seeded.is_some_and(|g| g.pending) {
        if let Err(e) = crate::restore_gate::consume_ha_seed(&cfg.data_dir) {
            store.shutdown();
            return Err(e);
        }
    }
    Ok(Opened { store, raft_addr })
}

/// Routes a replica's cold-path consensus observations (elections, leader changes,
/// failed read barriers, slow WAL batches, event-loop stalls) into the structured
/// operational log, visible at the default level, e.g.
/// `rustkube level=INFO component=raft event=leader_elected node_id=2 old_role=candidate
/// new_role=leader old_term=6 new_term=6 old_leader=0 new_leader=2 reason=quorum_won
/// elapsed_ms=300 idle_ms=1500 votes=2/2 last_index=41 commit=40`.
#[must_use]
pub fn raft_log_observer() -> RaftObserver {
    RaftObserver::new(emit_raft_observation)
}

fn emit_raft_observation(o: &RaftObservation) {
    if let RaftObservation::SlowPersist { fsync_ms, .. } = o {
        rk_metrics::global()
            .etcd()
            .observe_wal_slow_persist(*fsync_ms);
    }
    let level = if o.is_warning() {
        crate::log::LogLevel::Warn
    } else {
        crate::log::LogLevel::Info
    };
    crate::log::emit(level, "raft", o.event(), o.to_string());
}

/// [`HaStoreConfig::on_poison`]: a replica that stops after a fatal error (e.g. a log
/// entry its WAL cannot persist) says why instead of going silent (F-022); `/readyz` and
/// `/raft/status` report the same reason.
fn log_replica_stopped(why: &str) {
    crate::log::error(
        "raft-ha",
        "replica_stopped",
        format!("reason={}", crate::log::quote_value(why)),
    );
}

/// Per-process election jitter seed: voters (and restarts of one voter) never share a
/// timeout sequence.
fn election_seed(cluster_id: u64, id: NodeId) -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()) ^ d.as_secs());
    cluster_id
        ^ id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ u64::from(std::process::id()).wrapping_mul(0x517c_c1b7_2722_0a95)
        ^ nanos.rotate_left(17)
}

impl HaVoter {
    /// Opens the replica (WAL replay, checkpoint load, peer transport) and starts the
    /// client API. Returns as soon as both listen; a leader is elected asynchronously.
    ///
    /// # Errors
    /// [`ServerError`] on invalid config, PKI, storage or bind failure.
    pub async fn start(cfg: HaVoterConfig) -> Result<Self, ServerError> {
        cfg.validate()?;
        let client = tokio::net::TcpListener::bind(cfg.client_bind_addr)
            .await
            .map_err(|e| err_io(format!("bind client API {}: {e}", cfg.client_bind_addr)))?;
        let client_addr = client
            .local_addr()
            .map_err(|e| err_io(format!("client API address: {e}")))?;
        let wal_stalls = Arc::new(AtomicU64::new(0));
        let open_cfg = cfg.clone();
        let stalls = Arc::clone(&wal_stalls);
        // F-163: the same `<data-dir>/.init.lock` the HA cluster entry holds, from
        // before the first identity read until the replica (and its WAL `flock`) is
        // open, so concurrent starts on one data dir are serialized.
        let opened = tokio::task::spawn_blocking(move || {
            let _init_lock = acquire_init_lock(&open_cfg.data_dir)?;
            open_replica(&open_cfg, &stalls)
        })
        .await
        .map_err(|e| err_server(format!("HA replica open task failed: {e}")))??;
        let shared = Arc::new(Shared {
            store: Arc::new(opened.store),
            voters: cfg.voters(),
            write_timeout: cfg.write_timeout,
            wal_stalls,
        });
        let (stop, stop_rx) = watch::channel(false);
        let accept = tokio::spawn(accept_loop(client, Arc::clone(&shared), stop_rx));
        Ok(Self {
            shared,
            cluster_id: cfg.cluster_id(),
            raft_addr: opened.raft_addr,
            client_addr,
            stop,
            accept,
        })
    }

    /// The bound client API address.
    #[must_use]
    pub fn client_addr(&self) -> SocketAddr {
        self.client_addr
    }

    /// The bound peer (Raft mTLS) address.
    #[must_use]
    pub fn raft_addr(&self) -> SocketAddr {
        self.raft_addr
    }

    /// The 64-bit Raft cluster identity.
    #[must_use]
    pub fn cluster_id(&self) -> u64 {
        self.cluster_id
    }

    /// The replica (e.g. for in-process tests).
    #[must_use]
    pub fn store(&self) -> &Arc<HaRaftStore> {
        &self.shared.store
    }

    /// Stops the client API, then the replica (pending writes answer `504`), joining
    /// every thread.
    pub async fn shutdown(self) {
        let _previous = self.stop.send_replace(true);
        drop(self.accept.await);
        let store = Arc::clone(&self.shared.store);
        drop(tokio::task::spawn_blocking(move || store.shutdown()).await);
    }
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CLIENT_CONNECTIONS));
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = stop.changed() => break,
            r = listener.accept() => r,
        };
        let Ok((stream, _peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        drop(stream.set_nodelay(true));
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let shared = Arc::clone(&shared);
        while conns.try_join_next().is_some() {}
        conns.spawn(async move {
            let _permit = permit;
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let shared = Arc::clone(&shared);
                async move { Ok::<_, Infallible>(Box::pin(handle(shared, req)).await) }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10));
            drop(builder.serve_connection(TokioIo::new(stream), svc).await);
        });
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

fn reply(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
}

fn store_err(shared: &Shared, e: &StoreError) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    reply(
        status,
        &json!({"error": e.to_string(), "leader": shared.store.leader_hint()}),
    )
}

fn query_param<'a>(query: Option<&'a str>, name: &str) -> Option<&'a str> {
    query?
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn consistency(query: Option<&str>) -> Result<ReadConsistency, &'static str> {
    match query_param(query, "consistency") {
        None | Some("linearizable") => Ok(ReadConsistency::Linearizable),
        Some("serializable") => Ok(ReadConsistency::Serializable),
        Some(_) => Err("consistency must be `linearizable` or `serializable`"),
    }
}

/// Keys are `[A-Za-z0-9/_.:-]{1,512}` (no percent-decoding, no traversal surprises).
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_BYTES
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b':' | b'-'))
}

fn bad_request(msg: &str) -> Response<Full<Bytes>> {
    reply(StatusCode::BAD_REQUEST, &json!({ "error": msg }))
}

async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let method = req.method().clone();
    if let Some(key) = path.strip_prefix("/kv/") {
        if !valid_key(key) {
            return bad_request("invalid key");
        }
        let key = key.to_owned();
        return match method {
            Method::PUT => match (
                put_precondition(query.as_deref()),
                put_fence(query.as_deref(), &key),
            ) {
                (Ok(expect), Ok(fence)) => {
                    Box::pin(put(&shared, &key, expect, fence.as_ref(), req)).await
                }
                (Err(m), _) | (_, Err(m)) => bad_request(m),
            },
            Method::GET => match consistency(query.as_deref()) {
                Ok(c) => get(&shared, &key, c).await,
                Err(m) => bad_request(m),
            },
            _ => reply(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({"error": "use GET or PUT"}),
            ),
        };
    }
    match (method, path.as_str()) {
        (Method::GET, "/healthz") => {
            if shared.store.is_closed() {
                reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "replica closed"}),
                )
            } else {
                reply(StatusCode::OK, &json!({"ok": true}))
            }
        }
        (Method::GET, "/raft/status") => status(&shared).await,
        (Method::POST, "/raft/members/add-learner") => {
            Box::pin(conf_change(
                &shared,
                ConfChangeKind::AddLearner,
                query.as_deref(),
                req,
            ))
            .await
        }
        (Method::POST, "/raft/members/promote") => {
            Box::pin(conf_change(
                &shared,
                ConfChangeKind::Promote,
                query.as_deref(),
                req,
            ))
            .await
        }
        (Method::POST, "/raft/members/remove") => {
            Box::pin(conf_change(
                &shared,
                ConfChangeKind::Remove,
                query.as_deref(),
                req,
            ))
            .await
        }
        (Method::POST, "/raft/transfer-leadership") => {
            Box::pin(transfer_leadership(&shared, query.as_deref(), req)).await
        }
        (Method::GET, "/kv") => {
            let prefix = query_param(query.as_deref(), "prefix").unwrap_or("");
            if !prefix.is_empty() && !valid_key(prefix) {
                return bad_request("invalid prefix");
            }
            match consistency(query.as_deref()) {
                Ok(c) => list(&shared, prefix, c).await,
                Err(m) => bad_request(m),
            }
        }
        _ => reply(StatusCode::NOT_FOUND, &json!({"error": "not found"})),
    }
}

/// `?if_mod_rev=<n>` on `PUT /kv/<key>`: absent = unconditional, `0` = create iff the
/// key is absent, `n > 0` = update iff the key exists with `mod_rev == n` (the Kubernetes
/// `resourceVersion` precondition Lease leader election fences on).
fn put_precondition(query: Option<&str>) -> Result<ExpectRev, &'static str> {
    const BAD: &str = "if_mod_rev must be a decimal revision";
    let Some(raw) = query_param(query, "if_mod_rev") else {
        return Ok(ExpectRev::Any);
    };
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    match raw.parse::<u64>() {
        Ok(0) => Ok(ExpectRev::Absent),
        Ok(n) if n <= Revision::MAX.get() => Ok(ExpectRev::Exact(Revision(n))),
        _ => Err(BAD),
    }
}

/// A Lease fencing precondition of a `PUT /kv/<key>`: the write commits only while
/// `key` exists with exactly `mod_rev` (the writer's Lease token).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PutFence {
    key: String,
    mod_rev: Revision,
}

/// `?fence_key=<lease>&fence_mod_rev=<t>` on `PUT /kv/<key>`: both or neither; `<t>` is a
/// positive decimal revision and `<lease>` a valid key other than `<key>`.
fn put_fence(query: Option<&str>, key: &str) -> Result<Option<PutFence>, &'static str> {
    const BAD: &str =
        "fence_key and fence_mod_rev (a positive decimal revision) must be given together";
    let (fence_key, raw) = match (
        query_param(query, "fence_key"),
        query_param(query, "fence_mod_rev"),
    ) {
        (None, None) => return Ok(None),
        (Some(k), Some(raw)) => (k, raw),
        _ => return Err(BAD),
    };
    if !valid_key(fence_key) {
        return Err("invalid fence_key");
    }
    if fence_key == key {
        return Err("fence_key must differ from the written key");
    }
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    match raw.parse::<u64>() {
        Ok(n) if n > 0 && n <= Revision::MAX.get() => Ok(Some(PutFence {
            key: fence_key.to_owned(),
            mod_rev: Revision(n),
        })),
        _ => Err(BAD),
    }
}

/// The atomic Lease-fenced write: a compare-only check of the fence key's `mod_rev`
/// and the put, evaluated against ONE pre-batch snapshot of the leader's tentative
/// state (the fence check is first, so a `409`'s `mod_rev` is the fence key's live
/// `mod_rev` whenever the token is stale).
fn fenced_put_request(
    key: &str,
    expect: ExpectRev,
    fence: &PutFence,
    body: Bytes,
) -> BatchTxnRequest {
    BatchTxnRequest::new(vec![
        BatchOp::check(
            Bytes::copy_from_slice(fence.key.as_bytes()),
            ExpectRev::Exact(fence.mod_rev),
        ),
        BatchOp::put(Bytes::copy_from_slice(key.as_bytes()), body).with_expect(expect),
    ])
}

async fn fenced_put(shared: &Shared, req: BatchTxnRequest) -> Response<Full<Bytes>> {
    let fut = shared.store.batch_txn(req);
    match tokio::time::timeout(shared.write_timeout, fut).await {
        Err(_elapsed) => reply(
            StatusCode::GATEWAY_TIMEOUT,
            &json!({"error": "write deadline exceeded (outcome unknown)",
                   "leader": shared.store.leader_hint()}),
        ),
        Ok(Ok(r)) if r.mutated => reply(
            StatusCode::OK,
            &json!({"revision": r.rev.get(), "node": shared.store.id()}),
        ),
        Ok(Ok(r)) => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": "fenced write committed no mutation", "revision": r.rev.get()}),
        ),
        Ok(Err(StoreError::Conflict { current })) => reply(
            StatusCode::CONFLICT,
            &json!({"error": "conflict", "fenced": true,
                   "mod_rev": current.map(Revision::get)}),
        ),
        Ok(Err(e)) => store_err(shared, &e),
    }
}

fn validate_utf8_value(body: &[u8]) -> Result<&str, &'static str> {
    core::str::from_utf8(body).map_err(|_err| "value must be valid UTF-8")
}

async fn put(
    shared: &Shared,
    key: &str,
    expect: ExpectRev,
    fence: Option<&PutFence>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let body = match Limited::new(req.into_body(), MAX_VALUE_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return reply(
                StatusCode::PAYLOAD_TOO_LARGE,
                &json!({"error": "value too large or body unreadable"}),
            );
        }
    };
    if let Err(msg) = validate_utf8_value(&body) {
        return bad_request(msg);
    }
    if let Some(fence) = fence {
        return Box::pin(fenced_put(
            shared,
            fenced_put_request(key, expect, fence, body),
        ))
        .await;
    }
    let mut txn = TxnRequest::put(Bytes::copy_from_slice(key.as_bytes()), body);
    txn.expect = expect;
    let fut = shared.store.txn(txn);
    match tokio::time::timeout(shared.write_timeout, fut).await {
        Err(_elapsed) => reply(
            StatusCode::GATEWAY_TIMEOUT,
            &json!({"error": "write deadline exceeded (outcome unknown)",
                   "leader": shared.store.leader_hint()}),
        ),
        Ok(Ok(TxnOutcome::Committed { rev, .. })) => reply(
            StatusCode::OK,
            &json!({"revision": rev.get(), "node": shared.store.id()}),
        ),
        Ok(Ok(TxnOutcome::Conflict { rev, current })) => reply(
            StatusCode::CONFLICT,
            &json!({"error": "conflict", "revision": rev.get(),
                   "mod_rev": current.as_ref().map(|e| e.mod_rev.get())}),
        ),
        Ok(Err(e)) => store_err(shared, &e),
    }
}

fn entry_json(e: &KvEntry) -> Result<serde_json::Value, &'static str> {
    let key = core::str::from_utf8(&e.key).map_err(|_err| "stored key is not valid UTF-8")?;
    let value = core::str::from_utf8(&e.value).map_err(|_err| "stored value is not valid UTF-8")?;
    Ok(json!({
        "key": key,
        "value": value,
        "mod_rev": e.mod_rev.get(),
        "version": e.version,
    }))
}

fn append_list_entries(
    items: &mut serde_json::Map<String, serde_json::Value>,
    entries: &[KvEntry],
) -> Result<(), &'static str> {
    for e in entries {
        let key = core::str::from_utf8(&e.key).map_err(|_err| "stored key is not valid UTF-8")?;
        let value =
            core::str::from_utf8(&e.value).map_err(|_err| "stored value is not valid UTF-8")?;
        items.insert(key.to_owned(), json!(value));
    }
    Ok(())
}

async fn get(shared: &Shared, key: &str, c: ReadConsistency) -> Response<Full<Bytes>> {
    match shared.store.get_with(key.as_bytes(), None, c).await {
        Ok((Some(e), rev)) => match entry_json(&e) {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("revision".to_owned(), json!(rev.get()));
                }
                reply(StatusCode::OK, &v)
            }
            Err(msg) => reply(StatusCode::INTERNAL_SERVER_ERROR, &json!({"error": msg})),
        },
        Ok((None, rev)) => reply(
            StatusCode::NOT_FOUND,
            &json!({"error": "not found", "revision": rev.get()}),
        ),
        Err(e) => store_err(shared, &e),
    }
}

async fn list(shared: &Shared, prefix: &str, c: ReadConsistency) -> Response<Full<Bytes>> {
    let mut items = serde_json::Map::new();
    let mut at = None;
    let mut after: Option<Bytes> = None;
    let mut consistency = c;
    loop {
        let page = shared.store.list_page_with(
            prefix.as_bytes(),
            after.as_deref(),
            LIST_PAGE,
            at,
            consistency,
        );
        let page = match page.await {
            Ok(p) => p,
            Err(e) => return store_err(shared, &e),
        };
        if let Err(msg) = append_list_entries(&mut items, &page.entries) {
            return reply(StatusCode::INTERNAL_SERVER_ERROR, &json!({"error": msg}));
        }
        if items.len() > MAX_LIST_ENTRIES {
            return reply(
                StatusCode::INSUFFICIENT_STORAGE,
                &json!({"error": "list exceeds the entry bound"}),
            );
        }
        let rev = page.rev;
        match page.continue_after {
            Some(k) => {
                // Later pages are pinned to the first page's revision (the first page
                // already paid the ReadIndex round).
                at = Some(rev);
                after = Some(k);
                consistency = ReadConsistency::Serializable;
            }
            None => {
                return reply(
                    StatusCode::OK,
                    &json!({"revision": rev.get(), "count": items.len(), "items": items}),
                );
            }
        }
    }
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Follower => "follower",
        Role::PreCandidate => "pre-candidate",
        Role::Candidate => "candidate",
        Role::Leader => "leader",
    }
}

async fn status(shared: &Arc<Shared>) -> Response<Full<Bytes>> {
    let store = Arc::clone(&shared.store);
    let sampled = tokio::time::timeout(
        STATUS_TIMEOUT,
        tokio::task::spawn_blocking(move || store.status()),
    )
    .await;
    let st: Option<HaStatus> = match sampled {
        Ok(Ok(Ok(st))) => Some(st),
        _ => None,
    };
    let (commit, applied) = shared.store.raft_indices();
    let mut v = json!({
        "id": shared.store.id(),
        "role": st.as_ref().map_or("unknown", |s| role_name(s.role)),
        "term": st.as_ref().map_or_else(|| shared.store.term_hint(), |s| s.term),
        "leader": st.as_ref().map_or_else(|| shared.store.leader_hint(), |s| s.leader),
        "commit": st.as_ref().map_or(commit, |s| s.commit),
        "applied": st.as_ref().map_or(applied, |s| s.applied),
        "revision": shared.store.current_revision().get(),
        "voters": shared.voters,
        "poisoned": st.as_ref().is_some_and(|s| s.poisoned) || shared.store.is_closed(),
        "wal_stalls": shared.wal_stalls.load(Ordering::Relaxed),
    });
    if let (Some(s), Some(obj)) = (&st, v.as_object_mut()) {
        obj.insert("membership_voters".to_owned(), json!(s.membership.voters()));
        obj.insert(
            "membership_learners".to_owned(),
            json!(s.membership.learners()),
        );
    }
    reply(StatusCode::OK, &v)
}

#[derive(Clone, Copy)]
enum ConfChangeKind {
    AddLearner,
    Promote,
    Remove,
}

async fn read_small_json_body(
    req: Request<Incoming>,
) -> Result<serde_json::Value, Response<Full<Bytes>>> {
    let bytes = Limited::new(req.into_body(), 4096)
        .collect()
        .await
        .map_err(|_err| bad_request("body too large or unreadable"))?
        .to_bytes();
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&bytes).map_err(|_err| bad_request("invalid JSON body"))
}

fn parse_member_id(query: Option<&str>, body: &serde_json::Value) -> Result<NodeId, &'static str> {
    if let Some(id) = body.get("id").and_then(serde_json::Value::as_u64) {
        if id > 0 {
            return Ok(id);
        }
        return Err("member id must be > 0");
    }
    if let Some(raw) = query_param(query, "id") {
        let id = raw
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or("member id must be a positive integer")?;
        return Ok(id);
    }
    Err("missing positive `id` in JSON body or query")
}

async fn conf_change(
    shared: &Shared,
    kind: ConfChangeKind,
    query: Option<&str>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let body = match read_small_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let id = match parse_member_id(query, &body) {
        Ok(id) => id,
        Err(msg) => return bad_request(msg),
    };
    let force = body
        .get("force")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or_else(|| query_param(query, "force") == Some("true"));

    let res = match kind {
        ConfChangeKind::AddLearner => {
            tokio::time::timeout(shared.write_timeout, shared.store.add_learner(id)).await
        }
        ConfChangeKind::Promote => {
            tokio::time::timeout(shared.write_timeout, shared.store.promote_to_voter(id)).await
        }
        ConfChangeKind::Remove => {
            tokio::time::timeout(shared.write_timeout, shared.store.remove_member(id, force)).await
        }
    };
    match res {
        Err(_elapsed) => reply(
            StatusCode::GATEWAY_TIMEOUT,
            &json!({
                "error": "conf change deadline exceeded",
                "leader": shared.store.leader_hint(),
            }),
        ),
        Ok(Ok(membership)) => reply(
            StatusCode::OK,
            &json!({
                "voters": membership.voters(),
                "learners": membership.learners(),
            }),
        ),
        Ok(Err(e)) => store_err(shared, &e),
    }
}

async fn transfer_leadership(
    shared: &Shared,
    query: Option<&str>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let body = match read_small_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let target = body
        .get("to")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| query_param(query, "to").and_then(|s| s.parse::<u64>().ok()));
    let res = match target {
        Some(to) if to > 0 => {
            tokio::time::timeout(shared.write_timeout, shared.store.transfer_leadership(to)).await
        }
        Some(_) => return bad_request("target `to` must be > 0"),
        None => tokio::time::timeout(shared.write_timeout, shared.store.step_down()).await,
    };
    match res {
        Err(_elapsed) => reply(
            StatusCode::GATEWAY_TIMEOUT,
            &json!({
                "error": "leadership transfer deadline exceeded",
                "leader": shared.store.leader_hint(),
            }),
        ),
        Ok(Ok(new_leader)) => reply(StatusCode::OK, &json!({ "leader": new_leader })),
        Ok(Err(e)) => store_err(shared, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raft_observations_reach_the_structured_log_at_default_level() {
        use rk_raft_store::ha::{RoleTransition, TransitionLog, TransitionReason};

        let mark = crate::log::cursor();
        let obs = raft_log_observer();
        obs.emit(&RaftObservation::Transition(TransitionLog {
            transition: RoleTransition {
                node_id: 2,
                old_role: Role::Candidate,
                new_role: Role::Leader,
                old_term: 6,
                new_term: 6,
                old_leader: 0,
                new_leader: 2,
                reason: TransitionReason::QuorumWon,
                elapsed_ticks: 3,
                idle_ticks: 15,
                votes: 2,
                quorum: 2,
                last_index: 41,
                commit: 40,
            },
            tick_ms: 100,
        }));
        obs.emit(&RaftObservation::SlowPersist {
            node_id: 3,
            fsync_ms: 450,
            jobs: 2,
            hard_state: true,
        });
        let lines: Vec<String> = crate::log::entries_since(mark)
            .iter()
            .filter(|e| e.component == "raft")
            .map(crate::log::LogEntry::format_line)
            .collect();
        let elected = concat!(
            "rustkube level=INFO component=raft event=leader_elected node_id=2 ",
            "old_role=candidate new_role=leader old_term=6 new_term=6 old_leader=0 ",
            "new_leader=2 reason=quorum_won elapsed_ms=300 idle_ms=1500 votes=2/2 ",
            "last_index=41 commit=40"
        );
        let slow = concat!(
            "rustkube level=WARN component=raft event=wal_slow_persist node_id=3 ",
            "fsync_ms=450 jobs=2 hard_state=true"
        );
        assert!(lines.iter().any(|l| l == elected), "{lines:?}");
        assert!(lines.iter().any(|l| l == slow), "{lines:?}");
    }

    fn three() -> BTreeMap<NodeId, SocketAddr> {
        parse_initial_cluster("1=127.0.0.1:7001, 2=127.0.0.1:7002,3=127.0.0.1:7003").unwrap()
    }

    #[test]
    fn initial_cluster_parsing() {
        let m = three();
        assert_eq!(m.len(), 3);
        assert_eq!(m[&2], "127.0.0.1:7002".parse().unwrap());
        for bad in [
            "",
            "1",
            "0=127.0.0.1:1",
            "x=127.0.0.1:1",
            "1=127.0.0.1:1,1=127.0.0.1:2",
            "1=not an address",
        ] {
            assert!(parse_initial_cluster(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn validate_refuses_bad_combinations() {
        let mut cfg = HaVoterConfig {
            node_id: 2,
            initial_cluster: three(),
            ..HaVoterConfig::default()
        };
        cfg.validate().unwrap();
        assert_eq!(
            cfg.raft_listen_addr(),
            Some("127.0.0.1:7002".parse().unwrap())
        );
        assert_eq!(cfg.voters(), vec![1, 2, 3]);
        assert_eq!(cfg.tls_dir(), cfg.data_dir.join("raft-tls"));

        let mut bad = cfg.clone();
        bad.node_id = 4;
        assert!(bad.validate().is_err(), "non-member node id");
        let mut bad = cfg.clone();
        bad.client_bind_addr = "0.0.0.0:2379".parse().unwrap();
        assert!(bad.validate().is_err(), "non-loopback client API");
        let mut bad = cfg.clone();
        bad.dns_suffix = "Bad_Suffix".to_owned();
        assert!(bad.validate().is_err(), "invalid dns suffix");
        let mut bad = cfg.clone();
        bad.tick = Duration::from_secs(5);
        assert!(bad.validate().is_err(), "tick too long");
        cfg.cluster_token = "  ".to_owned();
        assert!(cfg.validate().is_err(), "empty token");
    }

    #[test]
    fn election_ticks_default_bounds_and_replica_timing() {
        let cfg = HaVoterConfig {
            node_id: 2,
            initial_cluster: three(),
            ..HaVoterConfig::default()
        };
        assert_eq!(DEFAULT_HA_ELECTION_TICKS, 20);
        assert_eq!(cfg.election_ticks, DEFAULT_HA_ELECTION_TICKS);
        cfg.validate().unwrap();
        for ok in [HA_HEARTBEAT_TICKS + 1, 20, 25, MAX_HA_ELECTION_TICKS] {
            let c = HaVoterConfig {
                election_ticks: ok,
                ..cfg.clone()
            };
            c.validate().unwrap();
        }
        for bad in [
            0,
            1,
            HA_HEARTBEAT_TICKS,
            MAX_HA_ELECTION_TICKS + 1,
            u32::MAX,
        ] {
            let c = HaVoterConfig {
                election_ticks: bad,
                ..cfg.clone()
            };
            let err = c.validate().unwrap_err().to_string();
            assert!(err.contains("--raft-election-ticks"), "{bad}: {err}");
        }

        // The library default (10 ticks) is what the flag replaces; heartbeats stay
        // at 2 ticks and a ReadIndex barrier outlives two election timeouts.
        let mut node = NodeConfig::new(1, 1);
        assert_eq!((node.election_ticks, node.read_timeout_ticks), (10, 30));
        apply_raft_timing(&mut node, DEFAULT_HA_ELECTION_TICKS);
        assert_eq!(
            (
                node.election_ticks,
                node.heartbeat_ticks,
                node.read_timeout_ticks
            ),
            (20, 2, 40)
        );
        let mut node = NodeConfig::new(1, 1);
        apply_raft_timing(&mut node, 5);
        assert_eq!((node.election_ticks, node.read_timeout_ticks), (5, 30));
    }

    #[test]
    fn cluster_id_is_stable_and_token_bound() {
        let a = HaVoterConfig::default();
        let mut b = a.clone();
        assert_eq!(a.cluster_id(), b.cluster_id());
        b.cluster_token = "other".to_owned();
        assert_ne!(a.cluster_id(), b.cluster_id());
        assert_ne!(fnv1a_64_nonzero(b""), 0);
    }

    #[test]
    fn keys_and_queries() {
        assert!(valid_key("chaos/w-000001"));
        for bad in ["", "a b", "a%2f", "a?b", "\u{e9}"] {
            assert!(!valid_key(bad), "{bad:?}");
        }
        assert!(!valid_key(&"k".repeat(MAX_KEY_BYTES + 1)));
        assert_eq!(query_param(Some("a=1&prefix=x/"), "prefix"), Some("x/"));
        assert_eq!(
            consistency(Some("consistency=serializable")),
            Ok(ReadConsistency::Serializable)
        );
        assert_eq!(consistency(None), Ok(ReadConsistency::Linearizable));
        assert!(consistency(Some("consistency=stale")).is_err());
    }

    #[test]
    fn put_precondition_parses_if_mod_rev() {
        assert_eq!(put_precondition(None), Ok(ExpectRev::Any));
        assert_eq!(put_precondition(Some("x=1")), Ok(ExpectRev::Any));
        assert_eq!(
            put_precondition(Some("if_mod_rev=0")),
            Ok(ExpectRev::Absent)
        );
        assert_eq!(
            put_precondition(Some("a=b&if_mod_rev=42")),
            Ok(ExpectRev::Exact(Revision(42)))
        );
        let too_big = format!("if_mod_rev={}", Revision::MAX.get() + 1);
        for bad in [
            "if_mod_rev=",
            "if_mod_rev=-1",
            "if_mod_rev=+3",
            "if_mod_rev=1x",
            "if_mod_rev=99999999999999999999999",
            too_big.as_str(),
        ] {
            assert!(put_precondition(Some(bad)).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn put_fence_parses_lease_token_and_builds_one_atomic_batch() {
        let key = "chaos/lease-fencing/kube-scheduler";
        assert_eq!(put_fence(None, key), Ok(None));
        assert_eq!(put_fence(Some("if_mod_rev=3"), key), Ok(None));
        let fence = PutFence {
            key: "leases/kube-system/kube-scheduler".to_owned(),
            mod_rev: Revision(7),
        };
        assert_eq!(
            put_fence(
                Some("if_mod_rev=3&fence_key=leases/kube-system/kube-scheduler&fence_mod_rev=7"),
                key,
            ),
            Ok(Some(fence.clone()))
        );
        for bad in [
            "fence_key=leases/x",
            "fence_mod_rev=7",
            "fence_key=leases/x&fence_mod_rev=0",
            "fence_key=leases/x&fence_mod_rev=",
            "fence_key=leases/x&fence_mod_rev=-1",
            "fence_key=leases/x&fence_mod_rev=7x",
            "fence_key=leases/x&fence_mod_rev=99999999999999999999999",
            "fence_key=a%20b&fence_mod_rev=7",
            "fence_key=&fence_mod_rev=7",
            "fence_key=chaos/lease-fencing/kube-scheduler&fence_mod_rev=7",
        ] {
            assert!(put_fence(Some(bad), key).is_err(), "{bad:?} accepted");
        }
        let req = fenced_put_request(key, ExpectRev::Exact(Revision(3)), &fence, Bytes::from("v"));
        assert_eq!(req.expect_head, None);
        assert_eq!(
            req.ops,
            vec![
                BatchOp::check(
                    Bytes::from("leases/kube-system/kube-scheduler"),
                    ExpectRev::Exact(Revision(7)),
                ),
                BatchOp::put(Bytes::from(key), Bytes::from("v"))
                    .with_expect(ExpectRev::Exact(Revision(3))),
            ]
        );
        assert_eq!(req.check_positions(), vec![0]);
    }

    #[test]
    fn pki_round_trip_and_key_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("pki");
        write_ha_pki(&out, &[1, 2, 3], DEFAULT_RAFT_DNS_SUFFIX).unwrap();
        for id in 1..=3 {
            let ident = load_ha_identity(&out, id).unwrap();
            assert!(!ident.ca_der.is_empty() && !ident.key_pkcs8_der.is_empty());
        }
        assert!(
            write_ha_pki(&out, &[1, 2, 3], DEFAULT_RAFT_DNS_SUFFIX).is_err(),
            "must never replace an existing CA"
        );
        assert!(load_ha_identity(&out, 4).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let key = out.join("node-1.key.der");
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                load_ha_identity(&out, 1).is_err(),
                "world-readable key accepted"
            );
        }
        assert!(write_ha_pki(&dir.path().join("x"), &[0], DEFAULT_RAFT_DNS_SUFFIX).is_err());
        assert!(write_ha_pki(&dir.path().join("dup"), &[1, 1], DEFAULT_RAFT_DNS_SUFFIX).is_err());

        // A pre-existing leaf without `ca.der` must never be overwritten.
        let partial = dir.path().join("partial");
        std::fs::create_dir_all(&partial).unwrap();
        let sentinel = b"existing-leaf-cert";
        std::fs::write(partial.join("node-1.cert.der"), sentinel).unwrap();
        assert!(
            write_ha_pki(&partial, &[1, 2, 3], DEFAULT_RAFT_DNS_SUFFIX).is_err(),
            "pre-existing leaf must block ha-pki"
        );
        assert_eq!(
            std::fs::read(partial.join("node-1.cert.der")).unwrap(),
            sentinel,
            "pre-existing leaf was overwritten"
        );
    }

    #[test]
    fn pki_concurrent_generation_only_one_succeeds_and_leaves_match_ca() {
        use rk_authn::Clock as _;
        use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
        use std::sync::Barrier;

        const THREADS: usize = 8;
        const VOTERS: [NodeId; 3] = [1, 2, 3];

        for _round in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let out = Arc::new(dir.path().join("pki"));
            let barrier = Arc::new(Barrier::new(THREADS));
            let mut handles = Vec::with_capacity(THREADS);
            for _ in 0..THREADS {
                let out = Arc::clone(&out);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    write_ha_pki(&out, &VOTERS, DEFAULT_RAFT_DNS_SUFFIX)
                }));
            }
            let mut ok_count = 0usize;
            let mut err_count = 0usize;
            for h in handles {
                match h.join().unwrap() {
                    Ok(()) => ok_count += 1,
                    Err(_) => err_count += 1,
                }
            }
            assert_eq!(
                ok_count, 1,
                "exactly one concurrent ha-pki run must succeed"
            );
            assert_eq!(
                err_count,
                THREADS - 1,
                "all other concurrent ha-pki runs must fail"
            );

            let now = SystemClock.now_unix_secs();
            let now_time = UnixTime::since_unix_epoch(Duration::from_secs(now.unsigned_abs()));
            for id in VOTERS {
                let ident = load_ha_identity(&out, id).unwrap();
                let ca_cert = CertificateDer::from(ident.ca_der.as_slice());
                let anchor = webpki::anchor_from_trusted_cert(&ca_cert).unwrap();
                let leaf_der = ident.cert_chain_der.first().unwrap().as_slice();
                let leaf_cert = CertificateDer::from(leaf_der);
                let ee = webpki::EndEntityCert::try_from(&leaf_cert).unwrap();
                ee.verify_for_usage(
                    rk_authn::x509::SUPPORTED_X509_ALGS,
                    core::slice::from_ref(&anchor),
                    &[],
                    now_time,
                    webpki::KeyUsage::server_auth(),
                    None,
                    None,
                )
                .unwrap_or_else(|e| panic!("node-{id} serverAuth chain failed: {e}"));
                ee.verify_for_usage(
                    rk_authn::x509::SUPPORTED_X509_ALGS,
                    core::slice::from_ref(&anchor),
                    &[],
                    now_time,
                    webpki::KeyUsage::client_auth(),
                    None,
                    None,
                )
                .unwrap_or_else(|e| panic!("node-{id} clientAuth chain failed: {e}"));
                let name =
                    ServerName::try_from(peer_dns_name(id, DEFAULT_RAFT_DNS_SUFFIX)).unwrap();
                ee.verify_is_valid_for_subject_name(&name)
                    .unwrap_or_else(|e| panic!("node-{id} SAN verification failed: {e}"));
            }
        }
    }

    #[test]
    fn kv_utf8_validation_rejects_invalid_bytes_on_put_point_and_list() {
        use rk_store_api::Revision;

        assert_eq!(validate_utf8_value(b""), Ok(""));
        assert_eq!(validate_utf8_value("hello".as_bytes()), Ok("hello"));
        assert!(
            validate_utf8_value(&[0xff]).is_err(),
            "invalid UTF-8 PUT body must be rejected"
        );
        assert!(
            validate_utf8_value(b"prefix\xffsuffix").is_err(),
            "embedded invalid UTF-8 PUT body must be rejected"
        );

        let good = KvEntry {
            key: Bytes::from_static(b"k/good"),
            value: Bytes::from_static(b"val"),
            create_rev: Revision(1),
            mod_rev: Revision(2),
            version: 1,
        };
        let point = entry_json(&good).unwrap();
        assert_eq!(point.get("key"), Some(&json!("k/good")));
        assert_eq!(point.get("value"), Some(&json!("val")));
        let mut items = serde_json::Map::new();
        append_list_entries(&mut items, core::slice::from_ref(&good)).unwrap();
        assert_eq!(items.get("k/good"), Some(&json!("val")));

        let bad_val = KvEntry {
            key: Bytes::from_static(b"k/bad"),
            value: Bytes::from_static(&[0xff]),
            create_rev: Revision(1),
            mod_rev: Revision(3),
            version: 1,
        };
        assert!(
            entry_json(&bad_val).is_err(),
            "point read must never lossily replace invalid UTF-8"
        );
        let mut bad_items = serde_json::Map::new();
        assert!(
            append_list_entries(&mut bad_items, core::slice::from_ref(&bad_val)).is_err(),
            "list read must never lossily replace invalid UTF-8"
        );
    }

    #[test]
    fn stall_store_holds_writes_while_control_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let ctl = dir.path().join("stall");
        let geo = Geometry {
            segment_len: 1 << 20,
            slots: 2,
        };
        let stalls = Arc::new(AtomicU64::new(0));
        let mut s = StallControlStore::new(
            rk_wal::MemStore::new(geo).unwrap(),
            Some(ctl.clone()),
            Arc::clone(&stalls),
        );
        let block = vec![0u8; 4096];
        s.write_durable(0, 0, &block).unwrap();
        assert_eq!(stalls.load(Ordering::Relaxed), 0);
        std::fs::write(&ctl, b"").unwrap();
        let ctl2 = ctl;
        let remover = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            std::fs::remove_file(ctl2).unwrap();
        });
        let t0 = Instant::now();
        s.write_durable(0, 4096, &block).unwrap();
        assert!(
            t0.elapsed() >= Duration::from_millis(140),
            "write was not held"
        );
        remover.join().unwrap();
        assert_eq!(stalls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn ha_replica_persists_and_validates_wal_geometry_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("voter1");
        let pki_dir = dir.path().join("pki");
        write_ha_pki(&pki_dir, &[1], DEFAULT_RAFT_DNS_SUFFIX).unwrap();

        let mut cfg = HaVoterConfig {
            data_dir: data_dir.clone(),
            node_id: 1,
            initial_cluster: BTreeMap::from([(1, "127.0.0.1:0".parse().unwrap())]),
            raft_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls_dir: Some(pki_dir),
            ..HaVoterConfig::default()
        };
        cfg.wal.slots = 5;
        cfg.wal.segment_bytes = 1 << 20;
        cfg.wal.allow_volatile = true;

        let stalls = Arc::new(AtomicU64::new(0));
        let (store, _addr) = open_ha_replica_store(&cfg, &stalls).unwrap();
        let ha_dir = cfg.ha_dir();
        let sidecar_path = ha_dir.join(crate::store_repair::WAL_GEOMETRY_SIDECAR);
        assert!(
            sidecar_path.is_file(),
            "HA replica open must write {}",
            sidecar_path.display()
        );
        assert_eq!(
            crate::store_repair::read_wal_geometry_sidecar(&ha_dir).unwrap(),
            Some(Geometry {
                slots: 5,
                segment_len: 1 << 20,
            })
        );
        store.shutdown();

        // Offline single-node `store delete-key` explicitly refuses HA data dirs.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut repair_cfg =
            crate::store_repair::StoreDeleteKeyConfig::new(data_dir, "/registry/a");
        repair_cfg.dry_run = true;
        let err = rt
            .block_on(crate::store_repair::delete_key(&repair_cfg))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("HA voter store"),
            "expected explicit HA refusal from store delete-key, got: {err}"
        );

        // Restart with mismatched --wal-slots must be refused before opening WAL.
        let mut bad_cfg = cfg.clone();
        bad_cfg.wal.slots = 4;
        let err = open_ha_replica_store(&bad_cfg, &stalls)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("disagrees with configured"),
            "expected sidecar mismatch refusal, got: {err}"
        );

        // Corrupt sidecar must be refused before opening WAL.
        let bad_sidecar = "version=1\nslots=5\nsegment_len=1048576\ncrc32c=00000000\n";
        std::fs::write(&sidecar_path, bad_sidecar).unwrap();
        let err = open_ha_replica_store(&cfg, &stalls)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("crc32c mismatch"),
            "expected corrupt sidecar refusal, got: {err}"
        );

        // Missing sidecar on an existing HA store is backfilled on valid start.
        std::fs::remove_file(&sidecar_path).unwrap();
        let (store2, _addr2) = open_ha_replica_store(&cfg, &stalls).unwrap();
        assert_eq!(
            crate::store_repair::read_wal_geometry_sidecar(&ha_dir).unwrap(),
            Some(Geometry {
                slots: 5,
                segment_len: 1 << 20,
            })
        );
        store2.shutdown();
    }

    /// Every file under `dir` with its bytes, plus every directory (`None`).
    fn tree(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let path = e.unwrap().path();
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                if path.is_dir() {
                    out.insert(rel, None);
                    walk(root, &path, out);
                } else {
                    out.insert(rel, Some(std::fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for (rel, bytes) in tree(from) {
            match bytes {
                None => std::fs::create_dir_all(to.join(rel)).unwrap(),
                Some(b) => std::fs::write(to.join(rel), b).unwrap(),
            }
        }
    }

    /// F-118 (Savant S-20): a copied or reassigned voter data dir is refused
    /// by the server before anything is written. Deleting
    /// `check_voter_identity` (or its call in `open_replica`) fails this test.
    #[test]
    fn f118_voter_refuses_a_data_dir_recorded_for_another_voter_or_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let pki_dir = dir.path().join("pki");
        write_ha_pki(&pki_dir, &[1, 2], DEFAULT_RAFT_DNS_SUFFIX).unwrap();
        let mut voter1 = HaVoterConfig {
            data_dir: dir.path().join("voter1"),
            node_id: 1,
            initial_cluster: BTreeMap::from([
                (1, "127.0.0.1:0".parse().unwrap()),
                (2, "127.0.0.1:0".parse().unwrap()),
            ]),
            raft_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls_dir: Some(pki_dir),
            ..HaVoterConfig::default()
        };
        voter1.wal.slots = 4;
        voter1.wal.segment_bytes = 1 << 20;
        voter1.wal.allow_volatile = true;
        let stalls = Arc::new(AtomicU64::new(0));

        // The first open records which voter of which cluster the store is.
        let (store, _) = open_ha_replica_store(&voter1, &stalls).unwrap();
        store.shutdown();
        let mine = VoterIdentity {
            node_id: 1,
            cluster_id: voter1.cluster_id(),
        };
        assert_eq!(read_voter_identity(&voter1.ha_dir()).unwrap(), Some(mine));

        // Voter 2 started on a copy of voter 1's dir.
        let copied = dir.path().join("voter2");
        copy_tree(&voter1.data_dir, &copied);
        let voter2 = HaVoterConfig {
            data_dir: copied.clone(),
            node_id: 2,
            ..voter1.clone()
        };
        // Voter 1 of another cluster started on a copy of the same dir.
        let foreign = HaVoterConfig {
            node_id: 1,
            cluster_token: "another-cluster".to_owned(),
            ..voter2.clone()
        };
        assert_ne!(foreign.cluster_id(), voter1.cluster_id());
        let before = tree(&copied);
        for (cfg, who) in [(&voter2, "voter 2"), (&foreign, "another cluster")] {
            let Err(err) = open_ha_replica_store(cfg, &stalls) else {
                panic!("{who}: opened a store recorded for voter 1");
            };
            assert_eq!(err.kind(), crate::ErrorKind::Config, "{who}: {err}");
            let msg = err.to_string();
            assert!(
                msg.contains(&format!(
                    "belongs to voter 1 of cluster {:016x}",
                    mine.cluster_id
                )),
                "{who}: {msg}"
            );
            assert!(msg.contains("nothing was written"), "{who}: {msg}");
            assert!(tree(&copied) == before, "{who}: the refused open wrote");
        }

        // Its own voter still opens it.
        let (store, _) = open_ha_replica_store(&voter1, &stalls).unwrap();
        store.shutdown();
        assert_eq!(read_voter_identity(&voter1.ha_dir()).unwrap(), Some(mine));
    }

    fn f120_voter(dir: &Path, node_id: NodeId) -> HaVoterConfig {
        let pki_dir = dir.join("pki");
        if !pki_dir.exists() {
            write_ha_pki(&pki_dir, &[1, 2], DEFAULT_RAFT_DNS_SUFFIX).unwrap();
        }
        let mut cfg = HaVoterConfig {
            data_dir: dir.join("voter"),
            node_id,
            initial_cluster: BTreeMap::from([
                (1, "127.0.0.1:0".parse().unwrap()),
                (2, "127.0.0.1:0".parse().unwrap()),
            ]),
            raft_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls_dir: Some(pki_dir),
            ..HaVoterConfig::default()
        };
        cfg.wal.slots = 4;
        cfg.wal.segment_bytes = 1 << 20;
        cfg.wal.allow_volatile = true;
        cfg
    }

    /// F-120 (b): the identity is durable before the replica opens (before any WAL
    /// state and before the transport starts), not after: a first start that fails
    /// opening its WAL has already recorded it, so no vote is ever cast under an
    /// unrecorded identity.
    #[test]
    fn f120_identity_is_recorded_before_the_replica_opens() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = f120_voter(dir.path(), 1);
        cfg.wal.slots = 1; // refused by the WAL's geometry check at open
        let stalls = Arc::new(AtomicU64::new(0));
        let Err(err) = open_ha_replica_store(&cfg, &stalls) else {
            panic!("a 1-slot WAL opened");
        };
        assert!(err.to_string().contains("open HA WAL"), "{err}");
        let me = VoterIdentity {
            node_id: 1,
            cluster_id: cfg.cluster_id(),
        };
        assert_eq!(read_voter_identity(&cfg.ha_dir()).unwrap(), Some(me));
        // The recorded identity binds the dir from then on.
        let other = f120_voter(dir.path(), 2);
        let Err(err) = open_ha_replica_store(&other, &stalls) else {
            panic!("voter 2 opened voter 1's dir");
        };
        assert!(err.to_string().contains("belongs to voter 1"), "{err}");
        cfg.wal.slots = 4;
        let (store, _) = open_ha_replica_store(&cfg, &stalls).unwrap();
        store.shutdown();
    }

    /// F-120 (a): a store holding replica state without an identity (an older
    /// release's, or a deleted file) is never adopted by whichever `--node-id` starts
    /// on it; it opens again once its identity is recorded (what `ctl snapshot
    /// voter-id` writes). A store with no state yet is still adopted.
    #[test]
    fn f120_legacy_store_without_identity_is_refused_until_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let voter1 = f120_voter(dir.path(), 1);
        let stalls = Arc::new(AtomicU64::new(0));
        let ha_dir = voter1.ha_dir();
        // Empty `wal/` and `checkpoints/` are no state: adopted.
        std::fs::create_dir_all(ha_dir.join("wal")).unwrap();
        std::fs::create_dir_all(ha_dir.join("checkpoints")).unwrap();
        let (store, _) = open_ha_replica_store(&voter1, &stalls).unwrap();
        store.shutdown();
        let mine = read_voter_identity(&ha_dir).unwrap().unwrap();
        assert_eq!(mine.node_id, 1);

        // The pre-F-100 layout: the same state, no identity.
        std::fs::remove_file(ha_dir.join(VOTER_ID_FILE)).unwrap();
        let before = tree(&voter1.data_dir);
        let voter2 = f120_voter(dir.path(), 2);
        for (cfg, who) in [(&voter1, "voter 1"), (&voter2, "voter 2")] {
            let Err(err) = open_ha_replica_store(cfg, &stalls) else {
                panic!("{who} adopted a legacy store");
            };
            assert_eq!(err.kind(), crate::ErrorKind::Config, "{who}: {err}");
            let msg = err.to_string();
            assert!(msg.contains("records no member identity"), "{who}: {msg}");
            assert!(msg.contains("ctl snapshot voter-id"), "{who}: {msg}");
            assert!(
                tree(&voter1.data_dir) == before,
                "{who}: the refused open wrote"
            );
        }
        assert!(replica_state_entry(&ha_dir).unwrap().is_some());

        // Recorded offline: its own voter opens it, another one still does not.
        write_voter_identity(&ha_dir, &mine).unwrap();
        assert!(open_ha_replica_store(&voter2, &stalls).is_err());
        let (store, _) = open_ha_replica_store(&voter1, &stalls).unwrap();
        store.shutdown();
    }

    /// F-163 (Astra rc5): two standalone voter starts with different valid voter
    /// configurations on one fresh data dir are serialized by `.init.lock`: exactly
    /// one starts, the store records exactly its identity, the other fails before
    /// opening a WAL or a transport, and no temp record is left behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn f163_concurrent_standalone_starts_publish_one_identity() {
        for round in 0..4 {
            let dir = tempfile::tempdir().unwrap();
            let cfgs: Vec<HaVoterConfig> = [1, 2]
                .into_iter()
                .map(|n| {
                    let mut c = f120_voter(dir.path(), n);
                    c.client_bind_addr = "127.0.0.1:0".parse().unwrap();
                    c
                })
                .collect();
            let starts: Vec<_> = cfgs
                .iter()
                .cloned()
                .map(|c| tokio::spawn(HaVoter::start(c)))
                .collect();
            let mut winners = Vec::new();
            let mut losers = Vec::new();
            for (cfg, h) in cfgs.iter().zip(starts) {
                match h.await.unwrap() {
                    Ok(v) => winners.push((cfg.node_id, v)),
                    Err(e) => losers.push((cfg.node_id, e)),
                }
            }
            assert_eq!(
                (winners.len(), losers.len()),
                (1, 1),
                "round {round}: losers {:?}",
                losers
                    .iter()
                    .map(|(n, e)| format!("{n}: {e}"))
                    .collect::<Vec<_>>()
            );
            let (won, voter) = winners.pop().unwrap();
            let (lost, err) = losers.pop().unwrap();
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("belongs to voter {won}")),
                "round {round}: voter {lost}: {msg}"
            );
            let ha_dir = cfgs.first().unwrap().ha_dir();
            let recorded = read_voter_identity(&ha_dir).unwrap().unwrap();
            assert_eq!(recorded.node_id, won, "round {round}");
            assert!(
                std::fs::read_dir(&ha_dir)
                    .unwrap()
                    .all(|e| !is_voter_identity_temp(&e.unwrap().file_name().to_string_lossy())),
                "round {round}: temp record left"
            );
            voter.shutdown().await;
            // The winner restarts on its own store; the loser still cannot.
            let again = cfgs.iter().find(|c| c.node_id == won).unwrap().clone();
            HaVoter::start(again).await.unwrap().shutdown().await;
            let other = cfgs.iter().find(|c| c.node_id == lost).unwrap().clone();
            assert!(HaVoter::start(other).await.is_err(), "round {round}");
            assert_eq!(read_voter_identity(&ha_dir).unwrap(), Some(recorded));
        }
    }

    /// F-170 (accepted P3 by design): the release WAL stall control is hidden from
    /// `--help`, confined to the node's data dir and announced by a WARN line.
    #[test]
    fn f170_wal_stall_control_is_hidden_confined_and_announced() {
        assert!(!crate::cli::USAGE.contains("--fault-wal-stall-file"));
        assert!(crate::cli::HIDDEN_FLAGS.contains(&"--fault-wal-stall-file"));
        let data = std::path::PathBuf::from("/var/lib/rk-f170");
        let cfg = |stall: Option<&str>| HaVoterConfig {
            data_dir: data.clone(),
            node_id: 2,
            fault_wal_stall_file: stall.map(std::path::PathBuf::from),
            ..HaVoterConfig::default()
        };
        assert!(check_fault_wal_stall_file(&cfg(None)).is_ok());
        for bad in [
            "/tmp/stall",
            "/var/lib/rk-f170",
            "/var/lib/rk-f170/ha/stall",
            "/var/lib/rk-f170/../etc/stall",
            "/var/lib/rk-f170x/stall",
            "relative-stall",
        ] {
            let err = check_fault_wal_stall_file(&cfg(Some(bad))).unwrap_err();
            assert_eq!(err.kind(), crate::ErrorKind::Config, "{bad}: {err}");
            assert!(
                err.to_string().contains("fault-injection control"),
                "{bad}: {err}"
            );
        }
        let since = crate::log::cursor();
        check_fault_wal_stall_file(&cfg(Some("/var/lib/rk-f170/wal-stall"))).unwrap();
        check_fault_wal_stall_file(&cfg(Some("/var/lib/rk-f170/chaos/stall-2"))).unwrap();
        let warns: Vec<_> = crate::log::entries_since(since)
            .into_iter()
            .filter(|e| {
                e.level == crate::log::LogLevel::Warn
                    && e.event == "fault_injection_enabled"
                    && e.detail.contains("flag=--fault-wal-stall-file")
                    && e.detail.contains("FAULT-INJECTION CONTROL")
            })
            .collect();
        assert!(warns.len() >= 2, "{warns:?}");
    }

    #[tokio::test]
    async fn online_raft_conf_change_add_and_remove_learner_over_http() {
        let dir = tempfile::tempdir().unwrap();
        let pki_dir = dir.path().join("pki");
        write_ha_pki(&pki_dir, &[1], DEFAULT_RAFT_DNS_SUFFIX).unwrap();

        let raft_sock = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let raft_addr = raft_sock.local_addr().unwrap();
        drop(raft_sock);

        let mut cfg = HaVoterConfig {
            data_dir: dir.path().join("v1"),
            node_id: 1,
            cluster_token: "conf-change-test".to_owned(),
            initial_cluster: BTreeMap::from([(1, raft_addr)]),
            raft_bind_addr: Some(raft_addr),
            client_bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls_dir: Some(pki_dir),
            wal: WalTuning {
                segment_bytes: 1 << 20,
                slots: 4,
                sync: WalSync::Fdatasync,
                allow_volatile: true,
            },
            tick: Duration::from_millis(20),
            election_ticks: 5,
            ..HaVoterConfig::default()
        };
        cfg.write_timeout = Duration::from_secs(5);
        let voter = HaVoter::start(cfg).await.unwrap();
        let addr = voter.client_addr();

        // Wait for single voter to elect itself leader.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (code, body) = http_req(addr, Method::GET, "/raft/status", "").await;
            assert_eq!(code, StatusCode::OK);
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v["role"] == "leader" {
                break;
            }
            assert!(Instant::now() < deadline, "voter never elected leader: {v}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Add learner 2.
        let (code, body) = http_req(
            addr,
            Method::POST,
            "/raft/members/add-learner",
            r#"{"id":2}"#,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["voters"], json!([1]));
        assert_eq!(v["learners"], json!([2]));

        // Status reports membership_learners = [2].
        let (code, body) = http_req(addr, Method::GET, "/raft/status", "").await;
        assert_eq!(code, StatusCode::OK);
        let st: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(st["membership_learners"], json!([2]));

        // Remove learner 2.
        let (code, body) = http_req(
            addr,
            Method::POST,
            "/raft/members/remove",
            r#"{"id":2,"force":false}"#,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["voters"], json!([1]));
        assert_eq!(v["learners"], json!([]));

        voter.shutdown().await;
    }

    async fn http_req(
        addr: SocketAddr,
        method: Method,
        path: &str,
        body: &str,
    ) -> (StatusCode, Bytes) {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            drop(conn.await);
        });
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, addr.to_string())
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, bytes)
    }
}
