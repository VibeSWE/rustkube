//! 3-voter HA cluster glue for `rk-etcd-shim` over [`rk_raft_store::ha::HaRaftStore`].
//!
//! Provides:
//! * [`HaClusterHook`]: live cluster metadata (term, leader ID, commit/applied indices,
//!   replicated compaction floor, member list) and follower-to-leader gRPC write forwarding.
//! * [`DelayBlockStore`]: optional black-box WAL disk-latency injector controlled via a
//!   file containing a delay in milliseconds (zero overhead when unset or `0`).
//! * [`load_tls_identity`]: loads DER mTLS material (`ca.der`, `node-<id>.cert.der`,
//!   `node-<id>.key.der`) for [`rk_raft_store::ha::TlsTransport`].
//! * [`dump_ha_wal`]: offline read-only WAL merger across cluster member data directories
//!   producing persisted etcd-model requests for external linearizability/watch validators.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_raft_store::codec::{BatchMutation, EntryKind};
use rk_raft_store::ha::log::{HaEntry, HaPayload};
use rk_raft_store::ha::persist::WalWriter;
use rk_raft_store::ha::tls::TlsIdentity;
use rk_raft_store::ha::{HaRaftStore, NodeId};
use rk_store_api::Revision;
use rk_wal::{
    BlockStore, ChainBreakPolicy, Geometry, LinuxDirectStore, LinuxStoreConfig, SyncChoice,
    SyncMode,
};
use tokio::sync::Mutex as AsyncMutex;
use tonic::Status;

use crate::client::EtcdClient;
use crate::error::ShimResult;
use crate::proto::etcdserverpb::Member;
use crate::revision::to_etcd;

/// Metadata key attached to writes forwarded from a follower to the leader to
/// guarantee at most one forwarding hop.
pub const FORWARDED_HEADER: &str = "x-rk-forwarded";

/// Static configuration of one member in an HA cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterMemberInfo {
    /// Stable etcd member ID (reported in `ResponseHeader`, `Status`, `MemberList`).
    pub member_id: u64,
    /// `rk-raft-store` 1-based [`NodeId`].
    pub node_id: NodeId,
    /// Configured member name (`--name`).
    pub name: String,
    /// Advertised peer URLs.
    pub peer_urls: Vec<String>,
    /// Advertised client gRPC URLs.
    pub client_urls: Vec<String>,
}

/// Live HA cluster metadata and follower-to-leader write forwarder.
#[derive(Debug)]
pub struct HaClusterHook {
    store: Arc<HaRaftStore>,
    telemetry: Arc<FaultTelemetry>,
    self_member_id: u64,
    members: Vec<ClusterMemberInfo>,
    member_id_by_node: BTreeMap<NodeId, u64>,
    client_url_by_node: BTreeMap<NodeId, String>,
    peer_clients: AsyncMutex<BTreeMap<NodeId, EtcdClient>>,
}

impl HaClusterHook {
    /// Construct an HA cluster hook wrapping `store` and its peer topology.
    pub fn new(
        store: Arc<HaRaftStore>,
        self_member_id: u64,
        members: Vec<ClusterMemberInfo>,
    ) -> Self {
        let mut member_id_by_node = BTreeMap::new();
        let mut client_url_by_node = BTreeMap::new();
        for m in &members {
            member_id_by_node.insert(m.node_id, m.member_id);
            if let Some(url) = m.client_urls.first() {
                client_url_by_node.insert(m.node_id, url.clone());
            }
        }
        Self {
            store,
            telemetry: Arc::default(),
            self_member_id,
            members,
            member_id_by_node,
            client_url_by_node,
            peer_clients: AsyncMutex::new(BTreeMap::new()),
        }
    }

    /// Share `telemetry` (the one its [`DelayBlockStore`] records into).
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<FaultTelemetry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Target-side fault-injection counters.
    #[must_use]
    pub fn telemetry(&self) -> &Arc<FaultTelemetry> {
        &self.telemetry
    }

    /// Prometheus text exposition for `GET /metrics`: replica counters (snapshot
    /// installs prove a follower caught up through a real Raft snapshot transfer,
    /// not ordinary log replication) and the injected WAL-delay counters.
    pub async fn prometheus_metrics(&self) -> String {
        let store = Arc::clone(&self.store);
        let status = tokio::task::spawn_blocking(move || store.status())
            .await
            .ok()
            .and_then(Result::ok);
        let mut out = String::new();
        let (commit, applied) = self.raft_indices();
        let mut line = |name: &str, help: &str, kind: &str, v: u64| {
            // Writing to a `String` cannot fail.
            writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}"
            )
            .unwrap_or_default();
        };
        line(
            "rk_raft_status_up",
            "1 when the replica status was sampled",
            "gauge",
            u64::from(status.is_some()),
        );
        if let Some(st) = &status {
            line(
                "rk_raft_snapshots_installed_total",
                "Raft snapshots installed from a leader",
                "counter",
                st.stats.snapshots_installed,
            );
            line(
                "rk_raft_snapshots_published_total",
                "Raft snapshots published by this replica",
                "counter",
                st.stats.snapshots_published,
            );
        }
        line(
            "rk_raft_term",
            "Current Raft term",
            "gauge",
            self.raft_term(),
        );
        line("rk_raft_commit_index", "Raft commit index", "gauge", commit);
        line(
            "rk_raft_applied_index",
            "Raft applied index",
            "gauge",
            applied,
        );
        line(
            "rk_wal_delayed_writes_total",
            "Durable WAL writes delayed by the slow-disk injector",
            "counter",
            self.telemetry.delayed_writes(),
        );
        line(
            "rk_wal_delayed_ms_total",
            "Total injected WAL delay in milliseconds",
            "counter",
            self.telemetry.delayed_ms(),
        );
        line(
            "rk_wal_delay_control_errors_total",
            "Slow-disk control file reads that failed (delay kept, never reset to 0)",
            "counter",
            self.telemetry.control_errors(),
        );
        out
    }

    /// This member's etcd member ID.
    #[must_use]
    pub fn self_member_id(&self) -> u64 {
        self.self_member_id
    }

    /// Underlying [`HaRaftStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<HaRaftStore> {
        &self.store
    }

    /// Current observed Raft term (at least `1`).
    #[must_use]
    pub fn raft_term(&self) -> u64 {
        self.store.term_hint().max(1)
    }

    /// Current leader's [`NodeId`] (`0` if no leader is currently known).
    #[must_use]
    pub fn leader_node_id(&self) -> NodeId {
        self.store.leader_hint()
    }

    /// Current leader's etcd member ID (`0` if no leader is currently known).
    #[must_use]
    pub fn leader_member_id(&self) -> u64 {
        let node = self.store.leader_hint();
        if node == 0 {
            return 0;
        }
        self.member_id_by_node.get(&node).copied().unwrap_or(node)
    }

    /// `true` when this member is the current Raft leader.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        let leader = self.store.leader_hint();
        leader != 0 && leader == self.store.id()
    }

    /// `true` when this member currently knows a Raft leader.
    #[must_use]
    pub fn has_leader(&self) -> bool {
        self.store.leader_hint() != 0
    }

    /// `true` when the replica is open and not poisoned.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        !self.store.is_closed()
    }

    /// A coherent `(commit_index, applied_index)` sample (`applied <= commit`, see
    /// [`HaRaftStore::raft_indices`]).
    #[must_use]
    pub fn raft_indices(&self) -> (u64, u64) {
        self.store.raft_indices()
    }

    /// Replicated compaction floor from [`HaRaftStore`] (`Revision(0)` until compacted).
    #[must_use]
    pub fn compacted_rev(&self) -> Revision {
        self.store.compacted_rev()
    }

    /// Member list for `Cluster.MemberList`.
    #[must_use]
    pub fn members(&self) -> Vec<Member> {
        self.members
            .iter()
            .map(|m| Member {
                id: m.member_id,
                name: m.name.clone(),
                peer_urls: m.peer_urls.clone(),
                client_urls: m.client_urls.clone(),
                is_learner: false,
            })
            .collect()
    }

    /// Wait briefly for a leader hint if currently `0` (e.g. mid-election).
    pub async fn resolve_leader_node(&self, max_wait: Duration) -> Option<NodeId> {
        let leader = self.store.leader_hint();
        if leader != 0 {
            return Some(leader);
        }
        let deadline = tokio::time::Instant::now() + max_wait;
        while tokio::time::Instant::now() < deadline {
            if self.store.is_closed() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            let leader = self.store.leader_hint();
            if leader != 0 {
                return Some(leader);
            }
        }
        None
    }

    /// Acquire a cached (or freshly connected) gRPC client for peer `node_id`.
    pub async fn peer_client(&self, node_id: NodeId) -> ShimResult<EtcdClient> {
        {
            let guard = self.peer_clients.lock().await;
            if let Some(c) = guard.get(&node_id) {
                return Ok(c.clone());
            }
        }
        let Some(url) = self.client_url_by_node.get(&node_id).cloned() else {
            return Err(Box::new(Status::unavailable(
                "etcdserver: no leader client endpoint configured",
            )));
        };
        let client = EtcdClient::connect_with_timeout(url, Duration::from_millis(500))
            .await
            .map_err(|e| {
                Box::new(Status::unavailable(format!(
                    "etcdserver: leader unreachable: {e}"
                )))
            })?;
        let mut guard = self.peer_clients.lock().await;
        guard.insert(node_id, client.clone());
        Ok(client)
    }

    /// Evict a cached peer client after a transport error so the next call reconnects.
    pub async fn evict_peer_client(&self, node_id: NodeId) {
        let mut guard = self.peer_clients.lock().await;
        guard.remove(&node_id);
    }
}

/// Target-side fault-injection counters, exported on `GET /metrics`.
#[derive(Debug, Default)]
pub struct FaultTelemetry {
    delayed_writes: AtomicU64,
    delayed_ms: AtomicU64,
    control_errors: AtomicU64,
}

impl FaultTelemetry {
    /// Durable WAL writes that actually slept for an injected delay.
    #[must_use]
    pub fn delayed_writes(&self) -> u64 {
        self.delayed_writes.load(Ordering::Relaxed)
    }

    /// Total injected WAL delay in milliseconds.
    #[must_use]
    pub fn delayed_ms(&self) -> u64 {
        self.delayed_ms.load(Ordering::Relaxed)
    }

    /// Control-file reads that existed but could not be read or parsed.
    #[must_use]
    pub fn control_errors(&self) -> u64 {
        self.control_errors.load(Ordering::Relaxed)
    }
}

/// Optional black-box WAL disk-latency injector wrapping any [`BlockStore`].
///
/// When `control_file` is `Some(path)`, checks `path` at most once every 20 ms for an
/// ASCII millisecond delay integer (`<= 10_000`). An **absent** file means no delay.
/// A file that exists but cannot be read or parsed never silently resets the delay to
/// `0`: the last valid delay stays in force and [`FaultTelemetry::control_errors`]
/// counts the failure (writers should replace the file atomically). When the delay is
/// `> 0`, `write_durable` sleeps for it (simulating a slow NVMe/fsync stall on this
/// voter) and [`FaultTelemetry::delayed_writes`] counts the write.
#[derive(Debug)]
pub struct DelayBlockStore<S> {
    inner: S,
    control_file: Option<PathBuf>,
    cached_delay_ms: AtomicU64,
    last_check: Mutex<Instant>,
    telemetry: Arc<FaultTelemetry>,
}

impl<S> DelayBlockStore<S> {
    /// Wrap `inner` with an optional delay control file.
    pub fn new(inner: S, control_file: Option<PathBuf>) -> Self {
        Self::with_telemetry(inner, control_file, Arc::default())
    }

    /// Wrap `inner`, recording injected delays into `telemetry`.
    pub fn with_telemetry(
        inner: S,
        control_file: Option<PathBuf>,
        telemetry: Arc<FaultTelemetry>,
    ) -> Self {
        Self {
            inner,
            control_file,
            cached_delay_ms: AtomicU64::new(0),
            last_check: Mutex::new(
                Instant::now()
                    .checked_sub(Duration::from_secs(1))
                    .unwrap_or_else(Instant::now),
            ),
            telemetry,
        }
    }

    fn current_delay_ms(&self) -> u64 {
        let Some(path) = &self.control_file else {
            return 0;
        };
        let should_refresh = {
            let mut last = self
                .last_check
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if last.elapsed() >= Duration::from_millis(20) {
                *last = Instant::now();
                true
            } else {
                false
            }
        };
        if !should_refresh {
            return self.cached_delay_ms.load(Ordering::Relaxed);
        }
        let parsed = match std::fs::read_to_string(path) {
            Ok(raw) => raw.trim().parse::<u64>().ok().map(|ms| ms.min(10_000)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(0),
            Err(_) => None,
        };
        match parsed {
            Some(ms) => {
                self.cached_delay_ms.store(ms, Ordering::Relaxed);
                ms
            }
            None => {
                self.telemetry
                    .control_errors
                    .fetch_add(1, Ordering::Relaxed);
                self.cached_delay_ms.load(Ordering::Relaxed)
            }
        }
    }
}

impl<S: BlockStore> BlockStore for DelayBlockStore<S> {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
        let delay_ms = self.current_delay_ms();
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
            self.telemetry
                .delayed_writes
                .fetch_add(1, Ordering::Relaxed);
            self.telemetry
                .delayed_ms
                .fetch_add(delay_ms, Ordering::Relaxed);
        }
        self.inner.write_durable(slot, offset, data)
    }

    fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
        self.inner.prepare_for_writes()
    }
}

/// Load DER mTLS credentials for `node_id` from `tls_dir`:
/// `ca.der`, `node-<id>.cert.der`, and `node-<id>.key.der`.
pub fn load_tls_identity(tls_dir: &Path, node_id: NodeId) -> Result<TlsIdentity, String> {
    let ca_path = tls_dir.join("ca.der");
    let cert_path = tls_dir.join(format!("node-{node_id}.cert.der"));
    let key_path = tls_dir.join(format!("node-{node_id}.key.der"));
    let ca_der =
        std::fs::read(&ca_path).map_err(|e| format!("read `{}`: {e}", ca_path.display()))?;
    let cert_der =
        std::fs::read(&cert_path).map_err(|e| format!("read `{}`: {e}", cert_path.display()))?;
    let key_pkcs8_der =
        std::fs::read(&key_path).map_err(|e| format!("read `{}`: {e}", key_path.display()))?;
    Ok(TlsIdentity {
        ca_der,
        cert_chain_der: vec![cert_der],
        key_pkcs8_der,
    })
}

/// Deterministic 64-bit non-zero FNV-1a hash for cluster ID derivation.
#[must_use]
pub fn fnv1a_64_nonzero(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

/// One member's persisted Raft log, as recovered read-only from its WAL
/// ([`WalWriter::scan_entries_read_only`]).
#[derive(Clone, Debug, Default)]
pub struct MemberLog {
    /// Highest commit index the member persisted (hard states, snapshot markers).
    pub commit: u64,
    /// Highest durable Raft hard-state term the member persisted (may exceed every
    /// surviving entry term: the merge treats it as evidence of the current term).
    pub hard_state_term: u64,
    /// Latest snapshot reset marker `(index, term)`: entries at or below it are held
    /// only when they provably match it.
    pub snapshot: Option<(u64, u64)>,
    /// Held entries by index.
    pub entries: BTreeMap<u64, HaEntry>,
}

impl MemberLog {
    fn holds(&self, idx: u64, entry: &HaEntry) -> bool {
        self.entries
            .get(&idx)
            .is_some_and(|e| e.term == entry.term && e.raw == entry.raw)
    }
}

/// Read-only offline WAL oracle across cluster member data directories.
///
/// Opens each `<dir>/rk-wal` without writing a byte (even when its ring already
/// recycled its prefix), reconstructs the **committed** Raft log with
/// [`merge_ha_wal_entries`] (failing closed when it cannot be proven), and returns
/// a JSON array of the committed KV/Compact mutations in etcd revision numbering.
pub fn dump_ha_wal(
    data_dirs: &[PathBuf],
    wal_segment_bytes: u64,
    wal_slots: u32,
    allow_volatile: bool,
) -> Result<String, String> {
    if data_dirs.is_empty() {
        return Err("at least one member data-dir is required".to_owned());
    }
    let mut members: Vec<MemberLog> = Vec::with_capacity(data_dirs.len());
    for dir in data_dirs {
        let wal_dir = dir.join("rk-wal");
        let mut cfg = LinuxStoreConfig::new(wal_dir);
        cfg.geometry = Geometry {
            segment_len: wal_segment_bytes,
            slots: wal_slots,
        };
        if allow_volatile {
            cfg.allow_volatile = true;
            cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        }
        let mut store = LinuxDirectStore::open(cfg)
            .map_err(|e| format!("open WAL at `{}`: {e}", dir.display()))?;
        let scanned =
            WalWriter::scan_entries_read_only(&mut store, ChainBreakPolicy::TruncateToPrefix)
                .map_err(|e| format!("scan HA WAL at `{}`: {e}", dir.display()))?;
        members.push(MemberLog {
            commit: scanned.commit,
            hard_state_term: scanned.hard_state_term,
            snapshot: scanned.snapshot,
            entries: scanned.entries.into_iter().map(|e| (e.index, e)).collect(),
        });
    }
    let merged = merge_ha_wal_entries(&members)?;
    encode_merged_wal_json(&merged)
}

/// Reconstructs the committed Raft log `1..=bound` from every member's persisted log,
/// emitting an entry only with evidence that it is committed, and failing closed
/// (`Err`) whenever committed history cannot be proven.
///
/// * **Bound.** `bound = max(max_commit, established)`. `max_commit` is the highest
///   commit index any member persisted. `established` is the highest index whose entry
///   a quorum holds identically **with the current term** `max(durable hard-state term,
///   highest entry term, highest snapshot term)` across members (a current-term entry
///   on a majority is committed — Raft §5.4.2 — and so is its whole prefix). A
///   majority-held entry of an older term above `max_commit` is never emitted: it can
///   still be overwritten (Raft Figure 8), even when no entry of the newer term
///   survived (only a hard state, i.e. a vote, records it).
/// * **Snapshot authority.** A snapshot marker `(s, t)` on any member proves raft
///   index `s` committed with term `t`, even when its holder no longer has the entry:
///   an entry at `s` of any other term is contradicted and never emitted (nor does it
///   certify its prefix), the matching entry is certified by the marker itself, and
///   when no member retains it the merge fails closed.
/// * **Evidence per index** `i <= bound`, member `m` holding entry `e`:
///   (a) `i <= m.commit` (a member's log up to its own commit index is committed);
///   (b) a quorum holds `e` identically (at a committed index two quorums intersect);
///   (c) `m`'s certified entry at `i + 1` (Log Matching: an identical entry at `i + 1`
///   proves an identical prefix). Every certified copy must be identical.
/// * **Fail closed** when `max_commit` lies above every persisted entry and snapshot
///   (a committed suffix is missing), when two members hold conflicting payloads for
///   one `(index, term)`, when certified copies disagree, or when no member holds a
///   certified copy of some committed index — e.g. history only covered by snapshots
///   (recycled WAL prefixes) on every member. A single member's recycled prefix is
///   fine as long as other members still prove that history.
pub fn merge_ha_wal_entries(members: &[MemberLog]) -> Result<Vec<HaEntry>, String> {
    let quorum = (members.len() / 2) + 1;
    let max_commit = members.iter().map(|m| m.commit).max().unwrap_or(0);
    let max_index = members
        .iter()
        .filter_map(|m| m.entries.last_key_value().map(|(i, _)| *i))
        .max()
        .unwrap_or(0);
    let max_snapshot = members
        .iter()
        .filter_map(|m| m.snapshot.map(|(i, _)| i))
        .max()
        .unwrap_or(0);
    if max_commit > max_index.max(max_snapshot) {
        return Err(format!(
            "persisted commit index {max_commit} lies above every persisted entry ({max_index}) \
             and snapshot ({max_snapshot}): committed history is missing"
        ));
    }
    let snapshot_terms = snapshot_marker_terms(members)?;
    let max_term = current_term(members, &snapshot_terms);

    // The entry a quorum holds identically at `idx`, if any.
    let quorum_entry = |idx: u64| -> Option<&HaEntry> {
        let mut candidates: Vec<(&HaEntry, usize)> = Vec::new();
        for m in members {
            if let Some(e) = m.entries.get(&idx) {
                match candidates
                    .iter_mut()
                    .find(|(c, _)| c.term == e.term && c.raw == e.raw)
                {
                    Some((_, n)) => *n += 1,
                    None => candidates.push((e, 1)),
                }
            }
        }
        candidates
            .into_iter()
            .find(|(_, n)| *n >= quorum)
            .map(|(e, _)| e)
    };
    let established = (1..=max_index)
        .rev()
        .find(|&idx| quorum_entry(idx).is_some_and(|e| e.term == max_term))
        .unwrap_or(0);
    let bound = max_commit.max(established);

    // Downward sweep: `certified[m]` = member `m`'s entry at `idx + 1` was certified.
    let mut certified = vec![false; members.len()];
    let mut out: Vec<HaEntry> = Vec::with_capacity(usize::try_from(bound).unwrap_or(0));
    for idx in (1..=bound).rev() {
        let quorum_copy = quorum_entry(idx);
        let snapshot_term = snapshot_terms.get(&idx).copied();
        let mut chosen: Option<&HaEntry> = None;
        let mut contradicted: Option<u64> = None;
        let mut next_certified = vec![false; members.len()];
        for (k, m) in members.iter().enumerate() {
            let Some(e) = m.entries.get(&idx) else {
                continue;
            };
            if let Some(t) = snapshot_term {
                if e.term != t {
                    // Contradicted by a committed snapshot: never emitted, and it
                    // certifies nothing below it either.
                    contradicted = Some(e.term);
                    continue;
                }
            }
            let by_snapshot = snapshot_term == Some(e.term);
            let by_chain = certified.get(k).copied().unwrap_or(false);
            let by_quorum = quorum_copy.is_some_and(|q| m.holds(idx, q));
            if !(idx <= m.commit || by_quorum || by_chain || by_snapshot) {
                continue;
            }
            if let Some(c) = chosen {
                if c.term != e.term || c.raw != e.raw {
                    return Err(format!(
                        "conflicting committed entries at raft index {idx} (terms {} and {})",
                        c.term, e.term
                    ));
                }
            }
            chosen = Some(e);
            if let Some(slot) = next_certified.get_mut(k) {
                *slot = true;
            }
        }
        check_log_matching(members, idx)?;
        let Some(chosen) = chosen else {
            if let (Some(t), Some(bad)) = (snapshot_term, contradicted) {
                return Err(format!(
                    "snapshot marker ({idx}, term {t}) contradicts held entries of term {bad} \
                     and no member retains the committed entry at raft index {idx}"
                ));
            }
            let snapshot_only = members
                .iter()
                .any(|m| m.snapshot.is_some_and(|(s, _)| idx <= s));
            return Err(format!(
                "no member holds a certified copy of committed raft index {idx} \
                 (bound={bound}, max_commit={max_commit}, established={established}{})",
                if snapshot_only {
                    ", history only covered by snapshots"
                } else {
                    ""
                }
            ));
        };
        out.push(chosen.clone());
        certified = next_certified;
    }
    out.reverse();
    Ok(out)
}

/// Snapshot markers are committed evidence: `index -> term`, which every member's
/// marker at that index must agree on.
fn snapshot_marker_terms(members: &[MemberLog]) -> Result<BTreeMap<u64, u64>, String> {
    let mut terms: BTreeMap<u64, u64> = BTreeMap::new();
    for (s_idx, s_term) in members.iter().filter_map(|m| m.snapshot) {
        if let Some(prev) = terms.insert(s_idx, s_term) {
            if prev != s_term {
                return Err(format!(
                    "conflicting snapshot markers at raft index {s_idx} (terms {prev} and {s_term})"
                ));
            }
        }
    }
    Ok(terms)
}

/// The cluster's current term as far as any durable evidence shows:
/// `max(durable hard-state term, highest entry term, highest snapshot term)`.
fn current_term(members: &[MemberLog], snapshot_terms: &BTreeMap<u64, u64>) -> u64 {
    let max_entry_term = members
        .iter()
        .flat_map(|m| m.entries.values().map(|e| e.term))
        .max()
        .unwrap_or(0);
    let max_hard_state_term = members.iter().map(|m| m.hard_state_term).max().unwrap_or(0);
    let max_snapshot_term = snapshot_terms.values().copied().max().unwrap_or(0);
    max_hard_state_term
        .max(max_entry_term)
        .max(max_snapshot_term)
}

/// Raft Log Matching: two members' entries at `idx` with the same term must be
/// identical.
fn check_log_matching(members: &[MemberLog], idx: u64) -> Result<(), String> {
    for (a, ea) in members
        .iter()
        .filter_map(|m| m.entries.get(&idx))
        .enumerate()
    {
        for eb in members
            .iter()
            .filter_map(|m| m.entries.get(&idx))
            .skip(a + 1)
        {
            if ea.term == eb.term && ea.raw != eb.raw {
                return Err(format!(
                    "Raft Log Matching violation at index {idx}, term {}: conflicting payloads across members",
                    ea.term
                ));
            }
        }
    }
    Ok(())
}

fn encode_merged_wal_json(merged: &[HaEntry]) -> Result<String, String> {
    let mut json = String::from("[");
    let mut first = true;
    let fmt_err = |e: std::fmt::Error| format!("format WAL JSON: {e}");
    for entry in merged {
        let payload = entry
            .payload()
            .map_err(|e| format!("decode HA payload at index {}: {e}", entry.index))?;
        let HaPayload::Store(kind) = payload else {
            continue;
        };
        match kind {
            EntryKind::Noop => {}
            EntryKind::Put(p) => {
                if !first {
                    json.push(',');
                }
                first = false;
                let rev = to_etcd(p.mod_rev).get();
                write!(
                    json,
                    "{{\"type\":\"put\",\"rev\":{rev},\"key_b64\":\"{}\",\"value_b64\":\"{}\"}}",
                    base64_encode(&p.key),
                    base64_encode(&p.value),
                )
                .map_err(fmt_err)?;
            }
            EntryKind::Delete { key, mod_rev } => {
                if !first {
                    json.push(',');
                }
                first = false;
                let rev = to_etcd(mod_rev).get();
                write!(
                    json,
                    "{{\"type\":\"delete\",\"rev\":{rev},\"key_b64\":\"{}\"}}",
                    base64_encode(&key),
                )
                .map_err(fmt_err)?;
            }
            EntryKind::Compact { compacted_rev } => {
                if !first {
                    json.push(',');
                }
                first = false;
                let etcd_compact = to_etcd(compacted_rev).get().saturating_add(1);
                write!(json, "{{\"type\":\"compact\",\"rev\":{etcd_compact}}}").map_err(fmt_err)?;
            }
            EntryKind::Batch { rev, ops } => {
                if !first {
                    json.push(',');
                }
                first = false;
                let etcd_rev = to_etcd(rev).get();
                write!(json, "{{\"type\":\"batch\",\"rev\":{etcd_rev},\"ops\":[")
                    .map_err(fmt_err)?;
                for (i, op) in ops.iter().enumerate() {
                    if i > 0 {
                        json.push(',');
                    }
                    match op {
                        BatchMutation::Put(p) => {
                            write!(
                                json,
                                "{{\"op\":\"put\",\"key_b64\":\"{}\",\"value_b64\":\"{}\"}}",
                                base64_encode(&p.key),
                                base64_encode(&p.value),
                            )
                            .map_err(fmt_err)?;
                        }
                        BatchMutation::Delete { key } => {
                            write!(
                                json,
                                "{{\"op\":\"delete\",\"key_b64\":\"{}\"}}",
                                base64_encode(key),
                            )
                            .map_err(fmt_err)?;
                        }
                    }
                }
                json.push_str("]}");
            }
        }
    }
    json.push(']');
    Ok(json)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_char(idx: u8) -> char {
    B64_TABLE.get(usize::from(idx)).copied().unwrap_or(b'A') as char
}

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let chunks = input.chunks_exact(3);
    let rem = chunks.remainder();
    for chunk in chunks {
        let (Some(&b0), Some(&b1), Some(&b2)) = (chunk.first(), chunk.get(1), chunk.get(2)) else {
            continue;
        };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(b64_char(((n >> 18) & 0x3f) as u8));
        out.push(b64_char(((n >> 12) & 0x3f) as u8));
        out.push(b64_char(((n >> 6) & 0x3f) as u8));
        out.push(b64_char((n & 0x3f) as u8));
    }
    match rem {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push(b64_char(((n >> 18) & 0x3f) as u8));
            out.push(b64_char(((n >> 12) & 0x3f) as u8));
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(b64_char(((n >> 18) & 0x3f) as u8));
            out.push(b64_char(((n >> 12) & 0x3f) as u8));
            out.push(b64_char(((n >> 6) & 0x3f) as u8));
            out.push('=');
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rk_raft_store::PutEntry;

    fn put(term: u64, index: u64) -> HaEntry {
        HaEntry::store(
            term,
            index,
            EntryKind::Put(PutEntry {
                key: Bytes::from(format!("/k/{index}")),
                value: Bytes::from(format!("t{term}")),
                create_rev: Revision(1_000_000_000_000 + index),
                mod_rev: Revision(1_000_000_000_000 + index),
                version: 1,
                lease_ttl_secs: None,
            }),
        )
        .unwrap()
    }

    fn member(commit: u64, entries: impl IntoIterator<Item = HaEntry>) -> MemberLog {
        MemberLog {
            commit,
            hard_state_term: 0,
            snapshot: None,
            entries: entries.into_iter().map(|e| (e.index, e)).collect(),
        }
    }

    fn indices(v: &[HaEntry]) -> Vec<(u64, u64)> {
        v.iter().map(|e| (e.index, e.term)).collect()
    }

    /// P1-2: a majority-held entry of an OLD term above `max_commit` may still be
    /// overwritten (Raft Figure 8): never emitted. A current-term majority is.
    #[test]
    fn above_max_commit_old_term_majority_is_not_emitted() {
        let base = || (1..=3).map(|i| put(1, i));
        let members = [
            member(3, base().chain([put(1, 4)])),
            member(3, base().chain([put(1, 4)])),
            member(3, base().chain([put(2, 4)])),
        ];
        let merged = merge_ha_wal_entries(&members).unwrap();
        assert_eq!(indices(&merged), [(1, 1), (2, 1), (3, 1)]);

        // A majority of the highest persisted term establishes its own commit.
        let members = [
            member(3, base().chain([put(2, 4), put(2, 5)])),
            member(3, base().chain([put(2, 4), put(2, 5)])),
            member(3, base()),
        ];
        let merged = merge_ha_wal_entries(&members).unwrap();
        assert_eq!(merged.len(), 5);
        assert_eq!(merged.last().map(|e| (e.index, e.term)), Some((5, 2)));
    }

    /// P1-2: a lone uncommitted entry at a committed index is never preferred over
    /// the certified copy, and conflicting certified copies fail closed.
    #[test]
    fn committed_index_uses_certified_copies_only() {
        let base = || (1..=3).map(|i| put(1, i));
        let members = [
            member(3, base().chain([put(1, 4)])),
            member(5, base().chain([put(2, 4), put(2, 5)])),
            member(3, base()),
        ];
        let merged = merge_ha_wal_entries(&members).unwrap();
        assert_eq!(indices(&merged)[3..], [(4, 2), (5, 2)]);

        let members = [
            member(4, base().chain([put(1, 4)])),
            member(4, base().chain([put(2, 4)])),
            member(3, base()),
        ];
        let err = merge_ha_wal_entries(&members).unwrap_err();
        assert!(err.contains("conflicting committed entries"), "{err}");
    }

    /// P2-3: a persisted commit index above every persisted entry and snapshot means
    /// a committed suffix is missing: fail closed instead of truncating.
    #[test]
    fn missing_committed_suffix_fails_closed() {
        let members = [
            member(10, (1..=8).map(|i| put(1, i))),
            member(8, (1..=8).map(|i| put(1, i))),
            member(8, (1..=8).map(|i| put(1, i))),
        ];
        let err = merge_ha_wal_entries(&members).unwrap_err();
        assert!(err.contains("committed history is missing"), "{err}");
    }

    /// P2-3: one member whose WAL recycled its prefix (it restarted from a snapshot)
    /// is fine while the others still prove that history; when every member lost it,
    /// reconstruction fails closed instead of emitting a partial history.
    #[test]
    fn one_recycled_wal_uses_surviving_evidence_and_all_recycled_fails_closed() {
        let recycled = MemberLog {
            commit: 10,
            hard_state_term: 1,
            snapshot: Some((5, 1)),
            entries: (6..=10).map(|i| (i, put(1, i))).collect(),
        };
        let full = || member(10, (1..=10).map(|i| put(1, i)));
        let merged = merge_ha_wal_entries(&[recycled.clone(), full(), full()]).unwrap();
        assert_eq!(merged.len(), 10);
        assert_eq!(merged.first().map(|e| e.index), Some(1));

        let err =
            merge_ha_wal_entries(&[recycled.clone(), recycled.clone(), recycled]).unwrap_err();
        assert!(err.contains("committed raft index 5"), "{err}");
        assert!(err.contains("snapshots"), "{err}");
    }

    /// P2-3: a follower that installed a snapshot of another term only presents the
    /// post-snapshot log; merge then relies on the leader's certified history.
    #[test]
    fn snapshot_term_conflict_member_contributes_only_its_suffix() {
        let installed = MemberLog {
            commit: 6,
            hard_state_term: 2,
            snapshot: Some((4, 2)),
            entries: [(5, put(2, 5)), (6, put(2, 6))].into_iter().collect(),
        };
        let leader = || {
            member(
                6,
                (1..=3)
                    .map(|i| put(1, i))
                    .chain([put(2, 4), put(2, 5), put(2, 6)]),
            )
        };
        let merged = merge_ha_wal_entries(&[installed, leader(), leader()]).unwrap();
        assert_eq!(
            indices(&merged),
            [(1, 1), (2, 1), (3, 1), (4, 2), (5, 2), (6, 2)]
        );
    }

    /// P1-3 (a): a durable hard-state term above every surviving entry term is the
    /// current term: an older-term majority above `max_commit` may still be
    /// overwritten by that term's leader, so it is never emitted.
    #[test]
    fn hard_state_term_blocks_stale_term_extension_above_max_commit() {
        let base = || (1..=3).map(|i| put(1, i)).chain([put(2, 4), put(2, 5)]);
        let mut members = [member(3, base()), member(3, base()), member(3, base())];
        // Without the hard state, term 2 is the highest term: `5` is established.
        assert_eq!(merge_ha_wal_entries(&members).unwrap().len(), 5);
        // A member voted in term 3 (no term-3 entry survived): only `max_commit` holds.
        if let Some(m) = members.get_mut(2) {
            m.hard_state_term = 3;
        }
        let merged = merge_ha_wal_entries(&members).unwrap();
        assert_eq!(indices(&merged), [(1, 1), (2, 1), (3, 1)]);
    }

    /// P1-3 (b): a snapshot `(4, term 2)` is committed evidence at index 4 even though
    /// its holder kept no entry there; two members holding `(4, term 1)` (a quorum)
    /// are contradicted, so the merge fails closed instead of emitting the term-1 entry.
    #[test]
    fn snapshot_term_contradicting_a_quorum_entry_fails_closed() {
        let installed = MemberLog {
            commit: 4,
            hard_state_term: 2,
            snapshot: Some((4, 2)),
            entries: BTreeMap::new(),
        };
        let stale = || member(3, (1..=4).map(|i| put(1, i)));
        let err = merge_ha_wal_entries(&[installed.clone(), stale(), stale()]).unwrap_err();
        assert!(err.contains("snapshot marker (4, term 2)"), "{err}");
        assert!(err.contains("term 1"), "{err}");

        // A member retaining the matching `(4, term 2)` entry proves the history.
        let leader = member(3, (1..=3).map(|i| put(1, i)).chain([put(2, 4)]));
        let merged = merge_ha_wal_entries(&[installed, leader, stale()]).unwrap();
        assert_eq!(indices(&merged), [(1, 1), (2, 1), (3, 1), (4, 2)]);
    }

    #[test]
    fn delay_store_counts_delays_and_never_resets_on_unreadable_control() {
        let dir = std::env::temp_dir().join(format!("rk-delay-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let ctl = dir.join("n1.ms");
        let telemetry = Arc::new(FaultTelemetry::default());
        let geo = Geometry {
            segment_len: 64 * 1024,
            slots: 2,
        };
        let mut store = DelayBlockStore::with_telemetry(
            rk_wal::MemStore::new(geo).unwrap(),
            Some(ctl.clone()),
            Arc::clone(&telemetry),
        );
        let block = vec![0u8; 4096];
        // Absent control file: no delay, no error.
        store.write_durable(0, 0, &block).unwrap();
        assert_eq!(
            (telemetry.delayed_writes(), telemetry.control_errors()),
            (0, 0)
        );
        std::fs::write(&ctl, "2\n").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        store.write_durable(0, 4096, &block).unwrap();
        assert_eq!(telemetry.delayed_writes(), 1);
        assert_eq!(telemetry.delayed_ms(), 2);
        // Garbage keeps the last valid delay and is counted.
        std::fs::write(&ctl, "not-a-number").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        store.write_durable(0, 8192, &block).unwrap();
        assert_eq!(telemetry.delayed_writes(), 2);
        assert_eq!(telemetry.control_errors(), 1);
        std::fs::write(&ctl, "0").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        store.write_durable(0, 12288, &block).unwrap();
        assert_eq!(telemetry.delayed_writes(), 2);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn base64_roundtrip_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"\x00\xff"), "AP8=");
    }
}
