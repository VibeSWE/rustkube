//! Real 3-node loopback-TCP + `fdatasync` WAL benchmark engine for `raft-rs` (`raft 0.7.0`).
//!
//! Uses `raft::RawNode::advance_append_async` + `on_persist_ready` so the leader sends
//! `ready.messages()` (`MsgAppend`, `MsgHeartbeat`) **immediately in parallel** with writing
//! its local WAL batch (`fdatasync`), while `ready.persisted_messages()` (votes, follower
//! `MsgAppendResponse`) wait strictly until local `fdatasync` finishes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prost::Message as ProstMessage;
use raft::eraftpb::{
    ConfState, Entry, EntryType, HardState, Message as RaftMessage, MessageType, Snapshot,
};
use raft::{Config as RaftConfig, RawNode, StateRole, Storage, StorageError};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::net::{
    INBOUND_READ_TIMEOUT, NetDelayInjector, NetDelayProfile, read_frame, write_frame,
};
use crate::wal::{AsyncDiskWal, WalControl, append_framed_record};

/// Node identifier used by the `raft-rs` engine (`1`, `2`, or `3`).
pub type NodeId = u64;

/// Default bounded timeout for [`RaftRsNodeHandle::propose_kv`] so proposals never hang forever.
pub const DEFAULT_PROPOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Dual latency observation for one committed write in `raft-rs`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RaftRsWriteTiming {
    /// Time (µs) until 2/3 quorum durability (`raft_log.committed >= idx`).
    /// Under a leader disk stall, Followers 1+2 form quorum BEFORE leader's WAL finishes.
    pub quorum_commit_us: u64,
    /// End-to-end client apply latency (µs): time until `raft-rs` delivers the entry in
    /// `ready.committed_entries()` (gated on `min(committed, persisted)`) AND inserts `(key, value)`
    /// into the local `BTreeMap<String, Vec<u8>>` KV state machine.
    pub local_apply_us: u64,
    /// Raft log index assigned to this write.
    pub log_index: u64,
}

/// Snapshot of a `raft-rs` node's consensus and KV state-machine status.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RaftRsStatus {
    /// Node ID.
    pub id: NodeId,
    /// Current Raft term.
    pub term: u64,
    /// Current leader ID (`0` if unknown).
    pub leader_id: NodeId,
    /// Whether this node is currently the leader.
    pub is_leader: bool,
    /// Highest committed index (`raft_log.committed`).
    pub committed_index: u64,
    /// Highest applied index.
    pub applied_index: u64,
    /// Number of keys currently stored in the node's KV state machine.
    pub kv_len: usize,
}

/// Compact binary encoding of a `raft-rs` KV proposal:
/// `[proposal_id: u64 LE][seq: u64 LE][key_len: u32 LE][val_len: u32 LE][key utf8][val bytes]`.
fn encode_kv_entry(proposal_id: u64, seq: u64, key: &str, value: &[u8]) -> Result<Vec<u8>, String> {
    let key_len = u32::try_from(key.len()).map_err(|_| "kv key length overflows u32".to_owned())?;
    let val_len =
        u32::try_from(value.len()).map_err(|_| "kv value length overflows u32".to_owned())?;
    let mut out = Vec::with_capacity(24 + key.len() + value.len());
    out.extend_from_slice(&proposal_id.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(&val_len.to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(value);
    Ok(out)
}

fn decode_kv_entry(data: &[u8]) -> Option<(u64, u64, String, Vec<u8>)> {
    if data.len() < 24 {
        return None;
    }
    let proposal_id = u64::from_le_bytes(data.get(0..8)?.try_into().ok()?);
    let seq = u64::from_le_bytes(data.get(8..16)?.try_into().ok()?);
    let key_len = u32::from_le_bytes(data.get(16..20)?.try_into().ok()?) as usize;
    let val_len = u32::from_le_bytes(data.get(20..24)?.try_into().ok()?) as usize;
    let key_end = 24usize.checked_add(key_len)?;
    let val_end = key_end.checked_add(val_len)?;
    if data.len() != val_end {
        return None;
    }
    let key = String::from_utf8(data.get(24..key_end)?.to_vec()).ok()?;
    let val = data.get(key_end..val_end)?.to_vec();
    Some((proposal_id, seq, key, val))
}

/// Validates that an inbound TCP `RaftMessage` is addressed to `self_id`, comes from a configured
/// remote peer in `known_peers`, and carries a known remote peer `MessageType` (rejecting
/// local-only triggers such as `MsgHup`).
fn is_valid_inbound_peer_msg(
    self_id: NodeId,
    known_peers: &BTreeSet<NodeId>,
    msg: &RaftMessage,
) -> bool {
    if msg.to != self_id || msg.from == 0 || msg.from == self_id || !known_peers.contains(&msg.from)
    {
        return false;
    }
    let Some(msg_type) = MessageType::from_i32(msg.msg_type) else {
        return false;
    };
    !matches!(
        msg_type,
        MessageType::MsgHup | MessageType::MsgBeat | MessageType::MsgCheckQuorum
    )
}

/// In-memory `raft::Storage` implementation paired with [`AsyncDiskWal`] for real `fdatasync`.
#[derive(Clone)]
pub struct SpikeRaftStorage {
    inner: Arc<Mutex<StorageInner>>,
}

struct StorageInner {
    hard_state: HardState,
    conf_state: ConfState,
    entries: Vec<Entry>,
    snapshot: Snapshot,
}

impl SpikeRaftStorage {
    /// Creates a storage initialized with voters `voters` at term 0.
    #[must_use]
    pub fn new_with_voters(voters: &[u64]) -> Self {
        let conf_state = ConfState {
            voters: voters.to_vec(),
            ..ConfState::default()
        };
        let dummy = Entry::default();
        Self {
            inner: Arc::new(Mutex::new(StorageInner {
                hard_state: HardState::default(),
                conf_state,
                entries: vec![dummy],
                snapshot: Snapshot::default(),
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StorageInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Updates cached `HardState` in memory.
    pub fn set_hard_state(&self, hs: HardState) {
        self.lock().hard_state = hs;
    }

    /// Appends `ents` into the in-memory log cache (truncating any conflicting tail).
    pub fn append_entries(&self, ents: &[Entry]) {
        let Some(first_new) = ents.first() else {
            return;
        };
        let mut g = self.lock();
        let first_idx = g.entries[0].index + 1;
        let last_new_idx = first_new.index + ents.len() as u64 - 1;
        if last_new_idx < first_idx {
            return;
        }
        let start = if first_new.index < first_idx {
            (first_idx - first_new.index) as usize
        } else {
            0
        };
        let offset = (first_new.index + start as u64 - g.entries[0].index) as usize;
        if offset < g.entries.len() {
            g.entries.truncate(offset);
        }
        g.entries.extend_from_slice(&ents[start..]);
    }

    /// Applies an incoming snapshot to storage.
    pub fn apply_snapshot(&self, snap: Snapshot) {
        let mut g = self.lock();
        let meta = snap.get_metadata();
        g.conf_state = meta.get_conf_state().clone();
        let dummy = Entry {
            index: meta.index,
            term: meta.term,
            ..Entry::default()
        };
        g.entries.clear();
        g.entries.push(dummy);
        g.snapshot = snap;
    }
}

impl Storage for SpikeRaftStorage {
    fn initial_state(&self) -> raft::Result<raft::RaftState> {
        let g = self.lock();
        Ok(raft::RaftState {
            hard_state: g.hard_state.clone(),
            conf_state: g.conf_state.clone(),
        })
    }

    fn entries(
        &self,
        low: u64,
        high: u64,
        max_size: impl Into<Option<u64>>,
        _context: raft::GetEntriesContext,
    ) -> raft::Result<Vec<Entry>> {
        let g = self.lock();
        let offset = g.entries[0].index;
        if low <= offset {
            return Err(raft::Error::Store(StorageError::Compacted));
        }
        let last = offset + g.entries.len() as u64 - 1;
        if high > last + 1 {
            return Err(raft::Error::Store(StorageError::Unavailable));
        }
        let lo = (low - offset) as usize;
        let hi = (high - offset) as usize;
        let mut ents = g.entries[lo..hi].to_vec();
        if let Some(limit) = max_size.into() {
            let mut total = 0_u64;
            let mut keep = 0_usize;
            for ent in &ents {
                total = total.saturating_add(ent.encoded_len() as u64);
                keep += 1;
                if total > limit && keep > 1 {
                    keep -= 1;
                    break;
                }
            }
            ents.truncate(keep);
        }
        Ok(ents)
    }

    fn term(&self, idx: u64) -> raft::Result<u64> {
        let g = self.lock();
        let offset = g.entries[0].index;
        if idx < offset {
            return Err(raft::Error::Store(StorageError::Compacted));
        }
        let pos = (idx - offset) as usize;
        g.entries
            .get(pos)
            .map(|e| e.term)
            .ok_or(raft::Error::Store(StorageError::Unavailable))
    }

    fn first_index(&self) -> raft::Result<u64> {
        Ok(self.lock().entries[0].index + 1)
    }

    fn last_index(&self) -> raft::Result<u64> {
        let g = self.lock();
        Ok(g.entries[0].index + g.entries.len() as u64 - 1)
    }

    fn snapshot(&self, _request_index: u64, _to: u64) -> raft::Result<Snapshot> {
        Ok(self.lock().snapshot.clone())
    }
}

enum NodeEvent {
    PeerMsg(Box<RaftMessage>),
    ProposeKv {
        seq: u64,
        key: String,
        value: Vec<u8>,
        reply: oneshot::Sender<Result<RaftRsWriteTiming, String>>,
    },
    Status(oneshot::Sender<RaftRsStatus>),
    GetKv {
        key: String,
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    Shutdown,
}

struct PendingProposal {
    proposal_id: u64,
    started_at: Instant,
    quorum_commit_us: Option<u64>,
    reply: oneshot::Sender<Result<RaftRsWriteTiming, String>>,
}

struct PendingPersist {
    rd_number: u64,
    wal_rx: oneshot::Receiver<Result<u64, String>>,
    persisted_msgs: Vec<RaftMessage>,
}

/// Persistent outbound TCP sender for one peer with configurable RTT + jitter.
struct PeerOutbound {
    tx: mpsc::Sender<RaftMessage>,
    task: tokio::task::JoinHandle<()>,
}

impl PeerOutbound {
    fn spawn(addr: String, delay: Arc<NetDelayInjector>) -> Self {
        let (tx, mut rx) = mpsc::channel::<RaftMessage>(1024);
        let task = tokio::spawn(async move {
            let mut stream: Option<TcpStream> = None;
            while let Some(msg) = rx.recv().await {
                let mut buf = Vec::with_capacity(msg.encoded_len());
                if msg.encode(&mut buf).is_err() {
                    continue;
                }
                delay.delay_one_way().await;
                let mut sent = false;
                for _ in 0..2 {
                    if stream.is_none() {
                        if let Ok(s) = TcpStream::connect(&addr).await {
                            let _ = s.set_nodelay(true);
                            stream = Some(s);
                        }
                    }
                    if let Some(s) = &mut stream {
                        if write_frame(s, &buf).await.is_ok() {
                            sent = true;
                            break;
                        }
                        stream = None;
                    }
                }
                let _ = sent;
            }
        });
        Self { tx, task }
    }

    fn send(&self, msg: RaftMessage) {
        let _ = self.tx.try_send(msg);
    }

    async fn stop(self) {
        let Self { tx, mut task } = self;
        drop(tx);
        if tokio::time::timeout(Duration::from_millis(200), &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}

/// Handle to one running `raft-rs` node.
pub struct RaftRsNodeHandle {
    /// Node ID (`1`, `2`, or `3`).
    pub id: NodeId,
    /// Bound peer TCP address.
    pub addr: SocketAddr,
    /// Shared WAL fault/telemetry control.
    pub wal_control: Arc<WalControl>,
    wal: Arc<AsyncDiskWal>,
    ev_tx: mpsc::Sender<NodeEvent>,
    task: Option<tokio::task::JoinHandle<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
    server_shutdown: Option<broadcast::Sender<()>>,
}

impl RaftRsNodeHandle {
    /// Starts one `raft-rs` node bound to `listener` with peer addresses `peers`.
    pub fn start_with_listener(
        id: NodeId,
        listener: TcpListener,
        peers: BTreeMap<NodeId, String>,
        wal_path: &Path,
        delay: &Arc<NetDelayInjector>,
    ) -> Result<Self, String> {
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;
        let wal_control = WalControl::new();
        let wal = Arc::new(
            AsyncDiskWal::open(wal_path, Arc::clone(&wal_control))
                .map_err(|e| format!("open wal: {e}"))?,
        );
        let voters: Vec<u64> = peers.keys().copied().collect();
        let storage = SpikeRaftStorage::new_with_voters(&voters);

        // Match `openraft` timing identically: 50 ms tick => 100 ms heartbeat, 500–1000 ms election.
        let cfg = RaftConfig {
            id,
            heartbeat_tick: 2,
            election_tick: 10,
            min_election_tick: 10,
            max_election_tick: 20,
            check_quorum: true,
            pre_vote: true,
            max_size_per_msg: 1024 * 1024,
            max_inflight_msgs: 256,
            ..RaftConfig::default()
        };
        cfg.validate()
            .map_err(|e| format!("raft-rs config invalid: {e}"))?;
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let raw_node = RawNode::new(&cfg, storage.clone(), &logger)
            .map_err(|e| format!("RawNode::new failed: {e}"))?;

        let (ev_tx, ev_rx) = mpsc::channel(2048);
        let (server_shutdown, _) = broadcast::channel(1);
        let inbound_tx = ev_tx.clone();
        let server_task = spawn_inbound_server(listener, inbound_tx, server_shutdown.clone());

        let mut peer_senders = BTreeMap::new();
        for (peer_id, peer_addr) in peers {
            if peer_id != id {
                peer_senders.insert(peer_id, PeerOutbound::spawn(peer_addr, Arc::clone(delay)));
            }
        }

        let task = tokio::spawn(run_node_loop(
            id,
            raw_node,
            storage,
            Arc::clone(&wal),
            peer_senders,
            ev_rx,
        ));

        Ok(Self {
            id,
            addr,
            wal_control,
            wal,
            ev_tx,
            task: Some(task),
            server_task: Some(server_task),
            server_shutdown: Some(server_shutdown),
        })
    }

    /// Queries current status from the node's Raft event loop.
    pub async fn status(&self) -> Result<RaftRsStatus, String> {
        let (tx, rx) = oneshot::channel();
        self.ev_tx
            .send(NodeEvent::Status(tx))
            .await
            .map_err(|_| "node loop closed".to_owned())?;
        rx.await.map_err(|_| "status reply dropped".to_owned())
    }

    /// Queries the current value for `key` from the node's KV state machine.
    pub async fn kv_get(&self, key: impl Into<String>) -> Result<Option<Vec<u8>>, String> {
        let (tx, rx) = oneshot::channel();
        self.ev_tx
            .send(NodeEvent::GetKv {
                key: key.into(),
                reply: tx,
            })
            .await
            .map_err(|_| "node loop closed".to_owned())?;
        rx.await.map_err(|_| "kv_get reply dropped".to_owned())
    }

    /// Proposes a keyed KV write (`seq`, `key`, `value`) to this node (must be leader) with a
    /// single total deadline (`timeout`) covering both event-channel enqueue and commit/apply reply.
    pub async fn propose_kv_timeout(
        &self,
        seq: u64,
        key: String,
        value: Vec<u8>,
        timeout: Duration,
    ) -> Result<RaftRsWriteTiming, String> {
        let (tx, rx) = oneshot::channel();
        let ev_tx = &self.ev_tx;
        let fut = async move {
            ev_tx
                .send(NodeEvent::ProposeKv {
                    seq,
                    key,
                    value,
                    reply: tx,
                })
                .await
                .map_err(|_| "node loop closed".to_owned())?;
            rx.await
                .map_err(|_| "propose reply dropped (node halted or shut down)".to_owned())?
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(format!(
                "propose timed out after {} ms",
                timeout.as_millis()
            )),
        }
    }

    /// Proposes a keyed KV write (`seq`, `key`, `value`) using [`DEFAULT_PROPOSE_TIMEOUT`].
    pub async fn propose_kv(
        &self,
        seq: u64,
        key: String,
        value: Vec<u8>,
    ) -> Result<RaftRsWriteTiming, String> {
        self.propose_kv_timeout(seq, key, value, DEFAULT_PROPOSE_TIMEOUT)
            .await
    }

    /// Proposes a raw value payload under key `"k-0"` using [`DEFAULT_PROPOSE_TIMEOUT`].
    pub async fn propose(&self, payload: Vec<u8>) -> Result<RaftRsWriteTiming, String> {
        self.propose_kv(0, "k-0".to_owned(), payload).await
    }

    /// Gracefully stops the node, closes every inbound/outbound TCP task, and shuts down the WAL.
    pub async fn shutdown(&mut self) {
        let _ = self.ev_tx.send(NodeEvent::Shutdown).await;
        if let Some(tx) = self.server_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.task.take() {
            let _ = h.await;
        }
        if let Some(h) = self.server_task.take() {
            let _ = h.await;
        }
        self.wal.shutdown().await;
    }
}

fn spawn_inbound_server(
    listener: TcpListener,
    ev_tx: mpsc::Sender<NodeEvent>,
    shutdown_tx: broadcast::Sender<()>,
) -> tokio::task::JoinHandle<()> {
    let mut accept_shutdown = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let mut conn_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        loop {
            conn_tasks.retain(|h| !h.is_finished());
            tokio::select! {
                _ = accept_shutdown.recv() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let tx = ev_tx.clone();
                    let mut conn_shutdown = shutdown_tx.subscribe();
                    let handle = tokio::spawn(async move {
                        loop {
                            let frame = tokio::select! {
                                _ = conn_shutdown.recv() => break,
                                res = tokio::time::timeout(INBOUND_READ_TIMEOUT, read_frame(&mut stream)) => {
                                    match res {
                                        Ok(Ok(Some(bytes))) => bytes,
                                        _ => break,
                                    }
                                }
                            };
                            if let Ok(msg) = RaftMessage::decode(frame.as_slice()) {
                                if tx.send(NodeEvent::PeerMsg(Box::new(msg))).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    conn_tasks.push(handle);
                }
            }
        }
        for handle in conn_tasks {
            handle.abort();
            let _ = handle.await;
        }
    })
}

struct NodeLoopState {
    id: NodeId,
    raw_node: RawNode<SpikeRaftStorage>,
    storage: SpikeRaftStorage,
    wal: Arc<AsyncDiskWal>,
    known_peers: BTreeSet<NodeId>,
    peer_senders: BTreeMap<NodeId, PeerOutbound>,
    pending_persists: VecDeque<PendingPersist>,
    pending_proposals: BTreeMap<u64, PendingProposal>,
    kv: BTreeMap<String, Vec<u8>>,
    applied_index: u64,
    last_term: u64,
    next_prop_seq: u64,
}

impl NodeLoopState {
    fn fail_all_proposals(&mut self, reason: &str) {
        let orphaned = std::mem::take(&mut self.pending_proposals);
        for (_, prop) in orphaned {
            let _ = prop.reply.send(Err(reason.to_owned()));
        }
    }

    fn check_leadership_and_term(&mut self) {
        let cur_term = self.raw_node.raft.term;
        let is_leader = self.raw_node.raft.state == StateRole::Leader;
        if !is_leader || cur_term != self.last_term {
            if !self.pending_proposals.is_empty() {
                let reason = format!(
                    "node {} lost leadership or term changed ({} -> {})",
                    self.id, self.last_term, cur_term
                );
                self.fail_all_proposals(&reason);
            }
            self.last_term = cur_term;
        }
    }

    fn record_quorum_commits(&mut self) {
        let committed = self.raw_node.raft.raft_log.committed;
        for (&idx, prop) in &mut self.pending_proposals {
            if idx <= committed && prop.quorum_commit_us.is_none() {
                prop.quorum_commit_us = Some(prop.started_at.elapsed().as_micros() as u64);
            }
        }
    }

    fn handle_event(&mut self, ev: NodeEvent) -> bool {
        match ev {
            NodeEvent::PeerMsg(msg) => {
                if !is_valid_inbound_peer_msg(self.id, &self.known_peers, &msg) {
                    return false;
                }
                let _ = self.raw_node.step(*msg);
                self.check_leadership_and_term();
                self.record_quorum_commits();
                false
            }
            NodeEvent::ProposeKv {
                seq,
                key,
                value,
                reply,
            } => {
                if self.raw_node.raft.state != StateRole::Leader {
                    let _ = reply.send(Err(format!("node {} is not leader", self.id)));
                    return false;
                }
                self.next_prop_seq = self.next_prop_seq.wrapping_add(1);
                let proposal_id = (self.id << 48) | (self.next_prop_seq & 0x0000_FFFF_FFFF_FFFF);
                let encoded = match encode_kv_entry(proposal_id, seq, &key, &value) {
                    Ok(buf) => buf,
                    Err(err) => {
                        let _ = reply.send(Err(err));
                        return false;
                    }
                };
                let started_at = Instant::now();
                let before_idx = self.raw_node.raft.raft_log.last_index();
                match self.raw_node.propose(Vec::new(), encoded) {
                    Ok(()) => {
                        let assigned = self.raw_node.raft.raft_log.last_index();
                        if assigned > before_idx {
                            if let Some(prev) = self.pending_proposals.insert(
                                assigned,
                                PendingProposal {
                                    proposal_id,
                                    started_at,
                                    quorum_commit_us: None,
                                    reply,
                                },
                            ) {
                                let _ = prev.reply.send(Err(format!(
                                    "proposal {} superseded at index {assigned}",
                                    prev.proposal_id
                                )));
                            }
                        } else {
                            let _ = reply.send(Err("proposal did not append log entry".to_owned()));
                        }
                    }
                    Err(err) => {
                        let _ = reply.send(Err(format!("raft-rs propose failed: {err}")));
                    }
                }
                false
            }
            NodeEvent::Status(reply) => {
                let status = RaftRsStatus {
                    id: self.id,
                    term: self.raw_node.raft.term,
                    leader_id: self.raw_node.raft.leader_id,
                    is_leader: self.raw_node.raft.state == StateRole::Leader,
                    committed_index: self.raw_node.raft.raft_log.committed,
                    applied_index: self.applied_index,
                    kv_len: self.kv.len(),
                };
                let _ = reply.send(status);
                false
            }
            NodeEvent::GetKv { key, reply } => {
                let _ = reply.send(self.kv.get(&key).cloned());
                false
            }
            NodeEvent::Shutdown => true,
        }
    }

    fn apply_committed_entries(&mut self, entries: Vec<Entry>) {
        let prev_applied = self.applied_index;
        for entry in entries {
            self.applied_index = self.applied_index.max(entry.index);
            if entry.get_entry_type() == EntryType::EntryConfChange {
                if let Some(prop) = self.pending_proposals.remove(&entry.index) {
                    let _ = prop.reply.send(Err(format!(
                        "proposal {} at index {} superseded by conf change",
                        prop.proposal_id, entry.index
                    )));
                }
                continue;
            }
            let decoded_prop_id = if entry.data.is_empty() {
                None
            } else if let Some((prop_id, _seq, key, value)) = decode_kv_entry(&entry.data) {
                // Execute the exact same keyed KV insert as `openraft` before completing client reply.
                self.kv.insert(key, value);
                Some(prop_id)
            } else {
                None
            };
            if let Some(prop) = self.pending_proposals.remove(&entry.index) {
                if decoded_prop_id == Some(prop.proposal_id) {
                    let local_apply_us = prop.started_at.elapsed().as_micros() as u64;
                    let quorum_commit_us = prop.quorum_commit_us.unwrap_or(local_apply_us);
                    let _ = prop.reply.send(Ok(RaftRsWriteTiming {
                        quorum_commit_us,
                        local_apply_us,
                        log_index: entry.index,
                    }));
                } else {
                    let _ = prop.reply.send(Err(format!(
                        "proposal {} at index {} superseded by entry {:?}",
                        prop.proposal_id, entry.index, decoded_prop_id
                    )));
                }
            }
        }
        if self.applied_index > prev_applied {
            self.raw_node.advance_apply_to(self.applied_index);
        }
    }

    /// Drains all `Ready` batches from `RawNode`. Returns `Err(reason)` if WAL framing/encoding
    /// fails so the node halts immediately without advancing persistence state.
    fn drain_ready(&mut self) -> Result<(), String> {
        while self.raw_node.has_ready() {
            self.check_leadership_and_term();
            self.record_quorum_commits();
            let mut rd = self.raw_node.ready();
            let rd_number = rd.number();

            // 1. PARALLEL NETWORK REPLICATION: send leader AppendEntries & Heartbeats BEFORE disk.
            let immediate_msgs = rd.take_messages();
            send_messages(&self.peer_senders, immediate_msgs);

            // 2. Apply any committed entries ready to execute on the KV state machine.
            let committed_entries = rd.take_committed_entries();
            self.apply_committed_entries(committed_entries);

            // 3. Persist snapshot / entries / HardState to the real `fdatasync` WAL asynchronously.
            let mut wal_batch = Vec::new();
            let mut needs_sync = false;

            if !rd.snapshot().is_empty() {
                let snap = rd.snapshot().clone();
                let snap_index = snap.get_metadata().index;
                let mut buf = Vec::with_capacity(snap.encoded_len());
                snap.encode(&mut buf)
                    .map_err(|e| format!("PersistFailed: snapshot encode failed: {e}"))?;
                append_framed_record(&mut wal_batch, &buf)
                    .map_err(|e| format!("PersistFailed: snapshot WAL frame failed: {e}"))?;
                needs_sync = true;
                self.storage.apply_snapshot(snap);
                self.applied_index = self.applied_index.max(snap_index);
                let superseded: Vec<u64> = self
                    .pending_proposals
                    .range(..=snap_index)
                    .map(|(&idx, _)| idx)
                    .collect();
                for idx in superseded {
                    if let Some(prop) = self.pending_proposals.remove(&idx) {
                        let _ = prop.reply.send(Err(format!(
                            "proposal {} at index {idx} superseded by snapshot at {snap_index}",
                            prop.proposal_id
                        )));
                    }
                }
            }

            if !rd.entries().is_empty() {
                for ent in rd.entries() {
                    let mut buf = Vec::with_capacity(ent.encoded_len());
                    ent.encode(&mut buf)
                        .map_err(|e| format!("PersistFailed: entry encode failed: {e}"))?;
                    append_framed_record(&mut wal_batch, &buf)
                        .map_err(|e| format!("PersistFailed: entry WAL frame failed: {e}"))?;
                }
                self.storage.append_entries(rd.entries());
                needs_sync = true;
            }

            if let Some(hs) = rd.hs() {
                self.storage.set_hard_state(hs.clone());
                // Per Raft paper Fig. 2 and `raft-rs` `Ready::must_sync()`, `HardState.commit`
                // is volatile and reconstructed on replay. Only encode & sync `HardState` to the
                // WAL when `rd.must_sync()` is true (term/vote change, or piggybacked alongside
                // entries/snapshot), never encoding a commit-only `HardState` just to discard it.
                if rd.must_sync() {
                    let mut buf = Vec::with_capacity(hs.encoded_len());
                    hs.encode(&mut buf)
                        .map_err(|e| format!("PersistFailed: hard_state encode failed: {e}"))?;
                    append_framed_record(&mut wal_batch, &buf)
                        .map_err(|e| format!("PersistFailed: hard_state WAL frame failed: {e}"))?;
                    needs_sync = true;
                }
            }

            let persisted_msgs = rd.take_persisted_messages();

            // Advance immediately WITHOUT blocking the Raft event loop on disk.
            self.raw_node.advance_append_async(rd);

            if needs_sync {
                let wal_rx = self.wal.submit_framed(wal_batch);
                self.pending_persists.push_back(PendingPersist {
                    rd_number,
                    wal_rx,
                    persisted_msgs,
                });
            } else if self.pending_persists.is_empty() {
                send_messages(&self.peer_senders, persisted_msgs);
                self.raw_node.on_persist_ready(rd_number);
            } else {
                // Preserve strict FIFO ordering behind an already-in-flight WAL sync.
                let (tx, rx) = oneshot::channel();
                let _ = tx.send(Ok(0));
                self.pending_persists.push_back(PendingPersist {
                    rd_number,
                    wal_rx: rx,
                    persisted_msgs,
                });
            }
        }
        Ok(())
    }
}

async fn run_node_loop(
    id: NodeId,
    raw_node: RawNode<SpikeRaftStorage>,
    storage: SpikeRaftStorage,
    wal: Arc<AsyncDiskWal>,
    peer_senders: BTreeMap<NodeId, PeerOutbound>,
    mut ev_rx: mpsc::Receiver<NodeEvent>,
) {
    let mut tick_interval = tokio::time::interval(Duration::from_millis(50));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let initial_term = raw_node.raft.term;
    let known_peers: BTreeSet<NodeId> = peer_senders.keys().copied().collect();
    let mut state = NodeLoopState {
        id,
        raw_node,
        storage,
        wal,
        known_peers,
        peer_senders,
        pending_persists: VecDeque::new(),
        pending_proposals: BTreeMap::new(),
        kv: BTreeMap::new(),
        applied_index: 0,
        last_term: initial_term,
        next_prop_seq: 0,
    };

    let halt_reason: String = loop {
        let next_wal_ready = async {
            if let Some(front) = state.pending_persists.front_mut() {
                let res = (&mut front.wal_rx).await;
                Some(res)
            } else {
                std::future::pending::<Option<Result<Result<u64, String>, oneshot::error::RecvError>>>()
                    .await
            }
        };

        tokio::select! {
            biased;
            Some(wal_res) = next_wal_ready => {
                if let Some(done) = state.pending_persists.pop_front() {
                    match wal_res {
                        Ok(Ok(_)) => {
                            send_messages(&state.peer_senders, done.persisted_msgs);
                            state.raw_node.on_persist_ready(done.rd_number);
                        }
                        Ok(Err(err_msg)) => {
                            // CRITICAL DURABILITY INVARIANT: never drop a failed Ready or advance
                            // `on_persist_ready` after a WAL persistence error. Halt immediately!
                            break format!("PersistFailed: node {id} WAL persist failed: {err_msg}");
                        }
                        Err(_) => {
                            break format!("PersistFailed: node {id} WAL completion channel dropped");
                        }
                    }
                    if let Err(err) = state.drain_ready() {
                        break err;
                    }
                }
            }
            _ = tick_interval.tick() => {
                state.raw_node.tick();
                state.check_leadership_and_term();
                if let Err(err) = state.drain_ready() {
                    break err;
                }
            }
            ev = ev_rx.recv() => {
                let Some(ev) = ev else {
                    break format!("node {id} event channel closed");
                };
                if state.handle_event(ev) {
                    break format!("node {id} shutting down");
                }
                // Drain additional already-queued events in one batch before emitting Ready.
                let mut should_stop = false;
                while let Ok(more) = ev_rx.try_recv() {
                    if state.handle_event(more) {
                        should_stop = true;
                        break;
                    }
                }
                if should_stop {
                    break format!("node {id} shutting down");
                }
                if let Err(err) = state.drain_ready() {
                    break err;
                }
            }
        }
    };

    // Fail every pending proposal and tear down all outbound peer tasks cleanly.
    state.pending_persists.clear();
    state.fail_all_proposals(&halt_reason);
    let senders = std::mem::take(&mut state.peer_senders);
    for (_, sender) in senders {
        sender.stop().await;
    }
}

fn send_messages(peer_senders: &BTreeMap<NodeId, PeerOutbound>, msgs: Vec<RaftMessage>) {
    for msg in msgs {
        if let Some(sender) = peer_senders.get(&msg.to) {
            sender.send(msg);
        }
    }
}

/// Real 3-node loopback-TCP + real-`fdatasync`-WAL `raft-rs 0.7.0` cluster.
pub struct RaftRsCluster {
    nodes: BTreeMap<NodeId, RaftRsNodeHandle>,
    wal_dir: PathBuf,
}

impl RaftRsCluster {
    /// Starts a 3-node `raft-rs` cluster with real WAL files in `wal_dir` and `delay_profile`.
    pub async fn start(
        wal_dir: &Path,
        delay_profile: NetDelayProfile,
        seed: u64,
    ) -> Result<Self, String> {
        let dir_owned = wal_dir.to_path_buf();
        tokio::task::spawn_blocking(move || std::fs::create_dir_all(&dir_owned))
            .await
            .map_err(|e| format!("mkdir join: {e}"))?
            .map_err(|e| format!("mkdir wal_dir: {e}"))?;

        let mut listeners = BTreeMap::new();
        let mut peers = BTreeMap::new();
        for id in 1..=3_u64 {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("bind raft-rs node {id}: {e}"))?;
            let addr = listener
                .local_addr()
                .map_err(|e| format!("local_addr: {e}"))?;
            peers.insert(id, addr.to_string());
            listeners.insert(id, listener);
        }

        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let delay = NetDelayInjector::new(delay_profile, seed ^ (id.wrapping_mul(0x9e37)));
            let wal_path = wal_dir.join(format!("raft-rs-node-{id}.wal"));
            let handle = RaftRsNodeHandle::start_with_listener(
                id,
                listener,
                peers.clone(),
                &wal_path,
                &delay,
            )?;
            nodes.insert(id, handle);
        }

        Ok(Self {
            nodes,
            wal_dir: wal_dir.to_path_buf(),
        })
    }

    /// Waits up to `timeout` for a stable leader and returns `(leader_id, term)`.
    pub async fn wait_leader(&self, timeout: Duration) -> Result<(NodeId, u64), String> {
        let deadline = Instant::now() + timeout;
        loop {
            for handle in self.nodes.values() {
                if let Ok(st) = handle.status().await {
                    if st.is_leader && st.term > 0 {
                        return Ok((st.id, st.term));
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err("timed out waiting for raft-rs leader".to_owned());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Returns the WAL fault/telemetry control handle for `id`.
    #[must_use]
    pub fn wal_control(&self, id: NodeId) -> Option<Arc<WalControl>> {
        self.nodes.get(&id).map(|n| Arc::clone(&n.wal_control))
    }

    /// Queries the status of node `id`.
    pub async fn status(&self, id: NodeId) -> Result<RaftRsStatus, String> {
        let Some(node) = self.nodes.get(&id) else {
            return Err(format!("unknown node {id}"));
        };
        node.status().await
    }

    /// Queries `key` from node `id`'s KV state machine.
    pub async fn kv_get(
        &self,
        id: NodeId,
        key: impl Into<String>,
    ) -> Result<Option<Vec<u8>>, String> {
        let Some(node) = self.nodes.get(&id) else {
            return Err(format!("unknown node {id}"));
        };
        node.kv_get(key).await
    }

    /// Queries the maximum Raft term currently observed across all 3 nodes.
    pub async fn max_term(&self) -> u64 {
        let mut max_t = 0_u64;
        for handle in self.nodes.values() {
            if let Ok(st) = handle.status().await {
                max_t = max_t.max(st.term);
            }
        }
        max_t
    }

    /// Submits one keyed KV write (`key = format!("k-{seq}")`) through `leader_id` matching
    /// `OpenRaftCluster::client_write` identically and returns [`RaftRsWriteTiming`].
    pub async fn client_write(
        &self,
        leader_id: NodeId,
        seq: u64,
        value: Vec<u8>,
    ) -> Result<RaftRsWriteTiming, String> {
        let Some(node) = self.nodes.get(&leader_id) else {
            return Err(format!("unknown leader {leader_id}"));
        };
        node.propose_kv(seq, format!("k-{seq}"), value).await
    }

    /// Submits one raw payload write through `leader_id` and returns [`RaftRsWriteTiming`].
    pub async fn propose(
        &self,
        leader_id: NodeId,
        payload: Vec<u8>,
    ) -> Result<RaftRsWriteTiming, String> {
        let Some(node) = self.nodes.get(&leader_id) else {
            return Err(format!("unknown leader {leader_id}"));
        };
        node.propose(payload).await
    }

    /// Shuts down all 3 nodes and deletes temporary WAL files without blocking Tokio workers.
    pub async fn shutdown(mut self) {
        for node in self.nodes.values_mut() {
            node.shutdown().await;
        }
        let dir = self.wal_dir;
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(&dir);
        })
        .await;
    }
}

/// Creates a minimal discard-drained `raft-rs` logger (zero allocation on drop).
pub fn discard_logger() -> slog::Logger {
    slog::Logger::root(slog::Discard, slog::o!())
}

/// Checks if a `tokio::io::Error` is transient.
#[must_use]
pub fn is_transient_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_msg(from: u64, to: u64, msg_type: MessageType) -> RaftMessage {
        RaftMessage {
            from,
            to,
            msg_type: msg_type as i32,
            ..RaftMessage::default()
        }
    }

    #[test]
    fn inbound_validator_rejects_unknown_senders_and_local_messages() {
        let known_peers: BTreeSet<NodeId> = [2, 3].into_iter().collect();

        // Configured peer with valid remote message type -> accepted.
        assert!(is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(2, 1, MessageType::MsgAppend),
        ));
        assert!(is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(3, 1, MessageType::MsgHeartbeat),
        ));

        // Unknown sender ID NOT in known_peers -> rejected.
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(99, 1, MessageType::MsgAppend),
        ));
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(4, 1, MessageType::MsgRequestVote),
        ));

        // Zero sender, self-spoofed sender, wrong destination -> rejected.
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(0, 1, MessageType::MsgAppend),
        ));
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(1, 1, MessageType::MsgAppend),
        ));
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(2, 3, MessageType::MsgAppend),
        ));

        // Local-only message types even from a configured peer -> rejected.
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(2, 1, MessageType::MsgHup),
        ));
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(2, 1, MessageType::MsgBeat),
        ));
        assert!(!is_valid_inbound_peer_msg(
            1,
            &known_peers,
            &mk_msg(2, 1, MessageType::MsgCheckQuorum),
        ));
    }
}
