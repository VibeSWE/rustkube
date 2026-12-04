//! Real 3-node loopback-TCP + `fdatasync` WAL benchmark engine for `openraft` (`0.9.26`).
//!
//! Uses compact zero-overhead binary framing for both WAL records and TCP peer RPCs so
//! byte volumes match `raft-rs` apples-to-apples (avoiding `serde_json`'s ~4× byte-array expansion).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::ops::{Bound, RangeBounds};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, LogState, RaftLogStorage, RaftStateMachine};
use openraft::{
    BasicNode, Config, Entry, EntryPayload, LeaderId, LogId, Membership, OptionalSend, Raft,
    RaftLogReader, RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StorageIOError,
    StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::net::{
    INBOUND_READ_TIMEOUT, NetDelayInjector, NetDelayProfile, read_frame, write_frame,
};
use crate::wal::{AsyncDiskWal, WalControl, append_framed_record};

/// Node identifier used by the `openraft` benchmark engine.
pub type NodeId = u64;

/// Replicated KV mutation payload.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct KvCommand {
    /// Monotonic benchmark write sequence number.
    pub seq: u64,
    /// Object key.
    pub key: String,
    /// Opaque value bytes.
    pub value: Vec<u8>,
}

/// Response returned after state-machine apply.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct KvResponse {
    /// Echoed sequence number.
    pub seq: u64,
    /// Applied Raft log index.
    pub applied_index: u64,
}

openraft::declare_raft_types!(
    /// Type configuration for the `openraft 0.9.26` real-TCP + WAL spike node.
    pub SpikeTypeConfig:
        D = KvCommand,
        R = KvResponse,
        NodeId = NodeId,
        Node = BasicNode,
        Entry = Entry<SpikeTypeConfig>,
        SnapshotData = Cursor<Vec<u8>>,
);

/// Convenience alias for an `openraft` handle using [`SpikeTypeConfig`].
pub type SpikeOpenRaft = Raft<SpikeTypeConfig>;

/// Wire RPC envelope exchanged over loopback TCP between `openraft` peers.
#[derive(Debug)]
enum PeerRpc {
    AppendEntries(AppendEntriesRequest<SpikeTypeConfig>),
    Vote(VoteRequest<NodeId>),
    InstallSnapshot(InstallSnapshotRequest<SpikeTypeConfig>),
}

/// Wire RPC response envelope exchanged over loopback TCP between `openraft` peers.
#[derive(Debug)]
enum PeerRpcResp {
    AppendEntries(Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>),
    Vote(Result<VoteResponse<NodeId>, RaftError<NodeId>>),
    InstallSnapshot(
        Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>>,
    ),
    DecodeErr(String),
}

/// WAL record kind stored in [`AsyncDiskWal`] for `openraft`.
enum WalRecord<'a> {
    Vote(&'a Vote<NodeId>),
    Entry(&'a Entry<SpikeTypeConfig>),
    Truncate(u64),
    Purge(LogId<NodeId>),
}

/// Compact little-endian binary codec for `openraft` WAL records, TCP peer RPCs, and snapshots.
///
/// Every TCP frame starts with a 4-byte header `[b'O', b'R', 1, tag]`, guaranteeing every valid
/// frame is `>= MIN_FRAME_LEN` (4 bytes) and avoiding JSON's `[97,97,...]` byte expansion.
mod bin_codec {
    use super::*;

    const WIRE_MAGIC: [u8; 3] = [b'O', b'R', 1];

    const WAL_TAG_VOTE: u8 = 1;
    const WAL_TAG_ENTRY: u8 = 2;
    const WAL_TAG_TRUNCATE: u8 = 3;
    const WAL_TAG_PURGE: u8 = 4;

    const RPC_TAG_APPEND: u8 = 1;
    const RPC_TAG_VOTE: u8 = 2;
    const RPC_TAG_SNAPSHOT: u8 = 3;

    const RESP_TAG_APPEND_OK: u8 = 1;
    const RESP_TAG_APPEND_ERR: u8 = 2;
    const RESP_TAG_VOTE_OK: u8 = 3;
    const RESP_TAG_VOTE_ERR: u8 = 4;
    const RESP_TAG_SNAP_OK: u8 = 5;
    const RESP_TAG_SNAP_ERR: u8 = 6;
    const RESP_TAG_DECODE_ERR: u8 = 7;

    struct BinReader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> BinReader<'a> {
        fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        fn remaining(&self) -> usize {
            self.buf.len().saturating_sub(self.pos)
        }

        fn check_count(
            &self,
            count: usize,
            min_item_bytes: usize,
            what: &str,
        ) -> Result<(), String> {
            let min_bytes = count
                .checked_mul(min_item_bytes)
                .ok_or_else(|| format!("binary decode {what} count overflow: {count}"))?;
            if min_bytes > self.remaining() {
                return Err(format!(
                    "binary decode {what} count {count} exceeds remaining {} bytes",
                    self.remaining()
                ));
            }
            Ok(())
        }

        fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
            let end = self
                .pos
                .checked_add(n)
                .ok_or_else(|| "binary decode length overflow".to_owned())?;
            let slice = self
                .buf
                .get(self.pos..end)
                .ok_or_else(|| "binary decode unexpected eof".to_owned())?;
            self.pos = end;
            Ok(slice)
        }

        fn read_u8(&mut self) -> Result<u8, String> {
            Ok(self.read_bytes(1)?[0])
        }

        fn read_bool(&mut self) -> Result<bool, String> {
            match self.read_u8()? {
                0 => Ok(false),
                1 => Ok(true),
                other => Err(format!("invalid bool tag {other}")),
            }
        }

        fn read_u32(&mut self) -> Result<u32, String> {
            let b = self.read_bytes(4)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }

        fn read_u64(&mut self) -> Result<u64, String> {
            let b = self.read_bytes(8)?;
            Ok(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }

        fn read_vec(&mut self) -> Result<Vec<u8>, String> {
            let len = self.read_u32()? as usize;
            Ok(self.read_bytes(len)?.to_vec())
        }

        fn read_string(&mut self) -> Result<String, String> {
            let raw = self.read_vec()?;
            String::from_utf8(raw).map_err(|e| format!("invalid utf8 string: {e}"))
        }
    }

    fn put_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| "binary field length overflows u32".to_owned())?;
        put_u32(out, len);
        out.extend_from_slice(bytes);
        Ok(())
    }

    fn put_vote(out: &mut Vec<u8>, v: &Vote<NodeId>) {
        put_u64(out, v.leader_id.term);
        put_u64(out, v.leader_id.node_id);
        out.push(u8::from(v.committed));
    }

    fn get_vote(r: &mut BinReader<'_>) -> Result<Vote<NodeId>, String> {
        let term = r.read_u64()?;
        let node_id = r.read_u64()?;
        let committed = r.read_bool()?;
        Ok(Vote {
            leader_id: LeaderId::new(term, node_id),
            committed,
        })
    }

    fn put_log_id(out: &mut Vec<u8>, id: &LogId<NodeId>) {
        put_u64(out, id.leader_id.term);
        put_u64(out, id.leader_id.node_id);
        put_u64(out, id.index);
    }

    fn get_log_id(r: &mut BinReader<'_>) -> Result<LogId<NodeId>, String> {
        let term = r.read_u64()?;
        let node_id = r.read_u64()?;
        let index = r.read_u64()?;
        Ok(LogId::new(LeaderId::new(term, node_id), index))
    }

    fn put_opt_log_id(out: &mut Vec<u8>, opt: Option<&LogId<NodeId>>) {
        if let Some(id) = opt {
            out.push(1);
            put_log_id(out, id);
        } else {
            out.push(0);
        }
    }

    fn get_opt_log_id(r: &mut BinReader<'_>) -> Result<Option<LogId<NodeId>>, String> {
        if r.read_bool()? {
            Ok(Some(get_log_id(r)?))
        } else {
            Ok(None)
        }
    }

    fn put_membership(out: &mut Vec<u8>, m: &Membership<NodeId, BasicNode>) -> Result<(), String> {
        let configs = m.get_joint_config();
        let cfg_len = u32::try_from(configs.len())
            .map_err(|_| "membership config count overflow".to_owned())?;
        put_u32(out, cfg_len);
        for set in configs {
            let set_len = u32::try_from(set.len())
                .map_err(|_| "membership voter count overflow".to_owned())?;
            put_u32(out, set_len);
            for &id in set {
                put_u64(out, id);
            }
        }
        let nodes: Vec<(NodeId, &BasicNode)> = m.nodes().map(|(&id, n)| (id, n)).collect();
        let node_len =
            u32::try_from(nodes.len()).map_err(|_| "membership node count overflow".to_owned())?;
        put_u32(out, node_len);
        for (id, node) in nodes {
            put_u64(out, id);
            put_bytes(out, node.addr.as_bytes())?;
        }
        Ok(())
    }

    fn get_membership(r: &mut BinReader<'_>) -> Result<Membership<NodeId, BasicNode>, String> {
        let cfg_len = r.read_u32()? as usize;
        // Each joint config encodes at least its 4-byte voter count prefix.
        r.check_count(cfg_len, 4, "membership configs")?;
        let mut configs = Vec::with_capacity(cfg_len);
        for _ in 0..cfg_len {
            let set_len = r.read_u32()? as usize;
            // Each voter ID encodes as an 8-byte u64.
            r.check_count(set_len, 8, "membership voters")?;
            let mut set = BTreeSet::new();
            for _ in 0..set_len {
                set.insert(r.read_u64()?);
            }
            configs.push(set);
        }
        let node_len = r.read_u32()? as usize;
        // Each node encodes an 8-byte node_id + 4-byte address length prefix (12 bytes minimum).
        r.check_count(node_len, 12, "membership nodes")?;
        let mut nodes = BTreeMap::new();
        for _ in 0..node_len {
            let id = r.read_u64()?;
            let addr = r.read_string()?;
            nodes.insert(id, BasicNode { addr });
        }
        Ok(Membership::new(configs, nodes))
    }

    fn put_stored_membership(
        out: &mut Vec<u8>,
        sm: &StoredMembership<NodeId, BasicNode>,
    ) -> Result<(), String> {
        put_opt_log_id(out, sm.log_id().as_ref());
        put_membership(out, sm.membership())
    }

    fn get_stored_membership(
        r: &mut BinReader<'_>,
    ) -> Result<StoredMembership<NodeId, BasicNode>, String> {
        let log_id = get_opt_log_id(r)?;
        let mem = get_membership(r)?;
        Ok(StoredMembership::new(log_id, mem))
    }

    fn put_entry(out: &mut Vec<u8>, e: &Entry<SpikeTypeConfig>) -> Result<(), String> {
        put_log_id(out, &e.log_id);
        match &e.payload {
            EntryPayload::Blank => {
                out.push(0);
            }
            EntryPayload::Normal(cmd) => {
                out.push(1);
                put_u64(out, cmd.seq);
                put_bytes(out, cmd.key.as_bytes())?;
                put_bytes(out, &cmd.value)?;
            }
            EntryPayload::Membership(mem) => {
                out.push(2);
                put_membership(out, mem)?;
            }
        }
        Ok(())
    }

    fn get_entry(r: &mut BinReader<'_>) -> Result<Entry<SpikeTypeConfig>, String> {
        let log_id = get_log_id(r)?;
        let payload = match r.read_u8()? {
            0 => EntryPayload::Blank,
            1 => {
                let seq = r.read_u64()?;
                let key = r.read_string()?;
                let value = r.read_vec()?;
                EntryPayload::Normal(KvCommand { seq, key, value })
            }
            2 => EntryPayload::Membership(get_membership(r)?),
            other => return Err(format!("unknown entry payload tag {other}")),
        };
        Ok(Entry { log_id, payload })
    }

    pub(super) fn encode_wal_record(rec: &WalRecord<'_>) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(64);
        match rec {
            WalRecord::Vote(v) => {
                out.push(WAL_TAG_VOTE);
                put_vote(&mut out, v);
            }
            WalRecord::Entry(e) => {
                out.push(WAL_TAG_ENTRY);
                put_entry(&mut out, e)?;
            }
            WalRecord::Truncate(idx) => {
                out.push(WAL_TAG_TRUNCATE);
                put_u64(&mut out, *idx);
            }
            WalRecord::Purge(id) => {
                out.push(WAL_TAG_PURGE);
                put_log_id(&mut out, id);
            }
        }
        Ok(out)
    }

    pub(super) fn encode_rpc(rpc: &PeerRpc) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&WIRE_MAGIC);
        match rpc {
            PeerRpc::AppendEntries(req) => {
                out.push(RPC_TAG_APPEND);
                put_vote(&mut out, &req.vote);
                put_opt_log_id(&mut out, req.prev_log_id.as_ref());
                put_opt_log_id(&mut out, req.leader_commit.as_ref());
                let cnt = u32::try_from(req.entries.len())
                    .map_err(|_| "append entries count overflow".to_owned())?;
                put_u32(&mut out, cnt);
                for ent in &req.entries {
                    put_entry(&mut out, ent)?;
                }
            }
            PeerRpc::Vote(req) => {
                out.push(RPC_TAG_VOTE);
                put_vote(&mut out, &req.vote);
                put_opt_log_id(&mut out, req.last_log_id.as_ref());
            }
            PeerRpc::InstallSnapshot(req) => {
                out.push(RPC_TAG_SNAPSHOT);
                put_vote(&mut out, &req.vote);
                put_opt_log_id(&mut out, req.meta.last_log_id.as_ref());
                put_stored_membership(&mut out, &req.meta.last_membership)?;
                put_bytes(&mut out, req.meta.snapshot_id.as_bytes())?;
                put_u64(&mut out, req.offset);
                put_bytes(&mut out, &req.data)?;
                out.push(u8::from(req.done));
            }
        }
        Ok(out)
    }

    pub(super) fn decode_rpc(bytes: &[u8]) -> Result<PeerRpc, String> {
        let mut r = BinReader::new(bytes);
        let magic = r.read_bytes(3)?;
        if magic != WIRE_MAGIC {
            return Err("invalid openraft rpc magic".to_owned());
        }
        match r.read_u8()? {
            RPC_TAG_APPEND => {
                let vote = get_vote(&mut r)?;
                let prev_log_id = get_opt_log_id(&mut r)?;
                let leader_commit = get_opt_log_id(&mut r)?;
                let cnt = r.read_u32()? as usize;
                // Minimum encoded Entry size: LogId (24 B) + payload tag (1 B) = 25 bytes.
                r.check_count(cnt, 25, "append entries")?;
                let mut entries = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    entries.push(get_entry(&mut r)?);
                }
                Ok(PeerRpc::AppendEntries(AppendEntriesRequest {
                    vote,
                    prev_log_id,
                    entries,
                    leader_commit,
                }))
            }
            RPC_TAG_VOTE => {
                let vote = get_vote(&mut r)?;
                let last_log_id = get_opt_log_id(&mut r)?;
                Ok(PeerRpc::Vote(VoteRequest { vote, last_log_id }))
            }
            RPC_TAG_SNAPSHOT => {
                let vote = get_vote(&mut r)?;
                let last_log_id = get_opt_log_id(&mut r)?;
                let last_membership = get_stored_membership(&mut r)?;
                let snapshot_id = r.read_string()?;
                let offset = r.read_u64()?;
                let data = r.read_vec()?;
                let done = r.read_bool()?;
                Ok(PeerRpc::InstallSnapshot(InstallSnapshotRequest {
                    vote,
                    meta: SnapshotMeta {
                        last_log_id,
                        last_membership,
                        snapshot_id,
                    },
                    offset,
                    data,
                    done,
                }))
            }
            other => Err(format!("unknown rpc tag {other}")),
        }
    }

    pub(super) fn encode_resp(resp: &PeerRpcResp) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&WIRE_MAGIC);
        match resp {
            PeerRpcResp::AppendEntries(Ok(ok)) => {
                out.push(RESP_TAG_APPEND_OK);
                match ok {
                    AppendEntriesResponse::Success => out.push(0),
                    AppendEntriesResponse::PartialSuccess(id) => {
                        out.push(1);
                        put_opt_log_id(&mut out, id.as_ref());
                    }
                    AppendEntriesResponse::Conflict => out.push(2),
                    AppendEntriesResponse::HigherVote(v) => {
                        out.push(3);
                        put_vote(&mut out, v);
                    }
                }
            }
            PeerRpcResp::AppendEntries(Err(err)) => {
                out.push(RESP_TAG_APPEND_ERR);
                let json = serde_json::to_vec(err).map_err(|e| e.to_string())?;
                put_bytes(&mut out, &json)?;
            }
            PeerRpcResp::Vote(Ok(ok)) => {
                out.push(RESP_TAG_VOTE_OK);
                put_vote(&mut out, &ok.vote);
                out.push(u8::from(ok.vote_granted));
                put_opt_log_id(&mut out, ok.last_log_id.as_ref());
            }
            PeerRpcResp::Vote(Err(err)) => {
                out.push(RESP_TAG_VOTE_ERR);
                let json = serde_json::to_vec(err).map_err(|e| e.to_string())?;
                put_bytes(&mut out, &json)?;
            }
            PeerRpcResp::InstallSnapshot(Ok(ok)) => {
                out.push(RESP_TAG_SNAP_OK);
                put_vote(&mut out, &ok.vote);
            }
            PeerRpcResp::InstallSnapshot(Err(err)) => {
                out.push(RESP_TAG_SNAP_ERR);
                let json = serde_json::to_vec(err).map_err(|e| e.to_string())?;
                put_bytes(&mut out, &json)?;
            }
            PeerRpcResp::DecodeErr(msg) => {
                out.push(RESP_TAG_DECODE_ERR);
                put_bytes(&mut out, msg.as_bytes())?;
            }
        }
        Ok(out)
    }

    pub(super) fn decode_resp(bytes: &[u8]) -> Result<PeerRpcResp, String> {
        let mut r = BinReader::new(bytes);
        let magic = r.read_bytes(3)?;
        if magic != WIRE_MAGIC {
            return Err("invalid openraft resp magic".to_owned());
        }
        match r.read_u8()? {
            RESP_TAG_APPEND_OK => {
                let res = match r.read_u8()? {
                    0 => AppendEntriesResponse::Success,
                    1 => AppendEntriesResponse::PartialSuccess(get_opt_log_id(&mut r)?),
                    2 => AppendEntriesResponse::Conflict,
                    3 => AppendEntriesResponse::HigherVote(get_vote(&mut r)?),
                    other => return Err(format!("unknown append resp variant {other}")),
                };
                Ok(PeerRpcResp::AppendEntries(Ok(res)))
            }
            RESP_TAG_APPEND_ERR => {
                let raw = r.read_vec()?;
                let err: RaftError<NodeId> =
                    serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                Ok(PeerRpcResp::AppendEntries(Err(err)))
            }
            RESP_TAG_VOTE_OK => {
                let vote = get_vote(&mut r)?;
                let vote_granted = r.read_bool()?;
                let last_log_id = get_opt_log_id(&mut r)?;
                Ok(PeerRpcResp::Vote(Ok(VoteResponse {
                    vote,
                    vote_granted,
                    last_log_id,
                })))
            }
            RESP_TAG_VOTE_ERR => {
                let raw = r.read_vec()?;
                let err: RaftError<NodeId> =
                    serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                Ok(PeerRpcResp::Vote(Err(err)))
            }
            RESP_TAG_SNAP_OK => {
                let vote = get_vote(&mut r)?;
                Ok(PeerRpcResp::InstallSnapshot(Ok(InstallSnapshotResponse {
                    vote,
                })))
            }
            RESP_TAG_SNAP_ERR => {
                let raw = r.read_vec()?;
                let err: RaftError<NodeId, InstallSnapshotError> =
                    serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                Ok(PeerRpcResp::InstallSnapshot(Err(err)))
            }
            RESP_TAG_DECODE_ERR => Ok(PeerRpcResp::DecodeErr(r.read_string()?)),
            other => Err(format!("unknown resp tag {other}")),
        }
    }

    pub(super) fn encode_snapshot(data: &SmSnapshotData) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(64);
        put_opt_log_id(&mut out, data.last_applied.as_ref());
        put_stored_membership(&mut out, &data.last_membership)?;
        let len =
            u32::try_from(data.kv.len()).map_err(|_| "snapshot kv count overflow".to_owned())?;
        put_u32(&mut out, len);
        for (k, v) in &data.kv {
            put_bytes(&mut out, k.as_bytes())?;
            put_bytes(&mut out, v)?;
        }
        Ok(out)
    }

    pub(super) fn decode_snapshot(bytes: &[u8]) -> Result<SmSnapshotData, String> {
        let mut r = BinReader::new(bytes);
        let last_applied = get_opt_log_id(&mut r)?;
        let last_membership = get_stored_membership(&mut r)?;
        let len = r.read_u32()? as usize;
        // Each KV entry encodes at least a 4-byte key length + 4-byte value length (8 bytes).
        r.check_count(len, 8, "snapshot kv")?;
        let mut kv = BTreeMap::new();
        for _ in 0..len {
            let k = r.read_string()?;
            let v = r.read_vec()?;
            kv.insert(k, v);
        }
        Ok(SmSnapshotData {
            last_applied,
            last_membership,
            kv,
        })
    }
}

type AppendUndoBatch = Vec<(u64, Option<Entry<SpikeTypeConfig>>)>;

struct LogStoreInner {
    vote: Option<Vote<NodeId>>,
    committed: Option<LogId<NodeId>>,
    last_purged: Option<LogId<NodeId>>,
    log: BTreeMap<u64, Entry<SpikeTypeConfig>>,
    /// LIFO rollback records for entries made readable in `log` while their WAL `fdatasync` is
    /// still in flight.
    in_flight_undos: VecDeque<AppendUndoBatch>,
    /// Set permanently if any WAL persistence fails so no subsequent mutation can proceed on a
    /// diverged log.
    poisoned: Option<String>,
}

impl LogStoreInner {
    fn rollback_all_in_flight(&mut self, reason: String) {
        while let Some(undo) = self.in_flight_undos.pop_back() {
            for (idx, prev) in undo.into_iter().rev() {
                match prev {
                    Some(entry) => {
                        self.log.insert(idx, entry);
                    }
                    None => {
                        self.log.remove(&idx);
                    }
                }
            }
        }
        if self.poisoned.is_none() {
            self.poisoned = Some(reason);
        }
    }
}

enum AppendCallback {
    OpenRaft(LogFlushed<SpikeTypeConfig>),
    #[cfg(test)]
    Oneshot(oneshot::Sender<Result<(), io::Error>>),
}

impl AppendCallback {
    fn complete(self, result: Result<(), io::Error>) {
        match self {
            Self::OpenRaft(cb) => cb.log_io_completed(result),
            #[cfg(test)]
            Self::Oneshot(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

struct PendingLogAppend {
    wal_rx: oneshot::Receiver<Result<u64, String>>,
    callback: AppendCallback,
}

/// Real-disk `AsyncDiskWal`-backed `RaftLogStorage` (`storage-v2`) for `openraft 0.9.26`.
///
/// Per `openraft 0.9.26`'s `RaftLogStorage::append` contract, appended entries are inserted into
/// the in-memory log before `append()` returns so `try_get_log_entries` / `get_log_state` observe
/// them immediately, while `LogFlushed` fires strictly after WAL `fdatasync` succeeds in FIFO
/// order. If WAL persistence fails, all unpersisted in-memory entries are rolled back and the
/// store is permanently poisoned before invoking `callback.log_io_completed(Err(...))`.
#[derive(Clone)]
pub struct DiskLogStore {
    inner: Arc<Mutex<LogStoreInner>>,
    wal: Arc<AsyncDiskWal>,
    append_tx: mpsc::Sender<PendingLogAppend>,
}

impl DiskLogStore {
    /// Creates a new `DiskLogStore` backed by `wal`.
    #[must_use]
    pub fn new(wal: Arc<AsyncDiskWal>) -> Self {
        let inner = Arc::new(Mutex::new(LogStoreInner {
            vote: None,
            committed: None,
            last_purged: None,
            log: BTreeMap::new(),
            in_flight_undos: VecDeque::new(),
            poisoned: None,
        }));
        let (append_tx, mut append_rx) = mpsc::channel::<PendingLogAppend>(1024);
        let worker_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Some(pending) = append_rx.recv().await {
                let wal_res = pending.wal_rx.await;
                let res = {
                    let mut guard = worker_inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(reason) = guard.poisoned.clone() {
                        guard.rollback_all_in_flight(reason.clone());
                        Err(io::Error::other(reason))
                    } else {
                        match wal_res {
                            Ok(Ok(_)) => {
                                let _ = guard.in_flight_undos.pop_front();
                                Ok(())
                            }
                            Ok(Err(msg)) => {
                                guard.rollback_all_in_flight(msg.clone());
                                Err(io::Error::other(msg))
                            }
                            Err(_) => {
                                let msg = "wal channel dropped".to_owned();
                                guard.rollback_all_in_flight(msg.clone());
                                Err(io::Error::other(msg))
                            }
                        }
                    }
                };
                pending.callback.complete(res);
            }
        });
        Self {
            inner,
            wal,
            append_tx,
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, LogStoreInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[allow(clippy::result_large_err)]
    async fn append_with_callback<I>(
        &mut self,
        entries: I,
        callback: AppendCallback,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<SpikeTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let batch: Vec<Entry<SpikeTypeConfig>> = entries.into_iter().collect();
        let mut framed = Vec::with_capacity(batch.len().saturating_mul(128));
        for entry in &batch {
            let rec = bin_codec::encode_wal_record(&WalRecord::Entry(entry))
                .map_err(|e| StorageIOError::write_logs(&io::Error::other(e)))?;
            append_framed_record(&mut framed, &rec)
                .map_err(|e| StorageIOError::write_logs(&io::Error::other(e)))?;
        }

        // Insert into the in-memory log BEFORE returning from `append()` so entries are
        // immediately readable via `try_get_log_entries` / `get_log_state` per `openraft 0.9.26`
        // `RaftLogStorage::append`. Submit the WAL batch under the same lock so WAL submission
        // order matches `in_flight_undos` order; any WAL failure rolls back `in_flight_undos` and
        // poisons the store before invoking `LogFlushed(Err(...))`.
        // Note: in `openraft 0.9.26`, `RaftCore::append_to_log` still awaits `LogFlushed`
        // synchronously before `Command::Replicate`, serializing leader disk and network I/O.
        let wal_rx = {
            let mut guard = self.lock_inner();
            if let Some(ref reason) = guard.poisoned {
                return Err(StorageIOError::write_logs(&io::Error::other(reason.clone())).into());
            }
            let mut undo = Vec::with_capacity(batch.len());
            for entry in batch {
                let idx = entry.log_id.index;
                let prev = guard.log.insert(idx, entry);
                undo.push((idx, prev));
            }
            guard.in_flight_undos.push_back(undo);
            self.wal.submit_framed(framed)
        };

        if self
            .append_tx
            .send(PendingLogAppend { wal_rx, callback })
            .await
            .is_err()
        {
            let msg = "log append worker stopped".to_owned();
            self.lock_inner().rollback_all_in_flight(msg.clone());
            return Err(StorageIOError::write_logs(&io::Error::other(msg)).into());
        }
        Ok(())
    }
}

impl RaftLogReader<SpikeTypeConfig> for DiskLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<SpikeTypeConfig>>, StorageError<NodeId>> {
        let guard = self.lock_inner();

        let start_idx = match range.start_bound() {
            Bound::Included(&s) => Some(s),
            Bound::Excluded(&s) => Some(s.saturating_add(1)),
            Bound::Unbounded => None,
        };
        let end_excl = match range.end_bound() {
            Bound::Included(&e) => e.checked_add(1),
            Bound::Excluded(&e) => Some(e),
            Bound::Unbounded => None,
        };
        if let (Some(s), Some(e)) = (start_idx, end_excl) {
            if s >= e {
                return Ok(Vec::new());
            }
        }
        if let (Some(s), Some(purged)) = (start_idx, guard.last_purged) {
            if s <= purged.index {
                return Err(StorageIOError::read_logs(&io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "requested log index {s} was purged (last_purged={})",
                        purged.index
                    ),
                ))
                .into());
            }
        }

        let mut out = Vec::new();
        let mut expected_next: Option<u64> = None;
        for (&idx, entry) in guard.log.range(range) {
            if let Some(exp) = expected_next {
                if idx != exp {
                    return Err(StorageIOError::read_logs(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("missing log entry at index {exp} (found {idx})"),
                    ))
                    .into());
                }
            }
            expected_next = Some(idx.saturating_add(1));
            out.push(entry.clone());
        }
        Ok(out)
    }
}

impl RaftLogStorage<SpikeTypeConfig> for DiskLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<SpikeTypeConfig>, StorageError<NodeId>> {
        let guard = self.lock_inner();
        let last = guard
            .log
            .iter()
            .next_back()
            .map(|(_, e)| e.log_id)
            .or(guard.last_purged);
        Ok(LogState {
            last_purged_log_id: guard.last_purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        if let Some(reason) = self.lock_inner().poisoned.clone() {
            return Err(StorageIOError::write_vote(&io::Error::other(reason)).into());
        }
        let bytes = bin_codec::encode_wal_record(&WalRecord::Vote(vote))
            .map_err(|e| StorageIOError::write_vote(&io::Error::other(e)))?;
        self.wal
            .append_and_sync(&bytes)
            .await
            .map_err(|e| StorageIOError::write_vote(&io::Error::other(e)))?;
        let mut guard = self.lock_inner();
        guard.vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.lock_inner().vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.lock_inner().committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.lock_inner().committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<SpikeTypeConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<SpikeTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        self.append_with_callback(entries, AppendCallback::OpenRaft(callback))
            .await
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        if let Some(reason) = self.lock_inner().poisoned.clone() {
            return Err(StorageIOError::write_logs(&io::Error::other(reason)).into());
        }
        let bytes = bin_codec::encode_wal_record(&WalRecord::Truncate(log_id.index))
            .map_err(|e| StorageIOError::write_logs(&io::Error::other(e)))?;
        self.wal
            .append_and_sync(&bytes)
            .await
            .map_err(|e| StorageIOError::write_logs(&io::Error::other(e)))?;
        let mut guard = self.lock_inner();
        let to_remove: Vec<u64> = guard.log.range(log_id.index..).map(|(&k, _)| k).collect();
        for idx in to_remove {
            guard.log.remove(&idx);
        }
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        if let Some(reason) = self.lock_inner().poisoned.clone() {
            return Err(StorageIOError::write_logs(&io::Error::other(reason)).into());
        }
        let bytes = bin_codec::encode_wal_record(&WalRecord::Purge(log_id))
            .map_err(|e| StorageIOError::write_logs(&io::Error::other(e)))?;
        self.wal
            .append_and_sync(&bytes)
            .await
            .map_err(|e| StorageIOError::write_logs(&io::Error::other(e)))?;
        let mut guard = self.lock_inner();
        guard.last_purged = Some(log_id);
        let to_remove: Vec<u64> = guard.log.range(..=log_id.index).map(|(&k, _)| k).collect();
        for idx in to_remove {
            guard.log.remove(&idx);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct SmSnapshotData {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, BasicNode>,
    kv: BTreeMap<String, Vec<u8>>,
}

struct SmInner {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, BasicNode>,
    kv: BTreeMap<String, Vec<u8>>,
    snapshot_seq: u64,
    last_snapshot: Option<(SnapshotMeta<NodeId, BasicNode>, Vec<u8>)>,
}

/// In-memory KV state machine for `openraft 0.9.26` (single-WAL architecture, ADR-001).
#[derive(Clone)]
pub struct MemStateMachine {
    inner: Arc<Mutex<SmInner>>,
}

impl MemStateMachine {
    /// Creates an empty in-memory state machine.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SmInner {
                last_applied: None,
                last_membership: StoredMembership::default(),
                kv: BTreeMap::new(),
                snapshot_seq: 0,
                last_snapshot: None,
            })),
        }
    }

    /// Returns the number of applied KV entries.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.lock_inner().kv.len()
    }

    /// Returns the last applied log index (`0` if none).
    #[must_use]
    pub fn last_applied_index(&self) -> u64 {
        self.lock_inner().last_applied.map_or(0, |id| id.index)
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SmInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for MemStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl RaftSnapshotBuilder<SpikeTypeConfig> for MemStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<SpikeTypeConfig>, StorageError<NodeId>> {
        let (snap_data, seq) = {
            let mut g = self.lock_inner();
            g.snapshot_seq += 1;
            let data = SmSnapshotData {
                last_applied: g.last_applied,
                last_membership: g.last_membership.clone(),
                kv: g.kv.clone(),
            };
            (data, g.snapshot_seq)
        };
        let bytes = bin_codec::encode_snapshot(&snap_data)
            .map_err(|e| StorageIOError::read_state_machine(&io::Error::other(e)))?;
        let meta = SnapshotMeta {
            last_log_id: snap_data.last_applied,
            last_membership: snap_data.last_membership,
            snapshot_id: format!("snap-{seq}"),
        };
        self.lock_inner().last_snapshot = Some((meta.clone(), bytes.clone()));
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(bytes)),
        })
    }
}

impl RaftStateMachine<SpikeTypeConfig> for MemStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let g = self.lock_inner();
        Ok((g.last_applied, g.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<KvResponse>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<SpikeTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let batch: Vec<Entry<SpikeTypeConfig>> = entries.into_iter().collect();
        let mut responses = Vec::with_capacity(batch.len());
        let mut g = self.lock_inner();
        for entry in batch {
            g.last_applied = Some(entry.log_id);
            let idx = entry.log_id.index;
            let seq = match entry.payload {
                EntryPayload::Blank => 0,
                EntryPayload::Normal(cmd) => {
                    g.kv.insert(cmd.key, cmd.value);
                    cmd.seq
                }
                EntryPayload::Membership(mem) => {
                    g.last_membership = StoredMembership::new(Some(entry.log_id), mem);
                    0
                }
            };
            responses.push(KvResponse {
                seq,
                applied_index: idx,
            });
        }
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let raw = snapshot.into_inner();
        let decoded = bin_codec::decode_snapshot(&raw)
            .map_err(|e| StorageIOError::read_snapshot(None, &io::Error::other(e)))?;
        let mut g = self.lock_inner();
        g.last_applied = decoded.last_applied;
        g.last_membership = decoded.last_membership;
        g.kv = decoded.kv;
        g.last_snapshot = Some((meta.clone(), raw));
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<SpikeTypeConfig>>, StorageError<NodeId>> {
        let g = self.lock_inner();
        Ok(g.last_snapshot.as_ref().map(|(meta, bytes)| Snapshot {
            meta: meta.clone(),
            snapshot: Box::new(Cursor::new(bytes.clone())),
        }))
    }
}

/// Loopback TCP network factory with configurable RTT + Tailscale jitter injection.
#[derive(Clone)]
struct TcpNetworkFactory {
    delay: Arc<NetDelayInjector>,
}

struct TcpPeerClient {
    addr: String,
    stream: Option<TcpStream>,
    delay: Arc<NetDelayInjector>,
}

impl TcpPeerClient {
    async fn send_rpc(&mut self, rpc: &PeerRpc) -> Result<PeerRpcResp, io::Error> {
        let payload = bin_codec::encode_rpc(rpc).map_err(io::Error::other)?;
        self.delay.delay_one_way().await;

        let mut last_err: Option<io::Error> = None;
        for _ in 0..2 {
            let stream = match &mut self.stream {
                Some(s) => s,
                None => {
                    let s = TcpStream::connect(&self.addr).await?;
                    let _ = s.set_nodelay(true);
                    self.stream = Some(s);
                    match &mut self.stream {
                        Some(s) => s,
                        None => return Err(io::Error::other("missing tcp stream")),
                    }
                }
            };
            match write_frame(stream, &payload).await {
                Ok(()) => match read_frame(stream).await {
                    Ok(Some(resp_bytes)) => {
                        self.delay.delay_one_way().await;
                        let resp = bin_codec::decode_resp(&resp_bytes)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        return Ok(resp);
                    }
                    Ok(None) => {
                        self.stream = None;
                        last_err = Some(io::Error::new(io::ErrorKind::UnexpectedEof, "peer eof"));
                    }
                    Err(err) => {
                        self.stream = None;
                        last_err = Some(err);
                    }
                },
                Err(err) => {
                    self.stream = None;
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("tcp rpc failed")))
    }
}

impl RaftNetworkFactory<SpikeTypeConfig> for TcpNetworkFactory {
    type Network = TcpPeerClient;

    async fn new_client(&mut self, _target: NodeId, node: &BasicNode) -> Self::Network {
        TcpPeerClient {
            addr: node.addr.clone(),
            stream: None,
            delay: Arc::clone(&self.delay),
        }
    }
}

impl RaftNetwork<SpikeTypeConfig> for TcpPeerClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<SpikeTypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        match self.send_rpc(&PeerRpc::AppendEntries(rpc)).await {
            Ok(PeerRpcResp::AppendEntries(Ok(resp))) => Ok(resp),
            Ok(PeerRpcResp::AppendEntries(Err(err))) => {
                Err(RPCError::RemoteError(RemoteError::new(0, err)))
            }
            Ok(other) => Err(RPCError::Network(NetworkError::new(&io::Error::other(
                format!("unexpected rpc response: {other:?}"),
            )))),
            Err(err) => Err(RPCError::Unreachable(Unreachable::new(&err))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<SpikeTypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        match self.send_rpc(&PeerRpc::InstallSnapshot(rpc)).await {
            Ok(PeerRpcResp::InstallSnapshot(Ok(resp))) => Ok(resp),
            Ok(PeerRpcResp::InstallSnapshot(Err(err))) => {
                Err(RPCError::RemoteError(RemoteError::new(0, err)))
            }
            Ok(other) => Err(RPCError::Network(NetworkError::new(&io::Error::other(
                format!("unexpected snapshot response: {other:?}"),
            )))),
            Err(err) => Err(RPCError::Unreachable(Unreachable::new(&err))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        match self.send_rpc(&PeerRpc::Vote(rpc)).await {
            Ok(PeerRpcResp::Vote(Ok(resp))) => Ok(resp),
            Ok(PeerRpcResp::Vote(Err(err))) => Err(RPCError::RemoteError(RemoteError::new(0, err))),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&io::Error::other(
                format!("unexpected vote response: {other:?}"),
            )))),
            Err(err) => Err(RPCError::Unreachable(Unreachable::new(&err))),
        }
    }
}

/// Spawns the TCP server loop handling incoming peer RPCs for `raft`, tracking every accepted
/// connection handle and tearing them all down cleanly on `shutdown_tx` broadcast.
pub fn spawn_peer_server(
    listener: TcpListener,
    raft: SpikeOpenRaft,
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
                    let node = raft.clone();
                    let mut conn_shutdown = shutdown_tx.subscribe();
                    let handle = tokio::spawn(async move {
                        loop {
                            let req_bytes = tokio::select! {
                                _ = conn_shutdown.recv() => break,
                                res = tokio::time::timeout(INBOUND_READ_TIMEOUT, read_frame(&mut stream)) => {
                                    match res {
                                        Ok(Ok(Some(bytes))) => bytes,
                                        _ => break,
                                    }
                                }
                            };
                            let resp = match bin_codec::decode_rpc(&req_bytes) {
                                Ok(PeerRpc::AppendEntries(req)) => {
                                    PeerRpcResp::AppendEntries(node.append_entries(req).await)
                                }
                                Ok(PeerRpc::Vote(req)) => PeerRpcResp::Vote(node.vote(req).await),
                                Ok(PeerRpc::InstallSnapshot(req)) => {
                                    PeerRpcResp::InstallSnapshot(node.install_snapshot(req).await)
                                }
                                Err(err) => PeerRpcResp::DecodeErr(err),
                            };
                            let Ok(encoded) = bin_codec::encode_resp(&resp) else {
                                break;
                            };
                            if write_frame(&mut stream, &encoded).await.is_err() {
                                break;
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

/// Builds the standard `openraft` config matching the `raft-rs` benchmark timing parameters
/// (100 ms heartbeat, 500–1000 ms election timeout).
pub fn default_openraft_config() -> Result<Arc<Config>, String> {
    let cfg = Config {
        cluster_name: "rk-raft-spike".to_owned(),
        heartbeat_interval: 100,
        election_timeout_min: 500,
        election_timeout_max: 1_000,
        ..Config::default()
    };
    let validated = cfg
        .validate()
        .map_err(|e| format!("openraft config: {e}"))?;
    Ok(Arc::new(validated))
}

/// Single running `openraft` node (used both inside [`OpenRaftCluster`] and standalone processes).
pub struct OpenRaftNodeHandle {
    /// Node ID (`1`, `2`, or `3`).
    pub id: NodeId,
    /// Bound TCP peer address.
    pub addr: SocketAddr,
    /// `openraft` handle.
    pub raft: SpikeOpenRaft,
    /// Shared WAL fault/telemetry control.
    pub wal_control: Arc<WalControl>,
    /// In-memory state machine.
    pub sm: MemStateMachine,
    wal: Arc<AsyncDiskWal>,
    shutdown_tx: Option<broadcast::Sender<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
}

impl OpenRaftNodeHandle {
    /// Starts one `openraft` node listening on `bind_addr` with real WAL at `wal_path`.
    pub async fn start(
        id: NodeId,
        bind_addr: &str,
        wal_path: &Path,
        delay: Arc<NetDelayInjector>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;
        let wal_control = WalControl::new();
        let wal_path_owned = wal_path.to_path_buf();
        let wal_ctl_clone = Arc::clone(&wal_control);
        let wal = Arc::new(
            tokio::task::spawn_blocking(move || AsyncDiskWal::open(&wal_path_owned, wal_ctl_clone))
                .await
                .map_err(|e| format!("open wal join: {e}"))?
                .map_err(|e| format!("open wal: {e}"))?,
        );
        let log_store = DiskLogStore::new(Arc::clone(&wal));
        let sm = MemStateMachine::new();
        let net = TcpNetworkFactory { delay };
        let cfg = default_openraft_config()?;
        let raft = Raft::new(id, cfg, net, log_store, sm.clone())
            .await
            .map_err(|e| format!("openraft Raft::new: {e}"))?;

        let (shutdown_tx, _) = broadcast::channel(1);
        let server_task = spawn_peer_server(listener, raft.clone(), shutdown_tx.clone());

        Ok(Self {
            id,
            addr,
            raft,
            wal_control,
            sm,
            wal,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
        })
    }

    /// Gracefully shuts down the `openraft` node, all peer TCP connections, and the WAL.
    pub async fn shutdown(&mut self) {
        let _ = self.raft.shutdown().await;
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_task.take() {
            let _ = handle.await;
        }
        self.wal.shutdown().await;
    }
}

/// Real 3-node loopback-TCP + real-`fdatasync`-WAL `openraft 0.9.26` cluster.
pub struct OpenRaftCluster {
    nodes: BTreeMap<NodeId, OpenRaftNodeHandle>,
    wal_dir: std::path::PathBuf,
}

impl OpenRaftCluster {
    /// Starts a 3-node `openraft` cluster with real WAL files in `wal_dir` and `delay_profile`.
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

        let mut nodes = BTreeMap::new();
        let mut members = BTreeMap::new();

        for id in 1..=3_u64 {
            let delay = NetDelayInjector::new(delay_profile, seed ^ (id.wrapping_mul(0x9e37)));
            let wal_path = wal_dir.join(format!("openraft-node-{id}.wal"));
            let handle = OpenRaftNodeHandle::start(id, "127.0.0.1:0", &wal_path, delay).await?;
            members.insert(
                id,
                BasicNode {
                    addr: handle.addr.to_string(),
                },
            );
            nodes.insert(id, handle);
        }

        if let Some(first) = nodes.get(&1) {
            first
                .raft
                .initialize(members)
                .await
                .map_err(|e| format!("openraft initialize: {e}"))?;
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
                let metrics = handle.raft.metrics().borrow().clone();
                if let Some(leader) = metrics.current_leader {
                    if metrics.id == leader {
                        return Ok((leader, metrics.current_term));
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err("timed out waiting for openraft leader".to_owned());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Returns the WAL fault/telemetry control handle for `id`.
    #[must_use]
    pub fn wal_control(&self, id: NodeId) -> Option<Arc<WalControl>> {
        self.nodes.get(&id).map(|n| Arc::clone(&n.wal_control))
    }

    /// Returns `(current_leader, current_term)` observed on `id`.
    #[must_use]
    pub fn node_leader_and_term(&self, id: NodeId) -> Option<(Option<NodeId>, u64)> {
        self.nodes.get(&id).map(|n| {
            let m = n.raft.metrics().borrow().clone();
            (m.current_leader, m.current_term)
        })
    }

    /// Returns the distinct terms currently reported across all 3 nodes.
    #[must_use]
    pub fn max_term(&self) -> u64 {
        self.nodes
            .values()
            .map(|n| n.raft.metrics().borrow().current_term)
            .max()
            .unwrap_or(0)
    }

    /// Returns all node IDs in the cluster.
    #[must_use]
    pub fn node_ids(&self) -> BTreeSet<NodeId> {
        self.nodes.keys().copied().collect()
    }

    /// Submits one client write through `leader_id` and returns `(client_apply_latency_us, applied_index)`.
    ///
    /// Note: `openraft 0.9.26`'s `Raft::client_write` blocks through local WAL `LogFlushed`,
    /// quorum replication, and local state-machine apply, and does not expose a separate
    /// pre-apply quorum commit-detection latency metric.
    pub async fn client_write(
        &self,
        leader_id: NodeId,
        seq: u64,
        value: Vec<u8>,
    ) -> Result<(u64, u64), String> {
        let Some(node) = self.nodes.get(&leader_id) else {
            return Err(format!("unknown leader {leader_id}"));
        };
        let start = Instant::now();
        let cmd = KvCommand {
            seq,
            key: format!("k-{seq}"),
            value,
        };
        let resp = node
            .raft
            .client_write(cmd)
            .await
            .map_err(|e| format!("openraft client_write: {e}"))?;
        let elapsed_us = start.elapsed().as_micros() as u64;
        Ok((elapsed_us, resp.data.applied_index))
    }

    /// Shuts down all 3 nodes and removes temporary WAL files without blocking Tokio workers.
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use openraft::storage::RaftLogStorageExt;

    use super::*;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_wal_path(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rk-openraft-unit-{tag}-{}-{id}.wal",
            std::process::id()
        ))
    }

    fn make_entry(term: u64, index: u64, key: &str) -> Entry<SpikeTypeConfig> {
        Entry {
            log_id: LogId::new(LeaderId::new(term, 1), index),
            payload: EntryPayload::Normal(KvCommand {
                seq: index,
                key: key.to_owned(),
                value: vec![b'v'; 16],
            }),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn disk_log_store_append_is_immediately_readable_before_wal_sync() {
        let path = unique_wal_path("immediate-vis");
        let ctl = WalControl::new();
        // Stall WAL fdatasync so append() returns well before durability completes.
        ctl.set_stall_ms(80);
        let wal = Arc::new(AsyncDiskWal::open(&path, Arc::clone(&ctl)).expect("open wal"));
        let mut store = DiskLogStore::new(Arc::clone(&wal));

        let e1 = make_entry(1, 1, "k-1");
        let e2 = make_entry(1, 2, "k-2");
        let (cb_tx, cb_rx) = oneshot::channel();

        store
            .append_with_callback(vec![e1.clone(), e2.clone()], AppendCallback::Oneshot(cb_tx))
            .await
            .expect("append must succeed");

        // Immediately upon append() returning (before WAL fdatasync finishes), entries MUST be
        // readable via try_get_log_entries() and visible in get_log_state().
        let mut reader = store.get_log_reader().await;
        let read_back = reader
            .try_get_log_entries(1..=2)
            .await
            .expect("try_get_log_entries");
        assert_eq!(read_back, vec![e1, e2.clone()]);
        let state = store.get_log_state().await.expect("get_log_state");
        assert_eq!(state.last_log_id, Some(e2.log_id));

        // Durability callback resolves Ok(()) once fdatasync completes.
        cb_rx
            .await
            .expect("callback channel")
            .expect("wal flush ok");
        assert_eq!(ctl.sync_count(), 1);

        wal.shutdown().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn disk_log_store_append_rolls_back_and_poisons_on_wal_eio() {
        let path = unique_wal_path("eio-rollback");
        let ctl = WalControl::new();
        let wal = Arc::new(AsyncDiskWal::open(&path, Arc::clone(&ctl)).expect("open wal"));
        let mut store = DiskLogStore::new(Arc::clone(&wal));

        // 1. Durable baseline entry 1 succeeds.
        let e1 = make_entry(1, 1, "k-1");
        store
            .blocking_append(vec![e1.clone()])
            .await
            .expect("baseline append");

        // 2. Enable WAL EIO: entry 2 fails persistence, surfaces Err via callback, rolls back
        //    from the in-memory log, and poisons the store against subsequent writes.
        ctl.set_inject_eio(true);
        let e2 = make_entry(1, 2, "k-2");
        let (cb_tx, cb_rx) = oneshot::channel();
        store
            .append_with_callback(vec![e2], AppendCallback::Oneshot(cb_tx))
            .await
            .expect("append enqueue");

        let cb_res = cb_rx.await.expect("callback channel");
        assert!(
            cb_res.is_err(),
            "WAL EIO must surface Err through LogFlushed callback"
        );
        assert_eq!(ctl.eio_injected(), 1);

        let mut reader = store.get_log_reader().await;
        let entries = reader
            .try_get_log_entries(1..=2)
            .await
            .expect("try_get_log_entries after rollback");
        assert_eq!(
            entries,
            vec![e1.clone()],
            "failed entry 2 must be rolled back from in-memory log"
        );
        let state = store.get_log_state().await.expect("get_log_state");
        assert_eq!(
            state.last_log_id,
            Some(e1.log_id),
            "last_log_id must roll back to durable entry 1"
        );

        // 3. Even after clearing WAL EIO, the poisoned store rejects subsequent appends.
        ctl.set_inject_eio(false);
        let e3 = make_entry(1, 2, "k-3");
        let poisoned_res = store.blocking_append(vec![e3]).await;
        assert!(
            poisoned_res.is_err(),
            "poisoned DiskLogStore must reject subsequent appends"
        );

        wal.shutdown().await;
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bin_codec_rejects_oversized_counts_without_allocating() {
        // Crafted AppendEntries RPC with cnt = u32::MAX on a tiny payload.
        let mut raw_rpc = Vec::new();
        raw_rpc.extend_from_slice(&[b'O', b'R', 1]); // WIRE_MAGIC
        raw_rpc.push(1); // RPC_TAG_APPEND
        raw_rpc.extend_from_slice(&1_u64.to_le_bytes()); // vote.term
        raw_rpc.extend_from_slice(&1_u64.to_le_bytes()); // vote.node_id
        raw_rpc.push(1); // vote.committed
        raw_rpc.push(0); // prev_log_id = None
        raw_rpc.push(0); // leader_commit = None
        raw_rpc.extend_from_slice(&u32::MAX.to_le_bytes()); // crafted oversized entry count

        let err = bin_codec::decode_rpc(&raw_rpc)
            .expect_err("oversized AppendEntries entry count must be rejected");
        assert!(
            err.contains("exceeds remaining") || err.contains("overflow"),
            "unexpected decode_rpc error: {err}"
        );

        // Crafted snapshot with oversized KV count (u32::MAX).
        let mut raw_snap = Vec::new();
        raw_snap.push(0); // last_applied = None
        raw_snap.push(0); // last_membership.log_id = None
        raw_snap.extend_from_slice(&0_u32.to_le_bytes()); // cfg_len = 0
        raw_snap.extend_from_slice(&0_u32.to_le_bytes()); // node_len = 0
        raw_snap.extend_from_slice(&u32::MAX.to_le_bytes()); // crafted oversized kv count

        let snap_err = bin_codec::decode_snapshot(&raw_snap)
            .expect_err("oversized snapshot kv count must be rejected");
        assert!(
            snap_err.contains("exceeds remaining") || snap_err.contains("overflow"),
            "unexpected decode_snapshot error: {snap_err}"
        );

        // Crafted snapshot with oversized membership cfg_len (u32::MAX).
        let mut raw_mem = Vec::new();
        raw_mem.push(0); // last_applied = None
        raw_mem.push(0); // last_membership.log_id = None
        raw_mem.extend_from_slice(&u32::MAX.to_le_bytes()); // crafted oversized cfg_len

        let mem_err = bin_codec::decode_snapshot(&raw_mem)
            .expect_err("oversized membership cfg_len must be rejected");
        assert!(
            mem_err.contains("exceeds remaining") || mem_err.contains("overflow"),
            "unexpected membership error: {mem_err}"
        );
    }
}
