//! Peer messages and their strict, CRC32C-sealed wire codec.
//!
//! ```text
//!  0     2    3    4           12        20      28        36              len-4   len
//!  | "RM" | v  | tag| cluster u64| from u64| to u64| term u64| [lineage u64] body | crc32c |
//! ```
//!
//! `v` is [`MSG_VERSION`] (`1`) when the sender's lineage is unassigned (`0`) and
//! [`MSG_VERSION_LINEAGE`] (`2`, followed by the nonzero `lineage u64`) otherwise, so
//! every message has exactly one encoding (a `v2` frame carrying lineage `0` is refused).
//!
//! One canonical wire format: every frame is bounded by [`MAX_MESSAGE_BYTES`],
//! [`Message::decode`] never panics, refuses unknown versions, unknown tags, non-boolean
//! flags and trailing bytes, never trusts a count beyond the bytes present and
//! re-verifies every entry it carries ([`HaEntry::from_raw`]). Cluster-ID, destination
//! and term checks happen in the consensus core (a mismatching cluster ID is dropped and
//! counted).

use core::fmt;

use bytes::Bytes;

use crate::codec::CodecError;
use crate::ha::conf::NodeId;
use crate::ha::log::HaEntry;
use crate::ha::wire::{Rd, check_crc, put_bytes, put_u8, put_u32, put_u64, seal_crc};

/// Message magic.
pub const MSG_MAGIC: [u8; 2] = *b"RM";
/// Wire version byte of a message without a lineage (sender's lineage unassigned).
pub const MSG_VERSION: u8 = 1;
/// Wire version byte of a message carrying the sender's nonzero
/// [`Message::lineage_id`] right after the term.
pub const MSG_VERSION_LINEAGE: u8 = 2;
/// Hard cap on one encoded message (transport frames above it are refused).
pub const MAX_MESSAGE_BYTES: usize = 8 << 20;

/// One snapshot transfer chunk (`InstallSnapshot`).
#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotChunk {
    /// Index the snapshot covers.
    pub index: u64,
    /// Term of [`Self::index`].
    pub term: u64,
    /// Size of the whole snapshot blob.
    pub total_len: u64,
    /// CRC32C of the whole blob (verified once reassembled).
    pub total_crc: u32,
    /// Offset of [`Self::data`] in the blob.
    pub offset: u64,
    /// Chunk bytes (the frame CRC covers them).
    pub data: Bytes,
}

/// Message body.
#[derive(Clone, PartialEq, Eq)]
pub enum MsgBody {
    /// Log replication (also carries the commit index).
    Append {
        /// Index preceding `entries`.
        prev_index: u64,
        /// Term at `prev_index`.
        prev_term: u64,
        /// Leader commit index.
        commit: u64,
        /// Entries starting at `prev_index + 1`.
        entries: Vec<HaEntry>,
    },
    /// Reply to [`MsgBody::Append`] (sent only once the entries are durable).
    AppendResp {
        /// `true` when `prev` did not match.
        reject: bool,
        /// Accepted: last durable matching index. Rejected: the rejected `prev_index`.
        index: u64,
        /// Rejected: the follower's last index (fast back-off hint). `0` on an accept.
        hint: u64,
    },
    /// (Pre-)vote request.
    Vote {
        /// Pre-vote round (no term change, no durable vote).
        pre: bool,
        /// Leadership transfer: voters ignore their leader lease.
        force: bool,
        /// Candidate's last log index.
        last_index: u64,
        /// Candidate's last log term.
        last_term: u64,
    },
    /// Vote reply.
    VoteResp {
        /// Reply to a pre-vote.
        pre: bool,
        /// Vote granted.
        granted: bool,
    },
    /// Leader liveness + commit propagation + ReadIndex confirmation round.
    Heartbeat {
        /// `min(follower match, leader commit)`.
        commit: u64,
        /// Newest ReadIndex round id.
        ctx: u64,
    },
    /// Heartbeat acknowledgement.
    HeartbeatResp {
        /// Echoed round id.
        ctx: u64,
    },
    /// One snapshot chunk.
    Snapshot(SnapshotChunk),
    /// Snapshot transfer progress.
    SnapshotResp {
        /// Snapshot index.
        index: u64,
        /// Next offset the follower expects (`total_len` once installed durably).
        next_offset: u64,
        /// The transfer failed verification and must restart.
        reject: bool,
    },
    /// Follower → leader ReadIndex request.
    ReadIndex {
        /// Follower-local request id.
        ctx: u64,
        /// The follower's per-boot nonce ([`crate::ha::NodeConfig::boot_nonce`]): with
        /// `ctx` it names the request uniquely across follower restarts.
        boot: u64,
    },
    /// Leader → follower ReadIndex answer.
    ReadIndexResp {
        /// Echoed request id.
        ctx: u64,
        /// Echoed per-boot nonce (a reply to a previous incarnation is ignored).
        boot: u64,
        /// Read index (valid when `ok`).
        index: u64,
        /// Leadership confirmed by a quorum.
        ok: bool,
    },
    /// Leadership transfer: campaign now.
    TimeoutNow,
    /// Follower → leader forwarded client write ([`crate::ha::HaConfig::forward_writes`]).
    /// An empty `data` is a capability probe.
    Forward {
        /// Follower-local request id (strictly increasing per `boot`).
        ctx: u64,
        /// The follower's per-boot nonce: with `ctx` it names the request uniquely.
        boot: u64,
        /// Encoded proposal (`crate::ha::fwd`), or empty for a probe.
        data: Bytes,
    },
    /// Leader → follower answer to [`MsgBody::Forward`].
    ForwardResp {
        /// Echoed request id.
        ctx: u64,
        /// Echoed per-boot nonce (a reply to a previous incarnation is ignored).
        boot: u64,
        /// Leader applied index the outcome covers (the follower answers once its own
        /// state machine applied it).
        index: u64,
        /// Encoded outcome (`crate::ha::fwd`), or empty for a probe acknowledgement.
        data: Bytes,
    },
}

/// One peer message.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    /// Cluster the sender belongs to.
    pub cluster_id: u64,
    /// Sender.
    pub from: NodeId,
    /// Destination.
    pub to: NodeId,
    /// Sender's term (the proposed term for a pre-vote).
    pub term: u64,
    /// Sender's cluster lineage ([`crate::ha::lineage`]; `0`: unassigned). A receiver
    /// with a different nonzero lineage drops the message before anything else.
    pub lineage_id: u64,
    /// Body.
    pub body: MsgBody,
}

const _: () = assert!(core::mem::size_of::<Message>() <= 128);

impl MsgBody {
    const fn tag(&self) -> u8 {
        match self {
            Self::Append { .. } => 1,
            Self::AppendResp { .. } => 2,
            Self::Vote { .. } => 3,
            Self::VoteResp { .. } => 4,
            Self::Heartbeat { .. } => 5,
            Self::HeartbeatResp { .. } => 6,
            Self::Snapshot(_) => 7,
            Self::SnapshotResp { .. } => 8,
            Self::ReadIndex { .. } => 9,
            Self::ReadIndexResp { .. } => 10,
            Self::TimeoutNow => 11,
            Self::Forward { .. } => 12,
            Self::ForwardResp { .. } => 13,
        }
    }

    /// Short stable name (traces, metrics).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Append { .. } => "append",
            Self::AppendResp { .. } => "append-resp",
            Self::Vote { .. } => "vote",
            Self::VoteResp { .. } => "vote-resp",
            Self::Heartbeat { .. } => "heartbeat",
            Self::HeartbeatResp { .. } => "heartbeat-resp",
            Self::Snapshot(_) => "snapshot",
            Self::SnapshotResp { .. } => "snapshot-resp",
            Self::ReadIndex { .. } => "read-index",
            Self::ReadIndexResp { .. } => "read-index-resp",
            Self::TimeoutNow => "timeout-now",
            Self::Forward { .. } => "forward",
            Self::ForwardResp { .. } => "forward-resp",
        }
    }
}

impl fmt::Debug for Message {
    /// Compact (headers + sizes, never payload bytes): traces stay cheap.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}->{} t{} L{:x} {}",
            self.from,
            self.to,
            self.term,
            self.lineage_id,
            self.body.name()
        )?;
        match &self.body {
            MsgBody::Append {
                prev_index,
                prev_term,
                commit,
                entries,
            } => write!(
                f,
                "(prev {prev_index}/{prev_term} c{commit} n{})",
                entries.len()
            ),
            MsgBody::AppendResp {
                reject,
                index,
                hint,
            } => write!(f, "(rej {reject} i{index} h{hint})"),
            MsgBody::Snapshot(c) => write!(f, "(i{} off {} n{})", c.index, c.offset, c.data.len()),
            MsgBody::SnapshotResp {
                index,
                next_offset,
                reject,
            } => write!(f, "(i{index} next {next_offset} rej {reject})"),
            MsgBody::Vote { pre, .. } | MsgBody::VoteResp { pre, .. } => write!(f, "(pre {pre})"),
            MsgBody::Forward { ctx, data, .. } => write!(f, "(ctx {ctx} n{})", data.len()),
            MsgBody::ForwardResp {
                ctx, index, data, ..
            } => write!(f, "(ctx {ctx} i{index} n{})", data.len()),
            _ => Ok(()),
        }
    }
}

impl Message {
    /// Appends the sealed wire encoding to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        let start = out.len();
        out.extend_from_slice(&MSG_MAGIC);
        let with_lineage = self.lineage_id != 0;
        put_u8(
            out,
            if with_lineage {
                MSG_VERSION_LINEAGE
            } else {
                MSG_VERSION
            },
        );
        put_u8(out, self.body.tag());
        put_u64(out, self.cluster_id);
        put_u64(out, self.from);
        put_u64(out, self.to);
        put_u64(out, self.term);
        if with_lineage {
            put_u64(out, self.lineage_id);
        }
        if let Err(e) = encode_body(&self.body, out) {
            out.truncate(start);
            return Err(e);
        }
        seal_crc(out, start);
        if out.len() - start > MAX_MESSAGE_BYTES {
            out.truncate(start);
            return Err(CodecError::TooLarge);
        }
        Ok(())
    }

    /// Exact number of bytes [`Self::encode_into`] appends (header, body and CRC).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        // magic + version + tag + cluster/from/to/term (+ lineage) + trailing CRC.
        let mut n: usize = 2 + 1 + 1 + 8 * 4 + 4;
        if self.lineage_id != 0 {
            n += 8;
        }
        n.saturating_add(match &self.body {
            MsgBody::Append { entries, .. } => entries.iter().fold(8 * 3 + 4usize, |len, e| {
                len.saturating_add(4).saturating_add(e.raw.len())
            }),
            // AppendResp: success u8 + 2 x u64; SnapshotResp: 2 x u64 + u8 (same 17 bytes).
            MsgBody::AppendResp { .. } | MsgBody::SnapshotResp { .. } => 1 + 8 + 8,
            MsgBody::Vote { .. } => 1 + 1 + 8 + 8,
            MsgBody::VoteResp { .. } => 1 + 1,
            MsgBody::Heartbeat { .. } | MsgBody::ReadIndex { .. } => 8 + 8,
            MsgBody::HeartbeatResp { .. } => 8,
            MsgBody::Snapshot(c) => c.data.len().saturating_add(8 + 8 + 8 + 4 + 8 + 4),
            MsgBody::ReadIndexResp { .. } => 8 + 8 + 8 + 1,
            MsgBody::TimeoutNow => 0,
            MsgBody::Forward { data, .. } => data.len().saturating_add(8 + 8 + 4),
            MsgBody::ForwardResp { data, .. } => data.len().saturating_add(8 + 8 + 8 + 4),
        })
    }

    /// Encodes into a fresh buffer sized exactly to [`Self::encoded_len`]: one
    /// allocation, no growth copies (replication messages can be large).
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decodes and fully verifies one message.
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() > MAX_MESSAGE_BYTES {
            return Err(CodecError::TooLarge);
        }
        let mut r = Rd::new(check_crc(buf)?);
        if r.take(2)? != MSG_MAGIC {
            return Err(CodecError::BadMagic);
        }
        let v = r.u8()?;
        if v != MSG_VERSION && v != MSG_VERSION_LINEAGE {
            return Err(CodecError::BadVersion(u16::from(v)));
        }
        let tag = r.u8()?;
        let cluster_id = r.u64()?;
        let from = r.u64()?;
        let to = r.u64()?;
        let term = r.u64()?;
        let lineage_id = if v == MSG_VERSION_LINEAGE {
            let l = r.u64()?;
            if l == 0 {
                return Err(CodecError::Invalid("v2 message without a lineage"));
            }
            l
        } else {
            0
        };
        let body = decode_body(tag, &mut r)?;
        r.finish()?;
        Ok(Message {
            cluster_id,
            from,
            to,
            term,
            lineage_id,
            body,
        })
    }
}

fn put_bool(out: &mut Vec<u8>, b: bool) {
    put_u8(out, u8::from(b));
}

fn encode_body(body: &MsgBody, out: &mut Vec<u8>) -> Result<(), CodecError> {
    match body {
        MsgBody::Append {
            prev_index,
            prev_term,
            commit,
            entries,
        } => {
            put_u64(out, *prev_index);
            put_u64(out, *prev_term);
            put_u64(out, *commit);
            put_u32(
                out,
                u32::try_from(entries.len()).map_err(|_big| CodecError::TooLarge)?,
            );
            for e in entries {
                put_bytes(out, &e.raw)?;
            }
        }
        MsgBody::AppendResp {
            reject,
            index,
            hint,
        } => {
            put_bool(out, *reject);
            put_u64(out, *index);
            put_u64(out, *hint);
        }
        MsgBody::Vote {
            pre,
            force,
            last_index,
            last_term,
        } => {
            put_bool(out, *pre);
            put_bool(out, *force);
            put_u64(out, *last_index);
            put_u64(out, *last_term);
        }
        MsgBody::VoteResp { pre, granted } => {
            put_bool(out, *pre);
            put_bool(out, *granted);
        }
        MsgBody::Heartbeat { commit, ctx } => {
            put_u64(out, *commit);
            put_u64(out, *ctx);
        }
        MsgBody::HeartbeatResp { ctx } => put_u64(out, *ctx),
        MsgBody::ReadIndex { ctx, boot } => {
            put_u64(out, *ctx);
            put_u64(out, *boot);
        }
        MsgBody::Snapshot(c) => {
            put_u64(out, c.index);
            put_u64(out, c.term);
            put_u64(out, c.total_len);
            put_u32(out, c.total_crc);
            put_u64(out, c.offset);
            put_bytes(out, &c.data)?;
        }
        MsgBody::SnapshotResp {
            index,
            next_offset,
            reject,
        } => {
            put_u64(out, *index);
            put_u64(out, *next_offset);
            put_bool(out, *reject);
        }
        MsgBody::ReadIndexResp {
            ctx,
            boot,
            index,
            ok,
        } => {
            put_u64(out, *ctx);
            put_u64(out, *boot);
            put_u64(out, *index);
            put_bool(out, *ok);
        }
        MsgBody::TimeoutNow => {}
        MsgBody::Forward { ctx, boot, data } => {
            put_u64(out, *ctx);
            put_u64(out, *boot);
            put_bytes(out, data)?;
        }
        MsgBody::ForwardResp {
            ctx,
            boot,
            index,
            data,
        } => {
            put_u64(out, *ctx);
            put_u64(out, *boot);
            put_u64(out, *index);
            put_bytes(out, data)?;
        }
    }
    Ok(())
}

fn get_bool(r: &mut Rd<'_>) -> Result<bool, CodecError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CodecError::Invalid("bool")),
    }
}

fn decode_append(r: &mut Rd<'_>) -> Result<MsgBody, CodecError> {
    let prev_index = r.u64()?;
    let prev_term = r.u64()?;
    let commit = r.u64()?;
    let n = usize::try_from(r.u32()?).map_err(|_big| CodecError::TooLarge)?;
    // Each entry needs at least its 4-byte length: never pre-allocate beyond the input.
    let mut entries = Vec::with_capacity(n.min(r.remaining() / 4));
    let mut expect = prev_index;
    for _ in 0..n {
        let e = HaEntry::from_raw(Bytes::copy_from_slice(r.bytes()?))?;
        expect += 1;
        if e.index != expect {
            return Err(CodecError::Invalid("append entries not contiguous"));
        }
        entries.push(e);
    }
    Ok(MsgBody::Append {
        prev_index,
        prev_term,
        commit,
        entries,
    })
}

fn decode_body(tag: u8, r: &mut Rd<'_>) -> Result<MsgBody, CodecError> {
    Ok(match tag {
        1 => decode_append(r)?,
        2 => MsgBody::AppendResp {
            reject: get_bool(r)?,
            index: r.u64()?,
            hint: r.u64()?,
        },
        3 => MsgBody::Vote {
            pre: get_bool(r)?,
            force: get_bool(r)?,
            last_index: r.u64()?,
            last_term: r.u64()?,
        },
        4 => MsgBody::VoteResp {
            pre: get_bool(r)?,
            granted: get_bool(r)?,
        },
        5 => MsgBody::Heartbeat {
            commit: r.u64()?,
            ctx: r.u64()?,
        },
        6 => MsgBody::HeartbeatResp { ctx: r.u64()? },
        7 => MsgBody::Snapshot(SnapshotChunk {
            index: r.u64()?,
            term: r.u64()?,
            total_len: r.u64()?,
            total_crc: r.u32()?,
            offset: r.u64()?,
            data: Bytes::copy_from_slice(r.bytes()?),
        }),
        8 => MsgBody::SnapshotResp {
            index: r.u64()?,
            next_offset: r.u64()?,
            reject: get_bool(r)?,
        },
        9 => MsgBody::ReadIndex {
            ctx: r.u64()?,
            boot: r.u64()?,
        },
        10 => MsgBody::ReadIndexResp {
            ctx: r.u64()?,
            boot: r.u64()?,
            index: r.u64()?,
            ok: get_bool(r)?,
        },
        11 => MsgBody::TimeoutNow,
        12 => MsgBody::Forward {
            ctx: r.u64()?,
            boot: r.u64()?,
            data: Bytes::copy_from_slice(r.bytes()?),
        },
        13 => MsgBody::ForwardResp {
            ctx: r.u64()?,
            boot: r.u64()?,
            index: r.u64()?,
            data: Bytes::copy_from_slice(r.bytes()?),
        },
        t => return Err(CodecError::BadTag(t)),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use proptest::prelude::*;

    use super::*;
    use crate::codec::EntryKind;

    fn sample() -> Vec<Message> {
        let e1 = HaEntry::store(2, 6, EntryKind::Noop).unwrap();
        let mut m = crate::ha::conf::Membership::with_voters(&[1, 2, 3]);
        m = m.apply(crate::ha::conf::ConfChange::AddLearner(4)).unwrap();
        let e2 = HaEntry::conf(2, 7, crate::ha::conf::ConfChange::AddLearner(4), &m);
        let bodies = vec![
            MsgBody::Append {
                prev_index: 5,
                prev_term: 1,
                commit: 4,
                entries: vec![e1, e2],
            },
            MsgBody::AppendResp {
                reject: true,
                index: 5,
                hint: 3,
            },
            MsgBody::AppendResp {
                reject: false,
                index: 9,
                hint: 0,
            },
            MsgBody::Vote {
                pre: true,
                force: false,
                last_index: 9,
                last_term: 2,
            },
            MsgBody::Vote {
                pre: false,
                force: true,
                last_index: 9,
                last_term: 2,
            },
            MsgBody::VoteResp {
                pre: false,
                granted: true,
            },
            MsgBody::Heartbeat { commit: 3, ctx: 8 },
            MsgBody::HeartbeatResp { ctx: 8 },
            MsgBody::Snapshot(SnapshotChunk {
                index: 10,
                term: 2,
                total_len: 100,
                total_crc: 7,
                offset: 50,
                data: Bytes::from_static(b"chunk"),
            }),
            MsgBody::SnapshotResp {
                index: 10,
                next_offset: 55,
                reject: false,
            },
            MsgBody::ReadIndex {
                ctx: 1,
                boot: 0xB007,
            },
            MsgBody::ReadIndexResp {
                ctx: 1,
                boot: 0xB007,
                index: 9,
                ok: true,
            },
            MsgBody::TimeoutNow,
            MsgBody::Forward {
                ctx: 7,
                boot: 0xB007,
                data: Bytes::from_static(b"\x01\x03proposal"),
            },
            MsgBody::Forward {
                ctx: 8,
                boot: 0xB007,
                data: Bytes::new(),
            },
            MsgBody::ForwardResp {
                ctx: 7,
                boot: 0xB007,
                index: 12,
                data: Bytes::from_static(b"\x01\x0eoutcome"),
            },
        ];
        bodies
            .into_iter()
            .flat_map(|body| {
                [0, 0xA11C_E5ED_u64].map(|lineage_id| Message {
                    cluster_id: 0xC1,
                    from: 1,
                    to: 2,
                    term: 2,
                    lineage_id,
                    body: body.clone(),
                })
            })
            .collect()
    }

    #[test]
    fn every_message_roundtrips_and_every_bit_flip_is_rejected() {
        for m in sample() {
            let buf = m.encode().unwrap();
            // Exact pre-allocation: the buffer never grew (no realloc copies).
            assert_eq!(buf.capacity(), buf.len(), "{m:?}");
            assert_eq!(buf.len(), m.encoded_len(), "{m:?}");
            assert_eq!(Message::decode(&buf).unwrap(), m);
            for i in 0..buf.len() {
                let mut bad = buf.clone();
                bad[i] ^= 0x01;
                assert!(Message::decode(&bad).is_err(), "{m:?} flip {i}");
            }
            assert!(Message::decode(&buf[..buf.len() - 1]).is_err());
        }
    }

    #[test]
    fn vote_rejects_trailing_bytes() {
        let m = Message {
            cluster_id: 0xC1,
            from: 1,
            to: 2,
            term: 4,
            lineage_id: 0,
            body: MsgBody::Vote {
                pre: false,
                force: false,
                last_index: 9,
                last_term: 3,
            },
        };
        let canonical = m.encode().unwrap();
        let mut with_tail = canonical[..canonical.len() - 4].to_vec();
        with_tail.push(1);
        seal_crc(&mut with_tail, 0);
        assert_eq!(
            Message::decode(&with_tail).unwrap_err(),
            CodecError::TrailingBytes
        );
    }

    #[test]
    fn lineage_selects_the_version_and_v2_without_lineage_is_refused() {
        let mut m = sample().swap_remove(0);
        m.lineage_id = 0;
        assert_eq!(m.encode().unwrap()[2], MSG_VERSION);
        m.lineage_id = 9;
        let v2 = m.encode().unwrap();
        assert_eq!(v2[2], MSG_VERSION_LINEAGE);
        assert_eq!(Message::decode(&v2).unwrap().lineage_id, 9);
        // A v2 frame with lineage 0 is non-canonical.
        let mut bad = v2[..v2.len() - 4].to_vec();
        bad[36..44].copy_from_slice(&0u64.to_le_bytes());
        seal_crc(&mut bad, 0);
        assert!(Message::decode(&bad).is_err());
    }

    proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            if let Ok(m) = Message::decode(&bytes) {
                prop_assert_eq!(m.encode().unwrap(), bytes.clone());
            }
        }
    }
}
