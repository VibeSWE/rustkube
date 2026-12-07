//! Follower → leader write forwarding: the payload codec of
//! [`crate::ha::MsgBody::Forward`] / [`crate::ha::MsgBody::ForwardResp`].
//!
//! A replica configured with [`crate::ha::HaConfig::forward_writes`] that is not the
//! Raft leader hands a client write ([`Proposal`]) to the leader of its current term
//! instead of answering `503`. The leader stages it exactly like a local proposal (the
//! same CAS / batch / Lease-fence pre-evaluation against its tentative state, the same
//! quorum-durable commit) and returns the [`ProposalOutcome`] plus the applied index it
//! covers; the follower answers its client only once its own state machine applied that
//! index (read-your-writes on every voter).
//!
//! ## Wire rules (fail closed)
//! * Versioned ([`FWD_VERSION`]); unknown versions, tags, flag bits, non-boolean bytes
//!   and trailing bytes are refused; no count is trusted beyond the bytes present.
//! * The whole [`crate::ha::Message`] frame is CRC32C-sealed, mTLS-authenticated and
//!   lineage-fenced before any payload is decoded.
//! * [`StoreError::Transient`] carries a `&'static str`: only messages of the
//!   [`TRANSIENT`] table travel by code; any other one decodes as the generic
//!   [`GENERIC_TRANSIENT`] — never as a message that would make the follower retry.
//! * A probe (an empty `Forward` payload) asks whether the leader speaks this protocol;
//!   its empty `ForwardResp` is the capability acknowledgement.

use bytes::Bytes;
use rk_store_api::{
    BatchOp, BatchOpResult, BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, Revision,
    StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
};

use crate::codec::CodecError;
use crate::ha::wire::{Rd, put_bytes, put_u8, put_u32, put_u64};
use crate::{Proposal, ProposalOutcome, ProposalResult};

/// Payload format version of both directions.
pub(crate) const FWD_VERSION: u8 = 1;

/// Generic transient failure of a forwarded write (definitely not applied, never
/// retried automatically by the follower).
pub(crate) const GENERIC_TRANSIENT: &str = "forwarded write failed on the raft leader";
/// The follower could not decode the leader's answer (outcome unknown: `504`).
pub(crate) const MALFORMED: &str = "malformed forwarded write";
/// Leader-side "not leader" (definitely not applied: the follower re-routes).
pub(crate) const NOT_LEADER_MSG: &str = "not the raft leader";
/// Leader-side "entry overwritten by another term" (definitely not committed: the
/// follower re-routes).
pub(crate) const LEADERSHIP_CHANGED_MSG: &str =
    "leadership changed; the proposal was not committed";

/// [`StoreError::Transient`] messages with a stable wire code (their index). Append
/// only: a code never changes meaning.
const TRANSIENT: &[&str] = &[
    GENERIC_TRANSIENT,
    NOT_LEADER_MSG,
    LEADERSHIP_CHANGED_MSG,
    "leader not ready (timeout)",
    "entry exceeds the WAL record limit",
    "replica stopped after a fatal error",
    "revision space exhausted",
    "key version space exhausted",
    "invalid rv_offset",
    "WAL ring full",
    "unstaged entry",
    rk_store_api::CHECK_IN_TXN,
    "store poisoned by a WAL failure; reopen",
    "raft replica is shut down",
    "raft replica queue full",
    MALFORMED,
    "forwarded proposal too large",
];

/// `true` for an answer that proves the forwarded proposal was **not** applied and can
/// never commit later, so the follower may hand it to the next leader.
pub(crate) fn is_reroutable(e: &StoreError) -> bool {
    matches!(e, StoreError::Transient(m) if *m == NOT_LEADER_MSG || *m == LEADERSHIP_CHANGED_MSG)
}

const P_TXN: u8 = 1;
const P_BATCH: u8 = 2;
const P_COMPACT: u8 = 3;

const O_TXN_COMMITTED: u8 = 1;
const O_TXN_CONFLICT: u8 = 2;
const O_BATCH: u8 = 3;
const O_COMPACT: u8 = 4;
const E_CONFLICT: u8 = 10;
const E_COMPACTED: u8 = 11;
const E_NOT_FOUND: u8 = 12;
const E_TRANSIENT: u8 = 13;
const E_UNCERTAIN: u8 = 14;

/// Smallest encoding of one batch op (key length + op tag + expect tag): bounds the
/// pre-allocation of a decoded batch by the bytes actually present.
const MIN_OP_BYTES: usize = 6;
/// Smallest encoding of one batch result (mutated + two absent options).
const MIN_RESULT_BYTES: usize = 3;

// ---------------------------------------------------------------------- helpers

fn put_bool(out: &mut Vec<u8>, b: bool) {
    put_u8(out, u8::from(b));
}

fn get_bool(r: &mut Rd<'_>) -> Result<bool, CodecError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CodecError::Invalid("bool")),
    }
}

fn put_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        None => put_u8(out, 0),
        Some(x) => {
            put_u8(out, 1);
            put_u32(out, x);
        }
    }
}

fn get_opt_u32(r: &mut Rd<'_>) -> Result<Option<u32>, CodecError> {
    Ok(if get_bool(r)? { Some(r.u32()?) } else { None })
}

fn put_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        None => put_u8(out, 0),
        Some(x) => {
            put_u8(out, 1);
            put_u64(out, x);
        }
    }
}

fn get_opt_u64(r: &mut Rd<'_>) -> Result<Option<u64>, CodecError> {
    Ok(if get_bool(r)? { Some(r.u64()?) } else { None })
}

fn get_owned(r: &mut Rd<'_>) -> Result<Bytes, CodecError> {
    Ok(Bytes::copy_from_slice(r.bytes()?))
}

fn put_expect(out: &mut Vec<u8>, e: ExpectRev) {
    match e {
        ExpectRev::Any => put_u8(out, 0),
        ExpectRev::Absent => put_u8(out, 1),
        ExpectRev::Exact(rev) => {
            put_u8(out, 2);
            put_u64(out, rev.get());
        }
    }
}

fn get_expect(r: &mut Rd<'_>) -> Result<ExpectRev, CodecError> {
    match r.u8()? {
        0 => Ok(ExpectRev::Any),
        1 => Ok(ExpectRev::Absent),
        2 => Ok(ExpectRev::Exact(Revision(r.u64()?))),
        t => Err(CodecError::BadTag(t)),
    }
}

fn put_op(out: &mut Vec<u8>, op: &WriteOp) -> Result<(), CodecError> {
    match op {
        WriteOp::Put {
            value,
            ttl_secs,
            rv_offset,
        } => {
            put_u8(out, 0);
            put_bytes(out, value)?;
            put_opt_u32(out, *ttl_secs);
            put_opt_u32(out, *rv_offset);
        }
        WriteOp::Delete => put_u8(out, 1),
        WriteOp::Check => put_u8(out, 2),
    }
    Ok(())
}

fn get_op(r: &mut Rd<'_>) -> Result<WriteOp, CodecError> {
    match r.u8()? {
        0 => Ok(WriteOp::Put {
            value: get_owned(r)?,
            ttl_secs: get_opt_u32(r)?,
            rv_offset: get_opt_u32(r)?,
        }),
        1 => Ok(WriteOp::Delete),
        2 => Ok(WriteOp::Check),
        t => Err(CodecError::BadTag(t)),
    }
}

fn put_flags(out: &mut Vec<u8>, f: TxnReturnFlags) {
    put_u8(
        out,
        u8::from(f.return_prev) | (u8::from(f.return_current) << 1),
    );
}

fn get_flags(r: &mut Rd<'_>) -> Result<TxnReturnFlags, CodecError> {
    let b = r.u8()?;
    if b & !0b11 != 0 {
        return Err(CodecError::Invalid("return flags"));
    }
    Ok(TxnReturnFlags {
        return_prev: b & 1 != 0,
        return_current: b & 2 != 0,
    })
}

fn put_kv(out: &mut Vec<u8>, kv: Option<&KvEntry>) -> Result<(), CodecError> {
    let Some(kv) = kv else {
        put_u8(out, 0);
        return Ok(());
    };
    put_u8(out, 1);
    put_bytes(out, &kv.key)?;
    put_bytes(out, &kv.value)?;
    put_u64(out, kv.create_rev.get());
    put_u64(out, kv.mod_rev.get());
    put_u64(out, kv.version);
    Ok(())
}

fn get_kv(r: &mut Rd<'_>) -> Result<Option<KvEntry>, CodecError> {
    if !get_bool(r)? {
        return Ok(None);
    }
    Ok(Some(KvEntry {
        key: get_owned(r)?,
        value: get_owned(r)?,
        create_rev: Revision(r.u64()?),
        mod_rev: Revision(r.u64()?),
        version: r.u64()?,
    }))
}

fn get_count(r: &mut Rd<'_>) -> Result<usize, CodecError> {
    usize::try_from(r.u32()?).map_err(|_too_long| CodecError::TooLarge)
}

fn len_u32(n: usize) -> Result<u32, CodecError> {
    u32::try_from(n).map_err(|_too_long| CodecError::TooLarge)
}

fn version(r: &mut Rd<'_>) -> Result<(), CodecError> {
    match r.u8()? {
        FWD_VERSION => Ok(()),
        v => Err(CodecError::BadVersion(u16::from(v))),
    }
}

// ---------------------------------------------------------------------- proposals

/// Appends the encoding of `p` to `out` (`out` is left unchanged on error).
pub(crate) fn encode_proposal(p: &Proposal, out: &mut Vec<u8>) -> Result<(), CodecError> {
    let start = out.len();
    let res = encode_proposal_inner(p, out);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

fn encode_proposal_inner(p: &Proposal, out: &mut Vec<u8>) -> Result<(), CodecError> {
    put_u8(out, FWD_VERSION);
    match p {
        Proposal::Txn(t) => {
            put_u8(out, P_TXN);
            put_bytes(out, &t.key)?;
            put_expect(out, t.expect);
            put_op(out, &t.op)?;
            put_flags(out, t.return_flags);
        }
        Proposal::Batch(b) => {
            put_u8(out, P_BATCH);
            put_u32(out, len_u32(b.ops.len())?);
            for op in &b.ops {
                put_bytes(out, &op.key)?;
                put_op(out, &op.op)?;
                put_expect(out, op.expect);
            }
            put_flags(out, b.return_flags);
            put_opt_u64(out, b.expect_head.map(Revision::get));
        }
        Proposal::Compact(rev) => {
            put_u8(out, P_COMPACT);
            put_u64(out, rev.get());
        }
    }
    Ok(())
}

/// Decodes one forwarded proposal (the whole buffer).
pub(crate) fn decode_proposal(buf: &[u8]) -> Result<Proposal, CodecError> {
    let mut r = Rd::new(buf);
    version(&mut r)?;
    let p = match r.u8()? {
        P_TXN => Proposal::Txn(TxnRequest {
            key: get_owned(&mut r)?,
            expect: get_expect(&mut r)?,
            op: get_op(&mut r)?,
            return_flags: get_flags(&mut r)?,
        }),
        P_BATCH => {
            let n = get_count(&mut r)?;
            let mut ops = Vec::with_capacity(n.min(r.remaining() / MIN_OP_BYTES));
            for _ in 0..n {
                let key = get_owned(&mut r)?;
                let op = get_op(&mut r)?;
                let expect = get_expect(&mut r)?;
                ops.push(BatchOp { key, op, expect });
            }
            Proposal::Batch(BatchTxnRequest {
                ops,
                return_flags: get_flags(&mut r)?,
                expect_head: get_opt_u64(&mut r)?.map(Revision),
            })
        }
        P_COMPACT => Proposal::Compact(Revision(r.u64()?)),
        t => return Err(CodecError::BadTag(t)),
    };
    r.finish()?;
    Ok(p)
}

// ---------------------------------------------------------------------- outcomes

fn transient_code(m: &str) -> u16 {
    TRANSIENT
        .iter()
        .position(|t| *t == m)
        .and_then(|i| u16::try_from(i).ok())
        .unwrap_or(0)
}

/// Appends the encoding of `o` to `out` (`out` is left unchanged on error).
pub(crate) fn encode_outcome(o: &ProposalOutcome, out: &mut Vec<u8>) -> Result<(), CodecError> {
    let start = out.len();
    let res = encode_outcome_inner(o, out);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

fn encode_outcome_inner(o: &ProposalOutcome, out: &mut Vec<u8>) -> Result<(), CodecError> {
    put_u8(out, FWD_VERSION);
    match o {
        Ok(ProposalResult::Txn(TxnOutcome::Committed { rev, prev, current })) => {
            put_u8(out, O_TXN_COMMITTED);
            put_u64(out, rev.get());
            put_kv(out, prev.as_ref())?;
            put_kv(out, current.as_ref())?;
        }
        Ok(ProposalResult::Txn(TxnOutcome::Conflict { rev, current })) => {
            put_u8(out, O_TXN_CONFLICT);
            put_u64(out, rev.get());
            put_kv(out, current.as_ref())?;
        }
        Ok(ProposalResult::Batch(b)) => {
            put_u8(out, O_BATCH);
            put_u64(out, b.rev.get());
            put_bool(out, b.mutated);
            put_u32(out, len_u32(b.results.len())?);
            for res in &b.results {
                put_bool(out, res.mutated);
                put_kv(out, res.prev.as_ref())?;
                put_kv(out, res.current.as_ref())?;
            }
        }
        Ok(ProposalResult::Compact(rev)) => {
            put_u8(out, O_COMPACT);
            put_u64(out, rev.get());
        }
        Err(e) => encode_error(e, out),
    }
    Ok(())
}

fn encode_error(e: &StoreError, out: &mut Vec<u8>) {
    match e {
        StoreError::Conflict { current } => {
            put_u8(out, E_CONFLICT);
            put_opt_u64(out, current.map(Revision::get));
        }
        StoreError::Compacted {
            requested,
            compacted,
        } => {
            put_u8(out, E_COMPACTED);
            put_u64(out, requested.get());
            put_u64(out, compacted.get());
        }
        StoreError::NotFound => put_u8(out, E_NOT_FOUND),
        StoreError::Transient(m) => {
            put_u8(out, E_TRANSIENT);
            out.extend_from_slice(&transient_code(m).to_le_bytes());
        }
        StoreError::UncertainWrite => put_u8(out, E_UNCERTAIN),
    }
}

/// Decodes one forwarded outcome (the whole buffer).
pub(crate) fn decode_outcome(buf: &[u8]) -> Result<ProposalOutcome, CodecError> {
    let mut r = Rd::new(buf);
    version(&mut r)?;
    let o = match r.u8()? {
        O_TXN_COMMITTED => Ok(ProposalResult::Txn(TxnOutcome::Committed {
            rev: Revision(r.u64()?),
            prev: get_kv(&mut r)?,
            current: get_kv(&mut r)?,
        })),
        O_TXN_CONFLICT => Ok(ProposalResult::Txn(TxnOutcome::Conflict {
            rev: Revision(r.u64()?),
            current: get_kv(&mut r)?,
        })),
        O_BATCH => {
            let rev = Revision(r.u64()?);
            let mutated = get_bool(&mut r)?;
            let n = get_count(&mut r)?;
            let mut results = Vec::with_capacity(n.min(r.remaining() / MIN_RESULT_BYTES));
            for _ in 0..n {
                results.push(BatchOpResult {
                    mutated: get_bool(&mut r)?,
                    prev: get_kv(&mut r)?,
                    current: get_kv(&mut r)?,
                });
            }
            Ok(ProposalResult::Batch(BatchTxnResponse {
                rev,
                mutated,
                results,
            }))
        }
        O_COMPACT => Ok(ProposalResult::Compact(Revision(r.u64()?))),
        E_CONFLICT => Err(StoreError::Conflict {
            current: get_opt_u64(&mut r)?.map(Revision),
        }),
        E_COMPACTED => Err(StoreError::Compacted {
            requested: Revision(r.u64()?),
            compacted: Revision(r.u64()?),
        }),
        E_NOT_FOUND => Err(StoreError::NotFound),
        E_TRANSIENT => {
            let code = usize::from(r.u16()?);
            Err(StoreError::Transient(
                TRANSIENT.get(code).copied().unwrap_or(GENERIC_TRANSIENT),
            ))
        }
        E_UNCERTAIN => Err(StoreError::UncertainWrite),
        t => return Err(CodecError::BadTag(t)),
    };
    r.finish()?;
    Ok(o)
}

fn error_reply(e: &StoreError) -> Bytes {
    let mut out = Vec::with_capacity(16);
    put_u8(&mut out, FWD_VERSION);
    encode_error(e, &mut out);
    Bytes::from(out)
}

/// The encoded "not the raft leader" answer (a stale-term or non-leader receiver).
pub(crate) fn not_leader_reply() -> Bytes {
    error_reply(&StoreError::Transient(NOT_LEADER_MSG))
}

/// The encoded answer `o`, or "unknown outcome" when it cannot travel (over `max`
/// bytes): a committed result too large to return is never reported as not applied.
pub(crate) fn encode_reply(o: &ProposalOutcome, max: usize) -> Bytes {
    let mut out = Vec::new();
    if encode_outcome(o, &mut out).is_ok() && out.len() <= max {
        return Bytes::from(out);
    }
    error_reply(&StoreError::UncertainWrite)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use proptest::prelude::*;

    use super::*;

    fn kv(k: &'static [u8], v: &'static [u8]) -> KvEntry {
        KvEntry {
            key: Bytes::from_static(k),
            value: Bytes::from_static(v),
            create_rev: Revision(1_000_000_000_001),
            mod_rev: Revision(1_000_000_000_007),
            version: 3,
        }
    }

    fn proposals() -> Vec<Proposal> {
        vec![
            Proposal::Txn(TxnRequest::create(&b"/registry/a"[..], &b"v"[..])),
            Proposal::Txn(TxnRequest {
                key: Bytes::from_static(b"/registry/b"),
                expect: ExpectRev::Exact(Revision(1_000_000_000_042)),
                op: WriteOp::Put {
                    value: Bytes::from_static(b"payload"),
                    ttl_secs: Some(3600),
                    rv_offset: Some(12),
                },
                return_flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: true,
                },
            }),
            Proposal::Txn(TxnRequest {
                key: Bytes::from_static(b"/registry/c"),
                expect: ExpectRev::Any,
                op: WriteOp::Delete,
                return_flags: TxnReturnFlags::default(),
            }),
            Proposal::Batch(
                BatchTxnRequest::new(vec![
                    BatchOp::check(
                        &b"/registry/leases/kube-system/x"[..],
                        ExpectRev::Exact(Revision(1_000_000_000_009)),
                    ),
                    BatchOp::put(&b"/registry/d"[..], &b"dv"[..]).with_rv_offset(3),
                    BatchOp::delete(&b"/registry/e"[..]).with_expect(ExpectRev::Absent),
                ])
                .with_expect_head(Revision(1_000_000_000_100)),
            ),
            Proposal::Batch(BatchTxnRequest::new(Vec::new())),
            Proposal::Compact(Revision(1_000_000_000_050)),
        ]
    }

    fn outcomes() -> Vec<ProposalOutcome> {
        vec![
            Ok(ProposalResult::Txn(TxnOutcome::Committed {
                rev: Revision(1_000_000_000_010),
                prev: Some(kv(b"k", b"old")),
                current: Some(kv(b"k", b"new")),
            })),
            Ok(ProposalResult::Txn(TxnOutcome::Committed {
                rev: Revision(1_000_000_000_011),
                prev: None,
                current: None,
            })),
            Ok(ProposalResult::Txn(TxnOutcome::Conflict {
                rev: Revision(1_000_000_000_012),
                current: Some(kv(b"k", b"cur")),
            })),
            Ok(ProposalResult::Batch(BatchTxnResponse {
                rev: Revision(1_000_000_000_013),
                mutated: true,
                results: vec![
                    BatchOpResult {
                        mutated: false,
                        prev: None,
                        current: None,
                    },
                    BatchOpResult {
                        mutated: true,
                        prev: Some(kv(b"a", b"1")),
                        current: Some(kv(b"a", b"2")),
                    },
                ],
            })),
            Ok(ProposalResult::Compact(Revision(1_000_000_000_014))),
            Err(StoreError::Conflict { current: None }),
            Err(StoreError::Conflict {
                current: Some(Revision(1_000_000_000_015)),
            }),
            Err(StoreError::Compacted {
                requested: Revision(1_000_000_000_001),
                compacted: Revision(1_000_000_000_002),
            }),
            Err(StoreError::NotFound),
            Err(StoreError::Transient(NOT_LEADER_MSG)),
            Err(StoreError::Transient(LEADERSHIP_CHANGED_MSG)),
            Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN)),
            Err(StoreError::UncertainWrite),
        ]
    }

    #[test]
    fn proposals_roundtrip_and_reject_truncation_and_trailing_bytes() {
        for p in proposals() {
            let mut buf = Vec::new();
            encode_proposal(&p, &mut buf).unwrap();
            assert_eq!(decode_proposal(&buf).unwrap(), p);
            for cut in 0..buf.len() {
                assert!(decode_proposal(&buf[..cut]).is_err(), "{p:?} cut {cut}");
            }
            let mut tail = buf.clone();
            tail.push(0);
            assert_eq!(
                decode_proposal(&tail).unwrap_err(),
                CodecError::TrailingBytes
            );
        }
    }

    #[test]
    fn outcomes_roundtrip_and_reject_truncation_and_trailing_bytes() {
        for o in outcomes() {
            let mut buf = Vec::new();
            encode_outcome(&o, &mut buf).unwrap();
            assert_eq!(decode_outcome(&buf).unwrap(), o);
            for cut in 0..buf.len() {
                assert!(decode_outcome(&buf[..cut]).is_err(), "{o:?} cut {cut}");
            }
            let mut tail = buf.clone();
            tail.push(0);
            assert_eq!(
                decode_outcome(&tail).unwrap_err(),
                CodecError::TrailingBytes
            );
        }
    }

    #[test]
    fn unknown_transient_messages_never_decode_as_reroutable() {
        let mut buf = Vec::new();
        encode_outcome(
            &Err(StoreError::Transient("some new leader error")),
            &mut buf,
        )
        .unwrap();
        let got = decode_outcome(&buf).unwrap().unwrap_err();
        assert_eq!(got, StoreError::Transient(GENERIC_TRANSIENT));
        assert!(!is_reroutable(&got));
        // An out-of-table code (a newer peer) is generic too.
        let mut future = vec![FWD_VERSION, E_TRANSIENT];
        future.extend_from_slice(&999u16.to_le_bytes());
        assert_eq!(
            decode_outcome(&future).unwrap().unwrap_err(),
            StoreError::Transient(GENERIC_TRANSIENT)
        );
    }

    #[test]
    fn only_definitive_not_applied_answers_are_reroutable() {
        assert!(is_reroutable(&StoreError::Transient(NOT_LEADER_MSG)));
        assert!(is_reroutable(&StoreError::Transient(
            LEADERSHIP_CHANGED_MSG
        )));
        assert!(is_reroutable(&crate::ha::replica::NOT_LEADER));
        for e in [
            StoreError::UncertainWrite,
            StoreError::NotFound,
            StoreError::Conflict { current: None },
            StoreError::Transient(GENERIC_TRANSIENT),
            StoreError::Transient("leader not ready (timeout)"),
        ] {
            assert!(!is_reroutable(&e), "{e:?}");
        }
        assert_eq!(
            decode_outcome(&not_leader_reply()).unwrap(),
            Err(StoreError::Transient(NOT_LEADER_MSG))
        );
    }

    #[test]
    fn oversized_replies_degrade_to_unknown_outcome() {
        let big = Ok(ProposalResult::Txn(TxnOutcome::Committed {
            rev: Revision(1_000_000_000_010),
            prev: Some(kv(b"k", &[7; 64])),
            current: None,
        }));
        assert_eq!(
            decode_outcome(&encode_reply(&big, 32)).unwrap(),
            Err(StoreError::UncertainWrite)
        );
        assert_eq!(decode_outcome(&encode_reply(&big, 1 << 20)).unwrap(), big);
    }

    #[test]
    fn bad_versions_tags_flags_and_bools_are_refused() {
        let mut buf = Vec::new();
        encode_proposal(&proposals()[1], &mut buf).unwrap();
        let mut v = buf.clone();
        v[0] = 2;
        assert_eq!(decode_proposal(&v).unwrap_err(), CodecError::BadVersion(2));
        let mut t = buf.clone();
        t[1] = 9;
        assert_eq!(decode_proposal(&t).unwrap_err(), CodecError::BadTag(9));
        // The last byte of a txn proposal is its return flags.
        let mut f = buf.clone();
        *f.last_mut().unwrap() = 0b100;
        assert!(decode_proposal(&f).is_err());
        assert!(decode_outcome(&[FWD_VERSION, 99]).is_err());
        assert!(decode_outcome(&[FWD_VERSION, E_CONFLICT, 2]).is_err());
        assert!(decode_proposal(&[]).is_err());
        assert!(decode_outcome(&[]).is_err());
    }

    #[test]
    fn huge_counts_never_preallocate_beyond_the_input() {
        let mut buf = vec![FWD_VERSION, P_BATCH];
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_proposal(&buf).is_err());
        let mut out = vec![FWD_VERSION, O_BATCH];
        out.extend_from_slice(&1u64.to_le_bytes());
        out.push(1);
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_outcome(&out).is_err());
    }

    proptest! {
        #[test]
        fn decoders_never_panic_and_accepted_input_is_canonical(
            bytes in proptest::collection::vec(any::<u8>(), 0..192)
        ) {
            if let Ok(p) = decode_proposal(&bytes) {
                let mut re = Vec::new();
                encode_proposal(&p, &mut re).unwrap();
                prop_assert_eq!(re, bytes.clone());
            }
            if let Ok(o) = decode_outcome(&bytes) {
                let mut re = Vec::new();
                encode_outcome(&o, &mut re).unwrap();
                // Unknown transient codes decode to the generic code 0.
                if !matches!(o, Err(StoreError::Transient(m)) if m == GENERIC_TRANSIENT) {
                    prop_assert_eq!(re, bytes.clone());
                }
            }
        }
    }
}
