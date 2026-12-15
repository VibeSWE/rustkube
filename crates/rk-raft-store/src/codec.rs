//! HA-ready log entry codec: `(term, index)` from day one, versioned, CRC32C-protected,
//! little-endian, zero `serde_json` / zero `prost`.
//!
//! ```text
//!  0      2    3    4        12        20                          len-4   len
//!  | "RE" | v1 | tag| term u64| index u64| body (per tag, below)   | crc32c |
//!
//!  tag 0 Noop     (empty)                         term-start marker, burns no revision
//!  tag 1 Put      put
//!  tag 2 Delete   key, mod_rev u64
//!  tag 3 Compact  compacted_rev u64               replicated compaction (Track 01 §2.2)
//!  tag 4 Batch    rev u64, n u32, n × (op u8 = 1 put | 2 delete key)
//!
//!  put   = key, value, create_rev u64, mod_rev u64, version u64, ttl_flag u8, ttl u32
//!  bytes = len u32, raw
//! ```
//!
//! The CRC covers every byte before it. [`LogEntry::decode`] never panics and never
//! trusts a length or count field beyond the bytes actually present (proptest suite
//! below: arbitrary, truncated and bit-flipped inputs).

use core::fmt;

use bytes::Bytes;
use rk_store_api::Revision;
use rk_wal::crc32c;

/// Entry magic (`"RE"`).
pub const ENTRY_MAGIC: [u8; 2] = *b"RE";
/// Current entry format version.
pub const ENTRY_VERSION: u8 = 1;
/// Fixed header length (magic, version, tag, term, index).
pub const ENTRY_HEADER_LEN: usize = 20;
/// Trailing CRC32C length.
pub const CRC_LEN: usize = 4;

const TAG_NOOP: u8 = 0;
const TAG_PUT: u8 = 1;
const TAG_DELETE: u8 = 2;
const TAG_COMPACT: u8 = 3;
const TAG_BATCH: u8 = 4;
const OP_PUT: u8 = 1;
const OP_DELETE: u8 = 2;
/// Smallest encoded batch op (`op` byte + empty key): bounds pre-allocation on decode.
const MIN_BATCH_OP_LEN: usize = 5;

/// Why a byte slice is not a valid entry / checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// Input ends before a field.
    Truncated,
    /// Wrong magic.
    BadMagic,
    /// Unsupported format version.
    BadVersion(u16),
    /// Unknown entry / op tag.
    BadTag(u8),
    /// Unknown (CRC-valid) checkpoint header flags.
    BadFlags(u16),
    /// CRC32C mismatch.
    BadCrc,
    /// Bytes left over after the last field.
    TrailingBytes,
    /// A field is structurally valid but semantically impossible.
    Invalid(&'static str),
    /// A key or value does not fit a `u32` length field (encode only).
    TooLarge,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated"),
            Self::BadMagic => f.write_str("bad magic"),
            Self::BadVersion(v) => write!(f, "unsupported version {v}"),
            Self::BadTag(t) => write!(f, "unknown tag {t}"),
            Self::BadFlags(v) => write!(f, "unknown flags {v:#06x}"),
            Self::BadCrc => f.write_str("crc32c mismatch"),
            Self::TrailingBytes => f.write_str("trailing bytes"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::TooLarge => f.write_str("field over u32 length"),
        }
    }
}

impl std::error::Error for CodecError {}

impl CodecError {
    /// `true` for the errors only a **CRC-valid** record of another on-disk format revision
    /// produces (an unknown version, entry tag or header flag): written by a newer binary,
    /// never bit rot (which fails the CRC first). Recovery refuses these with
    /// [`crate::ErrorKind::UnsupportedFormat`] instead of skipping or truncating them.
    #[must_use]
    pub const fn is_unsupported_format(self) -> bool {
        matches!(
            self,
            Self::BadVersion(_) | Self::BadTag(_) | Self::BadFlags(_)
        )
    }
}

/// A put as recorded in the log: the **exact** post-image the leader computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutEntry {
    /// Storage key.
    pub key: Bytes,
    /// Final value bytes (any `resourceVersion` slot already stamped).
    pub value: Bytes,
    /// Creation revision (immutable across updates).
    pub create_rev: Revision,
    /// Commit revision.
    pub mod_rev: Revision,
    /// Modification count since creation (`1` on create).
    pub version: u64,
    /// Optional lease TTL (Events); expiry is leader-proposed, never local wall clock.
    pub lease_ttl_secs: Option<u32>,
}

/// One mutation of an atomic multi-key [`EntryKind::Batch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchMutation {
    /// Put (its `mod_rev` equals the batch revision).
    Put(PutEntry),
    /// Delete (a no-op when the key is absent at that point of the batch).
    Delete {
        /// Storage key.
        key: Bytes,
    },
}

/// What a log entry does to the state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// Term-start marker appended on every open; burns no revision.
    Noop,
    /// Single-key put at `mod_rev`.
    Put(PutEntry),
    /// Single-key delete at `mod_rev`.
    Delete {
        /// Storage key.
        key: Bytes,
        /// Deletion revision.
        mod_rev: Revision,
    },
    /// Advance the compaction floor; burns no revision.
    Compact {
        /// New floor.
        compacted_rev: Revision,
    },
    /// Atomic multi-key batch committed at one revision.
    Batch {
        /// The single commit revision.
        rev: Revision,
        /// Ordered mutations (at least one of them mutates).
        ops: Vec<BatchMutation>,
    },
}

/// One Raft log entry. `index` equals the `rk-wal` record index it is stored at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// Raft term (starts at 1; bumped on every open in single-voter mode).
    pub term: u64,
    /// 1-based Raft log index.
    pub index: u64,
    /// The mutation.
    pub kind: EntryKind,
}

const _: () = assert!(core::mem::size_of::<PutEntry>() <= 104);
const _: () = assert!(core::mem::size_of::<EntryKind>() <= 112);
const _: () = assert!(core::mem::size_of::<LogEntry>() <= 128);
const _: () = assert!(core::mem::size_of::<CodecError>() <= 24);

impl LogEntry {
    /// The revision this entry commits (`None` for `Noop` / `Compact`).
    #[must_use]
    pub fn revision(&self) -> Option<Revision> {
        match &self.kind {
            EntryKind::Put(p) => Some(p.mod_rev),
            EntryKind::Delete { mod_rev, .. } => Some(*mod_rev),
            EntryKind::Batch { rev, .. } => Some(*rev),
            EntryKind::Noop | EntryKind::Compact { .. } => None,
        }
    }

    /// Appends the encoded entry (header, body, CRC32C) to `out`. On error `out` is
    /// restored to its previous length.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        let start = out.len();
        let res = self.encode_body(out);
        if res.is_err() {
            out.truncate(start);
            return res;
        }
        let crc = crc32c(out.get(start..).unwrap_or_default());
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        Self::encode_parts_body(self.term, self.index, &self.kind, out)
    }

    fn encode_parts_body(
        term: u64,
        index: u64,
        kind: &EntryKind,
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        out.extend_from_slice(&ENTRY_MAGIC);
        out.push(ENTRY_VERSION);
        out.push(match kind {
            EntryKind::Noop => TAG_NOOP,
            EntryKind::Put(_) => TAG_PUT,
            EntryKind::Delete { .. } => TAG_DELETE,
            EntryKind::Compact { .. } => TAG_COMPACT,
            EntryKind::Batch { .. } => TAG_BATCH,
        });
        put_u64(out, term);
        put_u64(out, index);
        match kind {
            EntryKind::Noop => {}
            EntryKind::Put(p) => put_put(out, p)?,
            EntryKind::Delete { key, mod_rev } => {
                put_bytes(out, key)?;
                put_u64(out, mod_rev.get());
            }
            EntryKind::Compact { compacted_rev } => put_u64(out, compacted_rev.get()),
            EntryKind::Batch { rev, ops } => {
                put_u64(out, rev.get());
                let n = u32::try_from(ops.len()).ok().ok_or(CodecError::TooLarge)?;
                out.extend_from_slice(&n.to_le_bytes());
                for op in ops {
                    match op {
                        BatchMutation::Put(p) => {
                            out.push(OP_PUT);
                            put_put(out, p)?;
                        }
                        BatchMutation::Delete { key } => {
                            out.push(OP_DELETE);
                            put_bytes(out, key)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Encoded length in bytes for `kind`.
    #[must_use]
    pub(crate) fn encoded_len_for_kind(kind: &EntryKind) -> usize {
        let body = match kind {
            EntryKind::Noop => 0,
            EntryKind::Put(p) => put_len(p),
            EntryKind::Delete { key, .. } => 4 + key.len() + 8,
            EntryKind::Compact { .. } => 8,
            EntryKind::Batch { ops, .. } => {
                12 + ops
                    .iter()
                    .map(|op| match op {
                        BatchMutation::Put(p) => 1 + put_len(p),
                        BatchMutation::Delete { key } => 1 + 4 + key.len(),
                    })
                    .sum::<usize>()
            }
        };
        ENTRY_HEADER_LEN + body + CRC_LEN
    }

    /// Encoded length in bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        Self::encoded_len_for_kind(&self.kind)
    }

    /// Encodes `(term, index, kind)` into a fresh buffer sized exactly to its encoded
    /// length without taking ownership of `kind`.
    pub(crate) fn encode_parts_to_vec(
        term: u64,
        index: u64,
        kind: &EntryKind,
    ) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::with_capacity(Self::encoded_len_for_kind(kind));
        Self::encode_parts_body(term, index, kind, &mut out)?;
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Encodes into a fresh buffer sized exactly to [`Self::encoded_len`]: one
    /// allocation, no growth copies.
    #[cfg(test)]
    pub(crate) fn encode_to_vec(&self) -> Result<Vec<u8>, CodecError> {
        Self::encode_parts_to_vec(self.term, self.index, &self.kind)
    }

    /// Decodes and fully validates one entry. Never panics; values are copied out of
    /// `buf` (detached from the WAL read window).
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::checked(buf)?;
        if r.take(2)? != ENTRY_MAGIC {
            return Err(CodecError::BadMagic);
        }
        let version = r.u8()?;
        if version != ENTRY_VERSION {
            return Err(CodecError::BadVersion(u16::from(version)));
        }
        let tag = r.u8()?;
        let term = r.u64()?;
        let index = r.u64()?;
        if term == 0 || index == 0 {
            return Err(CodecError::Invalid("term and index start at 1"));
        }
        let kind = match tag {
            TAG_NOOP => EntryKind::Noop,
            TAG_PUT => EntryKind::Put(read_put(&mut r)?),
            TAG_DELETE => EntryKind::Delete {
                key: r.bytes()?,
                mod_rev: Revision(r.u64()?),
            },
            TAG_COMPACT => EntryKind::Compact {
                compacted_rev: Revision(r.u64()?),
            },
            TAG_BATCH => read_batch(&mut r)?,
            t => return Err(CodecError::BadTag(t)),
        };
        r.finish()?;
        Ok(LogEntry { term, index, kind })
    }

    /// Verifies `buf` exactly like [`Self::decode`] but returns only its `(term, index)`
    /// header, copying no key or value bytes: the HA log keeps entries encoded
    /// ([`crate::ha::log::HaEntry`]) and only ever needs the header while framing them.
    pub fn header(buf: &[u8]) -> Result<(u64, u64), CodecError> {
        let mut r = Reader::checked(buf)?;
        if r.take(2)? != ENTRY_MAGIC {
            return Err(CodecError::BadMagic);
        }
        let version = r.u8()?;
        if version != ENTRY_VERSION {
            return Err(CodecError::BadVersion(u16::from(version)));
        }
        let tag = r.u8()?;
        let term = r.u64()?;
        let index = r.u64()?;
        if term == 0 || index == 0 {
            return Err(CodecError::Invalid("term and index start at 1"));
        }
        match tag {
            TAG_NOOP => {}
            TAG_PUT => {
                skip_put(&mut r)?;
            }
            TAG_DELETE => {
                r.skip_bytes()?;
                r.u64()?;
            }
            TAG_COMPACT => {
                r.u64()?;
            }
            TAG_BATCH => skip_batch(&mut r)?,
            t => return Err(CodecError::BadTag(t)),
        }
        r.finish()?;
        Ok((term, index))
    }
}

fn read_batch(r: &mut Reader<'_>) -> Result<EntryKind, CodecError> {
    let rev = Revision(r.u64()?);
    let n = usize::try_from(r.u32()?)
        .ok()
        .ok_or(CodecError::Truncated)?;
    if n == 0 {
        return Err(CodecError::Invalid("empty batch"));
    }
    let mut ops = Vec::with_capacity(n.min(r.remaining() / MIN_BATCH_OP_LEN));
    for _ in 0..n {
        ops.push(match r.u8()? {
            OP_PUT => {
                let p = read_put(r)?;
                if p.mod_rev != rev {
                    return Err(CodecError::Invalid("batch put outside batch revision"));
                }
                BatchMutation::Put(p)
            }
            OP_DELETE => BatchMutation::Delete { key: r.bytes()? },
            t => return Err(CodecError::BadTag(t)),
        });
    }
    Ok(EntryKind::Batch { rev, ops })
}

/// [`read_put`]'s exact validation without materializing key / value; returns `mod_rev`.
fn skip_put(r: &mut Reader<'_>) -> Result<Revision, CodecError> {
    r.skip_bytes()?;
    r.skip_bytes()?;
    let create_rev = Revision(r.u64()?);
    let mod_rev = Revision(r.u64()?);
    let version = r.u64()?;
    let flag = r.u8()?;
    let ttl = r.u32()?;
    if !(flag == 1 || (flag == 0 && ttl == 0)) {
        return Err(CodecError::Invalid("lease flag"));
    }
    if create_rev.get() == 0 || create_rev > mod_rev || version == 0 {
        return Err(CodecError::Invalid("put revisions"));
    }
    Ok(mod_rev)
}

/// [`read_batch`]'s exact validation without materializing the ops.
fn skip_batch(r: &mut Reader<'_>) -> Result<(), CodecError> {
    let rev = Revision(r.u64()?);
    let n = usize::try_from(r.u32()?)
        .ok()
        .ok_or(CodecError::Truncated)?;
    if n == 0 {
        return Err(CodecError::Invalid("empty batch"));
    }
    for _ in 0..n {
        match r.u8()? {
            OP_PUT => {
                if skip_put(r)? != rev {
                    return Err(CodecError::Invalid("batch put outside batch revision"));
                }
            }
            OP_DELETE => r.skip_bytes()?,
            t => return Err(CodecError::BadTag(t)),
        }
    }
    Ok(())
}

fn put_len(p: &PutEntry) -> usize {
    4 + p.key.len() + 4 + p.value.len() + 8 + 8 + 8 + 1 + 4
}

fn put_put(out: &mut Vec<u8>, p: &PutEntry) -> Result<(), CodecError> {
    put_bytes(out, &p.key)?;
    put_bytes(out, &p.value)?;
    put_u64(out, p.create_rev.get());
    put_u64(out, p.mod_rev.get());
    put_u64(out, p.version);
    out.push(u8::from(p.lease_ttl_secs.is_some()));
    out.extend_from_slice(&p.lease_ttl_secs.unwrap_or(0).to_le_bytes());
    Ok(())
}

fn read_put(r: &mut Reader<'_>) -> Result<PutEntry, CodecError> {
    let key = r.bytes()?;
    let value = r.bytes()?;
    let create_rev = Revision(r.u64()?);
    let mod_rev = Revision(r.u64()?);
    let version = r.u64()?;
    let flag = r.u8()?;
    let ttl = r.u32()?;
    let lease_ttl_secs = match flag {
        0 if ttl == 0 => None,
        1 => Some(ttl),
        _ => return Err(CodecError::Invalid("lease flag")),
    };
    if create_rev.get() == 0 || create_rev > mod_rev || version == 0 {
        return Err(CodecError::Invalid("put revisions"));
    }
    Ok(PutEntry {
        key,
        value,
        create_rev,
        mod_rev,
        version,
        lease_ttl_secs,
    })
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), CodecError> {
    let n = u32::try_from(b.len()).ok().ok_or(CodecError::TooLarge)?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

/// Bounds-checked little-endian cursor over a CRC-verified buffer.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

#[cfg(test)]
thread_local! {
    /// Payload bytes copied by [`Reader::bytes`] on this thread: evidence that
    /// [`LogEntry::header`] copies none where [`LogEntry::decode`] copies key + value.
    static COPIED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
fn copied_add(n: usize) {
    COPIED.with(|c| c.set(c.get() + n));
}

/// Bytes copied since the last call, resetting the counter.
#[cfg(test)]
fn copied_take() -> usize {
    COPIED.with(core::cell::Cell::take)
}

impl<'a> Reader<'a> {
    /// Verifies the trailing CRC32C of `buf` and returns a reader over the covered bytes.
    pub(crate) fn checked(buf: &'a [u8]) -> Result<Self, CodecError> {
        let split = buf
            .len()
            .checked_sub(CRC_LEN)
            .ok_or(CodecError::Truncated)?;
        let (body, crc) = buf.split_at_checked(split).ok_or(CodecError::Truncated)?;
        let crc: [u8; CRC_LEN] = crc.try_into().ok().ok_or(CodecError::Truncated)?;
        if crc32c(body) != u32::from_le_bytes(crc) {
            return Err(CodecError::BadCrc);
        }
        Ok(Reader { buf: body })
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let (head, tail) = self.buf.split_at_checked(n).ok_or(CodecError::Truncated)?;
        self.buf = tail;
        Ok(head)
    }

    /// Skips a length-prefixed field without copying it.
    pub(crate) fn skip_bytes(&mut self) -> Result<(), CodecError> {
        let n = usize::try_from(self.u32()?).map_err(|_too_long| CodecError::TooLarge)?;
        self.take(n)?;
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        self.take(N)?.try_into().ok().ok_or(CodecError::Truncated)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(u8::from_le_bytes(self.array::<1>()?))
    }

    pub(crate) fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.array::<2>()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    /// Length-prefixed bytes, copied out (detached from the source buffer).
    pub(crate) fn bytes(&mut self) -> Result<Bytes, CodecError> {
        let n = usize::try_from(self.u32()?)
            .ok()
            .ok_or(CodecError::Truncated)?;
        let out = Bytes::copy_from_slice(self.take(n)?);
        #[cfg(test)]
        copied_add(out.len());
        Ok(out)
    }

    pub(crate) fn finish(&self) -> Result<(), CodecError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use proptest::prelude::*;

    use super::*;

    fn bytes_strategy(max: usize) -> impl Strategy<Value = Bytes> {
        prop::collection::vec(any::<u8>(), 0..max).prop_map(Bytes::from)
    }

    fn put_strategy() -> impl Strategy<Value = PutEntry> {
        (
            bytes_strategy(48),
            bytes_strategy(200),
            1u64..1 << 50,
            0u64..1 << 20,
            1u64..1 << 30,
            prop::option::of(any::<u32>()),
        )
            .prop_map(|(key, value, create, delta, version, ttl)| PutEntry {
                key,
                value,
                create_rev: Revision(create),
                mod_rev: Revision(create + delta),
                version,
                lease_ttl_secs: ttl,
            })
    }

    fn kind_strategy() -> impl Strategy<Value = EntryKind> {
        prop_oneof![
            Just(EntryKind::Noop),
            put_strategy().prop_map(EntryKind::Put),
            (bytes_strategy(48), any::<u64>()).prop_map(|(key, r)| EntryKind::Delete {
                key,
                mod_rev: Revision(r),
            }),
            any::<u64>().prop_map(|r| EntryKind::Compact {
                compacted_rev: Revision(r)
            }),
            (
                1u64..1 << 50,
                prop::collection::vec(
                    prop_oneof![
                        put_strategy().prop_map(Some),
                        bytes_strategy(32).prop_map(|_| None)
                    ],
                    1..6
                ),
                bytes_strategy(32),
            )
                .prop_map(|(rev, ops, del_key)| {
                    let ops = ops
                        .into_iter()
                        .map(|op| match op {
                            Some(mut p) => {
                                p.mod_rev = Revision(rev);
                                p.create_rev = Revision(p.create_rev.get().min(rev));
                                BatchMutation::Put(p)
                            }
                            None => BatchMutation::Delete {
                                key: del_key.clone(),
                            },
                        })
                        .collect();
                    EntryKind::Batch {
                        rev: Revision(rev),
                        ops,
                    }
                }),
        ]
    }

    fn entry_strategy() -> impl Strategy<Value = LogEntry> {
        (1u64..u64::MAX, 1u64..u64::MAX, kind_strategy()).prop_map(|(term, index, kind)| LogEntry {
            term,
            index,
            kind,
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        #[test]
        fn entry_round_trips(e in entry_strategy()) {
            let mut buf = vec![0xAA; 3];
            e.encode_into(&mut buf).unwrap();
            prop_assert_eq!(buf.len() - 3, e.encoded_len());
            prop_assert_eq!(LogEntry::decode(&buf[3..]).unwrap(), e);
        }

        #[test]
        fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..512)) {
            drop(LogEntry::decode(&raw));
        }

        #[test]
        fn arbitrary_body_with_valid_crc_never_panics(raw in prop::collection::vec(any::<u8>(), 0..256)) {
            // Valid magic + version and a correct CRC force the parser past the CRC gate.
            let mut buf = ENTRY_MAGIC.to_vec();
            buf.push(ENTRY_VERSION);
            buf.extend_from_slice(&raw);
            let crc = crc32c(&buf);
            buf.extend_from_slice(&crc.to_le_bytes());
            drop(LogEntry::decode(&buf));
        }

        #[test]
        fn any_bit_flip_or_truncation_is_detected(e in entry_strategy(), at in any::<prop::sample::Index>(), bit in 0u8..8) {
            let mut buf = Vec::new();
            e.encode_into(&mut buf).unwrap();
            let i = at.index(buf.len());
            let mut flipped = buf.clone();
            flipped[i] ^= 1 << bit;
            prop_assert!(LogEntry::decode(&flipped).is_err());
            prop_assert!(LogEntry::decode(&buf[..i]).is_err());
        }

        /// The non-allocating header verifier accepts exactly what the full decoder does.
        #[test]
        fn header_agrees_with_decode(raw in prop::collection::vec(any::<u8>(), 0..512)) {
            let h = LogEntry::header(&raw).ok();
            let d = LogEntry::decode(&raw).ok().map(|e| (e.term, e.index));
            prop_assert_eq!(h, d);
        }

        /// Same agreement on malformed bodies that still carry a valid CRC (random
        /// bytes almost never pass the CRC, so the test above mostly compares `BadCrc`):
        /// overwrite one byte, truncate or extend the body, reseal, and require the
        /// same verdict and the same error text.
        #[test]
        fn header_agrees_with_decode_on_resealed_mutations(
            e in entry_strategy(),
            at in any::<prop::sample::Index>(),
            byte in any::<u8>(),
            cut in any::<prop::sample::Index>(),
            extra in prop::collection::vec(any::<u8>(), 0..4),
        ) {
            let mut buf = Vec::new();
            e.encode_into(&mut buf).unwrap();
            let mut body = buf[..buf.len() - CRC_LEN].to_vec();
            let i = at.index(body.len());
            body[i] = byte;
            body.truncate(cut.index(body.len() + 1).max(i));
            body.extend_from_slice(&extra);
            let crc = crc32c(&body);
            body.extend_from_slice(&crc.to_le_bytes());
            let h = LogEntry::header(&body).map_err(|err| err.to_string());
            let d = LogEntry::decode(&body)
                .map(|e| (e.term, e.index))
                .map_err(|err| err.to_string());
            prop_assert_eq!(h, d);
        }

        #[test]
        fn header_round_trips(e in entry_strategy()) {
            let mut buf = Vec::new();
            e.encode_into(&mut buf).unwrap();
            prop_assert_eq!(LogEntry::header(&buf).unwrap(), (e.term, e.index));
        }

        #[test]
        fn encode_to_vec_is_exactly_sized(e in entry_strategy()) {
            let v = e.encode_to_vec().unwrap();
            prop_assert_eq!(v.capacity(), v.len());
            prop_assert_eq!(v.len(), e.encoded_len());
        }
    }

    /// Deterministic metric: `header` copies no payload bytes, `decode` copies the key
    /// and the value out of the buffer.
    #[test]
    fn header_copies_no_payload_but_decode_does() {
        let value = Bytes::from(vec![0xA5u8; 4096]);
        let e = LogEntry {
            term: 2,
            index: 7,
            kind: EntryKind::Put(PutEntry {
                key: Bytes::from_static(b"/some/key"),
                value: value.clone(),
                create_rev: Revision(1),
                mod_rev: Revision(2),
                version: 1,
                lease_ttl_secs: Some(3),
            }),
        };
        let mut buf = Vec::new();
        e.encode_into(&mut buf).unwrap();
        let _ = copied_take();
        assert_eq!(LogEntry::header(&buf).unwrap(), (2, 7));
        assert_eq!(copied_take(), 0);
        assert!(LogEntry::decode(&buf).is_ok());
        assert_eq!(copied_take(), b"/some/key".len() + value.len());
    }

    #[test]
    fn golden_noop_bytes() {
        let e = LogEntry {
            term: 1,
            index: 1,
            kind: EntryKind::Noop,
        };
        let mut buf = Vec::new();
        e.encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..4], b"RE\x01\x00");
        assert_eq!(
            &buf[4..20],
            &[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(buf.len(), ENTRY_HEADER_LEN + CRC_LEN);
        assert_eq!(LogEntry::decode(&buf).unwrap(), e);
    }

    /// Format contract: a CRC-valid entry of another version or with an unknown tag was
    /// written by another binary (`is_unsupported_format`, refused at replay); bit rot never
    /// gets past the CRC.
    #[test]
    fn crc_valid_foreign_version_or_tag_is_unsupported_format_not_rot() {
        let e = LogEntry {
            term: 1,
            index: 1,
            kind: EntryKind::Noop,
        };
        let mut buf = Vec::new();
        e.encode_into(&mut buf).unwrap();
        let reseal = |b: &mut Vec<u8>| {
            let body = b.len() - CRC_LEN;
            let crc = crc32c(&b[..body]);
            b[body..].copy_from_slice(&crc.to_le_bytes());
        };
        let mut v2 = buf.clone();
        v2[2] = ENTRY_VERSION + 1;
        reseal(&mut v2);
        let err = LogEntry::decode(&v2).unwrap_err();
        assert_eq!(err, CodecError::BadVersion(u16::from(ENTRY_VERSION + 1)));
        assert!(err.is_unsupported_format());
        let mut tag = buf.clone();
        tag[3] = 0xEE;
        reseal(&mut tag);
        assert!(LogEntry::decode(&tag).unwrap_err().is_unsupported_format());
        let mut rot = buf;
        rot[2] ^= 0x10;
        let err = LogEntry::decode(&rot).unwrap_err();
        assert_eq!(err, CodecError::BadCrc);
        assert!(!err.is_unsupported_format());
    }

    #[test]
    fn semantic_validation() {
        let bad = LogEntry {
            term: 1,
            index: 2,
            kind: EntryKind::Put(PutEntry {
                key: Bytes::from_static(b"k"),
                value: Bytes::new(),
                create_rev: Revision(9),
                mod_rev: Revision(8),
                version: 1,
                lease_ttl_secs: None,
            }),
        };
        let mut buf = Vec::new();
        bad.encode_into(&mut buf).unwrap();
        assert_eq!(
            LogEntry::decode(&buf),
            Err(CodecError::Invalid("put revisions"))
        );
        let zero = LogEntry {
            term: 0,
            index: 1,
            kind: EntryKind::Noop,
        };
        buf.clear();
        zero.encode_into(&mut buf).unwrap();
        assert!(matches!(
            LogEntry::decode(&buf),
            Err(CodecError::Invalid(_))
        ));
    }
}
