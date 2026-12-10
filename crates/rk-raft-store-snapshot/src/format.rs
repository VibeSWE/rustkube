//! The portable `RKSNAP` archive: streaming [`SnapshotWriter`] and fully verifying
//! [`SnapshotReader`].
//!
//! ```text
//!  offset 0   magic         8 B   89 52 4B 53 4E 41 50 0A   ("\x89RKSNAP\n")
//!         8   version       u16   FORMAT_VERSION (1)
//!        10   flags         u16   0 (any other bit: Unsupported)
//!        12   meta_len      u32   <= MAX_META_LEN
//!        16   meta          meta_len bytes (SnapshotHeader, fixed field order below)
//!             header_crc    u32   CRC32C(bytes 0 .. 16 + meta_len)
//!  key_count × record:
//!             tag           u8    'R'
//!             body_len      u32   RECORD_FIXED + key_len + value_len (<= MAX_RECORD_BODY)
//!             body          key_len u32 | key | value_len u32 | value
//!                           | create_rev u64 | mod_rev u64 | version u64
//!                           | ttl_flag u8 (0 none, 1 some) | ttl_secs u32
//!             record_crc    u32   CRC32C(tag | body_len | body)
//!  trailer:   tag           u8    'T'
//!             record_count  u64   == header key_count
//!             sha256        32 B  SHA-256(every byte before this field)
//!             end_magic     8 B   "RKSNPEND", then EOF (trailing bytes: Corrupt)
//!
//!  meta:  created_unix_secs u64 | head_rev u64 | compacted_rev u64 | source_term u64
//!         | source_applied_index u64 | key_count u64 | value_bytes u64 | source u8
//!         | str source_cluster_id | str source_node_id | u16 n × str voter ("name=url")
//!         | str tool | encrypted_values u64 | plaintext_secret_values u64
//!         | u16 n × (str provider_prefix, count u64)          (str = u16 len + UTF-8)
//! ```
//!
//! All integers are little-endian. Records are in **strictly ascending key order**, so a
//! snapshot of a given state is byte-for-byte deterministic (given the same
//! `created_unix_secs` and identity metadata) and can never smuggle in a duplicate key.
//!
//! **Integrity is layered:** the header CRC32C is checked before a single header field is
//! trusted (a flipped `version` byte reads as corruption, never as "future version"); each
//! record's CRC32C is checked before the record is parsed (a damaged record is located by
//! byte offset); and the whole-file SHA-256 in the trailer is the end-to-end check over
//! everything, including the framing. A reader only reports success after the trailer,
//! the record count, the total value size and EOF all matched.
//!
//! **Stable envelope:** every future version keeps `magic | version | flags | meta_len |
//! meta | header_crc`, so an older build tells a newer archive
//! ([`crate::ErrorKind::Unsupported`]) apart from a damaged one
//! ([`crate::ErrorKind::Corrupt`]).
//!
//! **Values are opaque:** `rk-crypto-kms` `k8s:enc:` envelopes are copied verbatim; the
//! header only carries an *inventory* (how many values are encrypted, per provider
//! prefix such as `k8s:enc:kms:v2:<provider>:`, and how many `/registry/secrets/`
//! values are plaintext). No key material or plaintext is ever needed or produced.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use bytes::Bytes;
use ring::digest;
use rk_mvcc_cacher::MAX_KEY_VERSION;
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};
use rk_wal::{crc32c, crc32c_append};

use crate::error::{ErrorKind, Result, corrupt, err, io_op, truncated};

/// File magic (PNG-style: a high-bit byte and a newline detect 7-bit / text-mode damage).
pub const MAGIC: [u8; 8] = *b"\x89RKSNAP\n";
/// Trailer magic, the last 8 bytes of every complete archive.
pub const END_MAGIC: [u8; 8] = *b"RKSNPEND";
/// Archive format version written by this build (and the newest one it reads).
pub const FORMAT_VERSION: u16 = 1;
/// Fixed envelope bytes before `meta`.
pub const HEADER_FIXED_LEN: usize = 16;
/// Largest accepted `meta` section.
pub const MAX_META_LEN: u32 = 1 << 20;
/// Largest accepted record body (bounds memory on a corrupt length field).
pub const MAX_RECORD_BODY: u32 = 256 << 20;
/// Record tag.
pub const RECORD_TAG: u8 = b'R';
/// Trailer tag.
pub const TRAILER_TAG: u8 = b'T';
/// Fixed record-body bytes besides key and value.
pub const RECORD_FIXED: usize = 4 + 4 + 8 + 8 + 8 + 1 + 4;
/// Value prefix of every `rk-crypto-kms` / upstream encrypted-at-rest envelope.
pub const ENC_PREFIX: &[u8] = b"k8s:enc:";
/// Storage prefix of core/v1 Secrets.
pub const SECRETS_PREFIX: &[u8] = b"/registry/secrets/";

const MAX_STR: usize = 4096;
const MAX_VOTERS: usize = 64;
const MAX_PROVIDERS: usize = 1024;
const MAX_RESOURCES: usize = 4096;
const UNPARSED_PROVIDER: &str = "k8s:enc:<unparsed>";
const OTHER_BUCKET: &str = "<other>";

fn u64_of(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// How the snapshot's state was captured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// Cold: the data dir was opened exclusively and fully recovered (checkpoint + WAL).
    DataDir,
    /// Read-only: the newest valid checkpoint only (excludes the WAL tail after it).
    CheckpointOnly,
    /// Live: an in-process point-in-time `rk-mvcc-cacher` snapshot of a running store.
    Live,
    /// Any other producer (tests, tools).
    Other,
}

impl SourceKind {
    /// Stable short name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DataDir => "data-dir",
            Self::CheckpointOnly => "checkpoint-only",
            Self::Live => "live",
            Self::Other => "other",
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::DataDir => 0,
            Self::CheckpointOnly => 1,
            Self::Live => 2,
            Self::Other => 3,
        }
    }

    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DataDir),
            1 => Some(Self::CheckpointOnly),
            2 => Some(Self::Live),
            3 => Some(Self::Other),
            _ => None,
        }
    }
}

/// Informational identity of the cluster a snapshot was taken from. A restore always
/// mints a **different** cluster ID, so restored voters can never join the source
/// cluster's peers (no split brain).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceIdentity {
    /// Source cluster ID (empty when unknown).
    pub cluster_id: String,
    /// Source node name (empty when unknown).
    pub node_id: String,
    /// Source voters as `name=peer-url` (empty when unknown).
    pub voters: Vec<String>,
}

/// Encryption-at-rest inventory: counts only, never key material or plaintext.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    /// Values starting with `k8s:enc:` (copied verbatim, still encrypted).
    pub encrypted_values: u64,
    /// Values under `/registry/secrets/` that are **not** encrypted (identity provider or
    /// encryption at rest disabled): an operator warning, not an error.
    pub plaintext_secret_values: u64,
    /// Encrypted values per provider prefix (e.g. `k8s:enc:kms:v2:<provider>:`), sorted.
    pub providers: Vec<(String, u64)>,
}

/// Builds an [`Inventory`] incrementally.
///
/// Up to `MAX_PROVIDERS` (1,024) distinct provider prefixes are kept **explicitly** (no
/// `<other>` row), so every valid v1 table of 1..=1,024 explicit names is reproduced
/// exactly. Only when a 1,025th distinct prefix arrives is the table folded: the
/// 1,024th admitted prefix and every later new one are counted in the reserved
/// `<other>` bucket (1,023 explicit rows + `<other>` = 1,024 entries, exactly what the
/// header accepts). Records stream in key order, so writer and reader fold identically.
#[derive(Debug, Default)]
pub struct InventoryBuilder {
    encrypted: u64,
    plaintext_secrets: u64,
    providers: BTreeMap<String, u64>,
    /// The most recently admitted explicit prefix (folded into `<other>` on overflow).
    last_admitted: Option<String>,
    folded: bool,
}

impl InventoryBuilder {
    /// Accounts one stored entry.
    pub fn observe(&mut self, key: &[u8], value: &[u8]) {
        if value.starts_with(ENC_PREFIX) {
            self.encrypted = self.encrypted.saturating_add(1);
            // Borrowed label + one lookup: an already-known provider never allocates.
            let label = provider_label(value);
            if let Some(n) = self.providers.get_mut(label) {
                *n = n.saturating_add(1);
                return;
            }
            let slot = if self.folded {
                OTHER_BUCKET
            } else if self.providers.len() < MAX_PROVIDERS {
                self.last_admitted = Some(label.to_owned());
                label
            } else {
                // The 1,025th distinct prefix: fold the 1,024th into `<other>` with it.
                self.folded = true;
                let moved = self
                    .last_admitted
                    .take()
                    .and_then(|l| self.providers.remove(&l))
                    .unwrap_or(0);
                let n = self.providers.entry(OTHER_BUCKET.to_owned()).or_insert(0);
                *n = n.saturating_add(moved);
                OTHER_BUCKET
            };
            let n = self.providers.entry(slot.to_owned()).or_insert(0);
            *n = n.saturating_add(1);
        } else if key.starts_with(SECRETS_PREFIX) {
            self.plaintext_secrets = self.plaintext_secrets.saturating_add(1);
        }
    }

    /// `true` when `claimed` is what these records produce: the canonical
    /// [`Self::finish`] table or — for archives written before 1,024 explicit names were
    /// kept — the same table with its last admitted prefix pre-folded into `<other>`
    /// (exactly 1,024 distinct prefixes, written as 1,023 explicit + `<other>`).
    pub(crate) fn matches(self, claimed: &Inventory) -> bool {
        let legacy = (!self.folded && self.providers.len() == MAX_PROVIDERS)
            .then(|| self.last_admitted.clone())
            .flatten();
        let mut inv = self.finish();
        if inv == *claimed {
            return true;
        }
        let Some(last) = legacy else {
            return false;
        };
        let Some(i) = inv.providers.iter().position(|(p, _)| *p == last) else {
            return false;
        };
        let (_, n) = inv.providers.remove(i);
        inv.providers.push((OTHER_BUCKET.to_owned(), n));
        inv.providers.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        inv == *claimed
    }

    /// The finished inventory.
    #[must_use]
    pub fn finish(self) -> Inventory {
        Inventory {
            encrypted_values: self.encrypted,
            plaintext_secret_values: self.plaintext_secrets,
            providers: self.providers.into_iter().collect(),
        }
    }
}

/// `k8s:enc:<a>:<b>:<c>:` — the envelope prefix up to and including its fifth `:`
/// (`k8s:enc:kms:v2:<provider>:`, `k8s:enc:rk-aead:v1:<key>:`, `k8s:enc:aesgcm:v1:<key>:`),
/// printable ASCII only; anything else is reported as unparsed.
fn provider_label(value: &[u8]) -> &str {
    let head = value.get(..value.len().min(160)).unwrap_or_default();
    let mut colons = 0u8;
    for (i, &b) in head.iter().enumerate() {
        if !(0x21..=0x7e).contains(&b) {
            break;
        }
        if b == b':' {
            colons += 1;
            if colons == 5 {
                if let Some(p) = head.get(..=i) {
                    // The accepted bytes are printable ASCII, so this is always valid.
                    return core::str::from_utf8(p).unwrap_or(UNPARSED_PROVIDER);
                }
            }
        }
    }
    UNPARSED_PROVIDER
}

/// The archive header (the `meta` section plus the envelope's format version).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotHeader {
    /// Envelope format version ([`FORMAT_VERSION`] for everything this build writes).
    pub format_version: u16,
    /// Creation time, seconds since the Unix epoch.
    pub created_unix_secs: u64,
    /// Head revision of the captured keyspace (restored bit-for-bit).
    pub head_rev: Revision,
    /// Explicit, replicated compaction floor (`rk_raft_store::NEVER_COMPACTED` = `0` when
    /// never compacted), restored bit-for-bit.
    pub compacted_rev: Revision,
    /// Raft term of the captured state (`0` when unknown; informational).
    pub source_term: u64,
    /// Raft log index of the captured state (`0` when unknown; informational).
    pub source_applied_index: u64,
    /// Number of records.
    pub key_count: u64,
    /// Sum of all value lengths.
    pub value_bytes: u64,
    /// How the state was captured.
    pub source: SourceKind,
    /// Source cluster identity (informational).
    pub identity: SourceIdentity,
    /// Producer, e.g. `rk-raft-store-snapshot 0.0.1`.
    pub tool: String,
    /// Encryption-at-rest inventory.
    pub inventory: Inventory,
}

/// Default producer string.
pub const TOOL: &str = concat!("rk-raft-store-snapshot ", env!("CARGO_PKG_VERSION"));

impl SnapshotHeader {
    /// Structural validation shared by the writer (refuses to produce) and the reader
    /// (reports corruption).
    pub(crate) fn problem(&self) -> Option<&'static str> {
        let c = self.compacted_rev;
        if !self.head_rev.is_fixed_width() {
            return Some("head revision outside the fixed-width range");
        }
        if c.get() != 0 && !(c.is_fixed_width() && c <= self.head_rev) {
            return Some("compacted revision above head or outside the fixed-width range");
        }
        if self.key_count > 0 && self.head_rev.get() == INITIAL_REVISION {
            return Some("keys present at the genesis revision");
        }
        if self.identity.voters.len() > MAX_VOTERS || self.inventory.providers.len() > MAX_PROVIDERS
        {
            return Some("too many voters or encryption providers");
        }
        let inv = &self.inventory;
        let sum = inv
            .providers
            .iter()
            .try_fold(0u64, |acc, (_, n)| acc.checked_add(*n));
        if sum != Some(inv.encrypted_values)
            || inv
                .encrypted_values
                .saturating_add(inv.plaintext_secret_values)
                > self.key_count
        {
            return Some("inconsistent encryption inventory");
        }
        if inv.providers.windows(2).any(|w| match w {
            [a, b] => a.0 >= b.0,
            _ => false,
        }) {
            return Some("encryption providers not strictly sorted");
        }
        None
    }

    fn encode_meta(&self, out: &mut Vec<u8>) -> Result<()> {
        for v in [
            self.created_unix_secs,
            self.head_rev.get(),
            self.compacted_rev.get(),
            self.source_term,
            self.source_applied_index,
            self.key_count,
            self.value_bytes,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.push(self.source.to_u8());
        put_str(out, &self.identity.cluster_id)?;
        put_str(out, &self.identity.node_id)?;
        put_count(out, self.identity.voters.len())?;
        for v in &self.identity.voters {
            put_str(out, v)?;
        }
        put_str(out, &self.tool)?;
        out.extend_from_slice(&self.inventory.encrypted_values.to_le_bytes());
        out.extend_from_slice(&self.inventory.plaintext_secret_values.to_le_bytes());
        put_count(out, self.inventory.providers.len())?;
        for (p, n) in &self.inventory.providers {
            put_str(out, p)?;
            out.extend_from_slice(&n.to_le_bytes());
        }
        Ok(())
    }

    fn decode_meta(format_version: u16, buf: &[u8]) -> core::result::Result<Self, &'static str> {
        let mut c = Cur { buf, pos: 0 };
        let created_unix_secs = c.u64()?;
        let head_rev = Revision(c.u64()?);
        let compacted_rev = Revision(c.u64()?);
        let source_term = c.u64()?;
        let source_applied_index = c.u64()?;
        let key_count = c.u64()?;
        let value_bytes = c.u64()?;
        let source = SourceKind::from_u8(c.u8()?).ok_or("unknown source kind")?;
        let cluster_id = c.str()?;
        let node_id = c.str()?;
        let n = usize::from(c.u16()?);
        if n > MAX_VOTERS {
            return Err("too many voters");
        }
        let mut voters = Vec::with_capacity(n);
        for _ in 0..n {
            voters.push(c.str()?);
        }
        let tool = c.str()?;
        let encrypted_values = c.u64()?;
        let plaintext_secret_values = c.u64()?;
        let n = usize::from(c.u16()?);
        if n > MAX_PROVIDERS {
            return Err("too many encryption providers");
        }
        let mut providers = Vec::with_capacity(n);
        for _ in 0..n {
            let p = c.str()?;
            providers.push((p, c.u64()?));
        }
        if c.pos != buf.len() {
            return Err("trailing bytes in header meta");
        }
        Ok(SnapshotHeader {
            format_version,
            created_unix_secs,
            head_rev,
            compacted_rev,
            source_term,
            source_applied_index,
            key_count,
            value_bytes,
            source,
            identity: SourceIdentity {
                cluster_id,
                node_id,
                voters,
            },
            tool,
            inventory: Inventory {
                encrypted_values,
                plaintext_secret_values,
                providers,
            },
        })
    }
}

fn put_count(out: &mut Vec<u8>, n: usize) -> Result<()> {
    let n =
        u16::try_from(n).map_err(|_overflow| err(ErrorKind::InvalidArgument, "list too long"))?;
    out.extend_from_slice(&n.to_le_bytes());
    Ok(())
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.len() > MAX_STR {
        return Err(err(
            ErrorKind::InvalidArgument,
            "header string longer than 4096 bytes",
        ));
    }
    put_count(out, s.len())?;
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Bounds-checked little-endian cursor (never panics).
struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> core::result::Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or("field runs past its section")?;
        self.pos = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> core::result::Result<[u8; N], &'static str> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> core::result::Result<u8, &'static str> {
        Ok(u8::from_le_bytes(self.arr()?))
    }
    fn u16(&mut self) -> core::result::Result<u16, &'static str> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    fn u32(&mut self) -> core::result::Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> core::result::Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn str(&mut self) -> core::result::Result<String, &'static str> {
        let n = usize::from(self.u16()?);
        if n > MAX_STR {
            return Err("header string too long");
        }
        let raw = self.take(n)?;
        String::from_utf8(raw.to_vec()).map_err(|_not_utf8| "header string is not UTF-8")
    }
    fn bytes32(&mut self) -> core::result::Result<&'a [u8], &'static str> {
        let n = usize::try_from(self.u32()?).map_err(|_overflow| "length overflow")?;
        self.take(n)
    }
}

/// `None` when `e` is an entry a committed write can produce at head `head`
/// (`INITIAL_REVISION < create_rev <= mod_rev <= head`, `1 <= version <= MAX_KEY_VERSION`
/// — exactly what `rk-raft-store` checkpoints and `rk-mvcc-cacher` restore accept).
#[must_use]
pub fn entry_problem(head: Revision, e: &KvEntry) -> Option<&'static str> {
    let ok = e.create_rev.get() > INITIAL_REVISION
        && e.create_rev <= e.mod_rev
        && e.mod_rev <= head
        && (1..=MAX_KEY_VERSION).contains(&e.version);
    (!ok).then_some("impossible entry revisions or version")
}

/// One archived key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    /// Key, raw value bytes and exact `create_rev` / `mod_rev` / `version`.
    pub entry: KvEntry,
    /// Lease TTL in seconds. Reserved: the current `rk-raft-store` keeps TTLs only in WAL
    /// entries, never in its applied state or checkpoints, so every record it produces
    /// is `None`, and a restore refuses a record carrying one
    /// ([`crate::ErrorKind::Unsupported`]) rather than silently dropping it.
    pub ttl_secs: Option<u32>,
}

/// Result of [`SnapshotWriter::finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished {
    /// The trailer's SHA-256.
    pub sha256: [u8; 32],
    /// Total archive length in bytes.
    pub len: u64,
}

/// Streaming archive writer. Refuses ([`crate::ErrorKind::InvalidArgument`]) to produce
/// anything its own reader would reject: out-of-order keys, impossible revisions, a
/// record count or value total that differs from the header.
pub struct SnapshotWriter<'w> {
    out: &'w mut dyn Write,
    sha: digest::Context,
    head: Revision,
    expect_keys: u64,
    expect_value_bytes: u64,
    keys: u64,
    value_bytes: u64,
    last_key: Option<Bytes>,
    len: u64,
}

impl core::fmt::Debug for SnapshotWriter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SnapshotWriter")
            .field("keys", &self.keys)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn write_err(e: io::Error) -> crate::Error {
    io_op("write snapshot", e)
}

impl<'w> SnapshotWriter<'w> {
    /// Validates `header` and writes the envelope + header.
    pub fn begin(out: &'w mut dyn Write, header: &SnapshotHeader) -> Result<Self> {
        if header.format_version != FORMAT_VERSION {
            return Err(err(
                ErrorKind::InvalidArgument,
                "this build only writes format version 1",
            ));
        }
        if let Some(why) = header.problem() {
            return Err(err(ErrorKind::InvalidArgument, why));
        }
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        header.encode_meta(&mut buf)?;
        let meta_len = u32::try_from(buf.len() - HEADER_FIXED_LEN)
            .ok()
            .filter(|&n| n <= MAX_META_LEN)
            .ok_or_else(|| err(ErrorKind::InvalidArgument, "header meta too large"))?;
        if let Some(slot) = buf.get_mut(12..HEADER_FIXED_LEN) {
            slot.copy_from_slice(&meta_len.to_le_bytes());
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        let mut w = SnapshotWriter {
            out,
            sha: digest::Context::new(&digest::SHA256),
            head: header.head_rev,
            expect_keys: header.key_count,
            expect_value_bytes: header.value_bytes,
            keys: 0,
            value_bytes: 0,
            last_key: None,
            len: 0,
        };
        w.emit(&buf, true)?;
        Ok(w)
    }

    fn emit(&mut self, bytes: &[u8], hashed: bool) -> Result<()> {
        if hashed {
            self.sha.update(bytes);
        }
        self.out.write_all(bytes).map_err(write_err)?;
        self.len = self.len.saturating_add(u64_of(bytes.len()));
        Ok(())
    }

    /// Appends one record (keys must be strictly ascending).
    pub fn push(&mut self, e: &KvEntry, ttl_secs: Option<u32>) -> Result<()> {
        if let Some(why) = entry_problem(self.head, e) {
            return Err(err(ErrorKind::InvalidArgument, why));
        }
        if self.last_key.as_ref().is_some_and(|k| *k >= e.key) {
            return Err(err(
                ErrorKind::InvalidArgument,
                "snapshot keys must be strictly ascending",
            ));
        }
        if self.keys >= self.expect_keys {
            return Err(err(
                ErrorKind::InvalidArgument,
                "more records than the header's key_count",
            ));
        }
        let body = e
            .key
            .len()
            .checked_add(e.value.len())
            .and_then(|n| n.checked_add(RECORD_FIXED))
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n <= MAX_RECORD_BODY)
            .ok_or_else(|| err(ErrorKind::InvalidArgument, "record larger than 256 MiB"))?;
        let key_len = u32::try_from(e.key.len()).unwrap_or(u32::MAX);
        let value_len = u32::try_from(e.value.len()).unwrap_or(u32::MAX);
        // Stream the frame in parts, continuing CRC32C (and the whole-file SHA-256 in
        // `emit`) incrementally: the value is never copied into a staging buffer. The
        // concatenation of the parts is byte-for-byte the old staged frame.
        let mut lead = [0u8; 9];
        let (tag, rest) = lead.split_at_mut(1);
        let (body_dst, key_dst) = rest.split_at_mut(4);
        tag.copy_from_slice(&[RECORD_TAG]);
        body_dst.copy_from_slice(&body.to_le_bytes());
        key_dst.copy_from_slice(&key_len.to_le_bytes());
        let mut crc = crc32c_append(0, &lead);
        self.emit(&lead, true)?;
        crc = crc32c_append(crc, &e.key);
        self.emit(&e.key, true)?;
        let value_len = value_len.to_le_bytes();
        crc = crc32c_append(crc, &value_len);
        self.emit(&value_len, true)?;
        crc = crc32c_append(crc, &e.value);
        self.emit(&e.value, true)?;
        let mut tail = [0u8; 29];
        let (create, rest) = tail.split_at_mut(8);
        let (mod_rev, rest) = rest.split_at_mut(8);
        let (version, rest) = rest.split_at_mut(8);
        let (ttl_flag, ttl) = rest.split_at_mut(1);
        create.copy_from_slice(&e.create_rev.get().to_le_bytes());
        mod_rev.copy_from_slice(&e.mod_rev.get().to_le_bytes());
        version.copy_from_slice(&e.version.to_le_bytes());
        ttl_flag.copy_from_slice(&[u8::from(ttl_secs.is_some())]);
        ttl.copy_from_slice(&ttl_secs.unwrap_or(0).to_le_bytes());
        let crc = crc32c_append(crc, &tail);
        self.emit(&tail, true)?;
        self.emit(&crc.to_le_bytes(), true)?;
        self.keys += 1;
        self.value_bytes = self.value_bytes.saturating_add(u64_of(e.value.len()));
        self.last_key = Some(e.key.clone());
        Ok(())
    }

    /// Writes the trailer and flushes; returns the SHA-256 and total length.
    pub fn finish(mut self) -> Result<Finished> {
        if self.keys != self.expect_keys || self.value_bytes != self.expect_value_bytes {
            return Err(err(
                ErrorKind::InvalidArgument,
                "records do not match the header's key_count / value_bytes",
            ));
        }
        let mut t = [0u8; 9];
        let [tag, count @ ..] = &mut t;
        *tag = TRAILER_TAG;
        count.copy_from_slice(&self.keys.to_le_bytes());
        self.emit(&t, true)?;
        let d = self.sha.clone().finish();
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(d.as_ref());
        self.emit(&sha256, false)?;
        self.emit(&END_MAGIC, false)?;
        self.out.flush().map_err(write_err)?;
        Ok(Finished {
            sha256,
            len: self.len,
        })
    }
}

/// Streaming, fully verifying archive reader.
///
/// [`Self::open`] verifies the header; [`Self::next_record`] yields records (each
/// CRC-checked, ordered, revision-checked) and returns `Ok(None)` only once the trailer,
/// the record count, the total value bytes, the encryption inventory recomputed from the
/// records, the whole-file SHA-256 and EOF all verified. Any failure is
/// [`crate::ErrorKind::Corrupt`] (or [`crate::ErrorKind::Unsupported`] for a future but
/// intact envelope) with the byte offset.
pub struct SnapshotReader<'r> {
    inp: &'r mut dyn Read,
    sha: digest::Context,
    header: SnapshotHeader,
    buf: Vec<u8>,
    offset: u64,
    records: u64,
    value_bytes: u64,
    last_key: Option<Bytes>,
    sha256: Option<[u8; 32]>,
    inventory: InventoryBuilder,
}

impl core::fmt::Debug for SnapshotReader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SnapshotReader")
            .field("records", &self.records)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

/// Appends exactly `n` bytes of `inp` to `out` (truncation = corruption).
fn pull(
    inp: &mut dyn Read,
    out: &mut Vec<u8>,
    n: usize,
    offset: &mut u64,
    what: &str,
) -> Result<()> {
    // One reservation instead of `read_to_end`'s repeated growth, but never a
    // speculative allocation for a whole (possibly corrupt) length: callers already
    // bound `n`, and anything past this cap still grows with the bytes that arrive.
    const RESERVE_CAP: usize = 1 << 20;
    out.reserve(n.min(RESERVE_CAP));
    let before = out.len();
    let got = Read::take(&mut *inp, u64_of(n))
        .read_to_end(out)
        .map_err(|e| io_op("read snapshot", e))?;
    if got != n {
        out.truncate(before);
        return Err(truncated(offset.saturating_add(u64_of(got)), what));
    }
    *offset = offset.saturating_add(u64_of(n));
    Ok(())
}

impl<'r> SnapshotReader<'r> {
    /// Reads and verifies the envelope and header.
    pub fn open(inp: &'r mut dyn Read) -> Result<Self> {
        let mut buf = Vec::with_capacity(512);
        let mut offset = 0u64;
        pull(inp, &mut buf, HEADER_FIXED_LEN, &mut offset, "header")?;
        if buf.get(..8) != Some(&MAGIC[..]) {
            return Err(corrupt(0, "bad magic: not an RKSNAP snapshot"));
        }
        let mut c = Cur { buf: &buf, pos: 8 };
        let (Ok(version), Ok(flags), Ok(meta_len)) = (c.u16(), c.u16(), c.u32()) else {
            return Err(corrupt(8, "truncated archive: header"));
        };
        if meta_len > MAX_META_LEN {
            return Err(corrupt(12, "header meta length out of range"));
        }
        let meta_len = usize::try_from(meta_len).unwrap_or(usize::MAX);
        pull(inp, &mut buf, meta_len + 4, &mut offset, "header")?;
        let body_end = HEADER_FIXED_LEN + meta_len;
        let (Some(body), Some(crc_raw)) = (buf.get(..body_end), buf.get(body_end..)) else {
            return Err(corrupt(offset, "truncated archive: header"));
        };
        let mut crc = [0u8; 4];
        crc.copy_from_slice(crc_raw.get(..4).unwrap_or(&[0; 4]));
        if crc32c(body) != u32::from_le_bytes(crc) {
            return Err(corrupt(u64_of(body_end), "header CRC32C mismatch"));
        }
        if version == 0 {
            return Err(corrupt(8, "format version 0"));
        }
        if version > FORMAT_VERSION {
            return Err(err(
                ErrorKind::Unsupported,
                format!(
                    "snapshot format version {version} is newer than this build supports ({FORMAT_VERSION}); upgrade rustkube"
                ),
            ));
        }
        if flags != 0 {
            return Err(err(
                ErrorKind::Unsupported,
                format!("unknown snapshot flags {flags:#06x}"),
            ));
        }
        let meta = body.get(HEADER_FIXED_LEN..).unwrap_or_default();
        let header = SnapshotHeader::decode_meta(version, meta)
            .map_err(|why| corrupt(u64_of(HEADER_FIXED_LEN), why))?;
        if let Some(why) = header.problem() {
            return Err(corrupt(u64_of(HEADER_FIXED_LEN), why));
        }
        let mut sha = digest::Context::new(&digest::SHA256);
        sha.update(&buf);
        Ok(SnapshotReader {
            inp,
            sha,
            header,
            buf: Vec::new(),
            offset,
            records: 0,
            value_bytes: 0,
            last_key: None,
            sha256: None,
            inventory: InventoryBuilder::default(),
        })
    }

    /// The verified header.
    #[must_use]
    pub fn header(&self) -> &SnapshotHeader {
        &self.header
    }

    /// Bytes consumed so far.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The verified SHA-256 once [`Self::next_record`] returned `Ok(None)`.
    #[must_use]
    pub fn sha256(&self) -> Option<[u8; 32]> {
        self.sha256
    }

    /// The next record, or `Ok(None)` once the trailer, SHA-256 and EOF verified.
    pub fn next_record(&mut self) -> Result<Option<SnapshotRecord>> {
        if self.sha256.is_some() {
            return Ok(None);
        }
        let start = self.offset;
        self.buf.clear();
        pull(self.inp, &mut self.buf, 1, &mut self.offset, "record tag")?;
        let tag = self.buf.first().copied().unwrap_or(0);
        if self.records < self.header.key_count {
            if tag != RECORD_TAG {
                return Err(corrupt(
                    start,
                    "expected a record tag (archive shorter than key_count, or damaged)",
                ));
            }
            return self.read_record(start).map(Some);
        }
        if tag != TRAILER_TAG {
            return Err(corrupt(
                start,
                "expected the trailer (more records than key_count, or damaged)",
            ));
        }
        self.read_trailer(start)?;
        Ok(None)
    }

    fn read_record(&mut self, start: u64) -> Result<SnapshotRecord> {
        pull(
            self.inp,
            &mut self.buf,
            4,
            &mut self.offset,
            "record length",
        )?;
        let mut len = [0u8; 4];
        len.copy_from_slice(self.buf.get(1..5).unwrap_or(&[0; 4]));
        let body_len = u32::from_le_bytes(len);
        let body_len = usize::try_from(body_len)
            .ok()
            .filter(|&n| body_len <= MAX_RECORD_BODY && n >= RECORD_FIXED)
            .ok_or_else(|| corrupt(start + 1, "record length out of range"))?;
        pull(
            self.inp,
            &mut self.buf,
            body_len + 4,
            &mut self.offset,
            "record",
        )?;
        let framed = 5 + body_len;
        let (Some(framed_bytes), Some(crc_raw)) = (self.buf.get(..framed), self.buf.get(framed..))
        else {
            return Err(corrupt(start, "truncated archive: record"));
        };
        let mut crc = [0u8; 4];
        crc.copy_from_slice(crc_raw.get(..4).unwrap_or(&[0; 4]));
        if crc32c(framed_bytes) != u32::from_le_bytes(crc) {
            return Err(corrupt(start, "record CRC32C mismatch"));
        }
        self.sha.update(&self.buf);
        let rec = parse_body(framed_bytes.get(5..).unwrap_or_default())
            .map_err(|why| corrupt(start, why))?;
        if let Some(why) = entry_problem(self.header.head_rev, &rec.entry) {
            return Err(corrupt(start, why));
        }
        if self.last_key.as_ref().is_some_and(|k| *k >= rec.entry.key) {
            return Err(corrupt(start, "duplicate or out-of-order key"));
        }
        self.records += 1;
        self.value_bytes = self
            .value_bytes
            .saturating_add(u64_of(rec.entry.value.len()));
        self.inventory.observe(&rec.entry.key, &rec.entry.value);
        self.last_key = Some(rec.entry.key.clone());
        if self.buf.capacity() > 64 * 1024 {
            self.buf = Vec::new();
        }
        Ok(rec)
    }

    fn read_trailer(&mut self, start: u64) -> Result<()> {
        pull(self.inp, &mut self.buf, 8, &mut self.offset, "trailer")?;
        let mut count = [0u8; 8];
        count.copy_from_slice(self.buf.get(1..9).unwrap_or(&[0; 8]));
        if u64::from_le_bytes(count) != self.records {
            return Err(corrupt(start + 1, "trailer record count mismatch"));
        }
        if self.value_bytes != self.header.value_bytes {
            return Err(corrupt(start, "total value bytes differ from the header"));
        }
        // The header's encryption inventory is a claim about the records: recompute it
        // from what was actually streamed (an archive whose header under-reports
        // encrypted or plaintext Secret values is not trustworthy).
        if !core::mem::take(&mut self.inventory).matches(&self.header.inventory) {
            return Err(corrupt(
                start,
                "encryption inventory in the header does not match the records",
            ));
        }
        self.sha.update(&self.buf);
        let digest = self.sha.clone().finish();
        let sha_at = self.offset;
        self.buf.clear();
        pull(self.inp, &mut self.buf, 32 + 8, &mut self.offset, "trailer")?;
        if self.buf.get(..32) != Some(digest.as_ref()) {
            return Err(corrupt(sha_at, "whole-file SHA-256 mismatch"));
        }
        if self.buf.get(32..) != Some(&END_MAGIC[..]) {
            return Err(corrupt(sha_at + 32, "bad trailer magic"));
        }
        let mut probe = [0u8; 1];
        loop {
            match self.inp.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => return Err(corrupt(self.offset, "trailing bytes after the trailer")),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_op("read snapshot", e)),
            }
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(digest.as_ref());
        self.sha256 = Some(sha256);
        Ok(())
    }
}

fn parse_body(body: &[u8]) -> core::result::Result<SnapshotRecord, &'static str> {
    let mut c = Cur { buf: body, pos: 0 };
    let key = Bytes::copy_from_slice(c.bytes32()?);
    let value = Bytes::copy_from_slice(c.bytes32()?);
    let create_rev = Revision(c.u64()?);
    let mod_rev = Revision(c.u64()?);
    let version = c.u64()?;
    let flag = c.u8()?;
    let ttl = c.u32()?;
    let ttl_secs = match (flag, ttl) {
        (0, 0) => None,
        (1, t) => Some(t),
        _ => return Err("bad TTL flag"),
    };
    if c.pos != body.len() {
        return Err("record body length mismatch");
    }
    Ok(SnapshotRecord {
        entry: KvEntry {
            key,
            value,
            create_rev,
            mod_rev,
            version,
        },
        ttl_secs,
    })
}

/// What a full verification found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// The verified header.
    pub header: SnapshotHeader,
    /// The verified whole-file SHA-256.
    pub sha256: [u8; 32],
    /// Archive length in bytes.
    pub file_len: u64,
    /// Key counts per resource prefix (the key up to its third `/`, e.g.
    /// `/registry/pods/`), sorted.
    pub resources: Vec<(String, u64)>,
}

fn resource_of(key: &[u8]) -> &[u8] {
    let mut slashes = 0u8;
    for (i, &b) in key.iter().enumerate() {
        if b == b'/' {
            slashes += 1;
            if slashes == 3 {
                return key.get(..=i).unwrap_or(key);
            }
        }
    }
    key.get(..key.len().min(64)).unwrap_or(key)
}

/// Streams and fully verifies an archive (header, every record, trailer, SHA-256, EOF).
pub fn verify_reader(inp: &mut dyn Read) -> Result<VerifyReport> {
    let mut r = SnapshotReader::open(inp)?;
    let mut resources: BTreeMap<String, u64> = BTreeMap::new();
    while let Some(rec) = r.next_record()? {
        let raw = resource_of(&rec.entry.key);
        let label = String::from_utf8_lossy(raw);
        // Already-known prefixes count in place: no per-record String allocation.
        if let Some(n) = resources.get_mut(&*label) {
            *n = n.saturating_add(1);
            continue;
        }
        let slot = if resources.len() < MAX_RESOURCES {
            label.into_owned()
        } else {
            OTHER_BUCKET.to_owned()
        };
        let n = resources.entry(slot).or_insert(0);
        *n = n.saturating_add(1);
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    Ok(VerifyReport {
        header: r.header().clone(),
        sha256,
        file_len: r.offset(),
        resources: resources.into_iter().collect(),
    })
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        for nib in [b >> 4, b & 0x0f] {
            s.push(char::from(
                DIGITS.get(usize::from(nib)).copied().unwrap_or(b'0'),
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn provider_labels() {
        assert_eq!(
            provider_label(b"k8s:enc:kms:v2:vault:\x0a\x12binary"),
            "k8s:enc:kms:v2:vault:"
        );
        assert_eq!(
            provider_label(b"k8s:enc:rk-aead:v1:key1:\x00\x01"),
            "k8s:enc:rk-aead:v1:key1:"
        );
        assert_eq!(provider_label(b"k8s:enc:kms:v2"), UNPARSED_PROVIDER);
        assert_eq!(provider_label(b"k8s:enc:a b:c:d:e:"), UNPARSED_PROVIDER);
    }

    #[test]
    fn resource_prefixes() {
        assert_eq!(resource_of(b"/registry/pods/ns/a"), b"/registry/pods/");
        assert_eq!(resource_of(b"/registry/ns"), b"/registry/ns");
        assert_eq!(resource_of(b"plain"), b"plain");
    }

    fn observe_n(b: &mut InventoryBuilder, n: usize) {
        for i in 0..n {
            b.observe(
                b"/registry/x",
                format!("k8s:enc:kms:v2:p{i:05}:x").as_bytes(),
            );
        }
    }

    #[test]
    fn provider_table_never_exceeds_the_header_limit() {
        let mut b = InventoryBuilder::default();
        observe_n(&mut b, MAX_PROVIDERS + 100);
        // An already-known provider keeps counting in its own row.
        b.observe(b"/registry/x", b"k8s:enc:kms:v2:p00000:y");
        let inv = b.finish();
        assert_eq!(inv.providers.len(), MAX_PROVIDERS);
        let other = inv
            .providers
            .iter()
            .find(|(p, _)| p == OTHER_BUCKET)
            .map(|(_, n)| *n);
        // The 1,024th admitted prefix plus the 100 that followed.
        assert_eq!(other, Some(101));
        assert_eq!(inv.encrypted_values, u64_of(MAX_PROVIDERS + 101));
        assert_eq!(
            inv.providers
                .iter()
                .find(|(p, _)| p == "k8s:enc:kms:v2:p00000:"),
            Some(&("k8s:enc:kms:v2:p00000:".to_owned(), 2))
        );
    }

    /// Astra 6.2 R2 P2-8: exactly 1,024 distinct providers stay 1,024 explicit rows (no
    /// `<other>`); the 1,025th folds; both forms (and the pre-fold legacy form) match.
    #[test]
    fn exactly_1024_providers_stay_explicit_and_both_forms_verify() {
        let mut b = InventoryBuilder::default();
        observe_n(&mut b, MAX_PROVIDERS);
        let inv = b.finish();
        assert_eq!(inv.providers.len(), MAX_PROVIDERS);
        assert!(inv.providers.iter().all(|(p, _)| p != OTHER_BUCKET));
        let mut b = InventoryBuilder::default();
        observe_n(&mut b, MAX_PROVIDERS);
        assert!(b.matches(&inv));
        // Legacy writer: 1,023 explicit + `<other>` holding the 1,024th.
        let mut legacy = inv.clone();
        legacy
            .providers
            .retain(|(p, _)| p != "k8s:enc:kms:v2:p01023:");
        legacy.providers.insert(0, (OTHER_BUCKET.to_owned(), 1));
        let mut b = InventoryBuilder::default();
        observe_n(&mut b, MAX_PROVIDERS);
        assert!(b.matches(&legacy));
        // A lie is still a lie.
        let mut lie = inv;
        lie.providers.pop();
        let mut b = InventoryBuilder::default();
        observe_n(&mut b, MAX_PROVIDERS);
        assert!(!b.matches(&lie));
        // 1,025: 1,023 explicit + `<other>` (2).
        let mut b = InventoryBuilder::default();
        observe_n(&mut b, MAX_PROVIDERS + 1);
        let inv = b.finish();
        assert_eq!(inv.providers.len(), MAX_PROVIDERS);
        assert_eq!(inv.providers[0], (OTHER_BUCKET.to_owned(), 2));
    }

    #[test]
    fn hex_encodes() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    /// SHA-256 of the concatenated pre-streaming frames for [`sample_entries`] (447 B),
    /// captured from the old staging layout before the streaming change: the streamed
    /// writer must reproduce it byte for byte.
    const GOLDEN_RECORDS_SHA256: &str =
        "769bca96c2729bb08aeeae56cc1c526f45ccfbfc8f9776659157cecbd232a6aa";

    /// The pre-streaming record framing, byte for byte (kept as the reference the
    /// streamed writer is tested against; never used by the archive itself).
    #[allow(clippy::vec_init_then_push)]
    fn staged_frame(e: &KvEntry, ttl_secs: Option<u32>) -> Vec<u8> {
        let body = e.key.len() + e.value.len() + RECORD_FIXED;
        let mut s = Vec::new();
        s.push(RECORD_TAG);
        s.extend_from_slice(&u32::try_from(body).unwrap().to_le_bytes());
        s.extend_from_slice(&u32::try_from(e.key.len()).unwrap().to_le_bytes());
        s.extend_from_slice(&e.key);
        s.extend_from_slice(&u32::try_from(e.value.len()).unwrap().to_le_bytes());
        s.extend_from_slice(&e.value);
        s.extend_from_slice(&e.create_rev.get().to_le_bytes());
        s.extend_from_slice(&e.mod_rev.get().to_le_bytes());
        s.extend_from_slice(&e.version.to_le_bytes());
        s.push(u8::from(ttl_secs.is_some()));
        s.extend_from_slice(&ttl_secs.unwrap_or(0).to_le_bytes());
        let crc = crc32c(&s);
        s.extend_from_slice(&crc.to_le_bytes());
        s
    }

    fn sample_entries(head: Revision) -> [(KvEntry, Option<u32>); 3] {
        let entry = |key: &[u8], value: Vec<u8>| KvEntry {
            key: Bytes::copy_from_slice(key),
            value: Bytes::from(value),
            create_rev: Revision(INITIAL_REVISION + 1),
            mod_rev: head,
            version: 1,
        };
        [
            (entry(b"a", Vec::new()), None),
            (entry(b"bb", vec![1, 2, 3]), Some(30)),
            (entry(b"ccc", vec![9; 300]), None),
        ]
    }

    /// The streamed frame's parts concatenate to exactly the old staged bytes, and the
    /// record region's digest still matches the captured pre-change fixture.
    #[test]
    fn streamed_records_are_byte_identical_to_staged() {
        let head = Revision(INITIAL_REVISION + 10);
        let entries = sample_entries(head);
        let value_bytes = entries
            .iter()
            .map(|(e, _)| u64_of(e.value.len()))
            .sum::<u64>();
        let header = measure_header(u64_of(entries.len()), value_bytes);
        let mut out = Vec::new();
        let mut w = SnapshotWriter::begin(&mut out, &header).unwrap();
        for (e, ttl) in &entries {
            w.push(e, *ttl).unwrap();
        }
        w.finish().unwrap();

        let meta_len = u32::from_le_bytes(out[12..16].try_into().unwrap());
        let start = HEADER_FIXED_LEN + usize::try_from(meta_len).unwrap() + 4;
        let mut pos = start;
        for (e, ttl) in &entries {
            let want = staged_frame(e, *ttl);
            assert_eq!(&out[pos..pos + want.len()], &want[..]);
            pos += want.len();
        }
        let d = digest::digest(&digest::SHA256, &out[start..pos]);
        assert_eq!(hex(d.as_ref()), GOLDEN_RECORDS_SHA256);
        // Only the trailer (tag + count, sha256, end magic) is left.
        assert_eq!(out.len() - pos, 1 + 8 + 32 + 8);
        let mut inp = &out[..];
        let rep = verify_reader(&mut inp).unwrap();
        assert_eq!(rep.file_len, u64_of(out.len()));
        assert_eq!(rep.sha256, archive_sha256(&out));
    }

    fn archive_sha256(archive: &[u8]) -> [u8; 32] {
        let mut inp = archive;
        let mut r = SnapshotReader::open(&mut inp).unwrap();
        while r.next_record().unwrap().is_some() {}
        r.sha256().unwrap()
    }

    /// `verify_reader` counts known resource prefixes without a per-record String.
    #[test]
    fn verify_counts_repeated_resource_prefixes() {
        let head = Revision(INITIAL_REVISION + 10);
        let mut entries = Vec::new();
        let mut inv = InventoryBuilder::default();
        for i in 0..20u8 {
            let e = KvEntry {
                key: Bytes::from(format!("/registry/pods/ns/p{i:02}")),
                value: Bytes::from_static(b"k8s:enc:kms:v2:p:\x01"),
                create_rev: Revision(INITIAL_REVISION + 1),
                mod_rev: head,
                version: 1,
            };
            inv.observe(&e.key, &e.value);
            entries.push(e);
        }
        let value_bytes = entries.iter().map(|e| u64_of(e.value.len())).sum::<u64>();
        let mut header = measure_header(u64_of(entries.len()), value_bytes);
        header.head_rev = head;
        header.inventory = inv.finish();
        let mut out = Vec::new();
        let mut w = SnapshotWriter::begin(&mut out, &header).unwrap();
        for e in &entries {
            w.push(e, None).unwrap();
        }
        w.finish().unwrap();
        let mut inp = &out[..];
        let rep = verify_reader(&mut inp).unwrap();
        assert_eq!(rep.resources, vec![("/registry/pods/".to_owned(), 20)]);
    }

    // Measurement workloads (`cargo test --lib -- --ignored`, profiled with heaptrack).
    fn measure_header(key_count: u64, value_bytes: u64) -> SnapshotHeader {
        SnapshotHeader {
            format_version: FORMAT_VERSION,
            created_unix_secs: 1,
            head_rev: Revision(INITIAL_REVISION + 1_000_000),
            compacted_rev: Revision(0),
            source_term: 0,
            source_applied_index: 0,
            key_count,
            value_bytes,
            source: SourceKind::Other,
            identity: SourceIdentity::default(),
            tool: TOOL.to_owned(),
            inventory: Inventory::default(),
        }
    }

    fn measure_entry(i: u64, value: &Bytes) -> KvEntry {
        let head = Revision(INITIAL_REVISION + 1_000_000);
        KvEntry {
            key: Bytes::from(format!("k{i:08}")),
            value: value.clone(),
            create_rev: head,
            mod_rev: head,
            version: 1,
        }
    }

    #[test]
    #[ignore = "measurement workload"]
    fn measure_writer_streams_large_values() {
        const N: u64 = 64;
        const VALUE: usize = 4 << 20;
        let value = Bytes::from(vec![0xab; VALUE]);
        let mut out = io::sink();
        let header = measure_header(N, N * u64_of(VALUE));
        let mut w = SnapshotWriter::begin(&mut out, &header).unwrap();
        for i in 0..N {
            w.push(&measure_entry(i, &value), None).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    #[ignore = "measurement workload"]
    fn measure_writer_stages_large_values() {
        const N: u64 = 64;
        const VALUE: usize = 4 << 20;
        let value = Bytes::from(vec![0xab; VALUE]);
        let mut out = io::sink();
        let mut scratch = Vec::new();
        for i in 0..N {
            let e = measure_entry(i, &value);
            scratch.clear();
            let _ = staged_frame_into(&mut scratch, &e, None);
            out.write_all(&scratch).unwrap();
            if scratch.capacity() > 64 * 1024 {
                scratch = Vec::new();
            }
        }
    }

    #[allow(clippy::vec_init_then_push)]
    fn staged_frame_into(s: &mut Vec<u8>, e: &KvEntry, ttl_secs: Option<u32>) -> u32 {
        let body = e.key.len() + e.value.len() + RECORD_FIXED;
        s.push(RECORD_TAG);
        s.extend_from_slice(&u32::try_from(body).unwrap().to_le_bytes());
        s.extend_from_slice(&u32::try_from(e.key.len()).unwrap().to_le_bytes());
        s.extend_from_slice(&e.key);
        s.extend_from_slice(&u32::try_from(e.value.len()).unwrap().to_le_bytes());
        s.extend_from_slice(&e.value);
        s.extend_from_slice(&e.create_rev.get().to_le_bytes());
        s.extend_from_slice(&e.mod_rev.get().to_le_bytes());
        s.extend_from_slice(&e.version.to_le_bytes());
        s.push(u8::from(ttl_secs.is_some()));
        s.extend_from_slice(&ttl_secs.unwrap_or(0).to_le_bytes());
        let crc = crc32c(s);
        s.extend_from_slice(&crc.to_le_bytes());
        crc
    }

    #[test]
    #[ignore = "measurement workload"]
    fn measure_inventory_known_provider() {
        let mut b = InventoryBuilder::default();
        let value = b"k8s:enc:kms:v2:vault:\x01\x02payload";
        for _ in 0..100_000 {
            b.observe(b"/registry/secrets/ns/s", value);
        }
        let inv = b.finish();
        assert_eq!(inv.encrypted_values, 100_000);
        assert_eq!(inv.providers.len(), 1);
    }

    #[test]
    #[ignore = "measurement workload"]
    fn measure_inventory_known_provider_staged() {
        let mut providers: BTreeMap<String, u64> = BTreeMap::new();
        let value = b"k8s:enc:kms:v2:vault:\x01\x02payload";
        for _ in 0..100_000 {
            let label = provider_label(value).to_owned();
            let n = providers.entry(label).or_insert(0);
            *n = n.saturating_add(1);
        }
        assert_eq!(providers.len(), 1);
        assert_eq!(providers.values().sum::<u64>(), 100_000);
    }
}
