//! Etcd v3 snapshot writer: emits a K3s-restorable bbolt database (`key` and
//! `meta` buckets, 4096-byte pages with multi-page overflow and balanced B+Tree
//! branch levels) followed by the exact 32-byte SHA-256 trailer verified by
//! `etcdutl snapshot restore` and `k3s server --cluster-reset-restore-path`.
//!
//! Layout follows `go.etcd.io/bbolt` (`page.go`, `meta.go`, `bucket.go`) and
//! `go.etcd.io/etcd/server/v3/storage/mvcc` (`revision.go`, `kvstore.go`):
//!
//! * Page 0 & Page 1: bbolt meta pages (`magic = 0xED0CDAED`, `version = 2`,
//!   `pageSize = 4096`, `freelist = 2`, `pgid = total_pages`, FNV-1a-64
//!   checksums, `meta1.txid = 2 > meta0.txid = 1`).
//! * Page 2: empty freelist page (`flags = 0x10`, `count = 0`).
//! * Pages `3..pgid`: balanced B+Tree pages for top-level buckets (`key`,
//!   `meta`) and the root bucket leaf referencing them.
//! * Trailer: raw 32-byte SHA-256 of pages `0..pgid`.
//! * F-047: TTL-bound keys (Kubernetes Events) carry `mvccpb.KeyValue.lease`
//!   and their leases are written to the `lease` bucket (`leasepb.Lease`
//!   keyed by the 8-byte big-endian ID, etcd `server/lease/lessor.go`), so
//!   etcd's lessor recovers and expires them exactly like the leases
//!   `kube-apiserver` grants Events itself (`RemainingTTL` = 0: the full TTL
//!   restarts at the restored member's first leader promotion).
//!
//! Every exported live key preserves its `(create_rev, mod_rev, version)` inside
//! `mvccpb.KeyValue` and is indexed under `<mod_rev: 8B BE>_<sub_rev: 8B BE>` in
//! strictly ascending order (keys sharing a `mod_rev` receive consecutive
//! `sub_rev` values `0, 1, ...`). When `head_rev` exceeds the highest surviving
//! key's `mod_rev`, `finishedCompactRev` and `scheduledCompactRev` are raised to
//! `head_rev` so etcd recovery (`kvstore.go:restore`) never moves `currentRev`
//! backwards below the fence revision.

use ring::digest;

use super::bolt::{self, MAGIC, VERSION};
use super::{Error, ErrorKind};

/// Standard bbolt page size (4 KiB).
pub const PAGE_SIZE: usize = 4096;
/// Trailing raw SHA-256 length appended by `etcdctl`/`k3s etcd-snapshot save`.
pub const SHA_TRAILER_LEN: usize = 32;

const PAGE_HEADER: usize = 16;
const ELEM: usize = 16;
const META_LEN: usize = 64;
const META_SUM_LEN: usize = 56;
const BRANCH_PAGE: u16 = 0x01;
const LEAF_PAGE: u16 = 0x02;
const META_PAGE: u16 = 0x04;
const FREELIST_PAGE: u16 = 0x10;
const BUCKET_LEAF: u32 = 0x01;
const MAX_PAGE_COUNT: usize = u16::MAX as usize;
const MAX_ETCD_REV: u64 = i64::MAX as u64;

/// One live key-value entry to write into the etcd v3 `key` bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportKv {
    /// Storage key (`/registry/...` or `/bootstrap/...`).
    pub key: Vec<u8>,
    /// Storage value (Kubernetes protobuf envelope, JSON, or K3s bootstrap data).
    pub value: Vec<u8>,
    /// Revision that created this key (`1..=mod_rev`).
    pub create_rev: u64,
    /// Revision of the last modification (`create_rev..=head_rev`).
    pub mod_rev: u64,
    /// Modification count since creation (`>= 1`).
    pub version: u64,
    /// Attached etcd lease ID (`0` = none); must name an [`ExportLease`].
    pub lease: i64,
}

/// One etcd lease written to the `lease` bucket (`leasepb.Lease`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportLease {
    /// Positive lease ID.
    pub id: i64,
    /// Granted TTL in seconds (`> 0`).
    pub ttl_secs: i64,
}

/// Summary of an encoded etcd v3 snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtcdSnapshotStats {
    /// Byte length of the bbolt database (excluding the 32-byte SHA-256 trailer).
    pub db_bytes: usize,
    /// Total byte length including the 32-byte SHA-256 trailer.
    pub total_bytes: usize,
    /// SHA-256 of the bbolt database (equals the trailing 32 bytes).
    pub db_sha256: [u8; 32],
    /// SHA-256 of the entire snapshot file (database + 32-byte trailer).
    pub file_sha256: [u8; 32],
    /// Total bbolt page count (`meta.pgid`).
    pub page_count: u64,
    /// Number of live keys written to the `key` bucket.
    pub key_count: usize,
    /// Recovered etcd head revision (`currentRev`).
    pub head_rev: u64,
    /// Recovered etcd compaction floor (`finishedCompactRev`).
    pub compacted_rev: u64,
}

#[cold]
#[inline(never)]
fn encode_err(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorKind::Io,
        format!("encode etcd snapshot: {}", msg.into()),
    )
}

fn push_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap_or(0));
}

fn push_bytes_field(field_num: u64, data: &[u8], out: &mut Vec<u8>) {
    push_varint((field_num << 3) | 2, out);
    push_varint(u64::try_from(data.len()).unwrap_or(u64::MAX), out);
    out.extend_from_slice(data);
}

fn push_varint_field(field_num: u64, val: u64, out: &mut Vec<u8>) {
    if val != 0 {
        push_varint(field_num << 3, out);
        push_varint(val, out);
    }
}

/// Encodes one etcd `mvccpb.KeyValue` protobuf message.
#[must_use]
pub fn encode_mvcc_kv(kv: &ExportKv) -> Vec<u8> {
    let mut out = Vec::with_capacity(kv.key.len() + kv.value.len() + 36);
    if !kv.key.is_empty() {
        push_bytes_field(1, &kv.key, &mut out);
    }
    push_varint_field(2, kv.create_rev, &mut out);
    push_varint_field(3, kv.mod_rev, &mut out);
    push_varint_field(4, kv.version, &mut out);
    if !kv.value.is_empty() {
        push_bytes_field(5, &kv.value, &mut out);
    }
    push_varint_field(6, u64::from_ne_bytes(kv.lease.to_ne_bytes()), &mut out);
    out
}

/// Encodes one etcd `leasepb.Lease` (`ID = 1`, `TTL = 2`; `RemainingTTL`
/// omitted).
#[must_use]
pub fn encode_lease(l: &ExportLease) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    push_varint_field(1, u64::from_ne_bytes(l.id.to_ne_bytes()), &mut out);
    push_varint_field(2, u64::from_ne_bytes(l.ttl_secs.to_ne_bytes()), &mut out);
    out
}

/// The sorted `lease` bucket entries; every attached lease must exist and
/// every lease must be positive with a positive TTL.
fn prepare_lease_entries(
    kvs: &[ExportKv],
    leases: &[ExportLease],
) -> Result<Vec<LeafEntry>, Error> {
    let mut sorted: Vec<ExportLease> = leases.to_vec();
    sorted.sort_by_key(|l| l.id);
    for pair in sorted.windows(2) {
        // Nested, not a let-chain: let-chains need Rust 1.88 and the MSRV is 1.85.
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
            if a.id == b.id {
                return Err(encode_err(format!("duplicate lease ID {}", a.id)));
            }
        }
    }
    if let Some(l) = sorted.iter().find(|l| l.id <= 0 || l.ttl_secs <= 0) {
        return Err(encode_err(format!(
            "invalid lease ID {} TTL {}",
            l.id, l.ttl_secs
        )));
    }
    if let Some(kv) = kvs
        .iter()
        .find(|kv| kv.lease != 0 && sorted.binary_search_by_key(&kv.lease, |l| l.id).is_err())
    {
        return Err(encode_err(format!(
            "key `{}` is attached to unknown lease {}",
            String::from_utf8_lossy(&kv.key),
            kv.lease
        )));
    }
    Ok(sorted
        .iter()
        .map(|l| LeafEntry {
            flags: 0,
            key: l.id.to_be_bytes().to_vec(),
            value: encode_lease(l),
        })
        .collect())
}

/// Encodes an etcd MVCC revision key `<main: 8B BE>_<sub: 8B BE>` (17 bytes).
#[must_use]
pub fn encode_rev_key(main: u64, sub: u64) -> [u8; 17] {
    let mut out = [0u8; 17];
    let main_b = main.to_be_bytes();
    let sub_b = sub.to_be_bytes();
    if let Some(s) = out.get_mut(0..8) {
        s.copy_from_slice(&main_b);
    }
    if let Some(sep) = out.get_mut(8) {
        *sep = b'_';
    }
    if let Some(s) = out.get_mut(9..17) {
        s.copy_from_slice(&sub_b);
    }
    out
}

fn write_u16_le(buf: &mut [u8], at: usize, v: u16) -> Result<(), Error> {
    let end = at
        .checked_add(2)
        .ok_or_else(|| encode_err("u16 offset overflow"))?;
    let slot = buf
        .get_mut(at..end)
        .ok_or_else(|| encode_err("u16 write out of bounds"))?;
    slot.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn write_u32_le(buf: &mut [u8], at: usize, v: u32) -> Result<(), Error> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| encode_err("u32 offset overflow"))?;
    let slot = buf
        .get_mut(at..end)
        .ok_or_else(|| encode_err("u32 write out of bounds"))?;
    slot.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn write_u64_le(buf: &mut [u8], at: usize, v: u64) -> Result<(), Error> {
    let end = at
        .checked_add(8)
        .ok_or_else(|| encode_err("u64 offset overflow"))?;
    let slot = buf
        .get_mut(at..end)
        .ok_or_else(|| encode_err("u64 write out of bounds"))?;
    slot.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

struct LeafEntry {
    flags: u32,
    key: Vec<u8>,
    value: Vec<u8>,
}

fn build_leaf_page(entries: &[LeafEntry]) -> Result<Vec<u8>, Error> {
    let count = u16::try_from(entries.len())
        .map_err(|_e| encode_err("leaf page entry count exceeds u16::MAX"))?;
    let header_len = PAGE_HEADER
        .checked_add(entries.len().saturating_mul(ELEM))
        .ok_or_else(|| encode_err("leaf header size overflow"))?;
    let payload_len: usize = entries
        .iter()
        .try_fold(0usize, |acc, e| {
            acc.checked_add(e.key.len())
                .and_then(|n| n.checked_add(e.value.len()))
        })
        .ok_or_else(|| encode_err("leaf payload size overflow"))?;
    let total = header_len
        .checked_add(payload_len)
        .ok_or_else(|| encode_err("leaf page size overflow"))?;
    let mut page = Vec::with_capacity(total);
    page.resize(header_len, 0);
    write_u16_le(&mut page, 8, LEAF_PAGE)?;
    write_u16_le(&mut page, 10, count)?;
    for (i, e) in entries.iter().enumerate() {
        let at = PAGE_HEADER + i * ELEM;
        let pos = u32::try_from(page.len() - at)
            .map_err(|_e| encode_err("leaf element offset exceeds u32::MAX"))?;
        let ksize = u32::try_from(e.key.len())
            .map_err(|_e| encode_err("leaf key length exceeds u32::MAX"))?;
        let vsize = u32::try_from(e.value.len())
            .map_err(|_e| encode_err("leaf value length exceeds u32::MAX"))?;
        write_u32_le(&mut page, at, e.flags)?;
        write_u32_le(&mut page, at + 4, pos)?;
        write_u32_le(&mut page, at + 8, ksize)?;
        write_u32_le(&mut page, at + 12, vsize)?;
        page.extend_from_slice(&e.key);
        page.extend_from_slice(&e.value);
    }
    Ok(page)
}

fn build_branch_page(children: &[(Vec<u8>, u64)]) -> Result<Vec<u8>, Error> {
    let count = u16::try_from(children.len())
        .map_err(|_e| encode_err("branch page entry count exceeds u16::MAX"))?;
    let header_len = PAGE_HEADER
        .checked_add(children.len().saturating_mul(ELEM))
        .ok_or_else(|| encode_err("branch header size overflow"))?;
    let payload_len: usize = children
        .iter()
        .try_fold(0usize, |acc, (k, _)| acc.checked_add(k.len()))
        .ok_or_else(|| encode_err("branch payload size overflow"))?;
    let total = header_len
        .checked_add(payload_len)
        .ok_or_else(|| encode_err("branch page size overflow"))?;
    let mut page = Vec::with_capacity(total);
    page.resize(header_len, 0);
    write_u16_le(&mut page, 8, BRANCH_PAGE)?;
    write_u16_le(&mut page, 10, count)?;
    for (i, (k, pg)) in children.iter().enumerate() {
        let at = PAGE_HEADER + i * ELEM;
        let pos = u32::try_from(page.len() - at)
            .map_err(|_e| encode_err("branch element offset exceeds u32::MAX"))?;
        let ksize = u32::try_from(k.len())
            .map_err(|_e| encode_err("branch key length exceeds u32::MAX"))?;
        write_u32_le(&mut page, at, pos)?;
        write_u32_le(&mut page, at + 4, ksize)?;
        write_u64_le(&mut page, at + 8, *pg)?;
        page.extend_from_slice(k);
    }
    Ok(page)
}

struct BoltBuilder {
    pages: Vec<u8>,
    next_pgid: u64,
}

impl BoltBuilder {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            // Pages 0, 1 are meta pages; page 2 is the empty freelist page.
            next_pgid: 3,
        }
    }

    fn push_page(&mut self, mut page: Vec<u8>) -> Result<u64, Error> {
        let id = self.next_pgid;
        let n_pages = page.len().div_ceil(PAGE_SIZE).max(1);
        let overflow = u32::try_from(n_pages - 1)
            .map_err(|_e| encode_err("bbolt page overflow count exceeds u32::MAX"))?;
        write_u64_le(&mut page, 0, id)?;
        write_u32_le(&mut page, 12, overflow)?;
        let padded = n_pages
            .checked_mul(PAGE_SIZE)
            .ok_or_else(|| encode_err("bbolt page padding overflow"))?;
        page.resize(padded, 0);
        self.pages.extend_from_slice(&page);
        let delta =
            u64::try_from(n_pages).map_err(|_e| encode_err("bbolt page count exceeds u64::MAX"))?;
        self.next_pgid = self
            .next_pgid
            .checked_add(delta)
            .ok_or_else(|| encode_err("bbolt pgid overflow"))?;
        Ok(id)
    }

    /// Writes a sorted sequence of leaf entries as a balanced bbolt B+Tree and
    /// returns the bucket's root page ID.
    fn write_bucket_tree(&mut self, entries: &[LeafEntry]) -> Result<u64, Error> {
        if entries.is_empty() {
            return self.push_page(build_leaf_page(&[])?);
        }
        // Pack leaf pages up to PAGE_SIZE; entries larger than one page get
        // their own multi-page overflow leaf.
        let mut level: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut start = 0usize;
        while start < entries.len() {
            let mut end = start;
            let mut used = PAGE_HEADER;
            while end < entries.len() {
                let Some(e) = entries.get(end) else { break };
                let need = ELEM
                    .saturating_add(e.key.len())
                    .saturating_add(e.value.len());
                if end > start
                    && (used.saturating_add(need) > PAGE_SIZE || end - start >= MAX_PAGE_COUNT)
                {
                    break;
                }
                used = used.saturating_add(need);
                end += 1;
            }
            let slice = entries
                .get(start..end)
                .ok_or_else(|| encode_err("leaf slice out of bounds"))?;
            let first_key = slice
                .first()
                .ok_or_else(|| encode_err("empty leaf slice"))?
                .key
                .clone();
            let pg = self.push_page(build_leaf_page(slice)?)?;
            level.push((first_key, pg));
            start = end;
        }
        // Build branch levels bottom-up until one root page remains.
        while level.len() > 1 {
            let mut next_level: Vec<(Vec<u8>, u64)> = Vec::new();
            let mut idx = 0usize;
            while idx < level.len() {
                let mut end = idx;
                let mut used = PAGE_HEADER;
                while end < level.len() {
                    let Some((k, _)) = level.get(end) else { break };
                    let need = ELEM.saturating_add(k.len());
                    if end > idx
                        && (used.saturating_add(need) > PAGE_SIZE || end - idx >= MAX_PAGE_COUNT)
                    {
                        break;
                    }
                    used = used.saturating_add(need);
                    end += 1;
                }
                let slice = level
                    .get(idx..end)
                    .ok_or_else(|| encode_err("branch slice out of bounds"))?;
                let first_key = slice
                    .first()
                    .ok_or_else(|| encode_err("empty branch slice"))?
                    .0
                    .clone();
                let pg = self.push_page(build_branch_page(slice)?)?;
                next_level.push((first_key, pg));
                idx = end;
            }
            level = next_level;
        }
        level
            .first()
            .map(|(_, pg)| *pg)
            .ok_or_else(|| encode_err("empty B+Tree root"))
    }
}

fn build_meta_page(id: u64, root: u64, total_pages: u64, txid: u64) -> Result<Vec<u8>, Error> {
    let mut page = vec![0u8; PAGE_SIZE];
    write_u64_le(&mut page, 0, id)?;
    write_u16_le(&mut page, 8, META_PAGE)?;
    let m = page
        .get_mut(PAGE_HEADER..PAGE_HEADER + META_LEN)
        .ok_or_else(|| encode_err("meta page too small"))?;
    write_u32_le(m, 0, MAGIC)?;
    write_u32_le(m, 4, VERSION)?;
    let ps = u32::try_from(PAGE_SIZE).map_err(|_e| encode_err("page size exceeds u32::MAX"))?;
    write_u32_le(m, 8, ps)?;
    // flags (offset 12..16) = 0
    // root bucket header (offset 16..32): root pgid + sequence 0
    write_u64_le(m, 16, root)?;
    write_u64_le(m, 24, 0)?;
    // freelist page id = 2
    write_u64_le(m, 32, 2)?;
    // total page count (high-water pgid)
    write_u64_le(m, 40, total_pages)?;
    // txid
    write_u64_le(m, 48, txid)?;
    let sum_slice = m
        .get(..META_SUM_LEN)
        .ok_or_else(|| encode_err("meta checksum slice out of bounds"))?;
    let sum = bolt::fnv1a64(sum_slice);
    write_u64_le(m, META_SUM_LEN, sum)?;
    Ok(page)
}

fn build_freelist_page() -> Result<Vec<u8>, Error> {
    let mut page = vec![0u8; PAGE_SIZE];
    write_u64_le(&mut page, 0, 2)?;
    write_u16_le(&mut page, 8, FREELIST_PAGE)?;
    Ok(page)
}

fn bucket_header(root: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&root.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    for (o, &b) in out.iter_mut().zip(d.as_ref()) {
        *o = b;
    }
    out
}

fn prepare_key_entries(kvs: &[ExportKv], head_rev: u64) -> Result<(Vec<LeafEntry>, u64), Error> {
    let mut ordered: Vec<&ExportKv> = kvs.iter().collect();
    ordered.sort_by(|a, b| a.mod_rev.cmp(&b.mod_rev).then_with(|| a.key.cmp(&b.key)));

    let mut unique_keys: Vec<&[u8]> = ordered.iter().map(|kv| kv.key.as_slice()).collect();
    unique_keys.sort_unstable();
    for pair in unique_keys.windows(2) {
        // Nested, not a let-chain (MSRV 1.85).
        if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1)) {
            if a == b {
                return Err(encode_err(format!(
                    "duplicate storage key `{}` in export plan",
                    String::from_utf8_lossy(a)
                )));
            }
        }
    }

    let mut key_entries: Vec<LeafEntry> = Vec::with_capacity(ordered.len());
    let mut prev_mod: Option<u64> = None;
    let mut sub: u64 = 0;
    let mut max_key_rev: u64 = 0;

    for kv in ordered {
        if kv.key.is_empty() {
            return Err(encode_err("empty storage key"));
        }
        if kv.create_rev == 0 || kv.mod_rev == 0 || kv.create_rev > kv.mod_rev {
            return Err(encode_err(format!(
                "invalid revisions create={} mod={} for key `{}`",
                kv.create_rev,
                kv.mod_rev,
                String::from_utf8_lossy(&kv.key)
            )));
        }
        if kv.mod_rev > head_rev {
            return Err(encode_err(format!(
                "key `{}` mod_rev ({}) exceeds head_rev ({head_rev})",
                String::from_utf8_lossy(&kv.key),
                kv.mod_rev
            )));
        }
        if kv.version == 0 {
            return Err(encode_err(format!(
                "key `{}` has version 0",
                String::from_utf8_lossy(&kv.key)
            )));
        }
        if prev_mod == Some(kv.mod_rev) {
            sub = sub
                .checked_add(1)
                .ok_or_else(|| encode_err("sub-revision overflow"))?;
        } else {
            prev_mod = Some(kv.mod_rev);
            sub = 0;
        }
        max_key_rev = max_key_rev.max(kv.mod_rev);
        key_entries.push(LeafEntry {
            flags: 0,
            key: encode_rev_key(kv.mod_rev, sub).to_vec(),
            value: encode_mvcc_kv(kv),
        });
    }
    Ok((key_entries, max_key_rev))
}

/// Encodes `kvs` with `head_rev` and `compacted_rev` into a complete etcd v3
/// bbolt snapshot followed by its 32-byte SHA-256 trailer.
///
/// Entries are sorted by `(mod_rev, key)` so bbolt's `key` bucket is strictly
/// ascending even when multiple keys were committed at the same revision.
pub fn write_etcd_snapshot(
    kvs: &[ExportKv],
    leases: &[ExportLease],
    head_rev: u64,
    compacted_rev: u64,
) -> Result<(Vec<u8>, EtcdSnapshotStats), Error> {
    if head_rev > MAX_ETCD_REV || compacted_rev > MAX_ETCD_REV {
        return Err(encode_err("revision exceeds etcd int64 maximum"));
    }
    if compacted_rev > head_rev {
        return Err(encode_err(format!(
            "compacted_rev ({compacted_rev}) exceeds head_rev ({head_rev})"
        )));
    }
    let (key_entries, max_key_rev) = prepare_key_entries(kvs, head_rev)?;
    let lease_entries = prepare_lease_entries(kvs, leases)?;

    // Ensure etcd recovery (`kvstore.go:restore`) recovers `currentRev >= head_rev`
    // even when trailing deletes or skipped RustKube-internal keys advanced
    // `head_rev` past the newest surviving key.
    let effective_compact = if head_rev > max_key_rev {
        head_rev
    } else {
        compacted_rev
    };
    let (recovered_head, recovered_compact) =
        bolt::recovered_revisions(max_key_rev, effective_compact, effective_compact);

    let mut meta_entries: Vec<LeafEntry> = Vec::with_capacity(4);
    meta_entries.push(LeafEntry {
        flags: 0,
        key: b"consistentIndex".to_vec(),
        value: 1u64.to_be_bytes().to_vec(),
    });
    if effective_compact > 0 {
        let rev_bytes = encode_rev_key(effective_compact, 0).to_vec();
        meta_entries.push(LeafEntry {
            flags: 0,
            key: b"finishedCompactRev".to_vec(),
            value: rev_bytes.clone(),
        });
        meta_entries.push(LeafEntry {
            flags: 0,
            key: b"scheduledCompactRev".to_vec(),
            value: rev_bytes,
        });
    }
    meta_entries.push(LeafEntry {
        flags: 0,
        key: b"term".to_vec(),
        value: 1u64.to_be_bytes().to_vec(),
    });

    let mut b = BoltBuilder::new();
    let key_root = b.write_bucket_tree(&key_entries)?;
    let lease_root = if lease_entries.is_empty() {
        None
    } else {
        Some(b.write_bucket_tree(&lease_entries)?)
    };
    let meta_root = b.write_bucket_tree(&meta_entries)?;
    // Top-level buckets in strictly ascending key order: "key" < "lease" < "meta".
    let mut root_entries = vec![LeafEntry {
        flags: BUCKET_LEAF,
        key: b"key".to_vec(),
        value: bucket_header(key_root),
    }];
    if let Some(root) = lease_root {
        root_entries.push(LeafEntry {
            flags: BUCKET_LEAF,
            key: b"lease".to_vec(),
            value: bucket_header(root),
        });
    }
    root_entries.push(LeafEntry {
        flags: BUCKET_LEAF,
        key: b"meta".to_vec(),
        value: bucket_header(meta_root),
    });
    let root_pgid = b.write_bucket_tree(&root_entries)?;
    let total_pages = b.next_pgid;

    let meta0 = build_meta_page(0, root_pgid, total_pages, 1)?;
    let meta1 = build_meta_page(1, root_pgid, total_pages, 2)?;
    let freelist = build_freelist_page()?;

    let db_bytes = meta0.len() + meta1.len() + freelist.len() + b.pages.len();
    let mut file = Vec::with_capacity(db_bytes + SHA_TRAILER_LEN);
    file.extend_from_slice(&meta0);
    file.extend_from_slice(&meta1);
    file.extend_from_slice(&freelist);
    file.extend_from_slice(&b.pages);

    let db_sha256 = sha256_bytes(&file);
    file.extend_from_slice(&db_sha256);
    let file_sha256 = sha256_bytes(&file);

    let stats = EtcdSnapshotStats {
        db_bytes,
        total_bytes: file.len(),
        db_sha256,
        file_sha256,
        page_count: total_pages,
        key_count: kvs.len(),
        head_rev: recovered_head,
        compacted_rev: recovered_compact,
    };
    Ok((file, stats))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::collections::BTreeMap;

    use super::*;
    use crate::migrate::bolt;

    #[test]
    fn round_trips_shared_revs_large_overflow_values_and_multilevel_btree() {
        let mut kvs = Vec::new();
        // Multiple keys sharing the same mod_rev (batch_txn), plus 200+ keys to
        // force multi-level branch pages and a 12 KiB overflow value.
        for i in 0u64..220 {
            let rev = 1_000_000_000_001 + (i / 3);
            let value = if i == 42 {
                vec![b'X'; 12 * 1024 + 17]
            } else {
                format!("payload-{i:04}").into_bytes()
            };
            kvs.push(ExportKv {
                key: format!("/registry/configmaps/default/cm-{i:04}").into_bytes(),
                value,
                create_rev: rev,
                mod_rev: rev,
                version: (i % 5) + 1,
                lease: 0,
            });
        }
        let head = 1_000_000_000_500;
        let (bytes, stats) = write_etcd_snapshot(&kvs, &[], head, 1_000_000_000_010).unwrap();
        assert_eq!(stats.db_bytes % PAGE_SIZE, 0);
        assert_eq!(stats.total_bytes, stats.db_bytes + SHA_TRAILER_LEN);
        assert_eq!(stats.head_rev, head);
        assert_eq!(stats.key_count, 220);

        let src = bolt::read_etcd(&bytes).unwrap();
        assert_eq!(src.head_rev, head);
        assert_eq!(src.kvs.len(), 220);
        for kv in &kvs {
            let found = src.kvs.iter().find(|s| s.key == kv.key).unwrap();
            assert_eq!(found.value, kv.value);
            assert_eq!(found.create_rev, kv.create_rev);
            assert_eq!(found.mod_rev, kv.mod_rev);
            assert_eq!(found.version, kv.version);
            assert_eq!(found.lease, 0);
        }
    }

    #[test]
    fn empty_keyspace_encodes_and_verifies() {
        let (bytes, stats) = write_etcd_snapshot(&[], &[], 1_000_000_000_010, 0).unwrap();
        assert_eq!(stats.key_count, 0);
        assert_eq!(stats.head_rev, 1_000_000_000_010);
        let src = bolt::read_etcd(&bytes).unwrap();
        assert!(src.kvs.is_empty());
        assert_eq!(src.head_rev, 1_000_000_000_010);
    }

    #[test]
    fn rejects_duplicate_keys() {
        let kv = ExportKv {
            key: b"/registry/configmaps/default/dup".to_vec(),
            value: b"a".to_vec(),
            create_rev: 10,
            mod_rev: 10,
            version: 1,
            lease: 0,
        };
        let err = write_etcd_snapshot(&[kv.clone(), kv], &[], 10, 0).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    /// F-047: leased keys round-trip with their `lease` bucket; a key bound
    /// to a lease that is not written is refused.
    #[test]
    fn leases_round_trip_and_unknown_leases_are_refused() {
        let ev = ExportKv {
            key: b"/registry/events/default/ev1".to_vec(),
            value: b"ev".to_vec(),
            create_rev: 10,
            mod_rev: 10,
            version: 1,
            lease: 0x1234_5678_0001,
        };
        let cm = ExportKv {
            key: b"/registry/configmaps/default/cm".to_vec(),
            value: b"cm".to_vec(),
            create_rev: 11,
            mod_rev: 11,
            version: 1,
            lease: 0,
        };
        let lease = ExportLease {
            id: 0x1234_5678_0001,
            ttl_secs: 3600,
        };
        let (bytes, _) = write_etcd_snapshot(&[ev.clone(), cm], &[lease], 11, 0).unwrap();
        let src = bolt::read_etcd(&bytes).unwrap();
        let got = src.kvs.iter().find(|k| k.key == ev.key).unwrap();
        assert_eq!(got.lease, 0x1234_5678_0001);
        let leases = bolt::read_etcd_leases(&bytes).unwrap();
        assert_eq!(leases, BTreeMap::from([(0x1234_5678_0001, 3600)]));
        let (plain, _) = write_etcd_snapshot(&[], &[], 11, 0).unwrap();
        assert!(bolt::read_etcd_leases(&plain).unwrap().is_empty());

        let err = write_etcd_snapshot(std::slice::from_ref(&ev), &[], 11, 0).unwrap_err();
        assert!(err.to_string().contains("unknown lease"), "{err}");
        let zero = ExportLease {
            id: lease.id,
            ttl_secs: 0,
        };
        assert!(write_etcd_snapshot(&[ev], &[zero], 11, 0).is_err());
    }
}
