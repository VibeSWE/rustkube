//! Read-only etcd v3 snapshot reader: the bbolt page format (meta / branch / leaf
//! pages, nested and inline buckets) and etcd's MVCC `key` bucket
//! (`<main rev u64 BE>_<sub rev u64 BE>[t]` → `mvccpb.KeyValue`).
//!
//! Every offset is bounds-checked; a malformed file is [`ErrorKind::Corrupt`], never
//! a panic. The tree walk is depth-bounded and refuses to visit a page twice, so a
//! cyclic or self-referencing page graph terminates.
//!
//! The file must be either an exact, page-aligned bbolt database or one followed by a
//! complete, matching 32-byte SHA-256 trailer (`etcdctl snapshot save`); any other
//! number of trailing bytes (a truncated or extended trailer) is corrupt.
//!
//! The head and compaction revisions follow etcd's own recovery
//! (`server/storage/mvcc/kvstore.go` `restore`): the head is the highest of the
//! newest surviving key revision, `finishedCompactRev` and `scheduledCompactRev`
//! (compaction may have removed the newest revisions, e.g. a trailing tombstone), and
//! the compaction floor is the higher of the two compaction revisions (a scheduled
//! one is resumed at open) — never lowered to the newest surviving key revision.

use std::collections::{BTreeMap, BTreeSet};

use super::source::{Format, Source, SourceKv};
use super::{Error, ErrorKind};

/// bbolt meta magic.
pub const MAGIC: u32 = 0xED0C_DAED;
/// bbolt file format version.
pub const VERSION: u32 = 2;
const PAGE_HEADER: usize = 16;
const ELEM: usize = 16;
const META_LEN: usize = 64;
const META_SUM_LEN: usize = 56;
const BRANCH_PAGE: u16 = 0x01;
const LEAF_PAGE: u16 = 0x02;
const BUCKET_LEAF: u32 = 0x01;
const MAX_DEPTH: usize = 64;
/// `etcdctl snapshot save` appends the SHA-256 of the database.
const SHA_TRAILER: usize = 32;

/// `true` when `data` starts with a bbolt meta page.
#[must_use]
pub fn looks_like(data: &[u8]) -> bool {
    u32_le(data, PAGE_HEADER) == Some(MAGIC)
}

#[cold]
#[inline(never)]
fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, format!("etcd snapshot: {}", msg.into()))
}

fn u16_le(d: &[u8], at: usize) -> Option<u16> {
    let b = d.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([
        b.first().copied()?,
        b.get(1).copied()?,
    ]))
}

fn u32_le(d: &[u8], at: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn u64_le(d: &[u8], at: usize) -> Option<u64> {
    let b: [u8; 8] = d.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn u64_be(d: &[u8], at: usize) -> Option<u64> {
    let b: [u8; 8] = d.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(b))
}

/// FNV-1a 64 (bbolt's meta checksum).
#[must_use]
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[derive(Clone, Copy, Debug)]
struct Meta {
    page_size: usize,
    root: u64,
    txid: u64,
}

fn read_meta(data: &[u8], page_off: usize) -> Option<Meta> {
    let at = page_off.checked_add(PAGE_HEADER)?;
    let m = data.get(at..at.checked_add(META_LEN)?)?;
    if u32_le(m, 0)? != MAGIC || u32_le(m, 4)? != VERSION {
        return None;
    }
    if fnv1a64(m.get(..META_SUM_LEN)?) != u64_le(m, META_SUM_LEN)? {
        return None;
    }
    let page_size = usize::try_from(u32_le(m, 8)?).ok()?;
    if !(512..=(1 << 20)).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    Some(Meta {
        page_size,
        root: u64_le(m, 16)?,
        txid: u64_le(m, 48)?,
    })
}

/// Picks the valid meta page with the highest transaction id.
fn pick_meta(data: &[u8]) -> Result<Meta, Error> {
    let m0 = read_meta(data, 0);
    let sizes: Vec<usize> = match m0 {
        Some(m) => vec![m.page_size],
        None => vec![4096, 8192, 16384, 65536],
    };
    let m1 = sizes.iter().find_map(|&ps| read_meta(data, ps));
    match (m0, m1) {
        (Some(a), Some(b)) => Ok(if b.txid > a.txid { b } else { a }),
        (Some(a), None) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err(corrupt("no valid bbolt meta page (bad magic or checksum)")),
    }
}

/// A leaf element visited by [`Db::walk`].
struct Elem<'a> {
    flags: u32,
    key: &'a [u8],
    value: &'a [u8],
}

struct Db<'a> {
    data: &'a [u8],
    page_size: usize,
    visited: BTreeSet<u64>,
}

impl<'a> Db<'a> {
    fn page(&self, id: u64) -> Result<&'a [u8], Error> {
        let start = usize::try_from(id)
            .ok()
            .and_then(|i| i.checked_mul(self.page_size))
            .ok_or_else(|| corrupt(format!("page {id} out of range")))?;
        let overflow = u32_le(self.data, start.saturating_add(12))
            .ok_or_else(|| corrupt(format!("page {id} beyond end of file")))?;
        let len = usize::try_from(overflow)
            .ok()
            .and_then(|o| o.checked_add(1))
            .and_then(|n| n.checked_mul(self.page_size))
            .ok_or_else(|| corrupt(format!("page {id} overflow too large")))?;
        start
            .checked_add(len)
            .and_then(|end| self.data.get(start..end))
            .ok_or_else(|| {
                corrupt(format!(
                    "page {id} (+{overflow} overflow) beyond end of file"
                ))
            })
    }

    /// Visits every leaf element of the tree rooted at page `root` (or of the inline
    /// page `inline` when `root == 0`), in key order.
    fn walk(
        &mut self,
        root: u64,
        inline: Option<&'a [u8]>,
        depth: usize,
        f: &mut dyn FnMut(Elem<'a>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(corrupt("bbolt tree deeper than 64 levels"));
        }
        let page = match inline {
            Some(p) => p,
            None => {
                if root < 2 || !self.visited.insert(root) {
                    return Err(corrupt(format!("page {root} referenced twice or reserved")));
                }
                self.page(root)?
            }
        };
        let flags = u16_le(page, 8).ok_or_else(|| corrupt("truncated page header"))?;
        let count = usize::from(u16_le(page, 10).ok_or_else(|| corrupt("truncated page header"))?);
        for i in 0..count {
            let at = PAGE_HEADER + i * ELEM;
            if flags & BRANCH_PAGE != 0 && inline.is_none() {
                let child =
                    u64_le(page, at + 8).ok_or_else(|| corrupt("truncated branch element"))?;
                self.walk(child, None, depth + 1, f)?;
            } else if flags & LEAF_PAGE != 0 {
                f(leaf_elem(page, at)?)?;
            } else {
                return Err(corrupt(format!(
                    "unexpected page flags {flags:#x} in a bucket tree"
                )));
            }
        }
        Ok(())
    }

    /// [`Self::walk`] from a fresh visited set (one whole tree).
    fn walk_root(
        &mut self,
        root: u64,
        inline: Option<&'a [u8]>,
        f: &mut dyn FnMut(Elem<'a>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.visited.clear();
        self.walk(root, inline, 0, f)
    }

    /// The `(root, inline page)` of bucket `name` inside the tree at `root`.
    #[allow(clippy::type_complexity)]
    fn bucket(
        &mut self,
        root: u64,
        inline: Option<&'a [u8]>,
        name: &[u8],
    ) -> Result<Option<(u64, Option<&'a [u8]>)>, Error> {
        let mut found = None;
        self.walk_root(root, inline, &mut |e| {
            if e.flags & BUCKET_LEAF != 0 && e.key == name {
                found = Some(e.value);
            }
            Ok(())
        })?;
        let Some(v) = found else {
            return Ok(None);
        };
        let broot = u64_le(v, 0).ok_or_else(|| corrupt("truncated bucket header"))?;
        if broot == 0 {
            let page = v
                .get(PAGE_HEADER..)
                .ok_or_else(|| corrupt("truncated inline bucket"))?;
            return Ok(Some((0, Some(page))));
        }
        Ok(Some((broot, None)))
    }
}

fn leaf_elem(page: &[u8], at: usize) -> Result<Elem<'_>, Error> {
    let bad = || corrupt("truncated leaf element");
    let flags = u32_le(page, at).ok_or_else(bad)?;
    let pos = usize::try_from(u32_le(page, at + 4).ok_or_else(bad)?).map_err(|_e| bad())?;
    let ksize = usize::try_from(u32_le(page, at + 8).ok_or_else(bad)?).map_err(|_e| bad())?;
    let vsize = usize::try_from(u32_le(page, at + 12).ok_or_else(bad)?).map_err(|_e| bad())?;
    let kstart = at.checked_add(pos).ok_or_else(bad)?;
    let vstart = kstart.checked_add(ksize).ok_or_else(bad)?;
    let vend = vstart.checked_add(vsize).ok_or_else(bad)?;
    Ok(Elem {
        flags,
        key: page.get(kstart..vstart).ok_or_else(bad)?,
        value: page.get(vstart..vend).ok_or_else(bad)?,
    })
}

/// Reads one protobuf varint.
pub(crate) fn varint(d: &[u8], i: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    for shift in (0..64).step_by(7) {
        let b = *d.get(*i)?;
        *i += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Decodes an etcd `mvccpb.KeyValue`.
fn decode_kv(d: &[u8]) -> Option<SourceKv> {
    let mut kv = SourceKv {
        key: Vec::new(),
        value: Vec::new(),
        create_rev: 0,
        mod_rev: 0,
        version: 0,
        lease: 0,
    };
    let mut i = 0;
    while i < d.len() {
        let tag = varint(d, &mut i)?;
        match (tag >> 3, tag & 7) {
            (1 | 5, 2) => {
                let n = usize::try_from(varint(d, &mut i)?).ok()?;
                let end = i.checked_add(n)?;
                let b = d.get(i..end)?.to_vec();
                i = end;
                if tag >> 3 == 1 {
                    kv.key = b;
                } else {
                    kv.value = b;
                }
            }
            (2, 0) => kv.create_rev = varint(d, &mut i)?,
            (3, 0) => kv.mod_rev = varint(d, &mut i)?,
            (4, 0) => kv.version = varint(d, &mut i)?,
            (6, 0) => kv.lease = i64::from_ne_bytes(varint(d, &mut i)?.to_ne_bytes()),
            (_, 0) => {
                varint(d, &mut i)?;
            }
            (_, 2) => {
                let n = usize::try_from(varint(d, &mut i)?).ok()?;
                i = i.checked_add(n)?;
            }
            (_, 1) => i = i.checked_add(8)?,
            (_, 5) => i = i.checked_add(4)?,
            _ => return None,
        }
    }
    (i == d.len()).then_some(kv)
}

/// Verifies an `etcdctl snapshot save` SHA-256 trailer: `Ok(None)` for an exact,
/// page-aligned raw database, the verification note for a complete matching trailer,
/// and corrupt for anything else (a truncated, extended or mismatching trailer).
fn check_trailer(data: &[u8], page_size: usize) -> Result<Option<String>, Error> {
    match data.len().checked_rem(page_size) {
        Some(0) => return Ok(None),
        Some(SHA_TRAILER) => {}
        Some(r) => {
            return Err(corrupt(format!(
                "{r} bytes after the last {page_size}-byte page: neither a page-aligned database nor one with a complete 32-byte SHA-256 trailer (truncated or extended snapshot)"
            )));
        }
        None => return Err(corrupt("zero page size")),
    }
    let split = data.len() - SHA_TRAILER;
    let (db, want) = data.split_at(split);
    let got = ring::digest::digest(&ring::digest::SHA256, db);
    if got.as_ref() != want {
        return Err(corrupt(
            "SHA-256 trailer does not match the database (truncated or modified snapshot)",
        ));
    }
    Ok(Some(format!(
        "etcd snapshot SHA-256 trailer verified ({})",
        rk_raft_store_snapshot::hex(want)
    )))
}

/// Reads the live keyspace of an etcd v3 snapshot.
pub fn read_etcd(data: &[u8]) -> Result<Source, Error> {
    let meta = pick_meta(data)?;
    let mut notes = Vec::new();
    notes.extend(check_trailer(data, meta.page_size)?);
    let mut db = Db {
        data,
        page_size: meta.page_size,
        visited: BTreeSet::new(),
    };
    let (kroot, kinline) = db
        .bucket(meta.root, None, b"key")?
        .ok_or_else(|| corrupt("no `key` bucket (not an etcd v3 data file)"))?;
    let mut live: BTreeMap<Vec<u8>, SourceKv> = BTreeMap::new();
    let mut head: u64 = 0;
    db.walk_root(kroot, kinline, &mut |e| apply_rev(&e, &mut live, &mut head))?;
    let (mut finished, mut scheduled) = (0, 0);
    if let Some((mroot, minline)) = db.bucket(meta.root, None, b"meta")? {
        db.walk_root(mroot, minline, &mut |e| {
            let slot = match e.key {
                b"finishedCompactRev" => &mut finished,
                b"scheduledCompactRev" => &mut scheduled,
                _ => return Ok(()),
            };
            *slot = u64_be(e.value, 0).ok_or_else(|| {
                corrupt(format!(
                    "malformed `{}` in the `meta` bucket",
                    String::from_utf8_lossy(e.key)
                ))
            })?;
            Ok(())
        })?;
    }
    let (head_rev, compacted_rev) = recovered_revisions(head, finished, scheduled);
    Ok(Source {
        format: Format::Etcd,
        kvs: live.into_values().collect(),
        head_rev,
        compacted_rev,
        rejects: Vec::new(),
        notes,
    })
}

/// The `lease` bucket of an etcd v3 snapshot as `ID -> TTL` (`leasepb.Lease`,
/// keyed by the 8-byte big-endian ID; etcd `server/lease/lessor.go`). An
/// absent bucket is empty; a malformed entry, a key that is not its lease's
/// ID, or a non-positive ID or TTL is corrupt.
pub fn read_etcd_leases(data: &[u8]) -> Result<BTreeMap<i64, i64>, Error> {
    let meta = pick_meta(data)?;
    let mut db = Db {
        data,
        page_size: meta.page_size,
        visited: BTreeSet::new(),
    };
    let mut out = BTreeMap::new();
    let Some((root, inline)) = db.bucket(meta.root, None, b"lease")? else {
        return Ok(out);
    };
    db.walk_root(root, inline, &mut |e| {
        let (id, ttl) = decode_lease(e.value)
            .ok_or_else(|| corrupt("undecodable Lease in the `lease` bucket"))?;
        if e.key != id.to_be_bytes() || id <= 0 || ttl <= 0 {
            return Err(corrupt(format!("invalid lease {id} (TTL {ttl})")));
        }
        out.insert(id, ttl);
        Ok(())
    })?;
    Ok(out)
}

/// Decodes `leasepb.Lease` `(ID, TTL)`.
fn decode_lease(d: &[u8]) -> Option<(i64, i64)> {
    let (mut id, mut ttl) = (0i64, 0i64);
    let mut i = 0;
    while i < d.len() {
        let tag = varint(d, &mut i)?;
        match (tag >> 3, tag & 7) {
            (1, 0) => id = i64::from_ne_bytes(varint(d, &mut i)?.to_ne_bytes()),
            (2, 0) => ttl = i64::from_ne_bytes(varint(d, &mut i)?.to_ne_bytes()),
            (_, 0) => {
                varint(d, &mut i)?;
            }
            (_, 2) => {
                let n = usize::try_from(varint(d, &mut i)?).ok()?;
                i = i.checked_add(n)?;
            }
            _ => return None,
        }
    }
    (i == d.len()).then_some((id, ttl))
}

/// `(head, compaction floor)` exactly as etcd recovers them (`kvstore.go`
/// `restore`): `currentRev` is raised to `finishedCompactRev` and then to
/// `scheduledCompactRev` (whose compaction is resumed), so the head never moves
/// below either, and the floor is never clamped below `finishedCompactRev`.
#[must_use]
pub fn recovered_revisions(highest_key_rev: u64, finished: u64, scheduled: u64) -> (u64, u64) {
    let compacted = finished.max(scheduled);
    (highest_key_rev.max(compacted), compacted)
}

/// Applies one `key`-bucket revision entry (ascending revision order).
fn apply_rev(
    e: &Elem<'_>,
    live: &mut BTreeMap<Vec<u8>, SourceKv>,
    head: &mut u64,
) -> Result<(), Error> {
    let tombstone = match e.key.len() {
        17 => false,
        18 if e.key.get(17) == Some(&b't') => true,
        _ => return Err(corrupt("malformed revision key in the `key` bucket")),
    };
    if e.key.get(8) != Some(&b'_') {
        return Err(corrupt("malformed revision key in the `key` bucket"));
    }
    let main = u64_be(e.key, 0).ok_or_else(|| corrupt("malformed revision key"))?;
    *head = (*head).max(main);
    let kv = decode_kv(e.value)
        .ok_or_else(|| corrupt(format!("undecodable KeyValue at revision {main}")))?;
    if tombstone {
        live.remove(&kv.key);
    } else {
        if kv.mod_rev != main {
            return Err(corrupt(format!(
                "KeyValue mod_revision {} stored under revision {main}",
                kv.mod_rev
            )));
        }
        live.insert(kv.key.clone(), kv);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn compaction_never_moves_the_head_backwards() {
        // Plain: the newest key revision leads.
        assert_eq!(recovered_revisions(16, 4, 4), (16, 4));
        // Compaction removed the newest (tombstone) revisions.
        assert_eq!(recovered_revisions(16, 20, 20), (20, 20));
        // A scheduled compaction above the finished one (resumed at open).
        assert_eq!(recovered_revisions(16, 20, 22), (22, 22));
        assert_eq!(recovered_revisions(30, 20, 22), (30, 22));
        assert_eq!(recovered_revisions(0, 0, 0), (0, 0));
    }

    #[test]
    fn only_exact_pages_or_a_complete_trailer_are_accepted() {
        let ps = 512;
        let db = vec![7u8; ps * 2];
        assert!(check_trailer(&db, ps).unwrap().is_none());
        let mut with = db.clone();
        with.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, &db).as_ref());
        assert!(
            check_trailer(&with, ps)
                .unwrap()
                .unwrap()
                .contains("verified")
        );
        // Truncated by one byte: 31 trailing bytes.
        let cut = &with[..with.len() - 1];
        let e = check_trailer(cut, ps).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt);
        assert!(e.to_string().contains("31 bytes"), "{e}");
        // Extended by one byte: 33 trailing bytes.
        let mut ext = with.clone();
        ext.push(0);
        assert_eq!(
            check_trailer(&ext, ps).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        // Every partial trailer length.
        for r in (1..SHA_TRAILER).chain([SHA_TRAILER + 1, ps - 1]) {
            let mut v = db.clone();
            v.resize(ps * 2 + r, 0);
            assert_eq!(
                check_trailer(&v, ps).unwrap_err().kind(),
                ErrorKind::Corrupt,
                "r={r}"
            );
        }
        // A complete trailer that does not match.
        let mut bad = with;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(
            check_trailer(&bad, ps)
                .unwrap_err()
                .to_string()
                .contains("does not match")
        );
    }
}
