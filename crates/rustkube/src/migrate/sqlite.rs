//! Read-only SQLite reader for K3s' kine `state.db`: the database header, table
//! b-trees (interior / leaf pages, overflow chains), the record format, and the
//! write-ahead log (`state.db-wal`) overlay of committed frames — so a copy of a
//! live K3s data dir (WAL not yet checkpointed) imports exactly what K3s committed.
//!
//! kine's `kine` table is an append-only event log: one row per write
//! (`id` = revision, `created` / `deleted` flags, `create_revision`,
//! `prev_revision`, `lease`, `value`); the live keyspace is the newest row of every
//! `name` unless that row is a delete. kine does not store per-key versions: the
//! reader counts the surviving rows since the key's creation (`1` when compaction
//! removed the history).

use std::collections::{BTreeMap, BTreeSet};

use super::source::{Format, Source, SourceKv};
use super::{Error, ErrorKind};

const HEADER: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;
const WAL_HEADER: usize = 32;
const WAL_FRAME_HEADER: usize = 24;
const MAX_DEPTH: usize = 40;
/// kine's compaction bookkeeping row.
pub const COMPACT_REV_KEY: &str = "compact_rev_key";

/// `true` when `data` starts with the SQLite 3 header.
#[must_use]
pub fn looks_like(data: &[u8]) -> bool {
    data.starts_with(HEADER)
}

#[cold]
#[inline(never)]
fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!("SQLite database: {}", msg.into()),
    )
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *d.get(at)?,
        *d.get(at.checked_add(1)?)?,
    ]))
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

/// SQLite varint (1–9 bytes, big-endian 7-bit groups, 9th byte full).
fn varint(d: &[u8], i: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    for n in 0..9 {
        let b = *d.get(*i)?;
        *i += 1;
        if n == 8 {
            return Some((v << 8) | u64::from(b));
        }
        v = (v << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// One record column.
#[derive(Clone, Debug, PartialEq)]
enum Col<'a> {
    Null,
    Int(i64),
    Real,
    Text(&'a [u8]),
    Blob(&'a [u8]),
}

impl Col<'_> {
    fn int(&self) -> i64 {
        match self {
            Col::Int(v) => *v,
            _ => 0,
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Col::Text(b) | Col::Blob(b) => b,
            _ => &[],
        }
    }
}

fn int_be(b: &[u8]) -> i64 {
    let mut v: i64 = if b.first().is_some_and(|x| x & 0x80 != 0) {
        -1
    } else {
        0
    };
    for &x in b {
        v = (v << 8) | i64::from(x);
    }
    v
}

/// Decodes one record (header of serial types, then the values).
fn record(p: &[u8]) -> Option<Vec<Col<'_>>> {
    let mut i = 0;
    let hlen = usize::try_from(varint(p, &mut i)?).ok()?;
    let mut types = Vec::new();
    while i < hlen {
        types.push(varint(p, &mut i)?);
    }
    let mut at = hlen;
    let mut out = Vec::with_capacity(types.len());
    for t in types {
        let (len, col_kind) = match t {
            0 => (0, 0u8),
            1..=4 => (usize::try_from(t).ok()?, 1),
            5 => (6, 1),
            6 => (8, 1),
            7 => (8, 2),
            8 | 9 => (0, 3),
            n if n >= 12 => (
                usize::try_from((n - 12) / 2).ok()?,
                if n % 2 == 0 { 4 } else { 5 },
            ),
            _ => return None,
        };
        let end = at.checked_add(len)?;
        let b = p.get(at..end)?;
        at = end;
        out.push(match (col_kind, t) {
            (0, _) => Col::Null,
            (1, _) => Col::Int(int_be(b)),
            (2, _) => Col::Real,
            (3, 8) => Col::Int(0),
            (3, _) => Col::Int(1),
            (4, _) => Col::Blob(b),
            _ => Col::Text(b),
        });
    }
    Some(out)
}

struct Db<'a> {
    base: &'a [u8],
    overlay: BTreeMap<u32, &'a [u8]>,
    page_size: usize,
    usable: usize,
    pages: u32,
}

impl<'a> Db<'a> {
    fn page(&self, n: u32) -> Result<&'a [u8], Error> {
        if n == 0 || n > self.pages {
            return Err(corrupt(format!(
                "page {n} out of range (1..={})",
                self.pages
            )));
        }
        if let Some(p) = self.overlay.get(&n) {
            return Ok(p);
        }
        let start = usize::try_from(n - 1)
            .ok()
            .and_then(|i| i.checked_mul(self.page_size))
            .ok_or_else(|| corrupt("page offset overflow"))?;
        start
            .checked_add(self.page_size)
            .and_then(|end| self.base.get(start..end))
            .ok_or_else(|| corrupt(format!("page {n} beyond end of file")))
    }

    /// Payload of a table-leaf cell starting at `at` (following overflow pages).
    fn payload(&self, page: &'a [u8], at: usize) -> Result<(i64, Vec<u8>), Error> {
        let bad = || corrupt("truncated table cell");
        let mut i = at;
        let total = usize::try_from(varint(page, &mut i).ok_or_else(bad)?).map_err(|_e| bad())?;
        let rowid = i64::from_ne_bytes(varint(page, &mut i).ok_or_else(bad)?.to_ne_bytes());
        let u = self.usable;
        let x = u - 35;
        let local = if total <= x {
            total
        } else {
            let m = ((u - 12) * 32 / 255) - 23;
            let k = m + ((total - m) % (u - 4));
            if k <= x { k } else { m }
        };
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(page.get(i..i + local).ok_or_else(bad)?);
        if local < total {
            let mut next = be32(page, i + local).ok_or_else(bad)?;
            let mut hops = 0u32;
            while out.len() < total {
                hops += 1;
                if next == 0 || hops > self.pages {
                    return Err(corrupt("broken overflow chain"));
                }
                let op = self.page(next)?;
                next = be32(op, 0).ok_or_else(bad)?;
                let want = (total - out.len()).min(u - 4);
                out.extend_from_slice(op.get(4..4 + want).ok_or_else(bad)?);
            }
        }
        Ok((rowid, out))
    }

    /// Visits every row of the table b-tree rooted at `root`, in rowid order.
    #[allow(clippy::type_complexity)]
    fn walk(
        &self,
        root: u32,
        depth: usize,
        seen: &mut BTreeSet<u32>,
        f: &mut dyn FnMut(i64, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if depth > MAX_DEPTH || !seen.insert(root) {
            return Err(corrupt("cyclic or too deep table b-tree"));
        }
        let page = self.page(root)?;
        let h = if root == 1 { 100 } else { 0 };
        let bad = || corrupt(format!("truncated b-tree page {root}"));
        let kind = *page.get(h).ok_or_else(bad)?;
        let cells = usize::from(be16(page, h + 3).ok_or_else(bad)?);
        match kind {
            0x0d => {
                for c in 0..cells {
                    let at = usize::from(be16(page, h + 8 + 2 * c).ok_or_else(bad)?);
                    let (rowid, p) = self.payload(page, at)?;
                    f(rowid, &p)?;
                }
            }
            0x05 => {
                for c in 0..cells {
                    let at = usize::from(be16(page, h + 12 + 2 * c).ok_or_else(bad)?);
                    self.walk(be32(page, at).ok_or_else(bad)?, depth + 1, seen, f)?;
                }
                self.walk(be32(page, h + 8).ok_or_else(bad)?, depth + 1, seen, f)?;
            }
            k => {
                return Err(corrupt(format!(
                    "page {root}: not a table b-tree page ({k:#x})"
                )));
            }
        }
        Ok(())
    }
}

/// SQLite WAL checksum over `data` (8-byte chunks) continuing from `s`.
fn wal_cksum(data: &[u8], big_endian: bool, mut s: (u32, u32)) -> (u32, u32) {
    for c in data.chunks_exact(8) {
        let (x0, x1) = cksum_words(c, big_endian);
        s.0 = s.0.wrapping_add(x0).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(x1).wrapping_add(s.0);
    }
    s
}

/// The two 32-bit words of one 8-byte checksum step, in the WAL's checksum byte order.
fn cksum_words(c: &[u8], big_endian: bool) -> (u32, u32) {
    let w = |o: usize| {
        let b = [
            c.get(o).copied().unwrap_or(0),
            c.get(o + 1).copied().unwrap_or(0),
            c.get(o + 2).copied().unwrap_or(0),
            c.get(o + 3).copied().unwrap_or(0),
        ];
        if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    (w(0), w(4))
}

/// The committed state a WAL sidecar adds to its database.
struct WalOverlay<'a> {
    /// Newest committed image of every page.
    pages: BTreeMap<u32, &'a [u8]>,
    /// Database size in pages after the last commit (`None`: no commit).
    size: Option<u32>,
    /// Integrity facts worth reporting.
    notes: Vec<String>,
}

/// SQLite WAL format version (`sqlite3WalOpen`'s `WAL_MAX_VERSION`).
const WAL_VERSION: u32 = 3_007_000;

fn wal_corrupt(msg: impl Into<String>) -> Error {
    corrupt(format!(
        "`-wal` sidecar: {}; refusing to import an older state than the source committed \
         (copy a consistent offline backup: stop K3s first, or use `sqlite3 state.db \
         \".backup copy.db\"`)",
        msg.into()
    ))
}

/// One complete WAL frame.
struct Frame<'a> {
    pgno: u32,
    commit: u32,
    salts: (u32, u32),
    stored: (u32, u32),
    header: &'a [u8],
    data: &'a [u8],
}

impl Frame<'_> {
    /// The running checksum after this frame, continuing from `prev`.
    fn chain(&self, big: bool, prev: (u32, u32)) -> (u32, u32) {
        wal_cksum(
            self.data,
            big,
            wal_cksum(self.header.get(..8).unwrap_or_default(), big, prev),
        )
    }

    /// The `(page number, commit size)` header words (checksum byte order) that would
    /// make this frame's page and stored checksum verify after `prev`: the checksum
    /// recurrence is run backwards over the page from the stored value (each step is
    /// invertible), which leaves the state right after the two header words.
    fn implied_header(&self, big: bool, prev: (u32, u32)) -> (u32, u32) {
        let mut s = self.stored;
        for c in self.data.chunks_exact(8).rev() {
            let (x0, x1) = cksum_words(c, big);
            let s1 = s.1.wrapping_sub(x1).wrapping_sub(s.0);
            s = (s.0.wrapping_sub(x0).wrapping_sub(s1), s1);
        }
        let pgno = s.0.wrapping_sub(prev.0).wrapping_sub(prev.1);
        (pgno, s.1.wrapping_sub(prev.1).wrapping_sub(s.0))
    }

    /// Whether this frame belongs to the generation `salts` and verifies after `prev`.
    fn valid(&self, big: bool, salts: (u32, u32), prev: (u32, u32)) -> bool {
        self.salts == salts && self.pgno != 0 && self.chain(big, prev) == self.stored
    }
}

/// The complete frame at byte offset `at`, if the WAL holds one there.
fn wal_frame(wal: &[u8], at: usize, page_size: usize) -> Option<Frame<'_>> {
    let frame = wal.get(at..at.checked_add(WAL_FRAME_HEADER + page_size)?)?;
    let (header, data) = frame.split_at(WAL_FRAME_HEADER);
    Some(Frame {
        pgno: be32(header, 0)?,
        commit: be32(header, 4)?,
        salts: (be32(header, 8)?, be32(header, 12)?),
        stored: (be32(header, 16)?, be32(header, 20)?),
        header,
        data,
    })
}

/// A verified WAL header: `(big-endian checksums, salts, header checksum)`.
type WalHeader = (bool, (u32, u32), (u32, u32));

/// Verifies the WAL header against the database's page size.
fn wal_header(wal: &[u8], page_size: usize) -> Result<WalHeader, Error> {
    let (Some(head), Some(magic), Some(version), Some(ps)) =
        (wal.get(..24), be32(wal, 0), be32(wal, 4), be32(wal, 8))
    else {
        return Err(wal_corrupt(format!(
            "{} byte(s), shorter than its 32-byte header",
            wal.len()
        )));
    };
    let big = match magic {
        WAL_MAGIC_BE => true,
        WAL_MAGIC_LE => false,
        m => return Err(wal_corrupt(format!("bad header magic {m:#010x}"))),
    };
    if version != WAL_VERSION {
        return Err(wal_corrupt(format!(
            "unsupported WAL format version {version}"
        )));
    }
    let wal_ps = if ps == 1 {
        65536
    } else {
        usize::try_from(ps).unwrap_or(0)
    };
    if wal_ps != page_size {
        return Err(wal_corrupt(format!(
            "page size {wal_ps} differs from the database's {page_size}"
        )));
    }
    let (Some(salt1), Some(salt2), Some(c1), Some(c2)) =
        (be32(wal, 16), be32(wal, 20), be32(wal, 24), be32(wal, 28))
    else {
        return Err(wal_corrupt("truncated header"));
    };
    if wal_cksum(head, big, (0, 0)) != (c1, c2) {
        return Err(wal_corrupt("header checksum mismatch"));
    }
    Ok((big, (salt1, salt2), (c1, c2)))
}

/// After the checksum chain broke at byte offset `bad` (frame number `frame_no`, `sum`
/// the running checksum before it), RC16FA-03-A.
///
/// SQLite's own recovery (`walIndexRecover`, src/wal.c:1496-1497 in 3.46.1) stops at
/// the first frame that fails `walDecodeFrame` (salts, page number, checksum:
/// wal.c:1007-1030) and keeps the last commit before it (wal.c:1502-1504), so K3s
/// restarted on these files would serve exactly that older state. Import refuses
/// wherever the WAL itself shows that a committed transaction would vanish:
///
/// * any complete frame after the break that carries the current salts or continues
///   the recomputed chain (interior damage, e.g. a damaged penultimate checksum);
/// * a complete current-generation commit frame that fails its checksum;
/// * a current-generation frame with commit size 0 whose page and stored checksum,
///   run backwards ([`Frame::implied_header`]), imply its own page number with a
///   nonzero commit size: only the commit word was damaged;
/// * other salts that do not prove an earlier generation: a restart increments salt-1
///   and draws a new salt-2 (wal.c:2143-2146), so both must differ, salt-1 must be
///   lower, the header must have restarted (checkpoint sequence > 0; a fresh header
///   draws random salts, wal.c:4049), and the frame must not continue this chain.
///
/// What remains accepted is what SQLite discards and nothing in the WAL contradicts:
/// a partial trailing frame, an unfinished non-commit frame, and leftovers of an
/// earlier generation.
fn check_tail(
    wal: &[u8],
    page_size: usize,
    big: bool,
    salts: (u32, u32),
    bad: usize,
    frame_no: usize,
    sum: (u32, u32),
) -> Result<(), Error> {
    let frame_len = WAL_FRAME_HEADER + page_size;
    let Some(b) = wal_frame(wal, bad, page_size) else {
        return Ok(());
    };
    let recomputed = b.chain(big, sum);
    // Later evidence first: a frame of the current generation after the break proves
    // interior damage, whatever the breaking frame is.
    let mut chain = recomputed;
    let mut j = bad + frame_len;
    while let Some(f) = wal_frame(wal, j, page_size) {
        let later = frame_no + (j - bad) / frame_len;
        let next = f.chain(big, chain);
        if f.salts == salts || next == f.stored {
            return Err(wal_corrupt(format!(
                "frame {frame_no} fails its checksum, but frame {later} after it still \
                 belongs to the current WAL generation (interior corruption)"
            )));
        }
        chain = next;
        j += frame_len;
    }
    if b.salts == salts {
        if b.commit != 0 {
            return Err(wal_corrupt(format!(
                "frame {frame_no} is a complete commit frame of the current WAL generation that \
                 fails its checksum (damage after commit cannot be told from a torn write)"
            )));
        }
        // RC16FA-03-A: a zero commit size is only the frame's own, unchecked word. If the
        // page and stored checksum imply exactly this page number with a nonzero commit
        // size, only the commit word was damaged: a committed transaction would vanish.
        let (pgno, commit) = b.implied_header(big, sum);
        let own_pgno = cksum_words(b.header, big).0;
        if pgno == own_pgno && commit != 0 {
            return Err(wal_corrupt(format!(
                "frame {frame_no} fails its checksum only through its commit-size word: its \
                 page and checksum are those of a commit frame (damage after commit)"
            )));
        }
        return Ok(());
    }
    // An earlier generation: a WAL restart increments salt-1 and draws a new salt-2
    // (SQLite `walRestartHdr`), so a leftover frame has both salts different, salt-1
    // lower (by the number of restarts since), and only a header that has restarted
    // (checkpoint sequence above 0) can have leftovers of another generation.
    let restarts = salts.0.wrapping_sub(b.salts.0);
    let checkpoint_seq = be32(wal, 12).unwrap_or(0);
    if b.salts.1 == salts.1
        || restarts == 0
        || restarts >= 1 << 31
        || checkpoint_seq == 0
        || recomputed == b.stored
    {
        return Err(wal_corrupt(format!(
            "frame {frame_no} has other salts that do not prove an earlier WAL generation \
             (damaged salts, or a header that never restarted)"
        )));
    }
    Ok(())
}

/// Committed WAL frames, fail-closed (RC16FA-03): an empty sidecar adds nothing, but a
/// non-empty one must carry a valid header (magic, version, the database's page size,
/// header checksum). Frames are applied up to the last commit of the valid checksum
/// chain. The chain may end only in what SQLite's own recovery also discards and
/// nothing else explains ([`check_tail`]): a torn trailing frame, an unfinished
/// non-commit frame, or frames left over from before a WAL restart. Anything that may
/// hide a later commit is refused rather than silently importing an older state.
fn wal_overlay(wal: &[u8], page_size: usize) -> Result<WalOverlay<'_>, Error> {
    let mut out = WalOverlay {
        pages: BTreeMap::new(),
        size: None,
        notes: Vec::new(),
    };
    if wal.is_empty() {
        out.notes
            .push("SQLite WAL: empty sidecar (no uncheckpointed commits)".to_owned());
        return Ok(out);
    }
    let (big, salts, mut sum) = wal_header(wal, page_size)?;
    let frame_len = WAL_FRAME_HEADER + page_size;
    let mut pending: Vec<(u32, &[u8])> = Vec::new();
    let mut at = WAL_HEADER;
    let mut frame_no = 0usize;
    let mut broke_at = None;
    while let Some(f) = wal_frame(wal, at, page_size) {
        frame_no += 1;
        if !f.valid(big, salts, sum) {
            broke_at = Some(at);
            break;
        }
        sum = f.stored;
        pending.push((f.pgno, f.data));
        if f.commit != 0 {
            out.pages.extend(pending.drain(..));
            out.size = Some(f.commit);
        }
        at += frame_len;
    }
    if let Some(bad) = broke_at {
        check_tail(wal, page_size, big, salts, bad, frame_no, sum)?;
        out.notes.push(format!(
            "SQLite WAL: frame {frame_no} and after are a torn tail or a pre-restart \
             leftover (discarded, as SQLite's recovery does)"
        ));
    } else if at < wal.len() {
        out.notes.push(format!(
            "SQLite WAL: {} byte(s) of a torn trailing frame discarded",
            wal.len() - at
        ));
    }
    if !pending.is_empty() {
        out.notes.push(format!(
            "SQLite WAL: {} uncommitted frame(s) after the last commit discarded",
            pending.len()
        ));
    }
    Ok(out)
}

/// Column names of a `CREATE TABLE` statement, in declaration order.
fn columns(sql: &str) -> Vec<String> {
    let (Some(open), Some(close)) = (sql.find('('), sql.rfind(')')) else {
        return Vec::new();
    };
    let body = sql.get(open + 1..close).unwrap_or_default();
    let mut defs = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, ch) in body.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                defs.push(body.get(start..i).unwrap_or_default());
                start = i + 1;
            }
            _ => {}
        }
    }
    defs.push(body.get(start..).unwrap_or_default());
    defs.into_iter()
        .filter_map(|d| d.split_whitespace().next())
        .map(|n| {
            n.trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'))
                .to_ascii_lowercase()
        })
        .filter(|n| {
            !matches!(
                n.as_str(),
                "primary" | "unique" | "check" | "foreign" | "constraint"
            )
        })
        .collect()
}

fn open<'a>(data: &'a [u8], wal: Option<&'a [u8]>) -> Result<(Db<'a>, Vec<String>), Error> {
    if !looks_like(data) {
        return Err(corrupt("missing `SQLite format 3` header"));
    }
    let raw_ps = be16(data, 16).ok_or_else(|| corrupt("truncated header"))?;
    let page_size = if raw_ps == 1 {
        65536
    } else {
        usize::from(raw_ps)
    };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(corrupt(format!("invalid page size {raw_ps}")));
    }
    let reserved = usize::from(*data.get(20).ok_or_else(|| corrupt("truncated header"))?);
    if be32(data, 56).is_some_and(|e| e > 1) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "SQLite database: only UTF-8 text encoding is supported",
        ));
    }
    let file_pages = u32::try_from(data.len() / page_size).unwrap_or(u32::MAX);
    let header_pages = match (be32(data, 28), be32(data, 24), be32(data, 92)) {
        (Some(n), Some(a), Some(b)) if n > 0 && a == b => n,
        _ => file_pages,
    };
    let mut notes = Vec::new();
    let (overlay, wal_size) = match wal {
        None => (BTreeMap::new(), None),
        Some(w) => {
            let o = wal_overlay(w, page_size)?;
            notes.push(format!(
                "SQLite WAL: {} committed page image(s) applied",
                o.pages.len()
            ));
            notes.extend(o.notes);
            (o.pages, o.size)
        }
    };
    let db = Db {
        base: data,
        overlay,
        page_size,
        usable: page_size.saturating_sub(reserved),
        pages: wal_size.unwrap_or(header_pages),
    };
    if db.usable < 480 {
        return Err(corrupt("usable page size below 480 bytes"));
    }
    Ok((db, notes))
}

/// Finds the root page and column list of table `name` in `sqlite_schema`.
fn table(db: &Db<'_>, name: &str) -> Result<Option<(u32, Vec<String>)>, Error> {
    let mut found = None;
    db.walk(1, 0, &mut BTreeSet::new(), &mut |_, p| {
        let r = record(p).ok_or_else(|| corrupt("undecodable sqlite_schema row"))?;
        let (Some(t), Some(n), Some(root), Some(sql)) = (r.first(), r.get(1), r.get(3), r.get(4))
        else {
            return Ok(());
        };
        if t.bytes() == b"table" && n.bytes() == name.as_bytes() {
            let root = u32::try_from(root.int()).map_err(|_e| corrupt("bad root page"))?;
            found = Some((root, columns(&String::from_utf8_lossy(sql.bytes()))));
        }
        Ok(())
    })?;
    Ok(found)
}

const KINE_COLS: [&str; 8] = [
    "id",
    "name",
    "created",
    "deleted",
    "create_revision",
    "prev_revision",
    "lease",
    "value",
];

/// Reads the live keyspace of a kine `state.db` (with its optional `-wal`).
pub fn read_kine(data: &[u8], wal: Option<&[u8]>) -> Result<Source, Error> {
    let (db, notes) = open(data, wal)?;
    let (root, cols) = table(&db, "kine")?.ok_or_else(|| {
        Error::new(
            ErrorKind::Unsupported,
            "SQLite database has no `kine` table (not a K3s state.db)",
        )
    })?;
    let mut idx = [0usize; 8];
    for (slot, want) in idx.iter_mut().zip(KINE_COLS) {
        *slot = cols.iter().position(|c| c == want).ok_or_else(|| {
            Error::new(
                ErrorKind::Unsupported,
                format!("kine table has no `{want}` column"),
            )
        })?;
    }
    let mut st = KineState::default();
    db.walk(root, 0, &mut BTreeSet::new(), &mut |rowid, p| {
        let r = record(p).ok_or_else(|| corrupt(format!("undecodable kine row {rowid}")))?;
        let col = |i: usize| {
            idx.get(i)
                .and_then(|&c| r.get(c))
                .cloned()
                .unwrap_or(Col::Null)
        };
        st.apply(
            rowid,
            &col(1),
            &col(2),
            &col(3),
            &col(4),
            &col(5),
            &col(6),
            &col(7),
        )
    })?;
    Ok(Source {
        format: Format::Sqlite,
        kvs: st.live.into_values().collect(),
        head_rev: st.head,
        compacted_rev: st.compacted.min(st.head),
        rejects: Vec::new(),
        notes,
    })
}

#[derive(Default)]
struct KineState {
    live: BTreeMap<Vec<u8>, SourceKv>,
    /// Newest `(create_rev, version)` per name, including deleted keys' last state.
    last: BTreeMap<Vec<u8>, (u64, u64)>,
    head: u64,
    compacted: u64,
}

impl KineState {
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        rowid: i64,
        name: &Col<'_>,
        created: &Col<'_>,
        deleted: &Col<'_>,
        create_revision: &Col<'_>,
        prev_revision: &Col<'_>,
        lease: &Col<'_>,
        value: &Col<'_>,
    ) -> Result<(), Error> {
        let id = u64::try_from(rowid).map_err(|_e| corrupt(format!("negative kine id {rowid}")))?;
        self.head = self.head.max(id);
        let key = name.bytes();
        if key == COMPACT_REV_KEY.as_bytes() {
            self.compacted = self
                .compacted
                .max(u64::try_from(prev_revision.int()).unwrap_or(0));
            return Ok(());
        }
        if deleted.int() != 0 {
            self.live.remove(key);
            self.last.remove(key);
            return Ok(());
        }
        let create_rev = if created.int() != 0 {
            id
        } else {
            u64::try_from(create_revision.int()).unwrap_or(0)
        };
        let version = match self.last.get(key) {
            Some(&(c, v)) if c == create_rev && created.int() == 0 => v + 1,
            _ => 1,
        };
        self.last.insert(key.to_vec(), (create_rev, version));
        self.live.insert(
            key.to_vec(),
            SourceKv {
                key: key.to_vec(),
                value: value.bytes().to_vec(),
                create_rev,
                mod_rev: id,
                version,
                lease: lease.int(),
            },
        );
        Ok(())
    }
}
