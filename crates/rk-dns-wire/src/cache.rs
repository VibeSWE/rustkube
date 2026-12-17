//! Bounded TTL-respecting positive & negative upstream DNS response cache.
//!
//! Zero `unsafe`, zero panicking slice indexing (`#![deny(clippy::indexing_slicing)]`),
//! zero heap allocations on steady-state cache lookup/hit, and strict RFC 1035 /
//! RFC 2308 / RFC 4035 / RFC 6891 / RFC 8945 compliance:
//!
//! * Bounded by both entry count (`default 4,096`) and aggregate payload bytes
//!   (`default 512 KiB`), evicting oldest entries in `O(1)` via a generation-stamped
//!   FIFO ring without front-shifting `Vec`s.
//! * Caches positive (`NOERROR` with answers, `min_rr_ttl > 0`) and negative
//!   (`NXDOMAIN` and `NOERROR/NODATA` carrying an authoritative `SOA` per RFC 2308),
//!   clamping TTLs cleanly into `[min_ttl_secs, max_{positive,negative}_ttl_secs]`.
//! * Never caches or serves `TC=1` truncated replies, `TTL=0` records, non-`NOERROR`/
//!   non-`NXDOMAIN` errors (`SERVFAIL`/`REFUSED`/`FORMERR`/`BADVERS`), `CD=1`
//!   (Checking Disabled), `DO=1` (DNSSEC OK), `RD=0`, `ANY`, non-`IN` classes,
//!   `TSIG`-signed packets, or EDNS0 queries carrying option TLVs (e.g. ECS/cookies).
//! * Keys on `(lowercased QNAME, QTYPE, QCLASS, EDNS, AD, transport)` so EDNS0 and legacy
//!   512-byte responses never cross-contaminate, and checks the caller's effective
//!   UDP budget before serving a hit.
//! * On cache hit, rewrites the 2-byte transaction ID, echoes the client's exact
//!   QNAME case (RFC 4343), and decrements remaining TTLs on every Answer, Authority,
//!   and non-OPT Additional RR header without touching the EDNS0 OPT pseudo-RR.

#![forbid(unsafe_code)]

use std::collections::hash_map::{Entry, RandomState};
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::catalog::OUTCOME_FLAG_NODATA;
use crate::wire::Transport;
use crate::wire::{
    DNS_HEADER_LEN, DnsClass, DnsHeader, MAX_COMPRESSION_JUMPS, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN,
    ParsedQuery, Rcode, RecordType, read_u16_be, read_u32_be, write_u16_be, write_u32_be,
};

/// Default maximum number of cached upstream DNS responses (`4,096`).
pub const DEFAULT_UPSTREAM_CACHE_ENTRIES: u32 = 4_096;

/// Default maximum aggregate byte footprint for cached upstream DNS responses (`512 KiB`).
pub const DEFAULT_UPSTREAM_CACHE_BYTES: u32 = 512 * 1024;

/// Default minimum TTL clamp in seconds (`1s`).
pub const DEFAULT_UPSTREAM_CACHE_MIN_TTL_SECS: u32 = 1;

/// Default maximum positive TTL clamp in seconds (`3,600s` = 1 hour).
pub const DEFAULT_UPSTREAM_CACHE_MAX_POSITIVE_TTL_SECS: u32 = 3_600;

/// Default maximum negative (`NXDOMAIN` / `NODATA`) TTL clamp in seconds (`300s` = 5 min).
pub const DEFAULT_UPSTREAM_CACHE_MAX_NEGATIVE_TTL_SECS: u32 = 300;

/// Maximum stack key length: `MAX_NAME_WIRE_LEN` (255) + 2 (`qtype`) + 2 (`qclass`) + 1 (`edns`).
const MAX_CACHE_KEY_LEN: usize = MAX_NAME_WIRE_LEN + 5;

/// Configuration for the bounded upstream DNS response cache.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UpstreamCacheConfig {
    /// Maximum cached entries (`0` disables caching; default `4,096`).
    pub max_entries: u32,
    /// Maximum aggregate cached bytes (`0` disables caching; default `512 KiB`).
    pub max_bytes: u32,
    /// Minimum TTL clamp in seconds for cacheable responses (default `1`).
    pub min_ttl_secs: u32,
    /// Maximum TTL clamp in seconds for positive (`NOERROR` with answers) replies (default `3,600`).
    pub max_positive_ttl_secs: u32,
    /// Maximum TTL clamp in seconds for negative (`NXDOMAIN` / `NODATA`) replies (default `300`).
    pub max_negative_ttl_secs: u32,
}

const _: () = assert!(core::mem::size_of::<UpstreamCacheConfig>() <= 24);

impl Default for UpstreamCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_UPSTREAM_CACHE_ENTRIES,
            max_bytes: DEFAULT_UPSTREAM_CACHE_BYTES,
            min_ttl_secs: DEFAULT_UPSTREAM_CACHE_MIN_TTL_SECS,
            max_positive_ttl_secs: DEFAULT_UPSTREAM_CACHE_MAX_POSITIVE_TTL_SECS,
            max_negative_ttl_secs: DEFAULT_UPSTREAM_CACHE_MAX_NEGATIVE_TTL_SECS,
        }
    }
}

impl UpstreamCacheConfig {
    /// Returns a configuration with upstream response caching disabled.
    #[inline]
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            max_entries: 0,
            max_bytes: 0,
            min_ttl_secs: DEFAULT_UPSTREAM_CACHE_MIN_TTL_SECS,
            max_positive_ttl_secs: DEFAULT_UPSTREAM_CACHE_MAX_POSITIVE_TTL_SECS,
            max_negative_ttl_secs: DEFAULT_UPSTREAM_CACHE_MAX_NEGATIVE_TTL_SECS,
        }
    }

    /// Returns `true` when caching is active (`max_entries > 0` and `max_bytes > 0`).
    #[inline]
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.max_entries > 0 && self.max_bytes > 0
    }
}

/// Result of a successful [`UpstreamCache::lookup`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct CacheHit {
    pub(crate) len: usize,
    pub(crate) rcode: Rcode,
    pub(crate) outcome_flags: u8,
}

struct CacheEntry {
    wire: Box<[u8]>,
    inserted_at: Instant,
    expires_at: Instant,
    generation: u64,
    ttl_secs: u32,
    rcode: Rcode,
    qname_wire_len: u16,
    outcome_flags: u8,
    entry_bytes: usize,
}

/// FxHash multiplier (`rustc-hash` 1.x).
const FX_K: u64 = 0x517c_c1b7_2722_0a95;

/// Seeded word-oriented FxHash hasher with an `fmix64` finalizer for
/// [`UpstreamCache`] lookups and insertions (zero external deps, per-cache
/// random seed for HashDoS resistance).
#[derive(Copy, Clone, Debug)]
struct CacheFxHasher {
    h: u64,
}

#[derive(Copy, Clone, Debug)]
struct CacheBuildHasher {
    seed: u64,
}

const _: () = assert!(core::mem::size_of::<CacheFxHasher>() == 8);
const _: () = assert!(core::mem::size_of::<CacheBuildHasher>() == 8);

impl CacheBuildHasher {
    fn new() -> Self {
        let seed = RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15u64);
        Self { seed }
    }
}

impl BuildHasher for CacheBuildHasher {
    type Hasher = CacheFxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        CacheFxHasher { h: self.seed }
    }
}

#[inline]
const fn fmix64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

impl CacheFxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.h = (self.h.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl Hasher for CacheFxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        fmix64(self.h)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                self.add(u64::from_le_bytes(arr));
            }
        }
        let mut rem = chunks.remainder();
        if rem.len() >= 4 {
            if let Some((head, tail)) = rem.split_at_checked(4) {
                if let Ok(arr) = <[u8; 4]>::try_from(head) {
                    self.add(u64::from(u32::from_le_bytes(arr)));
                }
                rem = tail;
            }
        }
        if rem.len() >= 2 {
            if let Some((head, tail)) = rem.split_at_checked(2) {
                if let Ok(arr) = <[u8; 2]>::try_from(head) {
                    self.add(u64::from(u16::from_le_bytes(arr)));
                }
                rem = tail;
            }
        }
        if let Some(&b) = rem.first() {
            self.add(u64::from(b));
        }
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(u64::try_from(i).unwrap_or(u64::MAX));
    }
}

struct CacheState {
    entries: HashMap<Arc<[u8]>, CacheEntry, CacheBuildHasher>,
    order: VecDeque<(u64, Arc<[u8]>)>,
    total_bytes: usize,
    next_gen: u64,
}

/// Thread-safe bounded TTL-respecting upstream DNS response cache.
pub(crate) struct UpstreamCache {
    config: UpstreamCacheConfig,
    state: RwLock<CacheState>,
}

const _: () = assert!(core::mem::size_of::<UpstreamCache>() <= 192);

impl UpstreamCache {
    /// Creates a new bounded cache using `config`.
    pub(crate) fn new(config: UpstreamCacheConfig) -> Self {
        Self {
            config,
            state: RwLock::new(CacheState {
                entries: HashMap::with_hasher(CacheBuildHasher::new()),
                order: VecDeque::new(),
                total_bytes: 0,
                next_gen: 1,
            }),
        }
    }

    /// Returns `true` when caching is enabled.
    #[inline]
    pub(crate) const fn is_enabled(&self) -> bool {
        self.config.is_enabled()
    }

    /// Looks up a valid, non-expired cached response for `parsed_q` at `now`,
    /// writing the TXID-rewritten, QNAME-case-echoed, TTL-adjusted packet into
    /// `out` with **zero heap allocations**.
    pub(crate) fn lookup(
        &self,
        query_packet: &[u8],
        parsed_q: &ParsedQuery,
        effective_budget: usize,
        out: &mut [u8],
        now: Instant,
    ) -> Option<CacheHit> {
        if !self.config.is_enabled() {
            return None;
        }
        if !query_is_cacheable(query_packet, parsed_q) {
            return None;
        }

        let mut key_buf = [0u8; MAX_CACHE_KEY_LEN];
        let key_len = encode_cache_key(parsed_q, Transport::Udp, &mut key_buf)?;
        let key_slice = key_buf.get(..key_len)?;

        self.lookup_key(key_slice, parsed_q, effective_budget, out, now)
    }

    /// TCP retries must never reuse a UDP-limited answer. Both namespaces
    /// share one eviction budget. Size the scratch outside the lock and
    /// revalidate on copy in case the entry changed in the meantime.
    #[cfg(unix)]
    pub(crate) fn lookup_tcp(
        &self,
        packet: &[u8],
        query: &ParsedQuery,
        out: &mut crate::scratch::ScratchBuf,
        now: Instant,
    ) -> Option<CacheHit> {
        if !self.is_enabled() || !query_is_cacheable(packet, query) {
            return None;
        }
        let mut buf = [0; MAX_CACHE_KEY_LEN];
        let len = encode_cache_key(query, Transport::Tcp, &mut buf)?;
        let key = buf.get(..len)?;
        let size = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.entries.get(key)?;
            if now >= entry.expires_at {
                return None;
            }
            entry.wire.len()
        };
        out.resize_zeroed(size);
        self.lookup_key(key, query, size, out.as_mut_slice(), now)
    }

    fn lookup_key(
        &self,
        key_slice: &[u8],
        parsed_q: &ParsedQuery,
        effective_budget: usize,
        out: &mut [u8],
        now: Instant,
    ) -> Option<CacheHit> {
        // Hold shared read lock only long enough to validate TTL and copy wire bytes.
        let (wire_len, rcode, outcome_flags, qname_wire_len, elapsed_secs) = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.entries.get(key_slice)?;
            if now >= entry.expires_at {
                return None;
            }
            let elapsed_u64 = now.saturating_duration_since(entry.inserted_at).as_secs();
            if elapsed_u64 >= u64::from(entry.ttl_secs) {
                return None;
            }
            let n = entry.wire.len();
            if n > effective_budget || n > out.len() {
                return None;
            }
            let dst = out.get_mut(..n)?;
            dst.copy_from_slice(&entry.wire);
            let elapsed_u32 = u32::try_from(elapsed_u64).unwrap_or(u32::MAX);
            (
                n,
                entry.rcode,
                entry.outcome_flags,
                usize::from(entry.qname_wire_len),
                elapsed_u32,
            )
        };

        let pkt = out.get_mut(..wire_len)?;

        // 1. Rewrite 2-byte transaction ID to match the requesting client.
        write_u16_be(pkt, 0, parsed_q.header.id);

        // 2. Echo the client's exact QNAME letter casing (RFC 4343 / 0x20 bit).
        let qname_bytes = parsed_q.qname.wire_bytes();
        if qname_bytes.len() == qname_wire_len {
            if let Some(qname_dst) = pkt.get_mut(DNS_HEADER_LEN..DNS_HEADER_LEN + qname_wire_len) {
                qname_dst.copy_from_slice(qname_bytes);
            }
        }

        // 3. Decrement remaining TTL in every Answer, Authority, and non-OPT Additional RR.
        if elapsed_secs > 0 && !decrement_rr_ttls(pkt, elapsed_secs) {
            return None;
        }

        Some(CacheHit {
            len: wire_len,
            rcode,
            outcome_flags,
        })
    }

    /// Validates and inserts a cacheable upstream DNS response into the cache,
    /// enforcing both entry-count and aggregate byte caps.
    ///
    /// Returns `true` if the response was cached.
    pub(crate) fn insert(
        &self,
        query_packet: &[u8],
        parsed_q: &ParsedQuery,
        reply: &[u8],
        now: Instant,
    ) -> bool {
        self.insert_for(Transport::Udp, query_packet, parsed_q, reply, now)
    }

    pub(crate) fn insert_for(
        &self,
        transport: Transport,
        query_packet: &[u8],
        parsed_q: &ParsedQuery,
        reply: &[u8],
        now: Instant,
    ) -> bool {
        if reply.len() > crate::wire::MAX_TCP_MESSAGE_LEN {
            return false;
        }
        if !self.config.is_enabled() {
            return false;
        }
        if !query_is_cacheable(query_packet, parsed_q) {
            return false;
        }

        let Some(meta) = inspect_reply_for_cache(reply, parsed_q, &self.config) else {
            return false;
        };

        let mut key_buf = [0u8; MAX_CACHE_KEY_LEN];
        let Some(key_len) = encode_cache_key(parsed_q, transport, &mut key_buf) else {
            return false;
        };
        let Some(key_slice) = key_buf.get(..key_len) else {
            return false;
        };

        let max_entries = usize::try_from(self.config.max_entries).unwrap_or(0);
        let max_bytes = usize::try_from(self.config.max_bytes).unwrap_or(0);
        let entry_bytes = key_len.saturating_add(reply.len());
        if max_entries == 0 || entry_bytes > max_bytes {
            return false;
        }

        // Allocate shared `Arc<[u8]>` key + owned wire buffer OUTSIDE the write lock
        // (`perf-lint`: alloc-under-lock); sharing the key with `order` avoids a redundant
        // heap clone on every insert.
        let owned_key: Arc<[u8]> = Arc::from(key_slice);
        let order_key = Arc::clone(&owned_key);
        let mut owned_wire: Box<[u8]> = Box::from(reply);
        if meta.is_negative && !normalize_authority_soa_ttls(&mut owned_wire, meta.ttl_secs) {
            return false;
        }
        let expires_at = now + Duration::from_secs(u64::from(meta.ttl_secs));
        let qname_wire_len = u16::try_from(parsed_q.qname.wire_bytes().len()).unwrap_or(0);

        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(prev) = guard.entries.remove(owned_key.as_ref()) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.entry_bytes);
        }

        // Evict oldest / stale entries in O(1) until within both caps (single lookup via Entry).
        while guard.entries.len() >= max_entries
            || guard.total_bytes.saturating_add(entry_bytes) > max_bytes
        {
            let Some((evict_gen, evict_key)) = guard.order.pop_front() else {
                break;
            };
            if let Entry::Occupied(occ) = guard.entries.entry(evict_key) {
                if occ.get().generation == evict_gen {
                    let removed = occ.remove();
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.entry_bytes);
                }
            }
        }

        // Opportunistically trim superseded/expired tombstones at the front of `order`.
        let mut trimmed = 0usize;
        while trimmed < 4 {
            let stale_front = guard.order.front().is_some_and(|(front_gen, front_key)| {
                guard
                    .entries
                    .get(front_key.as_ref())
                    .is_none_or(|e| e.generation != *front_gen || now >= e.expires_at)
            });
            if !stale_front {
                break;
            }
            if let Some((evict_gen, evict_key)) = guard.order.pop_front() {
                if let Entry::Occupied(occ) = guard.entries.entry(evict_key) {
                    let e = occ.get();
                    if e.generation == evict_gen && now >= e.expires_at {
                        let removed = occ.remove();
                        guard.total_bytes = guard.total_bytes.saturating_sub(removed.entry_bytes);
                    }
                }
            }
            trimmed += 1;
        }

        // Bound FIFO metadata even when a live front entry pins tombstones behind it
        // (e.g., repeated refreshes of another key): compact once `order` reaches
        // 2x `max_entries` (amortized O(1) per insert).
        let compact_threshold = max_entries.saturating_mul(2).max(16);
        if guard.order.len() >= compact_threshold {
            let CacheState { entries, order, .. } = &mut *guard;
            order.retain(|(gen_id, k)| {
                entries
                    .get(k.as_ref())
                    .is_some_and(|e| e.generation == *gen_id)
            });
        }

        let generation = guard.next_gen;
        guard.next_gen = generation.wrapping_add(1);
        guard.total_bytes = guard.total_bytes.saturating_add(entry_bytes);
        guard.entries.insert(
            owned_key,
            CacheEntry {
                wire: owned_wire,
                inserted_at: now,
                expires_at,
                generation,
                ttl_secs: meta.ttl_secs,
                rcode: meta.rcode,
                qname_wire_len,
                outcome_flags: meta.outcome_flags,
                entry_bytes,
            },
        );
        guard.order.push_back((generation, order_key));
        true
    }

    #[cfg(test)]
    pub(crate) fn stats_for_test(&self) -> (usize, usize) {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.entries.len(), guard.total_bytes)
    }

    #[cfg(test)]
    pub(crate) fn order_len_for_test(&self) -> usize {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.order.len()
    }
}

/// Checks whether a parsed client query is eligible for upstream response caching.
///
/// Bypasses cache for:
/// * `RD == 0` (non-recursive query)
/// * `CD == 1` (Checking Disabled, RFC 4035 §3.2.2)
/// * `DO == 1` (DNSSEC OK, RFC 4035)
/// * Non-`IN` class, `ANY` / `TSIG` query types
/// * Queries containing Answer/Authority records or non-OPT Additional records (e.g. TSIG)
/// * EDNS0 queries carrying option TLVs (e.g. EDNS Client Subnet, DNS Cookies)
pub(crate) fn query_is_cacheable(query_packet: &[u8], parsed_q: &ParsedQuery) -> bool {
    parsed_q.header.rd()
        && !parsed_q.header.cd()
        && !parsed_q.edns.dnssec_ok()
        && query_is_shareable(query_packet, parsed_q)
}

/// Only a bare question or one empty OPT can share upstream work. The
/// validated first name is uncompressed, so its decoded length gives the
/// question boundary without another name walk. The flight also matches all
/// header and EDNS flags, including RD/CD/DO, before accepting a waiter.
pub(crate) fn query_is_shareable(packet: &[u8], q: &ParsedQuery) -> bool {
    if q.header.ancount != 0
        || q.header.nscount != 0
        || q.header.arcount != u16::from(q.edns_present)
        || q.qclass != DnsClass::IN
        || q.qtype == RecordType::ANY
        || q.qtype == RecordType::TSIG
    {
        return false;
    }
    let end = DNS_HEADER_LEN + q.qname.wire_bytes().len() + 4;
    if !q.has_edns() {
        return packet.len() == end;
    }
    q.edns.version == 0
        && packet.len() == end + crate::wire::EDNS_OPT_RR_LEN
        && packet.get(end) == Some(&0)
        && read_u16_be(packet, end + 9) == Some(0)
}

/// Encodes `(lowercased QNAME wire bytes, QTYPE, QCLASS, flags)` into `dst`,
/// where `flags` separates EDNS0 vs legacy (`bit 0`) and `AD=0` vs `AD=1`
/// (`bit 1`, RFC 6840 §§5.7–5.8), and TCP (`bit 2`).
fn encode_cache_key(
    parsed_q: &ParsedQuery,
    transport: Transport,
    dst: &mut [u8; MAX_CACHE_KEY_LEN],
) -> Option<usize> {
    let qname = parsed_q.qname.wire_bytes();
    let total = qname.len().checked_add(5)?;
    if total > dst.len() {
        return None;
    }
    let name_dst = dst.get_mut(..qname.len())?;
    for (out_b, &in_b) in name_dst.iter_mut().zip(qname.iter()) {
        *out_b = in_b.to_ascii_lowercase();
    }
    let [qt0, qt1] = parsed_q.qtype.code().to_be_bytes();
    let [qc0, qc1] = parsed_q.qclass.code().to_be_bytes();
    let key_flags = (parsed_q.edns_present & 1)
        | (u8::from(parsed_q.header.ad()) << 1)
        | (u8::from(transport == Transport::Tcp) << 2);
    let tail = dst.get_mut(qname.len()..total)?;
    tail.copy_from_slice(&[qt0, qt1, qc0, qc1, key_flags]);
    Some(total)
}

#[derive(Copy, Clone, Debug)]
struct CacheableMeta {
    ttl_secs: u32,
    rcode: Rcode,
    outcome_flags: u8,
    is_negative: bool,
}

/// Walks an upstream DNS response wire buffer without allocating and determines
/// whether it is safely cacheable plus its upper-bounded TTL in seconds.
///
/// Guarantees:
/// * Rejects truncated (`TC=1`), non-response, non-`NOERROR`/`NXDOMAIN`, `TSIG`,
///   and any response carrying EDNS0 option TLVs (`OPT.RDLEN != 0`) or a non-root
///   OPT owner (RFC 6891 §§6.1–6.2).
/// * Never extends an authoritative TTL via `min_ttl_secs`; entries with effective
///   TTL `< min_ttl_secs` or any zero-TTL constituent RR are bypassed.
/// * Classifies `NOERROR` with only `CNAME` answers (for non-`CNAME` queries) as
///   negative NODATA (RFC 2308 §2.2), and bounds every negative entry's lifetime
///   by `min(neg_soa_ttl, min_rr_ttl)` so constituent CNAMEs never outlive their TTL.
fn inspect_reply_for_cache(
    reply: &[u8],
    parsed_q: &ParsedQuery,
    cfg: &UpstreamCacheConfig,
) -> Option<CacheableMeta> {
    let hdr = DnsHeader::parse(reply)?;
    if !hdr.is_response() || hdr.tc() || hdr.qdcount != 1 {
        return None;
    }
    let base_rcode = hdr.rcode_low4();
    if base_rcode != Rcode::NOERROR && base_rcode != Rcode::NXDOMAIN {
        return None;
    }

    // Skip Question section.
    let after_qname = skip_name_unchecked_targets(reply, DNS_HEADER_LEN)?;
    let mut cursor = after_qname.checked_add(4)?;
    if cursor > reply.len() {
        return None;
    }

    let an_count = usize::from(hdr.ancount);
    let ns_count = usize::from(hdr.nscount);
    let ar_count = usize::from(hdr.arcount);
    let total_rrs = an_count.saturating_add(ns_count).saturating_add(ar_count);
    let qtype_code = parsed_q.qtype.code();

    let mut min_rr_ttl: u32 = u32::MAX;
    let mut saw_regular_rr = false;
    let mut saw_direct_answer = false;
    let mut neg_soa_ttl: u32 = u32::MAX;
    let mut saw_authority_soa = false;
    let mut opt_count: usize = 0;

    for rr_idx in 0..total_rrs {
        let in_answer = rr_idx < an_count;
        let in_authority = rr_idx >= an_count && rr_idx < an_count + ns_count;
        let in_additional = rr_idx >= an_count + ns_count;

        let after_owner = skip_name_unchecked_targets(reply, cursor)?;
        let rtype = read_u16_be(reply, after_owner)?;
        let rr_ttl = read_u32_be(reply, after_owner + 4)?;
        let rdlen = usize::from(read_u16_be(reply, after_owner + 8)?);
        let rdata_start = after_owner.checked_add(10)?;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > reply.len() {
            return None;
        }

        if rtype == RecordType::TSIG.code() {
            return None;
        }

        if rtype == RecordType::OPT.code() {
            // RFC 6891 §6.1.2: OPT MUST be in Additional, appear at most once, have
            // the root owner name (0x00), version 0, ext_rcode 0, and empty RDATA
            // (so transaction-specific options like cookies/ECS are never replayed).
            if !in_additional || opt_count > 0 || parsed_q.edns_present == 0 {
                return None;
            }
            if after_owner != cursor + 1 || reply.get(cursor) != Some(&0) || rdlen != 0 {
                return None;
            }
            opt_count += 1;
            let [ext_rcode, version, _f0, _f1] = rr_ttl.to_be_bytes();
            if ext_rcode != 0 || version != 0 {
                return None;
            }
        } else {
            saw_regular_rr = true;
            if rr_ttl < min_rr_ttl {
                min_rr_ttl = rr_ttl;
            }
            if in_answer && rtype == qtype_code {
                saw_direct_answer = true;
            }
            if in_authority && rtype == RecordType::SOA.code() {
                let soa_min = parse_soa_minimum(reply, rdata_start, rdata_end)?;
                let effective_soa = rr_ttl.min(soa_min);
                if effective_soa < neg_soa_ttl {
                    neg_soa_ttl = effective_soa;
                }
                saw_authority_soa = true;
            }
        }

        cursor = rdata_end;
    }

    if cursor != reply.len() {
        return None;
    }
    if !saw_regular_rr || min_rr_ttl == 0 {
        return None;
    }

    // Positive only when NOERROR carries an answer matching the requested QTYPE
    // (a NOERROR answer section containing only CNAMEs for e.g. A/AAAA is a
    // CNAME-terminal NODATA negative response per RFC 2308 §2.2).
    let is_positive = base_rcode == Rcode::NOERROR && an_count > 0 && saw_direct_answer;
    if is_positive {
        let effective = min_rr_ttl.min(cfg.max_positive_ttl_secs);
        if effective == 0 || effective < cfg.min_ttl_secs {
            return None;
        }
        Some(CacheableMeta {
            ttl_secs: effective,
            rcode: Rcode::NOERROR,
            outcome_flags: 0,
            is_negative: false,
        })
    } else {
        // RFC 2308 §§2 & 5: negative caching requires an authoritative SOA RR and
        // MUST be bounded by BOTH the effective negative SOA TTL and every
        // included regular RR (e.g. a CNAME chain with a shorter TTL).
        if !saw_authority_soa || neg_soa_ttl == 0 {
            return None;
        }
        let effective = neg_soa_ttl.min(min_rr_ttl).min(cfg.max_negative_ttl_secs);
        if effective == 0 || effective < cfg.min_ttl_secs {
            return None;
        }
        let outcome_flags = if base_rcode == Rcode::NOERROR {
            OUTCOME_FLAG_NODATA
        } else {
            0
        };
        Some(CacheableMeta {
            ttl_secs: effective,
            rcode: base_rcode,
            outcome_flags,
            is_negative: true,
        })
    }
}

/// Normalizes authority SOA RR TTLs in a cached negative response down to
/// `max_ttl_secs` (RFC 2308 §5) so downstream resolvers never observe an SOA
/// TTL exceeding the effective negative lifetime.
fn normalize_authority_soa_ttls(packet: &mut [u8], max_ttl_secs: u32) -> bool {
    let Some(hdr) = DnsHeader::parse(packet) else {
        return false;
    };
    let Some(after_qname) = skip_name_unchecked_targets(packet, DNS_HEADER_LEN) else {
        return false;
    };
    let Some(mut cursor) = after_qname.checked_add(4) else {
        return false;
    };
    let an_count = usize::from(hdr.ancount);
    let ns_count = usize::from(hdr.nscount);
    let total_rrs = an_count
        .saturating_add(ns_count)
        .saturating_add(usize::from(hdr.arcount));

    for rr_idx in 0..total_rrs {
        let in_authority = rr_idx >= an_count && rr_idx < an_count + ns_count;
        let Some(after_owner) = skip_name_unchecked_targets(packet, cursor) else {
            return false;
        };
        let Some(rtype) = read_u16_be(packet, after_owner) else {
            return false;
        };
        let Some(rdlen) = read_u16_be(packet, after_owner + 8) else {
            return false;
        };
        let Some(rdata_start) = after_owner.checked_add(10) else {
            return false;
        };
        let Some(rdata_end) = rdata_start.checked_add(usize::from(rdlen)) else {
            return false;
        };
        if rdata_end > packet.len() {
            return false;
        }
        if in_authority && rtype == RecordType::SOA.code() {
            let Some(orig_ttl) = read_u32_be(packet, after_owner + 4) else {
                return false;
            };
            if orig_ttl > max_ttl_secs {
                write_u32_be(packet, after_owner + 4, max_ttl_secs);
            }
        }
        cursor = rdata_end;
    }
    true
}

/// Decrements the 32-bit TTL field of every non-OPT RR in `packet` by `elapsed_secs`
/// (saturating at `1` for positive cached RRs so a live cache hit never emits `TTL = 0`
/// unless the original RR itself was `0`).
fn decrement_rr_ttls(packet: &mut [u8], elapsed_secs: u32) -> bool {
    let Some(hdr) = DnsHeader::parse(packet) else {
        return false;
    };
    let Some(after_qname) = skip_name_unchecked_targets(packet, DNS_HEADER_LEN) else {
        return false;
    };
    let Some(mut cursor) = after_qname.checked_add(4) else {
        return false;
    };
    let total_rrs = usize::from(hdr.ancount)
        .saturating_add(usize::from(hdr.nscount))
        .saturating_add(usize::from(hdr.arcount));

    for _ in 0..total_rrs {
        let Some(after_owner) = skip_name_unchecked_targets(packet, cursor) else {
            return false;
        };
        let Some(rtype) = read_u16_be(packet, after_owner) else {
            return false;
        };
        let Some(rdlen) = read_u16_be(packet, after_owner + 8) else {
            return false;
        };
        let Some(rdata_start) = after_owner.checked_add(10) else {
            return false;
        };
        let Some(rdata_end) = rdata_start.checked_add(usize::from(rdlen)) else {
            return false;
        };
        if rdata_end > packet.len() {
            return false;
        }

        if rtype != RecordType::OPT.code() {
            let Some(orig_ttl) = read_u32_be(packet, after_owner + 4) else {
                return false;
            };
            let new_ttl = if orig_ttl == 0 {
                0
            } else {
                orig_ttl.saturating_sub(elapsed_secs).max(1)
            };
            write_u32_be(packet, after_owner + 4, new_ttl);
        }

        cursor = rdata_end;
    }
    true
}

/// Extracts the RFC 1035 SOA `MINIMUM` 32-bit field (the final 4 bytes of SOA RDATA)
/// after validating `MNAME` + `RNAME` + 20 fixed timer bytes.
fn parse_soa_minimum(packet: &[u8], rdata_start: usize, rdata_end: usize) -> Option<u32> {
    let after_mname = skip_name_unchecked_targets(packet, rdata_start)?;
    let after_rname = skip_name_unchecked_targets(packet, after_mname)?;
    if after_rname.checked_add(20) != Some(rdata_end) {
        return None;
    }
    read_u32_be(packet, after_rname + 16)
}

/// Skips a possibly compressed RFC 1035 domain name starting at `offset` in `packet`
/// with strict loop, pointer-direction, label-length, and bounds checks (zero alloc).
fn skip_name_unchecked_targets(packet: &[u8], offset: usize) -> Option<usize> {
    let mut cur = offset;
    let mut end_offset: Option<usize> = None;
    let mut jumps: usize = 0;
    let mut ptr_bound: usize = offset;
    let mut expanded_bytes: usize = 0;

    loop {
        let &tag = packet.get(cur)?;
        if tag == 0 {
            if expanded_bytes >= MAX_NAME_WIRE_LEN {
                return None;
            }
            return Some(end_offset.unwrap_or(cur + 1));
        }
        let top2 = tag & 0xC0;
        if top2 == 0xC0 {
            let &b2 = packet.get(cur + 1)?;
            if end_offset.is_none() {
                end_offset = Some(cur + 2);
            }
            let ptr = (usize::from(tag & 0x3F) << 8) | usize::from(b2);
            if ptr < DNS_HEADER_LEN || ptr >= ptr_bound || ptr >= packet.len() {
                return None;
            }
            if jumps >= MAX_COMPRESSION_JUMPS {
                return None;
            }
            ptr_bound = ptr;
            jumps += 1;
            cur = ptr;
            continue;
        }
        if top2 != 0 {
            return None;
        }
        let lab_len = usize::from(tag);
        if lab_len > MAX_LABEL_LEN {
            return None;
        }
        expanded_bytes = expanded_bytes.checked_add(1 + lab_len)?;
        if expanded_bytes >= MAX_NAME_WIRE_LEN {
            return None;
        }
        let next = cur.checked_add(1 + lab_len)?;
        if next > packet.len() {
            return None;
        }
        cur = next;
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use super::*;
    use crate::wire::{
        MAX_EDNS_UDP_PAYLOAD, MAX_EDNS_UDP_PAYLOAD_U16, ParseOutcome, ResponseBuilder, SoaParams,
        Transport, WireName, encode_query, parse_query,
    };

    fn make_query(
        id: u16,
        name: &str,
        qtype: RecordType,
        edns: Option<u16>,
    ) -> (Vec<u8>, ParsedQuery) {
        let wn = WireName::from_dotted(name).expect("valid name");
        let mut buf = vec![0u8; 512];
        let n = encode_query(id, &wn, qtype, DnsClass::IN, edns, &mut buf).expect("encode query");
        buf.truncate(n);
        let ParseOutcome::Query(pq) = parse_query(&buf) else {
            panic!("expected parsed query");
        };
        (buf, pq)
    }

    fn make_a_reply(pq: &ParsedQuery, ttl: u32, ip: Ipv4Addr, tc: bool) -> Vec<u8> {
        let mut out = vec![0u8; MAX_EDNS_UDP_PAYLOAD];
        let mut rb = ResponseBuilder::new(
            &mut out,
            pq,
            Transport::Udp,
            MAX_EDNS_UDP_PAYLOAD_U16,
            false,
            true,
        )
        .expect("builder");
        let _ = rb.add_answer_a(ttl, ip);
        if tc {
            rb.set_truncated();
        }
        let n = rb.finish();
        out.truncate(n);
        out
    }

    fn make_nxdomain_reply(
        pq: &ParsedQuery,
        soa_ttl: u32,
        soa_min: u32,
        include_soa: bool,
    ) -> Vec<u8> {
        let mut out = vec![0u8; MAX_EDNS_UDP_PAYLOAD];
        let mut rb = ResponseBuilder::new(
            &mut out,
            pq,
            Transport::Udp,
            MAX_EDNS_UDP_PAYLOAD_U16,
            false,
            true,
        )
        .expect("builder");
        rb.set_rcode(Rcode::NXDOMAIN);
        if include_soa {
            let mname = WireName::from_dotted("ns1.example.org").expect("mname");
            let rname = WireName::from_dotted("hostmaster.example.org").expect("rname");
            let owner = WireName::from_dotted("example.org").expect("owner");
            let _ = rb.add_authority_soa(&SoaParams {
                owner_wire: owner.wire_bytes(),
                mname_wire: mname.wire_bytes(),
                rname_wire: rname.wire_bytes(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: soa_min,
                ttl: soa_ttl,
            });
        }
        let n = rb.finish();
        out.truncate(n);
        out
    }

    fn read_first_rr_ttl(pkt: &[u8]) -> u32 {
        let (_, after_q) = WireName::decode_from_packet(pkt, DNS_HEADER_LEN).expect("qname");
        let (_, after_rr_name) = WireName::decode_from_packet(pkt, after_q + 4).expect("rr name");
        read_u32_be(pkt, after_rr_name + 4).expect("ttl")
    }

    #[test]
    fn positive_hit_txid_rewrite_ttl_decrement_and_expiry() {
        let cache = UpstreamCache::new(UpstreamCacheConfig::default());
        let t0 = Instant::now();

        let (q1, pq1) = make_query(0x1001, "api.example.org", RecordType::A, Some(1232));
        let reply = make_a_reply(&pq1, 30, Ipv4Addr::new(198, 51, 100, 10), false);
        assert!(cache.insert(&q1, &pq1, &reply, t0));
        assert_eq!(cache.stats_for_test().0, 1);

        // Hit at t0 + 12s with different TXID and mixed QNAME case.
        let (q2, pq2) = make_query(0xBEEF, "API.Example.ORG", RecordType::A, Some(1232));
        let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
        let hit = cache
            .lookup(
                &q2,
                &pq2,
                MAX_EDNS_UDP_PAYLOAD,
                &mut out,
                t0 + Duration::from_secs(12),
            )
            .expect("expected cache hit");
        let hit_pkt = out.get(..hit.len).expect("hit slice");
        let hdr = DnsHeader::parse(hit_pkt).expect("hdr");
        assert_eq!(hdr.id, 0xBEEF);
        assert_eq!(read_first_rr_ttl(hit_pkt), 18);
        // Verify QNAME case echo (RFC 4343).
        let (echoed_qname, _) =
            WireName::decode_from_packet(hit_pkt, DNS_HEADER_LEN).expect("echo");
        assert_eq!(echoed_qname.wire_bytes(), pq2.qname.wire_bytes());

        // Expired at t0 + 30s -> cache miss!
        assert!(
            cache
                .lookup(
                    &q2,
                    &pq2,
                    MAX_EDNS_UDP_PAYLOAD,
                    &mut out,
                    t0 + Duration::from_secs(30)
                )
                .is_none(),
            "entry must expire at exact TTL boundary"
        );
    }

    #[test]
    fn negative_cache_uses_min_of_soa_ttl_and_minimum_and_rejects_missing_soa() {
        let cache = UpstreamCache::new(UpstreamCacheConfig::default());
        let t0 = Instant::now();

        let (q, pq) = make_query(0x2001, "nope.example.org", RecordType::A, Some(1232));

        // NXDOMAIN without SOA must NOT be cached (RFC 2308 §5).
        let nx_no_soa = make_nxdomain_reply(&pq, 60, 15, false);
        assert!(!cache.insert(&q, &pq, &nx_no_soa, t0));

        // NXDOMAIN with SOA(ttl=60, minimum=10) caches for min(60, 10) = 10s.
        let nx_with_soa = make_nxdomain_reply(&pq, 60, 10, true);
        assert!(cache.insert(&q, &pq, &nx_with_soa, t0));

        let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
        let hit = cache
            .lookup(
                &q,
                &pq,
                MAX_EDNS_UDP_PAYLOAD,
                &mut out,
                t0 + Duration::from_secs(5),
            )
            .expect("negative cache hit before 10s");
        assert_eq!(hit.rcode, Rcode::NXDOMAIN);
        let hit_pkt = out.get(..hit.len).expect("hit slice");
        // Effective negative lifetime is min(60, 10) = 10s, so after 5s the
        // normalized authority SOA TTL MUST advertise 5s (RFC 2308 §5).
        assert_eq!(read_first_rr_ttl(hit_pkt), 5);

        assert!(
            cache
                .lookup(
                    &q,
                    &pq,
                    MAX_EDNS_UDP_PAYLOAD,
                    &mut out,
                    t0 + Duration::from_secs(10)
                )
                .is_none(),
            "negative cache entry must expire after min(soa_ttl, soa_minimum) = 10s"
        );
    }

    #[test]
    fn flags_and_non_cacheable_responses_bypass_cache() {
        let cache = UpstreamCache::new(UpstreamCacheConfig::default());
        let t0 = Instant::now();
        let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

        let (q, pq) = make_query(0x3001, "flags.example.org", RecordType::A, Some(1232));

        // 1. TC=1 truncated reply MUST NOT be cached.
        let tc_reply = make_a_reply(&pq, 60, Ipv4Addr::new(198, 51, 100, 1), true);
        assert!(!cache.insert(&q, &pq, &tc_reply, t0));

        // 2. TTL=0 reply MUST NOT be cached.
        let zero_ttl_reply = make_a_reply(&pq, 0, Ipv4Addr::new(198, 51, 100, 1), false);
        assert!(!cache.insert(&q, &pq, &zero_ttl_reply, t0));

        // 3. Insert valid reply, then verify CD=1, DO=1, RD=0, and non-EDNS queries bypass it.
        let good_reply = make_a_reply(&pq, 60, Ipv4Addr::new(198, 51, 100, 2), false);
        assert!(cache.insert(&q, &pq, &good_reply, t0));

        // CD=1 bypasses cache.
        let mut q_cd = q.clone();
        if let Some(b) = q_cd.get_mut(3) {
            *b |= 0x10;
        }
        let ParseOutcome::Query(pq_cd) = parse_query(&q_cd) else {
            panic!("parse cd");
        };
        assert!(
            cache
                .lookup(&q_cd, &pq_cd, MAX_EDNS_UDP_PAYLOAD, &mut out, t0)
                .is_none()
        );

        // DO=1 (DNSSEC OK) in OPT flags bypasses cache.
        let mut q_do = q.clone();
        let opt_flags_hi = q_do.len() - 4;
        if let Some(b) = q_do.get_mut(opt_flags_hi) {
            *b |= 0x80;
        }
        let ParseOutcome::Query(pq_do) = parse_query(&q_do) else {
            panic!("parse do");
        };
        assert!(pq_do.edns.dnssec_ok());
        assert!(
            cache
                .lookup(&q_do, &pq_do, MAX_EDNS_UDP_PAYLOAD, &mut out, t0)
                .is_none()
        );

        // RD=0 bypasses cache.
        let mut q_no_rd = q;
        if let Some(b) = q_no_rd.get_mut(2) {
            *b &= !0x01;
        }
        let ParseOutcome::Query(pq_no_rd) = parse_query(&q_no_rd) else {
            panic!("parse no_rd");
        };
        assert!(
            cache
                .lookup(&q_no_rd, &pq_no_rd, MAX_EDNS_UDP_PAYLOAD, &mut out, t0)
                .is_none()
        );

        // Legacy non-EDNS query does NOT hit EDNS0 cached entry.
        let (q_legacy, pq_legacy) = make_query(0x3002, "flags.example.org", RecordType::A, None);
        assert!(
            cache
                .lookup(&q_legacy, &pq_legacy, 512, &mut out, t0)
                .is_none()
        );
    }

    #[test]
    fn cache_enforces_max_entries_and_max_bytes_bounds() {
        let cfg = UpstreamCacheConfig {
            max_entries: 4,
            max_bytes: 512,
            ..UpstreamCacheConfig::default()
        };
        let cache = UpstreamCache::new(cfg);
        let t0 = Instant::now();

        for i in 0u8..12u8 {
            let (q, pq) = make_query(
                0x4000 + u16::from(i),
                &format!("h{i}.example.org"),
                RecordType::A,
                Some(1232),
            );
            let reply = make_a_reply(&pq, 60, Ipv4Addr::new(198, 51, 100, i), false);
            assert!(cache.insert(&q, &pq, &reply, t0));
            let (count, bytes) = cache.stats_for_test();
            assert!(count <= 4, "entry count {count} exceeded cap 4");
            assert!(bytes <= 512, "byte count {bytes} exceeded cap 512");
        }
    }

    #[test]
    fn repeated_replacement_behind_pinned_entry_bounds_fifo_order() {
        let cfg = UpstreamCacheConfig {
            max_entries: 4,
            max_bytes: 8192,
            ..UpstreamCacheConfig::default()
        };
        let cache = UpstreamCache::new(cfg);
        let t0 = Instant::now();

        let (qa, pqa) = make_query(0x5001, "pinned.example.org", RecordType::A, Some(1232));
        let ra = make_a_reply(&pqa, 300, Ipv4Addr::new(198, 51, 100, 10), false);
        assert!(cache.insert(&qa, &pqa, &ra, t0));

        let (qb, pqb) = make_query(0x5002, "churn.example.org", RecordType::A, Some(1232));
        let rb = make_a_reply(&pqb, 30, Ipv4Addr::new(198, 51, 100, 11), false);
        for _ in 0..200 {
            assert!(cache.insert(&qb, &pqb, &rb, t0));
        }

        assert_eq!(cache.stats_for_test().0, 2);
        assert!(
            cache.order_len_for_test() <= 16,
            "FIFO ring order_len {} grew unbounded behind pinned entry",
            cache.order_len_for_test()
        );
    }

    #[test]
    fn negative_cache_bounds_by_cname_ttl_and_isolates_ad_and_rejects_opt_options() {
        let cache = UpstreamCache::new(UpstreamCacheConfig::default());
        let t0 = Instant::now();
        let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

        // 1. NXDOMAIN with CNAME (ttl=5) + SOA (ttl=300, min=300) MUST expire at 5s.
        let (q, pq) = make_query(0x6001, "alias.example.org", RecordType::A, Some(1232));
        let mut pkt = vec![0u8; MAX_EDNS_UDP_PAYLOAD];
        let mut rb =
            ResponseBuilder::new(&mut pkt, &pq, Transport::Udp, 1232, true, true).expect("rb");
        rb.set_rcode(Rcode::NXDOMAIN);
        let target = WireName::from_dotted("missing.example.org").expect("target");
        let _ = rb.add_answer_cname(None, 5, target.wire_bytes());
        let zone = WireName::from_dotted("example.org").expect("zone");
        let mname = WireName::from_dotted("ns1.example.org").expect("mname");
        let rname = WireName::from_dotted("hostmaster.example.org").expect("rname");
        let _ = rb.add_authority_soa(&SoaParams {
            owner_wire: zone.wire_bytes(),
            mname_wire: mname.wire_bytes(),
            rname_wire: rname.wire_bytes(),
            serial: 1,
            refresh: 60,
            retry: 60,
            expire: 60,
            minimum: 300,
            ttl: 300,
        });
        let len = rb.finish();
        assert!(cache.insert(&q, &pq, pkt.get(..len).expect("pkt"), t0));
        assert!(
            cache
                .lookup(
                    &q,
                    &pq,
                    MAX_EDNS_UDP_PAYLOAD,
                    &mut out,
                    t0 + Duration::from_secs(5)
                )
                .is_none(),
            "NXDOMAIN with 5s CNAME must expire at 5s"
        );

        // 2. NOERROR with only a CNAME answer and no SOA must NOT be cached as positive.
        let mut pkt2 = vec![0u8; MAX_EDNS_UDP_PAYLOAD];
        let mut rb2 =
            ResponseBuilder::new(&mut pkt2, &pq, Transport::Udp, 1232, true, true).expect("rb2");
        rb2.set_rcode(Rcode::NOERROR);
        let _ = rb2.add_answer_cname(None, 60, target.wire_bytes());
        let len2 = rb2.finish();
        assert!(!cache.insert(&q, &pq, pkt2.get(..len2).expect("pkt2"), t0));

        // 3. AD=0 and AD=1 queries MUST NOT share cache entries.
        let (q_ad0, pq_ad0) = make_query(0x6002, "ad.example.org", RecordType::A, Some(1232));
        let reply_ad0 = make_a_reply(&pq_ad0, 60, Ipv4Addr::new(198, 51, 100, 42), false);
        assert!(cache.insert(&q_ad0, &pq_ad0, &reply_ad0, t0));
        let mut q_ad1 = q_ad0.clone();
        if let Some(b) = q_ad1.get_mut(3) {
            *b |= 0x20; // AD bit
        }
        let ParseOutcome::Query(pq_ad1) = parse_query(&q_ad1) else {
            panic!("parse ad1");
        };
        assert!(pq_ad1.header.ad());
        assert!(
            cache
                .lookup(&q_ad1, &pq_ad1, MAX_EDNS_UDP_PAYLOAD, &mut out, t0)
                .is_none(),
            "AD=1 query must not hit AD=0 cache entry"
        );

        // 4. Upstream response carrying EDNS0 OPT option TLVs (RDLEN > 0) MUST NOT be cached.
        let mut opt_reply = reply_ad0;
        // Append 4-byte fake EDNS0 option TLV to the trailing OPT RR and set RDLEN=4.
        let rdlen_off = opt_reply.len() - 2;
        if let Some(dst) = opt_reply.get_mut(rdlen_off..rdlen_off + 2) {
            dst.copy_from_slice(&4u16.to_be_bytes());
        }
        opt_reply.extend_from_slice(&[0x00, 0x0a, 0x00, 0x00]);
        assert!(!cache.insert(&q_ad0, &pq_ad0, &opt_reply, t0));
    }

    #[cfg(unix)]
    #[test]
    fn tcp_cache_separates_transports_bounds_negative_ttl_and_checks_bytes() {
        let now = Instant::now();
        let (raw, q) = make_query(88, "missing.example.org", RecordType::A, Some(1232));
        let negative = make_nxdomain_reply(&q, 60, 20, true);
        let mut out = crate::ScratchBuf::new();
        let cache = UpstreamCache::new(UpstreamCacheConfig::default());
        assert!(cache.insert(&raw, &q, &negative, now));
        assert!(cache.lookup_tcp(&raw, &q, &mut out, now).is_none());
        assert!(cache.insert_for(Transport::Tcp, &raw, &q, &negative, now));
        let hit = cache
            .lookup_tcp(&raw, &q, &mut out, now + Duration::from_secs(5))
            .unwrap();
        assert_eq!(hit.rcode, Rcode::NXDOMAIN);
        assert_eq!(read_first_rr_ttl(out.as_slice()), 15);
        assert!(
            cache
                .lookup_tcp(&raw, &q, &mut out, now + Duration::from_secs(20))
                .is_none()
        );
        let tiny = UpstreamCache::new(UpstreamCacheConfig {
            max_bytes: u32::try_from(negative.len()).unwrap(),
            ..UpstreamCacheConfig::default()
        });
        assert!(!tiny.insert_for(Transport::Tcp, &raw, &q, &negative, now));
        assert_eq!(tiny.stats_for_test(), (0, 0));
    }
}
