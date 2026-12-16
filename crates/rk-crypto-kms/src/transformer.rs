//! Value transformers ([`Transformer`]) and the ordered, fail-closed
//! [`TransformerChain`] (upstream EncryptionConfiguration provider-list semantics).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ring::digest;
use zeroize::Zeroizing;

use crate::aead::{self, AeadAlgorithm, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::envelope::{
    self, Annotations, DekSourceType, EncryptedObject, check_dek_source, check_key_id,
    validate_annotations,
};
use crate::error::{KmsError, KmsErrorKind, err};
use crate::flight::Flight;
use crate::frame::{self, ENC_PREFIX_ROOT, KMS_V2_PREFIX, LOCAL_AEAD_V1_PREFIX};
use crate::kms::{KmsEncryptResponse, KmsProvider};
use crate::secret::{SecretKey, fill_random, random_uid};

/// Fixed per-envelope overhead of an rk-aead frame besides its prefix: magic, version,
/// alg, salt, nonce and tag.
pub(crate) const FRAME_OVERHEAD: usize = 5 + SALT_LEN + NONCE_LEN + TAG_LEN;

fn random_salt_nonce() -> Result<([u8; SALT_LEN], [u8; NONCE_LEN]), KmsError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    Ok((salt, nonce))
}

/// Fails closed on plaintext that would be indistinguishable from an envelope.
pub(crate) fn check_not_reserved(plaintext: &[u8]) -> Result<(), KmsError> {
    if plaintext.starts_with(ENC_PREFIX_ROOT) {
        return Err(err(
            KmsErrorKind::ReservedPrefix,
            "refusing to store plaintext starting with k8s:enc:",
        ));
    }
    Ok(())
}

/// Local static-key AEAD provider (`k8s:enc:rk-aead:v1:<name>:`).
///
/// For self-contained single-node clusters. Each write derives a one-time key from the
/// static key via HKDF with a random 256-bit salt, so there is no nonce-reuse write
/// ceiling even across restarts.
#[derive(Debug)]
pub struct LocalAeadTransformer {
    name: String,
    prefix: Box<[u8]>,
    alg: AeadAlgorithm,
    key: SecretKey,
}

impl LocalAeadTransformer {
    /// A provider named `name` (the key name in the stored prefix).
    pub fn new(
        name: impl Into<String>,
        alg: AeadAlgorithm,
        key: SecretKey,
    ) -> Result<Self, KmsError> {
        let name = name.into();
        frame::validate_name(&name)?;
        let prefix = frame::make_prefix(LOCAL_AEAD_V1_PREFIX, &name);
        Ok(Self {
            name,
            prefix,
            alg,
            key,
        })
    }

    fn encrypt_into(
        &self,
        storage_key: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), KmsError> {
        out.reserve(self.prefix.len() + FRAME_OVERHEAD + plaintext.len());
        let start = out.len();
        frame::write_header(out, &self.prefix, self.alg);
        let (salt, nonce) = random_salt_nonce()?;
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        let header = out
            .get(start..)
            .ok_or_else(|| err(KmsErrorKind::EncryptFailed, "header"))?;
        // Inline (stack) AAD: the same bytes as `frame::build_aad`, no heap buffer.
        let aad = frame::AadBuf::new(storage_key, header)?;
        aead::seal_append(
            self.alg,
            &self.key,
            &salt,
            nonce,
            aad.as_slice(),
            plaintext,
            out,
        )
    }

    fn decrypt(&self, storage_key: &[u8], stored: &[u8]) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let f = frame::parse(stored, self.prefix.len())?;
        let aad = frame::AadBuf::new(storage_key, f.header)?;
        aead::open(
            f.alg,
            &self.key,
            f.salt,
            f.nonce,
            aad.as_slice(),
            f.ciphertext,
        )
    }
}

/// Tunables of a [`KmsEnvelopeTransformer`].
#[derive(Clone, Debug)]
pub struct KmsEnvelopeOptions {
    /// How long a successful `Status` is trusted before the next write re-polls it
    /// (upstream polls every minute). A failed poll immediately revokes write
    /// eligibility until a later poll succeeds.
    pub status_ttl: Duration,
    /// Writes under one DEK seed before a fresh seed is generated and wrapped.
    pub dek_max_writes: u64,
    /// Unwrapped DEK seeds kept to avoid a KMS round-trip per read.
    pub dek_cache_capacity: usize,
    /// How long an unwrapped seed may serve reads before it must be re-unwrapped via
    /// KMS `Decrypt` (upstream: 1 h). [`Duration::ZERO`] disables the read cache.
    pub dek_cache_ttl: Duration,
    /// Longest a caller waits for a `Status` / `Encrypt` that another caller already
    /// has in flight (single-flight). Each waiter is bounded by its *own* deadline, so
    /// N callers queued behind a stalled plugin all fail within ~1× this bound, never
    /// N×. Set it to the plugin's RPC timeout (default: [`DEFAULT_KMS_WAIT_TIMEOUT`]).
    pub kms_wait_timeout: Duration,
}

/// Default [`KmsEnvelopeOptions::kms_wait_timeout`]: the KMS v2 call timeout.
pub const DEFAULT_KMS_WAIT_TIMEOUT: Duration = crate::kmsv2::DEFAULT_KMS_TIMEOUT;

impl Default for KmsEnvelopeOptions {
    fn default() -> Self {
        Self {
            status_ttl: Duration::from_secs(60),
            dek_max_writes: 1 << 32,
            dek_cache_capacity: 1024,
            dek_cache_ttl: Duration::from_secs(3600),
            kms_wait_timeout: DEFAULT_KMS_WAIT_TIMEOUT,
        }
    }
}

/// Counters of one KMS envelope transformer.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct KmsTransformerStats {
    /// DEK seeds generated and wrapped via KMS `Encrypt`.
    pub dek_generations: u64,
    /// KMS `Decrypt` calls (DEK cache misses and cold self-test unwraps).
    pub kms_decrypts: u64,
    /// Reads served from the unwrapped-seed cache.
    pub cache_hits: u64,
    /// KMS `Status` polls.
    pub status_polls: u64,
    /// `Encrypt` responses rejected because their `key_id` contradicted `Status`.
    pub key_id_mismatches: u64,
}

struct ActiveDek {
    seed: Arc<SecretKey>,
    key_id: Arc<str>,
    wrapped: Box<[u8]>,
    annotations: Annotations,
    writes: AtomicU64,
    /// `KmsState::cache_gen` the seed was generated under: a seed wrapped across a
    /// [`KmsEnvelopeTransformer::clear_dek_cache`] is never used afterwards.
    cache_gen: u64,
    /// Cache key for eviction tracking against [`DekCache`].
    cache_key: [u8; 32],
    /// Insertion timestamp for enforcing [`KmsEnvelopeOptions::dek_cache_ttl`].
    created_at: Instant,
}

/// Outcome of matching a candidate seed against the published state.
enum ActiveMatch {
    /// Usable: same key id as the published `current_key_id`, current cache
    /// generation, write budget left (this caller's write is already counted).
    Hit(Arc<ActiveDek>),
    /// The status key id the caller holds is no longer the published one: re-resolve.
    Stale,
    /// No usable seed for the published key id: wrap a new one.
    Miss,
}

/// Forced `Status` attempts of [`KmsEnvelopeTransformer::refresh_status`] (and write-path
/// status resolutions) whose reply was superseded — a cache reset, an invalidation, a
/// failed poll or a publication of a *different* key id happened while the call was in
/// flight — before giving up with a retryable [`KmsErrorKind::ProviderUnavailable`]. A
/// concurrent healthy publication of the **same** key id never supersedes a reply, so
/// steady writers with a short `status_ttl` cannot exhaust these attempts.
pub const MAX_STATUS_REFRESH_ATTEMPTS: u32 = 8;

#[cold]
#[inline(never)]
fn status_superseded() -> KmsError {
    err(
        KmsErrorKind::ProviderUnavailable,
        "kms status reply repeatedly superseded by a concurrent reset or invalidation",
    )
}

#[cold]
#[inline(never)]
fn dek_deadline() -> KmsError {
    err(
        KmsErrorKind::Timeout,
        "deadline expired obtaining a DEK seed",
    )
}

/// Upper bound on status / wrap rounds of one write besides its deadline (only reached
/// with an unbounded `kms_wait_timeout` under pathological churn).
const MAX_DEK_ATTEMPTS: u32 = 1024;

fn expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

/// Bounded, TTL'd cache of unwrapped seeds with FIFO eviction.
///
/// Every insertion is tagged with a fresh sequence number, in the map *and* in the
/// eviction queue. A queue entry only evicts the map entry carrying the same sequence
/// number, so a stale queue entry (left behind when an expired seed was dropped on
/// lookup) can never evict a freshly re-inserted seed, even at capacity 1.
struct DekCache {
    map: BTreeMap<[u8; 32], (Arc<SecretKey>, Instant, u64)>,
    order: VecDeque<([u8; 32], u64)>,
    next_seq: u64,
    cap: usize,
    ttl: Duration,
}

impl DekCache {
    fn new(cap: usize, ttl: Duration) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
            cap,
            ttl,
        }
    }

    fn get(&mut self, k: &[u8; 32], now: Instant) -> Option<Arc<SecretKey>> {
        let (seed, at, _) = self.map.get(k)?;
        if now.saturating_duration_since(*at) < self.ttl {
            return Some(Arc::clone(seed));
        }
        // Expired: dropped here; its queue entry goes stale (its sequence number no
        // longer matches anything) and is skipped or compacted away later.
        self.map.remove(k);
        self.compact_order();
        None
    }

    fn insert(&mut self, k: [u8; 32], seed: Arc<SecretKey>, now: Instant) {
        if self.cap == 0 || self.ttl.is_zero() {
            return;
        }
        if let Some(e) = self.map.get_mut(&k) {
            // Same wrapped seed re-unwrapped: refresh in place, keep its queue slot.
            e.0 = seed;
            e.1 = now;
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.map.insert(k, (seed, now, seq));
        self.order.push_back((k, seq));
        while self.map.len() > self.cap {
            let Some((old, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.2 == old_seq) {
                self.map.remove(&old);
            }
        }
        self.compact_order();
    }

    /// Keeps the eviction queue bounded: purges stale entries once they dominate it.
    fn compact_order(&mut self) {
        if self.order.len() > self.cap.saturating_mul(2).max(16) {
            let map = &self.map;
            self.order
                .retain(|(k, seq)| map.get(k).is_some_and(|e| e.2 == *seq));
        }
    }

    fn contains(&self, k: &[u8; 32]) -> bool {
        self.map.contains_key(k)
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

struct KmsState {
    /// Last key id reported by a successful `Status` (stale detection, and the key id
    /// every `Encrypt` response must match).
    current_key_id: Option<Arc<str>>,
    /// When the last successful `Status` was *requested*; `None` = writes must re-poll.
    status_at: Option<Instant>,
    active: Option<Arc<ActiveDek>>,
    cache: DekCache,
    /// Bumped by [`KmsEnvelopeTransformer::clear_dek_cache`]; an unwrap or wrap that
    /// started under an older generation never repopulates the cache.
    cache_gen: u64,
    /// Health revocations: advanced by every event that revokes write eligibility (a
    /// failed poll, [`KmsEnvelopeTransformer::invalidate_status`],
    /// [`KmsEnvelopeTransformer::clear_dek_cache`]) and by nothing else.
    revocations: u64,
    /// Key epoch: advanced by every health revocation (exactly when `revocations` is)
    /// **and** by every publication that changes `current_key_id` to a different key
    /// id — never by a healthy same-key republication. Two observations with an equal
    /// `key_epoch` therefore bracket an interval in which the provider stayed healthy
    /// on one key: an `A -> B -> A` switch is visible even though the key id is `A`
    /// at both ends. A [`StatusWitness`] is only valid while this is unchanged, and a
    /// `Status` reply is only published if it is unchanged since the call was issued.
    key_epoch: u64,
    /// Publication generation: advanced by **every** successful `Status`
    /// publication (same-key republications included) and by nothing else. A poll
    /// captures it under the state lock before issuing its RPC; a reply that names a
    /// *different* key id than the published one after the generation moved is a
    /// stale observation (the KMS was observed on the published key while the reply
    /// was in flight) and is never published — independent of when the provider
    /// actually read its key, unlike an issue-order sequence number.
    publish_gen: u64,
    stats: KmsTransformerStats,
}

impl KmsState {
    /// Revokes write eligibility: clears `status_at` and advances both the revocation
    /// count and the key epoch.
    fn revoke(&mut self) {
        self.status_at = None;
        self.revocations = self.revocations.wrapping_add(1);
        self.key_epoch = self.key_epoch.wrapping_add(1);
    }

    /// `true` when a published `current_key_id` is known and differs from `key_id`.
    fn is_key_stale(&self, key_id: &str) -> bool {
        self.current_key_id
            .as_deref()
            .is_some_and(|cur| cur != key_id)
    }
}

/// Unique identity of a [`KmsEnvelopeTransformer`] (matches a [`StatusWitness`] to the
/// provider that produced it).
static NEXT_PROVIDER_ID: AtomicU64 = AtomicU64::new(0);

/// The exact healthy publication a forced `Status` refresh produced: the provider, its
/// key id and the key epoch it was published under.
///
/// Rotation validates every refreshed provider's witness
/// ([`KmsEnvelopeTransformer::witness_current`]) when it opens its epoch (under the
/// writer-fence lock), again once every pre-epoch writer drained, before every
/// rewrite, and once the scan finished: the provider must **still** be healthy
/// (`status_at` set), its key epoch unchanged — no revocation (`Encrypt` key-id
/// mismatch, failed poll, cache reset) **and no key switch**, not even `A -> B -> A` —
/// and the published key id still `key_id`. A same-key republication by a write-path
/// poll keeps the witness valid (it changes neither health nor the key), so short
/// `status_ttl`s cannot starve rotation. Rotation decides "already current" against
/// `key_id` itself, never against whatever key id a revoked provider retained.
#[derive(Clone, Debug)]
pub(crate) struct StatusWitness {
    provider: u64,
    pub(crate) key_id: Arc<str>,
    key_epoch: u64,
}

/// What the "stale" flag of a decrypted value is judged against.
#[derive(Copy, Clone, Debug)]
pub(crate) enum StaleAgainst<'a> {
    /// The live published `current_key_id` (reads).
    Published,
    /// The exact key id each KMS provider's [`StatusWitness`] holds (rotation); a KMS
    /// provider without a witness counts every value as stale.
    Witnessed(&'a [StatusWitness]),
}

/// KMS v2 envelope provider (`k8s:enc:kms:v2:<name>:`, upstream on-disk format).
///
/// A locally generated 256-bit DEK seed is wrapped once by the [`KmsProvider`] and
/// cached; every write derives a one-time AES-256-GCM key from it (upstream
/// `HKDF_SHA256_XNONCE_AES_GCM_SEED`), so there is no KMS round-trip per write. The seed
/// is replaced when `Status` reports a new `key_id` or after
/// [`KmsEnvelopeOptions::dek_max_writes`] writes.
///
/// **Concurrency.** The state mutex is only held for short, I/O-free critical
/// sections; `Status`, `Encrypt` and `Decrypt` always run with it released. Status
/// polls on the write path and seed wraps are single-flight: one in-flight call, and
/// callers arriving meanwhile wait for *its* result bounded by their own
/// [`KmsEnvelopeOptions::kms_wait_timeout`] (never queued behind each other's full
/// timeouts). Forced [`KmsEnvelopeTransformer::refresh_status`] polls and cold unwraps
/// run concurrently, and warm reads / writes never wait for a slow plugin.
///
/// **Generations.** `clear_dek_cache`, status invalidation and `refresh_status` detach
/// the in-flight single-flight calls, so a caller arriving afterwards never joins a call
/// issued before them; and every seed a writer uses is re-checked, under the state
/// lock, against the *published* `current_key_id` and the current cache generation —
/// never only against the reply of the status call it happened to join. A writer that
/// registered after a rotation's fence therefore always encrypts under the key that
/// rotation refreshed (or a newer one).
pub struct KmsEnvelopeTransformer {
    /// Process-unique provider identity (see [`StatusWitness`]).
    id: u64,
    name: String,
    prefix: Box<[u8]>,
    provider: Arc<dyn KmsProvider>,
    opts: KmsEnvelopeOptions,
    state: Mutex<KmsState>,
    /// Concurrent-read snapshot of the active DEK (updated under `state` lock on wrap,
    /// key switch, invalidation, or eviction): avoids SHA-256 and `Mutex<KmsState>` on
    /// warm Secret reads matching the live DEK.
    fast_active: RwLock<Option<Arc<ActiveDek>>>,
    /// Cache hits served by `fast_active` without locking `state`.
    fast_cache_hits: AtomicU64,
    /// Write-path `Status` polls: `Some(witness)` = published, `None` = superseded.
    status_flight: Flight<Option<StatusWitness>>,
    wrap_flight: Flight<Arc<ActiveDek>>,
}

impl fmt::Debug for KmsEnvelopeTransformer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsEnvelopeTransformer")
            .field("name", &self.name)
            .field("opts", &self.opts)
            .field("current_key_id", &self.current_key_id())
            .finish_non_exhaustive()
    }
}

/// DEK cache key: SHA-256 over the source type, the length-delimited key id, wrapped
/// seed and every (sorted, length-delimited) annotation, so two wrapped seeds that
/// share `(key_id, ciphertext)` but differ in annotations never collide.
fn cache_key<'a>(
    ty: DekSourceType,
    key_id: &str,
    wrapped: &[u8],
    annotations: impl ExactSizeIterator<Item = (&'a str, &'a [u8])>,
) -> [u8; 32] {
    fn lp(ctx: &mut digest::Context, b: &[u8]) {
        ctx.update(&u64::try_from(b.len()).unwrap_or(u64::MAX).to_be_bytes());
        ctx.update(b);
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"rk-crypto-kms/dek-cache/v1\0");
    ctx.update(&ty.to_u64().to_be_bytes());
    lp(&mut ctx, key_id.as_bytes());
    lp(&mut ctx, wrapped);
    ctx.update(
        &u64::try_from(annotations.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for (k, v) in annotations {
        lp(&mut ctx, k.as_bytes());
        lp(&mut ctx, v);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn object_cache_key(o: &EncryptedObject<'_>) -> [u8; 32] {
    cache_key(
        o.dek_source_type,
        o.key_id,
        o.encrypted_dek_source,
        o.annotations.iter().copied(),
    )
}

fn lock_ignoring_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Validates an `Encrypt` response against the `Status` key id the wrap was issued
/// under (a lagging replica must not silently downgrade the KEK).
///
/// The key id is compared **first**, before the payload is validated, so a response
/// that is both malformed and from another key (e.g. wrong `key_id` + empty wrapped
/// seed) is always classified as a key-id mismatch.
fn check_encrypt_response(resp: &KmsEncryptResponse, expected: &str) -> Result<(), KmsError> {
    if resp.key_id != expected {
        return Err(err(
            KmsErrorKind::ProviderUnhealthy,
            "kms encrypt key_id differs from the status key_id; status invalidated",
        ));
    }
    check_key_id(&resp.key_id)?;
    check_dek_source(&resp.ciphertext)?;
    validate_annotations(
        resp.annotations
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice())),
    )
}

impl KmsEnvelopeTransformer {
    /// A provider named `name` (the EncryptionConfiguration KMS name) over `provider`.
    pub fn new(
        name: impl Into<String>,
        provider: Arc<dyn KmsProvider>,
        opts: KmsEnvelopeOptions,
    ) -> Result<Self, KmsError> {
        let name = name.into();
        frame::validate_name(&name)?;
        if opts.dek_max_writes == 0 {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "dek_max_writes must be > 0",
            ));
        }
        let prefix = frame::make_prefix(KMS_V2_PREFIX, &name);
        let cache = DekCache::new(opts.dek_cache_capacity, opts.dek_cache_ttl);
        Ok(Self {
            id: NEXT_PROVIDER_ID.fetch_add(1, Ordering::Relaxed),
            name,
            prefix,
            provider,
            opts,
            state: Mutex::new(KmsState {
                current_key_id: None,
                status_at: None,
                active: None,
                cache,
                cache_gen: 0,
                revocations: 0,
                key_epoch: 0,
                publish_gen: 0,
                stats: KmsTransformerStats::default(),
            }),
            fast_active: RwLock::new(None),
            fast_cache_hits: AtomicU64::new(0),
            status_flight: Flight::new(),
            wrap_flight: Flight::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, KmsState> {
        lock_ignoring_poison(&self.state)
    }

    /// Publishes or clears the concurrent-read `fast_active` slot. Caller must hold
    /// `self.state` (strict lock order: `state` -> `fast_active`).
    fn set_fast_active(&self, dek: Option<Arc<ActiveDek>>) {
        *self
            .fast_active
            .write()
            .unwrap_or_else(PoisonError::into_inner) = dek;
    }

    /// The `key_id` new writes use, as of the last successful `Status`.
    #[must_use]
    pub fn current_key_id(&self) -> Option<String> {
        self.lock().current_key_id.as_deref().map(str::to_owned)
    }

    /// `true` while a successful `Status` is cached and within its TTL (writes need no
    /// poll). A failed poll clears it immediately.
    #[must_use]
    pub fn write_eligible(&self) -> bool {
        self.fresh_key_id(Instant::now()).is_some()
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> KmsTransformerStats {
        let mut stats = self.lock().stats;
        stats.cache_hits = stats
            .cache_hits
            .saturating_add(self.fast_cache_hits.load(Ordering::Relaxed));
        stats
    }

    /// Forces a `Status` poll (health check / before rotation); returns the key id.
    /// On failure the cached healthy status is revoked at once.
    ///
    /// The poll is always *issued after* this call starts (it never adopts an older
    /// in-flight poll) and never waits behind another caller's poll: each attempt is
    /// bounded by the plugin's own RPC deadline only. The write path's in-flight poll
    /// is detached both on entry **and** atomically with publishing the refreshed
    /// status (under the state lock), so no write-path poll issued before the
    /// publication — even one started while this refresh was in flight — is joinable
    /// afterwards.
    ///
    /// Only a reply that was actually **published** is returned: when a
    /// [`KmsEnvelopeTransformer::clear_dek_cache`], an invalidation, a failed poll or a
    /// publication of a *different* key id superseded the reply while it was in flight
    /// (cache generation, revocation count or key epoch advanced) — or a concurrent
    /// `Status` call already published a different key id while this call was in flight
    /// (so an overlapping observation never silently overwrites another publication) — the
    /// poll is re-issued (at most [`MAX_STATUS_REFRESH_ATTEMPTS`] times, then a retryable
    /// `ProviderUnavailable`). A concurrent healthy write-path poll that republishes the
    /// **same** key id does not supersede it: the reply is published and returned on
    /// the same attempt. On `Ok(k)`, `k` was the published `current_key_id` when this
    /// call returned.
    pub fn refresh_status(&self) -> Result<String, KmsError> {
        self.refresh_status_key().map(|w| w.key_id.to_string())
    }

    /// [`KmsEnvelopeTransformer::refresh_status`] returning the exact healthy
    /// publication it produced.
    pub(crate) fn refresh_status_key(&self) -> Result<StatusWitness, KmsError> {
        self.status_flight.discard();
        for _ in 0..MAX_STATUS_REFRESH_ATTEMPTS {
            if let Some(w) = self.poll_status(true)? {
                return Ok(w);
            }
        }
        Err(status_superseded())
    }

    /// `true` while the publication `w` still stands: `w` is this provider's, status
    /// is healthy, the key epoch is unchanged (no revocation and no key switch — not
    /// even one that switched back — since `w` was published) and `w.key_id` is still
    /// the published `current_key_id`.
    pub(crate) fn witness_current(&self, w: &StatusWitness) -> bool {
        if w.provider != self.id {
            return false;
        }
        let st = self.lock();
        st.status_at.is_some()
            && st.key_epoch == w.key_epoch
            && st.current_key_id.as_deref() == Some(&*w.key_id)
    }

    /// Drops every unwrapped DEK seed (active and cached) and the cached status, as a
    /// restart would; the next write re-wraps and the next read re-unwraps via KMS. An
    /// unwrap, wrap or `Status` poll already in flight cannot repopulate the cache,
    /// re-establish write eligibility or hand its pre-reset seed to a caller arriving
    /// afterwards (in-flight calls are detached; such callers start fresh ones).
    pub fn clear_dek_cache(&self) {
        let mut st = self.lock();
        st.cache.clear();
        st.active = None;
        self.set_fast_active(None);
        st.cache_gen = st.cache_gen.wrapping_add(1);
        st.revoke();
        drop(st);
        self.wrap_flight.discard();
        self.status_flight.discard();
    }

    /// Revokes cached write eligibility and the active seed; the next write re-polls.
    /// Advances the revocation count and key epoch and detaches in-flight polls /
    /// wraps, so a `Status` poll issued before the failure can never publish (restore)
    /// healthy status afterwards.
    fn invalidate_status(&self, key_id_mismatch: bool) {
        let mut st = self.lock();
        if key_id_mismatch {
            st.stats.key_id_mismatches += 1;
        }
        st.active = None;
        self.set_fast_active(None);
        st.revoke();
        drop(st);
        self.status_flight.discard();
        self.wrap_flight.discard();
    }

    fn fresh_key_id(&self, now: Instant) -> Option<Arc<str>> {
        let st = self.lock();
        let fresh = st
            .status_at
            .is_some_and(|t| now.saturating_duration_since(t) < self.opts.status_ttl);
        if fresh {
            st.current_key_id.clone()
        } else {
            None
        }
    }

    /// One `Status` call with the state lock released.
    ///
    /// `Ok(Some(w))`: the reply was published (`current_key_id = w.key_id`, write
    /// eligibility). `Ok(None)`: superseded — the cache generation, the revocation
    /// count or the key epoch advanced while the call was in flight (cache reset,
    /// invalidation, failed poll, or a publication of a *different* key id); nothing
    /// was published and the caller must re-check the published state or re-poll. A
    /// concurrent healthy publication of the **same** key id leaves all three
    /// unchanged, so it never supersedes this reply (`status_at` keeps the later of the
    /// two request instants). A failure always revokes eligibility.
    ///
    /// **Ordering.** Each call captures `KmsState::publish_gen` before it is issued.
    /// If any publication landed while the call was in flight and its reply names a
    /// *different* key id than the published one, the reply is superseded as well
    /// (`Ok(None)`): the provider's key read and that publication raced, so the reply
    /// cannot be ordered after it and must never overwrite it — e.g. a forced poll that
    /// read `B`, then a writer that read `A` (even one issued *earlier*, whose provider
    /// read was delayed) republished `A` without moving the key epoch. A reply naming
    /// the published key id still publishes (same-key traffic never starves a refresh).
    ///
    /// A `forced` (refresh) publication also detaches the write path's in-flight poll
    /// while still holding the state lock, so a writer that observes the published
    /// status can never join a poll issued before it.
    fn poll_status(&self, forced: bool) -> Result<Option<StatusWitness>, KmsError> {
        let (start_publish_gen, asked_at, before) = {
            let mut st = self.lock();
            st.stats.status_polls += 1;
            (
                st.publish_gen,
                Instant::now(),
                (st.cache_gen, st.revocations, st.key_epoch),
            )
        };
        let res = self.provider.status().and_then(|s| s.check().map(|()| s));
        let mut st = self.lock();
        match res {
            Ok(s) => {
                if (st.cache_gen, st.revocations, st.key_epoch) != before {
                    return Ok(None);
                }
                // An observation disagreeing with a publication that landed while it
                // was in flight is stale: the caller must re-poll.
                if st.publish_gen != start_publish_gen
                    && st.current_key_id.as_deref() != Some(s.key_id.as_str())
                {
                    return Ok(None);
                }
                st.publish_gen = st.publish_gen.wrapping_add(1);
                // A different key id (or the first one) advances the key epoch; a
                // same-key republication keeps it.
                let kid = match st.current_key_id.take() {
                    Some(k) if *k == *s.key_id => k,
                    _ => {
                        st.key_epoch = st.key_epoch.wrapping_add(1);
                        self.set_fast_active(None);
                        Arc::from(s.key_id)
                    }
                };
                st.current_key_id = Some(Arc::clone(&kid));
                st.status_at = Some(st.status_at.map_or(asked_at, |t| t.max(asked_at)));
                if forced {
                    // Lock order: state -> flight slot (the flight never takes the
                    // state lock while holding its slot).
                    self.status_flight.discard();
                }
                Ok(Some(StatusWitness {
                    provider: self.id,
                    key_id: kid,
                    key_epoch: st.key_epoch,
                }))
            }
            Err(e) => {
                st.revoke();
                Err(e)
            }
        }
    }

    /// A published status key id, polling (single-flight, bounded by the caller's
    /// absolute `deadline`) when the cached status expired. A superseded reply is never
    /// returned: the published state is re-checked, then a fresh poll is joined / led.
    fn ensure_status(&self, deadline: Option<Instant>) -> Result<Arc<str>, KmsError> {
        for attempt in 0..MAX_STATUS_REFRESH_ATTEMPTS {
            if let Some(k) = self.fresh_key_id(Instant::now()) {
                return Ok(k);
            }
            if attempt > 0 && expired(deadline) {
                return Err(dek_deadline());
            }
            if let Some(w) = self
                .status_flight
                .run(deadline, || self.poll_status(false))?
            {
                return Ok(w.key_id);
            }
        }
        Err(status_superseded())
    }

    /// Matches `cand` (or, with `None`, the active seed) against the published state
    /// under the state lock: the status must still be **healthy** (`status_at` set — a
    /// failed poll, invalidation or cache reset since the caller's status resolution
    /// revokes it), `key_id` must still be the published `current_key_id`, the seed
    /// must be for that key and from the current cache generation, and its write budget
    /// must not be exhausted (this caller's write is counted on a hit). An unhealthy or
    /// changed status is [`ActiveMatch::Stale`]: the caller needs a fresh successful
    /// `Status` poll before it may write.
    fn match_active(&self, key_id: &str, cand: Option<&Arc<ActiveDek>>) -> ActiveMatch {
        let st = self.lock();
        if st.status_at.is_none() || st.current_key_id.as_deref() != Some(key_id) {
            return ActiveMatch::Stale;
        }
        let Some(a) = cand.or(st.active.as_ref()) else {
            return ActiveMatch::Miss;
        };
        if *a.key_id == *key_id
            && a.cache_gen == st.cache_gen
            && a.writes.fetch_add(1, Ordering::Relaxed) < self.opts.dek_max_writes
        {
            ActiveMatch::Hit(Arc::clone(a))
        } else {
            ActiveMatch::Miss
        }
    }

    /// The seed for one write, bounded by the caller's single absolute `deadline`
    /// across every status re-poll and re-wrap (the budget is never renewed).
    fn active_dek(&self, deadline: Option<Instant>) -> Result<Arc<ActiveDek>, KmsError> {
        for attempt in 0..MAX_DEK_ATTEMPTS {
            if attempt > 0 && expired(deadline) {
                return Err(dek_deadline());
            }
            let key_id = self.ensure_status(deadline)?;
            match self.match_active(&key_id, None) {
                ActiveMatch::Hit(d) => return Ok(d),
                ActiveMatch::Stale => continue,
                ActiveMatch::Miss => {}
            }
            // Single-flight wrap: one Encrypt at a time; callers arriving meanwhile
            // share its result, each bounded by its own remaining deadline. The shared
            // seed is re-validated against the *published* state before use: one that
            // is used up, for another key, or wrapped across a cache reset is retried
            // within the same deadline.
            let dek = self.wrap_flight.run(deadline, || self.wrap_seed(&key_id))?;
            if let ActiveMatch::Hit(d) = self.match_active(&key_id, Some(&dek)) {
                return Ok(d);
            }
        }
        Err(dek_deadline())
    }

    /// Generates and wraps a fresh seed under `key_id` (single-flight leader only).
    ///
    /// Any `Encrypt` protocol error or key-id mismatch — from the plugin client or
    /// from [`check_encrypt_response`] — revokes the cached healthy status, so the
    /// next attempt re-polls `Status` before trusting the plugin again.
    fn wrap_seed(&self, key_id: &Arc<str>) -> Result<Arc<ActiveDek>, KmsError> {
        let cache_epoch = self.lock().cache_gen;
        let seed = SecretKey::generate()?;
        let resp = match self.provider.encrypt(&random_uid()?, seed.expose()) {
            Ok(r) => r,
            Err(e) => {
                if e.kind() == KmsErrorKind::ProtocolError {
                    self.invalidate_status(false);
                }
                return Err(e);
            }
        };
        if let Err(e) = check_encrypt_response(&resp, key_id) {
            self.invalidate_status(resp.key_id != **key_id);
            return Err(e);
        }
        let seed = Arc::new(seed);
        let ck = cache_key(
            DekSourceType::HkdfSha256XNonceAesGcmSeed,
            &resp.key_id,
            &resp.ciphertext,
            resp.annotations
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice())),
        );
        let now = Instant::now();
        let dek = Arc::new(ActiveDek {
            seed: Arc::clone(&seed),
            key_id: Arc::clone(key_id),
            wrapped: resp.ciphertext.into_boxed_slice(),
            annotations: resp.annotations,
            // Every user (the leader included) counts itself in `match_active`.
            writes: AtomicU64::new(0),
            cache_gen: cache_epoch,
            cache_key: ck,
            created_at: now,
        });
        let mut st = self.lock();
        st.stats.dek_generations += 1;
        if st.cache_gen == cache_epoch && st.current_key_id.as_deref() == Some(&*dek.key_id) {
            st.cache.insert(ck, seed, now);
            st.active = Some(Arc::clone(&dek));
            if self.opts.dek_cache_capacity > 0 && !self.opts.dek_cache_ttl.is_zero() {
                self.set_fast_active(Some(Arc::clone(&dek)));
            }
        }
        Ok(dek)
    }

    fn encrypt_into(
        &self,
        storage_key: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), KmsError> {
        // One absolute deadline for the whole write: status re-polls and re-wraps
        // never renew the caller's `kms_wait_timeout` budget.
        let deadline = Instant::now().checked_add(self.opts.kms_wait_timeout);
        let dek = self.active_dek(deadline)?;
        // `encryptedData` (`info || nonce || ciphertext || tag`) is sealed straight
        // into `out` behind its field-1 header: no intermediate ciphertext buffer and
        // no second copy. The bytes equal `prefix || envelope::encode(..)`. The one
        // up-front reservation covers the whole envelope, so `out` is never
        // reallocated while it holds plaintext.
        let data_len = envelope::INFO_LEN + NONCE_LEN + plaintext.len() + TAG_LEN;
        out.reserve(
            self.prefix.len()
                + envelope::encoded_len_hint(data_len, &dek.key_id, &dek.wrapped, &dek.annotations),
        );
        let start = out.len();
        out.extend_from_slice(&self.prefix);
        envelope::put_data_field_header(out, data_len);
        let data_start = out.len();
        let sealed = envelope::seal_seed(&dek.seed, storage_key, plaintext, out).and_then(|()| {
            if out.len().checked_sub(data_start) == Some(data_len) {
                Ok(())
            } else {
                Err(err(KmsErrorKind::EncryptFailed, "sealed data length"))
            }
        });
        if let Err(e) = sealed {
            // A failed seal may leave plaintext in `out[data_start..]`: wipe it
            // before truncating, so none survives in `out`'s spare capacity.
            if let Some(tail) = out.get_mut(start..) {
                zeroize::Zeroize::zeroize(tail);
            }
            out.truncate(start);
            return Err(e);
        }
        envelope::encode_after_data(
            out,
            &dek.key_id,
            &dek.wrapped,
            &dek.annotations,
            DekSourceType::HkdfSha256XNonceAesGcmSeed,
        );
        Ok(())
    }

    /// Unwraps the object's DEK source via KMS `Decrypt` (state lock released).
    fn unwrap_seed(&self, o: &EncryptedObject<'_>) -> Result<Arc<SecretKey>, KmsError> {
        let annotations = o.annotations_map();
        self.lock().stats.kms_decrypts += 1;
        let pt = self.provider.decrypt(
            &random_uid()?,
            o.encrypted_dek_source,
            o.key_id,
            &annotations,
        )?;
        let seed = SecretKey::from_slice(&pt).map_err(|_err| {
            err(
                KmsErrorKind::ProtocolError,
                "kms decrypt returned a DEK source that is not 32 bytes",
            )
        })?;
        Ok(Arc::new(seed))
    }

    /// Lock-free / shared-read fast path for envelopes matching the active DEK: avoids
    /// computing SHA-256 and avoids taking `Mutex<KmsState>` on warm Secret reads.
    /// Returns `Some(seed)` only when `fast_active` matches byte-for-byte, is within
    /// `dek_cache_ttl`, and matches the published `current_key_id` (not stale).
    fn fast_active_seed(&self, o: &EncryptedObject<'_>) -> Option<Arc<SecretKey>> {
        if o.dek_source_type != DekSourceType::HkdfSha256XNonceAesGcmSeed {
            return None;
        }
        let guard = self
            .fast_active
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let active = guard.as_ref()?;
        if o.key_id != &*active.key_id
            || o.encrypted_dek_source != &*active.wrapped
            || o.annotations.len() != active.annotations.len()
        {
            return None;
        }
        if !o
            .annotations
            .iter()
            .zip(active.annotations.iter())
            .all(|(&(ok, ov), (ak, av))| ok == ak.as_str() && ov == av.as_slice())
        {
            return None;
        }
        if Instant::now().saturating_duration_since(active.created_at) >= self.opts.dek_cache_ttl {
            return None;
        }
        self.fast_cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(Arc::clone(&active.seed))
    }

    /// Looks up (or unwraps and caches) the DEK seed for `o`, and in the same state
    /// lock acquisition checks whether `o.key_id` is stale against the live published
    /// `current_key_id` (halving mutex acquisitions per warm Secret read).
    fn seed_for(&self, o: &EncryptedObject<'_>) -> Result<(Arc<SecretKey>, bool), KmsError> {
        if let Some(seed) = self.fast_active_seed(o) {
            return Ok((seed, false));
        }
        let ck = object_cache_key(o);
        let cache_epoch = {
            let mut st = self.lock();
            if let Some(seed) = st.cache.get(&ck, Instant::now()) {
                st.stats.cache_hits += 1;
                let key_stale = st.is_key_stale(o.key_id);
                return Ok((seed, key_stale));
            }
            st.cache_gen
        };
        let seed = self.unwrap_seed(o)?;
        let mut st = self.lock();
        if st.cache_gen == cache_epoch {
            st.cache.insert(ck, Arc::clone(&seed), Instant::now());
            if st
                .active
                .as_ref()
                .is_some_and(|a| !st.cache.contains(&a.cache_key))
            {
                self.set_fast_active(None);
            }
        }
        let key_stale = st.is_key_stale(o.key_id);
        Ok((seed, key_stale))
    }

    /// Decrypts an upstream envelope; `cold` bypasses the DEK cache entirely (no
    /// lookup, no insert) so the plugin's `Decrypt` is really exercised.
    ///
    /// `against` selects the key id staleness is judged by: the live published one, or
    /// (rotation) the exact key id this provider's witness holds.
    fn decrypt_inner(
        &self,
        storage_key: &[u8],
        stored: &[u8],
        cold: bool,
        against: StaleAgainst<'_>,
    ) -> Result<(Zeroizing<Vec<u8>>, bool), KmsError> {
        let body = stored.get(self.prefix.len()..).ok_or_else(|| {
            err(
                KmsErrorKind::CorruptEnvelope,
                "value shorter than its prefix",
            )
        })?;
        let o = envelope::decode(body)?;
        let (seed, published_key_stale) = if cold {
            let seed = self.unwrap_seed(&o)?;
            let key_stale =
                matches!(against, StaleAgainst::Published) && self.lock().is_key_stale(o.key_id);
            (seed, key_stale)
        } else {
            self.seed_for(&o)?
        };
        let plain = envelope::open_data(o.dek_source_type, &seed, storage_key, o.encrypted_data)?;
        let stale = o.dek_source_type != DekSourceType::HkdfSha256XNonceAesGcmSeed
            || match against {
                StaleAgainst::Published => published_key_stale,
                StaleAgainst::Witnessed(ws) => ws
                    .iter()
                    .find(|w| w.provider == self.id)
                    .is_none_or(|w| *w.key_id != *o.key_id),
            };
        Ok((plain, stale))
    }

    /// Startup / reload gate for this provider: encrypts a probe for `storage_key`
    /// (polling `Status` and wrapping a seed via `Encrypt` as needed) and then decrypts
    /// it **cold**, calling the plugin's `Decrypt` on the exact wrapped seed, key id and
    /// annotations `Encrypt` returned. A plugin whose `Decrypt` is broken or
    /// unauthorized fails here even when a warm DEK cache would mask it.
    pub fn self_test_cold(&self, storage_key: &[u8], probe: &[u8]) -> Result<(), KmsError> {
        let mut stored = Vec::new();
        self.encrypt_into(storage_key, probe, &mut stored)?;
        let (back, stale) =
            self.decrypt_inner(storage_key, &stored, true, StaleAgainst::Published)?;
        if back.as_slice() != probe || stale {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "kms self-test cold round trip mismatch",
            ));
        }
        Ok(())
    }
}

/// One provider of a [`TransformerChain`] (static enum dispatch, AGENTS.md template 6).
#[derive(Debug)]
pub enum Transformer {
    /// Plaintext passthrough. Only ever used when explicitly configured; reads match it
    /// only for values without any `k8s:enc:` prefix, and it refuses to write plaintext
    /// that starts with `k8s:enc:`.
    Identity,
    /// Local static-key AEAD.
    Aead(LocalAeadTransformer),
    /// KMS v2 envelope.
    Kms(Box<KmsEnvelopeTransformer>),
}

impl Transformer {
    /// Explicit identity provider.
    #[must_use]
    pub fn identity() -> Self {
        Self::Identity
    }

    /// Local static-key AEAD provider.
    pub fn aead(
        name: impl Into<String>,
        alg: AeadAlgorithm,
        key: SecretKey,
    ) -> Result<Self, KmsError> {
        LocalAeadTransformer::new(name, alg, key).map(Self::Aead)
    }

    /// KMS v2 envelope provider.
    pub fn kms(
        name: impl Into<String>,
        provider: Arc<dyn KmsProvider>,
        opts: KmsEnvelopeOptions,
    ) -> Result<Self, KmsError> {
        KmsEnvelopeTransformer::new(name, provider, opts).map(|t| Self::Kms(Box::new(t)))
    }

    /// Provider name (`"identity"` for identity).
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Identity => "identity",
            Self::Aead(t) => &t.name,
            Self::Kms(t) => &t.name,
        }
    }

    /// Stored-value prefix (empty for identity).
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        match self {
            Self::Identity => &[],
            Self::Aead(t) => &t.prefix,
            Self::Kms(t) => &t.prefix,
        }
    }

    /// `true` for [`Transformer::Identity`].
    #[must_use]
    pub fn is_identity(&self) -> bool {
        matches!(self, Self::Identity)
    }

    /// The KMS envelope transformer, if this is one.
    #[must_use]
    pub fn as_kms(&self) -> Option<&KmsEnvelopeTransformer> {
        match self {
            Self::Kms(t) => Some(t.as_ref()),
            Self::Identity | Self::Aead(_) => None,
        }
    }

    fn encrypt_into(
        &self,
        storage_key: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), KmsError> {
        match self {
            Self::Identity => {
                check_not_reserved(plaintext)?;
                out.extend_from_slice(plaintext);
                Ok(())
            }
            Self::Aead(t) => t.encrypt_into(storage_key, plaintext, out),
            Self::Kms(t) => t.encrypt_into(storage_key, plaintext, out),
        }
    }

    fn decrypt(
        &self,
        storage_key: &[u8],
        stored: &[u8],
        against: StaleAgainst<'_>,
    ) -> Result<(Zeroizing<Vec<u8>>, bool), KmsError> {
        match self {
            Self::Identity => Err(err(KmsErrorKind::UnknownPrefix, "identity cannot decrypt")),
            Self::Aead(t) => t.decrypt(storage_key, stored).map(|p| (p, false)),
            Self::Kms(t) => t.decrypt_inner(storage_key, stored, false, against),
        }
    }
}

/// Plaintext read back through a [`TransformerChain`].
///
/// `Debug` prints only the value's length, never its bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct Decrypted {
    /// The plaintext value.
    pub value: Bytes,
    /// `true` when the value was not written by the chain's current write provider and
    /// key (rotation should rewrite it).
    pub stale: bool,
}

impl fmt::Debug for Decrypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decrypted")
            .field("value_len", &self.value.len())
            .field("stale", &self.stale)
            .finish_non_exhaustive()
    }
}

/// Ordered providers for one resource prefix: the first encrypts every write; reads
/// dispatch strictly by stored prefix, failing closed on anything unrecognized.
#[derive(Debug)]
pub struct TransformerChain {
    providers: Box<[Transformer]>,
}

impl TransformerChain {
    /// A chain; `providers[0]` encrypts writes. Prefixes (names) must be unique and
    /// identity may appear at most once.
    pub fn new(providers: Vec<Transformer>) -> Result<Self, KmsError> {
        if providers.is_empty() {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "a transformer chain needs at least one provider",
            ));
        }
        for (i, a) in providers.iter().enumerate() {
            for b in providers.iter().skip(i + 1) {
                if a.prefix() == b.prefix() {
                    return Err(err(
                        KmsErrorKind::InvalidConfig,
                        "duplicate provider in transformer chain",
                    ));
                }
            }
        }
        Ok(Self {
            providers: providers.into_boxed_slice(),
        })
    }

    /// A single-provider chain.
    pub fn single(provider: Transformer) -> Self {
        Self {
            providers: Box::new([provider]),
        }
    }

    /// Providers in order.
    #[must_use]
    pub fn providers(&self) -> &[Transformer] {
        &self.providers
    }

    /// The provider that encrypts writes.
    #[must_use]
    pub fn write_transformer(&self) -> &Transformer {
        // `new`/`single` guarantee at least one provider; the fallback is unreachable.
        static IDENTITY: Transformer = Transformer::Identity;
        self.providers.first().unwrap_or(&IDENTITY)
    }

    fn first(&self) -> Result<&Transformer, KmsError> {
        // Never the identity fallback of `write_transformer`: an empty chain fails closed.
        self.providers
            .first()
            .ok_or_else(|| err(KmsErrorKind::InvalidConfig, "empty transformer chain"))
    }

    /// Encrypts `plaintext` for `storage_key` with the write provider. Identity returns
    /// the value itself but refuses plaintext starting with `k8s:enc:`.
    pub fn encrypt(&self, storage_key: &[u8], plaintext: &Bytes) -> Result<Bytes, KmsError> {
        let t = self.first()?;
        if t.is_identity() {
            check_not_reserved(plaintext)?;
            return Ok(plaintext.clone());
        }
        let mut out = Vec::new();
        t.encrypt_into(storage_key, plaintext, &mut out)?;
        Ok(Bytes::from(out))
    }

    /// [`TransformerChain::encrypt`] from a borrowed (e.g. zeroizing) buffer.
    pub(crate) fn encrypt_slice(
        &self,
        storage_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Bytes, KmsError> {
        let mut out = Vec::new();
        self.first()?
            .encrypt_into(storage_key, plaintext, &mut out)?;
        Ok(Bytes::from(out))
    }

    /// Decrypts a stored value, dispatching by its prefix.
    ///
    /// * a configured provider's prefix → that provider (its errors are final; there is
    ///   no fallback to another provider or to identity);
    /// * any other `k8s:enc:` prefix → [`KmsErrorKind::UnknownPrefix`];
    /// * no `k8s:enc:` prefix → plaintext only if identity is configured, otherwise
    ///   [`KmsErrorKind::UnencryptedValue`].
    pub fn decrypt(&self, storage_key: &[u8], stored: &Bytes) -> Result<Decrypted, KmsError> {
        match self.route(storage_key, stored, StaleAgainst::Published)? {
            Routed::Plain { stale } => Ok(Decrypted {
                value: stored.clone(),
                stale,
            }),
            Routed::Decrypted { mut plain, stale } => Ok(Decrypted {
                value: Bytes::from(core::mem::take(&mut *plain)),
                stale,
            }),
        }
    }

    /// Decrypts `stored` when it carries an encrypted envelope; returns `Ok(None)` when
    /// `stored` is plaintext accepted as-is by an `identity` provider in the chain.
    pub(crate) fn decrypt_if_encrypted(
        &self,
        storage_key: &[u8],
        stored: &[u8],
    ) -> Result<Option<Bytes>, KmsError> {
        match self.route(storage_key, stored, StaleAgainst::Published)? {
            Routed::Plain { .. } => Ok(None),
            Routed::Decrypted { mut plain, .. } => {
                Ok(Some(Bytes::from(core::mem::take(&mut *plain))))
            }
        }
    }

    /// Decrypt into a zeroize-on-drop buffer (rotation temporaries). Staleness of a
    /// KMS value is judged against the exact key id of its provider's rotation
    /// `witnesses` (never a revoked provider's retained `current_key_id`); a KMS
    /// provider without a witness counts every value as stale.
    pub(crate) fn decrypt_witnessed(
        &self,
        storage_key: &[u8],
        stored: &[u8],
        witnesses: &[StatusWitness],
    ) -> Result<(Zeroizing<Vec<u8>>, bool), KmsError> {
        match self.route(storage_key, stored, StaleAgainst::Witnessed(witnesses))? {
            Routed::Plain { stale } => {
                let mut v = Zeroizing::new(Vec::with_capacity(stored.len()));
                v.extend_from_slice(stored);
                Ok((v, stale))
            }
            Routed::Decrypted { plain, stale } => Ok((plain, stale)),
        }
    }

    fn route(
        &self,
        storage_key: &[u8],
        stored: &[u8],
        against: StaleAgainst<'_>,
    ) -> Result<Routed, KmsError> {
        let mut identity_at = None;
        for (i, t) in self.providers.iter().enumerate() {
            if t.is_identity() {
                identity_at = Some(i);
                continue;
            }
            if stored.starts_with(t.prefix()) {
                let (plain, key_stale) = t.decrypt(storage_key, stored, against)?;
                return Ok(Routed::Decrypted {
                    plain,
                    stale: i != 0 || key_stale,
                });
            }
        }
        if stored.starts_with(ENC_PREFIX_ROOT) {
            return Err(err(
                KmsErrorKind::UnknownPrefix,
                "stored value names a provider that is not configured",
            ));
        }
        match identity_at {
            Some(i) => Ok(Routed::Plain { stale: i != 0 }),
            None => Err(err(
                KmsErrorKind::UnencryptedValue,
                "plaintext value under an encrypted resource and no identity provider",
            )),
        }
    }

    /// Polls `Status` on every KMS provider (fails closed on the first failure).
    pub fn refresh_status(&self) -> Result<(), KmsError> {
        self.refresh_status_keys(&mut Vec::new())
    }

    /// [`TransformerChain::refresh_status`], appending each KMS provider's healthy
    /// publication witness (provider order) to `out`.
    pub(crate) fn refresh_status_keys(&self, out: &mut Vec<StatusWitness>) -> Result<(), KmsError> {
        for t in &self.providers {
            if let Some(k) = t.as_kms() {
                out.push(k.refresh_status_key()?);
            }
        }
        Ok(())
    }

    /// `true` while every KMS provider's publication still matches the next witness
    /// of `keys` (as appended by [`TransformerChain::refresh_status_keys`]): same
    /// provider, healthy, same key epoch (no revocation, no key switch), same key id.
    pub(crate) fn status_keys_current<'a>(
        &self,
        keys: &mut impl Iterator<Item = &'a StatusWitness>,
    ) -> bool {
        self.providers
            .iter()
            .filter_map(Transformer::as_kms)
            .all(|k| keys.next().is_some_and(|w| k.witness_current(w)))
    }

    /// Drops every cached DEK seed of every KMS provider.
    pub fn clear_dek_caches(&self) {
        for t in &self.providers {
            if let Some(k) = t.as_kms() {
                k.clear_dek_cache();
            }
        }
    }
}

enum Routed {
    Plain {
        stale: bool,
    },
    Decrypted {
        plain: Zeroizing<Vec<u8>>,
        stale: bool,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::envelope::Annotations;
    use crate::kms::{KmsStatus, LocalKms};

    /// A [`LocalKms`] whose `Status` can be broken on demand.
    struct Flaky {
        inner: LocalKms,
        status_broken: AtomicBool,
    }

    impl KmsProvider for Flaky {
        fn status(&self) -> Result<KmsStatus, KmsError> {
            if self.status_broken.load(Ordering::SeqCst) {
                return Err(err(KmsErrorKind::ProviderUnavailable, "status down"));
            }
            self.inner.status()
        }

        fn encrypt(&self, uid: &str, pt: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
            self.inner.encrypt(uid, pt)
        }

        fn decrypt(
            &self,
            uid: &str,
            ct: &[u8],
            key_id: &str,
            ann: &Annotations,
        ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
            self.inner.decrypt(uid, ct, key_id, ann)
        }
    }

    /// FNV-1a 64 (golden digests).
    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    /// Golden: complete rk-aead v1 stored values (prefix, frame header, salt, nonce,
    /// ciphertext, tag) for a fixed key, salt and nonce under both algorithms, built
    /// with exactly the steps of [`LocalAeadTransformer::encrypt_into`] (whose salt /
    /// nonce come from the CSPRNG). The production read path must open each one, so
    /// the AAD it rebuilds matches byte for byte. F-038: the full stored bytes
    /// are pinned in `src/testdata/rk_aead_v1_frames.hex` (captured from the
    /// wave5 tip); key, salt and nonce are fixed synthetic test values, never
    /// real key material.
    fn golden_rk_aead_v1_frames() -> Vec<u8> {
        let key = SecretKey::from_bytes([0x3C; 32]);
        let storage_key: &[u8] = b"/registry/secrets/default/golden";
        let plaintext: &[u8] = b"k8s\0golden-secret-payload";
        let mut all = Vec::new();
        for (alg, name) in [
            (AeadAlgorithm::Aes256Gcm, "golden-aes"),
            (AeadAlgorithm::ChaCha20Poly1305, "golden-chacha"),
        ] {
            let prefix = frame::make_prefix(LOCAL_AEAD_V1_PREFIX, name);
            let salt = [0x44u8; SALT_LEN];
            let nonce = [0x55u8; NONCE_LEN];
            let mut stored = Vec::new();
            frame::write_header(&mut stored, &prefix, alg);
            stored.extend_from_slice(&salt);
            stored.extend_from_slice(&nonce);
            let aad = frame::build_aad(storage_key, &stored).unwrap();
            aead::seal_append(alg, &key, &salt, nonce, &aad, plaintext, &mut stored).unwrap();
            assert_eq!(
                stored.len(),
                prefix.len() + FRAME_OVERHEAD + plaintext.len()
            );
            let t = LocalAeadTransformer::new(name, alg, key.clone()).unwrap();
            assert_eq!(
                t.decrypt(storage_key, &stored).unwrap().as_slice(),
                plaintext
            );
            all.extend_from_slice(&stored);
        }
        all
    }

    const RK_AEAD_V1_FIXTURE: &str = "src/testdata/rk_aead_v1_frames.hex";

    #[test]
    fn golden_rk_aead_v1_frame_bytes() {
        let all = golden_rk_aead_v1_frames();
        crate::golden_fixture::assert_golden(
            &format!("rk-aead v1 frames (fnv1a64 {:#018x})", fnv1a64(&all)),
            include_str!("testdata/rk_aead_v1_frames.hex"),
            &all,
        );
    }

    /// Regenerates [`RK_AEAD_V1_FIXTURE`] (a deliberate format change only).
    #[test]
    #[ignore = "regenerates the golden fixture; run deliberately"]
    fn regenerate_rk_aead_v1_frames_fixture() {
        crate::golden_fixture::regenerate(
            &format!("{}/{RK_AEAD_V1_FIXTURE}", env!("CARGO_MANIFEST_DIR")),
            "F-038 golden: rk-aead v1 stored values, AES-256-GCM then ChaCha20-Poly1305 \
             (transformer::tests::golden_rk_aead_v1_frames); regenerate: cargo test -p \
             rk-crypto-kms --lib regenerate_rk_aead_v1_frames_fixture -- --ignored",
            &golden_rk_aead_v1_frames(),
        );
    }

    /// crate-perf: the KMS write path seals `encryptedData` straight into the output
    /// buffer. Every stored value (appended after existing bytes, payloads crossing
    /// the 1- / 2- / 3-byte length-varint boundaries) must equal the reference
    /// `prefix || envelope::encode(..)` of its own decoded fields, carry exactly the
    /// announced `encryptedData` length, and open under the production read path.
    #[test]
    fn kms_in_place_seal_matches_reference_encode() {
        let provider: Arc<dyn KmsProvider> = Arc::new(
            LocalKms::new(
                "key-v1",
                SecretKey::from_bytes([9; 32]),
                AeadAlgorithm::Aes256Gcm,
            )
            .unwrap(),
        );
        let t = KmsEnvelopeTransformer::new("eq", provider, KmsEnvelopeOptions::default()).unwrap();
        let storage_key: &[u8] = b"/registry/secrets/ns/eq";
        for len in [
            0usize, 1, 15, 16, 67, 68, 127, 128, 4096, 16_323, 16_324, 70_000,
        ] {
            let plaintext = vec![0xA5u8; len];
            let mut out = b"keep".to_vec();
            t.encrypt_into(storage_key, &plaintext, &mut out).unwrap();
            assert_eq!(&out[..4], b"keep");
            let stored = &out[4..];
            assert!(stored.starts_with(&t.prefix));
            let o = envelope::decode(&stored[t.prefix.len()..]).unwrap();
            assert_eq!(
                o.encrypted_data.len(),
                envelope::INFO_LEN + NONCE_LEN + len + TAG_LEN
            );
            let mut reference = t.prefix.to_vec();
            envelope::encode(
                &mut reference,
                o.encrypted_data,
                o.key_id,
                o.encrypted_dek_source,
                &o.annotations_map(),
                o.dek_source_type,
            );
            assert_eq!(stored, reference.as_slice(), "len {len}");
            let (plain, stale) = t
                .decrypt_inner(storage_key, stored, true, StaleAgainst::Published)
                .unwrap();
            assert_eq!(plain.as_slice(), plaintext.as_slice());
            assert!(!stale);
        }
    }

    /// Astra R4 P1-3: a write-path leader publishes a healthy `Status` (and installs a
    /// seed); before its follower matches the seed, a concurrent forced poll fails,
    /// revoking health while `current_key_id` and the active seed stay. The follower —
    /// holding the key id the leader's flight handed it — must be rejected (`Stale`:
    /// re-poll), and no write may succeed until a fresh `Status` poll succeeds.
    #[test]
    fn failed_status_poll_revokes_a_followers_seed_match() {
        let plugin = Arc::new(Flaky {
            inner: LocalKms::new(
                "key-1",
                SecretKey::from_bytes([7; 32]),
                AeadAlgorithm::Aes256Gcm,
            )
            .unwrap(),
            status_broken: AtomicBool::new(false),
        });
        let t = KmsEnvelopeTransformer::new(
            "kms1",
            Arc::clone(&plugin) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions {
                status_ttl: Duration::ZERO,
                ..KmsEnvelopeOptions::default()
            },
        )
        .unwrap();
        let key = b"/registry/secrets/ns/a";
        let mut out = Vec::new();
        t.encrypt_into(key, b"v1", &mut out).unwrap();
        // What the leader's flight hands its followers: the published key id.
        let joined = t.lock().current_key_id.clone().unwrap();
        assert!(matches!(t.match_active(&joined, None), ActiveMatch::Hit(_)));

        // A concurrent forced poll fails: health revoked, key id + seed retained.
        plugin.status_broken.store(true, Ordering::SeqCst);
        assert!(t.refresh_status().is_err());
        {
            let st = t.lock();
            assert!(st.status_at.is_none());
            assert_eq!(st.current_key_id.as_deref(), Some("key-1"));
            assert!(st.active.is_some(), "a failed poll keeps the seed");
        }
        assert!(
            matches!(t.match_active(&joined, None), ActiveMatch::Stale),
            "a follower must not reuse the seed after a failed poll"
        );
        let mut out = Vec::new();
        assert_eq!(
            t.encrypt_into(key, b"v2", &mut out).unwrap_err().kind(),
            KmsErrorKind::ProviderUnavailable,
            "no write without a fresh successful Status"
        );

        // A fresh successful poll restores eligibility for the same seed.
        plugin.status_broken.store(false, Ordering::SeqCst);
        t.encrypt_into(key, b"v3", &mut out).unwrap();
        assert_eq!(t.stats().dek_generations, 1);
    }

    /// Astra R4 P1-2 (unit): a refresh witness is invalidated by an `Encrypt` key-id
    /// mismatch even though `current_key_id` is retained, and survives a same-key
    /// republication by a write-path poll.
    #[test]
    fn status_witness_tracks_health_revocations() {
        let plugin = Arc::new(Flaky {
            inner: LocalKms::new(
                "key-1",
                SecretKey::from_bytes([7; 32]),
                AeadAlgorithm::Aes256Gcm,
            )
            .unwrap(),
            status_broken: AtomicBool::new(false),
        });
        let t = KmsEnvelopeTransformer::new(
            "kms1",
            Arc::clone(&plugin) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions {
                status_ttl: Duration::ZERO,
                ..KmsEnvelopeOptions::default()
            },
        )
        .unwrap();
        let w = t.refresh_status_key().unwrap();
        assert!(t.witness_current(&w));
        // A write-path poll republishes the same key: the witness still stands.
        let mut out = Vec::new();
        t.encrypt_into(b"/registry/secrets/ns/a", b"v", &mut out)
            .unwrap();
        assert!(t.witness_current(&w));
        // An Encrypt key-id mismatch revokes it (key id retained).
        t.invalidate_status(true);
        assert_eq!(t.current_key_id().as_deref(), Some("key-1"));
        assert!(!t.witness_current(&w));
        // A fresh refresh yields a new, valid witness.
        let w2 = t.refresh_status_key().unwrap();
        assert!(t.witness_current(&w2) && !t.witness_current(&w));
    }

    /// Astra R5 P1-2 (unit): a healthy key switch advances the key epoch. A witness for
    /// key-1 is invalid after key-1 -> key-2 -> key-1 — although the published key id
    /// is key-1 again and no revocation happened — while same-key republications by
    /// write-path polls keep a witness valid. Witnesses never match another provider.
    #[test]
    fn status_witness_tracks_key_switches() {
        let kms = Arc::new(
            LocalKms::new(
                "key-1",
                SecretKey::from_bytes([7; 32]),
                AeadAlgorithm::Aes256Gcm,
            )
            .unwrap(),
        );
        let opts = KmsEnvelopeOptions {
            status_ttl: Duration::ZERO,
            ..KmsEnvelopeOptions::default()
        };
        let t = KmsEnvelopeTransformer::new(
            "kms1",
            Arc::clone(&kms) as Arc<dyn KmsProvider>,
            opts.clone(),
        )
        .unwrap();
        let write = |t: &KmsEnvelopeTransformer| {
            let mut out = Vec::new();
            t.encrypt_into(b"/registry/secrets/ns/a", b"v", &mut out)
                .unwrap();
        };
        let w = t.refresh_status_key().unwrap();
        write(&t); // same-key republication
        assert!(t.witness_current(&w));

        kms.add_key("key-2", SecretKey::from_bytes([8; 32]))
            .unwrap();
        kms.set_primary("key-2").unwrap();
        write(&t); // publishes key-2
        assert!(!t.witness_current(&w));
        kms.set_primary("key-1").unwrap();
        write(&t); // publishes key-1 again
        {
            let st = t.lock();
            assert_eq!(st.current_key_id.as_deref(), Some("key-1"));
            assert!(st.status_at.is_some());
            assert_eq!(st.revocations, 0, "healthy switches only");
        }
        assert!(
            !t.witness_current(&w),
            "A -> B -> A must invalidate the witness"
        );

        let w2 = t.refresh_status_key().unwrap();
        for _ in 0..3 {
            write(&t);
        }
        assert!(t.witness_current(&w2));
        let other =
            KmsEnvelopeTransformer::new("kms2", Arc::clone(&kms) as Arc<dyn KmsProvider>, opts)
                .unwrap();
        let w3 = other.refresh_status_key().unwrap();
        assert!(!t.witness_current(&w3) && !other.witness_current(&w2));
    }

    /// Folded `current_key_id` stale check in `seed_for` preserves exact stale-marker
    /// semantics on both warm cache hits and cold/cache-miss unwraps.
    #[test]
    fn decrypt_inner_folded_stale_check_matches_published_and_witnessed() {
        let kms = Arc::new(
            LocalKms::new(
                "key-1",
                SecretKey::from_bytes([0x19; 32]),
                AeadAlgorithm::Aes256Gcm,
            )
            .unwrap(),
        );
        let t = KmsEnvelopeTransformer::new(
            "kms-stale",
            Arc::clone(&kms) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let storage_key = b"/registry/secrets/ns/s";
        let mut stored = Vec::new();
        t.encrypt_into(storage_key, b"payload", &mut stored)
            .unwrap();

        // Warm cache hit under matching published key -> not stale.
        let (pt, stale) = t
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"payload");
        assert!(!stale);
        assert_eq!(t.stats().cache_hits, 1);

        // Rotate primary key and refresh status -> warm cache hit now reports stale.
        kms.add_key("key-2", SecretKey::from_bytes([0x2A; 32]))
            .unwrap();
        kms.set_primary("key-2").unwrap();
        let w2 = t.refresh_status_key().unwrap();
        let (pt, stale) = t
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"payload");
        assert!(stale);
        assert_eq!(t.stats().cache_hits, 2);

        // Cache miss after clear_dek_cache also reports stale against published key-2.
        t.clear_dek_cache();
        let (pt, stale) = t
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"payload");
        assert!(stale);

        // Witnessed stale check compares against witness key_id directly.
        let (_, stale_w) = t
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Witnessed(&[w2]))
            .unwrap();
        assert!(stale_w);

        // Fresh reader with no published current_key_id yet -> Published reports not stale.
        let fresh = KmsEnvelopeTransformer::new(
            "kms-stale",
            Arc::clone(&kms) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let (pt, stale) = fresh
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"payload");
        assert!(!stale);
    }

    #[test]
    fn fast_active_read_path_hits_and_invalidates_on_key_switch_or_clear() {
        let kms = Arc::new(
            LocalKms::new(
                "key-1",
                SecretKey::from_bytes([0x11; 32]),
                AeadAlgorithm::Aes256Gcm,
            )
            .unwrap(),
        );
        let t = KmsEnvelopeTransformer::new(
            "kms-fast",
            Arc::clone(&kms) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let storage_key = b"/registry/secrets/default/fast";
        let mut stored = Vec::new();
        t.encrypt_into(storage_key, b"hello", &mut stored).unwrap();

        // Warm read must hit `fast_active` without locking `state` or running SHA-256.
        let (pt, stale) = t
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"hello");
        assert!(!stale);
        assert_eq!(t.fast_cache_hits.load(Ordering::Relaxed), 1);
        assert_eq!(t.stats().cache_hits, 1);

        // Switching the primary key clears `fast_active` so reads fall through and see `stale = true`.
        kms.add_key("key-2", SecretKey::from_bytes([0x22; 32]))
            .unwrap();
        kms.set_primary("key-2").unwrap();
        t.refresh_status().unwrap();
        let (pt, stale) = t
            .decrypt_inner(storage_key, &stored, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"hello");
        assert!(stale);
        assert_eq!(t.fast_cache_hits.load(Ordering::Relaxed), 1);
        assert_eq!(t.stats().cache_hits, 2);

        // A new write under key-2 repopulates `fast_active`.
        let mut stored2 = Vec::new();
        t.encrypt_into(storage_key, b"world", &mut stored2).unwrap();
        let (pt, stale) = t
            .decrypt_inner(storage_key, &stored2, false, StaleAgainst::Published)
            .unwrap();
        assert_eq!(pt.as_slice(), b"world");
        assert!(!stale);
        assert_eq!(t.fast_cache_hits.load(Ordering::Relaxed), 2);

        // `clear_dek_cache` clears `fast_active` too.
        t.clear_dek_cache();
        assert!(t.fast_active.read().unwrap().is_none());
    }
}
