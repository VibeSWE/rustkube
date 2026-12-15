//! Hot-reloaded X.509 client-certificate authenticator (`CN` -> username, `O` -> groups).
//!
//! Uses `rustls-webpki` backed by `ring` for full RFC 5280 cryptographic chain
//! verification alongside strict DER inspection requiring a non-empty `Subject CN`,
//! `BasicConstraints(CA=false)` on the leaf, and explicit `id-kp-clientAuth` EKU.

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use ring::digest::{SHA256, digest};
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage, VerifiedPath, anchor_from_trusted_cert};

/// Supported X.509 signature verification algorithms backed by `ring`.
pub const SUPPORTED_X509_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P256_SHA384,
    webpki::ring::ECDSA_P384_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
    webpki::ring::ED25519,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
];

use crate::clock::Clock;
use crate::der;
use crate::error::{AuthError, AuthResult};

/// Inclusive `[notBefore, notAfter]` validity window in Unix seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Window {
    not_before_unix: i64,
    not_after_unix: i64,
}

impl Window {
    /// Matches webpki and the CA-window filter: valid iff `notBefore <= now <= notAfter`.
    const fn contains(self, now_secs: i64) -> bool {
        now_secs >= self.not_before_unix && now_secs <= self.not_after_unix
    }

    /// Intersection: the instant range in which BOTH windows are valid.
    fn intersect(self, other: Self) -> Self {
        Self {
            not_before_unix: self.not_before_unix.max(other.not_before_unix),
            not_after_unix: self.not_after_unix.min(other.not_after_unix),
        }
    }

    /// Degenerate window valid only at `now_secs` (fail-closed fallback).
    const fn instant(now_secs: i64) -> Self {
        Self {
            not_before_unix: now_secs,
            not_after_unix: now_secs,
        }
    }
}

/// Immutable snapshot of trusted Root CA certificates for client-cert verification.
///
/// Stored as structure-of-arrays (`anchors` and `windows` in matching bundle
/// order) so a request whose clock lies inside every CA validity window
/// verifies against `&self.anchors` directly without retaining a duplicate
/// `TrustAnchor` vector or allocating per request.
#[derive(Clone, Debug)]
pub struct CaBundle {
    anchors: Vec<TrustAnchor<'static>>,
    windows: Vec<Window>,
    cert_count: usize,
}

impl CaBundle {
    /// Builds a [`CaBundle`] from one or more DER-encoded CA certificates.
    ///
    /// Enforces `BasicConstraints(CA=true)`, explicit `KeyUsage(keyCertSign)`, and a
    /// non-inverted validity window `[notBefore, notAfter]` on every root CA certificate.
    pub fn from_der_certs(ders: &[&[u8]]) -> AuthResult<Self> {
        Self::from_der_certs_inner(ders, false)
    }

    /// Like [`Self::from_der_certs`], but additionally permits legacy RFC 5280
    /// §6.1.4 self-issued X.509 v1 root trust anchors (which carry no v3
    /// extensions by definition, matching Go `crypto/x509` and upstream
    /// Kubernetes `--client-ca-file` fixtures such as `hack/testdata/ca/ca.crt`).
    ///
    /// Every X.509 v2/v3 certificate — and every non-self-issued v1 certificate —
    /// still strictly requires `BasicConstraints(CA=true)` and `KeyUsage(keyCertSign)`.
    pub fn from_der_certs_allow_v1_roots(ders: &[&[u8]]) -> AuthResult<Self> {
        Self::from_der_certs_inner(ders, true)
    }

    fn from_der_certs_inner(ders: &[&[u8]], allow_v1_roots: bool) -> AuthResult<Self> {
        if ders.is_empty() {
            return Err(AuthError::invalid_argument(
                "CA bundle must contain at least one certificate",
            ));
        }
        let mut anchors = Vec::with_capacity(ders.len());
        let mut windows = Vec::with_capacity(ders.len());
        for &der_bytes in ders {
            let parsed = der::parse_certificate(der_bytes)?;
            let is_legacy_v1_root =
                allow_v1_roots && parsed.x509_version() == 1 && parsed.is_self_issued();
            if !is_legacy_v1_root {
                if !parsed.is_ca() {
                    return Err(AuthError::invalid_certificate(
                        "trust anchor certificate is missing BasicConstraints(CA=true)",
                    ));
                }
                if !parsed.has_key_usage_extension() || !parsed.has_key_cert_sign() {
                    return Err(AuthError::invalid_certificate(
                        "trust anchor certificate is missing KeyUsage(keyCertSign)",
                    ));
                }
            }
            if parsed.not_before_unix > parsed.not_after_unix {
                return Err(AuthError::invalid_certificate(
                    "trust anchor certificate has inverted validity window",
                ));
            }
            let cert_der = CertificateDer::from(der_bytes);
            let anchor = anchor_from_trusted_cert(&cert_der)
                .map_err(|e| AuthError::invalid_certificate(format!("invalid trust anchor: {e}")))?
                .to_owned();
            anchors.push(anchor);
            windows.push(Window {
                not_before_unix: parsed.not_before_unix,
                not_after_unix: parsed.not_after_unix,
            });
        }
        Ok(Self {
            cert_count: anchors.len(),
            anchors,
            windows,
        })
    }

    /// Builds a [`CaBundle`] from a single DER-encoded CA certificate.
    pub fn from_single_der(der_bytes: &[u8]) -> AuthResult<Self> {
        Self::from_der_certs(&[der_bytes])
    }

    /// Builds a [`CaBundle`] from a PEM bundle containing one or more `CERTIFICATE` blocks.
    pub fn from_pem(pem: &str) -> AuthResult<Self> {
        let blocks = der::decode_pem_all(pem, "CERTIFICATE")?;
        let refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
        Self::from_der_certs(&refs)
    }

    /// Number of trusted CA anchors in this bundle.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.cert_count
    }

    /// Always `false` for valid bundles (kept for clippy `len_without_is_empty`).
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cert_count == 0
    }
}

/// X.509 client-certificate authenticator supporting zero-downtime CA bundle rotation.
#[derive(Debug)]
pub struct X509Authenticator {
    ca_bundle: RwLock<Arc<CaBundle>>,
}

impl X509Authenticator {
    /// Creates a new [`X509Authenticator`] trusting `ca_bundle`.
    #[must_use]
    pub fn new(ca_bundle: CaBundle) -> Self {
        Self {
            ca_bundle: RwLock::new(Arc::new(ca_bundle)),
        }
    }

    /// Atomically swaps the trusted [`CaBundle`] snapshot for zero-downtime rotation.
    pub fn reload_ca_bundle(&self, ca_bundle: CaBundle) {
        let next = Arc::new(ca_bundle);
        let mut guard = match self.ca_bundle.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = next;
    }

    /// Returns a cloned handle to the currently active [`CaBundle`] snapshot.
    #[must_use]
    pub fn current_bundle(&self) -> Arc<CaBundle> {
        let guard = match self.ca_bundle.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(&guard)
    }

    /// Authenticates a DER-encoded client leaf certificate and optional intermediate chain.
    ///
    /// Enforces:
    /// * Full cryptographic chain verification against the active CA bundle via `rustls-webpki`.
    /// * Validity window `[notBefore, notAfter]` against `clock`.
    /// * Leaf `BasicConstraints(CA=false)` and explicit `id-kp-clientAuth` EKU.
    /// * Non-empty `Subject CN` (`username`) and clean `Subject O` (`groups`).
    /// * Automatic inclusion of `system:authenticated` in `Identity.groups`.
    pub fn authenticate_der(
        &self,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
        clock: &dyn Clock,
    ) -> AuthResult<Identity> {
        // Snapshot the Arc outside any verification work (zero allocations under lock).
        let bundle = self.current_bundle();
        verify_at(&bundle, leaf_der, intermediates, clock.now_unix_secs()).map(|v| v.identity)
    }

    /// [`Self::authenticate_der`] memoized in a per-connection [`X509ConnCache`].
    ///
    /// A TLS connection's peer chain is fixed for its lifetime, so a success
    /// verified against the active [`CaBundle`] stays exactly as valid while
    /// (1) that same bundle snapshot is active (`Arc::ptr_eq`; any
    /// [`Self::reload_ca_bundle`] invalidates) and (2) `clock` is inside the
    /// verified path's effective validity window (leaf, intermediates and
    /// issuing CA intersected). There is no revocation in this path, so these
    /// are the exact bounds; a hit returns the identity a full verification
    /// would have returned. Anything else re-runs full verification.
    ///
    /// `finish` post-processes a freshly verified identity exactly once per
    /// verification (e.g. server-side extra stamping); its output is what the
    /// cache stores and returns. Failures are never cached: a failed
    /// verification also clears the slot (fail closed).
    pub fn authenticate_der_cached(
        &self,
        cache: &X509ConnCache,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
        clock: &dyn Clock,
        finish: impl FnOnce(Identity) -> Identity,
    ) -> AuthResult<Identity> {
        self.authenticate_der_cached_arc(cache, leaf_der, intermediates, clock, finish)
            .map(|id| id.as_ref().clone())
    }

    /// [`Self::authenticate_der_cached`] returning a shared [`Arc<Identity>`]
    /// so cache hits avoid cloning the verified [`Identity`].
    pub fn authenticate_der_cached_arc(
        &self,
        cache: &X509ConnCache,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
        clock: &dyn Clock,
        finish: impl FnOnce(Identity) -> Identity,
    ) -> AuthResult<Arc<Identity>> {
        self.authenticate_der_memo_arc(cache, leaf_der, intermediates, clock, finish)
            .0
    }

    /// [`Self::authenticate_der_cached`], also reporting whether THIS call
    /// was served from the memo ([`MemoLookup::Hit`]) or not
    /// ([`MemoLookup::Miss`]: it ran a full verification, or was refused
    /// before any lookup). The decision is the lookup's own, so concurrent
    /// calls on one connection (HTTP/2 streams) never misreport each other
    /// (F-254).
    pub fn authenticate_der_memo(
        &self,
        cache: &X509ConnCache,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
        clock: &dyn Clock,
        finish: impl FnOnce(Identity) -> Identity,
    ) -> (AuthResult<Identity>, MemoLookup) {
        let (result, lookup) =
            self.authenticate_der_memo_arc(cache, leaf_der, intermediates, clock, finish);
        (result.map(|id| id.as_ref().clone()), lookup)
    }

    /// [`Self::authenticate_der_memo`] returning a shared [`Arc<Identity>`] so
    /// cache hits avoid cloning the verified [`Identity`].
    pub fn authenticate_der_memo_arc(
        &self,
        cache: &X509ConnCache,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
        clock: &dyn Clock,
        finish: impl FnOnce(Identity) -> Identity,
    ) -> (AuthResult<Arc<Identity>>, MemoLookup) {
        let now_secs = clock.now_unix_secs();
        if now_secs < 0 {
            // Never consult the memo for a pre-epoch clock (fail closed).
            cache.clear();
            return (
                Err(AuthError::not_yet_valid(
                    "clock timestamp precedes Unix epoch",
                )),
                MemoLookup::Miss,
            );
        }
        let bundle = self.current_bundle();
        if let Some(identity) = cache.lookup_arc(&bundle, now_secs, leaf_der, intermediates) {
            return (Ok(identity), MemoLookup::Hit);
        }
        cache.full_verifications.fetch_add(1, Ordering::Relaxed);
        let result = match verify_at(&bundle, leaf_der, intermediates, now_secs) {
            Ok(verified) => {
                let identity = Arc::new(finish(verified.identity));
                cache.store(CachedX509 {
                    bundle,
                    chain: CachedChain::Owned {
                        leaf: leaf_der.into(),
                        intermediates: intermediates.iter().map(|&d| Box::from(d)).collect(),
                    },
                    window: verified.window,
                    identity: Arc::clone(&identity),
                });
                Ok(identity)
            }
            Err(err) => {
                cache.clear();
                Err(err)
            }
        };
        (result, MemoLookup::Miss)
    }

    /// [`Self::authenticate_der_cached_arc`] over a shared immutable peer chain
    /// (`leaf` at index `0`, intermediates after): retains `Arc::clone(chain)`
    /// without copying DER bytes and checks cache hits in `O(1)` via
    /// `Arc::ptr_eq`.
    pub fn authenticate_chain_cached_arc(
        &self,
        cache: &X509ConnCache,
        chain: &Arc<[Box<[u8]>]>,
        clock: &dyn Clock,
        finish: impl FnOnce(Identity) -> Identity,
    ) -> AuthResult<Arc<Identity>> {
        self.authenticate_chain_memo_arc(cache, chain, clock, finish)
            .0
    }

    /// [`Self::authenticate_chain_cached_arc`], also reporting whether THIS
    /// call was served from the memo ([`MemoLookup::Hit`]) or ran a full
    /// verification / failed before lookup ([`MemoLookup::Miss`], F-254).
    pub fn authenticate_chain_memo_arc(
        &self,
        cache: &X509ConnCache,
        chain: &Arc<[Box<[u8]>]>,
        clock: &dyn Clock,
        finish: impl FnOnce(Identity) -> Identity,
    ) -> (AuthResult<Arc<Identity>>, MemoLookup) {
        let now_secs = clock.now_unix_secs();
        if now_secs < 0 {
            cache.clear();
            return (
                Err(AuthError::not_yet_valid(
                    "clock timestamp precedes Unix epoch",
                )),
                MemoLookup::Miss,
            );
        }
        let bundle = self.current_bundle();
        if let Some(identity) = cache.lookup_shared_arc(&bundle, now_secs, chain) {
            return (Ok(identity), MemoLookup::Hit);
        }
        let Some((leaf, rest)) = chain.split_first() else {
            cache.clear();
            return (
                Err(AuthError::invalid_certificate(
                    "empty client certificate chain",
                )),
                MemoLookup::Miss,
            );
        };
        let intermediates: Vec<&[u8]> = rest.iter().map(Box::as_ref).collect();
        cache.full_verifications.fetch_add(1, Ordering::Relaxed);
        let result = match verify_at(&bundle, leaf, &intermediates, now_secs) {
            Ok(verified) => {
                let identity = Arc::new(finish(verified.identity));
                cache.store(CachedX509 {
                    bundle,
                    chain: CachedChain::Shared(Arc::clone(chain)),
                    window: verified.window,
                    identity: Arc::clone(&identity),
                });
                Ok(identity)
            }
            Err(err) => {
                cache.clear();
                Err(err)
            }
        };
        (result, MemoLookup::Miss)
    }

    /// Authenticates a PEM-encoded client certificate chain (leaf first, intermediates after).
    pub fn authenticate_pem_chain(
        &self,
        pem_chain: &str,
        clock: &dyn Clock,
    ) -> AuthResult<Identity> {
        let blocks = der::decode_pem_all(pem_chain, "CERTIFICATE")?;
        let Some((leaf, rest)) = blocks.split_first() else {
            return Err(AuthError::invalid_certificate(
                "empty client certificate PEM chain",
            ));
        };
        let intermediates: Vec<&[u8]> = rest.iter().map(Vec::as_slice).collect();
        self.authenticate_der(leaf, &intermediates, clock)
    }
}

/// A successful full verification: the identity and the effective validity
/// window of the verified path (leaf ∩ intermediates ∩ issuing CA).
struct Verified {
    identity: Identity,
    window: Window,
}

fn verify_at(
    bundle: &CaBundle,
    leaf_der: &[u8],
    intermediates: &[&[u8]],
    now_secs: i64,
) -> AuthResult<Verified> {
    if now_secs < 0 {
        return Err(AuthError::not_yet_valid(
            "clock timestamp precedes Unix epoch",
        ));
    }
    let now_time = UnixTime::since_unix_epoch(Duration::from_secs(now_secs.unsigned_abs()));

    let leaf_cert = CertificateDer::from(leaf_der);
    let end_entity = EndEntityCert::try_from(&leaf_cert)
        .map_err(|e| AuthError::invalid_certificate(format!("malformed client cert: {e}")))?;

    let inter_ders: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|&b| CertificateDer::from(b))
        .collect();

    let chain_window =
        verify_chain_with_ca_validity(&end_entity, bundle, &inter_ders, now_secs, now_time)?;

    let parsed = der::parse_certificate(leaf_der)?;
    if parsed.is_ca() {
        return Err(AuthError::invalid_certificate(
            "CA certificates cannot authenticate as end-entity client identities",
        ));
    }
    if !parsed.has_eku_extension() || !parsed.has_client_auth_eku() {
        return Err(AuthError::invalid_certificate(
            "client certificate is missing required id-kp-clientAuth extended key usage",
        ));
    }
    let window = chain_window.intersect(Window {
        not_before_unix: parsed.not_before_unix,
        not_after_unix: parsed.not_after_unix,
    });

    let cn = parsed.subject_cn.unwrap_or_default();
    if cn.is_empty() || cn.chars().any(char::is_control) {
        return Err(AuthError::invalid_certificate(
            "client certificate Subject CN must be non-empty and contain no control characters",
        ));
    }

    let mut identity = Identity::new(cn);
    if let Some(uid) = parsed.subject_uid {
        if uid.is_empty() || uid.chars().any(char::is_control) {
            return Err(AuthError::invalid_certificate(
                "client certificate Subject UID must be non-empty and contain no control characters",
            ));
        }
        identity = identity.with_uid(uid);
    }
    for org in parsed.subject_orgs {
        if org.is_empty() || org.chars().any(char::is_control) {
            return Err(AuthError::invalid_certificate(
                "client certificate Subject O contains invalid control characters",
            ));
        }
        identity = identity.with_group(org);
    }
    identity = identity.with_group(GROUP_SYSTEM_AUTHENTICATED);

    identity = identity.with_extra(
        crate::jwt::EXTRA_CREDENTIAL_ID,
        vec![x509_credential_id(leaf_der)],
    );
    Ok(Verified { identity, window })
}

/// Whether one [`X509Authenticator::authenticate_der_memo`] call was
/// served from its connection's [`X509ConnCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoLookup {
    /// Served from the memo: no chain verification ran.
    Hit,
    /// Not served from the memo (a full verification ran, or the call was
    /// refused before any lookup).
    Miss,
}

/// Per-connection memo of one successful X.509 authentication.
///
/// Owned by exactly one TLS connection (never global, never shared across
/// connections) and consulted through
/// [`X509Authenticator::authenticate_der_cached`]. HTTP/2 serves a
/// connection's requests concurrently, so the slot is a `Mutex` whose
/// critical section is a pointer clone (never held across verification or an
/// `.await`). Only successes are stored; the entry pins the [`CaBundle`]
/// snapshot it was verified against, so `Arc::ptr_eq` can never alias a
/// newer bundle allocated at a recycled address.
#[derive(Debug, Default)]
pub struct X509ConnCache {
    slot: Mutex<Option<Arc<CachedX509>>>,
    full_verifications: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<X509ConnCache>() <= 32);

#[derive(Debug)]
enum CachedChain {
    Shared(Arc<[Box<[u8]>]>),
    Owned {
        leaf: Box<[u8]>,
        intermediates: Box<[Box<[u8]>]>,
    },
}

impl CachedChain {
    fn matches_slices(&self, leaf_der: &[u8], intermediates: &[&[u8]]) -> bool {
        match self {
            Self::Shared(chain) => {
                let Some((leaf, rest)) = chain.split_first() else {
                    return false;
                };
                **leaf == *leaf_der
                    && rest.len() == intermediates.len()
                    && rest
                        .iter()
                        .zip(intermediates)
                        .all(|(cached, &presented)| **cached == *presented)
            }
            Self::Owned {
                leaf,
                intermediates: cached,
            } => {
                **leaf == *leaf_der
                    && cached.len() == intermediates.len()
                    && cached
                        .iter()
                        .zip(intermediates)
                        .all(|(c, &presented)| **c == *presented)
            }
        }
    }

    fn matches_shared(&self, presented: &Arc<[Box<[u8]>]>) -> bool {
        match self {
            Self::Shared(cached) => {
                Arc::ptr_eq(cached, presented)
                    || (cached.len() == presented.len()
                        && cached.iter().zip(presented.iter()).all(|(a, b)| **a == **b))
            }
            Self::Owned {
                leaf,
                intermediates,
            } => {
                let Some((p_leaf, p_rest)) = presented.split_first() else {
                    return false;
                };
                **leaf == **p_leaf
                    && intermediates.len() == p_rest.len()
                    && intermediates
                        .iter()
                        .zip(p_rest.iter())
                        .all(|(a, b)| **a == **b)
            }
        }
    }
}

#[derive(Debug)]
struct CachedX509 {
    bundle: Arc<CaBundle>,
    chain: CachedChain,
    window: Window,
    identity: Arc<Identity>,
}

impl X509ConnCache {
    /// Creates an empty cache (one per TLS connection).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of full chain verifications run through this cache (cache
    /// misses). Repeated requests on one connection keep this at `1`.
    #[must_use]
    pub fn full_verifications(&self) -> u64 {
        self.full_verifications.load(Ordering::Relaxed)
    }

    /// `true` while a verified success is memoized (it may still be stale;
    /// staleness is checked on every lookup).
    #[must_use]
    pub fn is_warm(&self) -> bool {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Looks up a memoized verified identity, returning a shared
    /// [`Arc<Identity>`] on hit when the [`CaBundle`] pointer matches,
    /// `now_secs` lies within the verified validity window, and the presented
    /// certificate chain matches byte-for-byte.
    #[must_use]
    pub fn lookup_arc(
        &self,
        bundle: &Arc<CaBundle>,
        now_secs: i64,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
    ) -> Option<Arc<Identity>> {
        let entry = self
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)?;
        let hit = Arc::ptr_eq(&entry.bundle, bundle)
            && entry.window.contains(now_secs)
            && entry.chain.matches_slices(leaf_der, intermediates);
        hit.then(|| Arc::clone(&entry.identity))
    }

    /// Fast-path lookup for a shared immutable peer chain (`leaf` at index `0`,
    /// intermediates after), verifying chain identity in `O(1)` via
    /// `Arc::ptr_eq` when the cached entry shares the same `Arc`.
    #[must_use]
    pub fn lookup_shared_arc(
        &self,
        bundle: &Arc<CaBundle>,
        now_secs: i64,
        chain: &Arc<[Box<[u8]>]>,
    ) -> Option<Arc<Identity>> {
        let entry = self
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)?;
        let hit = Arc::ptr_eq(&entry.bundle, bundle)
            && entry.window.contains(now_secs)
            && entry.chain.matches_shared(chain);
        hit.then(|| Arc::clone(&entry.identity))
    }

    /// Owned-identity wrapper around [`Self::lookup_arc`].
    #[must_use]
    pub fn lookup(
        &self,
        bundle: &Arc<CaBundle>,
        now_secs: i64,
        leaf_der: &[u8],
        intermediates: &[&[u8]],
    ) -> Option<Identity> {
        self.lookup_arc(bundle, now_secs, leaf_der, intermediates)
            .map(|id| id.as_ref().clone())
    }

    fn store(&self, entry: CachedX509) {
        let entry = Arc::new(entry);
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(entry);
    }

    fn clear(&self) {
        let stale = self
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(stale);
    }
}

/// Prefix of the upstream `authentication.kubernetes.io/credential-id` value
/// for X.509 client certificates (`X509SHA256=<lowercase hex SHA-256 of DER>`).
const X509_CREDENTIAL_ID_PREFIX: &str = "X509SHA256=";

/// `X509SHA256=<lowercase hex SHA-256 of leaf_der>` built in ONE exactly
/// sized allocation (no intermediate hex `String` + `format!`).
fn x509_credential_id(leaf_der: &[u8]) -> String {
    let fingerprint = digest(&SHA256, leaf_der);
    let bytes = fingerprint.as_ref();
    let mut out = String::with_capacity(X509_CREDENTIAL_ID_PREFIX.len() + 2 * bytes.len());
    out.push_str(X509_CREDENTIAL_ID_PREFIX);
    crate::ca::push_hex(&mut out, bytes);
    out
}

fn verify_chain_with_ca_validity(
    end_entity: &EndEntityCert<'_>,
    bundle: &CaBundle,
    inter_ders: &[CertificateDer<'_>],
    now_secs: i64,
    now_time: UnixTime,
) -> AuthResult<Window> {
    // The in-window anchors, in bundle order. Steady state (every CA in its
    // window) this IS the precomputed `bundle.anchors` slice: zero allocations.
    // Only during a CA rotation window is the filtered subset rebuilt.
    let filtered: Vec<TrustAnchor<'static>>;
    let valid_anchors: &[TrustAnchor<'static>] =
        if bundle.windows.iter().all(|w| w.contains(now_secs)) {
            &bundle.anchors
        } else {
            filtered = bundle
                .anchors
                .iter()
                .zip(&bundle.windows)
                .filter(|(_, w)| w.contains(now_secs))
                .map(|(a, _)| a.clone())
                .collect();
            &filtered
        };

    if !valid_anchors.is_empty() {
        match end_entity.verify_for_usage(
            SUPPORTED_X509_ALGS,
            valid_anchors,
            inter_ders,
            now_time,
            KeyUsage::client_auth(),
            None,
            None,
        ) {
            Ok(path) => return Ok(verified_path_window(&path, bundle, now_secs)),
            Err(webpki::Error::UnknownIssuer) => {}
            Err(err) => return Err(map_webpki_error(err)),
        }
    }

    // Check if the leaf verifies against an out-of-window CA so we report ExpiredToken/NotYetValid.
    for (anchor, &window) in bundle.anchors.iter().zip(&bundle.windows) {
        if window.contains(now_secs) {
            continue;
        }
        match end_entity.verify_for_usage(
            SUPPORTED_X509_ALGS,
            core::slice::from_ref(anchor),
            inter_ders,
            now_time,
            KeyUsage::client_auth(),
            None,
            None,
        ) {
            Ok(_) => {
                if now_secs > window.not_after_unix {
                    return Err(AuthError::expired_token(
                        "issuing CA certificate has expired",
                    ));
                }
                return Err(AuthError::not_yet_valid(
                    "issuing CA certificate is not yet valid",
                ));
            }
            Err(webpki::Error::UnknownIssuer) => {}
            Err(err) => return Err(map_webpki_error(err)),
        }
    }

    Err(AuthError::invalid_certificate(
        "client certificate issuer is not trusted",
    ))
}

/// Effective validity of a verified path's issuers: the issuing trust
/// anchor's window (every in-window bundle entry equal to it, intersected)
/// and every intermediate actually used. Anything unexpected degrades to the
/// single instant `now_secs` (the next request simply re-verifies).
fn verified_path_window(path: &VerifiedPath<'_>, bundle: &CaBundle, now_secs: i64) -> Window {
    let anchor = path.anchor();
    let mut window: Option<Window> = None;
    for (ca_anchor, &w) in bundle.anchors.iter().zip(&bundle.windows) {
        if w.contains(now_secs) && *ca_anchor == *anchor {
            window = Some(window.map_or(w, |acc| acc.intersect(w)));
        }
    }
    let Some(mut window) = window else {
        return Window::instant(now_secs);
    };
    for inter in path.intermediate_certificates() {
        let Ok(parsed) = der::parse_certificate(inter.der().as_ref()) else {
            return Window::instant(now_secs);
        };
        window = window.intersect(Window {
            not_before_unix: parsed.not_before_unix,
            not_after_unix: parsed.not_after_unix,
        });
    }
    window
}

#[cold]
#[inline(never)]
fn map_webpki_error(err: webpki::Error) -> AuthError {
    match err {
        webpki::Error::CertExpired { .. } => {
            AuthError::expired_token(format!("client certificate expired: {err}"))
        }
        webpki::Error::CertNotValidYet { .. } => {
            AuthError::not_yet_valid(format!("client certificate not yet valid: {err}"))
        }
        other => AuthError::invalid_certificate(format!(
            "client certificate verification failed: {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

    use super::*;
    use crate::ca::{CaBootstrapConfig, ClusterCa, LeafCertSpec};
    use crate::clock::FixedClock;
    use crate::der::{
        OID_BASIC_CONSTRAINTS, OID_EKU_CLIENT_AUTH, OID_EXT_KEY_USAGE, OID_KEY_USAGE,
        TAG_CTX_EXPLICIT_0, TAG_CTX_EXPLICIT_3,
    };
    use crate::error::AuthErrorKind;

    fn sign_raw_leaf(
        ca: &ClusterCa,
        cn: &str,
        orgs: &[String],
        include_client_eku: bool,
        now: i64,
    ) -> Vec<u8> {
        let rng = SystemRandom::new();
        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca.key_pkcs8_der(), &rng)
                .unwrap();
        let ca_parsed = der::parse_certificate(ca.cert_der()).unwrap();
        let issuer_der = der::encode_name(
            ca_parsed.subject_cn.as_deref().unwrap_or(""),
            &ca_parsed.subject_orgs,
        );
        let subject_der = der::encode_name(cn, orgs);

        let mut ext_seq = Vec::new();
        ext_seq.extend_from_slice(&der::encode_extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &der::encode_sequence(&[]),
        ));
        ext_seq.extend_from_slice(&der::encode_extension(
            OID_KEY_USAGE,
            true,
            &der::encode_bit_string(&[0x80], 7),
        ));
        if include_client_eku {
            let eku = der::encode_sequence(&der::encode_oid(OID_EKU_CLIENT_AUTH));
            ext_seq.extend_from_slice(&der::encode_extension(OID_EXT_KEY_USAGE, false, &eku));
        }

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_0,
            &der::encode_integer_unsigned(&[2]),
        ));
        tbs_body.extend_from_slice(&der::encode_integer_unsigned(&[0x01, 0x02, 0x03]));
        tbs_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        tbs_body.extend_from_slice(&issuer_der);
        let mut validity = Vec::new();
        validity.extend_from_slice(&der::encode_x509_time(now - 60).unwrap());
        validity.extend_from_slice(&der::encode_x509_time(now + 3600).unwrap());
        tbs_body.extend_from_slice(&der::encode_sequence(&validity));
        tbs_body.extend_from_slice(&subject_der);
        tbs_body
            .extend_from_slice(&der::encode_ec_p256_spki(leaf_kp.public_key().as_ref()).unwrap());
        tbs_body.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_3,
            &der::encode_sequence(&ext_seq),
        ));
        let tbs = der::encode_sequence(&tbs_body);
        let sig = ca_kp.sign(&rng, &tbs).unwrap();
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        cert_body.extend_from_slice(&der::encode_bit_string(sig.as_ref(), 0));
        der::encode_sequence(&cert_body)
    }

    #[test]
    fn rejects_empty_cn_and_absent_eku() {
        let now = 1_750_000_000;
        let clock = FixedClock::new(now);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
        let authn = X509Authenticator::new(CaBundle::from_single_der(ca.cert_der()).unwrap());

        // Valid signature & clientAuth EKU, but empty Subject CN -> must be rejected!
        let empty_cn = sign_raw_leaf(&ca, "", &["system:masters".to_owned()], true, now);
        let err = authn.authenticate_der(&empty_cn, &[], &clock).unwrap_err();
        assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate);

        // Valid signature & CN, but NO ExtendedKeyUsage extension at all -> must be rejected!
        let no_eku = sign_raw_leaf(&ca, "alice", &["devs".to_owned()], false, now);
        let err = authn.authenticate_der(&no_eku, &[], &clock).unwrap_err();
        assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate);
    }

    fn build_custom_ca(
        include_key_usage: bool,
        include_key_cert_sign: bool,
        extra_ou: Option<&str>,
        ski_bytes: &[u8],
        now: i64,
    ) -> (Vec<u8>, Vec<u8>) {
        use crate::der::{
            OID_COMMON_NAME, OID_SUBJECT_KEY_IDENTIFIER, encode_oid, encode_sequence, encode_set,
            encode_utf8_string,
        };
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();

        let mut name_body = Vec::new();
        if let Some(ou) = extra_ou {
            // OID 2.5.4.11 (organizationalUnitName)
            let mut atv = encode_oid(&[0x55, 0x04, 0x0B]);
            atv.extend_from_slice(&encode_utf8_string(ou));
            name_body.extend_from_slice(&encode_set(&encode_sequence(&atv)));
        }
        let mut cn_atv = encode_oid(OID_COMMON_NAME);
        cn_atv.extend_from_slice(&encode_utf8_string("custom-ca"));
        name_body.extend_from_slice(&encode_set(&encode_sequence(&cn_atv)));
        let subject_der = encode_sequence(&name_body);

        let mut ext_seq = Vec::new();
        ext_seq.extend_from_slice(&der::encode_extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &der::encode_sequence(&der::encode_boolean(true)),
        ));
        if include_key_usage {
            let ku_bits = if include_key_cert_sign {
                der::encode_bit_string(&[0x06], 1) // keyCertSign | cRLSign
            } else {
                der::encode_bit_string(&[0x80], 7) // digitalSignature only (omits keyCertSign!)
            };
            ext_seq.extend_from_slice(&der::encode_extension(OID_KEY_USAGE, true, &ku_bits));
        }
        if !ski_bytes.is_empty() {
            ext_seq.extend_from_slice(&der::encode_extension(
                OID_SUBJECT_KEY_IDENTIFIER,
                false,
                &der::encode_octet_string(ski_bytes),
            ));
        }

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_0,
            &der::encode_integer_unsigned(&[2]),
        ));
        tbs_body.extend_from_slice(&der::encode_integer_unsigned(&[0x09, 0x08, 0x07]));
        tbs_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        tbs_body.extend_from_slice(&subject_der);
        let mut validity = Vec::new();
        validity.extend_from_slice(&der::encode_x509_time(now - 60).unwrap());
        validity.extend_from_slice(&der::encode_x509_time(now + 3600).unwrap());
        tbs_body.extend_from_slice(&der::encode_sequence(&validity));
        tbs_body.extend_from_slice(&subject_der);
        tbs_body.extend_from_slice(&der::encode_ec_p256_spki(kp.public_key().as_ref()).unwrap());
        tbs_body.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_3,
            &der::encode_sequence(&ext_seq),
        ));
        let tbs = der::encode_sequence(&tbs_body);
        let sig = kp.sign(&rng, &tbs).unwrap();
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        cert_body.extend_from_slice(&der::encode_bit_string(sig.as_ref(), 0));
        (der::encode_sequence(&cert_body), pkcs8.as_ref().to_vec())
    }

    #[test]
    fn rejects_ca_missing_key_cert_sign_and_preserves_raw_subject_and_ski() {
        let now = 1_750_000_000;
        let clock = FixedClock::new(now);

        // CA with KeyUsage(digitalSignature) omitting keyCertSign -> rejected.
        let (bad_ku_ca, _) = build_custom_ca(true, false, None, &[0xAA; 20], now);
        assert_eq!(
            CaBundle::from_single_der(&bad_ku_ca).unwrap_err().kind(),
            AuthErrorKind::InvalidCertificate
        );

        // CA omitting KeyUsage extension altogether -> rejected.
        let (no_ku_ca, _) = build_custom_ca(false, false, None, &[0xBB; 20], now);
        assert_eq!(
            CaBundle::from_single_der(&no_ku_ca).unwrap_err().kind(),
            AuthErrorKind::InvalidCertificate
        );

        // CA with extra OU RDN + non-20-byte (16-byte) SKI loaded via ClusterCa::from_pem:
        // raw Subject DER and raw 16-byte SKI must be preserved verbatim when signing leaves!
        let custom_ski = [0x42u8; 16];
        let (good_ca_der, good_ca_key) =
            build_custom_ca(true, true, Some("platform-eng"), &custom_ski, now);
        let ca_cert_pem = der::encode_pem("CERTIFICATE", &good_ca_der);
        let ca_key_pem = der::encode_secret_pem("PRIVATE KEY", &good_ca_key);
        let loaded_ca = ClusterCa::from_pem(&ca_cert_pem, &ca_key_pem).unwrap();

        let leaf = loaded_ca
            .sign_leaf(
                &crate::ca::LeafCertSpec::client("bob", vec!["devs".to_owned()])
                    .with_uid("uid-bob-99"),
                &clock,
            )
            .unwrap();

        // Leaf MUST verify against the original custom CA (proving exact raw subject_der issuer match!).
        let authn = X509Authenticator::new(CaBundle::from_single_der(&good_ca_der).unwrap());
        let ident = authn.authenticate_der(&leaf.cert_der, &[], &clock).unwrap();
        assert_eq!(ident.username, "bob");
        assert_eq!(ident.uid, "uid-bob-99");
        // Verify raw 16-byte AKI bytes appear inside the signed leaf DER.
        assert!(
            leaf.cert_der
                .windows(custom_ski.len())
                .any(|w| w == custom_ski)
        );
    }

    fn sign_leaf_with_subject(ca: &ClusterCa, subject_der: &[u8], now: i64) -> Vec<u8> {
        let rng = SystemRandom::new();
        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca.key_pkcs8_der(), &rng)
                .unwrap();
        let ca_parsed = der::parse_certificate(ca.cert_der()).unwrap();

        let mut ext_seq = Vec::new();
        ext_seq.extend_from_slice(&der::encode_extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &der::encode_sequence(&[]),
        ));
        ext_seq.extend_from_slice(&der::encode_extension(
            OID_KEY_USAGE,
            true,
            &der::encode_bit_string(&[0x80], 7),
        ));
        let eku = der::encode_sequence(&der::encode_oid(OID_EKU_CLIENT_AUTH));
        ext_seq.extend_from_slice(&der::encode_extension(OID_EXT_KEY_USAGE, false, &eku));

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_0,
            &der::encode_integer_unsigned(&[2]),
        ));
        tbs_body.extend_from_slice(&der::encode_integer_unsigned(&[0x04, 0x05, 0x06]));
        tbs_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        tbs_body.extend_from_slice(&ca_parsed.subject_der);
        let mut validity = Vec::new();
        validity.extend_from_slice(&der::encode_x509_time(now - 60).unwrap());
        validity.extend_from_slice(&der::encode_x509_time(now + 3600).unwrap());
        tbs_body.extend_from_slice(&der::encode_sequence(&validity));
        tbs_body.extend_from_slice(subject_der);
        tbs_body
            .extend_from_slice(&der::encode_ec_p256_spki(leaf_kp.public_key().as_ref()).unwrap());
        tbs_body.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_3,
            &der::encode_sequence(&ext_seq),
        ));
        let tbs = der::encode_sequence(&tbs_body);
        let sig = ca_kp.sign(&rng, &tbs).unwrap();
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        cert_body.extend_from_slice(&der::encode_bit_string(sig.as_ref(), 0));
        der::encode_sequence(&cert_body)
    }

    #[test]
    fn k8s_user_uid_oid_enforced_and_rejects_duplicate_or_empty_uid() {
        use crate::der::{
            OID_COMMON_NAME, OID_USER_ID, encode_oid, encode_sequence, encode_set,
            encode_utf8_string,
        };

        let now = 1_750_000_000;
        let clock = FixedClock::new(now);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
        let authn = X509Authenticator::new(CaBundle::from_single_der(ca.cert_der()).unwrap());

        // 1. Leaf signed by ClusterCa encodes Kubernetes UID OID 1.3.6.1.4.1.57683.2.
        let k8s_oid_der = encode_oid(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xC2, 0x53, 0x02]);
        let ldap_oid_der =
            encode_oid(&[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x01]);
        let signed = ca
            .sign_leaf(
                &crate::ca::LeafCertSpec::client("alice", vec!["devs".to_owned()])
                    .with_uid("k8s-uid-42"),
                &clock,
            )
            .unwrap();
        assert!(
            signed
                .cert_der
                .windows(k8s_oid_der.len())
                .any(|w| w == k8s_oid_der.as_slice()),
            "signed leaf must encode Kubernetes OID 1.3.6.1.4.1.57683.2"
        );
        assert!(
            !signed
                .cert_der
                .windows(ldap_oid_der.len())
                .any(|w| w == ldap_oid_der.as_slice()),
            "signed leaf must NOT encode legacy LDAP OID 0.9.2342.19200300.100.1.1"
        );
        let ident = authn
            .authenticate_der(&signed.cert_der, &[], &clock)
            .unwrap();
        assert_eq!(ident.uid, "k8s-uid-42");

        // Helper to build an RDN with an arbitrary OID + UTF8String value.
        let rdn = |oid: &[u8], val: &str| {
            let mut atv = encode_oid(oid);
            atv.extend_from_slice(&encode_utf8_string(val));
            encode_set(&encode_sequence(&atv))
        };

        // 2. Certificate with LDAP UID OID (0.9.2342.19200300.100.1.1) does NOT set Identity.uid.
        let mut ldap_subj = Vec::new();
        ldap_subj.extend_from_slice(&rdn(OID_COMMON_NAME, "ldap-user"));
        ldap_subj.extend_from_slice(&rdn(
            &[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x01],
            "not-a-k8s-uid",
        ));
        let ldap_cert = sign_leaf_with_subject(&ca, &encode_sequence(&ldap_subj), now);
        let ldap_ident = authn.authenticate_der(&ldap_cert, &[], &clock).unwrap();
        assert_eq!(ldap_ident.username, "ldap-user");
        assert!(ldap_ident.uid.is_empty());

        // 3. Certificate with DUPLICATE 1.3.6.1.4.1.57683.2 UID attributes MUST be rejected.
        let mut dup_subj = Vec::new();
        dup_subj.extend_from_slice(&rdn(OID_COMMON_NAME, "dup-user"));
        dup_subj.extend_from_slice(&rdn(OID_USER_ID, "uid-1"));
        dup_subj.extend_from_slice(&rdn(OID_USER_ID, "uid-2"));
        let dup_cert = sign_leaf_with_subject(&ca, &encode_sequence(&dup_subj), now);
        assert_eq!(
            authn
                .authenticate_der(&dup_cert, &[], &clock)
                .unwrap_err()
                .kind(),
            AuthErrorKind::InvalidCertificate
        );

        // 4. Certificate with an EMPTY 1.3.6.1.4.1.57683.2 UID attribute MUST be rejected.
        let mut empty_subj = Vec::new();
        empty_subj.extend_from_slice(&rdn(OID_COMMON_NAME, "empty-uid-user"));
        empty_subj.extend_from_slice(&rdn(OID_USER_ID, ""));
        let empty_cert = sign_leaf_with_subject(&ca, &encode_sequence(&empty_subj), now);
        assert_eq!(
            authn
                .authenticate_der(&empty_cert, &[], &clock)
                .unwrap_err()
                .kind(),
            AuthErrorKind::InvalidCertificate
        );
    }

    /// Pre-change reference for [`verify_chain_with_ca_validity`]: rebuilds
    /// the in-window anchor `Vec` (deep `TrustAnchor` clones) on every call
    /// and clones each out-of-window anchor into a one-element array.
    fn verify_chain_reference(
        end_entity: &EndEntityCert<'_>,
        bundle: &CaBundle,
        inter_ders: &[CertificateDer<'_>],
        now_secs: i64,
        now_time: UnixTime,
    ) -> AuthResult<()> {
        let mut valid_anchors: Vec<TrustAnchor<'static>> = Vec::with_capacity(bundle.anchors.len());
        for (anchor, &w) in bundle.anchors.iter().zip(&bundle.windows) {
            if now_secs >= w.not_before_unix && now_secs <= w.not_after_unix {
                valid_anchors.push(anchor.clone());
            }
        }
        if !valid_anchors.is_empty() {
            match end_entity.verify_for_usage(
                SUPPORTED_X509_ALGS,
                &valid_anchors,
                inter_ders,
                now_time,
                KeyUsage::client_auth(),
                None,
                None,
            ) {
                Ok(_) => return Ok(()),
                Err(webpki::Error::UnknownIssuer) => {}
                Err(err) => return Err(map_webpki_error(err)),
            }
        }
        for (anchor, &w) in bundle.anchors.iter().zip(&bundle.windows) {
            if now_secs >= w.not_before_unix && now_secs <= w.not_after_unix {
                continue;
            }
            let single = [anchor.clone()];
            match end_entity.verify_for_usage(
                SUPPORTED_X509_ALGS,
                &single,
                inter_ders,
                now_time,
                KeyUsage::client_auth(),
                None,
                None,
            ) {
                Ok(_) => {
                    if now_secs > w.not_after_unix {
                        return Err(AuthError::expired_token(
                            "issuing CA certificate has expired",
                        ));
                    }
                    return Err(AuthError::not_yet_valid(
                        "issuing CA certificate is not yet valid",
                    ));
                }
                Err(webpki::Error::UnknownIssuer) => {}
                Err(err) => return Err(map_webpki_error(err)),
            }
        }
        Err(AuthError::invalid_certificate(
            "client certificate issuer is not trusted",
        ))
    }

    const EQ_T: i64 = 1_750_000_000;

    /// `[long-lived CA, 1h CA, CA valid from EQ_T + 20_000, untrusted CA]`.
    fn equivalence_cas() -> [ClusterCa; 4] {
        let at = FixedClock::new;
        let no_skew = CaBootstrapConfig {
            not_before_skew_secs: 0,
            ..CaBootstrapConfig::default()
        };
        let short = CaBootstrapConfig {
            common_name: "short-ca".to_owned(),
            validity_secs: 3600,
            not_before_skew_secs: 0,
            ..CaBootstrapConfig::default()
        };
        [
            ClusterCa::generate(&CaBootstrapConfig::default(), &at(EQ_T)).unwrap(),
            ClusterCa::generate(&short, &at(EQ_T)).unwrap(),
            ClusterCa::generate(&no_skew, &at(EQ_T + 20_000)).unwrap(),
            ClusterCa::generate(&CaBootstrapConfig::default(), &at(EQ_T)).unwrap(),
        ]
    }

    /// The precomputed-anchor fast path (and the borrowed single-anchor
    /// probe) returns exactly the reference outcome (Ok, or identical error
    /// kind AND message) for every bundle composition / order, leaf issuer
    /// and clock inside, before, and after every CA and leaf window.
    #[test]
    fn trust_anchor_fast_path_matches_reference() {
        let [long, short, future, foreign] = equivalence_cas();
        let spec = LeafCertSpec::client("alice", vec!["devs".to_owned()])
            .with_validity_secs(100_000)
            .with_not_before_skew_secs(0);
        let at = FixedClock::new;
        let leaves = [
            long.sign_leaf(&spec, &at(EQ_T)).unwrap().cert_der,
            short.sign_leaf(&spec, &at(EQ_T)).unwrap().cert_der,
            future
                .sign_leaf(&spec, &at(EQ_T + 20_000))
                .unwrap()
                .cert_der,
            foreign.sign_leaf(&spec, &at(EQ_T)).unwrap().cert_der,
            long.cert_der().to_vec(),
        ];
        let bundles: [&[&ClusterCa]; 8] = [
            &[&long],
            &[&short],
            &[&future],
            &[&long, &short],
            &[&short, &long],
            &[&future, &short],
            &[&short, &long, &future],
            &[&future, &long, &short],
        ];
        let times = [
            EQ_T - 1_000,
            EQ_T - 300,
            EQ_T,
            EQ_T + 3_600,
            EQ_T + 3_601,
            EQ_T + 19_999,
            EQ_T + 20_000,
            EQ_T + 100_000,
            EQ_T + 100_001,
            EQ_T + 130_000,
        ];
        let mut seen = std::collections::BTreeSet::new();
        let (mut fast, mut slow) = (0usize, 0usize);
        for cas in bundles {
            let ders: Vec<&[u8]> = cas.iter().map(|ca| ca.cert_der()).collect();
            let bundle = CaBundle::from_der_certs(&ders).unwrap();
            for leaf in &leaves {
                let leaf_der = CertificateDer::from(leaf.as_slice());
                let ee = EndEntityCert::try_from(&leaf_der).unwrap();
                for now in times {
                    let now_time =
                        UnixTime::since_unix_epoch(Duration::from_secs(now.unsigned_abs()));
                    if bundle.windows.iter().all(|w| w.contains(now)) {
                        fast += 1;
                    } else {
                        slow += 1;
                    }
                    let got =
                        verify_chain_with_ca_validity(&ee, &bundle, &[], now, now_time).map(|_| ());
                    let want = verify_chain_reference(&ee, &bundle, &[], now, now_time);
                    assert_eq!(got, want, "bundle of {} CAs at {now}", cas.len());
                    seen.insert(got.err().map(|e| e.kind() as u8));
                }
            }
        }
        assert!(fast > 0 && slow > 0, "fast={fast} slow={slow}");
        for kind in [
            None,
            Some(AuthErrorKind::ExpiredToken as u8),
            Some(AuthErrorKind::NotYetValid as u8),
            Some(AuthErrorKind::InvalidCertificate as u8),
        ] {
            assert!(
                seen.contains(&kind),
                "outcome {kind:?} not covered: {seen:?}"
            );
        }
    }

    /// `x509_credential_id` is byte-identical to the pre-change
    /// `format!("X509SHA256={}", encode_hex(sha256(der)))`.
    #[test]
    fn credential_id_matches_reference_format() {
        let inputs: [&[u8]; 5] = [b"", b"\x00", b"\xff\x10\x0a", &[0x30; 777], &[0xa5; 4096]];
        for der_bytes in inputs {
            let reference = format!(
                "X509SHA256={}",
                crate::ca::encode_hex(digest(&SHA256, der_bytes).as_ref())
            );
            let got = x509_credential_id(der_bytes);
            assert_eq!(got, reference);
            assert_eq!(got.len(), "X509SHA256=".len() + 64);
        }
    }

    #[test]
    fn conn_cache_lookup_arc_and_shared_chain_fast_path() {
        let now = 1_750_000_000;
        let clock = FixedClock::new(now);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
        let authn = X509Authenticator::new(CaBundle::from_single_der(ca.cert_der()).unwrap());
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::client("alice", vec!["devs".to_owned()]),
                &clock,
            )
            .unwrap();

        let cache = X509ConnCache::new();
        let first = authn
            .authenticate_der_cached_arc(&cache, &leaf.cert_der, &[], &clock, |id| id)
            .unwrap();
        let second = authn
            .authenticate_der_cached_arc(&cache, &leaf.cert_der, &[], &clock, |id| id)
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.full_verifications(), 1);

        let bundle = authn.current_bundle();
        let looked_arc = cache.lookup_arc(&bundle, now, &leaf.cert_der, &[]).unwrap();
        assert!(Arc::ptr_eq(&first, &looked_arc));
        let looked_owned = cache.lookup(&bundle, now, &leaf.cert_der, &[]).unwrap();
        assert_eq!(looked_owned, *first);

        // Shared Arc<[Box<[u8]>]> chain cache shares both chain and Identity Arc.
        let shared_cache = X509ConnCache::new();
        let chain: Arc<[Box<[u8]>]> = Arc::from(vec![leaf.cert_der.clone().into_boxed_slice()]);
        let s1 = authn
            .authenticate_chain_cached_arc(&shared_cache, &chain, &clock, |id| id)
            .unwrap();
        let s2 = authn
            .authenticate_chain_cached_arc(&shared_cache, &chain, &clock, |id| id)
            .unwrap();
        assert!(Arc::ptr_eq(&s1, &s2));
        assert_eq!(shared_cache.full_verifications(), 1);
        assert!(
            shared_cache
                .lookup_shared_arc(&bundle, now, &chain)
                .is_some_and(|id| Arc::ptr_eq(&id, &s1))
        );

        // Reloading the CA bundle invalidates the cache via Arc::ptr_eq.
        authn.reload_ca_bundle(CaBundle::from_single_der(ca.cert_der()).unwrap());
        let s3 = authn
            .authenticate_chain_cached_arc(&shared_cache, &chain, &clock, |id| id)
            .unwrap();
        assert!(!Arc::ptr_eq(&s1, &s3));
        assert_eq!(shared_cache.full_verifications(), 2);
    }

    #[test]
    fn legacy_x509_v1_root_ca_authenticates_client_leaf_under_allow_v1_roots() {
        use crate::der::{
            OID_COMMON_NAME, encode_oid, encode_sequence, encode_set, encode_utf8_string,
        };
        let now = 1_750_000_000_i64;
        let clock = FixedClock::new(now);
        let rng = SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();

        let mut cn_atv = encode_oid(OID_COMMON_NAME);
        cn_atv.extend_from_slice(&encode_utf8_string("legacy-v1-ca"));
        let ca_name = encode_sequence(&encode_set(&encode_sequence(&cn_atv)));

        // X.509 v1 root CA: omits [0] version tag (defaults to v1) and has no extensions.
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der::encode_integer_unsigned(&[0x01, 0x02, 0x03]));
        tbs_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        tbs_body.extend_from_slice(&ca_name);
        let mut validity = Vec::new();
        validity.extend_from_slice(&der::encode_x509_time(now - 60).unwrap());
        validity.extend_from_slice(&der::encode_x509_time(now + 86_400).unwrap());
        tbs_body.extend_from_slice(&encode_sequence(&validity));
        tbs_body.extend_from_slice(&ca_name);
        tbs_body.extend_from_slice(&der::encode_ec_p256_spki(ca_kp.public_key().as_ref()).unwrap());
        let tbs_der = encode_sequence(&tbs_body);
        let sig = ca_kp.sign(&rng, &tbs_der).unwrap();
        let mut cert_body = tbs_der;
        cert_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        cert_body.extend_from_slice(&der::encode_bit_string(sig.as_ref(), 0));
        let v1_ca_der = encode_sequence(&cert_body);

        // Production strict `from_der_certs` still rejects v1 root CAs.
        assert!(CaBundle::from_der_certs(&[v1_ca_der.as_slice()]).is_err());

        // `from_der_certs_allow_v1_roots` accepts the self-issued v1 root CA.
        let bundle = CaBundle::from_der_certs_allow_v1_roots(&[v1_ca_der.as_slice()]).unwrap();
        let authn = X509Authenticator::new(bundle);

        // Sign a v3 client leaf cert under the v1 root CA and verify authentication succeeds.
        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();
        let mut leaf_cn = encode_oid(OID_COMMON_NAME);
        leaf_cn.extend_from_slice(&encode_utf8_string("v1-client"));
        let leaf_name = encode_sequence(&encode_set(&encode_sequence(&leaf_cn)));
        let mut exts = Vec::new();
        exts.extend_from_slice(&der::encode_extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &encode_sequence(&[]),
        ));
        exts.extend_from_slice(&der::encode_extension(
            OID_KEY_USAGE,
            true,
            &der::encode_bit_string(&[0x80], 7),
        ));
        exts.extend_from_slice(&der::encode_extension(
            der::OID_EXT_KEY_USAGE,
            false,
            &encode_sequence(&der::encode_oid(der::OID_EKU_CLIENT_AUTH)),
        ));
        let mut l_tbs = Vec::new();
        l_tbs.extend_from_slice(&der::encode_tlv(
            TAG_CTX_EXPLICIT_0,
            &der::encode_integer_unsigned(&[2]),
        ));
        l_tbs.extend_from_slice(&der::encode_integer_unsigned(&[0x04, 0x05]));
        l_tbs.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        l_tbs.extend_from_slice(&ca_name);
        l_tbs.extend_from_slice(&encode_sequence(&validity));
        l_tbs.extend_from_slice(&leaf_name);
        l_tbs.extend_from_slice(&der::encode_ec_p256_spki(leaf_kp.public_key().as_ref()).unwrap());
        l_tbs.extend_from_slice(&der::encode_tlv(
            der::TAG_CTX_EXPLICIT_3,
            &encode_sequence(&exts),
        ));
        let l_tbs_der = encode_sequence(&l_tbs);
        let l_sig = ca_kp.sign(&rng, &l_tbs_der).unwrap();
        let mut l_cert = l_tbs_der;
        l_cert.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
        l_cert.extend_from_slice(&der::encode_bit_string(l_sig.as_ref(), 0));
        let leaf_der = encode_sequence(&l_cert);

        let id = authn.authenticate_der(&leaf_der, &[], &clock).unwrap();
        assert_eq!(id.username, "v1-client");

        // A v3 leaf cert is STILL rejected as a trust anchor even under allow_v1_roots.
        assert!(CaBundle::from_der_certs_allow_v1_roots(&[leaf_der.as_slice()]).is_err());
    }
}
