//! Pluggable authentication, impersonation and authorization hooks
//! (allow-all by default).
//!
//! * [`ChainAuthenticator`] runs the [`rk_authn::AuthenticatorChain`] with a
//!   **live, UID-aware** [`BoundObjectLookup`]: only when the chain actually
//!   reaches the ServiceAccount JWT authenticator (no higher-priority X.509
//!   client certificate authenticated the request) AND the token's signature,
//!   issuer, validity window, audience and ServiceAccount claims verified
//!   ([`rk_authn::AuthenticatorChain::authenticate_begin`]), the objects the
//!   token names (`kubernetes.io` claims: ServiceAccount, Secret, Pod, Node)
//!   are read from storage through a [`BoundObjectSource`] (the
//!   [`ApiPipeline`](crate::ApiPipeline) implements it). A forged token
//!   therefore never drives a storage read; deleting or recreating (new UID)
//!   any bound object revokes the token on the next request; a storage error
//!   fails the token closed with the same generic `401 Unauthorized` as every
//!   other authentication failure (upstream `DefaultUnauthorized`, never a
//!   storage or routing error); and an extraneous bearer header can never
//!   fail a request a client certificate already authenticated.
//! * [`impersonate_constrained`] is upstream
//!   `filters/impersonation.WithConstrainedImpersonation` (KEP-5284, Beta
//!   default-on since Kubernetes v1.36: `pkg/features/kube_features.go:2375-2378`,
//!   `staging/src/k8s.io/apiserver/pkg/features/kube_features.go:102,367-370`):
//!   evaluates constrained modes in order (`associated-node`, `arbitrary-node`,
//!   `serviceaccount`, `user-info`) using `impersonate-on:<mode>:<verb>` and
//!   `impersonate:<mode>` on `authentication.k8s.io`, falling back to legacy
//!   `impersonate` ([`impersonate`]); `Impersonate-Uid` / `-Group` / `-Extra-*`
//!   without a user is a `400 Bad Request`.

use core::future::Future;
use core::pin::Pin;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_authorization::{FieldSelectorAttributes, LabelSelectorAttributes};
use rk_api_core::{Node, Pod, Secret, ServiceAccount};
use rk_authn::{
    AuthError, AuthOutcome, AuthRequest, AuthResult, AuthenticatorChain, BearerStep,
    BoundObjectKind, BoundObjectLookup, BoundObjectRecord, CachedBoundObjectRev, CachedTokenEntry,
    Clock as _, KubernetesClaims, SystemClock, TokenSuccessCache, X509ConnCache,
};
use rk_authz::selectors::{SelectorStatus, field_selector_status, label_selector_status};
use rk_client_api::Identity;
use rk_store_api::KvStore;

use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;

/// Credentials presented by one HTTP request.
#[derive(Clone, Copy, Default)]
pub struct Credentials<'a> {
    /// DER client certificate chain (leaf first) from the TLS handshake.
    pub client_cert_chain: &'a [&'a [u8]],
    /// Raw `Authorization` header.
    pub authorization: Option<&'a str>,
    /// The serving connection's X.509 memo ([`ConnPeer::x509_cache`]);
    /// `None` = verify the client certificate from scratch.
    pub x509_cache: Option<&'a X509ConnCache>,
}

impl core::fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credentials")
            .field("client_cert_chain_len", &self.client_cert_chain.len())
            .field("authorization", &self.authorization.map(|_| "[REDACTED]"))
            .field("x509_cache_present", &self.x509_cache.is_some())
            .finish()
    }
}

/// One TLS connection's peer: the DER client chain captured once at the
/// handshake (it cannot change for the connection's life) and that
/// connection's private [`X509ConnCache`]. Created per accepted connection
/// and dropped with it, so a memoized X.509 identity never spans
/// connections.
#[derive(Debug)]
pub struct ConnPeer {
    certs: Vec<Vec<u8>>,
    shared_certs: Arc<[Box<[u8]>]>,
    x509_cache: X509ConnCache,
}

impl Default for ConnPeer {
    fn default() -> Self {
        Self::from_shared(Arc::from([]))
    }
}

impl ConnPeer {
    /// Wraps the handshake's peer chain (leaf first; empty = no client cert).
    #[must_use]
    pub fn new(certs: Vec<Vec<u8>>) -> Self {
        let shared_certs: Arc<[Box<[u8]>]> = certs
            .iter()
            .map(|c| c.clone().into_boxed_slice())
            .collect::<Vec<_>>()
            .into();
        Self {
            certs,
            shared_certs,
            x509_cache: X509ConnCache::new(),
        }
    }

    /// Wraps an immutable shared peer chain (`Arc<[Box<[u8]>]>`) with zero
    /// duplicate DER copies; pairs with [`Authenticator::authenticate_arc`]
    /// for O(1) `Arc::ptr_eq` hits in [`X509ConnCache`].
    #[must_use]
    pub fn from_shared(shared_certs: Arc<[Box<[u8]>]>) -> Self {
        Self {
            certs: Vec::new(),
            shared_certs,
            x509_cache: X509ConnCache::new(),
        }
    }

    /// DER client certificate chain (leaf first).
    #[must_use]
    pub fn certs(&self) -> &[Vec<u8>] {
        &self.certs
    }

    /// Shared immutable DER client certificate chain (leaf first).
    #[must_use]
    pub fn shared_certs(&self) -> &Arc<[Box<[u8]>]> {
        &self.shared_certs
    }

    /// This connection's X.509 authentication memo.
    #[must_use]
    pub fn x509_cache(&self) -> &X509ConnCache {
        &self.x509_cache
    }
}

/// Boxed authentication future.
pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = ApiResult<Identity>> + Send + 'a>>;

/// Boxed zero-clone authentication future returning `Arc<Identity>`.
pub type ArcAuthFuture<'a> = Pin<Box<dyn Future<Output = ApiResult<Arc<Identity>>> + Send + 'a>>;

/// Boxed `TokenReview` evaluation future.
pub type TokenReviewFuture<'a> =
    Pin<Box<dyn Future<Output = ApiResult<rk_api_authentication::TokenReview>> + Send + 'a>>;

/// Request authenticator.
pub trait Authenticator: Send + Sync {
    /// Resolves the caller, or fails with `401 Unauthorized`.
    fn authenticate<'a>(&'a self, creds: &'a Credentials<'a>) -> AuthFuture<'a>;

    /// Zero-clone fast path for HTTP connections backed by [`ConnPeer`]:
    /// implementations with an [`X509ConnCache`] (such as
    /// [`ChainAuthenticator`]) hit O(1) `Arc::ptr_eq` and return a shared
    /// `Arc<Identity>` without cloning `Identity` or comparing DER bytes.
    fn authenticate_arc<'a>(
        &'a self,
        peer: &'a ConnPeer,
        authorization: Option<&'a str>,
    ) -> ArcAuthFuture<'a> {
        Box::pin(async move {
            let chain: Vec<&[u8]> = if peer.shared_certs.is_empty() {
                peer.certs.iter().map(Vec::as_slice).collect()
            } else {
                peer.shared_certs.iter().map(Box::as_ref).collect()
            };
            let creds = Credentials {
                client_cert_chain: &chain,
                authorization,
                x509_cache: Some(peer.x509_cache()),
            };
            self.authenticate(&creds).await.map(Arc::new)
        })
    }

    /// Evaluates a `authentication.k8s.io/v1` `TokenReview` directly through
    /// this authenticator's verification chain and [`BoundObjectSource`] so
    /// `TokenReview` and HTTPS bearer authentication always agree on
    /// bound-object revocation. Returns `None` when this authenticator does
    /// not evaluate bearer tokens.
    fn review_token<'a>(
        &'a self,
        review: &'a rk_api_authentication::TokenReview,
    ) -> Option<TokenReviewFuture<'a>> {
        let _ = review;
        None
    }

    /// Underlying [`AuthenticatorChain`] used for audience-aware
    /// `authentication.k8s.io/v1` `TokenReview` so `TokenReview` and HTTPS
    /// bearer authentication evaluate the exact same authenticators.
    fn token_review_chain(&self) -> Option<Arc<AuthenticatorChain>> {
        None
    }
}

/// Every request is `system:anonymous`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnonymousAuthenticator;

impl Authenticator for AnonymousAuthenticator {
    fn authenticate<'a>(&'a self, _creds: &'a Credentials<'a>) -> AuthFuture<'a> {
        Box::pin(async { Ok(Identity::anonymous()) })
    }

    fn authenticate_arc<'a>(
        &'a self,
        _peer: &'a ConnPeer,
        _authorization: Option<&'a str>,
    ) -> ArcAuthFuture<'a> {
        static ANON: std::sync::LazyLock<Arc<Identity>> =
            std::sync::LazyLock::new(|| Arc::new(Identity::anonymous()));
        Box::pin(async { Ok(Arc::clone(&ANON)) })
    }
}

/// Audit annotation of a legacy token rejected by its invalid-since label
/// (upstream `legacy.go`; value `<secret>/<namespace>`, upstream's order).
pub const AUDIT_LEGACY_TOKEN_INVALIDATED: &str = "authentication.k8s.io/legacy-token-invalidated";
/// Audit annotation of a legacy token from a Secret the ServiceAccount
/// lists in `secrets` (value: the Secret name).
pub const AUDIT_LEGACY_TOKEN_AUTOGENERATED: &str =
    "authentication.k8s.io/legacy-token-autogenerated-secret";
/// Audit annotation of a legacy token from any other Secret (value: the
/// Secret name).
pub const AUDIT_LEGACY_TOKEN_MANUAL: &str = "authentication.k8s.io/legacy-token-manual-secret";
/// Upper bound on the inline last-used stamp
/// ([`BoundObjectSource::record_legacy_token_use`]). Upstream patches inline
/// and only logs a failure; here a conflict, a store error or a slow commit
/// is likewise ignored, and the request never waits longer than this (an
/// abandoned stamp is redone by the token's next use; it is written at most
/// once per Secret per UTC day).
pub const LEGACY_STAMP_TIMEOUT: Duration = Duration::from_millis(500);
/// After a failed or abandoned last-used stamp (an error, or cut off at
/// [`LEGACY_STAMP_TIMEOUT`]) the Secret is not stamped again for this long
/// (F-225): while the store keeps failing, its legacy-token requests add at
/// most one write attempt (and one bounded wait) per window instead of one
/// per request. The stamp is day-granular, so a skipped window only delays it.
pub const LEGACY_STAMP_BACKOFF: Duration = Duration::from_secs(600);
/// Most Secrets [`LegacyStampBackoff`] tracks at once; past this (after
/// dropping expired entries) a new Secret is not stamped: bounded memory,
/// and an unstamped use is the safe side.
const LEGACY_STAMP_BACKOFF_CAP: usize = 4096;
/// Warning for a token from an auto-generated Secret (upstream text).
pub const WARNING_LEGACY_TOKEN_AUTOGENERATED: &str = "Use tokens from the TokenRequest API or manually created secret-based tokens instead of auto-generated secret-based tokens.";

/// The live token Secret a ServiceAccount token names, as prefetched: what
/// legacy-token use tracking needs (upstream `patchSecretWithLastUsedDate`
/// and the `legacy.go` audit annotations).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacySecretUse {
    /// Secret namespace.
    pub namespace: String,
    /// Secret name.
    pub name: String,
    /// Secret UID: the stamp is only written to this exact Secret.
    pub uid: String,
    /// Current [`rk_authn::LEGACY_TOKEN_LAST_USED_LABEL`] value (empty when
    /// absent).
    pub last_used: String,
    /// The ServiceAccount lists this Secret in `secrets` (auto-generated).
    pub autogenerated: bool,
    /// [`rk_authn::legacy_token_invalidated`] for the Secret's labels.
    pub invalidated: bool,
}

/// Per-Secret (by UID) backoff of the last-used stamp ([`LEGACY_STAMP_BACKOFF`]).
/// An attempt arms its Secret's entry BEFORE it touches the store, and only a
/// definite answer ([`StampAttempt::settled`]) disarms it: an error, or a
/// stamp future dropped at the caller's timeout, leaves it armed. An armed
/// entry also turns away concurrent attempts for the same Secret.
#[derive(Debug, Default)]
pub(crate) struct LegacyStampBackoff(Mutex<HashMap<String, std::time::SystemTime>>);

impl LegacyStampBackoff {
    /// Arms `uid` and returns the attempt, or `None` while `uid` is armed
    /// (since less than [`LEGACY_STAMP_BACKOFF`] before `now`; a clock that
    /// stepped back expires it) or the table is full.
    pub(crate) fn try_begin(
        &self,
        uid: &str,
        now: std::time::SystemTime,
    ) -> Option<StampAttempt<'_>> {
        let armed = |since: &std::time::SystemTime| {
            now.duration_since(*since)
                .is_ok_and(|d| d < LEGACY_STAMP_BACKOFF)
        };
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if map.get(uid).is_some_and(armed) {
            return None;
        }
        if map.len() >= LEGACY_STAMP_BACKOFF_CAP && !map.contains_key(uid) {
            map.retain(|_, since| armed(since));
            if map.len() >= LEGACY_STAMP_BACKOFF_CAP {
                return None;
            }
        }
        map.insert(uid.to_owned(), now);
        Some(StampAttempt {
            backoff: self,
            uid: uid.to_owned(),
        })
    }
}

/// An armed stamp attempt ([`LegacyStampBackoff::try_begin`]).
#[must_use]
pub(crate) struct StampAttempt<'a> {
    backoff: &'a LegacyStampBackoff,
    uid: String,
}

impl StampAttempt<'_> {
    /// The attempt got a definite answer (written, gone, or lost to a
    /// concurrent writer): the Secret may be stamped again at once.
    pub(crate) fn settled(self) {
        self.backoff
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.uid);
    }
}

/// One write the API server makes on its own behalf (upstream issues it
/// through its audited loopback client), for the audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InternalWrite {
    /// Verb (`update`).
    pub verb: &'static str,
    /// Plural core-group resource (`secrets`).
    pub resource: &'static str,
    /// Namespace.
    pub namespace: String,
    /// Object name.
    pub name: String,
    /// Final status: `200`, the error's code, or `504` when the caller
    /// abandoned the write at its deadline (its commit is then uncertain).
    pub status_code: u16,
    /// Time from the start of the write to its answer (or abandonment).
    pub duration: Duration,
    /// Error detail (empty on success).
    pub reason: String,
}

/// Sink for [`InternalWrite`]s (the server's audit log).
pub trait InternalWriteAudit: Send + Sync {
    /// Records one finished or abandoned internal write.
    fn record(&self, write: InternalWrite);

    /// F-251: mutating admission changed the legacy-token last-used stamp of
    /// Secret `namespace/name`, which was abandoned uncommitted (the label
    /// does not advance while admission keeps changing the Secret). Called
    /// at most once per Secret per [`LEGACY_STAMP_BACKOFF`]; the server logs
    /// it as a WARN.
    fn legacy_stamp_abandoned(&self, namespace: &str, name: &str) {
        let _unused = (namespace, name);
    }
}

/// Records its [`InternalWrite`] exactly once: with the answer passed to
/// [`Self::finish`], or as abandoned (`504`) when dropped first (the
/// caller's [`LEGACY_STAMP_TIMEOUT`] cut the write off).
struct InternalWriteRecord<'a> {
    audit: Option<&'a dyn InternalWriteAudit>,
    write: Option<InternalWrite>,
    started: Instant,
}

impl<'a> InternalWriteRecord<'a> {
    fn update_secret(audit: Option<&'a dyn InternalWriteAudit>, ns: &str, name: &str) -> Self {
        Self {
            audit,
            write: audit.map(|_| InternalWrite {
                verb: "update",
                resource: "secrets",
                namespace: ns.to_owned(),
                name: name.to_owned(),
                status_code: 504,
                duration: Duration::ZERO,
                reason: "abandoned at the caller's deadline; commit uncertain".to_owned(),
            }),
            started: Instant::now(),
        }
    }

    fn finish(mut self, status_code: u16, reason: String) {
        if let Some(w) = self.write.as_mut() {
            w.status_code = status_code;
            w.reason = reason;
        }
    }
}

impl Drop for InternalWriteRecord<'_> {
    fn drop(&mut self) {
        if let (Some(audit), Some(mut w)) = (self.audit, self.write.take()) {
            w.duration = self.started.elapsed();
            audit.record(w);
        }
    }
}

/// UTC calendar date (`YYYY-MM-DD`) of `t`.
pub(crate) fn utc_date(t: std::time::SystemTime) -> String {
    let mut out = Vec::with_capacity(32);
    rk_api_meta::Time::from_system_time(t).write_rfc3339(&mut out);
    out.truncate(10);
    String::from_utf8(out).unwrap_or_default()
}

/// Upstream `patchSecretWithLastUsedDate`'s coalescing: the stamp is
/// rewritten only when it reads neither today nor tomorrow (UTC), so a
/// token used all day costs one write per day.
#[must_use]
pub fn legacy_last_used_due(last_used: &str, now: std::time::SystemTime) -> Option<String> {
    let today = utc_date(now);
    let tomorrow = utc_date(now + Duration::from_secs(86_400));
    (last_used != today && last_used != tomorrow).then_some(today)
}

/// Prefetched, immutable bound-object records for one token validation.
#[derive(Clone, Debug, Default)]
pub struct BoundObjects {
    records: Vec<(BoundObjectKind, String, String, BoundObjectRecord)>,
    // PERF-ALLOW(secret-derive-debug): LegacySecretUse stores only Secret namespace/name/UID/label, not secret data.
    legacy_secret: Option<LegacySecretUse>,
}

impl BoundObjects {
    /// Records the token Secret for legacy-token use tracking.
    pub fn set_legacy_secret(&mut self, secret: LegacySecretUse) {
        self.legacy_secret = Some(secret);
    }

    /// The token Secret recorded by [`Self::set_legacy_secret`].
    #[must_use]
    pub fn legacy_secret(&self) -> Option<&LegacySecretUse> {
        self.legacy_secret.as_ref()
    }

    /// A copy whose Secret records carry no invalid-since mark (to tell a
    /// token rejected ONLY by that label from one failing another check).
    fn without_legacy_invalidation(&self) -> Self {
        let mut out = self.clone();
        for (kind, _, _, r) in &mut out.records {
            if *kind == BoundObjectKind::Secret {
                r.legacy_token_invalidated = false;
            }
        }
        out
    }

    /// Records a live object.
    pub fn insert(&mut self, kind: BoundObjectKind, ns: &str, name: &str, rec: BoundObjectRecord) {
        self.records
            .push((kind, ns.to_owned(), name.to_owned(), rec));
    }

    /// Number of live records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// No live records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl BoundObjectLookup for BoundObjects {
    fn get(&self, kind: BoundObjectKind, namespace: &str, name: &str) -> Option<BoundObjectRecord> {
        self.records
            .iter()
            .find(|(k, ns, n, _)| *k == kind && ns == namespace && n == name)
            .map(|(_, _, _, r)| r.clone())
    }
}

/// Boxed bound-object prefetch future.
pub type BoundFuture<'a> = Pin<Box<dyn Future<Output = ApiResult<BoundObjects>> + Send + 'a>>;

/// Boxed bound-object prefetch + MVCC revision witnesses future.
pub type BoundWithRevsFuture<'a> = Pin<
    Box<
        dyn Future<Output = ApiResult<(BoundObjects, Option<Vec<CachedBoundObjectRev>>)>>
            + Send
            + 'a,
    >,
>;

/// Boxed bound-object MVCC revision liveness check future.
pub type BoundRevCheckFuture<'a> = Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>>;

/// Counts one client-certificate request against the connection's X.509
/// memo, by the memo's own per-call decision ([`rk_authn::MemoLookup`]; a
/// connection-wide count sampled around the call would misread a hit as a
/// miss while another HTTP/2 stream verifies, F-254): a hit ran no chain
/// verification, a miss ran one. One relaxed atomic increment on a
/// process-wide counter, no labels (F-057).
fn count_x509_memo(hit: bool) {
    let m = rk_metrics::global().rustkube();
    if hit {
        m.x509_conn_cache_hits.inc();
    } else {
        m.x509_conn_cache_misses.inc();
    }
}
/// Live source of the objects a ServiceAccount token is bound to.
pub trait BoundObjectSource: Send + Sync {
    /// Reads the ServiceAccount, Secret, Pod (+ its Node) and Node named by
    /// `claims` (always the claims of a signature-verified token). Missing
    /// objects are simply absent; any other storage error is returned (the
    /// token then fails closed).
    fn prefetch<'a>(&'a self, claims: &'a KubernetesClaims) -> BoundFuture<'a>;

    /// Reads bound objects and, when backed by MVCC storage and no bound object
    /// is currently marked for deletion, returns their `(kind, ns, name, mod_rev)`
    /// witnesses for [`TokenSuccessCache`] verification.
    fn prefetch_with_revs<'a>(&'a self, claims: &'a KubernetesClaims) -> BoundWithRevsFuture<'a> {
        Box::pin(async move { Ok((self.prefetch(claims).await?, None)) })
    }

    /// Cheaply verifies (without decoding full objects) that every recorded
    /// bound object still exists in MVCC storage at the exact recorded `mod_rev`.
    fn check_revs<'a>(&'a self, _revs: &'a [CachedBoundObjectRev]) -> BoundRevCheckFuture<'a> {
        Box::pin(async { Ok(false) })
    }

    /// Stamps `secret` as used today (upstream
    /// `patchSecretWithLastUsedDate`): called for a legacy token that
    /// authenticated or was rejected only by its invalid-since label.
    /// The caller ignores the result and bounds the call by
    /// [`LEGACY_STAMP_TIMEOUT`]: it never fails or holds up
    /// authentication. Default: nothing.
    fn record_legacy_token_use<'a>(
        &'a self,
        _secret: &'a LegacySecretUse,
    ) -> Pin<Box<dyn Future<Output = ApiResult<()>> + Send + 'a>> {
        Box::pin(core::future::ready(Ok(())))
    }
}

/// Runs one TokenReview evaluation as its own authentication (upstream
/// `pkg/registry/authentication/tokenreview/storage.go` authenticates a
/// fresh `fakeReq` with its own context, v1.37.3 `:94-105`): the warnings
/// and audit annotations the REVIEWED token records (e.g. the auto-generated
/// legacy token Warning and annotation) are discarded, never joining the
/// reviewer's response or audit event (F-231).
pub(crate) async fn review_isolated<F: Future>(fut: F) -> F::Output {
    let ((out, _annotations), _warnings) =
        crate::webhook::collect_warnings(crate::webhook::scope_audit_annotations(Box::pin(fut)))
            .await;
    out
}

/// Finishes a lookup-free chain step ([`AuthenticatorChain::authenticate_begin`]
/// / [`AuthenticatorChain::token_review_begin`]): bound objects are read from
/// `source` ONLY for a ServiceAccount JWT whose signature and standard claims
/// already verified. A storage failure is an authentication failure (its
/// detail is never surfaced to the caller).
pub(crate) async fn finish_with_live_bound_objects<B: BoundObjectSource + ?Sized>(
    chain: &AuthenticatorChain,
    source: &B,
    step: AuthResult<BearerStep>,
) -> AuthResult<AuthOutcome> {
    match step? {
        BearerStep::Authenticated(outcome) => Ok(outcome),
        BearerStep::NeedsBoundObjects(verified) => {
            let bound = source
                .prefetch(verified.kubernetes_claims())
                .await
                .map_err(|_store_err| AuthError::unauthenticated("bound object lookup failed"))?;
            if !verified.is_legacy() {
                return chain.finish_bound(verified, &bound);
            }
            let probe = verified.clone();
            let out = chain.finish_bound(verified, &bound);
            if let Some(secret) = bound.legacy_secret() {
                track_legacy_token_use(chain, source, probe, &bound, secret, out.is_ok()).await;
            }
            out
        }
    }
}

/// Upstream `legacyValidator.Validate` tail (`legacy.go:151-182`): a legacy
/// token that passed every check is audited as from an auto-generated or a
/// manual Secret (plus a warning for the former); one rejected ONLY by a
/// nonempty invalid-since label (upstream checks the label last) is audited
/// as invalidated. Both stamp the Secret's last-used date; any other
/// rejection records nothing.
async fn track_legacy_token_use<B: BoundObjectSource + ?Sized>(
    chain: &AuthenticatorChain,
    source: &B,
    probe: rk_authn::SignatureVerifiedToken,
    bound: &BoundObjects,
    secret: &LegacySecretUse,
    authenticated: bool,
) {
    let annotation = if authenticated && secret.autogenerated {
        crate::webhook::push_warnings(vec![WARNING_LEGACY_TOKEN_AUTOGENERATED.to_owned()]);
        (AUDIT_LEGACY_TOKEN_AUTOGENERATED, secret.name.clone())
    } else if authenticated {
        (AUDIT_LEGACY_TOKEN_MANUAL, secret.name.clone())
    } else if secret.invalidated
        && chain
            .finish_bound(probe, &bound.without_legacy_invalidation())
            .is_ok()
    {
        (
            AUDIT_LEGACY_TOKEN_INVALIDATED,
            format!("{}/{}", secret.name, secret.namespace),
        )
    } else {
        return;
    };
    crate::webhook::push_audit_annotations(&[(annotation.0.to_owned(), annotation.1)]);
    // Best effort and bounded: the outcome never changes authentication.
    drop(tokio::time::timeout(LEGACY_STAMP_TIMEOUT, source.record_legacy_token_use(secret)).await);
}

/// [`rk_authn::AuthenticatorChain`] adapter (x509 → SA JWT → bootstrap token
/// → optional anonymous) over a live [`BoundObjectSource`].
pub struct ChainAuthenticator {
    chain: Arc<AuthenticatorChain>,
    source: Arc<dyn BoundObjectSource>,
    token_cache: TokenSuccessCache,
}

impl core::fmt::Debug for ChainAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChainAuthenticator")
            .field("chain", &self.chain)
            .field("token_cache", &self.token_cache)
            .finish_non_exhaustive()
    }
}

impl ChainAuthenticator {
    /// Wraps `chain`; bound ServiceAccount tokens are validated against
    /// `source` (typically the serving [`ApiPipeline`](crate::ApiPipeline)).
    #[must_use]
    pub fn new(chain: AuthenticatorChain, source: Arc<dyn BoundObjectSource>) -> Self {
        Self {
            chain: Arc::new(chain),
            source,
            token_cache: TokenSuccessCache::default(),
        }
    }

    /// Authenticates the bearer / anonymous phase with a short-TTL,
    /// MVCC-revision-verified ServiceAccount JWT success cache.
    async fn authenticate_bearer_or_anon(&self, req: &AuthRequest<'_>) -> ApiResult<Arc<Identity>> {
        let mut jwt_hash: Option<[u8; 32]> = None;
        let now_unix = SystemClock.now_unix_secs();
        let retire_gen = self.chain.sa_key_retirement_generation();
        if self.chain.has_service_account() {
            if let Some(header) = req.authorization_header {
                if let Ok(token) = rk_authn::parse_bearer_header(header) {
                    if token.bytes().filter(|&b| b == b'.').count() == 2 {
                        let hash = TokenSuccessCache::hash_token(token);
                        if let Some(cached) = self.token_cache.get(&hash, now_unix, retire_gen) {
                            match self.source.check_revs(&cached.bound_revs).await {
                                Ok(true) => return Ok(cached.identity),
                                Ok(false) | Err(_) => {
                                    self.token_cache.invalidate(&hash);
                                }
                            }
                        }
                        jwt_hash = Some(hash);
                    }
                }
            }
        }

        let step = self.chain.authenticate_begin(req, &SystemClock);
        match step {
            Ok(BearerStep::Authenticated(outcome)) => {
                Ok(Arc::new(stamp_client_cert(outcome.identity, None)))
            }
            Ok(BearerStep::NeedsBoundObjects(verified)) => {
                let is_legacy = verified.is_legacy();
                let not_before_unix = verified.not_before_unix();
                let expires_at_unix = verified.expires_at_unix();
                let (bound, revs) = self
                    .source
                    .prefetch_with_revs(verified.kubernetes_claims())
                    .await
                    .map_err(|_store_err| ApiError::unauthorized("Unauthorized"))?;
                if is_legacy {
                    let probe = verified.clone();
                    let out = self.chain.finish_bound(verified, &bound);
                    if let Some(secret) = bound.legacy_secret() {
                        track_legacy_token_use(
                            &self.chain,
                            &*self.source,
                            probe,
                            &bound,
                            secret,
                            out.is_ok(),
                        )
                        .await;
                    }
                    let outcome =
                        out.map_err(|_auth_err| ApiError::unauthorized("Unauthorized"))?;
                    return Ok(Arc::new(stamp_client_cert(outcome.identity, None)));
                }
                let outcome = self
                    .chain
                    .finish_bound(verified, &bound)
                    .map_err(|_auth_err| ApiError::unauthorized("Unauthorized"))?;
                let identity = Arc::new(stamp_client_cert(outcome.identity, None));
                if let (Some(hash), Some(revs)) = (jwt_hash, revs) {
                    if now_unix >= not_before_unix && now_unix < expires_at_unix {
                        self.token_cache.insert(
                            hash,
                            CachedTokenEntry {
                                identity: Arc::clone(&identity),
                                not_before_unix,
                                expires_at_unix,
                                key_retire_gen: retire_gen,
                                bound_revs: revs.into(),
                            },
                        );
                    }
                }
                Ok(identity)
            }
            Err(_auth_err) => Err(ApiError::unauthorized("Unauthorized")),
        }
    }

    /// Returns the shared [`AuthenticatorChain`] backing this authenticator.
    #[must_use]
    pub fn authenticator_chain(&self) -> Arc<AuthenticatorChain> {
        Arc::clone(&self.chain)
    }

    /// Evaluates a Kubernetes `authentication.k8s.io/v1`
    /// [`TokenReview`](rk_api_authentication::TokenReview) through the full
    /// audience-aware [`AuthenticatorChain`] (ServiceAccount JWTs and
    /// bootstrap/static bearer tokens) with live bound-object lookup.
    pub async fn authenticate_token_with_audiences(
        &self,
        review: &rk_api_authentication::TokenReview,
    ) -> ApiResult<rk_api_authentication::TokenReview> {
        let step = self.chain.token_review_begin(review, &SystemClock);
        let result = finish_with_live_bound_objects(&self.chain, &*self.source, step).await;
        Ok(rk_authn::token_review_response(review, result))
    }
}

impl Authenticator for ChainAuthenticator {
    fn authenticate<'a>(&'a self, creds: &'a Credentials<'a>) -> AuthFuture<'a> {
        Box::pin(async move {
            let req = |authorization_header| AuthRequest {
                client_cert_chain: creds.client_cert_chain,
                authorization_header,
                required_audiences: &[],
            };
            // X.509 runs first in the chain and never consults bound
            // objects: a valid client certificate authenticates without the
            // bearer header being looked at, let alone its bound objects
            // being read from storage. With a per-connection memo the
            // (stamped) success is reused while its CA bundle snapshot is
            // active and its chain is within validity; failures are never
            // memoized and fall through exactly as before.
            if let Some((leaf, intermediates)) = creds.client_cert_chain.split_first() {
                let x509 = match (creds.x509_cache, self.chain.x509()) {
                    (Some(cache), Some(x509)) => {
                        let (result, lookup) = x509.authenticate_der_memo(
                            cache,
                            leaf,
                            intermediates,
                            &SystemClock,
                            |identity| stamp_client_cert(identity, Some(leaf)),
                        );
                        count_x509_memo(lookup == rk_authn::MemoLookup::Hit);
                        result
                    }
                    _ => self
                        .chain
                        .authenticate(&req(None), &BoundObjects::default(), &SystemClock)
                        .map(|o| stamp_client_cert(o.identity, Some(leaf))),
                };
                if let Ok(identity) = x509 {
                    return Ok(identity);
                }
            }
            // The SA JWT authenticator is next: short-TTL MVCC-verified
            // token-success cache avoids repeated ES256 verification and
            // bound-object decoding on hot tokens while immediately revoking on
            // deletion, update, expiry, or key retirement.
            let bearer_req = req(creds.authorization);
            self.authenticate_bearer_or_anon(&bearer_req)
                .await
                .map(|id| (*id).clone())
        })
    }

    fn authenticate_arc<'a>(
        &'a self,
        peer: &'a ConnPeer,
        authorization: Option<&'a str>,
    ) -> ArcAuthFuture<'a> {
        Box::pin(async move {
            let shared_chain = peer.shared_certs();
            if let Some(leaf) = shared_chain.first() {
                let leaf_slice: &[u8] = leaf.as_ref();
                if let Some(x509) = self.chain.x509() {
                    let (result, lookup) = x509.authenticate_chain_memo_arc(
                        peer.x509_cache(),
                        shared_chain,
                        &SystemClock,
                        |id| stamp_client_cert(id, Some(&leaf_slice)),
                    );
                    count_x509_memo(lookup == rk_authn::MemoLookup::Hit);
                    if let Ok(identity) = result {
                        return Ok(identity);
                    }
                } else {
                    let slices: Vec<&[u8]> = shared_chain.iter().map(Box::as_ref).collect();
                    let req = AuthRequest {
                        client_cert_chain: &slices,
                        authorization_header: None,
                        required_audiences: &[],
                    };
                    if let Ok(o) =
                        self.chain
                            .authenticate(&req, &BoundObjects::default(), &SystemClock)
                    {
                        return Ok(Arc::new(stamp_client_cert(o.identity, Some(&leaf_slice))));
                    }
                }
            }
            let slices: Vec<&[u8]> = shared_chain.iter().map(Box::as_ref).collect();
            let req = AuthRequest {
                client_cert_chain: &slices,
                authorization_header: authorization,
                required_audiences: &[],
            };
            self.authenticate_bearer_or_anon(&req).await
        })
    }

    fn review_token<'a>(
        &'a self,
        review: &'a rk_api_authentication::TokenReview,
    ) -> Option<TokenReviewFuture<'a>> {
        Some(Box::pin(self.authenticate_token_with_audiences(review)))
    }

    fn token_review_chain(&self) -> Option<Arc<AuthenticatorChain>> {
        Some(Arc::clone(&self.chain))
    }
}

/// Server-controlled client-certificate identity: an X.509-authenticated
/// caller gets the SHA-256 of its DER `leaf` certificate in
/// `extra[`[`rk_authn::EXTRA_CLIENT_CERT_SHA256`]`]` and the SHA-256 of that
/// certificate's `SubjectPublicKeyInfo` key bytes (the canonical bytes a
/// node-identity claim's `ownerPublicKey` hex-encodes) in
/// `extra[`[`rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256`]`]` (copied onto a
/// CSR's `spec.extra`, they prove WHICH certificate and key pair created
/// the request); any other caller (`leaf = None`) never carries either key.
fn stamp_client_cert(mut identity: Identity, leaf: Option<&&[u8]>) -> Identity {
    identity.extra.remove(rk_authn::EXTRA_CLIENT_CERT_SHA256);
    identity
        .extra
        .remove(rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256);
    if let Some(der) = leaf {
        identity.extra.insert(
            rk_authn::EXTRA_CLIENT_CERT_SHA256.to_owned(),
            vec![rk_authn::sha256_hex(der)],
        );
        // The X.509 authenticator already parsed (and verified) this leaf;
        // an unparseable one simply carries no key digest (fails closed).
        if let Ok(cert) = rk_authn::parse_certificate(der) {
            identity.extra.insert(
                rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256.to_owned(),
                vec![rk_authn::public_key_sha256_hex(&cert.subject_public_key)],
            );
        }
    }
    identity
}

/// RustKube-specific client-certificate provenance `UserInfo.extra` keys that
/// ONLY X.509 authentication may stamp (never bearer tokens, never
/// impersonation).
///
/// # Intentional deviation from upstream Kubernetes v1.37.3
/// Upstream `staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go:463-498`
/// has no certificate-provenance extra keys and subjects every
/// `Impersonate-Extra-*` key to ordinary `validateExtra` + `userextras`
/// authorization. RustKube reserves these two keys as a cryptographic
/// certificate-provenance guarantee for CSR signing
/// ([`rk_authn::EXTRA_CLIENT_CERT_SHA256`],
/// [`rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256`]); letting an impersonator
/// assert them would forge X.509 provenance. Impersonating either key is
/// therefore rejected with the same `403 Forbidden` (`userextras` in
/// `authentication.k8s.io`) `Status` shape upstream returns for a denied extra
/// (`mode.go:468-475`). Every other extra key follows upstream validation and
/// authorization identically.
pub const RESERVED_CLIENT_CERT_EXTRAS: [&str; 2] = [
    rk_authn::EXTRA_CLIENT_CERT_SHA256,
    rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256,
];

pub(crate) fn bound_record(m: &rk_api_meta::ObjectMeta) -> BoundObjectRecord {
    let mut r = BoundObjectRecord::new(m.uid.clone());
    r.deletion_timestamp = m.deletion_timestamp.map(|t| t.unix_seconds());
    r
}

impl<S: KvStore> BoundObjectSource for ApiPipeline<S> {
    fn prefetch<'a>(&'a self, c: &'a KubernetesClaims) -> BoundFuture<'a> {
        Box::pin(async move { Ok(self.prefetch_with_revs(c).await?.0) })
    }

    #[allow(clippy::too_many_lines)]
    fn prefetch_with_revs<'a>(&'a self, c: &'a KubernetesClaims) -> BoundWithRevsFuture<'a> {
        Box::pin(async move {
            let mut out = BoundObjects::default();
            let mut revs: Vec<CachedBoundObjectRev> = Vec::with_capacity(4);
            let mut cacheable = true;
            let opts = crate::pipeline::storage_decode_options();
            let ns = c.namespace.as_str();
            let sa_name = c.serviceaccount.name.as_str();
            let mut sa_secrets = Vec::new();
            if let Some((_, entry)) = self
                .fetch_entry::<ServiceAccount>(ns, sa_name)
                .await
                .map_err(|e| ApiError::store(gr("", "serviceaccounts"), sa_name, &e))?
            {
                let meta = if c.secret.is_some() {
                    let sa = self.decode_stored_for_read::<ServiceAccount>(&entry)?;
                    sa_secrets = sa.secrets.into_iter().map(|r| r.name).collect();
                    sa.metadata
                } else {
                    rk_wire::decode_protobuf_metadata::<ServiceAccount>(&entry.value, &opts)
                        .map_err(|e| ApiError::internal(format!("decode serviceaccounts: {e}")))?
                };
                if meta.deletion_timestamp.is_some() {
                    cacheable = false;
                }
                revs.push(CachedBoundObjectRev {
                    kind: BoundObjectKind::ServiceAccount,
                    namespace: ns.to_owned(),
                    name: sa_name.to_owned(),
                    mod_rev: entry.mod_rev.get(),
                });
                out.insert(
                    BoundObjectKind::ServiceAccount,
                    ns,
                    sa_name,
                    bound_record(&meta),
                );
            }
            if let Some(s) = &c.secret {
                if let Some((_, entry)) = self
                    .fetch_entry::<Secret>(ns, &s.name)
                    .await
                    .map_err(|e| ApiError::store(gr("", "secrets"), &s.name, &e))?
                {
                    let o = self.decode_stored_for_read::<Secret>(&entry)?;
                    if o.metadata.deletion_timestamp.is_some() {
                        cacheable = false;
                    }
                    revs.push(CachedBoundObjectRev {
                        kind: BoundObjectKind::Secret,
                        namespace: ns.to_owned(),
                        name: s.name.clone(),
                        mod_rev: entry.mod_rev.get(),
                    });
                    // Legacy Secret-based tokens are checked against the
                    // Secret's `data["token"]` and invalid-since label (the
                    // type is recorded but, as upstream, not checked).
                    let mut r = bound_record(&o.metadata);
                    r.secret_type = Some(o.type_.clone());
                    r.secret_token = o
                        .data
                        .as_ref()
                        .and_then(|d| d.get("token"))
                        .and_then(Clone::clone);
                    r.legacy_token_invalidated =
                        rk_authn::legacy_token_invalidated(o.metadata.labels.as_ref());
                    out.set_legacy_secret(LegacySecretUse {
                        namespace: ns.to_owned(),
                        name: s.name.clone(),
                        uid: o.metadata.uid.clone(),
                        last_used: o
                            .metadata
                            .labels
                            .as_ref()
                            .and_then(|l| l.get(rk_authn::LEGACY_TOKEN_LAST_USED_LABEL))
                            .cloned()
                            .unwrap_or_default(),
                        autogenerated: sa_secrets.contains(&s.name),
                        invalidated: r.legacy_token_invalidated,
                    });
                    out.insert(BoundObjectKind::Secret, ns, &s.name, r);
                }
            }
            if let Some(p) = &c.pod {
                if let Some((_, entry)) = self
                    .fetch_entry::<Pod>(ns, &p.name)
                    .await
                    .map_err(|e| ApiError::store(gr("", "pods"), &p.name, &e))?
                {
                    let pod = self.decode_stored_for_read::<Pod>(&entry)?;
                    if pod.metadata.deletion_timestamp.is_some() {
                        cacheable = false;
                    }
                    revs.push(CachedBoundObjectRev {
                        kind: BoundObjectKind::Pod,
                        namespace: ns.to_owned(),
                        name: p.name.clone(),
                        mod_rev: entry.mod_rev.get(),
                    });
                    let mut r = bound_record(&pod.metadata)
                        .with_service_account_name(pod.spec.service_account_name.clone());
                    if !pod.spec.node_name.is_empty() {
                        let node_uid = match self
                            .fetch_entry::<Node>("", &pod.spec.node_name)
                            .await
                            .map_err(|e| {
                                ApiError::store(gr("", "nodes"), &pod.spec.node_name, &e)
                            })? {
                            Some((_, nentry)) => {
                                let nmeta =
                                    rk_wire::decode_protobuf_metadata::<Node>(&nentry.value, &opts)
                                        .map_err(|e| {
                                            ApiError::internal(format!("decode nodes: {e}"))
                                        })?;
                                Some(nmeta.uid)
                            }
                            None => None,
                        };
                        r = r.with_node(pod.spec.node_name.clone(), node_uid);
                    }
                    out.insert(BoundObjectKind::Pod, ns, &p.name, r);
                }
            }
            if let Some(n) = &c.node {
                if let Some((_, entry)) = self
                    .fetch_entry::<Node>("", &n.name)
                    .await
                    .map_err(|e| ApiError::store(gr("", "nodes"), &n.name, &e))?
                {
                    let meta = rk_wire::decode_protobuf_metadata::<Node>(&entry.value, &opts)
                        .map_err(|e| ApiError::internal(format!("decode nodes: {e}")))?;
                    if meta.deletion_timestamp.is_some() {
                        cacheable = false;
                    }
                    revs.push(CachedBoundObjectRev {
                        kind: BoundObjectKind::Node,
                        namespace: String::new(),
                        name: n.name.clone(),
                        mod_rev: entry.mod_rev.get(),
                    });
                    out.insert(BoundObjectKind::Node, "", &n.name, bound_record(&meta));
                }
            }
            Ok((out, cacheable.then_some(revs)))
        })
    }

    fn check_revs<'a>(&'a self, revs: &'a [CachedBoundObjectRev]) -> BoundRevCheckFuture<'a> {
        Box::pin(async move {
            for r in revs {
                let live = match r.kind {
                    BoundObjectKind::ServiceAccount => self
                        .fetch_entry::<ServiceAccount>(&r.namespace, &r.name)
                        .await
                        .map_err(|e| ApiError::store(gr("", "serviceaccounts"), &r.name, &e))?,
                    BoundObjectKind::Secret => self
                        .fetch_entry::<Secret>(&r.namespace, &r.name)
                        .await
                        .map_err(|e| ApiError::store(gr("", "secrets"), &r.name, &e))?,
                    BoundObjectKind::Pod => self
                        .fetch_entry::<Pod>(&r.namespace, &r.name)
                        .await
                        .map_err(|e| ApiError::store(gr("", "pods"), &r.name, &e))?,
                    BoundObjectKind::Node => self
                        .fetch_entry::<Node>("", &r.name)
                        .await
                        .map_err(|e| ApiError::store(gr("", "nodes"), &r.name, &e))?,
                };
                if live.is_none_or(|(_, e)| e.mod_rev.get() != r.mod_rev) {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    fn record_legacy_token_use<'a>(
        &'a self,
        secret: &'a LegacySecretUse,
    ) -> Pin<Box<dyn Future<Output = ApiResult<()>> + Send + 'a>> {
        Box::pin(async move {
            // The stamp is the API server's own write (upstream: a separate
            // loopback request): its admission audit annotations and
            // warnings never join the authenticating request's.
            let write = self.mark_legacy_token_used(secret, std::time::SystemTime::now());
            let ((res, _annotations), _warnings) = crate::webhook::collect_warnings(
                crate::webhook::scope_audit_annotations(Box::pin(write)),
            )
            .await;
            res.map(drop)
        })
    }
}

impl<S: KvStore> ApiPipeline<S> {
    /// Upstream `patchSecretWithLastUsedDate`: stamps
    /// [`rk_authn::LEGACY_TOKEN_LAST_USED_LABEL`] with `now`'s UTC date
    /// unless it already reads today or tomorrow
    /// ([`legacy_last_used_due`]). UID-guarded like upstream's
    /// `WithUID` patch: the live Secret must still be `secret.uid` (a
    /// recreated Secret of that name is never stamped), and the update
    /// carries the live `resourceVersion` (a concurrent writer wins).
    /// After an error, or a stamp abandoned at the caller's timeout, the
    /// Secret is skipped for [`LEGACY_STAMP_BACKOFF`] (F-225). F-251: the
    /// write is [`crate::pipeline::WriteOpts::exact`], so mutating admission
    /// cannot commit any other Secret change with it: a stamp it changed is
    /// abandoned uncommitted (`Ok(false)`, backoff kept armed);
    /// authentication never depends on the stamp. The write
    /// itself is reported to the [`InternalWriteAudit`] sink, if any
    /// ([`Self::with_internal_write_audit`]). Returns whether it wrote.
    ///
    /// # Errors
    /// A storage failure other than a conflict or a vanished Secret.
    pub async fn mark_legacy_token_used(
        &self,
        secret: &LegacySecretUse,
        now: std::time::SystemTime,
    ) -> ApiResult<bool> {
        let Some(today) = legacy_last_used_due(&secret.last_used, now) else {
            return Ok(false);
        };
        if secret.uid.is_empty() {
            return Ok(false);
        }
        let Some(attempt) = self.legacy_stamp_backoff.try_begin(&secret.uid, now) else {
            return Ok(false);
        };
        let Some(mut live) = self
            .lookup::<Secret>(&secret.namespace, &secret.name)
            .await?
        else {
            attempt.settled();
            return Ok(false);
        };
        if live.metadata.uid != secret.uid {
            attempt.settled();
            return Ok(false);
        }
        live.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(rk_authn::LEGACY_TOKEN_LAST_USED_LABEL.to_owned(), today);
        let mut id = Identity::new(crate::flowcontrol::CONTROLLER_USER);
        id.groups.push("system:masters".to_owned());
        let mut w = crate::pipeline::WriteOpts::new(&id, false);
        // F-251: the stamp changes one label; mutating admission may not
        // change anything else (or anything at all) in the same write.
        w.exact = true;
        let record = InternalWriteRecord::update_secret(
            self.internal_write_audit.as_deref(),
            &secret.namespace,
            &secret.name,
        );
        let res = Box::pin(self.update::<Secret>(
            &secret.namespace,
            &secret.name,
            live,
            crate::pipeline::UpdateMode::Main,
            &w,
        ))
        .await;
        match res {
            Ok(_) => {
                record.finish(200, String::new());
                attempt.settled();
                Ok(true)
            }
            Err(e) => {
                record.finish(e.code(), e.to_string());
                if e.is_admission_changed_exact_write() {
                    // Abandoned, nothing committed: the attempt stays armed
                    // (no retry per request through the same admission), so
                    // this is reported once per Secret per backoff.
                    if let Some(a) = self.internal_write_audit.as_deref() {
                        a.legacy_stamp_abandoned(&secret.namespace, &secret.name);
                    }
                    return Ok(false);
                }
                if e.code() == 409 || e.code() == 404 {
                    attempt.settled();
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Impersonation
// ---------------------------------------------------------------------------

/// `Impersonate-User` header.
pub const IMPERSONATE_USER: &str = "impersonate-user";
/// `Impersonate-Uid` header.
pub const IMPERSONATE_UID: &str = "impersonate-uid";
/// `Impersonate-Group` header (repeatable).
pub const IMPERSONATE_GROUP: &str = "impersonate-group";
/// `Impersonate-Extra-<key>` header prefix (repeatable).
pub const IMPERSONATE_EXTRA_PREFIX: &str = "impersonate-extra-";

const AUTHENTICATION_GROUP: &str = "authentication.k8s.io";
const ALL_AUTHENTICATED: &str = "system:authenticated";
const ALL_UNAUTHENTICATED: &str = "system:unauthenticated";
const ANONYMOUS: &str = "system:anonymous";
const NODES_GROUP: &str = "system:nodes";
const NODE_USERNAME_PREFIX: &str = "system:node:";
const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";
const SYSTEM_PRIVILEGED_GROUP: &str = "system:masters";
/// Extra key passed to the authorizer during `associated-node` constrained
/// impersonation (`staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go:162`).
pub const ASSOCIATED_NODE_KEYS_EXTRA: &str = "authentication.kubernetes.io/associated-node-keys";
/// Upstream `manyAuthorizationChecksInLoop` (`mode.go:424`).
const MANY_AUTHZ_CHECKS_IN_LOOP: usize = 4;
/// Upstream `modeIndexCache` capacity (`cache.go:78`).
const MODE_INDEX_CACHE_CAPACITY: usize = 10_000;
/// Bounded per-mode decision cache capacity (2,048 × 8 buckets = 16,384 max
/// across outer + inner constrained modes, preventing excessive RSS growth
/// while covering typical cluster traffic).
const DECISION_CACHE_CAPACITY: usize = 2_048;
/// Upstream constrained impersonation decision cache TTL (`cache.go:115`:
/// `10 * time.Second`, matching `TokenSuccessCacheTTL`).
pub const IMPERSONATION_CACHE_TTL: Duration = Duration::from_secs(10);

/// Constraint string for associated-node constrained impersonation.
pub const CONSTRAINT_ASSOCIATED_NODE: &str = "impersonate:associated-node";
/// Constraint string for arbitrary-node constrained impersonation.
pub const CONSTRAINT_ARBITRARY_NODE: &str = "impersonate:arbitrary-node";
/// Constraint string for serviceaccount constrained impersonation.
pub const CONSTRAINT_SERVICE_ACCOUNT: &str = "impersonate:serviceaccount";
/// Constraint string for user-info constrained impersonation.
pub const CONSTRAINT_USER_INFO: &str = "impersonate:user-info";

/// Successful impersonation result carrying both the resulting [`Identity`]
/// and the KEP-5284 audit constraint (`""` for legacy `impersonate`,
/// `"impersonate:<mode>"` for constrained modes; upstream
/// `staging/src/k8s.io/apiserver/pkg/audit/context.go:149-154`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpersonationOutcome {
    /// Impersonated identity under which the request executes.
    pub identity: Identity,
    /// Audit constraint (`""` for legacy impersonation).
    pub constraint: &'static str,
}

/// Successful impersonation attribution captured for audit events (upstream
/// `staging/src/k8s.io/apiserver/pkg/audit/context.go:135-156`): preserves the
/// authenticated caller separately from the effective impersonated identity
/// and records the KEP-5284 constraint (`""` for legacy impersonation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpersonationAudit {
    /// Authenticated caller (`audit.Event.User`).
    pub caller: Identity,
    /// Effective impersonated identity (`audit.Event.ImpersonatedUser`).
    pub impersonated: Identity,
    /// KEP-5284 `AuthenticationMetadata.ImpersonationConstraint` (`""` for legacy).
    pub constraint: &'static str,
}

tokio::task_local! {
    static IMPERSONATION_AUDIT_CAPTURE: Arc<Mutex<Option<ImpersonationAudit>>>;
}

/// Runs `fut` inside a task-local scope that captures any successful
/// [`ApiPipeline::impersonate_for_request`] attribution (both HTTPS and
/// Loopback, including cache hits) for structured audit logging.
pub async fn scope_impersonation_audit<F: Future>(
    fut: F,
) -> (F::Output, Option<ImpersonationAudit>) {
    let slot = Arc::new(Mutex::new(None));
    let out = IMPERSONATION_AUDIT_CAPTURE
        .scope(Arc::clone(&slot), fut)
        .await;
    let captured = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    (out, captured)
}

fn record_impersonation_audit(caller: &Identity, outcome: &ImpersonationOutcome) {
    let _captured = IMPERSONATION_AUDIT_CAPTURE
        .try_with(|slot| {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(ImpersonationAudit {
                caller: caller.clone(),
                impersonated: outcome.identity.clone(),
                constraint: outcome.constraint,
            });
        })
        .is_ok();
}

/// Target request attributes for KEP-5284 `impersonate-on:<mode>:<verb>`
/// authorization (`staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/constrained_impersonation.go:91`,
/// `filters/authorization.go:113-149`, `request/requestinfo.go:191-271`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImpersonationTarget {
    /// Kubernetes or HTTP verb (`get`, `list`, `watch`, `create`, `update`, ...).
    pub verb: String,
    /// `true` for API resource requests, `false` for non-resource paths.
    pub resource_request: bool,
    /// API group (`""` for core v1).
    pub api_group: String,
    /// API version (`"v1"`, `"v1beta1"`, or `""` for non-resource paths).
    pub api_version: String,
    /// Plural resource name (`pods`, `configmaps`, ...).
    pub resource: String,
    /// Optional subresource (`status`, `log`, ...).
    pub subresource: String,
    /// Namespace (`""` for cluster-scoped or all-namespace requests; for
    /// `/api/v1/namespaces/<name>`, equals `<name>` per `requestinfo.go:191-204`).
    pub namespace: String,
    /// Object name (`""` for collections).
    pub name: String,
    /// Request URL path.
    pub path: String,
    /// Unparsed `fieldSelector` query parameter when the verb supports
    /// selectors (`list`, `watch`, `deletecollection`) and did not use a
    /// deprecated verb-via-path prefix (`requestinfo.go:259-271`).
    pub field_selector: String,
    /// Unparsed `labelSelector` query parameter when the verb supports
    /// selectors (`list`, `watch`, `deletecollection`) and did not use a
    /// deprecated verb-via-path prefix (`requestinfo.go:259-271`).
    pub label_selector: String,
}

impl ImpersonationTarget {
    /// Builds [`AuthzAttributes`] for `identity` and `verb` forwarding every
    /// attribute of this request (`filters/authorization.go:113-149`,
    /// `mode.go:548-557`).
    #[must_use]
    pub fn as_authz_attrs<'a>(
        &'a self,
        identity: &'a Identity,
        verb: &'a str,
    ) -> AuthzAttributes<'a> {
        AuthzAttributes {
            identity,
            verb,
            resource_request: self.resource_request,
            api_group: &self.api_group,
            api_version: &self.api_version,
            resource: &self.resource,
            subresource: &self.subresource,
            namespace: &self.namespace,
            name: &self.name,
            path: &self.path,
            field_selector: &self.field_selector,
            label_selector: &self.label_selector,
        }
    }
}

/// Bounded per-pipeline KEP-5284 impersonation cache combining:
/// * `modeIndexCache` (`cache.go:44-80`): username → last successful mode index
///   (ordering hint, capacity 10,000);
/// * per-constrained-mode outer (`skipAttributes = false`) and inner
///   (`skipAttributes = true`) 10-second expiring decision caches
///   (`cache.go:82-322`, `mode.go:247-376`), bounded at 10,000 entries each.
///   Legacy mode never caches decisions (`mode.go:340`).
#[derive(Debug, Default)]
pub(crate) struct ImpersonationModeCache {
    idx: Mutex<ModeCacheInner>,
    outer: [Mutex<ExpiringDecisionCache>; 4],
    inner: [Mutex<ExpiringDecisionCache>; 4],
}

#[derive(Debug, Default)]
struct ModeCacheInner {
    map: HashMap<u128, usize, crate::rest::Fnv1aBuildHasher>,
    order: VecDeque<u128>,
}

/// Namespaced SHA-256 cache key matching upstream `cacheKeyBuilder.build`
/// (`cache.go:210-217,313-321`): keeping `requestor_name` unhashed alongside
/// the SHA-256 digest guarantees a collision can never cross requestors.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DecisionCacheKey {
    requestor_name: String,
    digest: [u8; 32],
}

#[derive(Debug, Default)]
struct ExpiringDecisionCache {
    map: HashMap<
        Arc<DecisionCacheKey>,
        (ImpersonationOutcome, Instant, u64),
        crate::rest::Fnv1aBuildHasher,
    >,
    order: VecDeque<(Instant, u64, Arc<DecisionCacheKey>)>,
    next_gen: u64,
}

impl ExpiringDecisionCache {
    fn get(&mut self, key: &DecisionCacheKey, now: Instant) -> Option<ImpersonationOutcome> {
        let expired = match self.map.get(key) {
            Some((outcome, expires_at, _)) if now < *expires_at => return Some(outcome.clone()),
            Some(_) => true,
            None => false,
        };
        if expired {
            self.map.remove(key);
        }
        None
    }

    fn set(&mut self, key: DecisionCacheKey, outcome: ImpersonationOutcome, now: Instant) {
        let expires_at = now + IMPERSONATION_CACHE_TTL;
        self.next_gen = self.next_gen.wrapping_add(1);
        let entry_gen = self.next_gen;
        if let Some((existing_key, slot)) = self
            .map
            .get_key_value(&key)
            .map(|(k, _)| Arc::clone(k))
            .and_then(|k| {
                let slot = self.map.get_mut(&k)?;
                Some((k, slot))
            })
        {
            *slot = (outcome, expires_at, entry_gen);
            self.order.push_back((expires_at, entry_gen, existing_key));
            self.purge_expired(now);
            return;
        }
        self.purge_expired(now);
        while self.map.len() >= DECISION_CACHE_CAPACITY {
            let Some((_, oldest_gen, oldest_key)) = self.order.pop_front() else {
                break;
            };
            if self
                .map
                .get(&oldest_key)
                .is_some_and(|(_, _, cur_gen)| *cur_gen == oldest_gen)
            {
                self.map.remove(&oldest_key);
            }
        }
        let key = Arc::new(key);
        self.order
            .push_back((expires_at, entry_gen, Arc::clone(&key)));
        self.map.insert(key, (outcome, expires_at, entry_gen));
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some((exp, entry_gen, key)) = self.order.front() {
            let live = self
                .map
                .get(key)
                .is_some_and(|(_, _, cur_gen)| *cur_gen == *entry_gen);
            if !live {
                self.order.pop_front();
            } else if now >= *exp {
                if let Some((_, _, k)) = self.order.pop_front() {
                    self.map.remove(&k);
                }
            } else {
                break;
            }
        }
    }
}

/// Length-prefixed binary encoder matching upstream `cacheKeyBuilder`
/// (`cache.go:267-321`).
struct CacheKeyBuilder {
    buf: Vec<u8>,
}

impl CacheKeyBuilder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(384),
        }
    }

    fn add_length_prefixed(&mut self, f: impl FnOnce(&mut Self)) {
        let offset = self.buf.len();
        self.buf.extend_from_slice(&[0u8; 4]);
        f(self);
        let len = u32::try_from(self.buf.len().saturating_sub(offset + 4)).unwrap_or(u32::MAX);
        if let Some(hdr) = self.buf.get_mut(offset..offset + 4) {
            hdr.copy_from_slice(&len.to_be_bytes());
        }
    }

    fn add_bytes(&mut self, value: &[u8]) -> &mut Self {
        self.add_length_prefixed(|b| b.buf.extend_from_slice(value));
        self
    }

    fn add_str(&mut self, value: &str) -> &mut Self {
        self.add_bytes(value.as_bytes())
    }

    fn add_str_slice(&mut self, values: &[String]) -> &mut Self {
        self.add_length_prefixed(|b| {
            for v in values {
                b.add_str(v);
            }
        });
        self
    }

    fn add_bool(&mut self, value: bool) -> &mut Self {
        self.buf.push(u8::from(value));
        self
    }

    fn add_user(
        &mut self,
        name: &str,
        uid: &str,
        groups: &[String],
        extra: &BTreeMap<String, Vec<String>>,
    ) {
        self.add_length_prefixed(|b| {
            b.add_str(name)
                .add_str(uid)
                .add_str_slice(groups)
                .add_length_prefixed(|b| {
                    for (k, vs) in extra {
                        b.add_str(k).add_str_slice(vs);
                    }
                });
        });
    }

    fn finish(self, requestor_name: &str) -> DecisionCacheKey {
        let d = ring::digest::digest(&ring::digest::SHA256, &self.buf);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(d.as_ref());
        DecisionCacheKey {
            requestor_name: requestor_name.to_owned(),
            digest,
        }
    }
}

/// Builds an upstream `buildKey` (`cache.go:197-249`). Returns `None` when
/// `skip_attributes == false` and the target's field or label selector fails
/// to parse (matching `cache.go:198-206`: skip caching when selectors cannot
/// be understood).
fn build_decision_cache_key(
    wanted: &ImpersonationRequest,
    requestor: &Identity,
    target: &ImpersonationTarget,
    skip_attributes: bool,
) -> Option<DecisionCacheKey> {
    if !skip_attributes {
        if !target.field_selector.is_empty() {
            let fs = FieldSelectorAttributes {
                raw_selector: target.field_selector.clone(),
                requirements: Vec::new(),
            };
            if !matches!(field_selector_status(Some(&fs)), SelectorStatus::Parsed(_)) {
                return None;
            }
        }
        if !target.label_selector.is_empty() {
            let ls = LabelSelectorAttributes {
                raw_selector: target.label_selector.clone(),
                requirements: Vec::new(),
            };
            if !matches!(label_selector_status(Some(&ls)), SelectorStatus::Parsed(_)) {
                return None;
            }
        }
    }
    let mut b = CacheKeyBuilder::new();
    b.add_user(
        &wanted.user,
        wanted.uid.as_deref().unwrap_or(""),
        &wanted.groups,
        &wanted.extra,
    );
    if !wanted.non_utf8_extra.is_empty() {
        // Non-UTF-8 extra keys fail constrained validation and never cache,
        // but include them in the key defensively so distinct byte sequences
        // can never collide.
        for (k, vs) in &wanted.non_utf8_extra {
            b.add_bytes(k);
            for v in vs {
                b.add_str(v);
            }
        }
    }
    b.add_user(
        &requestor.username,
        &requestor.uid,
        &requestor.groups,
        &requestor.extra,
    );
    if skip_attributes {
        b.add_length_prefixed(|b| {
            b.add_str("")
                .add_bool(false)
                .add_str("")
                .add_str("")
                .add_str("")
                .add_str("")
                .add_str("")
                .add_str("")
                .add_bool(false)
                .add_str("");
        });
        b.add_length_prefixed(|_| {});
        b.add_length_prefixed(|_| {});
    } else {
        let is_read_only = matches!(target.verb.as_str(), "get" | "list" | "watch");
        b.add_length_prefixed(|b| {
            b.add_str(&target.verb)
                .add_bool(is_read_only)
                .add_str(&target.namespace)
                .add_str(&target.resource)
                .add_str(&target.subresource)
                .add_str(&target.name)
                .add_str(&target.api_group)
                .add_str(&target.api_version)
                .add_bool(target.resource_request)
                .add_str(&target.path);
        });
        b.add_length_prefixed(|b| {
            if !target.field_selector.is_empty() {
                b.add_str(&target.field_selector);
            }
        });
        b.add_length_prefixed(|b| {
            if !target.label_selector.is_empty() {
                b.add_str(&target.label_selector);
            }
        });
    }
    Some(b.finish(&requestor.username))
}

impl ImpersonationModeCache {
    fn key(username: &str) -> u128 {
        // 128-bit FNV-1a (matches upstream `modeIndexCacheKey`, `cache.go:60-71`).
        const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
        const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
        let mut h = OFFSET;
        for &b in username.as_bytes() {
            h ^= u128::from(b);
            h = h.wrapping_mul(PRIME);
        }
        h
    }

    pub(crate) fn get_mode_idx(&self, username: &str) -> Option<usize> {
        let k = Self::key(username);
        self.idx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .get(&k)
            .copied()
    }

    pub(crate) fn set_mode_idx(&self, username: &str, idx: usize) {
        let k = Self::key(username);
        let mut g = self.idx.lock().unwrap_or_else(PoisonError::into_inner);
        if g.map.insert(k, idx).is_none() {
            if g.order.len() >= MODE_INDEX_CACHE_CAPACITY {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                }
            }
            g.order.push_back(k);
        }
    }

    fn get_outer(
        &self,
        mode_slot: usize,
        key: &DecisionCacheKey,
        now: Instant,
    ) -> Option<ImpersonationOutcome> {
        self.outer
            .get(mode_slot)?
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key, now)
    }

    fn set_outer(
        &self,
        mode_slot: usize,
        key: DecisionCacheKey,
        outcome: ImpersonationOutcome,
        now: Instant,
    ) {
        if let Some(m) = self.outer.get(mode_slot) {
            m.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .set(key, outcome, now);
        }
    }

    fn get_inner(
        &self,
        mode_slot: usize,
        key: &DecisionCacheKey,
        now: Instant,
    ) -> Option<ImpersonationOutcome> {
        self.inner
            .get(mode_slot)?
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key, now)
    }

    fn set_inner(
        &self,
        mode_slot: usize,
        key: DecisionCacheKey,
        outcome: ImpersonationOutcome,
        now: Instant,
    ) {
        if let Some(m) = self.inner.get(mode_slot) {
            m.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .set(key, outcome, now);
        }
    }
}

/// A requested impersonation (`Impersonate-*` headers, or the Loopback
/// `RequestContext::impersonate`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImpersonationRequest {
    /// `Impersonate-User` (`""` = absent).
    pub user: String,
    /// `Impersonate-Uid`.
    pub uid: Option<String>,
    /// `Impersonate-Group`.
    pub groups: Vec<String>,
    /// `Impersonate-Extra-<key>` (keys lower-cased and percent-decoded when valid UTF-8).
    pub extra: BTreeMap<String, Vec<String>>,
    /// `Impersonate-Extra-<key>` entries whose valid percent-decoded bytes are
    /// not valid UTF-8 (upstream `impersonation.go:204-210`). Kept separate so
    /// raw bytes are never lossily substituted with U+FFFD before authorization.
    pub non_utf8_extra: BTreeMap<Vec<u8>, Vec<String>>,
    /// Tracks whether `Impersonate-User` has already been seen (including when
    /// the first value was empty) so [`Self::add_header`] preserves an empty
    /// first username just like upstream `http.Header.Get`
    /// (`constrained_impersonation.go:126`).
    #[doc(hidden)]
    pub user_seen: bool,
}

impl ImpersonationRequest {
    /// Nothing was requested (matches upstream `processImpersonationHeaders`,
    /// `constrained_impersonation.go:126-167`: empty `Impersonate-User` and
    /// empty `Impersonate-Uid` with no groups/extras means impersonation was
    /// not attempted).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.user.is_empty()
            && self.uid.as_deref().is_none_or(str::is_empty)
            && self.groups.is_empty()
            && self.extra.is_empty()
            && self.non_utf8_extra.is_empty()
    }

    /// From a Loopback impersonation identity (empty uid = absent).
    #[must_use]
    pub fn from_identity(id: &Identity) -> Self {
        Self {
            user: id.username.clone(),
            uid: (!id.uid.is_empty()).then(|| id.uid.clone()),
            groups: id.groups.clone(),
            extra: id.extra.clone(),
            non_utf8_extra: BTreeMap::new(),
            user_seen: !id.username.is_empty(),
        }
    }

    fn push_extra_suffix(&mut self, raw_suffix: &str, value: String) {
        match unescape_extra_key_bytes(raw_suffix) {
            Ok(key) => self.extra.entry(key).or_default().push(value),
            Err(raw_bytes) => self
                .non_utf8_extra
                .entry(raw_bytes)
                .or_default()
                .push(value),
        }
    }

    /// Parses all `Impersonate-*` HTTP headers matching upstream
    /// `processImpersonationHeaders` (`constrained_impersonation.go:123-168`):
    ///
    /// * Repeated singleton headers (`Impersonate-User`, `Impersonate-Uid`)
    ///   keep the **first** value (`http.Header.Get`), including when the first
    ///   value is empty, and ignore later values without validating them.
    /// * `Impersonate-Extra-<suffix>` lowercases the raw header suffix BEFORE
    ///   `url.PathUnescape` (`constrained_impersonation.go:153`,
    ///   `impersonation.go:204-210`), preserving the original lowered string
    ///   whenever percent-decoding fails (no partial decoding) and preserving
    ///   raw non-UTF-8 decoded bytes without lossy U+FFFD replacement.
    /// * Non-UTF-8 active `Impersonate-*` header values fail closed with `400
    ///   Bad Request`.
    pub fn from_http_headers(headers: &http::HeaderMap) -> ApiResult<Self> {
        let mut imp = Self::default();
        let mut first_err: Option<ApiError> = None;
        for (name, value) in headers {
            let name = name.as_str();
            if !name.starts_with("impersonate-") {
                continue;
            }
            match name {
                IMPERSONATE_USER => {
                    if imp.user_seen {
                        // Upstream `http.Header.Get` reads only the first value
                        // and ignores later duplicate singleton headers.
                        continue;
                    }
                    imp.user_seen = true;
                    match core::str::from_utf8(value.as_bytes()) {
                        Ok(v) => v.clone_into(&mut imp.user),
                        Err(_) => {
                            if first_err.is_none() {
                                first_err = Some(ApiError::bad_request(format!(
                                    "invalid {name} header value"
                                )));
                            }
                        }
                    }
                }
                IMPERSONATE_UID => {
                    if imp.uid.is_some() {
                        // Upstream `http.Header.Get` ignores later duplicates.
                        continue;
                    }
                    match core::str::from_utf8(value.as_bytes()) {
                        Ok(v) => imp.uid = Some(v.to_owned()),
                        Err(_) => {
                            imp.uid = Some(String::new());
                            if first_err.is_none() {
                                first_err = Some(ApiError::bad_request(format!(
                                    "invalid {name} header value"
                                )));
                            }
                        }
                    }
                }
                IMPERSONATE_GROUP => match core::str::from_utf8(value.as_bytes()) {
                    Ok(v) => imp.groups.push(v.to_owned()),
                    Err(_) => {
                        if first_err.is_none() {
                            first_err = Some(ApiError::bad_request(format!(
                                "invalid {name} header value"
                            )));
                        }
                    }
                },
                _ => {
                    if let Some(key) = name.strip_prefix(IMPERSONATE_EXTRA_PREFIX) {
                        match core::str::from_utf8(value.as_bytes()) {
                            Ok(v) => imp.push_extra_suffix(key, v.to_owned()),
                            Err(_) => {
                                if first_err.is_none() {
                                    first_err = Some(ApiError::bad_request(format!(
                                        "invalid {name} header value"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(imp)
    }

    /// Adds one header (`name` lower-cased). Returns `Ok(false)` for headers
    /// that are not impersonation headers. Matches upstream `http.Header.Get`
    /// (`constrained_impersonation.go:123-159`): the first value wins for
    /// repeated `Impersonate-User` (including an empty first username) and
    /// `Impersonate-Uid`, and extra header suffixes are lowercased before
    /// `url.PathUnescape`.
    pub fn add_header(&mut self, name: &str, value: &str) -> ApiResult<bool> {
        match name {
            IMPERSONATE_USER => {
                if !self.user_seen && self.user.is_empty() {
                    self.user_seen = true;
                    value.clone_into(&mut self.user);
                }
            }
            IMPERSONATE_UID => {
                if self.uid.is_none() {
                    self.uid = Some(value.to_owned());
                }
            }
            IMPERSONATE_GROUP => self.groups.push(value.to_owned()),
            _ => {
                let Some(key) = name.strip_prefix(IMPERSONATE_EXTRA_PREFIX) else {
                    return Ok(false);
                };
                self.push_extra_suffix(key, value.to_owned());
            }
        }
        Ok(true)
    }
}

/// Upstream `unescapeExtraKey(strings.ToLower(suffix))`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/constrained_impersonation.go:153`,
/// `impersonation.go:204-210`).
///
/// Lowercases the raw header suffix BEFORE `url.PathUnescape` so encoded
/// uppercase bytes (e.g. `%41` → `'A'`) remain uppercase for `validateExtra`,
/// returns `Ok(lowered)` unchanged whenever any `%` escape is malformed (no
/// partial decoding), and returns `Err(raw_bytes)` when a valid percent escape
/// decodes to non-UTF-8 bytes so authorization never compares against a lossy
/// U+FFFD replacement.
fn unescape_extra_key_bytes(raw_suffix: &str) -> Result<String, Vec<u8>> {
    let lowered = raw_suffix.to_lowercase();
    let b = lowered.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = |j: usize| {
                b.get(j)
                    .and_then(|h| char::from(*h).to_digit(16))
                    .and_then(|d| u8::try_from(d).ok())
            };
            let (Some(h), Some(l)) = (hex(i + 1), hex(i + 2)) else {
                return Ok(lowered);
            };
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(std::string::FromUtf8Error::into_bytes)
}

/// Upstream `WithImpersonation` (legacy mode only): authorizes every requested
/// attribute for `caller` (verb `impersonate`) and returns the impersonated
/// identity. HTTP and Loopback ingress use [`ApiPipeline::impersonate_for_request`]
/// / [`impersonate_constrained`] (KEP-5284, default-on since Kubernetes v1.36).
pub fn impersonate(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
) -> ApiResult<Identity> {
    validate_impersonation_preconditions(req)?;
    authorize_mode_state(authz, caller, req, "impersonate", false, "").map(|o| o.identity)
}

/// Upstream `WithConstrainedImpersonation` (KEP-5284, Beta default-on since
/// Kubernetes v1.36; `staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/constrained_impersonation.go`
/// and `mode.go`).
///
/// Evaluates the five impersonation modes in upstream order
/// (`associated-node`, `arbitrary-node`, `serviceaccount`, `user-info`,
/// `legacy`) and returns the impersonated identity plus its audit constraint
/// (`""` when legacy `impersonate` authorized the request).
pub fn impersonate_constrained(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
) -> ApiResult<ImpersonationOutcome> {
    impersonate_constrained_with_cache(authz, caller, req, target, None)
}

pub(crate) fn impersonate_constrained_with_cache(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
    cache: Option<&ImpersonationModeCache>,
) -> ApiResult<ImpersonationOutcome> {
    impersonate_constrained_with_cache_at(authz, caller, req, target, cache, Instant::now())
}

pub(crate) fn impersonate_constrained_with_cache_at(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
    cache: Option<&ImpersonationModeCache>,
    now: Instant,
) -> ApiResult<ImpersonationOutcome> {
    validate_impersonation_preconditions(req)?;
    const MODES: [ImpersonationMode; 5] = [
        ImpersonationMode::AssociatedNode,
        ImpersonationMode::ArbitraryNode,
        ImpersonationMode::ServiceAccount,
        ImpersonationMode::UserInfo,
        ImpersonationMode::Legacy,
    ];
    let mut first_err: Option<ApiError> = None;
    let cached_idx = cache.and_then(|c| c.get_mode_idx(&caller.username));
    if let Some(idx) = cached_idx {
        if let Some(&mode) = MODES.get(idx) {
            match check_impersonation_mode(mode, authz, caller, req, target, cache, now) {
                Ok(Some(outcome)) => return Ok(outcome),
                Ok(None) => {}
                Err(e) => first_err = Some(e),
            }
        }
    }
    for (i, &mode) in MODES.iter().enumerate() {
        if cached_idx == Some(i) {
            continue;
        }
        match check_impersonation_mode(mode, authz, caller, req, target, cache, now) {
            Ok(Some(outcome)) => {
                if let Some(c) = cache {
                    c.set_mode_idx(&caller.username, i);
                }
                return Ok(outcome);
            }
            Ok(None) => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    Err(first_err.unwrap_or_else(|| ApiError::internal("all impersonation modes failed")))
}

/// Classifies an HTTP / Loopback `(method, target)` pair into canonical
/// authorizer request attributes matching upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go:127-274`
/// and `staging/src/k8s.io/apiserver/pkg/endpoints/filters/authorization.go:113-149`.
///
/// Used as the single source of truth by KEP-5284 constrained impersonation
/// (`impersonate-on:<mode>:<verb>`), pre-body request authorization,
/// aggregation proxy authorization, and APF:
/// * Non-resource requests use `strings.ToLower(raw_method)` (`requestinfo.go:132`).
/// * Resource requests with unsupported methods (e.g. `OPTIONS`, `PROPFIND`)
///   keep the router's empty verb `""` (`requestinfo.go:175,187`).
/// * Dot segments (`%2e`, `%2e%2e`, `.`, `..`) in resource paths classify as
///   resource requests (`requestinfo.go:191-219`), never falling back to
///   non-resource classification.
/// * Named `GET` requests keep verb `"get"` even when `?watch=` is present
///   (`requestinfo.go:222`).
/// * Named `Namespace` requests (`/api/v1/namespaces/<name>[/status|/finalize]`)
///   preserve `namespace = <name>` (`requestinfo.go:191-204`).
/// * `apiVersion` and `fieldSelector` / `labelSelector` (for `list`, `watch`,
///   `deletecollection` without a deprecated verb-via-path prefix) are
///   forwarded (`requestinfo.go:259-271`).
#[must_use]
pub fn request_target_from_http(method: rk_wire::Method, target: &str) -> ImpersonationTarget {
    request_target_from_http_method(method.as_str(), target)
}

/// Builds an [`ImpersonationTarget`] directly from an already-parsed
/// [`rk_wire::RequestInfo`] without re-parsing the request target URL.
#[must_use]
pub(crate) fn request_target_from_info(
    raw_method: &str,
    no_frag: &str,
    info: &rk_wire::RequestInfo<'_>,
    path_only_fallback: bool,
) -> ImpersonationTarget {
    let mut verb = info.authz_verb(raw_method).into_owned();
    if info.is_resource_request() {
        // Upstream `requestinfo.go:222-243`: ONLY nameless GETs rewrite to
        // `watch` / `list`; a named GET with `?watch=` stays `get`.
        if path_only_fallback
            && info.subresource.is_empty()
            && info.name.is_empty()
            && matches!(info.verb, rk_wire::Verb::Get | rk_wire::Verb::List)
            && no_frag
                .split_once('?')
                .is_some_and(|(_, raw_q)| crate::rest::query_routes_watch(raw_q))
        {
            rk_wire::Verb::Watch.as_str().clone_into(&mut verb);
        }
        let (field_selector, label_selector) =
            extract_request_selectors(info.path, &verb, no_frag.split_once('?').map(|(_, q)| q));
        return ImpersonationTarget {
            verb,
            resource_request: true,
            api_group: info.api_group.to_owned(),
            api_version: info.api_version.to_owned(),
            resource: info.resource.to_owned(),
            subresource: info.subresource.to_owned(),
            namespace: info.namespace.to_owned(),
            name: info.name.as_ref().to_owned(),
            path: info.path.to_owned(),
            field_selector,
            label_selector,
        };
    }
    ImpersonationTarget {
        verb,
        resource_request: false,
        path: info.path.to_owned(),
        ..ImpersonationTarget::default()
    }
}

/// [`ImpersonationTarget`] borrowing the parsed request (no per-field
/// `String`; only present selectors are owned), built by
/// [`with_request_target`].
#[derive(Debug)]
pub(crate) struct RequestTargetRef<'a> {
    verb: std::borrow::Cow<'static, str>,
    resource_request: bool,
    api_group: &'a str,
    api_version: &'a str,
    resource: &'a str,
    subresource: &'a str,
    namespace: &'a str,
    name: &'a str,
    path: &'a str,
    field_selector: String,
    label_selector: String,
}

impl RequestTargetRef<'_> {
    /// [`AuthzAttributes`] for `identity` with this target's verb
    /// (identical to [`ImpersonationTarget::as_authz_attrs`] of
    /// [`Self::into_owned`] with its own verb).
    pub(crate) fn as_authz_attrs<'b>(&'b self, identity: &'b Identity) -> AuthzAttributes<'b> {
        AuthzAttributes {
            identity,
            verb: &self.verb,
            resource_request: self.resource_request,
            api_group: self.api_group,
            api_version: self.api_version,
            resource: self.resource,
            subresource: self.subresource,
            namespace: self.namespace,
            name: self.name,
            path: self.path,
            field_selector: &self.field_selector,
            label_selector: &self.label_selector,
        }
    }
}

/// What [`with_request_target`] hands its callback.
pub(crate) type ParsedTarget<'t, 'i, 'a> =
    Result<(RequestTargetRef<'t>, &'i rk_wire::RequestInfo<'a>), rk_wire::WireError>;

/// Parses `(raw_method, target)` ONCE and hands `f` the borrowed
/// [`request_target_from_http_method`] classification together with the
/// router's [`rk_wire::RequestInfo`] it came from (the strict parse, or the
/// path-only fallback when the query fails to convert).
///
/// `f` gets `Err` with the strict parse's error only when the path itself
/// fails to route (both parses failed); [`request_target_from_http_method`]
/// then classifies the raw path as a non-resource request, while pre-body
/// authorization rejects the request with that error.
pub(crate) fn with_request_target<R>(
    raw_method: &str,
    target: &str,
    f: impl FnOnce(ParsedTarget<'_, '_, '_>) -> R,
) -> R {
    let method = rk_wire::Method::parse(raw_method);
    let no_frag = target.split_once('#').map_or(target, |(t, _)| t);
    let mut scratch = rk_wire::UrlScratch::new();
    let mut path_only_fallback = false;
    let info = match rk_wire::parse_request_allow_dots(method, no_frag, &mut scratch) {
        Ok(info) => info,
        Err(e) => {
            let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
            scratch.reset();
            path_only_fallback = true;
            match rk_wire::parse_request_allow_dots(method, raw_path, &mut scratch) {
                Ok(info) => info,
                Err(_) => return f(Err(e)),
            }
        }
    };
    let mut verb = info.authz_verb(raw_method);
    if !info.is_resource_request() {
        let t = RequestTargetRef {
            verb,
            resource_request: false,
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            namespace: "",
            name: "",
            path: info.path,
            field_selector: String::new(),
            label_selector: String::new(),
        };
        return f(Ok((t, &info)));
    }
    // Upstream `requestinfo.go:222-243`: ONLY nameless GETs rewrite to
    // `watch` / `list`; a named GET with `?watch=` stays `get`.
    if path_only_fallback
        && info.subresource.is_empty()
        && info.name.is_empty()
        && matches!(info.verb, rk_wire::Verb::Get | rk_wire::Verb::List)
        && no_frag
            .split_once('?')
            .is_some_and(|(_, raw_q)| crate::rest::query_routes_watch(raw_q))
    {
        verb = std::borrow::Cow::Borrowed(rk_wire::Verb::Watch.as_str());
    }
    let (field_selector, label_selector) =
        extract_request_selectors(info.path, &verb, no_frag.split_once('?').map(|(_, q)| q));
    let t = RequestTargetRef {
        verb,
        resource_request: true,
        api_group: info.api_group,
        api_version: info.api_version,
        resource: info.resource,
        subresource: info.subresource,
        namespace: info.namespace,
        name: &info.name,
        path: info.path,
        field_selector,
        label_selector,
    };
    f(Ok((t, &info)))
}

/// Like [`request_target_from_http`], preserving the original HTTP method token
/// (e.g. `"PROPFIND"` -> `"propfind"` for non-resource requests, `""` for
/// unsupported resource requests; upstream `requestinfo.go:132,175`).
#[must_use]
pub fn request_target_from_http_method(raw_method: &str, target: &str) -> ImpersonationTarget {
    let method = rk_wire::Method::parse(raw_method);
    let no_frag = target.split_once('#').map_or(target, |(t, _)| t);
    let mut scratch = rk_wire::UrlScratch::new();
    let mut path_only_fallback = false;
    let parsed = match rk_wire::parse_request_allow_dots(method, no_frag, &mut scratch) {
        Ok(info) => Some(info),
        Err(_) => {
            let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
            scratch.reset();
            path_only_fallback = true;
            rk_wire::parse_request_allow_dots(method, raw_path, &mut scratch).ok()
        }
    };
    let Some(info) = parsed else {
        let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
        return ImpersonationTarget {
            verb: rk_wire::non_resource_verb(raw_method).into_owned(),
            resource_request: false,
            path: raw_path.to_owned(),
            ..ImpersonationTarget::default()
        };
    };
    request_target_from_info(raw_method, no_frag, &info, path_only_fallback)
}

/// Returns `true` when `path` used the deprecated `/watch/` or `/proxy/` path
/// prefix (`staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go:154-166`).
pub(crate) fn is_verb_via_path_prefix(path: &str) -> bool {
    let mut segs = path.trim_matches('/').split('/');
    match segs.next() {
        Some("api") => {
            let _ver = segs.next();
            matches!(segs.next(), Some("watch" | "proxy"))
        }
        Some("apis") => {
            let _group = segs.next();
            let _ver = segs.next();
            matches!(segs.next(), Some("watch" | "proxy"))
        }
        _ => false,
    }
}

/// Extracts `fieldSelector` and `labelSelector` from a raw query string when
/// `!verbViaPathPrefix && verbsWithSelectors.Has(verb)`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go:259-271`).
pub(crate) fn extract_request_selectors(
    path: &str,
    verb: &str,
    raw_query: Option<&str>,
) -> (String, String) {
    if is_verb_via_path_prefix(path) || !matches!(verb, "list" | "watch" | "deletecollection") {
        return (String::new(), String::new());
    }
    let Some(raw_q) = raw_query else {
        return (String::new(), String::new());
    };
    let mut field_sel: Option<String> = None;
    let mut label_sel: Option<String> = None;
    for pair in raw_q.split('&').filter(|p| !p.is_empty()) {
        if field_sel.is_some() && label_sel.is_some() {
            break;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(key) = query_unescape(k) else {
            continue;
        };
        if key == "fieldSelector" && field_sel.is_none() {
            if let Some(val) = query_unescape(v) {
                field_sel = Some(val);
            }
        } else if key == "labelSelector" && label_sel.is_none() {
            if let Some(val) = query_unescape(v) {
                label_sel = Some(val);
            }
        }
    }
    (field_sel.unwrap_or_default(), label_sel.unwrap_or_default())
}

/// Go `url.QueryUnescape` for one query key or value (`None` on malformed `%`
/// escape, matching Go `url.ParseQuery` dropping invalid pairs).
fn query_unescape(raw: &str) -> Option<String> {
    if !raw.contains(['%', '+']) {
        return Some(raw.to_owned());
    }
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                let hex = |j: usize| {
                    b.get(j)
                        .and_then(|h| char::from(*h).to_digit(16))
                        .and_then(|d| u8::try_from(d).ok())
                };
                let (h, l) = (hex(i + 1)?, hex(i + 2)?);
                out.push((h << 4) | l);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

impl<S: KvStore> ApiPipeline<S> {
    /// Async KEP-5284 `WithConstrainedImpersonation` against this pipeline's
    /// authorizer, refreshing any dirty / in-flight RBAC state first and using
    /// the pipeline's per-requestor mode + 10-second decision caches.
    pub async fn impersonate_for_request(
        &self,
        caller: &Identity,
        req: &ImpersonationRequest,
        method: rk_wire::Method,
        target: &str,
    ) -> ApiResult<ImpersonationOutcome> {
        self.impersonate_for_request_with_method(caller, req, method.as_str(), target)
            .await
    }

    /// Like [`Self::impersonate_for_request`], preserving the original raw HTTP
    /// method token (e.g. `"PROPFIND"` -> `"propfind"` on non-resource paths,
    /// `""` on unsupported resource methods; upstream `requestinfo.go:132,175`).
    pub async fn impersonate_for_request_with_method(
        &self,
        caller: &Identity,
        req: &ImpersonationRequest,
        raw_method: &str,
        target: &str,
    ) -> ApiResult<ImpersonationOutcome> {
        self.ensure_rbac_fresh().await?;
        let target_attrs = request_target_from_http_method(raw_method, target);
        let outcome = impersonate_constrained_with_cache(
            &*self.authz,
            caller,
            req,
            &target_attrs,
            Some(&self.rbac_sync.impersonation_modes),
        )?;
        record_impersonation_audit(caller, &outcome);
        Ok(outcome)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ImpersonationMode {
    AssociatedNode,
    ArbitraryNode,
    ServiceAccount,
    UserInfo,
    Legacy,
}

fn validate_impersonation_preconditions(req: &ImpersonationRequest) -> ApiResult<()> {
    if req.user.is_empty() {
        // Upstream `impersonation.go`: `responsewriters.BadRequest`.
        return Err(ApiError::bad_request(
            "requested impersonation of uid, groups or extra without impersonating a user",
        ));
    }
    Ok(())
}

/// Upstream `onlyUsernameSet` (`mode.go:635-637`).
fn only_username_set(req: &ImpersonationRequest) -> bool {
    req.uid.as_deref().is_none_or(str::is_empty)
        && req.groups.is_empty()
        && req.extra.is_empty()
        && req.non_utf8_extra.is_empty()
}

/// Upstream `isNodeUsername` (`mode.go:604-614`): `"system:node:<dns1123>"`.
fn is_node_username(username: &str) -> Option<&str> {
    let name = username.strip_prefix(NODE_USERNAME_PREFIX)?;
    rk_api_meta::validation::name_is_dns_subdomain(name, false)
        .is_empty()
        .then_some(name)
}

/// Upstream `serviceaccount.SplitUsername` (`serviceaccount/util.go:107-124`).
fn split_service_account_username(username: &str) -> Option<(&str, &str)> {
    let rest = username.strip_prefix(SERVICE_ACCOUNT_PREFIX)?;
    let (ns, name) = rest.split_once(':')?;
    if name.contains(':') {
        return None;
    }
    if !rk_api_meta::validation::name_is_dns_label(ns, false).is_empty() {
        return None;
    }
    if !rk_api_meta::validation::name_is_dns_subdomain(name, false).is_empty() {
        return None;
    }
    Some((ns, name))
}

/// Upstream `getExtraValue` (`mode.go:627-633`): exact single-value extra.
fn get_extra_value<'a>(id: &'a Identity, key: &str) -> &'a str {
    match id.extra.get(key).map(Vec::as_slice) {
        Some([single]) => single.as_str(),
        _ => "",
    }
}

/// Upstream `requesterAssociatedWithRequestedNodeUsername` (`mode.go:616-625`).
fn requester_associated_with_node(caller: &Identity, wanted_username: &str) -> bool {
    let Some(node_name) = is_node_username(wanted_username) else {
        return false;
    };
    if split_service_account_username(&caller.username).is_none() {
        return false;
    }
    get_extra_value(caller, rk_authn::EXTRA_NODE_NAME) == node_name
}

/// Upstream `associatedNodeImpersonationRequestorUserInfo.GetExtra` (`mode.go:154-164`).
fn associated_node_caller(caller: &Identity) -> Identity {
    let mut extra = BTreeMap::new();
    extra.insert(
        ASSOCIATED_NODE_KEYS_EXTRA.to_owned(),
        caller.extra.keys().cloned().collect(),
    );
    Identity {
        username: caller.username.clone(),
        uid: caller.uid.clone(),
        groups: caller.groups.clone(),
        extra,
    }
}

fn check_associated_node_mode(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
    cache: Option<&ImpersonationModeCache>,
    now: Instant,
) -> ApiResult<ImpersonationOutcome> {
    // Upstream `associatedNodeImpersonationCheck.check` (`mode.go:101-125`):
    // cache key uses static wantedUser `"system:node:*"` and wrapped
    // requestor (extra keys only) so one ServiceAccount daemonset gets
    // cache hits across nodes; on hit, overwrite `identity.username`
    // with the requested associated node name.
    let static_wanted = ImpersonationRequest {
        user: "system:node:*".to_owned(),
        ..ImpersonationRequest::default()
    };
    let wrapped = associated_node_caller(caller);
    let outer_key =
        cache.and_then(|_| build_decision_cache_key(&static_wanted, &wrapped, target, false));
    if let (Some(c), Some(k)) = (cache, &outer_key) {
        if let Some(mut hit) = c.get_outer(0, k, now) {
            req.user.clone_into(&mut hit.identity.username);
            return Ok(hit);
        }
    }
    check_impersonate_on(authz, &wrapped, "associated-node", target)?;
    let inner_key =
        cache.and_then(|_| build_decision_cache_key(&static_wanted, &wrapped, target, true));
    let mut outcome = if let (Some(c), Some(k)) = (cache, &inner_key) {
        c.get_inner(0, k, now)
    } else {
        None
    };
    if outcome.is_none() {
        // `associatedNodeImpersonationAttributes.GetName()` overrides `Name`
        // to `"*"` for `impersonate:associated-node` (`mode.go:143-148`).
        check(
            authz,
            &AuthzAttributes {
                identity: &wrapped,
                verb: CONSTRAINT_ASSOCIATED_NODE,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                api_version: "v1",
                resource: "nodes",
                subresource: "",
                namespace: "",
                name: "*",
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )?;
        let fresh = ImpersonationOutcome {
            identity: Identity {
                username: req.user.clone(),
                uid: String::new(),
                groups: vec![NODES_GROUP.to_owned(), ALL_AUTHENTICATED.to_owned()],
                extra: BTreeMap::new(),
            },
            constraint: CONSTRAINT_ASSOCIATED_NODE,
        };
        if let (Some(c), Some(k)) = (cache, inner_key) {
            c.set_inner(0, k, fresh.clone(), now);
        }
        outcome = Some(fresh);
    }
    let mut outcome = outcome.unwrap_or_else(|| ImpersonationOutcome {
        identity: Identity {
            username: req.user.clone(),
            uid: String::new(),
            groups: vec![NODES_GROUP.to_owned(), ALL_AUTHENTICATED.to_owned()],
            extra: BTreeMap::new(),
        },
        constraint: CONSTRAINT_ASSOCIATED_NODE,
    });
    if let (Some(c), Some(k)) = (cache, outer_key) {
        c.set_outer(0, k, outcome.clone(), now);
    }
    req.user.clone_into(&mut outcome.identity.username);
    Ok(outcome)
}

fn check_impersonation_mode(
    mode: ImpersonationMode,
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
    cache: Option<&ImpersonationModeCache>,
    now: Instant,
) -> ApiResult<Option<ImpersonationOutcome>> {
    match mode {
        ImpersonationMode::AssociatedNode => {
            if !only_username_set(req) || !requester_associated_with_node(caller, &req.user) {
                return Ok(None);
            }
            check_associated_node_mode(authz, caller, req, target, cache, now).map(Some)
        }
        ImpersonationMode::ArbitraryNode => {
            if !only_username_set(req) || is_node_username(&req.user).is_none() {
                return Ok(None);
            }
            check_constrained_mode(
                1,
                "arbitrary-node",
                CONSTRAINT_ARBITRARY_NODE,
                authz,
                caller,
                req,
                target,
                cache,
                now,
            )
            .map(Some)
        }
        ImpersonationMode::ServiceAccount => {
            if !only_username_set(req) || split_service_account_username(&req.user).is_none() {
                return Ok(None);
            }
            check_constrained_mode(
                2,
                "serviceaccount",
                CONSTRAINT_SERVICE_ACCOUNT,
                authz,
                caller,
                req,
                target,
                cache,
                now,
            )
            .map(Some)
        }
        ImpersonationMode::UserInfo => {
            if is_node_username(&req.user).is_some()
                || split_service_account_username(&req.user).is_some()
            {
                return Ok(None);
            }
            check_constrained_mode(
                3,
                "user-info",
                CONSTRAINT_USER_INFO,
                authz,
                caller,
                req,
                target,
                cache,
                now,
            )
            .map(Some)
        }
        ImpersonationMode::Legacy => {
            // Upstream `mode.go:340`: legacy impersonation never uses decision caching.
            authorize_mode_state(authz, caller, req, "impersonate", false, "").map(Some)
        }
    }
}

/// Evaluates one constrained mode with upstream outer (`skipAttributes = false`)
/// and inner (`skipAttributes = true`) 10-second expiring decision caches
/// (`mode.go:272-294,339-376`).
#[allow(clippy::too_many_arguments)]
fn check_constrained_mode(
    mode_slot: usize,
    mode_name: &str,
    constraint: &'static str,
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
    cache: Option<&ImpersonationModeCache>,
    now: Instant,
) -> ApiResult<ImpersonationOutcome> {
    let outer_key = cache.and_then(|_| build_decision_cache_key(req, caller, target, false));
    if let (Some(c), Some(k)) = (cache, &outer_key) {
        if let Some(hit) = c.get_outer(mode_slot, k, now) {
            return Ok(hit);
        }
    }
    check_impersonate_on(authz, caller, mode_name, target)?;
    let inner_key = cache.and_then(|_| build_decision_cache_key(req, caller, target, true));
    let outcome = if let (Some(c), Some(k)) = (cache, &inner_key) {
        if let Some(hit) = c.get_inner(mode_slot, k, now) {
            hit
        } else {
            let fresh = authorize_mode_state(authz, caller, req, constraint, true, constraint)?;
            c.set_inner(mode_slot, k.clone(), fresh.clone(), now);
            fresh
        }
    } else {
        authorize_mode_state(authz, caller, req, constraint, true, constraint)?
    };
    if let (Some(c), Some(k)) = (cache, outer_key) {
        c.set_outer(mode_slot, k, outcome.clone(), now);
    }
    Ok(outcome)
}

/// Upstream `impersonateOnAttributes` (`mode.go:289-291, 548-557`): forwards
/// every request attribute (`apiVersion`, `fieldSelector`, `labelSelector`,
/// `namespace`, `name`, `path`, ...) and changes ONLY the verb.
fn check_impersonate_on(
    authz: &dyn Authorizer,
    caller: &Identity,
    mode: &str,
    target: &ImpersonationTarget,
) -> ApiResult<()> {
    let verb = format!("impersonate-on:{mode}:{}", target.verb);
    check(authz, &target.as_authz_attrs(caller, &verb))
}

/// Upstream `impersonationModeState.check` (`mode.go:339-498`).
fn authorize_mode_state(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    verb: &str,
    constrained: bool,
    constraint: &'static str,
) -> ApiResult<ImpersonationOutcome> {
    let user_and_group_group = if constrained {
        AUTHENTICATION_GROUP
    } else {
        ""
    };
    let mut groups =
        authorize_imp_username(authz, caller, req, verb, user_and_group_group, constrained)?;
    if let Some(uid) = req.uid.as_deref().filter(|u| !u.is_empty()) {
        check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                api_version: "v1",
                resource: "uids",
                subresource: "",
                namespace: "",
                name: uid,
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )?;
    }
    authorize_imp_groups(
        authz,
        caller,
        &req.groups,
        verb,
        user_and_group_group,
        constrained,
    )?;
    authorize_imp_extra(
        authz,
        caller,
        &req.extra,
        &req.non_utf8_extra,
        verb,
        constrained,
    )?;

    // System group defaulting (`mode.go:370-374`).
    if req.user == ANONYMOUS {
        if !groups.iter().any(|g| g == ALL_UNAUTHENTICATED) {
            groups.push(ALL_UNAUTHENTICATED.to_owned());
        }
    } else if !groups
        .iter()
        .any(|g| g == ALL_AUTHENTICATED || g == ALL_UNAUTHENTICATED)
    {
        groups.push(ALL_AUTHENTICATED.to_owned());
    }

    let mut extra = req.extra.clone();
    // Only after raw-byte authorization succeeds, materialize any non-UTF-8
    // extra keys into `Identity.extra` (matching upstream Go JSON marshaling
    // which renders invalid UTF-8 bytes as U+FFFD on output).
    for (raw_k, vs) in &req.non_utf8_extra {
        extra
            .entry(String::from_utf8_lossy(raw_k).into_owned())
            .or_default()
            .extend(vs.iter().cloned());
    }

    Ok(ImpersonationOutcome {
        identity: Identity {
            username: req.user.clone(),
            uid: req.uid.clone().unwrap_or_default(),
            groups,
            extra,
        },
        constraint,
    })
}

/// Upstream `impersonationModeState.authorizeUsername` (`mode.go:378-412`).
fn authorize_imp_username(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    verb: &str,
    api_group: &str,
    constrained: bool,
) -> ApiResult<Vec<String>> {
    let mut groups = req.groups.clone();
    let mut user_resource = "users";
    let mut user_ns = "";
    let mut user_name = req.user.as_str();
    if constrained {
        if let Some(node_name) = is_node_username(&req.user) {
            user_resource = "nodes";
            user_name = node_name;
            if !req.groups.is_empty() {
                let attrs = AuthzAttributes {
                    identity: caller,
                    verb,
                    resource_request: true,
                    api_group,
                    api_version: "v1",
                    resource: user_resource,
                    subresource: "",
                    namespace: "",
                    name: user_name,
                    path: "",
                    field_selector: "",
                    label_selector: "",
                };
                return Err(forbidden(
                    &attrs,
                    &format!(
                        "when impersonating a node, cannot impersonate groups {:?}",
                        req.groups
                    ),
                ));
            }
            groups = vec![NODES_GROUP.to_owned()];
        }
    }
    if let Some((sa_ns, sa_name)) = split_service_account_username(&req.user) {
        user_resource = "serviceaccounts";
        user_ns = sa_ns;
        user_name = sa_name;
        if constrained && !req.groups.is_empty() {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                api_version: "v1",
                resource: user_resource,
                subresource: "",
                namespace: user_ns,
                name: user_name,
                path: "",
                field_selector: "",
                label_selector: "",
            };
            return Err(forbidden(
                &attrs,
                &format!(
                    "when impersonating a service account, cannot impersonate groups {:?}",
                    req.groups
                ),
            ));
        }
        if req.groups.is_empty() {
            groups = vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{sa_ns}"),
            ];
        }
    }
    check(
        authz,
        &AuthzAttributes {
            identity: caller,
            verb,
            resource_request: true,
            api_group,
            api_version: "v1",
            resource: user_resource,
            subresource: "",
            namespace: user_ns,
            name: user_name,
            path: "",
            field_selector: "",
            label_selector: "",
        },
    )?;
    Ok(groups)
}

/// Upstream `impersonationModeState.authorizeGroups` (`mode.go:426-461`).
fn authorize_imp_groups(
    authz: &dyn Authorizer,
    caller: &Identity,
    groups: &[String],
    verb: &str,
    api_group: &str,
    constrained: bool,
) -> ApiResult<()> {
    if groups.is_empty() {
        return Ok(());
    }
    if constrained {
        if groups.iter().any(String::is_empty) {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                api_version: "v1",
                resource: "groups",
                subresource: "",
                namespace: "",
                name: "",
                path: "",
                field_selector: "",
                label_selector: "",
            };
            return Err(forbidden(
                &attrs,
                "impersonating the empty string group is not allowed",
            ));
        }
        if groups.iter().any(|g| g == SYSTEM_PRIVILEGED_GROUP) {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                api_version: "v1",
                resource: "groups",
                subresource: "",
                namespace: "",
                name: SYSTEM_PRIVILEGED_GROUP,
                path: "",
                field_selector: "",
                label_selector: "",
            };
            return Err(forbidden(
                &attrs,
                "impersonating the system:masters group is not allowed",
            ));
        }
    }
    let wildcard_allowed = constrained
        && groups.len() >= MANY_AUTHZ_CHECKS_IN_LOOP
        && check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                api_version: "v1",
                resource: "groups",
                subresource: "",
                namespace: "",
                name: "*",
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )
        .is_ok();
    if !wildcard_allowed {
        for g in groups {
            check(
                authz,
                &AuthzAttributes {
                    identity: caller,
                    verb,
                    resource_request: true,
                    api_group,
                    api_version: "v1",
                    resource: "groups",
                    subresource: "",
                    namespace: "",
                    name: g,
                    path: "",
                    field_selector: "",
                    label_selector: "",
                },
            )?;
        }
    }
    Ok(())
}

/// Upstream `impersonationModeState.authorizeExtra` (`mode.go:463-498`).
///
/// Enforces [`RESERVED_CLIENT_CERT_EXTRAS`] first (returning the same `403
/// Forbidden` `userextras` Status shape as upstream's `validateExtra`
/// rejection in `mode.go:468-475`) before running upstream validation and
/// `userextras` authorization for all other keys.
#[allow(clippy::too_many_lines)]
fn authorize_imp_extra(
    authz: &dyn Authorizer,
    caller: &Identity,
    extra: &BTreeMap<String, Vec<String>>,
    non_utf8_extra: &BTreeMap<Vec<u8>, Vec<String>>,
    verb: &str,
    constrained: bool,
) -> ApiResult<()> {
    if extra.is_empty() && non_utf8_extra.is_empty() {
        return Ok(());
    }
    if let Some(key) = RESERVED_CLIENT_CERT_EXTRAS
        .into_iter()
        .find(|k| extra.contains_key(*k))
    {
        let attrs = AuthzAttributes {
            identity: caller,
            verb,
            resource_request: true,
            api_group: AUTHENTICATION_GROUP,
            api_version: "v1",
            resource: "userextras",
            subresource: "",
            namespace: "",
            name: "",
            path: "",
            field_selector: "",
            label_selector: "",
        };
        return Err(forbidden(
            &attrs,
            &format!(
                "impersonating reserved client-certificate provenance key in extra is not \
                 allowed: {key:?}"
            ),
        ));
    }
    if constrained {
        if let Some(raw_key) = non_utf8_extra.keys().next() {
            let lossy = String::from_utf8_lossy(raw_key);
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                api_version: "v1",
                resource: "userextras",
                subresource: "",
                namespace: "",
                name: "",
                path: "",
                field_selector: "",
                label_selector: "",
            };
            return Err(forbidden(
                &attrs,
                &format!(
                    "impersonating an invalid key in extra is not allowed: extra.key: Invalid \
                     value: {lossy:?}: must be a domain-prefixed path (such as \"acme.io/foo\")"
                ),
            ));
        }
        if let Err(msg) = validate_constrained_extra(extra) {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                api_version: "v1",
                resource: "userextras",
                subresource: "",
                namespace: "",
                name: "",
                path: "",
                field_selector: "",
                label_selector: "",
            };
            return Err(forbidden(&attrs, &msg));
        }
    }
    let wildcard_allowed = constrained
        && is_large_extra(extra)
        && check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                api_version: "v1",
                resource: "userextras",
                subresource: "*",
                namespace: "",
                name: "*",
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )
        .is_ok();
    if !wildcard_allowed {
        for (k, vs) in extra {
            for v in vs {
                check(
                    authz,
                    &AuthzAttributes {
                        identity: caller,
                        verb,
                        resource_request: true,
                        api_group: AUTHENTICATION_GROUP,
                        api_version: "v1",
                        resource: "userextras",
                        subresource: k,
                        namespace: "",
                        name: v,
                        path: "",
                        field_selector: "",
                        label_selector: "",
                    },
                )?;
            }
        }
        for (raw_k, vs) in non_utf8_extra {
            let display_sub = String::from_utf8_lossy(raw_k);
            for v in vs {
                let attrs = AuthzAttributes {
                    identity: caller,
                    verb,
                    resource_request: true,
                    api_group: AUTHENTICATION_GROUP,
                    api_version: "v1",
                    resource: "userextras",
                    subresource: &display_sub,
                    namespace: "",
                    name: v,
                    path: "",
                    field_selector: "",
                    label_selector: "",
                };
                match authz.authorize_raw_subresource(&attrs, raw_k) {
                    Decision::Allow => {}
                    Decision::Deny(reason) => return Err(forbidden(&attrs, &reason)),
                }
            }
        }
    }
    Ok(())
}

/// Upstream `validateExtra` (`mode.go:500-520`) + `IsDomainPrefixedPath`
/// (`apimachinery/pkg/util/validation/validation.go:96-118`).
fn validate_constrained_extra(extra: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
    for (key, values) in extra {
        if key.is_empty() {
            return Err("impersonating the empty string key in extra is not allowed".to_owned());
        }
        validate_domain_prefixed_path(key)?;
        if key.chars().any(char::is_uppercase) {
            return Err(format!(
                "impersonating a non-lowercase key in extra is not allowed: {key:?}"
            ));
        }
        if values.is_empty() {
            return Err("impersonating empty values in extra is not allowed".to_owned());
        }
        if values.iter().any(String::is_empty) {
            return Err("impersonating the empty string value in extra is not allowed".to_owned());
        }
    }
    Ok(())
}

fn validate_domain_prefixed_path(key: &str) -> Result<(), String> {
    let Some((host, path)) = key.split_once('/') else {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {key:?}: must be a domain-prefixed path (such as \"acme.io/foo\")"
        ));
    };
    if host.is_empty() || path.is_empty() {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {key:?}: must be a domain-prefixed path (such as \"acme.io/foo\")"
        ));
    }
    let host_errs = rk_api_meta::validation::name_is_dns_subdomain(host, false);
    if let Some(first) = host_errs.first() {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {host:?}: {first}"
        ));
    }
    if !path.bytes().all(is_http_path_byte) {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {path:?}: Invalid path"
        ));
    }
    Ok(())
}

/// Upstream `httpPathFmt` (`[A-Za-z0-9/\-._~%!$&'()*+,;=:]`).
const fn is_http_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'%'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
        )
}

/// Upstream `isLargeExtra` (`mode.go:522-534`).
fn is_large_extra(extra: &BTreeMap<String, Vec<String>>) -> bool {
    if extra.len() >= MANY_AUTHZ_CHECKS_IN_LOOP {
        return true;
    }
    let mut count = 0usize;
    for values in extra.values() {
        count = count.saturating_add(values.len());
        if count >= MANY_AUTHZ_CHECKS_IN_LOOP {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

/// `authorizer.Attributes` of one request (`filters/authorization.go:113-149`).
#[derive(Clone, Copy, Debug)]
pub struct AuthzAttributes<'a> {
    /// Caller.
    pub identity: &'a Identity,
    /// Kubernetes verb (`get`, `list`, `watch`, `create`, ...).
    pub verb: &'a str,
    /// Resource request (vs. non-resource URL).
    pub resource_request: bool,
    /// API group.
    pub api_group: &'a str,
    /// API version (`"v1"`, `"*"`, or `""` for non-resource requests).
    pub api_version: &'a str,
    /// Plural resource.
    pub resource: &'a str,
    /// Subresource.
    pub subresource: &'a str,
    /// Namespace.
    pub namespace: &'a str,
    /// Object name.
    pub name: &'a str,
    /// Request path (non-resource requests).
    pub path: &'a str,
    /// Raw `fieldSelector` for selector-bearing verbs (`list`, `watch`,
    /// `deletecollection`; upstream `requestinfo.go:259-271`).
    pub field_selector: &'a str,
    /// Raw `labelSelector` for selector-bearing verbs (`list`, `watch`,
    /// `deletecollection`; upstream `requestinfo.go:259-271`).
    pub label_selector: &'a str,
}

/// Authorization decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Allowed.
    Allow,
    /// Denied with a reason.
    Deny(String),
}

/// Request authorizer.
pub trait Authorizer: Send + Sync {
    /// Decides one request.
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision;

    /// Decides one resource request whose subresource contains raw bytes (e.g.
    /// a legacy `Impersonate-Extra-*` key decoded from non-UTF-8 percent
    /// escapes; upstream `impersonation.go:204-210`).
    ///
    /// Defaults to delegating to [`Self::authorize`] for valid UTF-8 and
    /// failing closed for non-UTF-8 bytes so lossy U+FFFD replacement never
    /// matches a UTF-8 grant.
    fn authorize_raw_subresource(
        &self,
        attrs: &AuthzAttributes<'_>,
        subresource_bytes: &[u8],
    ) -> Decision {
        if let Ok(sub) = core::str::from_utf8(subresource_bytes) {
            let utf8_attrs = AuthzAttributes {
                subresource: sub,
                ..*attrs
            };
            return self.authorize(&utf8_attrs);
        }
        Decision::Deny(String::new())
    }

    /// Cold-path authorization explanation used by access-review APIs
    /// (`SubjectAccessReview` / `SelfSubjectAccessReview` /
    /// `LocalSubjectAccessReview`). Defaults to delegating to [`Self::authorize`].
    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> rk_authz::AuthorizerResult {
        match self.authorize(attrs) {
            Decision::Allow => rk_authz::AuthorizerResult::bare(rk_authz::Decision::Allow),
            Decision::Deny(reason) => rk_authz::AuthorizerResult {
                decision: rk_authz::Decision::Deny,
                reason,
                error: String::new(),
            },
        }
    }

    /// Enumerates rules granted to `identity` in `namespace` for
    /// `SelfSubjectRulesReview`. Defaults to an incomplete listing.
    fn rules_for(&self, _identity: &Identity, _namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution {
            incomplete: true,
            error: String::from("authorizer does not support user rule resolution"),
            ..rk_authz::RuleResolution::default()
        }
    }
}

/// Allows everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct AlwaysAllow;

impl Authorizer for AlwaysAllow {
    fn authorize(&self, _attrs: &AuthzAttributes<'_>) -> Decision {
        Decision::Allow
    }

    fn authorize_raw_subresource(
        &self,
        _attrs: &AuthzAttributes<'_>,
        _subresource_bytes: &[u8],
    ) -> Decision {
        Decision::Allow
    }

    fn rules_for(&self, identity: &Identity, namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::Authorizer::rules_for(
            &rk_authz::AlwaysAllow,
            &rk_authz::Subject::from_identity(identity),
            namespace,
        )
    }
}

/// Combines an authorizer's `reason` and evaluation `error` matching upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go:572-578`.
#[must_use]
pub fn format_authz_denial_reason(reason: &str, error: &str) -> String {
    match (error.is_empty(), reason.is_empty()) {
        (false, false) => format!("{error}: {reason}"),
        (false, true) => error.to_owned(),
        (true, _) => reason.to_owned(),
    }
}

/// Runs `authz` and maps a denial to the upstream `403 Forbidden` Status,
/// preserving evaluation errors when the primary reason is empty
/// (`mode.go:559-581`).
pub fn check(authz: &dyn Authorizer, a: &AuthzAttributes<'_>) -> Result<(), ApiError> {
    match authz.authorize(a) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(forbidden(a, &reason)),
    }
}

/// Adapts the server [`Authorizer`] to [`rk_authz::Authorizer`] (the RBAC
/// `escalate` / `bind` storage checks and `authorization.k8s.io/v1` review
/// endpoints consult the configured chain).
pub(crate) struct AuthzBridge<'a>(pub(crate) &'a dyn Authorizer);

fn identity_from_attrs(attrs: &rk_authz::Attributes<'_>) -> Identity {
    let r = &attrs.request;
    let mut extra = BTreeMap::new();
    match attrs.extra {
        rk_authz::sar::Extra::None => {}
        rk_authz::sar::Extra::Identity(m) => extra.clone_from(m),
        rk_authz::sar::Extra::Review(m) => {
            for (k, v) in m {
                extra.insert(k.clone(), v.clone().unwrap_or_default());
            }
        }
    }
    Identity {
        username: r.user.name.to_owned(),
        uid: attrs.uid.to_owned(),
        groups: r.user.groups.to_vec(),
        extra,
    }
}

fn identity_from_subject(subject: &rk_authz::Subject<'_>) -> Identity {
    let mut extra = BTreeMap::new();
    match subject.extra {
        rk_authz::sar::Extra::None => {}
        rk_authz::sar::Extra::Identity(m) => extra.clone_from(m),
        rk_authz::sar::Extra::Review(m) => {
            for (k, v) in m {
                extra.insert(k.clone(), v.clone().unwrap_or_default());
            }
        }
    }
    Identity {
        username: subject.info.name.to_owned(),
        uid: subject.uid.to_owned(),
        groups: subject.info.groups.to_vec(),
        extra,
    }
}

fn to_authz_attrs<'a>(
    attrs: &'a rk_authz::Attributes<'a>,
    identity: &'a Identity,
) -> AuthzAttributes<'a> {
    let r = &attrs.request;
    match r.target {
        rk_authz::Target::Resource(res) => AuthzAttributes {
            identity,
            verb: r.verb,
            resource_request: true,
            api_group: res.group,
            api_version: attrs.api_version,
            resource: res.resource,
            subresource: res.subresource,
            namespace: r.namespace,
            name: res.name,
            path: "",
            field_selector: attrs
                .field_selector
                .map_or("", |fs| fs.raw_selector.as_str()),
            label_selector: attrs
                .label_selector
                .map_or("", |ls| ls.raw_selector.as_str()),
        },
        rk_authz::Target::NonResource { path } => AuthzAttributes {
            identity,
            verb: r.verb,
            resource_request: false,
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            namespace: "",
            name: "",
            path,
            field_selector: "",
            label_selector: "",
        },
    }
}

impl rk_authz::Authorizer for AuthzBridge<'_> {
    fn decide(&self, attrs: &rk_authz::Attributes<'_>) -> rk_authz::Decision {
        let identity = identity_from_attrs(attrs);
        let a = to_authz_attrs(attrs, &identity);
        match self.0.authorize(&a) {
            Decision::Allow => rk_authz::Decision::Allow,
            Decision::Deny(_) => rk_authz::Decision::Deny,
        }
    }

    fn explain(&self, attrs: &rk_authz::Attributes<'_>) -> rk_authz::AuthorizerResult {
        let identity = identity_from_attrs(attrs);
        let a = to_authz_attrs(attrs, &identity);
        self.0.explain_authz(&a)
    }

    fn rules_for(&self, user: &rk_authz::Subject<'_>, namespace: &str) -> rk_authz::RuleResolution {
        let identity = identity_from_subject(user);
        self.0.rules_for(&identity, namespace)
    }
}

#[cold]
#[inline(never)]
fn forbidden(a: &AuthzAttributes<'_>, reason: &str) -> ApiError {
    let user = &a.identity.username;
    if !a.resource_request {
        return ApiError::from_status(rk_api_meta::Status::failure(
            403,
            "Forbidden",
            format!(
                "forbidden: User \"{user}\" cannot {} path \"{}\"{}",
                a.verb,
                a.path,
                suffix(reason)
            ),
        ));
    }
    let resource = if a.subresource.is_empty() {
        a.resource.to_owned()
    } else {
        format!("{}/{}", a.resource, a.subresource)
    };
    let scope = if a.namespace.is_empty() {
        "at the cluster scope".to_owned()
    } else {
        format!("in the namespace \"{}\"", a.namespace)
    };
    let why = format!(
        "User \"{user}\" cannot {} resource \"{resource}\" in API group \"{}\" {scope}{}",
        a.verb,
        a.api_group,
        suffix(reason)
    );
    ApiError::forbidden(gr(a.api_group, &resource), a.name, &why)
}

fn suffix(reason: &str) -> String {
    if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DenyAll;
    impl Authorizer for DenyAll {
        fn authorize(&self, _a: &AuthzAttributes<'_>) -> Decision {
            Decision::Deny(String::new())
        }
    }

    /// Allows impersonating everything except group `admins`.
    struct NoAdmins;
    impl Authorizer for NoAdmins {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.resource == "groups" && a.name == "admins" {
                Decision::Deny(String::new())
            } else {
                Decision::Allow
            }
        }
    }

    #[test]
    fn deny_maps_to_upstream_forbidden() {
        let id = Identity::new("alice");
        let a = AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "pods",
            subresource: "",
            namespace: "ns",
            name: "p",
            path: "/api/v1/namespaces/ns/pods/p",
            field_selector: "",
            label_selector: "",
        };
        assert!(check(&AlwaysAllow, &a).is_ok());
        let e = check(&DenyAll, &a).unwrap_err();
        assert_eq!(e.code(), 403);
        assert_eq!(
            e.message(),
            "pods \"p\" is forbidden: User \"alice\" cannot get resource \"pods\" in API group \"\" in the namespace \"ns\""
        );
    }

    #[test]
    fn impersonation_headers_and_identity() {
        let mut r = ImpersonationRequest::default();
        assert!(
            r.add_header("impersonate-user", "system:serviceaccount:ns:sa")
                .unwrap()
        );
        assert!(r.add_header("impersonate-extra-Scopes%2Fx", "a").unwrap());
        assert!(r.add_header("impersonate-uid", "u-1").unwrap());
        assert!(!r.add_header("accept", "x").unwrap());
        assert_eq!(r.extra.get("scopes/x"), Some(&vec!["a".to_owned()]));
        let caller = Identity::new("root");
        let id = impersonate(&AlwaysAllow, &caller, &r).unwrap();
        assert_eq!(id.username, "system:serviceaccount:ns:sa");
        assert_eq!(id.uid, "u-1");
        assert_eq!(
            id.groups,
            [
                "system:serviceaccounts",
                "system:serviceaccounts:ns",
                "system:authenticated"
            ]
        );
        let e = impersonate(&DenyAll, &caller, &r).unwrap_err();
        assert_eq!(e.code(), 403);
        assert!(
            e.message()
                .contains("cannot impersonate resource \"serviceaccounts\"")
        );
    }

    #[test]
    fn p1_4_repeated_singleton_headers_use_first_value() {
        // Upstream `constrained_impersonation.go:123-131` (`http.Header.Get`):
        // repeated Impersonate-User / Impersonate-Uid keep the first value, and
        // empty Impersonate-User alone is treated as no impersonation.
        let mut h = http::HeaderMap::new();
        h.append("impersonate-user", http::HeaderValue::from_static("alice"));
        h.append("impersonate-user", http::HeaderValue::from_static("bob"));
        h.append("impersonate-uid", http::HeaderValue::from_static("u-1"));
        h.append("impersonate-uid", http::HeaderValue::from_static("u-2"));
        let imp = ImpersonationRequest::from_http_headers(&h).unwrap();
        assert_eq!(imp.user, "alice");
        assert_eq!(imp.uid.as_deref(), Some("u-1"));

        // Empty first Impersonate-User wins over a later value -> not attempted.
        let mut h_empty = http::HeaderMap::new();
        h_empty.append("impersonate-user", http::HeaderValue::from_static(""));
        h_empty.append("impersonate-user", http::HeaderValue::from_static("bob"));
        let imp_empty = ImpersonationRequest::from_http_headers(&h_empty).unwrap();
        assert!(imp_empty.is_empty());

        // Empty first Impersonate-User with a group -> 400 Bad Request.
        h_empty.append("impersonate-group", http::HeaderValue::from_static("devs"));
        let imp_bad = ImpersonationRequest::from_http_headers(&h_empty).unwrap();
        assert!(!imp_bad.is_empty());
        assert_eq!(
            impersonate(&AlwaysAllow, &Identity::new("root"), &imp_bad)
                .unwrap_err()
                .code(),
            400
        );

        // `add_header` also keeps the first value for repeated singletons.
        let mut r = ImpersonationRequest::default();
        assert!(r.add_header("impersonate-user", "alice").unwrap());
        assert!(r.add_header("impersonate-user", "bob").unwrap());
        assert!(r.add_header("impersonate-uid", "u-1").unwrap());
        assert!(r.add_header("impersonate-uid", "u-2").unwrap());
        assert_eq!(r.user, "alice");
        assert_eq!(r.uid.as_deref(), Some("u-1"));
    }

    #[test]
    fn default_explain_authz_maps_deny_to_denied() {
        struct ReasonDeny;
        impl Authorizer for ReasonDeny {
            fn authorize(&self, _attrs: &AuthzAttributes<'_>) -> Decision {
                Decision::Deny("explicit policy deny".to_owned())
            }
        }

        let id = Identity::new("alice");
        let a = AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "pods",
            subresource: "",
            namespace: "ns",
            name: "p",
            path: "/api/v1/namespaces/ns/pods/p",
            field_selector: "",
            label_selector: "",
        };
        assert_eq!(DenyAll.explain_authz(&a).decision, rk_authz::Decision::Deny);
        let res = ReasonDeny.explain_authz(&a);
        assert_eq!(res.decision, rk_authz::Decision::Deny);
        assert_eq!(res.reason, "explicit policy deny");
    }

    #[test]
    fn impersonation_requires_user_and_every_group() {
        let caller = Identity::new("root");
        let r = ImpersonationRequest {
            groups: vec!["g".into()],
            ..ImpersonationRequest::default()
        };
        assert_eq!(
            impersonate(&AlwaysAllow, &caller, &r).unwrap_err().code(),
            400
        );
        let r = ImpersonationRequest {
            user: "bob".into(),
            groups: vec!["devs".into(), "admins".into()],
            ..ImpersonationRequest::default()
        };
        let e = impersonate(&NoAdmins, &caller, &r).unwrap_err();
        assert_eq!(e.code(), 403);
        assert!(e.message().contains("groups \"admins\""));
        let r = ImpersonationRequest {
            user: "system:anonymous".into(),
            ..ImpersonationRequest::default()
        };
        let id = impersonate(&AlwaysAllow, &caller, &r).unwrap();
        assert_eq!(id.groups, ["system:unauthenticated"]);
    }

    /// P1-5: both reserved client-certificate provenance extras are rejected
    /// with upstream's `403 Forbidden` (`userextras` in `authentication.k8s.io`)
    /// Status shape in both constrained and legacy impersonation, while every
    /// other extra key follows upstream validation and authorization identically.
    #[test]
    fn client_cert_extras_are_server_stamped_only() {
        let caller = Identity::new("root");
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        for key in RESERVED_CLIENT_CERT_EXTRAS {
            let mut r = ImpersonationRequest {
                user: "carol".into(),
                ..ImpersonationRequest::default()
            };
            r.extra.insert(key.to_owned(), vec!["00".repeat(32)]);
            // Legacy mode: 403 Forbidden with upstream userextras Status shape.
            let e = impersonate(&AlwaysAllow, &caller, &r).unwrap_err();
            assert_eq!(e.code(), 403, "{key}: {}", e.message());
            assert_eq!(e.reason(), "Forbidden", "{key}");
            assert!(
                e.message().contains("userextras.authentication.k8s.io")
                    && e.message().contains(key),
                "{}",
                e.message()
            );
            // Constrained mode: also 403 Forbidden (never falls through to legacy).
            let ec = impersonate_constrained(&AlwaysAllow, &caller, &r, &list_pods).unwrap_err();
            assert_eq!(ec.code(), 403, "{key}: {}", ec.message());
            assert_eq!(ec.reason(), "Forbidden", "{key}");
            assert!(
                ec.message().contains("userextras.authentication.k8s.io")
                    && ec.message().contains(key),
                "{}",
                ec.message()
            );
        }
        // Any OTHER extra (including sibling `authentication.rustkube.io/*`)
        // follows upstream validation and authorization normally.
        for other_key in [
            "authentication.rustkube.io/other",
            "authentication.kubernetes.io/pod-name",
            "acme.io/scope",
        ] {
            let mut r = ImpersonationRequest {
                user: "carol".into(),
                ..ImpersonationRequest::default()
            };
            r.extra.insert(other_key.to_owned(), vec!["v1".into()]);
            let out = impersonate_constrained(&AlwaysAllow, &caller, &r, &list_pods).unwrap();
            assert_eq!(out.identity.extra.get(other_key), Some(&vec!["v1".into()]));
        }
        let g = rk_authn::generate_node_client_csr("n").unwrap();
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let spec = rk_authn::LeafCertSpec::client("system:node:n", vec!["system:nodes".into()]);
        let der = ca
            .sign_public_key(&spec, &g.public_key, &rk_authn::SystemClock)
            .unwrap()
            .cert_der;
        let mut forged = Identity::new("system:node:n");
        forged.extra.insert(
            rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256.to_owned(),
            vec!["x".into()],
        );
        let stamped = stamp_client_cert(forged.clone(), Some(&der.as_slice()));
        assert_eq!(
            stamped.extra[rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256],
            [rk_authn::public_key_sha256_hex(&g.public_key)]
        );
        assert_eq!(
            stamped.extra[rk_authn::EXTRA_CLIENT_CERT_SHA256],
            [rk_authn::sha256_hex(&der)]
        );
        let bearer = stamp_client_cert(forged, None);
        assert!(
            RESERVED_CLIENT_CERT_EXTRAS
                .iter()
                .all(|k| !bearer.extra.contains_key(*k))
        );
    }

    struct FnAuthz<F>(F);
    impl<F: Fn(&AuthzAttributes<'_>) -> Decision + Send + Sync> Authorizer for FnAuthz<F> {
        fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
            (self.0)(attrs)
        }
    }

    #[test]
    fn rb4_constrained_impersonation_user_info_and_validation() {
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        assert!(list_pods.resource_request);
        assert_eq!(list_pods.verb, "list");
        assert_eq!(list_pods.api_group, "");
        assert_eq!(list_pods.resource, "pods");
        assert_eq!(list_pods.namespace, "cimp");

        let list_cms =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/configmaps");

        // 1. user-info mode (CI1 allow, CI2 missing impersonate-on, CI3 missing user).
        let authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:user-info:list" => {
                    a.resource_request
                        && a.api_group.is_empty()
                        && a.resource == "pods"
                        && a.namespace == "cimp"
                }
                "impersonate:user-info" => {
                    a.api_group == AUTHENTICATION_GROUP
                        && a.resource == "users"
                        && a.name == "carol"
                }
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");
        let carol_req = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        let out = impersonate_constrained(&authz, &proxy, &carol_req, &list_pods).unwrap();
        assert_eq!(out.identity.username, "carol");
        assert_eq!(out.identity.groups, ["system:authenticated"]);
        assert_eq!(out.constraint, CONSTRAINT_USER_INFO);

        // CI2: no impersonate-on:user-info:list on configmaps.
        let err = impersonate_constrained(&authz, &proxy, &carol_req, &list_cms).unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("cannot impersonate-on:user-info:list resource \"configmaps\""),
            "{}",
            err.message()
        );

        // CI3: dave not granted impersonate:user-info.
        let dave_req = ImpersonationRequest {
            user: "dave".into(),
            ..ImpersonationRequest::default()
        };
        let err = impersonate_constrained(&authz, &proxy, &dave_req, &list_pods).unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message().contains(
                "users.authentication.k8s.io \"dave\" is forbidden: User \"system:serviceaccount:cimp:proxy\" cannot impersonate:user-info resource \"users\" in API group \"authentication.k8s.io\""
            ),
            "{}",
            err.message()
        );

        // user-info rejects system:masters and non-domain-prefixed extra keys.
        let allow_user_info = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate-on:user-info:list" || a.verb == "impersonate:user-info" {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let masters_req = ImpersonationRequest {
            user: "carol".into(),
            groups: vec!["system:masters".into()],
            ..ImpersonationRequest::default()
        };
        let err = impersonate_constrained(&allow_user_info, &proxy, &masters_req, &list_pods)
            .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("impersonating the system:masters group is not allowed"),
            "{}",
            err.message()
        );
        let mut bad_extra_req = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        bad_extra_req
            .extra
            .insert("nodomain".into(), vec!["v".into()]);
        let err = impersonate_constrained(&allow_user_info, &proxy, &bad_extra_req, &list_pods)
            .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("impersonating an invalid key in extra is not allowed"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn rb4_constrained_impersonation_node_and_sa_modes() {
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");

        // 2. serviceaccount mode.
        let sa_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:serviceaccount:list" => {
                    a.resource == "pods" && a.namespace == "cimp"
                }
                "impersonate:serviceaccount" => {
                    a.api_group == AUTHENTICATION_GROUP
                        && a.resource == "serviceaccounts"
                        && a.namespace == "cimp"
                        && a.name == "worker"
                }
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let sa_req = ImpersonationRequest {
            user: "system:serviceaccount:cimp:worker".into(),
            ..ImpersonationRequest::default()
        };
        let out = impersonate_constrained(&sa_authz, &proxy, &sa_req, &list_pods).unwrap();
        assert_eq!(out.constraint, CONSTRAINT_SERVICE_ACCOUNT);
        assert_eq!(
            out.identity.groups,
            [
                "system:serviceaccounts",
                "system:serviceaccounts:cimp",
                "system:authenticated"
            ]
        );

        // 3. arbitrary-node mode.
        let arb_node_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:arbitrary-node:list" => a.resource == "pods",
                "impersonate:arbitrary-node" => {
                    a.api_group == AUTHENTICATION_GROUP && a.resource == "nodes" && a.name == "n1"
                }
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let node_req = ImpersonationRequest {
            user: "system:node:n1".into(),
            ..ImpersonationRequest::default()
        };
        let out = impersonate_constrained(&arb_node_authz, &proxy, &node_req, &list_pods).unwrap();
        assert_eq!(out.constraint, CONSTRAINT_ARBITRARY_NODE);
        assert_eq!(
            out.identity.groups,
            ["system:nodes", "system:authenticated"]
        );

        // 4. associated-node mode: authorizer receives name="*" and associated-node-keys extra.
        let assoc_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let has_keys = a
                .identity
                .extra
                .get(ASSOCIATED_NODE_KEYS_EXTRA)
                .is_some_and(|ks| ks.iter().any(|k| k == rk_authn::EXTRA_NODE_NAME));
            let allow = has_keys
                && match a.verb {
                    "impersonate-on:associated-node:list" => a.resource == "pods",
                    "impersonate:associated-node" => {
                        a.api_group == AUTHENTICATION_GROUP
                            && a.resource == "nodes"
                            && a.name == "*"
                    }
                    _ => false,
                };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let mut node_sa = Identity::new("system:serviceaccount:kube-system:agent");
        node_sa
            .extra
            .insert(rk_authn::EXTRA_NODE_NAME.into(), vec!["n1".into()]);
        let out = impersonate_constrained(&assoc_authz, &node_sa, &node_req, &list_pods).unwrap();
        assert_eq!(out.constraint, CONSTRAINT_ASSOCIATED_NODE);
        assert_eq!(out.identity.username, "system:node:n1");
        assert_eq!(
            out.identity.groups,
            ["system:nodes", "system:authenticated"]
        );
        // A different node (n2) does not match associated-node.
        let other_node = ImpersonationRequest {
            user: "system:node:n2".into(),
            ..ImpersonationRequest::default()
        };
        assert_eq!(
            impersonate_constrained(&assoc_authz, &node_sa, &other_node, &list_pods)
                .unwrap_err()
                .code(),
            403
        );
    }

    #[test]
    fn rb4_constrained_impersonation_legacy_fallback_and_cache() {
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");
        let carol_req = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        let dave_req = ImpersonationRequest {
            user: "dave".into(),
            ..ImpersonationRequest::default()
        };

        // 5. Legacy fallback still works with empty constraint and caches legacy mode.
        let legacy_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate"
                && a.api_group.is_empty()
                && a.resource == "users"
                && a.name == "carol"
            {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let cache = ImpersonationModeCache::default();
        let out = impersonate_constrained_with_cache(
            &legacy_authz,
            &proxy,
            &carol_req,
            &list_pods,
            Some(&cache),
        )
        .unwrap();
        assert_eq!(out.constraint, "");
        assert_eq!(out.identity.username, "carol");
        // Subsequent failure by same caller tries cached legacy mode first.
        let err = impersonate_constrained_with_cache(
            &legacy_authz,
            &proxy,
            &dave_req,
            &list_pods,
            Some(&cache),
        )
        .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("cannot impersonate resource \"users\""),
            "{}",
            err.message()
        );
    }

    /// P0-1: named GET carrying `?watch=` keeps verb `"get"` (upstream
    /// `requestinfo.go:221-251`), while collection `?watch=` and legacy
    /// `/watch/...` still derive `"watch"`.
    #[test]
    fn p0_1_named_get_with_watch_query_keeps_get_verb() {
        for q in [
            "watch=true",
            "watch=1",
            "watch=",
            "watch=true&timeoutSeconds=bad",
        ] {
            let t = request_target_from_http(
                rk_wire::Method::Get,
                &format!("/api/v1/namespaces/cimp/pods/p1?{q}"),
            );
            assert_eq!(t.verb, "get", "query={q}");
            assert_eq!(t.name, "p1", "query={q}");
            assert_eq!(t.namespace, "cimp", "query={q}");
        }
        // Collection watch & legacy watch prefix still derive `"watch"`.
        for path in [
            "/api/v1/namespaces/cimp/pods?watch=true",
            "/api/v1/namespaces/cimp/pods?watch=",
            "/api/v1/namespaces/cimp/pods?watch=true&limit=bad",
            "/api/v1/watch/namespaces/cimp/pods/p1",
        ] {
            let t = request_target_from_http(rk_wire::Method::Get, path);
            assert_eq!(t.verb, "watch", "path={path}");
        }
        // Separating `get` vs `watch` in constrained policy matches upstream.
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");
        let carol = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        let get_only = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate-on:user-info:get" || a.verb == "impersonate:user-info" {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let watch_only = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate-on:user-info:watch" || a.verb == "impersonate:user-info" {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let named_watch = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods/p1?watch=true",
        );
        assert!(impersonate_constrained(&get_only, &proxy, &carol, &named_watch).is_ok());
        assert_eq!(
            impersonate_constrained(&watch_only, &proxy, &carol, &named_watch)
                .unwrap_err()
                .code(),
            403
        );
    }

    /// P0-2: extra header suffix is lowercased BEFORE percent-decoding, and
    /// malformed percent-escapes preserve the entire original lowered string
    /// without partial decoding (`constrained_impersonation.go:139-158`,
    /// `mode.go:500-518`).
    #[test]
    fn p0_2_extra_key_normalisation_matches_upstream() {
        // 1. Mixed-case header suffix with lowercase encoded path decodes cleanly.
        let mut r_ok = ImpersonationRequest::default();
        r_ok.add_header("impersonate-user", "carol").unwrap();
        r_ok.add_header("impersonate-extra-ACME.IO%2Ffoo", "v1")
            .unwrap();
        assert_eq!(r_ok.extra.get("acme.io/foo"), Some(&vec!["v1".to_owned()]));

        // 2. Percent-encoded uppercase `%41` (`'A'`) stays uppercase after
        // decoding and is REJECTED by constrained `validateExtra`.
        let mut r_upper = ImpersonationRequest::default();
        r_upper.add_header("impersonate-user", "carol").unwrap();
        r_upper
            .add_header("impersonate-extra-acme.io%2F%41", "v1")
            .unwrap();
        assert_eq!(r_upper.extra.get("acme.io/A"), Some(&vec!["v1".to_owned()]));
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        let allow_constrained_only = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate-on:user-info:list" || a.verb == "impersonate:user-info" {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let err = impersonate_constrained(
            &allow_constrained_only,
            &Identity::new("proxy"),
            &r_upper,
            &list_pods,
        )
        .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message().contains(
                "impersonating a non-lowercase key in extra is not allowed: \"acme.io/A\""
            ),
            "{}",
            err.message()
        );

        // 3. Malformed escape preserves the entire lowered key (NO partial decoding).
        let mut r_malformed = ImpersonationRequest::default();
        r_malformed.add_header("impersonate-user", "carol").unwrap();
        r_malformed
            .add_header("impersonate-extra-acme.io%2Ffoo%ZZ", "v1")
            .unwrap();
        assert_eq!(
            r_malformed.extra.get("acme.io%2ffoo%zz"),
            Some(&vec!["v1".to_owned()])
        );
        assert!(!r_malformed.extra.contains_key("acme.io/foo%zz"));
    }

    /// P0-3: constrained `impersonate-on:<mode>:<verb>` forwards `apiVersion`,
    /// `fieldSelector`, and `labelSelector` (upstream
    /// `filters/authorization.go:113-149`, `mode.go:548-557`).
    #[test]
    fn p0_3_constrained_impersonation_forwards_api_version_and_selectors() {
        let target = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods?fieldSelector=spec.nodeName%3Dn1&labelSelector=app%3Dweb",
        );
        assert_eq!(target.verb, "list");
        assert_eq!(target.api_version, "v1");
        assert_eq!(target.field_selector, "spec.nodeName=n1");
        assert_eq!(target.label_selector, "app=web");

        // Deprecated verb-via-path prefix and non-selector verbs drop selectors.
        let legacy_watch = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/watch/namespaces/cimp/pods?fieldSelector=spec.nodeName%3Dn1",
        );
        assert_eq!(legacy_watch.field_selector, "");
        let named_get = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods/p1?fieldSelector=spec.nodeName%3Dn1",
        );
        assert_eq!(named_get.field_selector, "");

        // Selector-sensitive custom authorizer sees full attributes and denies
        // unless `apiVersion=v1` and `fieldSelector=spec.nodeName=n1` and `labelSelector=app=web`.
        let sel_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:user-info:list" => {
                    a.api_version == "v1"
                        && a.field_selector == "spec.nodeName=n1"
                        && a.label_selector == "app=web"
                }
                "impersonate:user-info" => a.api_version == "v1" && a.name == "carol",
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let proxy = Identity::new("proxy");
        let carol = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        assert!(impersonate_constrained(&sel_authz, &proxy, &carol, &target).is_ok());
        let wrong_sel = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods?fieldSelector=spec.nodeName%3Dn2&labelSelector=app%3Dweb",
        );
        assert_eq!(
            impersonate_constrained(&sel_authz, &proxy, &carol, &wrong_sel)
                .unwrap_err()
                .code(),
            403
        );
    }

    /// P1-1: named Namespace reads (`/api/v1/namespaces/team-a[/status|/finalize]`)
    /// preserve `namespace = "team-a"` for authorization (`requestinfo.go:191-204`).
    #[test]
    fn p1_1_named_namespace_read_preserves_authorization_namespace() {
        for (path, sub) in [
            ("/api/v1/namespaces/team-a", ""),
            ("/api/v1/namespaces/team-a/status", "status"),
            ("/api/v1/namespaces/team-a/finalize", "finalize"),
        ] {
            let t = request_target_from_http(rk_wire::Method::Get, path);
            assert_eq!(t.resource, "namespaces", "{path}");
            assert_eq!(t.name, "team-a", "{path}");
            assert_eq!(t.namespace, "team-a", "{path}");
            assert_eq!(t.subresource, sub, "{path}");
        }
        let list_ns = request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces");
        assert_eq!(list_ns.resource, "namespaces");
        assert_eq!(list_ns.namespace, "");

        let ns_scoped_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:user-info:get" => {
                    a.resource == "namespaces" && a.namespace == "team-a" && a.name == "team-a"
                }
                "impersonate:user-info" => a.name == "carol",
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let target = request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/team-a");
        assert!(
            impersonate_constrained(
                &ns_scoped_authz,
                &Identity::new("proxy"),
                &ImpersonationRequest {
                    user: "carol".into(),
                    ..ImpersonationRequest::default()
                },
                &target,
            )
            .is_ok()
        );
    }

    /// P1-3: upstream 10-second expiring outer + inner decision caches for
    /// constrained modes, exact key isolation across users/verbs/targets/selectors,
    /// associated-node cross-node caching, malformed selector cache-skip, and
    /// no caching for legacy mode (`cache.go:82-322`, `mode.go:101-376`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn p1_3_constrained_decision_cache_ttl_and_key_isolation() {
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct CountingAuthz {
            allow_on: AtomicBool,
            allow_user: AtomicBool,
            allow_legacy: AtomicBool,
            on_calls: AtomicUsize,
            user_calls: AtomicUsize,
            legacy_calls: AtomicUsize,
        }
        impl Authorizer for CountingAuthz {
            fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
                if a.verb.starts_with("impersonate-on:") {
                    self.on_calls.fetch_add(1, Ordering::SeqCst);
                    if self.allow_on.load(Ordering::SeqCst) {
                        Decision::Allow
                    } else {
                        Decision::Deny(String::new())
                    }
                } else if a.verb.starts_with("impersonate:") {
                    self.user_calls.fetch_add(1, Ordering::SeqCst);
                    if self.allow_user.load(Ordering::SeqCst) {
                        Decision::Allow
                    } else {
                        Decision::Deny(String::new())
                    }
                } else if a.verb == "impersonate" {
                    self.legacy_calls.fetch_add(1, Ordering::SeqCst);
                    if self.allow_legacy.load(Ordering::SeqCst) {
                        Decision::Allow
                    } else {
                        Decision::Deny(String::new())
                    }
                } else {
                    Decision::Deny(String::new())
                }
            }
        }

        let authz = CountingAuthz {
            allow_on: AtomicBool::new(true),
            allow_user: AtomicBool::new(true),
            allow_legacy: AtomicBool::new(false),
            on_calls: AtomicUsize::new(0),
            user_calls: AtomicUsize::new(0),
            legacy_calls: AtomicUsize::new(0),
        };
        let cache = ImpersonationModeCache::default();
        let proxy = Identity::new("proxy");
        let carol = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        let list_pods = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods?labelSelector=app%3Dweb",
        );
        let t0 = Instant::now();

        // 1. Initial call populates outer + inner caches.
        let out1 = impersonate_constrained_with_cache_at(
            &authz,
            &proxy,
            &carol,
            &list_pods,
            Some(&cache),
            t0,
        )
        .unwrap();
        assert_eq!(out1.constraint, CONSTRAINT_USER_INFO);
        assert_eq!(authz.on_calls.load(Ordering::SeqCst), 1);
        assert_eq!(authz.user_calls.load(Ordering::SeqCst), 1);

        // 2. Revoke grants; identical request within 10s hits outer cache (0 authz calls).
        authz.allow_on.store(false, Ordering::SeqCst);
        authz.allow_user.store(false, Ordering::SeqCst);
        let out2 = impersonate_constrained_with_cache_at(
            &authz,
            &proxy,
            &carol,
            &list_pods,
            Some(&cache),
            t0 + Duration::from_secs(9),
        )
        .unwrap();
        assert_eq!(out2.identity.username, "carol");
        assert_eq!(authz.on_calls.load(Ordering::SeqCst), 1);
        assert_eq!(authz.user_calls.load(Ordering::SeqCst), 1);

        // 3. Different selector/target MUST NOT hit outer cache (key isolation!).
        let other_sel = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods?labelSelector=app%3Dother",
        );
        assert_eq!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy,
                &carol,
                &other_sel,
                Some(&cache),
                t0 + Duration::from_secs(1),
            )
            .unwrap_err()
            .code(),
            403
        );
        // Different requestor MUST NOT hit outer cache.
        let other_proxy = Identity::new("other-proxy");
        assert_eq!(
            impersonate_constrained_with_cache_at(
                &authz,
                &other_proxy,
                &carol,
                &list_pods,
                Some(&cache),
                t0 + Duration::from_secs(1),
            )
            .unwrap_err()
            .code(),
            403
        );
        // Same requestor with different groups MUST NOT hit outer cache.
        let proxy_other_group = Identity::new("proxy").with_group("extra-g");
        assert_eq!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy_other_group,
                &carol,
                &list_pods,
                Some(&cache),
                t0 + Duration::from_secs(1),
            )
            .unwrap_err()
            .code(),
            403
        );

        // 4. Inner cache hit: re-allow `impersonate-on`, keep `impersonate:user-info`
        // denied, hit a new target within 10s -> inner cache serves user check!
        authz.allow_on.store(true, Ordering::SeqCst);
        let before_user_calls = authz.user_calls.load(Ordering::SeqCst);
        let list_cms =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/configmaps");
        let out_inner = impersonate_constrained_with_cache_at(
            &authz,
            &proxy,
            &carol,
            &list_cms,
            Some(&cache),
            t0 + Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(out_inner.identity.username, "carol");
        assert_eq!(
            authz.user_calls.load(Ordering::SeqCst),
            before_user_calls,
            "inner cache must skip impersonate:user-info within 10s"
        );

        // 5. After 10s TTL expiry, cached decision expires and revocation takes effect.
        authz.allow_on.store(false, Ordering::SeqCst);
        assert_eq!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy,
                &carol,
                &list_pods,
                Some(&cache),
                t0 + IMPERSONATION_CACHE_TTL,
            )
            .unwrap_err()
            .code(),
            403
        );

        // 6. Malformed selector skips caching (`cache.go:198-206`).
        authz.allow_on.store(true, Ordering::SeqCst);
        authz.allow_user.store(true, Ordering::SeqCst);
        let bad_sel = request_target_from_http(
            rk_wire::Method::Get,
            "/api/v1/namespaces/cimp/pods?fieldSelector=not_a_selector",
        );
        let on_before = authz.on_calls.load(Ordering::SeqCst);
        assert!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy,
                &carol,
                &bad_sel,
                Some(&cache),
                t0 + Duration::from_secs(20),
            )
            .is_ok()
        );
        assert!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy,
                &carol,
                &bad_sel,
                Some(&cache),
                t0 + Duration::from_secs(21),
            )
            .is_ok()
        );
        assert_eq!(
            authz.on_calls.load(Ordering::SeqCst),
            on_before + 2,
            "malformed selector must never be cached"
        );

        // 7. Associated-node cross-node cache hit overrides returned node username.
        let mut agent_n1 = Identity::new("system:serviceaccount:kube-system:agent");
        agent_n1
            .extra
            .insert(rk_authn::EXTRA_NODE_NAME.into(), vec!["n1".into()]);
        let mut agent_n2 = Identity::new("system:serviceaccount:kube-system:agent");
        agent_n2
            .extra
            .insert(rk_authn::EXTRA_NODE_NAME.into(), vec!["n2".into()]);
        let req_n1 = ImpersonationRequest {
            user: "system:node:n1".into(),
            ..ImpersonationRequest::default()
        };
        let req_n2 = ImpersonationRequest {
            user: "system:node:n2".into(),
            ..ImpersonationRequest::default()
        };
        let t_node = t0 + Duration::from_secs(30);
        let o1 = impersonate_constrained_with_cache_at(
            &authz,
            &agent_n1,
            &req_n1,
            &list_pods,
            Some(&cache),
            t_node,
        )
        .unwrap();
        assert_eq!(o1.identity.username, "system:node:n1");
        assert_eq!(o1.constraint, CONSTRAINT_ASSOCIATED_NODE);
        let on_after_n1 = authz.on_calls.load(Ordering::SeqCst);
        let o2 = impersonate_constrained_with_cache_at(
            &authz,
            &agent_n2,
            &req_n2,
            &list_pods,
            Some(&cache),
            t_node + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(o2.identity.username, "system:node:n2");
        assert_eq!(
            authz.on_calls.load(Ordering::SeqCst),
            on_after_n1,
            "associated-node must hit outer cache across nodes for same SA"
        );

        // 8. Legacy mode NEVER caches decisions (`mode.go:340`).
        authz.allow_on.store(false, Ordering::SeqCst);
        authz.allow_user.store(false, Ordering::SeqCst);
        authz.allow_legacy.store(true, Ordering::SeqCst);
        let leg_before = authz.legacy_calls.load(Ordering::SeqCst);
        let t_leg = t0 + Duration::from_secs(50);
        assert_eq!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy,
                &carol,
                &list_pods,
                Some(&cache),
                t_leg,
            )
            .unwrap()
            .constraint,
            ""
        );
        assert_eq!(
            impersonate_constrained_with_cache_at(
                &authz,
                &proxy,
                &carol,
                &list_pods,
                Some(&cache),
                t_leg + Duration::from_secs(1),
            )
            .unwrap()
            .constraint,
            ""
        );
        assert_eq!(
            authz.legacy_calls.load(Ordering::SeqCst),
            leg_before + 2,
            "legacy mode must never cache decisions"
        );
    }

    /// P2-3: authorizer evaluation error with empty reason surfaces in the 403
    /// Status message (`mode.go:559-580`) without double-invoking the authorizer.
    #[test]
    fn p2_3_authorizer_eval_error_with_empty_reason_surfaces() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct EvalErrAuthz {
            reason: &'static str,
            error: &'static str,
            calls: AtomicUsize,
        }
        impl Authorizer for EvalErrAuthz {
            fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let res = self.explain_authz(attrs);
                Decision::Deny(format_authz_denial_reason(&res.reason, &res.error))
            }
            fn explain_authz(&self, _attrs: &AuthzAttributes<'_>) -> rk_authz::AuthorizerResult {
                rk_authz::AuthorizerResult {
                    decision: rk_authz::Decision::Deny,
                    reason: self.reason.to_owned(),
                    error: self.error.to_owned(),
                }
            }
        }
        let target = request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        let a_err_only = EvalErrAuthz {
            reason: "",
            error: "webhook timeout contacting authorizer",
            calls: AtomicUsize::new(0),
        };
        let err = impersonate_constrained(
            &a_err_only,
            &Identity::new("proxy"),
            &ImpersonationRequest {
                user: "carol".into(),
                ..ImpersonationRequest::default()
            },
            &target,
        )
        .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("webhook timeout contacting authorizer"),
            "{}",
            err.message()
        );
        let a_both = EvalErrAuthz {
            reason: "fallback denied",
            error: "webhook failed",
            calls: AtomicUsize::new(0),
        };
        let err2 = check(
            &a_both,
            &target.as_authz_attrs(&Identity::new("alice"), "list"),
        )
        .unwrap_err();
        assert_eq!(a_both.calls.load(Ordering::SeqCst), 1);
        assert!(
            err2.message().contains("webhook failed: fallback denied"),
            "{}",
            err2.message()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn r4_p0_verbs_dot_paths_extra_bytes_and_p1_4_headers() {
        // P0-1: non-resource keeps lowercased original method; unsupported resource method keeps "".
        let propfind_ver = request_target_from_http_method("PROPFIND", "/version");
        assert!(!propfind_ver.resource_request);
        assert_eq!(propfind_ver.verb, "propfind");
        assert_eq!(propfind_ver.path, "/version");

        let head_ver = request_target_from_http_method("HEAD", "/version");
        assert!(!head_ver.resource_request);
        assert_eq!(head_ver.verb, "head");

        let opt_pods = request_target_from_http_method("OPTIONS", "/api/v1/pods");
        assert!(opt_pods.resource_request);
        assert_eq!(opt_pods.verb, "");
        assert_eq!(opt_pods.resource, "pods");

        let propfind_pods = request_target_from_http_method("PROPFIND", "/api/v1/pods");
        assert!(propfind_pods.resource_request);
        assert_eq!(propfind_pods.verb, "");

        // Constrained impersonation reports exact upstream verb on OPTIONS & PROPFIND.
        let denied_opt = impersonate_constrained(
            &DenyAll,
            &Identity::new("proxy"),
            &ImpersonationRequest {
                user: "carol".into(),
                ..ImpersonationRequest::default()
            },
            &opt_pods,
        )
        .unwrap_err();
        assert_eq!(denied_opt.code(), 403);
        assert!(
            denied_opt
                .message()
                .contains("cannot impersonate-on:user-info: resource \"pods\""),
            "expected empty resource verb in constrained denial: {}",
            denied_opt.message()
        );
        let denied_pf = impersonate_constrained(
            &DenyAll,
            &Identity::new("proxy"),
            &ImpersonationRequest {
                user: "carol".into(),
                ..ImpersonationRequest::default()
            },
            &propfind_ver,
        )
        .unwrap_err();
        assert!(
            denied_pf
                .message()
                .contains("cannot impersonate-on:user-info:propfind path \"/version\""),
            "expected propfind verb in constrained denial: {}",
            denied_pf.message()
        );

        // P0-2: dot names and dot namespaces stay resource requests (never fall back to non-resource).
        let dot_name =
            request_target_from_http_method("GET", "/api/v1/namespaces/default/configmaps/%2e%2e");
        assert!(dot_name.resource_request);
        assert_eq!(dot_name.verb, "get");
        assert_eq!(dot_name.namespace, "default");
        assert_eq!(dot_name.resource, "configmaps");
        assert_eq!(dot_name.name, "..");
        assert_eq!(dot_name.path, "/api/v1/namespaces/default/configmaps/..");

        let dot_name_watch = request_target_from_http_method(
            "GET",
            "/api/v1/namespaces/default/configmaps/%2e%2e?watch=true",
        );
        assert!(dot_name_watch.resource_request);
        assert_eq!(dot_name_watch.verb, "get");
        assert_eq!(dot_name_watch.name, "..");

        let dot_ns =
            request_target_from_http_method("GET", "/api/v1/namespaces/%2e%2e/configmaps/c");
        assert!(dot_ns.resource_request);
        assert_eq!(dot_ns.verb, "get");
        assert_eq!(dot_ns.namespace, "..");
        assert_eq!(dot_ns.resource, "configmaps");
        assert_eq!(dot_ns.name, "c");

        // P0-3: non-UTF-8 percent escape in Impersonate-Extra-* key preserves raw bytes
        // without U+FFFD collision before authorization.
        let mut h_ff = http::HeaderMap::new();
        h_ff.insert("impersonate-user", http::HeaderValue::from_static("bob"));
        h_ff.insert(
            "impersonate-extra-foo%ff",
            http::HeaderValue::from_static("bar"),
        );
        let imp_ff = ImpersonationRequest::from_http_headers(&h_ff).unwrap();
        assert!(imp_ff.extra.is_empty());
        assert_eq!(
            imp_ff.non_utf8_extra.get(b"foo\xff".as_slice()),
            Some(&vec!["bar".to_owned()])
        );

        let mut h_fe = http::HeaderMap::new();
        h_fe.insert("impersonate-user", http::HeaderValue::from_static("bob"));
        h_fe.insert(
            "impersonate-extra-foo%fe",
            http::HeaderValue::from_static("bar"),
        );
        let imp_fe = ImpersonationRequest::from_http_headers(&h_fe).unwrap();
        assert_ne!(imp_ff.non_utf8_extra, imp_fe.non_utf8_extra);

        // Granting `userextras/foo\u{FFFD}` must DENY `foo%ff` and ALLOW `foo%ef%bf%bd`.
        let utf8_fffd_only = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate"
                && ((a.resource == "users" && a.name == "bob")
                    || (a.resource == "userextras" && a.subresource == "foo\u{FFFD}"))
            {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let ver_target = request_target_from_http_method("GET", "/version");
        let e = impersonate_constrained(
            &utf8_fffd_only,
            &Identity::new("alice"),
            &imp_ff,
            &ver_target,
        )
        .unwrap_err();
        assert_eq!(
            e.code(),
            403,
            "foo%ff must not match U+FFFD grant: {}",
            e.message()
        );

        let mut h_utf8_fffd = http::HeaderMap::new();
        h_utf8_fffd.insert("impersonate-user", http::HeaderValue::from_static("bob"));
        h_utf8_fffd.insert(
            "impersonate-extra-foo%ef%bf%bd",
            http::HeaderValue::from_static("bar"),
        );
        let imp_utf8_fffd = ImpersonationRequest::from_http_headers(&h_utf8_fffd).unwrap();
        assert!(
            impersonate_constrained(
                &utf8_fffd_only,
                &Identity::new("alice"),
                &imp_utf8_fffd,
                &ver_target
            )
            .is_ok()
        );
        // AlwaysAllow (wildcard) allows legacy `foo%ff`.
        let ok =
            impersonate_constrained(&AlwaysAllow, &Identity::new("admin"), &imp_ff, &ver_target)
                .unwrap();
        assert_eq!(ok.constraint, "");

        // P1-4 remainder: ignored later Impersonate-User / Impersonate-Uid values are not
        // validated (no 400 from non-UTF-8 second value), and `add_header` keeps an empty first user.
        let mut h_dup = http::HeaderMap::new();
        h_dup.append("impersonate-user", http::HeaderValue::from_static("alice"));
        h_dup.append(
            "impersonate-user",
            http::HeaderValue::from_bytes(b"\xffbad").unwrap(),
        );
        h_dup.append("impersonate-uid", http::HeaderValue::from_static("uid-1"));
        h_dup.append(
            "impersonate-uid",
            http::HeaderValue::from_bytes(b"\xfebad").unwrap(),
        );
        let imp_dup = ImpersonationRequest::from_http_headers(&h_dup).unwrap();
        assert_eq!(imp_dup.user, "alice");
        assert_eq!(imp_dup.uid.as_deref(), Some("uid-1"));

        let mut inc = ImpersonationRequest::default();
        assert!(inc.add_header("impersonate-user", "").unwrap());
        assert!(inc.add_header("impersonate-user", "alice").unwrap());
        assert_eq!(
            inc.user, "",
            "empty first Impersonate-User must not be overwritten"
        );
    }

    #[test]
    fn credentials_debug_redacts_authorization_header() {
        let tok = "Bearer eyJhbGciOiJFUzI1NiJ9.super-secret-payload.sig";
        let creds = Credentials {
            client_cert_chain: &[],
            authorization: Some(tok),
            x509_cache: None,
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("super-secret-payload"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
    }
}
