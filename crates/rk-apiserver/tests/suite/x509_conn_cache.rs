//! Per-connection X.509 authentication memo through [`ChainAuthenticator`]
//! ([`ConnPeer`] / [`Credentials::x509_cache`]): one chain verification per
//! connection, identities byte-identical to a fresh verification, CA reload
//! invalidation, failures and bearer tokens never memoized, and the
//! x509-first / bearer-fallback precedence unchanged.

use std::sync::Arc;

use rk_apiserver::auth::{BoundFuture, BoundObjectSource};
use rk_apiserver::{
    ApiError, Authenticator as _, BoundObjects, ChainAuthenticator, ConnPeer, Credentials,
};
use rk_authn::{
    AuthenticatorChain, BootstrapToken, BootstrapTokenAuthenticator, CaBootstrapConfig, CaBundle,
    ClusterCa, KubernetesClaims, LeafCertSpec, SignedCertificate, SystemClock, X509Authenticator,
};
use rk_client_api::Identity;
use rk_dst::block_on;

/// Bootstrap tokens never name bound objects; any lookup is a test bug.
struct NoLookups;

impl BoundObjectSource for NoLookups {
    fn prefetch<'a>(&'a self, _c: &'a KubernetesClaims) -> BoundFuture<'a> {
        Box::pin(async { Ok(BoundObjects::default()) })
    }
}

const TOKEN: &str = "abcdef.0123456789abcdef";

struct Fixture {
    ca: ClusterCa,
    x509: Arc<X509Authenticator>,
    authn: ChainAuthenticator,
}

fn fixture() -> Fixture {
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let x509 = Arc::new(X509Authenticator::new(
        CaBundle::from_single_der(ca.cert_der()).unwrap(),
    ));
    let bootstrap = Arc::new(BootstrapTokenAuthenticator::new(vec![
        BootstrapToken::parse(TOKEN).unwrap(),
    ]));
    let chain = AuthenticatorChain::new()
        .with_x509(Arc::clone(&x509))
        .with_bootstrap(bootstrap);
    let authn = ChainAuthenticator::new(chain, Arc::new(NoLookups));
    Fixture { ca, x509, authn }
}

fn leaf(ca: &ClusterCa, cn: &str) -> SignedCertificate {
    ca.sign_leaf(
        &LeafCertSpec::client(cn, vec!["devs".to_owned()]),
        &SystemClock,
    )
    .unwrap()
}

fn auth(
    a: &ChainAuthenticator,
    peer: Option<&ConnPeer>,
    chain: &[&[u8]],
    bearer: Option<&str>,
) -> Result<Identity, ApiError> {
    block_on(a.authenticate(&Credentials {
        client_cert_chain: chain,
        authorization: bearer,
        x509_cache: peer.map(ConnPeer::x509_cache),
    }))
}

/// (a) + (d): N requests on one connection verify once and return exactly
/// the identity of an un-memoized verification (incl. the server-stamped
/// client-cert extras and `X509SHA256=` credential id); a second
/// connection verifies on its own.
#[test]
fn chain_authenticator_verifies_x509_once_per_connection() {
    let f = fixture();
    let alice = leaf(&f.ca, "alice");
    let chain: [&[u8]; 1] = [&alice.cert_der];
    let fresh = auth(&f.authn, None, &chain, None).unwrap();
    assert_eq!(fresh.username, "alice");
    for key in [
        rk_authn::EXTRA_CLIENT_CERT_SHA256,
        rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256,
        rk_authn::EXTRA_CREDENTIAL_ID,
    ] {
        assert!(fresh.extra.contains_key(key), "{key}: {fresh:?}");
    }

    let conn = ConnPeer::new(vec![alice.cert_der.clone()]);
    for _ in 0..4 {
        assert_eq!(auth(&f.authn, Some(&conn), &chain, None).unwrap(), fresh);
    }
    assert_eq!(conn.x509_cache().full_verifications(), 1);

    let conn2 = ConnPeer::new(vec![alice.cert_der.clone()]);
    assert_eq!(auth(&f.authn, Some(&conn2), &chain, None).unwrap(), fresh);
    assert_eq!(conn2.x509_cache().full_verifications(), 1);
    assert_eq!(conn.x509_cache().full_verifications(), 1);

    // An extraneous bearer header never displaces a memoized certificate.
    let bearer = format!("Bearer {TOKEN}");
    assert_eq!(
        auth(&f.authn, Some(&conn), &chain, Some(&bearer)).unwrap(),
        fresh
    );
    assert_eq!(conn.x509_cache().full_verifications(), 1);
}

/// (c): `reload_ca_bundle` dropping the issuing CA invalidates a warm memo:
/// the next request fails (401) or, with a bearer token, falls through to
/// the token path; it is never served the stale x509 identity.
#[test]
fn ca_reload_invalidates_warm_connection_memo() {
    let f = fixture();
    let alice = leaf(&f.ca, "alice");
    let chain: [&[u8]; 1] = [&alice.cert_der];
    let conn = ConnPeer::new(vec![alice.cert_der.clone()]);
    assert_eq!(
        auth(&f.authn, Some(&conn), &chain, None).unwrap().username,
        "alice"
    );
    assert!(conn.x509_cache().is_warm());

    let other = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    f.x509
        .reload_ca_bundle(CaBundle::from_single_der(other.cert_der()).unwrap());
    let e = auth(&f.authn, Some(&conn), &chain, None).unwrap_err();
    assert_eq!(e.code(), 401);
    assert!(!conn.x509_cache().is_warm());

    let bearer = format!("Bearer {TOKEN}");
    let id = auth(&f.authn, Some(&conn), &chain, Some(&bearer)).unwrap();
    assert_eq!(id.username, "system:bootstrap:abcdef");
    assert!(
        !id.extra.contains_key(rk_authn::EXTRA_CLIENT_CERT_SHA256),
        "{id:?}"
    );
}

/// (e) + (f): bearer identities are never memoized, and a certificate that
/// fails x509 is re-verified (and fails) on every request while a valid
/// bearer token authenticates each one through the token path.
#[test]
fn bearer_path_unchanged_and_failed_certs_never_memoized() {
    let f = fixture();
    let bearer = format!("Bearer {TOKEN}");

    let no_cert = ConnPeer::new(Vec::new());
    for _ in 0..3 {
        let id = auth(&f.authn, Some(&no_cert), &[], Some(&bearer)).unwrap();
        assert_eq!(id.username, "system:bootstrap:abcdef");
    }
    assert_eq!(no_cert.x509_cache().full_verifications(), 0);
    assert!(!no_cert.x509_cache().is_warm());
    assert_eq!(
        auth(
            &f.authn,
            Some(&no_cert),
            &[],
            Some("Bearer zzzzzz.0123456789abcdef")
        )
        .unwrap_err()
        .code(),
        401
    );

    let rogue = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let mallory = leaf(&rogue, "mallory");
    let chain: [&[u8]; 1] = [&mallory.cert_der];
    let conn = ConnPeer::new(vec![mallory.cert_der.clone()]);
    let uncached = auth(&f.authn, None, &chain, Some(&bearer)).unwrap();
    for n in 1..4 {
        let id = auth(&f.authn, Some(&conn), &chain, Some(&bearer)).unwrap();
        assert_eq!(id, uncached);
        assert_eq!(id.username, "system:bootstrap:abcdef");
        // Every request re-verifies (this loop also sends a cert-only one).
        assert_eq!(conn.x509_cache().full_verifications(), 2 * n - 1);
        assert!(!conn.x509_cache().is_warm());
        assert_eq!(
            auth(&f.authn, Some(&conn), &chain, None)
                .unwrap_err()
                .code(),
            401
        );
    }
}

/// RC7-13 (F-254): with concurrent requests on ONE connection (HTTP/2
/// streams), every request is counted exactly once and as what it was:
/// `rustkube_x509_conn_cache_misses_total` grows by exactly the chain
/// verifications the connection ran and the hits by the rest, although
/// another stream's verification moves the connection-wide count while
/// this stream is served from the memo. Two streams presenting different
/// valid chains keep replacing each other's memo, so each one's
/// verifications run while the other is being served hits.
#[test]
fn concurrent_streams_count_x509_memo_hits_and_misses_exactly() {
    let f = Arc::new(fixture());
    let (alice, bob) = (leaf(&f.ca, "alice"), leaf(&f.ca, "bob"));
    let conn = Arc::new(ConnPeer::new(vec![alice.cert_der.clone()]));
    let m = rk_metrics::global().rustkube();
    let (hits0, misses0) = (m.x509_conn_cache_hits.get(), m.x509_conn_cache_misses.get());

    const VERIFICATIONS: u64 = 400;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let streams: Vec<_> = [alice.cert_der, bob.cert_der]
        .into_iter()
        .map(|der| {
            let (f, conn, stop) = (Arc::clone(&f), Arc::clone(&conn), Arc::clone(&stop));
            std::thread::spawn(move || {
                let chain: [&[u8]; 1] = [&der];
                let mut calls = 0_u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    auth(&f.authn, Some(&conn), &chain, None).expect("valid chain");
                    calls += 1;
                }
                calls
            })
        })
        .collect();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while conn.x509_cache().full_verifications() < VERIFICATIONS
        && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let calls: u64 = streams.into_iter().map(|t| t.join().unwrap()).sum();
    let verified = conn.x509_cache().full_verifications();
    let (hits, misses) = (
        m.x509_conn_cache_hits.get() - hits0,
        m.x509_conn_cache_misses.get() - misses0,
    );
    assert!(
        verified >= 2 && hits > 0,
        "precondition: both streams verified and were served from the memo \
         (verified {verified}, hits {hits}, calls {calls})"
    );
    assert_eq!(hits + misses, calls, "every request counted exactly once");
    assert_eq!(
        misses, verified,
        "misses must be exactly the chain verifications run (hits misread as \
         misses under concurrency): hits {hits}, calls {calls}"
    );
}
