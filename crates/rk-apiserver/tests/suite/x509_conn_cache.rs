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
