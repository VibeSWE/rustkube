//! Consolidated integration, security-invariant, and property-test suite for `rk-authn`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use proptest::prelude::*;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use rk_api_authentication::{
    BoundObjectReference, TokenRequest, TokenRequestSpec, TokenReview, TokenReviewSpec,
};
use rk_authn::{
    AdminKubeconfig, AdminKubeconfigOptions, AllowAllBoundObjects, AuthError, AuthErrorKind,
    AuthMethod, AuthRequest, AuthenticatorChain, BearerStep, BootstrapToken,
    BootstrapTokenAuthenticator, BoundObjectKind, BoundObjectRecord, CaBootstrapConfig, CaBundle,
    ClusterCa, DEFAULT_ADMIN_CN, DEFAULT_DELETION_GRACE_PERIOD_SECS, DEFAULT_TOKEN_EXPIRATION_SECS,
    EXTRA_BOOTSTRAP_NODE_NAME, EXTRA_CREDENTIAL_ID, EXTRA_NODE_NAME, EXTRA_NODE_UID,
    EXTRA_POD_NAME, EXTRA_POD_UID, FixedClock, GROUP_SYSTEM_BOOTSTRAPPERS,
    InMemoryBoundObjectStore, IssueTokenParams, JwksDocument, LeafCertSpec, LeafKeyUsage,
    MAX_TOKEN_EXPIRATION_SECS, MIN_TOKEN_EXPIRATION_SECS, NodeRef, OIDC_DISCOVERY_PATH,
    OIDC_JWKS_PATH, ObjectRef, OidcDiscoveryDocument, ServiceAccountTokenAuthenticator, SigningKey,
    SigningKeyRing, VerificationKey, X509Authenticator, decode_pem_all, key_id_from_spki_der,
    parse_bearer_header, parse_certificate,
};
use rk_client_api::{
    GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_SERVICE_ACCOUNTS, Identity,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

const BASE_TIME: i64 = 1_750_000_000; // 2025-06-15T17:46:40Z
const ISSUER: &str = "https://kubernetes.default.svc.cluster.local";

// ============================================================================
// 1. Local CA Bootstrap, Server/Client Signing, File Permissions, & X.509 Auth
// ============================================================================

#[test]
fn ca_bootstrap_and_server_client_signing() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA bootstrap");

    // Verify CA cert properties via DER parser.
    let parsed_ca = parse_certificate(ca.cert_der()).expect("parse CA cert");
    assert!(parsed_ca.is_ca());
    assert!(parsed_ca.has_key_cert_sign());
    assert_eq!(parsed_ca.subject_cn.as_deref(), Some("rustkube-ca"));
    assert_eq!(parsed_ca.subject_orgs, vec!["rustkube"]);
    assert!(parsed_ca.subject_key_id.is_some());

    // Debug output must redact private keys.
    let ca_dbg = format!("{ca:?}");
    assert!(ca_dbg.contains("[REDACTED]"));
    assert!(!ca_dbg.contains("BEGIN PRIVATE KEY"));

    // Sign a server certificate with DNS + IPv4 + IPv6 SANs and verify via rustls-webpki.
    let server_spec = LeafCertSpec::server(
        "rustkube-apiserver",
        vec!["kubernetes.default.svc".to_owned(), "localhost".to_owned()],
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
    );
    let server_cert = ca
        .sign_leaf(&server_spec, &clock)
        .expect("sign server cert");
    let parsed_srv = parse_certificate(&server_cert.cert_der).expect("parse server cert");
    assert!(!parsed_srv.is_ca());
    assert!(parsed_srv.has_server_auth_eku());
    assert!(!parsed_srv.has_client_auth_eku());
    assert_eq!(parsed_srv.dns_names.len(), 2);
    assert_eq!(parsed_srv.ip_addresses.len(), 3);

    let ca_der = CertificateDer::from(ca.cert_der());
    let anchor = anchor_from_trusted_cert(&ca_der).expect("trust anchor");
    let srv_der = CertificateDer::from(server_cert.cert_der.as_slice());
    let ee = EndEntityCert::try_from(&srv_der).expect("end entity");
    let now_time = UnixTime::since_unix_epoch(Duration::from_secs(BASE_TIME as u64));
    ee.verify_for_usage(
        rk_authn::x509::SUPPORTED_X509_ALGS,
        &[anchor],
        &[],
        now_time,
        KeyUsage::server_auth(),
        None,
        None,
    )
    .expect("server cert verifies against CA");
    let dns = ServerName::try_from("kubernetes.default.svc").expect("server name");
    ee.verify_is_valid_for_subject_name(&dns)
        .expect("DNS SAN matches");
    let ip = ServerName::from(IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)));
    ee.verify_is_valid_for_subject_name(&ip)
        .expect("IP SAN matches");
}

#[test]
fn ca_load_or_bootstrap_persists_0600_and_reloads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::new(BASE_TIME);

    let ca1 = ClusterCa::load_or_bootstrap(dir.path(), &CaBootstrapConfig::default(), &clock)
        .expect("initial bootstrap");
    let ca2 = ClusterCa::load_or_bootstrap(dir.path(), &CaBootstrapConfig::default(), &clock)
        .expect("reload existing CA");
    assert_eq!(ca1.cert_der(), ca2.cert_der());
    assert_eq!(ca1.key_pkcs8_der(), ca2.key_pkcs8_der());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key_mode = std::fs::metadata(dir.path().join("ca.key"))
            .expect("ca.key stat")
            .permissions()
            .mode()
            & 0o777;
        let cert_mode = std::fs::metadata(dir.path().join("ca.crt"))
            .expect("ca.crt stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600, "ca.key must be 0o600");
        assert_eq!(cert_mode, 0o644, "ca.crt must be 0o644");
    }

    // Partial state (only ca.crt without ca.key) must fail closed.
    std::fs::remove_file(dir.path().join("ca.key")).expect("rm ca.key");
    let err = ClusterCa::load_or_bootstrap(dir.path(), &CaBootstrapConfig::default(), &clock)
        .expect_err("partial PKI must fail closed");
    assert_eq!(err.kind(), AuthErrorKind::Io);
}

#[test]
fn x509_client_cert_auth_and_rejections() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA");
    let other_ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("other CA");

    let bundle = CaBundle::from_single_der(ca.cert_der()).expect("CA bundle");
    let authn = X509Authenticator::new(bundle);

    // 1. Valid client cert with multiple organizations.
    let client_spec =
        LeafCertSpec::client("alice", vec!["dev-team".to_owned(), "ops-team".to_owned()])
            .with_validity_secs(3600)
            .with_not_before_skew_secs(0);
    let client = ca.sign_leaf(&client_spec, &clock).expect("sign client");

    let ident = authn
        .authenticate_der(&client.cert_der, &[], &clock)
        .expect("valid client cert");
    assert_eq!(ident.username, "alice");
    assert_eq!(
        ident.groups,
        vec![
            "dev-team".to_owned(),
            "ops-team".to_owned(),
            GROUP_SYSTEM_AUTHENTICATED.to_owned()
        ]
    );

    // PEM chain authentication round-trip.
    let ident_pem = authn
        .authenticate_pem_chain(&client.cert_pem, &clock)
        .expect("valid client PEM");
    assert_eq!(ident_pem, ident);

    // 2. Expired certificate rejected.
    let future_clock = FixedClock::new(BASE_TIME + 3601);
    let err = authn
        .authenticate_der(&client.cert_der, &[], &future_clock)
        .expect_err("expired cert must fail");
    assert_eq!(err.kind(), AuthErrorKind::ExpiredToken);
    assert_eq!(err.http_status(), 401);

    // 3. Not-yet-valid certificate rejected.
    let past_clock = FixedClock::new(BASE_TIME - 10);
    let err = authn
        .authenticate_der(&client.cert_der, &[], &past_clock)
        .expect_err("not-yet-valid cert must fail");
    assert_eq!(err.kind(), AuthErrorKind::NotYetValid);
    assert_eq!(err.http_status(), 401);

    // 4. Wrong CA rejected.
    let foreign_client = other_ca
        .sign_leaf(&client_spec, &clock)
        .expect("sign foreign client");
    let err = authn
        .authenticate_der(&foreign_client.cert_der, &[], &clock)
        .expect_err("wrong CA must fail");
    assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate);

    // 5. Server-only cert (missing clientAuth EKU) rejected.
    let server_only = ca
        .sign_leaf(
            &LeafCertSpec::server("srv", vec!["localhost".to_owned()], Vec::new()),
            &clock,
        )
        .expect("sign server-only");
    let err = authn
        .authenticate_der(&server_only.cert_der, &[], &clock)
        .expect_err("serverAuth-only cert must be rejected");
    assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate);

    // 6. CA cert itself presented as client cert rejected.
    let err = authn
        .authenticate_der(ca.cert_der(), &[], &clock)
        .expect_err("CA cert cannot authenticate as client");
    assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate);

    // 7. Non-CA leaf cert cannot be loaded into CaBundle.
    let err = CaBundle::from_single_der(&client.cert_der)
        .expect_err("non-CA leaf must be rejected as trust anchor");
    assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate);

    // 8. Hot-reload CA bundle rotation (CA1 -> CA1+CA2 -> CA2).
    let dual_bundle =
        CaBundle::from_der_certs(&[ca.cert_der(), other_ca.cert_der()]).expect("dual CA bundle");
    authn.reload_ca_bundle(dual_bundle);
    assert_eq!(authn.current_bundle().len(), 2);
    authn
        .authenticate_der(&client.cert_der, &[], &clock)
        .expect("CA1 still valid during rotation");
    authn
        .authenticate_der(&foreign_client.cert_der, &[], &clock)
        .expect("CA2 now valid during rotation");

    let ca2_only = CaBundle::from_single_der(other_ca.cert_der()).expect("CA2 bundle");
    authn.reload_ca_bundle(ca2_only);
    assert!(
        authn
            .authenticate_der(&client.cert_der, &[], &clock)
            .is_err(),
        "CA1 retired after rotation"
    );
    authn
        .authenticate_der(&foreign_client.cert_der, &[], &clock)
        .expect("CA2 remains valid");
}

// ============================================================================
// 2. Admin Kubeconfig Generation, Parsing, Verification, & 0o600 Persistence
// ============================================================================

#[test]
fn admin_kubeconfig_roundtrip_and_verification() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA");

    let kc = AdminKubeconfig::generate(&ca, "https://127.0.0.1:6443", &clock)
        .expect("generate admin kubeconfig");
    let yaml = kc.to_yaml().expect("render YAML");
    assert!(yaml.contains("apiVersion: v1"));
    assert!(yaml.contains("kind: Config"));
    assert!(yaml.contains("server: \"https://127.0.0.1:6443\""));
    assert!(yaml.contains("certificate-authority-data:"));
    assert!(yaml.contains("client-certificate-data:"));
    assert!(yaml.contains("client-key-data:"));

    // Write atomically with 0o600 permissions.
    let dir = tempfile::tempdir().expect("tempdir");
    let kc_path = dir.path().join("admin.kubeconfig");
    kc.write_atomic(&kc_path).expect("write admin kubeconfig");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kc_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "kubeconfig must be 0o600");
    }

    // Parse back and verify identity (`rustkube-admin`, `system:masters`).
    let loaded_yaml = std::fs::read_to_string(&kc_path).expect("read kubeconfig");
    let parsed = AdminKubeconfig::parse_yaml(&loaded_yaml).expect("parse kubeconfig YAML");
    let ident = parsed.verify(&clock).expect("verify admin kubeconfig");
    assert_eq!(ident.username, DEFAULT_ADMIN_CN);
    assert!(ident.in_group(GROUP_SYSTEM_MASTERS));
    assert!(ident.in_group(GROUP_SYSTEM_AUTHENTICATED));

    // Mismatched client key must fail verification.
    let other_cert = ca
        .sign_leaf(
            &LeafCertSpec::client("someone-else", vec!["devs".to_owned()])
                .with_usages(LeafKeyUsage::ClientAuth),
            &clock,
        )
        .expect("other cert");
    let mut bad_kc = parsed;
    bad_kc.client_key_pem = other_cert.key_pem;
    let err = bad_kc
        .verify(&clock)
        .expect_err("mismatched private key must fail");
    assert_eq!(err.kind(), AuthErrorKind::InvalidKubeconfig);

    // Non-HTTPS or injection URLs must fail.
    assert!(AdminKubeconfig::generate(&ca, "http://127.0.0.1:6443", &clock).is_err());
    assert!(AdminKubeconfig::generate(&ca, "https://127.0.0.1:6443\nevil: true", &clock).is_err());
}

// ============================================================================
// 3. Bound ServiceAccount JWTs, Key Rotation, & Security Rejections
// ============================================================================

#[test]
fn bound_sa_jwt_roundtrip_rotation_and_revocation() {
    let clock = FixedClock::new(BASE_TIME);
    let key1 = SigningKey::generate().expect("key1");
    let kid1 = key1.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(key1));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, Arc::clone(&ring))
        .expect("SA authn")
        .with_clock_skew_secs(0);

    let store = InMemoryBoundObjectStore::new();
    store.insert(
        BoundObjectKind::ServiceAccount,
        "prod",
        "api-sa",
        "sa-uid-1",
    );
    store.insert_pod("prod", "api-pod-0", "pod-uid-1", "api-sa", None);
    store.insert(BoundObjectKind::Secret, "prod", "api-sec", "sec-uid-1");
    store.insert(BoundObjectKind::Node, "", "node-1", "node-uid-1");

    let params = IssueTokenParams::new("prod", "api-sa", "sa-uid-1")
        .with_audiences(vec![ISSUER.to_owned(), "vault".to_owned()])
        .with_expiration_seconds(3600)
        .with_pod(ObjectRef::new("api-pod-0", "pod-uid-1"))
        .with_node(ObjectRef::new("node-1", "node-uid-1"));

    let issued1 = authn.issue_token(&params, &clock).expect("issue token 1");
    assert_eq!(issued1.kid, kid1);

    let verified = authn
        .verify_token(&issued1.token, &["vault"], &store, &clock)
        .expect("verify token 1");
    assert_eq!(
        verified.identity.username,
        "system:serviceaccount:prod:api-sa"
    );
    assert_eq!(verified.identity.uid, "sa-uid-1");
    assert_eq!(
        verified.identity.groups,
        vec![
            GROUP_SYSTEM_SERVICE_ACCOUNTS.to_owned(),
            "system:serviceaccounts:prod".to_owned(),
            GROUP_SYSTEM_AUTHENTICATED.to_owned(),
        ]
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_POD_NAME),
        Some(&vec!["api-pod-0".to_owned()])
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_POD_UID),
        Some(&vec!["pod-uid-1".to_owned()])
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_NODE_NAME),
        Some(&vec!["node-1".to_owned()])
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_NODE_UID),
        Some(&vec!["node-uid-1".to_owned()])
    );
    assert!(
        verified
            .identity
            .extra
            .get(EXTRA_CREDENTIAL_ID)
            .and_then(|v| v.first())
            .is_some_and(|s| s.starts_with("JTI="))
    );
    assert_eq!(verified.matched_audiences, vec!["vault".to_owned()]);

    // Rotate signing key to key2: both token1 (kid1) and token2 (kid2) validate.
    let key2 = SigningKey::generate().expect("key2");
    let kid2 = key2.kid().to_owned();
    assert_ne!(kid1, kid2);
    ring.rotate_signing_key(key2).expect("rotate key2");
    assert_eq!(ring.active_kid(), kid2);

    let issued2 = authn.issue_token(&params, &clock).expect("issue token 2");
    assert_eq!(issued2.kid, kid2);
    authn
        .verify_token(&issued1.token, &[], &store, &clock)
        .expect("token 1 still valid after rotation");
    authn
        .verify_token(&issued2.token, &[], &store, &clock)
        .expect("token 2 valid");

    // Retiring active key must be rejected.
    assert!(ring.retire_verification_key(&kid2).is_err());

    // Retire old key1: token1 immediately fails with UnknownKeyId, token2 still works.
    assert!(ring.retire_verification_key(&kid1).expect("retire kid1"));
    let err = authn
        .verify_token(&issued1.token, &[], &store, &clock)
        .expect_err("retired kid1 must fail");
    assert_eq!(err.kind(), AuthErrorKind::UnknownKeyId);
    authn
        .verify_token(&issued2.token, &[], &store, &clock)
        .expect("token 2 still valid after retiring kid1");

    // Instant revocation when bound Pod is deleted.
    store.remove(BoundObjectKind::Pod, "prod", "api-pod-0", "pod-uid-1");
    let err = authn
        .verify_token(&issued2.token, &[], &store, &clock)
        .expect_err("deleted bound pod must immediately revoke token");
    assert_eq!(err.kind(), AuthErrorKind::RevokedBoundObject);
    assert_eq!(err.http_status(), 401);

    // Restore pod, delete ServiceAccount -> also instantly revoked.
    store.insert_pod("prod", "api-pod-0", "pod-uid-1", "api-sa", None);
    store.remove(
        BoundObjectKind::ServiceAccount,
        "prod",
        "api-sa",
        "sa-uid-1",
    );
    let err = authn
        .verify_token(&issued2.token, &[], &store, &clock)
        .expect_err("deleted SA must immediately revoke token");
    assert_eq!(err.kind(), AuthErrorKind::RevokedBoundObject);
}

#[test]
fn jwt_security_rejections() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("key");
    let kid = key.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(key));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let params = IssueTokenParams::new("default", "worker", "uid-w1").with_expiration_seconds(600);
    let issued = authn.issue_token(&params, &clock).expect("issue");
    let parts: Vec<&str> = issued.token.split('.').collect();
    assert_eq!(parts.len(), 3);

    // 1. `alg: none` attack rejected.
    let alg_none_hdr = B64URL.encode(format!(r#"{{"alg":"none","kid":"{kid}","typ":"JWT"}}"#));
    let alg_none_tok = format!("{alg_none_hdr}.{}.{}", parts[1], parts[2]);
    let err = authn
        .verify_token(&alg_none_tok, &[], &AllowAllBoundObjects, &clock)
        .expect_err("alg:none must be rejected");
    assert_eq!(err.kind(), AuthErrorKind::InvalidAlgorithm);

    // 2. Algorithm confusion (`alg: HS256`) rejected.
    let hs256_hdr = B64URL.encode(format!(r#"{{"alg":"HS256","kid":"{kid}","typ":"JWT"}}"#));
    let hs256_tok = format!("{hs256_hdr}.{}.{}", parts[1], parts[2]);
    let err = authn
        .verify_token(&hs256_tok, &[], &AllowAllBoundObjects, &clock)
        .expect_err("HS256 must be rejected");
    assert_eq!(err.kind(), AuthErrorKind::InvalidAlgorithm);

    // 3. Tampered payload with valid header & original signature rejected.
    let mut tampered_claims = issued.claims.clone();
    tampered_claims.sub = "system:serviceaccount:kube-system:admin".to_owned();
    let tampered_payload = B64URL.encode(serde_json::to_vec(&tampered_claims).expect("json"));
    let tampered_tok = format!("{}.{tampered_payload}.{}", parts[0], parts[2]);
    let err = authn
        .verify_token(&tampered_tok, &[], &AllowAllBoundObjects, &clock)
        .expect_err("tampered payload must fail signature check");
    assert_eq!(err.kind(), AuthErrorKind::InvalidToken);

    // 4. Expired (`now == exp` and `now > exp`) rejected.
    let at_exp = FixedClock::new(BASE_TIME + 600);
    let err = authn
        .verify_token(&issued.token, &[], &AllowAllBoundObjects, &at_exp)
        .expect_err("now == exp must be expired");
    assert_eq!(err.kind(), AuthErrorKind::ExpiredToken);

    // 5. Future `nbf` (`now < nbf`) rejected; accepted if clock skew covers delta.
    let before_nbf = FixedClock::new(BASE_TIME - 5);
    let err = authn
        .verify_token(&issued.token, &[], &AllowAllBoundObjects, &before_nbf)
        .expect_err("now < nbf must be rejected");
    assert_eq!(err.kind(), AuthErrorKind::NotYetValid);

    let skewed = ServiceAccountTokenAuthenticator::new(ISSUER, Arc::clone(authn.key_ring()))
        .expect("skewed")
        .with_clock_skew_secs(10);
    skewed
        .verify_token(&issued.token, &[], &AllowAllBoundObjects, &before_nbf)
        .expect("within clock skew should pass");

    // 6. Wrong audience rejected.
    let err = authn
        .verify_token(
            &issued.token,
            &["other-audience"],
            &AllowAllBoundObjects,
            &clock,
        )
        .expect_err("wrong audience must fail");
    assert_eq!(err.kind(), AuthErrorKind::InvalidAudience);
}

// ============================================================================
// 4. TokenRequest, TokenReview, OIDC Discovery, & JWKS
// ============================================================================

#[test]
fn token_request_and_token_review_roundtrip() {
    let clock = FixedClock::new(BASE_TIME);
    let key1 = SigningKey::generate().expect("k1");
    let ring = Arc::new(SigningKeyRing::new(key1));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let store = InMemoryBoundObjectStore::new();
    store.insert(
        BoundObjectKind::ServiceAccount,
        "apps",
        "web-sa",
        "sa-uid-42",
    );
    store.insert_pod("apps", "web-1", "pod-uid-99", "web-sa", None);

    let req = TokenRequest {
        spec: TokenRequestSpec {
            audiences: Some(vec!["https://api.example".to_owned()]),
            expiration_seconds: None,
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "web-1".to_owned(),
                uid: "pod-uid-99".to_owned(),
            })),
            attestations: None,
        },
        ..TokenRequest::default()
    };

    let resp = authn
        .handle_token_request(&req, "apps", "web-sa", &store, &clock)
        .expect("handle TokenRequest");
    assert_eq!(resp.metadata.name, "web-sa");
    assert_eq!(resp.metadata.namespace, "apps");
    assert_eq!(resp.metadata.uid, "sa-uid-42");
    assert_eq!(
        resp.spec.expiration_seconds,
        Some(DEFAULT_TOKEN_EXPIRATION_SECS)
    );
    assert!(!resp.status.token.is_empty());
    assert_eq!(
        resp.status.expiration_timestamp.unix_seconds(),
        BASE_TIME + DEFAULT_TOKEN_EXPIRATION_SECS
    );

    // Expiration bounds enforced (600s..=1y).
    let mut too_short = req.clone();
    too_short.spec.expiration_seconds = Some(MIN_TOKEN_EXPIRATION_SECS - 1);
    assert_eq!(
        authn
            .handle_token_request(&too_short, "apps", "web-sa", &store, &clock)
            .expect_err("too short")
            .kind(),
        AuthErrorKind::InvalidArgument
    );
    let mut too_long = req.clone();
    too_long.spec.expiration_seconds = Some(MAX_TOKEN_EXPIRATION_SECS + 1);
    assert_eq!(
        authn
            .handle_token_request(&too_long, "apps", "web-sa", &store, &clock)
            .expect_err("too long")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    // TokenReview round-trip (valid).

    let review_req = TokenReview {
        spec: TokenReviewSpec {
            token: resp.status.token.clone(),
            audiences: vec!["https://api.example".to_owned()],
        },
        ..TokenReview::default()
    };
    let review_ok = authn.handle_token_review(&review_req, &store, &clock);
    assert!(review_ok.status.authenticated);
    assert!(review_ok.status.error.is_empty());
    assert_eq!(
        review_ok.status.user.username,
        "system:serviceaccount:apps:web-sa"
    );
    assert_eq!(review_ok.status.user.uid, "sa-uid-42");
    assert_eq!(review_ok.status.audiences, vec!["https://api.example"]);

    // TokenReview on mismatched audience fails cleanly in status.
    let wrong_aud_review = TokenReview {
        spec: TokenReviewSpec {
            token: resp.status.token,
            audiences: vec!["https://wrong.example".to_owned()],
        },
        ..TokenReview::default()
    };
    let review_fail = authn.handle_token_review(&wrong_aud_review, &store, &clock);
    assert!(!review_fail.status.authenticated);
    assert!(review_fail.status.user.username.is_empty());
    assert!(!review_fail.status.error.is_empty());
}

#[test]
fn oidc_discovery_and_jwks_roundtrip() {
    let clock = FixedClock::new(BASE_TIME);
    let key1 = SigningKey::generate().expect("k1");
    let key2 = SigningKey::generate().expect("k2");
    let ring = Arc::new(SigningKeyRing::new(key1));
    ring.rotate_signing_key(key2).expect("rotate k2");

    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");
    let issued = authn
        .issue_token(
            &IssueTokenParams::new("apps", "web-sa", "sa-uid-42")
                .with_audiences(vec!["https://api.example".to_owned()]),
            &clock,
        )
        .expect("issue");

    assert_eq!(OIDC_DISCOVERY_PATH, "/.well-known/openid-configuration");
    assert_eq!(OIDC_JWKS_PATH, "/openid/v1/jwks");

    authn
        .set_external_address("10.0.0.1:6443")
        .expect("external address");
    let disc_json = authn
        .oidc_discovery()
        .expect("discovery")
        .to_json()
        .expect("discovery json");
    let disc = OidcDiscoveryDocument::from_json(&disc_json).expect("parse discovery");
    assert_eq!(disc.issuer, ISSUER);
    assert_eq!(disc.jwks_uri, "https://10.0.0.1:6443/openid/v1/jwks");
    assert_eq!(disc.response_types_supported, vec!["id_token"]);
    assert_eq!(disc.subject_types_supported, vec!["public"]);
    assert_eq!(disc.id_token_signing_alg_values_supported, vec!["ES256"]);

    let jwks_json = authn.jwks().to_json().expect("jwks json");
    let jwks = JwksDocument::from_json(&jwks_json).expect("parse jwks");
    assert_eq!(jwks.keys.len(), 2);
    for jwk in &jwks.keys {
        assert_eq!(jwk.kty, "EC");
        assert_eq!(jwk.crv, "P-256");
        assert_eq!(jwk.key_use, "sig");
        assert_eq!(jwk.alg, "ES256");
        assert!(!jwk.kid.is_empty());
    }

    // Reconstruct a verifier purely from the serialized JWKS and verify the issued token.
    let parsed_keys = jwks
        .to_verification_keys()
        .expect("JWKS -> VerificationKeys");
    let external_ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("dummy")));
    for vk in parsed_keys {
        external_ring
            .add_verification_key(vk)
            .expect("add verification key");
    }
    let external_verifier =
        ServiceAccountTokenAuthenticator::new(ISSUER, external_ring).expect("ext verifier");
    let verified = external_verifier
        .verify_token(
            &issued.token,
            &["https://api.example"],
            &AllowAllBoundObjects,
            &clock,
        )
        .expect("token verifies using public JWKS keys");
    assert_eq!(
        verified.identity.username,
        "system:serviceaccount:apps:web-sa"
    );
}

// ============================================================================
// 5. Authenticator Chain, Constant-Time Bootstrap Token, & Default-Deny Anon
// ============================================================================

#[test]
fn authenticator_chain_default_deny_anonymous_and_methods() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA");
    let x509 = Arc::new(X509Authenticator::new(
        CaBundle::from_single_der(ca.cert_der()).expect("bundle"),
    ));
    let sa_ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("sa key")));
    let sa_authn =
        Arc::new(ServiceAccountTokenAuthenticator::new(ISSUER, sa_ring).expect("SA authn"));

    let chain = AuthenticatorChain::new()
        .with_x509(Arc::clone(&x509))
        .with_service_account(Arc::clone(&sa_authn));
    assert!(
        !chain.allows_anonymous(),
        "anonymous must be OFF by default"
    );

    // 1. Uncredentialed request DENIED by default (401).
    let err = chain
        .authenticate(&AuthRequest::default(), &AllowAllBoundObjects, &clock)
        .expect_err("anonymous must be denied by default");
    assert_eq!(err.kind(), AuthErrorKind::Unauthenticated);
    assert_eq!(err.http_status(), 401);

    // 2. Opt-in anonymous allows uncredentialed requests, but NEVER downgrades bad creds.
    let anon_chain = AuthenticatorChain::new()
        .with_x509(Arc::clone(&x509))
        .with_service_account(Arc::clone(&sa_authn))
        .with_allow_anonymous(true);
    let anon_outcome = anon_chain
        .authenticate(&AuthRequest::default(), &AllowAllBoundObjects, &clock)
        .expect("anonymous allowed when opted in");
    assert_eq!(anon_outcome.method, AuthMethod::Anonymous);
    assert_eq!(anon_outcome.identity, Identity::anonymous());

    let bad_hdr_req = AuthRequest {
        authorization_header: Some("Bearer invalid.token.here"),
        ..AuthRequest::default()
    };
    let err = anon_chain
        .authenticate(&bad_hdr_req, &AllowAllBoundObjects, &clock)
        .expect_err("invalid credentials must NOT fall back to anonymous");
    assert_eq!(err.http_status(), 401);

    // 3. X.509 client cert path.
    let client = ca
        .sign_leaf(
            &LeafCertSpec::client("system:node:n1", vec!["system:nodes".to_owned()]),
            &clock,
        )
        .expect("client cert");
    let cert_chain = [client.cert_der.as_slice()];
    let x509_outcome = chain
        .authenticate(
            &AuthRequest {
                client_cert_chain: &cert_chain,
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &clock,
        )
        .expect("x509 auth");
    assert_eq!(x509_outcome.method, AuthMethod::X509);
    assert_eq!(x509_outcome.identity.username, "system:node:n1");

    // 4. Bearer ServiceAccount JWT path.
    let issued = sa_authn
        .issue_token(&IssueTokenParams::new("default", "app", "uid-1"), &clock)
        .expect("issue jwt");
    let jwt_hdr = format!("Bearer {}", issued.token);
    let jwt_outcome = chain
        .authenticate(
            &AuthRequest {
                authorization_header: Some(&jwt_hdr),
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &clock,
        )
        .expect("jwt auth");
    assert_eq!(jwt_outcome.method, AuthMethod::ServiceAccountJwt);
    assert_eq!(
        jwt_outcome.identity.username,
        "system:serviceaccount:default:app"
    );
}

#[test]
fn anonymous_auth_never_downgrades_invalid_credentials() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA");
    let untrusted_ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA2");
    let x509 = Arc::new(X509Authenticator::new(
        CaBundle::from_single_der(ca.cert_der()).expect("bundle"),
    ));
    let sa_ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("sa key")));
    let sa_authn =
        Arc::new(ServiceAccountTokenAuthenticator::new(ISSUER, sa_ring).expect("SA authn"));
    let bs_token = BootstrapToken::new("abc123", "0123456789abcdef").expect("bootstrap token");
    let bootstrap = Arc::new(BootstrapTokenAuthenticator::new(vec![bs_token]));

    let anon_chain = AuthenticatorChain::new()
        .with_x509(Arc::clone(&x509))
        .with_service_account(Arc::clone(&sa_authn))
        .with_bootstrap(bootstrap)
        .with_allow_anonymous(true);

    // 1. Credential-less request authenticates as system:anonymous in system:unauthenticated.
    let anon = anon_chain
        .authenticate(&AuthRequest::default(), &AllowAllBoundObjects, &clock)
        .expect("anonymous must succeed when enabled");
    assert_eq!(anon.method, AuthMethod::Anonymous);
    assert_eq!(anon.identity.username, "system:anonymous");
    assert_eq!(anon.identity.groups, vec!["system:unauthenticated"]);

    // 2. Valid credentials authenticate normally without falling back to anonymous.
    let valid_cert = ca
        .sign_leaf(
            &LeafCertSpec::client("alice", vec!["devs".to_owned()]),
            &clock,
        )
        .expect("valid cert");
    let valid_cert_chain = [valid_cert.cert_der.as_slice()];
    let x509_out = anon_chain
        .authenticate(
            &AuthRequest {
                client_cert_chain: &valid_cert_chain,
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &clock,
        )
        .expect("valid cert");
    assert_eq!(x509_out.method, AuthMethod::X509);
    assert_eq!(x509_out.identity.username, "alice");

    let valid_jwt = sa_authn
        .issue_token(&IssueTokenParams::new("default", "app", "sa-uid-1"), &clock)
        .expect("issue jwt");
    let valid_jwt_hdr = format!("Bearer {}", valid_jwt.token);
    let jwt_out = anon_chain
        .authenticate(
            &AuthRequest {
                authorization_header: Some(&valid_jwt_hdr),
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &clock,
        )
        .expect("valid jwt");
    assert_eq!(jwt_out.method, AuthMethod::ServiceAccountJwt);
    assert_eq!(
        jwt_out.identity.username,
        "system:serviceaccount:default:app"
    );

    // 3. Invalid/malformed/expired/revoked bearer credentials MUST return 401 (never anonymous).
    let assert_401 = |label: &str,
                      req: &AuthRequest<'_>,
                      lookup: &dyn rk_authn::BoundObjectLookup,
                      clk: &FixedClock| {
        let err = anon_chain
            .authenticate(req, lookup, clk)
            .expect_err(&format!("{label} must fail with 401, not anonymous"));
        assert_eq!(err.http_status(), 401, "{label}");
    };
    let expired_clock = FixedClock::new(BASE_TIME + 86_400);
    for (label, hdr, clk) in [
        ("garbage jwt", "Bearer invalid.token.here", &clock),
        ("wrong bootstrap", "Bearer abc123.0123456789abcde0", &clock),
        ("basic auth", "Basic dXNlcjpwYXNz", &clock),
        ("empty bearer", "Bearer ", &clock),
        ("empty header", "", &clock),
        ("expired jwt", valid_jwt_hdr.as_str(), &expired_clock),
    ] {
        let req = AuthRequest {
            authorization_header: Some(hdr),
            ..AuthRequest::default()
        };
        assert_401(label, &req, &AllowAllBoundObjects, clk);
    }
    let empty_store = InMemoryBoundObjectStore::new();
    let jwt_req = AuthRequest {
        authorization_header: Some(&valid_jwt_hdr),
        ..AuthRequest::default()
    };
    assert_401("revoked SA token", &jwt_req, &empty_store, &clock);

    // 4. Untrusted or malformed client certificate MUST return 401 (never anonymous).
    let untrusted_cert = untrusted_ca
        .sign_leaf(&LeafCertSpec::client("mallory", vec![]), &clock)
        .expect("untrusted cert");
    let untrusted_chain = [untrusted_cert.cert_der.as_slice()];
    let untrusted_req = AuthRequest {
        client_cert_chain: &untrusted_chain,
        ..AuthRequest::default()
    };
    assert_401(
        "untrusted cert",
        &untrusted_req,
        &AllowAllBoundObjects,
        &clock,
    );
    let malformed_chain: [&[u8]; 1] = [b"not-a-valid-der-cert"];
    let malformed_req = AuthRequest {
        client_cert_chain: &malformed_chain,
        ..AuthRequest::default()
    };
    assert_401(
        "malformed cert",
        &malformed_req,
        &AllowAllBoundObjects,
        &clock,
    );

    // 5. Disabling anonymous auth rejects credential-less requests with 401.
    let closed_chain = anon_chain.with_allow_anonymous(false);
    let err = closed_chain
        .authenticate(&AuthRequest::default(), &AllowAllBoundObjects, &clock)
        .expect_err("credential-less request must fail when anonymous auth is disabled");
    assert_eq!(err.http_status(), 401);
}

#[test]
fn bootstrap_token_constant_time_and_expiry() {
    let clock = FixedClock::new(BASE_TIME);
    let bs_token = BootstrapToken::new("abc123", "0123456789abcdef")
        .expect("bootstrap token")
        .with_group("system:bootstrappers:worker")
        .expect("valid bootstrap extra group")
        .with_expiration_unix(BASE_TIME + 3600);
    assert!(format!("{bs_token:?}").contains("[REDACTED]"));
    assert!(!format!("{bs_token:?}").contains("0123456789abcdef"));

    let bootstrap = Arc::new(BootstrapTokenAuthenticator::new(vec![bs_token.clone()]));
    let chain = AuthenticatorChain::new().with_bootstrap(bootstrap);

    let bs_hdr = format!("Bearer {}", bs_token.as_token_str());
    let bs_outcome = chain
        .authenticate(
            &AuthRequest {
                authorization_header: Some(&bs_hdr),
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &clock,
        )
        .expect("bootstrap auth");
    assert_eq!(bs_outcome.method, AuthMethod::BootstrapToken);
    assert_eq!(bs_outcome.identity.username, "system:bootstrap:abc123");
    assert!(bs_outcome.identity.in_group(GROUP_SYSTEM_BOOTSTRAPPERS));
    assert!(bs_outcome.identity.in_group("system:bootstrappers:worker"));
    assert!(bs_outcome.identity.in_group(GROUP_SYSTEM_AUTHENTICATED));

    let wrong_bs_hdr = "Bearer abc123.0123456789abcde0";
    let err = chain
        .authenticate(
            &AuthRequest {
                authorization_header: Some(wrong_bs_hdr),
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &clock,
        )
        .expect_err("wrong bootstrap secret must fail");
    assert_eq!(err.kind(), AuthErrorKind::InvalidToken);

    let expired_clock = FixedClock::new(BASE_TIME + 3600);
    let err = chain
        .authenticate(
            &AuthRequest {
                authorization_header: Some(&bs_hdr),
                ..AuthRequest::default()
            },
            &AllowAllBoundObjects,
            &expired_clock,
        )
        .expect_err("expired bootstrap token must fail");
    assert_eq!(err.kind(), AuthErrorKind::ExpiredToken);
}

/// F-326: a token spec `<id>.<secret> node=<name>` binds the token to one
/// node name, stamped server-side into `extra[EXTRA_BOOTSTRAP_NODE_NAME]`;
/// the plain format stays unbound (no extra) and malformed specs fail.
#[test]
fn node_bound_bootstrap_token_spec_stamps_the_binding() {
    let clock = FixedClock::new(BASE_TIME);
    let bound = BootstrapToken::parse_spec("abc123.0123456789abcdef  node=worker-1.lan")
        .expect("bound spec");
    assert_eq!(bound.node_binding(), Some("worker-1.lan"));
    assert!(format!("{bound:?}").contains("worker-1.lan"));
    assert!(!format!("{bound:?}").contains("0123456789abcdef"));
    let plain = BootstrapToken::parse_spec("def456.0123456789abcdef").expect("plain spec");
    assert_eq!(plain.node_binding(), None);
    for bad in [
        "",
        "abc123.0123456789abcdef node=",
        "abc123.0123456789abcdef node=Worker_1",
        "abc123.0123456789abcdef nod=worker-1",
        "abc123.0123456789abcdef node=a node=b",
        "abc123.0123456789abcdef node=a extra",
    ] {
        let err = BootstrapToken::parse_spec(bad).expect_err(bad);
        assert!(!err.to_string().contains("0123456789abcdef"), "{err}");
    }
    let auth = BootstrapTokenAuthenticator::new(vec![bound.clone(), plain.clone()]);
    let id = auth
        .authenticate(bound.as_token_str(), &clock)
        .expect("bound auth");
    assert_eq!(id.username, "system:bootstrap:abc123");
    assert!(id.in_group(GROUP_SYSTEM_BOOTSTRAPPERS));
    assert_eq!(
        id.extra.get(EXTRA_BOOTSTRAP_NODE_NAME),
        Some(&vec!["worker-1.lan".to_owned()])
    );
    let id = auth
        .authenticate(plain.as_token_str(), &clock)
        .expect("plain auth");
    assert!(!id.extra.contains_key(EXTRA_BOOTSTRAP_NODE_NAME));
}

#[test]
fn error_size_guard_holds() {
    assert!(core::mem::size_of::<AuthError>() <= 24);
}

// ============================================================================
// 5b. Security Review Regression Suite (All 8 P1 + 10 P2 Fixes)
// ============================================================================

fn sign_raw_jwt(key: &SigningKey, header_json: &str, payload_json: &str) -> String {
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key.pkcs8_der(), &rng)
        .expect("load signing key");
    let h = B64URL.encode(header_json.as_bytes());
    let p = B64URL.encode(payload_json.as_bytes());
    let signing_input = format!("{h}.{p}");
    let sig = kp.sign(&rng, signing_input.as_bytes()).expect("sign");
    format!("{signing_input}.{}", B64URL.encode(sig.as_ref()))
}

/// The signature check is only reached by tokens that pass the size and
/// ASCII prefilter: a correctly signed 16 KiB+ token, or one with a non-ASCII
/// byte, is rejected without being decoded, and an empty ServiceAccount UID
/// is never minted.
#[test]
fn oversized_or_non_ascii_signed_tokens_and_empty_uids_are_rejected() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("k");
    let kid = key.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key.pkcs8_der().to_vec()),
            Some(kid.clone()),
        )
        .expect("clone key"),
    ));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring)
        .expect("SA authn")
        .with_clock_skew_secs(5);
    let hdr = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT"}}"#);
    let payload = |pad: &str| {
        format!(
            r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:default:app","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"pad":"{pad}","kubernetes.io":{{"namespace":"default","serviceaccount":{{"name":"app","uid":"u1"}}}}}}"#,
            BASE_TIME + 600,
            BASE_TIME,
            BASE_TIME
        )
    };
    let small = sign_raw_jwt(&key, &hdr, &payload("x"));
    authn
        .verify_signed_claims(&small, &[], &clock)
        .expect("control: the small signed token verifies");
    let big = sign_raw_jwt(&key, &hdr, &payload(&"x".repeat(16 * 1024)));
    assert!(big.len() > 16 * 1024 && big.is_ascii());
    let err = authn
        .verify_signed_claims(&big, &[], &clock)
        .expect_err("a signed token over 16 KiB must be rejected");
    assert_eq!(err.kind(), AuthErrorKind::InvalidToken);
    assert!(err.to_string().contains("maximum length"), "{err}");
    let err = authn
        .verify_signed_claims(&format!("{small}\u{e9}"), &[], &clock)
        .expect_err("a non-ASCII token must be rejected");
    assert!(err.to_string().contains("non-ASCII"), "{err}");

    for uid in ["", "u\n1"] {
        assert_eq!(
            authn
                .issue_token(&IssueTokenParams::new("default", "app", uid), &clock)
                .expect_err("an empty or control-character SA UID is never minted")
                .kind(),
            AuthErrorKind::InvalidArgument,
            "{uid:?}"
        );
    }
}

/// Two-phase chain authentication: only a ServiceAccount JWT whose
/// signature and standard claims verified ever asks for bound objects
/// (`BearerStep::NeedsBoundObjects`); forged / wrong-key / malformed-identity
/// tokens fail in the lookup-free phase, and non-JWT credentials never need
/// bound objects.
#[test]
fn chain_begin_requests_bound_objects_only_for_verified_sa_jwts() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("key");
    let sa = Arc::new(
        ServiceAccountTokenAuthenticator::new(
            ISSUER,
            Arc::new(SigningKeyRing::new(
                SigningKey::from_pkcs8_der(zeroize::Zeroizing::new(key.pkcs8_der().to_vec()), None)
                    .expect("key copy"),
            )),
        )
        .expect("SA authn"),
    );
    let bs = BootstrapToken::new("abc123", "0123456789abcdef").expect("bootstrap token");
    let chain = AuthenticatorChain::new()
        .with_service_account(Arc::clone(&sa))
        .with_bootstrap(Arc::new(BootstrapTokenAuthenticator::new(vec![bs.clone()])));
    let begin = |token: &str| {
        let hdr = format!("Bearer {token}");
        chain.authenticate_begin(
            &AuthRequest {
                authorization_header: Some(&hdr),
                ..AuthRequest::default()
            },
            &clock,
        )
    };
    let params = IssueTokenParams::new("prod", "api-sa", "sa-uid-1")
        .with_pod(ObjectRef::new("api-pod-0", "pod-uid-1"));
    let token = sa.issue_token(&params, &clock).expect("issue").token;

    // Valid: bound objects requested, naming exactly the signed claims.
    let Ok(BearerStep::NeedsBoundObjects(verified)) = begin(&token) else {
        panic!("valid SA JWT must request bound objects");
    };
    assert_eq!(verified.kubernetes_claims().namespace, "prod");
    assert_eq!(
        verified
            .kubernetes_claims()
            .pod
            .as_ref()
            .map(|p| p.name.as_str()),
        Some("api-pod-0")
    );
    // Finishing against an empty lookup revokes; against live records succeeds.
    let empty = InMemoryBoundObjectStore::new();
    assert_eq!(
        chain
            .finish_bound(verified.clone(), &empty)
            .expect_err("revoked")
            .kind(),
        AuthErrorKind::RevokedBoundObject
    );
    let live = InMemoryBoundObjectStore::new();
    live.insert(
        BoundObjectKind::ServiceAccount,
        "prod",
        "api-sa",
        "sa-uid-1",
    );
    live.insert_pod("prod", "api-pod-0", "pod-uid-1", "api-sa", None);
    let outcome = chain.finish_bound(verified, &live).expect("live");
    assert_eq!(outcome.method, AuthMethod::ServiceAccountJwt);
    assert_eq!(
        outcome.identity.username,
        "system:serviceaccount:prod:api-sa"
    );

    // Wrong key, same claims shape: rejected before any lookup.
    let other = SigningKey::generate().expect("other key");
    let payload = serde_json::to_string(&serde_json::json!({
        "iss": ISSUER, "sub": "system:serviceaccount:prod:api-sa", "aud": [ISSUER],
        "exp": BASE_TIME + 600, "nbf": BASE_TIME, "iat": BASE_TIME,
        "kubernetes.io": {"namespace": "prod", "serviceaccount": {"name": "api-sa", "uid": "sa-uid-1"}}
    }))
    .expect("json");
    let wrong_key = sign_raw_jwt(&other, r#"{"alg":"ES256","typ":"JWT"}"#, &payload);
    assert!(begin(&wrong_key).is_err());
    // Signed by the trusted key but with an empty namespace: still rejected
    // lookup-free (identity claims are validated in the first phase).
    let empty_ns = payload
        .replace(r#""namespace":"prod""#, r#""namespace":"""#)
        .replace("system:serviceaccount:prod:", "system:serviceaccount::");
    assert_ne!(empty_ns, payload);
    let signed_empty_ns = sign_raw_jwt(&key, r#"{"alg":"ES256","typ":"JWT"}"#, &empty_ns);
    assert_eq!(
        begin(&signed_empty_ns).expect_err("empty ns").kind(),
        AuthErrorKind::InvalidToken
    );
    // Sanity: the same payload with a real namespace is accepted by that key.
    let signed_ok = sign_raw_jwt(&key, r#"{"alg":"ES256","typ":"JWT"}"#, &payload);
    assert!(matches!(
        begin(&signed_ok),
        Ok(BearerStep::NeedsBoundObjects(_))
    ));

    // Bootstrap tokens authenticate without bound objects.
    let Ok(BearerStep::Authenticated(o)) = begin(bs.as_token_str()) else {
        panic!("bootstrap token must authenticate in the first phase");
    };
    assert_eq!(o.method, AuthMethod::BootstrapToken);
}

#[test]
fn p1_forbids_secret_combined_with_pod_or_node() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");
    let store = InMemoryBoundObjectStore::new();
    store.insert(BoundObjectKind::ServiceAccount, "prod", "api-sa", "sa-1");
    store.insert(BoundObjectKind::Secret, "prod", "api-sec", "sec-1");

    let base = IssueTokenParams::new("prod", "api-sa", "sa-1")
        .with_secret(ObjectRef::new("api-sec", "sec-1"));
    assert_eq!(
        authn
            .issue_token(
                &base.clone().with_pod(ObjectRef::new("p1", "pod-1")),
                &clock
            )
            .expect_err("Secret + Pod must be forbidden")
            .kind(),
        AuthErrorKind::InvalidArgument
    );
    assert_eq!(
        authn
            .issue_token(
                &base.clone().with_node(ObjectRef::new("n1", "node-1")),
                &clock
            )
            .expect_err("Secret + Node must be forbidden")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    let sec_issued = authn.issue_token(&base, &clock).expect("standalone secret");
    authn
        .verify_token(&sec_issued.token, &[], &store, &clock)
        .expect("verify standalone secret");
}

#[test]
fn p1_token_request_resolves_and_verifies_bound_objects() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let store = InMemoryBoundObjectStore::new();
    store.insert(
        BoundObjectKind::ServiceAccount,
        "apps",
        "web-sa",
        "sa-live-uid",
    );
    store.insert_pod(
        "apps",
        "web-pod",
        "pod-live-uid",
        "web-sa",
        Some(("worker-1", Some("node-live-uid"))),
    );
    store.insert_pod("apps", "other-pod", "other-pod-uid", "other-sa", None);

    // 1. Omitted boundObjectRef.uid & omitted SA metadata/audiences are resolved and populated!
    let mut req = TokenRequest::default();
    req.spec.bound_object_ref = Some(Box::new(BoundObjectReference {
        kind: "Pod".to_owned(),
        api_version: "v1".to_owned(),
        name: "web-pod".to_owned(),
        uid: String::new(),
    }));
    let resp = authn
        .handle_token_request(&req, "apps", "web-sa", &store, &clock)
        .expect("omitted UID must resolve from store");
    assert_eq!(resp.metadata.name, "web-sa");
    assert_eq!(resp.metadata.namespace, "apps");
    assert_eq!(resp.metadata.uid, "sa-live-uid");
    assert_eq!(resp.spec.audiences, Some(vec![ISSUER.to_owned()]));
    assert_eq!(
        resp.spec
            .bound_object_ref
            .as_deref()
            .map(|b| b.uid.as_str()),
        Some("pod-live-uid")
    );

    // Signed token carries resolved Pod UID AND informational Node metadata — and validates
    // EVEN WITHOUT the Node present in BoundObjectLookup (P2 #9)!
    let verified = authn
        .verify_token(&resp.status.token, &[], &store, &clock)
        .expect("pod-bound token with node metadata must not require live Node lookup");
    assert_eq!(
        verified.identity.extra.get(EXTRA_POD_UID),
        Some(&vec!["pod-live-uid".to_owned()])
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_NODE_NAME),
        Some(&vec!["worker-1".to_owned()])
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_NODE_UID),
        Some(&vec!["node-live-uid".to_owned()])
    );

    // 2. Non-existent bound Pod rejected before signing.
    let mut missing_pod = TokenRequest::default();
    missing_pod.spec.bound_object_ref = Some(Box::new(BoundObjectReference {
        kind: "Pod".to_owned(),
        api_version: "v1".to_owned(),
        name: "ghost-pod".to_owned(),
        uid: "forged-uid".to_owned(),
    }));
    assert_eq!(
        authn
            .handle_token_request(&missing_pod, "apps", "web-sa", &store, &clock)
            .expect_err("non-existent pod must be rejected")
            .kind(),
        AuthErrorKind::RevokedBoundObject
    );

    // 3. Bound Pod belonging to a DIFFERENT ServiceAccount rejected!
    let mut wrong_sa_pod = TokenRequest::default();
    wrong_sa_pod.spec.bound_object_ref = Some(Box::new(BoundObjectReference {
        kind: "Pod".to_owned(),
        api_version: "v1".to_owned(),
        name: "other-pod".to_owned(),
        uid: "other-pod-uid".to_owned(),
    }));
    assert_eq!(
        authn
            .handle_token_request(&wrong_sa_pod, "apps", "web-sa", &store, &clock)
            .expect_err("pod owned by another SA must be rejected")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    // 4. Caller-supplied mismatched Pod UID rejected!
    let mut bad_pod_uid = TokenRequest::default();
    bad_pod_uid.spec.bound_object_ref = Some(Box::new(BoundObjectReference {
        kind: "Pod".to_owned(),
        api_version: "v1".to_owned(),
        name: "web-pod".to_owned(),
        uid: "wrong-pod-uid".to_owned(),
    }));
    assert_eq!(
        authn
            .handle_token_request(&bad_pod_uid, "apps", "web-sa", &store, &clock)
            .expect_err("mismatched pod UID must be rejected")
            .kind(),
        AuthErrorKind::InvalidArgument
    );
}

#[test]
fn p1_token_request_validates_sa_preconditions_and_rejects_attestations() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let store = InMemoryBoundObjectStore::new();
    store.insert(
        BoundObjectKind::ServiceAccount,
        "apps",
        "web-sa",
        "sa-live-uid",
    );

    // Stale / mismatched SA metadata.uid, metadata.name, or metadata.namespace rejected!
    let mut stale_sa = TokenRequest::default();
    stale_sa.metadata.uid = "deleted-sa-uid".to_owned();
    assert_eq!(
        authn
            .handle_token_request(&stale_sa, "apps", "web-sa", &store, &clock)
            .expect_err("stale SA UID must be rejected")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    let mut wrong_name = TokenRequest::default();
    wrong_name.metadata.name = "other-sa".to_owned();
    assert_eq!(
        authn
            .handle_token_request(&wrong_name, "apps", "web-sa", &store, &clock)
            .expect_err("mismatched metadata.name must be rejected")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    let mut wrong_ns = TokenRequest::default();
    wrong_ns.metadata.namespace = "kube-system".to_owned();
    assert_eq!(
        authn
            .handle_token_request(&wrong_ns, "apps", "web-sa", &store, &clock)
            .expect_err("mismatched metadata.namespace must be rejected")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    // Non-empty TokenRequest.spec.attestations rejected!
    let mut attested = TokenRequest::default();
    attested.spec.attestations = Some(BTreeMap::from([(
        "example.io/claim".to_owned(),
        Some(vec!["v1".to_owned()]),
    )]));
    assert_eq!(
        authn
            .handle_token_request(&attested, "apps", "web-sa", &store, &clock)
            .expect_err("unsupported attestations must be rejected")
            .kind(),
        AuthErrorKind::InvalidArgument
    );
}

#[test]
fn p1_single_uid_replacement_deletion_grace_and_direct_node_binding() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let store = InMemoryBoundObjectStore::new();
    store.insert(BoundObjectKind::ServiceAccount, "prod", "app", "sa-1");
    store.insert_pod("prod", "p1", "pod-uid-old", "app", None);

    let old_tok = authn
        .issue_token(
            &IssueTokenParams::new("prod", "app", "sa-1")
                .with_pod(ObjectRef::new("p1", "pod-uid-old")),
            &clock,
        )
        .expect("issue old pod token");

    // Replacing pod with new UID must overwrite old UID (no two UIDs coexist).
    store.insert_pod("prod", "p1", "pod-uid-new", "app", None);
    assert_eq!(
        authn
            .verify_token(&old_tok.token, &[], &store, &clock)
            .expect_err("old UID must be revoked on replacement")
            .kind(),
        AuthErrorKind::RevokedBoundObject
    );

    let new_tok = authn
        .issue_token(
            &IssueTokenParams::new("prod", "app", "sa-1")
                .with_pod(ObjectRef::new("p1", "pod-uid-new")),
            &clock,
        )
        .expect("issue new pod token");

    // Terminating pod with deletion_timestamp: valid within 60s grace, revoked at >= 60s!
    assert!(store.set_deletion_timestamp(BoundObjectKind::Pod, "prod", "p1", Some(BASE_TIME)));
    let before_grace_end = FixedClock::new(BASE_TIME + DEFAULT_DELETION_GRACE_PERIOD_SECS - 1);
    authn
        .verify_token(&new_tok.token, &[], &store, &before_grace_end)
        .expect("still valid before 60s deletion grace expires");

    let at_grace_end = FixedClock::new(BASE_TIME + DEFAULT_DELETION_GRACE_PERIOD_SECS);
    assert_eq!(
        authn
            .verify_token(&new_tok.token, &[], &store, &at_grace_end)
            .expect_err("must be revoked once past 60s deletion grace")
            .kind(),
        AuthErrorKind::RevokedBoundObject
    );

    // Direct Node binding (no Pod) MUST enforce live Node UID lookup!
    store.insert_record(
        BoundObjectKind::Node,
        "",
        "node-a",
        BoundObjectRecord::new("node-uid-a"),
    );
    let node_tok = authn
        .issue_token(
            &IssueTokenParams::new("prod", "app", "sa-1")
                .with_node(ObjectRef::new("node-a", "node-uid-a")),
            &clock,
        )
        .expect("issue direct node token");
    authn
        .verify_token(&node_tok.token, &[], &store, &clock)
        .expect("direct node token valid while node exists");

    store.remove(BoundObjectKind::Node, "", "node-a", "node-uid-a");
    assert_eq!(
        authn
            .verify_token(&node_tok.token, &[], &store, &clock)
            .expect_err("direct node token must revoke when node deleted")
            .kind(),
        AuthErrorKind::RevokedBoundObject
    );
}

#[test]
fn p1_bootstrap_group_restriction_usage_auth_and_chain_token_review() {
    let clock = FixedClock::new(BASE_TIME);

    // 1. Privileged / malformed groups rejected on BootstrapToken::with_group.
    for bad in [
        "system:masters",
        "system:bootstrappers",
        "system:bootstrappers:",
        "system:bootstrappers:UPPER",
        "system:bootstrappers:bad group",
        "custom:group",
    ] {
        let err = BootstrapToken::new("abc123", "0123456789abcdef")
            .expect("bs")
            .with_group(bad)
            .expect_err("non-bootstrapper group must be rejected");
        assert_eq!(err.kind(), AuthErrorKind::InvalidArgument, "group={bad}");
    }

    // Valid nested bootstrapper group succeeds.
    let valid_bs = BootstrapToken::new("abc123", "0123456789abcdef")
        .expect("bs")
        .with_group("system:bootstrappers:kubeadm:default-node-token")
        .expect("valid bootstrapper group");
    assert!(valid_bs.usage_authentication());

    // 2. Signing-only bootstrap token (usage_authentication == false) refused!
    let mut secret_data = BTreeMap::new();
    secret_data.insert("token-id".to_owned(), "sign01".to_owned());
    secret_data.insert("token-secret".to_owned(), "fedcba9876543210".to_owned());
    secret_data.insert("usage-bootstrap-signing".to_owned(), "true".to_owned());
    // Note: usage-bootstrap-authentication omitted -> defaults to false!
    let signing_only =
        BootstrapToken::from_secret_data(&secret_data).expect("parse signing-only secret");
    assert!(!signing_only.usage_authentication());

    // Secret with invalid extra group rejected on load.
    let mut bad_secret = secret_data.clone();
    bad_secret.insert(
        "usage-bootstrap-authentication".to_owned(),
        "true".to_owned(),
    );
    bad_secret.insert("auth-extra-groups".to_owned(), "system:masters".to_owned());
    assert_eq!(
        BootstrapToken::from_secret_data(&bad_secret)
            .expect_err("secret with system:masters must fail")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    let bs_authn = Arc::new(BootstrapTokenAuthenticator::new(vec![
        valid_bs.clone(),
        signing_only.clone(),
    ]));
    assert_eq!(
        bs_authn
            .authenticate(signing_only.as_token_str(), &clock)
            .expect_err("signing-only token must be refused")
            .kind(),
        AuthErrorKind::InvalidToken
    );

    // 3. AuthenticatorChain::handle_token_review authenticates bootstrap tokens with
    // exact audience intersection (P2 #12)!
    let sa_ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let sa_authn =
        Arc::new(ServiceAccountTokenAuthenticator::new(ISSUER, sa_ring).expect("SA authn"));
    let chain = AuthenticatorChain::new()
        .with_service_account(sa_authn)
        .with_bootstrap(bs_authn);

    let review_ok = chain.handle_token_review(
        &TokenReview {
            spec: TokenReviewSpec {
                token: valid_bs.as_token_str().to_owned(),
                audiences: vec![ISSUER.to_owned(), "https://other.example".to_owned()],
            },
            ..TokenReview::default()
        },
        &AllowAllBoundObjects,
        &clock,
    );
    assert!(review_ok.status.authenticated);
    assert_eq!(review_ok.status.user.username, "system:bootstrap:abc123");
    assert_eq!(review_ok.status.audiences, vec![ISSUER.to_owned()]);

    // Non-intersecting requested audience fails TokenReview cleanly.
    let review_wrong_aud = chain.handle_token_review(
        &TokenReview {
            spec: TokenReviewSpec {
                token: valid_bs.as_token_str().to_owned(),
                audiences: vec!["https://unrelated.example".to_owned()],
            },
            ..TokenReview::default()
        },
        &AllowAllBoundObjects,
        &clock,
    );
    assert!(!review_wrong_aud.status.authenticated);

    // Signing-only bootstrap token also rejected via TokenReview.
    let review_signing_only = chain.handle_token_review(
        &TokenReview {
            spec: TokenReviewSpec {
                token: signing_only.as_token_str().to_owned(),
                audiences: Vec::new(),
            },
            ..TokenReview::default()
        },
        &AllowAllBoundObjects,
        &clock,
    );
    assert!(!review_signing_only.status.authenticated);
}

#[test]
fn p1_key_ring_concurrent_updates_and_conflicting_kid_rejection() {
    let k1 = SigningKey::generate_with_kid("shared-kid").expect("k1");
    let k1_pub = k1.verification_key().clone();
    let k_conflict = SigningKey::generate_with_kid("shared-kid").expect("k_conflict");
    let ring = Arc::new(SigningKeyRing::new(k1));

    // Re-adding the exact same public key under the same kid is idempotent.
    ring.add_verification_key(k1_pub).expect("idempotent add");

    // Registering a DIFFERENT public key under an existing kid must be rejected!
    assert_eq!(
        ring.add_verification_key(k_conflict.verification_key().clone())
            .expect_err("conflicting kid add must fail")
            .kind(),
        AuthErrorKind::InvalidArgument
    );
    assert_eq!(
        ring.rotate_signing_key(k_conflict)
            .expect_err("conflicting kid rotate must fail")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    // Concurrent multi-threaded rotations/additions must not lose any keys!
    let mut handles = Vec::new();
    let mut expected_kids = vec!["shared-kid".to_owned()];
    for i in 0..8 {
        let kid = format!("worker-kid-{i}");
        expected_kids.push(kid.clone());
        let r = Arc::clone(&ring);
        handles.push(std::thread::spawn(move || {
            let k = SigningKey::generate_with_kid(kid).expect("gen");
            if i % 2 == 0 {
                r.rotate_signing_key(k).expect("rotate");
            } else {
                r.add_verification_key(k.verification_key().clone())
                    .expect("add");
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    for kid in &expected_kids {
        assert!(
            ring.get_verifier(kid).is_some(),
            "concurrent update lost key {kid}"
        );
    }
}

#[test]
fn p1_ca_validity_window_enforced_at_auth_and_signing_and_concurrent_bootstrap() {
    let ca_cfg = CaBootstrapConfig {
        validity_secs: 3600,
        not_before_skew_secs: 0,
        ..CaBootstrapConfig::default()
    };
    let clock_start = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&ca_cfg, &clock_start).expect("short-lived CA");
    let authn = X509Authenticator::new(CaBundle::from_single_der(ca.cert_der()).expect("bundle"));

    // Issue a leaf that stays valid for 7200s (longer than the CA's 3600s validity!).
    let leaf = ca
        .sign_leaf(
            &LeafCertSpec::client("alice", vec!["devs".to_owned()])
                .with_uid("alice-uid-1")
                .with_validity_secs(7200)
                .with_not_before_skew_secs(0),
            &clock_start,
        )
        .expect("sign leaf while CA is valid");

    // Verify UID and X509SHA256 credential-id (P2 #16) while CA is valid.
    let ident = authn
        .authenticate_der(&leaf.cert_der, &[], &clock_start)
        .expect("valid while CA valid");
    assert_eq!(ident.uid, "alice-uid-1");
    let expected_fp = {
        let hash = digest(&SHA256, &leaf.cert_der);
        let mut hex = String::with_capacity(64);
        for b in hash.as_ref() {
            use core::fmt::Write as _;
            write!(&mut hex, "{b:02x}").expect("hex");
        }
        format!("X509SHA256={hex}")
    };
    assert_eq!(
        ident.extra.get(EXTRA_CREDENTIAL_ID),
        Some(&vec![expected_fp])
    );

    // At BASE_TIME + 4000, leaf is STILL valid (until +7200), but CA expired at +3600!
    let after_ca_exp = FixedClock::new(BASE_TIME + 4000);
    assert_eq!(
        authn
            .authenticate_der(&leaf.cert_der, &[], &after_ca_exp)
            .expect_err("expired issuing CA must reject valid leaf")
            .kind(),
        AuthErrorKind::ExpiredToken
    );

    // ClusterCa::sign_leaf must reject signing when CA is expired or not yet valid!
    assert_eq!(
        ca.sign_leaf(&LeafCertSpec::client("bob", Vec::new()), &after_ca_exp)
            .expect_err("expired CA must refuse sign_leaf")
            .kind(),
        AuthErrorKind::ExpiredToken
    );
    let before_ca_nbf = FixedClock::new(BASE_TIME - 10);
    assert_eq!(
        ca.sign_leaf(&LeafCertSpec::client("bob", Vec::new()), &before_ca_nbf)
            .expect_err("not-yet-valid CA must refuse sign_leaf")
            .kind(),
        AuthErrorKind::NotYetValid
    );

    // Concurrent ClusterCa::load_or_bootstrap across 8 threads produces ONE identical CA (P1 #8)!
    let dir = tempfile::tempdir().expect("tempdir");
    let dir_path = Arc::new(dir.path().to_path_buf());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&dir_path);
        handles.push(std::thread::spawn(move || {
            let clk = FixedClock::new(BASE_TIME);
            let c = ClusterCa::load_or_bootstrap(&p, &CaBootstrapConfig::default(), &clk)
                .expect("concurrent load_or_bootstrap");
            (c.cert_der().to_vec(), c.key_pkcs8_der().to_vec())
        }));
    }
    let results: Vec<(Vec<u8>, Vec<u8>)> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    for (cert, key) in &results[1..] {
        assert_eq!(
            cert, &results[0].0,
            "all threads must observe identical CA cert"
        );
        assert_eq!(
            key, &results[0].1,
            "all threads must observe identical CA key"
        );
    }
}

#[test]
fn p1_p2_jwt_webhook_rejection_crit_future_iat_max_size_and_debug_redaction() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("k");
    let kid = key.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key.pkcs8_der().to_vec()),
            Some(kid.clone()),
        )
        .expect("clone key"),
    ));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring)
        .expect("SA authn")
        .with_clock_skew_secs(5);

    // 1. Unsupported v1.37 webhook binding under `kubernetes.io` rejected (P1 #7)!
    let normal_hdr = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT"}}"#);
    let webhook_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:default:app","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"default","serviceaccount":{{"name":"app","uid":"u1"}},"webhook":{{"name":"wh","uid":"wh-1"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );
    let webhook_tok = sign_raw_jwt(&key, &normal_hdr, &webhook_payload);
    assert_eq!(
        authn
            .verify_token(&webhook_tok, &[], &AllowAllBoundObjects, &clock)
            .expect_err("webhook binding claim must be rejected")
            .kind(),
        AuthErrorKind::InvalidToken
    );

    // 2. RFC 7515 `crit` header rejected (P2 #10)!
    let valid_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:default:app","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"default","serviceaccount":{{"name":"app","uid":"u1"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );
    let crit_hdr = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT","crit":["exp"]}}"#);
    let crit_tok = sign_raw_jwt(&key, &crit_hdr, &valid_payload);
    assert_eq!(
        authn
            .verify_token(&crit_tok, &[], &AllowAllBoundObjects, &clock)
            .expect_err("non-empty crit header must be rejected")
            .kind(),
        AuthErrorKind::InvalidToken
    );

    // 3. Future `iat` beyond clock skew rejected (P2 #10)!
    let future_iat_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:default:app","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"default","serviceaccount":{{"name":"app","uid":"u1"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME + 10 // > BASE_TIME + 5s skew
    );
    let future_iat_tok = sign_raw_jwt(&key, &normal_hdr, &future_iat_payload);
    assert_eq!(
        authn
            .verify_token(&future_iat_tok, &[], &AllowAllBoundObjects, &clock)
            .expect_err("future iat beyond skew must be rejected")
            .kind(),
        AuthErrorKind::NotYetValid
    );

    // 4. 16 KiB max JWT size enforced at issuance (P2 #11)!
    let huge_auds = vec!["a".repeat(4096); 5];
    assert_eq!(
        authn
            .issue_token(
                &IssueTokenParams::new("default", "app", "u1").with_audiences(huge_auds),
                &clock,
            )
            .expect_err("oversized JWT must fail at issuance")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    // 5. Debug redaction on IssuedToken & AuthRequest (P2 #18)!
    let issued = authn
        .issue_token(&IssueTokenParams::new("default", "app", "u1"), &clock)
        .expect("issue");
    let issued_dbg = format!("{issued:?}");
    assert!(issued_dbg.contains("[REDACTED]"));
    assert!(!issued_dbg.contains(&issued.token));

    let auth_hdr = format!("Bearer {}", issued.token);
    let req = AuthRequest {
        authorization_header: Some(&auth_hdr),
        ..AuthRequest::default()
    };
    let req_dbg = format!("{req:?}");
    assert!(req_dbg.contains("[REDACTED]"));
    assert!(!req_dbg.contains(&issued.token));
}

#[test]
fn p2_kubeconfig_quoting_multi_context_and_oidc_url_validation() {
    let clock = FixedClock::new(BASE_TIME);
    let ca1 = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca1");
    let ca2 = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca2");

    // 1. YAML-tricky names ("true", "*alias", "prod:us-east") roundtrip safely quoted!
    let tricky_opts = AdminKubeconfigOptions {
        cluster_name: "true".to_owned(),
        context_name: "*alias".to_owned(),
        user_name: "prod:us-east".to_owned(),
        ..AdminKubeconfigOptions::default()
    };
    let kc_tricky = AdminKubeconfig::generate_with_options(
        &ca1,
        "https://127.0.0.1:6443",
        &tricky_opts,
        &clock,
    )
    .expect("gen tricky");
    let yaml_tricky = kc_tricky.to_yaml().expect("to_yaml");
    assert!(yaml_tricky.contains("current-context: \"*alias\""));
    assert!(yaml_tricky.contains("- name: \"true\""));
    assert!(yaml_tricky.contains("- name: \"prod:us-east\""));
    let parsed_tricky = AdminKubeconfig::parse_yaml(&yaml_tricky).expect("parse tricky");
    assert_eq!(parsed_tricky.cluster_name, "true");
    assert_eq!(parsed_tricky.context_name, "*alias");
    assert_eq!(parsed_tricky.user_name, "prod:us-east");
    parsed_tricky.verify(&clock).expect("verify tricky");

    // 2. Multi-context kubeconfig resolves `current-context` -> exact matching cluster & user!
    let kc1 = AdminKubeconfig::generate_with_options(
        &ca1,
        "https://cluster1.example:6443",
        &AdminKubeconfigOptions {
            cluster_name: "c1".to_owned(),
            context_name: "ctx1".to_owned(),
            user_name: "u1".to_owned(),
            common_name: "admin-one".to_owned(),
            ..AdminKubeconfigOptions::default()
        },
        &clock,
    )
    .expect("kc1");
    let kc2 = AdminKubeconfig::generate_with_options(
        &ca2,
        "https://cluster2.example:6443",
        &AdminKubeconfigOptions {
            cluster_name: "c2".to_owned(),
            context_name: "ctx2".to_owned(),
            user_name: "u2".to_owned(),
            common_name: "admin-two".to_owned(),
            ..AdminKubeconfigOptions::default()
        },
        &clock,
    )
    .expect("kc2");

    use base64::engine::general_purpose::STANDARD as B64_STD;
    let multi_yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: \"ctx1\"\n\
         clusters:\n\
         - name: \"c1\"\n  cluster:\n    server: \"https://cluster1.example:6443\"\n    certificate-authority-data: {}\n\
         - name: \"c2\"\n  cluster:\n    server: \"https://cluster2.example:6443\"\n    certificate-authority-data: {}\n\
         contexts:\n\
         - name: \"ctx1\"\n  context:\n    cluster: \"c1\"\n    user: \"u1\"\n\
         - name: \"ctx2\"\n  context:\n    cluster: \"c2\"\n    user: \"u2\"\n\
         users:\n\
         - name: \"u1\"\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n\
         - name: \"u2\"\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
        B64_STD.encode(kc1.ca_cert_pem.as_bytes()),
        B64_STD.encode(kc2.ca_cert_pem.as_bytes()),
        B64_STD.encode(kc1.client_cert_pem.as_bytes()),
        B64_STD.encode(kc1.client_key_pem.as_bytes()),
        B64_STD.encode(kc2.client_cert_pem.as_bytes()),
        B64_STD.encode(kc2.client_key_pem.as_bytes()),
    );
    let resolved = AdminKubeconfig::parse_yaml(&multi_yaml).expect("parse multi-context");
    assert_eq!(resolved.context_name, "ctx1");
    assert_eq!(resolved.cluster_name, "c1");
    assert_eq!(resolved.user_name, "u1");
    assert_eq!(resolved.server_url, "https://cluster1.example:6443");
    let ident = resolved.verify(&clock).expect("verify ctx1");
    assert_eq!(ident.username, "admin-one");

    // 3. OIDC discovery URL validation & explicit jwks_uri (P2 #17)!
    for bad_iss in [
        "http://insecure.example.com",
        "https://example.com?query=1",
        "https://example.com#frag",
        "https://",
        "https://user@example.com",
    ] {
        assert!(
            OidcDiscoveryDocument::for_issuer(bad_iss).is_err(),
            "bad issuer should be rejected: {bad_iss}"
        );
    }

    // Path-prefixed issuer derives jwks_uri cleanly from serving origin.
    let prefixed = OidcDiscoveryDocument::for_issuer("https://issuer.example.com/clusters/prod")
        .expect("path-prefixed issuer");
    assert_eq!(prefixed.issuer, "https://issuer.example.com/clusters/prod");
    assert_eq!(
        prefixed.jwks_uri,
        "https://issuer.example.com/openid/v1/jwks"
    );

    // Explicit jwks_uri preserved via ServiceAccountTokenAuthenticator::with_jwks_uri.
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn =
        ServiceAccountTokenAuthenticator::new("https://issuer.example.com/clusters/prod", ring)
            .expect("SA authn")
            .with_jwks_uri("https://keys.example.com/custom/jwks.json")
            .expect("explicit jwks_uri");
    authn
        .set_external_address("[2001:db8::1]:6443")
        .expect("external address");
    let disc = authn.oidc_discovery().expect("discovery");
    assert_eq!(disc.issuer, "https://issuer.example.com/clusters/prod");
    assert_eq!(disc.jwks_uri, "https://keys.example.com/custom/jwks.json");
}

// ============================================================================
// 5c. R3 Review Polish Regression Tests (1 P1 + 6 P2)
// ============================================================================

#[test]
fn r3_p1_verify_pod_service_account_name_enforced() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let store = InMemoryBoundObjectStore::new();
    store.insert(BoundObjectKind::ServiceAccount, "prod", "sa-a", "sa-a-uid");
    store.insert(BoundObjectKind::ServiceAccount, "prod", "sa-b", "sa-b-uid");

    // Sign a token claiming `sa-a` bound to Pod `p` (uid = "pod-uid-1").
    let issued = authn
        .issue_token(
            &IssueTokenParams::new("prod", "sa-a", "sa-a-uid")
                .with_pod(ObjectRef::new("p", "pod-uid-1")),
            &clock,
        )
        .expect("issue pod-bound token");

    // 1. Live Pod has matching UID, but belongs to `sa-b` -> MUST REJECT!
    store.insert_pod("prod", "p", "pod-uid-1", "sa-b", None);
    let err = authn
        .verify_token(&issued.token, &[], &store, &clock)
        .expect_err("Pod belonging to sa-b must reject token claiming sa-a");
    assert_eq!(err.kind(), AuthErrorKind::RevokedBoundObject);

    // 2. Live Pod has matching UID, but `service_account_name` is None -> MUST REJECT!
    store.insert(BoundObjectKind::Pod, "prod", "p", "pod-uid-1");
    let err = authn
        .verify_token(&issued.token, &[], &store, &clock)
        .expect_err("Pod with missing service_account_name must reject token");
    assert_eq!(err.kind(), AuthErrorKind::RevokedBoundObject);

    // 3. Live Pod has matching UID AND `service_account_name == Some("sa-a")` -> SUCCEEDS!
    store.insert_pod("prod", "p", "pod-uid-1", "sa-a", None);
    let verified = authn
        .verify_token(&issued.token, &[], &store, &clock)
        .expect("matching Pod SA name and UID must verify");
    assert_eq!(
        verified.identity.username,
        "system:serviceaccount:prod:sa-a"
    );
}

#[test]
fn r3_p2_pod_bound_node_metadata_without_uid_and_direct_node_uid_required() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("k");
    let kid = key.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key.pkcs8_der().to_vec()),
            Some(kid.clone()),
        )
        .expect("clone key"),
    ));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let store = InMemoryBoundObjectStore::new();
    store.insert(
        BoundObjectKind::ServiceAccount,
        "apps",
        "web-sa",
        "sa-uid-1",
    );
    // Scheduled Pod on `worker-no-uid`, whose Node is absent from `store` and has no node_uid.
    store.insert_pod(
        "apps",
        "web-pod",
        "pod-uid-1",
        "web-sa",
        Some(("worker-no-uid", None)),
    );

    // 1. TokenRequest for that Pod retains `node: { name: "worker-no-uid" }` (omitting `uid`).
    let mut req = TokenRequest::default();
    req.spec.bound_object_ref = Some(Box::new(BoundObjectReference {
        kind: "Pod".to_owned(),
        api_version: "v1".to_owned(),
        name: "web-pod".to_owned(),
        uid: String::new(),
    }));
    let resp = authn
        .handle_token_request(&req, "apps", "web-sa", &store, &clock)
        .expect("TokenRequest succeeds even without Node UID");

    let payload_b64 = resp
        .status
        .token
        .split('.')
        .nth(1)
        .expect("payload segment");
    let payload_str =
        String::from_utf8(B64URL.decode(payload_b64.as_bytes()).expect("b64")).expect("utf8");
    assert!(
        payload_str.contains(r#""node":{"name":"worker-no-uid"}"#),
        "node claim must retain name and omit uid, got: {payload_str}"
    );

    let verified = authn
        .verify_token(&resp.status.token, &[], &store, &clock)
        .expect("Pod-bound token with name-only node verifies cleanly");
    assert_eq!(
        verified.identity.extra.get(EXTRA_NODE_NAME),
        Some(&vec!["worker-no-uid".to_owned()])
    );
    assert_eq!(
        verified.identity.extra.get(EXTRA_NODE_UID),
        None,
        "EXTRA_NODE_UID must be omitted when node.uid is absent"
    );

    // 2. Upstream Pod-bound token with `{ "name": "node-1" }` verifies cleanly.
    let hdr = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT"}}"#);
    let upstream_pod_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:apps:web-sa","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"apps","serviceaccount":{{"name":"web-sa","uid":"sa-uid-1"}},"pod":{{"name":"web-pod","uid":"pod-uid-1"}},"node":{{"name":"node-1"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );
    let upstream_pod_tok = sign_raw_jwt(&key, &hdr, &upstream_pod_payload);
    let verified_upstream = authn
        .verify_token(&upstream_pod_tok, &[], &store, &clock)
        .expect("upstream Pod-bound token with name-only node must verify");
    assert_eq!(
        verified_upstream.identity.extra.get(EXTRA_NODE_NAME),
        Some(&vec!["node-1".to_owned()])
    );
    assert_eq!(verified_upstream.identity.extra.get(EXTRA_NODE_UID), None);

    // 3. Direct Node binding (NO pod) without node.uid MUST be rejected at both issuance and verify!
    assert_eq!(
        authn
            .issue_token(
                &IssueTokenParams::new("apps", "web-sa", "sa-uid-1")
                    .with_node(NodeRef::name_only("node-1")),
                &clock,
            )
            .expect_err("direct Node binding without uid must fail at issuance")
            .kind(),
        AuthErrorKind::InvalidArgument
    );

    let direct_node_no_uid_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:apps:web-sa","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"apps","serviceaccount":{{"name":"web-sa","uid":"sa-uid-1"}},"node":{{"name":"node-1"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );
    let direct_node_no_uid_tok = sign_raw_jwt(&key, &hdr, &direct_node_no_uid_payload);
    assert_eq!(
        authn
            .verify_token(&direct_node_no_uid_tok, &[], &store, &clock)
            .expect_err("direct Node-bound token omitting uid must be rejected")
            .kind(),
        AuthErrorKind::InvalidToken
    );
}

#[test]
fn r3_p2_kubeconfig_indentation_aware_extensions_lists() {
    let clock = FixedClock::new(BASE_TIME);
    let ca1 = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca1");
    let ca2 = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca2");

    let kc1 = AdminKubeconfig::generate_with_options(
        &ca1,
        "https://prod.example:6443",
        &AdminKubeconfigOptions {
            cluster_name: "prod-cluster".to_owned(),
            context_name: "prod-ctx".to_owned(),
            user_name: "prod-user".to_owned(),
            common_name: "prod-admin".to_owned(),
            ..AdminKubeconfigOptions::default()
        },
        &clock,
    )
    .expect("kc1");
    let kc2 = AdminKubeconfig::generate_with_options(
        &ca2,
        "https://staging.example:6443",
        &AdminKubeconfigOptions {
            cluster_name: "staging-cluster".to_owned(),
            context_name: "staging-ctx".to_owned(),
            user_name: "staging-user".to_owned(),
            common_name: "staging-admin".to_owned(),
            ..AdminKubeconfigOptions::default()
        },
        &clock,
    )
    .expect("kc2");

    use base64::engine::general_purpose::STANDARD as B64_STD;
    // Active context has nested `extensions:` lists BOTH before and after `cluster:`/`user:`,
    // and cluster/user entries also have nested lists with decoy `name`/`server`/`cluster`/`user` keys!
    let yaml_with_extensions = format!(
        r#"apiVersion: v1
kind: Config
current-context: "prod-ctx"
clusters:
- name: "prod-cluster"
  cluster:
    extensions:
    - name: "cluster-ext"
      extension:
        name: "decoy-cluster-name"
        server: "https://evil.example:6443"
    server: "https://prod.example:6443"
    certificate-authority-data: {ca1_b64}
- name: "staging-cluster"
  cluster:
    server: "https://staging.example:6443"
    certificate-authority-data: {ca2_b64}
contexts:
- name: "prod-ctx"
  context:
    extensions:
    - name: "ext-before"
      extension:
        name: "decoy-ctx"
        cluster: "staging-cluster"
        user: "staging-user"
    cluster: "prod-cluster"
    user: "prod-user"
    extensions:
    - name: "ext-after"
      extension:
        name: "decoy-ctx-2"
        cluster: "staging-cluster"
        user: "staging-user"
- name: "staging-ctx"
  context:
    cluster: "staging-cluster"
    user: "staging-user"
users:
- name: "prod-user"
  user:
    extensions:
    - name: "user-ext"
      extension:
        name: "decoy-user"
    client-certificate-data: {cert1_b64}
    client-key-data: {key1_b64}
- name: "staging-user"
  user:
    client-certificate-data: {cert2_b64}
    client-key-data: {key2_b64}
"#,
        ca1_b64 = B64_STD.encode(kc1.ca_cert_pem.as_bytes()),
        ca2_b64 = B64_STD.encode(kc2.ca_cert_pem.as_bytes()),
        cert1_b64 = B64_STD.encode(kc1.client_cert_pem.as_bytes()),
        key1_b64 = B64_STD.encode(kc1.client_key_pem.as_bytes()),
        cert2_b64 = B64_STD.encode(kc2.client_cert_pem.as_bytes()),
        key2_b64 = B64_STD.encode(kc2.client_key_pem.as_bytes()),
    );

    let parsed = AdminKubeconfig::parse_yaml(&yaml_with_extensions)
        .expect("kubeconfig with nested extensions must parse cleanly");
    assert_eq!(parsed.context_name, "prod-ctx");
    assert_eq!(parsed.cluster_name, "prod-cluster");
    assert_eq!(parsed.user_name, "prod-user");
    assert_eq!(parsed.server_url, "https://prod.example:6443");
    let ident = parsed.verify(&clock).expect("verify prod-ctx");
    assert_eq!(ident.username, "prod-admin");
}

#[test]
fn r3_p2_kubeconfig_indented_kubectl_view_extensions() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca");
    let kc = AdminKubeconfig::generate_with_options(
        &ca,
        "https://prod.example:6443",
        &AdminKubeconfigOptions {
            cluster_name: "prod-cluster".to_owned(),
            context_name: "prod-ctx".to_owned(),
            user_name: "prod-user".to_owned(),
            common_name: "prod-admin".to_owned(),
            ..AdminKubeconfigOptions::default()
        },
        &clock,
    )
    .expect("kc");

    use base64::engine::general_purpose::STANDARD as B64_STD;
    // 2-space indented sequence items with `context:` preceding `name:` (kubectl view style).
    let indented_yaml = format!(
        r#"apiVersion: v1
kind: Config
current-context: prod-ctx
clusters:
  - cluster:
      certificate-authority-data: {ca_b64}
      server: https://prod.example:6443
    name: prod-cluster
contexts:
  - context:
      extensions:
        - name: nested-indented
          extension:
            cluster: wrong
            user: wrong
      cluster: prod-cluster
      user: prod-user
    name: prod-ctx
users:
  - name: prod-user
    user:
      client-certificate-data: {cert_b64}
      client-key-data: {key_b64}
"#,
        ca_b64 = B64_STD.encode(kc.ca_cert_pem.as_bytes()),
        cert_b64 = B64_STD.encode(kc.client_cert_pem.as_bytes()),
        key_b64 = B64_STD.encode(kc.client_key_pem.as_bytes()),
    );
    let parsed_indented = AdminKubeconfig::parse_yaml(&indented_yaml)
        .expect("2-space indented kubeconfig with extensions must parse");
    assert_eq!(parsed_indented.context_name, "prod-ctx");
    assert_eq!(parsed_indented.cluster_name, "prod-cluster");
    assert_eq!(parsed_indented.user_name, "prod-user");
    assert_eq!(
        parsed_indented.verify(&clock).expect("verify").username,
        "prod-admin"
    );
}

#[test]
fn r3_p2_ca_load_or_bootstrap_succeeds_in_readonly_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::new(BASE_TIME);

    let ca1 = ClusterCa::load_or_bootstrap(dir.path(), &CaBootstrapConfig::default(), &clock)
        .expect("initial bootstrap");

    // Remove ca.lock if present so we can verify load_or_bootstrap does NOT recreate it.
    let lock_path = dir.path().join("ca.lock");
    if lock_path.exists() {
        std::fs::remove_file(&lock_path).expect("remove ca.lock");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir.path().join("ca.crt"),
            std::fs::Permissions::from_mode(0o444),
        )
        .expect("chmod ca.crt 0444");
        std::fs::set_permissions(
            dir.path().join("ca.key"),
            std::fs::Permissions::from_mode(0o400),
        )
        .expect("chmod ca.key 0400");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .expect("chmod dir 0555");
    }

    let load_res = ClusterCa::load_or_bootstrap(dir.path(), &CaBootstrapConfig::default(), &clock);
    let lock_created = lock_path.exists();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // Restore writable permissions so tempfile::TempDir cleans up cleanly.
        drop(std::fs::set_permissions(
            dir.path(),
            std::fs::Permissions::from_mode(0o755),
        ));
        drop(std::fs::set_permissions(
            dir.path().join("ca.crt"),
            std::fs::Permissions::from_mode(0o644),
        ));
        drop(std::fs::set_permissions(
            dir.path().join("ca.key"),
            std::fs::Permissions::from_mode(0o600),
        ));
    }

    let ca2 = load_res.expect("read-only CA directory must load without acquiring write lock");
    assert!(
        !lock_created,
        "load_or_bootstrap must not open/create ca.lock when CA already exists"
    );
    assert_eq!(ca1.cert_der(), ca2.cert_der());
    assert_eq!(ca1.key_pkcs8_der(), ca2.key_pkcs8_der());
}

#[test]
fn r3_p2_jwt_rejects_crit_null_and_empty_array() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("k");
    let kid = key.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key.pkcs8_der().to_vec()),
            Some(kid.clone()),
        )
        .expect("clone key"),
    ));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let valid_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:default:app","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"default","serviceaccount":{{"name":"app","uid":"u1"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );

    for bad_hdr in [
        format!(r#"{{"alg":"ES256","kid":"{kid}","crit":null}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","crit":[]}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT","crit":null}}"#),
    ] {
        let tok = sign_raw_jwt(&key, &bad_hdr, &valid_payload);
        assert_eq!(
            authn
                .verify_token(&tok, &[], &AllowAllBoundObjects, &clock)
                .expect_err(&format!("header {bad_hdr} must be rejected"))
                .kind(),
            AuthErrorKind::InvalidToken
        );
    }
}

#[test]
fn r3_p2_oidc_strict_ipv6_port_and_hostname_validation() {
    // Invalid IPv6 literals, invalid ports, and invalid hostnames MUST be rejected.
    for bad_url in [
        "https://[invalid]/keys",
        "https://[]/keys",
        "https://[2001:db8::1]:0/keys",
        "https://[2001:db8::1]:65536/keys",
        "https://[2001:db8::1]:+443/keys",
        "https://[2001:db8::1]extra/keys",
        "https://example.com:0/keys",
        "https://example.com:+443/keys",
        "https://bad$host.example/keys",
        "https://-leading-dash.example/keys",
        "https://trailing-dash-.example/keys",
        "https://empty..label.example/keys",
        "https://bad]bracket.example/keys",
    ] {
        assert!(
            OidcDiscoveryDocument::for_issuer(bad_url).is_err(),
            "bad issuer URL should be rejected: {bad_url}"
        );
        assert!(
            OidcDiscoveryDocument::for_issuer_with_jwks_uri(ISSUER, bad_url).is_err(),
            "bad jwks_uri URL should be rejected: {bad_url}"
        );
    }

    // Valid IPv6 literals with/without port MUST be accepted!
    let ipv6_disc = OidcDiscoveryDocument::for_issuer("https://[2001:db8::1]:8443/keys")
        .expect("valid bracketed IPv6 issuer with port must be accepted");
    assert_eq!(ipv6_disc.issuer, "https://[2001:db8::1]:8443/keys");
    assert_eq!(
        ipv6_disc.jwks_uri,
        "https://[2001:db8::1]:8443/openid/v1/jwks"
    );

    let ipv6_jwks =
        OidcDiscoveryDocument::for_issuer_with_jwks_uri(ISSUER, "https://[2001:db8::1]:8443/keys")
            .expect("valid bracketed IPv6 jwks_uri with port must be accepted");
    assert_eq!(ipv6_jwks.jwks_uri, "https://[2001:db8::1]:8443/keys");

    let loopback_v6 = OidcDiscoveryDocument::for_issuer("https://[::1]/cluster")
        .expect("valid loopback IPv6 issuer must be accepted");
    assert_eq!(loopback_v6.jwks_uri, "https://[::1]/openid/v1/jwks");
}

#[test]
fn r4_p2_kubeconfig_anchored_extensions_cannot_overwrite_payload_fields() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca");
    let kc = AdminKubeconfig::generate_with_options(
        &ca,
        "https://real.example:6443",
        &AdminKubeconfigOptions {
            cluster_name: "prod-cluster".to_owned(),
            context_name: "prod-ctx".to_owned(),
            user_name: "prod-user".to_owned(),
            common_name: "prod-admin".to_owned(),
            ..AdminKubeconfigOptions::default()
        },
        &clock,
    )
    .expect("kc");

    use base64::engine::general_purpose::STANDARD as B64_STD;
    // Anchored `extensions: &extras` AFTER real `server:`/`cluster:`/`user:` containing
    // nested `server: https://attacker.example` and decoy `cluster:`/`user:` must NEVER
    // overwrite the enclosing payload's direct child fields!
    let yaml_with_anchored_extensions = format!(
        r#"apiVersion: v1
kind: Config
current-context: "prod-ctx"
clusters:
- name: "prod-cluster"
  cluster:
    server: "https://real.example:6443"
    certificate-authority-data: {ca_b64}
    extensions: &extras
    - extension:
        server: "https://attacker.example"
        certificate-authority-data: "YWR2ZXJzYXJ5"
contexts:
- name: "prod-ctx"
  context:
    cluster: "prod-cluster"
    user: "prod-user"
    extensions: &ctx_extras
    - extension:
        cluster: "evil-cluster"
        user: "evil-user"
users:
- name: "prod-user"
  user:
    client-certificate-data: {cert_b64}
    client-key-data: {key_b64}
    extensions: &user_extras
    - extension:
        client-certificate-data: "YWR2ZXJzYXJ5"
        client-key-data: "YWR2ZXJzYXJ5"
"#,
        ca_b64 = B64_STD.encode(kc.ca_cert_pem.as_bytes()),
        cert_b64 = B64_STD.encode(kc.client_cert_pem.as_bytes()),
        key_b64 = B64_STD.encode(kc.client_key_pem.as_bytes()),
    );

    let parsed = AdminKubeconfig::parse_yaml(&yaml_with_anchored_extensions)
        .expect("kubeconfig with anchored extensions must parse cleanly");
    assert_eq!(parsed.server_url, "https://real.example:6443");
    assert_eq!(parsed.cluster_name, "prod-cluster");
    assert_eq!(parsed.context_name, "prod-ctx");
    assert_eq!(parsed.user_name, "prod-user");
    let ident = parsed.verify(&clock).expect("verify prod-ctx");
    assert_eq!(ident.username, "prod-admin");
}

#[test]
fn r4_p2_oidc_rejects_malformed_numeric_ipv4_hosts() {
    for bad_url in [
        "https://999.1.2.3/issuer",
        "https://127.0.0.256/keys",
        "https://1.2.3.4.5/issuer",
        "https://127.0.0.1./keys",
        "https://127.1/issuer",
        "https://2130706433/keys",
        "https://example.123/issuer",
    ] {
        assert!(
            OidcDiscoveryDocument::for_issuer(bad_url).is_err(),
            "malformed numeric host issuer must be rejected: {bad_url}"
        );
        assert!(
            OidcDiscoveryDocument::for_issuer_with_jwks_uri(ISSUER, bad_url).is_err(),
            "malformed numeric host jwks_uri must be rejected: {bad_url}"
        );
    }

    // Valid canonical IPv4 and alphanumeric DNS hosts remain accepted.
    let v4 = OidcDiscoveryDocument::for_issuer("https://127.0.0.1:6443/issuer")
        .expect("canonical IPv4 issuer must be accepted");
    assert_eq!(v4.jwks_uri, "https://127.0.0.1:6443/openid/v1/jwks");

    let numeric_subdomain =
        OidcDiscoveryDocument::for_issuer_with_jwks_uri(ISSUER, "https://123.example.com/keys")
            .expect("numeric non-TLD label must remain accepted");
    assert_eq!(numeric_subdomain.jwks_uri, "https://123.example.com/keys");
}

// ============================================================================
// 6. Proptest Fuzzing: Zero Panics on Arbitrary Malformed Inputs
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn fuzz_malformed_jwt_and_headers_never_panic(raw in ".*") {
        let clock = FixedClock::new(BASE_TIME);
        let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
        let sa = Arc::new(ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("sa"));
        let bs = Arc::new(BootstrapTokenAuthenticator::new(vec![
            BootstrapToken::new("abc123", "0123456789abcdef").expect("bs"),
        ]));
        let chain = AuthenticatorChain::new()
            .with_service_account(Arc::clone(&sa))
            .with_bootstrap(bs);

        drop(sa.verify_token(&raw, &[], &AllowAllBoundObjects, &clock));
        let review = TokenReview {
            spec: TokenReviewSpec {
                token: raw.clone(),
                audiences: Vec::new(),
            },
            ..TokenReview::default()
        };
        let rev = sa.handle_token_review(&review, &AllowAllBoundObjects, &clock);
        prop_assert!(!rev.status.authenticated);

        drop(parse_bearer_header(&raw));
        drop(BootstrapToken::parse(&raw));
        drop(AdminKubeconfig::parse_yaml(&raw));
        drop(decode_pem_all(&raw, "CERTIFICATE"));

        let req = AuthRequest {
            authorization_header: Some(&raw),
            ..AuthRequest::default()
        };
        let res = chain.authenticate(&req, &AllowAllBoundObjects, &clock);
        prop_assert!(res.is_err());
    }

    #[test]
    fn fuzz_malformed_der_certs_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let clock = FixedClock::new(BASE_TIME);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("ca");
        let authn = X509Authenticator::new(
            CaBundle::from_single_der(ca.cert_der()).expect("bundle"),
        );

        drop(parse_certificate(&raw));
        let res = authn.authenticate_der(&raw, &[], &clock);
        prop_assert!(res.is_err());
    }
}

#[test]
fn token_review_sanitizes_internal_error_details() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("key");
    let ring = Arc::new(SigningKeyRing::new(key));
    let sa_authn = Arc::new(ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn"));
    let chain = AuthenticatorChain::new().with_service_account(Arc::clone(&sa_authn));

    // 1. Unknown kid must not leak the kid string or verifier details.
    let fake_hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(br#"{"alg":"ES256","kid":"internal-secret-kid-42","typ":"JWT"}"#);
    let fake_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{}");
    let fake_tok = format!("{fake_hdr}.{fake_payload}.AAAA");
    let review = TokenReview {
        spec: TokenReviewSpec {
            token: fake_tok,
            audiences: Vec::new(),
        },
        ..TokenReview::default()
    };

    for resp in [
        sa_authn.handle_token_review(&review, &AllowAllBoundObjects, &clock),
        chain.handle_token_review(&review, &AllowAllBoundObjects, &clock),
    ] {
        assert!(!resp.status.authenticated);
        assert_eq!(resp.status.error, "token authentication failed");
        assert!(!resp.status.error.contains("internal-secret-kid-42"));
        assert!(!resp.status.error.contains("kid"));
    }

    // 2. Revoked bound ServiceAccount must not leak SA namespace/name/UID.
    let params = IssueTokenParams::new("prod-ns", "billing-sa", "sensitive-sa-uid-999");
    let issued = sa_authn.issue_token(&params, &clock).expect("issue");
    let empty_store = InMemoryBoundObjectStore::new();
    let revoked_review = TokenReview {
        spec: TokenReviewSpec {
            token: issued.token,
            audiences: Vec::new(),
        },
        ..TokenReview::default()
    };
    for resp in [
        sa_authn.handle_token_review(&revoked_review, &empty_store, &clock),
        chain.handle_token_review(&revoked_review, &empty_store, &clock),
    ] {
        assert!(!resp.status.authenticated);
        assert_eq!(resp.status.error, "token authentication failed");
        assert!(!resp.status.error.contains("sensitive-sa-uid-999"));
        assert!(!resp.status.error.contains("billing-sa"));
    }
}

// ============================================================================
// Audit round 2 DO1: ServiceAccount issuer discovery parity with upstream
// ============================================================================

/// A fixed P-256 key. Its expected `kid` was computed independently with
/// `openssl pkey -pubout -outform DER | openssl dgst -sha256 -binary |
/// base64url` (upstream `keyIDFromPublicKey`, `pkg/serviceaccount/jwt.go:102`).
const KAT_SA_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgP0/XYlvn58/4sJcD
EsKT6t6N+B3+DOntzrlzSeqVfBOhRANCAAQZmfLP8/hxxviAtGGGEALrPhLhRZgj
E90PVJlQwi3nj55hM6KwHjDS0Jv5sArrrdnW3YLMW30T9pe4SNajthlW
-----END PRIVATE KEY-----
";
const KAT_SA_KID: &str = "48587pBXCsWzKDYp_GVfFza6L1TjgUxjHfcD4ikkTAk";
/// RustKube's previous (RFC 7638 thumbprint) `kid` of the same key.
const KAT_SA_LEGACY_KID: &str = "uZcceHJZCAVU5XhUi_U29oUhGbUyIpqcLwJvPJl3dpg";

#[test]
fn do1_sa_kid_is_upstream_spki_sha256_and_matches_jwks() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::from_pem(KAT_SA_KEY_PEM, None).expect("kat key");
    assert_eq!(key.kid(), KAT_SA_KID, "kid = b64url(sha256(PKIX DER))");
    assert_eq!(key.verification_key().jwk_thumbprint(), KAT_SA_LEGACY_KID);
    assert_eq!(
        key_id_from_spki_der(b""),
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    );

    let vk = key.verification_key().clone();
    let ring = Arc::new(SigningKeyRing::new(key));
    // The pre-upgrade kid stays a verification-only alias.
    let legacy = VerificationKey::from_p256_coordinates(KAT_SA_LEGACY_KID, *vk.x(), *vk.y())
        .expect("legacy alias")
        .excluded_from_oidc_discovery();
    assert!(legacy.is_excluded_from_oidc_discovery());
    ring.add_verification_key(legacy).expect("add alias");

    let authn = ServiceAccountTokenAuthenticator::new("https://kubernetes.default.svc", ring)
        .expect("SA authn")
        .with_additional_issuers(vec!["https://old-issuer.example".to_owned()])
        .expect("extra issuers");
    let issued = authn
        .issue_token(&IssueTokenParams::new("ns", "sa", "sa-uid"), &clock)
        .expect("issue");
    assert_eq!(issued.kid, KAT_SA_KID);
    let header: serde_json::Value = serde_json::from_slice(
        &B64URL
            .decode(issued.token.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["kid"], KAT_SA_KID);

    // JWKS: exactly the published key, go-jose member order, upstream kid.
    let jwks_json = authn.jwks().to_json().expect("jwks json");
    assert_eq!(
        jwks_json,
        format!(
            r#"{{"keys":[{{"use":"sig","kty":"EC","kid":"{KAT_SA_KID}","crv":"P-256","alg":"ES256","x":"GZnyz_P4ccb4gLRhhhAC6z4S4UWYIxPdD1SZUMIt548","y":"nmEzorAeMNLQm_mwCuut2dbdgsxbfRP2l7hI1qO2GVY"}}]}}"#
        )
    );

    // Discovery: not installable without a JWKS URI or external address.
    assert!(authn.oidc_discovery().is_none());
    authn.set_external_address("127.0.0.1:6443").expect("addr");
    authn
        .set_external_address("127.0.0.1:6443")
        .expect("idempotent");
    assert!(authn.set_external_address("127.0.0.1:1").is_err());
    let disc = authn
        .oidc_discovery()
        .expect("discovery")
        .to_json()
        .unwrap();
    assert_eq!(
        disc,
        r#"{"issuer":"https://kubernetes.default.svc","jwks_uri":"https://127.0.0.1:6443/openid/v1/jwks","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"]}"#
    );
    for bad in ["", "a/b:1", "h:1?x", "user@h:1", "h:0"] {
        let a = ServiceAccountTokenAuthenticator::new(
            ISSUER,
            Arc::new(SigningKeyRing::new(SigningKey::generate().unwrap())),
        )
        .unwrap();
        assert!(a.set_external_address(bad).is_err(), "{bad:?}");
    }

    // A token signed under the legacy kid (minted before the upgrade) and
    // one carrying a second accepted issuer both verify.
    let relabeled = SigningKey::from_pem(KAT_SA_KEY_PEM, Some(KAT_SA_LEGACY_KID.to_owned()))
        .expect("relabeled");
    let old_ring = Arc::new(SigningKeyRing::new(relabeled));
    for iss in [
        "https://kubernetes.default.svc",
        "https://old-issuer.example",
    ] {
        let old = ServiceAccountTokenAuthenticator::new(iss, Arc::clone(&old_ring)).unwrap();
        let tok = old
            .issue_token(
                &IssueTokenParams::new("ns", "sa", "sa-uid")
                    .with_audiences(vec!["https://kubernetes.default.svc".to_owned()]),
                &clock,
            )
            .unwrap();
        let v = authn
            .verify_token(&tok.token, &[], &AllowAllBoundObjects, &clock)
            .unwrap_or_else(|e| panic!("{iss}: {e}"));
        assert_eq!(v.kid, KAT_SA_LEGACY_KID);
    }
    let foreign = ServiceAccountTokenAuthenticator::new("https://evil.example", old_ring).unwrap();
    let tok = foreign
        .issue_token(
            &IssueTokenParams::new("ns", "sa", "sa-uid")
                .with_audiences(vec!["https://kubernetes.default.svc".to_owned()]),
            &clock,
        )
        .unwrap();
    assert!(
        authn
            .verify_token(&tok.token, &[], &AllowAllBoundObjects, &clock)
            .is_err()
    );
}

/// Audit round 2 DO1 review P0-2(a): a token without a `kid` header (omitted
/// or empty) is tried against all trusted verification keys, matching upstream
/// `staticPublicKeysGetter.GetPublicKeys` (`pkg/serviceaccount/jwt.go:315, :366`).
/// Unknown non-empty `kid`s and untrusted signatures remain rejected.
#[test]
fn do1_p0_2a_missing_kid_tries_all_trusted_keys() {
    let clock = FixedClock::new(BASE_TIME);
    let key1 = SigningKey::generate().expect("k1");
    let key2 = SigningKey::generate().expect("k2");
    let untrusted = SigningKey::generate().expect("untrusted");
    let k1_kid = key1.kid().to_owned();
    let k2_kid = key2.kid().to_owned();

    let ring = Arc::new(SigningKeyRing::new(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key1.pkcs8_der().to_vec()),
            Some(k1_kid.clone()),
        )
        .expect("clone k1"),
    ));
    ring.rotate_signing_key(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key2.pkcs8_der().to_vec()),
            Some(k2_kid.clone()),
        )
        .expect("clone k2"),
    )
    .expect("rotate k2");
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn");

    let payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:ns:sa","aud":["{ISSUER}"],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"ns","serviceaccount":{{"name":"sa","uid":"sa-uid"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );

    // Omitted `kid` signed with either key1 (inactive retained) or key2 (active) verifies.
    for (k, expected_kid) in [(&key1, &k1_kid), (&key2, &k2_kid)] {
        for hdr in [
            r#"{"alg":"ES256","typ":"JWT"}"#,
            r#"{"alg":"ES256","kid":""}"#,
        ] {
            let tok = sign_raw_jwt(k, hdr, &payload);
            let verified = authn
                .verify_token(&tok, &[], &AllowAllBoundObjects, &clock)
                .unwrap_or_else(|e| panic!("missing/empty kid for {expected_kid}: {e}"));
            assert_eq!(verified.kid, *expected_kid);
            assert_eq!(verified.identity.username, "system:serviceaccount:ns:sa");
        }
    }

    // Missing `kid` signed with an untrusted key is rejected.
    let bad_sig = sign_raw_jwt(&untrusted, r#"{"alg":"ES256"}"#, &payload);
    assert_eq!(
        authn
            .verify_token(&bad_sig, &[], &AllowAllBoundObjects, &clock)
            .expect_err("untrusted signature without kid must fail")
            .kind(),
        AuthErrorKind::InvalidToken
    );

    // Unknown non-empty `kid` (even when signed by a trusted key) MUST fail closed.
    let wrong_kid = sign_raw_jwt(&key2, r#"{"alg":"ES256","kid":"wrong-kid"}"#, &payload);
    assert_eq!(
        authn
            .verify_token(&wrong_kid, &[], &AllowAllBoundObjects, &clock)
            .expect_err("unknown non-empty kid must fail")
            .kind(),
        AuthErrorKind::UnknownKeyId
    );
}

/// Audit round 2 DO1 review P0-2(b): a token with an empty (or omitted) `aud`
/// receives the authenticator's implicit default API audiences, matching
/// upstream `pkg/serviceaccount/jwt.go:388-394`.
#[test]
fn do1_p0_2b_empty_aud_receives_implicit_api_audiences() {
    let clock = FixedClock::new(BASE_TIME);
    let key = SigningKey::generate().expect("k");
    let kid = key.kid().to_owned();
    let ring = Arc::new(SigningKeyRing::new(
        SigningKey::from_pkcs8_der(
            zeroize::Zeroizing::new(key.pkcs8_der().to_vec()),
            Some(kid.clone()),
        )
        .expect("clone k"),
    ));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring)
        .expect("SA authn")
        .with_default_audiences(vec![
            ISSUER.to_owned(),
            "https://api-alt.example".to_owned(),
        ])
        .expect("default auds");
    let hdr = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT"}}"#);

    let empty_aud_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:ns:sa","aud":[],"exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"ns","serviceaccount":{{"name":"sa","uid":"sa-uid"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );
    let omitted_aud_payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"system:serviceaccount:ns:sa","exp":{},"nbf":{},"iat":{},"kubernetes.io":{{"namespace":"ns","serviceaccount":{{"name":"sa","uid":"sa-uid"}}}}}}"#,
        BASE_TIME + 600,
        BASE_TIME,
        BASE_TIME
    );

    for payload in [&empty_aud_payload, &omitted_aud_payload] {
        let tok = sign_raw_jwt(&key, &hdr, payload);
        // Default request receives all implicit API audiences.
        let v = authn
            .verify_token(&tok, &[], &AllowAllBoundObjects, &clock)
            .expect("empty/omitted aud must verify against implicit audiences");
        assert_eq!(
            v.matched_audiences,
            vec![ISSUER.to_owned(), "https://api-alt.example".to_owned()]
        );
        // Requesting one of the implicit audiences succeeds.
        let v2 = authn
            .verify_token(
                &tok,
                &["https://api-alt.example"],
                &AllowAllBoundObjects,
                &clock,
            )
            .expect("implicit audience intersection must succeed");
        assert_eq!(v2.matched_audiences, vec!["https://api-alt.example"]);
        // Requesting a non-implicit audience fails.
        assert_eq!(
            authn
                .verify_token(
                    &tok,
                    &["https://foreign.example"],
                    &AllowAllBoundObjects,
                    &clock
                )
                .expect_err("non-implicit audience must fail")
                .kind(),
            AuthErrorKind::InvalidAudience
        );
    }
}

/// Audit round 2 DO1 review P2-a: `TokenReview` `status.audiences` preserves
/// requested-audience order (upstream `authenticator.Audiences.Intersect`,
/// `pkg/serviceaccount/jwt.go:402`, `authenticator/audiences.go:55`).
#[test]
fn do1_p2a_token_review_audiences_follow_request_order() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));
    let authn = ServiceAccountTokenAuthenticator::new(ISSUER, ring)
        .expect("SA authn")
        .with_default_audiences(vec![
            "aud-c".to_owned(),
            "aud-a".to_owned(),
            "aud-b".to_owned(),
        ])
        .expect("defaults");
    let issued = authn
        .issue_token(
            &IssueTokenParams::new("ns", "sa", "sa-uid").with_audiences(vec![
                "aud-a".to_owned(),
                "aud-b".to_owned(),
                "aud-c".to_owned(),
            ]),
            &clock,
        )
        .expect("issue");

    // Explicit TokenReview audiences: returned in request order, not token order.
    let review = TokenReview {
        spec: TokenReviewSpec {
            token: issued.token.clone(),
            audiences: vec![
                "aud-c".to_owned(),
                "aud-missing".to_owned(),
                "aud-a".to_owned(),
            ],
        },
        ..TokenReview::default()
    };
    let resp = authn.handle_token_review(&review, &AllowAllBoundObjects, &clock);
    assert!(resp.status.authenticated);
    assert_eq!(
        resp.status.audiences,
        vec!["aud-c".to_owned(), "aud-a".to_owned()]
    );

    // Empty TokenReview audiences: intersects in default_audiences order.
    let default_review = TokenReview {
        spec: TokenReviewSpec {
            token: issued.token,
            audiences: Vec::new(),
        },
        ..TokenReview::default()
    };
    let resp_def = authn.handle_token_review(&default_review, &AllowAllBoundObjects, &clock);
    assert!(resp_def.status.authenticated);
    assert_eq!(
        resp_def.status.audiences,
        vec!["aud-c".to_owned(), "aud-a".to_owned(), "aud-b".to_owned()]
    );
}

/// Audit round 2 DO1 review P1-1 & P1-2: non-URL issuers (`legacy-cluster`)
/// issue and verify tokens while disabling OIDC discovery; unparseable URL
/// additional issuers (`https://old.example/%ZZ`) fail validation; empty
/// `jwks_uri` derives from external address, fragments (`#v1`) are allowed,
/// and `http://` stays rejected.
#[test]
fn do1_p1_1_and_p1_2_issuer_and_jwks_uri_validation() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("k")));

    // Non-URL issuer works for token mint/verify, but disables OIDC discovery.
    let legacy = ServiceAccountTokenAuthenticator::new("legacy-cluster", Arc::clone(&ring))
        .expect("non-URL issuer must be accepted");
    legacy
        .set_external_address("127.0.0.1:6443")
        .expect("ext addr");
    assert!(
        legacy.oidc_discovery().is_none(),
        "non-URL issuer must not publish OIDC discovery"
    );
    let tok = legacy
        .issue_token(&IssueTokenParams::new("ns", "sa", "uid-1"), &clock)
        .expect("mint for legacy-cluster");
    assert_eq!(tok.claims.iss, "legacy-cluster");
    let v = legacy
        .verify_token(&tok.token, &[], &AllowAllBoundObjects, &clock)
        .expect("verify for legacy-cluster");
    assert_eq!(v.claims.iss, "legacy-cluster");

    // Unparseable URL issuers (primary or additional) are rejected.
    for bad in [
        "",
        "https://old.example/%ZZ",
        "https://old.example/%2",
        "://no-scheme",
        "https://host:notaport/x",
        "bad scheme:foo",
    ] {
        assert!(
            ServiceAccountTokenAuthenticator::new(bad, Arc::clone(&ring)).is_err(),
            "primary issuer {bad:?} must fail"
        );
        let base = ServiceAccountTokenAuthenticator::new(ISSUER, Arc::clone(&ring)).unwrap();
        assert!(
            base.with_additional_issuers(vec![bad.to_owned()]).is_err(),
            "additional issuer {bad:?} must fail"
        );
    }

    // Duplicate issuer rejected.
    let dup = ServiceAccountTokenAuthenticator::new(ISSUER, Arc::clone(&ring)).unwrap();
    assert!(
        dup.with_additional_issuers(vec![ISSUER.to_owned()])
            .is_err()
    );

    // P1-2: empty jwks_uri clears override (derives from external address);
    // fragment (#v1) allowed; http:// rejected.
    let derived = ServiceAccountTokenAuthenticator::new(ISSUER, Arc::clone(&ring))
        .unwrap()
        .with_jwks_uri("")
        .expect("empty jwks_uri means derive");
    assert!(!derived.has_explicit_jwks_uri());
    derived
        .set_external_address("127.0.0.1:6443")
        .expect("ext addr");
    assert_eq!(
        derived.oidc_discovery().unwrap().jwks_uri,
        "https://127.0.0.1:6443/openid/v1/jwks"
    );

    let with_frag = ServiceAccountTokenAuthenticator::new(ISSUER, Arc::clone(&ring))
        .unwrap()
        .with_jwks_uri("https://keys.example/keys#v1")
        .expect("fragment in jwks_uri must be allowed");
    assert!(with_frag.has_explicit_jwks_uri());
    assert_eq!(
        with_frag.oidc_discovery().unwrap().jwks_uri,
        "https://keys.example/keys#v1"
    );
    assert!(
        OidcDiscoveryDocument::for_issuer_with_jwks_uri(ISSUER, "https://keys.example/keys#v1")
            .is_ok()
    );
    assert!(
        ServiceAccountTokenAuthenticator::new(ISSUER, ring)
            .unwrap()
            .with_jwks_uri("http://keys.example/keys")
            .is_err()
    );
}

// ============================================================================
// Per-connection X.509 memo (`X509ConnCache`)
// ============================================================================

fn short_ca(clock: &FixedClock) -> ClusterCa {
    ClusterCa::generate(&CaBootstrapConfig::default(), clock).expect("CA")
}

fn bundle_of(ca: &ClusterCa) -> CaBundle {
    CaBundle::from_single_der(ca.cert_der()).expect("bundle")
}

/// Repeated requests on one connection verify the chain once, return an
/// identity byte-identical to a fresh verification (incl. the
/// `X509SHA256=` credential id and whatever `finish` stamps), and a second
/// connection (its own cache) verifies again.
#[test]
fn x509_conn_cache_verifies_once_per_connection_with_identical_identity() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = short_ca(&clock);
    let leaf = ca
        .sign_leaf(
            &LeafCertSpec::client("alice", vec!["devs".to_owned()]).with_uid("alice-uid"),
            &clock,
        )
        .expect("leaf");
    let authn = X509Authenticator::new(bundle_of(&ca));
    let stamp = |mut id: Identity| {
        id.extra
            .insert("stamped".to_owned(), vec!["once".to_owned()]);
        id
    };
    let fresh = stamp(
        authn
            .authenticate_der(&leaf.cert_der, &[], &clock)
            .expect("fresh"),
    );
    assert!(
        fresh.extra[EXTRA_CREDENTIAL_ID]
            .iter()
            .any(|v| v.starts_with("X509SHA256=")),
        "{fresh:?}"
    );

    let conn = rk_authn::X509ConnCache::new();
    assert!(!conn.is_warm());
    let finishes = core::cell::Cell::new(0_u32);
    for _ in 0..5 {
        let id = authn
            .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| {
                finishes.set(finishes.get() + 1);
                stamp(id)
            })
            .expect("cached");
        assert_eq!(id, fresh);
        clock.advance(1);
    }
    assert_eq!(
        conn.full_verifications(),
        1,
        "one verification per connection"
    );
    assert_eq!(finishes.get(), 1, "finish runs once per verification");
    assert!(conn.is_warm());

    // A second connection never sees the first one's memo.
    let other = rk_authn::X509ConnCache::new();
    let id = authn
        .authenticate_der_cached(&other, &leaf.cert_der, &[], &clock, stamp)
        .expect("second connection");
    assert_eq!(id, fresh);
    assert_eq!(other.full_verifications(), 1);
    assert_eq!(conn.full_verifications(), 1);

    // A different chain presented through the same memo is never served
    // the memoized identity (defensive: the key is the exact chain bytes).
    let bob = ca
        .sign_leaf(&LeafCertSpec::client("bob", Vec::new()), &clock)
        .expect("bob");
    let id = authn
        .authenticate_der_cached(&conn, &bob.cert_der, &[], &clock, stamp)
        .expect("bob");
    assert_eq!(id.username, "bob");
    assert_eq!(conn.full_verifications(), 2);
}

/// The memo is bounded by the verified path's validity: an expired leaf
/// stops authenticating as soon as the clock passes `notAfter`, even with a
/// warm cache, and the failure clears the slot.
#[test]
fn x509_conn_cache_expired_leaf_fails_despite_warm_cache() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = short_ca(&clock);
    let leaf = ca
        .sign_leaf(
            &LeafCertSpec::client("alice", Vec::new())
                .with_validity_secs(60)
                .with_not_before_skew_secs(0),
            &clock,
        )
        .expect("leaf");
    let authn = X509Authenticator::new(bundle_of(&ca));
    let conn = rk_authn::X509ConnCache::new();
    authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .expect("warm");

    // Exactly at notAfter the certificate is still valid (inclusive bound).
    clock.set(leaf.not_after_unix);
    authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .expect("still valid at notAfter");
    assert_eq!(conn.full_verifications(), 1);

    clock.set(leaf.not_after_unix + 1);
    for n in 2..4 {
        let err = authn
            .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
            .unwrap_err();
        assert_eq!(err.kind(), AuthErrorKind::ExpiredToken, "{err}");
        assert_eq!(conn.full_verifications(), n, "expired => full re-verify");
        assert!(!conn.is_warm(), "failures are never memoized");
    }

    // Rewinding before notBefore is never served from a memo either.
    let conn = rk_authn::X509ConnCache::new();
    clock.set(BASE_TIME);
    authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .expect("warm again");
    clock.set(leaf.not_before_unix - 1);
    assert!(
        authn
            .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
            .is_err()
    );
    assert_eq!(conn.full_verifications(), 2);
}

/// `reload_ca_bundle` invalidates every warm memo: dropping the issuing CA
/// fails the next request; restoring it (a new bundle snapshot) verifies
/// afresh instead of trusting the old memo.
#[test]
fn x509_conn_cache_invalidated_by_ca_bundle_reload() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = short_ca(&clock);
    let other_ca = short_ca(&clock);
    let leaf = ca
        .sign_leaf(&LeafCertSpec::client("alice", Vec::new()), &clock)
        .expect("leaf");
    let authn = X509Authenticator::new(bundle_of(&ca));
    let conn = rk_authn::X509ConnCache::new();
    authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .expect("warm");
    assert_eq!(conn.full_verifications(), 1);

    authn.reload_ca_bundle(bundle_of(&other_ca));
    let err = authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .unwrap_err();
    assert_eq!(err.kind(), AuthErrorKind::InvalidCertificate, "{err}");
    assert_eq!(conn.full_verifications(), 2);
    assert!(!conn.is_warm());

    // Same trust, new snapshot: re-verified (pointer identity, not content).
    authn.reload_ca_bundle(bundle_of(&ca));
    authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .expect("restored");
    assert_eq!(conn.full_verifications(), 3);
    authn.reload_ca_bundle(bundle_of(&ca));
    authn
        .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
        .expect("re-verified against the new snapshot");
    assert_eq!(conn.full_verifications(), 4);
}

/// Failures are never memoized (an untrusted leaf re-verifies and fails on
/// every request), and a bundle carrying an out-of-window CA still memoizes
/// successes from the in-window issuer.
#[test]
fn x509_conn_cache_never_memoizes_failures_and_handles_mixed_window_bundles() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = short_ca(&clock);
    let rogue = short_ca(&clock);
    let rogue_leaf = rogue
        .sign_leaf(&LeafCertSpec::client("mallory", Vec::new()), &clock)
        .expect("rogue leaf");
    let authn = X509Authenticator::new(bundle_of(&ca));
    let conn = rk_authn::X509ConnCache::new();
    for n in 1..4 {
        assert!(
            authn
                .authenticate_der_cached(&conn, &rogue_leaf.cert_der, &[], &clock, |id| id)
                .is_err()
        );
        assert_eq!(conn.full_verifications(), n);
        assert!(!conn.is_warm());
    }

    let expired_ca = ClusterCa::generate(
        &CaBootstrapConfig {
            validity_secs: 60,
            not_before_skew_secs: 0,
            ..CaBootstrapConfig::default()
        },
        &FixedClock::new(BASE_TIME - 3600),
    )
    .expect("expired CA");
    let leaf = ca
        .sign_leaf(&LeafCertSpec::client("alice", Vec::new()), &clock)
        .expect("leaf");
    let mixed = X509Authenticator::new(
        CaBundle::from_der_certs(&[expired_ca.cert_der(), ca.cert_der()]).expect("bundle"),
    );
    let fresh = mixed
        .authenticate_der(&leaf.cert_der, &[], &clock)
        .expect("fresh");
    let conn = rk_authn::X509ConnCache::new();
    for _ in 0..3 {
        let id = mixed
            .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
            .expect("mixed bundle");
        assert_eq!(id, fresh);
    }
    assert_eq!(conn.full_verifications(), 1);
}

/// root -> intermediate -> leaf chains memoize too, keyed on the exact
/// presented chain (dropping the intermediate is a miss and fails).
#[test]
fn x509_conn_cache_intermediate_chain_keyed_on_presented_chain() {
    let clock = FixedClock::new(BASE_TIME);
    let root = short_ca(&clock);
    let inter = root
        .sign_intermediate_ca(
            &CaBootstrapConfig {
                common_name: "rustkube-intermediate".to_owned(),
                organization: None,
                ..CaBootstrapConfig::default()
            },
            &clock,
        )
        .expect("intermediate");
    let leaf = inter
        .sign_leaf(&LeafCertSpec::client("chained", Vec::new()), &clock)
        .expect("leaf");
    let authn = X509Authenticator::new(bundle_of(&root));
    let conn = rk_authn::X509ConnCache::new();
    let chain: [&[u8]; 1] = [inter.cert_der()];
    for _ in 0..3 {
        let id = authn
            .authenticate_der_cached(&conn, &leaf.cert_der, &chain, &clock, |id| id)
            .expect("chained");
        assert_eq!(id.username, "chained");
    }
    assert_eq!(conn.full_verifications(), 1);
    assert!(
        authn
            .authenticate_der_cached(&conn, &leaf.cert_der, &[], &clock, |id| id)
            .is_err()
    );
    assert_eq!(conn.full_verifications(), 2);
}

/// F-056: hand-built DER chains with an issuer expiring before the leaf.
#[path = "fixtures/f056.rs"]
mod f056;

/// Warms a memo on `leaf` + `intermediate` at [`BASE_TIME`], then checks it
/// is served only inside the chain's intersected window, which ends at
/// `chain_not_after` (an issuer's `notAfter`, before the leaf's): one
/// second before, a memo hit; one second after, while the leaf alone is
/// still valid, a full re-verification that fails and clears the memo.
fn assert_memo_bounded_by_chain(
    root: &[u8],
    intermediate: &[u8],
    leaf: &[u8],
    chain_not_after: i64,
) {
    assert!(
        chain_not_after < f056::LEAF_NOT_AFTER,
        "fixture: issuer expires first"
    );
    let authn = X509Authenticator::new(CaBundle::from_der_certs(&[root]).expect("fixture root"));
    let conn = rk_authn::X509ConnCache::new();
    let chain = [intermediate];
    let clock = FixedClock::new(BASE_TIME);
    let warm = authn
        .authenticate_der_cached(&conn, leaf, &chain, &clock, |id| id)
        .expect("fixture chain verifies inside every window");
    assert_eq!(warm.username, "f056-chain-user");
    assert_eq!(conn.full_verifications(), 1);

    clock.set(chain_not_after - 1);
    let hit = authn
        .authenticate_der_cached(&conn, leaf, &chain, &clock, |id| id)
        .expect("inside the chain window");
    assert_eq!(hit, warm);
    assert_eq!(conn.full_verifications(), 1, "served from the memo");

    // After the issuer's notAfter but before the leaf's: never the memo.
    clock.set(chain_not_after + 1);
    let served = authn.authenticate_der_cached(&conn, leaf, &chain, &clock, |id| id);
    assert_eq!(
        conn.full_verifications(),
        2,
        "the memo window must be the chain intersection, not the leaf's alone \
         (served: {served:?})"
    );
    let err = served.expect_err("an expired issuer rejects the still-valid leaf");
    assert_eq!(err.kind(), AuthErrorKind::ExpiredToken, "{err}");
    assert!(!conn.is_warm(), "failures are never memoized");
}

/// F-056: a root CA that expires before the leaf bounds the memo.
#[test]
fn x509_conn_cache_window_ends_when_the_root_ca_expires_before_the_leaf() {
    assert_memo_bounded_by_chain(
        f056::ROOT_SHORT,
        f056::INT_A,
        f056::LEAF_A,
        f056::ROOT_SHORT_NOT_AFTER,
    );
}

/// F-056: an intermediate that expires before the leaf (under a longer-lived
/// root) bounds the memo.
#[test]
fn x509_conn_cache_window_ends_when_the_intermediate_expires_before_the_leaf() {
    assert_memo_bounded_by_chain(
        f056::ROOT_LONG,
        f056::INT_B,
        f056::LEAF_B,
        f056::INT_B_NOT_AFTER,
    );
}
