//! [WEBHOOK-CA-LEAF]: a `caBundle` that is the served certificate itself,
//! `cA: TRUE` (`openssl req -x509`'s default), as Go's `crypto/x509`
//! `Verify` judges it: a leaf in the roots pool is its own one-certificate
//! chain, still checked for validity, server name and extended key usage
//! ([`crate::server_trust`]). Each case runs a real (in-memory) TLS
//! handshake with the client configuration of both `caBundle` paths:
//! admission / conversion webhooks ([`WebhookClient::tls_config`]) and
//! aggregated `APIService` backends ([`client_tls`]).
//!
//! Every refusal case also shows the bundle's own certificate accepted
//! (the case it narrows), and asserts Go's own error for it.

use std::sync::Arc;

use rk_api_apiregistration::APIServiceSpec;
use rustls::{CertificateError, Error};

use crate::aggregation::tls::client_tls;
use crate::test_cert::{
    EKU_ANY, EKU_CLIENT_AUTH, EKU_SERVER_AUTH, Minted, Spec, handshake, issued_by, now_unix,
    self_signed,
};
use crate::webhook::client::WebhookClient;

/// The client configurations trusting `bundle` (PEM): `(path, config)`.
fn clients(bundle: &str) -> Vec<(&'static str, Arc<rustls::ClientConfig>)> {
    let (hook, _digest) = WebhookClient::new(None, true)
        .tls_config(bundle.as_bytes())
        .unwrap();
    let front_proxy = self_signed(&Spec {
        ca: false,
        ..Spec::ca_leaf("front-proxy-client")
    });
    let spec = APIServiceSpec {
        ca_bundle: Some(bundle.as_bytes().to_vec()),
        ..APIServiceSpec::default()
    };
    let agg = client_tls(&spec, &[front_proxy.cert()], &front_proxy.key(), false).unwrap();
    assert!(agg.ca_error.is_none(), "{:?}", agg.ca_error);
    vec![("webhook", hook), ("aggregation", agg.any)]
}

/// The handshake outcome of every client path trusting `bundle` against a
/// server presenting `served`, for `name`.
fn outcomes(bundle: &str, served: &Minted, name: &str) -> Vec<(&'static str, Result<(), Error>)> {
    clients(bundle)
        .into_iter()
        .map(|(path, c)| (path, handshake(c, served, name)))
        .collect()
}

fn assert_accepted(bundle: &str, served: &Minted, name: &str) {
    for (path, r) in outcomes(bundle, served, name) {
        assert!(r.is_ok(), "{path}: {name}: {r:?}");
    }
}

fn assert_refused(bundle: &str, served: &Minted, name: &str, why: &dyn Fn(&Error) -> bool) {
    for (path, r) in outcomes(bundle, served, name) {
        let e = r.expect_err(path);
        assert!(why(&e), "{path}: {name}: {e:?}");
    }
}

fn ca_used_as_end_entity(e: &Error) -> bool {
    format!("{e:?}").contains("CaUsedAsEndEntity")
}

/// The accepted case: a self-signed `cA: TRUE` certificate served with
/// itself as the bundle, for a DNS SAN and an IP SAN; also as one of
/// several bundle certificates, and with `serverAuth` or
/// `anyExtendedKeyUsage` listed.
#[test]
fn a_self_signed_ca_served_as_its_own_bundle_is_trusted() {
    let c = self_signed(&Spec::ca_leaf("hook"));
    for name in ["localhost", "hooks.webhooks.svc", "127.0.0.1", "::1"] {
        assert_accepted(&c.pem, &c, name);
    }
    let other = self_signed(&Spec::ca_leaf("other"));
    assert_accepted(&format!("{}{}", other.pem, c.pem), &c, "localhost");
    for eku in [EKU_SERVER_AUTH, EKU_ANY] {
        let c = self_signed(&Spec {
            eku: vec![EKU_CLIENT_AUTH.to_vec(), eku.to_vec()],
            ..Spec::ca_leaf("eku")
        });
        assert_accepted(&c.pem, &c, "localhost");
    }
}

/// A different self-signed `cA: TRUE` certificate (same subject) is not
/// the bundle's: refused as before.
#[test]
fn a_different_self_signed_ca_is_refused() {
    let trusted = self_signed(&Spec::ca_leaf("hook"));
    assert_accepted(&trusted.pem, &trusted, "localhost");
    let served = self_signed(&Spec::ca_leaf("hook"));
    assert_refused(&trusted.pem, &served, "localhost", &ca_used_as_end_entity);
}

/// The bundle's own certificate, asked for a name it does not carry:
/// Go's `VerifyHostname` refusal; the Common Name is never a name.
#[test]
fn a_self_signed_ca_for_another_name_is_refused() {
    let c = self_signed(&Spec::ca_leaf("hook"));
    assert_accepted(&c.pem, &c, "localhost");
    let not_for_name = |e: &Error| {
        matches!(
            e,
            Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            )
        )
    };
    for name in ["elsewhere.example", "10.0.0.1"] {
        assert_refused(&c.pem, &c, name, &not_for_name);
    }
    let cn_only = self_signed(&Spec {
        dns: Vec::new(),
        ips: Vec::new(),
        ..Spec::ca_leaf("cn.example")
    });
    assert_refused(&cn_only.pem, &cn_only, "cn.example", &not_for_name);
}

/// The bundle's own certificate outside its validity window: Go's
/// `isValid` refusal.
#[test]
fn an_expired_or_future_self_signed_ca_is_refused() {
    let c = self_signed(&Spec::ca_leaf("hook"));
    assert_accepted(&c.pem, &c, "localhost");
    let now = now_unix();
    for (from, to, expired) in [
        (now - 7200, now - 3600, true),
        (now + 3600, now + 7200, false),
    ] {
        let c = self_signed(&Spec {
            not_before: from,
            not_after: to,
            ..Spec::ca_leaf("hook")
        });
        assert_refused(&c.pem, &c, "localhost", &|e: &Error| {
            let Error::InvalidCertificate(ce) = e else {
                return false;
            };
            if expired {
                matches!(
                    ce,
                    CertificateError::Expired | CertificateError::ExpiredContext { .. }
                )
            } else {
                matches!(
                    ce,
                    CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
                )
            }
        });
    }
}

/// The bundle's own certificate listing only `clientAuth`: Go's
/// `checkChainForKeyUsage` refusal.
#[test]
fn a_self_signed_ca_for_client_auth_only_is_refused() {
    let c = self_signed(&Spec::ca_leaf("hook"));
    assert_accepted(&c.pem, &c, "localhost");
    let client_only = self_signed(&Spec {
        eku: vec![EKU_CLIENT_AUTH.to_vec()],
        ..Spec::ca_leaf("hook")
    });
    assert_refused(&client_only.pem, &client_only, "localhost", &|e: &Error| {
        matches!(
            e,
            Error::InvalidCertificate(
                CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }
            )
        )
    });
}

/// A `cA: TRUE` certificate the bundle's CA issued is not in the bundle:
/// refused as before. An ordinary leaf of that CA stays the WebPKI
/// verifier's case.
#[test]
fn a_ca_certificate_not_in_the_bundle_is_refused() {
    let root = self_signed(&Spec::ca_leaf("root"));
    assert_accepted(&root.pem, &root, "localhost");
    let issued = issued_by(&Spec::ca_leaf("issued"), &root);
    assert_refused(&root.pem, &issued, "localhost", &ca_used_as_end_entity);
    let leaf = issued_by(
        &Spec {
            ca: false,
            ..Spec::ca_leaf("leaf")
        },
        &root,
    );
    assert_accepted(&root.pem, &leaf, "localhost");
}
