//! Legacy Secret-based ServiceAccount tokens (upstream
//! `pkg/serviceaccount/legacy.go`, v1.37.3).
//!
//! A legacy token is an ES256 JWT with issuer [`LEGACY_ISSUER`], subject
//! `system:serviceaccount:<ns>:<name>` and exactly the four
//! `kubernetes.io/serviceaccount/*` private claims; it never expires. The
//! tokens controller writes it into a `kubernetes.io/service-account-token`
//! Secret ([`ServiceAccountTokenAuthenticator::issue_legacy_token`]).
//!
//! Verification, after the signature verified against the ServiceAccount
//! key ring:
//! 1. the claim set is exactly `iss`, `sub` and the four private claims, all
//!    non-empty, and `sub` names the claimed ServiceAccount (a bound-token
//!    shaped payload with the legacy issuer is rejected);
//! 2. against live (cache) records — upstream `legacyValidator.Validate` with
//!    lookup enabled: the Secret exists, is not being deleted (its `type` is
//!    not checked, as upstream), its `data["token"]` equals the
//!    presented token (constant-time over SHA-256 digests) and it carries no
//!    nonempty [`LEGACY_TOKEN_INVALID_SINCE_LABEL`]
//!    ([`legacy_token_invalidated`]); the ServiceAccount exists, is not
//!    being deleted and its UID equals the claimed UID.
//!
//! The presented token itself is never stored in
//! [`SignatureVerifiedToken`]: only its SHA-256 digest is (it is `Debug`).
//! Last-used tracking ([`LEGACY_TOKEN_LAST_USED_LABEL`]) and the legacy
//! token audit annotations need a write and the request's audit record, so
//! the API server does them after this check (upstream
//! `patchSecretWithLastUsedDate`).

use std::collections::BTreeMap;

use ring::digest::{SHA256, digest};
use rk_client_api::Identity;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::clock::Clock;
use crate::error::{AuthError, AuthResult};
use crate::jwt::{
    BoundObjectKind, BoundObjectLookup, KubernetesClaims, ObjectRef, ServiceAccountClaims,
    ServiceAccountTokenAuthenticator, SignatureVerifiedToken, match_audiences,
};

/// Issuer of legacy Secret-based tokens (upstream `LegacyIssuer`).
pub const LEGACY_ISSUER: &str = "kubernetes/serviceaccount";
/// `type` of a ServiceAccount token Secret.
pub const SECRET_TYPE_SERVICE_ACCOUNT_TOKEN: &str = "kubernetes.io/service-account-token";
/// Label marking a legacy token Secret invalid (upstream
/// `LegacyTokenInvalidatedLabelKey`).
pub const LEGACY_TOKEN_INVALID_SINCE_LABEL: &str = "kubernetes.io/legacy-token-invalid-since";
/// Label recording the UTC date (`YYYY-MM-DD`) a legacy token was last
/// used (upstream `LastUsedLabelKey`); the API server maintains it.
pub const LEGACY_TOKEN_LAST_USED_LABEL: &str = "kubernetes.io/legacy-token-last-used";

/// `true` when a token Secret's `labels` mark its legacy token invalid:
/// upstream `legacy.go:154` (`invalidSince != ""`) — only a NONEMPTY
/// [`LEGACY_TOKEN_INVALID_SINCE_LABEL`] value invalidates; an absent label
/// or an empty value (a valid Kubernetes label value) does not.
#[must_use]
pub fn legacy_token_invalidated(labels: Option<&BTreeMap<String, String>>) -> bool {
    labels
        .and_then(|l| l.get(LEGACY_TOKEN_INVALID_SINCE_LABEL))
        .is_some_and(|v| !v.is_empty())
}

/// Payload of a legacy token: exactly upstream `jwt.Claims{iss, sub}` plus
/// `legacyPrivateClaims`; anything else is rejected.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyClaims {
    iss: String,
    sub: String,
    #[serde(rename = "kubernetes.io/serviceaccount/namespace")]
    namespace: String,
    #[serde(rename = "kubernetes.io/serviceaccount/secret.name")]
    secret_name: String,
    #[serde(rename = "kubernetes.io/serviceaccount/service-account.name")]
    service_account_name: String,
    #[serde(rename = "kubernetes.io/serviceaccount/service-account.uid")]
    service_account_uid: String,
}

#[derive(Deserialize)]
struct IssuerOnly {
    #[serde(default)]
    iss: String,
}

/// `true` when a (signature-verified) payload claims [`LEGACY_ISSUER`].
pub(crate) fn has_legacy_issuer(payload: &[u8]) -> bool {
    serde_json::from_slice::<IssuerOnly>(payload).is_ok_and(|c| c.iss == LEGACY_ISSUER)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

fn bad_claim(what: &str) -> AuthError {
    AuthError::invalid_token(format!("legacy ServiceAccount token: {what}"))
}

impl ServiceAccountTokenAuthenticator {
    /// Signs a legacy token for Secret `secret_name` of ServiceAccount
    /// `namespace/name` (`uid`) — upstream `LegacyClaims` +
    /// `GenerateToken`, issuer [`LEGACY_ISSUER`].
    ///
    /// # Errors
    /// Invalid namespace / name, an empty UID or Secret name, or a signing
    /// failure.
    pub fn issue_legacy_token(
        &self,
        namespace: &str,
        name: &str,
        uid: &str,
        secret_name: &str,
    ) -> AuthResult<String> {
        let ident = Identity::service_account(namespace, name)
            .map_err(|e| AuthError::invalid_argument(e.to_string()))?;
        if uid.is_empty() || secret_name.is_empty() {
            return Err(AuthError::invalid_argument(
                "legacy token needs a ServiceAccount UID and a Secret name",
            ));
        }
        let claims = LegacyClaims {
            iss: LEGACY_ISSUER.to_owned(),
            sub: ident.username,
            namespace: namespace.to_owned(),
            secret_name: secret_name.to_owned(),
            service_account_name: name.to_owned(),
            service_account_uid: uid.to_owned(),
        };
        self.sign_claims(&claims).map(|(token, _kid)| token)
    }

    /// Lookup-free half of legacy verification (the signature already
    /// verified as `kid`): strict claim set, identity, audiences.
    pub(crate) fn verify_legacy_claims(
        &self,
        token: &str,
        payload: &[u8],
        kid: String,
        required_audiences: &[&str],
        clock: &dyn Clock,
    ) -> AuthResult<SignatureVerifiedToken> {
        let c: LegacyClaims = serde_json::from_slice(payload)
            .map_err(|_err| bad_claim("unexpected or missing claims"))?;
        for (v, what) in [
            (&c.namespace, "namespace claim is missing"),
            (&c.secret_name, "secret.name claim is missing"),
            (
                &c.service_account_name,
                "service-account.name claim is missing",
            ),
            (
                &c.service_account_uid,
                "service-account.uid claim is missing",
            ),
        ] {
            if v.is_empty() || v.chars().any(char::is_control) {
                return Err(bad_claim(what));
            }
        }
        let identity = Identity::service_account(&c.namespace, &c.service_account_name)
            .map_err(|_err| bad_claim("malformed namespace or name"))?
            .with_uid(c.service_account_uid.clone());
        if c.sub != identity.username {
            return Err(bad_claim("sub does not match the ServiceAccount claims"));
        }
        // Legacy tokens carry no `aud`: they get the implicit API audiences
        // (upstream `jwtTokenAuthenticator`, `implicitAuds`).
        let defaults = self.default_audiences();
        let matched_audiences = match_audiences(defaults, required_audiences, defaults);
        if matched_audiences.is_empty() {
            return Err(AuthError::invalid_audience(
                "legacy token audience does not match any required audience",
            ));
        }
        let claims = ServiceAccountClaims {
            iss: c.iss,
            sub: c.sub,
            aud: Vec::new(),
            exp: 0,
            nbf: 0,
            iat: 0,
            jti: String::new(),
            kubernetes: KubernetesClaims {
                namespace: c.namespace,
                serviceaccount: ObjectRef::new(c.service_account_name, c.service_account_uid),
                pod: None,
                // UID-less: a legacy token names its Secret only by name.
                secret: Some(ObjectRef::new(c.secret_name, String::new())),
                node: None,
                warnafter: None,
            },
        };
        Ok(SignatureVerifiedToken {
            identity,
            claims: Box::new(claims),
            matched_audiences,
            kid,
            now: clock.now_unix_secs(),
            not_before_unix: 0,
            legacy_token_sha256: Some(sha256(token.as_bytes())),
        })
    }
}

/// Lookup half of legacy verification (upstream `legacyValidator.Validate`).
pub(crate) fn verify_legacy_bound(
    identity: Identity,
    claims: &ServiceAccountClaims,
    token_sha256: &[u8; 32],
    lookup: &dyn BoundObjectLookup,
) -> AuthResult<Identity> {
    let k8s = &claims.kubernetes;
    let ns = k8s.namespace.as_str();
    let secret_name = k8s.secret.as_ref().map_or("", |s| s.name.as_str());
    let invalidated = || AuthError::revoked_bound_object("Token has been invalidated");
    let secret = lookup
        .get(BoundObjectKind::Secret, ns, secret_name)
        .ok_or_else(invalidated)?;
    // Like upstream (`legacy.go:119-131`), the Secret's `type` is not
    // checked: the token bytes and the live ServiceAccount UID are.
    if secret.deletion_timestamp.is_some() {
        return Err(invalidated());
    }
    let stored = sha256(secret.secret_token.as_deref().unwrap_or_default());
    if !bool::from(stored.ct_eq(token_sha256)) {
        return Err(AuthError::revoked_bound_object(
            "Token does not match server's copy",
        ));
    }
    if secret.legacy_token_invalidated {
        return Err(invalidated());
    }
    let sa = &k8s.serviceaccount;
    let live = lookup
        .get(BoundObjectKind::ServiceAccount, ns, &sa.name)
        .ok_or_else(|| AuthError::revoked_bound_object("ServiceAccount has been deleted"))?;
    if live.deletion_timestamp.is_some() {
        return Err(AuthError::revoked_bound_object(
            "ServiceAccount is being deleted",
        ));
    }
    if live.uid != sa.uid {
        return Err(AuthError::revoked_bound_object(
            "ServiceAccount UID does not match the token claim",
        ));
    }
    Ok(identity)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

    use super::*;
    use crate::clock::FixedClock;
    use crate::jwt::{
        BoundObjectRecord, InMemoryBoundObjectStore, IssueTokenParams, SigningKey, SigningKeyRing,
    };

    const NS: &str = "ns";
    const SA: &str = "builder";
    const SA_UID: &str = "sa-uid-1";
    const SECRET: &str = "builder-token";

    fn authn() -> ServiceAccountTokenAuthenticator {
        let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().unwrap()));
        ServiceAccountTokenAuthenticator::new("https://kubernetes.default.svc", ring)
            .unwrap()
            .with_default_audiences(vec!["https://kubernetes.default.svc".to_owned()])
            .unwrap()
    }

    fn secret_record(token: &str) -> BoundObjectRecord {
        let mut r = BoundObjectRecord::new("secret-uid");
        r.secret_type = Some(SECRET_TYPE_SERVICE_ACCOUNT_TOKEN.to_owned());
        r.secret_token = Some(token.as_bytes().to_vec());
        r
    }

    fn live(token: &str) -> InMemoryBoundObjectStore {
        let s = InMemoryBoundObjectStore::new();
        s.insert(BoundObjectKind::ServiceAccount, NS, SA, SA_UID);
        s.insert_record(BoundObjectKind::Secret, NS, SECRET, secret_record(token));
        s
    }

    fn verify(
        a: &ServiceAccountTokenAuthenticator,
        token: &str,
        lookup: &dyn BoundObjectLookup,
    ) -> AuthResult<Identity> {
        a.verify_token(token, &[], lookup, &FixedClock::new(1_000))
            .map(|v| v.identity)
    }

    /// Signs an arbitrary payload with `a`'s active key.
    fn sign_raw(a: &ServiceAccountTokenAuthenticator, payload: &serde_json::Value) -> String {
        a.sign_claims(payload).unwrap().0
    }

    #[test]
    fn issued_token_round_trips_to_the_service_account_identity() {
        let a = authn();
        let token = a.issue_legacy_token(NS, SA, SA_UID, SECRET).unwrap();
        let payload = token.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&B64URL.decode(payload).unwrap()).unwrap();
        assert_eq!(
            claims,
            serde_json::json!({
                "iss": "kubernetes/serviceaccount",
                "sub": "system:serviceaccount:ns:builder",
                "kubernetes.io/serviceaccount/namespace": "ns",
                "kubernetes.io/serviceaccount/secret.name": "builder-token",
                "kubernetes.io/serviceaccount/service-account.name": "builder",
                "kubernetes.io/serviceaccount/service-account.uid": "sa-uid-1",
            })
        );
        let id = verify(&a, &token, &live(&token)).unwrap();
        assert_eq!(id.username, "system:serviceaccount:ns:builder");
        assert_eq!(id.uid, SA_UID);
        assert!(id.groups.iter().any(|g| g == "system:serviceaccounts:ns"));
        // The digest, never the token, is what the verified state keeps.
        let v = a
            .verify_signed_claims(&token, &[], &FixedClock::new(1_000))
            .unwrap();
        assert!(!format!("{v:?}").contains(&token));
        assert!(v.is_legacy());
    }

    /// Upstream `legacy.go:154`: absent, empty and dated invalid-since
    /// labels (only a nonempty value invalidates).
    #[test]
    fn only_a_nonempty_invalid_since_label_invalidates() {
        let labels =
            |v: &str| BTreeMap::from([(LEGACY_TOKEN_INVALID_SINCE_LABEL.to_owned(), v.to_owned())]);
        let other = BTreeMap::from([("app".to_owned(), "x".to_owned())]);
        assert!(!legacy_token_invalidated(None), "no labels");
        assert!(!legacy_token_invalidated(Some(&other)), "label absent");
        assert!(!legacy_token_invalidated(Some(&labels(""))), "empty value");
        assert!(
            legacy_token_invalidated(Some(&labels("2026-12-01"))),
            "dated"
        );
    }

    /// Upstream `legacyValidator.Validate` with lookup, plus the
    /// invalid-since label: every failed check rejects the token.
    #[test]
    fn live_secret_and_service_account_are_required() {
        let a = authn();
        let token = a.issue_legacy_token(NS, SA, SA_UID, SECRET).unwrap();
        type Mutate = fn(&InMemoryBoundObjectStore, &str);
        let cases: [(&str, Mutate); 7] = [
            ("secret deleted", |s, _| {
                s.remove_by_name(BoundObjectKind::Secret, NS, SECRET);
            }),
            ("secret recreated with a different token", |s, _| {
                s.insert_record(BoundObjectKind::Secret, NS, SECRET, secret_record("other"));
            }),
            ("secret terminating", |s, t| {
                let r = secret_record(t).with_deletion_timestamp(900);
                s.insert_record(BoundObjectKind::Secret, NS, SECRET, r);
            }),
            ("invalid-since label", |s, t| {
                let mut r = secret_record(t);
                r.legacy_token_invalidated = true;
                s.insert_record(BoundObjectKind::Secret, NS, SECRET, r);
            }),
            ("service account deleted", |s, _| {
                s.remove_by_name(BoundObjectKind::ServiceAccount, NS, SA);
            }),
            ("service account recreated with a new uid", |s, _| {
                s.remove_by_name(BoundObjectKind::ServiceAccount, NS, SA);
                s.insert(BoundObjectKind::ServiceAccount, NS, SA, "sa-uid-2");
            }),
            ("service account terminating", |s, _| {
                s.set_deletion_timestamp(BoundObjectKind::ServiceAccount, NS, SA, Some(900));
            }),
        ];
        for (what, mutate) in cases {
            let store = live(&token);
            assert!(verify(&a, &token, &store).is_ok(), "{what}: baseline");
            mutate(&store, &token);
            assert!(verify(&a, &token, &store).is_err(), "{what}: accepted");
        }
    }

    /// F-199, upstream parity: `legacyValidator.Validate` (v1.37.3
    /// `pkg/serviceaccount/legacy.go:119-131`) never checks the Secret's
    /// `type`, so a valid token held by a Secret of another type (or none)
    /// still authenticates.
    #[test]
    fn secret_type_does_not_gate_a_valid_legacy_token() {
        let a = authn();
        let token = a.issue_legacy_token(NS, SA, SA_UID, SECRET).unwrap();
        for ty in [Some("Opaque"), Some(""), None] {
            let store = live(&token);
            let mut r = secret_record(&token);
            r.secret_type = ty.map(str::to_owned);
            store.insert_record(BoundObjectKind::Secret, NS, SECRET, r);
            let id = verify(&a, &token, &store).unwrap_or_else(|e| panic!("{ty:?}: {e}"));
            assert_eq!(id.username, "system:serviceaccount:ns:builder", "{ty:?}");
        }
    }

    #[test]
    fn forged_and_malformed_legacy_tokens_are_rejected() {
        let a = authn();
        let token = a.issue_legacy_token(NS, SA, SA_UID, SECRET).unwrap();
        let store = live(&token);

        // Legacy issuer, signed by a key the ring does not trust.
        let other = authn();
        let forged = other.issue_legacy_token(NS, SA, SA_UID, SECRET).unwrap();
        store.insert_record(BoundObjectKind::Secret, NS, SECRET, secret_record(&forged));
        assert!(verify(&a, &forged, &store).is_err(), "wrong key");

        // A bound-token-shaped payload with the legacy issuer.
        let bound = a
            .issue_token(
                &IssueTokenParams::new(NS, SA, SA_UID)
                    .with_secret(ObjectRef::new(SECRET, "secret-uid")),
                &FixedClock::new(1_000),
            )
            .unwrap();
        let payload = bound.token.split('.').nth(1).unwrap();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&B64URL.decode(payload).unwrap()).unwrap();
        claims["iss"] = LEGACY_ISSUER.into();
        let shaped = sign_raw(&a, &claims);
        store.insert_record(BoundObjectKind::Secret, NS, SECRET, secret_record(&shaped));
        assert!(verify(&a, &shaped, &store).is_err(), "bound-shaped legacy");

        // Missing / empty private claims, extra claims, mismatched sub.
        let base = serde_json::json!({
            "iss": LEGACY_ISSUER,
            "sub": "system:serviceaccount:ns:builder",
            "kubernetes.io/serviceaccount/namespace": NS,
            "kubernetes.io/serviceaccount/secret.name": SECRET,
            "kubernetes.io/serviceaccount/service-account.name": SA,
            "kubernetes.io/serviceaccount/service-account.uid": SA_UID,
        });
        let mut variants = Vec::new();
        for key in [
            "kubernetes.io/serviceaccount/namespace",
            "kubernetes.io/serviceaccount/secret.name",
            "kubernetes.io/serviceaccount/service-account.name",
            "kubernetes.io/serviceaccount/service-account.uid",
        ] {
            let mut missing = base.clone();
            missing.as_object_mut().unwrap().remove(key);
            variants.push((format!("missing {key}"), missing));
            let mut empty = base.clone();
            empty[key] = "".into();
            variants.push((format!("empty {key}"), empty));
        }
        let mut extra = base.clone();
        extra["exp"] = 9_999_999_999_i64.into();
        variants.push(("extra exp claim".to_owned(), extra));
        let mut sub = base.clone();
        sub["sub"] = "system:serviceaccount:ns:admin".into();
        variants.push(("sub for another account".to_owned(), sub));
        for (what, payload) in variants {
            let t = sign_raw(&a, &payload);
            store.insert_record(BoundObjectKind::Secret, NS, SECRET, secret_record(&t));
            assert!(verify(&a, &t, &store).is_err(), "{what}: accepted");
        }
        // The well-formed payload itself is accepted (the table is sound).
        let t = sign_raw(&a, &base);
        store.insert_record(BoundObjectKind::Secret, NS, SECRET, secret_record(&t));
        assert!(verify(&a, &t, &store).is_ok());
    }

    #[test]
    fn issue_rejects_incomplete_identities() {
        let a = authn();
        assert!(a.issue_legacy_token(NS, SA, "", SECRET).is_err());
        assert!(a.issue_legacy_token(NS, SA, SA_UID, "").is_err());
        assert!(a.issue_legacy_token("", SA, SA_UID, SECRET).is_err());
    }
}
