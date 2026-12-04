//! `authentication.k8s.io/v1` defaulting: port of
//! `SetDefaults_TokenRequestSpec` (Kubernetes v1.37.3); mirrors
//! [`crate::authentication_v1::DEFAULTS`].

use crate::authentication_v1::{TokenRequest, TokenRequestSpec};

/// Default `TokenRequestSpec.expirationSeconds` (one hour).
pub const DEFAULT_EXPIRATION_SECONDS: i64 = 60 * 60;

/// `SetDefaults_TokenRequestSpec`: `expirationSeconds: 3600`.
pub fn apply_defaults_token_request_spec(spec: &mut TokenRequestSpec) {
    spec.expiration_seconds
        .get_or_insert(DEFAULT_EXPIRATION_SECONDS);
}

/// Defaults of a `TokenRequest` (its spec).
pub fn apply_defaults_token_request(tr: &mut TokenRequest) {
    apply_defaults_token_request_spec(&mut tr.spec);
}
