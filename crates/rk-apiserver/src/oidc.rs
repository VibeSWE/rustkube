//! ServiceAccount issuer discovery: `GET /.well-known/openid-configuration`
//! and `GET /openid/v1/jwks` (upstream `routes.OpenIDMetadataServer`,
//! `pkg/routes/openidmetadata.go`, installed by
//! `pkg/controlplane/apiserver/server.go:103-129`).
//!
//! * Served only when the pipeline has a ServiceAccount token issuer
//!   ([`crate::pipeline::ApiPipeline::with_token_issuer`]) that can render
//!   the discovery document (a JWKS URI or an external address is known);
//!   otherwise upstream does not install the routes and the paths are `404`.
//! * Authorization runs first, as a non-resource `get` (the bootstrap
//!   `system:service-account-issuer-discovery` ClusterRole, bound to
//!   `system:serviceaccounts`, grants it).
//! * Bodies are the issuer's pre-rendered JSON; `Content-Type` is
//!   `application/json` / `application/jwk-set+json` and `Cache-Control`
//!   `public, max-age=3600` (`openidmetadata.go:95-113`, the static key
//!   getter's `GetCacheAgeMaxSeconds`, `pkg/serviceaccount/jwt.go:310`).
//! * Each path is a go-restful `GET`-only route: any other method is `405`
//!   and an `Accept` naming neither `*/*` nor the route's media type is
//!   `406` (go-restful v3 `jsr311.go` `detectRoute`, `route.go`
//!   `matchesAccept`). The apiserver's go-restful `ServiceErrorHandler`
//!   renders both as a negotiated `Status` from
//!   `apierrors.NewGenericServerResponse` (`staging/src/k8s.io/apiserver/pkg/server/handler.go:176`,
//!   `staging/src/k8s.io/apimachinery/pkg/api/errors/errors.go:461-475`).

use rk_api_meta::{Status, StatusDetails};
use rk_authn::ServiceAccountTokenAuthenticator;
use rk_wire::{Method, NonResourcePath};

use crate::error::{ApiError, ApiResult};
use crate::rest::{RestReply, RestResponse};

/// `Content-Type` of the discovery document (`restful.MIME_JSON`).
const MIME_JSON: &str = "application/json";
/// `Content-Type` of the key set (`mimeJWKS`, RFC 7517 §8.5.1).
const MIME_JWKS: &str = "application/jwk-set+json";
/// `fmt.Sprintf("public, max-age=%d", 3600)`.
const CACHE_CONTROL: &str = "public, max-age=3600";

/// Serves `which` ([`NonResourcePath::OidcDiscovery`] or
/// [`NonResourcePath::OidcJwks`]) for an already authorized request.
///
/// # Errors
/// `404` when the issuer discovery endpoints are not installed; `405` /
/// `406` per go-restful's route matching.
pub(crate) fn serve(
    issuer: Option<&ServiceAccountTokenAuthenticator>,
    which: NonResourcePath,
    method: Method,
    accept: &str,
) -> ApiResult<RestReply> {
    let Some(issuer) = issuer else {
        return Err(ApiError::route_not_found());
    };
    let Some(discovery) = issuer.oidc_discovery() else {
        return Err(ApiError::route_not_found());
    };
    let produces = if which == NonResourcePath::OidcJwks {
        MIME_JWKS
    } else {
        MIME_JSON
    };
    if method != Method::Get {
        return Err(generic(
            405,
            "MethodNotAllowed",
            "the server does not allow this method on the requested resource".to_owned(),
        ));
    }
    if !matches_accept(accept, produces) {
        return Err(generic(
            406,
            "NotAcceptable",
            format!("406: Not Acceptable\n\nAvailable representations: {produces}"),
        ));
    }
    let body = if which == NonResourcePath::OidcJwks {
        issuer.jwks().to_json()
    } else {
        discovery.to_json()
    }
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(RestReply::Response(RestResponse {
        code: 200,
        content_type: produces,
        body: body.into_bytes(),
        headers: vec![("Cache-Control", CACHE_CONTROL.to_owned())],
        ..RestResponse::default()
    }))
}

/// go-restful's `Route.matchesAccept` (v3.13 `route.go:86`): an empty
/// `Accept` is `*/*`; each comma-separated range, `;` parameters dropped and
/// trimmed, matches when it is `*/*` or exactly the produced type (no
/// `type/*` wildcards).
fn matches_accept(accept: &str, produces: &str) -> bool {
    if accept.is_empty() {
        return true;
    }
    accept.split(',').any(|range| {
        let mime = range.split(';').next().unwrap_or("").trim();
        mime == "*/*" || mime == produces
    })
}

/// `apierrors.NewGenericServerResponse(code, "", {}, "", message, 0, false)`
/// for a go-restful `ServiceError`: empty (but present) `details`.
#[cold]
#[inline(never)]
fn generic(code: i32, reason: &str, message: String) -> ApiError {
    let mut s = Status::failure(code, reason, message);
    s.details = Some(Box::new(StatusDetails::default()));
    ApiError::from_status(s)
}

#[cfg(test)]
mod tests {
    use super::matches_accept;

    #[test]
    fn accept_matching_is_go_restful() {
        let j = "application/json";
        for (accept, want) in [
            ("", true),
            ("*/*", true),
            ("application/json", true),
            ("text/html, application/json;q=0.9", true),
            (" application/json ; q=1", true),
            ("application/*", false),
            ("application/jwk-set+json", false),
            ("text/plain", false),
        ] {
            assert_eq!(matches_accept(accept, j), want, "{accept:?}");
        }
        assert!(matches_accept(
            "application/jwk-set+json",
            "application/jwk-set+json"
        ));
        assert!(!matches_accept(
            "application/json",
            "application/jwk-set+json"
        ));
    }
}
