//! Zero-trust kubelet `:10250` authentication and authorization.
//!
//! Every request is first authenticated (mTLS peer certificate chain or HTTP `Bearer`
//! token via [`ChainAuthenticator`] wrapping [`rk_authn::AuthenticatorChain`], or any
//! custom [`KubeletAuthenticator`]) and then authorized against `nodes/<subresource>`
//! for the serving node name via [`AuthzAdapter`] wrapping any [`rk_authz::Authorizer`],
//! or any custom [`KubeletAuthorizer`].
//!
//! Upstream kubelet subresource mapping (`pkg/kubelet/server/auth.go`):
//! * `/containerLogs/...` → `get` on `nodes/proxy` (`nodes/log` is only for `/logs`)
//! * `/exec/...`, `/attach/...`, `/portForward/...` → HTTP-method verb (`get` for `GET`,
//!   `create` for `POST`) on `nodes/proxy`
//! * `/metrics/resource` → `get` on `nodes/metrics`
//! * `/stats/summary` → HTTP-method verb (`get` for `GET`, `create` for `POST`) on
//!   `nodes/stats`
//! * `/healthz` → `get` on `nodes/healthz`, falling back to `get` on `nodes/proxy`
//! * `/configz` → `get` on `nodes/configz`, falling back to `get` on `nodes/proxy`
//!   (upstream `KubeletFineGrainedAuthz`, default-on)

use std::sync::Arc;

use http::Method;
use rk_authn::{
    AuthRequest, AuthenticatorChain, BoundObjectLookup, Clock, SystemClock, X509ConnCache,
};
use rk_authz::{Attributes, Authorizer, AuthzRequest, Decision, ResourceAttrs, sar::Extra};
use rk_client_api::{GROUP_SYSTEM_UNAUTHENTICATED, Identity};

use crate::route::Route;

/// Kubelet `nodes/log` subresource (host `/logs` only, never `/containerLogs`).
pub const SUBRESOURCE_LOG: &str = "log";
/// Kubelet `nodes/proxy` subresource.
pub const SUBRESOURCE_PROXY: &str = "proxy";
/// Kubelet `nodes/stats` subresource.
pub const SUBRESOURCE_STATS: &str = "stats";
/// Kubelet `nodes/metrics` subresource.
pub const SUBRESOURCE_METRICS: &str = "metrics";
/// Kubelet `nodes/healthz` subresource.
pub const SUBRESOURCE_HEALTHZ: &str = "healthz";
/// Kubelet `nodes/configz` subresource (`/configz`, upstream
/// `KubeletFineGrainedAuthz`).
pub const SUBRESOURCE_CONFIGZ: &str = "configz";
/// Kubelet `nodes/pods` subresource (`/pods`, `/runningpods/`, upstream
/// `KubeletFineGrainedAuthz`).
pub const SUBRESOURCE_PODS: &str = "pods";

/// Returns `true` when `identity` represents an anonymous or unauthenticated caller
/// (`system:anonymous` or member of `system:unauthenticated`).
#[must_use]
pub fn is_unauthenticated_identity(identity: &Identity) -> bool {
    identity.is_anonymous() || identity.in_group(GROUP_SYSTEM_UNAUTHENTICATED)
}

/// Credentials extracted from a TLS connection and HTTP request headers.
#[derive(Clone, Copy)]
pub struct Credentials<'a> {
    /// Peer X.509 DER certificate chain presented during the TLS handshake (leaf first).
    pub client_cert_chain: &'a [&'a [u8]],
    /// Raw `Authorization` HTTP header value, if present.
    pub authorization_header: Option<&'a str>,
    /// The serving TLS connection's X.509 memo (one per connection, never
    /// shared across connections; the peer chain is fixed for its lifetime):
    /// an authenticator may reuse a verified success through
    /// [`rk_authn::X509Authenticator::authenticate_der_cached`], which keys it
    /// to the exact presented chain, the active CA bundle snapshot and the
    /// chain's intersected validity window. `None`: verify from scratch.
    pub x509_cache: Option<&'a X509ConnCache>,
}

impl core::fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credentials")
            .field("client_cert_chain_len", &self.client_cert_chain.len())
            .field(
                "authorization_header",
                &self.authorization_header.map(|_| "[REDACTED]"),
            )
            .field("x509_cache", &self.x509_cache.is_some())
            .finish()
    }
}

/// Pluggable kubelet request authenticator.
///
/// Returning `Err` causes the server to respond with `401 Unauthorized` without
/// dispatching to any handler.
pub trait KubeletAuthenticator: Send + Sync + 'static {
    /// Authenticate `creds` into a Kubernetes [`Identity`].
    ///
    /// # Errors
    /// Human-readable reason (returned in the `401` body; never include secrets).
    fn authenticate(&self, creds: &Credentials<'_>) -> Result<Identity, String>;

    /// Async authentication hook (e.g. for live bound-object JWT token review).
    /// Defaults to calling [`Self::authenticate`].
    fn authenticate_async<'a>(
        &'a self,
        creds: &'a Credentials<'a>,
    ) -> crate::backend::BoxFuture<'a, Result<Identity, String>> {
        let res = self.authenticate(creds);
        Box::pin(async move { res })
    }
}

/// [`KubeletAuthenticator`] backed by [`rk_authn::AuthenticatorChain`] (X.509 mTLS +
/// bound ServiceAccount JWT + bootstrap tokens).
///
/// Callers must supply a [`BoundObjectLookup`] so revoked/deleted bound Pods or
/// ServiceAccounts are rejected. Anonymous or `system:unauthenticated` outcomes are
/// always rejected with `401 Unauthorized` even if the wrapped chain enables anonymous
/// fallback.
pub struct ChainAuthenticator {
    chain: Arc<AuthenticatorChain>,
    lookup: Arc<dyn BoundObjectLookup>,
    clock: Arc<dyn Clock>,
}

impl core::fmt::Debug for ChainAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChainAuthenticator")
            .field("allows_anonymous", &false)
            .finish_non_exhaustive()
    }
}

impl ChainAuthenticator {
    /// Wrap `chain` with an explicit bound-object `lookup` (for JWT revocation) and
    /// [`SystemClock`].
    #[must_use]
    pub fn new(chain: Arc<AuthenticatorChain>, lookup: Arc<dyn BoundObjectLookup>) -> Self {
        Self {
            chain,
            lookup,
            clock: Arc::new(SystemClock),
        }
    }

    /// Override the bound-object lookup used for ServiceAccount JWT revocation checks.
    #[must_use]
    pub fn with_lookup(mut self, lookup: Arc<dyn BoundObjectLookup>) -> Self {
        self.lookup = lookup;
        self
    }

    /// Override the clock used for certificate and JWT validity checks.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl KubeletAuthenticator for ChainAuthenticator {
    fn authenticate(&self, creds: &Credentials<'_>) -> Result<Identity, String> {
        // X.509 first, through the TLS connection's memo when the listener
        // hands one (exact chain, CA snapshot and validity window; failures
        // never memoized), like the API server; a failure falls through to
        // the whole chain exactly as before (F-244 follow-up).
        if let (Some(memo), Some(x509), Some((leaf, intermediates))) = (
            creds.x509_cache,
            self.chain.x509(),
            creds.client_cert_chain.split_first(),
        ) {
            if let Ok(identity) = x509.authenticate_der_cached(
                memo,
                leaf,
                intermediates,
                &*self.clock,
                core::convert::identity,
            ) {
                if is_unauthenticated_identity(&identity) {
                    return Err(String::from("anonymous requests are disallowed on kubelet"));
                }
                return Ok(identity);
            }
        }
        let req = AuthRequest {
            client_cert_chain: creds.client_cert_chain,
            authorization_header: creds.authorization_header,
            required_audiences: &[],
        };
        let outcome = self
            .chain
            .authenticate(&req, &*self.lookup, &*self.clock)
            .map_err(|err| err.to_string())?;
        if is_unauthenticated_identity(&outcome.identity) {
            return Err(String::from("anonymous requests are disallowed on kubelet"));
        }
        Ok(outcome.identity)
    }
}

/// Attributes checked for a single kubelet `nodes/<subresource>` authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthzAttrs<'a> {
    /// Kubernetes verb (`"get"`, `"create"`, `"update"`, `"patch"`, `"delete"`).
    pub verb: &'a str,
    /// `nodes` subresource (`"proxy"`, `"metrics"`, `"stats"`, `"log"`, `"healthz"`,
    /// `"configz"`).
    pub subresource: &'a str,
    /// Serving node name (`resourceName`).
    pub node_name: &'a str,
}

/// Pluggable kubelet request authorizer.
pub trait KubeletAuthorizer: Send + Sync + 'static {
    /// Return `true` only when `identity` is explicitly allowed to perform `attrs`.
    fn authorize(&self, identity: &Identity, attrs: &AuthzAttrs<'_>) -> bool;

    /// Async authorization hook (e.g. a remote `SubjectAccessReview`, upstream
    /// kubelet `--authorization-mode=Webhook`); the server always calls this one.
    /// Defaults to calling [`Self::authorize`]. Any error must deny (`false`).
    fn authorize_async<'a>(
        &'a self,
        identity: &'a Identity,
        attrs: AuthzAttrs<'a>,
    ) -> crate::backend::BoxFuture<'a, bool> {
        let allowed = self.authorize(identity, &attrs);
        Box::pin(async move { allowed })
    }
}

/// [`KubeletAuthorizer`] backed by any [`rk_authz::Authorizer`] (e.g.
/// [`rk_authz::AuthorizerChain`] with [`rk_authz::PrivilegedGroups`] +
/// [`rk_authz::RbacAuthorizer`]).
pub struct AuthzAdapter {
    authorizer: Arc<dyn Authorizer>,
}

impl core::fmt::Debug for AuthzAdapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthzAdapter").finish_non_exhaustive()
    }
}

impl AuthzAdapter {
    /// Wrap any [`rk_authz::Authorizer`].
    #[must_use]
    pub fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self { authorizer }
    }
}

impl KubeletAuthorizer for AuthzAdapter {
    fn authorize(&self, identity: &Identity, attrs: &AuthzAttrs<'_>) -> bool {
        let resource = ResourceAttrs::new("", "nodes")
            .subresource(attrs.subresource)
            .name(attrs.node_name);
        let req = AuthzRequest::resource(rk_authz::user_info(identity), attrs.verb, "", resource);
        let mut full = Attributes::new(req);
        full.uid = &identity.uid;
        full.extra = Extra::Identity(&identity.extra);
        full.api_version = "v1";
        self.authorizer.decide(&full) == Decision::Allow
    }
}

/// Required `nodes/<subresource>` permission for a [`Route`] and HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePermission {
    /// Kubernetes verb derived from the HTTP method (`"get"`, `"create"`, ...).
    pub verb: &'static str,
    /// Required `nodes` subresource.
    pub subresource: &'static str,
}

/// Map an HTTP request method to its upstream kubelet RBAC verb
/// (`pkg/kubelet/server/auth.go:mapVerb`).
#[must_use]
pub fn http_method_to_verb(method: &Method) -> &'static str {
    if *method == Method::POST {
        "create"
    } else if *method == Method::PUT {
        "update"
    } else if *method == Method::PATCH {
        "patch"
    } else if *method == Method::DELETE {
        "delete"
    } else {
        "get"
    }
}

/// Map a routed endpoint and HTTP method to its primary upstream kubelet
/// `nodes/<subresource>` permission (`pkg/kubelet/server/auth.go`).
///
/// For `/healthz` and `/configz`, [`authorize_route`] checks `get nodes/healthz` (or
/// `get nodes/configz`) first and falls back to `get nodes/proxy` if denied (matching
/// upstream `pkg/kubelet/server/auth.go` `GetRequestAttributes` with
/// `KubeletFineGrainedAuthz`).
#[must_use]
pub fn route_permission(route: &Route, method: &Method) -> RoutePermission {
    let verb = http_method_to_verb(method);
    let subresource = match route {
        Route::Metrics | Route::MetricsCadvisor | Route::MetricsProbes | Route::MetricsResource => {
            SUBRESOURCE_METRICS
        }
        Route::StatsSummary => SUBRESOURCE_STATS,
        Route::Healthz => SUBRESOURCE_HEALTHZ,
        Route::Configz => SUBRESOURCE_CONFIGZ,
        Route::Pods | Route::RunningPods => SUBRESOURCE_PODS,
        Route::Logs => SUBRESOURCE_LOG,
        Route::ContainerLogs(_) | Route::Exec(_) | Route::Attach(_) | Route::PortForward(_) => {
            SUBRESOURCE_PROXY
        }
    };
    RoutePermission { verb, subresource }
}

/// Whether `route` is authorized by `nodes/proxy` when its fine-grained
/// subresource is denied (upstream checks `[healthz|configz, proxy]`).
const fn has_proxy_fallback(route: &Route) -> bool {
    matches!(
        route,
        Route::Healthz | Route::Configz | Route::Pods | Route::RunningPods
    )
}

/// Evaluate whether `identity` may invoke `route` with `method` on `node_name`.
///
/// For `/healthz` and `/configz`, checks least-privilege `get nodes/healthz` (or
/// `get nodes/configz`) first and falls back to `get nodes/proxy` only if denied.
/// `/containerLogs` stays strictly on `get nodes/proxy`.
#[must_use]
pub fn authorize_route(
    authorizer: &dyn KubeletAuthorizer,
    identity: &Identity,
    route: &Route,
    method: &Method,
    node_name: &str,
) -> bool {
    let perm = route_permission(route, method);
    let attrs = AuthzAttrs {
        verb: perm.verb,
        subresource: perm.subresource,
        node_name,
    };
    if authorizer.authorize(identity, &attrs) {
        return true;
    }
    if has_proxy_fallback(route) {
        let fallback = AuthzAttrs {
            verb: perm.verb,
            subresource: SUBRESOURCE_PROXY,
            node_name,
        };
        return authorizer.authorize(identity, &fallback);
    }
    false
}

/// [`authorize_route`] through [`KubeletAuthorizer::authorize_async`] (same
/// permissions and `/healthz` / `/configz` fallback); what the server evaluates per request.
pub async fn authorize_route_async(
    authorizer: &dyn KubeletAuthorizer,
    identity: &Identity,
    route: &Route,
    method: &Method,
    node_name: &str,
) -> bool {
    let perm = route_permission(route, method);
    let attrs = AuthzAttrs {
        verb: perm.verb,
        subresource: perm.subresource,
        node_name,
    };
    if authorizer.authorize_async(identity, attrs).await {
        return true;
    }
    if has_proxy_fallback(route) {
        let fallback = AuthzAttrs {
            verb: perm.verb,
            subresource: SUBRESOURCE_PROXY,
            node_name,
        };
        return authorizer.authorize_async(identity, fallback).await;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ContainerRef, PodRef};
    use rk_authn::{
        BoundObjectKind, InMemoryBoundObjectStore, IssueTokenParams, ObjectRef,
        ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing,
    };

    struct SubresourceAllow {
        verb: &'static str,
        subresource: &'static str,
        node: &'static str,
    }

    impl KubeletAuthorizer for SubresourceAllow {
        fn authorize(&self, _identity: &Identity, attrs: &AuthzAttrs<'_>) -> bool {
            attrs.verb == self.verb
                && attrs.subresource == self.subresource
                && attrs.node_name == self.node
        }
    }

    /// Only answers through the async hook (a remote `SubjectAccessReview`
    /// stand-in): its sync `authorize` always denies.
    struct AsyncOnly(SubresourceAllow);

    impl KubeletAuthorizer for AsyncOnly {
        fn authorize(&self, _identity: &Identity, _attrs: &AuthzAttrs<'_>) -> bool {
            false
        }

        fn authorize_async<'a>(
            &'a self,
            identity: &'a Identity,
            attrs: AuthzAttrs<'a>,
        ) -> crate::backend::BoxFuture<'a, bool> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.authorize(identity, &attrs)
            })
        }
    }

    /// The server's per-request check goes through `authorize_async` with
    /// the same permission mapping and `/healthz` fallback as the sync path;
    /// the default hook delegates to the sync `authorize`.
    #[tokio::test]
    async fn async_route_authorization_uses_the_async_hook() {
        let id = Identity::new("kube-apiserver-kubelet-client");
        let ctr = ContainerRef {
            pod: PodRef {
                namespace: "default".into(),
                name: "web".into(),
                uid: None,
            },
            container: "app".into(),
        };
        let exec = Route::Exec(ctr.clone());
        let logs = Route::ContainerLogs(ctr);
        let proxy_create = AsyncOnly(SubresourceAllow {
            verb: "create",
            subresource: SUBRESOURCE_PROXY,
            node: "node-1",
        });
        for (route, method, node, want) in [
            (&exec, Method::POST, "node-1", true),
            (&exec, Method::POST, "node-2", false),
            (&exec, Method::GET, "node-1", false),
            (&logs, Method::GET, "node-1", false),
        ] {
            let got = authorize_route_async(&proxy_create, &id, route, &method, node).await;
            assert_eq!(got, want, "{route:?} {method} {node}");
        }
        // The sync path never consults the async hook.
        assert!(!authorize_route(
            &proxy_create,
            &id,
            &exec,
            &Method::POST,
            "node-1"
        ));
        // `/healthz` falls back to `nodes/proxy` through the async hook too.
        let proxy_get = AsyncOnly(SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_PROXY,
            node: "node-1",
        });
        assert!(
            authorize_route_async(&proxy_get, &id, &Route::Healthz, &Method::GET, "node-1").await
        );
        // Default hook = sync `authorize`.
        let sync_only = SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_PROXY,
            node: "node-1",
        };
        assert!(authorize_route_async(&sync_only, &id, &logs, &Method::GET, "node-1").await);
        assert!(!authorize_route_async(&sync_only, &id, &logs, &Method::GET, "node-2").await);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn upstream_kubelet_route_permissions() {
        let id = Identity::new("alice");
        let pod = PodRef {
            namespace: "default".into(),
            name: "web".into(),
            uid: None,
        };
        let ctr = ContainerRef {
            pod: pod.clone(),
            container: "app".into(),
        };
        let logs = Route::ContainerLogs(ctr.clone());
        let exec = Route::Exec(ctr.clone());
        let attach = Route::Attach(ctr);
        let pf = Route::PortForward(pod);

        // `get nodes/log` must be DENIED on `/containerLogs` (only `/logs` uses `nodes/log`).
        let log_only = SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_LOG,
            node: "node-1",
        };
        assert!(!authorize_route(
            &log_only,
            &id,
            &logs,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &log_only,
            &id,
            &exec,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &log_only,
            &id,
            &Route::MetricsResource,
            &Method::GET,
            "node-1"
        ));

        // `get nodes/proxy` allows GET on /containerLogs, /healthz, and GET upgrades on exec/attach/portForward,
        // but NOT POST on exec/attach/portForward or GET on /metrics/resource.
        let proxy_get = SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_PROXY,
            node: "node-1",
        };
        assert!(authorize_route(
            &proxy_get,
            &id,
            &logs,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &proxy_get,
            &id,
            &logs,
            &Method::GET,
            "node-2"
        ));
        assert!(authorize_route(
            &proxy_get,
            &id,
            &Route::Healthz,
            &Method::GET,
            "node-1"
        ));
        assert!(authorize_route(
            &proxy_get,
            &id,
            &exec,
            &Method::GET,
            "node-1"
        ));
        assert!(authorize_route(
            &proxy_get,
            &id,
            &attach,
            &Method::GET,
            "node-1"
        ));
        assert!(authorize_route(
            &proxy_get,
            &id,
            &pf,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &proxy_get,
            &id,
            &exec,
            &Method::POST,
            "node-1"
        ));
        assert!(!authorize_route(
            &proxy_get,
            &id,
            &pf,
            &Method::POST,
            "node-1"
        ));
        assert!(!authorize_route(
            &proxy_get,
            &id,
            &Route::MetricsResource,
            &Method::GET,
            "node-1"
        ));

        // `create nodes/proxy` allows POST on exec/attach/portForward, but NOT GET.
        let proxy_create = SubresourceAllow {
            verb: "create",
            subresource: SUBRESOURCE_PROXY,
            node: "node-1",
        };
        assert!(authorize_route(
            &proxy_create,
            &id,
            &exec,
            &Method::POST,
            "node-1"
        ));
        assert!(authorize_route(
            &proxy_create,
            &id,
            &attach,
            &Method::POST,
            "node-1"
        ));
        assert!(authorize_route(
            &proxy_create,
            &id,
            &pf,
            &Method::POST,
            "node-1"
        ));
        assert!(!authorize_route(
            &proxy_create,
            &id,
            &exec,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &proxy_create,
            &id,
            &logs,
            &Method::GET,
            "node-1"
        ));

        let metrics_only = SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_METRICS,
            node: "node-1",
        };
        assert!(authorize_route(
            &metrics_only,
            &id,
            &Route::MetricsResource,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &metrics_only,
            &id,
            &logs,
            &Method::GET,
            "node-1"
        ));

        // P2-5: caller with ONLY `get nodes/healthz` gets allowed on `/healthz`,
        // but denied on `/containerLogs`, `/exec`, and `/metrics/resource`.
        let healthz_only = SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_HEALTHZ,
            node: "node-1",
        };
        assert!(authorize_route(
            &healthz_only,
            &id,
            &Route::Healthz,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &healthz_only,
            &id,
            &Route::Healthz,
            &Method::GET,
            "node-2"
        ));
        assert!(!authorize_route(
            &healthz_only,
            &id,
            &logs,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &healthz_only,
            &id,
            &exec,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &healthz_only,
            &id,
            &Route::MetricsResource,
            &Method::GET,
            "node-1"
        ));
    }

    /// Upstream `pkg/kubelet/server/auth.go`: `/stats/*` is `nodes/stats`
    /// (verb from the HTTP method), never `nodes/metrics` / `nodes/proxy`;
    /// `/metrics/resource` stays `nodes/metrics`.
    #[test]
    fn stats_summary_requires_nodes_stats() {
        let id = Identity::new("otel");
        let stats_get = SubresourceAllow {
            verb: "get",
            subresource: SUBRESOURCE_STATS,
            node: "node-1",
        };
        let route = Route::StatsSummary;
        assert_eq!(
            route_permission(&route, &Method::GET),
            RoutePermission {
                verb: "get",
                subresource: SUBRESOURCE_STATS
            }
        );
        assert_eq!(
            route_permission(&route, &Method::POST),
            RoutePermission {
                verb: "create",
                subresource: SUBRESOURCE_STATS
            }
        );
        assert!(authorize_route(
            &stats_get,
            &id,
            &route,
            &Method::GET,
            "node-1"
        ));
        // Another node's name, `POST` (`create`), and other endpoints are denied.
        assert!(!authorize_route(
            &stats_get,
            &id,
            &route,
            &Method::GET,
            "node-2"
        ));
        assert!(!authorize_route(
            &stats_get,
            &id,
            &route,
            &Method::POST,
            "node-1"
        ));
        assert!(!authorize_route(
            &stats_get,
            &id,
            &Route::MetricsResource,
            &Method::GET,
            "node-1"
        ));
        assert!(!authorize_route(
            &stats_get,
            &id,
            &Route::Healthz,
            &Method::GET,
            "node-1"
        ));
        // Neither `nodes/metrics` nor `nodes/proxy` grants `/stats/summary`.
        for sub in [SUBRESOURCE_METRICS, SUBRESOURCE_PROXY, SUBRESOURCE_HEALTHZ] {
            let other = SubresourceAllow {
                verb: "get",
                subresource: sub,
                node: "node-1",
            };
            assert!(
                !authorize_route(&other, &id, &route, &Method::GET, "node-1"),
                "{sub}"
            );
        }
    }

    /// Upstream `KubeletFineGrainedAuthz`: `/configz` is `get nodes/configz`,
    /// falling back to `get nodes/proxy`; no other subresource (not even
    /// `nodes/healthz`) grants it, and `nodes/configz` grants nothing else.
    #[test]
    fn configz_requires_nodes_configz_or_proxy() {
        let id = Identity::new("e2e-node");
        let route = Route::Configz;
        assert_eq!(
            route_permission(&route, &Method::GET),
            RoutePermission {
                verb: "get",
                subresource: SUBRESOURCE_CONFIGZ
            }
        );
        let allow = |subresource| SubresourceAllow {
            verb: "get",
            subresource,
            node: "node-1",
        };
        for sub in [SUBRESOURCE_CONFIGZ, SUBRESOURCE_PROXY] {
            assert!(
                authorize_route(&allow(sub), &id, &route, &Method::GET, "node-1"),
                "{sub}"
            );
            assert!(
                !authorize_route(&allow(sub), &id, &route, &Method::GET, "node-2"),
                "{sub} on another node"
            );
        }
        for sub in [
            SUBRESOURCE_HEALTHZ,
            SUBRESOURCE_STATS,
            SUBRESOURCE_METRICS,
            SUBRESOURCE_LOG,
        ] {
            assert!(
                !authorize_route(&allow(sub), &id, &route, &Method::GET, "node-1"),
                "{sub}"
            );
        }
        let configz_only = allow(SUBRESOURCE_CONFIGZ);
        for other in [
            Route::Healthz,
            Route::StatsSummary,
            Route::MetricsResource,
            Route::Metrics,
            Route::Pods,
            Route::RunningPods,
            Route::Logs,
        ] {
            assert!(
                !authorize_route(&configz_only, &id, &other, &Method::GET, "node-1"),
                "{other:?}"
            );
        }
    }

    /// F-244 follow-up (audit2): the library [`ChainAuthenticator`]
    /// honours the connection memo the listener hands it: repeated requests
    /// of one connection verify the chain once, with the identity of an
    /// un-memoized verification; another memo verifies on its own.
    #[test]
    fn chain_authenticator_verifies_x509_once_per_connection_memo() {
        use rk_authn::{CaBootstrapConfig, CaBundle, ClusterCa, LeafCertSpec, X509Authenticator};
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let alice = ca
            .sign_leaf(
                &LeafCertSpec::client("alice", vec!["devs".to_owned()]),
                &SystemClock,
            )
            .unwrap();
        let x509 = Arc::new(X509Authenticator::new(
            CaBundle::from_single_der(ca.cert_der()).unwrap(),
        ));
        let chain = AuthenticatorChain::new().with_x509(x509);
        let auth =
            ChainAuthenticator::new(Arc::new(chain), Arc::new(InMemoryBoundObjectStore::new()));
        let certs: [&[u8]; 1] = [&alice.cert_der];
        let creds = |memo| Credentials {
            client_cert_chain: &certs,
            authorization_header: None,
            x509_cache: memo,
        };
        let fresh = auth.authenticate(&creds(None)).unwrap();
        assert_eq!(fresh.username, "alice");
        let (one, two) = (X509ConnCache::new(), X509ConnCache::new());
        for _ in 0..3 {
            assert_eq!(auth.authenticate(&creds(Some(&one))).unwrap(), fresh);
        }
        assert_eq!(
            one.full_verifications(),
            1,
            "one chain verification per connection memo"
        );
        assert!(one.is_warm());
        assert_eq!(auth.authenticate(&creds(Some(&two))).unwrap(), fresh);
        assert_eq!(two.full_verifications(), 1);
        assert_eq!(one.full_verifications(), 1);
    }

    /// The memo path keeps the "anonymous is always rejected" contract: a
    /// CA-signed certificate naming `system:anonymous` or the
    /// `system:unauthenticated` group is refused on every request of a
    /// connection (audit2 on F-256).
    #[test]
    fn chain_authenticator_memo_path_rejects_anonymous_certificates() {
        use rk_authn::{CaBootstrapConfig, CaBundle, ClusterCa, LeafCertSpec, X509Authenticator};
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let x509 = Arc::new(X509Authenticator::new(
            CaBundle::from_single_der(ca.cert_der()).unwrap(),
        ));
        let auth = ChainAuthenticator::new(
            Arc::new(AuthenticatorChain::new().with_x509(x509)),
            Arc::new(InMemoryBoundObjectStore::new()),
        );
        for (cn, groups) in [
            ("system:anonymous", vec![]),
            ("mallory", vec![GROUP_SYSTEM_UNAUTHENTICATED.to_owned()]),
        ] {
            let cert = ca
                .sign_leaf(&LeafCertSpec::client(cn, groups), &SystemClock)
                .unwrap();
            let certs: [&[u8]; 1] = [&cert.cert_der];
            let memo = X509ConnCache::new();
            for i in 0..2 {
                let creds = Credentials {
                    client_cert_chain: &certs,
                    authorization_header: None,
                    x509_cache: Some(&memo),
                };
                assert!(
                    auth.authenticate(&creds).is_err(),
                    "{cn}: request {i} on the memo path must be rejected as anonymous"
                );
            }
        }
    }

    #[test]
    fn chain_authenticator_rejects_anonymous_even_when_chain_enables_it() {
        let lookup = Arc::new(InMemoryBoundObjectStore::new());
        let chain = AuthenticatorChain::new().with_allow_anonymous(true);
        let auth = ChainAuthenticator::new(Arc::new(chain), lookup);
        let creds = Credentials {
            client_cert_chain: &[],
            authorization_header: None,
            x509_cache: None,
        };
        assert!(auth.authenticate(&creds).is_err());
    }

    #[test]
    fn chain_authenticator_enforces_bound_object_revocation() {
        let clock = SystemClock;
        let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().unwrap()));
        let sa_authn = Arc::new(
            ServiceAccountTokenAuthenticator::new("https://kubernetes.default.svc", ring).unwrap(),
        );
        let store = Arc::new(InMemoryBoundObjectStore::new());
        store.insert(
            BoundObjectKind::ServiceAccount,
            "default",
            "app-sa",
            "sa-uid-7",
        );
        store.insert_pod("default", "web-0", "pod-uid-42", "app-sa", None);

        let mut params = IssueTokenParams::new("default", "app-sa", "sa-uid-7");
        params.pod = Some(ObjectRef {
            name: "web-0".into(),
            uid: "pod-uid-42".into(),
        });
        let issued = sa_authn.issue_token(&params, &clock).unwrap();

        let chain = AuthenticatorChain::new().with_service_account(sa_authn);
        let lookup: Arc<dyn BoundObjectLookup> = store.clone();
        let auth = ChainAuthenticator::new(Arc::new(chain), lookup);
        let header = format!("Bearer {}", issued.token);
        let creds = Credentials {
            client_cert_chain: &[],
            authorization_header: Some(&header),
            x509_cache: None,
        };
        let id = auth.authenticate(&creds).unwrap();
        assert_eq!(id.username, "system:serviceaccount:default:app-sa");

        // Deleting the bound pod immediately revokes the token!
        store.remove_by_name(BoundObjectKind::Pod, "default", "web-0");
        assert!(auth.authenticate(&creds).is_err());
    }
}
