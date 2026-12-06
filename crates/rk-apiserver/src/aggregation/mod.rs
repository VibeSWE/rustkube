//! Opt-in API aggregation layer ([`ApiPipeline::with_aggregation`],
//! build-graph node `rk-apiserver-aggregation`): `apiregistration.k8s.io/v1`
//! `APIService`s and the `kube-aggregator` that proxies their group-versions
//! to extension API servers.
//!
//! * **Storage**: `apiservices` (+ `/status`) are an ordinary typed kind
//!   ([`crate::kind::types::APIService`], [`validation`]): CRUD, watch,
//!   list, patch and server-side apply come from the generic pipeline.
//! * **Local registration** (upstream `autoregister` / `crdregistration`):
//!   every local group-version of the catalog gets a local `APIService`
//!   (`spec.service: null`) named `<version>.<group>` with the
//!   `kube-aggregator.kubernetes.io/automanaged` label — `onstart` for
//!   built-in groups (seeded once per process and name: a user who deletes
//!   one is not overridden until restart, and a user who drops the label
//!   owns the object, e.g. to point it at an extension server), `true` for
//!   CRD group-versions (kept in sync and deleted with the CRD — persisted
//!   CRDs are recovered first, and every prune carries `uid` +
//!   `resourceVersion` preconditions, so a recreated or relabeled object is
//!   never deleted on a stale listing).
//! * **Availability** (upstream `AvailableConditionController`, run by
//!   [`ApiPipeline::reconcile_aggregation`] — on demand, after every
//!   `APIService` write and periodically from the server's background
//!   loop): local `APIService`s are `Available=True` / `Local`; remote ones
//!   resolve their Service through the pluggable [`ServiceResolver`]
//!   (`ServiceNotFound`, `ServicePortError`, `EndpointsNotFound`,
//!   `MissingEndpoints`) and must answer `GET /apis/<group>/<version>` with
//!   a `2xx` over verified mTLS within [`AggregationConfig::discovery_timeout`]
//!   (`FailedDiscoveryCheck`), then are `Available=True` / `Passed`. The
//!   condition (and its `lastTransitionTime`, moved only when the status
//!   flips) is written through `/status` only when it changed.
//! * **Routing**: requests for `/apis/<group>/<version>[/…]` of a remote
//!   `APIService` — including a group-version a built-in or a CRD also
//!   serves: the `APIService` wins, like upstream — are proxied by the HTTP
//!   server ([`proxy`]; `503` while unavailable). The path is matched after
//!   the exact percent-decoding / validation of local requests
//!   ([`rk_wire::url::decode_path`]), so `/apis/<g>/v%31/…` can never slip
//!   past a takeover to local storage. A remote `APIService` whose client
//!   TLS or Service DNS name is invalid stays a route that answers `503`.
//!   Routes are loaded from storage before the first request is routed and
//!   reloaded after a failed relist (an `APIService` write whose
//!   publication failed): while that load fails, `/apis/…` requests and
//!   discovery / OpenAPI are `503` — never routed by stale routes, never
//!   served from local storage (the pipeline itself also refuses to serve a
//!   remotely owned group-version locally). Everything else, `/apis` and
//!   `/apis/<group>` included, is served locally from the merged catalog.
//!   Once loaded, the routing check is one atomic load for servers without
//!   a remote `APIService`.
//! * **Publication** of routes + the catalog overlay is serialized and
//!   gated by the storage revision of the `APIService` listing it was built
//!   from: an older listing can never overwrite a newer delete or CA
//!   rotation.
//! * **Merged discovery and OpenAPI**: each successful check also caches
//!   the extension's resource list and its OpenAPI v2 / v3 documents
//!   ([`remote`], size-capped and validated); they are overlaid on the
//!   catalog ([`crate::catalog::ApiCatalog::set_remote`]). A failed fetch
//!   keeps the last good documents and marks aggregated discovery `Stale`;
//!   built-in discovery and OpenAPI never wait for (or break on) an
//!   extension.
//! * **`kube-system/extension-apiserver-authentication`**: the
//!   `client-ca-file` and `requestheader-*` keys extension servers
//!   (`sample-apiserver`, metrics-server, KEDA) read to authenticate the
//!   front proxy ([`ApiPipeline::publish_extension_apiserver_authentication`]).

pub(crate) mod client;
pub mod proxy;
pub(crate) mod remote;
pub mod resolver;
pub(crate) mod tls;
pub mod validation;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use rk_api_apiregistration::{APIService, APIServiceCondition, APIServiceSpec};
use rk_api_core::{ConfigMap, Namespace, Service};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{DeleteOptions, Preconditions};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
use rk_client_api::Identity;
use rk_store_api::KvStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::Value;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::Instant;

pub use self::proxy::{
    IdentityHeaders, REMOTE_EXTRA_PREFIX, REMOTE_GROUP, REMOTE_UID, REMOTE_USER,
};
pub use self::remote::AGGREGATOR_USER;
pub use self::resolver::{
    ClusterIpResolver, EndpointResolver, ResolveContext, ServiceResolver, StaticResolver, Target,
    Unavailable, dialable_ip,
};
use self::tls::ClientTls;
use self::validation::{AVAILABLE, DEFAULT_SERVICE_PORT, required_name};
use crate::catalog::{
    RemoteVersion, RemoteVersions, ResourceInfo, VersionInfo, builtin_resource,
    default_version_priority, group_priority,
};
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{ApiPipeline, UpdateMode, WriteOpts};
use crate::registry;

/// `apiregistration.k8s.io`.
pub const GROUP: &str = "apiregistration.k8s.io";
/// Label marking `APIService`s the server registers itself.
pub const AUTOMANAGED_LABEL: &str = "kube-aggregator.kubernetes.io/automanaged";
/// [`AUTOMANAGED_LABEL`] value of built-in group-versions (synced once per
/// process).
pub const AUTOMANAGED_ON_START: &str = "onstart";
/// [`AUTOMANAGED_LABEL`] value of continuously synced (CRD) group-versions.
pub const AUTOMANAGED_TRUE: &str = "true";
/// Namespace of the extension authentication ConfigMap.
pub const EXTENSION_AUTH_NAMESPACE: &str = "kube-system";
/// Name of the extension authentication ConfigMap.
pub const EXTENSION_AUTH_CONFIGMAP: &str = "extension-apiserver-authentication";
/// Common name of the generated front-proxy client certificate.
pub const FRONT_PROXY_CLIENT_CN: &str = "front-proxy-client";
/// `versionPriority` of CRD group-versions (upstream `crdregistration`).
pub const CRD_VERSION_PRIORITY: i32 = 100;
/// Default bound of a proxied connection's dial + TLS + HTTP handshake.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default bound of one availability / document request (upstream `5s`).
pub const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Default background reconcile interval.
pub const DEFAULT_RESYNC_INTERVAL: Duration = Duration::from_secs(30);
/// Largest extension discovery / OpenAPI document accepted (controller
/// fetches and client-facing `/apis/<group>/<version>` discovery alike).
pub const MAX_DOCUMENT_BYTES: usize = 32 * 1024 * 1024;
/// Default bound on a proxied (non-long-running) request's response
/// headers.
pub const DEFAULT_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(60);
/// Default bound on concurrently proxied requests (`429` beyond it).
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1024;

/// Aggregation-layer configuration.
pub struct AggregationConfig {
    /// Front-proxy client certificate chain presented to extension servers
    /// (leaf first, signed by [`Self::requestheader_client_ca_pem`]).
    pub proxy_client_cert_chain: Vec<CertificateDer<'static>>,
    /// Front-proxy client key.
    pub proxy_client_key: PrivateKeyDer<'static>,
    /// PEM CA that signs the front-proxy client certificate
    /// (`requestheader-client-ca-file`).
    pub requestheader_client_ca_pem: String,
    /// PEM CA of client certificates (`client-ca-file`; empty: omitted).
    pub client_ca_pem: String,
    /// Common names allowed to assert identity headers
    /// (`requestheader-allowed-names`).
    pub requestheader_allowed_names: Vec<String>,
    /// Service reference resolution (default [`EndpointResolver`]).
    pub resolver: Arc<dyn ServiceResolver>,
    /// Bound of a proxied connection's dial + handshakes, across every
    /// endpoint tried: each endpoint gets a share of what is left, so a
    /// stalled one fails over to the next in time.
    pub dial_timeout: Duration,
    /// Bound of one availability check / document fetch.
    pub discovery_timeout: Duration,
    /// Background reconcile interval.
    pub resync_interval: Duration,
    /// Bound on a proxied request's response headers (`504` beyond it):
    /// upgrade handshakes are bounded until their `101`; only long-running
    /// requests that are not upgrades (watches, `proxy`, streamed `log`)
    /// are exempt.
    pub response_header_timeout: Duration,
    /// Bound on concurrently proxied requests (each holds a slot until its
    /// response body, watch or upgraded connection ends; `429` beyond it).
    pub max_in_flight: usize,
    /// Refuse to forward extension redirects (`3xx` with `Location` →
    /// `502`; upstream `--aggregator-reject-forwarding-redirect`, default
    /// `true`).
    pub reject_forwarding_redirects: bool,
    /// `requestheader-username-headers` (first entry is emitted).
    pub requestheader_username_headers: Vec<String>,
    /// `requestheader-group-headers` (first entry is emitted).
    pub requestheader_group_headers: Vec<String>,
    /// `requestheader-uid-headers` (first entry is emitted).
    pub requestheader_uid_headers: Vec<String>,
    /// `requestheader-extra-headers-prefix` (first entry is emitted).
    pub requestheader_extra_headers_prefix: Vec<String>,
}

impl core::fmt::Debug for AggregationConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AggregationConfig")
            .field(
                "proxy_client_cert_chain",
                &self.proxy_client_cert_chain.len(),
            )
            .field("proxy_client_key", &"[REDACTED]")
            .field(
                "requestheader_allowed_names",
                &self.requestheader_allowed_names,
            )
            .field("resolver", &self.resolver)
            .field("dial_timeout", &self.dial_timeout)
            .field("discovery_timeout", &self.discovery_timeout)
            .field("resync_interval", &self.resync_interval)
            .field("response_header_timeout", &self.response_header_timeout)
            .field("max_in_flight", &self.max_in_flight)
            .field(
                "reject_forwarding_redirects",
                &self.reject_forwarding_redirects,
            )
            .finish_non_exhaustive()
    }
}

impl AggregationConfig {
    /// A configuration presenting `chain` / `key` (signed by the PEM CA
    /// `requestheader_client_ca_pem`) to extension servers, publishing
    /// `client_ca_pem` as `client-ca-file`; allowed names
    /// `[front-proxy-client]`, [`EndpointResolver`], default timeouts.
    #[must_use]
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        requestheader_client_ca_pem: impl Into<String>,
        client_ca_pem: impl Into<String>,
    ) -> Self {
        Self {
            proxy_client_cert_chain: chain,
            proxy_client_key: key,
            requestheader_client_ca_pem: requestheader_client_ca_pem.into(),
            client_ca_pem: client_ca_pem.into(),
            requestheader_allowed_names: vec![FRONT_PROXY_CLIENT_CN.to_owned()],
            resolver: Arc::new(EndpointResolver),
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            discovery_timeout: DEFAULT_DISCOVERY_TIMEOUT,
            resync_interval: DEFAULT_RESYNC_INTERVAL,
            response_header_timeout: DEFAULT_RESPONSE_HEADER_TIMEOUT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            reject_forwarding_redirects: true,
            requestheader_username_headers: vec![REMOTE_USER.to_owned()],
            requestheader_group_headers: vec![REMOTE_GROUP.to_owned()],
            requestheader_uid_headers: vec![REMOTE_UID.to_owned()],
            requestheader_extra_headers_prefix: vec![REMOTE_EXTRA_PREFIX.to_owned()],
        }
    }

    /// Bootstraps a fresh front-proxy CA (`front-proxy-ca`) and signs a
    /// `front-proxy-client` client certificate with it.
    pub fn generate(client_ca_pem: impl Into<String>) -> ApiResult<Self> {
        let ca = ClusterCa::generate(
            &CaBootstrapConfig {
                common_name: "front-proxy-ca".to_owned(),
                organization: None,
                ..CaBootstrapConfig::default()
            },
            &SystemClock,
        )
        .map_err(|e| ApiError::internal(format!("front-proxy CA: {e}")))?;
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::client(FRONT_PROXY_CLIENT_CN, Vec::new()),
                &SystemClock,
            )
            .map_err(|e| ApiError::internal(format!("front-proxy client certificate: {e}")))?;
        Ok(Self::new(
            vec![CertificateDer::from(leaf.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
            ca.cert_pem(),
            client_ca_pem,
        ))
    }

    /// Replaces the Service resolver.
    #[must_use]
    pub fn with_resolver(mut self, resolver: impl ServiceResolver + 'static) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// Replaces the availability / document request timeout.
    #[must_use]
    pub const fn with_discovery_timeout(mut self, d: Duration) -> Self {
        self.discovery_timeout = d;
        self
    }

    /// Replaces the background reconcile interval.
    #[must_use]
    pub const fn with_resync_interval(mut self, d: Duration) -> Self {
        self.resync_interval = d;
        self
    }

    /// Replaces the dial + handshake timeout.
    #[must_use]
    pub const fn with_dial_timeout(mut self, d: Duration) -> Self {
        self.dial_timeout = d;
        self
    }

    /// Replaces the response-header timeout of proxied requests.
    #[must_use]
    pub const fn with_response_header_timeout(mut self, d: Duration) -> Self {
        self.response_header_timeout = d;
        self
    }

    /// Replaces the bound on concurrently proxied requests (at least 1).
    #[must_use]
    pub const fn with_max_in_flight(mut self, n: usize) -> Self {
        self.max_in_flight = if n == 0 { 1 } else { n };
        self
    }

    /// Whether extension redirects are refused (default `true`).
    #[must_use]
    pub const fn with_reject_forwarding_redirects(mut self, reject: bool) -> Self {
        self.reject_forwarding_redirects = reject;
        self
    }

    /// Replaces the front-proxy identity header names (each list's first
    /// entry is emitted; all of them are stripped from inbound requests).
    #[must_use]
    pub fn with_requestheader_headers(
        mut self,
        username: &[&str],
        group: &[&str],
        uid: &[&str],
        extra_prefix: &[&str],
    ) -> Self {
        let own = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        self.requestheader_username_headers = own(username);
        self.requestheader_group_headers = own(group);
        self.requestheader_uid_headers = own(uid);
        self.requestheader_extra_headers_prefix = own(extra_prefix);
        self
    }

    /// The effective `requestheader-username-headers`: the configured names
    /// that are valid header names (trimmed, case-insensitively deduplicated),
    /// or `[X-Remote-User]` when none is. The single source of truth of both
    /// proxy stamping / stripping ([`Self::identity_headers`]) and the
    /// published ConfigMap ([`Self::authentication_data`]).
    #[must_use]
    pub fn effective_username_headers(&self) -> Vec<String> {
        effective_header_names(&self.requestheader_username_headers, REMOTE_USER)
    }

    /// The effective `requestheader-group-headers` (see
    /// [`Self::effective_username_headers`]; default `[X-Remote-Group]`).
    #[must_use]
    pub fn effective_group_headers(&self) -> Vec<String> {
        effective_header_names(&self.requestheader_group_headers, REMOTE_GROUP)
    }

    /// The effective `requestheader-uid-headers` (see
    /// [`Self::effective_username_headers`]; default `[X-Remote-Uid]`).
    #[must_use]
    pub fn effective_uid_headers(&self) -> Vec<String> {
        effective_header_names(&self.requestheader_uid_headers, REMOTE_UID)
    }

    /// The effective `requestheader-extra-headers-prefix` (see
    /// [`Self::effective_username_headers`]; default `[X-Remote-Extra-]`).
    #[must_use]
    pub fn effective_extra_header_prefixes(&self) -> Vec<String> {
        effective_header_names(
            &self.requestheader_extra_headers_prefix,
            REMOTE_EXTRA_PREFIX,
        )
    }

    /// The proxy's identity headers ([`IdentityHeaders`]), built from the
    /// exact effective lists the ConfigMap publishes.
    #[must_use]
    pub fn identity_headers(&self) -> IdentityHeaders {
        IdentityHeaders::new(
            &self.effective_username_headers(),
            &self.effective_group_headers(),
            &self.effective_uid_headers(),
            &self.effective_extra_header_prefixes(),
        )
    }

    /// The `kube-system/extension-apiserver-authentication` data (upstream
    /// `ClusterAuthenticationTrustController`: JSON string lists); the
    /// `requestheader-*` header lists are the effective ones the proxy
    /// stamps ([`Self::effective_username_headers`], …).
    #[must_use]
    pub fn authentication_data(&self) -> BTreeMap<String, String> {
        let list = |v: &[String]| serde_json::to_string(v).unwrap_or_default();
        let mut m = BTreeMap::new();
        if !self.client_ca_pem.is_empty() {
            m.insert("client-ca-file".to_owned(), self.client_ca_pem.clone());
        }
        m.insert(
            "requestheader-client-ca-file".to_owned(),
            self.requestheader_client_ca_pem.clone(),
        );
        m.insert(
            "requestheader-allowed-names".to_owned(),
            list(&self.requestheader_allowed_names),
        );
        m.insert(
            "requestheader-username-headers".to_owned(),
            list(&self.effective_username_headers()),
        );
        m.insert(
            "requestheader-group-headers".to_owned(),
            list(&self.effective_group_headers()),
        );
        m.insert(
            "requestheader-extra-headers-prefix".to_owned(),
            list(&self.effective_extra_header_prefixes()),
        );
        m.insert(
            "requestheader-uid-headers".to_owned(),
            list(&self.effective_uid_headers()),
        );
        m
    }
}

/// The valid, trimmed, case-insensitively deduplicated header names (or
/// prefixes) of `names`, in order; `[default]` when none is valid.
fn effective_header_names(names: &[String], default: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(names.len().max(1));
    for n in names {
        let n = n.trim();
        let valid = !n.is_empty()
            && http::HeaderName::from_bytes(n.to_ascii_lowercase().as_bytes()).is_ok();
        if valid && !out.iter().any(|o| o.eq_ignore_ascii_case(n)) {
            out.push(n.to_owned());
        }
    }
    if out.is_empty() {
        out.push(default.to_owned());
    }
    out
}

/// `spec.service` of a remote `APIService` (port defaulted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRef {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Port.
    pub port: i32,
}

impl ServiceRef {
    fn of(spec: &APIServiceSpec) -> Option<Self> {
        spec.service.as_ref().map(|s| Self {
            namespace: s.namespace.clone(),
            name: s.name.clone(),
            port: s.port.unwrap_or(DEFAULT_SERVICE_PORT),
        })
    }
}

/// One proxied group-version.
#[derive(Debug)]
pub(crate) struct Route {
    /// The `APIService`'s Service reference.
    pub(crate) service: ServiceRef,
    /// `Available=True` (requests are `503` otherwise).
    pub(crate) available: bool,
    /// Client TLS (verified against the `caBundle`); `None` when invalid.
    pub(crate) tls: Option<Arc<ClientTls>>,
    /// `<service>.<namespace>.svc`; `None` when invalid.
    pub(crate) server_name: Option<ServerName<'static>>,
    /// Why the route can never be dialed (invalid client TLS or Service DNS
    /// name): requests are `503`, never served locally.
    pub(crate) broken: Option<String>,
}

/// `group` → `version` → proxied route.
type RouteTable = BTreeMap<String, BTreeMap<String, Arc<Route>>>;

/// The last fetched documents of one remote `APIService`.
#[derive(Clone, Debug, Default)]
struct Docs {
    /// The spec the documents were fetched for.
    spec: APIServiceSpec,
    resources: Option<Vec<ResourceInfo>>,
    stale: bool,
    v2: Option<Arc<Value>>,
    v3: Option<Arc<Value>>,
}

/// The aggregation machinery of one pipeline.
pub(crate) struct AggregationState {
    pub(crate) cfg: AggregationConfig,
    /// The configured front-proxy identity headers.
    pub(crate) headers: IdentityHeaders,
    /// Proxied-request slots ([`AggregationConfig::max_in_flight`]).
    pub(crate) inflight: Arc<Semaphore>,
    /// Endpoint rotation counter.
    rr: AtomicUsize,
    /// Proxied routes.
    routes: RwLock<Arc<RouteTable>>,
    /// Any remote route exists (the only hot-path check).
    has_remote: AtomicBool,
    /// Routes were published at least once.
    loaded: AtomicBool,
    /// Built-in (`onstart`) `APIService` names this process seeded (each
    /// at most once: a user who deletes one is not overridden).
    onstart_seeded: Mutex<BTreeSet<String>>,
    /// Serializes reconciles.
    sync: tokio::sync::Mutex<()>,
    /// Serializes list-through-publish.
    publish: tokio::sync::Mutex<()>,
    /// Storage revision of the listing last published (monotonic).
    published_rev: AtomicU64,
    /// Wakes the background controller.
    kick: Notify,
    /// `APIService` name → client TLS of its spec.
    tls: Mutex<BTreeMap<String, (APIServiceSpec, Arc<ClientTls>)>>,
    /// `APIService` name → last fetched documents.
    docs: Mutex<BTreeMap<String, Docs>>,
    /// The last reconcile error.
    last_error: Mutex<Option<String>>,
}

impl core::fmt::Debug for AggregationState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AggregationState")
            .field("cfg", &self.cfg)
            .field("has_remote", &self.has_remote.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AggregationState {
    fn new(cfg: AggregationConfig) -> Self {
        Self {
            headers: cfg.identity_headers(),
            inflight: Arc::new(Semaphore::new(cfg.max_in_flight.max(1))),
            cfg,
            rr: AtomicUsize::new(0),
            routes: RwLock::new(Arc::new(BTreeMap::new())),
            has_remote: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            onstart_seeded: Mutex::new(BTreeSet::new()),
            sync: tokio::sync::Mutex::new(()),
            publish: tokio::sync::Mutex::new(()),
            published_rev: AtomicU64::new(0),
            kick: Notify::new(),
            tls: Mutex::new(BTreeMap::new()),
            docs: Mutex::new(BTreeMap::new()),
            last_error: Mutex::new(None),
        }
    }

    /// The next endpoint rotation start.
    pub(crate) fn next_start(&self) -> usize {
        self.rr.fetch_add(1, Ordering::Relaxed)
    }

    /// The route of `group/version`.
    fn route(&self, group: &str, version: &str) -> Option<Arc<Route>> {
        let routes = Arc::clone(&self.routes.read().unwrap_or_else(PoisonError::into_inner));
        routes.get(group)?.get(version).cloned()
    }

    /// Admits a publication built from a listing at storage revision `rev`:
    /// `false` when a newer listing was already published (the caller
    /// then publishes nothing). Monotonic: equal revisions are admitted
    /// (newer documents of the same objects).
    fn admit_publication(&self, rev: u64) -> bool {
        self.published_rev.fetch_max(rev, Ordering::AcqRel) <= rev
    }

    /// Records the `onstart` `APIService` `name` as seeded by this process.
    fn mark_onstart_seeded(&self, name: String) {
        self.onstart_seeded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name);
    }

    /// The (cached) client TLS of `a`.
    fn tls_for(&self, a: &APIService) -> ApiResult<Arc<ClientTls>> {
        let mut g = self.tls.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((spec, t)) = g.get(&a.metadata.name) {
            if spec == &a.spec {
                return Ok(Arc::clone(t));
            }
        }
        let t = Arc::new(tls::client_tls(
            &a.spec,
            &self.cfg.proxy_client_cert_chain,
            &self.cfg.proxy_client_key,
        )?);
        g.insert(a.metadata.name.clone(), (a.spec.clone(), Arc::clone(&t)));
        Ok(t)
    }

    fn docs_of(&self, a: &APIService) -> Docs {
        self.docs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&a.metadata.name)
            .filter(|d| d.spec == a.spec)
            .cloned()
            .unwrap_or_else(|| Docs {
                spec: a.spec.clone(),
                stale: true,
                ..Docs::default()
            })
    }

    fn set_docs(&self, name: &str, d: Docs) {
        self.docs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), d);
    }

    /// Marks the published routes unloaded (they may be stale) and hands
    /// back `e`: every routing decision reloads them first. Serialized with
    /// publications, so an in-flight one built from an older listing
    /// cannot mark them loaded again afterwards.
    #[cold]
    #[inline(never)]
    async fn invalidate_routes(&self, e: ApiError) -> ApiError {
        let _serialized = self.publish.lock().await;
        self.loaded.store(false, Ordering::Release);
        e
    }

    fn record(&self, r: &ApiResult<()>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            r.as_ref().err().map(|e| e.message().to_owned());
    }
}

/// `(group, version)` of a decoded `/apis/<group>/<version>[/…]` path.
fn split_group_version(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/apis/")?;
    let mut it = rest.split('/');
    let g = it.next()?;
    let v = it.next()?;
    (!g.is_empty() && !v.is_empty()).then_some((g, v))
}

/// Identity of the in-process aggregator controllers.
fn controller_identity() -> Identity {
    let mut id = Identity::new(remote::AGGREGATOR_USER);
    id.groups.push("system:masters".to_owned());
    id
}

/// The `Available` condition of `a`, if any.
fn available_condition(a: &APIService) -> Option<&APIServiceCondition> {
    a.status.conditions.iter().find(|c| c.type_ == AVAILABLE)
}

/// Whether `a` is `Available=True`.
#[must_use]
pub fn is_available(a: &APIService) -> bool {
    available_condition(a).is_some_and(|c| c.status == "True")
}

/// Whether `(group, version)` is one of this server's built-in
/// group-versions (registered `onstart`).
pub(crate) fn is_builtin_gv(group: &str, version: &str) -> bool {
    matches!(
        group,
        "apiextensions.k8s.io"
            | "apiregistration.k8s.io"
            | "authentication.k8s.io"
            | "authorization.k8s.io"
    ) || registry::ALL
        .iter()
        .any(|d| d.group == group && d.version == version)
}

/// The outcome of one availability check.
struct Check {
    status: &'static str,
    reason: &'static str,
    message: String,
}

impl Check {
    fn passed(reason: &'static str, message: &str) -> Self {
        Self {
            status: "True",
            reason,
            message: message.to_owned(),
        }
    }

    fn failed(u: Unavailable) -> Self {
        Self {
            status: "False",
            reason: u.reason,
            message: u.message,
        }
    }
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Serves `apiregistration.k8s.io/v1` `apiservices` and enables the
    /// aggregation layer (off by default: the built-in Phase-1 catalog is
    /// unchanged unless enabled). An [`crate::ApiServer`] over this pipeline
    /// proxies remote group-versions and runs the background controller.
    #[must_use]
    pub fn with_aggregation(mut self, cfg: AggregationConfig) -> Self {
        self.aggregation = Some(Arc::new(AggregationState::new(cfg)));
        let v = VersionInfo {
            version: "v1".to_owned(),
            resources: vec![builtin_resource(&registry::APISERVICES)],
        };
        self.catalog.install(GROUP, group_priority(GROUP), &v);
        self
    }

    /// Whether the aggregation layer is enabled.
    #[must_use]
    pub fn aggregation_enabled(&self) -> bool {
        self.aggregation.is_some()
    }

    /// The aggregation configuration (`None` when disabled).
    #[must_use]
    pub fn aggregation_config(&self) -> Option<&AggregationConfig> {
        self.aggregation.as_deref().map(|s| &s.cfg)
    }

    /// The error of the last failed aggregation reconcile.
    #[must_use]
    pub fn aggregation_error(&self) -> Option<String> {
        self.aggregation.as_ref().and_then(|s| {
            s.last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// The aggregation state (`None` when disabled).
    pub(crate) fn aggregation_state(&self) -> Option<&AggregationState> {
        self.aggregation.as_deref()
    }

    /// The proxied route of raw request path `path` (`/apis/<g>/<v>[/…]` of
    /// a remote `APIService`), matched on the path decoded and validated
    /// exactly like local requests ([`rk_wire::url::decode_path`]); a single
    /// atomic load when none is registered. A path that does not decode is
    /// never routed (the local router rejects it with the same `400`).
    #[inline]
    pub(crate) fn aggregation_route(&self, path: &str) -> Option<Arc<Route>> {
        let st = self.aggregation.as_ref()?;
        if !st.has_remote.load(Ordering::Acquire) {
            return None;
        }
        Self::route_of(st, path)
    }

    #[cold]
    #[inline(never)]
    fn route_of(st: &AggregationState, path: &str) -> Option<Arc<Route>> {
        let mut buf = Vec::new();
        let decoded = rk_wire::url::decode_path(path, &mut buf).ok()?;
        let (g, v) = split_group_version(decoded)?;
        st.route(g, v)
    }

    /// Whether routes still have to be loaded before a request may be
    /// routed (two atomic-free loads when disabled, one when loaded).
    #[inline]
    pub(crate) fn aggregation_needs_load(&self) -> bool {
        self.aggregation
            .as_ref()
            .is_some_and(|st| !st.loaded.load(Ordering::Acquire))
    }

    /// Cold path before the first publication (or after a failed relist):
    /// publishes routes and the catalog overlay from the stored
    /// `APIService`s (no network). A failure is recorded and returned as
    /// `503`; callers never route, serve discovery or serve local storage
    /// for `/apis/…` on a failed load.
    pub(crate) async fn aggregation_load(&self) -> ApiResult<()> {
        let Some(st) = &self.aggregation else {
            return Ok(());
        };
        if st.loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        let r = Box::pin(self.publish_aggregation(st)).await;
        if r.is_err() {
            st.record(&r);
        }
        r.map_err(|e| {
            ApiError::unavailable(format!(
                "aggregated API routes are not loaded yet: {}",
                e.message()
            ))
        })
    }

    /// Refuses (`503`) to serve `group/version` from local storage while a
    /// remote `APIService` owns it: in-process callers of
    /// [`ApiPipeline::handle`] must never bypass a takeover (the HTTP server
    /// proxies such requests before they reach the pipeline).
    #[inline]
    pub(crate) fn aggregation_local_guard(&self, group: &str, version: &str) -> ApiResult<()> {
        let Some(st) = &self.aggregation else {
            return Ok(());
        };
        if !st.has_remote.load(Ordering::Acquire) {
            return Ok(());
        }
        match st.route(group, version) {
            None => Ok(()),
            Some(_) => Err(remotely_served(group, version)),
        }
    }

    /// Wakes the background aggregation controller.
    pub(crate) fn kick_aggregation(&self) {
        if let Some(st) = &self.aggregation {
            st.kick.notify_one();
        }
    }

    /// After a committed `APIService` write: republishes routes and the
    /// overlay at once and wakes the availability controller. A failed
    /// relist marks the routes unloaded ([`Self::publish_aggregation`]): the
    /// next request reloads them before it is routed and is refused (`503`)
    /// while that fails — never routed by the routes from before the write,
    /// never served from local storage.
    pub(crate) async fn after_api_service_write<T>(&self, out: ApiResult<T>) -> ApiResult<T> {
        if let Some(st) = &self.aggregation {
            let r = Box::pin(self.publish_aggregation(st)).await;
            if r.is_err() {
                st.record(&r);
            }
            st.kick.notify_one();
        }
        out
    }

    /// Runs the registration and availability controllers once: local
    /// `APIService`s registered, every `APIService`'s `Available` condition
    /// checked (remote ones over the network) and written when it changed,
    /// extension documents refreshed, routes and the discovery / OpenAPI
    /// overlay published, and the extension authentication ConfigMap
    /// published. The outcome is recorded ([`Self::aggregation_error`]).
    pub async fn reconcile_aggregation(&self) -> ApiResult<()> {
        let Some(st) = self.aggregation.clone() else {
            return Ok(());
        };
        let _guard = st.sync.lock().await;
        let r = Box::pin(self.reconcile_aggregation_locked(&st)).await;
        st.record(&r);
        r
    }

    async fn reconcile_aggregation_locked(&self, st: &AggregationState) -> ApiResult<()> {
        let registered = Box::pin(self.register_local_api_services(st)).await;
        // Registration may have rewritten or pruned `APIService`s (a remote
        // one turned local, a stale one deleted): until the publication
        // below runs, the published routes may be stale. Any early return
        // before it therefore marks them unloaded — the next request
        // reloads them first (`503` while that fails), never forwarding to
        // a backend whose `APIService` registration just removed.
        let services = match self.list_all::<APIService>("").await {
            Ok(s) => s,
            Err(e) => return Err(st.invalidate_routes(e).await),
        };
        for a in &services {
            let check = if a.spec.service.is_none() {
                Check::passed("Local", "Local APIServices are always available")
            } else {
                Box::pin(self.check_remote(st, a)).await
            };
            if let Err(e) = Box::pin(self.write_available(a, &check)).await {
                return Err(st.invalidate_routes(e).await);
            }
        }
        Box::pin(self.publish_aggregation(st)).await?;
        Box::pin(self.publish_extension_apiserver_authentication()).await?;
        registered
    }

    /// Upstream `autoregister` + `crdregistration`: a local `APIService` per
    /// local catalog group-version; stale CRD ones are pruned.
    async fn register_local_api_services(&self, st: &AggregationState) -> ApiResult<()> {
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        if self.crds.is_some() {
            // Persisted CRDs must be in the catalog before stale CRD
            // `APIService`s are pruned (a restart never deletes them).
            Box::pin(self.crd_ready(false)).await?;
        }
        let snap = self.catalog.snapshot();
        let existing: BTreeMap<String, APIService> = self
            .list_all::<APIService>("")
            .await?
            .into_iter()
            .map(|a| (a.metadata.name.clone(), a))
            .collect();
        let seeded = st
            .onstart_seeded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut desired = BTreeSet::new();
        for g in snap.groups() {
            for v in &g.versions {
                // The built-in metrics API is automanaged `onstart` like
                // any built-in, but keeps metrics-server's manifest
                // priorities (`100` / `100`) and never takes back a
                // user-owned remote spec (a takeover survives restarts).
                let metrics = self.serves_builtin_metrics(&g.name, &v.version);
                let builtin = metrics || is_builtin_gv(&g.name, &v.version);
                let name = required_name(&g.name, &v.version);
                desired.insert(name.clone());
                if builtin && seeded.contains(&name) {
                    continue;
                }
                let spec = APIServiceSpec {
                    group: g.name.clone(),
                    version: v.version.clone(),
                    group_priority_minimum: g.priority,
                    version_priority: if builtin && !metrics {
                        default_version_priority(&v.version)
                    } else {
                        CRD_VERSION_PRIORITY
                    },
                    ..APIServiceSpec::default()
                };
                let label = if builtin {
                    AUTOMANAGED_ON_START
                } else {
                    AUTOMANAGED_TRUE
                };
                match existing.get(&name) {
                    None => {
                        let mut a = APIService::default();
                        a.metadata.name.clone_from(&name);
                        a.metadata.labels = Some(BTreeMap::from([(
                            AUTOMANAGED_LABEL.to_owned(),
                            label.to_owned(),
                        )]));
                        a.spec = spec;
                        match Box::pin(self.create::<APIService>("", a, &w)).await {
                            Ok(_) => {}
                            Err(e) if e.code() == 409 => {}
                            Err(e) => return Err(e),
                        }
                    }
                    Some(cur) => {
                        let managed = automanaged(cur);
                        let sync = (managed == Some(AUTOMANAGED_TRUE)
                            || (builtin && managed == Some(AUTOMANAGED_ON_START)))
                            && !(metrics && cur.spec.service.is_some());
                        if sync && cur.spec != spec {
                            let mut next = cur.clone();
                            next.spec = spec;
                            match Box::pin(self.update::<APIService>(
                                "",
                                &name,
                                next,
                                UpdateMode::Main,
                                &w,
                            ))
                            .await
                            {
                                Ok(_) => {}
                                Err(e) if matches!(e.code(), 404 | 409) => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
                if builtin {
                    // Recorded as soon as it is confirmed (created, already
                    // present or synced): a later item's failure never makes
                    // the next reconcile re-seed one a user deleted since.
                    st.mark_onstart_seeded(name);
                }
            }
        }
        let stale: Vec<&APIService> = existing
            .iter()
            .filter(|(name, cur)| {
                automanaged(cur) == Some(AUTOMANAGED_TRUE) && !desired.contains(*name)
            })
            .map(|(_, cur)| cur)
            .collect();
        Box::pin(self.prune_api_services(&stale, &w)).await
    }

    /// Deletes each stale automanaged `APIService` of a listing — only the
    /// exact object listed (`uid` + `resourceVersion` preconditions): one
    /// recreated, relabeled or otherwise changed since survives.
    async fn prune_api_services(&self, stale: &[&APIService], w: &WriteOpts<'_>) -> ApiResult<()> {
        for cur in stale {
            let opts = DeleteOptions {
                preconditions: Some(Box::new(Preconditions {
                    uid: Some(cur.metadata.uid.clone()),
                    resource_version: Some(cur.metadata.resource_version.clone()),
                })),
                ..DeleteOptions::default()
            };
            match Box::pin(self.delete::<APIService>("", &cur.metadata.name, &opts, w)).await {
                Ok(_) => {}
                Err(e) if matches!(e.code(), 404 | 409) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Resolves a remote `APIService`'s Service reference through the
    /// configured [`ServiceResolver`] to every dialable address (the
    /// Service — and, for resolvers that read them, its `EndpointSlice`s —
    /// are read from storage).
    pub(crate) async fn resolve_api_service(
        &self,
        svc: &ServiceRef,
    ) -> Result<Vec<Target>, Unavailable> {
        let Some(st) = &self.aggregation else {
            return Err(Unavailable::new(
                "ServiceAccessError",
                "aggregation is disabled",
            ));
        };
        let access = |e: &ApiError| Unavailable::new("ServiceAccessError", e.message());
        let service = self
            .lookup::<Service>(&svc.namespace, &svc.name)
            .await
            .map_err(|e| access(&e))?;
        let slices: Vec<EndpointSlice> = if st.cfg.resolver.uses_endpoint_slices() {
            self.list_all::<EndpointSlice>(&svc.namespace)
                .await
                .map_err(|e| access(&e))?
                .into_iter()
                .filter(|s| {
                    s.metadata
                        .labels
                        .as_ref()
                        .and_then(|l| l.get(resolver::SERVICE_NAME_LABEL))
                        .is_some_and(|n| *n == svc.name)
                })
                .collect()
        } else {
            Vec::new()
        };
        let targets = st.cfg.resolver.resolve_all(&ResolveContext {
            namespace: &svc.namespace,
            name: &svc.name,
            port: svc.port,
            service: service.as_ref(),
            endpoint_slices: &slices,
        })?;
        if targets.is_empty() {
            return Err(Unavailable::new(
                "MissingEndpoints",
                format!(
                    "service/{} in {:?} resolved to no address",
                    svc.name, svc.namespace
                ),
            ));
        }
        Ok(targets)
    }

    /// Upstream `AvailableConditionController` for one remote `APIService`;
    /// a passing check also refreshes its cached documents.
    async fn check_remote(&self, st: &AggregationState, a: &APIService) -> Check {
        let Some(svc) = ServiceRef::of(&a.spec) else {
            return Check::passed("Local", "Local APIServices are always available");
        };
        let mut docs = st.docs_of(a);
        let out = Box::pin(self.check_and_fetch(st, a, &svc, &mut docs)).await;
        if out.status != "True" {
            docs.stale = true;
        }
        st.set_docs(&a.metadata.name, docs);
        out
    }

    async fn check_and_fetch(
        &self,
        st: &AggregationState,
        a: &APIService,
        svc: &ServiceRef,
        docs: &mut Docs,
    ) -> Check {
        let (g, v) = (a.spec.group.as_str(), a.spec.version.as_str());
        if g.is_empty() {
            return Check::failed(Unavailable::new(
                "ServiceAccessError",
                "the legacy core group (v1.) cannot be served by an extension API server",
            ));
        }
        let targets = match self.resolve_api_service(svc).await {
            Ok(t) => t,
            Err(u) => return Check::failed(u),
        };
        let authority = targets.first().map(Target::authority).unwrap_or_default();
        let url = format!("https://{authority}/apis/{g}/{v}");
        let failed = |msg: String| {
            Check::failed(Unavailable::new(
                "FailedDiscoveryCheck",
                format!("failing or missing response from {url}: {msg}"),
            ))
        };
        let tls = match st.tls_for(a) {
            Ok(t) => t,
            Err(e) => return failed(e.message().to_owned()),
        };
        if let (Some(ca), false) = (&tls.ca_error, a.spec.insecure_skip_tls_verify) {
            // Fail closed without dialing: the bundle trusts nothing.
            return failed(format!("invalid caBundle: {ca}"));
        }
        let name = match tls::service_server_name(&svc.namespace, &svc.name) {
            Ok(n) => n,
            Err(e) => return failed(e),
        };
        let cx = remote::FetchCtx {
            targets: &targets,
            start: st.next_start(),
            server_name: &name,
            tls: &tls.any,
            headers: &st.headers,
            timeout: st.cfg.discovery_timeout,
            limit: MAX_DOCUMENT_BYTES,
        };
        let body = match Box::pin(remote::fetch(&cx, &format!("/apis/{g}/{v}"))).await {
            Ok((code, body)) if (200..300).contains(&code) => body,
            Ok((code, _)) => return failed(format!("bad status from {url}: {code}")),
            Err(e) => return failed(e),
        };
        match remote::parse_resource_list(&body, g, v) {
            Ok(r) => {
                docs.resources = Some(r);
                docs.stale = false;
            }
            // The last good resource list is kept (marked stale).
            Err(_) => docs.stale = true,
        }
        if let Ok((200..=299, b)) = Box::pin(remote::fetch(&cx, "/openapi/v2")).await {
            if let Ok(c) = remote::v2_contribution(&b, g, v) {
                docs.v2 = Some(Arc::new(c));
            }
        }
        let v3_path = match Box::pin(remote::fetch(&cx, "/openapi/v3")).await {
            Ok((200..=299, b)) => remote::v3_index_url(&b, g, v),
            _ => None,
        }
        .unwrap_or_else(|| format!("/openapi/v3/apis/{g}/{v}"));
        if let Ok((200..=299, b)) = Box::pin(remote::fetch(&cx, &v3_path)).await {
            if let Ok(d) = remote::v3_document(&b, g, v) {
                docs.v3 = Some(Arc::new(d));
            }
        }
        Check::passed("Passed", "all checks passed")
    }

    /// Writes `check` as the `Available` condition of `a` when it changed.
    async fn write_available(&self, a: &APIService, check: &Check) -> ApiResult<()> {
        let cur = available_condition(a);
        if cur.is_some_and(|c| {
            c.status == check.status && c.reason == check.reason && c.message == check.message
        }) {
            return Ok(());
        }
        let now = self.now();
        let cond = APIServiceCondition {
            type_: AVAILABLE.to_owned(),
            status: check.status.to_owned(),
            last_transition_time: match cur {
                Some(c) if c.status == check.status => c.last_transition_time,
                _ => now,
            },
            reason: check.reason.to_owned(),
            message: check.message.clone(),
        };
        let mut next = a.clone();
        next.status.conditions.retain(|c| c.type_ != AVAILABLE);
        next.status.conditions.push(cond);
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        match Box::pin(self.update::<APIService>(
            "",
            &a.metadata.name,
            next,
            UpdateMode::Status,
            &w,
        ))
        .await
        {
            Ok(_) => Ok(()),
            Err(e) if matches!(e.code(), 404 | 409) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Publishes routes and the catalog overlay from the stored
    /// `APIService`s and the cached documents (no network): list and
    /// publish are serialized, and the publication is gated by the
    /// listing's storage revision ([`Self::publish_listed`]). A failed
    /// listing fails closed: the published routes may be stale, so they are
    /// marked unloaded and every routing decision reloads them first.
    async fn publish_aggregation(&self, st: &AggregationState) -> ApiResult<()> {
        let _serialized = st.publish.lock().await;
        let listed = match self.list_all_at::<APIService>("", None).await {
            Ok((Ok(services), rev)) => Ok((services, rev)),
            Ok((Err(e), _)) => Err(e),
            Err(e) => Err(ApiError::store(
                crate::error::gr(GROUP, "apiservices"),
                "",
                &e,
            )),
        };
        match listed {
            Ok((services, rev)) => {
                let _published = self.publish_listed(st, &services, rev.get());
                Ok(())
            }
            Err(e) => {
                st.loaded.store(false, Ordering::Release);
                Err(e)
            }
        }
    }

    /// Publishes routes and the overlay built from `services`, listed at
    /// storage revision `rev`; `false` (nothing published) when a listing
    /// newer than `rev` was already published.
    fn publish_listed(&self, st: &AggregationState, services: &[APIService], rev: u64) -> bool {
        if !st.admit_publication(rev) {
            return false;
        }
        let mut routes: RouteTable = BTreeMap::new();
        let mut overlay = RemoteVersions::new();
        let mut live = BTreeSet::new();
        for a in services {
            live.insert(a.metadata.name.clone());
            let Some(svc) = ServiceRef::of(&a.spec) else {
                continue;
            };
            if a.spec.group.is_empty() {
                // The legacy core group is never proxied (its availability
                // check reports why).
                continue;
            }
            let (g, v) = (a.spec.group.clone(), a.spec.version.clone());
            let available = is_available(a);
            let (tls, tls_err) = match st.tls_for(a) {
                Ok(t) => (Some(t), None),
                Err(e) => (None, Some(e.message().to_owned())),
            };
            let (server_name, name_err) = match tls::service_server_name(&svc.namespace, &svc.name)
            {
                Ok(n) => (Some(n), None),
                Err(e) => (None, Some(e)),
            };
            // Kept as a route that answers `503`: never a local fallback.
            let broken = tls_err.or(name_err);
            routes.entry(g.clone()).or_default().insert(
                v.clone(),
                Arc::new(Route {
                    service: svc,
                    available,
                    tls,
                    server_name,
                    broken,
                }),
            );
            let docs = st.docs_of(a);
            overlay.insert(
                (g.clone(), v.clone()),
                Arc::new(RemoteVersion {
                    group: g,
                    version: v,
                    group_priority_minimum: a.spec.group_priority_minimum,
                    version_priority: a.spec.version_priority,
                    stale: !available || docs.stale || docs.resources.is_none(),
                    resources: docs.resources.unwrap_or_default(),
                    openapi_v2: docs.v2,
                    openapi_v3: docs.v3,
                }),
            );
        }
        st.docs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|n, _| live.contains(n));
        st.tls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|n, _| live.contains(n));
        let any = !routes.is_empty();
        *st.routes.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(routes);
        st.has_remote.store(any, Ordering::Release);
        self.catalog.set_remote(overlay);
        st.loaded.store(true, Ordering::Release);
        true
    }

    /// Creates or updates `kube-system/extension-apiserver-authentication`
    /// ([`AggregationConfig::authentication_data`]); creates the
    /// `kube-system` namespace when missing. Writes nothing when current.
    pub async fn publish_extension_apiserver_authentication(&self) -> ApiResult<()> {
        let Some(st) = &self.aggregation else {
            return Ok(());
        };
        let data = st.cfg.authentication_data();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        if self
            .lookup::<Namespace>("", EXTENSION_AUTH_NAMESPACE)
            .await?
            .is_none()
        {
            let mut ns = Namespace::default();
            EXTENSION_AUTH_NAMESPACE.clone_into(&mut ns.metadata.name);
            match Box::pin(self.create::<Namespace>("", ns, &w)).await {
                Ok(_) => {}
                Err(e) if e.code() == 409 => {}
                Err(e) => return Err(e),
            }
        }
        let cur = self
            .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
            .await?;
        let r = match cur {
            None => {
                let mut cm = ConfigMap::default();
                EXTENSION_AUTH_CONFIGMAP.clone_into(&mut cm.metadata.name);
                EXTENSION_AUTH_NAMESPACE.clone_into(&mut cm.metadata.namespace);
                cm.data = Some(data);
                Box::pin(self.create::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, cm, &w))
                    .await
                    .map(drop)
            }
            Some(cm) if cm.data.as_ref() == Some(&data) => Ok(()),
            Some(mut cm) => {
                cm.data = Some(data);
                Box::pin(self.update::<ConfigMap>(
                    EXTENSION_AUTH_NAMESPACE,
                    EXTENSION_AUTH_CONFIGMAP,
                    cm,
                    UpdateMode::Main,
                    &w,
                ))
                .await
                .map(drop)
            }
        };
        match r {
            Err(e) if e.code() == 409 => Ok(()),
            r => r,
        }
    }

    /// The background aggregation controller: reconciles at once, then
    /// whenever an `APIService` write wakes it or every
    /// [`AggregationConfig::resync_interval`], until `stop` carries a
    /// shutdown deadline (or its sender is dropped).
    pub async fn run_aggregation_controller(
        self: Arc<Self>,
        mut stop: watch::Receiver<Option<Instant>>,
    ) {
        let Some(st) = self.aggregation.clone() else {
            return;
        };
        loop {
            let _recorded = Box::pin(self.reconcile_aggregation()).await;
            tokio::select! {
                () = st.kick.notified() => {}
                () = tokio::time::sleep(st.cfg.resync_interval) => {}
                _stopped = stop.wait_for(Option::is_some) => return,
            }
        }
    }
}

/// A remote `APIService`'s proxied route, as returned to HTTP servers that
/// embed an [`ApiPipeline`] instead of running [`crate::ApiServer`]
/// ([`ApiPipeline::aggregated_route`] → [`ApiPipeline::proxy_aggregated`]).
#[derive(Clone, Debug)]
pub struct AggregatedRoute(Arc<Route>);

impl<S: KvStore + 'static> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Spawns [`Self::run_aggregation_controller`] on the current Tokio
    /// runtime for an embedding HTTP server (`None` without the aggregation
    /// layer); it runs until `stop` carries a deadline or its sender is
    /// dropped. Spawned here, over the generic store, so embedders with a
    /// deeply nested concrete store never re-prove the controller's `Send`.
    #[must_use]
    pub fn spawn_aggregation_controller(
        self: Arc<Self>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !self.aggregation_enabled() {
            return None;
        }
        Some(tokio::spawn(self.run_aggregation_controller(stop)))
    }

    /// For an embedding HTTP server, exactly [`crate::ApiServer`]'s routing
    /// decision for raw request path `path`, made after authentication and
    /// before any body is read: routes are (re)loaded first when needed —
    /// while that fails, `/apis…` requests are refused with `503` (never
    /// served from stale routes or local storage) and other paths are
    /// served locally; `Some` means the request belongs to a remote
    /// `APIService` and must be handed to [`Self::proxy_aggregated`]. One
    /// atomic load when no remote `APIService` exists; always `Ok(None)`
    /// without the aggregation layer.
    pub async fn aggregated_route(&self, path: &str) -> ApiResult<Option<AggregatedRoute>> {
        if self.aggregation_needs_load() {
            if let Err(e) = Box::pin(self.aggregation_load()).await {
                return if path.starts_with("/apis") {
                    Err(e)
                } else {
                    Ok(None)
                };
            }
        }
        Ok(self.aggregation_route(path).map(AggregatedRoute))
    }

    /// Proxies `req` (authenticated as `identity`) to the extension API
    /// server of `route`, exactly like [`crate::ApiServer`]: authorization
    /// of the proxied request's attributes, identity headers, client TLS
    /// verified against the `caBundle`, `503` while unavailable, upgrades
    /// spliced until `stop` carries a deadline. API Priority and Fairness
    /// is the embedding server's.
    pub async fn proxy_aggregated(
        &self,
        route: AggregatedRoute,
        identity: &Identity,
        req: http::Request<hyper::body::Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<http::Response<crate::server::ResBody>> {
        let target = req
            .uri()
            .path_and_query()
            .map_or_else(|| req.uri().path().to_owned(), |pq| pq.as_str().to_owned());
        let attrs = proxy::request_attrs_of(req.method().as_str(), &target)?;
        Box::pin(proxy::serve(self, route.0, identity, &attrs, req, stop)).await
    }
}

/// `503`: `group/version` belongs to a remote `APIService`.
#[cold]
#[inline(never)]
fn remotely_served(group: &str, version: &str) -> ApiError {
    ApiError::unavailable(format!(
        "{group}/{version} is served by an extension API server (APIService {version}.{group}); \
         it is only reachable through the aggregation proxy"
    ))
}

/// The automanaged label value of `a`.
fn automanaged(a: &APIService) -> Option<&str> {
    a.metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(AUTOMANAGED_LABEL))
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_configmap_data() {
        let cfg = AggregationConfig::generate("CLIENT-CA").unwrap();
        let d = cfg.authentication_data();
        assert_eq!(d["client-ca-file"], "CLIENT-CA");
        assert!(d["requestheader-client-ca-file"].starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(d["requestheader-allowed-names"], "[\"front-proxy-client\"]");
        assert_eq!(d["requestheader-username-headers"], "[\"X-Remote-User\"]");
        assert_eq!(d["requestheader-group-headers"], "[\"X-Remote-Group\"]");
        assert_eq!(
            d["requestheader-extra-headers-prefix"],
            "[\"X-Remote-Extra-\"]"
        );
        assert_eq!(d["requestheader-uid-headers"], "[\"X-Remote-Uid\"]");
        assert!(format!("{cfg:?}").contains("[REDACTED]"));
    }

    /// P1-6: the ConfigMap and the proxy use the same effective header
    /// lists — an empty (or wholly invalid) configured list publishes and
    /// stamps the same non-empty default, never `[]` vs `X-Remote-User`.
    #[test]
    fn effective_identity_headers_are_published_and_stamped_identically() {
        let mut cfg = AggregationConfig::generate("").unwrap();
        cfg.requestheader_username_headers.clear();
        cfg.requestheader_group_headers = vec![" ".into(), "bad header".into()];
        cfg.requestheader_uid_headers = vec![" X-Custom-Uid ".into(), "x-custom-uid".into()];
        cfg.requestheader_extra_headers_prefix.clear();
        let data = cfg.authentication_data();
        let published =
            |k: &str| -> Vec<String> { serde_json::from_str(&data[k]).expect("JSON list") };
        let user = published("requestheader-username-headers");
        let group = published("requestheader-group-headers");
        let uid = published("requestheader-uid-headers");
        let extra = published("requestheader-extra-headers-prefix");
        assert_eq!(user, ["X-Remote-User"]);
        assert_eq!(group, ["X-Remote-Group"]);
        assert_eq!(uid, ["X-Custom-Uid"]);
        assert_eq!(extra, ["X-Remote-Extra-"]);
        assert_eq!(cfg.effective_username_headers(), user);
        assert_eq!(cfg.effective_group_headers(), group);
        assert_eq!(cfg.effective_uid_headers(), uid);
        assert_eq!(cfg.effective_extra_header_prefixes(), extra);
        // The proxy stamps under exactly the published names.
        let mut id = Identity::new("alice");
        id.uid = "u-1".into();
        id.groups = vec!["dev".into()];
        id.extra.insert("scopes".into(), vec!["read".into()]);
        let st = AggregationState::new(cfg);
        assert_eq!(st.headers, st.cfg.identity_headers());
        let mut h = http::HeaderMap::new();
        h.insert("x-custom-uid", http::HeaderValue::from_static("spoofed"));
        st.headers.stamp(&mut h, &id);
        assert_eq!(h.get(user[0].as_str()).unwrap(), "alice");
        assert_eq!(h.get(group[0].as_str()).unwrap(), "dev");
        assert_eq!(h.get(uid[0].as_str()).unwrap(), "u-1");
        assert_eq!(h.get(format!("{}scopes", extra[0])).unwrap(), "read");
        assert_eq!(h.len(), 4, "{h:?}");
    }

    #[test]
    fn group_version_of_decoded_paths() {
        assert_eq!(
            split_group_version("/apis/w.io/v1/namespaces/x"),
            Some(("w.io", "v1"))
        );
        assert_eq!(split_group_version("/apis/w.io/v1"), Some(("w.io", "v1")));
        assert_eq!(split_group_version("/apis/w.io"), None);
        assert_eq!(split_group_version("/api/v1/pods"), None);
        assert_eq!(split_group_version("/apis//v1"), None);
    }

    fn pipeline() -> ApiPipeline<rk_mvcc_cacher::MvccCacher> {
        ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
            .with_aggregation(AggregationConfig::generate("").unwrap())
    }

    fn remote_api_service(group: &str) -> APIService {
        let mut a = APIService::default();
        a.metadata.name = required_name(group, "v1");
        a.spec.group = group.to_owned();
        a.spec.version = "v1".to_owned();
        a.spec.group_priority_minimum = 1000;
        a.spec.version_priority = 15;
        a.spec.insecure_skip_tls_verify = true;
        a.spec.service = Some(Box::new(rk_api_apiregistration::ServiceReference {
            namespace: "ns".to_owned(),
            name: "svc".to_owned(),
            port: Some(443),
        }));
        a
    }

    /// P1-5: a publication built from an older listing never overwrites a
    /// newer one (a concurrent reconcile cannot resurrect a deleted route).
    #[tokio::test]
    async fn older_listings_never_overwrite_newer_publications() {
        let p = pipeline();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let st = p.aggregation.clone().unwrap();
        Box::pin(p.create::<APIService>("", remote_api_service("w.example.com"), &w))
            .await
            .unwrap();
        let (old, old_rev) = p.list_all_at::<APIService>("", None).await.unwrap();
        let old = old.unwrap();
        assert!(p.publish_listed(&st, &old, old_rev.get()));
        assert!(
            p.aggregation_route("/apis/w.example.com/v1/things")
                .is_some()
        );
        Box::pin(p.delete::<APIService>("", "v1.w.example.com", &DeleteOptions::default(), &w))
            .await
            .unwrap();
        Box::pin(p.publish_aggregation(&st)).await.unwrap();
        assert!(
            p.aggregation_route("/apis/w.example.com/v1/things")
                .is_none()
        );
        // The late, older listing is rejected whole.
        assert!(!p.publish_listed(&st, &old, old_rev.get()));
        assert!(
            p.aggregation_route("/apis/w.example.com/v1/things")
                .is_none()
        );
        assert!(p.catalog().snapshot().remote().is_empty());
        // Equal revisions (newer documents of the same objects) publish.
        let (cur, rev) = p.list_all_at::<APIService>("", None).await.unwrap();
        assert!(p.publish_listed(&st, &cur.unwrap(), rev.get()));
    }

    /// P1-10: pruning carries `uid` + `resourceVersion` preconditions — a
    /// relabeled or recreated `APIService` survives a stale listing.
    #[tokio::test]
    async fn stale_listings_only_prune_the_exact_listed_object() {
        let p = pipeline();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let name = "v1.stale.example.com";
        let managed = || {
            let mut a = APIService::default();
            a.metadata.name = name.to_owned();
            a.metadata.labels = Some(BTreeMap::from([(
                AUTOMANAGED_LABEL.to_owned(),
                AUTOMANAGED_TRUE.to_owned(),
            )]));
            a.spec.group = "stale.example.com".to_owned();
            a.spec.version = "v1".to_owned();
            a.spec.group_priority_minimum = 1000;
            a.spec.version_priority = CRD_VERSION_PRIORITY;
            a
        };
        let lookup = || p.lookup::<APIService>("", name);
        Box::pin(p.create::<APIService>("", managed(), &w))
            .await
            .unwrap();
        let listed = lookup().await.unwrap().unwrap();
        // A user takes ownership after the listing.
        let mut owned = listed.clone();
        owned.metadata.labels = None;
        Box::pin(p.update::<APIService>("", name, owned, UpdateMode::Main, &w))
            .await
            .unwrap();
        Box::pin(p.prune_api_services(&[&listed], &w))
            .await
            .unwrap();
        assert!(lookup().await.unwrap().is_some(), "relabeled object pruned");
        // Deleted and recreated under the same name (new uid).
        Box::pin(p.delete::<APIService>("", name, &DeleteOptions::default(), &w))
            .await
            .unwrap();
        Box::pin(p.create::<APIService>("", managed(), &w))
            .await
            .unwrap();
        Box::pin(p.prune_api_services(&[&listed], &w))
            .await
            .unwrap();
        let recreated = lookup().await.unwrap().unwrap();
        assert_ne!(recreated.metadata.uid, listed.metadata.uid);
        // The exact object listed is pruned.
        Box::pin(p.prune_api_services(&[&recreated], &w))
            .await
            .unwrap();
        assert!(lookup().await.unwrap().is_none());
    }

    /// `onstart` `APIService`s are seeded once per process and name: one a
    /// user deleted is not recreated by later reconciles; a local create is
    /// `Available` at once.
    #[tokio::test]
    async fn onstart_api_services_are_seeded_once() {
        let p = pipeline();
        p.reconcile_aggregation().await.unwrap();
        let name = "v1.coordination.k8s.io";
        let a = p.lookup::<APIService>("", name).await.unwrap().unwrap();
        assert!(is_available(&a));
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        Box::pin(p.delete::<APIService>("", name, &DeleteOptions::default(), &w))
            .await
            .unwrap();
        p.reconcile_aggregation().await.unwrap();
        assert!(p.lookup::<APIService>("", name).await.unwrap().is_none());
        // Created local, it is `Available=True` / `Local` before any check.
        let mut l = APIService::default();
        l.metadata.name = "v1.local.example.com".to_owned();
        l.spec.group = "local.example.com".to_owned();
        l.spec.version = "v1".to_owned();
        l.spec.group_priority_minimum = 1000;
        l.spec.version_priority = 15;
        let created = Box::pin(p.create::<APIService>("", l, &w)).await.unwrap();
        let c = available_condition(&created).unwrap();
        assert_eq!((c.status.as_str(), c.reason.as_str()), ("True", "Local"));
    }

    /// P1-4: an `APIService` persisted before this pipeline existed owns its
    /// group-version from the first request on — never local storage.
    #[tokio::test]
    async fn persisted_takeovers_are_loaded_before_local_serving() {
        use crate::rest::{RestReply, RestRequest};
        let kv = rk_mvcc_cacher::MvccCacher::new();
        let first =
            ApiPipeline::new(kv.clone()).with_aggregation(AggregationConfig::generate("").unwrap());
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        Box::pin(first.create::<APIService>("", remote_api_service("scheduling.k8s.io"), &w))
            .await
            .unwrap();
        // A fresh process over the same storage: no reconcile, no server.
        let p = ApiPipeline::new(kv).with_aggregation(AggregationConfig::generate("").unwrap());
        assert!(p.aggregation_needs_load());
        for target in [
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            "/apis/scheduling.k8s.io/v%31/priorityclasses",
        ] {
            let reply = p
                .handle(&RestRequest {
                    method: rk_wire::Method::Get,
                    target,
                    accept: "application/json",
                    content_type: "",
                    body: &[],
                    identity: &id,
                    user_agent: "",
                    raw_items: false,
                    if_none_match: "",
                    accept_encoding: "",
                })
                .await;
            let RestReply::Response(r) = reply else {
                panic!("unexpected reply");
            };
            assert_eq!(r.code, 503, "{target}");
        }
        assert!(!p.aggregation_needs_load());
        assert!(
            p.aggregation_route("/apis/scheduling.k8s.io/v%31/priorityclasses")
                .is_some()
        );
        // Other groups are untouched.
        assert!(p.aggregation_local_guard("apps", "v1").is_ok());
    }

    /// A store whose `APIService` listings fail while `fail` is set; with
    /// `fail_after_write` armed, the next committed write sets `fail`.
    #[derive(Clone)]
    struct FlakyApiServiceLists {
        inner: rk_mvcc_cacher::MvccCacher,
        fail: Arc<AtomicBool>,
        fail_after_write: Arc<AtomicBool>,
    }

    impl FlakyApiServiceLists {
        fn new() -> Self {
            Self {
                inner: rk_mvcc_cacher::MvccCacher::new(),
                fail: Arc::new(AtomicBool::new(false)),
                fail_after_write: Arc::new(AtomicBool::new(false)),
            }
        }

        fn wrote(&self) {
            if self.fail_after_write.swap(false, Ordering::AcqRel) {
                self.fail.store(true, Ordering::Release);
            }
        }
    }

    impl KvStore for FlakyApiServiceLists {
        type Watch = <rk_mvcc_cacher::MvccCacher as KvStore>::Watch;

        fn current_revision(&self) -> rk_store_api::Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> rk_store_api::Revision {
            self.inner.compacted_revision()
        }

        async fn read_index(&self) -> Result<rk_store_api::Revision, rk_store_api::StoreError> {
            self.inner.read_index().await
        }

        async fn get(
            &self,
            key: &[u8],
            at: Option<rk_store_api::Revision>,
        ) -> Result<(Option<rk_store_api::KvEntry>, rk_store_api::Revision), rk_store_api::StoreError>
        {
            self.inner.get(key, at).await
        }

        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<rk_store_api::Revision>,
        ) -> Result<rk_store_api::ListPage, rk_store_api::StoreError> {
            let apiservices = prefix.windows(11).any(|w| w == b"apiservices");
            if apiservices && self.fail.load(Ordering::Acquire) {
                return Err(rk_store_api::StoreError::Transient(
                    "injected APIService list failure",
                ));
            }
            self.inner.list_page(prefix, start_after, limit, at).await
        }

        async fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
            let out = self.inner.txn(req).await;
            self.wrote();
            out
        }

        async fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError> {
            let out = self.inner.batch_txn(req).await;
            self.wrote();
            out
        }

        async fn compact(
            &self,
            rev: rk_store_api::Revision,
        ) -> Result<rk_store_api::Revision, rk_store_api::StoreError> {
            self.inner.compact(rev).await
        }

        fn subscribe(
            &self,
            prefix: &[u8],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner.watch_list(prefix)
        }
    }

    fn flaky_pipeline(store: &FlakyApiServiceLists) -> ApiPipeline<FlakyApiServiceLists> {
        ApiPipeline::new(store.clone()).with_aggregation(AggregationConfig::generate("").unwrap())
    }

    /// `GET target` through the pipeline: `(code, body)`.
    async fn get<S: KvStore>(p: &ApiPipeline<S>, target: &str) -> (u16, String)
    where
        S::Watch: 'static,
    {
        use crate::rest::{RestReply, RestRequest};
        let id = controller_identity();
        let reply = p
            .handle(&RestRequest {
                method: rk_wire::Method::Get,
                target,
                accept: "application/json",
                content_type: "",
                body: &[],
                identity: &id,
                user_agent: "",
                raw_items: false,
                if_none_match: "",
                accept_encoding: "",
            })
            .await;
        let RestReply::Response(r) = reply else {
            panic!("unexpected reply for {target}");
        };
        (r.code, String::from_utf8_lossy(&r.body).into_owned())
    }

    /// P1-4: a failed relist after a committed `APIService` write marks the
    /// routes unloaded: the next request reloads them first and is refused
    /// (`503`) while that fails — the new takeover is never bypassed by the
    /// routes from before the write or by local storage.
    #[tokio::test]
    async fn a_failed_post_write_relist_fails_closed_until_reloaded() {
        let store = FlakyApiServiceLists::new();
        let p = flaky_pipeline(&store);
        p.aggregation_load().await.unwrap();
        let pcs = "/apis/scheduling.k8s.io/v1/priorityclasses";
        assert_eq!(get(&p, pcs).await.0, 200, "served locally before");
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        Box::pin(p.create::<APIService>("", remote_api_service("scheduling.k8s.io"), &w))
            .await
            .unwrap();
        // The write committed; its relist fails.
        store.fail.store(true, Ordering::Release);
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(p.aggregation_needs_load(), "a failed relist must unload");
        assert!(p.aggregation_error().is_some());
        for target in [pcs, "/apis/scheduling.k8s.io/v1"] {
            let (code, body) = get(&p, target).await;
            assert_eq!(code, 503, "{target}: {body}");
            assert!(!body.contains("\"PriorityClass\""), "{target}: {body}");
        }
        // Reloaded on the next request once the store recovers: the
        // takeover owns the group-version.
        store.fail.store(false, Ordering::Release);
        let (code, body) = get(&p, pcs).await;
        assert_eq!(code, 503, "{body}");
        assert!(!p.aggregation_needs_load());
        assert!(p.aggregation_route(pcs).is_some());
    }

    /// P1-4: startup group-version discovery propagates a failed route load
    /// (`503`) — it never presents the built-in resources of a group-version
    /// a persisted remote `APIService` took over.
    #[tokio::test]
    async fn startup_discovery_fails_closed_on_a_failed_route_load() {
        let store = FlakyApiServiceLists::new();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        Box::pin(flaky_pipeline(&store).create::<APIService>(
            "",
            remote_api_service("scheduling.k8s.io"),
            &w,
        ))
        .await
        .unwrap();
        // A fresh process over the same storage, whose first load fails.
        let p = flaky_pipeline(&store);
        store.fail.store(true, Ordering::Release);
        for target in ["/apis/scheduling.k8s.io/v1", "/apis", "/openapi/v2"] {
            let (code, body) = get(&p, target).await;
            assert_eq!(code, 503, "{target}: {body}");
            assert!(!body.contains("priorityclasses"), "{target}: {body}");
        }
        assert!(p.aggregation_needs_load());
        store.fail.store(false, Ordering::Release);
        let (_, body) = get(&p, "/apis/scheduling.k8s.io/v1").await;
        assert!(!body.contains("priorityclasses"), "{body}");
        assert!(!p.aggregation_needs_load());
    }

    /// R4 P1-4: a reconcile whose registration pruned a remote
    /// `APIService` and whose relist right after fails marks the routes
    /// unloaded: the next request reloads them first and is refused
    /// (`503`) while that fails — never forwarded to the pruned backend.
    #[tokio::test]
    async fn a_failed_relist_after_registration_invalidates_routes() {
        let store = FlakyApiServiceLists::new();
        let p = flaky_pipeline(&store);
        // Every local `APIService` registered and seeded.
        Box::pin(p.reconcile_aggregation()).await.unwrap();
        // A stale automanaged remote `APIService` of a group nothing
        // serves locally: registration prunes it.
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let mut stale = remote_api_service("stale.example.com");
        stale.metadata.labels = Some(BTreeMap::from([(
            AUTOMANAGED_LABEL.to_owned(),
            AUTOMANAGED_TRUE.to_owned(),
        )]));
        Box::pin(p.create::<APIService>("", stale, &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        let foos = "/apis/stale.example.com/v1/foos";
        assert!(!p.aggregation_needs_load());
        assert!(p.aggregation_route(foos).is_some(), "routed before");
        // The prune commits; every `APIService` listing after it fails.
        store.fail_after_write.store(true, Ordering::Release);
        let err = Box::pin(p.reconcile_aggregation()).await.unwrap_err();
        assert_eq!(err.code(), 503, "{}", err.message());
        assert!(!store.fail_after_write.load(Ordering::Acquire), "no prune");
        let gone = Box::pin(p.get::<APIService>("", &required_name("stale.example.com", "v1"), ""))
            .await
            .unwrap_err();
        assert_eq!(gone.code(), 404);
        assert!(p.aggregation_needs_load(), "a failed relist must unload");
        // The server reloads before routing: refused, never forwarded.
        let load = p.aggregation_load().await.unwrap_err();
        assert_eq!(load.code(), 503);
        assert!(load.message().contains("not loaded"), "{}", load.message());
        let (code, body) = get(&p, foos).await;
        assert_eq!(code, 503, "{body}");
        assert!(body.contains("not loaded"), "{body}");
        // Recovered: the pruned route is gone.
        store.fail.store(false, Ordering::Release);
        p.aggregation_load().await.unwrap();
        assert!(!p.aggregation_needs_load());
        assert!(p.aggregation_route(foos).is_none());
    }

    #[test]
    fn builtin_group_versions() {
        assert!(is_builtin_gv("", "v1"));
        assert!(is_builtin_gv("apps", "v1"));
        assert!(is_builtin_gv("apiregistration.k8s.io", "v1"));
        assert!(!is_builtin_gv("stable.example.com", "v1"));
        assert!(!is_builtin_gv("apps", "v1beta9"));
    }
}
