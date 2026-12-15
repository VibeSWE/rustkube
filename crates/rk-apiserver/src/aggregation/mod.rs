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
//! * **Built-in metrics yields to an external one** ([`BUILTIN_METRICS_API_SERVICE`]):
//!   the built-in `metrics.k8s.io/v1beta1` is `onstart` too, but reconciled
//!   on EVERY pass while it is enabled. Whenever an external
//!   `v1beta1.metrics.k8s.io` (`spec.service` set: metrics-server, e.g. one
//!   a K3s cluster brought along) is stored it owns the group — proxied,
//!   probed `Available`, never taken back; a CREATE of one (`kubectl
//!   create`, Helm, an add-on manager) atomically replaces the local one
//!   at the revision it was read at instead of failing `409 AlreadyExists`
//!   ([`builtin_metrics_takeover`]); and once it is deleted the next pass
//!   recreates the local one (each server kicks its controller after its
//!   own `APIService` writes, and the live watch kicks it on a delete of
//!   that name made elsewhere). Every write is a revision-checked CAS, so a
//!   create racing the controller's recreate ends with exactly one owner
//!   and the loser re-reads. With the built-in disabled, a local `onstart`
//!   one left by an earlier run is pruned once per process (upstream
//!   `autoregister` prunes stale `onstart` registrations at startup).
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
//!   Once loaded, the routing check is a few atomic loads (no lock) for
//!   servers without a remote `APIService`.
//! * **Publication** of routes + the catalog overlay is serialized and
//!   gated by the storage revision of the `APIService` listing it was built
//!   from: an older listing can never overwrite a newer delete or CA
//!   rotation. It installs under the same lock that invalidation takes, and
//!   never installs a listing that began before an invalidation; readers
//!   only route by a table stamped with the current epoch. The background
//!   controller also watches every `APIService` in storage: a committed
//!   change the published routes do not reflect (a write whose request was
//!   cancelled while it was still queued included) invalidates them.
//! * **Write fence**: every `APIService` store write runs on a detached
//!   task holding an `ApiServiceWriteGuard`, so a request cancelled while
//!   its Raft proposal is still queued never loses the outcome: the commit
//!   revision invalidates the routes as soon as it is known, independent of
//!   watch delivery. While any such write is in flight (or one ended without
//!   a known outcome and no publication has covered it since), a routing
//!   decision only uses a table listed at or after the storage revision
//!   current when the request arrived (`ApiPipeline::aggregation_route`):
//!   once storage serves a committed deletion, no request is forwarded —
//!   with its front-proxy identity headers — to the retired backend.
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
//!   front proxy ([`ApiPipeline::publish_extension_apiserver_authentication`];
//!   keys other components added are preserved).
//! * **Local bootstrap vs. remote probes**: [`ApiPipeline::bootstrap_aggregation`]
//!   (local registration, local `Available`, routes, the ConfigMap) never
//!   dials and never waits for a remote availability probe — servers gate
//!   readiness on it — while remote `APIService`s are probed by
//!   [`ApiPipeline::reconcile_aggregation`] in the background. A pass that
//!   is cancelled before it publishes leaves the routes unloaded (reloaded
//!   from storage before the next routing decision), never stale.

pub(crate) mod client;
pub mod imported_trust;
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
use rk_api_core::{ConfigMap, Endpoints, Namespace, Service};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{DeleteOptions, Preconditions};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
use rk_client_api::Identity;
use rk_store_api::{KvStore, Revision, WatchCursor, WatchEvent};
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
/// The `extension-apiserver-authentication` keys the aggregation layer
/// owns ([`AggregationConfig::authentication_data`]); every other key of the
/// ConfigMap belongs to someone else and is preserved.
pub const EXTENSION_AUTH_MANAGED_KEYS: [&str; 7] = [
    "client-ca-file",
    "requestheader-client-ca-file",
    "requestheader-allowed-names",
    "requestheader-username-headers",
    "requestheader-group-headers",
    "requestheader-extra-headers-prefix",
    "requestheader-uid-headers",
];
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
/// Bounded retries on `409 Conflict` / `404` when publishing
/// `kube-system/extension-apiserver-authentication`.
const EXTENSION_AUTH_CONFLICT_RETRIES: usize = 8;
/// Bounded retries when `route_epoch` advances while reloading routes.
const PUBLISH_EPOCH_RETRIES: usize = 8;
/// Bounded retries on `409 Conflict` / `404` when repairing a local
/// `APIService` (re-read and re-applied each time); a built-in one still
/// unrepaired after them fails the local bootstrap (readiness waits).
const LOCAL_REPAIR_CONFLICT_RETRIES: usize = 8;
/// Name of the built-in `metrics.k8s.io/v1beta1` `APIService`
/// (`<version>.<group>`).
pub const BUILTIN_METRICS_API_SERVICE: &str = "v1beta1.metrics.k8s.io";
/// Bounded CAS attempts of a create replacing the local built-in metrics
/// `APIService` ([`builtin_metrics_takeover`]).
pub(crate) const BUILTIN_TAKEOVER_ATTEMPTS: usize = 4;
/// First pause after a failed controller pass (doubled per consecutive
/// failure, capped at [`AggregationConfig::resync_interval`]).
const CONTROLLER_RETRY_BASE: Duration = Duration::from_millis(250);
/// Pause before re-subscribing the controller's `APIService` watch after
/// it failed.
const WATCH_RETRY_INTERVAL: Duration = Duration::from_millis(250);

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
    /// Whether an `APIService` with `insecureSkipTLSVerify: true` may be
    /// dialed (default `true`, upstream `kube-aggregator`). When `false` it
    /// is still accepted by the API (upstream validation), but reported
    /// `Available=False` (`FailedDiscoveryCheck`) and answered `503` without
    /// ever dialing: the front-proxy client certificate is never presented
    /// over an unverified TLS connection.
    pub allow_insecure_skip_tls_verify: bool,
    /// MIGRATE-METRICS-APISERVICE: told once per `(name, uid)` whenever an
    /// `insecureSkipTLSVerify: true` `APIService` the server policy refuses
    /// is dialed anyway under its migration import record
    /// ([`imported_trust`]), and once per invalid record; servers log it.
    pub notice: Option<NoticeSink>,
}

/// Receives [`AggregationNotice`]s ([`AggregationConfig::notice`]).
pub type NoticeSink = Arc<dyn Fn(&AggregationNotice) + Send + Sync>;

/// `APIService` name → client TLS of its spec (and whether unverified TLS
/// was allowed for it).
type TlsCache = BTreeMap<String, (APIServiceSpec, bool, Arc<ClientTls>)>;

/// An operator-relevant aggregation event ([`AggregationConfig::notice`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AggregationNotice {
    /// `name` (uid `uid`) is dialed with unverified TLS because the
    /// migration import recorded it ([`imported_trust::REMEDY`] ends that).
    ImportedInsecureAllowed {
        /// `APIService` name.
        name: String,
        /// Its `metadata.uid`.
        uid: String,
    },
    /// An import record that does not parse (it grants nothing).
    InvalidImportRecord(String),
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
            .field(
                "allow_insecure_skip_tls_verify",
                &self.allow_insecure_skip_tls_verify,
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
            allow_insecure_skip_tls_verify: true,
            notice: None,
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

    /// Whether `insecureSkipTLSVerify: true` `APIService`s may be dialed
    /// (default `true`; see [`Self::allow_insecure_skip_tls_verify`]).
    #[must_use]
    pub const fn with_allow_insecure_skip_tls_verify(mut self, allow: bool) -> Self {
        self.allow_insecure_skip_tls_verify = allow;
        self
    }

    /// Installs the [`AggregationConfig::notice`] sink.
    #[must_use]
    pub fn with_notice(mut self, f: impl Fn(&AggregationNotice) + Send + Sync + 'static) -> Self {
        self.notice = Some(Arc::new(f));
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

/// The published route table and what it was built from. Installed and
/// invalidated only under the [`AggregationState::routes`] write lock, so a
/// publication never installs a table an invalidation already retired.
#[derive(Debug, Default)]
struct Published {
    table: Arc<RouteTable>,
    /// `route_epoch` the table was installed under: a reader never uses a
    /// table whose epoch is no longer current.
    epoch: u64,
    /// Storage revision of the `APIService` listing it was built from
    /// (monotonic).
    rev: u64,
    /// The next publication must be built from a listing at least this new:
    /// the revision of the newest committed `APIService` change the store
    /// watch reported after the published listing.
    required_rev: u64,
}

/// The routes must be (re)loaded before a routing decision: never
/// published, invalidated, or stamped with an epoch that is no longer
/// current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RoutesNotLoaded;

/// The outcome of [`ApiPipeline::publish_listed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Publication {
    /// Installed (and marked loaded).
    Installed,
    /// Not installed: a newer listing was already published.
    Superseded,
    /// Not installed: the routes were invalidated after the listing began
    /// (`route_epoch` moved) or the store reported a committed `APIService`
    /// change newer than the listing; the caller lists again.
    Stale,
}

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
    /// Proxied routes. Its write lock serializes installation with
    /// invalidation: `route_epoch`, `loaded`, `has_remote` and the catalog
    /// overlay only change under it.
    routes: RwLock<Published>,
    /// Any remote route exists (the only hot-path check once loaded).
    has_remote: AtomicBool,
    /// The published routes are current (published, not invalidated since).
    loaded: AtomicBool,
    /// Built-in (`onstart`) `APIService` names this process seeded (each
    /// at most once: a user who deletes one is not overridden).
    onstart_seeded: Mutex<BTreeSet<String>>,
    /// Serializes remote (availability probe) passes.
    sync: tokio::sync::Mutex<()>,
    /// Serializes local passes (registration, local `Available`, routes,
    /// extension authentication ConfigMap): never waits for a remote probe.
    local_sync: tokio::sync::Mutex<()>,
    /// Bumped whenever a reconcile pass is dropped before it published
    /// ([`PassGuard`]): a publication whose listing predates the bump never
    /// leaves routes marked loaded.
    route_epoch: AtomicU64,
    /// Serializes list-through-publish.
    publish: tokio::sync::Mutex<()>,
    /// Wakes the background controller.
    kick: Notify,
    /// Revision of the last `APIService` change the controller's store
    /// watch handled (routes invalidated first when it was unpublished).
    observed_rev: watch::Sender<u64>,
    /// `APIService` store writes whose outcome is not known yet
    /// ([`ApiServiceWriteGuard`]): while non-zero, routing decisions need a
    /// table that covers the current storage revision.
    writes_in_flight: AtomicUsize,
    /// Bumped when an `APIService` write ended without a known outcome (a
    /// storage error, an aborted write task).
    write_dirty_gen: AtomicU64,
    /// The newest `write_dirty_gen` a publication listed after — with no
    /// `APIService` write in flight — covers.
    write_cleaned_gen: AtomicU64,
    /// Test hook run by [`ApiPipeline::publish_listed`] right before it
    /// takes the install lock.
    #[cfg(test)]
    before_install: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// `APIService` name → client TLS of its spec (and whether unverified
    /// TLS was allowed for it).
    tls: Mutex<TlsCache>,
    /// The migration import records last read from storage
    /// ([`imported_trust`]).
    imported: RwLock<Arc<imported_trust::ImportedInsecure>>,
    /// Notices already given ([`AggregationConfig::notice`]).
    noticed: Mutex<BTreeSet<AggregationNotice>>,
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
            routes: RwLock::new(Published::default()),
            has_remote: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            onstart_seeded: Mutex::new(BTreeSet::new()),
            sync: tokio::sync::Mutex::new(()),
            local_sync: tokio::sync::Mutex::new(()),
            route_epoch: AtomicU64::new(0),
            publish: tokio::sync::Mutex::new(()),
            kick: Notify::new(),
            observed_rev: watch::Sender::new(0),
            writes_in_flight: AtomicUsize::new(0),
            write_dirty_gen: AtomicU64::new(0),
            write_cleaned_gen: AtomicU64::new(0),
            #[cfg(test)]
            before_install: Mutex::new(None),
            tls: Mutex::new(BTreeMap::new()),
            imported: RwLock::new(Arc::default()),
            noticed: Mutex::new(BTreeSet::new()),
            docs: Mutex::new(BTreeMap::new()),
            last_error: Mutex::new(None),
        }
    }

    /// The next endpoint rotation start.
    pub(crate) fn next_start(&self) -> usize {
        self.rr.fetch_add(1, Ordering::Relaxed)
    }

    /// The published route table, verified current under the read lock:
    /// marked loaded, stamped with the current `route_epoch` (invalidation
    /// bumps the epoch under the write lock, so a table installed before it
    /// is never handed out after it) **and** listed at storage revision
    /// `floor` or later (`0` unless an `APIService` write is fenced:
    /// [`ApiPipeline::aggregation_route`]).
    fn snapshot(&self, floor: u64) -> Result<Arc<RouteTable>, RoutesNotLoaded> {
        let g = self.routes.read().unwrap_or_else(PoisonError::into_inner);
        if !self.loaded.load(Ordering::SeqCst)
            || g.epoch != self.route_epoch.load(Ordering::SeqCst)
            || g.rev < floor
        {
            return Err(RoutesNotLoaded);
        }
        Ok(Arc::clone(&g.table))
    }

    /// Whether an `APIService` write's outcome may be missing from the
    /// published routes: one is in flight ([`ApiServiceWriteGuard`]), or one
    /// ended without a known outcome and no clean publication covered it.
    fn write_fenced(&self) -> bool {
        self.writes_in_flight.load(Ordering::SeqCst) > 0
            || self.write_dirty_gen.load(Ordering::SeqCst)
                > self.write_cleaned_gen.load(Ordering::SeqCst)
    }

    /// The route of `group/version` from a current snapshot listed at
    /// `floor` or later.
    fn route(
        &self,
        group: &str,
        version: &str,
        floor: u64,
    ) -> Result<Option<Arc<Route>>, RoutesNotLoaded> {
        Ok(self
            .snapshot(floor)?
            .get(group)
            .and_then(|vs| vs.get(version))
            .cloned())
    }

    /// Storage revision of the listing last published.
    fn published_rev(&self) -> u64 {
        self.routes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rev
    }

    /// Records the `onstart` `APIService` `name` as seeded by this process.
    fn mark_onstart_seeded(&self, name: String) {
        self.onstart_seeded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name);
    }

    /// The (cached) client TLS of `a`. Unverified TLS is allowed when the
    /// server allows it, or when the migration import recorded `a` with its
    /// current uid ([`imported_trust::ImportedInsecure::permits`]).
    fn tls_for(&self, a: &APIService) -> ApiResult<Arc<ClientTls>> {
        let imported = !self.cfg.allow_insecure_skip_tls_verify
            && self
                .imported
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .permits(a);
        let allow = self.cfg.allow_insecure_skip_tls_verify || imported;
        let mut g = self.tls.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((spec, allowed, t)) = g.get(&a.metadata.name) {
            if spec == &a.spec && *allowed == allow {
                return Ok(Arc::clone(t));
            }
        }
        let t = Arc::new(tls::client_tls(
            &a.spec,
            &self.cfg.proxy_client_cert_chain,
            &self.cfg.proxy_client_key,
            allow,
        )?);
        g.insert(
            a.metadata.name.clone(),
            (a.spec.clone(), allow, Arc::clone(&t)),
        );
        drop(g);
        if imported {
            self.notify(&AggregationNotice::ImportedInsecureAllowed {
                name: a.metadata.name.clone(),
                uid: a.metadata.uid.clone(),
            });
        }
        Ok(t)
    }

    /// Replaces the import records ([`imported_trust`]).
    fn set_imported(&self, records: imported_trust::ImportedInsecure) {
        for why in &records.invalid {
            self.notify(&AggregationNotice::InvalidImportRecord(why.clone()));
        }
        *self
            .imported
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(records);
    }

    /// Gives `n` to [`AggregationConfig::notice`] once per process.
    fn notify(&self, n: &AggregationNotice) {
        let Some(sink) = &self.cfg.notice else {
            return;
        };
        let fresh = self
            .noticed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(n.clone());
        if fresh {
            sink(n);
        }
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

    /// Synchronously invalidates the published routes under the install
    /// lock: bumps `route_epoch` and marks `loaded = false` atomically with
    /// respect to [`ApiPipeline::publish_listed`], so a publication whose
    /// listing began before this never installs (it lists again), and
    /// subsequent requests reload from storage before routing.
    fn invalidate_sync(&self) {
        let _installing = self.routes.write().unwrap_or_else(PoisonError::into_inner);
        self.route_epoch.fetch_add(1, Ordering::SeqCst);
        self.loaded.store(false, Ordering::SeqCst);
    }

    /// A committed `APIService` change at storage revision `rev` (reported
    /// by the store watch): when the published listing predates it, marks
    /// the routes unloaded and requires the next publication to be built
    /// from a listing at least that new.
    fn invalidate_unpublished(&self, rev: u64) {
        let mut g = self.routes.write().unwrap_or_else(PoisonError::into_inner);
        if rev > g.rev {
            g.required_rev = g.required_rev.max(rev);
            self.loaded.store(false, Ordering::SeqCst);
        }
    }

    /// Marks the published routes unloaded (they may be stale) and hands
    /// back `e`: every routing decision reloads them first. Serialized with
    /// publications, so an in-flight one built from an older listing
    /// cannot mark them loaded again afterwards.
    #[cold]
    #[inline(never)]
    async fn invalidate_routes(&self, e: ApiError) -> ApiError {
        let _serialized = self.publish.lock().await;
        self.invalidate_sync();
        e
    }

    #[cfg(test)]
    fn run_before_install(&self) {
        if let Some(hook) = self
            .before_install
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            hook();
        }
    }

    #[cfg(not(test))]
    #[inline]
    const fn run_before_install(&self) {}

    fn record(&self, r: &ApiResult<()>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            r.as_ref().err().map(|e| e.message().to_owned());
    }
}

/// Armed for the span of a reconcile pass or mutating `APIService` write
/// between its first write and its publication. Dropped armed — the future
/// was cancelled (a startup budget elapsed, a client disconnected, the
/// controller was stopped mid-pass) or failed after it may have created,
/// updated, deleted, pruned or flipped `Available` on `APIService`s — it
/// bumps `route_epoch` and marks the published routes unloaded, so the next
/// routing decision reloads them from storage instead of forwarding by
/// routes the operation made stale. A request's guard ([`Self::arm`]) also
/// wakes the controller; a controller pass's own guard
/// ([`Self::arm_quiet`]) never does — a failing pass retries on the
/// controller's backoff, never in a tight self-woken loop.
pub(crate) struct PassGuard<'a> {
    st: Option<&'a AggregationState>,
    kick: bool,
}

impl<'a> PassGuard<'a> {
    pub(crate) const fn inactive() -> Self {
        Self {
            st: None,
            kick: false,
        }
    }

    /// A request's guard: invalidates and wakes the controller.
    pub(crate) const fn arm(st: &'a AggregationState) -> Self {
        Self {
            st: Some(st),
            kick: true,
        }
    }

    /// A reconcile pass's guard: invalidates only.
    const fn arm_quiet(st: &'a AggregationState) -> Self {
        Self {
            st: Some(st),
            kick: false,
        }
    }

    pub(crate) fn disarm(mut self) {
        self.st = None;
    }
}

impl Drop for PassGuard<'_> {
    fn drop(&mut self) {
        if let Some(st) = self.st.take() {
            // Under the install lock: a publication racing with this drop
            // either installed before it (and is invalidated now) or
            // observes the epoch bump and never installs.
            st.invalidate_sync();
            if self.kick {
                st.kick.notify_one();
            }
        }
    }
}

/// Cancellation-safe fence of one `APIService` store write, armed before
/// the write is queued and moved into the detached task that awaits the
/// store ([`ApiPipeline::write`]): a request dropped while its Raft
/// proposal is still queued never loses the outcome.
///
/// * Committed at `rev`: the published routes are marked unloaded unless
///   they were listed at `rev` or later, and the next publication must list
///   at least `rev` — strictly **before** the write leaves the in-flight
///   count, so no routing decision sees neither.
/// * Definitive conflict: nothing was written.
/// * Storage error or unwind (`Drop`): the outcome is unknown — the routes
///   are invalidated and stay fenced until a publication listed after it
///   (with no write in flight) covers it.
///
/// While any write is fenced, routing only uses a table listed at or after
/// the storage revision current when the request arrived, so the window
/// between storage applying a deletion and this guard reporting it never
/// forwards a request to the retired backend.
pub(crate) struct ApiServiceWriteGuard {
    st: Option<Arc<AggregationState>>,
}

impl ApiServiceWriteGuard {
    fn armed(st: Arc<AggregationState>) -> Self {
        st.writes_in_flight.fetch_add(1, Ordering::SeqCst);
        Self { st: Some(st) }
    }

    /// The write committed at `rev`.
    pub(crate) fn commit(mut self, rev: Revision) {
        if let Some(st) = self.st.take() {
            st.invalidate_unpublished(rev.get());
            st.writes_in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The write definitively did not commit (precondition conflict).
    pub(crate) fn disarm_conflict(mut self) {
        if let Some(st) = self.st.take() {
            st.writes_in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for ApiServiceWriteGuard {
    fn drop(&mut self) {
        if let Some(st) = self.st.take() {
            st.write_dirty_gen.fetch_add(1, Ordering::SeqCst);
            st.invalidate_sync();
            st.kick.notify_one();
            st.writes_in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The controller's pause after `failures` consecutive failed passes:
/// [`CONTROLLER_RETRY_BASE`] doubled per further failure, capped at
/// `resync` (at least 1 ms).
fn retry_backoff(resync: Duration, failures: u32) -> Duration {
    let cap = resync.max(Duration::from_millis(1));
    let shift = failures.saturating_sub(1).min(16);
    CONTROLLER_RETRY_BASE.saturating_mul(1u32 << shift).min(cap)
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

/// Cancellation-safe `APIService` store writes ([`ApiServiceWriteGuard`]).
impl<S: KvStore> ApiPipeline<S> {
    /// Arms an [`ApiServiceWriteGuard`] for a store write of kind `K`
    /// (`None` unless `K` is `APIService` and aggregation is enabled).
    #[inline]
    pub(crate) fn begin_api_service_write<K: crate::kind::ApiKind>(
        &self,
    ) -> Option<ApiServiceWriteGuard> {
        if K::DEF.id != registry::ResourceId::ApiServices {
            return None;
        }
        self.aggregation
            .as_ref()
            .map(|st| ApiServiceWriteGuard::armed(Arc::clone(st)))
    }

    /// `store.txn(req)` on a detached task holding `fence`: the outcome is
    /// reported to the routes even when the caller is dropped first.
    ///
    /// # Errors
    /// `500` when the write task itself failed (its fence stays dirty).
    #[cold]
    #[inline(never)]
    pub(crate) async fn fenced_txn(
        &self,
        req: rk_store_api::TxnRequest,
        fence: ApiServiceWriteGuard,
    ) -> ApiResult<Result<rk_store_api::TxnOutcome, rk_store_api::StoreError>> {
        use rk_store_api::{StoreError, TxnOutcome};
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            let res = store.txn(req).await;
            match &res {
                Ok(TxnOutcome::Committed { rev, .. }) => fence.commit(*rev),
                Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => {
                    fence.disarm_conflict();
                }
                Err(_) => drop(fence),
            }
            res
        })
        .await
        .map_err(|e| ApiError::internal(format!("APIService write task failed: {e}")))
    }

    /// [`Self::fenced_txn`] of a `batch_txn`.
    ///
    /// # Errors
    /// `500` when the write task itself failed (its fence stays dirty).
    #[cold]
    #[inline(never)]
    pub(crate) async fn fenced_batch_txn(
        &self,
        req: rk_store_api::BatchTxnRequest,
        fence: ApiServiceWriteGuard,
    ) -> ApiResult<Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError>> {
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            let res = store.batch_txn(req).await;
            match &res {
                Ok(r) => fence.commit(r.rev),
                Err(rk_store_api::StoreError::Conflict { .. }) => fence.disarm_conflict(),
                Err(_) => drop(fence),
            }
            res
        })
        .await
        .map_err(|e| ApiError::internal(format!("APIService batch write task failed: {e}")))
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

    /// Serves `resource.k8s.io/v1` `deviceclasses`, `devicetaintrules`,
    /// `resourceclaims`, `resourceclaimtemplates` and `resourceslices` (off by default: the
    /// built-in Phase-1 catalog is unchanged unless enabled), enabling a full
    /// DRA-configured `Scheduler::run` against the server.
    #[must_use]
    pub fn with_dynamic_resources(mut self) -> Self {
        self.dynamic_resources = true;
        let v = VersionInfo {
            version: registry::RESOURCECLAIMS.version.to_owned(),
            resources: vec![
                builtin_resource(&registry::DEVICECLASSES),
                builtin_resource(&registry::DEVICETAINTRULES),
                builtin_resource(&registry::RESOURCECLAIMS),
                builtin_resource(&registry::RESOURCECLAIMTEMPLATES),
                builtin_resource(&registry::RESOURCESLICES),
            ],
        };
        let group = registry::RESOURCECLAIMS.group;
        self.catalog.install(group, group_priority(group), &v);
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
    /// exactly like local requests ([`rk_wire::url::decode_path`]); a few
    /// atomic loads (no lock) when loaded, unfenced and none is registered.
    /// A path that does
    /// not decode is never routed (the local router rejects it with the
    /// same `400`).
    ///
    /// While an `APIService` write is fenced ([`ApiServiceWriteGuard`]: in
    /// flight, or ended without a known outcome), only a table listed at or
    /// after the storage revision current at this call routes: a deletion
    /// storage already serves is never routed by an older table, whether or
    /// not the store watch has delivered it.
    ///
    /// # Errors
    /// [`RoutesNotLoaded`] when the routes must be (re)loaded first
    /// ([`Self::aggregation_resolve`]): never a stale table.
    #[inline]
    pub(crate) fn aggregation_route(
        &self,
        path: &str,
    ) -> Result<Option<Arc<Route>>, RoutesNotLoaded> {
        let Some(st) = self.aggregation.as_ref() else {
            return Ok(None);
        };
        // The fence before `loaded`: a write that commits after this check
        // marks the routes unloaded before it leaves the fence.
        let floor = self.route_floor(st);
        Self::route_at(st, path, floor)
    }

    /// The storage revision a routing decision's table must cover: the
    /// current one while an `APIService` write is fenced, `0` otherwise
    /// (atomic loads only).
    #[inline]
    fn route_floor(&self, st: &AggregationState) -> u64 {
        if st.write_fenced() {
            self.store.current_revision().get()
        } else {
            0
        }
    }

    /// [`Self::aggregation_route`] by a table listed at `floor` or later.
    #[inline]
    fn route_at(
        st: &AggregationState,
        path: &str,
        floor: u64,
    ) -> Result<Option<Arc<Route>>, RoutesNotLoaded> {
        if !st.loaded.load(Ordering::Acquire) {
            return Err(RoutesNotLoaded);
        }
        if floor == 0 && !st.has_remote.load(Ordering::Acquire) {
            return Ok(None);
        }
        Self::route_of(st, path, floor)
    }

    #[cold]
    #[inline(never)]
    fn route_of(
        st: &AggregationState,
        path: &str,
        floor: u64,
    ) -> Result<Option<Arc<Route>>, RoutesNotLoaded> {
        let mut buf = Vec::new();
        let Ok(decoded) = rk_wire::url::decode_path(path, &mut buf) else {
            return Ok(None);
        };
        let Some((g, v)) = split_group_version(decoded) else {
            return Ok(None);
        };
        st.route(g, v, floor)
    }

    /// Slow path of [`Self::aggregation_route`]: (re)loads the routes
    /// until a current snapshot routes `path` (bounded retries while they
    /// are invalidated concurrently). The storage revision a fenced
    /// decision must cover is sampled once, when the fence is first seen,
    /// so unrelated writes during the reload never exhaust the retries.
    ///
    /// # Errors
    /// `503` when the routes cannot be loaded (or keep changing).
    #[cold]
    #[inline(never)]
    pub(crate) async fn aggregation_resolve(&self, path: &str) -> ApiResult<Option<Arc<Route>>> {
        let Some(st) = self.aggregation.as_ref() else {
            return Ok(None);
        };
        let mut fenced_floor = None;
        for _ in 0..PUBLISH_EPOCH_RETRIES {
            let floor = self.sticky_floor(st, &mut fenced_floor);
            match Self::route_at(st, path, floor) {
                Ok(r) => return Ok(r),
                Err(RoutesNotLoaded) => Box::pin(self.aggregation_load_at(floor)).await?,
            }
        }
        Err(routes_unsettled())
    }

    /// [`Self::route_floor`], sampled once per request: `0` while unfenced,
    /// then the storage revision current when the fence was first seen.
    fn sticky_floor(&self, st: &AggregationState, sampled: &mut Option<u64>) -> u64 {
        if let Some(f) = *sampled {
            return f;
        }
        let f = self.route_floor(st);
        if f > 0 {
            *sampled = Some(f);
        }
        f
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
        self.aggregation_load_at(0).await
    }

    /// [`Self::aggregation_load`] until the published table was listed at
    /// storage revision `floor` or later.
    async fn aggregation_load_at(&self, floor: u64) -> ApiResult<()> {
        let Some(st) = &self.aggregation else {
            return Ok(());
        };
        if st.snapshot(floor).is_ok() {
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
    /// proxies such requests before they reach the pipeline). `None` when
    /// the routes must be (re)loaded first ([`Self::aggregation_admit_local`]).
    #[inline]
    pub(crate) fn aggregation_local_guard(
        &self,
        group: &str,
        version: &str,
    ) -> Option<ApiResult<()>> {
        let Some(st) = &self.aggregation else {
            return Some(Ok(()));
        };
        Self::local_guard_at(st, group, version, self.route_floor(st))
    }

    /// [`Self::aggregation_local_guard`] by a table listed at `floor` or
    /// later.
    fn local_guard_at(
        st: &AggregationState,
        group: &str,
        version: &str,
        floor: u64,
    ) -> Option<ApiResult<()>> {
        if !st.loaded.load(Ordering::Acquire) {
            return None;
        }
        if floor == 0 && !st.has_remote.load(Ordering::Acquire) {
            return Some(Ok(()));
        }
        match st.route(group, version, floor) {
            Err(RoutesNotLoaded) => None,
            Ok(None) => Some(Ok(())),
            Ok(Some(_)) => Some(Err(remotely_served(group, version))),
        }
    }

    /// Slow path of [`Self::aggregation_local_guard`]: (re)loads the routes
    /// until a current snapshot decides (bounded retries).
    ///
    /// # Errors
    /// `503` when the routes cannot be loaded (or keep changing), or the
    /// group-version is remotely served.
    #[cold]
    #[inline(never)]
    pub(crate) async fn aggregation_admit_local(
        &self,
        group: &str,
        version: &str,
    ) -> ApiResult<()> {
        let Some(st) = &self.aggregation else {
            return Ok(());
        };
        let mut fenced_floor = None;
        for _ in 0..PUBLISH_EPOCH_RETRIES {
            let floor = self.sticky_floor(st, &mut fenced_floor);
            if let Some(r) = Self::local_guard_at(st, group, version, floor) {
                return r;
            }
            Box::pin(self.aggregation_load_at(floor)).await?;
        }
        Err(routes_unsettled())
    }

    /// Wakes the background aggregation controller.
    pub(crate) fn kick_aggregation(&self) {
        if let Some(st) = &self.aggregation {
            st.kick.notify_one();
        }
    }

    /// Arms a cancellation guard across a mutating `APIService` request and
    /// its post-write route republication so dropping the future after a
    /// committed write never leaves a retired or stale route active.
    pub(crate) fn arm_api_service_write(&self) -> PassGuard<'_> {
        self.aggregation
            .as_deref()
            .map_or_else(PassGuard::inactive, PassGuard::arm)
    }

    /// After a committed `APIService` write: invalidates routes
    /// synchronously before awaiting republication (so cancelling the write
    /// future never leaves the pre-write table active), republishes routes
    /// and the overlay at once, and wakes the availability controller. A
    /// failed relist leaves routes unloaded ([`Self::publish_aggregation`]):
    /// the next request reloads them before it is routed and is refused
    /// (`503`) while that fails — never routed by the routes from before
    /// the write, never served from local storage.
    pub(crate) async fn after_api_service_write<T>(&self, out: ApiResult<T>) -> ApiResult<T> {
        if let Some(st) = &self.aggregation {
            st.invalidate_sync();
            let guard = PassGuard::arm(st);
            let r = Box::pin(self.publish_aggregation(st)).await;
            if r.is_ok() {
                guard.disarm();
            } else {
                st.record(&r);
            }
            st.kick.notify_one();
        }
        out
    }

    /// Runs the registration and availability controllers once: the local
    /// pass ([`Self::bootstrap_aggregation`]: local `APIService`s
    /// registered and `Available`, routes published, extension
    /// authentication ConfigMap published), then the remote pass (every
    /// remote `APIService`'s `Available` checked over the network and
    /// written when it changed, extension documents refreshed, routes and
    /// the discovery / OpenAPI overlay republished). The outcome is
    /// recorded ([`Self::aggregation_error`]).
    pub async fn reconcile_aggregation(&self) -> ApiResult<()> {
        let Some(st) = self.aggregation.clone() else {
            return Ok(());
        };
        let local = Box::pin(self.reconcile_local(&st)).await;
        let remote = Box::pin(self.reconcile_remote(&st)).await;
        let r = local.and(remote);
        st.record(&r);
        r
    }

    /// The local aggregation bootstrap a server gates readiness on: local
    /// `APIService`s registered and `Available=True` / `Local`, routes and
    /// the catalog overlay published, and
    /// `kube-system/extension-apiserver-authentication` published. Never
    /// dials an extension API server and never waits for a remote probe in
    /// flight (remote `APIService`s are health-checked by
    /// [`Self::reconcile_aggregation`] / the background controller).
    /// Cancelling it never leaves stale routes loaded (a pass dropped before
    /// it publishes marks them unloaded).
    ///
    /// # Errors
    /// The first storage / registration / publication failure (recorded).
    pub async fn bootstrap_aggregation(&self) -> ApiResult<()> {
        let Some(st) = self.aggregation.clone() else {
            return Ok(());
        };
        let r = Box::pin(self.reconcile_local(&st)).await;
        if r.is_err() {
            st.record(&r);
        }
        r
    }

    async fn reconcile_local(&self, st: &AggregationState) -> ApiResult<()> {
        let _serialized = st.local_sync.lock().await;
        let guard = PassGuard::arm_quiet(st);
        let registered = Box::pin(self.register_local_api_services(st)).await;
        // Registration may have rewritten or pruned `APIService`s (a remote
        // one turned local, a stale one deleted): until the publication
        // below runs, the published routes may be stale. Any early return
        // (or cancellation) before it therefore marks them unloaded — the
        // next request reloads them first (`503` while that fails), never
        // forwarding to a backend whose `APIService` registration just
        // removed.
        let services = match self.list_all::<APIService>("").await {
            Ok(s) => s,
            Err(e) => return Err(st.invalidate_routes(e).await),
        };
        let local = Check::passed("Local", "Local APIServices are always available");
        for a in services.iter().filter(|a| a.spec.service.is_none()) {
            if let Err(e) = Box::pin(self.write_available(a, &local)).await {
                return Err(st.invalidate_routes(e).await);
            }
        }
        let published = Box::pin(self.publish_aggregation(st)).await;
        if published.is_ok() {
            guard.disarm();
        }
        published?;
        Box::pin(self.publish_extension_apiserver_authentication()).await?;
        registered
    }

    async fn reconcile_remote(&self, st: &AggregationState) -> ApiResult<()> {
        let _serialized = st.sync.lock().await;
        let guard = PassGuard::arm_quiet(st);
        let services = match self.list_all::<APIService>("").await {
            Ok(s) => s,
            Err(e) => return Err(st.invalidate_routes(e).await),
        };
        if let Err(e) = self.load_imported_insecure(st, None).await {
            return Err(st.invalidate_routes(e).await);
        }
        for a in services.iter().filter(|a| a.spec.service.is_some()) {
            let check = Box::pin(self.check_remote(st, a)).await;
            if let Err(e) = Box::pin(self.write_available(a, &check)).await {
                return Err(st.invalidate_routes(e).await);
            }
        }
        let published = Box::pin(self.publish_aggregation(st)).await;
        if published.is_ok() {
            guard.disarm();
        }
        published
    }

    /// Reads the migration import records ([`imported_trust`]) at `at` (or
    /// the latest revision) into `st`.
    async fn load_imported_insecure(
        &self,
        st: &AggregationState,
        at: Option<Revision>,
    ) -> ApiResult<()> {
        if st.cfg.allow_insecure_skip_tls_verify {
            // Every `insecureSkipTLSVerify` APIService is dialed anyway.
            return Ok(());
        }
        let (entries, _) = self
            .list_entries(imported_trust::IMPORTED_INSECURE_PREFIX, at)
            .await
            .map_err(|e| ApiError::store(crate::error::gr(GROUP, "apiservices"), "", &e))?;
        st.set_imported(imported_trust::ImportedInsecure::from_entries(
            entries.iter().map(|e| (e.key.as_ref(), e.value.as_ref())),
        ));
        Ok(())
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
        // The first failure is returned after every other group-version was
        // still registered (and the stale ones pruned): one built-in route
        // that cannot be repaired fails the bootstrap — readiness waits —
        // without starving the rest.
        let mut first_err: Option<ApiError> = None;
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
                // `onstart`: synced once per process — except the built-in
                // metrics API, reconciled every pass so it comes back once
                // an external owner is deleted (and steps aside while one
                // is stored, see `sync_local_api_service`).
                if builtin && !metrics && seeded.contains(&name) {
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
                let synced = Box::pin(self.sync_local_api_service(
                    &name,
                    existing.get(&name),
                    &spec,
                    builtin,
                    metrics,
                    &w,
                ))
                .await;
                let confirmed = keep_first_error(&mut first_err, synced);
                if builtin && confirmed {
                    // Recorded only once confirmed (created, already
                    // matching/user-owned, or repaired): a repair that
                    // exhausted its conflict retries never marks the name
                    // seeded, so the next reconcile retries it cleanly
                    // while a later item's failure never re-seeds one
                    // already confirmed.
                    st.mark_onstart_seeded(name);
                }
            }
        }
        // The built-in metrics API disabled: a local `onstart` one an
        // earlier run registered is pruned once per process (like upstream
        // `autoregister` at startup); an external or user-owned one stays.
        let prune_metrics = !desired.contains(BUILTIN_METRICS_API_SERVICE)
            && !seeded.contains(BUILTIN_METRICS_API_SERVICE);
        let stale: Vec<&APIService> = existing
            .iter()
            .filter(|(name, cur)| {
                (automanaged(cur) == Some(AUTOMANAGED_TRUE) && !desired.contains(*name))
                    || (prune_metrics && is_builtin_metrics_local(cur))
            })
            .map(|(_, cur)| cur)
            .collect();
        let pruned = Box::pin(self.prune_api_services(&stale, &w)).await;
        if prune_metrics && pruned.is_ok() {
            st.mark_onstart_seeded(BUILTIN_METRICS_API_SERVICE.to_owned());
        }
        first_err.map_or(pruned, Err)
    }

    /// Creates or repairs one local `APIService`. A `404` / `409` (a
    /// concurrent edit, create or delete raced the write) re-reads the
    /// object and re-applies the intended spec to the fresh one, up to
    /// [`LOCAL_REPAIR_CONFLICT_RETRIES`] times. Returns `true` once the
    /// write succeeded or the stored object is user-owned or already
    /// matching.
    ///
    /// # Errors
    /// A built-in (`onstart`) one still unrepaired after the retries
    /// returns the last `409` / `404`: a server never turns ready while a
    /// built-in group-version it serves locally is still routed to a remote
    /// service. A CRD one returns `Ok(false)` (the next reconcile retries).
    async fn sync_local_api_service(
        &self,
        name: &str,
        existing: Option<&APIService>,
        spec: &APIServiceSpec,
        builtin: bool,
        metrics: bool,
        w: &WriteOpts<'_>,
    ) -> ApiResult<bool> {
        let label = if builtin {
            AUTOMANAGED_ON_START
        } else {
            AUTOMANAGED_TRUE
        };
        let mut cur = existing.cloned();
        let mut attempt = 0usize;
        loop {
            let written = match &cur {
                None => {
                    let mut a = APIService::default();
                    name.clone_into(&mut a.metadata.name);
                    a.metadata.labels = Some(BTreeMap::from([(
                        AUTOMANAGED_LABEL.to_owned(),
                        label.to_owned(),
                    )]));
                    a.spec = spec.clone();
                    Box::pin(self.create::<APIService>("", a, w))
                        .await
                        .map(drop)
                }
                Some(c) => {
                    let managed = automanaged(c);
                    let sync = (managed == Some(AUTOMANAGED_TRUE)
                        || (builtin && managed == Some(AUTOMANAGED_ON_START)))
                        && !(metrics && c.spec.service.is_some());
                    if !sync || c.spec == *spec {
                        return Ok(true);
                    }
                    let mut next = c.clone();
                    next.spec = spec.clone();
                    Box::pin(self.update::<APIService>("", name, next, UpdateMode::Main, w))
                        .await
                        .map(drop)
                }
            };
            match written {
                Ok(()) => return Ok(true),
                Err(e) if matches!(e.code(), 404 | 409) => {
                    attempt += 1;
                    if attempt >= LOCAL_REPAIR_CONFLICT_RETRIES {
                        return if builtin { Err(e) } else { Ok(false) };
                    }
                    cur = Box::pin(self.lookup::<APIService>("", name)).await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The storage revision at which an external create may replace the
    /// stored local built-in metrics `APIService` ([`is_builtin_metrics_local`]);
    /// `None` when it is absent or anything else (external, user-owned: the
    /// create then fails `409 AlreadyExists` as usual).
    ///
    /// # Errors
    /// `409 Conflict` while the local one still has a lifecycle of its own
    /// ([`takeover_blocked`], F-167): terminating or holding finalizers. A
    /// replacement would hand out a new uid and drop them, bypassing
    /// finalization; the external create is refused until it is gone or
    /// released.
    pub(crate) async fn builtin_metrics_local_rev(&self) -> ApiResult<Option<Revision>> {
        let Some((_, entry)) = self
            .fetch_entry::<APIService>("", BUILTIN_METRICS_API_SERVICE)
            .await
            .map_err(|e| {
                ApiError::store(
                    crate::pipeline::qr::<APIService>(),
                    BUILTIN_METRICS_API_SERVICE,
                    &e,
                )
            })?
        else {
            return Ok(None);
        };
        let cur = crate::pipeline::decode_stored::<APIService>(&entry)?;
        if !is_builtin_metrics_local(&cur) {
            return Ok(None);
        }
        match takeover_blocked(&cur) {
            Some(why) => Err(takeover_refused(&why)),
            None => Ok(Some(entry.mod_rev)),
        }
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
        let mut slices: Vec<EndpointSlice> = if st.cfg.resolver.uses_endpoint_slices() {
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
        // A selectorless Service backed by hand-written `Endpoints` (the
        // classic extension API server registration: `Service` +
        // `Endpoints` + `APIService`): upstream's EndpointSlice mirroring
        // controller turns those `Endpoints` into slices; without slices,
        // read them through the same mirroring rules
        // ([`resolver::mirrored_endpoint_slices`]).
        if slices.is_empty()
            && st.cfg.resolver.uses_endpoint_slices()
            && service
                .as_ref()
                .is_some_and(|s| s.spec.selector.as_ref().is_none_or(BTreeMap::is_empty))
        {
            if let Some(ep) = self
                .lookup::<Endpoints>(&svc.namespace, &svc.name)
                .await
                .map_err(|e| access(&e))?
            {
                slices = resolver::mirrored_endpoint_slices(&ep);
            }
        }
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
    /// marked unloaded and every routing decision reloads them first. An
    /// installed listing that began after an `APIService` write ended
    /// without a known outcome — with no write in flight once it was read —
    /// lifts that write's fence ([`ApiServiceWriteGuard`]).
    async fn publish_aggregation(&self, st: &AggregationState) -> ApiResult<()> {
        let _serialized = st.publish.lock().await;
        for _ in 0..PUBLISH_EPOCH_RETRIES {
            let dirty = st.write_dirty_gen.load(Ordering::SeqCst);
            let epoch = st.route_epoch.load(Ordering::SeqCst);
            let (services, rev) = match self.list_all_at::<APIService>("", None).await {
                Ok((Ok(services), rev)) => (services, rev),
                Ok((Err(e), _)) => {
                    st.invalidate_sync();
                    return Err(e);
                }
                Err(e) => {
                    st.invalidate_sync();
                    return Err(ApiError::store(
                        crate::error::gr(GROUP, "apiservices"),
                        "",
                        &e,
                    ));
                }
            };
            // The import records at the listing's revision: a route is
            // built from the registrations and the records of one snapshot.
            if let Err(e) = self.load_imported_insecure(st, Some(rev)).await {
                st.invalidate_sync();
                return Err(e);
            }
            let settled = st.writes_in_flight.load(Ordering::SeqCst) == 0;
            match self.publish_listed(st, &services, rev.get(), epoch) {
                Publication::Installed => {
                    if settled {
                        st.write_cleaned_gen.fetch_max(dirty, Ordering::SeqCst);
                    }
                    return Ok(());
                }
                // A newer listing is published and still current.
                Publication::Superseded if st.snapshot(0).is_ok() => return Ok(()),
                // Invalidated after this listing began (or superseded by
                // a listing invalidated since): never installed — list
                // again, or fail closed with `503`.
                Publication::Superseded | Publication::Stale => {}
            }
        }
        Err(routes_unsettled())
    }

    /// Publishes routes and the overlay built from `services`, listed at
    /// storage revision `rev` after observing `route_epoch == list_epoch`.
    /// The epoch, the revision floor the store watch requires and the
    /// published revision are checked **under the install lock** that also
    /// installs the table (stamped with `list_epoch`), sets `has_remote`,
    /// the catalog overlay and `loaded`: an invalidation that happened after
    /// the listing began is never followed by the stale table being marked
    /// loaded, not even transiently.
    fn publish_listed(
        &self,
        st: &AggregationState,
        services: &[APIService],
        rev: u64,
        list_epoch: u64,
    ) -> Publication {
        if rev < st.routes.read().unwrap_or_else(PoisonError::into_inner).rev {
            return Publication::Superseded;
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
        st.run_before_install();
        let any = !routes.is_empty();
        {
            let mut g = st.routes.write().unwrap_or_else(PoisonError::into_inner);
            if st.route_epoch.load(Ordering::SeqCst) != list_epoch || rev < g.required_rev {
                return Publication::Stale;
            }
            if rev < g.rev {
                return Publication::Superseded;
            }
            g.table = Arc::new(routes);
            g.epoch = list_epoch;
            g.rev = rev;
            st.has_remote.store(any, Ordering::Release);
            self.catalog.set_remote(overlay);
            st.loaded.store(true, Ordering::SeqCst);
        }
        st.docs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|n, _| live.contains(n));
        st.tls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|n, _| live.contains(n));
        Publication::Installed
    }

    /// Creates or updates `kube-system/extension-apiserver-authentication`
    /// with the UNION of what is stored and this server's
    /// [`AggregationConfig::authentication_data`]
    /// ([`union_authentication_data`], upstream
    /// `ClusterAuthenticationTrustController`); creates the `kube-system`
    /// namespace when missing. Writes nothing when current.
    ///
    /// MIGRATE-METRICS-APISERVICE (MMA-R1-02): HA voters that briefly hold
    /// different front-proxy CAs (a rolling CA move, an rc16 voter with its
    /// own CA) are all trusted by an extension following this ConfigMap
    /// through the transition; a CA leaves it only once expired.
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
        let mut attempt = 0usize;
        loop {
            let cur = self
                .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
                .await?;
            let r = match cur {
                None => {
                    let mut cm = ConfigMap::default();
                    EXTENSION_AUTH_CONFIGMAP.clone_into(&mut cm.metadata.name);
                    EXTENSION_AUTH_NAMESPACE.clone_into(&mut cm.metadata.namespace);
                    cm.data = Some(union_authentication_data(None, data.clone(), unix_now()));
                    Box::pin(self.create::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, cm, &w))
                        .await
                        .map(drop)
                }
                Some(mut cm) => {
                    // NC: the managed keys are replaced (last writer wins), as before.
                    let kept: BTreeMap<String, String> = cm
                        .data
                        .iter()
                        .flatten()
                        .filter(|(k, _)| !EXTENSION_AUTH_MANAGED_KEYS.contains(&k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    let next = union_authentication_data(Some(&kept), data.clone(), unix_now());
                    if cm.data.as_ref() == Some(&next) {
                        return Ok(());
                    }
                    cm.data = Some(next);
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
                Ok(()) => return Ok(()),
                Err(e)
                    if matches!(e.code(), 404 | 409)
                        && attempt + 1 < EXTENSION_AUTH_CONFLICT_RETRIES =>
                {
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The background aggregation controller: reconciles at once, then
    /// whenever an `APIService` write wakes it or every
    /// [`AggregationConfig::resync_interval`], until `stop` carries a
    /// shutdown deadline (or its sender is dropped). After a failed pass it
    /// waits a bounded exponential backoff ([`CONTROLLER_RETRY_BASE`]
    /// doubling up to the resync interval) instead — wake-ups do not cut it
    /// short, so a persistently failing store never spins it.
    ///
    /// Alongside, it keeps a live store watch on every `APIService`
    /// ([`Self::watch_api_services`]): a committed `APIService` change the
    /// published routes do not reflect yet — including one whose request
    /// was cancelled while its write was still queued (a Raft proposal
    /// commits after its caller is gone) — invalidates them at once.
    pub async fn run_aggregation_controller(
        self: Arc<Self>,
        mut stop: watch::Receiver<Option<Instant>>,
    ) {
        let Some(st) = self.aggregation.clone() else {
            return;
        };
        let watcher = Box::pin(self.watch_api_services(&st));
        let controller = Box::pin(async {
            let mut failures = 0u32;
            loop {
                let pass = Box::pin(self.reconcile_aggregation()).await;
                failures = if pass.is_ok() {
                    0
                } else {
                    failures.saturating_add(1)
                };
                if failures == 0 {
                    tokio::select! {
                        () = st.kick.notified() => {}
                        () = tokio::time::sleep(st.cfg.resync_interval) => {}
                        _stopped = stop.wait_for(Option::is_some) => return,
                    }
                } else {
                    let pause = retry_backoff(st.cfg.resync_interval, failures);
                    tokio::select! {
                        () = tokio::time::sleep(pause) => {}
                        _stopped = stop.wait_for(Option::is_some) => return,
                    }
                }
            }
        });
        // The watcher never returns: the controller decides when to stop
        // (a pass in flight finishes or is dropped by the caller's grace).
        tokio::select! {
            () = controller => {}
            () = watcher => {}
        }
    }

    /// The controller's live `APIService` watch: subscribes from the
    /// published listing's revision, so every committed `APIService`
    /// change after it is delivered, and invalidates the routes for each
    /// one they do not reflect yet ([`AggregationState::invalidate_unpublished`]):
    /// the next routing decision reloads them first. It never wakes the
    /// controller (its own status writes would wake it again). A watch that cannot be (re)subscribed
    /// from there (compacted, closed) resubscribes from the current
    /// revision and invalidates once, covering anything in between. Never
    /// returns.
    async fn watch_api_services(&self, st: &AggregationState) {
        let prefix = registry::APISERVICES.prefix.as_bytes();
        let metrics_key = registry::APISERVICES.key("", BUILTIN_METRICS_API_SERVICE);
        loop {
            let from = Revision(st.published_rev());
            let mut cursor = match self.store.subscribe(prefix, from) {
                Ok(c) => c,
                Err(_) => match self.store.subscribe(prefix, self.store.current_revision()) {
                    Ok(c) => {
                        st.invalidate_sync();
                        c
                    }
                    Err(_) => {
                        st.invalidate_sync();
                        tokio::time::sleep(WATCH_RETRY_INTERVAL).await;
                        continue;
                    }
                },
            };
            loop {
                match cursor.next_event().await {
                    Ok(WatchEvent::Bookmark { .. }) => {}
                    Ok(ev) => {
                        let rev = ev.rev().get();
                        st.invalidate_unpublished(rev);
                        st.observed_rev.send_modify(|r| *r = (*r).max(rev));
                        // An external metrics `APIService` deleted (through
                        // any server): hand the group back to the built-in
                        // now, not at the next resync. Never one of this
                        // controller's own writes (they are puts).
                        if let WatchEvent::Deleted { prev, .. } = &ev {
                            if self.metrics_api.is_some()
                                && prev.key.as_ref() == metrics_key.as_bytes()
                            {
                                st.kick.notify_one();
                            }
                        }
                    }
                    Err(_) => {
                        // Compacted or closed: events may have been missed.
                        st.invalidate_sync();
                        break;
                    }
                }
            }
            tokio::time::sleep(WATCH_RETRY_INTERVAL).await;
        }
    }
}

/// [`EXTENSION_AUTH_MANAGED_KEYS`] holding PEM CA bundles.
const EXTENSION_AUTH_CA_KEYS: [&str; 2] = ["client-ca-file", "requestheader-client-ca-file"];
/// [`EXTENSION_AUTH_MANAGED_KEYS`] holding JSON string lists, written only
/// with a `requestheader-client-ca-file` (upstream `getConfigMapDataFor`).
const EXTENSION_AUTH_LIST_KEYS: [&str; 5] = [
    "requestheader-allowed-names",
    "requestheader-username-headers",
    "requestheader-group-headers",
    "requestheader-extra-headers-prefix",
    "requestheader-uid-headers",
];
/// A stored CA certificate expired longer ago than this leaves the union
/// (upstream `filterExpiredCerts`: five minutes of slack).
const EXPIRED_CA_SLACK_SECS: i64 = 300;

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The certificates (DER) of a stored PEM bundle; `None` when it holds none
/// or does not parse.
fn ca_bundle_ders(pem: &str) -> Option<Vec<Vec<u8>>> {
    rk_authn::decode_pem_all(pem, "CERTIFICATE")
        .ok()
        .filter(|d| !d.is_empty())
}

/// The JSON string list `raw`; `None` when it does not parse.
fn string_list(raw: &str) -> Option<Vec<String>> {
    serde_json::from_str(raw).ok()
}

/// The `extension-apiserver-authentication` data that keeps everything the
/// stored data `cur` grants and adds what this server grants (`local`, its
/// [`AggregationConfig::authentication_data`]): a port of upstream v1.37.3
/// `ClusterAuthenticationTrustController` (`combinedClusterAuthenticationInfo`,
/// `combineCertLists`, `combineUniqueStringSlices`, `getConfigMapDataFor`):
///
/// * each CA bundle ([`EXTENSION_AUTH_CA_KEYS`]): the stored certificates,
///   then this server's, without certificates expired longer than
///   [`EXPIRED_CA_SLACK_SECS`] and without exact (DER) duplicates; absent
///   when that leaves none;
/// * each header list ([`EXTENSION_AUTH_LIST_KEYS`]): stored entries, then
///   this server's, exact duplicates removed, written only alongside a
///   `requestheader-client-ca-file` (`requestheader-uid-headers` only when
///   non-empty).
///
/// Stable: applied again to its own result it returns the same data, so
/// voters agreeing on the union write nothing.
///
/// [parity] P3: a stored managed value that does not parse (a CA bundle
/// with no readable certificate, a header list that is not a JSON string
/// list) counts as absent and is replaced by this server's, where upstream
/// refuses to write at all and retries forever; startup here waits on this
/// publication. Dropping an unreadable value only ever narrows trust: no
/// certificate or name is added that a reader could have honoured.
/// Likewise a stored certificate whose DER does not parse is dropped.
///
/// [parity] P3: keys other than [`EXTENSION_AUTH_MANAGED_KEYS`] are kept;
/// upstream rewrites the ConfigMap with its managed keys only. They grant
/// nothing an extension reads.
#[must_use]
pub fn union_authentication_data(
    cur: Option<&BTreeMap<String, String>>,
    local: BTreeMap<String, String>,
    now_unix: i64,
) -> BTreeMap<String, String> {
    let stored = |k: &str| cur.and_then(|c| c.get(k));
    let mut next: BTreeMap<String, String> = cur
        .into_iter()
        .flatten()
        .filter(|(k, _)| !EXTENSION_AUTH_MANAGED_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for key in EXTENSION_AUTH_CA_KEYS {
        let own = local.get(key).filter(|v| !v.is_empty());
        let Some(own_ders) = own.map(|v| ca_bundle_ders(v)) else {
            // This server publishes no such bundle: keep what is stored.
            let held = stored(key).and_then(|v| Some((v, ca_bundle_ders(v)?)));
            if let Some((raw, ders)) = held {
                let kept = combined_cas(ders.clone(), Vec::new(), now_unix);
                if let Some(pem) = bundle_text(&kept, &[(raw, &ders)]) {
                    next.insert(key.to_owned(), pem);
                }
            }
            continue;
        };
        let Some(own_ders) = own_ders else {
            // This server's own value is not a PEM bundle (configuration
            // the operator supplied verbatim): published as is, alone.
            if let Some(v) = own {
                next.insert(key.to_owned(), v.clone());
            }
            continue;
        };
        let held = stored(key).and_then(|v| Some((v, ca_bundle_ders(v)?)));
        let existing = held.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
        let kept = combined_cas(existing, own_ders.clone(), now_unix);
        let mut texts: Vec<(&String, &Vec<Vec<u8>>)> = Vec::new();
        if let Some(v) = own {
            texts.push((v, &own_ders));
        }
        if let Some((raw, ders)) = &held {
            texts.push((raw, ders));
        }
        if let Some(pem) = bundle_text(&kept, &texts) {
            next.insert(key.to_owned(), pem);
        }
    }
    if !next.contains_key("requestheader-client-ca-file") {
        return next;
    }
    for key in EXTENSION_AUTH_LIST_KEYS {
        let mut out: Vec<String> = Vec::new();
        let lists = [
            stored(key).and_then(|v| string_list(v)),
            local.get(key).and_then(|v| string_list(v)),
        ];
        for item in lists.into_iter().flatten().flatten() {
            if !out.contains(&item) {
                out.push(item);
            }
        }
        if key == "requestheader-uid-headers" && out.is_empty() {
            continue;
        }
        next.insert(
            key.to_owned(),
            serde_json::to_string(&out).unwrap_or_default(),
        );
    }
    next
}

/// `existing` then `own` (DER), unexpired (upstream slack) and without
/// exact duplicates.
fn combined_cas(existing: Vec<Vec<u8>>, own: Vec<Vec<u8>>, now_unix: i64) -> Vec<Vec<u8>> {
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for der in existing.into_iter().chain(own) {
        let Ok(cert) = rk_authn::parse_certificate(&der) else {
            continue;
        };
        if cert.not_after_unix <= now_unix.saturating_sub(EXPIRED_CA_SLACK_SECS) {
            continue;
        }
        if !kept.contains(&der) {
            kept.push(der);
        }
    }
    kept
}

/// The PEM text of `kept`: verbatim one of `texts` (raw value, its
/// certificates) holding exactly those certificates in that order, so an
/// unchanged set keeps its bytes; else freshly encoded. `None` when empty.
fn bundle_text(kept: &[Vec<u8>], texts: &[(&String, &Vec<Vec<u8>>)]) -> Option<String> {
    if kept.is_empty() {
        return None;
    }
    if let Some((raw, _)) = texts.iter().find(|(_, ders)| ders.as_slice() == kept) {
        return Some((*raw).clone());
    }
    Some(
        kept.iter()
            .map(|d| rk_authn::encode_pem("CERTIFICATE", d))
            .collect(),
    )
}

/// The remote `APIService` route of one request
/// ([`ApiPipeline::aggregated_route`]), opaque to embedding HTTP servers.
#[derive(Clone, Debug)]
pub struct AggregatedRoute(Arc<Route>);

/// The aggregation proxy for HTTP servers that embed the pipeline with their
/// own HTTPS stack (`rustkube-server-single`) instead of [`crate::ApiServer`]:
/// the same load-before-route rule and the same [`proxy`] forwarding
/// (authorization, front-proxy client certificate, `X-Remote-*` identity
/// headers, upgrades, discovery bounds) [`crate::ApiServer`] applies.
impl<S> ApiPipeline<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    /// The remote `APIService` route of raw request path `path`, after
    /// (re)loading routes when they are not loaded yet (at first, and after
    /// a failed post-write relist). While that load fails, `/apis…` paths
    /// are refused (`503`: never routed by stale routes, never served from
    /// local storage) and other paths are never aggregated (`Ok(None)`).
    ///
    /// # Errors
    /// `503` when routes cannot be loaded for an `/apis…` path.
    pub async fn aggregated_route(&self, path: &str) -> ApiResult<Option<AggregatedRoute>> {
        // Routed only by a current snapshot (loaded, epoch current).
        let route = match self.aggregation_route(path) {
            Ok(r) => r,
            Err(RoutesNotLoaded) => match Box::pin(self.aggregation_resolve(path)).await {
                Ok(r) => r,
                Err(e) if path.starts_with("/apis") => return Err(e),
                Err(_) => None,
            },
        };
        Ok(route.map(AggregatedRoute))
    }

    /// Proxies `req` (authenticated as `identity`) to the extension API
    /// server of `route` until its response headers arrive; streamed bodies,
    /// watches and upgraded connections end when `stop` carries a deadline.
    ///
    /// # Errors
    /// `400` for an unparsable target, `403` when `identity` may not make
    /// the request, `503` / `502` / `504` / `429` when the extension cannot
    /// be reached in time.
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
            .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
        let attrs = proxy::request_attrs_of(req.method().as_str(), &target)?;
        Box::pin(proxy::serve(self, route.0, identity, &attrs, req, stop)).await
    }
}

/// `503`: the routes kept being invalidated while reloading.
#[cold]
#[inline(never)]
fn routes_unsettled() -> ApiError {
    ApiError::unavailable("aggregated API routes changed concurrently while reloading")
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

/// `r`'s value, or — recording its error in `first` unless one is
/// already there — `false`.
fn keep_first_error(first: &mut Option<ApiError>, r: ApiResult<bool>) -> bool {
    r.unwrap_or_else(|e| {
        if first.is_none() {
            *first = Some(e);
        }
        false
    })
}

/// Whether a create of `a` is an external `v1beta1.metrics.k8s.io`
/// (`spec.service` set) that replaces a stored local built-in one in place
/// ([`is_builtin_metrics_local`]) instead of failing `409 AlreadyExists`:
/// the built-in steps aside for metrics-server however it is installed.
///
/// Adoption is explicit and lifecycle-aware (F-167): only a released local
/// registration — not terminating, no finalizers ([`takeover_blocked`]) —
/// is replaced, at the exact revision it was checked at, so the swap is a
/// delete-and-create with nothing left to finalize. The external object
/// never inherits the local one's identity: it gets its own uid, creation
/// time and labels.
pub(crate) fn builtin_metrics_takeover(a: &APIService) -> bool {
    a.metadata.name == BUILTIN_METRICS_API_SERVICE && a.spec.service.is_some()
}

/// Whether `a` is the local built-in metrics `APIService` this server
/// registers (automanaged `onstart`, no `spec.service`): the one object an
/// external create may replace. A user-owned (relabeled) or external one is
/// never replaced.
pub(crate) fn is_builtin_metrics_local(a: &APIService) -> bool {
    a.metadata.name == BUILTIN_METRICS_API_SERVICE
        && automanaged(a) == Some(AUTOMANAGED_ON_START)
        && a.spec.service.is_none()
}

/// Why the stored local built-in metrics `APIService` `a` may not be
/// replaced by an external create yet (F-167): it is terminating, or a
/// finalizer still holds it. `None`: it is released and replaceable.
pub(crate) fn takeover_blocked(a: &APIService) -> Option<String> {
    let m = &a.metadata;
    if m.deletion_timestamp.is_some() {
        Some(
            "it is being deleted (metadata.deletionTimestamp is set): create the external one \
             once it is gone"
                .to_owned(),
        )
    } else if m.finalizers.is_empty() {
        None
    } else {
        Some(format!(
            "it still has finalizers {:?}: create the external one once they are removed",
            m.finalizers
        ))
    }
}

/// `409 Conflict`: the local built-in metrics `APIService` is not
/// released ([`takeover_blocked`]).
#[cold]
#[inline(never)]
fn takeover_refused(why: &str) -> ApiError {
    ApiError::conflict(
        crate::pipeline::qr::<APIService>(),
        BUILTIN_METRICS_API_SERVICE,
        &format!("the built-in metrics APIService cannot be replaced yet: {why}"),
    )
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
mod takeover_tests;
#[cfg(test)]
mod tests {
    use super::*;

    fn ca_pem(cn: &str, valid_secs: u64) -> String {
        rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig {
                common_name: cn.to_owned(),
                organization: None,
                validity_secs: valid_secs,
                ..rk_authn::CaBootstrapConfig::default()
            },
            &rk_authn::SystemClock,
        )
        .unwrap()
        .cert_pem()
        .to_owned()
    }

    fn ders(pem: &str) -> Vec<Vec<u8>> {
        rk_authn::decode_pem_all(pem, "CERTIFICATE").unwrap()
    }

    fn local(rh_ca: &str, names: &[&str]) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("requestheader-client-ca-file".to_owned(), rh_ca.to_owned()),
            (
                "requestheader-allowed-names".to_owned(),
                serde_json::to_string(names).unwrap(),
            ),
            (
                "requestheader-username-headers".to_owned(),
                "[\"X-Remote-User\"]".to_owned(),
            ),
            (
                "requestheader-group-headers".to_owned(),
                "[\"X-Remote-Group\"]".to_owned(),
            ),
            (
                "requestheader-extra-headers-prefix".to_owned(),
                "[\"X-Remote-Extra-\"]".to_owned(),
            ),
            (
                "requestheader-uid-headers".to_owned(),
                "[\"X-Remote-Uid\"]".to_owned(),
            ),
        ])
    }

    /// MMA-R1-02: a voter moved to CA B while others still publish CA A
    /// keeps A in the union (existing first, then its own), and the voters
    /// still on A converge on the same data without a write; header lists
    /// union exactly; an unchanged single CA keeps its bytes.
    #[test]
    fn union_keeps_every_voters_ca_through_a_rolling_move() {
        let (a, b) = (ca_pem("fp-a", 3600), ca_pem("fp-b", 3600));
        let now = unix_now();
        let first = union_authentication_data(None, local(&a, &["front-proxy-client"]), now);
        assert_eq!(first["requestheader-client-ca-file"], a, "bytes kept");
        assert_eq!(
            union_authentication_data(Some(&first), local(&a, &["front-proxy-client"]), now),
            first,
            "stable"
        );
        let moved = union_authentication_data(Some(&first), local(&b, &["fp-b-client"]), now);
        let rh = ders(&moved["requestheader-client-ca-file"]);
        assert_eq!(rh, [ders(&a), ders(&b)].concat(), "A then B");
        assert_eq!(
            moved["requestheader-allowed-names"],
            "[\"front-proxy-client\",\"fp-b-client\"]"
        );
        assert_eq!(
            moved["requestheader-username-headers"],
            "[\"X-Remote-User\"]"
        );
        for voter_ca in [&a, &b] {
            assert_eq!(
                union_authentication_data(
                    Some(&moved),
                    local(voter_ca, &["front-proxy-client"]),
                    now
                )["requestheader-client-ca-file"],
                moved["requestheader-client-ca-file"],
                "a voter on either CA writes nothing new"
            );
        }
    }

    /// Upstream `filterExpiredCerts`: a stored CA expired longer than five
    /// minutes ago leaves; within the slack it stays. Unreadable stored
    /// values count as absent; foreign keys stay; without a request-header
    /// CA no header list is written.
    #[test]
    fn union_drops_expired_and_unreadable_values_only() {
        let (old, own) = (ca_pem("fp-old", 3600), ca_pem("fp-own", 7200));
        let not_after = rk_authn::parse_certificate(&ders(&old)[0])
            .unwrap()
            .not_after_unix;
        let stored = local(&old, &["old"]);
        let within =
            union_authentication_data(Some(&stored), local(&own, &["new"]), not_after + 299);
        assert_eq!(ders(&within["requestheader-client-ca-file"]).len(), 2);
        let past = union_authentication_data(Some(&stored), local(&own, &["new"]), not_after + 301);
        assert_eq!(past["requestheader-client-ca-file"], own);
        // Header names are never expired: still unioned.
        assert_eq!(past["requestheader-allowed-names"], "[\"old\",\"new\"]");

        let mut junk = local("not a certificate", &[]);
        junk.insert("requestheader-group-headers".to_owned(), "{oops".to_owned());
        junk.insert("example.com/foreign".to_owned(), "kept".to_owned());
        let healed = union_authentication_data(Some(&junk), local(&own, &["new"]), unix_now());
        assert_eq!(healed["requestheader-client-ca-file"], own);
        assert_eq!(
            healed["requestheader-group-headers"],
            "[\"X-Remote-Group\"]"
        );
        assert_eq!(healed["requestheader-allowed-names"], "[\"new\"]");
        assert_eq!(healed["example.com/foreign"], "kept");

        // A server publishing no client CA keeps a stored readable one.
        let mut with_client = local(&own, &["new"]);
        with_client.insert("client-ca-file".to_owned(), old.clone());
        let kept = union_authentication_data(Some(&with_client), local(&own, &["new"]), unix_now());
        assert_eq!(kept["client-ca-file"], old);

        // No request-header CA anywhere: no header list either.
        let none = union_authentication_data(None, BTreeMap::new(), unix_now());
        assert!(none.is_empty(), "{none:?}");
    }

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

    /// Every key `authentication_data` can produce is a managed key.
    #[test]
    fn managed_keys_cover_authentication_data() {
        let d = AggregationConfig::generate("CLIENT-CA")
            .unwrap()
            .authentication_data();
        assert_eq!(d.len(), EXTENSION_AUTH_MANAGED_KEYS.len());
        assert!(
            d.keys()
                .all(|k| EXTENSION_AUTH_MANAGED_KEYS.contains(&k.as_str()))
        );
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

    /// The route of `path` from the current (loaded) snapshot.
    fn routed<S: KvStore>(p: &ApiPipeline<S>, path: &str) -> Option<Arc<Route>>
    where
        S::Watch: 'static,
    {
        p.aggregation_route(path)
            .expect("routes loaded and current")
    }

    #[test]
    fn controller_backoff_doubles_up_to_the_resync_interval() {
        let resync = Duration::from_secs(30);
        assert_eq!(retry_backoff(resync, 1), CONTROLLER_RETRY_BASE);
        assert_eq!(retry_backoff(resync, 2), CONTROLLER_RETRY_BASE * 2);
        assert_eq!(retry_backoff(resync, 3), CONTROLLER_RETRY_BASE * 4);
        assert_eq!(retry_backoff(resync, 64), resync);
        assert_eq!(retry_backoff(resync, u32::MAX), resync);
        let short = Duration::from_millis(10);
        assert_eq!(retry_backoff(short, 1), short);
        assert_eq!(retry_backoff(Duration::ZERO, 5), Duration::from_millis(1));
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

    /// Astra R1 P1-3: keys other components put into
    /// `extension-apiserver-authentication` survive every publication;
    /// managed keys are unioned with this server's (MMA-R1-02), and a stored
    /// value that does not parse is dropped.
    #[tokio::test]
    async fn extension_auth_configmap_keeps_foreign_keys() {
        let p = pipeline();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let mut ns = Namespace::default();
        EXTENSION_AUTH_NAMESPACE.clone_into(&mut ns.metadata.name);
        Box::pin(p.create::<Namespace>("", ns, &w)).await.unwrap();
        let mut cm = ConfigMap::default();
        EXTENSION_AUTH_CONFIGMAP.clone_into(&mut cm.metadata.name);
        EXTENSION_AUTH_NAMESPACE.clone_into(&mut cm.metadata.namespace);
        cm.data = Some(BTreeMap::from([
            ("example.com-foreign".to_owned(), "keep me".to_owned()),
            ("client-ca-file".to_owned(), "STALE".to_owned()),
            (
                "requestheader-allowed-names".to_owned(),
                "[\"x\"]".to_owned(),
            ),
        ]));
        Box::pin(p.create::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, cm, &w))
            .await
            .unwrap();
        Box::pin(p.publish_extension_apiserver_authentication())
            .await
            .unwrap();
        let got = p
            .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
            .await
            .unwrap()
            .unwrap();
        let data = got.data.unwrap();
        assert_eq!(data["example.com-foreign"], "keep me");
        // Upstream union: the stored allowed name first, then this server's.
        assert_eq!(
            data["requestheader-allowed-names"],
            "[\"x\",\"front-proxy-client\"]"
        );
        // `pipeline()` publishes no client CA and the stored one is no
        // certificate: dropped (narrows trust only).
        assert!(!data.contains_key("client-ca-file"), "{data:?}");
        let want = union_authentication_data(
            Some(&data),
            p.aggregation_config().unwrap().authentication_data(),
            unix_now(),
        );
        assert_eq!(data, want, "stable");
        // Current: a second publication writes nothing.
        let rv = got.metadata.resource_version;
        Box::pin(p.publish_extension_apiserver_authentication())
            .await
            .unwrap();
        let again = p
            .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.metadata.resource_version, rv);
    }

    /// Astra R1 P1-3: the local bootstrap (registration, local `Available`,
    /// routes, extension authentication ConfigMap) completes while a full
    /// pass is stuck probing unresponsive remote `APIService`s, and a pass
    /// cancelled mid-probe leaves the routes unloaded (reloaded before the
    /// next routing decision), never stale.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_bootstrap_never_waits_for_remote_probes() {
        // A black-hole extension: accepts TCP and never answers TLS.
        let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = hole.local_addr().unwrap().port();
        let accepting = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                if let Ok((s, _)) = hole.accept().await {
                    held.push(s);
                }
            }
        });
        let target = Target {
            host: "127.0.0.1".to_owned(),
            port,
        };
        let cfg = AggregationConfig::generate("CLIENT-CA")
            .unwrap()
            .with_resolver(
                StaticResolver::new()
                    .with("ns", "svc", target)
                    .require_service(false),
            )
            .with_discovery_timeout(Duration::from_secs(60));
        let p = Arc::new(ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_aggregation(cfg));
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        for g in [
            "slow-a.example.com",
            "slow-b.example.com",
            "slow-c.example.com",
        ] {
            Box::pin(p.create::<APIService>("", remote_api_service(g), &w))
                .await
                .unwrap();
        }
        let full = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.reconcile_aggregation().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        tokio::time::timeout(Duration::from_secs(10), p.bootstrap_aggregation())
            .await
            .expect("the local bootstrap waited for remote probes")
            .unwrap();
        assert!(!full.is_finished(), "the remote probes should still hang");
        let cm = p
            .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
            .await
            .unwrap()
            .expect("ConfigMap published by the local bootstrap");
        assert_eq!(cm.data.unwrap()["client-ca-file"], "CLIENT-CA");
        let local = p
            .lookup::<APIService>("", "v1.apps")
            .await
            .unwrap()
            .unwrap();
        assert!(is_available(&local));
        assert!(!p.aggregation_needs_load());

        // Cancel the pass mid-probe: the routes are marked unloaded.
        full.abort();
        assert!(full.await.unwrap_err().is_cancelled());
        assert!(
            p.aggregation_needs_load(),
            "a cancelled pass left routes loaded"
        );
        p.aggregation_load().await.unwrap();
        assert!(!p.aggregation_needs_load());
        accepting.abort();
    }

    /// A [`PassGuard`] dropped armed invalidates the routes (bumping the
    /// epoch a concurrent publication checks); disarmed it does not, and a
    /// later publication loads them again.
    #[tokio::test]
    async fn dropped_pass_guards_invalidate_routes() {
        let p = pipeline();
        let st = p.aggregation.clone().unwrap();
        Box::pin(p.publish_aggregation(&st)).await.unwrap();
        assert!(!p.aggregation_needs_load());
        PassGuard::arm(&st).disarm();
        assert!(!p.aggregation_needs_load());
        drop(PassGuard::arm(&st));
        assert!(p.aggregation_needs_load());
        let epoch = st.route_epoch.load(Ordering::SeqCst);
        Box::pin(p.publish_aggregation(&st)).await.unwrap();
        assert!(!p.aggregation_needs_load());
        assert_eq!(st.route_epoch.load(Ordering::SeqCst), epoch);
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
        let epoch = || st.route_epoch.load(Ordering::SeqCst);
        assert_eq!(
            p.publish_listed(&st, &old, old_rev.get(), epoch()),
            Publication::Installed
        );
        assert!(routed(&p, "/apis/w.example.com/v1/things").is_some());
        Box::pin(p.delete::<APIService>("", "v1.w.example.com", &DeleteOptions::default(), &w))
            .await
            .unwrap();
        Box::pin(p.publish_aggregation(&st)).await.unwrap();
        assert!(routed(&p, "/apis/w.example.com/v1/things").is_none());
        // The late, older listing is rejected whole.
        assert_eq!(
            p.publish_listed(&st, &old, old_rev.get(), epoch()),
            Publication::Superseded
        );
        assert!(routed(&p, "/apis/w.example.com/v1/things").is_none());
        assert!(p.catalog().snapshot().remote().is_empty());
        // Equal revisions (newer documents of the same objects) publish.
        let (cur, rev) = p.list_all_at::<APIService>("", None).await.unwrap();
        assert_eq!(
            p.publish_listed(&st, &cur.unwrap(), rev.get(), epoch()),
            Publication::Installed
        );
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

    /// The external metrics-server `v1beta1.metrics.k8s.io` of a stock
    /// manifest / Helm chart (`spec.service` set, its own labels).
    pub(super) fn external_metrics_api_service() -> APIService {
        let mut a = APIService::default();
        a.metadata.name = BUILTIN_METRICS_API_SERVICE.to_owned();
        a.metadata.labels = Some(BTreeMap::from([(
            "k8s-app".to_owned(),
            "metrics-server".to_owned(),
        )]));
        a.spec.group = crate::metrics_api::GROUP.to_owned();
        a.spec.version = crate::metrics_api::VERSION.to_owned();
        a.spec.group_priority_minimum = 100;
        a.spec.version_priority = 100;
        a.spec.insecure_skip_tls_verify = true;
        a.spec.service = Some(Box::new(rk_api_apiregistration::ServiceReference {
            namespace: "kube-system".to_owned(),
            name: "metrics-server".to_owned(),
            port: Some(443),
        }));
        a
    }

    /// The built-in metrics API steps aside for an external
    /// `v1beta1.metrics.k8s.io` and comes back when it is deleted — a
    /// reconcile loop, not a startup check: a CREATE (Helm / `kubectl
    /// create`) replaces the local `onstart` one in place, later passes
    /// never take it back, a second create is `409`, a user-owned local one
    /// is never replaced, and deleting the external one restores the local
    /// one on the next pass. Disabled, a stale local one is pruned once.
    #[tokio::test]
    async fn builtin_metrics_yields_to_an_external_api_service_and_comes_back() {
        assert_eq!(
            BUILTIN_METRICS_API_SERVICE,
            required_name(crate::metrics_api::GROUP, crate::metrics_api::VERSION)
        );
        let kv = rk_mvcc_cacher::MvccCacher::new();
        let metrics = Arc::new(rk_metrics_api::MetricsApi::new(
            rk_metrics_api::MetricsConfig::default(),
        ));
        let p = ApiPipeline::new(kv.clone())
            .with_aggregation(AggregationConfig::generate("").unwrap())
            .with_metrics_api(Arc::clone(&metrics));
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let get = || async {
            p.lookup::<APIService>("", BUILTIN_METRICS_API_SERVICE)
                .await
                .unwrap()
        };
        p.reconcile_aggregation().await.unwrap();
        let local = get().await.unwrap();
        assert!(is_builtin_metrics_local(&local) && is_available(&local));
        assert!(p.builtin_metrics_local_rev().await.unwrap().is_some());

        // A dry-run create of the external one is admitted too.
        let dry = WriteOpts::new(&id, true);
        Box::pin(p.create::<APIService>("", external_metrics_api_service(), &dry))
            .await
            .unwrap();
        assert_eq!(get().await.unwrap().metadata.uid, local.metadata.uid);

        // Takeover by CREATE: a new object (new uid, the external labels and
        // spec, no `Local` availability), never taken back by later passes.
        let ext = Box::pin(p.create::<APIService>("", external_metrics_api_service(), &w))
            .await
            .unwrap();
        assert_ne!(ext.metadata.uid, local.metadata.uid);
        assert_eq!(automanaged(&ext), None);
        assert!(!is_available(&ext));
        for _ in 0..2 {
            Box::pin(p.reconcile_local(p.aggregation.as_deref().unwrap()))
                .await
                .unwrap();
            let cur = get().await.unwrap();
            assert_eq!(cur.metadata.uid, ext.metadata.uid);
            assert!(cur.spec.service.is_some());
        }
        assert!(p.builtin_metrics_local_rev().await.unwrap().is_none());
        assert!(routed(&p, "/apis/metrics.k8s.io/v1beta1/nodes").is_some());
        // An external one is never replaced by another create.
        let again = Box::pin(p.create::<APIService>("", external_metrics_api_service(), &w))
            .await
            .unwrap_err();
        assert_eq!(again.code(), 409);

        // Deleted: the next pass restores the local built-in.
        Box::pin(p.delete::<APIService>(
            "",
            BUILTIN_METRICS_API_SERVICE,
            &DeleteOptions::default(),
            &w,
        ))
        .await
        .unwrap();
        Box::pin(p.reconcile_local(p.aggregation.as_deref().unwrap()))
            .await
            .unwrap();
        let back = get().await.unwrap();
        assert!(is_builtin_metrics_local(&back) && is_available(&back));
        assert_ne!(back.metadata.uid, ext.metadata.uid);
        assert!(routed(&p, "/apis/metrics.k8s.io/v1beta1/nodes").is_none());

        // A user-owned local one (label dropped) is never replaced.
        let mut owned = back.clone();
        owned.metadata.labels = None;
        Box::pin(p.update::<APIService>(
            "",
            BUILTIN_METRICS_API_SERVICE,
            owned,
            UpdateMode::Main,
            &w,
        ))
        .await
        .unwrap();
        let refused = Box::pin(p.create::<APIService>("", external_metrics_api_service(), &w))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), 409);
        // Relabeled back, it is the built-in again (and replaceable).
        let mut relabeled = get().await.unwrap();
        relabeled.metadata.labels = Some(BTreeMap::from([(
            AUTOMANAGED_LABEL.to_owned(),
            AUTOMANAGED_ON_START.to_owned(),
        )]));
        Box::pin(p.update::<APIService>(
            "",
            BUILTIN_METRICS_API_SERVICE,
            relabeled,
            UpdateMode::Main,
            &w,
        ))
        .await
        .unwrap();

        // The same storage under a server with the built-in disabled: the
        // stale local one is pruned once; an external one would stay.
        let off =
            ApiPipeline::new(kv.clone()).with_aggregation(AggregationConfig::generate("").unwrap());
        off.reconcile_aggregation().await.unwrap();
        assert!(
            off.lookup::<APIService>("", BUILTIN_METRICS_API_SERVICE)
                .await
                .unwrap()
                .is_none()
        );
        Box::pin(off.create::<APIService>("", external_metrics_api_service(), &w))
            .await
            .unwrap();
        // The remote probe may mark it unavailable (no Service): irrelevant here.
        let _probed = off.reconcile_aggregation().await;
        assert!(
            off.lookup::<APIService>("", BUILTIN_METRICS_API_SERVICE)
                .await
                .unwrap()
                .is_some_and(|a| a.spec.service.is_some())
        );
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
        assert!(routed(&p, "/apis/scheduling.k8s.io/v%31/priorityclasses").is_some());
        // Other groups are untouched.
        assert!(matches!(
            p.aggregation_local_guard("apps", "v1"),
            Some(Ok(()))
        ));
    }

    /// A store whose `APIService` listings fail while `fail` is set; with
    /// `fail_after_write` armed, the next committed write sets `fail`.
    #[derive(Clone)]
    struct FlakyApiServiceLists {
        inner: rk_mvcc_cacher::MvccCacher,
        fail: Arc<AtomicBool>,
        fail_after_write: Arc<AtomicBool>,
        failed_lists: Arc<AtomicUsize>,
    }

    impl FlakyApiServiceLists {
        fn new() -> Self {
            Self {
                inner: rk_mvcc_cacher::MvccCacher::new(),
                fail: Arc::new(AtomicBool::new(false)),
                fail_after_write: Arc::new(AtomicBool::new(false)),
                failed_lists: Arc::new(AtomicUsize::new(0)),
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
                self.failed_lists.fetch_add(1, Ordering::AcqRel);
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

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
        Box::pin(call(p, rk_wire::Method::Get, target, &[])).await
    }

    /// `method target` with a JSON `body` through the pipeline:
    /// `(code, body)`.
    async fn call<S: KvStore>(
        p: &ApiPipeline<S>,
        method: rk_wire::Method,
        target: &str,
        body: &[u8],
    ) -> (u16, String)
    where
        S::Watch: 'static,
    {
        use crate::rest::{RestReply, RestRequest};
        let id = controller_identity();
        let reply = p
            .handle(&RestRequest {
                method,
                target,
                accept: "application/json",
                content_type: if body.is_empty() {
                    ""
                } else {
                    "application/json"
                },
                body,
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
        assert!(routed(&p, pcs).is_some());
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
        assert!(routed(&p, foos).is_some(), "routed before");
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
        assert!(routed(&p, foos).is_none());
    }

    #[test]
    fn builtin_group_versions() {
        assert!(is_builtin_gv("", "v1"));
        assert!(is_builtin_gv("apps", "v1"));
        assert!(is_builtin_gv("apiregistration.k8s.io", "v1"));
        assert!(!is_builtin_gv("stable.example.com", "v1"));
        assert!(!is_builtin_gv("apps", "v1beta9"));
    }

    type GateSender = tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>;
    type GateReceiver = tokio::sync::mpsc::Receiver<tokio::sync::oneshot::Sender<()>>;
    type GateHook = Arc<Mutex<Option<(&'static [u8], GateSender)>>>;
    type ListCallback = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    async fn pause_if(hook: &GateHook, key: &[u8]) {
        let tx = {
            let g = hook.lock().unwrap_or_else(PoisonError::into_inner);
            g.as_ref()
                .filter(|(needle, _)| contains_bytes(key, needle))
                .map(|(_, tx)| tx.clone())
        };
        if let Some(tx) = tx {
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            if tx.send(resume_tx).await.is_ok() {
                let _resumed = resume_rx.await;
            }
        }
    }

    /// A `MvccCacher`-backed store with deterministic pause gates (before/after
    /// `txn` and after `list_page`) and conflict counting.
    #[derive(Clone)]
    struct HookedStore {
        inner: rk_mvcc_cacher::MvccCacher,
        conflicts: Arc<AtomicUsize>,
        before_txn: GateHook,
        after_txn: GateHook,
        after_list: GateHook,
        on_list_apiservices: ListCallback,
        /// A matching `txn` is queued like a Raft proposal: it commits on a
        /// detached task (after the gate resumes) even when its caller was
        /// dropped.
        detached_txn: GateHook,
        /// Pauses a detached `txn` after it committed, before its outcome
        /// reaches the writer (storage already serves it).
        detached_reply: GateHook,
    }

    impl HookedStore {
        fn new() -> Self {
            Self {
                inner: rk_mvcc_cacher::MvccCacher::new(),
                conflicts: Arc::new(AtomicUsize::new(0)),
                before_txn: Arc::new(Mutex::new(None)),
                after_txn: Arc::new(Mutex::new(None)),
                after_list: Arc::new(Mutex::new(None)),
                on_list_apiservices: Arc::new(Mutex::new(None)),
                detached_txn: Arc::new(Mutex::new(None)),
                detached_reply: Arc::new(Mutex::new(None)),
            }
        }

        fn arm(slot: &GateHook, needle: &'static [u8]) -> GateReceiver {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some((needle, tx));
            rx
        }

        fn disarm(slot: &GateHook) {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }

        fn armed_for(slot: &GateHook, key: &[u8]) -> bool {
            slot.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|(needle, _)| contains_bytes(key, needle))
        }

        /// Queues `req` on a detached task that commits it once the
        /// `detached_txn` gate resumes, whether or not the caller still
        /// waits for the outcome.
        async fn detached(
            &self,
            req: rk_store_api::TxnRequest,
            key: bytes::Bytes,
        ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
            let inner = self.inner.clone();
            let gate = Arc::clone(&self.detached_txn);
            let reply = Arc::clone(&self.detached_reply);
            let (tx, rx) = tokio::sync::oneshot::channel();
            drop(tokio::spawn(async move {
                pause_if(&gate, &key).await;
                let out = inner.txn(req).await;
                pause_if(&reply, &key).await;
                let _caller_gone = tx.send(out);
            }));
            rx.await.unwrap_or(Err(rk_store_api::StoreError::Transient(
                "detached proposal dropped",
            )))
        }
    }

    impl KvStore for HookedStore {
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
            let out = self.inner.list_page(prefix, start_after, limit, at).await?;
            if contains_bytes(prefix, b"apiservices") {
                let g = self
                    .on_list_apiservices
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(cb) = g.as_ref() {
                    cb();
                }
            }
            pause_if(&self.after_list, prefix).await;
            Ok(out)
        }

        async fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
            let key = req.key.clone();
            if Self::armed_for(&self.detached_txn, &key) {
                return self.detached(req, key).await;
            }
            pause_if(&self.before_txn, &key).await;
            let out = self.inner.txn(req).await;
            if matches!(out, Ok(rk_store_api::TxnOutcome::Conflict { .. })) {
                self.conflicts.fetch_add(1, Ordering::AcqRel);
            }
            if matches!(out, Ok(rk_store_api::TxnOutcome::Committed { .. })) {
                pause_if(&self.after_txn, &key).await;
            }
            out
        }

        async fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError> {
            self.inner.batch_txn(req).await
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

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    async fn update_extension_auth_key(
        direct: &ApiPipeline<rk_mvcc_cacher::MvccCacher>,
        key: &str,
        value: String,
    ) {
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let mut cm = direct
            .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
            .await
            .unwrap()
            .unwrap();
        cm.data
            .get_or_insert_with(BTreeMap::new)
            .insert(key.to_owned(), value);
        Box::pin(direct.update::<ConfigMap>(
            EXTENSION_AUTH_NAMESPACE,
            EXTENSION_AUTH_CONFIGMAP,
            cm,
            UpdateMode::Main,
            &w,
        ))
        .await
        .unwrap();
    }

    async fn seed_stale_extension_auth_cm(direct: &ApiPipeline<rk_mvcc_cacher::MvccCacher>) {
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let mut ns = Namespace::default();
        EXTENSION_AUTH_NAMESPACE.clone_into(&mut ns.metadata.name);
        Box::pin(direct.create::<Namespace>("", ns, &w))
            .await
            .unwrap();
        let mut cm = ConfigMap::default();
        EXTENSION_AUTH_CONFIGMAP.clone_into(&mut cm.metadata.name);
        EXTENSION_AUTH_NAMESPACE.clone_into(&mut cm.metadata.namespace);
        cm.data = Some(BTreeMap::from([
            ("client-ca-file".to_owned(), "STALE-CLIENT-CA".to_owned()),
            (
                "requestheader-client-ca-file".to_owned(),
                "STALE-FRONT-PROXY-CA".to_owned(),
            ),
            ("foreign.example.com.key".to_owned(), "v1".to_owned()),
        ]));
        Box::pin(direct.create::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, cm, &w))
            .await
            .unwrap();
    }

    /// Astra R2 P1-1: a `409 Conflict` from a concurrent foreign-key update on
    /// `extension-apiserver-authentication` must never succeed with stale CA
    /// trust; the publisher re-reads, re-merges and persists both the current
    /// CA and the foreign key before readiness succeeds (and fails with `409`
    /// if conflicts exhaust retries).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn extension_auth_configmap_conflict_retries_and_preserves_foreign_key() {
        let store = HookedStore::new();
        let direct = ApiPipeline::new(store.inner.clone());
        seed_stale_extension_auth_cm(&direct).await;

        let cfg = AggregationConfig::generate("CURRENT-CLIENT-CA").unwrap();
        let want_fp_ca = cfg.requestheader_client_ca_pem.clone();
        let p = Arc::new(ApiPipeline::new(store.clone()).with_aggregation(cfg));

        let mut rx = HookedStore::arm(&store.before_txn, b"extension-apiserver-authentication");
        let boot = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.bootstrap_aggregation().await }
        });
        let resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("publisher reached ConfigMap update")
            .expect("hook sender alive");
        HookedStore::disarm(&store.before_txn);
        drop(rx);

        // Concurrent foreign-key update bumps RV while leaving the old CA.
        update_extension_auth_key(&direct, "foreign.example.com.key", "v2".to_owned()).await;
        resume.send(()).unwrap();

        boot.await
            .unwrap()
            .expect("bootstrap retries 409 and succeeds");
        assert_eq!(store.conflicts.load(Ordering::Acquire), 1);

        let got = direct
            .lookup::<ConfigMap>(EXTENSION_AUTH_NAMESPACE, EXTENSION_AUTH_CONFIGMAP)
            .await
            .unwrap()
            .unwrap();
        let data = got.data.unwrap();
        assert_eq!(data["client-ca-file"], "CURRENT-CLIENT-CA");
        assert_eq!(data["requestheader-client-ca-file"], want_fp_ca);
        assert_eq!(data["foreign.example.com.key"], "v2");

        // Exhausting retries must fail (409), never turn ready with a stale CA.
        update_extension_auth_key(&direct, "client-ca-file", "STALE-AGAIN".to_owned()).await;
        store.conflicts.store(0, Ordering::Release);
        let mut rx = HookedStore::arm(&store.before_txn, b"extension-apiserver-authentication");
        let boot2 = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.bootstrap_aggregation().await }
        });
        for i in 0..EXTENSION_AUTH_CONFLICT_RETRIES {
            let resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("publisher attempted ConfigMap update")
                .expect("hook sender alive");
            update_extension_auth_key(&direct, "foreign.example.com.seq", i.to_string()).await;
            resume.send(()).unwrap();
        }
        HookedStore::disarm(&store.before_txn);
        drop(rx);
        let err = boot2.await.unwrap().unwrap_err();
        assert_eq!(err.code(), 409, "{}", err.message());
        assert_eq!(
            store.conflicts.load(Ordering::Acquire),
            EXTENSION_AUTH_CONFLICT_RETRIES
        );
    }

    /// Stores a broken automanaged (`onstart`) `v1.apps` pointing at a
    /// remote service (created, or rewritten over the stored one).
    async fn corrupt_v1_apps(direct: &ApiPipeline<rk_mvcc_cacher::MvccCacher>) {
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let mut corrupted = remote_api_service("apps");
        corrupted.metadata.labels = Some(BTreeMap::from([(
            AUTOMANAGED_LABEL.to_owned(),
            AUTOMANAGED_ON_START.to_owned(),
        )]));
        corrupted.spec.group_priority_minimum = 1;
        corrupted.spec.version_priority = 1;
        match direct.lookup::<APIService>("", "v1.apps").await.unwrap() {
            None => {
                Box::pin(direct.create::<APIService>("", corrupted, &w))
                    .await
                    .unwrap();
            }
            Some(mut cur) => {
                cur.metadata.labels = corrupted.metadata.labels;
                cur.spec = corrupted.spec;
                Box::pin(direct.update::<APIService>("", "v1.apps", cur, UpdateMode::Main, &w))
                    .await
                    .unwrap();
            }
        }
    }

    /// A concurrent edit of `v1.apps` that keeps its spec (bumps its
    /// `resourceVersion`).
    async fn touch_v1_apps(direct: &ApiPipeline<rk_mvcc_cacher::MvccCacher>, n: usize) {
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let mut cur = direct
            .lookup::<APIService>("", "v1.apps")
            .await
            .unwrap()
            .unwrap();
        cur.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert("concurrent-edit".to_owned(), n.to_string());
        Box::pin(direct.update::<APIService>("", "v1.apps", cur, UpdateMode::Main, &w))
            .await
            .unwrap();
    }

    fn is_seeded<S: KvStore>(p: &ApiPipeline<S>, name: &str) -> bool {
        p.aggregation
            .as_ref()
            .unwrap()
            .onstart_seeded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(name)
    }

    /// The stored `v1.apps` is the intended local, `Available` one.
    async fn assert_v1_apps_repaired(direct: &ApiPipeline<rk_mvcc_cacher::MvccCacher>) {
        let repaired = direct
            .lookup::<APIService>("", "v1.apps")
            .await
            .unwrap()
            .unwrap();
        assert!(repaired.spec.service.is_none(), "{:?}", repaired.spec);
        assert_eq!(repaired.spec.group_priority_minimum, group_priority("apps"));
        assert_eq!(
            repaired.spec.version_priority,
            default_version_priority("v1")
        );
        assert!(is_available(&repaired));
    }

    /// Astra R3 P1-4: a `409 Conflict` while repairing the built-in local
    /// `v1.apps` is retried (re-read, re-applied) within the bootstrap,
    /// which only returns `Ok` once `v1.apps` is local again; conflicts on
    /// every retry fail the bootstrap with `409` (the server never turns
    /// ready while `v1.apps` is routed to a remote service) and leave the
    /// name unseeded, so the next attempt repairs it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn builtin_apiservice_repair_retries_conflicts_and_gates_readiness() {
        let store = HookedStore::new();
        let direct = ApiPipeline::new(store.inner.clone());
        Box::pin(corrupt_v1_apps(&direct)).await;
        let new_pipeline = || {
            Arc::new(
                ApiPipeline::new(store.clone())
                    .with_aggregation(AggregationConfig::generate("").unwrap()),
            )
        };
        let p = new_pipeline();
        let mut rx = HookedStore::arm(&store.before_txn, b"v1.apps");
        let pass1 = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.bootstrap_aggregation().await }
        });
        let resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("bootstrap attempted to repair v1.apps")
            .expect("hook sender alive");
        HookedStore::disarm(&store.before_txn);
        drop(rx);
        Box::pin(touch_v1_apps(&direct, 1)).await;
        resume.send(()).unwrap();
        pass1
            .await
            .unwrap()
            .expect("bootstrap retries the 409 and repairs v1.apps");
        assert_eq!(store.conflicts.load(Ordering::Acquire), 1);
        Box::pin(assert_v1_apps_repaired(&direct)).await;
        let edited = direct
            .lookup::<APIService>("", "v1.apps")
            .await
            .unwrap()
            .unwrap();
        let note = edited
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("concurrent-edit"));
        assert_eq!(note.map(String::as_str), Some("1"));
        assert!(is_seeded(&p, "v1.apps"));
        assert!(routed(&p, "/apis/apps/v1/deployments").is_none());

        // Conflicts on every retry: a fresh process fails, never ready.
        Box::pin(corrupt_v1_apps(&direct)).await;
        store.conflicts.store(0, Ordering::Release);
        let p2 = new_pipeline();
        let mut rx = HookedStore::arm(&store.before_txn, b"v1.apps");
        let boot = tokio::spawn({
            let p2 = Arc::clone(&p2);
            async move { p2.bootstrap_aggregation().await }
        });
        for i in 0..LOCAL_REPAIR_CONFLICT_RETRIES {
            let resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("bootstrap retried the v1.apps repair")
                .expect("hook sender alive");
            Box::pin(touch_v1_apps(&direct, i + 2)).await;
            resume.send(()).unwrap();
        }
        HookedStore::disarm(&store.before_txn);
        drop(rx);
        let err = boot.await.unwrap().unwrap_err();
        assert_eq!(err.code(), 409, "{}", err.message());
        assert_eq!(
            store.conflicts.load(Ordering::Acquire),
            LOCAL_REPAIR_CONFLICT_RETRIES
        );
        let still = direct
            .lookup::<APIService>("", "v1.apps")
            .await
            .unwrap()
            .unwrap();
        assert!(still.spec.service.is_some());
        assert!(!is_seeded(&p2, "v1.apps"));
        assert!(p2.aggregation_error().is_some());

        // The server's next attempt repairs it, then turns ready; once
        // seeded, a user deletion is respected.
        p2.bootstrap_aggregation().await.unwrap();
        Box::pin(assert_v1_apps_repaired(&direct)).await;
        assert!(is_seeded(&p2, "v1.apps"));
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        Box::pin(direct.delete::<APIService>("", "v1.apps", &DeleteOptions::default(), &w))
            .await
            .unwrap();
        p2.bootstrap_aggregation().await.unwrap();
        let gone = direct.lookup::<APIService>("", "v1.apps").await.unwrap();
        assert!(gone.is_none());
    }

    /// Astra R2 P1-3 (a): a request-side reload paused after listing an
    /// available route while a concurrent deletion / cancellation bumps
    /// `route_epoch` must retry cleanly (or fail with `503` if retries
    /// exhaust) — never return `Ok` with the retired route.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_paused_after_listing_during_route_change_never_serves_retired_route() {
        let store = HookedStore::new();
        let direct = ApiPipeline::new(store.inner.clone());
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let p = Arc::new(
            ApiPipeline::new(store.clone())
                .with_aggregation(AggregationConfig::generate("").unwrap()),
        );
        let st = p.aggregation.clone().unwrap();
        let name = required_name("retired.example.com", "v1");
        let path = "/apis/retired.example.com/v1/things";

        let created = Box::pin(direct.create::<APIService>(
            "",
            remote_api_service("retired.example.com"),
            &w,
        ))
        .await
        .unwrap();
        Box::pin(direct.write_available(&created, &Check::passed("Passed", "ok")))
            .await
            .unwrap();
        p.aggregation_load().await.unwrap();
        assert!(p.aggregated_route(path).await.unwrap().is_some());

        // Force a reload and pause right after listing the available route.
        st.invalidate_sync();
        let mut rx = HookedStore::arm(&store.after_list, b"apiservices");
        let req = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.aggregated_route(path).await }
        });
        let resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("reload listed apiservices")
            .expect("hook sender alive");
        HookedStore::disarm(&store.after_list);
        drop(rx);

        // Concurrent deletion + cancellation invalidation while reload is paused.
        Box::pin(direct.delete::<APIService>("", &name, &DeleteOptions::default(), &w))
            .await
            .unwrap();
        drop(PassGuard::arm(&st));
        resume.send(()).unwrap();

        let route = req.await.unwrap().expect("reload retries cleanly");
        assert!(route.is_none(), "retired route must never be served");
        assert!(!p.aggregation_needs_load());
        assert!(routed(&p, path).is_none());

        // Exhausting epoch retries returns 503, never Ok with a stale route.
        Box::pin(direct.create::<APIService>("", remote_api_service("retired.example.com"), &w))
            .await
            .unwrap();
        st.invalidate_sync();
        p.aggregation_load().await.unwrap();
        assert!(routed(&p, path).is_some());

        Box::pin(direct.delete::<APIService>("", &name, &DeleteOptions::default(), &w))
            .await
            .unwrap();
        st.invalidate_sync();
        {
            let st = Arc::clone(&st);
            *store
                .on_list_apiservices
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(move || {
                st.route_epoch.fetch_add(1, Ordering::SeqCst);
            }));
        }
        let err = p.aggregated_route(path).await.unwrap_err();
        assert_eq!(err.code(), 503, "{}", err.message());
        assert!(p.aggregation_needs_load());

        *store
            .on_list_apiservices
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        assert!(p.aggregated_route(path).await.unwrap().is_none());
    }

    fn spawn_rest_delete_apiservice(
        p: Arc<ApiPipeline<HookedStore>>,
        name: &str,
    ) -> tokio::task::JoinHandle<crate::rest::RestReply> {
        use crate::rest::RestRequest;
        let target = format!("/apis/{GROUP}/v1/apiservices/{name}");
        tokio::spawn(async move {
            let id = controller_identity();
            p.handle(&RestRequest {
                method: rk_wire::Method::Delete,
                target: &target,
                accept: "application/json",
                content_type: "",
                body: &[],
                identity: &id,
                user_agent: "",
                raw_items: false,
                if_none_match: "",
                accept_encoding: "",
            })
            .await
        })
    }

    /// Astra R2 P1-3 (b): cancelling a REST `APIService` deletion after the
    /// storage write commits (both during post-write republication and before
    /// `after_api_service_write` runs) must leave routes invalidated so the
    /// retired route is never served.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_rest_write_after_committed_route_deletion_never_serves_retired_route() {
        let store = HookedStore::new();
        let p = Arc::new(
            ApiPipeline::new(store.clone())
                .with_aggregation(AggregationConfig::generate("").unwrap()),
        );
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);

        // Subcase 1: cancel while `after_api_service_write` is republishing.
        let name1 = required_name("retired-a.example.com", "v1");
        let path1 = "/apis/retired-a.example.com/v1/things";
        Box::pin(p.create::<APIService>("", remote_api_service("retired-a.example.com"), &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(p.aggregated_route(path1).await.unwrap().is_some());

        let mut rx = HookedStore::arm(&store.after_list, b"apiservices");
        let del1 = spawn_rest_delete_apiservice(Arc::clone(&p), &name1);
        let _resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("post-write republication reached listing")
            .expect("hook sender alive");
        assert!(
            p.lookup::<APIService>("", &name1).await.unwrap().is_none(),
            "deletion committed before cancellation"
        );
        del1.abort();
        assert!(del1.await.unwrap_err().is_cancelled());
        HookedStore::disarm(&store.after_list);
        drop(rx);

        assert!(
            p.aggregation_needs_load(),
            "cancelling after committed deletion must leave routes unloaded"
        );
        assert!(
            p.aggregated_route(path1).await.unwrap().is_none(),
            "retired route must never be served after cancelled republication"
        );

        // Subcase 2: cancel right after txn commits, before `after_api_service_write`.
        let name2 = required_name("retired-b.example.com", "v1");
        let path2 = "/apis/retired-b.example.com/v1/things";
        Box::pin(p.create::<APIService>("", remote_api_service("retired-b.example.com"), &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(p.aggregated_route(path2).await.unwrap().is_some());

        let mut rx = HookedStore::arm(&store.after_txn, b"v1.retired-b.example.com");
        let del2 = spawn_rest_delete_apiservice(Arc::clone(&p), &name2);
        let _resume = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("delete txn committed")
            .expect("hook sender alive");
        del2.abort();
        assert!(del2.await.unwrap_err().is_cancelled());
        HookedStore::disarm(&store.after_txn);
        drop(rx);

        assert!(
            p.lookup::<APIService>("", &name2).await.unwrap().is_none(),
            "deletion committed before cancellation"
        );
        assert!(
            p.aggregation_needs_load(),
            "cancelling right after txn commit must leave routes unloaded"
        );
        assert!(
            p.aggregated_route(path2).await.unwrap().is_none(),
            "retired route must never be served after cancelled delete"
        );
    }

    /// Astra R3 P1-1: a collection delete commits each object separately —
    /// one that deletes `APIService` #1 and then fails with `409` on #2 (a
    /// `uid` precondition only #1 matches) must still evict #1 from routing
    /// and discovery before its reply, never leave it routable.
    #[tokio::test]
    async fn partial_collection_delete_evicts_the_committed_apiservice() {
        let p = pipeline();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let (ga, gb) = ("aa-partial.example.com", "bb-partial.example.com");
        let mut uids = Vec::new();
        for g in [ga, gb] {
            let mut a = remote_api_service(g);
            a.metadata.labels = Some(BTreeMap::from([("p1-1".to_owned(), "partial".to_owned())]));
            let created = Box::pin(p.create::<APIService>("", a, &w)).await.unwrap();
            uids.push(created.metadata.uid);
        }
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        let (pa, pb) = (
            "/apis/aa-partial.example.com/v1/things",
            "/apis/bb-partial.example.com/v1/things",
        );
        let gv = |g: &str| (g.to_owned(), "v1".to_owned());
        assert!(routed(&p, pa).is_some() && routed(&p, pb).is_some());
        assert!(p.catalog().snapshot().remote().contains_key(&gv(ga)));

        let body = format!(r#"{{"preconditions":{{"uid":"{}"}}}}"#, uids[0]);
        let target = format!("/apis/{GROUP}/v1/apiservices?labelSelector=p1-1%3Dpartial");
        let (code, reply) =
            Box::pin(call(&p, rk_wire::Method::Delete, &target, body.as_bytes())).await;
        assert_eq!(code, 409, "{reply}");
        let (na, nb) = (required_name(ga, "v1"), required_name(gb, "v1"));
        let gone = p.lookup::<APIService>("", &na).await.unwrap();
        assert!(gone.is_none(), "#1 committed");
        let kept = p.lookup::<APIService>("", &nb).await.unwrap();
        assert!(kept.is_some(), "#2 refused");

        // Evicted before the reply: no reload pending, no route, no
        // discovery overlay; #2 is untouched.
        assert!(!p.aggregation_needs_load());
        assert!(
            routed(&p, pa).is_none(),
            "deleted APIService still routable"
        );
        assert!(routed(&p, pb).is_some());
        let snap = p.catalog().snapshot();
        assert!(!snap.remote().contains_key(&gv(ga)));
        assert!(snap.remote().contains_key(&gv(gb)));
        let (code, apis) = get(&p, "/apis").await;
        assert_eq!(code, 200, "{apis}");
        assert!(!apis.contains(ga), "{apis}");
    }

    /// Astra R3 P1-2 / R4: a `RaftStore` write is queued before its wait
    /// future is returned. A request cancelled while its `APIService` delete
    /// is queued invalidates once, and a reload may publish the not yet
    /// deleted object. Once the proposal commits — storage serves the
    /// deletion, but its outcome has not reached the writer and the store
    /// watch never runs — a newly arriving request is never routed (its
    /// front-proxy identity headers never reach the retired backend). The
    /// outcome then invalidates the routes and lifts the write fence.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_commit_of_a_cancelled_apiservice_delete_is_never_routed() {
        let store = HookedStore::new();
        let p = Arc::new(
            ApiPipeline::new(store.clone())
                .with_aggregation(AggregationConfig::generate("").unwrap()),
        );
        let st = p.aggregation.clone().unwrap();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let name = required_name("late.example.com", "v1");
        let path = "/apis/late.example.com/v1/things";
        Box::pin(p.create::<APIService>("", remote_api_service("late.example.com"), &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(routed(&p, path).is_some());
        assert!(!st.write_fenced(), "the create's outcome is known");

        // The delete is queued, then its request is cancelled. No store
        // watch runs in this test: watch delivery is paused throughout.
        let needle: &'static [u8] = b"v1.late.example.com";
        let mut queued = HookedStore::arm(&store.detached_txn, needle);
        let mut replied = HookedStore::arm(&store.detached_reply, needle);
        let del = spawn_rest_delete_apiservice(Arc::clone(&p), &name);
        let commit = tokio::time::timeout(Duration::from_secs(5), queued.recv())
            .await
            .expect("delete proposal queued")
            .expect("hook sender alive");
        HookedStore::disarm(&store.detached_txn);
        drop(queued);
        del.abort();
        assert!(del.await.unwrap_err().is_cancelled());
        assert!(p.aggregation_needs_load(), "cancellation invalidates once");
        assert!(st.write_fenced(), "the queued delete's outcome is unknown");
        // A reload while the write is still queued publishes the object:
        // storage does not serve the deletion yet.
        p.aggregation_load().await.unwrap();
        assert!(routed(&p, path).is_some(), "not committed yet");

        // The proposal commits after its caller is gone; its outcome is
        // held back from the writer.
        commit.send(()).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), replied.recv())
            .await
            .expect("the queued delete committed")
            .expect("hook sender alive");
        HookedStore::disarm(&store.detached_reply);
        drop(replied);
        assert!(
            p.lookup::<APIService>("", &name).await.unwrap().is_none(),
            "storage serves the deletion"
        );
        assert_eq!(*st.observed_rev.borrow(), 0, "watch delivery is paused");
        assert!(st.write_fenced(), "the outcome has not reached the writer");
        // A newly arriving request: never routed to the retired backend
        // (both server stacks' entry points).
        assert!(
            !matches!(p.aggregation_route(path), Ok(Some(_))),
            "the pre-commit table must not route once storage committed"
        );
        assert!(
            p.aggregated_route(path).await.unwrap().is_none(),
            "a deleted APIService must never be routed"
        );
        assert!(
            p.aggregation_admit_local("late.example.com", "v1")
                .await
                .is_ok(),
            "the group-version is no longer remotely owned"
        );

        // The outcome reaches the writer: the routes reflect the commit
        // and the fence is lifted (back to the atomic-load fast path).
        reply.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while st.write_fenced() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the write task reported the commit");
        assert!(p.aggregated_route(path).await.unwrap().is_none());
        assert!(!p.aggregation_needs_load());
        assert!(routed(&p, path).is_none());
    }

    /// An `APIService` write that ends without a known outcome (a storage
    /// error, an aborted write task) invalidates the routes and fences
    /// routing on the current storage revision until a publication that
    /// listed after it (with no write in flight) covers it.
    #[tokio::test]
    async fn unknown_apiservice_write_outcome_fences_routes_until_republished() {
        let p = pipeline();
        let st = p.aggregation.clone().unwrap();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let path = "/apis/unknown.example.com/v1/things";
        Box::pin(p.create::<APIService>("", remote_api_service("unknown.example.com"), &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(routed(&p, path).is_some());

        let fence = p.begin_api_service_write::<APIService>().unwrap();
        assert!(st.write_fenced(), "in flight");
        assert!(p.begin_api_service_write::<ConfigMap>().is_none());
        drop(fence);
        assert!(st.write_fenced(), "the outcome is unknown");
        assert!(p.aggregation_needs_load(), "an unknown outcome invalidates");
        assert_eq!(p.aggregation_route(path).unwrap_err(), RoutesNotLoaded);
        assert!(p.aggregated_route(path).await.unwrap().is_some());
        assert!(!st.write_fenced(), "a clean publication covers it");

        // A committed write's revision must be listed before routing.
        let fence = p.begin_api_service_write::<APIService>().unwrap();
        let next = st.routes.read().unwrap().rev + 1;
        fence.commit(Revision(next));
        assert!(!st.write_fenced());
        assert!(p.aggregation_needs_load(), "a newer commit invalidates");
    }

    /// Astra R3 P1-3: an invalidation that fires after a publisher listed
    /// but before it installs never lets a reader observe that listing's
    /// (stale) table — it is neither installed nor marked loaded, and the
    /// publisher lists again; a reader also never uses a table whose
    /// installation epoch is no longer current.
    #[tokio::test]
    async fn invalidation_between_listing_and_install_never_exposes_a_stale_table() {
        let p = pipeline();
        let st = p.aggregation.clone().unwrap();
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        let path = "/apis/stale-pub.example.com/v1/things";
        Box::pin(p.create::<APIService>("", remote_api_service("stale-pub.example.com"), &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(routed(&p, path).is_some());

        // A publisher lists (epoch `e`), then the APIService is deleted and
        // the routes invalidated right before it installs.
        let epoch = st.route_epoch.load(Ordering::SeqCst);
        let (old, old_rev) = p.list_all_at::<APIService>("", None).await.unwrap();
        let old = old.unwrap();
        Box::pin(p.delete::<APIService>(
            "",
            &required_name("stale-pub.example.com", "v1"),
            &DeleteOptions::default(),
            &w,
        ))
        .await
        .unwrap();
        let fired = Arc::new(AtomicUsize::new(0));
        let reader_saw_table = Arc::new(AtomicBool::new(false));
        {
            let (st2, fired, seen) = (
                Arc::clone(&st),
                Arc::clone(&fired),
                Arc::clone(&reader_saw_table),
            );
            *st.before_install
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(move || {
                if fired.fetch_add(1, Ordering::SeqCst) == 0 {
                    st2.invalidate_sync();
                }
                // A concurrent reader at the install point.
                if st2
                    .snapshot(0)
                    .is_ok_and(|t| t.contains_key("stale-pub.example.com"))
                {
                    seen.store(true, Ordering::SeqCst);
                }
            }));
        }
        assert_eq!(
            p.publish_listed(&st, &old, old_rev.get(), epoch),
            Publication::Stale
        );
        // Never installed, never marked loaded: readers reload first.
        assert!(p.aggregation_needs_load());
        assert_eq!(p.aggregation_route(path).unwrap_err(), RoutesNotLoaded);
        assert!(
            p.aggregation_local_guard("stale-pub.example.com", "v1")
                .is_none()
        );
        assert!(st.snapshot(0).is_err());
        // The publisher's retry lists again and installs the current state.
        Box::pin(p.publish_aggregation(&st)).await.unwrap();
        assert_eq!(
            fired.load(Ordering::SeqCst),
            2,
            "one stale, one current install"
        );
        assert!(
            !reader_saw_table.load(Ordering::SeqCst),
            "a reader saw a stale table"
        );
        assert!(routed(&p, path).is_none());

        // A table stamped with an epoch that is no longer current is
        // refused by readers even while `loaded` is set.
        *st.before_install
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        Box::pin(p.create::<APIService>("", remote_api_service("stale-pub.example.com"), &w))
            .await
            .unwrap();
        Box::pin(p.after_api_service_write(Ok(()))).await.unwrap();
        assert!(routed(&p, path).is_some());
        st.route_epoch.fetch_add(1, Ordering::SeqCst);
        assert!(!p.aggregation_needs_load(), "loaded is still set");
        assert_eq!(p.aggregation_route(path).unwrap_err(), RoutesNotLoaded);
        assert!(
            p.aggregated_route(path).await.unwrap().is_some(),
            "reloaded"
        );
        assert!(routed(&p, path).is_some());
    }

    /// Astra R3 P1-5: a persistently failing `APIService` listing marks the
    /// routes unloaded on every pass, but the controller's own failed pass
    /// never wakes it again: it retries on a bounded exponential backoff
    /// (250 ms, 500 ms, …), not in a tight loop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persistent_listing_failures_invalidate_without_spinning_the_controller() {
        let store = FlakyApiServiceLists::new();
        let cfg = AggregationConfig::generate("")
            .unwrap()
            .with_resync_interval(Duration::from_secs(3600));
        let p = Arc::new(ApiPipeline::new(store.clone()).with_aggregation(cfg));
        p.aggregation_load().await.unwrap();
        assert!(!p.aggregation_needs_load());
        store.fail.store(true, Ordering::Release);
        let (stop_tx, stop_rx) = watch::channel(None);
        let controller = tokio::spawn(Arc::clone(&p).run_aggregation_controller(stop_rx));
        tokio::time::sleep(Duration::from_millis(1200)).await;
        stop_tx.send_replace(Some(Instant::now()));
        tokio::time::timeout(Duration::from_secs(5), controller)
            .await
            .expect("the controller stops")
            .unwrap();
        // Passes at ~0, 250 and 750 ms list at most 3 times each; a
        // self-woken controller makes thousands of passes in 1.2 s.
        let lists = store.failed_lists.load(Ordering::Acquire);
        assert!(lists >= 1, "the controller never ran");
        assert!(
            lists <= 15,
            "controller spun: {lists} failed listings in 1.2 s"
        );
        assert!(
            p.aggregation_needs_load(),
            "a failed listing must invalidate"
        );
        assert!(p.aggregation_error().is_some());
    }
}
