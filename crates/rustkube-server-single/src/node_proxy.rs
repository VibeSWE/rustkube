//! The upgrade-aware connect subresources of the shipped server, end to end:
//! the API server's [`NodeProxy`] and the node's kubelet HTTPS endpoint it
//! dials (build-graph node `rk-apiserver-node-proxy`).
//!
//! ```text
//!  kubectl logs | exec | attach | port-forward | get --raw …/proxy/…
//!      │  HTTPS API (crate::https): authn (cluster chain) + impersonation
//!      ▼
//!  rk_apiserver::NodeProxy::serve (before any upgrade, admission or dial)
//!      authorize the exact subresource verb on live RBAC (audited):
//!        get pods/log · get|create pods/{exec,attach,portforward} (+ create for
//!        a GET upgrade) · get|create|update|patch|delete {pods,services,nodes}/proxy
//!      CONNECT admission · Pod → spec.nodeName → Node InternalIP +
//!      status.daemonEndpoints.kubeletEndpoint.Port
//!      WebSocket v5..v1 / SPDY/3.1 clients; WebSocket clients are translated
//!      onto SPDY/3.1 (the Node does not declare `ExtendWebSocketsToKubelet`)
//!      │  mTLS: client `CN=kube-apiserver-kubelet-client` (no system:masters,
//!      │  RBAC `kubeadm:apiserver-kubelet-client` → `system:kubelet-api-admin`);
//!      │  kubelet serving cert VERIFIED against the cluster CA + node IP SAN
//!      ▼
//!  rk_kubelet_streaming::KubeletServer on --node-ip:--kubelet-port
//!      authn: cluster chain (mTLS X.509 client certs + bound SA JWT tokens)
//!      authz: a SubjectAccessReview-equivalent check of the CALLER of THIS
//!      endpoint on the same live RBAC (audited), per path like upstream's
//!      kubelet (`pkg/kubelet/server/auth.go`), verb from the HTTP method:
//!        /stats/*   → nodes/stats   (GET → get, POST → create)
//!        /metrics/* → nodes/metrics
//!        /containerLogs /exec /attach /portForward → nodes/proxy
//!        /healthz → nodes/healthz, /configz → nodes/configz (both falling
//!        back to nodes/proxy, upstream KubeletFineGrainedAuthz)
//!      ├─ crate::node_stream::NodeStreamingBackend (runtime seam)
//!      ├─ crate::kubelet_configz::render (/configz)
//!      ├─ crate::node_metrics::KubeletResourceStats (/metrics/resource)
//!      └─ crate::node_metrics::KubeletSummaryStats (/stats/summary)
//!  pods/proxy, services/proxy: dialed directly at the pod / endpoint address
//! ```
//!
//! * **Two authorization contracts for `/stats/summary`.** A client reading
//!   the kubelet directly (`https://<node-ip>:<kubelet port>/stats/summary`,
//!   what the OpenTelemetry `kubeletstats` receiver does) needs `nodes/stats`
//!   (`get`, or `create` for `POST`); `nodes/proxy` alone is `403` there. A
//!   client going through the API server
//!   (`/api/v1/nodes/{name}/proxy/stats/summary`, `kubectl get --raw`) needs
//!   `nodes/proxy` on the API server instead; the API server then calls the
//!   kubelet as itself with its kubelet-client certificate (RBAC
//!   `system:kubelet-api-admin`, which holds `nodes/stats`), so the caller
//!   needs no `nodes/stats` for that route.
//!
//! * **Where the kubelet listens.** `--node-ip` : `--kubelet-port` (default `0`:
//!   an ephemeral port). The port actually bound is published in the Node's
//!   `status.daemonEndpoints.kubeletEndpoint.Port`, which is where the node
//!   proxy dials. When `--node-ip` is not an address of this host nothing could
//!   dial the node there either: the endpoint is then not started and
//!   kubelet-bound requests fail at the proxy (`502`), nothing else is affected.
//! * **Credentials** are issued from the cluster CA at start-up and live in
//!   memory only: the endpoint's serving certificate (SANs: node name and node
//!   IP) and the API server's unprivileged client certificate.
//! * **Kubelet & backend TLS verification.** The kubelet client always verifies
//!   kubelets against the cluster CA (chain, IP/DNS SAN, and node identity); a
//!   kubelet presenting any other certificate fails the handshake (`502`)
//!   before a byte of the request is sent ([`rk_apiserver::node_proxy::tls`]).
//!   Non-kubelet `https:` node-port backends of `nodes/proxy` are verified the
//!   same way against the cluster CA plus the optional `--proxy-backend-ca`
//!   bundle ([`backend_ca`]). `https:` pod and service backends of
//!   `pods|services/proxy` default to upstream `CreateProxyTransport`
//!   ([`rk_apiserver::EndpointTls::Unverified`]: handshake signature verified,
//!   no client certificate ever presented, non-global-unicast destinations
//!   still refused) unless [`rk_apiserver::EndpointTls::Verified`] is configured.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use rk_apiserver::{
    Authenticator, Authorizer, AuthzAttributes, Credentials as ApiCredentials, Decision,
    KubeletClientConfig, NodeProxy, NodeProxyConfig,
};
use rk_client_api::Identity;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, Credentials as KubeletCredentials, KubeletAuthenticator, KubeletAuthorizer,
    is_unauthenticated_identity,
};
use rk_kubelet_streaming::backend::BoxFuture;
use rk_kubelet_streaming::cadvisor::CadvisorStatsSource;
use rk_kubelet_streaming::server::TlsMaterial;
use rk_kubelet_streaming::stats::ResourceStatsSource;
use rk_kubelet_streaming::summary::SummarySource;
use rk_kubelet_streaming::{KubeletServer, StreamingBackend};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

use crate::authz::USER_APISERVER_KUBELET_CLIENT;
use crate::cadvisor_collect::KubeletCadvisorStats;
use crate::config::ServerConfig;
use crate::error::{ServerError, err_kubelet, err_server};
use crate::kubelet_healthz::{self, KubeletHealthzHandle};
use crate::kubelet_readonly::{self, KubeletReadOnlyHandle, ReadOnlySources};
use crate::node_metrics::{
    CGROUP_V2_ROOT, KubeletResourceStats, KubeletSummaryStats, SummaryLayout, UsageMode, usage_mode,
};
use crate::node_stream::{NodeRuntime, NodeStreamingBackend};
use crate::pki::ClusterPki;

/// `--kubelet-preferred-address-types` as kubeadm sets it: the node's IP
/// first. A Node's `Hostname` is its name, which need not resolve anywhere.
pub(crate) const KUBELET_ADDRESS_TYPES: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];

/// Reserved sockets for the authenticated kubelet HTTPS endpoint: the primary
/// `--node-ip:--kubelet-port` socket plus an optional loopback companion on the
/// same pinned port so local callers (such as upstream `e2e_node` querying
/// `https://127.0.0.1:10250/configz`) reach the authenticated kubelet without
/// binding extra external interfaces.
#[derive(Debug)]
pub(crate) struct ReservedKubeletListeners {
    primary: TcpListener,
    loopback: Option<TcpListener>,
}

impl ReservedKubeletListeners {
    fn primary_port(&self) -> Option<u16> {
        self.primary.local_addr().ok().map(|a| a.port())
    }

    fn loopback_ip(&self) -> Option<IpAddr> {
        self.loopback
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.ip())
    }

    fn into_vec(self) -> Vec<TcpListener> {
        let mut out = Vec::with_capacity(1 + usize::from(self.loopback.is_some()));
        out.push(self.primary);
        if let Some(lb) = self.loopback {
            out.push(lb);
        }
        out
    }
}

/// Reserves the kubelet endpoint's socket (`--node-ip`:`--kubelet-port`)
/// without accepting on it, so the bound port can be published with the Node.
///
/// When `--kubelet-port` is explicitly pinned (`!= 0`) and `--node-ip` is not
/// loopback, also reserves a matching loopback socket (`127.0.0.1:<port>` or
/// `[::1]:<port>`) if free, so local node clients dialing
/// `https://127.0.0.1:10250/...` reach the same authenticated/authorized
/// kubelet endpoint.
///
/// `None` when the node IP is not an address of this host (see the module
/// docs): there is then no kubelet endpoint.
///
/// # Errors
/// Any other bind failure on the primary socket, e.g. a pinned
/// `--kubelet-port` that is in use.
pub(crate) async fn reserve(
    config: &ServerConfig,
) -> Result<Option<ReservedKubeletListeners>, ServerError> {
    let addr = SocketAddr::new(config.node_ip, config.kubelet_port);
    let primary = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return Ok(None),
        Err(e) => {
            return Err(err_server(format!(
                "bind kubelet endpoint {addr} (--node-ip, --kubelet-port): {e}"
            )));
        }
    };
    let loopback = if config.kubelet_port != 0 && !config.node_ip.is_loopback() {
        let lb_ip = match config.node_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let lb_addr = SocketAddr::new(lb_ip, config.kubelet_port);
        match TcpListener::bind(lb_addr).await {
            Ok(l) => Some(l),
            Err(e) => {
                crate::log::warn(
                    "kubelet",
                    "loopback_bind_skipped",
                    format!(
                        "addr={} error={}",
                        lb_addr,
                        crate::log::quote_value(&e.to_string())
                    ),
                );
                None
            }
        }
    } else {
        None
    };
    Ok(Some(ReservedKubeletListeners { primary, loopback }))
}

/// The port of a reserved endpoint socket.
pub(crate) fn reserved_port(listeners: Option<&ReservedKubeletListeners>) -> Option<u16> {
    listeners.and_then(ReservedKubeletListeners::primary_port)
}

/// The API server's kubelet client: verifies kubelets against the cluster CA
/// and presents an unprivileged [`USER_APISERVER_KUBELET_CLIENT`] certificate
/// (no `system:masters` group, authorized through RBAC). Non-kubelet `https:`
/// node-port backends (and pod/service backends when `EndpointTls::Verified` is
/// configured) are verified against [`backend_ca`]; `https:` pod/service
/// endpoints default to upstream `EndpointTls::Unverified` (no client cert).
///
/// # Errors
/// Certificate issuance, an unreadable / invalid `--proxy-backend-ca`, or TLS
/// client construction.
pub(crate) fn build_node_proxy(
    pki: &ClusterPki,
    config: &ServerConfig,
) -> Result<Arc<NodeProxy>, ServerError> {
    let client = pki.issue_client_cert(USER_APISERVER_KUBELET_CLIENT, Vec::new())?;
    let backend_ca = backend_ca(pki, config.proxy_backend_ca.as_deref())?;
    let proxy = NodeProxy::new(NodeProxyConfig {
        backend_ca,
        kubelet: KubeletClientConfig {
            ca: vec![CertificateDer::from(pki.ca_cert_der().to_vec())],
            client_cert_chain: vec![CertificateDer::from(client.cert_der.clone())],
            client_key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                client.key_pkcs8_der.to_vec(),
            ))),
            preferred_address_types: KUBELET_ADDRESS_TYPES
                .iter()
                .map(|t| (*t).to_owned())
                .collect(),
            ..KubeletClientConfig::default()
        },
        // Upstream parity: `pods/proxy` and `services/proxy` reach
        // host-network pods (e.g. the upstream DNS probe reads results through
        // the pod proxy), while loopback/link-local destinations stay refused.
        allow_host_network_pods: true,
        ..NodeProxyConfig::default()
    })
    .map_err(|e| err_server(format!("build kubelet client: {e}")))?;
    Ok(Arc::new(proxy))
}

/// Trust anchors of verified `https:` proxy backends (non-kubelet node ports,
/// plus pod/service backends when `EndpointTls::Verified` is configured): the
/// cluster CA — which signs in-cluster serving certificates — plus every
/// certificate of the optional PEM bundle at `extra` (`--proxy-backend-ca`).
///
/// # Errors
/// `extra` unreadable, holding no certificate, or holding an invalid one.
pub(crate) fn backend_ca(
    pki: &ClusterPki,
    extra: Option<&std::path::Path>,
) -> Result<Vec<CertificateDer<'static>>, ServerError> {
    let mut ca = vec![CertificateDer::from(pki.ca_cert_der().to_vec())];
    if let Some(path) = extra {
        let pem = std::fs::read_to_string(path)
            .map_err(|e| err_server(format!("read --proxy-backend-ca {}: {e}", path.display())))?;
        let ders = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
            .map_err(|e| err_server(format!("parse --proxy-backend-ca {}: {e}", path.display())))?;
        if ders.is_empty() {
            return Err(err_server(format!(
                "--proxy-backend-ca {}: no CERTIFICATE block",
                path.display()
            )));
        }
        for der in ders {
            rk_authn::parse_certificate(&der)
                .map_err(|e| err_server(format!("--proxy-backend-ca {}: {e}", path.display())))?;
            ca.push(CertificateDer::from(der));
        }
    }
    Ok(ca)
}

/// Everything the kubelet endpoint needs besides the runtime, prepared before
/// the kubelet itself is built.
pub(crate) struct KubeletEndpointSetup {
    /// The reserved socket(s) (`None`: no endpoint, see [`reserve`]).
    listeners: Option<ReservedKubeletListeners>,
    /// Optional loopback-only (`127.0.0.1`) `/healthz` listener (`--healthz-port`).
    healthz_listener: Option<TcpListener>,
    /// Optional loopback-only (`127.0.0.1`) restricted read-only listener (`--read-only-port`).
    read_only_listener: Option<TcpListener>,
    /// Serving certificate + client CA.
    tls: TlsMaterial,
    /// The server's live authenticator chain (mTLS X.509 + bound SA JWT tokens).
    authn: Arc<dyn Authenticator>,
    /// The server's live authorizer (RBAC behind `system:masters` and the
    /// Node authorizer, audited).
    authz: Arc<dyn Authorizer>,
    /// The `/configz` document ([`crate::kubelet_configz`]), once the
    /// kubelet's configuration is final.
    configz: Option<bytes::Bytes>,
}

impl core::fmt::Debug for KubeletEndpointSetup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletEndpointSetup")
            .field("listeners", &self.listeners)
            .field("healthz_listener", &self.healthz_listener)
            .field("read_only_listener", &self.read_only_listener)
            .finish_non_exhaustive()
    }
}

impl KubeletEndpointSetup {
    /// Issues the endpoint's serving certificate for `config`'s node.
    ///
    /// # Errors
    /// Certificate issuance.
    pub(crate) fn new(
        config: &ServerConfig,
        pki: &ClusterPki,
        listeners: Option<ReservedKubeletListeners>,
        healthz_listener: Option<TcpListener>,
        read_only_listener: Option<TcpListener>,
        authn: Arc<dyn Authenticator>,
        authz: Arc<dyn Authorizer>,
    ) -> Result<Self, ServerError> {
        let serving = match listeners
            .as_ref()
            .and_then(ReservedKubeletListeners::loopback_ip)
        {
            Some(lb_ip) if !config.node_ip.is_unspecified() && lb_ip != config.node_ip => pki
                .issue_kubelet_serving_cert_with_ips(
                    &config.node_name,
                    vec![config.node_ip, lb_ip],
                )?,
            _ => pki.issue_kubelet_serving_cert(&config.node_name, config.node_ip)?,
        };
        Ok(Self {
            listeners,
            healthz_listener,
            read_only_listener,
            tls: TlsMaterial {
                cert_chain: vec![CertificateDer::from(serving.cert_der.clone())],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serving.key_pkcs8_der.to_vec())),
                client_ca: vec![CertificateDer::from(pki.ca_cert_der().to_vec())],
            },
            authn,
            authz,
            configz: None,
        })
    }

    /// Serves `document` ([`crate::kubelet_configz::render`] of the kubelet's
    /// final configuration) on `/configz`.
    #[must_use]
    pub(crate) fn with_configz(mut self, document: Vec<u8>) -> Self {
        self.configz = Some(bytes::Bytes::from(document));
        self
    }

    /// The port the endpoint will listen on (published with the Node).
    pub(crate) fn port(&self) -> Option<u16> {
        reserved_port(self.listeners.as_ref())
    }

    /// The bound loopback `/healthz` port (`0` when disabled), published in `/configz`.
    pub(crate) fn healthz_port(&self) -> u16 {
        kubelet_healthz::reserved_port(self.healthz_listener.as_ref())
    }

    /// The bound loopback read-only port (`0` when disabled), published in `/configz`.
    pub(crate) fn read_only_port(&self) -> u16 {
        kubelet_readonly::reserved_port(self.read_only_listener.as_ref())
    }

    /// Starts serving on the reserved socket, reaching containers through
    /// `runtime`, resolving pod/container log status via `pods`, and reading
    /// CRI logs under `log_root`. `/metrics/resource` (what a stock
    /// `metrics-server` scrapes) reports the local node's cgroup v2 usage
    /// and the kubelet's own running pods ([`KubeletResourceStats`]);
    /// `/stats/summary` (what the OpenTelemetry `kubeletstats` receiver
    /// reads, `nodes/stats`) the upstream `stats/v1alpha1` `Summary` of the
    /// same node and pods ([`KubeletSummaryStats`]).
    ///
    /// # Errors
    /// Invalid TLS material.
    pub(crate) fn start(
        self,
        config: &ServerConfig,
        runtime: NodeRuntime,
        pods: KubeletPodLookup,
        log_root: PathBuf,
    ) -> Result<KubeletEndpoint, ServerError> {
        let healthz = self
            .healthz_listener
            .map(kubelet_healthz::serve_on)
            .transpose()?;
        let usage = usage_mode(config);
        let (stats, cadvisor, summary, volume_metrics) = build_node_metric_sources(
            &config.node_name,
            &config.data_dir,
            &usage,
            &pods,
            &log_root,
        );
        let read_only = self
            .read_only_listener
            .map(|l| {
                kubelet_readonly::serve_on(
                    l,
                    ReadOnlySources {
                        node_name: config.node_name.clone(),
                        cadvisor: Arc::clone(&cadvisor),
                        stats: Arc::clone(&stats),
                        summary: Some(Arc::clone(&summary)),
                        volume_metrics: Some(Arc::clone(&volume_metrics)),
                    },
                )
            })
            .transpose()?;
        let Some(listeners) = self.listeners else {
            return Ok(KubeletEndpoint {
                streaming: None,
                healthz,
                read_only,
            });
        };
        let authn: Arc<dyn KubeletAuthenticator> = Arc::new(ClusterKubeletAuthn(self.authn));
        let authz: Arc<dyn KubeletAuthorizer> = Arc::new(NodeSubresourceAuthz(self.authz));
        let backend: Arc<dyn StreamingBackend> =
            Arc::new(NodeStreamingBackend::with_pods(runtime, pods, log_root));
        let server = KubeletServer::new(&config.node_name, self.tls, authn, authz, backend)
            .map_err(|e| err_kubelet(format!("kubelet endpoint TLS: {e}")))?
            .with_limits(config.memory_profile.kubelet_streaming_limits())
            .with_stats(stats)
            .with_cadvisor(cadvisor)
            .with_summary(summary)
            .with_volume_metrics(volume_metrics)
            .with_websockets_enabled(false);
        let server = match self.configz {
            Some(document) => server.with_configz(document),
            None => server,
        };
        let server = if config.enable_system_log_query {
            server.with_node_log_query(rk_kubelet_streaming::NodeLogQuery::default())
        } else {
            server
        };
        let handle = server
            .serve_on_listeners(listeners.into_vec())
            .map_err(|e| err_kubelet(format!("serve kubelet endpoint: {e}")))?;
        Ok(KubeletEndpoint {
            streaming: Some(handle),
            healthz,
            read_only,
        })
    }
}

/// What a node's kubelet endpoint serves from: the node's container runtime
/// (`/containerLogs`, `/exec`, `/attach`, `/portForward`), the kubelet's
/// pods + CRI logs, and its cgroup v2 usage (`/metrics/resource`,
/// `/stats/summary`).
pub struct NodeKubeletSources<'a> {
    /// The Node's name (`nodes/<name>` of every authorization check).
    pub node_name: &'a str,
    /// The node's state root (`<data-dir>/kubelet/pods` volumes).
    pub data_dir: &'a std::path::Path,
    /// Where pod / container usage is read.
    pub usage: UsageMode,
    /// The node's container runtime.
    pub runtime: NodeRuntime,
    /// The kubelet's current pods and their cached statuses.
    pub pods: KubeletPodLookup,
    /// `KubeletConfig::log_root` (CRI container logs).
    pub log_root: PathBuf,
}

impl core::fmt::Debug for NodeKubeletSources<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeKubeletSources")
            .field("node_name", &self.node_name)
            .field("data_dir", &self.data_dir)
            .field("usage", &self.usage)
            .field("log_root", &self.log_root)
            .finish_non_exhaustive()
    }
}

type NodeMetricSources = (
    Arc<dyn ResourceStatsSource>,
    Arc<dyn CadvisorStatsSource>,
    Arc<dyn SummarySource>,
    Arc<dyn rk_kubelet_streaming::volume_metrics::VolumeMetricsSource>,
);

/// Builds the shared `/metrics/resource`, `/metrics/cadvisor`, `/stats/summary`,
/// and kubelet volume metrics sources for a node.
fn build_node_metric_sources(
    node_name: &str,
    data_dir: &std::path::Path,
    usage: &UsageMode,
    pods: &KubeletPodLookup,
    log_root: &std::path::Path,
) -> NodeMetricSources {
    let stats: Arc<dyn ResourceStatsSource> = {
        let pods = pods.clone();
        Arc::new(KubeletResourceStats::new(
            node_name.to_owned(),
            PathBuf::from(CGROUP_V2_ROOT),
            usage.clone(),
            Arc::new(move || pods.pods()),
        ))
    };
    let cadvisor: Arc<dyn CadvisorStatsSource> = {
        let pods = pods.clone();
        Arc::new(KubeletCadvisorStats::new(
            node_name.to_owned(),
            PathBuf::from(CGROUP_V2_ROOT),
            usage.clone(),
            Arc::new(move || pods.pods()),
            Some(log_root.to_path_buf()),
        ))
    };
    let summary: Arc<dyn SummarySource> = {
        let pods = pods.clone();
        Arc::new(KubeletSummaryStats::new(
            node_name.to_owned(),
            usage.clone(),
            Arc::new(move || pods.pods()),
            data_dir,
            SummaryLayout {
                cgroup_root: PathBuf::from(CGROUP_V2_ROOT),
                log_root: log_root.to_path_buf(),
                pods_dir: data_dir.join("kubelet").join("pods"),
            },
        ))
    };
    let volume_metrics =
        crate::kubelet_volume_metrics::node_volume_metrics_source(data_dir, pods.clone());
    (stats, cadvisor, summary, volume_metrics)
}

/// Builds the loopback read-only listener's [`ReadOnlySources`] for a node
/// (shared between `rustkube-server-single` and `rustkube agent`).
#[must_use]
pub fn node_readonly_sources(
    node_name: &str,
    data_dir: &std::path::Path,
    usage: &UsageMode,
    pods: &KubeletPodLookup,
    log_root: &std::path::Path,
) -> ReadOnlySources {
    let (stats, cadvisor, summary, volume_metrics) =
        build_node_metric_sources(node_name, data_dir, usage, pods, log_root);
    ReadOnlySources {
        node_name: node_name.to_owned(),
        cadvisor,
        stats,
        summary: Some(summary),
        volume_metrics: Some(volume_metrics),
    }
}

/// The kubelet endpoint of a node, built identically for the embedded node of
/// `rustkube-server-single` and a joined `rustkube agent`: the runtime
/// streaming seam ([`NodeStreamingBackend`]), `/metrics/resource`
/// ([`KubeletResourceStats`]), `/metrics/cadvisor` ([`KubeletCadvisorStats`]),
/// and `/stats/summary` ([`KubeletSummaryStats`]) of `sources`, behind `tls`
/// (serving pair + client CA), `authn` and `authz` (never anonymous: see
/// [`rk_kubelet_streaming::server`]). WebSocket upgrades are off: the Node
/// does not declare `ExtendWebSocketsToKubelet`, so the API server speaks
/// SPDY/3.1 to it and terminates WebSocket clients itself, exactly like
/// upstream's default. The caller serves it ([`KubeletServer::serve_on`]).
///
/// # Errors
/// Invalid TLS material.
pub fn node_kubelet_server(
    sources: NodeKubeletSources<'_>,
    tls: TlsMaterial,
    authn: Arc<dyn KubeletAuthenticator>,
    authz: Arc<dyn KubeletAuthorizer>,
) -> Result<KubeletServer, ServerError> {
    let NodeKubeletSources {
        node_name,
        data_dir,
        usage,
        runtime,
        pods,
        log_root,
    } = sources;
    let (stats, cadvisor, summary, volume_metrics) =
        build_node_metric_sources(node_name, data_dir, &usage, &pods, &log_root);
    let backend: Arc<dyn StreamingBackend> =
        Arc::new(NodeStreamingBackend::with_pods(runtime, pods, log_root));
    Ok(KubeletServer::new(node_name, tls, authn, authz, backend)
        .map_err(|e| err_kubelet(format!("kubelet endpoint TLS: {e}")))?
        .with_stats(stats)
        .with_cadvisor(cadvisor)
        .with_summary(summary)
        .with_volume_metrics(volume_metrics)
        .with_websockets_enabled(false))
}

/// The running kubelet endpoint (or none, see [`reserve`]), plus the optional
/// loopback-only `/healthz` (`--healthz-port`) and restricted read-only
/// (`--read-only-port`) HTTP listeners.
#[derive(Debug)]
pub(crate) struct KubeletEndpoint {
    streaming: Option<rk_kubelet_streaming::ServerHandle>,
    healthz: Option<KubeletHealthzHandle>,
    read_only: Option<KubeletReadOnlyHandle>,
}

impl KubeletEndpoint {
    /// Where the HTTPS kubelet endpoint listens.
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        self.streaming
            .as_ref()
            .map(rk_kubelet_streaming::ServerHandle::local_addr)
    }

    /// Where the loopback HTTP `/healthz` listener listens (`None` when disabled).
    pub(crate) fn healthz_addr(&self) -> Option<SocketAddr> {
        self.healthz.as_ref().map(KubeletHealthzHandle::local_addr)
    }

    /// Where the loopback HTTP read-only listener listens (`None` when disabled).
    pub(crate) fn read_only_addr(&self) -> Option<SocketAddr> {
        self.read_only
            .as_ref()
            .map(KubeletReadOnlyHandle::local_addr)
    }

    /// Stops accepting and ends every stream (a log follow ends with EOF,
    /// upgraded sessions are closed) and shuts down the loopback `/healthz`
    /// and read-only listeners if enabled.
    pub(crate) async fn shutdown(mut self) {
        if let Some(read_only) = self.read_only.take() {
            read_only.shutdown().await;
        }
        if let Some(healthz) = self.healthz.take() {
            healthz.shutdown().await;
        }
        if let Some(handle) = self.streaming.take() {
            handle.shutdown().await;
        }
    }
}

impl Drop for KubeletEndpoint {
    /// A handle dropped on an error path still stops its listeners.
    fn drop(&mut self) {
        drop(self.read_only.take());
        drop(self.healthz.take());
        if let (Some(handle), Ok(rt)) =
            (self.streaming.take(), tokio::runtime::Handle::try_current())
        {
            drop(rt.spawn(handle.shutdown()));
        }
    }
}

/// Bridges the server's live [`Authenticator`] chain (mTLS client certs +
/// bound ServiceAccount JWT bearer tokens) onto [`KubeletAuthenticator`],
/// rejecting anonymous/unauthenticated callers with `401`.
struct ClusterKubeletAuthn(Arc<dyn Authenticator>);

impl KubeletAuthenticator for ClusterKubeletAuthn {
    fn authenticate(&self, _creds: &KubeletCredentials<'_>) -> Result<Identity, String> {
        Err("async authentication required".to_owned())
    }

    fn authenticate_async<'a>(
        &'a self,
        creds: &'a KubeletCredentials<'a>,
    ) -> BoxFuture<'a, Result<Identity, String>> {
        Box::pin(async move {
            let api_creds = ApiCredentials {
                client_cert_chain: creds.client_cert_chain,
                authorization: creds.authorization_header,
                // F-059: the kubelet connection's own memo, with the API
                // server path's semantics (exact chain, CA bundle snapshot,
                // the chain's intersected validity window).
                x509_cache: creds.x509_cache,
            };
            let identity = self
                .0
                .authenticate(&api_creds)
                .await
                .map_err(|e| e.status().message.clone())?;
            if is_unauthenticated_identity(&identity) {
                return Err("unauthenticated kubelet request".to_owned());
            }
            Ok(identity)
        })
    }
}

/// Upstream's delegated kubelet authorization (`nodes/<subresource>` on this
/// node), answered in-process by the server's own authorizer.
struct NodeSubresourceAuthz(Arc<dyn Authorizer>);

impl KubeletAuthorizer for NodeSubresourceAuthz {
    fn authorize(&self, identity: &Identity, attrs: &AuthzAttrs<'_>) -> bool {
        self.0.authorize(&AuthzAttributes {
            identity,
            verb: attrs.verb,
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "nodes",
            subresource: attrs.subresource,
            namespace: "",
            name: attrs.node_name,
            path: "",
            field_selector: "",
            label_selector: "",
        }) == Decision::Allow
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rk_authn::X509ConnCache;

    use super::*;

    /// Records the X.509 memo each request handed the cluster chain.
    #[derive(Default)]
    struct SeenMemo(Mutex<Vec<Option<usize>>>);

    impl Authenticator for SeenMemo {
        fn authenticate<'a>(
            &'a self,
            creds: &'a ApiCredentials<'a>,
        ) -> rk_apiserver::auth::AuthFuture<'a> {
            let memo = creds.x509_cache.map(|m| std::ptr::from_ref(m).addr());
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(memo);
            Box::pin(async {
                Ok(Identity::new("alice").with_group(rk_client_api::GROUP_SYSTEM_AUTHENTICATED))
            })
        }
    }

    /// F-059: the bridge hands the cluster authenticator the kubelet
    /// connection's own X.509 memo (the API server path then keys it to the
    /// exact chain and the chain's validity window), never another one and
    /// never none.
    #[tokio::test]
    async fn bridge_hands_the_cluster_chain_the_connection_memo() {
        let seen = Arc::new(SeenMemo::default());
        let bridge = ClusterKubeletAuthn(Arc::clone(&seen) as Arc<dyn Authenticator>);
        let (one, two) = (X509ConnCache::new(), X509ConnCache::new());
        let chain: [&[u8]; 1] = [b"leaf"];
        for memo in [&one, &two, &one] {
            let creds = KubeletCredentials {
                client_cert_chain: &chain,
                authorization_header: None,
                x509_cache: Some(memo),
            };
            let id = bridge
                .authenticate_async(&creds)
                .await
                .expect("authenticated");
            assert_eq!(id.username, "alice");
        }
        let addr = |m: &X509ConnCache| Some(std::ptr::from_ref(m).addr());
        assert_eq!(
            *seen
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![addr(&one), addr(&two), addr(&one)]
        );
    }
}
