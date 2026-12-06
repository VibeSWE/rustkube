//! The node's kubelet HTTPS endpoint and the API server's way to it, as far as
//! this server serves them: **port-forwarding** (`kubectl port-forward`,
//! `pods/portforward`) and the **proxy** subresources (`pods/proxy`,
//! `services/proxy`, `nodes/proxy`).
//!
//! ```text
//!  kubectl ── POST|GET-upgrade /api/v1/namespaces/{ns}/pods/{pod}/portforward ──► HTTPS API
//!      authn (cluster chain) ─► `create pods/portforward` (+ `get` for the WebSocket
//!      upgrade, upstream `AuthorizePodWebsocketUpgradeCreatePermission`), CONNECT admission
//!      rk_apiserver::NodeProxy: pod ─► spec.nodeName ─► Node InternalIP + daemonEndpoints port
//!          │  WebSocket `v2.portforward.k8s.io` / `SPDY/3.1+portforward.k8s.io` clients are
//!          │  terminated and bridged onto one SPDY/3.1 session (the Node does not declare
//!          │  `ExtendWebSocketsToKubelet`)
//!          │  mTLS: unprivileged client `kube-apiserver-kubelet-client` (RBAC-bound),
//!          │  server verified against the cluster CA
//!          ▼
//!  rk_kubelet_streaming::KubeletServer  POST|GET-upgrade /portForward/{ns}/{pod}
//!      authn (X.509 client certificates of the cluster CA)
//!      ─► `create|get nodes/proxy` on this node (same live RBAC)
//!      NodeStreamBackend: runtime sandbox of {ns}/{pod} ─► pinned netns ─► 127.0.0.1:<port>
//!
//!  kubectl get --raw /api/v1/namespaces/{ns}/{pods|services}/{[scheme:]name[:port]}/proxy/…
//!      `<method verb> pods|services/proxy` ─► pod IP / ready EndpointSlice endpoint
//!      (global-unicast only, `hostNetwork` pods refused, caller credentials stripped)
//!  kubectl get --raw /api/v1/nodes/{[scheme:]name[:port]}/proxy/…
//!      `<method verb> nodes/proxy` ─► this endpoint (kubelet port, mTLS as above) or the
//!      node address on another port
//! ```
//!
//! * **What is served** ([`SERVED_CONNECT`]): exactly those four connect
//!   subresources are routed to the node proxy ([`routes`]) and added to
//!   discovery (upstream `pkg/registry/core/rest/storage_core.go`:
//!   `pods/portforward` `[create get]`, `pods|services|nodes/proxy`
//!   `[create delete get patch update]`). The kubelet endpoint answers
//!   `/exec`, `/attach` and `/containerLogs` with `503` ([`NodeStreamBackend`]
//!   has no process or log access), so the API server does not route
//!   `pods/exec|attach|log` (they stay `404`, and unlisted).
//! * **Port-forward targets** are the runtime's own sandbox for the pod
//!   (newest ready sandbox of `{ns}/{pod}`, or the exact UID when the path
//!   names one) and its pinned network namespace; the connection is made to
//!   `127.0.0.1:<port>` *inside* that namespace, like upstream's CRI streaming
//!   server (`pkg/kubelet/cri/streaming/portforward`). Nothing outside the
//!   pod's namespace is dialed.
//! * **Where it listens.** `--node-ip` : `--kubelet-port` (default `0`: an
//!   ephemeral port). The port actually bound is what the Node publishes in
//!   `status.daemonEndpoints.kubeletEndpoint.Port`, which is where the node
//!   proxy dials. When `--node-ip` is not an address of this host nothing could
//!   dial the node there either: the endpoint is then not started and a
//!   request fails at the proxy (`502`), nothing else is affected.
//! * **Credentials** are issued from the cluster CA at start-up and live in
//!   memory only: the endpoint's serving certificate (SANs: node name and
//!   node IP) and the API server's unprivileged client certificate
//!   (`CN=kube-apiserver-kubelet-client`, no `O=system:masters`, authorized via
//!   `ClusterRoleBinding/kubeadm:apiserver-kubelet-client` ->
//!   `ClusterRole/system:kubelet-api-admin`, matching upstream kubeadm).
//!   The endpoint accepts only X.509 client certificates (no bearer tokens: it
//!   has no synchronous bound-token revocation source) and never anonymous
//!   callers.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use rk_apiserver::node_proxy::ProxyKind;
use rk_apiserver::{
    Authorizer, AuthzAttributes, Decision, KubeletClientConfig, NodeProxy, NodeProxyConfig,
};
use rk_authn::{AuthenticatorChain, CaBundle, InMemoryBoundObjectStore, X509Authenticator};
use rk_client_api::Identity;
use rk_kubelet::runtime::PodRuntime;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, ChainAuthenticator, KubeletAuthenticator, KubeletAuthorizer,
};
use rk_kubelet_streaming::backend::{
    BoxFuture, ConfinedLogTarget, ContainerRef, PodRef, ProcessIo, StreamRequest, StreamingBackend,
};
use rk_kubelet_streaming::server::TlsMaterial;
use rk_kubelet_streaming::{BackendError, ErrorKind, KubeletServer};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

use crate::authz::USER_APISERVER_KUBELET_CLIENT;
use crate::config::ServerConfig;
use crate::error::{ServerError, err_kubelet, err_pki, err_server};
use crate::pki::ClusterPki;

/// `--kubelet-preferred-address-types` as kubeadm sets it: the node's IP
/// first. A Node's `Hostname` is its name, which need not resolve anywhere
/// (upstream's own default order starts with it and fails the same way).
const KUBELET_ADDRESS_TYPES: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];

/// Bound on connecting to a pod port inside its network namespace.
const NETNS_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// The connect subresources this server routes to the node proxy and lists
/// in discovery (`resource`, `subresource`).
pub(crate) const SERVED_CONNECT: [(&str, &str); 4] = [
    ("pods", "portforward"),
    ("pods", "proxy"),
    ("services", "proxy"),
    ("nodes", "proxy"),
];

/// Whether a parsed connect route is one of [`SERVED_CONNECT`].
pub(crate) const fn routes(kind: ProxyKind) -> bool {
    matches!(
        kind,
        ProxyKind::PodPortForward
            | ProxyKind::PodProxy
            | ProxyKind::ServiceProxy
            | ProxyKind::NodeProxy
    )
}

/// Reserves the kubelet endpoint's socket (`--node-ip`:`--kubelet-port`)
/// without accepting on it, so the bound port can be published with the Node.
///
/// `None` when the node IP is not an address of this host (see the module
/// docs): there is then no kubelet endpoint.
///
/// # Errors
/// Any other bind failure, e.g. a pinned `--kubelet-port` that is in use.
pub(crate) async fn reserve(config: &ServerConfig) -> Result<Option<TcpListener>, ServerError> {
    let addr = SocketAddr::new(config.node_ip, config.kubelet_port);
    match TcpListener::bind(addr).await {
        Ok(listener) => Ok(Some(listener)),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => Ok(None),
        Err(e) => Err(err_server(format!(
            "bind kubelet endpoint {addr} (--node-ip, --kubelet-port): {e}"
        ))),
    }
}

/// The port of a reserved endpoint socket.
pub(crate) fn reserved_port(listener: Option<&TcpListener>) -> Option<u16> {
    listener.and_then(|l| l.local_addr().ok()).map(|a| a.port())
}

/// The API server's kubelet client: verifies kubelets against the cluster CA
/// and presents an unprivileged [`USER_APISERVER_KUBELET_CLIENT`] certificate
/// (no `system:masters` group, authorized through RBAC). Proxied pod /
/// service / node destinations must be global unicast (upstream
/// `proxyutil.IsProxyableIP`); nothing relaxes that here.
///
/// # Errors
/// Certificate issuance or TLS client construction.
pub(crate) fn node_proxy(pki: &ClusterPki) -> Result<Arc<NodeProxy>, ServerError> {
    let client = pki.issue_client_cert(USER_APISERVER_KUBELET_CLIENT, Vec::new())?;
    let proxy = NodeProxy::new(NodeProxyConfig {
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
        ..NodeProxyConfig::default()
    })
    .map_err(|e| err_server(format!("build kubelet client: {e}")))?;
    Ok(Arc::new(proxy))
}

/// Everything the kubelet endpoint needs besides the runtime, prepared
/// before the kubelet itself is built.
pub(crate) struct KubeletApiSetup {
    /// The reserved socket (`None`: no endpoint, see [`reserve`]).
    pub(crate) listener: Option<TcpListener>,
    /// Serving certificate + client CA.
    tls: TlsMaterial,
    /// X.509 client-certificate authentication against the cluster CA.
    authn: Arc<dyn KubeletAuthenticator>,
    /// The server's live authorizer (RBAC behind `system:masters` and the
    /// Node authorizer, audited).
    authz: Arc<dyn Authorizer>,
}

impl core::fmt::Debug for KubeletApiSetup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletApiSetup")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl KubeletApiSetup {
    /// Issues the endpoint's serving certificate for `config`'s node.
    ///
    /// # Errors
    /// Certificate issuance or an invalid cluster CA.
    pub(crate) fn new(
        config: &ServerConfig,
        pki: &ClusterPki,
        listener: Option<TcpListener>,
        authz: Arc<dyn Authorizer>,
    ) -> Result<Self, ServerError> {
        let serving = pki.issue_kubelet_serving_cert(&config.node_name, config.node_ip)?;
        let ca = CaBundle::from_single_der(pki.ca_cert_der())
            .map_err(|e| err_pki(format!("kubelet endpoint client CA: {e}")))?;
        let chain = AuthenticatorChain::new()
            .with_x509(Arc::new(X509Authenticator::new(ca)))
            .with_allow_anonymous(false);
        let authn: Arc<dyn KubeletAuthenticator> = Arc::new(ChainAuthenticator::new(
            Arc::new(chain),
            Arc::new(InMemoryBoundObjectStore::new()),
        ));
        Ok(Self {
            listener,
            tls: TlsMaterial {
                cert_chain: vec![CertificateDer::from(serving.cert_der.clone())],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serving.key_pkcs8_der.to_vec())),
                client_ca: vec![CertificateDer::from(pki.ca_cert_der().to_vec())],
            },
            authn,
            authz,
        })
    }

    /// Starts serving on the reserved socket with port-forwards dialed into
    /// the sandboxes `runtime` reports.
    ///
    /// # Errors
    /// Invalid TLS material.
    pub(crate) fn start<R: PodRuntime>(
        self,
        config: &ServerConfig,
        runtime: Arc<R>,
    ) -> Result<KubeletApi, ServerError> {
        let Some(listener) = self.listener else {
            return Ok(KubeletApi(None));
        };
        let authz: Arc<dyn KubeletAuthorizer> = Arc::new(NodeSubresourceAuthz(self.authz));
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamBackend { runtime });
        let handle = KubeletServer::new(&config.node_name, self.tls, self.authn, authz, backend)
            .map_err(|e| err_kubelet(format!("kubelet endpoint TLS: {e}")))?
            .serve_on(listener)
            .map_err(|e| err_kubelet(format!("serve kubelet endpoint: {e}")))?;
        Ok(KubeletApi(Some(handle)))
    }
}

/// The running kubelet endpoint (or none, see [`reserve`]).
#[derive(Debug)]
pub(crate) struct KubeletApi(Option<rk_kubelet_streaming::ServerHandle>);

impl KubeletApi {
    /// Where it listens.
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        self.0
            .as_ref()
            .map(rk_kubelet_streaming::ServerHandle::local_addr)
    }

    /// Stops accepting and ends every forwarded stream.
    pub(crate) async fn shutdown(mut self) {
        if let Some(handle) = self.0.take() {
            handle.shutdown().await;
        }
    }
}

impl Drop for KubeletApi {
    /// A handle dropped on an error path still stops its listener.
    fn drop(&mut self) {
        if let (Some(handle), Ok(rt)) = (self.0.take(), tokio::runtime::Handle::try_current()) {
            drop(rt.spawn(handle.shutdown()));
        }
    }
}

/// Upstream's delegated kubelet authorization (`nodes/<subresource>` on this
/// node, `pkg/kubelet/server/auth.go`), answered in-process by the server's
/// own authorizer.
struct NodeSubresourceAuthz(Arc<dyn Authorizer>);

impl KubeletAuthorizer for NodeSubresourceAuthz {
    fn authorize(&self, identity: &Identity, attrs: &AuthzAttrs<'_>) -> bool {
        self.0.authorize(&AuthzAttributes {
            identity,
            verb: attrs.verb,
            resource_request: true,
            api_group: "",
            resource: "nodes",
            subresource: attrs.subresource,
            namespace: "",
            name: attrs.node_name,
            path: "",
        }) == Decision::Allow
    }
}

/// The runtime seam of this node's kubelet endpoint: port-forward only.
struct NodeStreamBackend<R> {
    runtime: Arc<R>,
}

#[cold]
#[inline(never)]
fn not_served(what: &str) -> BackendError {
    BackendError::new(
        ErrorKind::Unavailable,
        format!("{what} is not served by this node's kubelet endpoint"),
    )
}

impl<R: PodRuntime> NodeStreamBackend<R> {
    /// The pinned network namespace of `pod`'s sandbox: the exact UID when
    /// the kubelet path names one, otherwise the newest ready sandbox of
    /// `{namespace}/{name}` (upstream resolves the pod through the kubelet's
    /// pod manager, `pkg/kubelet/server/server.go` `getPortForward`).
    async fn sandbox_netns(&self, pod: &PodRef) -> Result<std::path::PathBuf, BackendError> {
        let sandboxes = self.runtime.list_sandboxes().await.map_err(|e| {
            BackendError::new(ErrorKind::Unavailable, format!("list sandboxes: {e}"))
        })?;
        let uid = sandboxes
            .into_iter()
            .filter(|s| s.ready && s.namespace == pod.namespace && s.name == pod.name)
            .filter(|s| pod.uid.as_ref().is_none_or(|u| *u == s.pod_uid))
            .max_by_key(|s| s.created_ns)
            .map(|s| s.pod_uid)
            .ok_or_else(|| {
                BackendError::not_found(format!(
                    "pod {}/{} has no running sandbox on this node",
                    pod.namespace, pod.name
                ))
            })?;
        Ok(self.runtime.sandbox_netns(&uid))
    }
}

impl<R: PodRuntime> StreamingBackend for NodeStreamBackend<R> {
    fn exec<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async { Err(not_served("exec")) })
    }

    fn attach<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async { Err(not_served("attach")) })
    }

    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async move {
            let netns = self.sandbox_netns(pod).await?;
            tokio::task::spawn_blocking(move || {
                rk_kubelet_streaming::scm::dial_in_netns(&netns, port, NETNS_DIAL_TIMEOUT)
            })
            .await
            .map_err(|_join| BackendError::internal("netns dial task failed"))?
        })
    }

    fn log_target(
        &self,
        _target: &ContainerRef,
        _previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        Err(not_served("containerLogs"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_exactly_the_served_connect_subresources() {
        for kind in [
            ProxyKind::PodLog,
            ProxyKind::PodExec,
            ProxyKind::PodAttach,
            ProxyKind::PodPortForward,
            ProxyKind::PodProxy,
            ProxyKind::ServiceProxy,
            ProxyKind::NodeProxy,
        ] {
            let pair = (kind.resource(), kind.subresource());
            assert_eq!(routes(kind), SERVED_CONNECT.contains(&pair), "{pair:?}");
        }
        for (r, s) in SERVED_CONNECT {
            assert!(rk_apiserver::catalog::is_connect_subresource(
                "", "v1", r, s
            ));
        }
    }
}
