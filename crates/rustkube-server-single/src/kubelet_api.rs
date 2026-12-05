//! The node's kubelet HTTPS endpoint and the API server's way to it, as far as
//! this server serves them: **container logs** (`kubectl logs [-f]`).
//!
//! ```text
//!  kubectl ── GET /api/v1/namespaces/{ns}/pods/{pod}/log ──► HTTPS API (crate::https)
//!      authn (cluster chain) ─► `get pods/log` (live RBAC, audited)
//!      rk_apiserver::NodeProxy: pod ─► spec.nodeName ─► Node InternalIP + daemonEndpoints port
//!          │  mTLS: client `kube-apiserver-kubelet-client`, server verified against the cluster CA
//!          ▼
//!  rk_kubelet_streaming::KubeletServer  GET /containerLogs/{ns}/{pod}/{container}
//!      authn (cluster CA client certificate) ─► `get nodes/proxy` on this node (same live RBAC)
//!      NodeLogBackend: runtime sandbox + container attempt ─► <data-dir>/logs/…/<attempt>.log
//!      rk_kubelet_streaming::logs::LogFollower (tail, follow, rotation, attempt end)
//! ```
//!
//! * **One subresource.** Only `pods/log` is routed to the node proxy and only
//!   `pods/log` is added to discovery
//!   ([`rk_apiserver::catalog::ApiCatalog::set_connect_subresource`]). The kubelet
//!   endpoint answers `/exec`, `/attach` and `/portForward` with an error
//!   ([`NodeLogBackend`] has no process or network access to containers), and
//!   the API server does not route `pods/exec|attach|portforward|proxy`,
//!   `services/proxy` or `nodes/proxy` (they stay `404`, and unlisted).
//! * **Bound to the container attempt.** A log request is resolved from the
//!   *runtime's* record of the pod (sandbox by namespace/name, then the newest
//!   attempt of the named container and whether it still runs) to exactly
//!   `<attempt>.log`. No file is ever picked by scanning the directory, so a
//!   request that arrives while that file is renamed away by a rotation, or not
//!   created yet after a restart, waits for it (bounded) instead of reading an
//!   earlier attempt's log.
//! * **Where it listens.** `--node-ip` : `--kubelet-port` (default `0`: an
//!   ephemeral port). The port actually bound is what the Node publishes in
//!   `status.daemonEndpoints.kubeletEndpoint.Port`, which is where the node
//!   proxy dials. When `--node-ip` is not an address of this host nothing could
//!   dial the node there either: the endpoint is then not started and a log
//!   request fails at the proxy (`502`/`503`), nothing else is affected.
//! * **Credentials** are issued from the cluster CA at start-up and live in
//!   memory only: the endpoint's serving certificate (SANs: node name and
//!   node IP) and the API server's client certificate
//!   (`CN=kube-apiserver-kubelet-client`, `O=system:masters`, as kubeadm
//!   issues it).

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use rk_apiserver::{
    Authorizer, AuthzAttributes, Decision, KubeletClientConfig, NodeProxy, NodeProxyConfig,
};
use rk_authn::{
    AuthenticatorChain, BoundObjectLookup, CaBundle, InMemoryBoundObjectStore, X509Authenticator,
};
use rk_client_api::{GROUP_SYSTEM_MASTERS, Identity};
use rk_kubelet::runtime::{ContainerRunState, PodRuntime};
use rk_kubelet_streaming::auth::{
    AuthzAttrs, ChainAuthenticator, KubeletAuthenticator, KubeletAuthorizer,
};
use rk_kubelet_streaming::backend::{
    AttemptState, BoxFuture, ConfinedLogTarget, ContainerLogResolver, ContainerLogState,
    ContainerRef, PodRef, ProcessIo, StreamRequest, StreamingBackend, locate_cri_log_confined,
};
use rk_kubelet_streaming::server::TlsMaterial;
use rk_kubelet_streaming::{BackendError, ErrorKind, KubeletServer};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

use crate::config::ServerConfig;
use crate::error::{ServerError, err_kubelet, err_pki, err_server};
use crate::pki::ClusterPki;

/// `CN` of the client certificate the API server presents to kubelets
/// (upstream kubeadm's `apiserver-kubelet-client`).
const APISERVER_KUBELET_CLIENT_CN: &str = "kube-apiserver-kubelet-client";

/// `--kubelet-preferred-address-types` as kubeadm sets it: the node's IP
/// first. A Node's `Hostname` is its name, which need not resolve anywhere
/// (upstream's own default order starts with it and fails the same way).
const KUBELET_ADDRESS_TYPES: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];

/// The connect subresource this server proxies to the node: `pods/log`.
pub(crate) const SERVED_CONNECT: (&str, &str) = ("pods", "log");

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
/// and presents a freshly issued [`APISERVER_KUBELET_CLIENT_CN`] certificate.
///
/// # Errors
/// Certificate issuance or TLS client construction.
pub(crate) fn node_proxy(pki: &ClusterPki) -> Result<Arc<NodeProxy>, ServerError> {
    let client = pki.issue_client_cert(
        APISERVER_KUBELET_CLIENT_CN,
        vec![GROUP_SYSTEM_MASTERS.to_owned()],
    )?;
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

/// Everything the kubelet endpoint needs besides the runtime, prepared before
/// the kubelet itself is built.
pub(crate) struct KubeletApiSetup {
    /// The reserved socket (`None`: no endpoint, see [`reserve`]).
    pub(crate) listener: Option<TcpListener>,
    /// Serving certificate + client CA.
    pub(crate) tls: TlsMaterial,
    /// The server's live authorizer (RBAC behind `system:masters` and the
    /// Node authorizer, audited).
    pub(crate) authz: Arc<dyn Authorizer>,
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
    /// Certificate issuance.
    pub(crate) fn new(
        config: &ServerConfig,
        pki: &ClusterPki,
        listener: Option<TcpListener>,
        authz: Arc<dyn Authorizer>,
    ) -> Result<Self, ServerError> {
        let serving = pki.issue_kubelet_serving_cert(&config.node_name, config.node_ip)?;
        Ok(Self {
            listener,
            tls: TlsMaterial {
                cert_chain: vec![CertificateDer::from(serving.cert_der.clone())],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serving.key_pkcs8_der.to_vec())),
                client_ca: vec![CertificateDer::from(pki.ca_cert_der().to_vec())],
            },
            authz,
        })
    }

    /// Starts serving on the reserved socket with logs read from `log_root` as
    /// `runtime` reports the containers.
    ///
    /// # Errors
    /// Invalid TLS material or CA bundle.
    pub(crate) fn start<R: PodRuntime>(
        self,
        config: &ServerConfig,
        pki: &ClusterPki,
        runtime: Arc<R>,
        log_root: PathBuf,
    ) -> Result<KubeletApi, ServerError> {
        let Some(listener) = self.listener else {
            return Ok(KubeletApi(None));
        };
        let ca = CaBundle::from_single_der(pki.ca_cert_der())
            .map_err(|e| err_pki(format!("kubelet client CA bundle: {e}")))?;
        // Client certificates only: the endpoint's one caller is the API server.
        let chain = AuthenticatorChain::new().with_x509(Arc::new(X509Authenticator::new(ca)));
        let lookup: Arc<dyn BoundObjectLookup> = Arc::new(InMemoryBoundObjectStore::new());
        let authn: Arc<dyn KubeletAuthenticator> =
            Arc::new(ChainAuthenticator::new(Arc::new(chain), lookup));
        let authz: Arc<dyn KubeletAuthorizer> = Arc::new(NodeSubresourceAuthz(self.authz));
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime,
            log_root,
            tokio: tokio::runtime::Handle::current(),
        });
        let handle = KubeletServer::new(&config.node_name, self.tls, authn, authz, backend)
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

    /// Stops accepting and ends every log stream (a follow ends with EOF).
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
/// node), answered in-process by the server's own authorizer.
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

/// [`StreamingBackend`] of the in-process kubelet: container logs under the
/// kubelet's log root, addressed through the runtime's own state.
struct NodeLogBackend<R> {
    runtime: Arc<R>,
    /// `KubeletConfig::log_root` (`<data-dir>/logs`): where the kubelet tells
    /// the runtime to write `<ns>_<pod>_<uid>/<container>/<attempt>.log`.
    log_root: PathBuf,
    tokio: tokio::runtime::Handle,
}

impl<R: PodRuntime> NodeLogBackend<R> {
    /// The runtime's record of `target`: the pod's UID (its sandbox), the
    /// newest attempt of the container, whether that attempt still runs, and
    /// the attempt before it. `None`: no such pod or container on this node.
    ///
    /// Runs the runtime calls to completion on the calling (blocking) thread.
    fn state(&self, target: &ContainerRef) -> Result<Option<ContainerLogState>, BackendError> {
        let pod = &target.pod;
        self.tokio.block_on(async {
            let sandbox = self
                .runtime
                .list_sandboxes()
                .await
                .map_err(runtime_unavailable)?
                .into_iter()
                .filter(|s| s.namespace == pod.namespace && s.name == pod.name)
                .filter(|s| pod.uid.as_ref().is_none_or(|uid| *uid == s.pod_uid))
                // A re-created pod's predecessor may still be torn down.
                .max_by_key(|s| s.created_ns);
            let Some(sandbox) = sandbox else {
                return Ok(None);
            };
            let mut attempts: Vec<_> = self
                .runtime
                .list_containers(Some(&sandbox.pod_uid))
                .await
                .map_err(runtime_unavailable)?
                .into_iter()
                .filter(|c| c.name == target.container)
                .collect();
            attempts.sort_by_key(|a| std::cmp::Reverse(a.attempt));
            let mut attempts = attempts.into_iter();
            let Some(current) = attempts.next() else {
                return Ok(None);
            };
            Ok(Some(ContainerLogState {
                pod_uid: sandbox.pod_uid,
                current_attempt: u64::from(current.attempt),
                previous_attempt: attempts.next().map(|c| u64::from(c.attempt)),
                current_state: if current.state == ContainerRunState::Exited {
                    AttemptState::Terminated
                } else {
                    AttemptState::Running
                },
            }))
        })
    }
}

/// A failed runtime call is not "the container is gone": a follow must not end
/// on it (`StreamingBackend::log_status` treats only `NotFound` as gone).
#[cold]
#[inline(never)]
fn runtime_unavailable(e: impl core::fmt::Display) -> BackendError {
    BackendError::new(ErrorKind::Unavailable, format!("container runtime: {e}"))
}

#[cold]
#[inline(never)]
fn not_served(what: &str) -> BackendError {
    BackendError::new(
        ErrorKind::Unavailable,
        format!("{what} is not served by this node"),
    )
}

/// One resolved [`ContainerLogState`], handed to
/// [`locate_cri_log_confined`] so the UID check, `previous` handling and path
/// confinement stay in one place.
struct Resolved(Option<ContainerLogState>);

impl ContainerLogResolver for Resolved {
    fn resolve(&self, _target: &ContainerRef) -> Option<ContainerLogState> {
        self.0.clone()
    }
}

impl<R: PodRuntime> StreamingBackend for NodeLogBackend<R> {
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
        _pod: &'a PodRef,
        _port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async { Err(not_served("port-forward")) })
    }

    fn log_target(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let state = Resolved(self.state(target)?);
        locate_cri_log_confined(&self.log_root, target, previous, Some(&state))
    }
}
