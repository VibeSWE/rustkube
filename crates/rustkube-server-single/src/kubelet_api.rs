//! The node's kubelet HTTPS endpoint and the API server's way to it, as far as
//! this server serves them: **container logs** (`kubectl logs [-f]`),
//! **port-forwarding** (`kubectl port-forward`, `pods/portforward`) and the
//! **proxy** subresources (`pods/proxy`, `services/proxy`, `nodes/proxy`).
//!
//! ```text
//!  kubectl ── GET /api/v1/namespaces/{ns}/pods/{pod}/log ──► HTTPS API (crate::https)
//!      authn (cluster chain) ─► `get pods/log` (live RBAC, audited)
//!      rk_apiserver::NodeProxy: pod ─► spec.nodeName ─► Node InternalIP + daemonEndpoints port
//!          │  mTLS: unprivileged client `kube-apiserver-kubelet-client` (RBAC-bound),
//!          │  server verified against the cluster CA
//!          ▼
//!  rk_kubelet_streaming::KubeletServer  GET /containerLogs/{ns}/{pod}/{container}
//!      authn (cluster chain: mTLS client cert + ServiceAccount JWT bearer token)
//!      ─► `get nodes/proxy` on this node (same live RBAC)
//!      NodeLogBackend: kubelet Pod UID + PodStatus containerID + runtime sandbox/attempt
//!          ─► <data-dir>/logs/…/<attempt>.log
//!      rk_kubelet_streaming::logs::LogFollower (tail, follow, rotation, log-drain end)
//!
//!  kubectl ── POST|GET-upgrade /api/v1/namespaces/{ns}/pods/{pod}/portforward ──► HTTPS API
//!      authn (cluster chain) ─► `create pods/portforward` (+ `get` for the WebSocket
//!      upgrade, upstream `AuthorizePodWebsocketUpgradeCreatePermission`), CONNECT admission
//!      rk_apiserver::NodeProxy: as above; WebSocket `v2.portforward.k8s.io` and
//!          │  `SPDY/3.1+portforward.k8s.io` clients are bridged onto one SPDY/3.1 session
//!          │  (the Node does not declare `ExtendWebSocketsToKubelet`)
//!          ▼
//!  rk_kubelet_streaming::KubeletServer  POST|GET-upgrade /portForward/{ns}/{pod}
//!      authn as above ─► `create|get nodes/proxy` on this node
//!      NodeLogBackend::dial: kubelet Pod UID ─► runtime sandbox ─► pinned netns
//!          ─► 127.0.0.1:<port> inside it
//!
//!  kubectl get --raw /api/v1/namespaces/{ns}/{pods|services}/{[scheme:]name[:port]}/proxy/…
//!      `<method verb> pods|services/proxy` ─► pod IP / ready EndpointSlice endpoint
//!      (global-unicast only, `hostNetwork` pods refused, caller credentials stripped)
//!  kubectl get --raw /api/v1/nodes/{[scheme:]name[:port]}/proxy/…
//!      `<method verb> nodes/proxy` ─► this endpoint (kubelet port, mTLS as above)
//! ```
//!
//! * **What is served** ([`SERVED_CONNECT`]): exactly `pods/log`,
//!   `pods/portforward` and `pods|services|nodes/proxy` are routed to the node
//!   proxy ([`routes`]) and added to discovery
//!   ([`rk_apiserver::catalog::ApiCatalog::set_connect_subresource`]; upstream
//!   verbs `pods/log` `[get]`, `pods/portforward` `[create get]`,
//!   `*/proxy` `[create delete get patch update]`). The kubelet endpoint
//!   answers `/exec` and `/attach` with an error ([`NodeLogBackend`] has no
//!   process access to containers), and the API server does not route
//!   `pods/exec|attach` (they stay `404`, and unlisted).
//! * **Port-forward targets** are the kubelet's current Pod (by name, and by
//!   UID when the kubelet path names one, like upstream
//!   `pkg/kubelet/server/server.go` `getPortForward`), its sandbox in the
//!   runtime, and that sandbox's pinned network namespace: the connection is
//!   made to `127.0.0.1:<port>` *inside* it, like upstream's CRI streaming
//!   server. Nothing outside the pod's namespace is dialed.
//! * **Bound to the kubelet's Pod UID and status containerID.** A log request
//!   first resolves the kubelet's current Pod UID and `PodStatus` (matching
//!   upstream `pkg/kubelet/kubelet_pods.go:1559-1659`), selects the exact
//!   container ID (including `lastState.terminated` for `--previous` during
//!   `CrashLoopBackOff`), requires a matching sandbox in the runtime, and maps
//!   that exact runtime attempt to `<attempt>.log`. All runtime queries execute
//!   asynchronously before blocking filesystem I/O (never `block_on` on Tokio's
//!   blocking pool).
//! * **Log-drain completion.** While an exited attempt's stdout/stderr pipes are
//!   still draining in `rustkube-rt` (`!logs_drained`), its followed stream
//!   stays in `Running` state — even if a successor attempt has already started
//!   — so the final snapshot never cuts off trailing output.
//! * **Where it listens.** `--node-ip` : `--kubelet-port` (default `0`: an
//!   ephemeral port). The port actually bound is what the Node publishes in
//!   `status.daemonEndpoints.kubeletEndpoint.Port`, which is where the node
//!   proxy dials. When `--node-ip` is not an address of this host nothing could
//!   dial the node there either: the endpoint is then not started and a log
//!   request fails at the proxy (`502`/`503`), nothing else is affected.
//! * **Credentials** are issued from the cluster CA at start-up and live in
//!   memory only: the endpoint's serving certificate (SANs: node name and
//!   node IP) and the API server's unprivileged client certificate
//!   (`CN=kube-apiserver-kubelet-client`, no `O=system:masters`, authorized via
//!   `ClusterRoleBinding/kubeadm:apiserver-kubelet-client` ->
//!   `ClusterRole/system:kubelet-api-admin`, matching upstream kubeadm).

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_apiserver::node_proxy::ProxyKind;
use rk_apiserver::{
    Authenticator, Authorizer, AuthzAttributes, Credentials as ApiCredentials, Decision,
    KubeletClientConfig, NodeProxy, NodeProxyConfig,
};
use rk_client_api::Identity;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet::runtime::{ContainerRunState, PodRuntime};
use rk_kubelet::status::CONTAINER_ID_PREFIX;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, Credentials as KubeletCredentials, KubeletAuthenticator, KubeletAuthorizer,
    is_unauthenticated_identity,
};
use rk_kubelet_streaming::backend::{
    AttemptState, BoxFuture, ConfinedLogTarget, ContainerLogStatus, ContainerRef, PodRef,
    PortForwardTarget, ProcessIo, StreamRequest, StreamingBackend,
};
use rk_kubelet_streaming::server::TlsMaterial;
use rk_kubelet_streaming::stats::{
    CgroupV2StatsSource, ContainerCgroupEntry, PodCgroupEntry, ResourceSnapshot,
    ResourceStatsSource,
};
use rk_kubelet_streaming::{BackendError, ErrorKind, KubeletServer};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

use crate::authz::USER_APISERVER_KUBELET_CLIENT;
use crate::config::ServerConfig;
use crate::error::{ServerError, err_kubelet, err_server};
use crate::pki::ClusterPki;

/// `--kubelet-preferred-address-types` as kubeadm sets it: the node's IP
/// first. A Node's `Hostname` is its name, which need not resolve anywhere
/// (upstream's own default order starts with it and fails the same way).
const KUBELET_ADDRESS_TYPES: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];

/// Bound on connecting to a pod port inside its network namespace.
const NETNS_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// The connect subresources this server routes to the node proxy and lists
/// in discovery (`resource`, `subresource`).
pub(crate) const SERVED_CONNECT: [(&str, &str); 5] = [
    ("pods", "log"),
    ("pods", "portforward"),
    ("pods", "proxy"),
    ("services", "proxy"),
    ("nodes", "proxy"),
];

/// Whether a parsed connect route is one of [`SERVED_CONNECT`].
pub(crate) const fn routes(kind: ProxyKind) -> bool {
    matches!(
        kind,
        ProxyKind::PodLog
            | ProxyKind::PodPortForward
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
/// (no `system:masters` group, authorized through RBAC).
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
        // Upstream `pkg/controlplane/apiserver/config.go:433-442`
        // (`CreateProxyTransport`: `&tls.Config{InsecureSkipVerify: true}`, used
        // by `pods/proxy`, `services/proxy`, and non-kubelet `nodes/proxy` ports).
        // Kubelet connections (`Via::Kubelet`) still strictly verify against the
        // cluster CA configured above.
        insecure_skip_tls_verify_backend: true,
        ..NodeProxyConfig::default()
    })
    .map_err(|e| err_server(format!("build kubelet client: {e}")))?;
    Ok(Arc::new(proxy))
}

/// Everything the kubelet endpoint needs besides the runtime and pod lookup,
/// prepared before the kubelet itself is built.
pub(crate) struct KubeletApiSetup {
    /// The reserved socket (`None`: no endpoint, see [`reserve`]).
    pub(crate) listener: Option<TcpListener>,
    /// Serving certificate + client CA.
    pub(crate) tls: TlsMaterial,
    /// The server's live authenticator chain (mTLS X.509 + bound SA JWT tokens).
    pub(crate) authn: Arc<dyn Authenticator>,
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
        authn: Arc<dyn Authenticator>,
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
            authn,
            authz,
        })
    }

    /// Starts serving on the reserved socket with logs read from `log_root` as
    /// `pods` and `runtime` report the pods and containers.
    ///
    /// # Errors
    /// Invalid TLS material.
    pub(crate) fn start<R: PodRuntime>(
        self,
        config: &ServerConfig,
        runtime: Arc<R>,
        pods: KubeletPodLookup,
        log_root: PathBuf,
    ) -> Result<KubeletApi, ServerError> {
        let Some(listener) = self.listener else {
            return Ok(KubeletApi(None));
        };
        let authn: Arc<dyn KubeletAuthenticator> = Arc::new(ClusterKubeletAuthn(self.authn));
        let authz: Arc<dyn KubeletAuthorizer> = Arc::new(NodeSubresourceAuthz(self.authz));
        let stats: Arc<dyn ResourceStatsSource> = Arc::new(LiveCgroupStatsSource::new(
            PathBuf::from("/sys/fs/cgroup"),
            config.rt_pod_cgroup_parent.clone(),
            pods.clone(),
        ));
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime,
            pods,
            log_root,
        });
        let handle = KubeletServer::new(&config.node_name, self.tls, authn, authz, backend)
            .map_err(|e| err_kubelet(format!("kubelet endpoint TLS: {e}")))?
            .with_stats(stats)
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
            resource: "nodes",
            subresource: attrs.subresource,
            namespace: "",
            name: attrs.node_name,
            path: "",
        }) == Decision::Allow
    }
}

/// Upstream `pkg/kubelet/kubelet_pods.go:1559` (`validateContainerLogStatus`):
/// selects the container ID to read logs from based on the container's current
/// `PodStatus` (including `lastState.terminated` for `--previous` and during
/// `CrashLoopBackOff`).
fn validate_container_log_status(
    pod_name: &str,
    pod_status: &v1::PodStatus,
    container_name: &str,
    previous: bool,
) -> Result<String, BackendError> {
    let status = pod_status
        .container_statuses
        .iter()
        .chain(pod_status.init_container_statuses.iter())
        .chain(pod_status.ephemeral_container_statuses.iter())
        .find(|cs| cs.name == container_name);
    let Some(cs) = status else {
        return Err(BackendError::bad_request(format!(
            "container {container_name:?} in pod {pod_name:?} is not available"
        )));
    };
    let last_terminated = cs.last_state.terminated.as_deref();
    let waiting = cs.state.waiting.as_deref();
    let running = cs.state.running.as_deref();
    let terminated = cs.state.terminated.as_deref();

    if previous {
        return match last_terminated {
            Some(t) if !t.container_id.is_empty() => Ok(t.container_id.clone()),
            _ => Err(BackendError::bad_request(format!(
                "previous terminated container {container_name:?} in pod {pod_name:?} not found"
            ))),
        };
    }
    if running.is_some() {
        if cs.container_id.is_empty() {
            return Err(BackendError::bad_request(format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start - no logs yet"
            )));
        }
        return Ok(cs.container_id.clone());
    }
    if let Some(t) = terminated {
        if !t.container_id.is_empty() {
            return Ok(t.container_id.clone());
        }
        if let Some(lt) = last_terminated.filter(|lt| !lt.container_id.is_empty()) {
            return Ok(lt.container_id.clone());
        }
        return Err(BackendError::bad_request(format!(
            "container {container_name:?} in pod {pod_name:?} is terminated"
        )));
    }
    if let Some(lt) = last_terminated {
        if !lt.container_id.is_empty() {
            return Ok(lt.container_id.clone());
        }
        return Err(BackendError::bad_request(format!(
            "container {container_name:?} in pod {pod_name:?} is terminated"
        )));
    }
    if let Some(w) = waiting {
        let msg = match w.reason.as_str() {
            "ErrImagePull" => format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start: image can't be pulled"
            ),
            "ImagePullBackOff" => format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start: trying and failing to pull image"
            ),
            reason => format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start: {reason}"
            ),
        };
        return Err(BackendError::bad_request(msg));
    }
    Err(BackendError::bad_request(format!(
        "container {container_name:?} in pod {pod_name:?} is waiting to start - no logs yet"
    )))
}

/// Extracts `(pod_uid, attempt)` from a followed CRI target's relative components
/// (`dirs = ["<ns>_<pod>_<uid>", "<container>"]`, `file_name = "<attempt>.log"`).
fn parse_followed_attempt<'a>(
    target: &ContainerRef,
    followed_dirs: &'a [String],
    followed_file_name: &str,
) -> Option<(&'a str, u64)> {
    let pod_dir = followed_dirs.first()?;
    let prefix = format!("{}_{}_", target.pod.namespace, target.pod.name);
    let uid = pod_dir.strip_prefix(&prefix)?;
    if uid.is_empty() {
        return None;
    }
    let attempt = followed_file_name
        .strip_suffix(".log")?
        .parse::<u64>()
        .ok()?;
    Some((uid, attempt))
}

/// [`StreamingBackend`] of the in-process kubelet: container logs under the
/// kubelet's log root, resolved asynchronously from the kubelet's Pod/status
/// view and the runtime's container records, and port-forward connections
/// made inside the pod sandbox's network namespace.
struct NodeLogBackend<R> {
    runtime: Arc<R>,
    /// Kubelet's current Pods and cached `PodStatus`es.
    pods: KubeletPodLookup,
    /// `KubeletConfig::log_root` (`<data-dir>/logs`): where the kubelet tells
    /// the runtime to write `<ns>_<pod>_<uid>/<container>/<attempt>.log`.
    log_root: PathBuf,
}

impl<R: PodRuntime> NodeLogBackend<R> {
    /// Resolves `target` asynchronously:
    /// 1. Look up the kubelet's current Pod UID and `PodStatus` (never aliases a
    ///    recreated Pod to its predecessor's sandbox).
    /// 2. Select the container ID from `PodStatus` (including `lastState.terminated`
    ///    for `previous` and `CrashLoopBackOff`, matching upstream `kubelet_pods.go`).
    /// 3. Require a matching sandbox in the runtime and locate that exact container
    ///    attempt, reporting `AttemptState::Terminated` only once `logs_drained` is
    ///    true (or for `previous=true`).
    async fn resolve_target(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let pod_ref = &target.pod;
        let Some((pod, pod_status)) = self.pods.pod_and_status(&pod_ref.namespace, &pod_ref.name)
        else {
            return Err(BackendError::not_found(format!(
                "pod {:?} cannot be found - no logs available",
                pod_ref.name
            )));
        };
        let pod_uid = pod.metadata.uid.clone();
        if pod_uid.is_empty() {
            return Err(BackendError::not_found(format!(
                "pod {:?} has no UID",
                pod_ref.name
            )));
        }
        if let Some(req_uid) = &pod_ref.uid {
            if req_uid != &pod_uid {
                return Err(BackendError::not_found(format!(
                    "pod {}/{} uid mismatch (requested {req_uid}, kubelet has {pod_uid})",
                    pod_ref.namespace, pod_ref.name
                )));
            }
        }
        let full_cid =
            validate_container_log_status(&pod_ref.name, &pod_status, &target.container, previous)?;
        let raw_cid = full_cid
            .strip_prefix(CONTAINER_ID_PREFIX)
            .unwrap_or(full_cid.as_str());

        let has_sandbox = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(runtime_unavailable)?
            .into_iter()
            .any(|s| {
                s.pod_uid == pod_uid && s.namespace == pod_ref.namespace && s.name == pod_ref.name
            });
        if !has_sandbox {
            return Err(BackendError::not_found(format!(
                "pod {}/{} sandbox ({pod_uid}) is not available",
                pod_ref.namespace, pod_ref.name
            )));
        }
        let container = self
            .runtime
            .list_containers(Some(&pod_uid))
            .await
            .map_err(runtime_unavailable)?
            .into_iter()
            .find(|c| c.id == raw_cid && c.name == target.container)
            .ok_or_else(|| {
                BackendError::not_found(format!(
                    "container {:?} ({raw_cid}) in pod {}/{} not found in runtime",
                    target.container, pod_ref.namespace, pod_ref.name
                ))
            })?;
        // Use `previous` ONLY to select the previous attempt, then apply THAT attempt's
        // actual drain/termination state:
        // - `(Exited, Some(true))`  => `Terminated` (runtime confirmed output pipes drained)
        // - `(Exited, None)`        => `ExitedDrainUnknown` (protocol v1 peer: never assume
        //                              pipes drained; follower must confirm zero active writers)
        // - everything else         => `Running`
        let attempt_state = attempt_state_from_container(&container);
        let pod_dir = format!("{}_{}_{pod_uid}", pod_ref.namespace, pod_ref.name);
        Ok(ConfinedLogTarget::cri(
            self.log_root.clone(),
            pod_dir,
            target.container.clone(),
            format!("{}.log", container.attempt),
        )?
        .with_attempt_state(attempt_state))
    }

    /// Probes log-drain completion for the exact bound attempt being followed,
    /// including when a successor attempt has already started.
    async fn resolve_followed(
        &self,
        target: &ContainerRef,
        followed_dirs: Vec<String>,
        followed_file_name: String,
    ) -> Result<ContainerLogStatus, BackendError> {
        let Some((followed_uid, followed_attempt)) =
            parse_followed_attempt(target, &followed_dirs, &followed_file_name)
        else {
            return self.resolve_status(target).await;
        };
        let containers = self
            .runtime
            .list_containers(Some(followed_uid))
            .await
            .map_err(runtime_unavailable)?;
        let bound = containers
            .into_iter()
            .find(|c| c.name == target.container && u64::from(c.attempt) == followed_attempt);
        let attempt_state = match bound {
            // Still in the runtime: honor exact drain state (including `ExitedDrainUnknown`
            // for protocol v1 peers whose `logs_drained` is `None`), even if a successor
            // attempt has already started.
            Some(c) => attempt_state_from_container(&c),
            // Removed from the runtime (only allowed after output pipes finished
            // draining): trigger the final snapshot now.
            None => AttemptState::Terminated,
        };
        let confined =
            ConfinedLogTarget::new(self.log_root.clone(), followed_dirs, followed_file_name)?
                .with_attempt_state(attempt_state);
        Ok(ContainerLogStatus::Active(confined))
    }

    async fn resolve_status(
        &self,
        target: &ContainerRef,
    ) -> Result<ContainerLogStatus, BackendError> {
        match self.resolve_target(target, false).await {
            Ok(confined) => Ok(ContainerLogStatus::Active(confined)),
            Err(e) if e.is_missing_log_file_only() => Ok(ContainerLogStatus::Rotating),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(ContainerLogStatus::Gone),
            Err(e) => Err(e),
        }
    }
}

/// Map a runtime container's `(state, logs_drained)` to [`AttemptState`], preserving
/// unknown drain state (`logs_drained = None`, protocol v1 peer) as
/// [`AttemptState::ExitedDrainUnknown`] so a v2 kubelet never truncates a delayed final
/// write from an exited v1 runtime.
const fn attempt_state_from_container(c: &rk_kubelet::runtime::ContainerInfo) -> AttemptState {
    match (c.state, c.logs_drained) {
        (ContainerRunState::Exited, Some(true)) => AttemptState::Terminated,
        (ContainerRunState::Exited, None) => AttemptState::ExitedDrainUnknown,
        _ => AttemptState::Running,
    }
}

/// Live cgroup v2 [`ResourceStatsSource`] backing `/metrics/resource` on the
/// shipped kubelet listener: delegates node CPU + memory working set and
/// running pod/container cgroup v2 metrics (`<rt_pod_cgroup_parent>/pod-<uid>/ctr-<cid>`)
/// to [`CgroupV2StatsSource`].
struct LiveCgroupStatsSource {
    cgroup_root: PathBuf,
    pod_cgroup_parent: Option<PathBuf>,
    pods: KubeletPodLookup,
    inner: CgroupV2StatsSource,
}

impl LiveCgroupStatsSource {
    fn new(
        cgroup_root: PathBuf,
        pod_cgroup_parent: Option<PathBuf>,
        pods: KubeletPodLookup,
    ) -> Self {
        let inner = CgroupV2StatsSource::new(&cgroup_root);
        Self {
            cgroup_root,
            pod_cgroup_parent,
            pods,
            inner,
        }
    }
}

impl ResourceStatsSource for LiveCgroupStatsSource {
    fn snapshot(&self) -> ResourceSnapshot {
        let mut entries = Vec::new();
        if let Some(parent) = &self.pod_cgroup_parent {
            if let Ok(rel_parent) = parent.strip_prefix(&self.cgroup_root) {
                for (pod, status) in self.pods.list_pods_and_statuses() {
                    let uid = pod.metadata.uid.as_str();
                    if uid.is_empty() {
                        continue;
                    }
                    let pod_rel = rel_parent.join(format!("pod-{uid}"));
                    let pod_abs = self.cgroup_root.join(&pod_rel);
                    if !pod_abs.is_dir() {
                        continue;
                    }
                    let mut containers = Vec::new();
                    for cs in status
                        .container_statuses
                        .iter()
                        .chain(status.init_container_statuses.iter())
                        .chain(status.ephemeral_container_statuses.iter())
                    {
                        if cs.container_id.is_empty() {
                            continue;
                        }
                        let raw_cid = cs
                            .container_id
                            .strip_prefix(CONTAINER_ID_PREFIX)
                            .unwrap_or(cs.container_id.as_str());
                        let ctr_rel = pod_rel.join(format!("ctr-{raw_cid}"));
                        let chosen = if self.cgroup_root.join(&ctr_rel).is_dir() {
                            ctr_rel
                        } else {
                            let legacy = pod_rel.join(raw_cid);
                            if self.cgroup_root.join(&legacy).is_dir() {
                                legacy
                            } else {
                                continue;
                            }
                        };
                        containers.push(ContainerCgroupEntry {
                            name: cs.name.clone(),
                            cgroup_rel_path: chosen,
                            start_time_seconds: None,
                        });
                    }
                    entries.push(PodCgroupEntry {
                        namespace: pod.metadata.namespace.clone(),
                        name: pod.metadata.name.clone(),
                        cgroup_rel_path: Some(pod_rel),
                        containers,
                    });
                }
            }
        }
        self.inner.set_pods(entries);
        self.inner.snapshot()
    }
}

fn stat_netns_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Parsed pinned sandbox identity (`<created_ns>` or `<created_ns>:<dev>:<ino>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinnedSandboxId {
    created_ns: u64,
    netns_dev_ino: Option<(u64, u64)>,
}

impl PinnedSandboxId {
    fn encode(self) -> String {
        match self.netns_dev_ino {
            Some((dev, ino)) => format!("{}:{dev}:{ino}", self.created_ns),
            None => self.created_ns.to_string(),
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split(':');
        let created_ns = parts.next()?.parse::<u64>().ok()?;
        let netns_dev_ino = match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => None,
            (Some(d), Some(i), None) => Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?)),
            _ => return None,
        };
        Some(Self {
            created_ns,
            netns_dev_ino,
        })
    }
}

impl<R: PodRuntime> NodeLogBackend<R> {
    /// Resolves `(pod_uid, pinned_sandbox, pinned_netns)` for `pod`'s sandbox:
    /// * missing pod in kubelet view -> `404` (`pkg/kubelet/server/server.go:1253`:
    ///   `pod does not exist`);
    /// * requested UID mismatch -> `404` (`pkg/kubelet/server/server.go:1257`:
    ///   `pod not found`);
    /// * runtime has no ready sandbox yet -> `500 InternalError` matching upstream
    ///   `pkg/kubelet/kubelet_pods.go:2899` +
    ///   `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:352` + CRI `errors.go:46`;
    /// * when `expected_sandbox` is `Some`, requires the active sandbox's
    ///   `created_ns` (and netns `(dev, ino)` if pinned) to match the exact sandbox
    ///   selected at session creation (`kuberuntime_sandbox.go:355`), so a
    ///   replacement sandbox under the same Pod UID never receives new streams.
    async fn resolve_sandbox(
        &self,
        pod: &PodRef,
        expected_sandbox: Option<&str>,
    ) -> Result<(String, PinnedSandboxId, PathBuf), BackendError> {
        let Some((current, _status)) = self.pods.pod_and_status(&pod.namespace, &pod.name) else {
            return Err(BackendError::not_found("pod does not exist"));
        };
        let uid = current.metadata.uid.clone();
        if uid.is_empty() || pod.uid.as_ref().is_some_and(|u| *u != uid) {
            return Err(BackendError::not_found("pod not found"));
        }
        let expected = match expected_sandbox {
            Some(raw) => Some(PinnedSandboxId::parse(raw).ok_or_else(|| {
                BackendError::internal(format!("invalid pinned sandbox id {raw:?}"))
            })?),
            None => None,
        };
        let sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(runtime_unavailable)?;
        // Upstream `kuberuntime_sandbox.go:336`: pick newest ready sandbox for Pod UID.
        let matching = sandboxes
            .into_iter()
            .filter(|s| {
                s.ready && s.pod_uid == uid && s.namespace == pod.namespace && s.name == pod.name
            })
            .max_by_key(|s| s.created_ns);
        let Some(sb) = matching else {
            return Err(BackendError::internal(format!(
                "failed to find sandboxID for pod {}/{}_{uid}",
                pod.namespace, pod.name
            )));
        };
        let netns = self.runtime.sandbox_netns(&uid);
        let netns_for_stat = netns.clone();
        let netns_dev_ino =
            tokio::task::spawn_blocking(move || stat_netns_dev_ino(&netns_for_stat))
                .await
                .ok()
                .flatten();
        if let Some(want) = expected {
            if sb.created_ns != want.created_ns {
                return Err(BackendError::internal(format!(
                    "sandbox for pod {}/{}_{uid} was replaced (pinned {}, current {})",
                    pod.namespace, pod.name, want.created_ns, sb.created_ns
                )));
            }
            if let (Some(want_di), Some(got_di)) = (want.netns_dev_ino, netns_dev_ino) {
                if want_di != got_di {
                    return Err(BackendError::internal(format!(
                        "sandbox netns for pod {}/{}_{uid} was replaced",
                        pod.namespace, pod.name
                    )));
                }
            }
            return Ok((uid, want, netns));
        }
        let pinned = PinnedSandboxId {
            created_ns: sb.created_ns,
            netns_dev_ino,
        };
        Ok((uid, pinned, netns))
    }

    async fn sandbox_netns(&self, pod: &PodRef) -> Result<PathBuf, BackendError> {
        self.resolve_sandbox(pod, None)
            .await
            .map(|(_, _, netns)| netns)
    }
}

/// A failed runtime call is not "the container is gone": a follow must not end
/// on it (`StreamingBackend::resolve_log_status` treats only `NotFound` as gone).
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

    fn resolve_port_forward_pod<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PodRef, BackendError>> {
        Box::pin(async move {
            let (uid, _pinned, _netns) = self.resolve_sandbox(pod, None).await?;
            Ok(PodRef {
                namespace: pod.namespace.clone(),
                name: pod.name.clone(),
                uid: Some(uid),
            })
        })
    }

    fn resolve_port_forward_target<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PortForwardTarget, BackendError>> {
        Box::pin(async move {
            let (uid, pinned, _netns) = self.resolve_sandbox(pod, None).await?;
            Ok(PortForwardTarget {
                pod: PodRef {
                    namespace: pod.namespace.clone(),
                    name: pod.name.clone(),
                    uid: Some(uid),
                },
                sandbox_id: Some(pinned.encode()),
            })
        })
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

    fn dial_target<'a>(
        &'a self,
        target: &'a PortForwardTarget,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async move {
            let (_uid, pinned, netns) = self
                .resolve_sandbox(&target.pod, target.sandbox_id.as_deref())
                .await?;
            tokio::task::spawn_blocking(move || {
                rk_kubelet_streaming::scm::dial_in_netns_pinned(
                    &netns,
                    pinned.netns_dev_ino,
                    port,
                    NETNS_DIAL_TIMEOUT,
                )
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
        Err(BackendError::internal(
            "NodeLogBackend must be resolved asynchronously via resolve_log_target",
        ))
    }

    fn resolve_log_target(
        self: Arc<Self>,
        target: ContainerRef,
        previous: bool,
    ) -> BoxFuture<'static, Result<ConfinedLogTarget, BackendError>> {
        Box::pin(async move { self.resolve_target(&target, previous).await })
    }

    fn resolve_log_status(
        self: Arc<Self>,
        target: ContainerRef,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        Box::pin(async move { self.resolve_status(&target).await })
    }

    fn resolve_followed_status(
        self: Arc<Self>,
        target: ContainerRef,
        followed_dirs: Vec<String>,
        followed_file_name: String,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        Box::pin(async move {
            self.resolve_followed(&target, followed_dirs, followed_file_name)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::ObjectMeta;
    use rk_kubelet::clock::SystemClock;
    use rk_kubelet::fake::FakeRuntime;
    use rk_kubelet::runtime::{
        ContainerConfig, ContainerInfo, ExecResult, PodRuntime, RuntimeEvent, SandboxConfig,
        SandboxInfo,
    };
    use std::time::Duration;

    fn test_pod_lookup(
        namespace: &str,
        name: &str,
        uid: &str,
        status: v1::PodStatus,
    ) -> KubeletPodLookup {
        KubeletPodLookup::from_pods(vec![v1::Pod {
            metadata: ObjectMeta {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                uid: uid.to_owned(),
                ..ObjectMeta::default()
            },
            status,
            ..v1::Pod::default()
        }])
    }

    fn running_pod_status(cid: &str) -> v1::PodStatus {
        v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid}"),
                state: v1::ContainerState {
                    running: Some(Box::default()),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        }
    }

    /// Wraps [`FakeRuntime`] and dispatches `list_sandboxes` / `list_containers`
    /// onto Tokio's blocking thread pool, matching [`rustkube_kubelet_rt::RtPodRuntime`].
    struct BlockingPoolRuntime {
        inner: Arc<FakeRuntime>,
        delay: Duration,
    }

    impl PodRuntime for BlockingPoolRuntime {
        async fn create_sandbox(&self, cfg: &SandboxConfig) -> rk_kubelet::Result<()> {
            self.inner.create_sandbox(cfg).await
        }
        async fn stop_sandbox(&self, pod_uid: &str, grace: Duration) -> rk_kubelet::Result<()> {
            self.inner.stop_sandbox(pod_uid, grace).await
        }
        async fn remove_sandbox(&self, pod_uid: &str) -> rk_kubelet::Result<()> {
            self.inner.remove_sandbox(pod_uid).await
        }
        async fn create_container(&self, cfg: &ContainerConfig) -> rk_kubelet::Result<()> {
            self.inner.create_container(cfg).await
        }
        async fn start_container(&self, id: &str) -> rk_kubelet::Result<()> {
            self.inner.start_container(id).await
        }
        async fn stop_container(&self, id: &str, grace: Duration) -> rk_kubelet::Result<()> {
            self.inner.stop_container(id, grace).await
        }
        async fn remove_container(&self, id: &str) -> rk_kubelet::Result<()> {
            self.inner.remove_container(id).await
        }
        async fn exec_sync(
            &self,
            id: &str,
            cmd: &[String],
            timeout: Duration,
        ) -> rk_kubelet::Result<ExecResult> {
            self.inner.exec_sync(id, cmd, timeout).await
        }
        async fn list_sandboxes(&self) -> rk_kubelet::Result<Vec<SandboxInfo>> {
            let sbs = self.inner.list_sandboxes().await?;
            let delay = self.delay;
            tokio::task::spawn_blocking(move || {
                std::thread::sleep(delay);
                sbs
            })
            .await
            .unwrap()
            .pipe_ok()
        }
        async fn list_containers(
            &self,
            pod_uid: Option<&str>,
        ) -> rk_kubelet::Result<Vec<ContainerInfo>> {
            let ctrs = self.inner.list_containers(pod_uid).await?;
            let delay = self.delay;
            tokio::task::spawn_blocking(move || {
                std::thread::sleep(delay);
                ctrs
            })
            .await
            .unwrap()
            .pipe_ok()
        }
        fn take_events(&self) -> Option<tokio::sync::mpsc::Receiver<RuntimeEvent>> {
            self.inner.take_events()
        }
    }

    trait PipeOk: Sized {
        fn pipe_ok(self) -> rk_kubelet::Result<Self> {
            Ok(self)
        }
    }
    impl<T> PipeOk for T {}

    /// R7 finding 1 (P0): under the shipped `max_blocking_threads(16)` cap,
    /// more than 16 concurrent log opens / status checks MUST NOT deadlock
    /// waiting for `PodRuntime`'s inner `spawn_blocking` jobs.
    #[test]
    fn r7_f1_concurrent_log_requests_do_not_deadlock_16_thread_blocking_pool() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(16)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let log_root = dir.path().join("logs");
            let uid = "11111111-1111-1111-1111-111111111111";
            let cdir = log_root.join(format!("default_web_{uid}")).join("app");
            std::fs::create_dir_all(&cdir).unwrap();
            std::fs::write(cdir.join("0.log"), b"2026-01-01T00:00:00Z stdout F hi\n").unwrap();

            let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
            fake.create_sandbox(&SandboxConfig {
                pod_uid: uid.to_owned(),
                name: "web".to_owned(),
                namespace: "default".to_owned(),
                hostname: "web".to_owned(),
                host_network: false,
                share_pid: false,
            })
            .await
            .unwrap();
            let cid = rk_kubelet::runtime::container_id(uid, "app", 0);
            fake.create_container(&ContainerConfig {
                pod_uid: uid.to_owned(),
                pod_name: "web".to_owned(),
                pod_namespace: "default".to_owned(),
                name: "app".to_owned(),
                attempt: 0,
                id: cid.clone(),
                log_path: cdir.join("0.log").display().to_string(),
                ..ContainerConfig::default()
            })
            .await
            .unwrap();
            fake.start_container(&cid).await.unwrap();

            let runtime = Arc::new(BlockingPoolRuntime {
                inner: fake,
                delay: Duration::from_millis(20),
            });
            let pods = test_pod_lookup("default", "web", uid, running_pod_status(&cid));
            let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
                runtime,
                pods,
                log_root,
            });
            let target = ContainerRef {
                pod: PodRef {
                    namespace: "default".to_owned(),
                    name: "web".to_owned(),
                    uid: None,
                },
                container: "app".to_owned(),
            };
            let (_tx, shutdown) = tokio::sync::watch::channel(false);

            // Launch 24 concurrent stream_logs opens (> 16 blocking threads!) + a kubelet blocking job.
            let mut tasks = Vec::new();
            for _ in 0..24 {
                let backend = Arc::clone(&backend);
                let target = target.clone();
                let shutdown = shutdown.clone();
                tasks.push(tokio::spawn(async move {
                    let mut rx = rk_kubelet_streaming::logs::stream_logs(
                        backend,
                        target,
                        rk_kubelet_streaming::logs::LogOptions::default(),
                        Duration::from_millis(50),
                        shutdown,
                        None,
                    )
                    .await
                    .unwrap();
                    let mut out = Vec::new();
                    while let Some(chunk) = rx.recv().await {
                        out.extend_from_slice(&chunk.unwrap());
                    }
                    assert_eq!(out, b"hi\n");
                }));
            }
            let kubelet_progress = tokio::task::spawn_blocking(|| 42u32);

            let res = tokio::time::timeout(Duration::from_secs(4), async {
                for t in tasks {
                    t.await.unwrap();
                }
                assert_eq!(kubelet_progress.await.unwrap(), 42);
            })
            .await;
            assert!(
                res.is_ok(),
                "blocking-pool deadlock: 24 concurrent log opens + kubelet work timed out under max_blocking_threads(16)"
            );
        });
    }

    /// R7 finding 4 (P1): an exited container whose output pipes are still draining
    /// (`logs_drained = false`) MUST keep its active `follow=true` stream open — even
    /// after a successor attempt has already started — and only finish after
    /// `logs_drained = true` delivers every trailing byte.
    #[tokio::test]
    async fn r7_f4_follower_waits_for_logs_drained_even_after_successor_attempt_starts() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("logs");
        let uid = "22222222-2222-2222-2222-222222222222";
        let cdir = log_root.join(format!("default_drain_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        std::fs::write(&log0, b"2026-01-01T00:00:00Z stdout F before-exit\n").unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: "drain".to_owned(),
            namespace: "default".to_owned(),
            hostname: "drain".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "drain".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 0,
            id: cid0.clone(),
            log_path: log0.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid0).await.unwrap();
        fake.hold_log_drain(&cid0);

        let pods = test_pod_lookup("default", "drain", uid, running_pod_status(&cid0));
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods,
            log_root,
        });
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "drain".to_owned(),
                uid: None,
            },
            container: "app".to_owned(),
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                follow: true,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), b"before-exit\n");

        // Attempt 0 exits while its pipe is still draining (`logs_drained = false`), AND
        // successor attempt 1 starts immediately!
        fake.crash(&cid0, 1);
        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "drain".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 1,
            id: cid1.clone(),
            log_path: cdir.join("1.log").display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid1).await.unwrap();

        // Wait longer than `CONTAINER_STATE_CHECK_PERIOD` (1s) so `FollowLiveness`
        // actually probes `resolve_followed_status`: follower MUST still be open
        // (`TryRecvError::Empty`, never `Disconnected`) waiting for attempt 0's pipes
        // to drain!
        tokio::time::sleep(
            rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        )
        .await;
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "follower must remain open (Empty, not Disconnected) while attempt 0's output pipes are still draining"
        );

        // Runtime finishes draining attempt 0's trailing line and marks `logs_drained = true`.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&log0)
            .unwrap()
            .write_all(b"2026-01-01T00:00:01Z stdout F trailing-after-exit\n")
            .unwrap();
        fake.finish_log_drain(&cid0);

        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("follower must end once logs_drained becomes true")
        {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            "trailing-after-exit\n",
            "trailing bytes written between exit and pipe EOF must be delivered"
        );
    }

    /// R8 finding 7 (P1): `kubectl logs --previous -f` MUST honor the previous attempt's
    /// actual `logs_drained` state while a successor container is running, delivering a
    /// trailing write that arrives AFTER the `--previous -f` stream opens.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r8_f7_previous_follow_waits_for_logs_drained_while_successor_runs() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("logs");
        let uid = "33333333-3333-3333-3333-333333333333";
        let cdir = log_root.join(format!("default_prevf_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        let log1 = cdir.join("1.log");
        std::fs::write(&log0, b"2026-01-01T00:00:00Z stdout F prev-before-open\n").unwrap();
        std::fs::write(&log1, b"2026-01-01T00:00:02Z stdout F successor-line\n").unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: "prevf".to_owned(),
            namespace: "default".to_owned(),
            hostname: "prevf".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "prevf".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 0,
            id: cid0.clone(),
            log_path: log0.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid0).await.unwrap();
        fake.hold_log_drain(&cid0);
        // Attempt 0 crashes while its output pipes are still draining (`logs_drained = false`).
        fake.crash(&cid0, 1);

        // Successor attempt 1 is already running.
        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "prevf".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 1,
            id: cid1.clone(),
            log_path: log1.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid1).await.unwrap();

        let status = v1::PodStatus {
            phase: "Running".to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid1}"),
                restart_count: 1,
                state: v1::ContainerState {
                    running: Some(Box::default()),
                    ..v1::ContainerState::default()
                },
                last_state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        container_id: format!("{CONTAINER_ID_PREFIX}{cid0}"),
                        exit_code: 1,
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let pods = test_pod_lookup("default", "prevf", uid, status);
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods,
            log_root,
        });
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "prevf".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                previous: true,
                follow: true,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), b"prev-before-open\n");

        // Wait past `CONTAINER_STATE_CHECK_PERIOD` while attempt 0 is still draining:
        // `--previous -f` MUST stay open (Empty, never Disconnected)!
        tokio::time::sleep(
            rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        )
        .await;
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "--previous -f must stay open while previous attempt's pipes are still draining"
        );

        // Trailing write arrives on attempt 0 AFTER `--previous -f` opened, then drain finishes!
        std::fs::OpenOptions::new()
            .append(true)
            .open(&log0)
            .unwrap()
            .write_all(b"2026-01-01T00:00:01Z stdout F prev-trailing-after-open\n")
            .unwrap();
        fake.finish_log_drain(&cid0);

        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("--previous -f must finish once previous attempt's logs_drained becomes true")
        {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            "prev-trailing-after-open\n",
            "--previous -f must deliver trailing writes before EOF"
        );
    }

    /// R9 P1-3: a protocol v1 runtime peer reports `logs_drained = None` (unknown) when a
    /// container exits. A v2 kubelet MUST NOT treat that exited v1 peer as immediately
    /// drained: while the v1 runtime still holds the log file open (even after a successor
    /// attempt starts!), `follow=true` must stay open, deliver a delayed final write, and
    /// end cleanly once the v1 writer closes the log file.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r9_p1_3_exited_v1_peer_delayed_final_write_never_truncated() {
        use rk_kubelet::runtime::{ContainerConfig, PodRuntime, SandboxConfig, container_id};
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().to_path_buf();
        let uid = "33333333-3333-3333-3333-333333333333";
        let cdir = log_root.join(format!("default_v1peer_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        let mut v1_writer = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log0)
            .unwrap();
        v1_writer
            .write_all(b"2026-01-01T00:00:00Z stdout F v1-before-exit\n")
            .unwrap();
        v1_writer.flush().unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            namespace: "default".to_owned(),
            name: "v1peer".to_owned(),
            hostname: "v1peer".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();
        let cid0 = container_id(uid, "app", 0);
        fake.create_container(&ContainerConfig {
            id: cid0.clone(),
            pod_uid: uid.to_owned(),
            pod_name: "v1peer".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 0,
            log_path: log0.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid0).await.unwrap();
        // Simulate protocol v1 peer: `logs_drained` is `None` (unknown) even after exit.
        fake.set_unknown_log_drain(&cid0);

        let status = v1::PodStatus {
            phase: "Running".to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid0}"),
                state: v1::ContainerState {
                    running: Some(Box::default()),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let pods = test_pod_lookup("default", "v1peer", uid, status);
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods,
            log_root,
        });
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "v1peer".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                follow: true,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), b"v1-before-exit\n");

        // v1 runtime reports attempt 0 Exited (`logs_drained = None`) while `v1_writer`
        // STILL holds `0.log` open for a delayed final write, AND attempt 1 starts!
        fake.crash(&cid0, 1);
        let cid1 = container_id(uid, "app", 1);
        let log1 = cdir.join("1.log");
        fake.create_container(&ContainerConfig {
            id: cid1.clone(),
            pod_uid: uid.to_owned(),
            pod_name: "v1peer".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 1,
            log_path: log1.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid1).await.unwrap();

        // Wait past `CONTAINER_STATE_CHECK_PERIOD`: follower MUST stay open because
        // `v1_writer` still holds `0.log` open (`WriterProbe::Active`)!
        tokio::time::sleep(
            rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        )
        .await;
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "exited v1 peer with active log writer must keep follow stream open"
        );

        // Delayed final write arrives from exited v1 peer, then v1 runtime closes `0.log`!
        v1_writer
            .write_all(b"2026-01-01T00:00:01Z stdout F v1-delayed-final-line\n")
            .unwrap();
        v1_writer.flush().unwrap();
        drop(v1_writer);

        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("v1 follow stream must finish cleanly once log writer closes")
        {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            "v1-delayed-final-line\n",
            "exited v1 peer delayed final write must never be truncated"
        );
    }

    /// R7 finding 6 (P1): `validate_container_log_status` matches upstream
    /// `pkg/kubelet/kubelet_pods.go:1559-1619` across first & subsequent CrashLoopBackOff.
    #[test]
    fn r7_f6_validate_container_log_status_matches_upstream_crashloopbackoff() {
        let backoff = v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: "rustkube://k1-0".to_owned(),
                state: v1::ContainerState {
                    waiting: Some(Box::new(v1::ContainerStateWaiting {
                        reason: "CrashLoopBackOff".to_owned(),
                        message: "back-off".to_owned(),
                    })),
                    ..v1::ContainerState::default()
                },
                last_state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        container_id: "rustkube://k1-0".to_owned(),
                        exit_code: 1,
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        assert_eq!(
            validate_container_log_status("p", &backoff, "app", true).unwrap(),
            "rustkube://k1-0"
        );
        assert_eq!(
            validate_container_log_status("p", &backoff, "app", false).unwrap(),
            "rustkube://k1-0"
        );

        let creating = v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                state: v1::ContainerState {
                    waiting: Some(Box::new(v1::ContainerStateWaiting {
                        reason: "ContainerCreating".to_owned(),
                        ..v1::ContainerStateWaiting::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        assert_eq!(
            validate_container_log_status("p", &creating, "app", true)
                .unwrap_err()
                .kind(),
            ErrorKind::BadRequest
        );
        assert_eq!(
            validate_container_log_status("p", &creating, "app", false)
                .unwrap_err()
                .kind(),
            ErrorKind::BadRequest
        );
    }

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

    #[tokio::test]
    async fn port_forward_resolve_pins_pod_uid_and_rejects_recreated_pod() {
        let dir = tempfile::tempdir().unwrap();
        let uid1 = "11111111-1111-1111-1111-111111111111";
        let uid2 = "22222222-2222-2222-2222-222222222222";
        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid1.to_owned(),
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            hostname: "web".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();

        let pods = test_pod_lookup("default", "web", uid1, v1::PodStatus::default());
        let backend = NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods,
            log_root: dir.path().to_path_buf(),
        };

        // Missing pod -> NotFound("pod does not exist").
        let missing = PodRef {
            namespace: "default".to_owned(),
            name: "nope".to_owned(),
            uid: None,
        };
        let err = backend
            .resolve_port_forward_pod(&missing)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.message(), "pod does not exist");

        // Wrong UID -> NotFound("pod not found").
        let wrong_uid = PodRef {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: Some(uid2.to_owned()),
        };
        let err = backend
            .resolve_port_forward_pod(&wrong_uid)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.message(), "pod not found");

        // Unpinned request resolves and pins uid1 + sandbox_id.
        let unpinned = PodRef {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: None,
        };
        let pinned_target = backend
            .resolve_port_forward_target(&unpinned)
            .await
            .unwrap();
        assert_eq!(pinned_target.pod.uid.as_deref(), Some(uid1));
        assert!(pinned_target.sandbox_id.is_some());

        // P1-1: Replacing the sandbox while RETAINING the same Pod UID must
        // reject new streams on the earlier pinned session (`kuberuntime_sandbox.go:355`).
        fake.remove_sandbox(uid1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid1.to_owned(),
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            hostname: "web".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();
        let err = backend
            .resolve_sandbox(&pinned_target.pod, pinned_target.sandbox_id.as_deref())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(err.message().contains("replaced"), "{}", err.message());

        // P1-7: Known pod in kubelet view with NO ready sandbox in runtime
        // returns Internal (HTTP 500, matching `kubelet_pods.go:2899` +
        // `kuberuntime_sandbox.go:352`), not 404.
        fake.remove_sandbox(uid1).await.unwrap();
        let err = backend
            .resolve_port_forward_target(&unpinned)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(
            err.message().contains("failed to find sandboxID"),
            "{}",
            err.message()
        );

        // After recreation to uid2 (even with uid2's sandbox ready), the pinned
        // PodRef from the earlier session is rejected with "pod not found".
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid2.to_owned(),
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            hostname: "web".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();
        let backend2 = NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods: test_pod_lookup("default", "web", uid2, v1::PodStatus::default()),
            log_root: dir.path().to_path_buf(),
        };
        let err = backend2
            .sandbox_netns(&pinned_target.pod)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.message(), "pod not found");
    }

    #[test]
    fn live_cgroup_stats_source_reads_real_cgroup_v2_pod_and_node_metrics() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("rk-managed-1");
        let pod_dir = parent.join("pod-uid-metrics");
        let ctr_dir = pod_dir.join("ctr-cid-1");
        std::fs::create_dir_all(&ctr_dir).unwrap();
        // Node root stats
        std::fs::write(root.path().join("cpu.stat"), "usage_usec 2500000\n").unwrap();
        std::fs::write(root.path().join("memory.current"), "4096000\n").unwrap();
        std::fs::write(root.path().join("memory.stat"), "inactive_file 1024000\n").unwrap();
        // Pod stats
        std::fs::write(pod_dir.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
        std::fs::write(pod_dir.join("memory.current"), "2048000\n").unwrap();
        std::fs::write(pod_dir.join("memory.stat"), "inactive_file 512000\n").unwrap();
        // Container stats
        std::fs::write(ctr_dir.join("cpu.stat"), "usage_usec 1200000\n").unwrap();
        std::fs::write(ctr_dir.join("memory.current"), "1024000\n").unwrap();
        std::fs::write(ctr_dir.join("memory.stat"), "inactive_file 256000\n").unwrap();

        let pods = test_pod_lookup("default", "web", "uid-metrics", running_pod_status("cid-1"));
        let src = LiveCgroupStatsSource::new(root.path().to_path_buf(), Some(parent), pods);
        let snap = src.snapshot();
        assert!(!snap.scrape_error);
        assert_eq!(snap.node_memory_working_set_bytes, Some(3_072_000));
        assert_eq!(snap.pods.len(), 1);
        assert_eq!(snap.pods[0].memory_working_set_bytes, Some(1_536_000));
        assert_eq!(snap.containers.len(), 1);
        assert_eq!(snap.containers[0].container, "app");
        assert_eq!(snap.containers[0].memory_working_set_bytes, Some(768_000));
    }
}
