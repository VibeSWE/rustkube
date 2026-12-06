//! The node's kubelet HTTPS endpoint and the API server's way to it, as far as
//! this server serves them: **container logs** (`kubectl logs [-f]`).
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
//! ```
//!
//! * **One subresource.** Only `pods/log` is routed to the node proxy and only
//!   `pods/log` is added to discovery
//!   ([`rk_apiserver::catalog::ApiCatalog::set_connect_subresource`]). The kubelet
//!   endpoint answers `/exec`, `/attach` and `/portForward` with an error
//!   ([`NodeLogBackend`] has no process or network access to containers), and
//!   the API server does not route `pods/exec|attach|portforward|proxy`,
//!   `services/proxy` or `nodes/proxy` (they stay `404`, and unlisted).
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
use std::path::PathBuf;
use std::sync::Arc;

use rk_api_core::core_v1 as v1;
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
    ProcessIo, StreamRequest, StreamingBackend,
};
use rk_kubelet_streaming::server::TlsMaterial;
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
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime,
            pods,
            log_root,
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

/// Extracts and verifies the container restart attempt from a kubelet-issued
/// container ID (`k<fnv1a64(pod_uid, container)>-<attempt>`).
fn verified_attempt_from_cid(pod_uid: &str, container: &str, raw_cid: &str) -> Option<u32> {
    let (_, suffix) = raw_cid.rsplit_once('-')?;
    let attempt = suffix.parse::<u32>().ok()?;
    (rk_kubelet::runtime::container_id(pod_uid, container, attempt) == raw_cid).then_some(attempt)
}

/// [`StreamingBackend`] of the in-process kubelet: container logs under the
/// kubelet's log root, resolved asynchronously from the kubelet's Pod/status
/// view and the runtime's container records (falling back safely to confined
/// CRI log files on disk when a completed pod's runtime record is gone).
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
    /// 3. Locate that exact container attempt in the runtime (live or retained
    ///    exited record), reporting `AttemptState::Terminated` only once
    ///    `logs_drained` is true.
    /// 4. If the runtime no longer holds the sandbox/container record (e.g. after
    ///    eviction or runtime restart), verify the confined regular file
    ///    `<log_root>/<ns>_<pod>_<uid>/<container>/<attempt>.log` on disk
    ///    (never following symlinks, verifying `(pod_uid, container, attempt)`
    ///    and supporting `previous=true` via `<attempt-1>.log`), returning `404`
    ///    only when neither a runtime record nor a log file exists.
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
        let pod_dir = format!("{}_{}_{pod_uid}", pod_ref.namespace, pod_ref.name);
        let full_cid = match validate_container_log_status(
            &pod_ref.name,
            &pod_status,
            &target.container,
            previous,
        ) {
            Ok(cid) => cid,
            Err(status_err) if previous => {
                if let Some(prev_target) = self
                    .fallback_previous_disk_log(&pod_status, &pod_uid, &pod_dir, &target.container)
                    .await?
                {
                    return Ok(prev_target);
                }
                return Err(status_err);
            }
            Err(e) => return Err(e),
        };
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
        if has_sandbox {
            if let Some(container) = self
                .runtime
                .list_containers(Some(&pod_uid))
                .await
                .map_err(runtime_unavailable)?
                .into_iter()
                .find(|c| c.id == raw_cid && c.name == target.container)
            {
                // Use `previous` ONLY to select the previous attempt, then apply THAT attempt's
                // actual drain/termination state:
                // - `(Exited, Some(true))`  => `Terminated` (runtime confirmed output pipes drained)
                // - `(Exited, None)`        => `ExitedDrainUnknown` (protocol v1 peer: never assume
                //                              pipes drained; follower must confirm zero active writers)
                // - everything else         => `Running`
                let attempt_state = attempt_state_from_container(&container);
                return Ok(ConfinedLogTarget::cri(
                    self.log_root.clone(),
                    pod_dir,
                    target.container.clone(),
                    format!("{}.log", container.attempt),
                )?
                .with_attempt_state(attempt_state));
            }
        }

        let Some(attempt) = verified_attempt_from_cid(&pod_uid, &target.container, raw_cid) else {
            return Err(BackendError::not_found(format!(
                "container {:?} ({raw_cid}) in pod {}/{} not found in runtime",
                target.container, pod_ref.namespace, pod_ref.name
            )));
        };
        self.verify_disk_log_target(pod_dir, &target.container, attempt, pod_ref, raw_cid)
            .await
    }

    async fn verify_disk_log_target(
        &self,
        pod_dir: String,
        container: &str,
        attempt: u32,
        pod_ref: &PodRef,
        raw_cid: &str,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let confined = ConfinedLogTarget::cri(
            self.log_root.clone(),
            pod_dir,
            container.to_owned(),
            format!("{attempt}.log"),
        )?
        .with_attempt_state(AttemptState::Terminated);
        let check = confined.clone();
        let verified = tokio::task::spawn_blocking(move || check.verify_regular_file())
            .await
            .map_err(|e| BackendError::internal(format!("verify log target task failed: {e}")))?;
        match verified {
            Ok(()) => Ok(confined),
            Err(e) if e.kind() == ErrorKind::NotFound => Err(BackendError::not_found(format!(
                "container {container:?} ({raw_cid}) in pod {}/{} not found in runtime or log root",
                pod_ref.namespace, pod_ref.name
            ))),
            Err(e) => Err(e),
        }
    }

    async fn fallback_previous_disk_log(
        &self,
        pod_status: &v1::PodStatus,
        pod_uid: &str,
        pod_dir: &str,
        container: &str,
    ) -> Result<Option<ConfinedLogTarget>, BackendError> {
        let Some(cs) = pod_status
            .container_statuses
            .iter()
            .chain(pod_status.init_container_statuses.iter())
            .chain(pod_status.ephemeral_container_statuses.iter())
            .find(|cs| cs.name == container)
        else {
            return Ok(None);
        };
        let current_cid = cs
            .state
            .terminated
            .as_deref()
            .map(|t| t.container_id.as_str())
            .filter(|id| !id.is_empty())
            .or_else(|| (!cs.container_id.is_empty()).then_some(cs.container_id.as_str()));
        let Some(full_cid) = current_cid else {
            return Ok(None);
        };
        let raw_cid = full_cid
            .strip_prefix(CONTAINER_ID_PREFIX)
            .unwrap_or(full_cid);
        let Some(prev_attempt) =
            verified_attempt_from_cid(pod_uid, container, raw_cid).and_then(|n| n.checked_sub(1))
        else {
            return Ok(None);
        };
        let confined = ConfinedLogTarget::cri(
            self.log_root.clone(),
            pod_dir.to_owned(),
            container.to_owned(),
            format!("{prev_attempt}.log"),
        )?
        .with_attempt_state(AttemptState::Terminated);
        let check = confined.clone();
        let verified = tokio::task::spawn_blocking(move || check.verify_regular_file())
            .await
            .map_err(|e| BackendError::internal(format!("verify log target task failed: {e}")))?;
        match verified {
            Ok(()) => Ok(Some(confined)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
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

    fn dial<'a>(
        &'a self,
        _pod: &'a PodRef,
        _port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async { Err(not_served("port-forward")) })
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

    fn terminated_pod_status(
        phase: &str,
        cid: &str,
        exit_code: i32,
        prev_cid: Option<&str>,
    ) -> v1::PodStatus {
        v1::PodStatus {
            phase: phase.to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid}"),
                restart_count: i32::from(prev_cid.is_some()),
                state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        container_id: format!("{CONTAINER_ID_PREFIX}{cid}"),
                        exit_code,
                        reason: if exit_code == 0 {
                            "Completed".to_owned()
                        } else {
                            "Error".to_owned()
                        },
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                last_state: prev_cid.map_or_else(v1::ContainerState::default, |prev| {
                    v1::ContainerState {
                        terminated: Some(Box::new(v1::ContainerStateTerminated {
                            container_id: format!("{CONTAINER_ID_PREFIX}{prev}"),
                            exit_code: 1,
                            reason: "Error".to_owned(),
                            ..v1::ContainerStateTerminated::default()
                        })),
                        ..v1::ContainerState::default()
                    }
                }),
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        }
    }

    async fn read_all_logs(
        backend: Arc<dyn StreamingBackend>,
        target: ContainerRef,
        previous: bool,
    ) -> Result<String, BackendError> {
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                previous,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await?;
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk.unwrap());
        }
        Ok(String::from_utf8(out).unwrap())
    }

    /// C.1: Completed (`Succeeded` and `Failed`) pods serve logs from retained
    /// stopped-sandbox/exited-container records AND via confined disk fallback
    /// after runtime record eviction, including `previous=true` (`<n-1>.log`),
    /// returning 404 only when neither runtime record nor disk log exists.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c1_completed_pod_logs_retained_record_and_disk_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("logs");
        let uid = "44444444-4444-4444-4444-444444444444";
        let cdir = log_root.join(format!("default_job_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        let log1 = cdir.join("1.log");
        std::fs::write(&log0, b"2026-01-01T00:00:00Z stdout F attempt-0-failed\n").unwrap();
        std::fs::write(
            &log1,
            b"2026-01-01T00:00:05Z stdout F attempt-1-succeeded\n",
        )
        .unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: "job".to_owned(),
            namespace: "default".to_owned(),
            hostname: "job".to_owned(),
            host_network: false,
            share_pid: false,
        })
        .await
        .unwrap();
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        for (attempt, cid, path) in [(0u32, &cid0, &log0), (1u32, &cid1, &log1)] {
            fake.create_container(&ContainerConfig {
                pod_uid: uid.to_owned(),
                pod_name: "job".to_owned(),
                pod_namespace: "default".to_owned(),
                name: "app".to_owned(),
                attempt,
                id: cid.clone(),
                log_path: path.display().to_string(),
                ..ContainerConfig::default()
            })
            .await
            .unwrap();
            fake.start_container(cid).await.unwrap();
            fake.crash(cid, i32::from(attempt == 0));
        }
        // Stop sandbox (retaining stopped sandbox & exited container records).
        fake.stop_sandbox(uid, Duration::ZERO).await.unwrap();

        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "job".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };

        // 1. Served from retained exited container record.
        let pods = test_pod_lookup(
            "default",
            "job",
            uid,
            terminated_pod_status("Succeeded", &cid1, 0, Some(&cid0)),
        );
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods,
            log_root: log_root.clone(),
        });
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), false)
                .await
                .unwrap(),
            "attempt-1-succeeded\n"
        );
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), true)
                .await
                .unwrap(),
            "attempt-0-failed\n"
        );

        // 2. Evict sandbox & container records (e.g. runtime restart): disk fallback serves both.
        fake.remove_sandbox(uid).await.unwrap();
        assert!(fake.sandbox_uids().is_empty());
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), false)
                .await
                .unwrap(),
            "attempt-1-succeeded\n"
        );
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), true)
                .await
                .unwrap(),
            "attempt-0-failed\n"
        );

        // 3. Even if `lastState.terminated` is absent, `previous=true` falls back to `<n-1>.log`.
        let pods_no_last = test_pod_lookup(
            "default",
            "job",
            uid,
            terminated_pod_status("Failed", &cid1, 1, None),
        );
        let backend_no_last: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods: pods_no_last,
            log_root: log_root.clone(),
        });
        assert_eq!(
            read_all_logs(Arc::clone(&backend_no_last), target.clone(), true)
                .await
                .unwrap(),
            "attempt-0-failed\n"
        );

        // 4. Delete log files on disk -> now returns 404 NotFound (neither record nor file exists).
        std::fs::remove_file(&log1).unwrap();
        let err = read_all_logs(Arc::clone(&backend), target.clone(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound, "expected 404, got {err:?}");
    }

    /// C.1 security: disk log fallback MUST reject symlinks at pod_dir, container,
    /// leaf log file, and log_root (never leaking files outside `log_root`).
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c1_disk_log_fallback_rejects_symlink_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("secret.log");
        std::fs::write(&outside, b"2026-01-01T00:00:00Z stdout F TOP-SECRET\n").unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        let uid = "55555555-5555-5555-5555-555555555555";
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "sym".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };

        // Case A: leaf `0.log` is a symlink to outside secret.
        let root_a = dir.path().join("logs-a");
        let cdir_a = root_a.join(format!("default_sym_{uid}")).join("app");
        std::fs::create_dir_all(&cdir_a).unwrap();
        std::os::unix::fs::symlink(&outside, cdir_a.join("0.log")).unwrap();
        let backend_a: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods: test_pod_lookup(
                "default",
                "sym",
                uid,
                terminated_pod_status("Succeeded", &cid0, 0, None),
            ),
            log_root: root_a,
        });
        let err = read_all_logs(backend_a, target.clone(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest, "leaf symlink: {err:?}");

        // Case B: `<container>` dir is a symlink to outside dir.
        let root_b = dir.path().join("logs-b");
        let pdir_b = root_b.join(format!("default_sym_{uid}"));
        let outside_dir = dir.path().join("outside-dir");
        std::fs::create_dir_all(&pdir_b).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(
            outside_dir.join("0.log"),
            b"2026-01-01T00:00:00Z stdout F SECRET-DIR\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_dir, pdir_b.join("app")).unwrap();
        let backend_b: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods: test_pod_lookup(
                "default",
                "sym",
                uid,
                terminated_pod_status("Succeeded", &cid0, 0, None),
            ),
            log_root: root_b,
        });
        let err = read_all_logs(backend_b, target.clone(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest, "dir symlink: {err:?}");

        // Case C: `<pod_dir>` is a symlink.
        let root_c = dir.path().join("logs-c");
        let outside_pod = dir.path().join("outside-pod");
        std::fs::create_dir_all(&root_c).unwrap();
        std::fs::create_dir_all(outside_pod.join("app")).unwrap();
        std::fs::write(
            outside_pod.join("app/0.log"),
            b"2026-01-01T00:00:00Z stdout F SECRET-POD\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_pod, root_c.join(format!("default_sym_{uid}")))
            .unwrap();
        let backend_c: Arc<dyn StreamingBackend> = Arc::new(NodeLogBackend {
            runtime: Arc::clone(&fake),
            pods: test_pod_lookup(
                "default",
                "sym",
                uid,
                terminated_pod_status("Succeeded", &cid0, 0, None),
            ),
            log_root: root_c,
        });
        let err = read_all_logs(backend_c, target, false).await.unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::BadRequest,
            "pod_dir symlink: {err:?}"
        );
    }
}
