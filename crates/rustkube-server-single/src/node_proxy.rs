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
//!      authz: nodes/proxy on this node through the same live RBAC (audited)
//!      /containerLogs  /exec  /attach  /portForward  /healthz  /metrics/resource
//!      └─ crate::node_stream::NodeStreamingBackend (runtime seam)
//!  pods/proxy, services/proxy: dialed directly at the pod / endpoint address
//! ```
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
//! * **Never insecure.** The kubelet client trusts exactly the cluster CA; a
//!   kubelet presenting any other certificate (self-signed, another CA, wrong
//!   SAN) fails the handshake and the request is a `502` before a byte of it is
//!   sent ([`rk_apiserver::node_proxy::tls`]). `https:` pod / service / node
//!   backends of `*/proxy` are verified the same way against the cluster CA plus
//!   the optional `--proxy-backend-ca` bundle ([`backend_ca`]).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use rk_apiserver::{
    Authenticator, Authorizer, AuthzAttributes, Credentials as ApiCredentials, Decision,
    KubeletClientConfig, NodeProxy, NodeProxyConfig,
};
use rk_client_api::Identity;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet::status::CONTAINER_ID_PREFIX;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, Credentials as KubeletCredentials, KubeletAuthenticator, KubeletAuthorizer,
    is_unauthenticated_identity,
};
use rk_kubelet_streaming::backend::BoxFuture;
use rk_kubelet_streaming::server::TlsMaterial;
use rk_kubelet_streaming::stats::{
    CgroupV2StatsSource, ContainerCgroupEntry, PodCgroupEntry, ResourceSnapshot,
    ResourceStatsSource,
};
use rk_kubelet_streaming::{KubeletServer, StreamingBackend};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

use crate::authz::USER_APISERVER_KUBELET_CLIENT;
use crate::config::ServerConfig;
use crate::error::{ServerError, err_kubelet, err_server};
use crate::node_stream::{NodeRuntime, NodeStreamingBackend};
use crate::pki::ClusterPki;

/// `--kubelet-preferred-address-types` as kubeadm sets it: the node's IP
/// first. A Node's `Hostname` is its name, which need not resolve anywhere.
const KUBELET_ADDRESS_TYPES: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];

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
/// (no `system:masters` group, authorized through RBAC). `https:` backends of
/// `pods|services|nodes/proxy` are verified against [`backend_ca`].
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
        ..NodeProxyConfig::default()
    })
    .map_err(|e| err_server(format!("build kubelet client: {e}")))?;
    Ok(Arc::new(proxy))
}

/// Trust anchors of `https:` proxy backends (pods, services, non-kubelet node
/// ports): the cluster CA — which signs in-cluster serving certificates — plus
/// every certificate of the optional PEM bundle at `extra`
/// (`--proxy-backend-ca`). Backend certificates are always verified (chain and
/// the dialed IP / DNS name), never skipped.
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
    /// The reserved socket (`None`: no endpoint, see [`reserve`]).
    listener: Option<TcpListener>,
    /// Serving certificate + client CA.
    tls: TlsMaterial,
    /// The server's live authenticator chain (mTLS X.509 + bound SA JWT tokens).
    authn: Arc<dyn Authenticator>,
    /// The server's live authorizer (RBAC behind `system:masters` and the
    /// Node authorizer, audited).
    authz: Arc<dyn Authorizer>,
}

impl core::fmt::Debug for KubeletEndpointSetup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletEndpointSetup")
            .field("listener", &self.listener)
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

    /// The port the endpoint will listen on (published with the Node).
    pub(crate) fn port(&self) -> Option<u16> {
        reserved_port(self.listener.as_ref())
    }

    /// Starts serving on the reserved socket, reaching containers through
    /// `runtime`, resolving pod/container log status via `pods`, and reading
    /// CRI logs under `log_root`.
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
        let Some(listener) = self.listener else {
            return Ok(KubeletEndpoint(None));
        };
        let authn: Arc<dyn KubeletAuthenticator> = Arc::new(ClusterKubeletAuthn(self.authn));
        let authz: Arc<dyn KubeletAuthorizer> = Arc::new(NodeSubresourceAuthz(self.authz));
        let stats: Arc<dyn ResourceStatsSource> = Arc::new(LiveCgroupStatsSource::new(
            PathBuf::from("/sys/fs/cgroup"),
            config.rt_pod_cgroup_parent.clone(),
            pods.clone(),
        ));
        let backend: Arc<dyn StreamingBackend> =
            Arc::new(NodeStreamingBackend::with_pods(runtime, pods, log_root));
        let handle = KubeletServer::new(&config.node_name, self.tls, authn, authz, backend)
            .map_err(|e| err_kubelet(format!("kubelet endpoint TLS: {e}")))?
            .with_stats(stats)
            // The Node does not declare `ExtendWebSocketsToKubelet`: the API
            // server speaks SPDY/3.1 to this endpoint and terminates WebSocket
            // clients itself, exactly like upstream's default.
            .with_websockets_enabled(false)
            .serve_on(listener)
            .map_err(|e| err_kubelet(format!("serve kubelet endpoint: {e}")))?;
        Ok(KubeletEndpoint(Some(handle)))
    }
}

/// The running kubelet endpoint (or none, see [`reserve`]).
#[derive(Debug)]
pub(crate) struct KubeletEndpoint(Option<rk_kubelet_streaming::ServerHandle>);

impl KubeletEndpoint {
    /// Where it listens.
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        self.0
            .as_ref()
            .map(rk_kubelet_streaming::ServerHandle::local_addr)
    }

    /// Stops accepting and ends every stream (a log follow ends with EOF,
    /// upgraded sessions are closed).
    pub(crate) async fn shutdown(mut self) {
        if let Some(handle) = self.0.take() {
            handle.shutdown().await;
        }
    }
}

impl Drop for KubeletEndpoint {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::core_v1 as v1;
    use rk_api_meta::ObjectMeta;

    #[test]
    fn live_cgroup_stats_source_reads_real_cgroup_v2_pod_and_node_metrics() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("rk-managed-1");
        let pod_dir = parent.join("pod-uid-metrics");
        let ctr_dir = pod_dir.join("ctr-cid-1");
        std::fs::create_dir_all(&ctr_dir).unwrap();
        std::fs::write(root.path().join("cpu.stat"), "usage_usec 2500000\n").unwrap();
        std::fs::write(root.path().join("memory.current"), "4096000\n").unwrap();
        std::fs::write(root.path().join("memory.stat"), "inactive_file 1024000\n").unwrap();
        std::fs::write(pod_dir.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
        std::fs::write(pod_dir.join("memory.current"), "2048000\n").unwrap();
        std::fs::write(pod_dir.join("memory.stat"), "inactive_file 512000\n").unwrap();
        std::fs::write(ctr_dir.join("cpu.stat"), "usage_usec 1200000\n").unwrap();
        std::fs::write(ctr_dir.join("memory.current"), "1024000\n").unwrap();
        std::fs::write(ctr_dir.join("memory.stat"), "inactive_file 256000\n").unwrap();

        let status = v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}cid-1"),
                state: v1::ContainerState {
                    running: Some(Box::new(v1::ContainerStateRunning::default())),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let pod = v1::Pod {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "web".to_owned(),
                uid: "uid-metrics".to_owned(),
                ..ObjectMeta::default()
            },
            status,
            ..v1::Pod::default()
        };
        let pods = KubeletPodLookup::from_pods(vec![pod]);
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
