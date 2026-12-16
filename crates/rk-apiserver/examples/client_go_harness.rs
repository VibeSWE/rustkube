//! Self-contained live `rk-apiserver` harness for the `tools/client-go-core`
//! Go `client-go` compatibility suite (`test-client-go-core`).
//!
//! Launches a real [`rk_apiserver::ApiServer`] over ephemeral localhost HTTPS
//! (HTTP/2 ALPN `h2` / `http/1.1`) backed by [`rk_mvcc_cacher::MvccCacher`] and
//! [`rk_authn::AuthenticatorChain`] (mTLS X.509 client certificates plus a
//! constant-time bootstrap bearer token; anonymous requests are rejected with
//! `401 Unauthorized`).
//!
//! Writes a stock `kubectl`-compatible admin kubeconfig (`CN=rustkube-admin`,
//! `O=system:masters`) to `--kubeconfig <path>`, prints a single flushed
//! `READY {...}` JSON line to stdout once serving, and exposes a separate
//! localhost admin control listener (`POST /compact`, `GET /stats`,
//! `POST /shutdown`) so `client-go` tests can deterministically trigger
//! compaction (`410 Gone` relist recovery) and clean shutdown.
//!
//! `RK_HARNESS_CRDS=1` additionally serves CustomResourceDefinitions and
//! their custom resources (`tools/kubectl-crd`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::future::Future;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use rk_admission::AdmissionChain;
use rk_api_admissionregistration::{MutatingWebhookConfiguration, ValidatingWebhookConfiguration};
use rk_api_apiextensions::CustomResourceDefinition;
use rk_api_core::{
    Binding, ContainerState, ContainerStateRunning, ContainerStatus, DaemonEndpoint, Event,
    EventSource, Namespace, Node, NodeAddress, NodeCondition, NodeDaemonEndpoints, ObjectReference,
    Pod, PodCondition, PodIP, ServiceAccount,
};
use rk_api_meta::{DeleteOptions, ObjectMeta, Preconditions, Quantity, Time};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use rk_apiserver::catalog::{group_priority, storage_version_hash};
use rk_apiserver::{
    AggregationConfig, ApiPipeline, ApiResult, ApiServer, Authorizer, AuthzAttributes,
    ChainAuthenticator, ClientIdentity, Decision, KUBELET_WEBSOCKETS_FEATURE, KubeletClientConfig,
    ListParams, LoopbackClient, NodeProxy, NodeProxyConfig, ObservedImpersonation, ObservedRequest,
    ObservedUpgrade, PipelineConfig, ResourceInfo, TlsConfig, UpdateMode, VersionInfo, WatchItem,
    WatchParams, WebhookOptions, WriteOpts,
};
use rk_authn::{
    AdminKubeconfig, AdminKubeconfigOptions, AuthenticatorChain, BootstrapToken,
    BootstrapTokenAuthenticator, CaBootstrapConfig, CaBundle, ClusterCa, InMemoryBoundObjectStore,
    LeafCertSpec, ServiceAccountTokenAuthenticator, SignedCertificate, SigningKey, SigningKeyRing,
    SystemClock, X509Authenticator, encode_pem,
};
use rk_authz::{
    Attributes, Authorizer as _, AuthorizerChain, AuthorizerResult, AuthzRequest,
    Decision as RbacDecision, PrivilegedGroups, RbacAuthorizer, RbacObjectCache, ResourceAttrs,
    RuleResolution, SnapshotStore, Subject, Target, UserInfo, bootstrap,
};
use rk_client_api::{ContentFormat, Identity, RequestContext};
use rk_controller_manager::{
    ControllerManager, ControllerManagerConfig, ControllerName, ResourceInfo as CtrlResourceInfo,
    ResourceRegistry,
};
use rk_kubelet_streaming::auth::{AuthzAdapter, ChainAuthenticator as KubeletAuthn};
use rk_kubelet_streaming::backend::{BoxFuture, locate_cri_log_at_least, locate_cri_log_confined};
use rk_kubelet_streaming::{
    AttemptState, BackendError, ConfinedLogTarget, ContainerRef, KubeletServer,
    ObservedKubeletUpgrade, PodRef, ProcessIo, ProcessStdio, ServerLimits, StreamRequest,
    StreamingBackend, TlsMaterial,
};
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use rk_store_api::KvStore as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

const BOOTSTRAP_ID: &str = "rktest";
const BOOTSTRAP_SECRET: &str = "0123456789abcdef";
const SA_TOKEN_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";
const MAX_OBSERVED_BYTES: usize = 384 * 1024;
const MAX_OBSERVED_REQUESTS: usize =
    (MAX_OBSERVED_BYTES / 2) / core::mem::size_of::<ObservedRequest>();
const MAX_RING_SLOT_BYTES: usize = MAX_OBSERVED_REQUESTS * core::mem::size_of::<ObservedRequest>();
const _: () = assert!(MAX_OBSERVED_REQUESTS > 0);
const _: () = assert!(MAX_RING_SLOT_BYTES <= MAX_OBSERVED_BYTES / 2);
const MAX_KUBELET_OBSERVED_REQUESTS: usize =
    (MAX_OBSERVED_BYTES / 2) / core::mem::size_of::<ObservedKubeletUpgrade>();
const _: () = assert!(MAX_KUBELET_OBSERVED_REQUESTS > 0);
const _: () = assert!(
    MAX_KUBELET_OBSERVED_REQUESTS * core::mem::size_of::<ObservedKubeletUpgrade>()
        <= MAX_OBSERVED_BYTES / 2
);
const DEMO_GROUP: &str = "discovery-demo.rustkube.dev";

struct RequestRing {
    entries: VecDeque<ObservedRequest>,
    retained_payload_bytes: usize,
}

impl RequestRing {
    fn new() -> Self {
        let entries = VecDeque::with_capacity(MAX_OBSERVED_REQUESTS);
        let slot_bytes = entries
            .capacity()
            .saturating_mul(core::mem::size_of::<ObservedRequest>());
        assert!(
            slot_bytes < MAX_OBSERVED_BYTES,
            "RequestRing backing slots ({slot_bytes} B) exceeded budget ({MAX_OBSERVED_BYTES} B)"
        );
        Self {
            entries,
            retained_payload_bytes: 0,
        }
    }

    fn slot_bytes(&self) -> usize {
        self.entries
            .capacity()
            .saturating_mul(core::mem::size_of::<ObservedRequest>())
    }

    fn total_bytes(&self) -> usize {
        self.slot_bytes()
            .saturating_add(self.retained_payload_bytes)
    }

    fn payload_bytes(rec: &ObservedRequest) -> usize {
        let imp_bytes = rec.impersonation.as_ref().map_or(0, |imp| {
            core::mem::size_of::<ObservedImpersonation>()
                + imp.user.capacity()
                + imp.uid.capacity()
                + imp.groups.capacity() * core::mem::size_of::<String>()
                + imp.groups.iter().map(String::capacity).sum::<usize>()
        });
        let upg_bytes = rec.upgrade.as_ref().map_or(0, |upg| {
            core::mem::size_of::<ObservedUpgrade>()
                + upg.request_upgrade.capacity()
                + upg.response_upgrade.capacity()
                + upg.protocol.capacity()
        });
        rec.method.capacity()
            + rec.target.capacity()
            + rec.accept.capacity()
            + rec.if_none_match.capacity()
            + rec.accept_encoding.capacity()
            + rec.request_content_type.capacity()
            + rec.content_type.capacity()
            + rec.etag.capacity()
            + rec.content_encoding.capacity()
            + rec.cache_control.capacity()
            + imp_bytes
            + upg_bytes
    }

    fn push(&mut self, rec: ObservedRequest) {
        let payload = Self::payload_bytes(&rec);
        let payload_budget = MAX_OBSERVED_BYTES.saturating_sub(self.slot_bytes());
        if payload > payload_budget {
            self.clear();
            return;
        }
        while self.entries.len() >= MAX_OBSERVED_REQUESTS
            || self.retained_payload_bytes.saturating_add(payload) > payload_budget
        {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.retained_payload_bytes = self
                .retained_payload_bytes
                .saturating_sub(Self::payload_bytes(&old));
        }
        self.retained_payload_bytes = self.retained_payload_bytes.saturating_add(payload);
        self.entries.push_back(rec);
        assert!(
            self.total_bytes() <= MAX_OBSERVED_BYTES,
            "RequestRing total bytes ({}) exceeded budget ({MAX_OBSERVED_BYTES} B)",
            self.total_bytes()
        );
    }

    fn snapshot(&self) -> Vec<ObservedRequest> {
        self.entries.iter().cloned().collect()
    }

    fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        if self.entries.capacity() > MAX_OBSERVED_REQUESTS {
            self.entries = VecDeque::with_capacity(MAX_OBSERVED_REQUESTS);
        }
        self.retained_payload_bytes = 0;
        n
    }
}

type RequestLog = Arc<Mutex<RequestRing>>;

struct KubeletRequestRing {
    entries: VecDeque<ObservedKubeletUpgrade>,
    retained_payload_bytes: usize,
}

impl KubeletRequestRing {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_KUBELET_OBSERVED_REQUESTS),
            retained_payload_bytes: 0,
        }
    }

    fn slot_bytes(&self) -> usize {
        self.entries
            .capacity()
            .saturating_mul(core::mem::size_of::<ObservedKubeletUpgrade>())
    }

    fn payload_bytes(rec: &ObservedKubeletUpgrade) -> usize {
        rec.node.capacity()
            + rec.method.capacity()
            + rec.path.capacity()
            + rec.request_upgrade.capacity()
            + rec.response_upgrade.capacity()
            + rec.protocol.capacity()
    }

    fn push(&mut self, rec: ObservedKubeletUpgrade) {
        let payload = Self::payload_bytes(&rec);
        let payload_budget = MAX_OBSERVED_BYTES.saturating_sub(self.slot_bytes());
        if payload > payload_budget {
            self.clear();
            return;
        }
        while self.entries.len() >= MAX_KUBELET_OBSERVED_REQUESTS
            || self.retained_payload_bytes.saturating_add(payload) > payload_budget
        {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.retained_payload_bytes = self
                .retained_payload_bytes
                .saturating_sub(Self::payload_bytes(&old));
        }
        self.retained_payload_bytes = self.retained_payload_bytes.saturating_add(payload);
        self.entries.push_back(rec);
    }

    fn snapshot(&self) -> Vec<ObservedKubeletUpgrade> {
        self.entries.iter().cloned().collect()
    }

    fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        if self.entries.capacity() > MAX_KUBELET_OBSERVED_REQUESTS {
            self.entries = VecDeque::with_capacity(MAX_KUBELET_OBSERVED_REQUESTS);
        }
        self.retained_payload_bytes = 0;
        n
    }
}

type KubeletRequestLog = Arc<Mutex<KubeletRequestRing>>;

fn demo_version_info() -> VersionInfo {
    VersionInfo {
        version: "v1".to_owned(),
        resources: vec![ResourceInfo {
            resource: "widgets".to_owned(),
            singular: "widget".to_owned(),
            kind: "Widget".to_owned(),
            list_kind: "WidgetList".to_owned(),
            namespaced: true,
            verbs: [
                "create",
                "delete",
                "deletecollection",
                "get",
                "list",
                "patch",
                "update",
                "watch",
            ]
            .map(str::to_owned)
            .to_vec(),
            short_names: vec!["wdg".to_owned()],
            categories: Vec::new(),
            storage_version_hash: storage_version_hash(DEMO_GROUP, "v1", "Widget"),
            subresources: Vec::new(),
            delete_returns_object: false,
            json_only: false,
            schema: Some(ResourceInfo::encode_schema(&serde_json::json!({
                "description": "Widget is a synthetic discovery demo resource.",
                "type": "object",
                "properties": {
                    "spec": {
                        "description": "Desired widget state.",
                        "type": "object",
                        "properties": {
                            "color": { "description": "Widget color.", "type": "string" }
                        }
                    }
                }
            }))),
        }],
    }
}

struct Args {
    kubeconfig: PathBuf,
    readonly_kubeconfig: Option<PathBuf>,
    enable_rbac: bool,
    enable_admission: bool,
    enable_crds: bool,
    enable_webhooks: bool,
    enable_controllers: bool,
    simulate_pod_lifecycle: bool,
    enable_node_proxy: bool,
    enable_exec_attach: bool,
    kubelet_log_dir: Option<PathBuf>,
    kubelet_exec_root: Option<PathBuf>,
    kubelet_node_name: String,
    kubelet_spdy_node_name: Option<String>,
    kubelet_log_poll_ms: u64,
    pod_backend_ports: BTreeMap<u16, u16>,
    bookmark_interval_ms: u64,
    watch_queue_capacity: usize,
    ring_max_events: usize,
    ring_max_bytes: usize,
    enable_metrics_api: bool,
    metrics_fixture: Option<PathBuf>,
    enable_aggregation: bool,
}

fn parse_port_mapping(spec: &str) -> Result<(u16, u16), String> {
    let (pod_s, host_s) = spec.split_once('=').ok_or_else(|| {
        format!("invalid --pod-backend-port {spec:?}: expected <pod_port>=<host_port>")
    })?;
    let pod_port: u16 = pod_s
        .parse()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| format!("invalid pod port in --pod-backend-port {spec:?}"))?;
    let host_port: u16 = host_s
        .parse()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| format!("invalid host port in --pod-backend-port {spec:?}"))?;
    Ok((pod_port, host_port))
}

// A flat flag match: splitting it would only scatter the flag table.
#[allow(clippy::too_many_lines)]
fn parse_args() -> Result<Args, String> {
    let mut kubeconfig: Option<PathBuf> = None;
    let mut readonly_kubeconfig: Option<PathBuf> = None;
    let mut enable_rbac = false;
    let mut enable_admission = false;
    let mut enable_crds = false;
    let mut enable_webhooks = false;
    let mut enable_controllers = false;
    let mut simulate_pod_lifecycle = false;
    let mut enable_node_proxy = false;
    let mut enable_exec_attach = false;
    let mut kubelet_log_dir: Option<PathBuf> = None;
    let mut kubelet_exec_root: Option<PathBuf> = None;
    let mut kubelet_node_name = "worker-1".to_owned();
    let mut kubelet_spdy_node_name: Option<String> = None;
    let mut kubelet_log_poll_ms: u64 = 20;
    let mut pod_backend_ports: BTreeMap<u16, u16> = BTreeMap::new();
    let mut bookmark_interval_ms: u64 = 500;
    let mut watch_queue_capacity: usize = 16_384;
    let mut ring_max_events: usize = 65_536;
    let mut ring_max_bytes: usize = 16 << 20;
    let mut enable_metrics_api = false;
    let mut metrics_fixture: Option<PathBuf> = None;
    let mut enable_aggregation = false;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let next_val =
            |name: &str, iter: &mut std::iter::Skip<std::env::Args>| -> Result<String, String> {
                iter.next()
                    .ok_or_else(|| format!("missing value for {name}"))
            };
        match flag.as_str() {
            "--kubeconfig" => kubeconfig = Some(PathBuf::from(next_val("--kubeconfig", &mut it)?)),
            "--readonly-kubeconfig" => {
                readonly_kubeconfig =
                    Some(PathBuf::from(next_val("--readonly-kubeconfig", &mut it)?));
            }
            "--enable-rbac" => enable_rbac = true,
            "--enable-admission" => enable_admission = true,
            "--enable-crds" => enable_crds = true,
            "--enable-webhooks" => enable_webhooks = true,
            "--enable-controllers" => enable_controllers = true,
            "--simulate-pod-lifecycle" => simulate_pod_lifecycle = true,
            "--enable-node-proxy" => enable_node_proxy = true,
            "--enable-exec-attach" => {
                enable_node_proxy = true;
                enable_exec_attach = true;
            }
            "--kubelet-log-dir" => {
                enable_node_proxy = true;
                kubelet_log_dir = Some(PathBuf::from(next_val("--kubelet-log-dir", &mut it)?));
            }
            "--kubelet-exec-root" => {
                enable_node_proxy = true;
                enable_exec_attach = true;
                kubelet_exec_root = Some(PathBuf::from(next_val("--kubelet-exec-root", &mut it)?));
            }
            "--kubelet-node-name" => {
                kubelet_node_name = next_val("--kubelet-node-name", &mut it)?;
            }
            "--kubelet-spdy-node-name" => {
                enable_node_proxy = true;
                kubelet_spdy_node_name = Some(next_val("--kubelet-spdy-node-name", &mut it)?);
            }
            "--kubelet-log-poll-ms" => {
                kubelet_log_poll_ms = next_val("--kubelet-log-poll-ms", &mut it)?
                    .parse()
                    .map_err(|e| format!("invalid --kubelet-log-poll-ms: {e}"))?;
            }
            "--pod-backend-port" => {
                enable_node_proxy = true;
                let (pod_port, host_port) =
                    parse_port_mapping(&next_val("--pod-backend-port", &mut it)?)?;
                pod_backend_ports.insert(pod_port, host_port);
            }
            "--bookmark-interval-ms" => {
                bookmark_interval_ms = next_val("--bookmark-interval-ms", &mut it)?
                    .parse()
                    .map_err(|e| format!("invalid --bookmark-interval-ms: {e}"))?;
            }
            "--watch-queue-capacity" => {
                watch_queue_capacity = next_val("--watch-queue-capacity", &mut it)?
                    .parse()
                    .map_err(|e| format!("invalid --watch-queue-capacity: {e}"))?;
            }
            "--ring-max-events" => {
                ring_max_events = next_val("--ring-max-events", &mut it)?
                    .parse()
                    .map_err(|e| format!("invalid --ring-max-events: {e}"))?;
            }
            "--ring-max-bytes" => {
                ring_max_bytes = next_val("--ring-max-bytes", &mut it)?
                    .parse()
                    .map_err(|e| format!("invalid --ring-max-bytes: {e}"))?;
            }
            "--enable-metrics-api" => enable_metrics_api = true,
            "--metrics-fixture" => {
                enable_metrics_api = true;
                metrics_fixture = Some(PathBuf::from(next_val("--metrics-fixture", &mut it)?));
            }
            "--enable-aggregation" => enable_aggregation = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let Some(kubeconfig) = kubeconfig else {
        return Err("missing required --kubeconfig <path>".to_owned());
    };
    Ok(Args {
        kubeconfig,
        readonly_kubeconfig,
        enable_rbac,
        enable_admission,
        enable_crds,
        enable_webhooks,
        enable_controllers,
        simulate_pod_lifecycle,
        enable_node_proxy,
        enable_exec_attach,
        kubelet_log_dir,
        kubelet_exec_root,
        kubelet_node_name,
        kubelet_spdy_node_name,
        kubelet_log_poll_ms,
        pod_backend_ports,
        bookmark_interval_ms,
        watch_queue_capacity,
        ring_max_events,
        ring_max_bytes,
        enable_metrics_api,
        metrics_fixture,
        enable_aggregation,
    })
}

const SIM_NODE_NAME: &str = "sim-node-1";
static SIM_SEQ: AtomicU64 = AtomicU64::new(1);

fn controller_registry() -> ResourceRegistry {
    let reg = ResourceRegistry::empty();
    for def in rk_apiserver::registry::ALL {
        // `events.k8s.io/v1` cohabits with core `v1/events`; register core only so
        // GC/Namespace controllers don't duplicate monitors for the same store prefix.
        if def.group == "events.k8s.io" {
            continue;
        }
        reg.register(CtrlResourceInfo::new(
            def.group,
            def.version,
            def.resource,
            def.kind,
            def.namespaced,
        ));
    }
    reg
}

async fn seed_sim_node(pipeline: &ApiPipeline<MvccCacher>) -> Result<(), String> {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let now = Time::from_system_time(SystemTime::now()).truncate_to_seconds();
    let mut node = Node::default();
    SIM_NODE_NAME.clone_into(&mut node.metadata.name);
    node.metadata.labels = Some(BTreeMap::from([
        (
            "kubernetes.io/hostname".to_owned(),
            SIM_NODE_NAME.to_owned(),
        ),
        ("kubernetes.io/os".to_owned(), "linux".to_owned()),
    ]));
    let created = Box::pin(pipeline.create::<Node>("", node, &opts))
        .await
        .map_err(|e| format!("seed sim node: {e}"))?;
    let mut with_status = created;
    with_status.status.addresses = vec![
        NodeAddress {
            type_: "InternalIP".to_owned(),
            address: "127.0.0.1".to_owned(),
        },
        NodeAddress {
            type_: "Hostname".to_owned(),
            address: SIM_NODE_NAME.to_owned(),
        },
    ];
    with_status.status.capacity = Some(BTreeMap::from([
        (
            "cpu".to_owned(),
            Quantity::parse("4").map_err(|e| format!("parse cpu: {e}"))?,
        ),
        (
            "memory".to_owned(),
            Quantity::parse("8Gi").map_err(|e| format!("parse memory: {e}"))?,
        ),
        (
            "pods".to_owned(),
            Quantity::parse("110").map_err(|e| format!("parse pods: {e}"))?,
        ),
    ]));
    with_status.status.allocatable = with_status.status.capacity.clone();
    with_status.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_heartbeat_time: now,
        last_transition_time: now,
        reason: "KubeletReady".to_owned(),
        message: "simulated kubelet is posting ready status".to_owned(),
    }];
    Box::pin(pipeline.update::<Node>("", SIM_NODE_NAME, with_status, UpdateMode::Status, &opts))
        .await
        .map_err(|e| format!("update sim node status: {e}"))?;
    Ok(())
}

async fn emit_sim_pod_event(
    pipeline: &ApiPipeline<MvccCacher>,
    pod: &Pod,
    component: &str,
    host: &str,
    reason: &str,
    message: String,
    field_path: &str,
) {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let now = Time::from_system_time(SystemTime::now()).truncate_to_seconds();
    let seq = SIM_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = if pod.metadata.namespace.is_empty() {
        "default"
    } else {
        pod.metadata.namespace.as_str()
    };
    let mut ev = Event::default();
    ev.metadata.name = format!("{}.sim{seq:x}", pod.metadata.name);
    ev.metadata.namespace = ns.to_owned();
    ev.involved_object = ObjectReference {
        kind: "Pod".to_owned(),
        namespace: ns.to_owned(),
        name: pod.metadata.name.clone(),
        uid: pod.metadata.uid.clone(),
        api_version: "v1".to_owned(),
        resource_version: pod.metadata.resource_version.clone(),
        field_path: field_path.to_owned(),
    };
    ev.reason = reason.to_owned();
    ev.message = message;
    ev.source = EventSource {
        component: component.to_owned(),
        host: host.to_owned(),
    };
    ev.first_timestamp = now;
    ev.last_timestamp = now;
    ev.count = 1;
    "Normal".clone_into(&mut ev.type_);
    ev.reporting_component = component.to_owned();
    ev.reporting_instance = if host.is_empty() {
        component.to_owned()
    } else {
        host.to_owned()
    };
    drop(Box::pin(pipeline.create::<Event>(ns, ev, &opts)).await);
}

async fn delete_sim_pod(pipeline: &ApiPipeline<MvccCacher>, pod: &Pod) {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let ns = pod.metadata.namespace.as_str();
    let name = pod.metadata.name.as_str();
    let cname = pod
        .spec
        .containers
        .as_deref()
        .and_then(<[_]>::first)
        .map_or("app", |c| c.name.as_str());
    emit_sim_pod_event(
        pipeline,
        pod,
        "kubelet",
        SIM_NODE_NAME,
        "Killing",
        format!("Stopping container {cname}"),
        &format!("spec.containers{{{cname}}}"),
    )
    .await;
    let del_opts = DeleteOptions {
        grace_period_seconds: Some(0),
        preconditions: Some(Box::new(Preconditions {
            uid: Some(pod.metadata.uid.clone()),
            resource_version: None,
        })),
        ..DeleteOptions::default()
    };
    drop(Box::pin(pipeline.delete::<Pod>(ns, name, &del_opts, &opts)).await);
}

async fn bind_sim_pod(pipeline: &ApiPipeline<MvccCacher>, pod: &Pod) {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let ns = pod.metadata.namespace.as_str();
    let name = pod.metadata.name.as_str();
    let mut binding = Binding::default();
    binding.metadata.name = name.to_owned();
    binding.metadata.namespace = ns.to_owned();
    binding.metadata.uid.clone_from(&pod.metadata.uid);
    binding.target = ObjectReference {
        kind: "Node".to_owned(),
        name: SIM_NODE_NAME.to_owned(),
        ..ObjectReference::default()
    };
    if Box::pin(pipeline.bind(ns, name, &binding, &opts))
        .await
        .is_ok()
    {
        emit_sim_pod_event(
            pipeline,
            pod,
            "default-scheduler",
            "",
            "Scheduled",
            format!("Successfully assigned {ns}/{name} to {SIM_NODE_NAME}"),
            "",
        )
        .await;
    }
}

async fn mark_sim_pod_ready(pipeline: &ApiPipeline<MvccCacher>, pod: Pod) {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let ns = pod.metadata.namespace.as_str();
    let name = pod.metadata.name.as_str();
    let now = Time::from_system_time(SystemTime::now()).truncate_to_seconds();
    let seq = SIM_SEQ.fetch_add(1, Ordering::Relaxed);
    let octet = (seq % 250) + 2;
    let pod_ip = format!("10.244.0.{octet}");
    let mut updated = pod.clone();
    "Running".clone_into(&mut updated.status.phase);
    "127.0.0.1".clone_into(&mut updated.status.host_ip);
    updated.status.pod_ip.clone_from(&pod_ip);
    updated.status.pod_ips = vec![PodIP { ip: pod_ip }];
    updated.status.start_time = Some(now);
    updated.status.conditions = vec![
        PodCondition {
            type_: "Initialized".to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            ..PodCondition::default()
        },
        PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            ..PodCondition::default()
        },
        PodCondition {
            type_: "ContainersReady".to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            ..PodCondition::default()
        },
        PodCondition {
            type_: "PodScheduled".to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            ..PodCondition::default()
        },
    ];
    let containers = pod.spec.containers.as_deref().unwrap_or_default();
    updated.status.container_statuses = containers
        .iter()
        .map(|c| ContainerStatus {
            name: c.name.clone(),
            image: c.image.clone(),
            image_id: format!("rustkube-sim://{}", c.image),
            container_id: format!("rustkube://sim-{}-{}", pod.metadata.uid, c.name),
            ready: true,
            started: Some(true),
            state: ContainerState {
                running: Some(Box::new(ContainerStateRunning { started_at: now })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        })
        .collect();
    if Box::pin(pipeline.update::<Pod>(ns, name, updated, UpdateMode::Status, &opts))
        .await
        .is_ok()
    {
        for c in containers {
            let fp = format!("spec.containers{{{}}}", c.name);
            emit_sim_pod_event(
                pipeline,
                &pod,
                "kubelet",
                SIM_NODE_NAME,
                "Pulled",
                format!("Container image {:?} already present on machine", c.image),
                &fp,
            )
            .await;
            emit_sim_pod_event(
                pipeline,
                &pod,
                "kubelet",
                SIM_NODE_NAME,
                "Created",
                format!("Created container {}", c.name),
                &fp,
            )
            .await;
            emit_sim_pod_event(
                pipeline,
                &pod,
                "kubelet",
                SIM_NODE_NAME,
                "Started",
                format!("Started container {}", c.name),
                &fp,
            )
            .await;
        }
    }
}

async fn drive_sim_pod(pipeline: &ApiPipeline<MvccCacher>, pod: Pod) {
    if pod.metadata.deletion_timestamp.is_some() {
        Box::pin(delete_sim_pod(pipeline, &pod)).await;
        return;
    }
    if pod.spec.node_name.is_empty() {
        Box::pin(bind_sim_pod(pipeline, &pod)).await;
        return;
    }
    let already_ready = pod.status.phase == "Running"
        && pod
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True");
    if !already_ready {
        Box::pin(mark_sim_pod_ready(pipeline, pod)).await;
    }
}

async fn run_pod_lifecycle_sim(
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut watch = pipeline
        .watch::<Pod>("", &WatchParams::default())
        .await
        .map_err(|e| format!("pod lifecycle sim watch start failed: {e}"))?;
    loop {
        let next = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            item = std::future::poll_fn(|cx| watch.poll_item(cx)) => item,
        };
        match next {
            Some(WatchItem::Added(pod) | WatchItem::Modified(pod)) => {
                Box::pin(drive_sim_pod(&pipeline, pod)).await;
            }
            Some(WatchItem::Deleted(_) | WatchItem::Bookmark { .. }) => {}
            Some(WatchItem::Error(s)) => {
                return Err(format!("pod lifecycle sim watch error: {}", s.message));
            }
            None => {
                return Err("pod lifecycle sim watch stream closed unexpectedly".to_owned());
            }
        }
    }
}

type SimAndControllers = (
    Option<oneshot::Sender<()>>,
    Option<tokio::task::JoinHandle<Result<(), String>>>,
    Option<rk_controller_manager::ManagerHandle>,
    Option<oneshot::Sender<()>>,
    Option<tokio::task::JoinHandle<Result<(), String>>>,
);

fn register_crd_in_registry(
    crd: &CustomResourceDefinition,
    registry: &ResourceRegistry,
    seen: &mut HashSet<(String, String, String)>,
) {
    if !rk_crd::status::is_condition_true(crd, rk_crd::condition::ESTABLISHED) {
        return;
    }
    let names = if crd.status.accepted_names.plural.is_empty() {
        &crd.spec.names
    } else {
        &crd.status.accepted_names
    };
    if names.plural.is_empty() || names.kind.is_empty() {
        return;
    }
    let namespaced = crd.spec.scope != "Cluster";
    for ver in crd.spec.versions.as_deref().unwrap_or_default() {
        if !ver.served || !ver.storage {
            continue;
        }
        let key = (
            crd.spec.group.clone(),
            ver.name.clone(),
            names.plural.clone(),
        );
        if seen.insert(key) {
            registry.register(CtrlResourceInfo::new(
                &crd.spec.group,
                &ver.name,
                &names.plural,
                &names.kind,
                namespaced,
            ));
        }
    }
}

async fn run_crd_registry_sync(
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    registry: ResourceRegistry,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let (meta, items) =
        Box::pin(pipeline.list::<CustomResourceDefinition>("", &ListParams::default()))
            .await
            .map_err(|e| format!("crd registry sync list failed: {e}"))?;
    for crd in &items {
        register_crd_in_registry(crd, &registry, &mut seen);
    }
    let watch_params = WatchParams {
        resource_version: meta.resource_version,
        ..WatchParams::default()
    };
    let mut watch = pipeline
        .watch::<CustomResourceDefinition>("", &watch_params)
        .await
        .map_err(|e| format!("crd registry sync watch start failed: {e}"))?;
    loop {
        let next = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            item = std::future::poll_fn(|cx| watch.poll_item(cx)) => item,
        };
        match next {
            Some(WatchItem::Added(crd) | WatchItem::Modified(crd)) => {
                register_crd_in_registry(&crd, &registry, &mut seen);
            }
            Some(WatchItem::Deleted(_) | WatchItem::Bookmark { .. }) => {}
            Some(WatchItem::Error(s)) => {
                return Err(format!("crd registry sync watch error: {}", s.message));
            }
            None => return Ok(()),
        }
    }
}

async fn start_sim_and_controllers(
    args: &Args,
    crds_enabled: bool,
    pipeline: &Arc<ApiPipeline<MvccCacher>>,
) -> Result<SimAndControllers, String> {
    let (sim_shutdown_tx, sim_task) = if args.simulate_pod_lifecycle {
        Box::pin(seed_sim_node(pipeline)).await?;
        let (tx, rx) = oneshot::channel();
        let sim_pipe = Arc::clone(pipeline);
        let task = tokio::spawn(run_pod_lifecycle_sim(sim_pipe, rx));
        (Some(tx), Some(task))
    } else {
        (None, None)
    };
    let (controller_handle, crd_sync_tx, crd_sync_task) = if args.enable_controllers {
        let (handle, tx, task) = Box::pin(start_controllers(pipeline, crds_enabled)).await?;
        (Some(handle), tx, task)
    } else {
        (None, None, None)
    };
    Ok((
        sim_shutdown_tx,
        sim_task,
        controller_handle,
        crd_sync_tx,
        crd_sync_task,
    ))
}

async fn shutdown_sim_and_controllers(
    sim_shutdown_tx: Option<oneshot::Sender<()>>,
    sim_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    controller_handle: Option<rk_controller_manager::ManagerHandle>,
    crd_sync_tx: Option<oneshot::Sender<()>>,
    crd_sync_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
) -> Vec<String> {
    let mut shutdown_errors: Vec<String> = Vec::new();
    if let Some(tx) = crd_sync_tx {
        let _sent = tx.send(());
    }
    if let Some(task) = crd_sync_task {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => shutdown_errors.push(e),
            Err(e) => shutdown_errors.push(format!("crd registry sync task failed: {e}")),
        }
    }
    if let Some(tx) = sim_shutdown_tx {
        let _sent = tx.send(());
    }
    if let Some(task) = sim_task {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => shutdown_errors.push(e),
            Err(e) => shutdown_errors.push(format!("pod lifecycle simulator task failed: {e}")),
        }
    }
    if let Some(handle) = controller_handle {
        let report = handle.shutdown().await;
        if !report.is_clean() {
            shutdown_errors.push(format!("controller manager shutdown unclean: {report:?}"));
        }
    }
    shutdown_errors
}

async fn start_controllers(
    pipeline: &Arc<ApiPipeline<MvccCacher>>,
    crds_enabled: bool,
) -> Result<
    (
        rk_controller_manager::ManagerHandle,
        Option<oneshot::Sender<()>>,
        Option<tokio::task::JoinHandle<Result<(), String>>>,
    ),
    String,
> {
    let loopback = if crds_enabled {
        LoopbackClient::new(Arc::clone(pipeline)).with_format(ContentFormat::Json)
    } else {
        LoopbackClient::new(Arc::clone(pipeline))
    };
    let registry = controller_registry();
    let ctrl_cfg = ControllerManagerConfig {
        controllers: vec![
            ControllerName::ReplicaSet,
            ControllerName::Deployment,
            ControllerName::ServiceAccount,
            ControllerName::Namespace,
            ControllerName::GarbageCollector,
        ],
        request: RequestContext::new(
            Identity::new("system:kube-controller-manager").with_group("system:masters"),
        ),
        registry: registry.clone(),
        ..ControllerManagerConfig::default()
    };
    let handle = ControllerManager::new(loopback, ctrl_cfg)
        .start()
        .map_err(|e| format!("start controller manager: {e}"))?;
    handle
        .wait_for_cache_sync()
        .await
        .map_err(|e| format!("controller cache sync: {e}"))?;
    let (crd_sync_tx, crd_sync_task) = if crds_enabled {
        let (tx, rx) = oneshot::channel();
        let sync_pipe = Arc::clone(pipeline);
        let task = tokio::spawn(run_crd_registry_sync(sync_pipe, registry, rx));
        (Some(tx), Some(task))
    } else {
        (None, None)
    };
    Ok((handle, crd_sync_tx, crd_sync_task))
}

fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128_i32.saturating_add(sig)
    } else {
        1
    }
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Normalize a relative path beneath `root`, rejecting any `..` traversal or
/// symlink escape outside `root`.
fn normalize_under_root(root: &Path, rel: &Path) -> Option<PathBuf> {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg.to_os_string()),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let mut out = root.to_path_buf();
    for seg in parts {
        out.push(seg);
    }
    if let Ok(canon_root) = std::fs::canonicalize(root) {
        let mut check = out.as_path();
        while !check.exists() {
            let Some(parent) = check.parent() else {
                break;
            };
            check = parent;
        }
        if let Ok(canon_check) = std::fs::canonicalize(check) {
            if !canon_check.starts_with(&canon_root) {
                return None;
            }
        }
    }
    Some(out)
}

/// Map a virtual container `/tmp` or `/tmp/...` path into `cdir/tmp/...`.
fn confine_virtual_tmp_path(raw: &str, cdir: &Path) -> Result<Option<PathBuf>, BackendError> {
    if raw == "/tmp" {
        return Ok(Some(cdir.join("tmp")));
    }
    if let Some(rest) = raw.strip_prefix("/tmp/") {
        let rel = Path::new("tmp").join(rest);
        let mapped = normalize_under_root(cdir, &rel).ok_or_else(|| {
            BackendError::bad_request(format!("path {raw:?} escapes container root"))
        })?;
        return Ok(Some(mapped));
    }
    Ok(None)
}

fn is_allowed_host_readonly_path(raw: &str, cdir: &Path) -> bool {
    if raw.starts_with("/dev/")
        || raw == "/dev"
        || raw.starts_with("/usr/")
        || raw == "/usr"
        || raw.starts_with("/bin/")
        || raw == "/bin"
        || raw.starts_with("/sbin/")
        || raw == "/sbin"
        || raw.starts_with("/lib/")
        || raw.starts_with("/lib64/")
        || raw.starts_with("/proc/self/")
    {
        return true;
    }
    Path::new(raw).starts_with(cdir)
}

/// Resolve an executable path against `cdir` (for relative paths with `/`),
/// `cdir/tmp` + system binary dirs (for absolute paths), or `PATH` (for bare names).
fn resolve_executable(prog: &str, cdir: &Path) -> Option<PathBuf> {
    if prog.is_empty() {
        return None;
    }
    if prog.contains('/') {
        let p = Path::new(prog);
        if p.is_absolute() {
            if let Ok(Some(mapped)) = confine_virtual_tmp_path(prog, cdir) {
                if is_executable_file(&mapped) {
                    return Some(mapped);
                }
            }
            if !is_allowed_host_readonly_path(prog, cdir) {
                return None;
            }
            return is_executable_file(p).then(|| p.to_path_buf());
        }
        let resolved = normalize_under_root(cdir, p)?;
        return is_executable_file(&resolved).then_some(resolved);
    }
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(prog))
        .find(|cand| is_executable_file(cand))
}

/// Kernel container jail init: runs as PID 1 of a fresh PID namespace (forked
/// by [`JAIL_OUTER_SCRIPT`] inside `unshare --user --map-current-user --keep-caps
/// --mount --pid`).
///
/// Positional args: `$1` = harness-owned staging mountpoint (outside every
/// container dir), `$2` = canonical container dir `cdir`, `$3..` = payload argv.
///
/// * A private tmpfs is mounted on the staging dir inside the new (private)
///   mount namespace, so concurrent jails never observe each other and nothing
///   persists on the host.
/// * System dirs (`/bin`, `/lib*`, `/usr`, `/etc`, selected `/dev` nodes) are
///   bind-mounted read-only; the old host root is lazily detached after
///   `pivot_root` and `/` is remounted read-only.
/// * A FRESH procfs owned by the new PID namespace is mounted on `/proc` (host
///   `/proc` is never bind-mounted), so host PIDs, `/proc/<pid>/root` and
///   `/proc/<pid>/cwd` are unreachable.
/// * The payload NEVER runs as uid/gid 0: `rk_refuse_root` reads
///   `/proc/self/status` and exits 125 if any real/effective/saved/fs uid or
///   gid is 0 (or unparsable), once before any setup and again after
///   `pivot_root` right before the payload starts. `--map-current-user` would
///   otherwise preserve uid 0 for a root-launched harness (or one inside a
///   root-mapped user namespace), and `setpriv` drops capabilities without
///   changing the uid. [`build_jail_command`] refuses the same case in Rust
///   before spawning ([`refuse_root_harness`]).
/// * `/tmp` is bound from `cdir/tmp` THROUGH AN OPEN FD: the directory is
///   opened once, the fd's kernel path is verified to be exactly
///   `cdir/tmp` (a container-planted symlink resolves elsewhere and is refused
///   with exit 125), and the mount source is `/proc/self/fd/3`
///   (`--no-canonicalize`), so no later path swap can redirect it.
/// * The same fd is also bound over `/work/tmp`, which pins it as a
///   mountpoint in every jail: container processes can never
///   rename/unlink/replace it (`EBUSY`), and nested user namespaces inherit it
///   as a locked mount. The DESTINATION is pinned too (never resolved by
///   pathname, since the backing `cdir` is container-writable): a tiny
///   `python3 -I -S` step opens the bound `$jail/work` as a directory fd, opens
///   `tmp` relative to it with `O_PATH | O_DIRECTORY | O_NOFOLLOW`, requires
///   its `(st_dev, st_ino)` to equal fd 3's, bind-mounts `/proc/self/fd/3`
///   onto `/proc/self/fd/<dest>` with a raw `mount(2)` via `ctypes` (util-linux
///   2.39+ `mount(8)` uses `move_mount(2)` without `MOVE_MOUNT_T_SYMLINKS`,
///   which rejects a magic-link target with `EINVAL`), and re-`lstat`s `tmp`
///   through the directory fd to prove the mount landed there. After `pivot_root`, `rk_pinned_work_tmp`
///   re-verifies that `/work/tmp` is a non-symlink directory with exactly
///   `/tmp`'s `(st_dev, st_ino)` and is a mountpoint in
///   `/proc/self/mountinfo`. Any mismatch (e.g. `tmp` swapped for a symlink
///   or another directory mid-setup) fails closed with exit 125.
/// * The payload runs as a CHILD of this PID-1 shell (never `exec`ed as PID 1,
///   so TTY `^C` still reaches it) after `setpriv` clears the inheritable,
///   ambient and bounding capability sets and sets `no_new_privs`. The
///   namespace identity-maps the harness's own non-root uid/gid (setup runs
///   on `--keep-caps` ambient capabilities), so the payload's `execve` yields
///   `CapPrm == CapEff == CapBnd == CapAmb == 0`, and files keep the
///   harness's ownership (e.g. `tar` defaults to `--no-same-owner`).
///   `env --default-signal` restores default dispositions (a non-job-control
///   background child starts with SIGINT/SIGQUIT ignored).
/// * Setup stdout goes to `/dev/null` (host-specific `mount` hints never leak
///   into the container stream); setup errors still reach stderr.
/// * The payload receives the container stdio explicitly, then PID 1 drops its
///   own stdin/stdout/stderr to `/dev/null` before `wait`ing, so a payload
///   that closes stdout/stderr produces EOF immediately.
/// * When the payload exits, PID 1 exits and the kernel SIGKILLs every
///   remaining process in the namespace — including descendants that escaped
///   the process group via `setsid()`/`setpgid()` — so no orphan can keep the
///   container's stdout/stderr pipes open.
const KERNEL_JAIL_SCRIPT: &str = r#"set -eu
orig_path="$PATH"
PATH="/usr/sbin:/sbin:/usr/bin:/bin"
jail="$1"
work="$2"
shift 2
rk_refuse_root() {
  uid_seen=""
  gid_seen=""
  while read -r k a b c d; do
    case "$k" in
      Uid:|Gid:)
        case "$k" in Uid:) uid_seen=1 ;; *) gid_seen=1 ;; esac
        for v in "$a" "$b" "$c" "$d"; do
          case "$v" in
            ''|*[!0-9]*|0)
              echo "rk-jail: refusing to run container payload as uid/gid 0 ($1)" >&2
              exit 125 ;;
          esac
        done ;;
    esac
  done < /proc/self/status
  if [ -z "$uid_seen" ] || [ -z "$gid_seen" ]; then
    echo "rk-jail: refusing to run container payload: unknown uid/gid ($1)" >&2
    exit 125
  fi
}
rk_refuse_root setup
exec 5>&1 1>/dev/null
mount --make-rprivate /
mount -t tmpfs -o size=16m,mode=0755 tmpfs "$jail"
mkdir -p "$jail/work" "$jail/tmp" "$jail/.old" "$jail/dev" "$jail/etc" "$jail/usr" "$jail/proc"
for d in bin sbin lib lib64; do
  if [ -L "/$d" ]; then
    ln -s "$(readlink "/$d")" "$jail/$d"
  elif [ -d "/$d" ]; then
    mkdir -p "$jail/$d"
    mount --bind "/$d" "$jail/$d"
    mount -o remount,ro,bind "$jail/$d"
  fi
done
mount --bind /usr "$jail/usr"
mount -o remount,ro,bind "$jail/usr"
mount --bind /etc "$jail/etc"
mount -o remount,ro,bind "$jail/etc"
for dev in null zero full urandom random tty ptmx; do
  if [ -e "/dev/$dev" ]; then
    : > "$jail/dev/$dev"
    mount --bind "/dev/$dev" "$jail/dev/$dev"
    mount -o remount,ro,bind "$jail/dev/$dev" 2>/dev/null || true
  fi
done
mount -t proc -o nosuid,nodev,noexec proc "$jail/proc"
ln -s /proc/self/fd "$jail/dev/fd"
ln -s /proc/self/fd/0 "$jail/dev/stdin"
ln -s /proc/self/fd/1 "$jail/dev/stdout"
ln -s /proc/self/fd/2 "$jail/dev/stderr"
exec 3<"$work/tmp"
if [ "$(readlink "$jail/proc/self/fd/3")" != "$work/tmp" ] || [ ! -d "$jail/proc/self/fd/3" ]; then
  echo "rk-jail: refusing symlinked or non-directory container /tmp source" >&2
  exit 125
fi
mount --bind "$work" "$jail/work"
mount --no-canonicalize --bind "$jail/proc/self/fd/3" "$jail/tmp"
/usr/bin/python3 -I -S -c '
import ctypes, os, stat, sys
jail = sys.argv[1]
def refuse(msg):
    sys.stderr.write("rk-jail: refusing /work/tmp pin: " + msg + "\n")
    sys.exit(125)
def ident(st):
    return (st.st_dev, st.st_ino)
src = os.fstat(3)
if not stat.S_ISDIR(src.st_mode):
    refuse("/tmp source is not a directory")
wfd = os.open(jail + "/work", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    dfd = os.open("tmp", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=wfd)
except OSError as e:
    refuse("destination is not a real directory (%s)" % e.strerror)
if ident(os.fstat(dfd)) != ident(src):
    refuse("destination is not the /tmp source directory")
# rk-test-seam: work-tmp-race
libc = ctypes.CDLL(None, use_errno=True)
proc_fd = jail + "/proc/self/fd/%d"
MS_BIND = 4096
if libc.mount((proc_fd % 3).encode(), (proc_fd % dfd).encode(), None, MS_BIND, None) != 0:
    refuse("bind mount failed (%s)" % os.strerror(ctypes.get_errno()))
try:
    post = os.stat("tmp", dir_fd=wfd, follow_symlinks=False)
except OSError as e:
    refuse("destination vanished after mount (%s)" % e.strerror)
if not stat.S_ISDIR(post.st_mode) or ident(post) != ident(src):
    refuse("mount did not land on the pinned destination")
' "$jail" || exit 125
# rk-test-seam: pre-pivot
cd "$jail"
pivot_root . .old
cd /work
umount -n -l /.old
rmdir /.old
mount -o remount,ro tmpfs /
rk_pinned_work_tmp() {
  [ -d /work/tmp ] && [ ! -L /work/tmp ] || return 1
  [ "$(stat -c %d:%i /work/tmp)" = "$(stat -c %d:%i /tmp)" ] || return 1
  pinned=""
  while read -r _ _ _ _ mp _; do
    case "$mp" in /work/tmp) pinned=1 ;; esac
  done < /proc/self/mountinfo
  [ -n "$pinned" ]
}
if ! rk_pinned_work_tmp; then
  echo "rk-jail: refusing exec: /work/tmp is not the pinned container /tmp mountpoint" >&2
  exit 125
fi
rk_refuse_root pre-exec
set +e
exec 4<&0
PATH="$orig_path" /usr/bin/setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- /usr/bin/env --default-signal -- "$@" <&4 >&5 3<&- 4<&- 5>&- &
payload=$!
exec 0</dev/null 1>/dev/null 2>/dev/null 3<&- 4<&- 5>&-
wait "$payload"
exit "$?""#;

/// Leader script `exec`ed by `unshare --user --map-current-user --keep-caps --mount --pid`
/// (WITHOUT `--fork`, so no extra `unshare` parent ever holds the container
/// stdio). Its FIRST and only fork becomes PID 1 of the new PID namespace and
/// runs [`KERNEL_JAIL_SCRIPT`] (`$1`) with the container stdio; the leader
/// then drops its own stdio to `/dev/null` and relays PID 1's exit status.
/// PID 1 stays in the leader's process group, so the supervisor's
/// `killpg(SIGKILL)` of the leader's group always tears down the namespace.
/// The leader ignores SIGHUP (set after forking PID 1, before releasing the
/// TTY slave): as TTY session leader it would otherwise be killed by the PTY
/// hangup that follows the payload's EOF and report 129 instead of the
/// payload's real exit status.
const JAIL_OUTER_SCRIPT: &str = r#"set -eu
inner="$1"
shift
exec 4<&0
/bin/sh -c "$inner" rk-jail-init "$@" <&4 4<&- &
init=$!
trap '' HUP
exec 0</dev/null 1>/dev/null 2>/dev/null 4<&-
set +e
wait "$init"
exit "$?""#;

const UNSHARE_BIN: &str = "/usr/bin/unshare";
const SETSID_BIN: &str = "/usr/bin/setsid";
const SETPRIV_BIN: &str = "/usr/bin/setpriv";
/// Runs the `/work/tmp` destination-pinning step of [`KERNEL_JAIL_SCRIPT`]
/// (`openat` with `O_PATH | O_NOFOLLOW` and `mount(2)` onto that fd are not
/// expressible in `sh`).
const PYTHON3_BIN: &str = "/usr/bin/python3";
const ENV_BIN: &str = "/usr/bin/env";

/// `unshare` flags for the jail: user namespace identity-mapping the current
/// uid/gid (namespace capabilities kept as ambient caps for the jail setup
/// only) + mount + PID namespaces. No `--fork`: `unshare` `exec`s
/// [`JAIL_OUTER_SCRIPT`], whose first child is the namespace's PID 1.
const JAIL_UNSHARE_ARGS: [&str; 6] = [
    "--user",
    "--map-current-user",
    "--keep-caps",
    "--mount",
    "--pid",
    "--",
];

/// Append `unshare <ns flags> -- sh -c OUTER _ INNER <stage> <cdir>` to `cmd`;
/// the caller appends the payload argv.
fn push_jail_argv(cmd: &mut Command, stage: &Path, cdir: &Path) {
    push_jail_argv_with(cmd, stage, cdir, KERNEL_JAIL_SCRIPT);
}

/// [`push_jail_argv`] with an explicit jail init script (tests inject races
/// at the `# rk-test-seam:` comment lines of [`KERNEL_JAIL_SCRIPT`]).
fn push_jail_argv_with(cmd: &mut Command, stage: &Path, cdir: &Path, inner: &str) {
    cmd.arg(UNSHARE_BIN)
        .args(JAIL_UNSHARE_ARGS)
        .args(["/bin/sh", "-c", JAIL_OUTER_SCRIPT, "_", inner])
        .arg(stage)
        .arg(cdir);
}

/// Exit code [`KERNEL_JAIL_SCRIPT`] uses (`exit 125`) when it refuses an unsafe
/// `/tmp` source.
#[cfg(test)]
const JAIL_REFUSED_EXIT: i32 = 125;

/// Payload run by [`kernel_jail_available`]: proves writes are confined,
/// escapes fail, capabilities are fully dropped with `no_new_privs`, and only
/// the jail's own PIDs are visible in `/proc`.
const JAIL_PROBE_PAYLOAD: &str = r#"set -e
echo ok > ./ok
echo ok > /tmp/ok
if (echo x > ../escape) 2>/dev/null; then exit 1; fi
if (echo x > /etc/rk-jail-escape) 2>/dev/null; then exit 1; fi
for k in CapPrm CapEff CapBnd CapAmb; do
  grep -Eq "^$k:[[:space:]]+0+$" /proc/self/status
done
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
if grep -Eq '^(Uid|Gid):.*[[:space:]]0([[:space:]]|$)' /proc/self/status; then exit 1; fi
n=0
for p in /proc/[0-9]*; do n=$((n + 1)); done
[ "$n" -le 8 ]"#;

/// Whether the kernel-enforced container jail ([`KERNEL_JAIL_SCRIPT`]) works
/// on this host. Exec/attach FAIL CLOSED when it does not: there is no host
/// execution fallback.
fn kernel_jail_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if ![UNSHARE_BIN, SETSID_BIN, SETPRIV_BIN, ENV_BIN, PYTHON3_BIN]
            .iter()
            .all(|b| is_executable_file(Path::new(b)))
        {
            return false;
        }
        let Ok(td) = tempfile::tempdir() else {
            return false;
        };
        let Ok(root) = std::fs::canonicalize(td.path()) else {
            return false;
        };
        let cdir = root.join("ctr");
        let stage = root.join("stage");
        if std::fs::create_dir_all(cdir.join("tmp")).is_err()
            || std::fs::create_dir_all(&stage).is_err()
        {
            return false;
        }
        let mut probe = Command::new(ENV_BIN);
        push_jail_argv(&mut probe, &stage, &cdir);
        let ok = probe
            .args(["/bin/sh", "-c", JAIL_PROBE_PAYLOAD])
            .current_dir(&cdir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        ok && cdir.join("ok").is_file()
            && cdir.join("tmp").join("ok").is_file()
            && !root.join("escape").exists()
    })
}

#[cold]
#[inline(never)]
fn jail_unavailable_error(prog: &str) -> BackendError {
    BackendError::internal(format!(
        "exec {prog:?}: refusing to run unconfined: the kernel container jail \
         (unprivileged user + mount-namespace + pid namespaces via `unshare`, \
         private /proc, `setpriv` capability drop) is unavailable on this host"
    ))
}

/// Whether `/proc/self/status` text proves a NON-root identity: both `Uid:`
/// and `Gid:` lines present, each with exactly four numeric
/// (real/effective/saved/fs) ids, none of them 0. Anything else (root in any
/// slot, missing or malformed lines) is treated as root (fail closed).
fn status_proves_nonroot(status: &str) -> bool {
    let ids_nonroot = |key: &str| {
        status.lines().any(|l| {
            l.strip_prefix(key)
                .and_then(|r| r.strip_prefix(':'))
                .is_some_and(|ids| {
                    let ids: Vec<&str> = ids.split_whitespace().collect();
                    ids.len() == 4 && ids.iter().all(|v| v.parse::<u32>().is_ok_and(|n| n != 0))
                })
        })
    };
    ids_nonroot("Uid") && ids_nonroot("Gid")
}

/// Refuse to start any container payload when the harness itself runs with
/// uid or gid 0 (read from `/proc/self/status`, so no `unsafe` libc calls):
/// `unshare --map-current-user` would carry that root identity into the jail
/// and `setpriv` only drops capabilities, never the uid. The jail script
/// independently refuses uid/gid 0 before setup and before `exec` (exit 125).
fn refuse_root_harness(prog: &str) -> Result<(), BackendError> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    if status_proves_nonroot(&status) {
        Ok(())
    } else {
        Err(root_harness_error(prog))
    }
}

#[cold]
#[inline(never)]
fn root_harness_error(prog: &str) -> BackendError {
    BackendError::internal(format!(
        "exec {prog:?}: refusing to run a container payload as uid/gid 0: the \
         harness runs as root (or in a root-mapped user namespace); launch it \
         as an unprivileged user"
    ))
}

/// Ensure `cdir/tmp` is a REAL directory owned by the harness. A symlink or
/// non-directory entry (e.g. planted while no jail pinned the mountpoint) is
/// unlinked itself — never followed — and replaced by a fresh directory. The
/// jail script independently re-verifies the source through an open fd, so
/// this is defense-in-depth rather than the security boundary.
fn ensure_real_tmp_dir(cdir: &Path) -> Result<(), BackendError> {
    let tmp = cdir.join("tmp");
    match std::fs::symlink_metadata(&tmp) {
        Ok(m) if m.file_type().is_dir() => return Ok(()),
        Ok(_) => std::fs::remove_file(&tmp)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    match std::fs::create_dir(&tmp) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if std::fs::symlink_metadata(&tmp).is_ok_and(|m| m.file_type().is_dir()) {
                Ok(())
            } else {
                Err(BackendError::internal(format!(
                    "container tmp {} is not a real directory",
                    tmp.display()
                )))
            }
        }
        Err(e) => Err(e.into()),
    }
}

fn open_pty() -> io::Result<(OwnedFd, OwnedFd)> {
    let flags = rustix::pty::OpenptFlags::RDWR
        | rustix::pty::OpenptFlags::NOCTTY
        | rustix::pty::OpenptFlags::CLOEXEC;
    let master = rustix::pty::openpt(flags)?;
    rustix::pty::grantpt(&master)?;
    rustix::pty::unlockpt(&master)?;
    let slave_name = rustix::pty::ptsname(&master, Vec::new())?;
    let slave = rustix::fs::open(
        slave_name.as_c_str(),
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    Ok((master, slave))
}

/// Build the ONLY way a container process is ever started: `setsid [-c]` (own
/// session + process group) -> `unshare` (user/mount/pid namespaces) ->
/// [`JAIL_OUTER_SCRIPT`] -> [`KERNEL_JAIL_SCRIPT`] as PID 1 -> `setpriv` ->
/// payload. `prog` is resolved
/// INSIDE the jail (`/work` cwd, jail `PATH`). Fails closed when the kernel
/// jail is unavailable; there is no host-execution fallback.
fn build_jail_command(
    prog: &str,
    args: &[String],
    cdir: &Path,
    stage: &Path,
    target: &ContainerRef,
    tty: bool,
) -> Result<Command, BackendError> {
    refuse_root_harness(prog)?;
    if !kernel_jail_available() {
        return Err(jail_unavailable_error(prog));
    }
    let abs_cdir = std::fs::canonicalize(cdir)?;
    let abs_stage = std::fs::canonicalize(stage)?;
    if abs_stage.starts_with(&abs_cdir) {
        return Err(BackendError::internal(
            "jail staging dir must live outside the container dir",
        ));
    }
    ensure_real_tmp_dir(&abs_cdir)?;
    let mut cmd = Command::new(SETSID_BIN);
    if tty {
        cmd.arg("-c");
    }
    cmd.arg("--");
    push_jail_argv(&mut cmd, &abs_stage, &abs_cdir);
    cmd.arg(prog)
        .args(args)
        .current_dir(&abs_cdir)
        .env("RK_NAMESPACE", &target.pod.namespace)
        .env("RK_POD", &target.pod.name)
        .env("RK_CONTAINER", &target.container)
        .env("RK_CONTAINER_ROOT", "/work")
        .env("HOME", "/tmp")
        .env("TMPDIR", "/tmp");
    if tty {
        cmd.env("TERM", "xterm");
    }
    Ok(cmd)
}

fn child_exited_unreaped(pid: i32) -> io::Result<bool> {
    use rustix::io::Errno;
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let p = Pid::from_raw(pid).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    loop {
        match waitid(WaitId::Pid(p), opts) {
            Ok(st) => return Ok(st.is_some()),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn other_group_members_exist(pgid: i32) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<i32>() else {
            continue;
        };
        if pid == pgid {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some((_, tail)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = tail.split_whitespace();
        let _state = fields.next();
        let _ppid = fields.next();
        if let Some(pgrp_str) = fields.next() {
            if pgrp_str.parse::<i32>().ok() == Some(pgid) {
                return true;
            }
        }
    }
    false
}

struct SupervisedState {
    child: Option<Child>,
    terminated: bool,
    exit_code: Option<i32>,
}

/// Single authoritative owner of a child process group.
///
/// Enforces PID-reuse safety by construction: `killpg(pgid, SIGKILL)` is ONLY
/// ever issued while `state.child` is `Some` (unreaped — alive or zombie — so
/// the kernel pins `pgid`). The leader is reaped at most once after the group
/// is terminated, and `child` is immediately set to `None` so no subsequent
/// drop or shutdown can ever signal a recycled PID.
struct ProcessGroupSupervisor {
    pgid: i32,
    is_own_group: bool,
    state: Mutex<SupervisedState>,
    wake: Condvar,
}

impl ProcessGroupSupervisor {
    fn new(child: Child, is_own_group: bool) -> Arc<Self> {
        let pgid = i32::try_from(child.id()).unwrap_or(0);
        Arc::new(Self {
            pgid,
            is_own_group: is_own_group && pgid > 1,
            state: Mutex::new(SupervisedState {
                child: Some(child),
                terminated: false,
                exit_code: None,
            }),
            wake: Condvar::new(),
        })
    }

    fn kill_group_and_reap_locked(st: &mut SupervisedState, pgid: i32, is_own_group: bool) -> i32 {
        let Some(mut child) = st.child.take() else {
            return st.exit_code.unwrap_or(0);
        };
        // Leader is still UNREAPED right now; kernel pins `pgid` until `child.wait()`.
        if let Some(pid) = rustix::process::Pid::from_raw(pgid) {
            if is_own_group {
                let _pg = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _p = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            if is_own_group && other_group_members_exist(pgid) {
                let deadline = Instant::now() + Duration::from_millis(500);
                while other_group_members_exist(pgid) && Instant::now() < deadline {
                    let _pg =
                        rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                    std::thread::sleep(Duration::from_millis(10));
                }
                let _pg = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
        }
        let code = match child.wait() {
            Ok(status) => exit_status_code(status),
            Err(_) => 1,
        };
        st.terminated = true;
        st.exit_code = Some(code);
        code
    }

    /// Block until the child leader exits naturally or is terminated, then kill
    /// any surviving group descendants while the leader is still unreaped and
    /// reap the leader once.
    fn wait_until_exit(&self) -> i32 {
        let mut poll_ms = 1_u64;
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if g.child.is_none() {
                return g.exit_code.unwrap_or(0);
            }
            if g.terminated {
                return Self::kill_group_and_reap_locked(&mut g, self.pgid, self.is_own_group);
            }
            match child_exited_unreaped(self.pgid) {
                Ok(true) | Err(_) => {
                    return Self::kill_group_and_reap_locked(&mut g, self.pgid, self.is_own_group);
                }
                Ok(false) => {}
            }
            let (guard, _) = self
                .wake
                .wait_timeout(g, Duration::from_millis(poll_ms))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g = guard;
            poll_ms = (poll_ms * 2).min(10);
        }
    }

    /// Immediately terminate the owned process group (if not already reaped) and
    /// reap the leader once. Safe and idempotent to call multiple times: once
    /// reaped, NEVER signals `pgid` again.
    fn terminate_and_reap(&self) -> i32 {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.child.is_none() {
            return g.exit_code.unwrap_or(0);
        }
        g.terminated = true;
        let code = Self::kill_group_and_reap_locked(&mut g, self.pgid, self.is_own_group);
        self.wake.notify_all();
        code
    }
}

/// Future resolving to an exec child's exit code; terminates and reaps the child
/// process group via its single [`ProcessGroupSupervisor`] if dropped early.
struct ChildExitFuture {
    rx: oneshot::Receiver<i32>,
    supervisor: Option<Arc<ProcessGroupSupervisor>>,
}

impl Future for ChildExitFuture {
    type Output = Result<i32, BackendError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(code)) => {
                self.supervisor = None;
                Poll::Ready(Ok(code))
            }
            Poll::Ready(Err(_)) => {
                self.supervisor = None;
                Poll::Ready(Err(BackendError::internal(
                    "exec child process disappeared",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for ChildExitFuture {
    fn drop(&mut self) {
        if let Some(sup) = self.supervisor.take() {
            let _code = sup.terminate_and_reap();
        }
    }
}

const ATTACH_STDIN_QUEUE: usize = 64;
const ATTACH_SUB_OUT_QUEUE: usize = 128;

enum StdinMsg {
    Data(Vec<u8>),
    Close,
}

const ATTACH_OVERFLOW_MSG: &str = "attach subscriber output buffer overflow (stream truncated)";

struct AttachSubscriber {
    id: u64,
    out_tx: Option<mpsc::SyncSender<Vec<u8>>>,
    err_tx: Option<mpsc::SyncSender<Vec<u8>>>,
    overflowed: Arc<AtomicBool>,
    overflow_tx: Option<oneshot::Sender<&'static str>>,
}

struct LivePipeState {
    next_sub_id: u64,
    subs: Vec<AttachSubscriber>,
    stdin_tx: Option<mpsc::SyncSender<StdinMsg>>,
    stdout_eof: bool,
    stderr_eof: bool,
    #[cfg(test)]
    active_writers: Arc<AtomicUsize>,
}

/// RAII detach guard tied to an attach session's [`ExitFuture`]. Dropping the
/// session removes `sub_id` from `LivePipeState::subs` and drops its senders,
/// immediately waking and terminating the subscriber's writer threads even on
/// completely quiet containers.
struct SubscriberGuard {
    state: Arc<Mutex<LivePipeState>>,
    sub_id: u64,
}

impl Drop for SubscriberGuard {
    fn drop(&mut self) {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.subs.retain(|s| s.id != self.sub_id);
    }
}

enum LiveContainerKind {
    Pipes {
        state: Arc<Mutex<LivePipeState>>,
        stdin_once: bool,
    },
    Pty {
        keepalive_master: OwnedFd,
    },
}

struct LiveContainer {
    supervisor: Arc<ProcessGroupSupervisor>,
    kind: LiveContainerKind,
    exit_rx: watch::Receiver<Option<i32>>,
}

type ContainerKey = (String, String, String, String);

enum ContainerSlot {
    Starting(watch::Receiver<bool>),
    Running(Arc<LiveContainer>),
}

/// RAII rollback guard for an atomic `ContainerSlot::Starting` reservation.
struct ReservationGuard {
    containers: Arc<Mutex<BTreeMap<ContainerKey, ContainerSlot>>>,
    key: ContainerKey,
    ready_tx: watch::Sender<bool>,
    armed: bool,
}

impl ReservationGuard {
    fn complete(mut self, live: Arc<LiveContainer>) {
        {
            let mut g = self
                .containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.insert(self.key.clone(), ContainerSlot::Running(live));
        }
        self.armed = false;
        let _sent = self.ready_tx.send(true);
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut g = self
                .containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(g.get(&self.key), Some(ContainerSlot::Starting(_))) {
                g.remove(&self.key);
            }
            drop(g);
            let _sent = self.ready_tx.send(true);
        }
    }
}

struct ExecAttachManager {
    exec_root: PathBuf,
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    active_supervisors: Arc<Mutex<Vec<Arc<ProcessGroupSupervisor>>>>,
    containers: Arc<Mutex<BTreeMap<ContainerKey, ContainerSlot>>>,
    #[cfg(test)]
    spawn_count: Arc<AtomicUsize>,
    #[cfg(test)]
    reserve_race_barrier: Option<Arc<(tokio::sync::Barrier, AtomicBool, AtomicBool)>>,
    #[cfg(test)]
    pump_gate: Option<Arc<(Mutex<bool>, Condvar)>>,
}

impl ExecAttachManager {
    fn new(exec_root: PathBuf, pipeline: Arc<ApiPipeline<MvccCacher>>) -> Self {
        Self {
            exec_root,
            pipeline,
            active_supervisors: Arc::new(Mutex::new(Vec::new())),
            containers: Arc::new(Mutex::new(BTreeMap::new())),
            #[cfg(test)]
            spawn_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            reserve_race_barrier: None,
            #[cfg(test)]
            pump_gate: None,
        }
    }

    fn container_dir(&self, target: &ContainerRef) -> Result<PathBuf, BackendError> {
        let dir = self
            .exec_root
            .join(&target.pod.namespace)
            .join(&target.pod.name)
            .join(&target.container);
        std::fs::create_dir_all(&dir)?;
        ensure_real_tmp_dir(&dir)?;
        Ok(dir)
    }

    /// Harness-owned jail staging mountpoint `exec_root/.rk-jail-stage`.
    ///
    /// It lives outside every container dir (namespace names can never start
    /// with `.`), so no container can ever reach or replace it, and each jail
    /// mounts its own private tmpfs on it inside its own private mount
    /// namespace — concurrent execs never collide and nothing persists here.
    fn jail_stage(&self) -> Result<PathBuf, BackendError> {
        let stage = self.exec_root.join(".rk-jail-stage");
        std::fs::create_dir_all(&stage)?;
        std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o700))?;
        Ok(stage)
    }

    fn track_supervisor(&self, sup: &Arc<ProcessGroupSupervisor>) {
        let mut g = self
            .active_supervisors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.push(Arc::clone(sup));
    }

    fn untrack_supervisor(
        list: &Arc<Mutex<Vec<Arc<ProcessGroupSupervisor>>>>,
        sup: &Arc<ProcessGroupSupervisor>,
    ) {
        let mut g = list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = g.iter().position(|s| Arc::ptr_eq(s, sup)) {
            g.swap_remove(pos);
        }
    }

    /// Clean "executable file not found" exec result (no process spawned).
    fn not_found_io(prog: &str, tty: bool) -> Result<ProcessIo, BackendError> {
        let msg = format!("exec {prog:?}: executable file not found");
        let stdio = if tty {
            let (master, slave) = open_pty()?;
            drop(slave);
            ProcessStdio::Pty { master }
        } else {
            ProcessStdio::Pipes {
                stdin: None,
                stdout: None,
                stderr: None,
            }
        };
        Ok(ProcessIo {
            stdio,
            exit: Box::pin(async move { Err(BackendError::internal(msg)) }),
            detach_on_stdin_close: false,
        })
    }

    fn spawn_exec(
        &self,
        target: &ContainerRef,
        req: &StreamRequest,
    ) -> Result<ProcessIo, BackendError> {
        let Some(prog) = req.command.first().map(String::as_str) else {
            return Err(BackendError::bad_request("missing exec command"));
        };
        let rest = req.command.get(1..).unwrap_or_default();
        let cdir = self.container_dir(target)?;

        if resolve_executable(prog, &cdir).is_none() {
            return Self::not_found_io(prog, req.tty);
        }
        let stage = self.jail_stage()?;
        let mut cmd = build_jail_command(prog, rest, &cdir, &stage, target, req.tty)?;
        let (stdio, child) = if req.tty {
            let (master, slave) = open_pty()?;
            let slave_out = slave.try_clone()?;
            let slave_err = slave.try_clone()?;
            cmd.stdin(Stdio::from(slave))
                .stdout(Stdio::from(slave_out))
                .stderr(Stdio::from(slave_err));
            let child = cmd
                .spawn()
                .map_err(|e| BackendError::internal(format!("spawn tty exec {prog:?}: {e}")))?;
            (ProcessStdio::Pty { master }, child)
        } else {
            let stdin_parent = if req.stdin {
                let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
                cmd.stdin(Stdio::from(r));
                Some(w)
            } else {
                cmd.stdin(Stdio::null());
                None
            };
            let stdout_parent = if req.stdout {
                let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
                cmd.stdout(Stdio::from(w));
                Some(r)
            } else {
                cmd.stdout(Stdio::null());
                None
            };
            let stderr_parent = if req.stderr {
                let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
                cmd.stderr(Stdio::from(w));
                Some(r)
            } else {
                cmd.stderr(Stdio::null());
                None
            };
            let child = cmd
                .spawn()
                .map_err(|e| BackendError::internal(format!("spawn exec {prog:?}: {e}")))?;
            (
                ProcessStdio::Pipes {
                    stdin: stdin_parent,
                    stdout: stdout_parent,
                    stderr: stderr_parent,
                },
                child,
            )
        };

        let supervisor = ProcessGroupSupervisor::new(child, true);
        self.track_supervisor(&supervisor);
        let active = Arc::clone(&self.active_supervisors);
        let sup_wait = Arc::clone(&supervisor);
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            let code = sup_wait.wait_until_exit();
            Self::untrack_supervisor(&active, &sup_wait);
            let _sent = tx.send(code);
        });

        Ok(ProcessIo {
            stdio,
            exit: Box::pin(ChildExitFuture {
                rx,
                supervisor: Some(supervisor),
            }),
            detach_on_stdin_close: false,
        })
    }

    async fn attach(
        &self,
        target: &ContainerRef,
        req: &StreamRequest,
    ) -> Result<ProcessIo, BackendError> {
        let pod = self
            .pipeline
            .lookup::<Pod>(&target.pod.namespace, &target.pod.name)
            .await
            .map_err(|e| BackendError::internal(format!("lookup pod: {e}")))?
            .ok_or_else(|| {
                BackendError::not_found(format!(
                    "pod {}/{} not found",
                    target.pod.namespace, target.pod.name
                ))
            })?;
        let spec_ctr = pod
            .spec
            .containers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|c| c.name == target.container)
            .ok_or_else(|| {
                BackendError::not_found(format!(
                    "container {:?} in pod {}/{} not found",
                    target.container, target.pod.namespace, target.pod.name
                ))
            })?;

        let mut argv: Vec<String> = Vec::new();
        argv.extend(spec_ctr.command.iter().cloned());
        argv.extend(spec_ctr.args.iter().cloned());
        if argv.is_empty() {
            argv = vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "echo attached-ready; while IFS= read -r l; do echo \"got:$l\"; done".to_owned(),
            ];
        }
        let is_tty = spec_ctr.tty || req.tty;
        let stdin_once = spec_ctr.stdin_once;
        let key: ContainerKey = (
            target.pod.namespace.clone(),
            target.pod.name.clone(),
            pod.metadata.uid.clone(),
            target.container.clone(),
        );

        loop {
            let action = {
                let mut g = self
                    .containers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match g.get(&key) {
                    Some(ContainerSlot::Running(c)) if c.exit_rx.borrow().is_none() => {
                        AttachSlotAction::Attach(Arc::clone(c))
                    }
                    Some(ContainerSlot::Starting(rx)) => AttachSlotAction::Wait(rx.clone()),
                    Some(ContainerSlot::Running(_)) | None => {
                        let (ready_tx, ready_rx) = watch::channel(false);
                        g.insert(key.clone(), ContainerSlot::Starting(ready_rx));
                        AttachSlotAction::Spawn(ReservationGuard {
                            containers: Arc::clone(&self.containers),
                            key: key.clone(),
                            ready_tx,
                            armed: true,
                        })
                    }
                }
            };

            match action {
                AttachSlotAction::Attach(live) => return self.attach_to_live(&live, req),
                AttachSlotAction::Wait(mut ready_rx) => {
                    #[cfg(test)]
                    if let Some(ref hook) = self.reserve_race_barrier {
                        if hook.2.swap(false, Ordering::AcqRel) {
                            let _leader = hook.0.wait().await;
                        }
                    }
                    if !*ready_rx.borrow_and_update() {
                        let _changed = ready_rx.changed().await;
                    }
                }
                AttachSlotAction::Spawn(guard) => {
                    #[cfg(test)]
                    if let Some(ref hook) = self.reserve_race_barrier {
                        if hook.1.swap(false, Ordering::AcqRel) {
                            let _leader = hook.0.wait().await;
                        }
                    }
                    let cdir = self.container_dir(target)?;
                    let prog = argv.first().map_or("sh", String::as_str);
                    let rest = argv.get(1..).unwrap_or_default();
                    if resolve_executable(prog, &cdir).is_none() {
                        return Err(BackendError::internal(format!(
                            "container command {prog:?}: executable file not found"
                        )));
                    }
                    let stage = self.jail_stage()?;
                    let cmd = build_jail_command(prog, rest, &cdir, &stage, target, is_tty)?;
                    #[cfg(test)]
                    self.spawn_count.fetch_add(1, Ordering::SeqCst);
                    return if is_tty {
                        self.spawn_attach_tty(guard, prog, cmd, req)
                    } else {
                        self.spawn_attach_pipes(guard, prog, cmd, stdin_once, req)
                    };
                }
            }
        }
    }

    fn spawn_attach_tty(
        &self,
        guard: ReservationGuard,
        prog: &str,
        mut cmd: Command,
        req: &StreamRequest,
    ) -> Result<ProcessIo, BackendError> {
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);
        let (master, slave) = open_pty()?;
        let slave_out = slave.try_clone()?;
        let slave_err = slave.try_clone()?;
        cmd.stdin(Stdio::from(slave))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err));
        let child = cmd.spawn().map_err(|e| {
            BackendError::internal(format!("spawn attach tty container {prog:?}: {e}"))
        })?;
        let supervisor = ProcessGroupSupervisor::new(child, true);
        self.track_supervisor(&supervisor);

        let live = Arc::new(LiveContainer {
            supervisor: Arc::clone(&supervisor),
            kind: LiveContainerKind::Pty {
                keepalive_master: master,
            },
            exit_rx,
        });
        let key = guard.key.clone();
        guard.complete(Arc::clone(&live));

        let active = Arc::clone(&self.active_supervisors);
        let containers = Arc::clone(&self.containers);
        let live_ref = Arc::clone(&live);
        std::thread::spawn(move || {
            let code = supervisor.wait_until_exit();
            Self::untrack_supervisor(&active, &supervisor);
            {
                let mut g = containers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if matches!(g.get(&key), Some(ContainerSlot::Running(c)) if Arc::ptr_eq(c, &live_ref))
                {
                    g.remove(&key);
                }
            }
            let _sent = exit_tx.send(Some(code));
        });

        self.attach_to_live(&live, req)
    }

    fn spawn_sub_writer(
        fd: OwnedFd,
        rx: mpsc::Receiver<Vec<u8>>,
        state: Arc<Mutex<LivePipeState>>,
        sub_id: u64,
        is_stderr: bool,
        #[cfg(test)] active_writers: Arc<AtomicUsize>,
    ) {
        #[cfg(test)]
        active_writers.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            #[cfg(test)]
            struct WriterCounterGuard(Arc<AtomicUsize>);
            #[cfg(test)]
            impl Drop for WriterCounterGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            #[cfg(test)]
            let _counter_guard = WriterCounterGuard(active_writers);

            let mut w = File::from(fd);
            let mut broken = false;
            while let Ok(chunk) = rx.recv() {
                if w.write_all(&chunk).is_err() {
                    broken = true;
                    break;
                }
            }
            drop(w);
            drop(rx);
            if broken {
                let mut g = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(sub) = g.subs.iter_mut().find(|s| s.id == sub_id) {
                    if is_stderr {
                        sub.err_tx = None;
                    } else {
                        sub.out_tx = None;
                    }
                }
                g.subs.retain(|s| s.out_tx.is_some() || s.err_tx.is_some());
            }
        });
    }

    fn spawn_pipe_pump(
        reader_fd: OwnedFd,
        state: Arc<Mutex<LivePipeState>>,
        is_stderr: bool,
        #[cfg(test)] pump_gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            #[cfg(test)]
            if let Some(gate) = pump_gate {
                let (lock, cv) = &*gate;
                let mut open = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !*open {
                    open = cv
                        .wait(open)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
            let mut r = File::from(reader_fd);
            let mut buf = [0_u8; 8192];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = buf.get(..n).unwrap_or_default().to_vec();
                        let mut g = state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        // Non-blocking try_send only; never perform blocking pipe I/O under the mutex.
                        // If a slow subscriber overflows its bounded queue, mark it overflowed and
                        // trigger an explicit failure on its ExitFuture rather than silent EOF + exit 0.
                        for sub in &mut g.subs {
                            let send_res = {
                                let target = if is_stderr { &sub.err_tx } else { &sub.out_tx };
                                target.as_ref().map(|tx| tx.try_send(chunk.clone()))
                            };
                            match send_res {
                                Some(Err(mpsc::TrySendError::Full(_))) => {
                                    sub.overflowed.store(true, Ordering::Release);
                                    if let Some(tx) = sub.overflow_tx.take() {
                                        let _sent = tx.send(ATTACH_OVERFLOW_MSG);
                                    }
                                    sub.out_tx = None;
                                    sub.err_tx = None;
                                }
                                Some(Err(mpsc::TrySendError::Disconnected(_))) => {
                                    if is_stderr {
                                        sub.err_tx = None;
                                    } else {
                                        sub.out_tx = None;
                                    }
                                }
                                Some(Ok(())) | None => {}
                            }
                        }
                        g.subs.retain(|s| s.out_tx.is_some() || s.err_tx.is_some());
                    }
                }
            }
            let mut g = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if is_stderr {
                g.stderr_eof = true;
            } else {
                g.stdout_eof = true;
            }
            for sub in &mut g.subs {
                if is_stderr {
                    sub.err_tx = None;
                } else {
                    sub.out_tx = None;
                }
            }
            g.subs.retain(|s| s.out_tx.is_some() || s.err_tx.is_some());
        })
    }

    fn spawn_attach_pipes(
        &self,
        guard: ReservationGuard,
        prog: &str,
        mut cmd: Command,
        stdin_once: bool,
        req: &StreamRequest,
    ) -> Result<ProcessIo, BackendError> {
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);
        let (proc_in_r, proc_in_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let (proc_out_r, proc_out_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let (proc_err_r, proc_err_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        cmd.stdin(Stdio::from(proc_in_r))
            .stdout(Stdio::from(proc_out_w))
            .stderr(Stdio::from(proc_err_w));

        let (stdin_tx, stdin_rx) = mpsc::sync_channel::<StdinMsg>(ATTACH_STDIN_QUEUE);
        let pipe_state = Arc::new(Mutex::new(LivePipeState {
            next_sub_id: 0,
            subs: Vec::new(),
            stdin_tx: Some(stdin_tx),
            stdout_eof: false,
            stderr_eof: false,
            #[cfg(test)]
            active_writers: Arc::new(AtomicUsize::new(0)),
        }));
        let (proc_io, ()) = Self::prepare_pipe_attach(&pipe_state, stdin_once, &exit_rx, req)?;

        let child = cmd
            .spawn()
            .map_err(|e| BackendError::internal(format!("spawn attach container {prog:?}: {e}")))?;
        let supervisor = ProcessGroupSupervisor::new(child, true);
        self.track_supervisor(&supervisor);

        // Dedicated child-stdin writer thread: all blocking writes happen completely
        // outside `LivePipeState`'s mutex.
        std::thread::spawn(move || {
            let mut w = File::from(proc_in_w);
            while let Ok(msg) = stdin_rx.recv() {
                match msg {
                    StdinMsg::Data(chunk) => {
                        if w.write_all(&chunk).is_err() {
                            break;
                        }
                    }
                    StdinMsg::Close => break,
                }
            }
        });

        let out_pump = Self::spawn_pipe_pump(
            proc_out_r,
            Arc::clone(&pipe_state),
            false,
            #[cfg(test)]
            self.pump_gate.clone(),
        );
        let err_pump = Self::spawn_pipe_pump(
            proc_err_r,
            Arc::clone(&pipe_state),
            true,
            #[cfg(test)]
            self.pump_gate.clone(),
        );

        let live = Arc::new(LiveContainer {
            supervisor: Arc::clone(&supervisor),
            kind: LiveContainerKind::Pipes {
                state: Arc::clone(&pipe_state),
                stdin_once,
            },
            exit_rx,
        });
        let key = guard.key.clone();
        guard.complete(Arc::clone(&live));

        let active = Arc::clone(&self.active_supervisors);
        let containers = Arc::clone(&self.containers);
        let wait_state = Arc::clone(&pipe_state);
        let live_ref = Arc::clone(&live);
        std::thread::spawn(move || {
            // The leader (`setsid` -> `unshare` -> jail outer shell) only exits
            // after the jail's PID-namespace init (PID 1) exits; the kernel then
            // SIGKILLs EVERY remaining process in that namespace, including
            // descendants that escaped the process group via `setsid()`/`setpgid()`
            // while inheriting stdout/stderr. `wait_until_exit` additionally
            // SIGKILLs the leader's whole process group (incl. PID 1) while the
            // leader is still unreaped, as defense-in-depth.
            let code = supervisor.wait_until_exit();
            {
                let mut g = containers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if matches!(g.get(&key), Some(ContainerSlot::Running(c)) if Arc::ptr_eq(c, &live_ref))
                {
                    g.remove(&key);
                }
            }
            let old_tx = {
                let mut g = wait_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                g.stdin_tx.take()
            };
            if let Some(tx) = old_tx {
                let _closed = tx.try_send(StdinMsg::Close);
            }
            // Wait for BOTH stdout and stderr output pumps to reach EOF, forward
            // all final bytes, and drop their senders BEFORE publishing the exit
            // status to subscribers (otherwise ExitFuture could resolve early and
            // drop SubscriberGuard before final OS-pipe bytes are delivered).
            let _out_done = out_pump.join();
            let _err_done = err_pump.join();
            // Untrack ONLY after both pumps finished: until then the workload stays
            // visible to `shutdown()`.
            Self::untrack_supervisor(&active, &supervisor);
            let _sent = exit_tx.send(Some(code));
        });

        Ok(proc_io)
    }

    fn prepare_pipe_attach(
        pipe_state: &Arc<Mutex<LivePipeState>>,
        stdin_once: bool,
        exit_rx: &watch::Receiver<Option<i32>>,
        req: &StreamRequest,
    ) -> Result<(ProcessIo, ()), BackendError> {
        Self::prepare_pipe_attach_with_stdin_pipe(pipe_state, stdin_once, exit_rx, req, || {
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(io::Error::from)
        })
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_pipe_attach_with_stdin_pipe<F>(
        pipe_state: &Arc<Mutex<LivePipeState>>,
        stdin_once: bool,
        exit_rx: &watch::Receiver<Option<i32>>,
        req: &StreamRequest,
        make_stdin_pipe: F,
    ) -> Result<(ProcessIo, ()), BackendError>
    where
        F: FnOnce() -> io::Result<(OwnedFd, OwnedFd)>,
    {
        let (sub_id, sub_out_r, sub_err_r, overflowed, overflow_rx, writers, active_writers) = {
            let mut g = pipe_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.next_sub_id = g.next_sub_id.wrapping_add(1);
            let sub_id = g.next_sub_id;

            let mut writers: Vec<(OwnedFd, mpsc::Receiver<Vec<u8>>, bool)> = Vec::new();
            let (sub_out_r, sub_out_tx) = if req.stdout {
                let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
                if g.stdout_eof {
                    // Stream already closed: hand back an already-EOF read pipe without
                    // spawning a writer thread or registering a sender no pump will close.
                    drop(w);
                    (Some(r), None)
                } else {
                    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(ATTACH_SUB_OUT_QUEUE);
                    writers.push((w, rx, false));
                    (Some(r), Some(tx))
                }
            } else {
                (None, None)
            };

            let (sub_err_r, sub_err_tx) = if req.stderr {
                let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
                if g.stderr_eof {
                    drop(w);
                    (Some(r), None)
                } else {
                    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(ATTACH_SUB_OUT_QUEUE);
                    writers.push((w, rx, true));
                    (Some(r), Some(tx))
                }
            } else {
                (None, None)
            };

            let overflowed = Arc::new(AtomicBool::new(false));
            let (overflow_tx, overflow_rx) = oneshot::channel();
            if sub_out_tx.is_some() || sub_err_tx.is_some() {
                g.subs.push(AttachSubscriber {
                    id: sub_id,
                    out_tx: sub_out_tx,
                    err_tx: sub_err_tx,
                    overflowed: Arc::clone(&overflowed),
                    overflow_tx: Some(overflow_tx),
                });
            }
            #[cfg(test)]
            let active_writers = Arc::clone(&g.active_writers);
            #[cfg(not(test))]
            let active_writers = ();
            (
                sub_id,
                sub_out_r,
                sub_err_r,
                overflowed,
                overflow_rx,
                writers,
                active_writers,
            )
        };
        #[cfg(not(test))]
        let () = active_writers;

        // Construct `SubscriberGuard` IMMEDIATELY after subscriber registration,
        // BEFORE spawning writer threads or running any subsequent fallible `?`
        // step (such as stdin pipe creation), so early error returns never leak
        // a subscriber entry or writer threads on quiet containers.
        let guard = SubscriberGuard {
            state: Arc::clone(pipe_state),
            sub_id,
        };

        for (w, rx, is_stderr) in writers {
            Self::spawn_sub_writer(
                w,
                rx,
                Arc::clone(pipe_state),
                sub_id,
                is_stderr,
                #[cfg(test)]
                Arc::clone(&active_writers),
            );
        }

        let sub_in_w = if req.stdin {
            let (r, w) = make_stdin_pipe()?;
            let in_state = Arc::clone(pipe_state);
            std::thread::spawn(move || {
                let mut reader = File::from(r);
                let mut buf = [0_u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk = buf.get(..n).unwrap_or_default().to_vec();
                            let tx = {
                                let g = in_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                g.stdin_tx.clone()
                            };
                            let Some(tx) = tx else {
                                break;
                            };
                            if tx.send(StdinMsg::Data(chunk)).is_err() {
                                let mut g = in_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                g.stdin_tx = None;
                                break;
                            }
                        }
                    }
                }
                if stdin_once {
                    let old_tx = {
                        let mut g = in_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        g.stdin_tx.take()
                    };
                    if let Some(tx) = old_tx {
                        let _closed = tx.try_send(StdinMsg::Close);
                    }
                }
            });
            Some(w)
        } else {
            None
        };

        let mut rx = exit_rx.clone();
        let mut overflow_rx = overflow_rx;
        let exit = Box::pin(async move {
            let _guard = guard;
            let mut overflow_open = true;
            loop {
                if overflowed.load(Ordering::Acquire) {
                    return Err(BackendError::internal(ATTACH_OVERFLOW_MSG));
                }
                if let Some(code) = *rx.borrow_and_update() {
                    if overflowed.load(Ordering::Acquire) {
                        return Err(BackendError::internal(ATTACH_OVERFLOW_MSG));
                    }
                    return Ok(code);
                }
                tokio::select! {
                    biased;
                    res = &mut overflow_rx, if overflow_open => {
                        match res {
                            Ok(msg) => return Err(BackendError::internal(msg)),
                            Err(_) => {
                                overflow_open = false;
                                if overflowed.load(Ordering::Acquire) {
                                    return Err(BackendError::internal(ATTACH_OVERFLOW_MSG));
                                }
                            }
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() {
                            if overflowed.load(Ordering::Acquire) {
                                return Err(BackendError::internal(ATTACH_OVERFLOW_MSG));
                            }
                            return Ok(0);
                        }
                    }
                }
            }
        });

        Ok((
            ProcessIo {
                stdio: ProcessStdio::Pipes {
                    stdin: sub_in_w,
                    stdout: sub_out_r,
                    stderr: sub_err_r,
                },
                exit,
                detach_on_stdin_close: req.stdin && !stdin_once,
            },
            (),
        ))
    }

    fn attach_to_live(
        &self,
        live: &LiveContainer,
        req: &StreamRequest,
    ) -> Result<ProcessIo, BackendError> {
        match &live.kind {
            LiveContainerKind::Pipes { state, stdin_once } => {
                let (io, ()) = Self::prepare_pipe_attach(state, *stdin_once, &live.exit_rx, req)?;
                Ok(io)
            }
            LiveContainerKind::Pty { keepalive_master } => {
                let master = keepalive_master.try_clone()?;
                let mut rx = live.exit_rx.clone();
                let exit = Box::pin(async move {
                    loop {
                        if let Some(code) = *rx.borrow_and_update() {
                            return Ok(code);
                        }
                        if rx.changed().await.is_err() {
                            return Ok(0);
                        }
                    }
                });
                Ok(ProcessIo {
                    stdio: ProcessStdio::Pty { master },
                    exit,
                    detach_on_stdin_close: req.stdin,
                })
            }
        }
    }

    fn shutdown(&self) {
        let live_containers: Vec<Arc<LiveContainer>> = {
            let mut g = self
                .containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let vals: Vec<_> = g
                .values()
                .filter_map(|slot| match slot {
                    ContainerSlot::Running(c) => Some(Arc::clone(c)),
                    ContainerSlot::Starting(_) => None,
                })
                .collect();
            g.clear();
            vals
        };
        for c in &live_containers {
            let _code = c.supervisor.terminate_and_reap();
        }
        let sups: Vec<Arc<ProcessGroupSupervisor>> = {
            let mut g = self
                .active_supervisors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            core::mem::take(&mut *g)
        };
        for sup in sups {
            let _code = sup.terminate_and_reap();
        }
    }
}

enum AttachSlotAction {
    Attach(Arc<LiveContainer>),
    Wait(watch::Receiver<bool>),
    Spawn(ReservationGuard),
}

/// CRI log-serving (and optionally real confined exec/attach and port-forward)
/// [`StreamingBackend`].
struct HarnessStreamingBackend {
    log_root: PathBuf,
    exec_attach: Option<Arc<ExecAttachManager>>,
    port_map: Arc<BTreeMap<u16, u16>>,
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    runtime: tokio::runtime::Handle,
}

impl HarnessStreamingBackend {
    fn new(
        log_root: PathBuf,
        exec_attach: Option<Arc<ExecAttachManager>>,
        ports: &BTreeMap<u16, u16>,
        pipeline: &Arc<ApiPipeline<MvccCacher>>,
    ) -> Self {
        Self {
            log_root,
            exec_attach,
            port_map: Arc::new(ports.clone()),
            pipeline: Arc::clone(pipeline),
            runtime: tokio::runtime::Handle::current(),
        }
    }
}

/// Whether the live Pod status proves that restart attempt `attempt` of `container` (the
/// one whose CRI log is `<attempt>.log`) has ended.
///
/// A container status describes exactly one attempt: its `restartCount`, which is also the
/// number kubelet puts in the log file name. Upstream kubelet makes the same association
/// through the container ID it resolves from the status before reading a log
/// (`validateContainerLogStatus`), so a status is only ever applied to the attempt it
/// belongs to:
/// * a terminal Pod phase ends every attempt;
/// * a status for a *newer* attempt proves this one is over (attempts are sequential);
/// * a status for *this* attempt ends it only through its own `state.terminated`;
/// * a status for an *older* attempt says nothing about this one. That is the window in
///   which a restarted container has already created `<attempt>.log` but its status is
///   not published yet: the stale `state.terminated` of the previous attempt must not
///   end a follow of the running one.
fn attempt_is_terminated(pod: &Pod, container: &str, attempt: u64) -> bool {
    if matches!(pod.status.phase.as_str(), "Succeeded" | "Failed") {
        return true;
    }
    let Some(cs) = pod
        .status
        .container_statuses
        .iter()
        .chain(pod.status.init_container_statuses.iter())
        .chain(pod.status.ephemeral_container_statuses.iter())
        .find(|cs| cs.name == container)
    else {
        return false;
    };
    let status_attempt = u64::try_from(cs.restart_count).unwrap_or(0);
    match status_attempt.cmp(&attempt) {
        core::cmp::Ordering::Greater => true,
        core::cmp::Ordering::Equal => cs.state.terminated.is_some(),
        core::cmp::Ordering::Less => false,
    }
}

/// The attempt (`restartCount`) the Pod status describes for `container`, if it has a
/// status at all (regular, init or ephemeral).
fn status_attempt(pod: &Pod, container: &str) -> Option<u64> {
    pod.status
        .container_statuses
        .iter()
        .chain(pod.status.init_container_statuses.iter())
        .chain(pod.status.ephemeral_container_statuses.iter())
        .find(|cs| cs.name == container)
        .map(|cs| u64::try_from(cs.restart_count).unwrap_or(0))
}

/// Restart attempt index encoded in a CRI log file name (`<attempt>.log`).
fn log_attempt_index(file_name: &str) -> Option<u64> {
    file_name.strip_suffix(".log")?.parse().ok()
}

/// Classify the live Pod lookup behind a log resolution.
///
/// A Pod that is not in the API store is gone: answer `NotFound` (HTTP 404 on open,
/// [`rk_kubelet_streaming::ContainerLogStatus::Gone`] for a follow liveness probe) rather
/// than rediscovering its leftover log directory as a running container, exactly as
/// upstream kubelet stops at "pod cannot be found". Any other store failure is transient
/// and is propagated as `Internal`, which a follow probe retries instead of treating as
/// container exit.
fn live_pod_for_logs(
    lookup: ApiResult<Pod>,
    namespace: &str,
    name: &str,
) -> Result<Pod, BackendError> {
    match lookup {
        Ok(pod) => Ok(pod),
        Err(e) if e.code() == 404 => Err(BackendError::not_found(format!(
            "pod {namespace}/{name} not found"
        ))),
        Err(e) => Err(BackendError::internal(format!(
            "pod {namespace}/{name} lookup failed: {}",
            e.message()
        ))),
    }
}

impl StreamingBackend for HarnessStreamingBackend {
    fn exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async move {
            let Some(mgr) = &self.exec_attach else {
                return Err(BackendError::bad_request(
                    "exec not configured in log harness",
                ));
            };
            mgr.spawn_exec(target, req)
        })
    }

    fn attach<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async move {
            let Some(mgr) = &self.exec_attach else {
                return Err(BackendError::bad_request(
                    "attach not configured in log harness",
                ));
            };
            mgr.attach(target, req).await
        })
    }

    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        let host_port = self.port_map.get(&port).copied();
        let ns = pod.namespace.clone();
        let name = pod.name.clone();
        Box::pin(async move {
            let Some(host_port) = host_port else {
                return Err(BackendError::from(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("connection refused: pod {ns}/{name} port {port} is not listening"),
                )));
            };
            let stream = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, host_port)))
                .await
                .map_err(|e| {
                    BackendError::from(io::Error::new(
                        e.kind(),
                        format!(
                            "dial loopback 127.0.0.1:{host_port} for pod {ns}/{name} port {port}: {e}"
                        ),
                    ))
                })?;
            let std_stream = stream.into_std().map_err(BackendError::from)?;
            Ok(OwnedFd::from(std_stream))
        })
    }

    fn log_target(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let (namespace, name) = (&target.pod.namespace, &target.pod.name);
        let live_pod = live_pod_for_logs(
            self.runtime
                .block_on(self.pipeline.get::<Pod>(namespace, name, "")),
            namespace,
            name,
        )?;
        let matching_pod = Some(&live_pod).filter(|pod| {
            target
                .pod
                .uid
                .as_deref()
                .is_none_or(|req| pod.metadata.uid.is_empty() || pod.metadata.uid == req)
        });
        let mut resolved_ref = target.clone();
        if resolved_ref.pod.uid.is_none() {
            if let Some(pod) = matching_pod {
                if !pod.metadata.uid.is_empty() {
                    resolved_ref.pod.uid = Some(pod.metadata.uid.clone());
                }
            }
        }
        // Bind the resolution to the container attempt: the status' `restartCount` is
        // the oldest attempt that can be current, so a `<n>.log` below it is never
        // served as the current log. While the current attempt's file is renamed away
        // by a rotation, or not created yet after a restart, the answer names that
        // attempt's `<n>.log` anyway (its open is the transient "no log file" a starting
        // stream waits out, and a follower of an older attempt sees it was superseded),
        // not the previous attempt's log. Without a status there is only the directory.
        let status_attempt = matching_pod.and_then(|pod| status_attempt(pod, &target.container));
        let mut confined = match status_attempt {
            Some(min) => locate_cri_log_at_least(&self.log_root, &resolved_ref, previous, min)?,
            None => locate_cri_log_confined(&self.log_root, &resolved_ref, previous, None)?,
        };
        // Apply the live status only to the attempt it describes (see
        // `attempt_is_terminated`): the selected `<attempt>.log` is matched against the
        // container status' `restartCount` before `Terminated` is reported.
        let selected_attempt = log_attempt_index(&confined.file_name);
        if !previous
            && matching_pod.is_some_and(|pod| {
                selected_attempt
                    .is_some_and(|attempt| attempt_is_terminated(pod, &target.container, attempt))
            })
        {
            confined = confined.with_attempt_state(AttemptState::Terminated);
        }
        Ok(confined)
    }
}

struct RbacChainAdapter {
    chain: AuthorizerChain,
}

impl RbacChainAdapter {
    fn full_attrs<'a>(attrs: &'a AuthzAttributes<'a>) -> Attributes<'a> {
        let user = UserInfo::new(&attrs.identity.username, &attrs.identity.groups);
        let target = if attrs.resource_request {
            Target::Resource(ResourceAttrs {
                group: attrs.api_group,
                resource: attrs.resource,
                subresource: attrs.subresource,
                name: attrs.name,
            })
        } else {
            Target::NonResource { path: attrs.path }
        };
        let req = AuthzRequest {
            user,
            verb: attrs.verb,
            namespace: attrs.namespace,
            target,
        };
        let mut full = Attributes::new(req);
        full.uid = &attrs.identity.uid;
        full.extra = rk_authz::sar::Extra::Identity(&attrs.identity.extra);
        full.api_version = attrs.api_version;
        full
    }
}

impl Authorizer for RbacChainAdapter {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
        let full = Self::full_attrs(attrs);
        match self.chain.decide(&full) {
            RbacDecision::Allow => Decision::Allow,
            RbacDecision::Deny | RbacDecision::NoOpinion => {
                let res = self.chain.explain(&full);
                Decision::Deny(rk_apiserver::auth::format_authz_denial_reason(
                    &res.reason,
                    &res.error,
                ))
            }
        }
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        let full = Self::full_attrs(attrs);
        self.chain.explain(&full)
    }

    fn rules_for(&self, identity: &Identity, namespace: &str) -> RuleResolution {
        self.chain
            .rules_for(&Subject::from_identity(identity), namespace)
    }
}

struct PreparedMaterial {
    tls: TlsConfig,
    ca_der: Vec<u8>,
    ca_pem: String,
    kubelet_serving: Option<SignedCertificate>,
    kubelet_spdy_serving: Option<SignedCertificate>,
    kubelet_client: Option<SignedCertificate>,
    webhook_client: Option<SignedCertificate>,
    bootstrap_token: BootstrapToken,
    server_url: String,
    admin_url: String,
}

fn prepare_tls_and_kubeconfig(
    api_addr: SocketAddr,
    admin_addr: SocketAddr,
    kubeconfig_path: &std::path::Path,
    readonly_kubeconfig_path: Option<&std::path::Path>,
    kubelet_node_name: Option<&str>,
    kubelet_spdy_node_name: Option<&str>,
    enable_webhooks: bool,
) -> Result<PreparedMaterial, String> {
    let clock = SystemClock;
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock)
        .map_err(|e| format!("generate CA: {e}"))?;
    let server_cert = ca
        .sign_leaf(
            &LeafCertSpec::server(
                "localhost",
                vec!["localhost".to_owned()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &clock,
        )
        .map_err(|e| format!("sign server cert: {e}"))?;
    let server_url = format!("https://127.0.0.1:{}", api_addr.port());
    let admin_url = format!("http://127.0.0.1:{}", admin_addr.port());

    let kubeconfig = AdminKubeconfig::generate(&ca, &server_url, &clock)
        .map_err(|e| format!("generate admin kubeconfig: {e}"))?;
    kubeconfig
        .write_atomic(kubeconfig_path)
        .map_err(|e| format!("write kubeconfig: {e}"))?;

    if let Some(ro_path) = readonly_kubeconfig_path {
        let ro_opts = AdminKubeconfigOptions {
            cluster_name: "rustkube".to_owned(),
            context_name: "rustkube-reader@rustkube".to_owned(),
            user_name: "rustkube-reader".to_owned(),
            common_name: "rustkube-reader".to_owned(),
            organizations: Vec::new(),
            ..AdminKubeconfigOptions::default()
        };
        let ro_kc = AdminKubeconfig::generate_with_options(&ca, &server_url, &ro_opts, &clock)
            .map_err(|e| format!("generate readonly kubeconfig: {e}"))?;
        ro_kc
            .write_atomic(ro_path)
            .map_err(|e| format!("write readonly kubeconfig: {e}"))?;
    }

    let (kubelet_serving, kubelet_spdy_serving, kubelet_client) =
        if let Some(node_name) = kubelet_node_name {
            let serving = ca
                .sign_leaf(
                    &LeafCertSpec::server(
                        node_name,
                        vec![node_name.to_owned(), "localhost".to_owned()],
                        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    ),
                    &clock,
                )
                .map_err(|e| format!("sign kubelet server cert: {e}"))?;
            let spdy_serving = if let Some(spdy_name) = kubelet_spdy_node_name {
                Some(
                    ca.sign_leaf(
                        &LeafCertSpec::server(
                            spdy_name,
                            vec![spdy_name.to_owned(), "localhost".to_owned()],
                            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                        ),
                        &clock,
                    )
                    .map_err(|e| format!("sign spdy kubelet server cert: {e}"))?,
                )
            } else {
                None
            };
            let client = ca
                .sign_leaf(
                    &LeafCertSpec::client(
                        "system:apiserver-kubelet-client",
                        vec!["system:masters".to_owned()],
                    ),
                    &clock,
                )
                .map_err(|e| format!("sign kubelet client cert: {e}"))?;
            (Some(serving), spdy_serving, Some(client))
        } else {
            (None, None, None)
        };

    let webhook_client = if enable_webhooks {
        Some(
            ca.sign_leaf(
                &LeafCertSpec::client(
                    "system:apiserver-webhook-client",
                    vec!["system:masters".to_owned()],
                ),
                &clock,
            )
            .map_err(|e| format!("sign webhook client cert: {e}"))?,
        )
    } else {
        None
    };

    let ca_der = ca.cert_der().to_vec();
    let ca_pem = encode_pem("CERTIFICATE", &ca_der);
    let tls = TlsConfig {
        cert_chain: vec![CertificateDer::from(server_cert.cert_der)],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key_pkcs8_der.to_vec())),
        client_ca: vec![CertificateDer::from(ca_der.clone())],
    };
    let bootstrap_token = BootstrapToken::new(BOOTSTRAP_ID, BOOTSTRAP_SECRET)
        .map_err(|e| format!("bootstrap token: {e}"))?;

    Ok(PreparedMaterial {
        tls,
        ca_der,
        ca_pem,
        kubelet_serving,
        kubelet_spdy_serving,
        kubelet_client,
        webhook_client,
        bootstrap_token,
        server_url,
        admin_url,
    })
}

async fn seed_kubelet_node(
    pipeline: &ApiPipeline<MvccCacher>,
    node_name: &str,
    kubelet_port: u16,
    declare_websockets: bool,
) -> Result<(), String> {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let node = Node {
        metadata: ObjectMeta {
            name: node_name.to_owned(),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    let mut created = Box::pin(pipeline.create::<Node>("", node, &opts))
        .await
        .map_err(|e| format!("seed Node {node_name}: {e}"))?;
    created.status.addresses = vec![
        NodeAddress {
            type_: "InternalIP".to_owned(),
            address: "127.0.0.1".to_owned(),
        },
        NodeAddress {
            type_: "Hostname".to_owned(),
            address: node_name.to_owned(),
        },
    ];
    created.status.daemon_endpoints = NodeDaemonEndpoints {
        kubelet_endpoint: DaemonEndpoint {
            port: i32::from(kubelet_port),
        },
    };
    created.status.declared_features = if declare_websockets {
        vec![KUBELET_WEBSOCKETS_FEATURE.to_owned()]
    } else {
        Vec::new()
    };
    created.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        ..NodeCondition::default()
    }];
    Box::pin(pipeline.update::<Node>("", node_name, created, UpdateMode::Status, &opts))
        .await
        .map_err(|e| format!("update Node {node_name} status: {e}"))?;
    Ok(())
}

fn bind_ephemeral() -> Result<StdTcpListener, String> {
    let l = StdTcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|e| format!("bind ephemeral port: {e}"))?;
    l.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;
    Ok(l)
}

async fn seed_namespaces(
    pipeline: &ApiPipeline<MvccCacher>,
    include_kube_public: bool,
    seed_default_sa: bool,
) -> Result<(), String> {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    let mut names = vec!["default", "kube-system"];
    if include_kube_public {
        names.push("kube-public");
    }
    for name in &names {
        let ns = Namespace {
            metadata: ObjectMeta {
                name: (*name).to_owned(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        pipeline
            .create::<Namespace>("", ns, &opts)
            .await
            .map_err(|e| format!("seed namespace {name}: {e}"))?;
    }
    if seed_default_sa {
        for ns in &names {
            let sa = ServiceAccount {
                metadata: ObjectMeta {
                    name: "default".to_owned(),
                    namespace: (*ns).to_owned(),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            };
            pipeline
                .create::<ServiceAccount>(ns, sa, &opts)
                .await
                .map_err(|e| format!("seed default ServiceAccount in {ns}: {e}"))?;
        }
    }
    Ok(())
}

async fn seed_bootstrap_rbac(pipeline: &ApiPipeline<MvccCacher>) -> Result<(), String> {
    let admin = Identity::new("system:apiserver").with_group("system:masters");
    let opts = WriteOpts::new(&admin, false);
    for cr in bootstrap::cluster_roles() {
        let name = cr.metadata.name.clone();
        match pipeline.create::<ClusterRole>("", cr, &opts).await {
            Ok(_) => {}
            Err(e) if e.code() == 409 => {}
            Err(e) => return Err(format!("seed ClusterRole {name}: {e}")),
        }
    }
    for crb in bootstrap::cluster_role_bindings() {
        let name = crb.metadata.name.clone();
        match Box::pin(pipeline.create::<ClusterRoleBinding>("", crb, &opts)).await {
            Ok(_) => {}
            Err(e) if e.code() == 409 => {}
            Err(e) => return Err(format!("seed ClusterRoleBinding {name}: {e}")),
        }
    }
    for role in bootstrap::roles() {
        let ns = role.metadata.namespace.clone();
        let name = role.metadata.name.clone();
        match pipeline.create::<Role>(&ns, role, &opts).await {
            Ok(_) => {}
            Err(e) if e.code() == 409 => {}
            Err(e) => return Err(format!("seed Role {ns}/{name}: {e}")),
        }
    }
    for rb in bootstrap::role_bindings() {
        let ns = rb.metadata.namespace.clone();
        let name = rb.metadata.name.clone();
        match Box::pin(pipeline.create::<RoleBinding>(&ns, rb, &opts)).await {
            Ok(_) => {}
            Err(e) if e.code() == 409 => {}
            Err(e) => return Err(format!("seed RoleBinding {ns}/{name}: {e}")),
        }
    }
    Ok(())
}

fn requests_snapshot_json(requests: &RequestLog) -> String {
    let snapshot = {
        let guard = requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.snapshot()
    };
    let entries: Vec<serde_json::Value> = snapshot
        .iter()
        .map(|r| {
            serde_json::json!({
                "method": r.method,
                "target": r.target,
                "accept": r.accept,
                "if_none_match": r.if_none_match,
                "accept_encoding": r.accept_encoding,
                "request_content_type": r.request_content_type,
                "dry_run": r.dry_run,
                "status": r.status,
                "content_type": r.content_type,
                "etag": r.etag,
                "content_encoding": r.content_encoding,
                "cache_control": r.cache_control,
                "impersonate_user": r.impersonation.as_deref().map_or("", |i| i.user.as_str()),
                "impersonate_uid": r.impersonation.as_deref().map_or("", |i| i.uid.as_str()),
                "impersonate_groups": r.impersonation.as_deref().map_or(&[][..], |i| i.groups.as_slice()),
                "request_upgrade": r.upgrade.as_deref().map_or("", |u| u.request_upgrade.as_str()),
                "response_upgrade": r.upgrade.as_deref().map_or("", |u| u.response_upgrade.as_str()),
                "upgrade_protocol": r.upgrade.as_deref().map_or("", |u| u.protocol.as_str()),
            })
        })
        .collect();
    serde_json::Value::Array(entries).to_string()
}

fn kubelet_requests_snapshot_json(requests: &KubeletRequestLog) -> String {
    let snapshot = {
        let guard = requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.snapshot()
    };
    let entries: Vec<serde_json::Value> = snapshot
        .iter()
        .map(|r| {
            serde_json::json!({
                "node": r.node,
                "method": r.method,
                "path": r.path,
                "request_upgrade": r.request_upgrade,
                "response_upgrade": r.response_upgrade,
                "upgrade_protocol": r.protocol,
                "status": r.status,
            })
        })
        .collect();
    serde_json::Value::Array(entries).to_string()
}

fn decode_json_list_or_single<M: rk_api_meta::schema::Message + Default>(
    req_body: &[u8],
) -> Result<Vec<M>, String> {
    if req_body.is_empty() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value =
        serde_json::from_slice(req_body).map_err(|e| format!("invalid JSON body: {e}"))?;
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return Err("expected JSON object or array".to_owned()),
    };
    let opts = rk_wire::DecodeOptions::default();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = serde_json::to_vec(item).map_err(|e| format!("re-encode item: {e}"))?;
        let mut warnings = Vec::new();
        let decoded =
            rk_wire::decode_json(&raw, &opts, &mut warnings).map_err(|e| format!("{e}"))?;
        out.push(decoded);
    }
    Ok(out)
}

fn install_webhooks_admin_route(
    path: &str,
    req_body: &[u8],
    pipeline: &ApiPipeline<MvccCacher>,
) -> (&'static str, String, bool) {
    let result = if path == "/webhooks/mutating" {
        decode_json_list_or_single::<MutatingWebhookConfiguration>(req_body).and_then(|cfgs| {
            let n = cfgs.len();
            pipeline
                .set_mutating_webhook_configurations(&cfgs)
                .map(|()| n)
                .map_err(|e| e.to_string())
        })
    } else {
        decode_json_list_or_single::<ValidatingWebhookConfiguration>(req_body).and_then(|cfgs| {
            let n = cfgs.len();
            pipeline
                .set_validating_webhook_configurations(&cfgs)
                .map(|()| n)
                .map_err(|e| e.to_string())
        })
    };
    match result {
        Ok(n) => (
            "200 OK",
            serde_json::json!({ "installed": n }).to_string(),
            false,
        ),
        Err(e) => (
            "400 Bad Request",
            serde_json::json!({ "error": e }).to_string(),
            false,
        ),
    }
}

async fn dispatch_admin_route(
    method: &str,
    path: &str,
    req_body: &[u8],
    pipeline: &ApiPipeline<MvccCacher>,
    requests: &RequestLog,
    kubelet_requests: Option<&KubeletRequestLog>,
    rbac_store: Option<&SnapshotStore>,
) -> (&'static str, String, bool) {
    match (method, path) {
        ("POST", "/compact") => {
            let head_rev = pipeline.store().current_revision();
            let compacted = pipeline.store().compact_sync(head_rev);
            let json = serde_json::json!({
                "compacted": compacted.get().to_string(),
                "head": head_rev.get().to_string(),
            })
            .to_string();
            ("200 OK", json, false)
        }
        ("GET", "/stats") => {
            let st = pipeline.store().stats();
            let json = serde_json::json!({
                "rev": st.rev.get().to_string(),
                "compacted": st.compacted.get().to_string(),
                "live_keys": st.live_keys,
                "ring_events": st.ring_events,
                "ring_bytes": st.ring_bytes,
                "watchers": st.watchers,
                "watch_overflows": st.watch_overflows,
                "pins": st.pins,
            })
            .to_string();
            ("200 OK", json, false)
        }
        ("GET", "/requests") => ("200 OK", requests_snapshot_json(requests), false),
        ("DELETE", "/requests") => {
            let cleared = requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            (
                "200 OK",
                serde_json::json!({ "cleared": cleared }).to_string(),
                false,
            )
        }
        ("GET", "/kubelet-requests") => match kubelet_requests {
            Some(klog) => ("200 OK", kubelet_requests_snapshot_json(klog), false),
            None => ("200 OK", "[]".to_owned(), false),
        },
        ("DELETE", "/kubelet-requests") => {
            let cleared = kubelet_requests.map_or(0, |klog| {
                klog.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear()
            });
            (
                "200 OK",
                serde_json::json!({ "cleared": cleared }).to_string(),
                false,
            )
        }
        ("POST", "/catalog/install-demo") => {
            pipeline.catalog().install(
                DEMO_GROUP,
                group_priority(DEMO_GROUP),
                &demo_version_info(),
            );
            let generation = pipeline.catalog().generation();
            (
                "200 OK",
                serde_json::json!({ "group": DEMO_GROUP, "generation": generation }).to_string(),
                false,
            )
        }
        ("POST", "/catalog/uninstall-demo") => {
            let removed = pipeline.catalog().uninstall(DEMO_GROUP, "v1");
            let generation = pipeline.catalog().generation();
            (
                "200 OK",
                serde_json::json!({ "removed": removed, "generation": generation }).to_string(),
                false,
            )
        }
        ("POST", "/rbac/sync") => match rbac_store {
            Some(store) => match pipeline.refresh_rbac_snapshot().await {
                Ok(()) => (
                    "200 OK",
                    serde_json::json!({
                        "generation": store.generation(),
                        "revision": pipeline.store().current_revision().get(),
                    })
                    .to_string(),
                    false,
                ),
                Err(e) => (
                    "500 Internal Server Error",
                    serde_json::json!({ "error": e.to_string() }).to_string(),
                    false,
                ),
            },
            None => (
                "400 Bad Request",
                r#"{"error":"rbac not enabled"}"#.to_owned(),
                false,
            ),
        },
        ("POST", "/webhooks/mutating" | "/webhooks/validating") => {
            install_webhooks_admin_route(path, req_body, pipeline)
        }
        ("POST", "/shutdown") => ("200 OK", r#"{"ok":true}"#.to_owned(), true),
        _ => (
            "404 Not Found",
            r#"{"error":"not found"}"#.to_owned(),
            false,
        ),
    }
}

const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADMIN_HEADER_BYTES: usize = 64 * 1024;
const MAX_ADMIN_BODY_BYTES: usize = 1024 * 1024;

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().ok();
            }
        }
    }
    Some(0)
}

async fn read_admin_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = vec![0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_ADMIN_HEADER_BYTES {
            return None;
        }
        let n = match tokio::time::timeout(ADMIN_IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        };
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
    };
    let head = String::from_utf8_lossy(raw.get(..header_end).unwrap_or_default()).into_owned();
    let content_length = parse_content_length(&head)?;
    if content_length > MAX_ADMIN_BODY_BYTES {
        return None;
    }
    let body_start = header_end + 4;
    let total_needed = body_start.saturating_add(content_length);
    while raw.len() < total_needed {
        let n = match tokio::time::timeout(ADMIN_IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        };
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
    }
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();
    let body = raw
        .get(body_start..total_needed)
        .unwrap_or_default()
        .to_vec();
    Some((method, path, body))
}

/// Rejects loopback admin routes whose backing feature flag is off.
///
/// `POST /webhooks/{mutating,validating}` installs live admission webhooks on
/// the pipeline, so it is only served when the harness was started with
/// `--enable-webhooks`; otherwise it answers `404 Not Found` without touching
/// the pipeline.
fn reject_disabled_admin_route(
    method: &str,
    path: &str,
    enable_webhooks: bool,
) -> Option<(&'static str, String, bool)> {
    let is_webhook_route =
        method == "POST" && matches!(path, "/webhooks/mutating" | "/webhooks/validating");
    (is_webhook_route && !enable_webhooks).then(|| {
        (
            "404 Not Found",
            r#"{"error":"admission webhooks disabled (start the harness with --enable-webhooks)"}"#
                .to_owned(),
            false,
        )
    })
}

async fn handle_admin_conn(
    mut stream: TcpStream,
    pipeline: &ApiPipeline<MvccCacher>,
    requests: &RequestLog,
    kubelet_requests: Option<&KubeletRequestLog>,
    rbac_store: Option<&SnapshotStore>,
    enable_webhooks: bool,
) -> bool {
    let Some((method, path, req_body)) = read_admin_request(&mut stream).await else {
        return false;
    };

    let (status, body, should_shutdown) =
        if let Some(rejected) = reject_disabled_admin_route(&method, &path, enable_webhooks) {
            rejected
        } else {
            dispatch_admin_route(
                &method,
                &path,
                &req_body,
                pipeline,
                requests,
                kubelet_requests,
                rbac_store,
            )
            .await
        };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(tokio::time::timeout(ADMIN_IO_TIMEOUT, stream.write_all(resp.as_bytes())).await);
    drop(tokio::time::timeout(ADMIN_IO_TIMEOUT, stream.shutdown()).await);
    should_shutdown
}

struct KubeletRig {
    _temp_log_dir: Option<tempfile::TempDir>,
    _temp_exec_dir: Option<tempfile::TempDir>,
    handle: rk_kubelet_streaming::ServerHandle,
    spdy_handle: Option<rk_kubelet_streaming::ServerHandle>,
    node_proxy: Arc<NodeProxy>,
    exec_attach: Option<Arc<ExecAttachManager>>,
    kubelet_requests: KubeletRequestLog,
    kubelet_url: String,
    kubelet_port: u16,
    spdy_kubelet_url: Option<String>,
    spdy_kubelet_port: Option<u16>,
    spdy_kubelet_node: Option<String>,
    log_root: PathBuf,
    exec_root: Option<PathBuf>,
}

#[allow(clippy::too_many_arguments)]
async fn bind_kubelet_listener(
    node_name: &str,
    serving: SignedCertificate,
    ca_der: &[u8],
    kauthn: Arc<dyn rk_kubelet_streaming::auth::KubeletAuthenticator>,
    kauthz: Arc<dyn rk_kubelet_streaming::auth::KubeletAuthorizer>,
    backend: Arc<dyn StreamingBackend>,
    limits: ServerLimits,
    websockets_enabled: bool,
    upgrade_observer: rk_kubelet_streaming::UpgradeObserver,
) -> Result<rk_kubelet_streaming::ServerHandle, String> {
    KubeletServer::new(
        node_name.to_owned(),
        TlsMaterial {
            cert_chain: vec![CertificateDer::from(serving.cert_der)],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serving.key_pkcs8_der.to_vec())),
            client_ca: vec![CertificateDer::from(ca_der.to_vec())],
        },
        kauthn,
        kauthz,
        backend,
    )
    .map_err(|e| format!("build KubeletServer {node_name}: {e}"))?
    .with_limits(limits)
    .with_websockets_enabled(websockets_enabled)
    .with_upgrade_observer(upgrade_observer)
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .map_err(|e| format!("bind KubeletServer {node_name}: {e}"))
}

struct KubeletDirs {
    temp_log_dir: Option<tempfile::TempDir>,
    log_root: PathBuf,
    temp_exec_dir: Option<tempfile::TempDir>,
    exec_root: Option<PathBuf>,
    exec_attach: Option<Arc<ExecAttachManager>>,
}

fn prepare_kubelet_dirs(
    args: &Args,
    pipeline: &Arc<ApiPipeline<MvccCacher>>,
) -> Result<KubeletDirs, String> {
    let (temp_log_dir, log_root) = match &args.kubelet_log_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("create kubelet log dir {}: {e}", dir.display()))?;
            (None, dir.clone())
        }
        None => {
            let td =
                tempfile::tempdir().map_err(|e| format!("create temp kubelet log dir: {e}"))?;
            let path = td.path().to_path_buf();
            (Some(td), path)
        }
    };
    let (temp_exec_dir, exec_root, exec_attach) = if args.enable_exec_attach {
        let (td, root) = match &args.kubelet_exec_root {
            Some(dir) => {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("create kubelet exec dir {}: {e}", dir.display()))?;
                (None, dir.clone())
            }
            None => {
                let td = tempfile::tempdir()
                    .map_err(|e| format!("create temp kubelet exec dir: {e}"))?;
                let path = td.path().to_path_buf();
                (Some(td), path)
            }
        };
        let mgr = Arc::new(ExecAttachManager::new(root.clone(), Arc::clone(pipeline)));
        (td, Some(root), Some(mgr))
    } else {
        (None, None, None)
    };
    Ok(KubeletDirs {
        temp_log_dir,
        log_root,
        temp_exec_dir,
        exec_root,
        exec_attach,
    })
}

type KubeletAuthPair = (
    Arc<dyn rk_kubelet_streaming::auth::KubeletAuthenticator>,
    Arc<dyn rk_kubelet_streaming::auth::KubeletAuthorizer>,
);

fn build_kubelet_auth(ca_der: &[u8]) -> Result<KubeletAuthPair, String> {
    let kubelet_ca_bundle =
        CaBundle::from_single_der(ca_der).map_err(|e| format!("kubelet CA bundle: {e}"))?;
    let kubelet_chain =
        AuthenticatorChain::new().with_x509(Arc::new(X509Authenticator::new(kubelet_ca_bundle)));
    let kubelet_lookup: Arc<dyn rk_authn::BoundObjectLookup> =
        Arc::new(InMemoryBoundObjectStore::new());
    let kauthn: Arc<dyn rk_kubelet_streaming::auth::KubeletAuthenticator> =
        Arc::new(KubeletAuthn::new(Arc::new(kubelet_chain), kubelet_lookup));
    let kauthz: Arc<dyn rk_kubelet_streaming::auth::KubeletAuthorizer> =
        Arc::new(AuthzAdapter::new(Arc::new(PrivilegedGroups::new(vec![
            "system:masters".to_owned(),
        ]))));
    Ok((kauthn, kauthz))
}

async fn start_kubelet_node_proxy(
    args: &Args,
    pipeline: &Arc<ApiPipeline<MvccCacher>>,
    ca_der: &[u8],
    kubelet_serving: Option<SignedCertificate>,
    kubelet_spdy_serving: Option<SignedCertificate>,
    kubelet_client: Option<SignedCertificate>,
) -> Result<KubeletRig, String> {
    let KubeletDirs {
        temp_log_dir,
        log_root,
        temp_exec_dir,
        exec_root,
        exec_attach,
    } = prepare_kubelet_dirs(args, pipeline)?;
    let kubelet_serving =
        kubelet_serving.ok_or_else(|| "missing kubelet serving cert".to_owned())?;
    let kubelet_client = kubelet_client.ok_or_else(|| "missing kubelet client cert".to_owned())?;
    let (kauthn, kauthz) = build_kubelet_auth(ca_der)?;
    let backend: Arc<dyn StreamingBackend> = Arc::new(HarnessStreamingBackend::new(
        log_root.clone(),
        exec_attach.clone(),
        &args.pod_backend_ports,
        pipeline,
    ));
    let kubelet_requests: KubeletRequestLog = Arc::new(Mutex::new(KubeletRequestRing::new()));
    let kobs_log = Arc::clone(&kubelet_requests);
    let upgrade_observer: rk_kubelet_streaming::UpgradeObserver = Arc::new(move |rec| {
        kobs_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(rec.clone());
    });
    let limits = ServerLimits {
        log_poll_interval: Duration::from_millis(args.kubelet_log_poll_ms.max(1)),
        ..ServerLimits::default()
    };
    let handle = bind_kubelet_listener(
        &args.kubelet_node_name,
        kubelet_serving,
        ca_der,
        Arc::clone(&kauthn),
        Arc::clone(&kauthz),
        Arc::clone(&backend),
        limits,
        true,
        Arc::clone(&upgrade_observer),
    )
    .await?;
    let kubelet_port = handle.local_addr().port();
    Box::pin(seed_kubelet_node(
        pipeline,
        &args.kubelet_node_name,
        kubelet_port,
        true,
    ))
    .await?;

    let (spdy_handle, spdy_kubelet_url, spdy_kubelet_port, spdy_kubelet_node) =
        if let Some(spdy_node) = &args.kubelet_spdy_node_name {
            let spdy_serving = kubelet_spdy_serving
                .ok_or_else(|| "missing spdy kubelet serving cert".to_owned())?;
            let sh = bind_kubelet_listener(
                spdy_node,
                spdy_serving,
                ca_der,
                kauthn,
                kauthz,
                backend,
                limits,
                false,
                upgrade_observer,
            )
            .await?;
            let spdy_port = sh.local_addr().port();
            Box::pin(seed_kubelet_node(pipeline, spdy_node, spdy_port, false)).await?;
            (
                Some(sh),
                Some(format!("https://127.0.0.1:{spdy_port}")),
                Some(spdy_port),
                Some(spdy_node.clone()),
            )
        } else {
            (None, None, None, None)
        };

    let node_proxy = Arc::new(
        NodeProxy::new(NodeProxyConfig {
            kubelet: KubeletClientConfig {
                ca: vec![CertificateDer::from(ca_der.to_vec())],
                client_cert_chain: vec![CertificateDer::from(kubelet_client.cert_der)],
                client_key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    kubelet_client.key_pkcs8_der.to_vec(),
                ))),
                default_port: kubelet_port,
                preferred_address_types: vec!["InternalIP".to_owned(), "Hostname".to_owned()],
            },
            allow_non_global_unicast: true,
            ..NodeProxyConfig::default()
        })
        .map_err(|e| format!("build NodeProxy: {e}"))?,
    );
    Ok(KubeletRig {
        _temp_log_dir: temp_log_dir,
        _temp_exec_dir: temp_exec_dir,
        handle,
        spdy_handle,
        node_proxy,
        exec_attach,
        kubelet_requests,
        kubelet_url: format!("https://127.0.0.1:{kubelet_port}"),
        kubelet_port,
        spdy_kubelet_url,
        spdy_kubelet_port,
        spdy_kubelet_node,
        log_root,
        exec_root,
    })
}

async fn run_admin_loop_until<F>(
    admin_listener: TcpListener,
    pipeline: &ApiPipeline<MvccCacher>,
    requests: &RequestLog,
    kubelet_requests: Option<&KubeletRequestLog>,
    rbac_store: Option<&SnapshotStore>,
    enable_webhooks: bool,
    shutdown: F,
) where
    F: Future<Output = ()>,
{
    let serve_admin = async {
        while let Ok((stream, _)) = admin_listener.accept().await {
            if handle_admin_conn(
                stream,
                pipeline,
                requests,
                kubelet_requests,
                rbac_store,
                enable_webhooks,
            )
            .await
            {
                break;
            }
        }
    };

    tokio::select! {
        biased;
        () = shutdown => {}
        () = serve_admin => {}
    }
}

async fn run_admin_loop(
    admin_listener: TcpListener,
    pipeline: &ApiPipeline<MvccCacher>,
    requests: &RequestLog,
    kubelet_requests: Option<&KubeletRequestLog>,
    rbac_store: Option<&SnapshotStore>,
    enable_webhooks: bool,
) -> Result<(), String> {
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("install SIGINT handler: {e}"))?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("install SIGTERM handler: {e}"))?;

    let signal_fut = async {
        tokio::select! {
            biased;
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
    };

    run_admin_loop_until(
        admin_listener,
        pipeline,
        requests,
        kubelet_requests,
        rbac_store,
        enable_webhooks,
        signal_fut,
    )
    .await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Built-in `metrics.k8s.io/v1beta1` (`--enable-metrics-api`,
// `--metrics-fixture`; `tools/kubectl-top`)
// ---------------------------------------------------------------------------

/// Largest fixture CPU rate (64 cores): keeps every cumulative counter the
/// fixture renders within f64's exact-integer range for the harness's
/// lifetime, so the engine's `Δcpu / Δt` rate is exactly the fixture rate.
const FIXTURE_MAX_MILLICORES: u64 = 64_000;
/// Largest fixture working set (`2^53` bytes, exactly representable).
const FIXTURE_MAX_MEMORY: u64 = 1 << 53;
/// Offset added to the elapsed time so the first counters are non-zero.
const FIXTURE_COUNTER_BASE_MS: u64 = 60_000;

/// A constant CPU rate and working set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FixtureUsage {
    cpu_millicores: u64,
    memory_bytes: u64,
}

/// One container series of a fixture node.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FixtureContainer {
    namespace: String,
    pod: String,
    container: String,
    usage: FixtureUsage,
}

/// One node's fixture `/metrics/resource`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FixtureNode {
    name: String,
    usage: FixtureUsage,
    containers: Vec<FixtureContainer>,
}

fn fixture_str(v: &serde_json::Value, key: &str, ctx: &str) -> Result<String, String> {
    match v.get(key).and_then(serde_json::Value::as_str) {
        Some(s) if !s.is_empty() && !s.contains(['"', '\\', '\n', '{', '}', ',']) => {
            Ok(s.to_owned())
        }
        _ => Err(format!(
            "metrics fixture {ctx}: missing or invalid string {key:?}"
        )),
    }
}

fn fixture_usage(v: &serde_json::Value, ctx: &str) -> Result<FixtureUsage, String> {
    let num = |key: &str, max: u64| -> Result<u64, String> {
        v.get(key)
            .and_then(serde_json::Value::as_u64)
            .filter(|&n| n <= max)
            .ok_or_else(|| format!("metrics fixture {ctx}: {key:?} must be an integer <= {max}"))
    };
    Ok(FixtureUsage {
        cpu_millicores: num("cpu_millicores", FIXTURE_MAX_MILLICORES)?,
        memory_bytes: num("memory_bytes", FIXTURE_MAX_MEMORY)?,
    })
}

/// Parses `{"nodes": [{"name", "cpu_millicores", "memory_bytes", "pods":
/// [{"namespace", "name", "containers": [{"name", "cpu_millicores",
/// "memory_bytes"}]}]}]}`.
fn parse_metrics_fixture(raw: &[u8]) -> Result<Vec<FixtureNode>, String> {
    let doc: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("metrics fixture: invalid JSON: {e}"))?;
    let nodes = doc
        .get("nodes")
        .and_then(serde_json::Value::as_array)
        .ok_or("metrics fixture: missing \"nodes\" array")?;
    let mut out = Vec::with_capacity(nodes.len());
    let mut seen = HashSet::new();
    for n in nodes {
        let name = fixture_str(n, "name", "node")?;
        if !seen.insert(name.clone()) {
            return Err(format!("metrics fixture: duplicate node {name:?}"));
        }
        let usage = fixture_usage(n, &format!("node {name}"))?;
        let mut containers = Vec::new();
        let pods = n.get("pods").and_then(serde_json::Value::as_array);
        for p in pods.into_iter().flatten() {
            let namespace = fixture_str(p, "namespace", &format!("node {name} pod"))?;
            let pod = fixture_str(p, "name", &format!("node {name} pod"))?;
            let ctx = format!("pod {namespace}/{pod}");
            let cs = p
                .get("containers")
                .and_then(serde_json::Value::as_array)
                .filter(|cs| !cs.is_empty())
                .ok_or_else(|| format!("metrics fixture {ctx}: missing \"containers\""))?;
            for c in cs {
                let container = fixture_str(c, "name", &ctx)?;
                let usage = fixture_usage(c, &format!("{ctx} container {container}"))?;
                containers.push(FixtureContainer {
                    namespace: namespace.clone(),
                    pod: pod.clone(),
                    container,
                    usage,
                });
            }
        }
        out.push(FixtureNode {
            name,
            usage,
            containers,
        });
    }
    Ok(out)
}

/// `ns` nanoseconds as exact decimal seconds (`S.nnnnnnnnn`).
fn fixture_seconds(ns: u64) -> String {
    format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000)
}

/// The kubelet `/metrics/resource` exposition of `node` at `now_ms`
/// (`elapsed_ms` after the harness started), every sample carrying the
/// kubelet's millisecond timestamp. A rate of `m` millicores is a counter of
/// `m × 1000 ns` per elapsed millisecond, so the engine's
/// `Δcpu_ns × 10⁹ / Δt_ns` is exactly `m × 10⁶` nanocores.
fn render_fixture_exposition(
    node: &FixtureNode,
    start_s: u64,
    now_ms: u64,
    elapsed_ms: u64,
) -> String {
    let ms = elapsed_ms.saturating_add(FIXTURE_COUNTER_BASE_MS);
    let cpu = |u: &FixtureUsage| {
        fixture_seconds(u.cpu_millicores.saturating_mul(1_000).saturating_mul(ms))
    };
    let mut lines = vec![
        "# TYPE node_cpu_usage_seconds_total counter".to_owned(),
        format!("node_cpu_usage_seconds_total {} {now_ms}", cpu(&node.usage)),
        "# TYPE node_memory_working_set_bytes gauge".to_owned(),
        format!(
            "node_memory_working_set_bytes {} {now_ms}",
            node.usage.memory_bytes
        ),
    ];
    for c in &node.containers {
        let labels = format!(
            "container=\"{}\",namespace=\"{}\",pod=\"{}\"",
            c.container, c.namespace, c.pod
        );
        lines.push(format!(
            "container_cpu_usage_seconds_total{{{labels}}} {} {now_ms}",
            cpu(&c.usage)
        ));
        lines.push(format!(
            "container_memory_working_set_bytes{{{labels}}} {} {now_ms}",
            c.usage.memory_bytes
        ));
        lines.push(format!(
            "container_start_time_seconds{{{labels}}} {start_s} {now_ms}"
        ));
    }
    lines.push("scrape_error 0\n".to_owned());
    lines.join("\n")
}

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A [`rk_metrics_api::MetricsApi`] (default sampling policy, system clock)
/// with one in-process [`rk_metrics_api::TextSource`] per fixture node.
fn fixture_metrics_api(nodes: Vec<FixtureNode>) -> rk_metrics_api::MetricsApi {
    let start = SystemTime::now();
    let start_ms = unix_ms(start);
    let start_s = start_ms / 1_000;
    let sources: Vec<Arc<dyn rk_metrics_api::MetricsSource>> = nodes
        .into_iter()
        .map(|node| {
            let name = node.name.clone();
            let src: Arc<dyn rk_metrics_api::MetricsSource> =
                Arc::new(rk_metrics_api::TextSource::new(name, move || {
                    let now_ms = unix_ms(SystemTime::now());
                    render_fixture_exposition(
                        &node,
                        start_s,
                        now_ms,
                        now_ms.saturating_sub(start_ms),
                    )
                }));
            src
        })
        .collect();
    let api = rk_metrics_api::MetricsApi::new(rk_metrics_api::MetricsConfig::default());
    api.set_sources(sources);
    api
}

/// The opt-in aggregation layer (`--enable-aggregation`) and built-in
/// `metrics.k8s.io/v1beta1` (`--enable-metrics-api` / `--metrics-fixture`).
fn with_optional_apis(
    mut raw_pipeline: ApiPipeline<MvccCacher>,
    args: &Args,
    client_ca_pem: &str,
) -> Result<ApiPipeline<MvccCacher>, String> {
    if args.enable_aggregation {
        // A long resync: the automanaged `onstart` `APIService`s are
        // registered once below, and no periodic status write ever races
        // a read-only sweep's revision check (`tools/kubectl-top`).
        raw_pipeline = raw_pipeline.with_aggregation(
            AggregationConfig::generate(client_ca_pem)
                .map_err(|e| format!("aggregation config: {e}"))?
                .with_resync_interval(Duration::from_secs(3600)),
        );
    }
    if args.enable_metrics_api {
        let fixture = match &args.metrics_fixture {
            Some(path) => {
                let raw = std::fs::read(path)
                    .map_err(|e| format!("read --metrics-fixture {}: {e}", path.display()))?;
                parse_metrics_fixture(&raw)?
            }
            None => Vec::new(),
        };
        raw_pipeline = raw_pipeline.with_metrics_api(Arc::new(fixture_metrics_api(fixture)));
    }
    Ok(raw_pipeline)
}

/// Registers the automanaged `onstart` local `APIService`s (e.g.
/// `v1beta1.metrics.k8s.io`) before `READY`.
async fn register_onstart_api_services(
    pipeline: &ApiPipeline<MvccCacher>,
    enabled: bool,
) -> Result<(), String> {
    if enabled {
        Box::pin(pipeline.reconcile_aggregation())
            .await
            .map_err(|e| format!("register onstart APIServices: {e}"))?;
    }
    Ok(())
}

fn crds_enabled(args: &Args) -> bool {
    args.enable_crds || std::env::var_os("RK_HARNESS_CRDS").is_some_and(|v| v == "1")
}

fn maybe_enable_crds(pipeline: ApiPipeline<MvccCacher>, enable: bool) -> ApiPipeline<MvccCacher> {
    // `--enable-crds` or `RK_HARNESS_CRDS=1` also serves `apiextensions.k8s.io/v1` CRDs
    // (off by default: the Phase-1 discovery goldens stay unchanged).
    if enable {
        pipeline.with_crds()
    } else {
        pipeline
    }
}

fn attach_kubelet_ready_fields(ready_obj: &mut serde_json::Value, args: &Args, rig: &KubeletRig) {
    ready_obj["kubelet_url"] = serde_json::json!(rig.kubelet_url);
    ready_obj["kubelet_port"] = serde_json::json!(rig.kubelet_port);
    ready_obj["kubelet_node"] = serde_json::json!(args.kubelet_node_name);
    ready_obj["kubelet_log_dir"] = serde_json::json!(rig.log_root.display().to_string());
    if !args.pod_backend_ports.is_empty() {
        ready_obj["pod_backend_ports"] = serde_json::json!(args.pod_backend_ports);
    }
    if let Some(exec_root) = &rig.exec_root {
        ready_obj["kubelet_exec_root"] = serde_json::json!(exec_root.display().to_string());
        ready_obj["exec_mount_namespace"] = serde_json::json!(kernel_jail_available());
    }
    if let (Some(url), Some(port), Some(node)) = (
        &rig.spdy_kubelet_url,
        rig.spdy_kubelet_port,
        &rig.spdy_kubelet_node,
    ) {
        ready_obj["spdy_kubelet_url"] = serde_json::json!(url);
        ready_obj["spdy_kubelet_port"] = serde_json::json!(port);
        ready_obj["spdy_kubelet_node"] = serde_json::json!(node);
    }
}

async fn shutdown_kubelet_rig(kubelet_rig: Option<KubeletRig>) {
    let Some(rig) = kubelet_rig else {
        return;
    };
    rig.handle.shutdown().await;
    if let Some(spdy_handle) = rig.spdy_handle {
        spdy_handle.shutdown().await;
    }
    if let Some(mgr) = rig.exec_attach {
        mgr.shutdown();
    }
}

#[allow(clippy::too_many_lines)]
async fn run_harness(
    args: Args,
    api_std: StdTcpListener,
    admin_std: StdTcpListener,
    material: PreparedMaterial,
) -> Result<(), String> {
    let cfg = MvccConfig {
        ring_max_events: args.ring_max_events,
        ring_max_bytes: args.ring_max_bytes,
        watch_queue_capacity: args.watch_queue_capacity,
        ..MvccConfig::default()
    };
    let enable_crds = crds_enabled(&args);
    let mut raw_pipeline =
        maybe_enable_crds(ApiPipeline::new(MvccCacher::with_config(cfg)), enable_crds);
    if args.enable_webhooks {
        let client_identity = material.webhook_client.map(|cert| ClientIdentity {
            chain: vec![CertificateDer::from(cert.cert_der)],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pkcs8_der.to_vec())),
        });
        raw_pipeline = raw_pipeline.with_webhook_options(WebhookOptions {
            client_identity,
            dial_override: None,
            allow_loopback_for_tests: true,
        });
    }
    if args.enable_admission {
        raw_pipeline = raw_pipeline.with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::new()),
        });
    }
    let (rbac_store, sa_issuer) = if args.enable_rbac {
        let store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&store)));
        let chain = AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)])
            .map_err(|e| format!("build RBAC AuthorizerChain: {e}"))?;
        let signing_key =
            SigningKey::generate().map_err(|e| format!("generate SA JWT signing key: {e}"))?;
        let key_ring = Arc::new(SigningKeyRing::new(signing_key));
        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(SA_TOKEN_ISSUER, key_ring)
                .map_err(|e| format!("build SA token issuer: {e}"))?,
        );
        raw_pipeline = raw_pipeline
            .with_authorizer(RbacChainAdapter { chain })
            .with_rbac_snapshot_store(Arc::clone(&store))
            .with_token_issuer(Arc::clone(&issuer));
        (Some(store), Some(issuer))
    } else {
        (None, None)
    };
    raw_pipeline = with_optional_apis(raw_pipeline, &args, &material.ca_pem)?;
    let pipeline = Arc::new(raw_pipeline);
    if args.enable_webhooks && enable_crds {
        pipeline
            .enable_conversion_webhooks()
            .map_err(|e| format!("enable conversion webhooks: {e}"))?;
    }
    Box::pin(seed_namespaces(
        &pipeline,
        args.enable_admission || args.enable_rbac,
        args.enable_admission,
    ))
    .await?;
    if rbac_store.is_some() {
        Box::pin(seed_bootstrap_rbac(&pipeline)).await?;
        pipeline
            .refresh_rbac_snapshot()
            .await
            .map_err(|e| format!("refresh RBAC snapshot: {e}"))?;
    }
    Box::pin(register_onstart_api_services(
        &pipeline,
        args.enable_aggregation,
    ))
    .await?;

    let (sim_shutdown_tx, sim_task, controller_handle, crd_sync_tx, crd_sync_task) =
        start_sim_and_controllers(&args, enable_crds, &pipeline).await?;

    let ca_bundle =
        CaBundle::from_single_der(&material.ca_der).map_err(|e| format!("CA bundle: {e}"))?;
    let token_str = material.bootstrap_token.as_token_str().to_owned();
    let mut chain = AuthenticatorChain::new()
        .with_x509(Arc::new(X509Authenticator::new(ca_bundle)))
        .with_bootstrap(Arc::new(BootstrapTokenAuthenticator::new(vec![
            material.bootstrap_token,
        ])));
    if let Some(issuer) = &sa_issuer {
        chain = chain.with_service_account(Arc::clone(issuer));
    }
    let bound_pipeline = Arc::clone(&pipeline);
    let bound_source: Arc<dyn rk_apiserver::BoundObjectSource> = bound_pipeline;
    let authn = ChainAuthenticator::new(chain, bound_source);

    let api_listener =
        TcpListener::from_std(api_std).map_err(|e| format!("tokio api listener: {e}"))?;
    let admin_listener =
        TcpListener::from_std(admin_std).map_err(|e| format!("tokio admin listener: {e}"))?;

    let kubelet_rig = if args.enable_node_proxy {
        Some(
            Box::pin(start_kubelet_node_proxy(
                &args,
                &pipeline,
                &material.ca_der,
                material.kubelet_serving,
                material.kubelet_spdy_serving,
                material.kubelet_client,
            ))
            .await?,
        )
    } else {
        None
    };

    let requests: RequestLog = Arc::new(Mutex::new(RequestRing::new()));
    let obs_log = Arc::clone(&requests);
    let mut api_builder = ApiServer::new(Arc::clone(&pipeline))
        .with_authenticator(authn)
        .with_tls(material.tls)
        .map_err(|e| format!("configure TLS: {e}"))?
        .with_bookmark_interval(Duration::from_millis(args.bookmark_interval_ms))
        .with_request_observer(move |rec| {
            let mut guard = obs_log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(rec.clone());
        });
    if let Some(rig) = &kubelet_rig {
        api_builder = api_builder.with_node_proxy(Arc::clone(&rig.node_proxy));
    }
    let server = api_builder
        .serve(api_listener)
        .map_err(|e| format!("serve API server: {e}"))?;

    let mut ready_obj = serde_json::json!({
        "url": material.server_url,
        "admin_url": material.admin_url,
        "kubeconfig": args.kubeconfig.display().to_string(),
        "bootstrap_token": token_str,
    });
    if args.enable_webhooks {
        ready_obj["webhook_client_ca_pem"] = serde_json::json!(material.ca_pem);
    }
    if let Some(ro_path) = &args.readonly_kubeconfig {
        ready_obj["readonly_kubeconfig"] = serde_json::json!(ro_path.display().to_string());
    }
    if let Some(rig) = &kubelet_rig {
        attach_kubelet_ready_fields(&mut ready_obj, &args, rig);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "READY {ready_obj}").map_err(|e| format!("write stdout: {e}"))?;
    out.flush().map_err(|e| format!("flush stdout: {e}"))?;
    drop(out);

    let kubelet_requests = kubelet_rig
        .as_ref()
        .map(|rig| Arc::clone(&rig.kubelet_requests));
    run_admin_loop(
        admin_listener,
        &pipeline,
        &requests,
        kubelet_requests.as_ref(),
        rbac_store.as_deref(),
        args.enable_webhooks,
    )
    .await?;

    if let Some(rig) = &kubelet_rig {
        if let Some(mgr) = &rig.exec_attach {
            mgr.shutdown();
        }
    }
    let shutdown_errors = shutdown_sim_and_controllers(
        sim_shutdown_tx,
        sim_task,
        controller_handle,
        crd_sync_tx,
        crd_sync_task,
    )
    .await;
    server.shutdown().await;
    shutdown_kubelet_rig(kubelet_rig).await;
    if !shutdown_errors.is_empty() {
        return Err(shutdown_errors.join("; "));
    }
    Ok(())
}
fn main() -> Result<(), String> {
    let args = parse_args()?;
    let api_std = bind_ephemeral()?;
    let admin_std = bind_ephemeral()?;
    let api_addr = api_std.local_addr().map_err(|e| format!("api addr: {e}"))?;
    let admin_addr = admin_std
        .local_addr()
        .map_err(|e| format!("admin addr: {e}"))?;

    let material = prepare_tls_and_kubeconfig(
        api_addr,
        admin_addr,
        &args.kubeconfig,
        args.readonly_kubeconfig.as_deref(),
        args.enable_node_proxy
            .then_some(args.kubelet_node_name.as_str()),
        args.kubelet_spdy_node_name.as_deref(),
        args.enable_webhooks,
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(32)
        .enable_all()
        .build()
        .map_err(|e| format!("build tokio runtime: {e}"))?;

    rt.block_on(run_harness(args, api_std, admin_std, material))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_rbac::{PolicyRule, RoleRef, Subject as RbacSubject};
    use rk_kubelet_streaming::ContainerLogStatus;

    #[tokio::test]
    async fn rbac_sync_endpoint_routes_through_pipeline_monotonic_gate() {
        let store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&store)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let pipeline = Arc::new(
            ApiPipeline::new(MvccCacher::new())
                .with_authorizer(RbacChainAdapter { chain })
                .with_rbac_snapshot_store(Arc::clone(&store))
                .with_auth_apis(),
        );
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let opts = WriteOpts::new(&admin, false);
        pipeline
            .create::<Namespace>(
                "",
                Namespace {
                    metadata: ObjectMeta {
                        name: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..Namespace::default()
                },
                &opts,
            )
            .await
            .expect("ns");
        pipeline
            .create::<Role>(
                "demo",
                Role {
                    metadata: ObjectMeta {
                        name: "cm-reader".to_owned(),
                        namespace: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    rules: Some(vec![PolicyRule {
                        verbs: Some(vec!["list".to_owned()]),
                        api_groups: vec![String::new()],
                        resources: vec!["configmaps".to_owned()],
                        ..PolicyRule::default()
                    }]),
                    ..Role::default()
                },
                &opts,
            )
            .await
            .expect("role");
        pipeline
            .create::<RoleBinding>(
                "demo",
                RoleBinding {
                    metadata: ObjectMeta {
                        name: "alice-cm".to_owned(),
                        namespace: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    subjects: vec![RbacSubject {
                        kind: "User".to_owned(),
                        name: "alice".to_owned(),
                        namespace: String::new(),
                        api_group: "rbac.authorization.k8s.io".to_owned(),
                    }],
                    role_ref: RoleRef {
                        api_group: "rbac.authorization.k8s.io".to_owned(),
                        kind: "Role".to_owned(),
                        name: "cm-reader".to_owned(),
                    },
                    ..RoleBinding::default()
                },
                &opts,
            )
            .await
            .expect("rb");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests: RequestLog = Arc::new(Mutex::new(RequestRing::new()));

        let pipe_srv = Arc::clone(&pipeline);
        let store_srv = Arc::clone(&store);
        let reqs_srv = Arc::clone(&requests);
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle_admin_conn(
                stream,
                &pipe_srv,
                &reqs_srv,
                None,
                Some(store_srv.as_ref()),
                false,
            )
            .await
        });

        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"POST /rbac/sync HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write");
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.expect("read");
        assert!(!srv.await.expect("join"));
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK from /rbac/sync, got: {resp_str}"
        );
        let (_, body) = resp_str.split_once("\r\n\r\n").expect("http split");
        let v: serde_json::Value = serde_json::from_str(body).expect("json");
        assert!(v["generation"].as_u64().unwrap_or(0) >= 1, "{v}");
        assert!(v["revision"].as_u64().unwrap_or(0) >= 1, "{v}");
    }

    #[test]
    fn resolve_executable_stays_within_container_root() {
        let td = tempfile::tempdir().expect("tempdir");
        let cdir = td.path().join("ctr");
        std::fs::create_dir_all(cdir.join("tmp")).expect("mkdir");
        let tool = cdir.join("my-tool");
        std::fs::write(&tool, "#!/bin/sh\necho ok\n").expect("write");
        let mut perms = std::fs::metadata(&tool).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&tool, perms).expect("chmod");

        // Relative executable resolves against `cdir`, not harness CWD.
        assert_eq!(resolve_executable("./my-tool", &cdir), Some(tool.clone()));
        assert_eq!(resolve_executable("./missing-tool", &cdir), None);
        assert_eq!(resolve_executable("../escape", &cdir), None);
        assert_eq!(resolve_executable("/no/such/binary", &cdir), None);
    }

    fn jail_test_target() -> ContainerRef {
        ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "p".to_owned(),
                uid: None,
            },
            container: "main".to_owned(),
        }
    }

    /// Canonical temp layout for kernel-jail tests: `root/ctr` (container dir,
    /// `/work`), `root/stage` (staging mountpoint), and host-only siblings.
    struct JailFixture {
        _td: tempfile::TempDir,
        root: PathBuf,
        cdir: PathBuf,
        stage: PathBuf,
    }

    impl JailFixture {
        fn new() -> Self {
            let td = tempfile::tempdir().expect("tempdir");
            let root = std::fs::canonicalize(td.path()).expect("canonicalize");
            let cdir = root.join("ctr");
            let stage = root.join("stage");
            std::fs::create_dir_all(cdir.join("tmp")).expect("mkdir cdir/tmp");
            std::fs::create_dir_all(&stage).expect("mkdir stage");
            Self {
                _td: td,
                root,
                cdir,
                stage,
            }
        }

        fn cmd(&self, prog: &str, args: &[&str], tty: bool) -> Command {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            build_jail_command(
                prog,
                &args,
                &self.cdir,
                &self.stage,
                &jail_test_target(),
                tty,
            )
            .expect("jail command")
        }

        fn sh(&self, script: &str) -> std::process::Output {
            self.cmd("sh", &["-c", script], false)
                .stdin(Stdio::null())
                .output()
                .expect("run jail")
        }
    }

    /// Returns `true` when the real kernel jail is available. Otherwise proves
    /// exec FAILS CLOSED (no host fallback) and returns `false`, unless
    /// `RK_REQUIRE_KERNEL_JAIL` is set, which makes unavailability a failure.
    fn kernel_jail_or_fail_closed() -> bool {
        if kernel_jail_available() {
            return true;
        }
        assert!(
            std::env::var_os("RK_REQUIRE_KERNEL_JAIL").is_none(),
            "RK_REQUIRE_KERNEL_JAIL is set but the kernel jail is unavailable"
        );
        let fx = JailFixture::new();
        let err = build_jail_command(
            "sh",
            &["-c".to_owned(), "true".to_owned()],
            &fx.cdir,
            &fx.stage,
            &jail_test_target(),
            false,
        )
        .expect_err("exec must fail closed without the kernel jail");
        assert!(
            (err.message().contains("unconfined") && err.message().contains("unshare"))
                || err.message().contains("uid/gid 0"),
            "unexpected fail-closed error: {}",
            err.message()
        );
        eprintln!("SKIP: kernel jail unavailable on this host; verified fail-closed");
        false
    }

    fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':').map(str::trim))
    }

    #[test]
    fn kernel_jail_denies_host_escapes_while_sh_tar_cat_work() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let fx = JailFixture::new();
        let secret = fx.root.join("host-secret.txt");
        std::fs::write(&secret, "TOPSECRET\n").expect("write secret");

        // `../escape.txt` (relative) and `/var/tmp/...` / `/etc/...` (absolute) are denied.
        let rel = fx.sh("echo x > ../escape.txt");
        assert!(
            !rel.status.success(),
            "../escape.txt unexpectedly succeeded"
        );
        assert!(!fx.root.join("escape.txt").exists(), "../escape.txt leaked");
        let var_probe = format!("rk-jail-var-tmp-escape-{}", std::process::id());
        let abs = fx.sh(&format!("echo x > /var/tmp/{var_probe}"));
        assert!(
            !abs.status.success(),
            "/var/tmp escape unexpectedly succeeded"
        );
        assert!(
            !Path::new("/var/tmp").join(&var_probe).exists(),
            "/var/tmp escape leaked onto the host"
        );
        let etc = fx.sh("echo x > /etc/rk-jail-escape");
        assert!(!etc.status.success(), "/etc write unexpectedly succeeded");

        // Host files outside `/work` and `/tmp` are unreachable for `cat` and `tar`.
        let secret_s = secret.to_string_lossy().into_owned();
        let cat_secret = fx.sh(&format!("cat {secret_s}"));
        assert!(!cat_secret.status.success(), "cat of host file succeeded");
        assert!(!String::from_utf8_lossy(&cat_secret.stdout).contains("TOPSECRET"));
        let tar_secret = fx.sh(&format!("tar -cf - {secret_s} | tar -xOf -"));
        assert!(
            !String::from_utf8_lossy(&tar_secret.stdout).contains("TOPSECRET"),
            "tar exfiltrated a host file"
        );

        // `sh -c`, `tar` and `cat` work inside `/work` and `/tmp`.
        let ok = fx.sh("echo ok-cwd > ./ok.txt && echo ok-tmp > /tmp/ok.txt && \
             printf tar-data > /tmp/in.txt && tar -cf - -C /tmp in.txt | tar -xf - -C /work && \
             cat /work/in.txt");
        assert!(
            ok.status.success(),
            "in-jail sh/tar/cat failed: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok.stdout), "tar-data");
        let read = |p: PathBuf| std::fs::read_to_string(p).expect("read").trim().to_owned();
        assert_eq!(read(fx.cdir.join("ok.txt")), "ok-cwd");
        assert_eq!(read(fx.cdir.join("tmp").join("ok.txt")), "ok-tmp");
        assert_eq!(read(fx.cdir.join("in.txt")), "tar-data");

        // A container-local `./rel-tool` runs with cwd `/work` and its `/tmp`
        // write lands in `cdir/tmp`, never the host `/tmp`.
        let probe = format!("rk-jail-rel-probe-{}", std::process::id());
        let tool = fx.cdir.join("rel-tool");
        std::fs::write(
            &tool,
            format!("#!/bin/sh\necho \"ok:$TMPDIR\"\necho hi > /tmp/{probe}\n"),
        )
        .expect("write rel-tool");
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let rel_out = fx
            .cmd("./rel-tool", &[], false)
            .stdin(Stdio::null())
            .output()
            .expect("run rel-tool");
        assert!(
            rel_out.status.success() && rel_out.stderr.is_empty(),
            "rel-tool failed: status={} stderr={}",
            rel_out.status,
            String::from_utf8_lossy(&rel_out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&rel_out.stdout).trim(), "ok:/tmp");
        assert!(fx.cdir.join("tmp").join(&probe).is_file());
        assert!(
            !Path::new("/tmp").join(&probe).exists(),
            "rel-tool wrote host /tmp"
        );

        // Concurrent jails share the staging mountpoint without colliding.
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let mut c = fx.cmd(
                    "sh",
                    &["-c", &format!("echo c{i} > /tmp/conc-{i}.txt")],
                    false,
                );
                c.stdin(Stdio::null())
                    .spawn()
                    .expect("spawn concurrent jail")
            })
            .collect();
        for (i, mut h) in handles.into_iter().enumerate() {
            assert!(
                h.wait().expect("wait").success(),
                "concurrent jail {i} failed"
            );
            assert_eq!(
                read(fx.cdir.join("tmp").join(format!("conc-{i}.txt"))),
                format!("c{i}")
            );
        }
    }

    #[test]
    fn kernel_jail_has_private_proc_and_drops_all_capabilities() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let fx = JailFixture::new();
        let out = fx.sh(
            "cat /proc/self/status; echo '--- pids'; ls /proc; echo '--- init'; \
             tr '\\0' ' ' < /proc/1/cmdline; echo; echo '--- mount'; \
             if mount -t tmpfs rk /tmp 2>/dev/null; then echo MOUNTED; else echo mount-denied; fi; \
             if unshare -r -m umount -l /work/tmp 2>/dev/null; \
             then echo NESTED-UNMOUNTED; else echo nested-denied; fi",
        );
        assert!(
            out.status.success(),
            "jail status probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let (status, rest) = text.split_once("--- pids").expect("pids marker");
        let (pids, rest) = rest.split_once("--- init").expect("init marker");
        let (init, mount) = rest.split_once("--- mount").expect("mount marker");

        for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            let v = status_field(status, key).unwrap_or_else(|| panic!("{key} missing"));
            assert!(
                !v.is_empty() && v.bytes().all(|b| b == b'0'),
                "{key} must be all-zero inside the jail, got {v:?}"
            );
        }
        assert_eq!(status_field(status, "NoNewPrivs"), Some("1"));
        let host_uid = rustix::process::getuid().as_raw().to_string();
        assert_eq!(
            status_field(status, "Uid").and_then(|v| v.split_whitespace().next()),
            Some(host_uid.as_str()),
            "payload must run as the identity-mapped harness uid"
        );
        for key in ["Uid", "Gid"] {
            let ids: Vec<&str> = status_field(status, key)
                .unwrap_or_else(|| panic!("{key} missing"))
                .split_whitespace()
                .collect();
            assert!(
                ids.len() == 4 && ids.iter().all(|v| *v != "0"),
                "payload must never run with {key} 0 (real/eff/saved/fs), got {ids:?}"
            );
        }
        assert_eq!(
            status_field(status, "SigIgn"),
            Some("0000000000000000"),
            "payload must start with default signal dispositions"
        );

        let visible: Vec<u32> = pids
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect();
        assert!(
            !visible.is_empty() && visible.len() <= 8,
            "private /proc must expose only the jail's own PIDs, got {visible:?}"
        );
        let host_pid = std::process::id();
        assert!(
            host_pid <= 8 || !visible.contains(&host_pid),
            "host PID {host_pid} visible inside the jail: {visible:?}"
        );
        assert!(
            init.contains("pivot_root"),
            "PID 1 inside the jail must be the jail init, got {init:?}"
        );
        assert!(
            mount.contains("mount-denied"),
            "capability-less payload must not mount: {mount:?}"
        );
        assert!(
            mount.contains("nested-denied"),
            "nested user namespace must not unmount the locked /work/tmp pin: {mount:?}"
        );
    }

    #[test]
    fn kernel_jail_tmp_symlink_swap_cannot_redirect_tmp() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let fx = JailFixture::new();
        let outside = fx.root.join("outside");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        // In-jail attack: `/work/tmp` is a pinned mountpoint and cannot be moved,
        // removed, or replaced by a symlink.
        let attack = fx.sh(&format!(
            "mv /work/tmp /work/tmp.old 2>/dev/null && echo SWAPPED; \
             rmdir /work/tmp 2>/dev/null && echo REMOVED; \
             ln -sfn {} /work/tmp 2>/dev/null; echo done",
            outside.display()
        ));
        let attack_out = String::from_utf8_lossy(&attack.stdout).into_owned();
        assert!(
            attack_out.contains("done")
                && !attack_out.contains("SWAPPED")
                && !attack_out.contains("REMOVED"),
            "container replaced /work/tmp: {attack_out:?}"
        );
        assert!(
            std::fs::symlink_metadata(fx.cdir.join("tmp")).is_ok_and(|m| m.file_type().is_dir()),
            "cdir/tmp must remain a real directory"
        );

        // Strongest case: `cdir/tmp` IS a symlink to a host dir outside the
        // container when the next exec starts (as if swapped while no jail ran).
        std::fs::remove_dir_all(fx.cdir.join("tmp")).expect("rm tmp");
        std::os::unix::fs::symlink(&outside, fx.cdir.join("tmp")).expect("symlink tmp");

        // (a) The jail script itself refuses the symlinked source (fd-verified).
        let mut raw_cmd = Command::new(ENV_BIN);
        push_jail_argv(&mut raw_cmd, &fx.stage, &fx.cdir);
        let raw = raw_cmd
            .args(["sh", "-c", "echo pwned > /tmp/redirect-probe"])
            .current_dir(&fx.cdir)
            .stdin(Stdio::null())
            .output()
            .expect("run raw jail");
        assert_eq!(
            raw.status.code(),
            Some(JAIL_REFUSED_EXIT),
            "jail must refuse a symlinked /tmp source: stderr={}",
            String::from_utf8_lossy(&raw.stderr)
        );
        assert!(!outside.join("redirect-probe").exists(), "/tmp redirected");

        // (b) The harness path unlinks the symlink (never following it), recreates
        // a real dir, and the exec's `/tmp` stays isolated from the symlink target.
        let ok = fx.sh("echo isolated > /tmp/redirect-probe");
        assert!(
            ok.status.success(),
            "exec after self-heal failed: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert!(!outside.join("redirect-probe").exists(), "/tmp redirected");
        assert!(
            std::fs::read_dir(&outside)
                .expect("read outside")
                .next()
                .is_none(),
            "symlink target was touched"
        );
        assert!(
            std::fs::symlink_metadata(fx.cdir.join("tmp")).is_ok_and(|m| m.file_type().is_dir())
        );
        assert_eq!(
            std::fs::read_to_string(fx.cdir.join("tmp").join("redirect-probe"))
                .expect("read probe")
                .trim(),
            "isolated"
        );
    }

    #[test]
    fn status_proves_nonroot_fails_closed_on_any_root_id() {
        let ok = "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert!(status_proves_nonroot(ok));
        for bad in [
            "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
            "Uid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
            "Uid:\t1000\t1000\t1000\t0\nGid:\t1000\t1000\t1000\t1000\n",
            "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t0\t1000\n",
            "Uid:\t1000\t1000\t1000\t1000\n",
            "Gid:\t1000\t1000\t1000\t1000\n",
            "Uid:\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
            "Uid:\tx\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
            "",
        ] {
            assert!(!status_proves_nonroot(bad), "must fail closed on {bad:?}");
        }
        // This test process itself is never root on CI or dev hosts.
        if !rustix::process::geteuid().is_root() {
            assert!(refuse_root_harness("sh").is_ok());
        }
    }

    /// Child half of [`kernel_jail_refuses_root_launched_harness`]: a no-op
    /// unless re-executed by it as uid 0 inside `unshare --user --map-root-user`.
    #[test]
    fn root_launched_harness_child_probe() {
        if std::env::var_os("RK_ROOT_LAUNCH_CHILD_PROBE").is_none() {
            return;
        }
        assert!(
            rustix::process::geteuid().is_root(),
            "child probe must run as uid 0"
        );
        let fx = JailFixture::new();
        let err = build_jail_command(
            "sh",
            &["-c".to_owned(), "echo ran > /work/ran".to_owned()],
            &fx.cdir,
            &fx.stage,
            &jail_test_target(),
            false,
        )
        .expect_err("a root-launched harness must refuse to build a jail command");
        assert!(
            err.message().contains("uid/gid 0"),
            "unexpected root refusal: {}",
            err.message()
        );
        assert!(!fx.cdir.join("ran").exists());
        println!("RK-ROOT-LAUNCH-REFUSED");
    }

    #[test]
    fn kernel_jail_refuses_root_launched_harness() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        // (a) Jail script: launched with effective uid 0 (root-mapped user
        // namespace), `--map-current-user` would hand uid 0 to the payload.
        let fx = JailFixture::new();
        let mut raw = Command::new(UNSHARE_BIN);
        raw.args(["--user", "--map-root-user", "--"]);
        push_jail_argv(&mut raw, &fx.stage, &fx.cdir);
        let out = raw
            .args(["/bin/sh", "-c", "echo \"uid=$(id -u)\" > /work/root-probe"])
            .current_dir(&fx.cdir)
            .stdin(Stdio::null())
            .output()
            .expect("run jail as root-mapped launcher");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(JAIL_REFUSED_EXIT),
            "jail must refuse a uid-0 launcher: stderr={stderr} probe={:?}",
            std::fs::read_to_string(fx.cdir.join("root-probe")).ok()
        );
        assert!(stderr.contains("uid/gid 0"), "stderr={stderr}");
        assert!(
            !fx.cdir.join("root-probe").exists(),
            "payload ran under a root launcher"
        );

        // (b) Harness: re-exec this test binary as uid 0 and prove
        // `build_jail_command` refuses before spawning anything.
        let exe = std::env::current_exe().expect("current_exe");
        let child = Command::new(UNSHARE_BIN)
            .args(["--user", "--map-root-user", "--"])
            .arg(&exe)
            .args([
                "--exact",
                "tests::root_launched_harness_child_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("RK_ROOT_LAUNCH_CHILD_PROBE", "1")
            .stdin(Stdio::null())
            .output()
            .expect("re-exec test binary as uid 0");
        let child_out = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && child_out.contains("RK-ROOT-LAUNCH-REFUSED"),
            "root-launched harness did not refuse: status={} stdout={child_out} stderr={}",
            child.status,
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[test]
    fn kernel_jail_pins_work_tmp_by_fd_identity_and_mountpoint() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let fx = JailFixture::new();
        let out = fx.sh(
            "stat -c %d:%i /work/tmp /tmp; if [ -L /work/tmp ]; then echo SYMLINK; fi; \
             echo '--- mounts'; while read -r _ _ _ _ mp _; do echo \"$mp\"; done \
             < /proc/self/mountinfo; echo '--- data'; \
             echo via-work > /work/tmp/pin.txt && cat /tmp/pin.txt",
        );
        assert!(
            out.status.success(),
            "pin probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let (ids, rest) = text.split_once("--- mounts").expect("mounts marker");
        let (mounts, data) = rest.split_once("--- data").expect("data marker");
        let ids: Vec<&str> = ids.lines().collect();
        assert!(
            ids.len() == 2 && ids.first() == ids.get(1),
            "/work/tmp and /tmp must share (st_dev, st_ino): {ids:?}"
        );
        let mounts: Vec<&str> = mounts.lines().collect();
        assert!(
            mounts.contains(&"/work/tmp") && mounts.contains(&"/tmp"),
            "/work/tmp and /tmp must both be mountpoints: {mounts:?}"
        );
        assert_eq!(data.trim(), "via-work");
        assert_eq!(
            std::fs::read_to_string(fx.cdir.join("tmp").join("pin.txt"))
                .expect("read pin")
                .trim(),
            "via-work"
        );
    }

    const WORK_TMP_RACE_SEAM: &str = "# rk-test-seam: work-tmp-race\n";
    const PRE_PIVOT_SEAM: &str = "# rk-test-seam: pre-pivot\n";

    #[test]
    fn kernel_jail_work_tmp_swap_races_fail_closed() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        assert!(
            KERNEL_JAIL_SCRIPT.contains(WORK_TMP_RACE_SEAM)
                && KERNEL_JAIL_SCRIPT.contains(PRE_PIVOT_SEAM),
            "jail script lost its /work/tmp pinning seams"
        );
        // (seam, injected race, expected refusal) — each simulates a concurrent
        // writer to the container-writable backing dir swapping `tmp`.
        let cases: [(&str, &str, &str); 5] = [
            // After the O_PATH destination fd is verified, before the mount.
            (
                WORK_TMP_RACE_SEAM,
                "os.rename(\"tmp\", \"tmp.real\", src_dir_fd=wfd, dst_dir_fd=wfd)\n\
                 os.symlink(\"@OUTSIDE@\", \"tmp\", dir_fd=wfd)\n",
                "/work/tmp pin",
            ),
            (
                WORK_TMP_RACE_SEAM,
                "os.rename(\"tmp\", \"tmp.real\", src_dir_fd=wfd, dst_dir_fd=wfd)\n\
                 os.mkdir(\"tmp\", dir_fd=wfd)\n",
                "/work/tmp pin",
            ),
            // After the pin, before `pivot_root`: only the post-pivot check sees it.
            (
                PRE_PIVOT_SEAM,
                "umount \"$jail/work/tmp\"\nmv \"$jail/work/tmp\" \"$jail/work/tmp.real\"\n\
                 ln -s \"@OUTSIDE@\" \"$jail/work/tmp\"\n",
                "not the pinned",
            ),
            (
                PRE_PIVOT_SEAM,
                "umount \"$jail/work/tmp\"\nmv \"$jail/work/tmp\" \"$jail/work/tmp.real\"\n\
                 mkdir \"$jail/work/tmp\"\n",
                "not the pinned",
            ),
            // Same directory, but no longer a mountpoint (unpinned).
            (
                PRE_PIVOT_SEAM,
                "umount \"$jail/work/tmp\"\n",
                "not the pinned",
            ),
        ];
        for (i, (seam, race, want)) in cases.iter().enumerate() {
            let fx = JailFixture::new();
            let outside = fx.root.join("outside");
            std::fs::create_dir_all(&outside).expect("mkdir outside");
            let race = race.replace("@OUTSIDE@", &outside.to_string_lossy());
            let script = KERNEL_JAIL_SCRIPT.replace(seam, &race);
            let mut cmd = Command::new(ENV_BIN);
            push_jail_argv_with(&mut cmd, &fx.stage, &fx.cdir, &script);
            let out = cmd
                .args([
                    "/bin/sh",
                    "-c",
                    "echo ran > /work/ran-probe; echo ran > /work/tmp/ran-probe",
                ])
                .current_dir(&fx.cdir)
                .stdin(Stdio::null())
                .output()
                .expect("run raced jail");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.code(),
                Some(JAIL_REFUSED_EXIT),
                "case {i}: raced /work/tmp must fail closed: stderr={stderr}"
            );
            assert!(stderr.contains(want), "case {i}: stderr={stderr}");
            assert!(
                !fx.cdir.join("ran-probe").exists(),
                "case {i}: payload ran with an unpinned /work/tmp"
            );
            assert!(
                std::fs::read_dir(&outside)
                    .expect("read outside")
                    .next()
                    .is_none(),
                "case {i}: symlink target was touched"
            );
        }
    }

    #[test]
    fn kernel_jail_stty_works_on_pty() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let fx = JailFixture::new();
        let (master, slave) = open_pty().expect("pty");
        let mut cmd = fx.cmd(
            "sh",
            &["-c", "stty -g >/dev/null && stty size && echo stty-ok"],
            true,
        );
        cmd.stdin(Stdio::from(slave.try_clone().expect("dup")))
            .stdout(Stdio::from(slave.try_clone().expect("dup")))
            .stderr(Stdio::from(slave));
        let mut child = cmd.spawn().expect("spawn tty jail");
        drop(cmd);
        let reader = std::thread::spawn(move || {
            let mut f = File::from(master);
            let mut out = Vec::new();
            let mut buf = [0_u8; 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(buf.get(..n).unwrap_or_default()),
                }
            }
            String::from_utf8_lossy(&out).into_owned()
        });
        let status = child.wait().expect("wait tty jail");
        let out = reader.join().expect("reader");
        assert!(
            status.success(),
            "tty stty failed: status={status} out={out:?}"
        );
        assert!(out.contains("stty-ok"), "unexpected tty output: {out:?}");
    }

    /// Live (non-zombie) host processes whose argv is exactly `argv`.
    fn host_live_procs_with_argv(argv: &[&str]) -> Vec<i32> {
        let want: Vec<u8> = argv.iter().flat_map(|a| a.bytes().chain([0])).collect();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| {
                let pid: i32 = e.file_name().to_str()?.parse().ok()?;
                let cmdline = std::fs::read(e.path().join("cmdline")).ok()?;
                let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
                let state = stat
                    .rsplit_once(')')?
                    .1
                    .split_whitespace()
                    .next()?
                    .to_owned();
                (cmdline == want && state != "Z").then_some(pid)
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_exit_never_hangs_on_setsid_descendant_holding_stdio() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let sleep_arg = format!("{}", 6000 + std::process::id() % 1000);
        let target = seed_attach_pod(
            &pipeline,
            "setsid-desc-att",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "echo pre-exit-out; echo pre-exit-err >&2; \
                     setsid sh -c 'exec sleep {sleep_arg}' & sleep 0.3; exit 0"
                ),
            ],
        )
        .await;
        let mgr = Arc::new(ExecAttachManager::new(
            td.path().to_path_buf(),
            Arc::clone(&pipeline),
        ));
        let req = StreamRequest {
            command: Vec::new(),
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let io = mgr.attach(&target, &req).await.expect("attach");
        let ProcessStdio::Pipes {
            stdout: Some(out_fd),
            stderr: Some(err_fd),
            ..
        } = io.stdio
        else {
            panic!("expected stdout+stderr pipes");
        };
        let out_read = tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            let _n = File::from(out_fd).read_to_string(&mut s);
            s
        });
        let err_read = tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            let _n = File::from(err_fd).read_to_string(&mut s);
            s
        });

        let started = Instant::now();
        let code = tokio::time::timeout(Duration::from_secs(2), io.exit)
            .await
            .expect("attach exit hung on a setsid() descendant holding stdout/stderr")
            .expect("exit ok");
        assert_eq!(code, 0);
        assert!(started.elapsed() < Duration::from_secs(2));

        let out_s = tokio::time::timeout(Duration::from_secs(2), out_read)
            .await
            .expect("stdout EOF hung")
            .expect("join");
        let err_s = tokio::time::timeout(Duration::from_secs(2), err_read)
            .await
            .expect("stderr EOF hung")
            .expect("join");
        assert_eq!(out_s, "pre-exit-out\n");
        assert_eq!(err_s, "pre-exit-err\n");

        assert!(
            mgr.active_supervisors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "attach supervisor still tracked after exit resolved"
        );
        assert!(
            mgr.containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "attach container slot leaked"
        );
        let leaked = host_live_procs_with_argv(&["sleep", &sleep_arg]);
        assert!(leaked.is_empty(), "leaked setsid descendants: {leaked:?}");
        mgr.shutdown();
    }

    #[test]
    fn process_group_supervisor_kills_descendants_before_reap_and_is_idempotent() {
        let mut cmd = Command::new("/usr/bin/setsid");
        cmd.args([
            "--",
            "sh",
            "-c",
            "sleep 30 >/dev/null 2>&1 & echo $!; exit 0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn");
        let mut out = child.stdout.take().expect("stdout");
        let sup = ProcessGroupSupervisor::new(child, true);
        let mut buf = String::new();
        out.read_to_string(&mut buf).expect("read");
        let desc_pid: i32 = buf.trim().parse().expect("descendant pid");
        let code = sup.wait_until_exit();
        assert_eq!(code, 0);
        // Descendant must be dead after supervisor reaps leader.
        let alive = rustix::process::Pid::from_raw(desc_pid)
            .is_some_and(|p| rustix::process::test_kill_process(p).is_ok());
        assert!(!alive, "descendant {desc_pid} survived supervisor exit");
        // Subsequent terminate_and_reap must be a safe no-op returning cached code.
        assert_eq!(sup.terminate_and_reap(), 0);
    }

    async fn seed_attach_pod(
        pipeline: &ApiPipeline<MvccCacher>,
        name: &str,
        command: Vec<String>,
    ) -> ContainerRef {
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let _ns = pipeline
            .create::<Namespace>(
                "",
                Namespace {
                    metadata: ObjectMeta {
                        name: "default".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..Namespace::default()
                },
                &opts,
            )
            .await;
        let mut pod = Pod::default();
        pod.metadata.name = name.to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.spec.restart_policy = "Always".to_owned();
        pod.spec.dns_policy = "ClusterFirst".to_owned();
        pod.spec.termination_grace_period_seconds = Some(30);
        let mut ctr = rk_api_core::Container::default();
        ctr.name = "main".to_owned();
        ctr.image = "busybox".to_owned();
        ctr.image_pull_policy = "IfNotPresent".to_owned();
        ctr.termination_message_policy = "File".to_owned();
        ctr.command = command;
        ctr.stdin = true;
        pod.spec.containers = Some(vec![ctr]);
        pipeline
            .create::<Pod>("default", pod, &opts)
            .await
            .expect("pod");
        ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: name.to_owned(),
                uid: None,
            },
            container: "main".to_owned(),
        }
    }

    fn log_test_container_status(name: &str, terminated: bool) -> ContainerStatus {
        let state = if terminated {
            ContainerState {
                terminated: Some(Box::new(rk_api_core::ContainerStateTerminated {
                    exit_code: 0,
                    reason: "Completed".to_owned(),
                    ..Default::default()
                })),
                ..ContainerState::default()
            }
        } else {
            ContainerState {
                running: Some(Box::new(ContainerStateRunning {
                    started_at: Time::default(),
                })),
                ..ContainerState::default()
            }
        };
        ContainerStatus {
            name: name.to_owned(),
            image: "busybox".to_owned(),
            state,
            ..ContainerStatus::default()
        }
    }

    /// `restartCount = attempt` variant of [`log_test_container_status`].
    fn log_test_attempt_status(name: &str, attempt: i32, terminated: bool) -> ContainerStatus {
        ContainerStatus {
            restart_count: attempt,
            ..log_test_container_status(name, terminated)
        }
    }

    /// Resolve a log target with the calling convention of `rk-kubelet-streaming` (a
    /// blocking thread: the backend reads the live Pod through `Handle::block_on`).
    async fn resolve_log(
        backend: &Arc<HarnessStreamingBackend>,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let (backend, target) = (Arc::clone(backend), target.clone());
        tokio::task::spawn_blocking(move || backend.log_target(&target, previous))
            .await
            .expect("log_target task")
    }

    /// The follow liveness probe (`StreamingBackend::log_status`) on a blocking thread.
    async fn probe_log_status(
        backend: &Arc<HarnessStreamingBackend>,
        target: &ContainerRef,
    ) -> Result<ContainerLogStatus, BackendError> {
        let (backend, target) = (Arc::clone(backend), target.clone());
        tokio::task::spawn_blocking(move || backend.log_status(&target))
            .await
            .expect("log_status task")
    }

    async fn set_pod_status(
        pipeline: &ApiPipeline<MvccCacher>,
        name: &str,
        f: impl FnOnce(&mut Pod),
    ) {
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let mut pod = pipeline.get::<Pod>("default", name, "").await.expect("pod");
        f(&mut pod);
        Box::pin(pipeline.update::<Pod>("default", name, pod, UpdateMode::Status, &opts))
            .await
            .expect("status update");
    }

    /// R3 P1-1 / R4 P1-3: an attempt counts as terminated when the Pod phase is terminal,
    /// when its own (regular / init / ephemeral) status carries `state.terminated`, or when
    /// the status already describes a newer attempt. Another container's exit, a `Running`
    /// phase, a missing status, or the stale `state.terminated` of an *older* attempt never
    /// does.
    #[test]
    fn attempt_is_terminated_applies_a_status_only_to_its_own_attempt() {
        let mut pod = Pod::default();
        assert!(!attempt_is_terminated(&pod, "main", 0));
        pod.status.phase = "Running".to_owned();
        pod.status.container_statuses = vec![
            log_test_container_status("main", false),
            log_test_container_status("sidecar", true),
        ];
        assert!(!attempt_is_terminated(&pod, "main", 0));
        assert!(attempt_is_terminated(&pod, "sidecar", 0));
        assert!(!attempt_is_terminated(&pod, "missing", 0));

        pod.status.init_container_statuses = vec![log_test_container_status("init", true)];
        pod.status.ephemeral_container_statuses = vec![log_test_container_status("debug", true)];
        assert!(attempt_is_terminated(&pod, "init", 0));
        assert!(attempt_is_terminated(&pod, "debug", 0));

        // Attempt 0 exited and the status still describes attempt 0: it ends attempt 0
        // only. A restarted attempt whose `1.log` already exists is NOT terminated by it.
        pod.status.container_statuses = vec![log_test_attempt_status("main", 0, true)];
        assert!(attempt_is_terminated(&pod, "main", 0));
        assert!(!attempt_is_terminated(&pod, "main", 1));
        assert!(!attempt_is_terminated(&pod, "main", 7));

        // Attempt 1 published as running: attempt 0 is over, attempt 1 is live.
        pod.status.container_statuses = vec![log_test_attempt_status("main", 1, false)];
        assert!(attempt_is_terminated(&pod, "main", 0));
        assert!(!attempt_is_terminated(&pod, "main", 1));
        assert!(!attempt_is_terminated(&pod, "main", 2));

        // Attempt 1 exits.
        pod.status.container_statuses = vec![log_test_attempt_status("main", 1, true)];
        assert!(attempt_is_terminated(&pod, "main", 0));
        assert!(attempt_is_terminated(&pod, "main", 1));
        assert!(!attempt_is_terminated(&pod, "main", 2));

        // A nonsensical negative restart count is read as attempt 0.
        pod.status.container_statuses = vec![log_test_attempt_status("main", -3, true)];
        assert!(attempt_is_terminated(&pod, "main", 0));
        assert!(!attempt_is_terminated(&pod, "main", 1));

        pod.status.container_statuses = vec![log_test_attempt_status("main", 0, false)];
        for phase in ["Succeeded", "Failed"] {
            pod.status.phase = phase.to_owned();
            assert!(attempt_is_terminated(&pod, "main", 0), "phase {phase}");
            assert!(attempt_is_terminated(&pod, "main", 4), "phase {phase}");
        }
        for phase in ["Pending", "Unknown", ""] {
            pod.status.phase = phase.to_owned();
            assert!(!attempt_is_terminated(&pod, "main", 0), "phase {phase}");
        }

        assert_eq!(log_attempt_index("0.log"), Some(0));
        assert_eq!(log_attempt_index("12.log"), Some(12));
        assert_eq!(log_attempt_index("0.log.20260101-000000"), None);
        assert_eq!(log_attempt_index("x.log"), None);
    }

    /// R6 finding 6: the status says attempt 1 is current, and its `1.log` is not on disk
    /// (a rotation renamed it away and the runtime has not reopened it; or the restarted
    /// container has not created it yet). The newest numeric file is attempt 0's. The
    /// resolver must report the transient "no log file" (which opening a stream waits
    /// out, and a follow probe reads as `Rotating`), never `0.log`; `--previous` still
    /// names attempt 0. Once `1.log` exists it is selected.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_target_never_serves_an_attempt_older_than_the_status_names() {
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(&pipeline, "rotating", vec!["true".to_owned()]).await;
        let uid = pipeline
            .get::<Pod>("default", "rotating", "")
            .await
            .expect("pod")
            .metadata
            .uid;
        let log_dir = td
            .path()
            .join(format!("default_rotating_{uid}"))
            .join("main");
        std::fs::create_dir_all(&log_dir).expect("log dir");
        let line = |text: &str| format!("2026-01-01T00:00:01Z stdout F {text}\n");
        std::fs::write(log_dir.join("0.log"), line("attempt0")).expect("0.log");
        std::fs::write(
            log_dir.join("1.log.20260101-000001.000000007"),
            line("attempt1-rotated"),
        )
        .expect("rotated 1.log");
        let backend = Arc::new(HarnessStreamingBackend::new(
            td.path().to_path_buf(),
            None,
            &BTreeMap::new(),
            &pipeline,
        ));
        set_pod_status(&pipeline, "rotating", |pod| {
            pod.status.phase = "Running".to_owned();
            let mut cs = log_test_attempt_status("main", 1, false);
            cs.last_state = log_test_container_status("main", true).state;
            pod.status.container_statuses = vec![cs];
        })
        .await;

        // The resolution names attempt 1 although only `0.log` is on disk; opening it is
        // the transient "no log file" condition a starting stream waits out.
        let gap = resolve_log(&backend, &target, false).await.expect("gap");
        assert_eq!(gap.file_name, "1.log");
        assert!(!gap.is_terminated());
        let open_err = rk_kubelet_streaming::logs::LogFollower::open_confined(
            gap,
            rk_kubelet_streaming::logs::LogOptions::default(),
            rk_kubelet_streaming::logs::Timestamp::now(),
        )
        .map(|_| ())
        .expect_err("attempt 1 has no log file right now");
        assert_eq!(open_err.kind(), std::io::ErrorKind::NotFound, "{open_err}");
        match probe_log_status(&backend, &target).await.expect("probe") {
            ContainerLogStatus::Active(current) => assert_eq!(current.file_name, "1.log"),
            other => panic!("expected Active(1.log), got {other:?}"),
        }
        let previous = resolve_log(&backend, &target, true)
            .await
            .expect("previous");
        assert_eq!(previous.file_name, "0.log");

        std::fs::write(log_dir.join("1.log"), line("attempt1-reopened")).expect("1.log");
        let current = resolve_log(&backend, &target, false)
            .await
            .expect("current");
        assert_eq!(current.file_name, "1.log");
        assert!(!current.is_terminated());
    }

    /// R4 P1-3: a restarted container creates `1.log` before its new status is published,
    /// so for a while the Pod status still reports attempt 0 as terminated. The resolver
    /// selects `1.log` and must report it *running* in that interval (the stale status
    /// belongs to attempt 0), so a new `logs -f` keeps following instead of returning at
    /// its first EOF; `Terminated` is reported only once the status of attempt 1 says so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_target_matches_terminated_status_to_the_selected_attempt_across_a_restart() {
        use rk_kubelet_streaming::logs::{LogFollower, LogOptions, Timestamp};

        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(&pipeline, "restarter", vec!["true".to_owned()]).await;
        let uid = pipeline
            .get::<Pod>("default", "restarter", "")
            .await
            .expect("pod")
            .metadata
            .uid;
        let log_dir = td
            .path()
            .join(format!("default_restarter_{uid}"))
            .join("main");
        std::fs::create_dir_all(&log_dir).expect("log dir");
        std::fs::write(
            log_dir.join("0.log"),
            "2026-01-01T00:00:01Z stdout F attempt0\n",
        )
        .expect("0.log");
        let backend = Arc::new(HarnessStreamingBackend::new(
            td.path().to_path_buf(),
            None,
            &BTreeMap::new(),
            &pipeline,
        ));

        // Attempt 0 exits (restartPolicy Always keeps the phase Running).
        set_pod_status(&pipeline, "restarter", |pod| {
            pod.status.phase = "Running".to_owned();
            pod.status.container_statuses = vec![log_test_attempt_status("main", 0, true)];
        })
        .await;
        let exited = resolve_log(&backend, &target, false).await.expect("exited");
        assert_eq!(exited.file_name, "0.log");
        assert!(exited.is_terminated(), "attempt 0's own status ends it");

        // The restarted attempt creates `1.log`; its status is NOT published yet.
        std::fs::write(
            log_dir.join("1.log"),
            "2026-01-01T00:00:02Z stdout F attempt1-line-0\n",
        )
        .expect("1.log");
        let window = resolve_log(&backend, &target, false).await.expect("window");
        assert_eq!(window.file_name, "1.log");
        assert!(
            !window.is_terminated(),
            "attempt 0's stale terminated status must not be applied to the running attempt 1"
        );
        match probe_log_status(&backend, &target).await.expect("probe") {
            ContainerLogStatus::Active(current) => {
                assert_eq!(current.file_name, "1.log");
                assert!(!current.is_terminated());
            }
            other => panic!("expected Active(1.log), got {other:?}"),
        }
        // A `follow=true` stream opened in that interval follows `1.log`: it waits at EOF
        // instead of finishing, and delivers what the running attempt writes next.
        let (mut follower, initial) = LogFollower::open_confined(
            window.clone(),
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .expect("open 1.log");
        assert!(initial.is_empty());
        let first = follower.poll_batch().expect("poll");
        assert_eq!(first.chunks.concat(), b"attempt1-line-0\n");
        assert!(
            first.wait_for_more && !first.done,
            "a follow opened before attempt 1's status is published must keep following"
        );
        assert!(!follower.attempt_ended(&window));
        std::fs::OpenOptions::new()
            .append(true)
            .open(log_dir.join("1.log"))
            .and_then(|mut f| {
                std::io::Write::write_all(
                    &mut f,
                    b"2026-01-01T00:00:03Z stdout F attempt1-line-1\n",
                )
            })
            .expect("append 1.log");
        let second = follower.poll_batch().expect("poll");
        assert_eq!(second.chunks.concat(), b"attempt1-line-1\n");
        assert!(second.wait_for_more && !second.done);

        // Status of attempt 1 published as running (attempt 0 in `lastState`).
        set_pod_status(&pipeline, "restarter", |pod| {
            let mut cs = log_test_attempt_status("main", 1, false);
            cs.last_state = log_test_container_status("main", true).state;
            pod.status.container_statuses = vec![cs];
        })
        .await;
        let running = resolve_log(&backend, &target, false)
            .await
            .expect("running");
        assert_eq!(running.file_name, "1.log");
        assert!(!running.is_terminated());
        assert!(!follower.attempt_ended(&running));
        let previous = resolve_log(&backend, &target, true)
            .await
            .expect("previous");
        assert_eq!(previous.file_name, "0.log");
        assert!(previous.is_terminated());

        // Attempt 1 exits: now, and only now, the selected attempt is terminated.
        set_pod_status(&pipeline, "restarter", |pod| {
            pod.status.container_statuses = vec![log_test_attempt_status("main", 1, true)];
        })
        .await;
        let ended = resolve_log(&backend, &target, false).await.expect("ended");
        assert_eq!(ended.file_name, "1.log");
        assert!(ended.is_terminated());
        assert!(follower.attempt_ended(&ended));

        // The opposite race: the status of attempt 2 is published before `2.log` exists.
        // The newest log on disk (attempt 1) is then known to be over.
        set_pod_status(&pipeline, "restarter", |pod| {
            pod.status.container_statuses = vec![log_test_attempt_status("main", 2, false)];
        })
        .await;
        // The resolution is bound to attempt 2 (never the older `1.log`), which is what
        // tells the follower of attempt 1 that it was superseded.
        let superseded = resolve_log(&backend, &target, false)
            .await
            .expect("superseded");
        assert_eq!(superseded.file_name, "2.log");
        assert!(!superseded.is_terminated());
        assert!(follower.attempt_ended(&superseded));
    }

    /// R4 P1-4: once the Pod is deleted from the API store the resolver answers `NotFound`
    /// (`Gone` for a follow liveness probe) even though the Pod's log directory and `0.log`
    /// are still on disk during cleanup; filesystem discovery must not resurrect it as a
    /// running container. Transient store failures are propagated as `Internal` (retried by
    /// the probe), never mistaken for "gone".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_resolution_reports_a_deleted_pod_gone_while_its_log_dir_is_retained() {
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(&pipeline, "doomed", vec!["true".to_owned()]).await;
        let old_uid = pipeline
            .get::<Pod>("default", "doomed", "")
            .await
            .expect("pod")
            .metadata
            .uid;
        let old_dir = format!("default_doomed_{old_uid}");
        let old_log = td.path().join(&old_dir).join("main").join("0.log");
        std::fs::create_dir_all(old_log.parent().expect("parent")).expect("log dir");
        std::fs::write(&old_log, "2026-01-01T00:00:01Z stdout F last-words\n").expect("0.log");
        let backend = Arc::new(HarnessStreamingBackend::new(
            td.path().to_path_buf(),
            None,
            &BTreeMap::new(),
            &pipeline,
        ));

        let live = resolve_log(&backend, &target, false).await.expect("live");
        assert_eq!(live.dirs, vec![old_dir.clone(), "main".to_owned()]);
        assert!(!live.is_terminated());
        assert!(matches!(
            probe_log_status(&backend, &target)
                .await
                .expect("live probe"),
            ContainerLogStatus::Active(_)
        ));

        // Delete the Pod; its log directory stays behind (cleanup not finished).
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let del_opts = DeleteOptions {
            grace_period_seconds: Some(0),
            ..DeleteOptions::default()
        };
        drop(
            Box::pin(pipeline.delete::<Pod>("default", "doomed", &del_opts, &opts))
                .await
                .expect("delete pod"),
        );
        assert_eq!(
            pipeline
                .get::<Pod>("default", "doomed", "")
                .await
                .expect_err("pod must be gone")
                .code(),
            404
        );
        assert!(old_log.is_file(), "the log directory is retained");

        let gone = resolve_log(&backend, &target, false)
            .await
            .expect_err("a deleted pod must not resolve");
        assert_eq!(gone.kind(), rk_kubelet_streaming::ErrorKind::NotFound);
        assert!(gone.message().contains("pod default/doomed not found"));
        // Every probe keeps answering `Gone` (the follower ends after two of them).
        for _ in 0..3 {
            assert_eq!(
                probe_log_status(&backend, &target)
                    .await
                    .expect("gone probe"),
                ContainerLogStatus::Gone,
                "a deleted pod's retained 0.log must not be rediscovered as running"
            );
        }
        let previous = resolve_log(&backend, &target, true)
            .await
            .expect_err("previous of a deleted pod");
        assert_eq!(previous.kind(), rk_kubelet_streaming::ErrorKind::NotFound);

        // A same-named replacement Pod resolves its OWN directory, never the old one.
        let _ = seed_attach_pod(&pipeline, "doomed", vec!["true".to_owned()]).await;
        let new_uid = pipeline
            .get::<Pod>("default", "doomed", "")
            .await
            .expect("new pod")
            .metadata
            .uid;
        assert_ne!(new_uid, old_uid);
        assert_eq!(
            probe_log_status(&backend, &target)
                .await
                .expect("no dir yet"),
            ContainerLogStatus::Gone
        );
        let new_dir = format!("default_doomed_{new_uid}");
        let new_log = td.path().join(&new_dir).join("main").join("0.log");
        std::fs::create_dir_all(new_log.parent().expect("parent")).expect("new log dir");
        std::fs::write(&new_log, "2026-01-01T00:00:02Z stdout F reborn\n").expect("new 0.log");
        let reborn = resolve_log(&backend, &target, false).await.expect("reborn");
        assert_eq!(reborn.dirs, vec![new_dir, "main".to_owned()]);

        // Lookup classification: only a 404 means the Pod is gone.
        let pods = rk_apiserver::error::gr("", "pods");
        let missing =
            live_pod_for_logs(Err(rk_apiserver::ApiError::not_found(pods, "x")), "ns", "x")
                .expect_err("missing");
        assert_eq!(missing.kind(), rk_kubelet_streaming::ErrorKind::NotFound);
        for transient in [
            rk_apiserver::ApiError::unavailable("store is unavailable"),
            rk_apiserver::ApiError::internal("store read failed"),
        ] {
            let err = live_pod_for_logs(Err(transient), "ns", "x").expect_err("transient");
            assert_eq!(
                err.kind(),
                rk_kubelet_streaming::ErrorKind::Internal,
                "a transient store error must be propagated, not reported as a missing pod"
            );
        }
    }

    /// R3 P1-1: the harness log resolver takes the attempt state from the live Pod status
    /// in the API store (the filesystem cannot tell: a completed Pod's `0.log` stays
    /// readable) and pins the log directory to the live Pod's UID, so `follow=true` on a
    /// completed Pod drains and ends instead of waiting at EOF forever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_target_reports_terminated_from_live_pod_status() {
        async fn resolve(
            backend: &Arc<HarnessStreamingBackend>,
            target: &ContainerRef,
            previous: bool,
        ) -> Result<ConfinedLogTarget, BackendError> {
            resolve_log(backend, target, previous).await
        }
        async fn set_status(pipeline: &ApiPipeline<MvccCacher>, f: impl FnOnce(&mut Pod)) {
            set_pod_status(pipeline, "done-job", f).await;
        }

        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(&pipeline, "done-job", vec!["true".to_owned()]).await;
        let uid = pipeline
            .get::<Pod>("default", "done-job", "")
            .await
            .expect("pod")
            .metadata
            .uid;
        assert!(!uid.is_empty(), "created pod has no uid");
        let live_dir = format!("default_done-job_{uid}");
        let live_log = td.path().join(&live_dir).join("main").join("0.log");
        std::fs::create_dir_all(live_log.parent().expect("parent")).expect("live log dir");
        std::fs::write(&live_log, "2026-01-01T00:00:01Z stdout F done\n").expect("live 0.log");
        // A same-named pod's older log directory with a newer mtime and a higher attempt:
        // filesystem-only discovery would pick it; the live Pod's UID must win.
        let stale_dir = "default_done-job_0000-beef".to_owned();
        let stale_log = td.path().join(&stale_dir).join("main").join("3.log");
        std::fs::create_dir_all(stale_log.parent().expect("parent")).expect("stale log dir");
        std::fs::write(&stale_log, "2026-01-01T00:00:00Z stdout F stale\n").expect("stale 3.log");

        let backend = Arc::new(HarnessStreamingBackend::new(
            td.path().to_path_buf(),
            None,
            &BTreeMap::new(),
            &pipeline,
        ));
        let live_dirs = vec![live_dir, "main".to_owned()];

        // No container status yet, then an explicitly running container: still Running.
        let fresh = resolve(&backend, &target, false).await.expect("fresh");
        assert_eq!(
            (&fresh.dirs, fresh.file_name.as_str()),
            (&live_dirs, "0.log")
        );
        assert!(!fresh.is_terminated());
        set_status(&pipeline, |pod| {
            pod.status.phase = "Running".to_owned();
            pod.status.container_statuses = vec![log_test_container_status("main", false)];
        })
        .await;
        let running = resolve(&backend, &target, false).await.expect("running");
        assert!(!running.is_terminated());

        // The container's own `state.terminated` (phase still Running) ends the attempt
        // while `0.log` stays intact on disk.
        set_status(&pipeline, |pod| {
            pod.status.container_statuses = vec![log_test_container_status("main", true)];
        })
        .await;
        let exited = resolve(&backend, &target, false).await.expect("exited");
        assert_eq!(
            (&exited.dirs, exited.file_name.as_str()),
            (&live_dirs, "0.log")
        );
        assert!(
            exited.is_terminated(),
            "state.terminated must report Terminated"
        );
        assert!(live_log.is_file());

        // A terminal Pod phase alone is enough.
        set_status(&pipeline, |pod| {
            pod.status.phase = "Succeeded".to_owned();
            pod.status.container_statuses.clear();
        })
        .await;
        let succeeded = resolve(&backend, &target, false).await.expect("succeeded");
        assert_eq!(succeeded.dirs, live_dirs);
        assert!(
            succeeded.is_terminated(),
            "phase Succeeded must report Terminated"
        );

        // A request pinned to a different pod UID resolves that pod's directory and never
        // inherits the live Pod's terminated state.
        let mut other = target.clone();
        other.pod.uid = Some("0000-beef".to_owned());
        let stale = resolve(&backend, &other, false).await.expect("stale uid");
        assert_eq!(stale.dirs, vec![stale_dir, "main".to_owned()]);
        assert_eq!(stale.file_name, "3.log");
        assert!(!stale.is_terminated());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_pipe_overflow_returns_explicit_error_never_silent_exit_zero() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(
            &pipeline,
            "overflow-att",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "dd if=/dev/zero bs=65536 count=128 2>/dev/null; exit 0".to_owned(),
            ],
        )
        .await;
        let mgr = Arc::new(ExecAttachManager::new(
            td.path().to_path_buf(),
            Arc::clone(&pipeline),
        ));
        let req = StreamRequest {
            command: Vec::new(),
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let io = mgr.attach(&target, &req).await.expect("attach");
        let ProcessStdio::Pipes {
            stdout: Some(out_fd),
            ..
        } = io.stdio
        else {
            panic!("expected stdout pipe");
        };

        // Intentionally do NOT read `out_fd` while the 8 MiB burst runs and overflows
        // the bounded subscriber queue; wait until the container exits or overflow fires.
        let exit_res = tokio::time::timeout(Duration::from_secs(10), io.exit)
            .await
            .expect("exit future must resolve promptly on overflow");
        let err = exit_res.expect_err("overflowed slow subscriber must NEVER observe clean exit 0");
        assert!(
            err.message().contains("overflow"),
            "expected overflow error, got: {}",
            err.message()
        );
        // Draining after overflow must terminate promptly without hanging.
        let drain = tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            let _ = File::from(out_fd).read_to_end(&mut buf);
            buf.len()
        });
        let read_bytes = tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("drain timeout")
            .expect("drain join");
        assert!(
            read_bytes < 8 * 1024 * 1024,
            "expected truncated read before overflow, got {read_bytes} B"
        );
        mgr.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_pipe_detach_exits_writer_threads_immediately_on_quiet_container() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(
            &pipeline,
            "quiet-att",
            vec!["sh".to_owned(), "-c".to_owned(), "sleep 30".to_owned()],
        )
        .await;
        let mgr = Arc::new(ExecAttachManager::new(
            td.path().to_path_buf(),
            Arc::clone(&pipeline),
        ));
        let req = StreamRequest {
            command: Vec::new(),
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };

        let first = mgr.attach(&target, &req).await.expect("first attach");
        let pipe_state = {
            let g = mgr
                .containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match g.values().next() {
                Some(ContainerSlot::Running(live)) => match &live.kind {
                    LiveContainerKind::Pipes { state, .. } => Arc::clone(state),
                    LiveContainerKind::Pty { .. } => panic!("expected pipe container"),
                },
                _ => panic!("expected running container"),
            }
        };
        let active_writers = {
            let g = pipe_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&g.active_writers)
        };
        assert_eq!(active_writers.load(Ordering::SeqCst), 2);
        drop(first);

        for iter in 0..5 {
            let deadline = Instant::now() + Duration::from_secs(2);
            while active_writers.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                active_writers.load(Ordering::SeqCst),
                0,
                "writer threads leaked after detach iteration {iter}"
            );
            {
                let g = pipe_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(g.subs.is_empty(), "subs non-empty after detach {iter}");
            }
            if iter < 4 {
                let io = mgr.attach(&target, &req).await.expect("reattach");
                assert_eq!(active_writers.load(Ordering::SeqCst), 2);
                drop(io);
            }
        }
        mgr.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_pipe_early_stderr_eof_allows_late_reattach_clean_exit() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(
            &pipeline,
            "stderr-eof-att",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "exec 2>&-; echo ready; while IFS= read -r l; do echo \"got:$l\"; [ \"$l\" = quit ] && exit 0; done"
                    .to_owned(),
            ],
        )
        .await;
        let mgr = Arc::new(ExecAttachManager::new(
            td.path().to_path_buf(),
            Arc::clone(&pipeline),
        ));
        let req = StreamRequest {
            command: Vec::new(),
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        };

        // Attach #1: observe stderr EOF while container stays alive, then detach.
        let io1 = mgr.attach(&target, &req).await.expect("attach 1");
        let ProcessStdio::Pipes {
            stderr: Some(err1), ..
        } = io1.stdio
        else {
            panic!("expected stderr pipe 1");
        };
        let err1_read = tokio::task::spawn_blocking(move || {
            let mut s = Vec::new();
            File::from(err1).read_to_end(&mut s).expect("read err1");
            s
        });
        let err1_bytes = tokio::time::timeout(Duration::from_secs(5), err1_read)
            .await
            .expect("err1 EOF timeout")
            .expect("err1 join");
        assert!(err1_bytes.is_empty(), "expected empty stderr EOF");
        drop(io1.exit);

        // Wait briefly for `stderr_eof` to be recorded by the exiting stderr pump.
        let pipe_state = {
            let g = mgr
                .containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match g.values().next() {
                Some(ContainerSlot::Running(live)) => match &live.kind {
                    LiveContainerKind::Pipes { state, .. } => Arc::clone(state),
                    LiveContainerKind::Pty { .. } => panic!("expected pipe container"),
                },
                _ => panic!("expected running container"),
            }
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !pipe_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stderr_eof
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            pipe_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .stderr_eof
        );

        // Attach #2 AFTER stderr pump exited: must receive an already-closed stderr pipe
        // and complete cleanly with exit 0 once `quit` is sent.
        let io2 = mgr.attach(&target, &req).await.expect("attach 2");
        let ProcessStdio::Pipes {
            stdin: Some(in2),
            stdout: Some(out2),
            stderr: Some(err2),
        } = io2.stdio
        else {
            panic!("expected pipes 2");
        };
        let err2_read = tokio::task::spawn_blocking(move || {
            let mut s = Vec::new();
            File::from(err2).read_to_end(&mut s).expect("read err2");
            s
        });
        let err2_bytes = tokio::time::timeout(Duration::from_secs(2), err2_read)
            .await
            .expect("late reattach stderr must immediately hit EOF, never hang")
            .expect("err2 join");
        assert!(err2_bytes.is_empty());

        let mut w2 = File::from(in2);
        w2.write_all(b"quit\n").expect("write quit");
        w2.flush().expect("flush");
        drop(w2);

        let out2_read = tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            File::from(out2).read_to_string(&mut s).expect("read out2");
            s
        });
        let out2_str = tokio::time::timeout(Duration::from_secs(5), out2_read)
            .await
            .expect("out2 timeout")
            .expect("out2 join");
        assert!(out2_str.contains("got:quit"), "out2={out2_str:?}");

        let code = tokio::time::timeout(Duration::from_secs(5), io2.exit)
            .await
            .expect("exit2 timeout")
            .expect("exit2 ok");
        assert_eq!(code, 0);
        mgr.shutdown();
    }

    async fn post_admin_once(
        pipeline: &Arc<ApiPipeline<MvccCacher>>,
        path: &str,
        body: &str,
        enable_webhooks: bool,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests: RequestLog = Arc::new(Mutex::new(RequestRing::new()));
        let pipe_srv = Arc::clone(pipeline);
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle_admin_conn(stream, &pipe_srv, &requests, None, None, enable_webhooks).await
        });
        let mut client = TcpStream::connect(addr).await.expect("connect");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        client.write_all(req.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.expect("read");
        assert!(
            !srv.await.expect("join"),
            "webhook admin route must not shut down"
        );
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn webhook_admin_routes_rejected_without_enable_webhooks() {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        for path in ["/webhooks/mutating", "/webhooks/validating"] {
            assert!(reject_disabled_admin_route("POST", path, false).is_some());
            assert!(reject_disabled_admin_route("POST", path, true).is_none());
            assert!(reject_disabled_admin_route("GET", path, false).is_none());

            // Disabled: 404 before the body is even decoded, nothing installed.
            let resp = post_admin_once(&pipeline, path, "[]", false).await;
            assert!(
                resp.starts_with("HTTP/1.1 404 Not Found"),
                "{path} must be rejected without --enable-webhooks: {resp}"
            );
            assert!(resp.contains("--enable-webhooks"), "{resp}");

            // Enabled: the route is served (invalid body reaches the decoder -> 400).
            let resp = post_admin_once(&pipeline, path, "\"not-a-config\"", true).await;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request"),
                "{path} must be served with --enable-webhooks: {resp}"
            );
        }
        assert!(reject_disabled_admin_route("POST", "/shutdown", false).is_none());
    }

    #[tokio::test]
    async fn admin_loop_interrupts_idle_connection_promptly_on_shutdown() {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let requests: RequestLog = Arc::new(Mutex::new(RequestRing::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let p = Arc::clone(&pipeline);
        let r = Arc::clone(&requests);
        let loop_task = tokio::spawn(async move {
            run_admin_loop_until(listener, &p, &r, None, None, false, async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });

        // Open an idle TCP connection to the admin port and never send any bytes.
        let _idle_conn = TcpStream::connect(addr).await.expect("connect");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let t0 = Instant::now();
        shutdown_tx.send(()).expect("trigger shutdown");
        tokio::time::timeout(Duration::from_secs(1), loop_task)
            .await
            .expect("admin loop hung on idle TCP connection")
            .expect("join");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "shutdown took too long with idle admin conn: {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_attach_atomically_shares_single_container_process() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(
            &pipeline,
            "concurrent-att",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "while IFS= read -r l; do echo \"pid=$$:$l\"; [ \"$l\" = quit ] && exit 0; done"
                    .to_owned(),
            ],
        )
        .await;

        let mut mgr_raw = ExecAttachManager::new(td.path().to_path_buf(), Arc::clone(&pipeline));
        mgr_raw.reserve_race_barrier = Some(Arc::new((
            tokio::sync::Barrier::new(2),
            AtomicBool::new(true),
            AtomicBool::new(true),
        )));
        let mgr = Arc::new(mgr_raw);
        let req = StreamRequest {
            command: Vec::new(),
            stdin: true,
            stdout: true,
            stderr: false,
            tty: false,
        };

        let m1 = Arc::clone(&mgr);
        let t1 = target.clone();
        let r1_req = req.clone();
        let h1 = tokio::spawn(async move { m1.attach(&t1, &r1_req).await });

        let m2 = Arc::clone(&mgr);
        let t2 = target.clone();
        let r2_req = req.clone();
        let h2 = tokio::spawn(async move { m2.attach(&t2, &r2_req).await });

        let (r1, r2) =
            tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(h1, h2) })
                .await
                .expect("synchronized concurrent attach timed out");
        let io1 = r1.expect("join 1").expect("attach 1");
        let io2 = r2.expect("join 2").expect("attach 2");
        assert_eq!(
            mgr.spawn_count.load(Ordering::SeqCst),
            1,
            "synchronized concurrent attachers must spawn exactly once"
        );
        let take_pipes = |stdio: ProcessStdio| match stdio {
            ProcessStdio::Pipes {
                stdin: Some(i),
                stdout: Some(o),
                ..
            } => Some((i, o)),
            _ => None,
        };
        let (in1, out1) = take_pipes(io1.stdio).expect("expected pipe stdio for attach 1");
        let (_in2, out2) = take_pipes(io2.stdio).expect("expected pipe stdio for attach 2");
        let mut w1 = File::from(in1);
        w1.write_all(b"ping\nquit\n").expect("write");
        w1.flush().expect("flush");
        let mut s1 = String::new();
        let mut s2 = String::new();
        File::from(out1).read_to_string(&mut s1).expect("read 1");
        File::from(out2).read_to_string(&mut s2).expect("read 2");
        assert!(s1.contains("pid=") && s1.contains(":ping"), "s1={s1:?}");
        assert_eq!(s1, s2, "concurrent attachers saw different processes");
        assert_eq!(io1.exit.await.expect("exit 1"), 0);
        assert_eq!(io2.exit.await.expect("exit 2"), 0);
        mgr.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_pipe_delivers_all_final_bytes_before_exit_resolves() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(
            &pipeline,
            "final-bytes-att",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "printf 'OUT-START-%04096d-OUT-END\\n' 7; printf 'ERR-START-%04096d-ERR-END\\n' 9 >&2; exit 0"
                    .to_owned(),
            ],
        )
        .await;

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let mut mgr_raw = ExecAttachManager::new(td.path().to_path_buf(), Arc::clone(&pipeline));
        mgr_raw.pump_gate = Some(Arc::clone(&gate));
        let mgr = Arc::new(mgr_raw);
        let req = StreamRequest {
            command: Vec::new(),
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };

        let io = mgr.attach(&target, &req).await.expect("attach");
        let ProcessStdio::Pipes {
            stdout: Some(out_fd),
            stderr: Some(err_fd),
            ..
        } = io.stdio
        else {
            panic!("expected stdout+stderr pipes");
        };

        // Wait until the child has ALREADY exited and been removed from `containers`,
        // while BOTH output pumps are still blocked on `gate` with unread bytes in the OS pipe.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !mgr
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            mgr.containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "child should have exited while pumps were gated"
        );

        // ExitFuture MUST NOT resolve yet while output pumps have not reached EOF!
        let mut exit_fut = io.exit;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut exit_fut)
                .await
                .is_err(),
            "ExitFuture resolved BEFORE stdout/stderr pumps reached EOF!"
        );

        let out_read = tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            File::from(out_fd).read_to_string(&mut s).expect("read out");
            s
        });
        let err_read = tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            File::from(err_fd).read_to_string(&mut s).expect("read err");
            s
        });

        // Release both pumps: they must forward 100% of stdout + stderr BEFORE exit resolves.
        {
            let mut open = gate
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *open = true;
            gate.1.notify_all();
        }

        let code = tokio::time::timeout(Duration::from_secs(5), exit_fut)
            .await
            .expect("exit timeout")
            .expect("exit ok");
        assert_eq!(code, 0);

        let out_str = tokio::time::timeout(Duration::from_secs(5), out_read)
            .await
            .expect("out timeout")
            .expect("out join");
        let err_str = tokio::time::timeout(Duration::from_secs(5), err_read)
            .await
            .expect("err timeout")
            .expect("err join");
        assert!(
            out_str.starts_with("OUT-START-") && out_str.trim_end().ends_with("-OUT-END"),
            "lost stdout final bytes: len={} out={out_str:?}",
            out_str.len()
        );
        assert!(
            err_str.starts_with("ERR-START-") && err_str.trim_end().ends_with("-ERR-END"),
            "lost stderr final bytes: len={} err={err_str:?}",
            err_str.len()
        );
        mgr.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_pipe_stdin_setup_failure_cleans_up_subscriber_and_writers() {
        if !kernel_jail_or_fail_closed() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = seed_attach_pod(
            &pipeline,
            "stdin-fail-att",
            vec!["sh".to_owned(), "-c".to_owned(), "sleep 30".to_owned()],
        )
        .await;
        let mgr = Arc::new(ExecAttachManager::new(
            td.path().to_path_buf(),
            Arc::clone(&pipeline),
        ));
        let seed_req = StreamRequest {
            command: Vec::new(),
            stdin: false,
            stdout: false,
            stderr: false,
            tty: false,
        };
        let _keep_alive = mgr.attach(&target, &seed_req).await.expect("seed attach");

        let (pipe_state, exit_rx) = {
            let g = mgr
                .containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match g.values().next() {
                Some(ContainerSlot::Running(live)) => match &live.kind {
                    LiveContainerKind::Pipes { state, .. } => {
                        (Arc::clone(state), live.exit_rx.clone())
                    }
                    LiveContainerKind::Pty { .. } => panic!("expected pipe container"),
                },
                _ => panic!("expected running container"),
            }
        };
        let active_writers = {
            let g = pipe_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&g.active_writers)
        };
        assert_eq!(active_writers.load(Ordering::SeqCst), 0);

        let fail_req = StreamRequest {
            command: Vec::new(),
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let res = ExecAttachManager::prepare_pipe_attach_with_stdin_pipe(
            &pipe_state,
            false,
            &exit_rx,
            &fail_req,
            || Err(io::Error::other("injected stdin pipe failure")),
        );
        assert!(res.is_err(), "expected injected stdin pipe failure");

        // Subscriber MUST already be removed by SubscriberGuard on early `?` return.
        {
            let g = pipe_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                g.subs.is_empty(),
                "subscriber leaked after stdin pipe setup failure"
            );
        }
        // Both spawned writer threads MUST exit promptly without leaking.
        let deadline = Instant::now() + Duration::from_secs(2);
        while active_writers.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            active_writers.load(Ordering::SeqCst),
            0,
            "writer threads leaked after stdin pipe setup failure"
        );
        mgr.shutdown();
    }

    const TOP_FIXTURE: &str = r#"{"nodes": [
        {"name": "n1", "cpu_millicores": 1250, "memory_bytes": 3221225472, "pods": [
            {"namespace": "ns", "name": "web", "containers": [
                {"name": "app", "cpu_millicores": 400, "memory_bytes": 209715200},
                {"name": "sidecar", "cpu_millicores": 15, "memory_bytes": 314572800}
            ]}
        ]},
        {"name": "n2", "cpu_millicores": 64000, "memory_bytes": 1}
    ]}"#;

    #[test]
    fn metrics_fixture_parses_and_rejects_invalid_documents() {
        let nodes = parse_metrics_fixture(TOP_FIXTURE.as_bytes()).expect("fixture");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].containers.len(), 2);
        assert_eq!(nodes[0].containers[1].container, "sidecar");
        assert!(nodes[1].containers.is_empty());
        for bad in [
            r#"{}"#,
            r#"{"nodes": [{"name": "n", "cpu_millicores": 64001, "memory_bytes": 1}]}"#,
            r#"{"nodes": [{"name": "n", "cpu_millicores": -1, "memory_bytes": 1}]}"#,
            r#"{"nodes": [{"name": "n", "cpu_millicores": 1}]}"#,
            r#"{"nodes": [{"name": "a\"b", "cpu_millicores": 1, "memory_bytes": 1}]}"#,
            r#"{"nodes": [{"name": "n", "cpu_millicores": 1, "memory_bytes": 1},
                          {"name": "n", "cpu_millicores": 1, "memory_bytes": 1}]}"#,
            r#"{"nodes": [{"name": "n", "cpu_millicores": 1, "memory_bytes": 1,
                           "pods": [{"namespace": "ns", "name": "p", "containers": []}]}]}"#,
        ] {
            assert!(parse_metrics_fixture(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// The rendered exposition parses through the engine's own parser and
    /// its counters advance by exactly `m × 1000 ns` per millisecond, even
    /// at the largest rate after two hours (f64-exact).
    #[test]
    fn metrics_fixture_exposition_yields_exact_rates() {
        let nodes = parse_metrics_fixture(TOP_FIXTURE.as_bytes()).expect("fixture");
        let limits = rk_metrics_api::ParseLimits::default();
        for (e1, e2) in [(0_u64, 1_000_u64), (7_200_000, 7_201_003)] {
            let t0 = 1_700_000_000_000_u64;
            for node in &nodes {
                let a = rk_metrics_api::parse_resource_metrics(
                    render_fixture_exposition(node, 1_700_000_000, t0 + e1, e1).as_bytes(),
                    &limits,
                )
                .expect("parse a");
                let b = rk_metrics_api::parse_resource_metrics(
                    render_fixture_exposition(node, 1_700_000_000, t0 + e2, e2).as_bytes(),
                    &limits,
                )
                .expect("parse b");
                let dt_ns = (e2 - e1) * 1_000_000;
                assert_eq!(b.node.cpu_ts_ns, Some((t0 + e2) * 1_000_000));
                let d = b.node.cpu_ns.unwrap() - a.node.cpu_ns.unwrap();
                assert_eq!(
                    u128::from(d) * 1_000_000_000 / u128::from(dt_ns),
                    u128::from(node.usage.cpu_millicores) * 1_000_000,
                    "{}",
                    node.name
                );
                assert_eq!(b.node.memory_bytes, Some(node.usage.memory_bytes));
                assert_eq!(b.containers.len(), node.containers.len());
                for c in &node.containers {
                    let key = rk_metrics_api::prom::ContainerKey {
                        namespace: c.namespace.clone(),
                        pod: c.pod.clone(),
                        container: c.container.clone(),
                    };
                    let (pa, pb) = (&a.containers[&key], &b.containers[&key]);
                    let d = pb.usage.cpu_ns.unwrap() - pa.usage.cpu_ns.unwrap();
                    assert_eq!(
                        u128::from(d) * 1_000_000_000 / u128::from(dt_ns),
                        u128::from(c.usage.cpu_millicores) * 1_000_000
                    );
                    assert_eq!(pb.usage.memory_bytes, Some(c.usage.memory_bytes));
                    assert_eq!(pa.start_ns, pb.start_ns, "no restart between scrapes");
                }
            }
        }
    }

    /// End to end through the real engine (system clock, cold-start
    /// second sample): exact node, pod and container rates.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metrics_fixture_engine_serves_exact_usage() {
        let api =
            fixture_metrics_api(parse_metrics_fixture(TOP_FIXTURE.as_bytes()).expect("fixture"));
        api.ensure_fresh_for(rk_metrics_api::Want::NodeList).await;
        let n1 = api.node("n1").expect("n1 usage");
        assert_eq!(
            (n1.usage.cpu_nanocores, n1.usage.memory_bytes),
            (1_250_000_000, 3_221_225_472)
        );
        let n2 = api.node("n2").expect("n2 usage");
        assert_eq!(
            (n2.usage.cpu_nanocores, n2.usage.memory_bytes),
            (64_000_000_000, 1)
        );
        let pod = api.pod("ns", "web").expect("pod usage");
        assert_eq!(pod.totals(), (415_000_000, 524_288_000));
        let per: Vec<_> = pod
            .containers
            .iter()
            .map(|c| (c.name.as_str(), c.usage.cpu_nanocores))
            .collect();
        assert_eq!(per, [("app", 400_000_000), ("sidecar", 15_000_000)]);
    }
}
