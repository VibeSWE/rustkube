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

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rk_admission::AdmissionChain;
use rk_api_core::{
    Binding, ContainerState, ContainerStateRunning, ContainerStatus, DaemonEndpoint, Event,
    EventSource, Namespace, Node, NodeAddress, NodeCondition, NodeDaemonEndpoints, ObjectReference,
    Pod, PodCondition, PodIP, ServiceAccount,
};
use rk_api_meta::{DeleteOptions, ObjectMeta, Preconditions, Quantity, Time};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use rk_apiserver::catalog::{group_priority, storage_version_hash};
use rk_apiserver::{
    ApiPipeline, ApiServer, Authorizer, AuthzAttributes, ChainAuthenticator, Decision,
    KUBELET_WEBSOCKETS_FEATURE, KubeletClientConfig, LoopbackClient, NodeProxy, NodeProxyConfig,
    ObservedImpersonation, ObservedRequest, ObservedUpgrade, PipelineConfig, ResourceInfo,
    TlsConfig, UpdateMode, VersionInfo, WatchItem, WatchParams, WriteOpts,
};
use rk_authn::{
    AdminKubeconfig, AdminKubeconfigOptions, AuthenticatorChain, BootstrapToken,
    BootstrapTokenAuthenticator, CaBootstrapConfig, CaBundle, ClusterCa, InMemoryBoundObjectStore,
    LeafCertSpec, ServiceAccountTokenAuthenticator, SignedCertificate, SigningKey, SigningKeyRing,
    SystemClock, X509Authenticator,
};
use rk_authz::{
    Attributes, Authorizer as _, AuthorizerChain, AuthorizerResult, AuthzRequest,
    Decision as RbacDecision, PrivilegedGroups, RbacAuthorizer, RbacObjectCache, ResourceAttrs,
    RuleResolution, SnapshotStore, Subject, Target, UserInfo, bootstrap,
};
use rk_client_api::{Identity, RequestContext};
use rk_controller_manager::{
    ControllerManager, ControllerManagerConfig, ControllerName, ResourceInfo as CtrlResourceInfo,
    ResourceRegistry,
};
use rk_kubelet_streaming::auth::{AuthzAdapter, ChainAuthenticator as KubeletAuthn};
use rk_kubelet_streaming::backend::{BoxFuture, locate_cri_log_confined};
use rk_kubelet_streaming::{
    BackendError, ConfinedLogTarget, ContainerRef, KubeletServer, PodRef, ProcessIo, ServerLimits,
    StreamRequest, StreamingBackend, TlsMaterial,
};
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use rk_store_api::KvStore as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::os::fd::OwnedFd;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const BOOTSTRAP_ID: &str = "rktest";
const BOOTSTRAP_SECRET: &str = "0123456789abcdef";
const SA_TOKEN_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";
const MAX_OBSERVED_REQUESTS: usize = 512;
const MAX_OBSERVED_BYTES: usize = 384 * 1024;
const MAX_RING_SLOT_BYTES: usize = MAX_OBSERVED_REQUESTS * core::mem::size_of::<ObservedRequest>();
const _: () = assert!(MAX_RING_SLOT_BYTES <= MAX_OBSERVED_BYTES / 2);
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
            schema: Some(Arc::new(serde_json::json!({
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
    enable_controllers: bool,
    simulate_pod_lifecycle: bool,
    enable_node_proxy: bool,
    kubelet_log_dir: Option<PathBuf>,
    kubelet_node_name: String,
    kubelet_log_poll_ms: u64,
    pod_backend_ports: BTreeMap<u16, u16>,
    bookmark_interval_ms: u64,
    watch_queue_capacity: usize,
    ring_max_events: usize,
    ring_max_bytes: usize,
}

fn parse_args() -> Result<Args, String> {
    let mut kubeconfig: Option<PathBuf> = None;
    let mut readonly_kubeconfig: Option<PathBuf> = None;
    let mut enable_rbac = false;
    let mut enable_admission = false;
    let mut enable_controllers = false;
    let mut simulate_pod_lifecycle = false;
    let mut enable_node_proxy = false;
    let mut kubelet_log_dir: Option<PathBuf> = None;
    let mut kubelet_node_name = "worker-1".to_owned();
    let mut kubelet_log_poll_ms: u64 = 20;
    let mut pod_backend_ports: BTreeMap<u16, u16> = BTreeMap::new();
    let mut bookmark_interval_ms: u64 = 500;
    let mut watch_queue_capacity: usize = 16_384;
    let mut ring_max_events: usize = 65_536;
    let mut ring_max_bytes: usize = 16 << 20;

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
            "--enable-controllers" => enable_controllers = true,
            "--simulate-pod-lifecycle" => simulate_pod_lifecycle = true,
            "--enable-node-proxy" => enable_node_proxy = true,
            "--kubelet-log-dir" => {
                enable_node_proxy = true;
                kubelet_log_dir = Some(PathBuf::from(next_val("--kubelet-log-dir", &mut it)?));
            }
            "--kubelet-node-name" => {
                kubelet_node_name = next_val("--kubelet-node-name", &mut it)?;
            }
            "--kubelet-log-poll-ms" => {
                kubelet_log_poll_ms = next_val("--kubelet-log-poll-ms", &mut it)?
                    .parse()
                    .map_err(|e| format!("invalid --kubelet-log-poll-ms: {e}"))?;
            }
            "--pod-backend-port" => {
                enable_node_proxy = true;
                let spec = next_val("--pod-backend-port", &mut it)?;
                let (pod_s, host_s) = spec.split_once('=').ok_or_else(|| {
                    format!("invalid --pod-backend-port {spec:?}: expected <pod_port>=<host_port>")
                })?;
                let pod_port: u16 =
                    pod_s.parse().ok().filter(|&p| p != 0).ok_or_else(|| {
                        format!("invalid pod port in --pod-backend-port {spec:?}")
                    })?;
                let host_port: u16 =
                    host_s.parse().ok().filter(|&p| p != 0).ok_or_else(|| {
                        format!("invalid host port in --pod-backend-port {spec:?}")
                    })?;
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
        enable_controllers,
        simulate_pod_lifecycle,
        enable_node_proxy,
        kubelet_log_dir,
        kubelet_node_name,
        kubelet_log_poll_ms,
        pod_backend_ports,
        bookmark_interval_ms,
        watch_queue_capacity,
        ring_max_events,
        ring_max_bytes,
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
    node.metadata.name = SIM_NODE_NAME.to_owned();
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
    ev.type_ = "Normal".to_owned();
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
    updated.status.phase = "Running".to_owned();
    updated.status.host_ip = "127.0.0.1".to_owned();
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
);

async fn start_sim_and_controllers(
    args: &Args,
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
    let controller_handle = if args.enable_controllers {
        Some(Box::pin(start_controllers(pipeline)).await?)
    } else {
        None
    };
    Ok((sim_shutdown_tx, sim_task, controller_handle))
}

async fn shutdown_sim_and_controllers(
    sim_shutdown_tx: Option<oneshot::Sender<()>>,
    sim_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    controller_handle: Option<rk_controller_manager::ManagerHandle>,
) -> Vec<String> {
    let mut shutdown_errors: Vec<String> = Vec::new();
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
) -> Result<rk_controller_manager::ManagerHandle, String> {
    let loopback = LoopbackClient::new(Arc::clone(pipeline));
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
        registry: controller_registry(),
        ..ControllerManagerConfig::default()
    };
    let handle = ControllerManager::new(loopback, ctrl_cfg)
        .start()
        .map_err(|e| format!("start controller manager: {e}"))?;
    handle
        .wait_for_cache_sync()
        .await
        .map_err(|e| format!("controller cache sync: {e}"))?;
    Ok(handle)
}

/// Kubelet [`StreamingBackend`] serving confined CRI log files under `log_root`
/// (`<log_root>/<ns>_<pod>_<uid>/<container>/<attempt>.log`) and port-forwarding
/// configured pod ports to local loopback TCP listeners.
struct CriLogBackend {
    log_root: PathBuf,
    port_map: Arc<BTreeMap<u16, u16>>,
}

impl StreamingBackend for CriLogBackend {
    fn exec<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async {
            Err(BackendError::bad_request(
                "exec not configured in log harness",
            ))
        })
    }

    fn attach<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async {
            Err(BackendError::bad_request(
                "attach not configured in log harness",
            ))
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
        locate_cri_log_confined(&self.log_root, target, previous, None)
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
                Decision::Deny(res.reason)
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
    kubelet_serving: Option<SignedCertificate>,
    kubelet_client: Option<SignedCertificate>,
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

    let (kubelet_serving, kubelet_client) = if let Some(node_name) = kubelet_node_name {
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
        let client = ca
            .sign_leaf(
                &LeafCertSpec::client(
                    "system:apiserver-kubelet-client",
                    vec!["system:masters".to_owned()],
                ),
                &clock,
            )
            .map_err(|e| format!("sign kubelet client cert: {e}"))?;
        (Some(serving), Some(client))
    } else {
        (None, None)
    };

    let ca_der = ca.cert_der().to_vec();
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
        kubelet_serving,
        kubelet_client,
        bootstrap_token,
        server_url,
        admin_url,
    })
}

async fn seed_kubelet_node(
    pipeline: &ApiPipeline<MvccCacher>,
    node_name: &str,
    kubelet_port: u16,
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
    created.status.declared_features = vec![KUBELET_WEBSOCKETS_FEATURE.to_owned()];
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
        match pipeline.create::<ClusterRoleBinding>("", crb, &opts).await {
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
        match pipeline.create::<RoleBinding>(&ns, rb, &opts).await {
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

async fn handle_admin_conn(
    mut stream: TcpStream,
    pipeline: &ApiPipeline<MvccCacher>,
    requests: &RequestLog,
    rbac_store: Option<&SnapshotStore>,
) -> bool {
    let mut buf = vec![0_u8; 4096];
    let n = match stream.read(&mut buf).await {
        Ok(0) | Err(_) => return false,
        Ok(n) => n,
    };
    let head = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let (status, body, should_shutdown) = match (method, path) {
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
            let cleared = {
                let mut guard = requests
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.clear()
            };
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
        ("POST", "/shutdown") => ("200 OK", r#"{"ok":true}"#.to_owned(), true),
        _ => (
            "404 Not Found",
            r#"{"error":"not found"}"#.to_owned(),
            false,
        ),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(stream.write_all(resp.as_bytes()).await);
    drop(stream.shutdown().await);
    should_shutdown
}

struct KubeletRig {
    _temp_log_dir: Option<tempfile::TempDir>,
    handle: rk_kubelet_streaming::ServerHandle,
    node_proxy: Arc<NodeProxy>,
    kubelet_url: String,
    log_root: PathBuf,
}

async fn start_kubelet_node_proxy(
    args: &Args,
    pipeline: &ApiPipeline<MvccCacher>,
    ca_der: &[u8],
    kubelet_serving: Option<SignedCertificate>,
    kubelet_client: Option<SignedCertificate>,
) -> Result<KubeletRig, String> {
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
    let kubelet_serving =
        kubelet_serving.ok_or_else(|| "missing kubelet serving cert".to_owned())?;
    let kubelet_client = kubelet_client.ok_or_else(|| "missing kubelet client cert".to_owned())?;
    let kubelet_ca_bundle =
        CaBundle::from_single_der(ca_der).map_err(|e| format!("kubelet CA bundle: {e}"))?;
    let kubelet_chain =
        AuthenticatorChain::new().with_x509(Arc::new(X509Authenticator::new(kubelet_ca_bundle)));
    let kubelet_lookup: Arc<dyn rk_authn::BoundObjectLookup> =
        Arc::new(InMemoryBoundObjectStore::new());
    let kauthn = Arc::new(KubeletAuthn::new(Arc::new(kubelet_chain), kubelet_lookup));
    let kauthz = Arc::new(AuthzAdapter::new(Arc::new(PrivilegedGroups::new(vec![
        "system:masters".to_owned(),
    ]))));
    let backend = Arc::new(CriLogBackend {
        log_root: log_root.clone(),
        port_map: Arc::new(args.pod_backend_ports.clone()),
    });
    let handle = KubeletServer::new(
        args.kubelet_node_name.clone(),
        TlsMaterial {
            cert_chain: vec![CertificateDer::from(kubelet_serving.cert_der)],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                kubelet_serving.key_pkcs8_der.to_vec(),
            )),
            client_ca: vec![CertificateDer::from(ca_der.to_vec())],
        },
        kauthn,
        kauthz,
        backend,
    )
    .map_err(|e| format!("build KubeletServer: {e}"))?
    .with_limits(ServerLimits {
        log_poll_interval: Duration::from_millis(args.kubelet_log_poll_ms.max(1)),
        ..ServerLimits::default()
    })
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .map_err(|e| format!("bind KubeletServer: {e}"))?;
    let kubelet_port = handle.local_addr().port();
    Box::pin(seed_kubelet_node(
        pipeline,
        &args.kubelet_node_name,
        kubelet_port,
    ))
    .await?;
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
        handle,
        node_proxy,
        kubelet_url: format!("https://127.0.0.1:{kubelet_port}"),
        log_root,
    })
}

fn maybe_enable_crds(pipeline: ApiPipeline<MvccCacher>) -> ApiPipeline<MvccCacher> {
    // `RK_HARNESS_CRDS=1` also serves `apiextensions.k8s.io/v1` CRDs
    // (off by default: the Phase-1 discovery goldens stay unchanged).
    if std::env::var_os("RK_HARNESS_CRDS").is_some_and(|v| v == "1") {
        pipeline.with_crds()
    } else {
        pipeline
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
    let mut raw_pipeline = maybe_enable_crds(ApiPipeline::new(MvccCacher::with_config(cfg)));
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
    let pipeline = Arc::new(raw_pipeline);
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

    let (sim_shutdown_tx, sim_task, controller_handle) =
        start_sim_and_controllers(&args, &pipeline).await?;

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
    if let Some(ro_path) = &args.readonly_kubeconfig {
        ready_obj["readonly_kubeconfig"] = serde_json::json!(ro_path.display().to_string());
    }
    if let Some(rig) = &kubelet_rig {
        ready_obj["kubelet_url"] = serde_json::json!(rig.kubelet_url);
        ready_obj["kubelet_node"] = serde_json::json!(args.kubelet_node_name);
        ready_obj["kubelet_log_dir"] = serde_json::json!(rig.log_root.display().to_string());
        if !args.pod_backend_ports.is_empty() {
            ready_obj["pod_backend_ports"] = serde_json::json!(args.pod_backend_ports);
        }
    }
    let mut out = io::stdout().lock();
    writeln!(out, "READY {ready_obj}").map_err(|e| format!("write stdout: {e}"))?;
    out.flush().map_err(|e| format!("flush stdout: {e}"))?;
    drop(out);

    while let Ok((stream, _)) = admin_listener.accept().await {
        if handle_admin_conn(stream, &pipeline, &requests, rbac_store.as_deref()).await {
            break;
        }
    }

    let shutdown_errors =
        shutdown_sim_and_controllers(sim_shutdown_tx, sim_task, controller_handle).await;
    server.shutdown().await;
    if let Some(rig) = kubelet_rig {
        rig.handle.shutdown().await;
    }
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
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .map_err(|e| format!("build tokio runtime: {e}"))?;

    rt.block_on(run_harness(args, api_std, admin_std, material))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_rbac::{PolicyRule, RoleRef, Subject as RbacSubject};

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
            handle_admin_conn(stream, &pipe_srv, &reqs_srv, Some(store_srv.as_ref())).await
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
}
