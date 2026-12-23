//! Unified controller-manager runner (upstream `cmd/kube-controller-manager`).
//!
//! * One [`SharedInformerFactory`] per manager: every controller shares the
//!   same Pod / ReplicaSet / Deployment / Service / Node / EndpointSlice /
//!   Namespace / ServiceAccount / ConfigMap / Secret caches.
//! * Optional leader election ([`LeaseElector::run_loop`]): controllers are
//!   built once, run only while leading, and write through a
//!   [`ManagerWriteSink`] bound to the current [`LeaseTerm`] (pre-dispatch
//!   write gate, or end-to-end commit-boundary fencing when a
//!   [`FencedCollectionWriteClient`] is supplied).
//! * `--dry-run`: every mutation is recorded by a shared [`DryRunWriteSink`]
//!   and nothing reaches the API server (leader election is skipped too).
//! * Per-controller graceful shutdown ([`ManagerHandle::stop_controller`]):
//!   every controller runs under its OWN per-term stop signal (fired by its
//!   own stop request or by loss of the shared term), so stopping one
//!   controller drains only that controller and never revokes the shared
//!   [`LeaseTerm`] or disturbs its siblings. Whole-manager drain
//!   ([`ManagerHandle::shutdown`]) also reports the Lease release outcome.
//! * Bounded lease-loss drain ([`ControllerManagerConfig::lease_shutdown_grace`]):
//!   once the term is lost (or the manager shuts down) every controller gets
//!   at most the grace period to drain; a reconcile still wedged after it
//!   (e.g. blocked in a slow client read) is aborted, so the term callback
//!   always returns and re-election / shutdown can proceed.
//! * Single Lease release: the elector never releases on its own
//!   (`release_on_cancel` is handled by the manager), so the shutdown report
//!   carries the outcome of the one and only release.
//! * Election is cancelled (and the Lease released) once every controller
//!   has been stopped individually, so a manager with nothing to run never
//!   spins re-acquiring the Lease; a leader-elected manager whose
//!   configuration enables NO runnable controller (e.g. only the root-CA
//!   publisher, without a CA bundle) fails fast in
//!   [`ControllerManager::start`] and never campaigns for the Lease at all,
//!   so it can not starve a healthy standby.
//! * Unique default leader identity ([`default_holder_identity`]:
//!   `<hostname>_<uuid>`), so two managers never share a holder identity.
//! * Workload controllers (DaemonSet, StatefulSet, Job, Disruption,
//!   NodeLifecycle) are on by default; their `apps` / `batch` / `policy`
//!   caches are created only when the controller is enabled.
//! * Garbage-collector coverage for EVERY kind in the [`ResourceRegistry`]:
//!   typed informers for the shared built-in caches plus metadata monitors
//!   for every other registered kind, including kinds registered while the
//!   manager runs. The registry hook that gates the collector is owned by
//!   the [`ManagerHandle`] and unregistered when it shuts down (or is
//!   dropped), so a registry shared by successive managers never retains a
//!   stopped manager's graph.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::BTreeMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_admissionregistration::ValidatingAdmissionPolicy;
use rk_api_apps::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
use rk_api_batch::{CronJob, Job};
use rk_api_coordination::Lease;
use rk_api_core::{
    ConfigMap, Endpoints, Namespace, Node, Pod, ReplicationController, ResourceQuota, Secret,
    Service, ServiceAccount,
};
use rk_api_discovery::EndpointSlice;
use rk_api_policy::PodDisruptionBudget;
use rk_api_rbac::ClusterRole;
use rk_api_resource::{DeviceClass, ResourceClaim};
use rk_api_storage::{CSIDriver, CSINode, StorageClass, VolumeAttachment, VolumeAttributesClass};
use rk_api_storagemigration::StorageVersionMigration;
use rk_authn::ServiceAccountTokenAuthenticator;
use rk_client_api::{
    CreateOptions, GroupVersionResource, Identity, NamespaceScope, PatchBody, PatchOptions,
    RequestContext, ResourceObject, RkClient, USER_AGENT_KUBE_CONTROLLER_MANAGER,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ControllerStats,
    DEFAULT_EXPECTATIONS_TIMEOUT, DryRunWriteSink, LeaderElectionConfig, LeaseElector, LeaseTerm,
    LiveWriteSink, Reconciler, RecordedWrite, RuntimeClock, WriteSink,
};
use rk_informer::{
    FactoryHandle, InformerConfig, ObjectKey, SharedIndexInformer, SharedInformerFactory,
    ShutdownController, ShutdownSignal,
};
use rk_lb::LbMode;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::clusterroleaggregation::ClusterRoleAggregationController;
use crate::deployment::DeploymentController;
use crate::endpoints::{EndpointsController, EndpointsInformers};
use crate::endpointslice::{DEFAULT_MAX_ENDPOINTS_PER_SLICE, EndpointSliceController};
use crate::endpointslice_mirroring::{
    EndpointSliceMirroringController, EndpointSliceMirroringInformers,
};
use crate::ephemeral::EphemeralVolumeController;
use crate::gc::{
    GarbageCollector, GcKey, GcState, default_ignored_resources, is_ignored_resource, watch_kind,
};
use crate::gc_monitor;
use crate::namespace::{DEFAULT_CONTENT_REQUEUE, NamespaceController};
use crate::podautoscaler::metrics::{MetricsFetch, RestMetricsClient};
use crate::podautoscaler::{HorizontalController, HpaInformers, HpaObj};
use crate::podgc::{PodGcConfig, PodGcController};
use crate::registry::{RegisterHookGuard, ResourceRegistry};
use crate::replicaset::ReplicaSetController;
use crate::resource::{ApiKind, Kube};
use crate::resourceclaim::{ResourceClaimController, ResourceClaimInformers};
use crate::resourcequota::{QuotaInformers, ResourceQuotaController};
use crate::rootca::RootCaPublisher;
use crate::satoken::ServiceAccountTokenController;
use crate::serviceaccount::ServiceAccountController;
use crate::servicelb::{ServiceLbConfig, ServiceLbController};
use crate::sink::{FencedCollectionWriteClient, ManagerWriteSink, NoFencing, TermSlot};
use crate::storage::{
    AttachDetachController, AttachDetachInformers, DEFAULT_AMBIGUOUS_CREATE_FENCE,
    DEFAULT_MAX_WAIT_FOR_UNMOUNT, DEFAULT_NON_ATTACHABLE_DETACH_GRACE, ExpandController,
    PersistentVolumeController, PvObj, PvProtectionController, PvcObj, PvcProtectionController,
    VacProtectionController,
};
use crate::storageversionmigrator::StorageVersionMigrator;
use crate::util::{
    ControllerContext, DEFAULT_EVENT_QUEUE_CAPACITY, EventRecorder, RecordedEvent,
    event_correlator, is_not_found,
};
use crate::vapstatus::ValidatingAdmissionPolicyStatusController;
use crate::workloads::disruption::DEFAULT_DELETION_TIMEOUT;
use crate::workloads::nodelifecycle::NODE_LEASE_NAMESPACE;
use crate::workloads::{
    CronJobController, CronJobInformers, DaemonSetController, DaemonSetInformers,
    DisruptionController, DisruptionInformers, JobController, JobInformers, NodeLifecycleConfig,
    NodeLifecycleController, NodeLifecycleInformers, ReplicationControllerController,
    ReplicationControllerInformers, StatefulSetController, StatefulSetInformers,
};

/// Controllers the manager can run (upstream `--controllers` names).
///
/// # Inventory against upstream `kube-controller-manager` v1.37.3
///
/// Every controller upstream registers (`cmd/kube-controller-manager/names`),
/// by what this crate does about it.
///
/// **Run by this manager** (a [`ControllerName`] variant):
/// `replicaset`, `deployment`, `endpointslice`, `namespace`,
/// `serviceaccount`, `root-ca-certificate-publisher`, `garbage-collector`,
/// `daemonset`, `statefulset`, `job`, `cronjob` (`rk-controllers-rest`),
/// `horizontal-pod-autoscaler` (`rk-controllers-rest`), `resourcequota`
/// (`rk-controllers-rest`; usage recalculation only — RustKube has no
/// quota admission plugin, so nothing enforces `hard`), `disruption`,
/// `node-lifecycle`, `persistentvolume-binder`,
/// `persistentvolumeclaim-protection`, `persistentvolume-protection`,
/// `persistentvolume-attach-detach`, `replicationcontroller`
/// (`rk-controllers-rest`), `endpoints` (`rk-controllers-rest`),
/// `endpointslice-mirroring` (`rk-controllers-rest`),
/// `storage-version-migrator` (`rk-controllers-rest`; opt-in, see
/// [`crate::storageversionmigrator`]), `pod-garbage-collector`
/// (`rk-controllers-rest`, [`crate::podgc`]), `ephemeral-volume`
/// (`rk-controllers-rest`, [`crate::ephemeral`]), `clusterrole-aggregation`
/// (`rk-controllers-rest`, [`crate::clusterroleaggregation`]),
/// `serviceaccount-token` (`rk-controllers-rest`, [`crate::satoken`]; needs
/// the server's signing key, [`ControllerManagerConfig::sa_token_issuer`]),
/// `validatingadmissionpolicy-status` (`rk-controllers-rest`,
/// [`crate::vapstatus`]; publishes `typeChecking` when the server injects
/// [`ControllerManagerConfig::vap_schema`], else leaves it absent).
///
/// **Covered inside another controller here:**
/// * `ttl-after-finished` — the `job` controller deletes finished Jobs
///   (`workloads::job`);
/// * `taint-eviction` — part of `node-lifecycle` (`workloads::nodelifecycle`);
/// * `certificatesigningrequest-approving`, `-signing` and `-cleaner` —
///   [`crate::csr`], started by the embedding server with its CA (not a
///   variant: the signer needs key material the manager config never
///   carries). Signers: `kubernetes.io/kube-apiserver-client-kubelet`,
///   `kubernetes.io/kubelet-serving` and `kubernetes.io/kube-apiserver-client`
///   (all with the cluster signing CA, upstream's shared
///   `--cluster-signing-cert-file`).
///
/// **Not implemented (owned by this node, `rk-controllers-rest`; still to
/// do):** `ttl` (node TTL annotation),
/// `legacy-serviceaccount-token-cleaner` (legacy Secret-based tokens),
/// and `service-cidr`. (`kubernetes.io/legacy-unknown` is intentionally excluded for new
/// CSRs: upstream v1 validation rejects new `legacy-unknown` requests and
/// retains the name only for compatibility with pre-v1 stored data.)
///
/// **Left out on purpose:**
/// * `bootstrap-signer`, `token-cleaner` — disabled by default upstream
///   (kubeadm `cluster-info` flow; agent join uses its own token store);
/// * `node-ipam` — one node, the pod CIDR is server configuration; the
///   multi-node allocator belongs to the networking node of the graph;
/// * `storageversion-garbage-collector` — one API server, one storage
///   version per kind (no `internal.apiserver.k8s.io` `StorageVersion`s);
/// * `resourceclaim`, `resourcepoolstatusrequest`, `device-taint-eviction`
///   — Dynamic Resource Allocation, whose API group is not served;
/// * `podgroup-protection`, `podcertificaterequest-cleaner`,
///   `kube-apiserver-serving-clustertrustbundle-publisher`,
///   `volumeattributesclass-protection`, `selinux-warning` — guard API
///   kinds (PodGroup, PodCertificateRequest, ClusterTrustBundle,
///   VolumeAttributesClass) or a kubelet feature (SELinux mount
///   relabeling) that this server does not have;
/// * cloud-provider controllers (`cloud-node`, `cloud-node-lifecycle`,
///   `service-lb`, `node-route`) — not part of `kube-controller-manager`
///   since the cloud-controller-manager split.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ControllerName {
    /// `replicaset`.
    ReplicaSet,
    /// `deployment`.
    Deployment,
    /// `endpointslice`.
    EndpointSlice,
    /// `namespace`.
    Namespace,
    /// `serviceaccount`.
    ServiceAccount,
    /// `root-ca-certificate-publisher`.
    RootCaPublisher,
    /// `garbage-collector`.
    GarbageCollector,
    /// `persistentvolume-binder` (Track 09; opt-in, see [`Self::DEFAULT`]).
    PersistentVolumeBinder,
    /// `persistentvolumeclaim-protection` (Track 09; opt-in).
    PvcProtection,
    /// `persistentvolume-protection` (Track 09; opt-in).
    PvProtection,
    /// `volumeattributesclass-protection` (opt-in).
    VacProtection,
    /// `persistentvolume-attach-detach` (Track 09; opt-in).
    AttachDetach,
    /// `daemonset`.
    DaemonSet,
    /// `statefulset`.
    StatefulSet,
    /// `job` (also runs TTL-after-finished cleanup).
    Job,
    /// `cronjob` (`batch/v1` CronJobs: creates Jobs on schedule).
    CronJob,
    /// `horizontal-pod-autoscaler` (`autoscaling/v2`).
    HorizontalPodAutoscaler,
    /// `resourcequota` (recalculates `ResourceQuota.status`).
    ResourceQuota,
    /// `disruption` (PodDisruptionBudget status).
    Disruption,
    /// `node-lifecycle` (node health, condition taints, taint eviction).
    NodeLifecycle,
    /// `resourceclaim` (DRA `ResourceClaim` template creation, consumer
    /// cleanup, deallocation, and delete-protection finalizer; opt-in because
    /// `resource.k8s.io/v1` is opt-in on the API server).
    ResourceClaim,
    /// `replicationcontroller` (`core/v1` ReplicationController).
    ReplicationController,
    /// `endpoints` (legacy `core/v1` selector-backed Endpoints).
    Endpoints,
    /// `endpointslice-mirroring` (mirrors selector-less `v1` Endpoints into `EndpointSlice`s).
    EndpointSliceMirroring,
    /// `storage-version-migrator` (`storagemigration.k8s.io/v1`
    /// `StorageVersionMigration`s; opt-in: it watches a group an API server
    /// may not serve).
    StorageVersionMigrator,
    /// `pod-garbage-collector` (terminated, orphaned, unscheduled-terminating
    /// and out-of-service pods; [`crate::podgc`]).
    PodGarbageCollector,
    /// `ephemeral-volume` (creates the PVCs of generic ephemeral volumes;
    /// [`crate::ephemeral`]).
    EphemeralVolume,
    /// `clusterrole-aggregation` (writes aggregated `ClusterRole` rules;
    /// [`crate::clusterroleaggregation`]).
    ClusterRoleAggregation,
    /// `persistentvolume-expander` (hands grown claims to their volume's
    /// resizer; [`crate::storage::expand`]). Watches only `core/v1` claims,
    /// so unlike the Track 09 storage controllers it is on by default.
    PersistentVolumeExpander,
    /// `serviceaccount-token` (populates legacy ServiceAccount token
    /// Secrets; [`crate::satoken`]). Runs only when the embedding server
    /// passes [`ControllerManagerConfig::sa_token_issuer`].
    ServiceAccountToken,
    /// `service-lb` (`status.loadBalancer` of `type: LoadBalancer`
    /// Services; [`crate::servicelb`]). On by default: with
    /// [`ControllerManagerConfig::service_lb`] in `off` mode it only
    /// releases Services it served earlier.
    ServiceLb,
    /// `validatingadmissionpolicy-status` (`status.observedGeneration` of
    /// ValidatingAdmissionPolicies; [`crate::vapstatus`]).
    ValidatingAdmissionPolicyStatus,
}

impl ControllerName {
    /// Every controller, in start order.
    pub const ALL: [Self; 32] = [
        Self::ReplicaSet,
        Self::Deployment,
        Self::EndpointSlice,
        Self::Namespace,
        Self::ServiceAccount,
        Self::RootCaPublisher,
        Self::GarbageCollector,
        Self::DaemonSet,
        Self::StatefulSet,
        Self::Job,
        Self::CronJob,
        Self::HorizontalPodAutoscaler,
        Self::ResourceQuota,
        Self::Disruption,
        Self::NodeLifecycle,
        Self::PersistentVolumeBinder,
        Self::PvcProtection,
        Self::PvProtection,
        Self::VacProtection,
        Self::AttachDetach,
        Self::ResourceClaim,
        Self::ReplicationController,
        Self::Endpoints,
        Self::EndpointSliceMirroring,
        Self::StorageVersionMigrator,
        Self::PodGarbageCollector,
        Self::EphemeralVolume,
        Self::ClusterRoleAggregation,
        Self::PersistentVolumeExpander,
        Self::ServiceAccountToken,
        Self::ServiceLb,
        Self::ValidatingAdmissionPolicyStatus,
    ];

    /// Controllers enabled by default and by `--controllers=*`. The Track 09
    /// storage controllers are opt-in (named explicitly): the binder and the
    /// attach/detach controller watch `storage.k8s.io/v1` kinds, which an API
    /// server without the storage group cannot serve (their caches would
    /// never sync).
    pub const DEFAULT: [Self; 25] = [
        Self::ReplicaSet,
        Self::Deployment,
        Self::EndpointSlice,
        Self::Namespace,
        Self::ServiceAccount,
        Self::RootCaPublisher,
        Self::GarbageCollector,
        Self::DaemonSet,
        Self::StatefulSet,
        Self::Job,
        Self::CronJob,
        Self::HorizontalPodAutoscaler,
        Self::ResourceQuota,
        Self::Disruption,
        Self::NodeLifecycle,
        Self::ReplicationController,
        Self::Endpoints,
        Self::EndpointSliceMirroring,
        Self::PodGarbageCollector,
        Self::EphemeralVolume,
        Self::ClusterRoleAggregation,
        Self::PersistentVolumeExpander,
        Self::ServiceAccountToken,
        Self::ServiceLb,
        Self::ValidatingAdmissionPolicyStatus,
    ];

    /// `true` for the Track 09 storage controllers.
    #[must_use]
    pub const fn is_storage(self) -> bool {
        matches!(
            self,
            Self::PersistentVolumeBinder
                | Self::PvcProtection
                | Self::PvProtection
                | Self::VacProtection
                | Self::AttachDetach
        )
    }

    /// Upstream controller name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReplicaSet => "replicaset-controller",
            Self::Deployment => "deployment-controller",
            Self::EndpointSlice => "endpointslice-controller",
            Self::Namespace => "namespace-controller",
            Self::ServiceAccount => "serviceaccount-controller",
            Self::RootCaPublisher => "root-ca-certificate-publisher-controller",
            Self::GarbageCollector => "garbage-collector-controller",
            Self::PersistentVolumeBinder => "persistentvolume-binder-controller",
            Self::PvcProtection => "persistentvolumeclaim-protection-controller",
            Self::PvProtection => "persistentvolume-protection-controller",
            Self::VacProtection => "volumeattributesclass-protection-controller",
            Self::AttachDetach => "persistentvolume-attach-detach-controller",
            Self::DaemonSet => "daemonset-controller",
            Self::StatefulSet => "statefulset-controller",
            Self::Job => "job-controller",
            Self::CronJob => "cronjob-controller",
            Self::HorizontalPodAutoscaler => "horizontal-pod-autoscaler-controller",
            Self::ResourceQuota => "resourcequota-controller",
            Self::Disruption => "disruption-controller",
            Self::NodeLifecycle => "node-lifecycle-controller",
            Self::ResourceClaim => "resourceclaim-controller",
            Self::ReplicationController => "replicationcontroller-controller",
            Self::Endpoints => "endpoints-controller",
            Self::EndpointSliceMirroring => "endpointslice-mirroring-controller",
            Self::StorageVersionMigrator => crate::storageversionmigrator::CONTROLLER_NAME,
            Self::PodGarbageCollector => "pod-garbage-collector-controller",
            Self::EphemeralVolume => crate::ephemeral::CONTROLLER_NAME,
            Self::ClusterRoleAggregation => crate::clusterroleaggregation::CONTROLLER_NAME,
            Self::PersistentVolumeExpander => crate::storage::expand::CONTROLLER_NAME,
            Self::ServiceAccountToken => crate::satoken::CONTROLLER_NAME,
            Self::ServiceLb => crate::servicelb::CONTROLLER_NAME,
            Self::ValidatingAdmissionPolicyStatus => crate::vapstatus::CONTROLLER_NAME,
        }
    }

    /// Parses an upstream name, with or without the `-controller` suffix.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.strip_suffix("-controller").unwrap_or(s);
        Self::ALL
            .into_iter()
            .find(|c| c.as_str().strip_suffix("-controller") == Some(s))
    }
}

impl fmt::Display for ControllerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Manager configuration.
#[derive(Clone, Debug)]
pub struct ControllerManagerConfig {
    /// Enabled controllers.
    pub controllers: Vec<ControllerName>,
    /// Workers per controller (`--concurrent-*-syncs`).
    pub workers: usize,
    /// PEM bundle for the root-CA publisher (the controller is skipped when `None`).
    pub root_ca_pem: Option<String>,
    /// Record writes instead of sending them.
    pub dry_run: bool,
    /// Leader election (disabled when `None`).
    pub leader_election: Option<LeaderElectionConfig>,
    /// `--max-endpoints-per-slice`.
    pub max_endpoints_per_slice: usize,
    /// Namespace controller content-remaining requeue delay.
    pub namespace_requeue: Duration,
    /// Wall/monotonic clock injected into every controller.
    pub clock: RuntimeClock,
    /// Default request identity for shared informers and controllers without an
    /// explicit entry in [`Self::controller_requests`].
    pub request: RequestContext,
    /// Controllers that act as their OWN principal instead of
    /// [`Self::request`] (upstream `--use-service-account-credentials` /
    /// `system:controller:*` model, `controller_policy.go`), scoping each
    /// controller's direct reads, writes and events to its own least-privilege
    /// RBAC role. Shared informers still use [`Self::request`].
    pub controller_requests: Vec<(ControllerName, RequestContext)>,
    /// Resource registry (namespace deleter + GC).
    pub registry: ResourceRegistry,
    /// `(group, resource)` pairs ignored by the garbage collector (upstream
    /// `GarbageCollectorController.GCIgnoredResources`, defaulting to
    /// [`crate::gc::DEFAULT_IGNORED_RESOURCES`]: `("", "events")` and
    /// `("events.k8s.io", "events")` per
    /// `cmd/kube-controller-manager/app/options/options.go:241-246` and
    /// `pkg/controller/garbagecollector/graph_builder.go:411-421`).
    ///
    /// Only the garbage collector excludes these resources; the Namespace
    /// controller and other registry consumers are unaffected.
    pub gc_ignored_resources: Vec<(String, String)>,
    /// Upper bound on draining a controller once its leadership term is lost
    /// (lease loss or shutdown); work still running afterwards is aborted.
    pub lease_shutdown_grace: Duration,
    /// Attach/detach controller: how long a volume still in use on a
    /// not-`Ready` node may block its detach before it is forced.
    pub max_wait_for_unmount: Duration,
    /// Attach/detach controller: how long a single-node volume's
    /// reservation refuses takeover after its `VolumeAttachment` create
    /// ended without a server answer (the POST may still commit); measured
    /// on [`Self::clock`].
    pub ambiguous_create_fence: Duration,
    /// Attach/detach controller: how long an existing `VolumeAttachment` on a
    /// healthy node waits after `CSIDriver.spec.attachRequired` flips
    /// `true -> false` while a live consumer pod is still `Pending`; measured
    /// on [`Self::clock`].
    pub non_attachable_detach_grace: Duration,
    /// NodeLifecycle: grace periods, zone-aware eviction rates and the
    /// default `not-ready` / `unreachable` toleration.
    pub node_lifecycle: NodeLifecycleConfig,
    /// Disruption: how long an eviction's `disruptedPods` entry lasts.
    pub pdb_deletion_timeout: Duration,
    /// HPA: transport for the metrics APIs. `None` reads them through the
    /// manager's client; a server embedding the manager passes a fetch over
    /// its own HTTP surface so aggregated (external / custom) metrics APIs
    /// are reachable.
    pub hpa_metrics: Option<MetricsFetch>,
    /// Pod GC: `--terminated-pod-gc-threshold` and its pass / quarantine
    /// periods.
    pub pod_gc: PodGcConfig,
    /// ServiceAccount token controller: the ServiceAccount token signer
    /// (the controller is skipped when `None`; key material the manager's
    /// own flags never carry). `ca.crt` comes from [`Self::root_ca_pem`].
    pub sa_token_issuer: Option<Arc<ServiceAccountTokenAuthenticator>>,
    /// `service-lb-controller`: mode, pools, failover timeout.
    pub service_lb: ServiceLbConfig,
    /// The served API schemas `validatingadmissionpolicy-status` type checks
    /// policies against ([`crate::vaptypecheck`]); `None` (the default) =
    /// no type checking, `status.typeChecking` stays absent.
    pub vap_schema: Option<crate::vaptypecheck::PolicySchemaSource>,
}

/// Default [`ControllerManagerConfig::lease_shutdown_grace`].
pub const DEFAULT_LEASE_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

impl Default for ControllerManagerConfig {
    fn default() -> Self {
        Self {
            controllers: ControllerName::DEFAULT.to_vec(),
            workers: 2,
            root_ca_pem: None,
            dry_run: false,
            leader_election: None,
            max_endpoints_per_slice: DEFAULT_MAX_ENDPOINTS_PER_SLICE,
            namespace_requeue: DEFAULT_CONTENT_REQUEUE,
            clock: RuntimeClock::System,
            request: RequestContext::new(Identity::kube_controller_manager())
                .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            controller_requests: Vec::new(),
            registry: ResourceRegistry::builtin(),
            gc_ignored_resources: default_ignored_resources(),
            lease_shutdown_grace: DEFAULT_LEASE_SHUTDOWN_GRACE,
            max_wait_for_unmount: DEFAULT_MAX_WAIT_FOR_UNMOUNT,
            ambiguous_create_fence: DEFAULT_AMBIGUOUS_CREATE_FENCE,
            non_attachable_detach_grace: DEFAULT_NON_ATTACHABLE_DETACH_GRACE,
            node_lifecycle: NodeLifecycleConfig::default(),
            pdb_deletion_timeout: DEFAULT_DELETION_TIMEOUT,
            hpa_metrics: None,
            pod_gc: PodGcConfig::default(),
            sa_token_issuer: None,
            service_lb: ServiceLbConfig::default(),
            vap_schema: None,
        }
    }
}

/// Upstream default leader-election identity: `<hostname>_<uuid>`.
///
/// Unique per call (process id, wall-clock nanoseconds, a process-wide
/// counter, and per-call randomly keyed hashing), so two
/// [`ControllerManager`] instances — even in one process on one host — never
/// share a holder identity and can never both believe they hold the Lease.
#[must_use]
pub fn default_holder_identity() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let host = std::env::var("HOSTNAME")
        .ok()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "localhost".to_owned());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let word = |salt: u64| {
        std::collections::hash_map::RandomState::new().hash_one((
            std::process::id(),
            nanos,
            seq,
            salt,
        ))
    };
    let (hi, lo) = (word(0x9e37_79b9), word(0x7f4a_7c15));
    format!(
        "{host}_{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        hi >> 32,
        (hi >> 16) & 0xffff,
        hi & 0x0fff,
        ((lo >> 48) & 0x3fff) | 0x8000,
        lo & 0xffff_ffff_ffff
    )
}

#[cold]
#[inline(never)]
fn bad_flag(msg: String) -> ControllerError {
    ControllerError::invalid_config(msg)
}

#[cold]
#[inline(never)]
fn no_controllers_enabled(cfg: &ControllerManagerConfig) -> ControllerError {
    let hint = if cfg.controllers.contains(&ControllerName::RootCaPublisher)
        && cfg.root_ca_pem.is_none()
    {
        " (root-ca-certificate-publisher-controller is disabled without --root-ca-pem)"
    } else {
        ""
    };
    ControllerError::invalid_config(format!(
        "leader election is enabled but no controller is enabled{hint}; refusing to hold the leader Lease with nothing to run"
    ))
}

fn parse_num(flag: &str, v: &str) -> Result<usize, ControllerError> {
    v.parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| bad_flag(format!("{flag}: expected a positive integer, got {v:?}")))
}

/// `40s`, `2m`, `1h` or bare seconds.
fn parse_duration(flag: &str, v: &str) -> Result<Duration, ControllerError> {
    let (num, mult) = if let Some(n) = v.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = v.strip_suffix('m') {
        (n, 60)
    } else {
        (v.strip_suffix('s').unwrap_or(v), 1)
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .map(Duration::from_secs)
        .ok_or_else(|| bad_flag(format!("{flag}: expected a duration like 40s, got {v:?}")))
}

fn parse_f64(flag: &str, v: &str) -> Result<f64, ControllerError> {
    v.parse::<f64>()
        .ok()
        .filter(|x| x.is_finite() && *x >= 0.0)
        .ok_or_else(|| bad_flag(format!("{flag}: expected a non-negative number, got {v:?}")))
}

/// Node-lifecycle / disruption flags; `Ok(false)` when `flag` is not one.
fn parse_workload_flag(
    cfg: &mut ControllerManagerConfig,
    flag: &str,
    v: &str,
) -> Result<bool, ControllerError> {
    let nl = &mut cfg.node_lifecycle;
    match flag {
        "--node-monitor-grace-period" => nl.grace_period = parse_duration(flag, v)?,
        "--node-startup-grace-period" => nl.startup_grace_period = parse_duration(flag, v)?,
        "--node-eviction-rate" => nl.eviction_rate = parse_f64(flag, v)?,
        "--secondary-node-eviction-rate" => nl.secondary_eviction_rate = parse_f64(flag, v)?,
        "--large-cluster-size-threshold" => nl.large_cluster_threshold = parse_num(flag, v)?,
        "--unhealthy-zone-threshold" => nl.unhealthy_zone_threshold = parse_f64(flag, v)?,
        "--default-not-ready-toleration-seconds" => {
            nl.default_toleration_seconds =
                Some(i64::try_from(parse_duration(flag, v)?.as_secs()).unwrap_or(i64::MAX));
        }
        "--pdb-deletion-timeout" => cfg.pdb_deletion_timeout = parse_duration(flag, v)?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_bool(flag: &str, v: Option<&str>) -> Result<bool, ControllerError> {
    match v {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(bad_flag(format!(
            "{flag}: expected true|false, got {other:?}"
        ))),
    }
}

/// Upstream `--controllers` semantics: `*` enables the defaults
/// ([`ControllerName::DEFAULT`]), `name` enables, `-name` disables.
fn parse_controllers(v: &str) -> Result<Vec<ControllerName>, ControllerError> {
    let mut enabled: Vec<ControllerName> = Vec::new();
    let mut disabled: Vec<ControllerName> = Vec::new();
    let mut star = false;
    for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if item == "*" {
            star = true;
            continue;
        }
        let (neg, name) = item.strip_prefix('-').map_or((false, item), |n| (true, n));
        let c = ControllerName::parse(name)
            .ok_or_else(|| bad_flag(format!("--controllers: unknown controller {name:?}")))?;
        if neg {
            disabled.push(c);
        } else {
            enabled.push(c);
        }
    }
    Ok(ControllerName::ALL
        .into_iter()
        .filter(|c| {
            ((star && ControllerName::DEFAULT.contains(c)) || enabled.contains(c))
                && !disabled.contains(c)
        })
        .collect())
}

impl ControllerManagerConfig {
    /// Parses upstream-style flags: `--dry-run[=bool]`, `--controllers=*,-gc`,
    /// `--concurrent-syncs=N`, `--max-endpoints-per-slice=N`,
    /// `--leader-elect[=bool]`, `--leader-elect-resource-name=`,
    /// `--leader-elect-resource-namespace=`, `--leader-elect-identity=`
    /// (default: a unique [`default_holder_identity`]), `--root-ca-pem=`
    /// (inline PEM), and the workload flags `--node-monitor-grace-period=`,
    /// `--node-startup-grace-period=`, `--node-eviction-rate=`,
    /// `--secondary-node-eviction-rate=`, `--large-cluster-size-threshold=`,
    /// `--unhealthy-zone-threshold=`, `--default-not-ready-toleration-seconds=`
    /// and `--pdb-deletion-timeout=`.
    pub fn parse_args<I, A>(args: I) -> Result<Self, ControllerError>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<str>,
    {
        let args: Vec<String> = args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        Self::parse_arg_list(&args)
    }

    fn parse_arg_list(args: &[String]) -> Result<Self, ControllerError> {
        let mut cfg = Self::default();
        let mut le = false;
        let (mut le_ns, mut le_name, mut le_id) = (
            "kube-system".to_owned(),
            "kube-controller-manager".to_owned(),
            default_holder_identity(),
        );
        for arg in args {
            let arg = arg.as_str();
            let (flag, value) = arg
                .split_once('=')
                .map_or((arg, None), |(f, v)| (f, Some(v)));
            let need = |v: Option<&str>| {
                v.map(str::to_owned)
                    .ok_or_else(|| bad_flag(format!("{flag} requires a value")))
            };
            match flag {
                "--dry-run" => cfg.dry_run = parse_bool(flag, value)?,
                "--controllers" => cfg.controllers = parse_controllers(&need(value)?)?,
                "--concurrent-syncs" => cfg.workers = parse_num(flag, &need(value)?)?,
                "--max-endpoints-per-slice" => {
                    cfg.max_endpoints_per_slice = parse_num(flag, &need(value)?)?;
                }
                "--leader-elect" => le = parse_bool(flag, value)?,
                "--leader-elect-resource-name" => le_name = need(value)?,
                "--leader-elect-resource-namespace" => le_ns = need(value)?,
                "--leader-elect-identity" => le_id = need(value)?,
                "--root-ca-pem" => cfg.root_ca_pem = Some(need(value)?),
                other => {
                    let known = match value {
                        Some(v) => parse_workload_flag(&mut cfg, other, v)?,
                        None => false,
                    };
                    if !known {
                        return Err(bad_flag(format!("unknown flag {other:?}")));
                    }
                }
            }
        }
        if le {
            let c = LeaderElectionConfig::new(le_ns, le_name, le_id);
            c.validate()?;
            cfg.leader_election = Some(c);
        }
        Ok(cfg)
    }

    /// The request identity `name` acts with: its entry in
    /// [`Self::controller_requests`], else [`Self::request`].
    #[must_use]
    pub fn request_for(&self, name: ControllerName) -> RequestContext {
        self.controller_requests
            .iter()
            .find(|(n, _)| *n == name)
            .map_or_else(|| self.request.clone(), |(_, r)| r.clone())
    }

    /// `true` if `name` is enabled (the root-CA publisher additionally needs a bundle).
    #[must_use]
    pub fn is_enabled(&self, name: ControllerName) -> bool {
        self.controllers.contains(&name)
            && (name != ControllerName::RootCaPublisher || self.root_ca_pem.is_some())
            && (name != ControllerName::ServiceAccountToken || self.sa_token_issuer.is_some())
    }
}

type RunFuture = Pin<Box<dyn Future<Output = Result<ControllerStats, ControllerError>> + Send>>;
type RunResult = Result<ControllerStats, ControllerError>;
type Hook = Arc<dyn Fn() + Send + Sync>;

/// Object-safe view over a typed [`Controller`] (one per controller, not per item).
trait Runnable: Send + Sync {
    fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> RunFuture;
    fn stats(&self) -> ControllerStats;
    /// `true` while the controller's active workqueue accepts items.
    fn queue_active(&self) -> bool;
}

impl<K, R> Runnable for Controller<K, R>
where
    K: Eq + core::hash::Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> RunFuture {
        Box::pin(async move { Controller::run(&self, shutdown).await })
    }

    fn stats(&self) -> ControllerStats {
        Controller::stats(self)
    }

    fn queue_active(&self) -> bool {
        !self.queue().shutting_down()
    }
}

struct Entry {
    name: ControllerName,
    ctrl: Arc<dyn Runnable>,
    /// This controller's own stop request (never shared with siblings).
    stop: ShutdownController,
    stopped: Arc<AtomicBool>,
    /// `true` while no leader-elected run of this controller is active.
    idle: Arc<watch::Sender<bool>>,
    /// Result of the run drained by [`ManagerHandle::stop_controller`].
    last: Arc<Mutex<Option<RunResult>>>,
    /// Run before every leadership term (e.g. reset expectations).
    pre_term: Option<Hook>,
    /// Run once the term's workqueue is active (e.g. GC reseed).
    post_activate: Option<Hook>,
    /// Run once the workqueue is active, with or without leader election
    /// (seeds a controller that has no informer-driven keys).
    kick: Option<Hook>,
}

/// Results of a finished controller run.
pub type RunResults = Vec<(ControllerName, Result<ControllerStats, ControllerError>)>;

/// Outcome of [`ManagerHandle::shutdown`].
#[derive(Debug, Default)]
pub struct ShutdownReport {
    /// Per-controller results (one per run / leadership term).
    pub controllers: RunResults,
    /// Leader-election loop result (`None` without leader election).
    pub elector: Option<Result<(), ControllerError>>,
    /// Reflector errors reported while stopping the shared informers.
    pub informer_errors: Vec<ControllerError>,
    /// Outcome of releasing the leader Lease on shutdown (`None` without
    /// leader election). A failed release is reported, never discarded.
    pub lease_release: Option<Result<bool, ControllerError>>,
}

impl ShutdownReport {
    /// `true` when every controller, the elector, the Lease release, and
    /// every informer exited cleanly.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.controllers.iter().all(|(_, r)| r.is_ok())
            && self.elector.as_ref().is_none_or(Result::is_ok)
            && self.lease_release.as_ref().is_none_or(Result::is_ok)
            && self.informer_errors.is_empty()
    }
}

type ElectorOutcome = (Result<(), ControllerError>, Result<bool, ControllerError>);
type LeaderTask = (JoinHandle<ElectorOutcome>, Arc<Mutex<RunResults>>);

/// The controller manager builder.
pub struct ControllerManager<C, F = NoFencing> {
    client: C,
    fencing: Option<F>,
    config: ControllerManagerConfig,
}

impl<C, F> fmt::Debug for ControllerManager<C, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerManager")
            .field("config", &self.config)
            .field("fenced", &self.fencing.is_some())
            .finish_non_exhaustive()
    }
}

impl<C: RkClient + Clone + 'static> ControllerManager<C, NoFencing> {
    /// Creates a manager over `client`.
    ///
    /// With leader election and no [`Self::with_fencing`] client, writes use
    /// the term's pre-dispatch write gate only; prefer
    /// [`ControllerManager::new_fenced`] when the client can validate a
    /// [`rk_controller_runtime::FencingToken`] at the commit boundary.
    #[must_use]
    pub const fn new(client: C, config: ControllerManagerConfig) -> Self {
        Self {
            client,
            fencing: None,
            config,
        }
    }
}

impl<C> ControllerManager<C, C>
where
    C: RkClient + FencedCollectionWriteClient + Clone + 'static,
{
    /// Creates a manager whose leader-elected writes go through
    /// [`rk_controller_runtime::FencedWriteSink`] over `client` itself, so
    /// every mutation carries the current term's fencing token
    /// (`holderIdentity`, Lease UID, `acquireTime`, `leaseTransitions`) and is
    /// validated at the commit boundary — collection deletes included.
    #[must_use]
    pub fn new_fenced(client: C, config: ControllerManagerConfig) -> Self {
        Self {
            fencing: Some(client.clone()),
            client,
            config,
        }
    }
}

fn controller_config(name: ControllerName, workers: usize) -> ControllerConfig {
    ControllerConfig::new(name.as_str())
        .with_max_concurrent_reconciles(workers)
        .with_metrics(rk_controller_runtime::rk_workqueue::QueueMetricsSink::global(name.as_str()))
}

struct Informers {
    pods: SharedIndexInformer<Kube<Pod>>,
    rss: SharedIndexInformer<Kube<ReplicaSet>>,
    deps: SharedIndexInformer<Kube<Deployment>>,
    svcs: SharedIndexInformer<Kube<Service>>,
    nodes: SharedIndexInformer<Kube<Node>>,
    slices: SharedIndexInformer<Kube<EndpointSlice>>,
    nss: SharedIndexInformer<Kube<Namespace>>,
    sas: SharedIndexInformer<Kube<ServiceAccount>>,
    cms: SharedIndexInformer<Kube<ConfigMap>>,
    secrets: SharedIndexInformer<Kube<Secret>>,
    /// Storage caches, created only for enabled storage controllers (the
    /// `storage.k8s.io` kinds only when a controller needs them).
    storage: StorageInformers,
    /// Workload caches, created only for enabled workload controllers.
    workloads: WorkloadInformers,
    /// DRA `ResourceClaim` caches, created only when `ResourceClaim` is enabled.
    resourceclaim: Option<ResourceClaimInformers>,
    /// `StorageVersionMigration`s, created only when the storage version
    /// migrator is enabled (listed and watched as that controller).
    svms: Option<SharedIndexInformer<Kube<StorageVersionMigration>>>,
    /// `ClusterRole`s, created only when clusterrole aggregation is enabled
    /// (listed and watched as that controller).
    cluster_roles: Option<SharedIndexInformer<Kube<ClusterRole>>>,
    /// `ValidatingAdmissionPolicy`s, created only when the policy status
    /// controller is enabled (listed and watched as that controller).
    vaps: Option<SharedIndexInformer<Kube<ValidatingAdmissionPolicy>>>,
}

/// Workload-controller caches (each kind only when a controller needs it,
/// so an API server not serving `apps` / `batch` / `policy` kinds never
/// blocks the manager's informer sync).
#[derive(Default)]
struct WorkloadInformers {
    revisions: Option<SharedIndexInformer<Kube<ControllerRevision>>>,
    daemonsets: Option<SharedIndexInformer<Kube<DaemonSet>>>,
    statefulsets: Option<SharedIndexInformer<Kube<StatefulSet>>>,
    pvcs: Option<SharedIndexInformer<PvcObj>>,
    jobs: Option<SharedIndexInformer<Kube<Job>>>,
    cronjobs: Option<SharedIndexInformer<Kube<CronJob>>>,
    hpas: Option<SharedIndexInformer<HpaObj>>,
    quotas: Option<SharedIndexInformer<Kube<ResourceQuota>>>,
    resource_claims: Option<SharedIndexInformer<Kube<ResourceClaim>>>,
    device_classes: Option<SharedIndexInformer<Kube<DeviceClass>>>,
    pdbs: Option<SharedIndexInformer<Kube<PodDisruptionBudget>>>,
    rcs: Option<SharedIndexInformer<Kube<ReplicationController>>>,
    endpoints: Option<SharedIndexInformer<Kube<Endpoints>>>,
    /// `kube-node-lease` Leases (NodeLifecycle heartbeats).
    node_leases: Option<SharedIndexInformer<Kube<Lease>>>,
}

impl WorkloadInformers {
    fn new<C: RkClient + Clone + 'static>(
        f: &SharedInformerFactory<C>,
        cfg: &ControllerManagerConfig,
    ) -> Result<Self, ControllerError> {
        let on = |n: ControllerName| cfg.is_enabled(n);
        let (ds, sts) = (
            on(ControllerName::DaemonSet),
            on(ControllerName::StatefulSet),
        );
        let pdb = on(ControllerName::Disruption);
        let quota = on(ControllerName::ResourceQuota);
        let rc = on(ControllerName::ReplicationController);
        let ep = on(ControllerName::Endpoints) || on(ControllerName::EndpointSliceMirroring);
        let opt = |want: bool| want.then_some(());
        let lb_leases = on(ControllerName::ServiceLb) && cfg.service_lb.mode == LbMode::L2;
        let has_resource_claims = on(ControllerName::ResourceClaim)
            || cfg
                .registry
                .lookup_kind("resource.k8s.io/v1", "ResourceClaim")
                .is_some();
        Ok(Self {
            revisions: opt(ds || sts).map(|()| gc_informer(f, cfg)).transpose()?,
            daemonsets: opt(ds).map(|()| gc_informer(f, cfg)).transpose()?,
            statefulsets: opt(sts || pdb).map(|()| gc_informer(f, cfg)).transpose()?,
            pvcs: opt(sts
                || quota
                || on(ControllerName::EphemeralVolume)
                || on(ControllerName::PersistentVolumeExpander))
            .map(|()| gc_informer(f, cfg))
            .transpose()?,
            jobs: opt(on(ControllerName::Job) || on(ControllerName::CronJob))
                .map(|()| gc_informer(f, cfg))
                .transpose()?,
            cronjobs: opt(on(ControllerName::CronJob))
                .map(|()| gc_informer(f, cfg))
                .transpose()?,
            hpas: opt(on(ControllerName::HorizontalPodAutoscaler))
                .map(|()| gc_informer(f, cfg))
                .transpose()?,
            quotas: opt(quota).map(|()| gc_informer(f, cfg)).transpose()?,
            resource_claims: opt(quota && has_resource_claims)
                .map(|()| quota_informer(f, cfg))
                .transpose()?,
            device_classes: opt(quota
                && cfg
                    .registry
                    .lookup_kind("resource.k8s.io/v1", "DeviceClass")
                    .is_some())
            .map(|()| quota_informer(f, cfg))
            .transpose()?,
            pdbs: opt(pdb).map(|()| gc_informer(f, cfg)).transpose()?,
            rcs: opt(pdb || quota || rc)
                .map(|()| gc_informer(f, cfg))
                .transpose()?,
            endpoints: opt(ep).map(|()| gc_informer(f, cfg)).transpose()?,
            node_leases: opt(on(ControllerName::NodeLifecycle) || lb_leases)
                .map(|()| {
                    // Listed as node-lifecycle when it runs, else as the
                    // load-balancer controller (both may read node Leases).
                    let reader = if on(ControllerName::NodeLifecycle) {
                        ControllerName::NodeLifecycle
                    } else {
                        ControllerName::ServiceLb
                    };
                    f.informer_with(
                        InformerConfig::default()
                            .with_request_context(cfg.request_for(reader))
                            .with_scope(NamespaceScope::namespaced(NODE_LEASE_NAMESPACE.to_owned()))
                            .with_strip_managed_fields(true),
                    )
                })
                .transpose()?,
        })
    }
}

#[derive(Default)]
struct StorageInformers {
    pvs: Option<SharedIndexInformer<PvObj>>,
    pvcs: Option<SharedIndexInformer<PvcObj>>,
    classes: Option<SharedIndexInformer<Kube<StorageClass>>>,
    vacs: Option<SharedIndexInformer<Kube<VolumeAttributesClass>>>,
    attach: Option<AttachDetachInformers>,
}

impl StorageInformers {
    fn new<C: RkClient + Clone + 'static>(
        f: &SharedInformerFactory<C>,
        cfg: &ControllerManagerConfig,
        pods: &SharedIndexInformer<Kube<Pod>>,
        nodes: &SharedIndexInformer<Kube<Node>>,
    ) -> Result<Self, ControllerError> {
        let on = |n: ControllerName| cfg.is_enabled(n);
        if !ControllerName::ALL
            .into_iter()
            .any(|n| n.is_storage() && on(n))
        {
            return Ok(Self::default());
        }
        let pvs: SharedIndexInformer<PvObj> = gc_informer(f, cfg)?;
        let pvcs: SharedIndexInformer<PvcObj> = gc_informer(f, cfg)?;
        let classes = if on(ControllerName::PersistentVolumeBinder) {
            Some(gc_informer(f, cfg)?)
        } else {
            None
        };
        let vacs = if on(ControllerName::VacProtection) {
            Some(gc_informer(f, cfg)?)
        } else {
            None
        };
        let attach = if on(ControllerName::AttachDetach) {
            Some(AttachDetachInformers {
                nodes: nodes.clone(),
                pods: pods.clone(),
                pvcs: pvcs.clone(),
                pvs: pvs.clone(),
                drivers: gc_informer::<CSIDriver, _>(f, cfg)?,
                csi_nodes: gc_informer::<CSINode, _>(f, cfg)?,
                attachments: gc_informer::<VolumeAttachment, _>(f, cfg)?,
            })
        } else {
            None
        };
        Ok(Self {
            pvs: Some(pvs),
            pvcs: Some(pvcs),
            classes,
            vacs,
            attach,
        })
    }
}

#[cold]
#[inline(never)]
fn missing_informer(name: ControllerName) -> ControllerError {
    ControllerError::invalid_config(format!("{name}: storage informers were not created"))
}

fn gc_informer<T, C>(
    f: &SharedInformerFactory<C>,
    cfg: &ControllerManagerConfig,
) -> Result<SharedIndexInformer<Kube<T>>, rk_informer::InformerError>
where
    T: ApiKind,
    C: RkClient + Clone + 'static,
{
    if cfg.is_enabled(ControllerName::GarbageCollector)
        && !is_ignored_resource(&Kube::<T>::gvr(), &cfg.gc_ignored_resources)
    {
        f.informer_with(
            InformerConfig::default()
                .with_request_context(cfg.request.clone())
                .with_strip_managed_fields(true)
                .with_track_relist_keys(true),
        )
    } else {
        f.informer()
    }
}

/// A cache the quota controller alone reads, listed as that controller.
fn quota_informer<T, C>(
    f: &SharedInformerFactory<C>,
    cfg: &ControllerManagerConfig,
) -> Result<SharedIndexInformer<Kube<T>>, rk_informer::InformerError>
where
    T: ApiKind,
    C: RkClient + Clone + 'static,
{
    f.informer_with(
        InformerConfig::default()
            .with_request_context(cfg.request_for(ControllerName::ResourceQuota))
            .with_strip_managed_fields(true),
    )
}

fn gc_informer_with_transform<T, C>(
    f: &SharedInformerFactory<C>,
    cfg: &ControllerManagerConfig,
    transform: rk_informer::InformerTransform<Kube<T>>,
) -> Result<SharedIndexInformer<Kube<T>>, rk_informer::InformerError>
where
    T: ApiKind,
    C: RkClient + Clone + 'static,
{
    if cfg.is_enabled(ControllerName::GarbageCollector)
        && !is_ignored_resource(&Kube::<T>::gvr(), &cfg.gc_ignored_resources)
    {
        f.informer_with_transform(
            InformerConfig::default()
                .with_request_context(cfg.request.clone())
                .with_strip_managed_fields(true)
                .with_track_relist_keys(true),
            transform,
        )
    } else {
        f.for_type_with_transform(transform)
    }
}

impl Informers {
    fn new<C: RkClient + Clone + 'static>(
        f: &SharedInformerFactory<C>,
        cfg: &ControllerManagerConfig,
    ) -> Result<Self, ControllerError> {
        let pods = gc_informer(f, cfg)?;
        // No controller in `rk-controller-manager` reads `Node.status.images`,
        // which can carry tens of KiB per node.
        let nodes = gc_informer_with_transform(
            f,
            cfg,
            Arc::new(|node: &mut Kube<Node>| {
                node.status.images.clear();
            }),
        )?;
        let storage = StorageInformers::new(f, cfg, &pods, &nodes)?;
        let workloads = WorkloadInformers::new(f, cfg)?;
        let resourceclaim = if cfg.is_enabled(ControllerName::ResourceClaim) {
            Some(ResourceClaimInformers {
                pods: pods.clone(),
                claims: f.informer()?,
                templates: f.informer()?,
            })
        } else {
            None
        };
        let svms = if cfg.is_enabled(ControllerName::StorageVersionMigrator) {
            Some(
                f.informer_with(
                    InformerConfig::default()
                        .with_request_context(
                            cfg.request_for(ControllerName::StorageVersionMigrator),
                        )
                        .with_strip_managed_fields(true),
                )?,
            )
        } else {
            None
        };
        // Strip ConfigMap data/binaryData for all ConfigMaps except
        // `kube-root-ca.crt` (which `RootCaPublisher` inspects and repairs).
        let cms = gc_informer_with_transform(
            f,
            cfg,
            Arc::new(|cm: &mut Kube<ConfigMap>| {
                if cm.metadata.name != crate::rootca::ROOT_CA_CONFIGMAP {
                    cm.data = None;
                    cm.binary_data = None;
                }
            }),
        )?;
        // No controller in `rk-controller-manager` reads Secret data/stringData.
        let secrets = gc_informer_with_transform(
            f,
            cfg,
            Arc::new(|secret: &mut Kube<Secret>| {
                secret.data = None;
                secret.string_data = None;
            }),
        )?;
        let cluster_roles = if cfg.is_enabled(ControllerName::ClusterRoleAggregation) {
            Some(
                f.informer_with(
                    InformerConfig::default()
                        .with_request_context(
                            cfg.request_for(ControllerName::ClusterRoleAggregation),
                        )
                        .with_strip_managed_fields(true),
                )?,
            )
        } else {
            None
        };
        let vaps = if cfg.is_enabled(ControllerName::ValidatingAdmissionPolicyStatus) {
            Some(
                f.informer_with(
                    InformerConfig::default()
                        .with_request_context(
                            cfg.request_for(ControllerName::ValidatingAdmissionPolicyStatus),
                        )
                        .with_strip_managed_fields(true),
                )?,
            )
        } else {
            None
        };
        Ok(Self {
            pods,
            rss: gc_informer(f, cfg)?,
            deps: gc_informer(f, cfg)?,
            svcs: gc_informer(f, cfg)?,
            nodes,
            slices: gc_informer(f, cfg)?,
            nss: gc_informer(f, cfg)?,
            sas: gc_informer(f, cfg)?,
            cms,
            secrets,
            storage,
            workloads,
            resourceclaim,
            svms,
            cluster_roles,
            vaps,
        })
    }
}

fn entry<K, R>(name: ControllerName, ctrl: Controller<K, R>) -> Entry
where
    K: Eq + core::hash::Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    entry_arc(name, Arc::new(ctrl))
}

fn entry_arc<K, R>(name: ControllerName, ctrl: Arc<Controller<K, R>>) -> Entry
where
    K: Eq + core::hash::Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    Entry {
        name,
        ctrl,
        stop: ShutdownController::new(),
        stopped: Arc::new(AtomicBool::new(false)),
        idle: Arc::new(watch::Sender::new(true)),
        last: Arc::default(),
        pre_term: None,
        post_activate: None,
        kick: None,
    }
}

fn gc_watch<T, C, S>(
    ctrl: &Controller<GcKey, GarbageCollector<C, S>>,
    inf: &SharedIndexInformer<Kube<T>>,
    typed: &mut Vec<GroupVersionResource>,
    ignored: &[(String, String)],
) where
    T: ApiKind,
    C: RkClient + Clone + 'static,
    S: rk_controller_runtime::WriteSink + Clone + 'static,
{
    let gvr = Kube::<T>::gvr();
    if is_ignored_resource(&gvr, ignored) {
        return;
    }
    watch_kind(ctrl, inf);
    typed.push(gvr);
}

fn gc_watch_opt<T, C, S>(
    ctrl: &Controller<GcKey, GarbageCollector<C, S>>,
    inf: Option<&SharedIndexInformer<Kube<T>>>,
    typed: &mut Vec<GroupVersionResource>,
    ignored: &[(String, String)],
) where
    T: ApiKind,
    C: RkClient + Clone + 'static,
    S: rk_controller_runtime::WriteSink + Clone + 'static,
{
    if let Some(inf) = inf {
        gc_watch(ctrl, inf, typed, ignored);
    }
}

/// Garbage-collector wiring produced by [`ControllerManager::build_controllers`].
struct GcWiring {
    state: GcState,
    /// GVRs already fed by typed shared informers.
    typed: Vec<GroupVersionResource>,
}

impl<C, F> ControllerManager<C, F>
where
    C: RkClient + Clone + 'static,
    F: FencedCollectionWriteClient + Clone + 'static,
{
    /// Supplies a commit-boundary [`FencedCollectionWriteClient`] used while
    /// leading (for every mutation, collection deletes included).
    #[must_use]
    pub fn with_fencing<F2: FencedCollectionWriteClient + Clone + 'static>(
        self,
        fencing: F2,
    ) -> ControllerManager<C, F2> {
        ControllerManager {
            client: self.client,
            fencing: Some(fencing),
            config: self.config,
        }
    }

    fn build_sink(&self, slot: &TermSlot, dry_run: &DryRunWriteSink) -> ManagerWriteSink<C, F> {
        if self.config.dry_run {
            return ManagerWriteSink::DryRun(dry_run.clone());
        }
        match (&self.config.leader_election, &self.fencing) {
            (None, _) => ManagerWriteSink::Live(LiveWriteSink::new(self.client.clone())),
            (Some(_), Some(f)) => ManagerWriteSink::Fenced {
                client: f.clone(),
                api: self.client.clone(),
                slot: slot.clone(),
            },
            (Some(_), None) => ManagerWriteSink::Leased {
                client: self.client.clone(),
                slot: slot.clone(),
            },
        }
    }

    #[allow(clippy::too_many_lines)] // one dispatch arm per controller
    fn build_controllers(
        &self,
        inf: &Informers,
        sink: &ManagerWriteSink<C, F>,
        event_recorder: EventRecorder,
        gc_wiring: &mut Option<GcWiring>,
    ) -> Result<Vec<Entry>, ControllerError> {
        let cfg = &self.config;
        let ctx = ControllerContext::new(
            self.client.clone(),
            sink.clone(),
            cfg.request.clone(),
            cfg.clock.clone(),
        )
        .with_event_recorder(event_recorder);
        let w = cfg.workers;
        let mut out = Vec::new();
        for name in ControllerName::ALL
            .into_iter()
            .filter(|n| cfg.is_enabled(*n))
        {
            let config = controller_config(name, w);
            let ctrl_ctx = ctx.clone().with_request(cfg.request_for(name));
            let e = match name {
                ControllerName::ReplicaSet => {
                    // Expectations run on the manager's clock, so their expiry
                    // (and the remaining-TTL requeue) follow the same time
                    // source as every controller.
                    let expectations = ControllerExpectations::with_ttl(
                        DEFAULT_EXPECTATIONS_TIMEOUT,
                        cfg.clock.clone(),
                    )?;
                    let r = ReplicaSetController::new(ctrl_ctx, &inf.rss, &inf.pods, expectations);
                    let reset = r.term_reset_hook();
                    let mut e = entry(name, r.into_controller(config, &inf.rss, &inf.pods)?);
                    e.pre_term = Some(Arc::new(reset));
                    e
                }
                ControllerName::Deployment => {
                    let r = DeploymentController::new(ctrl_ctx, &inf.deps, &inf.rss, &inf.pods);
                    entry(
                        name,
                        r.into_controller(config, &inf.deps, &inf.rss, &inf.pods)?,
                    )
                }
                ControllerName::EndpointSlice => {
                    let r = EndpointSliceController::new(
                        ctrl_ctx,
                        &inf.svcs,
                        &inf.pods,
                        &inf.nodes,
                        &inf.slices,
                        cfg.max_endpoints_per_slice,
                    );
                    entry(
                        name,
                        r.into_controller(config, &inf.svcs, &inf.pods, &inf.nodes, &inf.slices)?,
                    )
                }
                ControllerName::Namespace => {
                    let r = NamespaceController::new(ctrl_ctx, &inf.nss, cfg.registry.clone())
                        .with_requeue(cfg.namespace_requeue);
                    entry(name, r.into_controller(config, &inf.nss)?)
                }
                ControllerName::ServiceAccount => {
                    let r = ServiceAccountController::new(ctrl_ctx, &inf.nss, &inf.sas);
                    entry(name, r.into_controller(config, &inf.nss, &inf.sas)?)
                }
                ControllerName::RootCaPublisher => {
                    let pem = cfg.root_ca_pem.clone().unwrap_or_default();
                    let r = RootCaPublisher::new(ctrl_ctx, &inf.nss, &inf.cms, pem);
                    entry(name, r.into_controller(config, &inf.nss, &inf.cms)?)
                }
                ControllerName::GarbageCollector => {
                    let gc = GarbageCollector::new(ctrl_ctx, cfg.registry.clone());
                    let state = gc.state();
                    let ctrl = gc.into_controller(config)?;
                    let mut typed = Vec::new();
                    let ignored = &cfg.gc_ignored_resources;
                    gc_watch(&ctrl, &inf.pods, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.rss, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.deps, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.svcs, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.nodes, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.slices, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.nss, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.sas, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.cms, &mut typed, ignored);
                    gc_watch(&ctrl, &inf.secrets, &mut typed, ignored);
                    gc_watch_opt(
                        &ctrl,
                        inf.workloads.daemonsets.as_ref(),
                        &mut typed,
                        ignored,
                    );
                    gc_watch_opt(
                        &ctrl,
                        inf.workloads.statefulsets.as_ref(),
                        &mut typed,
                        ignored,
                    );
                    gc_watch_opt(&ctrl, inf.workloads.revisions.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.jobs.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.cronjobs.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.hpas.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.quotas.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.pdbs.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.rcs.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.workloads.endpoints.as_ref(), &mut typed, ignored);
                    gc_watch_opt(
                        &ctrl,
                        inf.storage.pvcs.as_ref().or(inf.workloads.pvcs.as_ref()),
                        &mut typed,
                        ignored,
                    );
                    gc_watch_opt(&ctrl, inf.storage.pvs.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.storage.classes.as_ref(), &mut typed, ignored);
                    gc_watch_opt(&ctrl, inf.storage.vacs.as_ref(), &mut typed, ignored);
                    if let Some(attach) = &inf.storage.attach {
                        gc_watch(&ctrl, &attach.drivers, &mut typed, ignored);
                        gc_watch(&ctrl, &attach.csi_nodes, &mut typed, ignored);
                        gc_watch(&ctrl, &attach.attachments, &mut typed, ignored);
                    }
                    let reseed = state.clone();
                    let mut e = entry_arc(name, ctrl);
                    e.post_activate = Some(Arc::new(move || {
                        reseed.enqueue_all(reseed.reseed_keys());
                    }));
                    *gc_wiring = Some(GcWiring { state, typed });
                    e
                }
                ControllerName::DaemonSet
                | ControllerName::StatefulSet
                | ControllerName::Job
                | ControllerName::CronJob
                | ControllerName::HorizontalPodAutoscaler
                | ControllerName::ResourceQuota
                | ControllerName::Disruption
                | ControllerName::NodeLifecycle => {
                    build_workload(name, &ctrl_ctx, config, inf, cfg)?
                }
                ControllerName::ResourceClaim => {
                    let rc_inf = inf
                        .resourceclaim
                        .as_ref()
                        .ok_or_else(|| missing_informer(name))?;
                    let r = ResourceClaimController::new(ctrl_ctx, rc_inf);
                    entry_arc(name, r.into_controller(config, rc_inf)?)
                }
                ControllerName::ReplicationController
                | ControllerName::Endpoints
                | ControllerName::EndpointSliceMirroring
                | ControllerName::EphemeralVolume
                | ControllerName::PersistentVolumeExpander => {
                    build_conformance(name, &ctrl_ctx, config, inf, cfg)?
                }
                ControllerName::PodGarbageCollector => build_pod_gc(ctrl_ctx, config, inf, cfg)?,
                ControllerName::ServiceLb => build_service_lb(ctrl_ctx, config, inf, cfg)?,
                ControllerName::StorageVersionMigrator => {
                    let svms = inf.svms.as_ref().ok_or_else(|| missing_informer(name))?;
                    let m = StorageVersionMigrator::new(ctrl_ctx, svms, cfg.registry.clone());
                    entry(name, m.into_controller(config, svms)?)
                }
                ControllerName::ClusterRoleAggregation => {
                    let roles = inf
                        .cluster_roles
                        .as_ref()
                        .ok_or_else(|| missing_informer(name))?;
                    let r = ClusterRoleAggregationController::new(ctrl_ctx, roles);
                    entry(name, r.into_controller(config, roles)?)
                }
                ControllerName::ValidatingAdmissionPolicyStatus => {
                    let vaps = inf.vaps.as_ref().ok_or_else(|| missing_informer(name))?;
                    let r = ValidatingAdmissionPolicyStatusController::new(
                        ctrl_ctx,
                        vaps,
                        cfg.vap_schema.clone(),
                    );
                    entry(name, r.into_controller(config, vaps)?)
                }
                ControllerName::ServiceAccountToken => {
                    let issuer = cfg
                        .sa_token_issuer
                        .clone()
                        .ok_or_else(|| missing_informer(name))?;
                    let ca = cfg.root_ca_pem.clone().unwrap_or_default().into_bytes();
                    let r = ServiceAccountTokenController::new(
                        ctrl_ctx,
                        &inf.secrets,
                        &inf.sas,
                        issuer,
                        ca,
                    );
                    entry(name, r.into_controller(config, &inf.secrets, &inf.sas)?)
                }
                storage => build_storage(storage, &ctrl_ctx, config, inf, cfg)?,
            };
            out.push(e);
        }
        Ok(out)
    }

    /// Builds every enabled controller, starts the shared informers, and
    /// launches the controllers (directly, or under leader election).
    ///
    /// Fails fast — BEFORE any informer starts or the Lease is campaigned
    /// for — when leader election is enabled but no controller would run
    /// (e.g. `--controllers=root-ca-publisher` without a CA bundle): an
    /// empty term would otherwise hold (and keep renewing) the Lease
    /// forever, starving a healthy standby.
    ///
    /// Must be called within a Tokio runtime.
    #[allow(clippy::too_many_lines)]
    pub fn start(self) -> Result<ManagerHandle, ControllerError> {
        if self.config.leader_election.is_some()
            && !self.config.dry_run
            && !ControllerName::ALL
                .into_iter()
                .any(|n| self.config.is_enabled(n))
        {
            return Err(no_controllers_enabled(&self.config));
        }
        // Every typed informer lists/watches as the configured controller
        // identity (`config.request`), exactly the principal the controllers
        // write with: reads and writes are authorized against one RBAC subject.
        let factory = SharedInformerFactory::with_default_config(
            self.client.clone(),
            InformerConfig::default()
                .with_request_context(self.config.request.clone())
                .with_strip_managed_fields(true),
        );
        let inf = Informers::new(&factory, &self.config)?;
        let slot = TermSlot::default();
        let dry_run = DryRunWriteSink::new();
        let sink = self.build_sink(&slot, &dry_run);
        let (event_recorder_tx, event_recorder_rx) =
            EventRecorder::channel(DEFAULT_EVENT_QUEUE_CAPACITY);
        let mut gc_wiring = None;
        let entries = self.build_controllers(&inf, &sink, event_recorder_tx, &mut gc_wiring)?;
        let informers = factory.start()?;
        let global = ShutdownController::new();
        let alive = Arc::new(AtomicBool::new(true));
        let event_recorder = Some(tokio::spawn(run_event_recorder(
            sink.clone(),
            self.config.request.clone(),
            self.config.clock.clone(),
            event_recorder_rx,
            global.signal(),
        )));
        let mut gc_gate = None;
        let gc_monitors = gc_wiring.as_ref().map(|w| {
            let filter = gc_monitor::MonitorFilter::new(
                w.typed.clone(),
                self.config.gc_ignored_resources.clone(),
            );
            // Raise the gate for every monitored kind BEFORE any controller
            // runs — and, through a synchronous registry hook, inside every
            // later `register()` / `refresh()` — so the collector is gated
            // until the whole graph (including any replacement CRD monitor) is
            // populated.
            let (guard, tracker) =
                gc_monitor::install_gate_with_tracker(&self.config.registry, &w.state, &filter);
            gc_gate = Some(guard);
            let client = self.client.clone();
            let request = self.config.request_for(ControllerName::GarbageCollector);
            let registry = self.config.registry.clone();
            let state = w.state.clone();
            let shutdown = global.signal();
            let alive_guard = ManagerAliveGuard(Arc::clone(&alive));
            tokio::spawn(async move {
                let _guard = alive_guard;
                gc_monitor::supervise(client, request, registry, state, filter, tracker, shutdown)
                    .await;
            })
        });
        let gc_state = gc_wiring.map(|w| w.state);
        // With an authoritative discovery source the registry follows the
        // server's served resources (see `discovery`); the CRD watch runs as
        // the collector, the one principal that may read every resource.
        // Raise the collector gate synchronously BEFORE any controller starts
        // so GC never acts before the first discovery refresh registers all
        // served CRDs and non-builtin groups.
        let discovery_sync = self.config.registry.has_discovery_source().then(|| {
            if let Some(state) = &gc_state {
                state.monitor_started();
            }
            let client = self.client.clone();
            let request = self.config.request_for(ControllerName::GarbageCollector);
            let registry = self.config.registry.clone();
            let gc_state = gc_state.clone();
            let shutdown = global.signal();
            let alive_guard = ManagerAliveGuard(Arc::clone(&alive));
            tokio::spawn(async move {
                let _guard = alive_guard;
                crate::discovery::run(client, request, registry, gc_state, shutdown).await;
            })
        });
        let entries: Arc<[Entry]> = Arc::from(entries);
        let elector = match (&self.config.leader_election, self.config.dry_run) {
            (Some(le), false) => {
                // The manager performs the ONE release itself once the
                // elector has drained (so the report carries its outcome);
                // an elector-internal release would make it a no-op.
                let le = le
                    .clone()
                    .with_clock(self.config.clock.clone())
                    .with_release_on_cancel(false);
                Some(Arc::new(LeaseElector::new(self.client.clone(), le)?))
            }
            _ => None,
        };
        let elector_stop = ShutdownController::new();
        let grace = self.config.lease_shutdown_grace;
        let mut tasks: BTreeMap<ControllerName, JoinHandle<RunResult>> = BTreeMap::new();
        let leader_task = if let Some(elector) = elector.clone() {
            let entries = Arc::clone(&entries);
            let slot = slot.clone();
            let shutdown = elector_stop.signal();
            let results: Arc<Mutex<RunResults>> = Arc::default();
            let out = Arc::clone(&results);
            let alive_guard = ManagerAliveGuard(Arc::clone(&alive));
            let task = tokio::spawn(async move {
                let _guard = alive_guard;
                let res = elector
                    .run_loop(shutdown, move |term| {
                        let entries = Arc::clone(&entries);
                        let slot = slot.clone();
                        let out = Arc::clone(&out);
                        async move {
                            slot.set(Some(term.clone()));
                            let r = Box::pin(lead_term(&entries, term, grace)).await;
                            slot.set(None);
                            out.lock().unwrap_or_else(PoisonError::into_inner).extend(r);
                        }
                    })
                    .await;
                let released = elector.release().await;
                (res, released)
            });
            Some((task, results))
        } else {
            for e in entries.iter() {
                let ctrl = Arc::clone(&e.ctrl);
                let signal = e.stop.signal();
                if let Some(hook) = e.kick.clone() {
                    // PERF-ALLOW(spawn-in-loop): at most one short-lived seeding task per enabled controller
                    tokio::spawn(after_activation(Arc::clone(&ctrl), hook, e.stop.signal()));
                }
                let alive_guard = ManagerAliveGuard(Arc::clone(&alive));
                // PERF-ALLOW(spawn-in-loop): one long-lived task per enabled controller (<= ControllerName::ALL.len()), each individually stoppable
                let handle = tokio::spawn(async move {
                    let _guard = alive_guard;
                    ctrl.run(signal).await
                });
                tasks.insert(e.name, handle);
            }
            None
        };
        Ok(ManagerHandle {
            entries,
            tasks,
            leader_task,
            global,
            elector_stop,
            informers: Some(informers),
            _factory: Box::new(factory),
            dry_run: self.config.dry_run.then_some(dry_run),
            gc_state,
            gc_monitors,
            discovery_sync,
            gc_gate,
            event_recorder,
            slot,
            elector: elector.map(|e| e as Arc<dyn LeaderView>),
            registry: self.config.registry.clone(),
            alive,
        })
    }
}

/// Drains the bounded asynchronous Event queue into `sink` until `stop` fires
/// or every sender is dropped, deduplicating repeated identical events into a
/// single server-side `Event` via [`EventCorrelator`](crate::util::EventCorrelator)
/// (`client-go/tools/record` `event.go:294-352`, `events_cache.go:327-387`), and
/// dropping what its spam filter skips. Cancels any in-flight Event
/// write promptly when `stop` fires so a slow or hanging Event sink never
/// stalls manager shutdown.
async fn run_event_recorder<S: WriteSink>(
    sink: S,
    request: RequestContext,
    clock: RuntimeClock,
    mut rx: tokio::sync::mpsc::Receiver<RecordedEvent>,
    mut stop: ShutdownSignal,
) {
    let create_opts = CreateOptions::default();
    let patch_opts = PatchOptions::default();
    let mut correlator = event_correlator(&clock);
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            maybe_ev = rx.recv() => {
                let Some(rec) = maybe_ev else { return; };
                let req = rec.request.as_ref().unwrap_or(&request);
                // Upstream `client-go/tools/record/events_cache.go:509-520`: the
                // correlator aggregates and counts the event BEFORE its spam filter,
                // so suppressed observations still advance the cached count when
                // tokens later refill; `None` is upstream's `Skip`.
                let Some(mut correlated) = correlator.correlate(rec.event.0) else {
                    continue;
                };
                let saved = if let Some(patch_bytes) = correlated.patch {
                    let ns = NamespaceScope::namespaced(correlated.event.metadata.namespace.clone());
                    let name = correlated.event.metadata.name.clone();
                    let patch_res = tokio::select! {
                        biased;
                        () = stop.cancelled() => return,
                        res = sink.patch_typed::<Kube<rk_api_core::Event>>(
                            req,
                            ns,
                            &name,
                            PatchBody::merge_patch(patch_bytes),
                            &patch_opts,
                        ) => res,
                    };
                    match patch_res {
                        Ok(raw) => Kube::<rk_api_core::Event>::decode(&raw.body)
                            .map_err(|e| ControllerError::reconcile(e.to_string())),
                        // Upstream `event.go:343`: if the cached Event was
                        // deleted / TTL-expired, clear RV and re-create it.
                        Err(e) if is_not_found(&e) => {
                            correlated.event.metadata.resource_version.clear();
                            let obj = Kube::new(correlated.event);
                            tokio::select! {
                                biased;
                                () = stop.cancelled() => return,
                                res = sink.create_typed(req, &obj, &create_opts) => res,
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    let obj = Kube::new(correlated.event);
                    tokio::select! {
                        biased;
                        () = stop.cancelled() => return,
                        res = sink.create_typed(req, &obj, &create_opts) => res,
                    }
                };
                if let Ok(ev) = saved {
                    correlator.update_state(correlated.key, &ev.0);
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn missing_workload_informer(name: ControllerName) -> ControllerError {
    ControllerError::invalid_config(format!("{name}: workload informers were not created"))
}

/// Builds one workload controller (DaemonSet, StatefulSet, Job,
/// Disruption, NodeLifecycle).
fn build_workload<C, F>(
    name: ControllerName,
    ctx: &ControllerContext<C, ManagerWriteSink<C, F>>,
    config: ControllerConfig,
    inf: &Informers,
    cfg: &ControllerManagerConfig,
) -> Result<Entry, ControllerError>
where
    C: RkClient + Clone + 'static,
    F: FencedCollectionWriteClient + Clone + 'static,
{
    let w = &inf.workloads;
    let missing = || missing_workload_informer(name);
    let expectations =
        || ControllerExpectations::with_ttl(DEFAULT_EXPECTATIONS_TIMEOUT, cfg.clock.clone());
    Ok(match name {
        ControllerName::DaemonSet => {
            let i = DaemonSetInformers {
                daemonsets: w.daemonsets.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
                nodes: inf.nodes.clone(),
                revisions: w.revisions.clone().ok_or_else(missing)?,
            };
            let r = DaemonSetController::new(ctx.clone(), &i, expectations()?);
            let reset = r.term_reset_hook();
            let mut e = entry_arc(name, r.into_controller(config, &i)?);
            e.pre_term = Some(Arc::new(reset));
            e
        }
        ControllerName::StatefulSet => {
            let i = StatefulSetInformers {
                sets: w.statefulsets.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
                revisions: w.revisions.clone().ok_or_else(missing)?,
                pvcs: w.pvcs.clone().ok_or_else(missing)?,
            };
            entry_arc(
                name,
                StatefulSetController::new(ctx.clone(), &i).into_controller(config, &i)?,
            )
        }
        ControllerName::Job => {
            let i = JobInformers {
                jobs: w.jobs.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
            };
            let r = JobController::new(ctx.clone(), &i, expectations()?);
            let reset = r.term_reset_hook();
            let mut e = entry_arc(name, r.into_controller(config, &i)?);
            e.pre_term = Some(Arc::new(reset));
            e
        }
        ControllerName::CronJob => {
            let i = CronJobInformers {
                cronjobs: w.cronjobs.clone().ok_or_else(missing)?,
                jobs: w.jobs.clone().ok_or_else(missing)?,
            };
            entry_arc(
                name,
                CronJobController::new(ctx.clone(), &i).into_controller(config, &i)?,
            )
        }
        ControllerName::HorizontalPodAutoscaler => {
            let i = HpaInformers {
                hpas: w.hpas.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
            };
            let metrics = cfg.hpa_metrics.clone().map_or_else(
                || {
                    RestMetricsClient::from_client(
                        ctx.client.clone(),
                        ctx.request.clone(),
                        cfg.registry.clone(),
                    )
                },
                |fetch| RestMetricsClient::new(fetch, cfg.registry.clone()),
            );
            entry_arc(
                name,
                HorizontalController::new(ctx.clone(), &i, metrics, cfg.registry.clone())
                    .into_controller(config, &i)?,
            )
        }
        ControllerName::ResourceQuota => {
            let i = QuotaInformers {
                quotas: w.quotas.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
                services: inf.svcs.clone(),
                claims: w.pvcs.clone().ok_or_else(missing)?,
                resource_claims: w.resource_claims.clone(),
                device_classes: w.device_classes.clone(),
                config_maps: inf.cms.clone(),
                secrets: inf.secrets.clone(),
                replication_controllers: w.rcs.clone().ok_or_else(missing)?,
            };
            entry(
                name,
                ResourceQuotaController::new(ctx.clone(), &i, cfg.registry.clone())
                    .into_controller(config, &i)?,
            )
        }
        ControllerName::Disruption => {
            let i = DisruptionInformers {
                pdbs: w.pdbs.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
                replicasets: inf.rss.clone(),
                deployments: inf.deps.clone(),
                statefulsets: w.statefulsets.clone().ok_or_else(missing)?,
                replication_controllers: w.rcs.clone().ok_or_else(missing)?,
            };
            let r = DisruptionController::new(ctx.clone(), &i)
                .with_deletion_timeout(cfg.pdb_deletion_timeout)
                .with_registry(cfg.registry.clone());
            entry_arc(name, r.into_controller(config, &i)?)
        }
        _ => {
            let i = NodeLifecycleInformers {
                nodes: inf.nodes.clone(),
                pods: inf.pods.clone(),
                leases: w.node_leases.clone().ok_or_else(missing)?,
            };
            let r = NodeLifecycleController::new(ctx.clone(), &i, cfg.node_lifecycle.clone());
            entry_arc(name, r.into_controller(config, &i)?)
        }
    })
}

/// Builds the pod garbage collector: upstream
/// `wait.UntilWithContext(gc, gcCheckPeriod)`, i.e. one pass once the
/// workqueue is active, then one every period (`RequeueAfter`).
fn build_pod_gc<C, F>(
    ctx: ControllerContext<C, ManagerWriteSink<C, F>>,
    config: ControllerConfig,
    inf: &Informers,
    cfg: &ControllerManagerConfig,
) -> Result<Entry, ControllerError>
where
    C: RkClient + Clone + 'static,
    F: FencedCollectionWriteClient + Clone + 'static,
{
    let r = PodGcController::new(ctx, &inf.pods, &inf.nodes, cfg.pod_gc.clone());
    let ctrl = Arc::new(r.into_controller(config, &inf.pods, &inf.nodes)?);
    let kick = Arc::clone(&ctrl);
    let mut e = entry_arc(ControllerName::PodGarbageCollector, ctrl);
    e.kick = Some(Arc::new(move || {
        kick.enqueue(ObjectKey::cluster(crate::podgc::PASS_KEY));
    }));
    Ok(e)
}

fn build_service_lb<C, F>(
    ctx: ControllerContext<C, ManagerWriteSink<C, F>>,
    config: ControllerConfig,
    inf: &Informers,
    cfg: &ControllerManagerConfig,
) -> Result<Entry, ControllerError>
where
    C: RkClient + Clone + 'static,
    F: FencedCollectionWriteClient + Clone + 'static,
{
    let leases = if cfg.service_lb.mode == LbMode::L2 {
        Some(
            inf.workloads
                .node_leases
                .as_ref()
                .ok_or_else(|| missing_informer(ControllerName::ServiceLb))?,
        )
    } else {
        None
    };
    let r = ServiceLbController::new(
        ctx,
        cfg.service_lb.clone(),
        &inf.svcs,
        &inf.nodes,
        &inf.slices,
        leases,
    );
    let reprime = r.reprime_hook();
    let ctrl = r.into_controller(config, &inf.svcs, &inf.nodes, &inf.slices, leases)?;
    let kick = Arc::clone(&ctrl);
    let mut e = entry_arc(ControllerName::ServiceLb, ctrl);
    e.pre_term = Some(reprime);
    e.kick = Some(Arc::new(move || {
        kick.enqueue(ObjectKey::cluster(crate::servicelb::PASS_KEY));
    }));
    Ok(e)
}

/// Builds one `rk-controllers-rest` controller (ReplicationController,
/// Endpoints, EndpointSliceMirroring, EphemeralVolume,
/// PersistentVolumeExpander).
fn build_conformance<C, F>(
    name: ControllerName,
    ctx: &ControllerContext<C, ManagerWriteSink<C, F>>,
    config: ControllerConfig,
    inf: &Informers,
    cfg: &ControllerManagerConfig,
) -> Result<Entry, ControllerError>
where
    C: RkClient + Clone + 'static,
    F: FencedCollectionWriteClient + Clone + 'static,
{
    let w = &inf.workloads;
    let missing = || missing_workload_informer(name);
    Ok(match name {
        ControllerName::ReplicationController => {
            let expectations =
                ControllerExpectations::with_ttl(DEFAULT_EXPECTATIONS_TIMEOUT, cfg.clock.clone())?;
            let i = ReplicationControllerInformers {
                replication_controllers: w.rcs.clone().ok_or_else(missing)?,
                pods: inf.pods.clone(),
            };
            let r = ReplicationControllerController::new(ctx.clone(), &i, expectations);
            let reset = r.term_reset_hook();
            let mut e = entry(name, r.into_controller(config, &i)?);
            e.pre_term = Some(Arc::new(reset));
            e
        }
        ControllerName::Endpoints => {
            let i = EndpointsInformers {
                services: inf.svcs.clone(),
                pods: inf.pods.clone(),
                endpoints: w.endpoints.clone().ok_or_else(missing)?,
            };
            let r = EndpointsController::new(ctx.clone(), &i);
            entry(name, r.into_controller(config, &i)?)
        }
        ControllerName::EphemeralVolume => {
            let pvcs = w.pvcs.as_ref().ok_or_else(missing)?;
            let r = EphemeralVolumeController::new(ctx.clone(), &inf.pods, pvcs);
            entry(name, r.into_controller(config, &inf.pods, pvcs)?)
        }
        ControllerName::PersistentVolumeExpander => {
            let pvcs = w.pvcs.as_ref().ok_or_else(missing)?;
            let r = ExpandController::new(ctx.clone(), pvcs);
            entry(name, r.into_controller(config, pvcs)?)
        }
        _ => {
            let i = EndpointSliceMirroringInformers {
                endpoints: w.endpoints.clone().ok_or_else(missing)?,
                slices: inf.slices.clone(),
                services: inf.svcs.clone(),
            };
            let r = EndpointSliceMirroringController::new(ctx.clone(), &i);
            entry(name, r.into_controller(config, &i)?)
        }
    })
}

/// Builds one Track 09 storage controller.
fn build_storage<C, F>(
    name: ControllerName,
    ctx: &ControllerContext<C, ManagerWriteSink<C, F>>,
    config: ControllerConfig,
    inf: &Informers,
    cfg: &ControllerManagerConfig,
) -> Result<Entry, ControllerError>
where
    C: RkClient + Clone + 'static,
    F: FencedCollectionWriteClient + Clone + 'static,
{
    let s = &inf.storage;
    let missing = || missing_informer(name);
    let (pvs, pvcs) = (
        s.pvs.as_ref().ok_or_else(missing)?,
        s.pvcs.as_ref().ok_or_else(missing)?,
    );
    Ok(match name {
        ControllerName::PersistentVolumeBinder => {
            let classes = s.classes.as_ref().ok_or_else(missing)?;
            let r = PersistentVolumeController::new(ctx.clone(), pvs, pvcs, classes);
            let ctrl = r.into_controller(config, pvs, pvcs, classes)?;
            PersistentVolumeController::watch_recycler_pods(&ctrl, &inf.pods);
            entry(name, ctrl)
        }
        ControllerName::PvcProtection => {
            let r = PvcProtectionController::new(ctx.clone(), pvcs, &inf.pods);
            entry(name, r.into_controller(config, pvcs, &inf.pods)?)
        }
        ControllerName::PvProtection => {
            let r = PvProtectionController::new(ctx.clone(), pvs);
            entry(name, r.into_controller(config, pvs)?)
        }
        ControllerName::VacProtection => {
            let vacs = s.vacs.as_ref().ok_or_else(missing)?;
            let r = VacProtectionController::new(ctx.clone(), vacs, pvcs, pvs);
            entry(name, r.into_controller(config, vacs, pvcs, pvs)?)
        }
        _ => {
            let a = s.attach.as_ref().ok_or_else(missing)?;
            let r = AttachDetachController::new(ctx.clone(), a)
                .with_max_wait_for_unmount(cfg.max_wait_for_unmount)
                .with_ambiguous_create_fence(cfg.ambiguous_create_fence)
                .with_non_attachable_detach_grace(cfg.non_attachable_detach_grace);
            entry(name, r.into_controller(config, a)?)
        }
    })
}

/// Fires `hook` once `ctrl`'s workqueue for the current run is active
/// (bounded by the run's own stop signal).
async fn after_activation(ctrl: Arc<dyn Runnable>, hook: Hook, mut stop: ShutdownSignal) {
    loop {
        if ctrl.queue_active() {
            hook();
            return;
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }
}

/// Drains a controller whose stop signal already fired, bounded by `grace`
/// counted from the moment the leadership `term` is lost: a run that has not
/// finished by then is dropped, which aborts its worker tasks (and any
/// reconcile wedged in a slow client call). A drain triggered by a
/// per-controller stop while the term is still valid stays graceful.
async fn drain_bounded(
    mut fut: RunFuture,
    term: &LeaseTerm,
    grace: Duration,
    name: ControllerName,
) -> RunResult {
    tokio::select! {
        biased;
        r = &mut fut => r,
        () = async {
            term.wait_until_lost().await;
            tokio::time::sleep(grace).await;
        } => {
            drop(fut);
            Err(ControllerError::lease_lost(format!(
                "{name}: drain exceeded lease_shutdown_grace ({grace:?}); in-flight work aborted"
            )))
        }
    }
}

/// Runs every not-stopped controller for one leadership term.
///
/// Each controller gets its own per-term [`ShutdownController`], fired by
/// EITHER that controller's own stop request OR loss of the shared term. The
/// controller itself runs without owning the [`LeaseTerm`] (writes stay gated
/// by the term through the [`ManagerWriteSink`]), so draining one controller
/// can never revoke the shared term or cancel its siblings. After the term is
/// lost every drain is bounded by `grace` ([`drain_bounded`]), so this
/// always returns within `grace` of the loss.
///
/// With no runnable controller left this holds the term until it is lost
/// (the manager cancels the election once every controller is stopped)
/// instead of returning at once and spinning the elector.
async fn lead_term(entries: &[Entry], term: LeaseTerm, grace: Duration) -> RunResults {
    let mut set = tokio::task::JoinSet::new();
    let mut ids = Vec::new();
    for e in entries
        .iter()
        .filter(|e| !e.stopped.load(Ordering::Acquire))
    {
        if let Some(h) = &e.pre_term {
            h();
        }
        e.idle.send_replace(false);
        let ctrl = Arc::clone(&e.ctrl);
        let mut stop = e.stop.signal();
        let term = term.clone();
        let post = e.post_activate.clone();
        let kick = e.kick.clone();
        let (stopped, idle, last) = (
            Arc::clone(&e.stopped),
            Arc::clone(&e.idle),
            Arc::clone(&e.last),
        );
        let name = e.name;
        let handle = set.spawn(async move {
            let run_ctl = ShutdownController::new();
            for hook in [post, kick].into_iter().flatten() {
                // PERF-ALLOW(spawn-in-loop): statically bounded 2-element array [post, kick].
                tokio::spawn(after_activation(Arc::clone(&ctrl), hook, run_ctl.signal()));
            }
            let mut fut = Arc::clone(&ctrl).run(run_ctl.signal());
            let res = tokio::select! {
                r = &mut fut => r,
                () = async {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = term.wait_until_lost() => {}
                    }
                } => {
                    run_ctl.shutdown();
                    drain_bounded(fut, &term, grace, name).await
                }
            };
            let drained_by_stop = stopped.load(Ordering::Acquire);
            if drained_by_stop {
                *last.lock().unwrap_or_else(PoisonError::into_inner) = Some(res.clone());
            }
            idle.send_replace(true);
            (name, (!drained_by_stop).then_some(res))
        });
        ids.push((handle.id(), name, Arc::clone(&e.idle)));
    }
    if set.is_empty() {
        term.wait_until_lost().await;
        return Vec::new();
    }
    let mut out = Vec::with_capacity(set.len());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((name, Some(r))) => out.push((name, r)),
            Ok((_, None)) => {}
            Err(e) => {
                if let Some((_, name, idle)) = ids.iter().find(|(id, _, _)| *id == e.id()) {
                    idle.send_replace(true);
                    out.push((
                        *name,
                        Err(ControllerError::cancelled(format!(
                            "controller task failed: {e}"
                        ))),
                    ));
                }
            }
        }
    }
    out.sort_by_key(|(n, _)| *n);
    out
}

fn join_result(r: Result<RunResult, tokio::task::JoinError>) -> RunResult {
    r.unwrap_or_else(|e| {
        Err(ControllerError::cancelled(format!(
            "controller task failed: {e}"
        )))
    })
}

/// Read-only leader-election view (type-erased over the client).
trait LeaderView: Send + Sync {
    fn observed_leader(&self) -> Option<String>;
    fn is_leading(&self) -> bool;
}

impl<C: RkClient> LeaderView for LeaseElector<C> {
    fn observed_leader(&self) -> Option<String> {
        LeaseElector::observed_leader(self)
    }

    fn is_leading(&self) -> bool {
        self.current_term().is_some_and(|t| t.is_valid())
    }
}

/// Handle to a running manager.
pub struct ManagerHandle {
    entries: Arc<[Entry]>,
    tasks: BTreeMap<ControllerName, JoinHandle<RunResult>>,
    leader_task: Option<LeaderTask>,
    global: ShutdownController,
    /// Stops the leader-election loop (manager shutdown, or every
    /// controller stopped individually).
    elector_stop: ShutdownController,
    informers: Option<FactoryHandle>,
    /// Keeps the shared informer factory alive (dropping it cancels its informers).
    _factory: Box<dyn core::any::Any + Send + Sync>,
    dry_run: Option<DryRunWriteSink>,
    gc_state: Option<GcState>,
    gc_monitors: Option<JoinHandle<()>>,
    /// The registry's discovery sync (only with a discovery source).
    discovery_sync: Option<JoinHandle<()>>,
    /// Owns the collector's registry hook; dropped on shutdown (or with the
    /// handle) so the shared registry releases this manager's graph.
    gc_gate: Option<RegisterHookGuard>,
    /// Background task draining the bounded controller Event queue.
    event_recorder: Option<JoinHandle<()>>,
    slot: TermSlot,
    elector: Option<Arc<dyn LeaderView>>,
    registry: ResourceRegistry,
    /// Remains `true` while every spawned controller / leader task is alive;
    /// flipped to `false` as soon as any task exits or panics.
    alive: Arc<AtomicBool>,
}

struct ManagerAliveGuard(Arc<AtomicBool>);

impl Drop for ManagerAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl fmt::Debug for ManagerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagerHandle")
            .field("controllers", &self.controllers())
            .field("dry_run", &self.dry_run.is_some())
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

impl ManagerHandle {
    /// Running (enabled) controllers.
    #[must_use]
    pub fn controllers(&self) -> Vec<ControllerName> {
        self.entries.iter().map(|e| e.name).collect()
    }

    /// Live counters for `name`.
    #[must_use]
    pub fn stats(&self, name: ControllerName) -> Option<ControllerStats> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.ctrl.stats())
    }

    /// Writes recorded in `--dry-run` mode.
    #[must_use]
    pub fn dry_run_writes(&self) -> Option<Vec<RecordedWrite>> {
        self.dry_run.as_ref().map(DryRunWriteSink::recorded_writes)
    }

    /// Garbage-collector graph + counters (when enabled).
    #[must_use]
    pub fn gc_state(&self) -> Option<&GcState> {
        self.gc_state.as_ref()
    }

    /// Shared resource registry.
    #[must_use]
    pub const fn registry(&self) -> &ResourceRegistry {
        &self.registry
    }

    /// Live liveness flag (`true` while every controller task is running,
    /// `false` once any task exits or shuts down).
    #[must_use]
    pub fn liveness(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.alive)
    }

    /// `true` while this manager holds a valid leadership term (always `true`
    /// without leader election).
    #[must_use]
    pub fn is_leading(&self) -> bool {
        self.elector.as_ref().is_none_or(|e| e.is_leading())
    }

    /// Leader identity last observed on the Lease.
    #[must_use]
    pub fn observed_leader(&self) -> Option<String> {
        self.elector.as_ref().and_then(|e| e.observed_leader())
    }

    /// Waits until every shared informer has synced.
    pub async fn wait_for_cache_sync(&self) -> Result<(), ControllerError> {
        match &self.informers {
            Some(h) => h.wait_for_cache_sync().await.map_err(ControllerError::from),
            None => Ok(()),
        }
    }

    /// Gracefully stops ONE controller and waits for it to drain, returning
    /// its run result (`None` if it was not running).
    ///
    /// Only that controller's own stop signal fires: the shared leadership
    /// [`LeaseTerm`] is never revoked and sibling controllers keep running
    /// in the same term. A stopped controller is not restarted in later
    /// terms. Once EVERY controller has been stopped the leader election is
    /// cancelled and the Lease released (the manager has nothing left to
    /// lead), so the elector never spins re-acquiring an idle Lease.
    pub async fn stop_controller(&mut self, name: ControllerName) -> Option<RunResult> {
        let e = self.entries.iter().find(|e| e.name == name)?;
        e.stopped.store(true, Ordering::Release);
        e.stop.shutdown();
        if self
            .entries
            .iter()
            .all(|e| e.stopped.load(Ordering::Acquire))
        {
            self.elector_stop.shutdown();
        }
        if let Some(task) = self.tasks.remove(&name) {
            return Some(join_result(task.await));
        }
        let mut idle = e.idle.subscribe();
        // `Err` only if the leader task is gone, which also means idle.
        drop(idle.wait_for(|v| *v).await);
        e.last.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// Stops every controller, the GC monitors, the elector (releasing the
    /// lease — any release failure is reported), and the shared informers.
    pub async fn shutdown(mut self) -> ShutdownReport {
        self.global.shutdown();
        self.elector_stop.shutdown();
        for e in self.entries.iter() {
            e.stopped.store(true, Ordering::Release);
            e.stop.shutdown();
        }
        let mut report = ShutdownReport::default();
        for (name, task) in core::mem::take(&mut self.tasks) {
            report.controllers.push((name, join_result(task.await)));
        }
        if let Some((task, results)) = self.leader_task.take() {
            let (elector, released) = task.await.unwrap_or_else(|e| {
                let err = ControllerError::cancelled(e.to_string());
                (Err(err.clone()), Err(err))
            });
            report.elector = Some(elector);
            report.lease_release = Some(released);
            report.controllers.extend(core::mem::take(
                &mut *results.lock().unwrap_or_else(PoisonError::into_inner),
            ));
            for e in self.entries.iter() {
                if let Some(r) = e.last.lock().unwrap_or_else(PoisonError::into_inner).take() {
                    report.controllers.push((e.name, r));
                }
            }
        }
        if let Some(d) = self.discovery_sync.take() {
            if let Err(e) = d.await {
                report
                    .informer_errors
                    .push(ControllerError::cancelled(format!(
                        "discovery sync failed: {e}"
                    )));
            }
        }
        if let Some(m) = self.gc_monitors.take() {
            if let Err(e) = m.await {
                report
                    .informer_errors
                    .push(ControllerError::cancelled(format!(
                        "gc monitors failed: {e}"
                    )));
            }
        }
        if let Some(rec) = self.event_recorder.take() {
            if let Err(e) = rec.await {
                report
                    .informer_errors
                    .push(ControllerError::cancelled(format!(
                        "event recorder failed: {e}"
                    )));
            }
        }
        // Unregister the collector's gate hook from the (possibly shared)
        // registry: later registrations must neither run it nor keep this
        // stopped manager's graph alive.
        drop(self.gc_gate.take());
        if let Some(h) = self.informers.take() {
            report.informer_errors.extend(
                h.shutdown_and_join()
                    .await
                    .into_iter()
                    .filter_map(Result::err)
                    .map(ControllerError::from),
            );
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let cfg = ControllerManagerConfig::parse_args([
            "--dry-run",
            "--controllers=*,-garbage-collector",
            "--concurrent-syncs=4",
            "--max-endpoints-per-slice=50",
            "--leader-elect=true",
            "--leader-elect-identity=me",
        ]);
        let cfg = cfg.unwrap_or_else(|e| panic!("{e}"));
        assert!(cfg.dry_run);
        assert_eq!(cfg.workers, 4);
        assert_eq!(cfg.max_endpoints_per_slice, 50);
        assert!(!cfg.controllers.contains(&ControllerName::GarbageCollector));
        assert!(cfg.controllers.contains(&ControllerName::Deployment));
        assert!(
            cfg.leader_election
                .as_ref()
                .is_some_and(|l| l.holder_identity == "me")
        );
        assert!(!cfg.is_enabled(ControllerName::RootCaPublisher));
        assert!(ControllerManagerConfig::parse_args(["--bogus"]).is_err());
        assert!(ControllerManagerConfig::parse_args(["--bogus=1"]).is_err());
        let nl = ControllerManagerConfig::parse_args([
            "--node-monitor-grace-period=50s",
            "--node-startup-grace-period=2m",
            "--node-eviction-rate=0.5",
            "--large-cluster-size-threshold=10",
            "--default-not-ready-toleration-seconds=30",
            "--pdb-deletion-timeout=60",
        ])
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(nl.node_lifecycle.grace_period, Duration::from_secs(50));
        assert_eq!(
            nl.node_lifecycle.startup_grace_period,
            Duration::from_secs(120)
        );
        assert!(nl.node_lifecycle.eviction_rate > 0.49);
        assert_eq!(nl.node_lifecycle.large_cluster_threshold, 10);
        assert_eq!(nl.node_lifecycle.default_toleration_seconds, Some(30));
        assert_eq!(nl.pdb_deletion_timeout, Duration::from_secs(60));
        assert!(ControllerManagerConfig::parse_args(["--node-eviction-rate=-1"]).is_err());
        assert!(ControllerManagerConfig::parse_args(["--node-monitor-grace-period=soon"]).is_err());
        assert!(ControllerManagerConfig::parse_args(["--controllers=nope"]).is_err());
        let only =
            ControllerManagerConfig::parse_args(["--controllers=deployment,replicaset-controller"]);
        assert_eq!(
            only.map(|c| c.controllers).ok(),
            Some(vec![ControllerName::ReplicaSet, ControllerName::Deployment])
        );
    }

    #[test]
    fn default_holder_identity_is_unique_and_host_prefixed() {
        let a = default_holder_identity();
        let b = default_holder_identity();
        assert_ne!(a, b);
        let (host, id) = a.rsplit_once('_').unwrap_or_default();
        assert!(!host.is_empty());
        assert_eq!(id.len(), 36, "{a}");
        let c1 = ControllerManagerConfig::parse_args(["--leader-elect"]);
        let c2 = ControllerManagerConfig::parse_args(["--leader-elect"]);
        let id1 = c1
            .ok()
            .and_then(|c| c.leader_election)
            .map(|l| l.holder_identity);
        let id2 = c2
            .ok()
            .and_then(|c| c.leader_election)
            .map(|l| l.holder_identity);
        assert!(id1.is_some() && id2.is_some());
        assert_ne!(id1, id2, "two managers must never share a default identity");
        assert_ne!(id1.as_deref(), Some("kube-controller-manager"));
    }

    #[test]
    fn names_round_trip() {
        for c in ControllerName::ALL {
            assert_eq!(ControllerName::parse(c.as_str()), Some(c));
        }
    }

    #[test]
    fn storage_controllers_are_opt_in() {
        let star = parse_controllers("*").unwrap_or_default();
        assert_eq!(star, ControllerName::DEFAULT.to_vec());
        for c in [
            ControllerName::DaemonSet,
            ControllerName::StatefulSet,
            ControllerName::Job,
            ControllerName::CronJob,
            ControllerName::Disruption,
            ControllerName::NodeLifecycle,
        ] {
            assert!(star.contains(&c), "{c} is on by default");
        }
        let without = parse_controllers("*,-node-lifecycle").unwrap_or_default();
        assert!(!without.contains(&ControllerName::NodeLifecycle));
        assert!(star.iter().all(|c| !c.is_storage()));
        let with = parse_controllers(
            "*,persistentvolume-binder,persistentvolumeclaim-protection,persistentvolume-protection,volumeattributesclass-protection,persistentvolume-attach-detach,resourceclaim,storage-version-migrator",
        )
        .unwrap_or_default();
        assert_eq!(with, ControllerName::ALL.to_vec());
        assert_eq!(
            ControllerManagerConfig::default().controllers,
            ControllerName::DEFAULT.to_vec()
        );
    }

    /// R4 P2-1: `ManagerHandle::liveness()` tracks both the GC monitor
    /// supervisor and the discovery sync supervisor; if either exits or
    /// aborts, liveness flips to `false` so `ComponentHealthTracker` reports
    /// `controller-manager` as `Unhealthy`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn discovery_and_gc_supervisor_exit_flips_liveness_false() {
        use rk_client_api::ContentFormat;
        use rk_client_api::mock::MockClient;

        for abort_discovery in [false, true] {
            let registry = ResourceRegistry::builtin();
            registry.set_discovery_source(Arc::new(|| {
                Box::pin(async { Ok(ResourceRegistry::builtin().all()) })
            }));
            let cfg = ControllerManagerConfig {
                controllers: vec![ControllerName::GarbageCollector],
                registry,
                ..ControllerManagerConfig::default()
            };
            let handle = ControllerManager::new(MockClient::with_format(ContentFormat::Json), cfg)
                .start()
                .unwrap_or_else(|e| panic!("start failed: {e}"));
            let liveness = handle.liveness();
            assert!(liveness.load(Ordering::Acquire), "manager starts healthy");

            if abort_discovery {
                let task = handle
                    .discovery_sync
                    .as_ref()
                    .unwrap_or_else(|| panic!("discovery_sync missing"));
                task.abort();
            } else {
                let task = handle
                    .gc_monitors
                    .as_ref()
                    .unwrap_or_else(|| panic!("gc_monitors missing"));
                task.abort();
            }

            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while liveness.load(Ordering::Acquire) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "liveness stayed true after abort_discovery={abort_discovery}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _report = handle.shutdown().await;
        }
    }
}
