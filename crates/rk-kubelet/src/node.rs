//! `v1/Node` registration (create-or-adopt) and periodic / on-transition
//! `NodeStatus` updates (capacity, allocatable, `nodeInfo`, addresses,
//! `daemonEndpoints`, and the `Ready` / `MemoryPressure` / `DiskPressure` /
//! `PIDPressure` / `NetworkUnavailable` conditions).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::SystemTime;

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::{Format, Quantity};
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, PatchBody, PatchOptions, RequestContext, RkClient,
    UpdateOptions,
};
use tokio::sync::Notify;

mod extended;
pub(crate) use extended::has_unsynced_extended_resources;
use extended::merge_extended_allocatable;

use crate::api::{NodeObj, Typed, to_time};
use crate::config::KubeletConfig;
use crate::error::{Error, Result};
use crate::runtime::PodRuntime;

/// Operating system reported by this kubelet (`kubernetes.io/os`, `runtime.GOOS`).
pub const NODE_OS: &str = if cfg!(target_os = "linux") {
    "linux"
} else if cfg!(target_os = "macos") {
    "darwin"
} else if cfg!(target_os = "windows") {
    "windows"
} else {
    std::env::consts::OS
};

/// Label keys set by the kubelet.
pub mod labels {
    /// `kubernetes.io/hostname`.
    pub const HOSTNAME: &str = "kubernetes.io/hostname";
    /// `kubernetes.io/os`.
    pub const OS: &str = "kubernetes.io/os";
    /// `kubernetes.io/arch`.
    pub const ARCH: &str = "kubernetes.io/arch";
    /// `beta.kubernetes.io/os`.
    pub const BETA_OS: &str = "beta.kubernetes.io/os";
    /// `beta.kubernetes.io/arch`.
    pub const BETA_ARCH: &str = "beta.kubernetes.io/arch";
}

/// Node condition types.
pub const NODE_CONDITIONS: [&str; 5] = [
    "MemoryPressure",
    "DiskPressure",
    "PIDPressure",
    "NetworkUnavailable",
    "Ready",
];

/// Kubelet-owned condition reported only while the node's NetworkPolicy
/// controller cannot program the current policy (F-191): `status=True`
/// means the node keeps enforcing the PREVIOUS generation, so new policies
/// and pod IPs are not applied yet. Absent when healthy.
pub const NETWORK_POLICY_DEGRADED: &str = "NetworkPolicyDegraded";

/// Live node health inputs (runtime / network readiness, pressure signals).
/// Setters wake the status loop immediately on a transition.
///
/// Runtime and network readiness start `false`: the node only reports
/// `Ready=True` after the first *verified* health check.
#[derive(Debug)]
pub struct NodeHealth {
    runtime_ready: AtomicBool,
    network_ready: AtomicBool,
    memory_pressure: AtomicBool,
    disk_pressure: AtomicBool,
    pid_pressure: AtomicBool,
    /// Graceful node shutdown in progress (KEP-2000): `Ready=False`.
    shutting_down: AtomicBool,
    /// NetworkPolicy programming is failing (F-191).
    netpol_degraded: AtomicBool,
    /// Local pod addresses outside the NetworkPolicy gate ranges (F-219).
    netpol_gate_uncovered: AtomicBool,
    /// Active [`PodNetworkHold`] bits ([`PodNetworkHolds`]).
    pod_network_holds: AtomicU8,
    /// F-303 [`HealthSnapshot::localhost_apparmor`]: 0 not reported,
    /// 1 applies, 2 missing.
    localhost_apparmor: AtomicU8,
    /// F-301 [`HealthSnapshot::device_cgroup`]: 0 not reported, 1 attached,
    /// 2 not attached.
    device_cgroup: AtomicU8,
    /// KEP-3619 [`HealthSnapshot::supplemental_groups_policy`]: 0 not reported,
    /// 1 supported, 2 unsupported.
    supplemental_groups_policy: AtomicU8,
    changed: Notify,
}

impl Default for NodeHealth {
    fn default() -> Self {
        Self {
            runtime_ready: AtomicBool::new(false),
            network_ready: AtomicBool::new(false),
            memory_pressure: AtomicBool::new(false),
            disk_pressure: AtomicBool::new(false),
            pid_pressure: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            netpol_degraded: AtomicBool::new(false),
            netpol_gate_uncovered: AtomicBool::new(false),
            pod_network_holds: AtomicU8::new(0),
            localhost_apparmor: AtomicU8::new(0),
            device_cgroup: AtomicU8::new(0),
            supplemental_groups_policy: AtomicU8::new(0),
            changed: Notify::new(),
        }
    }
}

/// Point-in-time copy of [`NodeHealth`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HealthSnapshot {
    /// Container runtime reachable.
    pub runtime_ready: bool,
    /// Pod network ready.
    pub network_ready: bool,
    /// Memory pressure.
    pub memory_pressure: bool,
    /// Disk pressure.
    pub disk_pressure: bool,
    /// PID pressure.
    pub pid_pressure: bool,
    /// A graceful node shutdown is in progress (`Ready=False`,
    /// "node is shutting down").
    pub shutting_down: bool,
    /// NetworkPolicy programming is failing ([`NETWORK_POLICY_DEGRADED`]).
    pub netpol_degraded: bool,
    /// Local pod addresses are outside the NetworkPolicy gate ranges
    /// ([`NETWORK_POLICY_DEGRADED`] with [`NETPOL_GATE_UNCOVERED_MESSAGE`]).
    pub netpol_gate_uncovered: bool,
    /// Why new pod networks are held ([`PodNetworkHold`]): while any reason
    /// is active, no new CNI `ADD` runs and `Ready=False` with the first
    /// reason's [`PodNetworkHold::message`].
    pub pod_network_holds: PodNetworkHolds,
    /// F-303: on an `AppArmor` host, whether the runtime applies `Localhost`
    /// profiles (`Some(false)`: [`crate::runtime::APPARMOR_CONDITION`] is
    /// `True`). `None`: not reported (no `AppArmor`, or no definitive answer
    /// yet), and the condition keeps its last reported status.
    pub localhost_apparmor: Option<bool>,
    /// F-301: whether the runtime attaches the device cgroup program to
    /// non-privileged containers (`Some(false)`:
    /// [`crate::runtime::DEVICE_CGROUP_CONDITION`] is `True`). `None`: not
    /// reported (a runtime without one, or no answer yet), and the condition
    /// keeps its last reported status.
    pub device_cgroup: Option<bool>,
    /// KEP-3619: whether the container runtime advertises support for
    /// `PodSecurityContext.supplementalGroupsPolicy` (`None`: not reported,
    /// omitting `Node.status.features`).
    pub supplemental_groups_policy: Option<bool>,
}

impl HealthSnapshot {
    /// Any [`PodNetworkHold`] is active.
    #[must_use]
    pub const fn pod_network_held(&self) -> bool {
        !self.pod_network_holds.is_empty()
    }
}

/// Why new pod networks are held (F-208). Each reason is held and released
/// independently ([`NodeHealth::hold_pod_network`] /
/// [`NodeHealth::release_pod_network`]), so one subsystem releasing its hold
/// never clears another's.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum PodNetworkHold {
    /// Native NetworkPolicy owns this node's policy but cannot filter
    /// bridged pod traffic (`br_netfilter` missing or its sysctls off).
    /// Pod networks attached before the hold keep their unfiltered bridged
    /// traffic until they are recreated: the kubelet names them in a
    /// [`crate::events::reason::NETWORK_POLICY_NOT_ENFORCED`] event on each
    /// pod and one on the node.
    BridgeFilter,
    /// Native NetworkPolicy has no pod range for its fail-closed gate yet
    /// (F-207: no `--pod-cidr` / cluster pool on an external CNI, until this
    /// Node's `spec.podCIDRs` are known), so a new pod would be reachable
    /// before its policy is programmed.
    NetpolGate,
    /// The node's pod-CIDR ownership is not confirmed yet (the node-network
    /// reconciler, F-158).
    NodeNetworkOwnership,
    /// Native NetworkPolicy gates the configured pod ranges but has not yet
    /// confirmed every IP family this Node allocates (F-245: a dual-stack
    /// Node's other family is programmed before any pod network starts).
    NetpolGateFamilies,
}

impl PodNetworkHold {
    /// Every reason, in `Ready` message precedence order.
    pub const ALL: [Self; 4] = [
        Self::BridgeFilter,
        Self::NetpolGate,
        Self::NetpolGateFamilies,
        Self::NodeNetworkOwnership,
    ];

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }

    /// `Ready=False` message (names the fix).
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::BridgeFilter => POD_NETWORK_HELD_MESSAGE,
            Self::NetpolGate => NETPOL_GATE_HELD_MESSAGE,
            Self::NetpolGateFamilies => NETPOL_GATE_FAMILIES_HELD_MESSAGE,
            Self::NodeNetworkOwnership => {
                "pod network held: this node's pod-CIDR ownership is not confirmed yet \
                 (the node-network reconciler retries)"
            }
        }
    }
}

/// A set of active [`PodNetworkHold`]s.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PodNetworkHolds(u8);

impl PodNetworkHolds {
    /// No hold is active.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// `r` is active.
    #[must_use]
    pub const fn contains(self, r: PodNetworkHold) -> bool {
        self.0 & r.bit() != 0
    }

    /// The highest-precedence active reason ([`PodNetworkHold::ALL`]).
    #[must_use]
    pub fn first(self) -> Option<PodNetworkHold> {
        PodNetworkHold::ALL.into_iter().find(|r| self.contains(*r))
    }

    /// Reasons active in `self` but not in `prev`.
    #[must_use]
    pub const fn added_since(self, prev: Self) -> Self {
        Self(self.0 & !prev.0)
    }
}

/// `NetworkPolicyDegraded` message while local pod addresses are outside the
/// gate ranges (F-219: a CNI with its own IPAM; names the fix).
pub const NETPOL_GATE_UNCOVERED_MESSAGE: &str = "pod addresses on this node are outside the \
     NetworkPolicy gate ranges (the CNI allocates pod addresses elsewhere), so an unprogrammed \
     pod there is not gated; fix: pass --pod-cidr with the CNI's pod range, or run with \
     --network-policy=off if the CNI enforces NetworkPolicy (the node agent log names the pods)";

/// `Ready=False` message of [`PodNetworkHold::NetpolGate`] (names the fix).
pub const NETPOL_GATE_HELD_MESSAGE: &str = "pod network held: NetworkPolicy has no pod range \
     to gate on this node yet (waiting for this Node's spec.podCIDRs); fix: pass --pod-cidr \
     (this node's pod range) or --cluster-cidr, or run with --network-policy=off if another \
     CNI enforces NetworkPolicy";

/// `Ready=False` message of [`PodNetworkHold::NetpolGateFamilies`]: ranges
/// are configured, so the fix is not a flag (normally a moment at start; a
/// long hold means this Node cannot be read or a new family is not applied
/// yet, which the node agent log names).
pub const NETPOL_GATE_FAMILIES_HELD_MESSAGE: &str = "pod network held: NetworkPolicy is \
     confirming every IP family this Node allocates (waiting to read this Node's \
     spec.podCIDRs and to gate any family the configured ranges lack); the node agent log \
     names what it is waiting for";

/// `Ready=False` message while [`HealthSnapshot::pod_network_held`].
pub const POD_NETWORK_HELD_MESSAGE: &str = "pod network held: NetworkPolicy enforcement is not \
     verified on this node (bridged pod traffic is not filtered); fix: as root modprobe \
     br_netfilter and sysctl -w net.bridge.bridge-nf-call-iptables=1 \
     net.bridge.bridge-nf-call-ip6tables=1, or run with --network-policy=off if another CNI \
     enforces NetworkPolicy";

impl NodeHealth {
    fn set(&self, flag: &AtomicBool, v: bool) {
        if flag.swap(v, Ordering::SeqCst) != v {
            self.changed.notify_one();
        }
    }

    /// Runtime readiness.
    pub fn set_runtime_ready(&self, v: bool) {
        self.set(&self.runtime_ready, v);
    }
    /// Network readiness.
    pub fn set_network_ready(&self, v: bool) {
        self.set(&self.network_ready, v);
    }
    /// Memory pressure.
    pub fn set_memory_pressure(&self, v: bool) {
        self.set(&self.memory_pressure, v);
    }
    /// Disk pressure.
    pub fn set_disk_pressure(&self, v: bool) {
        self.set(&self.disk_pressure, v);
    }
    /// PID pressure.
    pub fn set_pid_pressure(&self, v: bool) {
        self.set(&self.pid_pressure, v);
    }
    /// Graceful node shutdown in progress.
    pub fn set_shutting_down(&self, v: bool) {
        self.set(&self.shutting_down, v);
    }
    /// NetworkPolicy programming failing (reports [`NETWORK_POLICY_DEGRADED`]).
    pub fn set_netpol_degraded(&self, v: bool) {
        self.set(&self.netpol_degraded, v);
    }
    /// Local pod addresses outside the NetworkPolicy gate ranges (F-219).
    pub fn set_netpol_gate_uncovered(&self, v: bool) {
        self.set(&self.netpol_gate_uncovered, v);
    }
    /// F-303: the runtime's definitive `Localhost` `AppArmor` answer
    /// (`None` leaves the last one in place; see
    /// [`HealthSnapshot::localhost_apparmor`]).
    pub fn set_localhost_apparmor(&self, applies: Option<bool>) {
        let v = match applies {
            None => return,
            Some(true) => 1,
            Some(false) => 2,
        };
        if self.localhost_apparmor.swap(v, Ordering::SeqCst) != v {
            self.changed.notify_one();
        }
    }
    /// F-301: the runtime's device cgroup answer (`None` leaves the last
    /// one in place; see [`HealthSnapshot::device_cgroup`]).
    pub fn set_device_cgroup(&self, attached: Option<bool>) {
        let v = match attached {
            None => return,
            Some(true) => 1,
            Some(false) => 2,
        };
        if self.device_cgroup.swap(v, Ordering::SeqCst) != v {
            self.changed.notify_one();
        }
    }
    /// KEP-3619: the runtime's `SupplementalGroupsPolicy` capability
    /// (`Some(true)` / `Some(false)` advertised in `Node.status.features`;
    /// `None` omits it).
    pub fn set_supplemental_groups_policy(&self, supported: Option<bool>) {
        let v = match supported {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        if self.supplemental_groups_policy.swap(v, Ordering::SeqCst) != v {
            self.changed.notify_one();
        }
    }
    /// Holds new pod networks for `reason` ([`HealthSnapshot::pod_network_holds`]).
    pub fn hold_pod_network(&self, reason: PodNetworkHold) {
        if self
            .pod_network_holds
            .fetch_or(reason.bit(), Ordering::SeqCst)
            & reason.bit()
            == 0
        {
            self.changed.notify_one();
        }
    }

    /// Releases `reason`'s hold; other reasons stay held.
    pub fn release_pod_network(&self, reason: PodNetworkHold) {
        if self
            .pod_network_holds
            .fetch_and(!reason.bit(), Ordering::SeqCst)
            & reason.bit()
            != 0
        {
            self.changed.notify_one();
        }
    }

    /// Snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            runtime_ready: self.runtime_ready.load(Ordering::SeqCst),
            network_ready: self.network_ready.load(Ordering::SeqCst),
            memory_pressure: self.memory_pressure.load(Ordering::SeqCst),
            disk_pressure: self.disk_pressure.load(Ordering::SeqCst),
            pid_pressure: self.pid_pressure.load(Ordering::SeqCst),
            shutting_down: self.shutting_down.load(Ordering::SeqCst),
            netpol_degraded: self.netpol_degraded.load(Ordering::SeqCst),
            netpol_gate_uncovered: self.netpol_gate_uncovered.load(Ordering::SeqCst),
            pod_network_holds: PodNetworkHolds(self.pod_network_holds.load(Ordering::SeqCst)),
            localhost_apparmor: match self.localhost_apparmor.load(Ordering::SeqCst) {
                1 => Some(true),
                2 => Some(false),
                _ => None,
            },
            device_cgroup: match self.device_cgroup.load(Ordering::SeqCst) {
                1 => Some(true),
                2 => Some(false),
                _ => None,
            },
            supplemental_groups_policy: match self.supplemental_groups_policy.load(Ordering::SeqCst)
            {
                1 => Some(true),
                2 => Some(false),
                _ => None,
            },
        }
    }

    /// Resolves on the next transition.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}

fn qty(v: i64) -> Quantity {
    Quantity::new(v, Format::DecimalSI)
}

fn qty_bin(v: i64) -> Quantity {
    Quantity::new(v, Format::BinarySI)
}

/// Resource names the kubelet owns in `capacity` / `allocatable`; every
/// other key (extended resources from device plugins or admins) is kept.
pub const KUBELET_RESOURCES: [&str; 4] = ["cpu", "memory", "ephemeral-storage", "pods"];

/// Overwrites only the kubelet-owned keys of `existing` with `ours`.
#[must_use]
pub fn merge_resources(
    existing: Option<BTreeMap<String, Quantity>>,
    ours: BTreeMap<String, Quantity>,
) -> BTreeMap<String, Quantity> {
    let mut out = existing.unwrap_or_default();
    out.retain(|k, _| !KUBELET_RESOURCES.contains(&k.as_str()));
    out.extend(ours);
    out
}

/// `status.capacity` and `status.allocatable`.
#[must_use]
pub fn node_resources(
    cfg: &KubeletConfig,
) -> (BTreeMap<String, Quantity>, BTreeMap<String, Quantity>) {
    let r = &cfg.resources;
    let mut cap = BTreeMap::new();
    cap.insert(
        "cpu".to_owned(),
        Quantity::new_milli(r.cpu_millis, Format::DecimalSI),
    );
    cap.insert("memory".to_owned(), qty_bin(r.memory_bytes));
    cap.insert(
        "ephemeral-storage".to_owned(),
        qty_bin(r.ephemeral_storage_bytes),
    );
    cap.insert("pods".to_owned(), qty(i64::from(r.pods)));
    let mut alloc = cap.clone();
    alloc.insert(
        "cpu".to_owned(),
        Quantity::new_milli(
            (r.cpu_millis - r.reserved_cpu_millis).max(0),
            Format::DecimalSI,
        ),
    );
    alloc.insert(
        "memory".to_owned(),
        qty_bin((r.memory_bytes - r.reserved_memory_bytes).max(0)),
    );
    (cap, alloc)
}

/// Labels the kubelet owns.
#[must_use]
pub fn node_labels(cfg: &KubeletConfig) -> BTreeMap<String, String> {
    let mut l = cfg.labels.clone();
    let arch = cfg.node_info.architecture.clone();
    l.insert(labels::HOSTNAME.to_owned(), cfg.hostname.clone());
    l.insert(labels::OS.to_owned(), cfg.effective_node_os().to_owned());
    l.insert(labels::ARCH.to_owned(), arch.clone());
    l.insert(
        labels::BETA_OS.to_owned(),
        cfg.effective_node_os().to_owned(),
    );
    l.insert(labels::BETA_ARCH.to_owned(), arch);
    l
}

fn addresses(cfg: &KubeletConfig) -> Vec<v1::NodeAddress> {
    let mut out: Vec<v1::NodeAddress> = cfg
        .internal_ips
        .iter()
        .map(|ip| v1::NodeAddress {
            type_: "InternalIP".to_owned(),
            address: ip.clone(),
        })
        .collect();
    out.push(v1::NodeAddress {
        type_: "Hostname".to_owned(),
        address: cfg.hostname.clone(),
    });
    out
}

fn node_info(cfg: &KubeletConfig) -> v1::NodeSystemInfo {
    let i = &cfg.node_info;
    v1::NodeSystemInfo {
        machine_id: i.machine_id.clone(),
        system_uuid: i.system_uuid.clone(),
        boot_id: i.boot_id.clone(),
        kernel_version: i.kernel_version.clone(),
        os_image: i.os_image.clone(),
        container_runtime_version: i.container_runtime_version.clone(),
        kubelet_version: i.kubelet_version.clone(),
        operating_system: cfg.effective_node_os().to_owned(),
        architecture: i.architecture.clone(),
        ..v1::NodeSystemInfo::default()
    }
}

fn node_features(health: HealthSnapshot) -> Option<Box<v1::NodeFeatures>> {
    health.supplemental_groups_policy.map(|supported| {
        Box::new(v1::NodeFeatures {
            supplemental_groups_policy: Some(supported),
        })
    })
}

/// Builds the initial `Node` object for registration.
#[must_use]
pub fn build_node(cfg: &KubeletConfig, health: HealthSnapshot, now: SystemTime) -> v1::Node {
    let (cap, alloc) = node_resources(cfg);
    let mut node = v1::Node::default();
    node.metadata.name.clone_from(&cfg.node_name);
    node.metadata.labels = Some(node_labels(cfg));
    node.spec.taints = cfg
        .taints
        .iter()
        .map(|t| v1::Taint {
            key: t.key.clone(),
            value: t.value.clone(),
            effect: t.effect.clone(),
            time_added: None,
        })
        .collect();
    if let Some(cidr) = &cfg.pod_cidr {
        node.spec.pod_cidr.clone_from(cidr);
        node.spec.pod_cidrs = vec![cidr.clone()];
    }
    node.status = v1::NodeStatus {
        capacity: Some(cap),
        allocatable: Some(alloc),
        conditions: node_conditions(&[], health, now),
        addresses: addresses(cfg),
        daemon_endpoints: v1::NodeDaemonEndpoints {
            kubelet_endpoint: v1::DaemonEndpoint {
                port: cfg.kubelet_port,
            },
        },
        node_info: node_info(cfg),
        features: node_features(health),
        ..v1::NodeStatus::default()
    };
    node
}

fn cond(ty: &str, on: bool, reason: &str, message: &str) -> v1::NodeCondition {
    v1::NodeCondition {
        type_: ty.to_owned(),
        status: if on { "True" } else { "False" }.to_owned(),
        reason: reason.to_owned(),
        message: message.to_owned(),
        ..v1::NodeCondition::default()
    }
}

/// F-303: [`crate::runtime::APPARMOR_CONDITION`] for
/// [`HealthSnapshot::localhost_apparmor`] (none while not reported).
fn apparmor_condition(applies: Option<bool>) -> Option<v1::NodeCondition> {
    Some(if applies? {
        cond(
            crate::runtime::APPARMOR_CONDITION,
            false,
            crate::runtime::APPARMOR_CONDITION_APPLIES,
            "the container runtime applies Localhost AppArmor profiles",
        )
    } else {
        cond(
            crate::runtime::APPARMOR_CONDITION,
            true,
            crate::runtime::APPARMOR_CONDITION_MISSING,
            crate::runtime::APPARMOR_RESTART_HINT,
        )
    })
}

/// F-301: [`crate::runtime::DEVICE_CGROUP_CONDITION`] for
/// [`HealthSnapshot::device_cgroup`] (none while not reported).
fn device_cgroup_condition(attached: Option<bool>) -> Option<v1::NodeCondition> {
    use crate::runtime as r;
    Some(if attached? {
        cond(
            r::DEVICE_CGROUP_CONDITION,
            false,
            r::DEVICE_CGROUP_CONDITION_ATTACHED,
            "the container runtime attaches the device cgroup program to non-privileged containers",
        )
    } else {
        cond(
            r::DEVICE_CGROUP_CONDITION,
            true,
            r::DEVICE_CGROUP_CONDITION_MISSING,
            r::DEVICE_CGROUP_MISSING_MESSAGE,
        )
    })
}

/// Computes node conditions, preserving `lastTransitionTime` when a
/// condition's status is unchanged and stamping `lastHeartbeatTime = now`.
#[must_use]
pub fn node_conditions(
    old: &[v1::NodeCondition],
    h: HealthSnapshot,
    now: SystemTime,
) -> Vec<v1::NodeCondition> {
    let mem = if h.memory_pressure {
        cond(
            "MemoryPressure",
            true,
            "KubeletHasInsufficientMemory",
            "kubelet has insufficient memory available",
        )
    } else {
        cond(
            "MemoryPressure",
            false,
            "KubeletHasSufficientMemory",
            "kubelet has sufficient memory available",
        )
    };
    let disk = if h.disk_pressure {
        cond(
            "DiskPressure",
            true,
            "KubeletHasDiskPressure",
            "kubelet has disk pressure",
        )
    } else {
        cond(
            "DiskPressure",
            false,
            "KubeletHasNoDiskPressure",
            "kubelet has no disk pressure",
        )
    };
    let pid = if h.pid_pressure {
        cond(
            "PIDPressure",
            true,
            "KubeletHasInsufficientPID",
            "kubelet has insufficient PID available",
        )
    } else {
        cond(
            "PIDPressure",
            false,
            "KubeletHasSufficientPID",
            "kubelet has sufficient PID available",
        )
    };
    let net = if h.network_ready {
        cond(
            "NetworkUnavailable",
            false,
            "NetworkReady",
            "pod network is ready",
        )
    } else {
        cond(
            "NetworkUnavailable",
            true,
            "NetworkNotReady",
            "pod network is not ready",
        )
    };
    let ready = if h.shutting_down {
        // Upstream `nodeshutdown` readiness: the node stops being Ready as
        // soon as a shutdown is announced, before any pod is killed.
        cond(
            "Ready",
            false,
            "KubeletNotReady",
            crate::node_shutdown::NOT_READY_MESSAGE,
        )
    } else if let Some(hold) = h.pod_network_holds.first() {
        cond("Ready", false, "KubeletNotReady", hold.message())
    } else if !h.runtime_ready {
        cond(
            "Ready",
            false,
            "KubeletNotReady",
            "container runtime is down",
        )
    } else if !h.network_ready {
        cond(
            "Ready",
            false,
            "KubeletNotReady",
            "container runtime network not ready: NetworkReady=false",
        )
    } else {
        cond(
            "Ready",
            true,
            "KubeletReady",
            "kubelet is posting ready status",
        )
    };
    let t = to_time(now);
    let mut out = vec![mem, disk, pid, net, ready];
    if h.netpol_degraded {
        out.push(cond(
            NETWORK_POLICY_DEGRADED,
            true,
            "NetworkPolicySyncFailing",
            "NetworkPolicy programming is failing; the node keeps enforcing the previous \
             policy generation (see the node agent log and rk_netpol_sync_degraded)",
        ));
    } else if h.netpol_gate_uncovered {
        out.push(cond(
            NETWORK_POLICY_DEGRADED,
            true,
            "PodAddressesOutsideGate",
            NETPOL_GATE_UNCOVERED_MESSAGE,
        ));
    }
    out.extend(apparmor_condition(h.localhost_apparmor));
    out.extend(device_cgroup_condition(h.device_cgroup));
    for c in &mut out {
        c.last_heartbeat_time = t;
        c.last_transition_time = old
            .iter()
            .find(|o| o.type_ == c.type_ && o.status == c.status)
            .map_or(t, |o| o.last_transition_time);
    }
    out
}

/// `true` when `a` and `b` differ in anything but heartbeat times.
#[must_use]
pub fn status_changed(a: &v1::NodeStatus, b: &v1::NodeStatus) -> bool {
    let strip = |s: &v1::NodeStatus| {
        let mut s = s.clone();
        for c in &mut s.conditions {
            c.last_heartbeat_time = rk_api_meta::wellknown::Time::ZERO;
        }
        s
    };
    strip(a) != strip(b)
}

/// Registers the node: `Create`, or on `AlreadyExists` adopt the existing
/// object (re-asserting kubelet-owned labels). Returns the stored node.
/// When the node disappears between `AlreadyExists` and the follow-up
/// `GET`/`UPDATE` the create is simply retried.
///
/// # Errors
/// API failures.
pub async fn register_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &KubeletConfig,
    health: HealthSnapshot,
    now: SystemTime,
) -> Result<v1::Node> {
    let node = Typed(build_node(cfg, health, now));
    for _ in 0..5 {
        match client
            .create_typed(ctx, &node, &CreateOptions::default())
            .await
        {
            Ok(created) => return Ok(created.0),
            Err(e) if e.is_already_exists() => {}
            Err(e) => return Err(Error::api("create node", e)),
        }
        if let Some(n) = adopt_node(client, ctx, cfg).await? {
            return Ok(n);
        }
    }
    Err(crate::error::err(
        crate::error::ErrorKind::Api,
        "node registration: node keeps disappearing",
    ))
}

/// `Ok(None)` when the node vanished (caller re-creates it).
async fn adopt_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &KubeletConfig,
) -> Result<Option<v1::Node>> {
    for _ in 0..5 {
        let got = client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                &cfg.node_name,
                &GetOptions::default(),
            )
            .await;
        let mut existing = match got {
            Ok(n) => n,
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(Error::api("get node", e)),
        };
        let taints_changed = cfg.reconcile_required_taints(&mut existing.0);
        let want = node_labels(cfg);
        let labels = existing.0.metadata.labels.get_or_insert_with(BTreeMap::new);
        let missing = want.iter().any(|(k, v)| labels.get(k) != Some(v));
        if !missing && !taints_changed {
            return Ok(Some(existing.0));
        }
        labels.extend(want);
        let op = KubeletConfig::adopt_update_op(taints_changed);
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(n) => return Ok(Some(n.0)),
            Err(e) if e.is_conflict() => {}
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(Error::api(op, e)),
        }
    }
    Err(crate::error::err(
        crate::error::ErrorKind::Api,
        "node label reconcile: too many conflicts",
    ))
}

/// Local inputs that determine every kubelet-owned field of `Node.status`.
#[derive(Clone, Debug, PartialEq)]
struct LocalNodeInputs {
    health: HealthSnapshot,
    volumes_in_use: Vec<String>,
    resources: crate::config::NodeResources,
    internal_ips: Vec<String>,
    hostname: String,
    kubelet_port: i32,
    node_info: crate::config::NodeInfoSpec,
    runtime_handlers: Option<Vec<v1::NodeRuntimeHandler>>,
    device_resources: Vec<(String, usize, usize)>,
}

impl LocalNodeInputs {
    fn capture(
        cfg: &KubeletConfig,
        health: HealthSnapshot,
        volumes_in_use: Vec<String>,
        runtime_handlers: Option<Vec<v1::NodeRuntimeHandler>>,
        device_resources: Vec<(String, usize, usize)>,
    ) -> Self {
        Self {
            health,
            volumes_in_use,
            resources: cfg.resources.clone(),
            internal_ips: cfg.internal_ips.clone(),
            hostname: cfg.hostname.clone(),
            kubelet_port: cfg.kubelet_port,
            node_info: cfg.node_info.clone(),
            runtime_handlers,
            device_resources,
        }
    }
}

#[derive(Debug)]
struct LastPosted {
    at: tokio::time::Instant,
    status: v1::NodeStatus,
    inputs: LocalNodeInputs,
    resource_version: String,
}

impl LastPosted {
    /// An unchanged desired list alone cannot prove that it was stored.
    fn still_current(&self, inputs: &LocalNodeInputs, cfg: &KubeletConfig) -> bool {
        self.inputs == *inputs
            && self.status.volumes_in_use == inputs.volumes_in_use
            && self.at.elapsed() < cfg.node_status_report_frequency
    }
}

/// Tracks what was last posted so unchanged status is only re-posted every
/// `nodeStatusReportFrequency` (upstream behaviour with node leases) with
/// zero network requests on skipped ticks.
#[derive(Debug, Default)]
pub struct NodeStatusReporter {
    last: Option<LastPosted>,
    /// `status.runtimeHandlers` to report ([`Self::set_runtime_handlers`]);
    /// `None` keeps what the stored `Node` has.
    runtime_handlers: Option<Vec<v1::NodeRuntimeHandler>>,
    /// Device-plugin resources ([`Self::set_device_resources`]).
    device_resources: Vec<(String, usize, usize)>,
}

/// F-292 (upstream `setters.go` `RuntimeHandlers` from CRI
/// `RuntimeStatus.runtime_handlers`): one `node.status.runtimeHandlers`
/// entry per handler `rt` serves, with `features.recursiveReadOnlyMounts`
/// and `features.userNamespaces` exactly as the kubelet enforces them
/// ([`PodRuntime::supports_recursive_read_only_for_handler`],
/// [`PodRuntime::supports_user_namespaces_for_handler`]).
#[must_use]
pub fn runtime_handlers<R: PodRuntime>(rt: &R) -> Vec<v1::NodeRuntimeHandler> {
    rt.runtime_handler_names()
        .into_iter()
        .map(|name| v1::NodeRuntimeHandler {
            features: Some(Box::new(v1::NodeRuntimeHandlerFeatures {
                recursive_read_only_mounts: Some(
                    rt.supports_recursive_read_only_for_handler(&name),
                ),
                user_namespaces: Some(rt.supports_user_namespaces_for_handler(&name)),
            })),
            name,
        })
        .collect()
}

/// Result of [`NodeStatusReporter::sync`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeStatusOutcome {
    /// Status written.
    Updated,
    /// Unchanged and within the report frequency: skipped.
    Skipped,
}

/// Builds a minimal Strategic Merge Patch carrying only kubelet-owned
/// `Node.status` fields (`capacity`, `allocatable`, `conditions`, `addresses`,
/// `daemonEndpoints`, `nodeInfo`, `volumesInUse`, and when configured
/// `runtimeHandlers`). The resource version is a precondition so a racing
/// update forces a new read before replacing the volume list. Preserve
/// spec, labels, status images, extended resources and foreign conditions.
#[allow(clippy::too_many_arguments)]
fn build_node_status_patch(
    cfg: &KubeletConfig,
    prior_rv: &str,
    existing_conditions: &[v1::NodeCondition],
    health: HealthSnapshot,
    effective_now: SystemTime,
    volumes_in_use: &[String],
    cap: BTreeMap<String, Quantity>,
    alloc: BTreeMap<String, Quantity>,
    removed_alloc: &[String],
    runtime_handlers: Option<&[v1::NodeRuntimeHandler]>,
) -> Result<PatchBody> {
    let foreign_net = existing_conditions.iter().any(|c| {
        c.type_ == "NetworkUnavailable" && !KUBELET_NET_REASONS.contains(&c.reason.as_str())
    });
    let mut conditions = node_conditions(existing_conditions, health, effective_now);
    if foreign_net {
        conditions.retain(|c| c.type_ != "NetworkUnavailable");
    }
    /// Kubelet-owned optional conditions emitted only while active/reported;
    /// when one was present on the stored `Node` and is no longer emitted by
    /// `node_conditions`, the Strategic Merge Patch must explicitly emit
    /// `{"type":"<name>","$patch":"delete"}` so the merge-keyed `conditions`
    /// list removes it instead of retaining the stale entry forever.
    const OPTIONAL_KUBELET_CONDITIONS: &[&str] = &[
        NETWORK_POLICY_DEGRADED,
        crate::runtime::APPARMOR_CONDITION,
        crate::runtime::DEVICE_CGROUP_CONDITION,
    ];
    let deleted_types: Vec<&str> = OPTIONAL_KUBELET_CONDITIONS
        .iter()
        .copied()
        .filter(|&ty| {
            existing_conditions.iter().any(|c| c.type_ == ty)
                && !conditions.iter().any(|c| c.type_ == ty)
        })
        .collect();
    let (patch_conditions, extra_conditions) = if deleted_types.is_empty() {
        (conditions, Vec::new())
    } else {
        (Vec::new(), conditions)
    };
    let (patch_alloc, extra_alloc) = if removed_alloc.is_empty() {
        (Some(alloc), BTreeMap::new())
    } else {
        (None, alloc)
    };
    let patch_status = v1::NodeStatus {
        capacity: Some(cap),
        allocatable: patch_alloc,
        conditions: patch_conditions,
        addresses: addresses(cfg),
        daemon_endpoints: v1::NodeDaemonEndpoints {
            kubelet_endpoint: v1::DaemonEndpoint {
                port: cfg.kubelet_port,
            },
        },
        node_info: node_info(cfg),
        volumes_in_use: volumes_in_use.to_vec(),
        runtime_handlers: runtime_handlers.map(ToOwned::to_owned).unwrap_or_default(),
        features: node_features(health),
        ..v1::NodeStatus::default()
    };
    let mut status_json = crate::api::encode_json_bytes(&patch_status)
        .map_err(|e| Error::api("encode node status patch", e))?;
    if !deleted_types.is_empty() {
        let mut cond_buf = Vec::new();
        cond_buf.push(b'[');
        for (i, c) in extra_conditions.iter().enumerate() {
            if i > 0 {
                cond_buf.push(b',');
            }
            let encoded = crate::api::encode_json_bytes(c)
                .map_err(|e| Error::api("encode node condition", e))?;
            cond_buf.extend_from_slice(&encoded);
        }
        for ty in &deleted_types {
            if cond_buf.len() > 1 {
                cond_buf.push(b',');
            }
            cond_buf.extend_from_slice(br#"{"type":"#);
            crate::api::write_json_str(ty, &mut cond_buf);
            cond_buf.extend_from_slice(br#","$patch":"delete"}"#);
        }
        cond_buf.push(b']');
        crate::api::append_json_field(&mut status_json, "conditions", &cond_buf);
    }
    if !removed_alloc.is_empty() {
        let mut alloc_buf = Vec::new();
        alloc_buf.push(b'{');
        for (k, v) in &extra_alloc {
            if alloc_buf.len() > 1 {
                alloc_buf.push(b',');
            }
            crate::api::write_json_str(k, &mut alloc_buf);
            alloc_buf.push(b':');
            crate::api::write_json_str(v.as_str(), &mut alloc_buf);
        }
        for k in removed_alloc {
            if alloc_buf.len() > 1 {
                alloc_buf.push(b',');
            }
            crate::api::write_json_str(k, &mut alloc_buf);
            alloc_buf.extend_from_slice(b":null");
        }
        alloc_buf.push(b'}');
        crate::api::append_json_field(&mut status_json, "allocatable", &alloc_buf);
    }
    if volumes_in_use.is_empty() {
        crate::api::append_json_field(&mut status_json, "volumesInUse", b"[]");
    }
    if runtime_handlers.is_some_and(<[_]>::is_empty) {
        crate::api::append_json_field(&mut status_json, "runtimeHandlers", b"[]");
    }
    let mut body = Vec::with_capacity(status_json.len() + prior_rv.len() + 48);
    body.push(b'{');
    if !prior_rv.is_empty() {
        body.extend_from_slice(br#""metadata":{"resourceVersion":"#);
        crate::api::write_json_str(prior_rv, &mut body);
        body.extend_from_slice(b"},");
    }
    body.extend_from_slice(br#""status":"#);
    body.extend_from_slice(&status_json);
    body.push(b'}');
    Ok(PatchBody::strategic_merge_patch(body))
}

/// Applies `retain` to the stored `volumesInUse`, adds the base desired
/// names, and sorts/deduplicates the result.
fn merge_volumes_in_use(
    base: &[String],
    stored: &[String],
    retain: impl Fn(&[String], &mut Vec<String>),
) -> Vec<String> {
    let mut out = base.to_vec();
    retain(stored, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Returns a heartbeat timestamp guaranteed strictly newer (at 1-second
/// Kubernetes `metav1.Time` precision) than the existing `Ready` condition's
/// `lastHeartbeatTime`, preventing same-second restarts from producing a
/// byte-identical `nodes/status` payload that an apiserver with no-op elision
/// would silently elide without advancing `resourceVersion`.
fn monotonic_heartbeat_time(existing: &[v1::NodeCondition], now: SystemTime) -> SystemTime {
    let now_sec = to_time(now).unix_seconds();
    let existing_ready_sec = existing
        .iter()
        .find(|c| c.type_ == "Ready" && !c.last_heartbeat_time.is_zero())
        .map(|c| c.last_heartbeat_time.unix_seconds());
    if let Some(existing_sec) = existing_ready_sec {
        if existing_sec >= now_sec {
            if let Ok(next_sec) = u64::try_from(existing_sec.saturating_add(1)) {
                return SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(next_sec);
            }
        }
    }
    now
}

struct StoredNodeStatus {
    resource_version: String,
    status: v1::NodeStatus,
}

impl NodeStatusReporter {
    /// Clears the cached local snapshot so the next sync re-reads and posts
    /// `nodes/<name>/status` (e.g. after observing a Node deletion watch event).
    pub fn invalidate(&mut self) {
        self.last = None;
    }

    /// Reports `handlers` as `status.runtimeHandlers` from the next sync on
    /// ([`runtime_handlers`]).
    pub fn set_runtime_handlers(&mut self, handlers: Vec<v1::NodeRuntimeHandler>) {
        self.runtime_handlers = Some(handlers);
    }

    /// Reports `(resource, capacity, allocatable)` device-plugin resources
    /// in `status.capacity` / `status.allocatable` from the next sync on
    /// ([`crate::devices::DeviceManager::node_resources`]).
    pub fn set_device_resources(&mut self, resources: Vec<(String, usize, usize)>) {
        self.device_resources = resources;
    }

    /// [`node_resources`] plus the device-plugin resources.
    fn resources(
        &self,
        cfg: &KubeletConfig,
    ) -> (BTreeMap<String, Quantity>, BTreeMap<String, Quantity>) {
        let (mut cap, mut alloc) = node_resources(cfg);
        let count = |n: usize| qty(i64::try_from(n).unwrap_or(i64::MAX));
        for (name, c, a) in &self.device_resources {
            cap.insert(name.clone(), count(*c));
            alloc.insert(name.clone(), count(*a));
        }
        (cap, alloc)
    }
    /// Recomputes and (if needed) writes `nodes/<name>/status`, retrying
    /// conflicts with a fresh GET (5 attempts, `nodeStatusUpdateRetry`).
    ///
    /// Advances `lastHeartbeatTime` monotonically by `+1s` when the existing
    /// `Ready` condition's heartbeat is already `>= now` (same-second restart)
    /// so the payload forces a real storage commit, and returns
    /// [`NodeStatusOutcome::Updated`] ONLY when the server returns a strictly
    /// changed `resourceVersion` (or when `prior_rv` was empty).
    ///
    /// # Errors
    /// API failures.
    pub async fn sync<C: RkClient>(
        &mut self,
        client: &C,
        ctx: &RequestContext,
        cfg: &KubeletConfig,
        health: HealthSnapshot,
        now: SystemTime,
    ) -> Result<NodeStatusOutcome> {
        self.sync_with_volumes(client, ctx, cfg, health, now, &[])
            .await
    }

    /// Like [`Self::sync`], populating `Node.status.volumesInUse` from the
    /// kubelet's actual active mounted/staged/unmounting CSI volumes (sorted
    /// and deduplicated) rather than copying stale `volumesInUse` from the
    /// stored `Node`.
    ///
    /// Skips with **zero** network requests when local inputs are unchanged and
    /// `nodeStatusReportFrequency` has not elapsed, and sends a minimal
    /// Strategic Merge Patch carrying only kubelet-owned `status` fields when
    /// an update is due.
    ///
    /// # Errors
    /// API failures.
    pub async fn sync_with_volumes<C: RkClient>(
        &mut self,
        client: &C,
        ctx: &RequestContext,
        cfg: &KubeletConfig,
        health: HealthSnapshot,
        now: SystemTime,
        volumes_in_use: &[String],
    ) -> Result<NodeStatusOutcome> {
        self.sync_volumes_in_use(client, ctx, cfg, health, now, volumes_in_use, false)
            .await
            .map(|(outcome, _)| outcome)
    }

    /// [`Self::sync_with_volumes`] that also returns the `volumesInUse` the
    /// stored `Node` now has (upstream `markVolumesFromNode`, rc17 audit2
    /// r10 (A)): the written list after a successful update, the fetched
    /// node's list when no update was due, or the last server-returned list
    /// on a zero-request cache skip. `keep_stored`: the volume manager's
    /// state has not synced yet (upstream sets `volumesInUse` only once
    /// `ReconcilerStatesHasBeenSynced`), so every volume the stored `Node`
    /// already lists is kept beside `volumes_in_use`: the list never shrinks
    /// before the sync, while a newly desired volume is still reported (and
    /// may then be staged). Recovery (`keep_stored`) bypasses the cached
    /// skip and always reads the stored list.
    ///
    /// # Errors
    /// API failures.
    #[allow(clippy::too_many_arguments)]
    pub async fn sync_volumes_in_use<C: RkClient>(
        &mut self,
        client: &C,
        ctx: &RequestContext,
        cfg: &KubeletConfig,
        health: HealthSnapshot,
        now: SystemTime,
        volumes_in_use: &[String],
        keep_stored: bool,
    ) -> Result<(NodeStatusOutcome, Vec<String>)> {
        self.sync_filtered(
            client,
            ctx,
            cfg,
            health,
            now,
            volumes_in_use,
            |stored, out| {
                if keep_stored {
                    out.extend_from_slice(stored);
                }
            },
            !keep_stored,
        )
        .await
    }

    async fn load_stored_status<C: RkClient>(
        &self,
        client: &C,
        ctx: &RequestContext,
        node_name: &str,
        optimistic: bool,
    ) -> Result<StoredNodeStatus> {
        if let Some(last) = self.last.as_ref().filter(|_| optimistic) {
            return Ok(StoredNodeStatus {
                resource_version: last.resource_version.clone(),
                status: last.status.clone(),
            });
        }
        let node: NodeObj = client
            .get_typed(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| Error::api("get node", e))?;
        Ok(StoredNodeStatus {
            resource_version: node.0.metadata.resource_version,
            status: node.0.status,
        })
    }

    /// Writes node status with `volumes_in_use` merged by `retain` against
    /// the stored Node's `volumesInUse`. `allow_cached` enables the
    /// zero-request skip and the optimistic cached-RV first patch, except
    /// while volume recovery (`keep_stored` / unsynced) must read the
    /// stored list and report the actual stored result back.
    #[allow(clippy::too_many_arguments)]
    async fn sync_filtered<C: RkClient>(
        &mut self,
        client: &C,
        ctx: &RequestContext,
        cfg: &KubeletConfig,
        health: HealthSnapshot,
        now: SystemTime,
        volumes_in_use: &[String],
        retain: impl Fn(&[String], &mut Vec<String>),
        allow_cached: bool,
    ) -> Result<(NodeStatusOutcome, Vec<String>)> {
        if allow_cached {
            if let Some(last) = &self.last {
                let in_use =
                    merge_volumes_in_use(volumes_in_use, &last.status.volumes_in_use, &retain);
                let inputs = LocalNodeInputs::capture(
                    cfg,
                    health,
                    in_use,
                    self.runtime_handlers.clone(),
                    self.device_resources.clone(),
                );
                if last.still_current(&inputs, cfg) {
                    return Ok((
                        NodeStatusOutcome::Skipped,
                        last.status.volumes_in_use.clone(),
                    ));
                }
            }
        }
        let mut last_err = None;
        for attempt in 0..5 {
            let optimistic = allow_cached && attempt == 0 && self.last.is_some();
            let stored = self
                .load_stored_status(client, ctx, &cfg.node_name, optimistic)
                .await?;
            let prior_rv = stored.resource_version;
            let existing_conditions = stored.status.conditions;
            let stored_volumes = stored.status.volumes_in_use;
            let stored_cap = stored.status.capacity;
            let stored_alloc = stored.status.allocatable;
            let in_use = merge_volumes_in_use(volumes_in_use, &stored_volumes, &retain);
            let inputs = LocalNodeInputs::capture(
                cfg,
                health,
                in_use,
                self.runtime_handlers.clone(),
                self.device_resources.clone(),
            );
            let (cap, mut alloc) = self.resources(cfg);
            let base_alloc_len = alloc.len();
            let removed_alloc = merge_extended_allocatable(
                stored_cap.as_ref(),
                stored_alloc.as_ref(),
                &self.device_resources,
                &mut alloc,
            );
            let extended_dirty = !removed_alloc.is_empty() || alloc.len() != base_alloc_len;
            if !allow_cached
                && !extended_dirty
                && self.last.as_ref().is_some_and(|last| {
                    last.resource_version == prior_rv
                        && stored_volumes == inputs.volumes_in_use
                        && last.still_current(&inputs, cfg)
                })
            {
                return Ok((NodeStatusOutcome::Skipped, stored_volumes));
            }
            let effective_now = monotonic_heartbeat_time(&existing_conditions, now);
            let patch = build_node_status_patch(
                cfg,
                &prior_rv,
                &existing_conditions,
                health,
                effective_now,
                &inputs.volumes_in_use,
                cap,
                alloc,
                &removed_alloc,
                self.runtime_handlers.as_deref(),
            )?;
            match Box::pin(client.patch_status::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                &cfg.node_name,
                patch,
                &PatchOptions::default(),
            ))
            .await
            {
                Ok(written) => {
                    let returned_rv = written.0.metadata.resource_version.as_str();
                    let committed =
                        prior_rv.is_empty() || (!returned_rv.is_empty() && returned_rv != prior_rv);
                    let reported = written.0.status.volumes_in_use.clone();
                    if committed {
                        self.last = Some(LastPosted {
                            at: tokio::time::Instant::now(),
                            status: written.0.status,
                            inputs,
                            resource_version: written.0.metadata.resource_version,
                        });
                        return Ok((NodeStatusOutcome::Updated, reported));
                    }
                    return Ok((NodeStatusOutcome::Skipped, reported));
                }
                // Retry transient conflicts / admission races with a fresh GET
                // (persistent 403/409 still fails after the retry budget).
                Err(e) if e.is_conflict() || e.is_forbidden() => last_err = Some(e),
                Err(e) => return Err(Error::api("update node status", e)),
            }
        }
        Err(last_err.map_or_else(
            || {
                crate::error::err(
                    crate::error::ErrorKind::Api,
                    "node status: retries exhausted",
                )
            },
            |e| Error::api("update node status", e),
        ))
    }
}

/// One node status sync carrying the volume manager's in-use report (the
/// kubelet's node status loop; rc17 audit2 r10 (A)): until `volumes` has
/// synced ([`crate::volumes::VolumeManager::volumes_in_use_synced`]) the
/// stored `volumesInUse` is kept beside the current list (upstream sets it
/// only once `ReconcilerStatesHasBeenSynced`), and what the stored Node
/// then reports in use is handed back to `volumes` (upstream
/// `markVolumesFromNode`). Returns the outcome and, while `volumes` has not
/// synced, its operator hint.
pub async fn sync_node_status_volumes<C: RkClient, V: crate::volumes::VolumeManager + ?Sized>(
    reporter: &mut NodeStatusReporter,
    volumes: &V,
    client: &C,
    ctx: &RequestContext,
    cfg: &KubeletConfig,
    health: HealthSnapshot,
    now: SystemTime,
) -> (Result<NodeStatusOutcome>, Option<String>) {
    let synced = volumes.volumes_in_use_synced();
    let out = reporter
        .sync_filtered(
            client,
            ctx,
            cfg,
            health,
            now,
            &[],
            |stored, out| {
                if synced.is_err() || volumes.volumes_in_use_synced().is_err() {
                    out.extend_from_slice(stored);
                } else {
                    volumes.retain_unrecorded(stored, out);
                }
                // Adoption installs named usage before releasing the hash.
                // Sample in the reverse order on every GET, including conflicts.
                out.extend(volumes.volumes_in_use());
            },
            synced.is_ok(),
        )
        .await
        .map(|(outcome, reported)| {
            volumes.mark_volumes_reported_in_use(&reported);
            outcome
        });
    (out, synced.err())
}

/// Reasons the kubelet itself uses for `NetworkUnavailable`.
const KUBELET_NET_REASONS: [&str; 2] = ["NetworkReady", "NetworkNotReady"];

/// Recomputes kubelet-owned conditions, keeping foreign condition types.
/// A `NetworkUnavailable` condition written by someone else (e.g. a route /
/// network controller, recognisable by a non-kubelet reason) is preserved
/// verbatim rather than clobbered.
#[must_use]
pub fn merge_conditions(
    old: &[v1::NodeCondition],
    h: HealthSnapshot,
    now: SystemTime,
) -> Vec<v1::NodeCondition> {
    let foreign_net = old.iter().find(|c| {
        c.type_ == "NetworkUnavailable" && !KUBELET_NET_REASONS.contains(&c.reason.as_str())
    });
    let mut out = node_conditions(old, h, now);
    if let Some(f) = foreign_net {
        for c in &mut out {
            if c.type_ == "NetworkUnavailable" {
                c.clone_from(f);
            }
        }
    }
    for c in old {
        if !NODE_CONDITIONS.contains(&c.type_.as_str())
            && c.type_ != NETWORK_POLICY_DEGRADED
            && c.type_ != crate::runtime::APPARMOR_CONDITION
            && c.type_ != crate::runtime::DEVICE_CGROUP_CONDITION
        {
            out.push(c.clone());
        }
    }
    // F-303: kubelet-owned, never kept as foreign (one copy, replaced by a
    // definitive answer); with no answer yet (e.g. right after a restart)
    // the last reported status stays.
    if h.localhost_apparmor.is_none() {
        out.extend(
            old.iter()
                .find(|c| c.type_ == crate::runtime::APPARMOR_CONDITION)
                .cloned(),
        );
    }
    // F-301: the same for the device cgroup condition.
    if h.device_cgroup.is_none() {
        out.extend(
            old.iter()
                .find(|c| c.type_ == crate::runtime::DEVICE_CGROUP_CONDITION)
                .cloned(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_kubelet_owned_resources_and_conditions_are_rewritten() {
        let existing = BTreeMap::from([
            ("cpu".to_owned(), qty(1)),
            ("example.com/gpu".to_owned(), qty(4)),
        ]);
        let ours = BTreeMap::from([("cpu".to_owned(), qty(8)), ("pods".to_owned(), qty(110))]);
        let merged = merge_resources(Some(existing), ours);
        assert_eq!(merged.get("cpu"), Some(&qty(8)));
        assert_eq!(merged.get("pods"), Some(&qty(110)));
        assert_eq!(merged.get("example.com/gpu"), Some(&qty(4)));

        let now = SystemTime::UNIX_EPOCH;
        let ready = HealthSnapshot {
            runtime_ready: true,
            network_ready: true,
            ..HealthSnapshot::default()
        };
        let foreign = v1::NodeCondition {
            type_: "NetworkUnavailable".to_owned(),
            status: "True".to_owned(),
            reason: "NoRouteCreated".to_owned(),
            ..v1::NodeCondition::default()
        };
        let out = merge_conditions(std::slice::from_ref(&foreign), ready, now);
        let net = out.iter().find(|c| c.type_ == "NetworkUnavailable");
        assert_eq!(net, Some(&foreign), "route controller condition preserved");
        let own = merge_conditions(&out, HealthSnapshot::default(), now);
        assert_eq!(own.len(), NODE_CONDITIONS.len());
        let ours = node_conditions(&[], ready, now);
        let back = merge_conditions(&ours, HealthSnapshot::default(), now);
        let net = back
            .iter()
            .find(|c| c.type_ == "NetworkUnavailable")
            .expect("net");
        assert_eq!(
            (net.status.as_str(), net.reason.as_str()),
            ("True", "NetworkNotReady")
        );
        assert!(
            !NodeHealth::default().snapshot().runtime_ready,
            "unverified = not ready"
        );
    }

    /// F-303: `RuntimeAppArmorUnavailable` is owned by the kubelet: one
    /// copy, replaced by each definitive answer (so it clears once a
    /// restarted runtime applies profiles), kept as is while undecided.
    #[test]
    fn apparmor_condition_is_replaced_never_duplicated() {
        use crate::runtime::APPARMOR_CONDITION as T;
        let now = SystemTime::UNIX_EPOCH;
        let count = |cs: &[v1::NodeCondition]| cs.iter().filter(|c| c.type_ == T).count();
        let status = |cs: &[v1::NodeCondition]| {
            cs.iter()
                .find(|c| c.type_ == T)
                .map(|c| (c.status.clone(), c.reason.clone()))
        };
        let h = NodeHealth::default();
        h.set_runtime_ready(true);
        h.set_network_ready(true);
        h.set_localhost_apparmor(Some(false));
        let mut cs = merge_conditions(&[], h.snapshot(), now);
        for _ in 0..3 {
            cs = merge_conditions(&cs, h.snapshot(), now);
        }
        assert_eq!(count(&cs), 1, "{cs:?}");
        assert_eq!(
            status(&cs),
            Some((
                "True".to_owned(),
                crate::runtime::APPARMOR_CONDITION_MISSING.to_owned()
            ))
        );
        // A restarted kubelet has no answer yet: the last status stays.
        let fresh = NodeHealth::default();
        fresh.set_runtime_ready(true);
        fresh.set_network_ready(true);
        cs = merge_conditions(&cs, fresh.snapshot(), now);
        assert_eq!(count(&cs), 1, "{cs:?}");
        assert_eq!(status(&cs).map(|s| s.0), Some("True".to_owned()));
        // The restarted runtime applies profiles: cleared, still one copy.
        fresh.set_localhost_apparmor(Some(true));
        for _ in 0..2 {
            cs = merge_conditions(&cs, fresh.snapshot(), now);
        }
        assert_eq!(count(&cs), 1, "{cs:?}");
        assert_eq!(
            status(&cs),
            Some((
                "False".to_owned(),
                crate::runtime::APPARMOR_CONDITION_APPLIES.to_owned()
            ))
        );
    }

    /// F-301: `DeviceCgroupUnavailable` is kubelet-owned: one copy, replaced
    /// by each answer (it follows the runtime both ways), kept while there
    /// is none, never reported for a runtime that does not report it.
    #[test]
    fn device_cgroup_condition_follows_the_runtime_one_copy() {
        use crate::runtime::DEVICE_CGROUP_CONDITION as T;
        let now = SystemTime::UNIX_EPOCH;
        let of = |cs: &[v1::NodeCondition]| {
            let all: Vec<_> = cs
                .iter()
                .filter(|c| c.type_ == T)
                .map(|c| (c.status.clone(), c.reason.clone()))
                .collect();
            assert!(all.len() <= 1, "{cs:?}");
            all.into_iter().next()
        };
        let h = NodeHealth::default();
        h.set_runtime_ready(true);
        h.set_network_ready(true);
        let mut cs = merge_conditions(&[], h.snapshot(), now);
        assert_eq!(of(&cs), None, "not reported: no condition");
        h.set_device_cgroup(Some(false));
        for _ in 0..3 {
            cs = merge_conditions(&cs, h.snapshot(), now);
        }
        assert_eq!(
            of(&cs),
            Some((
                "True".to_owned(),
                crate::runtime::DEVICE_CGROUP_CONDITION_MISSING.to_owned()
            ))
        );
        // No answer this time (or a restarted kubelet): the last one stays.
        h.set_device_cgroup(None);
        let fresh = NodeHealth::default();
        fresh.set_runtime_ready(true);
        fresh.set_network_ready(true);
        cs = merge_conditions(&cs, fresh.snapshot(), now);
        assert_eq!(of(&cs).map(|s| s.0), Some("True".to_owned()));
        fresh.set_device_cgroup(Some(true));
        for _ in 0..2 {
            cs = merge_conditions(&cs, fresh.snapshot(), now);
        }
        assert_eq!(
            of(&cs),
            Some((
                "False".to_owned(),
                crate::runtime::DEVICE_CGROUP_CONDITION_ATTACHED.to_owned()
            ))
        );
        fresh.set_device_cgroup(Some(false));
        cs = merge_conditions(&cs, fresh.snapshot(), now);
        assert_eq!(of(&cs).map(|s| s.0), Some("True".to_owned()));
    }

    #[test]
    fn netpol_degraded_condition_is_reported_only_while_degraded() {
        let now = SystemTime::UNIX_EPOCH;
        let h = NodeHealth::default();
        h.set_runtime_ready(true);
        h.set_network_ready(true);
        h.set_netpol_degraded(true);
        let degraded = merge_conditions(&[], h.snapshot(), now);
        let c = degraded
            .iter()
            .find(|c| c.type_ == NETWORK_POLICY_DEGRADED)
            .expect("degraded condition reported");
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("True", "NetworkPolicySyncFailing")
        );
        let ready = degraded.iter().find(|c| c.type_ == "Ready").expect("ready");
        assert_eq!(
            ready.status, "True",
            "a degraded policy sync keeps the node Ready"
        );
        h.set_netpol_degraded(false);
        let healed = merge_conditions(&degraded, h.snapshot(), now);
        assert!(
            healed.iter().all(|c| c.type_ != NETWORK_POLICY_DEGRADED),
            "the kubelet-owned condition is dropped, not kept as foreign: {healed:?}"
        );
        assert_eq!(healed.len(), NODE_CONDITIONS.len());
    }

    /// F-219: pod addresses outside the gate ranges are reported on the same
    /// condition with their own reason and a message naming the fix; the node
    /// stays Ready.
    #[test]
    fn gate_coverage_mismatch_is_a_degraded_condition_naming_the_fix() {
        let now = SystemTime::UNIX_EPOCH;
        let h = NodeHealth::default();
        h.set_runtime_ready(true);
        h.set_network_ready(true);
        h.set_netpol_gate_uncovered(true);
        let out = merge_conditions(&[], h.snapshot(), now);
        let c = out
            .iter()
            .find(|c| c.type_ == NETWORK_POLICY_DEGRADED)
            .expect("mismatch reported");
        assert_eq!(
            (c.status.as_str(), c.reason.as_str(), c.message.as_str()),
            (
                "True",
                "PodAddressesOutsideGate",
                NETPOL_GATE_UNCOVERED_MESSAGE
            )
        );
        for fix in ["--pod-cidr", "--network-policy=off"] {
            assert!(NETPOL_GATE_UNCOVERED_MESSAGE.contains(fix), "{fix}");
        }
        let ready = out.iter().find(|c| c.type_ == "Ready").expect("ready");
        assert_eq!(ready.status, "True");
        h.set_netpol_gate_uncovered(false);
        let healed = merge_conditions(&out, h.snapshot(), now);
        assert!(healed.iter().all(|c| c.type_ != NETWORK_POLICY_DEGRADED));
    }

    #[test]
    fn a_held_pod_network_makes_the_node_not_ready_until_released() {
        let now = SystemTime::UNIX_EPOCH;
        let h = NodeHealth::default();
        h.set_runtime_ready(true);
        h.set_network_ready(true);
        h.hold_pod_network(PodNetworkHold::BridgeFilter);
        let ready = |c: &[v1::NodeCondition]| {
            c.iter()
                .find(|c| c.type_ == "Ready")
                .map(|c| (c.status.clone(), c.message.clone()))
        };
        let held = node_conditions(&[], h.snapshot(), now);
        assert_eq!(
            ready(&held),
            Some(("False".to_owned(), POD_NETWORK_HELD_MESSAGE.to_owned()))
        );
        // Fail with a hint: the operator is told both ways out.
        for fix in ["modprobe", "br_netfilter", "--network-policy=off"] {
            assert!(POD_NETWORK_HELD_MESSAGE.contains(fix), "{fix}");
        }
        h.release_pod_network(PodNetworkHold::BridgeFilter);
        let released = node_conditions(&held, h.snapshot(), now);
        assert_eq!(ready(&released).map(|r| r.0), Some("True".to_owned()));
    }

    /// F-208 r2: holds are keyed by reason, so releasing one subsystem's
    /// hold (the bridge filter) never clears another's (node-network
    /// ownership, F-158); the node is Ready only once every hold is gone.
    #[test]
    fn releasing_one_pod_network_hold_keeps_the_others() {
        let now = SystemTime::UNIX_EPOCH;
        let h = NodeHealth::default();
        h.set_runtime_ready(true);
        h.set_network_ready(true);
        h.hold_pod_network(PodNetworkHold::NodeNetworkOwnership);
        h.hold_pod_network(PodNetworkHold::BridgeFilter);
        h.hold_pod_network(PodNetworkHold::BridgeFilter);
        h.release_pod_network(PodNetworkHold::BridgeFilter);
        let snap = h.snapshot();
        assert!(snap.pod_network_held(), "ownership hold survives");
        assert!(
            snap.pod_network_holds
                .contains(PodNetworkHold::NodeNetworkOwnership)
        );
        assert!(
            !snap
                .pod_network_holds
                .contains(PodNetworkHold::BridgeFilter)
        );
        let ready = node_conditions(&[], snap, now)
            .into_iter()
            .find(|c| c.type_ == "Ready")
            .map(|c| (c.status, c.message));
        assert_eq!(
            ready,
            Some((
                "False".to_owned(),
                PodNetworkHold::NodeNetworkOwnership.message().to_owned()
            ))
        );
        h.release_pod_network(PodNetworkHold::NodeNetworkOwnership);
        assert!(!h.snapshot().pod_network_held());
        assert_eq!(
            PodNetworkHolds(0b11).added_since(PodNetworkHolds(0b10)),
            PodNetworkHolds(0b01)
        );
    }

    fn report_fixture() -> (crate::fake::FakeApiServer, RequestContext, KubeletConfig) {
        let api = crate::fake::FakeApiServer::new(std::sync::Arc::new(crate::clock::SystemClock));
        let cfg = KubeletConfig::new("node-recovery");
        let ctx =
            RequestContext::new(rk_client_api::Identity::node(&cfg.node_name).expect("identity"));
        (api, ctx, cfg)
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_patch_remerges_a_concurrently_reported_volume() {
        use crate::fake::FakeVerb;
        let (api, ctx, cfg) = report_fixture();
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);
        let health = HealthSnapshot::default();
        let mut node = register_node(&api, &ctx, &cfg, health, now)
            .await
            .expect("register");
        let mut reporter = NodeStatusReporter::default();
        let first = AtomicBool::new(true);
        node.status.volumes_in_use = vec!["held".into()];
        let gets = api.count(FakeVerb::Get, "nodes");
        // As in unsynced recovery, retain everything seen in the live Node.
        // Another report lands after the initial GET and before our PATCH.
        let (outcome, reported) = reporter
            .sync_filtered(
                &api,
                &ctx,
                &cfg,
                health,
                now,
                &["new".to_owned()],
                |stored, out| {
                    if first.swap(false, Ordering::SeqCst) {
                        assert!(stored.is_empty());
                        api.force_update_status(&node).expect("concurrent update");
                    }
                    out.extend_from_slice(stored);
                },
                false,
            )
            .await
            .expect("sync");
        assert_eq!(outcome, NodeStatusOutcome::Updated);
        assert_eq!(reported, ["held", "new"]);
        let saved = api
            .get::<v1::Node>("", &cfg.node_name)
            .expect("stored node");
        assert_eq!(saved.status.volumes_in_use, reported);
        assert_eq!(api.count(FakeVerb::Get, "nodes") - gets, 2);
        assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_read_repairs_lost_report_even_when_local_inputs_match() {
        use crate::fake::FakeVerb;
        let (api, ctx, cfg) = report_fixture();
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);
        let health = HealthSnapshot::default();
        register_node(&api, &ctx, &cfg, health, now)
            .await
            .expect("register");
        let mut reporter = NodeStatusReporter::default();
        let desired = vec!["active".to_owned()];
        let (outcome, reported) = reporter
            .sync_volumes_in_use(&api, &ctx, &cfg, health, now, &desired, false)
            .await
            .expect("first");
        assert_eq!(outcome, NodeStatusOutcome::Updated);
        assert_eq!(reported, desired);
        let mut live = api
            .get::<v1::Node>("", &cfg.node_name)
            .expect("stored node");
        live.status.volumes_in_use.clear();
        api.force_update_status(&live).expect("another update");
        let (outcome, reported) = reporter
            .sync_volumes_in_use(&api, &ctx, &cfg, health, now, &desired, true)
            .await
            .expect("recovery");
        assert_eq!(reported, desired);
        assert_eq!(outcome, NodeStatusOutcome::Updated);
        let gets = api.count(FakeVerb::Get, "nodes");
        let patches = api.count(FakeVerb::PatchStatus, "nodes");
        for keep in [true, false] {
            let (outcome, reported) = reporter
                .sync_volumes_in_use(&api, &ctx, &cfg, health, now, &desired, keep)
                .await
                .expect("unchanged");
            assert_eq!(outcome, NodeStatusOutcome::Skipped);
            assert_eq!(reported, desired);
        }
        assert_eq!(
            api.count(FakeVerb::Get, "nodes") - gets,
            1,
            "only recovery reads the Node"
        );
        assert_eq!(api.count(FakeVerb::PatchStatus, "nodes"), patches);
    }

    #[test]
    fn merged_volumes_keep_stored_sorted_and_deduplicated() {
        let base = vec![
            "kubernetes.io/csi/driver^b".to_owned(),
            "kubernetes.io/csi/driver^a".to_owned(),
        ];
        let stored = vec![
            "kubernetes.io/csi/driver^c".to_owned(),
            "kubernetes.io/csi/driver^a".to_owned(),
        ];
        assert_eq!(
            merge_volumes_in_use(&base, &stored, |stored, out| {
                out.extend_from_slice(stored);
            }),
            vec![
                "kubernetes.io/csi/driver^a".to_owned(),
                "kubernetes.io/csi/driver^b".to_owned(),
                "kubernetes.io/csi/driver^c".to_owned(),
            ]
        );
        assert_eq!(
            merge_volumes_in_use(&base, &stored, |_, _| {}),
            vec![
                "kubernetes.io/csi/driver^a".to_owned(),
                "kubernetes.io/csi/driver^b".to_owned(),
            ]
        );
        assert_eq!(
            merge_volumes_in_use(&base, &stored, |stored, out| {
                out.extend(stored.iter().filter(|name| name.ends_with("^c")).cloned());
            }),
            vec![
                "kubernetes.io/csi/driver^a".to_owned(),
                "kubernetes.io/csi/driver^b".to_owned(),
                "kubernetes.io/csi/driver^c".to_owned(),
            ]
        );
    }

    #[test]
    fn monotonic_heartbeat_advances_on_same_second_restart() {
        let t10 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10);
        let t10_mid = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(10_750);
        let t11 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(11);
        let ready = HealthSnapshot {
            runtime_ready: true,
            network_ready: true,
            ..HealthSnapshot::default()
        };
        let conds = node_conditions(&[], ready, t10);
        // Same second -> advances by +1s to 11.
        assert_eq!(
            to_time(monotonic_heartbeat_time(&conds, t10_mid)).unix_seconds(),
            11
        );
        // Strictly later second -> keeps now (11).
        assert_eq!(
            to_time(monotonic_heartbeat_time(&conds, t11)).unix_seconds(),
            11
        );
        // Existing heartbeat already ahead (12 vs now=10) -> advances to 13.
        let conds_ahead = node_conditions(
            &[],
            ready,
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(12),
        );
        assert_eq!(
            to_time(monotonic_heartbeat_time(&conds_ahead, t10)).unix_seconds(),
            13
        );
    }

    #[test]
    fn node_features_follows_runtime_supplemental_groups_policy_capability() {
        let cfg = KubeletConfig::new("n1");
        let now = SystemTime::UNIX_EPOCH;
        let h = NodeHealth::default();
        let sgp = |n: &v1::Node| {
            n.status
                .features
                .as_deref()
                .and_then(|f| f.supplemental_groups_policy)
        };

        assert_eq!(build_node(&cfg, h.snapshot(), now).status.features, None);
        for want in [false, true] {
            h.set_supplemental_groups_policy(Some(want));
            assert_eq!(sgp(&build_node(&cfg, h.snapshot(), now)), Some(want));
        }

        let (cap, alloc) = node_resources(&cfg);
        let patch_str = |supported| {
            let snap = HealthSnapshot {
                supplemental_groups_policy: supported,
                ..HealthSnapshot::default()
            };
            let p = build_node_status_patch(
                &cfg,
                "1",
                &[],
                snap,
                now,
                &[],
                cap.clone(),
                alloc.clone(),
                &[],
                None,
            )
            .unwrap();
            String::from_utf8(p.bytes.to_vec()).unwrap()
        };
        assert!(patch_str(Some(false)).contains(r#""supplementalGroupsPolicy":false"#));
        assert!(patch_str(Some(true)).contains(r#""supplementalGroupsPolicy":true"#));
        assert!(!patch_str(None).contains("supplementalGroupsPolicy"));
    }
}
