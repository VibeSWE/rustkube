//! [`ServerConfig`]: everything `rustkube-server-single server --single-node`
//! accepts, with upstream-flavoured defaults.

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rk_controller_runtime::LeaderElectionConfig;
use rk_raft_store::ha::NodeId;

use crate::error::{ServerError, err_config};
use crate::ha_voter::{DEFAULT_CLUSTER_TOKEN, DEFAULT_RAFT_DNS_SUFFIX, HaVoterConfig, MAX_VOTERS};
use crate::store::KmsConfig;

/// Default `--bind-addr` (upstream `--secure-port=6443`, loopback only).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6443);
/// Default `--metrics-bind-addr` (HTTPS, same PKI and authn/authz as the API).
pub const DEFAULT_METRICS_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10260);
/// Default `--service-cidr` (upstream `--service-cluster-ip-range`).
pub const DEFAULT_SERVICE_CIDR: &str = "10.96.0.0/12";
/// Default `--pod-cidr` (`--cluster-cidr`).
pub const DEFAULT_POD_CIDR: &str = "10.244.0.0/16";
/// Default `--node-name`.
pub const DEFAULT_NODE_NAME: &str = "rustkube-node";
/// Default `--cluster-domain` (upstream kubelet `--cluster-domain`).
pub const DEFAULT_CLUSTER_DOMAIN: &str = "cluster.local";
/// Default `--resolv-conf` (upstream kubelet `--resolv-conf`).
pub const DEFAULT_RESOLV_CONF: &str = "/etc/resolv.conf";
/// Default `--data-dir`.
pub const DEFAULT_DATA_DIR: &str = "/var/lib/rustkube";
/// Default `rustkube-rt` API socket (`--runtime-socket`), aligned with
/// `rustkube-kubelet-rt`'s `RtRuntimeConfig::default()`.
pub const DEFAULT_RUNTIME_SOCKET: &str = "/run/rustkube/rt.sock";
/// Default maximum wait for kubelet health and Node `Ready=True` during startup.
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
/// The ClusterIP range `rk-apiserver`'s allocator serves
/// ([`rk_apiserver::alloc::DEFAULT_SERVICE_CIDR`]); `--service-cidr` must match
/// it so `default/kubernetes` and auto-allocated Services agree.
pub const APISERVER_SERVICE_RANGE: Ipv4Cidr = Ipv4Cidr {
    addr: rk_apiserver::alloc::DEFAULT_SERVICE_CIDR.0,
    prefix: rk_apiserver::alloc::DEFAULT_SERVICE_CIDR.1,
};

/// An IPv4 CIDR block (`10.96.0.0/12`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    /// Network address (host bits zero).
    pub addr: Ipv4Addr,
    /// Prefix length (`0..=32`).
    pub prefix: u8,
}

const _: () = assert!(core::mem::size_of::<Ipv4Cidr>() <= 8);

impl Ipv4Cidr {
    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    /// First usable host address (`network + 1`): the `kubernetes` Service
    /// ClusterIP for a service CIDR.
    #[must_use]
    pub fn first_host(self) -> Ipv4Addr {
        self.nth_host(1)
    }

    /// `offset`-th host address (`network + offset`), e.g. `+10` for `kube-dns`
    /// (`10.96.0.10` in `10.96.0.0/12`).
    #[must_use]
    pub fn nth_host(self, offset: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr).wrapping_add(offset))
    }

    /// `true` if `other` lies entirely inside `self`.
    #[must_use]
    pub fn contains_cidr(self, other: Self) -> bool {
        other.prefix >= self.prefix && (u32::from(other.addr) & self.mask()) == u32::from(self.addr)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = ServerError;

    fn from_str(s: &str) -> Result<Self, ServerError> {
        let (ip, bits) = s
            .split_once('/')
            .ok_or_else(|| err_config(format!("invalid CIDR {s:?}: missing '/<prefix>'")))?;
        let addr: Ipv4Addr = ip
            .parse()
            .map_err(|e| err_config(format!("invalid CIDR {s:?}: {e}")))?;
        let prefix: u8 = bits
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| err_config(format!("invalid CIDR {s:?}: prefix must be 0..=32")))?;
        let cidr = Self { addr, prefix };
        if u32::from(addr) & !cidr.mask() != 0 {
            return Err(err_config(format!(
                "invalid CIDR {s:?}: host bits set (did you mean {}/{prefix}?)",
                Ipv4Addr::from(u32::from(addr) & cidr.mask())
            )));
        }
        Ok(cidr)
    }
}

/// Where cluster state lives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageMode {
    /// `rk_raft_store::RaftStore` over `rk-wal` segments in `<data-dir>/store/wal`
    /// and checkpoints in `<data-dir>/store/checkpoints` (default).
    Durable,
    /// The same `RaftStore` state machine (`rk-mvcc-cacher`) over a volatile
    /// in-memory WAL ring and checkpoint store: nothing survives a restart.
    Ephemeral,
}

/// `rk-wal` durability mode for [`StorageMode::Durable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalSync {
    /// Run `rk-wal`'s start-up probe and use its pick (production default).
    Probe,
    /// Buffered writes + `fdatasync` per group commit (fast start-up, tests).
    Fdatasync,
}

/// WAL geometry and durability knobs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalTuning {
    /// Segment size in bytes (production: 64 MiB).
    pub segment_bytes: u64,
    /// Segments in the recycled ring.
    pub slots: u32,
    /// Sync mode.
    pub sync: WalSync,
    /// Permit a volatile filesystem (tmpfs) for the WAL (tests only).
    pub allow_volatile: bool,
}

impl Default for WalTuning {
    fn default() -> Self {
        Self {
            segment_bytes: rk_wal::DEFAULT_SEGMENT_LEN,
            slots: 4,
            sync: WalSync::Probe,
            allow_volatile: false,
        }
    }
}

/// Container runtime backing the in-process kubelet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeMode {
    /// `rustkube-kubelet-rt::RtPodRuntime` talking to a `rustkube-rt`
    /// supervisor on `socket`, with the `rustkube-oci` image service, host
    /// volumes and `rk-cni` networking (production).
    Rt {
        /// `rustkube-rt` API socket.
        socket: PathBuf,
    },
    /// Deterministic in-memory `rk_kubelet::fake` runtime, images, volumes and
    /// network: the full API path (scheduling, binding, status) is real, no
    /// process is started and no privilege is needed (CI, sandboxes).
    Fake,
}

/// Default `--cni-conf-dir` (upstream kubelet `--cni-conf-dir`).
pub const DEFAULT_CNI_CONF_DIR: &str = rk_cni::DEFAULT_CONF_DIR;
/// Default `--cni-bin-dir` (upstream kubelet `--cni-bin-dir`).
pub const DEFAULT_CNI_BIN_DIR: &str = "/opt/cni/bin";
/// Default `--rt-cgroup-parent` for a [`ManagedRuntime`] (`rustkube-rt`'s own default).
pub const DEFAULT_RT_CGROUP_PARENT: &str = "/sys/fs/cgroup/rustkube";

/// Where `rk-cni` finds network configs and plugin binaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CniSettings {
    /// Directory of `*.conflist` / `*.conf` / `*.json` network configs.
    pub conf_dir: PathBuf,
    /// Ordered plugin binary search path.
    pub bin_dirs: Vec<PathBuf>,
}

impl Default for CniSettings {
    fn default() -> Self {
        Self {
            conf_dir: PathBuf::from(DEFAULT_CNI_CONF_DIR),
            bin_dirs: vec![PathBuf::from(DEFAULT_CNI_BIN_DIR)],
        }
    }
}

/// `--spawn-runtime`: the server launches (and on shutdown stops) its own
/// `rustkube-anchor -- rustkube-rt` pair instead of connecting to an
/// externally supervised one, so one command brings up the whole node.
///
/// The anchor is started with `--socket <name>` (abstract `AF_UNIX`) and
/// `rustkube-rt --anchor <name> --run-dir <socket dir> --launch
/// <bin_dir>/rustkube-launch --log-root <data-dir>/logs --cgroup-parent
/// <cgroup_parent>/rk-managed-<pid>-<nonce>` (an instance-owned subtree, the
/// only cgroup the server ever kills or removes); `rustkube-rt` serves
/// `<socket dir>/rt.sock`. See [`crate::managed_rt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedRuntime {
    /// Directory holding `rustkube-anchor`, `rustkube-rt` and
    /// `rustkube-launch` (default: the directory of the running executable).
    pub bin_dir: Option<PathBuf>,
    /// Shared cgroup v2 parent under which the server creates its own
    /// `rk-managed-<pid>-<nonce>` subtree for `rustkube-rt`'s pod leaves
    /// (the parent itself and its other children are never touched).
    pub cgroup_parent: PathBuf,
}

impl Default for ManagedRuntime {
    fn default() -> Self {
        Self {
            bin_dir: None,
            cgroup_parent: PathBuf::from(DEFAULT_RT_CGROUP_PARENT),
        }
    }
}

/// Default HA Lease leader-election duration (`kube-controller-manager` / `kube-scheduler`).
pub const DEFAULT_HA_LEASE_DURATION: Duration = Duration::from_secs(15);
/// Default HA Lease renewal deadline (`< lease_duration`).
pub const DEFAULT_HA_RENEW_DEADLINE: Duration = Duration::from_secs(10);
/// Default HA Lease retry period (`retry_period * 1.2 < renew_deadline`).
pub const DEFAULT_HA_RETRY_PERIOD: Duration = Duration::from_secs(2);

/// 3-voter (1..=7) HA control-plane consensus & Lease leader-election settings
/// for `rustkube server --ha-cluster` / `server --node-id N --initial-cluster ...`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HaClusterConfig {
    /// This voter's 1-based Raft node ID (must be present in [`Self::initial_cluster`]).
    pub node_id: NodeId,
    /// Cluster identity token (`--cluster-id`); hashed into the 64-bit Raft cluster ID.
    pub cluster_token: String,
    /// Map of every voter ID to its Raft peer address as seen by this voter.
    pub initial_cluster: BTreeMap<NodeId, SocketAddr>,
    /// Peer mTLS listen address (`--raft-bind-addr`; defaults to own `--initial-cluster` entry).
    pub raft_bind_addr: Option<SocketAddr>,
    /// Raft peer mTLS directory (`--raft-tls-dir`; defaults to `--pki-dir` when it
    /// contains `ca.der`, else `<data-dir>/raft-tls`).
    pub raft_tls_dir: Option<PathBuf>,
    /// Raft peer certificate SAN suffix (`--raft-dns-suffix`).
    pub dns_suffix: String,
    /// Raft tick period (`--raft-tick-ms`; election timeout 10..20 ticks).
    pub tick: Duration,
    /// Chaos hook: durable WAL writes block while this file exists.
    pub fault_wal_stall_file: Option<PathBuf>,
    /// `coordination.k8s.io/v1` Lease duration for `kube-controller-manager` & `kube-scheduler`.
    pub lease_duration: Duration,
    /// Monotonic Lease renewal deadline (`< lease_duration`).
    pub renew_deadline: Duration,
    /// Interval between Lease acquire/renew attempts (`retry_period * 1.2 < renew_deadline`).
    pub retry_period: Duration,
}

impl Default for HaClusterConfig {
    fn default() -> Self {
        Self {
            node_id: 0,
            cluster_token: DEFAULT_CLUSTER_TOKEN.to_owned(),
            initial_cluster: BTreeMap::new(),
            raft_bind_addr: None,
            raft_tls_dir: None,
            dns_suffix: DEFAULT_RAFT_DNS_SUFFIX.to_owned(),
            tick: Duration::from_millis(100),
            fault_wal_stall_file: None,
            lease_duration: DEFAULT_HA_LEASE_DURATION,
            renew_deadline: DEFAULT_HA_RENEW_DEADLINE,
            retry_period: DEFAULT_HA_RETRY_PERIOD,
        }
    }
}

impl HaClusterConfig {
    /// Voter IDs in ascending order.
    #[must_use]
    pub fn voters(&self) -> Vec<NodeId> {
        self.initial_cluster.keys().copied().collect()
    }

    /// Converts into an [`HaVoterConfig`] for opening the durable `HaRaftStore`.
    #[must_use]
    pub fn to_voter_config(
        &self,
        data_dir: &Path,
        pki_dir: &Path,
        wal: WalTuning,
    ) -> HaVoterConfig {
        let tls_dir = self.raft_tls_dir.clone().or_else(|| {
            pki_dir
                .join("ca.der")
                .is_file()
                .then(|| pki_dir.to_path_buf())
        });
        HaVoterConfig {
            data_dir: data_dir.to_path_buf(),
            node_id: self.node_id,
            cluster_token: self.cluster_token.clone(),
            initial_cluster: self.initial_cluster.clone(),
            raft_bind_addr: self.raft_bind_addr,
            tls_dir,
            dns_suffix: self.dns_suffix.clone(),
            wal,
            tick: self.tick,
            fault_wal_stall_file: self.fault_wal_stall_file.clone(),
            ..HaVoterConfig::default()
        }
    }

    /// `coordination.k8s.io/v1` Lease leader-election config (`kube-system/<lease_name>`)
    /// with this cluster's `--leader-elect-*` timings.
    #[must_use]
    pub fn leader_election_config(
        &self,
        lease_name: &str,
        holder_identity: String,
    ) -> LeaderElectionConfig {
        LeaderElectionConfig::kube_system(lease_name, holder_identity).with_timings(
            self.lease_duration,
            self.renew_deadline,
            self.retry_period,
        )
    }

    /// Validates HA Raft consensus and Lease election parameters.
    ///
    /// # Errors
    /// [`crate::ErrorKind::Config`] naming the offending setting.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.initial_cluster.is_empty() || self.initial_cluster.len() > MAX_VOTERS {
            return Err(err_config(format!(
                "--initial-cluster needs 1..={MAX_VOTERS} voters"
            )));
        }
        if self.node_id == 0 || !self.initial_cluster.contains_key(&self.node_id) {
            return Err(err_config(format!(
                "--node-id {} is not a voter of --initial-cluster",
                self.node_id
            )));
        }
        if self.cluster_token.trim().is_empty() {
            return Err(err_config("--cluster-id must not be empty"));
        }
        if self.tick < Duration::from_millis(5) || self.tick > Duration::from_secs(1) {
            return Err(err_config("--raft-tick-ms must be within 5..=1000"));
        }
        if self.lease_duration < Duration::from_secs(1) {
            return Err(err_config(
                "--leader-elect-lease-duration-ms must be >= 1000",
            ));
        }
        if self.lease_duration.subsec_nanos() != 0 {
            return Err(err_config(format!(
                "--leader-elect-lease-duration-ms {} must be a whole number of seconds (a multiple of 1000: coordination.k8s.io/v1 leaseDurationSeconds is an integer)",
                self.lease_duration.as_millis()
            )));
        }
        if self.renew_deadline.is_zero() || self.renew_deadline >= self.lease_duration {
            return Err(err_config(
                "--leader-elect-renew-deadline-ms must be > 0 and < lease-duration",
            ));
        }
        if self.retry_period.is_zero() || self.retry_period * 6 >= self.renew_deadline * 5 {
            return Err(err_config(
                "--leader-elect-retry-period-ms must satisfy retry_period * 1.2 < renew_deadline",
            ));
        }
        // Apply the EXACT `rk_controller_runtime::LeaseElector` rules both HA
        // electors enforce at construction, so no accepted configuration can
        // later fail elector construction and silently disable controllers and
        // scheduling after `/readyz` flipped to ready.
        for lease in [
            crate::ha_server::CONTROLLER_MANAGER_LEASE_NAME,
            crate::ha_server::SCHEDULER_LEASE_NAME,
        ] {
            self.leader_election_config(lease, format!("node-{}-validate", self.node_id))
                .validate()
                .map_err(|e| {
                    err_config(format!(
                        "invalid --leader-elect-* settings for Lease kube-system/{lease}: {e}"
                    ))
                })?;
        }
        let dummy_voter = HaVoterConfig {
            node_id: self.node_id,
            cluster_token: self.cluster_token.clone(),
            initial_cluster: self.initial_cluster.clone(),
            raft_bind_addr: self.raft_bind_addr,
            dns_suffix: self.dns_suffix.clone(),
            tick: self.tick,
            ..HaVoterConfig::default()
        };
        dummy_voter.validate()
    }
}

/// Complete single-node or HA control-plane server configuration.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Root of PKI (`pki/`), store (`store/`), kubelet state and the default
    /// admin kubeconfig.
    pub data_dir: PathBuf,
    /// HTTPS listen address (`:0` picks an ephemeral port).
    pub bind_addr: SocketAddr,
    /// Host written into the admin kubeconfig `server:` URL (default: the
    /// bind IP, or `127.0.0.1` for an unspecified bind IP).
    pub advertise_host: Option<String>,
    /// HTTPS `/metrics` + health listener (`None` disables it).
    pub metrics_bind_addr: Option<SocketAddr>,
    /// Node name (`system:node:<node-name>` kubelet identity).
    pub node_name: String,
    /// Node `InternalIP`.
    pub node_ip: IpAddr,
    /// Storage backend.
    pub storage: StorageMode,
    /// WAL tuning ([`StorageMode::Durable`] only).
    pub wal: WalTuning,
    /// Admin kubeconfig path (default `<data-dir>/admin.kubeconfig`).
    pub kubeconfig_out: Option<PathBuf>,
    /// Service ClusterIP range (must lie inside [`APISERVER_SERVICE_RANGE`]).
    pub service_cidr: Ipv4Cidr,
    /// Pod network range assigned to the node (`spec.podCIDR`).
    pub pod_cidr: Ipv4Cidr,
    /// Cluster DNS IP (`kube-dns` Service ClusterIP) injected into `ClusterFirst`
    /// pods' `/etc/resolv.conf` (default: `service_cidr + 10`, e.g. `10.96.0.10`).
    pub cluster_dns: Option<IpAddr>,
    /// Cluster DNS domain suffix (default: `"cluster.local"`).
    pub cluster_domain: String,
    /// Node upstream `resolv.conf` path for `dnsPolicy: Default` pods.
    pub resolv_conf: PathBuf,
    /// Run the Phase-1 `rk-controller-manager` core controllers (`Deployment`,
    /// `ReplicaSet`, `EndpointSlice`, `Namespace`, `ServiceAccount`,
    /// `RootCaPublisher`, `GarbageCollector`) in-process.
    pub enable_controllers: bool,
    /// Run `rk-proxy` (`inet rustkube_proxy` nftables Service proxy) in-process
    /// when using [`RuntimeMode::Rt`].
    pub enable_proxy: bool,
    /// Kubelet container runtime.
    pub runtime: RuntimeMode,
    /// Optional JSON-lines audit log file (in addition to the in-memory ring).
    pub audit_log_path: Option<PathBuf>,
    /// In-memory audit ring capacity (most recent events).
    pub audit_capacity: usize,
    /// `automountServiceAccountToken` policy of bootstrapped / controller-created
    /// `default` ServiceAccounts. `true` by default (matching upstream Kubernetes
    /// v1.37.3 `pkg/controller/serviceaccount/serviceaccounts_controller.go`):
    /// leaves `automountServiceAccountToken` unset (`None`) so default pods mount
    /// the projected ServiceAccount token volume unless the pod opts out. Setting
    /// `false` writes `automountServiceAccountToken: false` as an explicit opt-out.
    pub automount_default_sa_token: bool,
    /// Maximum time startup waits for kubelet health and Node `Ready=True`
    /// (with `not-ready` taint cleared) before failing with a timeout error.
    pub startup_timeout: Duration,
    /// `rk-cni` config and plugin directories ([`RuntimeMode::Rt`] only).
    pub cni: CniSettings,
    /// Registry `host[:port]` entries pulled over plaintext HTTP
    /// (`--insecure-registry`, e.g. an air-gapped `127.0.0.1:5000`).
    pub insecure_registries: Vec<String>,
    /// `Some` when the server supervises its own `rustkube-anchor` +
    /// `rustkube-rt` (`--spawn-runtime`; [`RuntimeMode::Rt`] only).
    pub managed_runtime: Option<ManagedRuntime>,
    /// cgroup v2 parent of the runtime's `pod-<uid>` cgroups, set by the
    /// binary once `--spawn-runtime` created its owned subtree (never a CLI
    /// flag). Lets the kubelet stop a pod's processes through its cgroup
    /// when the node-owned runtime already died (offline teardown).
    pub rt_pod_cgroup_parent: Option<PathBuf>,
    /// The PINNED fd of [`Self::rt_pod_cgroup_parent`] (a `dup` of the
    /// owned subtree's identity-verified root fd): offline teardown opens
    /// `pod-<uid>` relative to it, never through the pathname.
    pub rt_pod_cgroup_root: Option<rustkube_kubelet_rt::PinnedDir>,
    /// Serve the built-in `local.csi.rustkube.io` CSI driver in-process for
    /// PVC-bound CSI volumes ([`RuntimeMode::Rt`] only; default on). Driver
    /// state lives under `<data-dir>/csi-local`, CSI targets under
    /// `<data-dir>/kubelet/csi`.
    pub local_csi: bool,
    /// `Some` admits remote `rustkube agent` worker nodes (`--bootstrap-token`).
    pub agent_join: Option<AgentJoin>,
    /// Enables anonymous requests to the secure API server port
    /// (`--anonymous-auth`, default `true`, matching upstream
    /// `kube-apiserver`). Requests without credentials authenticate as
    /// `system:anonymous` in group `system:unauthenticated` and are subject to
    /// RBAC (`system:public-info-viewer` grants `/healthz`, `/livez`,
    /// `/readyz`, `/version`; API resources remain `403 Forbidden`). Requests
    /// carrying invalid credentials (bad bearer token or invalid client
    /// certificate) still fail closed with `401 Unauthorized`.
    pub anonymous_auth: bool,
    /// Control-plane only mode (`--disable-agent`): runs API server, controllers,
    /// scheduler, bootstrap, and metrics/healthz while skipping the in-process
    /// kubelet, container runtime, CNI, `rk-proxy`, and local-node registration.
    pub disable_agent: bool,
    /// Explicit shared cluster PKI directory (`--pki-dir`; default `<data-dir>/pki`).
    /// Shared across all 3 HA voters so every voter serves HTTPS under the same
    /// cluster CA and verifies the same ServiceAccount signing key (`sa.key`).
    pub pki_dir: Option<PathBuf>,
    /// Optional `rk-crypto-kms` Secrets encryption-at-rest configuration.
    pub kms: Option<KmsConfig>,
    /// `Some` when running as a voter in a multi-voter HA control-plane cluster
    /// backed by `HaRaftStore` with Lease-fenced controllers and scheduler.
    pub ha: Option<HaClusterConfig>,
}

/// Default lifetime of kubelet client certificates issued to joined agents.
pub const DEFAULT_KUBELET_CERT_TTL: Duration = Duration::from_secs(24 * 3600);
/// Default age of a joined worker's `kube-node-lease` Lease after which it
/// is tainted `node.kubernetes.io/unreachable:NoSchedule` (upstream
/// `nodeLeaseDurationSeconds`).
pub const DEFAULT_NODE_LEASE_GRACE: Duration = Duration::from_secs(40);

/// Remote `rustkube agent` join settings: kubelet TLS bootstrap tokens
/// (`<id>.<secret>`, group `system:bootstrappers`), the in-process
/// `certificates.k8s.io/v1` approver + signer, the multi-node Node
/// authorizer, Lease-age readiness of joined workers, and an unpinned
/// scheduler.
///
/// `bootstrap_tokens` may be EMPTY (`--enable-agent-join`): enrollment is
/// then closed, yet every already joined node keeps renewing its client
/// certificate as itself (`selfnodeclient`) and stays confined by the Node
/// authorizer.
#[derive(Clone, Eq, PartialEq)]
pub struct AgentJoin {
    /// Accepted bootstrap tokens (secret: never printed by `Debug`).
    pub bootstrap_tokens: Vec<String>,
    /// Upper bound of issued kubelet certificate lifetimes (a CSR's
    /// `expirationSeconds` may only shorten it, never below 10 minutes).
    pub kubelet_cert_ttl: Duration,
    /// A joined worker whose Lease is older than this is tainted
    /// `unreachable:NoSchedule` (no new Pods) until it renews again.
    pub node_lease_grace: Duration,
}

impl Default for AgentJoin {
    fn default() -> Self {
        Self {
            bootstrap_tokens: Vec::new(),
            kubelet_cert_ttl: DEFAULT_KUBELET_CERT_TTL,
            node_lease_grace: DEFAULT_NODE_LEASE_GRACE,
        }
    }
}

impl core::fmt::Debug for AgentJoin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentJoin")
            .field("bootstrap_tokens", &self.bootstrap_tokens.len())
            .field("kubelet_cert_ttl", &self.kubelet_cert_ttl)
            .field("node_lease_grace", &self.node_lease_grace)
            .finish()
    }
}

impl ServerConfig {
    /// The in-process CSR approver / signer configuration of agent-join mode
    /// (`None` without `--enable-agent-join`). The control plane's own
    /// [`ServerConfig::node_name`] is RESERVED from the start, so a
    /// bootstrap token can never claim it, even before the local kubelet
    /// registers its `Node`.
    #[must_use]
    pub fn csr_controller_config(&self) -> Option<rk_controller_manager::csr::CsrControllerConfig> {
        let join = self.agent_join.as_ref()?;
        Some(rk_controller_manager::csr::CsrControllerConfig {
            max_duration: join.kubelet_cert_ttl,
            // Enrollment closed (`--enable-agent-join` without tokens): only
            // `selfnodeclient` renewals are approved.
            approve_bootstrap: !join.bootstrap_tokens.is_empty(),
            reserved_node_names: if self.disable_agent {
                Vec::new()
            } else {
                vec![self.node_name.clone()]
            },
            ..rk_controller_manager::csr::CsrControllerConfig::default()
        })
    }

    /// Defaults rooted at `data_dir`: durable store, `rustkube-rt` runtime.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            bind_addr: DEFAULT_BIND_ADDR,
            advertise_host: None,
            metrics_bind_addr: Some(DEFAULT_METRICS_BIND_ADDR),
            node_name: DEFAULT_NODE_NAME.to_owned(),
            node_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            storage: StorageMode::Durable,
            wal: WalTuning::default(),
            kubeconfig_out: None,
            service_cidr: Ipv4Cidr {
                addr: Ipv4Addr::new(10, 96, 0, 0),
                prefix: 12,
            },
            pod_cidr: Ipv4Cidr {
                addr: Ipv4Addr::new(10, 244, 0, 0),
                prefix: 16,
            },
            cluster_dns: None,
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_owned(),
            resolv_conf: PathBuf::from(DEFAULT_RESOLV_CONF),
            enable_controllers: true,
            enable_proxy: true,
            runtime: RuntimeMode::Rt {
                socket: PathBuf::from(DEFAULT_RUNTIME_SOCKET),
            },
            audit_log_path: None,
            audit_capacity: 16_384,
            automount_default_sa_token: true,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            cni: CniSettings::default(),
            insecure_registries: Vec::new(),
            managed_runtime: None,
            rt_pod_cgroup_parent: None,
            rt_pod_cgroup_root: None,
            local_csi: true,
            agent_join: None,
            anonymous_auth: true,
            disable_agent: false,
            pki_dir: None,
            kms: None,
            ha: None,
        }
    }

    /// Hermetic test profile: ephemeral port, fake runtime, small
    /// `fdatasync` WAL ring on a possibly-volatile filesystem, metrics on an
    /// ephemeral port.
    #[must_use]
    pub fn for_tests(data_dir: impl Into<PathBuf>) -> Self {
        let mut c = Self::new(data_dir);
        c.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        c.metrics_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        c.runtime = RuntimeMode::Fake;
        c.enable_controllers = false;
        c.enable_proxy = false;
        c.wal = WalTuning {
            segment_bytes: 4 << 20,
            slots: 4,
            sync: WalSync::Fdatasync,
            allow_volatile: true,
        };
        c.startup_timeout = Duration::from_secs(5);
        c
    }

    /// Admin kubeconfig path.
    #[must_use]
    pub fn kubeconfig_path(&self) -> PathBuf {
        self.kubeconfig_out
            .clone()
            .unwrap_or_else(|| self.data_dir.join("admin.kubeconfig"))
    }

    /// Cluster PKI directory (`--pki-dir`, or default `<data-dir>/pki`).
    #[must_use]
    pub fn pki_dir(&self) -> PathBuf {
        self.pki_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("pki"))
    }

    /// `<data-dir>/store`.
    #[must_use]
    pub fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }

    /// Host for the kubeconfig `server:` URL (bare IPv6 addresses are bracketed).
    #[must_use]
    pub fn advertise_host(&self) -> String {
        if let Some(h) = &self.advertise_host {
            let stripped = h.trim_start_matches('[').trim_end_matches(']');
            if let Ok(IpAddr::V6(v6)) = stripped.parse::<IpAddr>() {
                return format!("[{v6}]");
            }
            return h.clone();
        }
        match self.bind_addr.ip() {
            ip if ip.is_unspecified() => "127.0.0.1".to_owned(),
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        }
    }

    /// The `kubernetes` Service ClusterIP (first host of the service CIDR).
    #[must_use]
    pub fn kubernetes_service_ip(&self) -> Ipv4Addr {
        self.service_cidr.first_host()
    }

    /// The `kube-dns` ClusterIP injected into `ClusterFirst` pods'
    /// `/etc/resolv.conf` (`--cluster-dns`, or `service_cidr + 10` = `10.96.0.10`).
    #[must_use]
    pub fn cluster_dns_ip(&self) -> IpAddr {
        self.cluster_dns
            .unwrap_or_else(|| IpAddr::V4(self.service_cidr.nth_host(10)))
    }

    /// Non-loopback IPv4 endpoint address published in `Endpoints/default/kubernetes`
    /// and `EndpointSlice/default/kubernetes`, only when reachable on the bound
    /// listener:
    ///
    /// 1. Explicit `--advertise-host` if it parses as a usable IPv4 address.
    /// 2. Explicit `--bind-addr` if it is a specific usable IPv4 address.
    /// 3. `--node-ip` when `--bind-addr` is unspecified (`0.0.0.0` / `::`) and
    ///    `--node-ip` is a usable IPv4 address (never advertising an unreachable
    ///    `--node-ip` on a loopback-only listener).
    /// 4. Host primary non-loopback IPv4 interface address (default-route lookup,
    ///    matching upstream `utilnet.ChooseHostInterface`), **strictly** when
    ///    `--bind-addr` is the IPv4 wildcard `0.0.0.0` (which accepts IPv4 on
    ///    that interface). Loopback (`127.0.0.1`) and IPv6-only listeners never
    ///    fall back to host IPv4 discovery and instead return `None` so both
    ///    `Endpoints` and `EndpointSlice` stay empty rather than advertising an
    ///    unreachable backend.
    #[must_use]
    pub fn kubernetes_endpoint_ip(&self) -> Option<Ipv4Addr> {
        self.configured_kubernetes_endpoint_ip().or_else(|| {
            (self.bind_addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                .then(choose_host_ipv4)
                .flatten()
        })
    }

    /// Deterministic config-derived endpoint IP without inspecting host interfaces.
    #[must_use]
    fn configured_kubernetes_endpoint_ip(&self) -> Option<Ipv4Addr> {
        if let Some(host) = &self.advertise_host {
            let stripped = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = stripped.parse::<IpAddr>() {
                if let Some(v4) = usable_endpoint_ipv4(ip) {
                    return Some(v4);
                }
            }
        }
        let bind = self.bind_addr.ip();
        if bind.is_unspecified() {
            usable_endpoint_ipv4(self.node_ip)
        } else {
            usable_endpoint_ipv4(bind)
        }
    }

    /// Rejects configurations that can never work.
    ///
    /// # Errors
    /// [`ServerError`] naming the offending flag.
    pub fn validate(&self) -> Result<(), ServerError> {
        rk_client_api::Identity::node(&self.node_name)
            .map_err(|e| err_config(format!("--node-name {:?}: {e}", self.node_name)))?;
        if !is_dns1123_subdomain(&self.node_name) {
            return Err(err_config(format!(
                "--node-name {:?} is not a lowercase RFC 1123 subdomain",
                self.node_name
            )));
        }
        if self.service_cidr != APISERVER_SERVICE_RANGE {
            return Err(err_config(format!(
                "--service-cidr {} must match the apiserver ClusterIP allocator range {APISERVER_SERVICE_RANGE}",
                self.service_cidr
            )));
        }
        if self.startup_timeout.is_zero() {
            return Err(err_config("startup_timeout must be > 0"));
        }
        // Rendered verbatim into every pod's `/etc/resolv.conf` search line.
        if !rk_kubelet::dns::is_valid_dns_domain(&self.cluster_domain) {
            return Err(err_config(format!(
                "--cluster-domain {:?} is not a valid DNS domain",
                self.cluster_domain
            )));
        }
        if self.service_cidr.prefix >= 31 {
            return Err(err_config("--service-cidr must hold at least two hosts"));
        }
        if self.pod_cidr.prefix > 30 {
            return Err(err_config("--pod-cidr is too small"));
        }
        if self.audit_capacity == 0 {
            return Err(err_config("--audit-capacity must be >= 1"));
        }
        if self.managed_runtime.is_some() && self.runtime == RuntimeMode::Fake {
            return Err(err_config(
                "--spawn-runtime cannot be combined with --fake-runtime",
            ));
        }
        if self.disable_agent && self.managed_runtime.is_some() {
            return Err(err_config(
                "--disable-agent cannot be combined with --spawn-runtime",
            ));
        }
        if let Some(kms) = &self.kms {
            kms.validate()?;
        }
        if let Some(ha) = &self.ha {
            if self.storage == StorageMode::Ephemeral {
                return Err(err_config("HA control-plane mode cannot use --ephemeral"));
            }
            if !self.disable_agent {
                return Err(err_config(
                    "HA control-plane mode (--ha-cluster / --node-id + --initial-cluster) requires --disable-agent: HA voters never run an in-process kubelet; worker nodes join via `rustkube agent` (--bootstrap-token / --enable-agent-join)",
                ));
            }
            ha.validate()?;
        }
        if self.cni.bin_dirs.is_empty() {
            return Err(err_config("at least one --cni-bin-dir is required"));
        }
        if let Some(bad) = self
            .insecure_registries
            .iter()
            .find(|r| r.is_empty() || r.contains(['/', ' ', '@']))
        {
            return Err(err_config(format!(
                "--insecure-registry {bad:?} must be a bare host[:port]"
            )));
        }
        if let Some(join) = &self.agent_join {
            if join.node_lease_grace < Duration::from_secs(1) {
                return Err(err_config("agent join node lease grace must be >= 1s"));
            }
            if join.kubelet_cert_ttl < Duration::from_secs(600) {
                return Err(err_config("--kubelet-cert-ttl-secs must be >= 600"));
            }
        }
        if self.wal.slots < 2 || self.wal.segment_bytes < (1 << 20) {
            return Err(err_config(
                "WAL ring needs >= 2 segments of >= 1 MiB (--wal-segment-mib)",
            ));
        }
        Ok(())
    }
}

/// Returns `Some(v4)` when `ip` is a valid non-special IPv4 endpoint address
/// (accepted by upstream `ValidateEndpointIP`: not unspecified, loopback,
/// link-local, or link-local multicast).
#[must_use]
fn usable_endpoint_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4)
            if !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast() =>
        {
            Some(v4)
        }
        _ => None,
    }
}

/// Resolves the host's primary non-loopback IPv4 address without sending any
/// packets, matching upstream `k8s.io/apimachinery/pkg/util/net.ChooseHostInterface`.
#[must_use]
fn choose_host_ipv4() -> Option<Ipv4Addr> {
    // Kernel route lookup via UDP connect() (sends no packets).
    if let Ok(sock) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        if sock.connect((Ipv4Addr::new(192, 0, 2, 1), 80)).is_ok() {
            if let Ok(local) = sock.local_addr() {
                if let Some(v4) = usable_endpoint_ipv4(local.ip()) {
                    return Some(v4);
                }
            }
        }
    }
    // Air-gapped Linux fallback (no default route): scan local /32 host entries
    // in `/proc/net/fib_trie` for the first usable non-loopback IPv4 address.
    #[cfg(target_os = "linux")]
    if let Ok(fib) = std::fs::read_to_string("/proc/net/fib_trie") {
        let mut prev_ip: Option<Ipv4Addr> = None;
        for line in fib.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("/32 host LOCAL") {
                if let Some(v4) = prev_ip
                    .take()
                    .and_then(|ip| usable_endpoint_ipv4(IpAddr::V4(ip)))
                {
                    return Some(v4);
                }
            } else {
                prev_ip = trimmed
                    .trim_start_matches(|c: char| !c.is_ascii_digit())
                    .parse::<Ipv4Addr>()
                    .ok();
            }
        }
    }
    None
}

/// RFC 1123 subdomain (Kubernetes object names).
#[must_use]
pub fn is_dns1123_subdomain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b.first().is_some_and(u8::is_ascii_alphanumeric)
                && b.last().is_some_and(u8::is_ascii_alphanumeric)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parse_and_first_host() {
        let c: Ipv4Cidr = "10.96.0.0/12".parse().unwrap();
        assert_eq!(c.first_host(), Ipv4Addr::new(10, 96, 0, 1));
        assert!(APISERVER_SERVICE_RANGE.contains_cidr(c));
        let inner: Ipv4Cidr = "10.100.0.0/16".parse().unwrap();
        assert!(APISERVER_SERVICE_RANGE.contains_cidr(inner));
        let outside: Ipv4Cidr = "192.168.0.0/16".parse().unwrap();
        assert!(!APISERVER_SERVICE_RANGE.contains_cidr(outside));
        assert!("10.96.0.1/12".parse::<Ipv4Cidr>().is_err());
        assert!("10.96.0.0".parse::<Ipv4Cidr>().is_err());
        assert!("10.96.0.0/33".parse::<Ipv4Cidr>().is_err());
    }

    #[test]
    fn validate_rejects_bad_flags() {
        let mut c = ServerConfig::for_tests("/tmp/x");
        assert!(c.validate().is_ok());
        c.node_name = "Bad_Node".into();
        assert!(c.validate().is_err());
        c.node_name = "n1".into();
        c.service_cidr = "192.168.0.0/16".parse().unwrap();
        assert!(c.validate().is_err());
        // Sub-range of 10.96.0.0/12 must also be rejected because rk-apiserver's
        // allocator is fixed to 10.96.0.0/12.
        c.service_cidr = "10.100.0.0/16".parse().unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn kubernetes_endpoint_ip_requires_a_reachable_listener() {
        let mut c = ServerConfig::new("/d");
        c.node_ip = "192.0.2.10".parse().unwrap();
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        assert_eq!(
            c.configured_kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        assert_eq!(
            c.kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        c.bind_addr = "[::]:6443".parse().unwrap();
        assert_eq!(
            c.configured_kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        // Loopback-only listener: neither `--node-ip` nor host IPv4 discovery is advertised.
        c.bind_addr = "127.0.0.1:6443".parse().unwrap();
        assert_eq!(c.configured_kubernetes_endpoint_ip(), None);
        assert_eq!(c.kubernetes_endpoint_ip(), None);
        // Explicit usable advertise-host wins (like upstream --advertise-address).
        c.advertise_host = Some("203.0.113.5".to_owned());
        assert_eq!(
            c.kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(203, 0, 113, 5))
        );
        c.advertise_host = None;
        // Specific listener address: advertise exactly that.
        c.bind_addr = "198.51.100.7:6443".parse().unwrap();
        assert_eq!(
            c.kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(198, 51, 100, 7))
        );
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        c.node_ip = "127.0.0.1".parse().unwrap();
        assert_eq!(c.configured_kubernetes_endpoint_ip(), None);
    }

    #[test]
    fn kubernetes_endpoint_ip_loopback_and_ipv6_never_advertise_host_ipv4() {
        let host_ipv4 = choose_host_ipv4();
        let mut c = ServerConfig::new("/d");
        c.node_ip = "127.0.0.1".parse().unwrap();
        c.advertise_host = None;

        // Default loopback bind must NEVER fall back to the host's non-loopback IPv4.
        c.bind_addr = "127.0.0.1:6443".parse().unwrap();
        assert_eq!(c.kubernetes_endpoint_ip(), None);
        if let Some(ip) = host_ipv4 {
            assert_ne!(c.kubernetes_endpoint_ip(), Some(ip));
        }

        // Loopback bind + loopback advertise-host also has no reachable non-loopback IPv4.
        c.advertise_host = Some("127.0.0.1".to_owned());
        assert_eq!(c.kubernetes_endpoint_ip(), None);
        c.advertise_host = None;

        // Specific IPv6-only binds must NEVER fall back to the host's IPv4 address.
        c.bind_addr = "[::1]:6443".parse().unwrap();
        assert_eq!(c.kubernetes_endpoint_ip(), None);
        c.bind_addr = "[2001:db8::1]:6443".parse().unwrap();
        assert_eq!(c.kubernetes_endpoint_ip(), None);

        // IPv6 wildcard bind without an explicit IPv4 node_ip must NOT fall back to IPv4 discovery.
        c.bind_addr = "[::]:6443".parse().unwrap();
        assert_eq!(c.kubernetes_endpoint_ip(), None);

        // IPv4 wildcard bind accepts IPv4 on every host interface -> host IPv4 discovery allowed.
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        assert_eq!(c.kubernetes_endpoint_ip(), host_ipv4);
    }

    fn ha_test_config() -> ServerConfig {
        let mut c = ServerConfig::for_tests("/tmp/x");
        c.disable_agent = true;
        let mut ha = HaClusterConfig {
            node_id: 1,
            ..HaClusterConfig::default()
        };
        for id in 1..=3u64 {
            let port = 7100 + u16::try_from(id).unwrap();
            ha.initial_cluster
                .insert(id, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
        c.ha = Some(ha);
        c
    }

    #[test]
    fn ha_mode_requires_disable_agent_before_startup() {
        let mut c = ha_test_config();
        assert!(c.validate().is_ok());
        c.disable_agent = false;
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("--disable-agent"), "{err}");
        assert!(err.contains("rustkube agent"), "{err}");
    }

    #[test]
    fn ha_lease_timings_follow_lease_elector_rules_before_startup() {
        let mut c = ha_test_config();
        let set = |c: &mut ServerConfig, lease: u64, renew: u64, retry: u64| {
            let ha = c.ha.as_mut().unwrap();
            ha.lease_duration = Duration::from_millis(lease);
            ha.renew_deadline = Duration::from_millis(renew);
            ha.retry_period = Duration::from_millis(retry);
        };
        // Defaults and the release-gate timings are accepted.
        set(&mut c, 15_000, 10_000, 2_000);
        assert!(c.validate().is_ok());
        set(&mut c, 2_000, 1_500, 400);
        assert!(c.validate().is_ok());
        // `--leader-elect-lease-duration-ms 15500` with default renewal settings:
        // both electors reject fractional seconds, so validation must fail first.
        set(&mut c, 15_500, 10_000, 2_000);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("whole number of seconds"), "{err}");
        // Every accepted config constructs both electors with the exact same rules.
        for (lease, renew, retry) in [(1_000, 999, 1), (3_000, 2_000, 500), (60_000, 1, 1)] {
            set(&mut c, lease, renew, retry);
            let ours = c.validate().is_ok();
            let ha = c.ha.as_ref().unwrap();
            let elector = ha
                .leader_election_config(crate::ha_server::SCHEDULER_LEASE_NAME, "h".to_owned())
                .validate()
                .is_ok();
            assert!(
                !ours || elector,
                "accepted {lease}/{renew}/{retry} rejected by elector"
            );
        }
        set(&mut c, 2_000, 2_000, 400);
        assert!(c.validate().is_err());
        set(&mut c, 2_000, 1_000, 900);
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_bad_cluster_domain() {
        let mut c = ServerConfig::for_tests("/tmp/x");
        for ok in ["cluster.local", "k8s.example.", "corp_x.internal"] {
            c.cluster_domain = ok.into();
            assert!(c.validate().is_ok(), "{ok}");
        }
        for bad in [
            "",
            "cluster.local\nnameserver 6.6.6.6",
            "a b",
            "-x.local",
            "a..b",
        ] {
            c.cluster_domain = bad.into();
            assert!(c.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn advertise_host_defaults_and_ipv6_bracketing() {
        let mut c = ServerConfig::new("/d");
        assert_eq!(c.advertise_host(), "127.0.0.1");
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        assert_eq!(c.advertise_host(), "127.0.0.1");
        c.bind_addr = "[::1]:6443".parse().unwrap();
        assert_eq!(c.advertise_host(), "[::1]");
        c.advertise_host = Some("::1".into());
        assert_eq!(c.advertise_host(), "[::1]");
        c.advertise_host = Some("[2001:db8::1]".into());
        assert_eq!(c.advertise_host(), "[2001:db8::1]");
        c.advertise_host = Some("2001:db8::2".into());
        assert_eq!(c.advertise_host(), "[2001:db8::2]");
        c.advertise_host = Some("api.example.test".into());
        assert_eq!(c.advertise_host(), "api.example.test");
    }
}
