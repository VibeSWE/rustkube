//! [`ServerConfig`]: everything `rustkube-server-single server --single-node`
//! accepts, with upstream-flavoured defaults.

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_controller_runtime::LeaderElectionConfig;
use rk_raft_store::ha::NodeId;

use crate::error::{ServerError, err_config};
use crate::ha_voter::{DEFAULT_CLUSTER_TOKEN, DEFAULT_RAFT_DNS_SUFFIX, HaVoterConfig, MAX_VOTERS};
use crate::redact::{redact_value, scrub};
use crate::store::KmsConfig;
pub use rustkube_server_base::runtime::{DEFAULT_RT_CGROUP_PARENT, ManagedRuntime, RuntimeMode};

/// Default `--bind-addr` (upstream `--secure-port=6443`, loopback only).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6443);
/// Default `--metrics-bind-addr` (HTTPS, same PKI and authn/authz as the API).
pub const DEFAULT_METRICS_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10260);
/// Default `--healthz-port` on a real node (upstream kubelet `healthzPort`,
/// loopback `127.0.0.1` only).
pub const DEFAULT_HEALTHZ_PORT: u16 = rk_kubelet::config::defaults::HEALTHZ_PORT;
/// Default `--service-cidr` (upstream `--service-cluster-ip-range`).
pub const DEFAULT_SERVICE_CIDR: &str = "10.96.0.0/12";
/// Default `--service-node-port-range`.
pub const DEFAULT_SERVICE_NODE_PORT_RANGE: &str = "30000-32767";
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
/// Default `--compaction-interval` (upstream `kube-apiserver` default: `5m`).
pub const DEFAULT_COMPACTION_INTERVAL: Duration = rk_apiserver::DEFAULT_COMPACTION_INTERVAL;
/// Default `--compaction-retention` (upstream `etcd` / `kube-apiserver` retention: `5m`).
pub const DEFAULT_COMPACTION_RETENTION: Duration = rk_apiserver::DEFAULT_COMPACTION_RETENTION;
/// Default `--event-ttl` (upstream `kube-apiserver` default: `1h`).
pub const DEFAULT_EVENT_TTL: Duration = rk_apiserver::DEFAULT_EVENT_TTL;
/// Maximum supported `--event-ttl` (`u32::MAX` seconds, matching storage TTL encoding).
pub const MAX_EVENT_TTL: Duration = Duration::from_secs(u32::MAX as u64);
/// Default ClusterIP range (`10.96.0.0/12`, matching
/// [`rk_apiserver::alloc::DEFAULT_SERVICE_CIDR`]).
pub const APISERVER_SERVICE_RANGE: Ipv4Cidr = Ipv4Cidr {
    addr: rk_apiserver::alloc::DEFAULT_SERVICE_CIDR.0,
    prefix: rk_apiserver::alloc::DEFAULT_SERVICE_CIDR.1,
};

pub use rustkube_server_base::Ipv4Cidr;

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

/// Default `--cri-staging-root` ([`RuntimeMode::Cri`]).
#[cfg(feature = "cri")]
pub const DEFAULT_CRI_STAGING_ROOT: &str = rustkube_cri_client::runtime::DEFAULT_STAGING_ROOT;

/// Default `--cni-conf-dir` (upstream kubelet `--cni-conf-dir`).
pub const DEFAULT_CNI_CONF_DIR: &str = rk_cni::DEFAULT_CONF_DIR;
/// Default `--cni-bin-dir` (upstream kubelet `--cni-bin-dir`).
pub const DEFAULT_CNI_BIN_DIR: &str = "/opt/cni/bin";

/// Where `rk-cni` finds network configs and plugin binaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CniSettings {
    /// Directory of `*.conflist` / `*.conf` / `*.json` network configs.
    pub conf_dir: PathBuf,
    /// Ordered plugin binary search path.
    pub bin_dirs: Vec<PathBuf>,
    /// Write and use [`crate::default_cni`]'s config when `conf_dir` has none
    /// (cleared by an explicit `--cni-conf-dir` or `--no-default-cni`).
    pub default_config: bool,
}

impl Default for CniSettings {
    fn default() -> Self {
        Self {
            conf_dir: PathBuf::from(DEFAULT_CNI_CONF_DIR),
            bin_dirs: vec![PathBuf::from(DEFAULT_CNI_BIN_DIR)],
            default_config: true,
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
    /// Raft tick period (`--raft-tick-ms`).
    pub tick: Duration,
    /// Base Raft election timeout in ticks (`--raft-election-ticks`, randomized up to
    /// twice that; default [`crate::ha_voter::DEFAULT_HA_ELECTION_TICKS`]).
    pub election_ticks: u32,
    /// Chaos hook: durable WAL writes block while this file exists.
    pub fault_wal_stall_file: Option<PathBuf>,
    /// Chaos hook (`--fault-rbac-publish-delay-ms`): the live RBAC syncer publishes
    /// each snapshot after its first only this long after loading it — a voter whose
    /// policy publisher lags its own apply stream (the F-042 negative test).
    pub fault_rbac_publish_delay: Option<Duration>,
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
            election_ticks: crate::ha_voter::DEFAULT_HA_ELECTION_TICKS,
            fault_wal_stall_file: None,
            fault_rbac_publish_delay: None,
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
            election_ticks: self.election_ticks,
            fault_wal_stall_file: self.fault_wal_stall_file.clone(),
            // Every control-plane voter accepts writes (forwarded to the leader).
            forward_writes: true,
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
        crate::ha_voter::validate_election_ticks(self.election_ticks)?;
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
            election_ticks: self.election_ticks,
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
    /// Serve the public, embedded HTML app at `/console/` on the API listener.
    /// Off by default even in a `console` build. Set `--enable-console` or
    /// `enable-console: true` in YAML. API requests still require normal access.
    #[cfg(feature = "console")]
    pub enable_console: bool,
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
    /// Primary IPv4 Service ClusterIP range (`--service-cidr` /
    /// `--service-cluster-ip-range`, validated per upstream
    /// `pkg/controlplane/apiserver/options/options.go:364-384`).
    pub service_cidr: Ipv4Cidr,
    /// Optional secondary IPv6 Service ClusterIP range for dual-stack
    /// `--service-cidr <v4>,<v6>` (upstream
    /// `cmd/kube-apiserver/app/options/validation.go:36-84`).
    pub secondary_service_cidr: Option<rk_apiserver::alloc::IpCidr>,
    /// Inclusive Service NodePort range (`--service-node-port-range`, default
    /// `30000-32767`, upstream `cmd/kube-apiserver/app/options/options.go:127`).
    pub service_node_port_range: rk_apiserver::alloc::NodePortRange,
    /// Cluster pod network (`--pod-cidr`): each Node gets one
    /// [`Self::node_cidr_mask`] block of it as `spec.podCIDR`
    /// ([`crate::node_ipam`]).
    pub pod_cidr: Ipv4Cidr,
    /// Per-Node pod CIDR prefix (`--node-cidr-mask-size`; `None`:
    /// [`crate::node_ipam::NodeCidrPolicy::default_mask`], `/24`).
    pub node_cidr_mask_size: Option<u8>,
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
    /// Create the built-in CoreDNS add-on (`crate::coredns`) when absent
    /// (`--no-coredns` clears it; needs the controllers and either the
    /// in-process agent or joining workers: HA voters / agent join).
    pub coredns: bool,
    /// Cluster DNS serving mode (`--dns-mode`): stock `kube-system/coredns`
    /// pod add-on (default) or in-process `rk-dns-wire` server fed by shared
    /// `Service` and `EndpointSlice` informers.
    pub dns_mode: crate::dns::DnsMode,
    /// Optional explicit UDP/TCP bind address for [`crate::dns::DnsMode::InProcess`]
    /// (`--in-process-dns-bind`; defaults to `(<cluster-dns-ip>, 53)`).
    pub in_process_dns_bind: Option<SocketAddr>,
    /// Transport the in-process HPA controller reads the metrics APIs
    /// through (`None`: authenticated mTLS HTTPS against the server's own
    /// API listener as `system:rk-controller-manager`, so aggregated
    /// `metrics.k8s.io`, `custom.metrics.k8s.io` and
    /// `external.metrics.k8s.io` `APIService`s are reachable). Tests may
    /// override it with an in-memory [`MetricsFetch`].
    pub hpa_metrics: Option<rk_controller_manager::podautoscaler::metrics::MetricsFetch>,
    /// Run `rk-proxy` (`inet rustkube_proxy` nftables Service proxy) in-process
    /// with a real node runtime (any [`RuntimeMode`] but `Fake`).
    pub enable_proxy: bool,
    /// Serve the built-in `metrics.k8s.io/v1beta1` (`NodeMetrics` /
    /// `PodMetrics` of the local node, [`crate::node_metrics`]). Default
    /// **on** (`kubectl top` works out of the box); `--no-metrics-api` (or
    /// `--disable metrics-api`, or `no-metrics-api: true` in the YAML
    /// config) turns it off, `--enable-metrics-api` is the accepted no-op
    /// default (last wins).
    ///
    /// The built-in is registered as the local automanaged `onstart`
    /// `v1beta1.metrics.k8s.io` APIService and always steps aside for an
    /// external one (metrics-server, e.g. a cluster migrated from K3s): a
    /// create of a `spec.service` APIService atomically replaces the local
    /// one, a stored external one is never taken back, and deleting it hands
    /// the group back to the built-in on the next aggregation pass
    /// (`rk_apiserver::aggregation`). Off, the group is absent from
    /// discovery / OpenAPI and a local `onstart` one left by an earlier run
    /// is pruned at startup.
    pub enable_metrics_api: bool,
    /// `rk-proxy` dataplane mode (`--proxy-mode`): nftables-only (default) or
    /// `hybrid` (cgroup socket-LB fast path on top of nftables, degrading to
    /// nftables-only when BPF is unavailable).
    pub proxy_mode: rk_proxy::ProxyMode,
    /// NetworkPolicy enforcement (`--network-policy`): `native` (built-in
    /// nftables, see [`crate::netpol_addon`]; the default) or `off` (an external
    /// CNI enforces, and a table left by a native run is removed). Under
    /// `native` the node-wide read grant
    /// ([`crate::authz::network_policy_agent_cluster_role_binding`], F-085) is
    /// reconciled on every start, like upstream's auto-updated bootstrap roles
    /// (`autoupdate: "false"` opts an object out); the supported way to drop
    /// that privilege widening is `--network-policy=off` (an external CNI
    /// enforces), which removes it. The YAML `--config` key (usability
    /// step 3) is the flag name, `network-policy`.
    pub network_policy: rk_proxy::NetworkPolicyMode,
    /// Service load balancers (`--lb-mode`, `--lb-pool`, `--lb-interface`,
    /// `--lb-failover-timeout`, `--lb-avoid-buggy-ips`; [`crate::lb`]).
    pub lb: crate::lb::LbSettings,
    /// bpffs root under which `hybrid` mode pins socket-LB reverse
    /// translation (default [`rk_proxy::rk_proxy_ebpf::DEFAULT_PIN_ROOT`],
    /// `/sys/fs/bpf/rustkube-proxy`; `--proxy-bpf-pin-root`). The node's pin
    /// directory is [`Self::socket_lb_pin_dir`]; the managed runtime
    /// releases the `cg-<id>` pins of every cgroup it retires (R3 P1-3).
    pub proxy_bpf_pin_root: PathBuf,
    /// Kubelet container runtime.
    pub runtime: RuntimeMode,
    /// Optional audit log file (in addition to the in-memory ring, if any).
    /// Writes RustKube's native JSON-lines audit schema
    /// (`AuditRecord::to_json_line`), not Kubernetes `audit.k8s.io/v1` `Event`.
    pub audit_log_path: Option<PathBuf>,
    /// In-memory audit ring capacity (most recent events) when
    /// [`Self::audit_ring`] is on.
    pub audit_capacity: usize,
    /// Keep the most recent [`Self::audit_capacity`] audit records in memory
    /// for `ServerHandle::audit()`. Off by default: nothing in the shipped
    /// server reads the ring, and with neither the ring nor
    /// [`Self::audit_log_path`] the per-request audit capture is skipped
    /// (request metrics are still recorded). An explicit `--audit-capacity`
    /// and [`Self::for_tests`] turn it on.
    pub audit_ring: bool,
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
    /// Default pod network backend between nodes (`--pod-network-backend`,
    /// `--vxlan-*`; [`crate::pod_overlay`]). Boxed: futures that own a
    /// `ServerConfig` stay under the `large_futures` limit.
    pub pod_overlay: Box<crate::pod_overlay::PodNetworkSettings>,
    /// Loopback registry `host:port` entries pulled over plaintext HTTP
    /// (`--insecure-registry`, e.g. an air-gapped `127.0.0.1:5000`).
    pub insecure_registries: Vec<String>,
    /// Device-plugin directory (`--device-plugin-dir`; `None`: no device
    /// plugins). The built-in runtime's kubelet serves `kubelet.sock` there
    /// while the runtime can create device nodes (F-300).
    pub device_plugin_dir: Option<PathBuf>,
    /// Node-pressure eviction thresholds and timing (`--eviction-*`).
    pub eviction: rk_kubelet::eviction::EvictionConfig,
    /// Graceful node shutdown (`--shutdown-grace-period*`). Default ON
    /// ([`rk_kubelet::node_shutdown::DEFAULT_GRACE_PERIOD`], a third
    /// reserved for critical pods), unlike upstream's off: a server stop only DETACHES from its
    /// runtime, so without it a host reboot would leave every pod to
    /// systemd's final SIGKILL sweep (no preStop hooks, no graceful exit,
    /// stale `Running` statuses). Armed only where systemd-logind is
    /// reachable (off with a log line otherwise) and only for a real
    /// runtime; only a logind `PrepareForShutdown(true)` triggers it.
    pub node_shutdown: rk_kubelet::node_shutdown::NodeShutdownConfig,
    /// `Some` when the server supervises its own `rustkube-anchor` +
    /// `rustkube-rt` (`--spawn-runtime`; [`RuntimeMode::Rt`] only).
    pub managed_runtime: Option<ManagedRuntime>,
    /// cgroup v2 parent of the runtime's `pod-<uid>` cgroups, set by the
    /// binary once `--spawn-runtime` created its owned subtree (never a CLI
    /// flag). Lets the kubelet stop a pod's processes through its cgroup
    /// when the node-owned runtime already died (offline teardown).
    pub rt_pod_cgroup_parent: Option<PathBuf>,
    /// `--rt-cgroup-parent` of an EXTERNALLY supervised `rustkube-rt`
    /// (`--runtime-socket` without `--spawn-runtime`): the `--cgroup-parent`
    /// that runtime was started with, i.e. the directory holding its
    /// `pod-<uid>` cgroups. Only read by the built-in `metrics.k8s.io`
    /// ([`crate::node_metrics::usage_mode`]) to find container counters;
    /// `None` means `rustkube-rt`'s default [`DEFAULT_RT_CGROUP_PARENT`].
    pub external_rt_cgroup_parent: Option<PathBuf>,
    /// The PINNED fd of [`Self::rt_pod_cgroup_parent`] (a `dup` of the
    /// owned subtree's identity-verified root fd): offline teardown opens
    /// `pod-<uid>` relative to it, never through the pathname.
    pub rt_pod_cgroup_root: Option<rustkube_kubelet_rt::PinnedDir>,
    /// Serve the built-in `local.csi.rustkube.io` CSI driver in-process for
    /// PVC-bound CSI volumes ([`RuntimeMode::Rt`] only; default on). Driver
    /// state lives under `<data-dir>/csi-local`, CSI targets under
    /// `<data-dir>/kubelet/csi`.
    pub local_csi: bool,
    /// K3s local-path storage root guarded by [`crate::csi::LocalCsi::open`];
    /// defaults to [`crate::csi::K3S_LOCAL_PATH_STORAGE_ROOT`] in production
    /// and is overridden only by tests.
    #[doc(hidden)]
    pub k3s_storage_root: PathBuf,
    /// Opt in to adopting the host K3s `local-path-provisioner` storage root
    /// (`/var/lib/rancher/k3s/storage`) into the built-in
    /// `local.csi.rustkube.io` driver (`--adopt-k3s-local-path`, default
    /// `false`).
    ///
    /// Off by default: when unset, `LocalCsi::open` fails closed whenever the
    /// K3s storage root exists on the host (D-7g) and never scans or writes
    /// `VolumeRecord`s for live K3s storage directories.
    ///
    /// Enabling this flag deliberately lifts the D-7g absence guard ONLY when
    /// the startup adoption fence passes (`check_startup_csi_preflight`), with:
    /// 1. `adopted_delete_policy = Retain` (never deletes adopted dirs);
    /// 2. Per-PV `persistentVolumeReclaimPolicy: Retain` enforcement on both
    ///    `migrate_pv` and the kubelet claim path (and `rustkube migrate
    ///    import-snapshot --precheck` reporting every failing PV);
    /// 3. Per-volume live ownership handoff consent derived from the PV's
    ///    current `local.csi.rustkube.io/ownership-handoff: "true"` annotation;
    /// 4. Offline `rustkube-server-single preflight` and
    ///    `csi-clear-stale-publication` recovery for upgrading nodes with
    ///    outstanding or stale adopted publications.
    pub adopt_k3s_local_path: bool,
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
    /// Port of the node's kubelet HTTPS endpoint on [`Self::node_ip`]
    /// (`--kubelet-port`; serves container logs, exec, attach, port-forward
    /// and `nodes/proxy` to the API server, see `node_proxy`). `0` (default)
    /// binds an ephemeral port; either way the port actually bound is
    /// published in the Node's `status.daemonEndpoints.kubeletEndpoint`.
    /// Upstream's fixed port is `10250`.
    pub kubelet_port: u16,
    /// Loopback-only (`127.0.0.1`) HTTP `/healthz` port for the kubelet
    /// (`--healthz-port`; `0` disables, matching `--kubelet-port 0` so
    /// co-located and parallel test servers never collide on `:10248`; pass
    /// [`DEFAULT_HEALTHZ_PORT`] (`10248`) for upstream's fixed port). Serves
    /// ONLY `GET` and `HEAD /healthz` (`200 ok`).
    pub healthz_port: u16,
    /// Extra PEM CA bundle (`--proxy-backend-ca`) that `https:` non-kubelet
    /// node-port backends reached through `nodes/proxy` may chain to, in
    /// addition to the cluster CA (always trusted). Those certificates are
    /// always verified (chain + IP / DNS SAN), never skipped. `https:` pod /
    /// service backends of `pods|services/proxy` follow upstream
    /// kube-apiserver (`CreateProxyTransport`, `InsecureSkipVerify`) and are
    /// not verified ([`rk_apiserver::EndpointTls::Unverified`]); no client
    /// certificate is ever presented to them.
    pub proxy_backend_ca: Option<PathBuf>,
    /// `--service-account-issuer` values (repeatable, upstream
    /// `pkg/kubeapiserver/options/authentication.go:440`): the first is the
    /// `iss` of minted ServiceAccount tokens and of the OIDC discovery
    /// document, every one is accepted on verification and is a default API
    /// audience. Empty means [`crate::pki::SA_ISSUER`].
    pub service_account_issuers: Vec<String>,
    /// `--service-account-jwks-uri`: overrides the discovery document's
    /// `jwks_uri` (default `https://<external host>:<port>/openid/v1/jwks`,
    /// see [`Self::external_host`]).
    pub service_account_jwks_uri: Option<String>,
    /// Lets the aggregation layer dial an `APIService` that sets
    /// `insecureSkipTLSVerify: true` (`--allow-insecure-apiservice-tls`,
    /// default `false`). Such an `APIService` is always accepted by the API
    /// (upstream validation); while this is `false` it is reported
    /// `Available=False` (`FailedDiscoveryCheck`) and its group-version
    /// answers `503`, without ever dialing it — the front-proxy client
    /// certificate is never presented over an unverified TLS connection.
    /// Upstream `kube-aggregator` dials it (metrics-server's stock manifest
    /// relies on that): set this to accept that risk.
    pub allow_insecure_apiservice_tls: bool,
    /// Periodic time-based MVCC history compaction policy
    /// (`--compaction-interval`, `--compaction-retention`). Defaults to `5m`
    /// interval and `5m` retention; setting `interval = 0` disables periodic
    /// compaction.
    pub compaction: rk_apiserver::CompactionConfig,
    /// MVCC history budget (`--history-*`, F-075), shared by the single-node store
    /// and every HA replica.
    pub history: crate::history::HistoryBudget,
    /// Storage TTL for Kubernetes Events (`--event-ttl`, upstream
    /// `kube-apiserver` default `1h`; `0` disables expiry).
    pub event_ttl: Duration,
    /// Serve `apiregistration.k8s.io/v1` `APIService`s and proxy remote
    /// group-versions to extension API servers (the aggregation layer,
    /// default on like upstream `kube-apiserver`). A user `APIService` such
    /// as metrics-server's `v1beta1.metrics.k8s.io` then takes its
    /// group-version over from the built-in, and deleting it (or setting
    /// `spec.service: null`) hands it back.
    pub enable_aggregation: bool,
    /// Service resolution of remote `APIService`s (`None`: upstream
    /// endpoint resolution, [`rk_apiserver::EndpointResolver`]). Tests point
    /// it at loopback extension servers, which endpoint resolution refuses.
    pub aggregation_resolver: Option<Arc<dyn rk_apiserver::ServiceResolver>>,
    /// Pod Security Admission exemptions (upstream
    /// `PodSecurityConfiguration.exemptions`: `--psa-exempt-usernames`,
    /// `--psa-exempt-namespaces`, `--psa-exempt-runtime-classes`), applied
    /// by every API pipeline of the server (none by default).
    pub psa_exemptions: rk_admission::PodSecurityExemptions,
    /// Control-plane only mode (`--disable-agent`): runs API server, controllers,
    /// scheduler, bootstrap, and metrics/healthz while skipping the in-process
    /// kubelet, container runtime, CNI, `rk-proxy`, and local-node registration.
    pub disable_agent: bool,
    /// `true` when `server` chose control plane only on its own because a non-root user
    /// gave no node flags (the runtime, CNI and Service proxy need root). Only adds a
    /// start-up note saying so; behaviour is exactly `--disable-agent`.
    pub unprivileged_control_plane: bool,
    /// Explicit shared cluster PKI directory (`--pki-dir`; default `<data-dir>/pki`).
    /// Shared across all 3 HA voters so every voter serves HTTPS under the same
    /// cluster CA and verifies the same ServiceAccount signing key (`sa.key`).
    pub pki_dir: Option<PathBuf>,
    /// Optional `rk-crypto-kms` Secrets encryption-at-rest configuration.
    pub kms: Option<KmsConfig>,
    /// `Some` when running as a voter in a multi-voter HA control-plane cluster
    /// backed by `HaRaftStore` with Lease-fenced controllers and scheduler.
    pub ha: Option<HaClusterConfig>,
    /// Explicit node capacity / reservation overrides (`--node-cpu`,
    /// `--node-memory`, `--max-pods`, `--system-reserved-*`). Unset fields are
    /// derived from the host and its active cgroup v2 hierarchy.
    pub node_resources: NodeResourceOverrides,
    /// Optional explicit PEM client certificate chain presented by the API
    /// server when dialing admission / conversion webhooks over mTLS
    /// (`--admission-webhook-client-cert`). Must be paired with
    /// [`Self::admission_webhook_client_key`]. When unset, a dedicated cluster
    /// CA-signed webhook client identity (`pki/webhook-client.{crt,key}`) is
    /// minted and presented automatically.
    pub admission_webhook_client_cert: Option<PathBuf>,
    /// Optional explicit PEM private key matching
    /// [`Self::admission_webhook_client_cert`] (`--admission-webhook-client-key`;
    /// regular file with no group/other permissions).
    pub admission_webhook_client_key: Option<PathBuf>,
    /// Optional CSV static bearer token file (`--token-auth-file`;
    /// `token,user,uid[,"group1,group2"]`), matching upstream `kube-apiserver`.
    pub token_auth_file: Option<PathBuf>,
    /// Extra PEM client CA certificate bundles (`--client-ca-file`, repeatable)
    /// trusted alongside the cluster root CA for mTLS client-certificate
    /// authentication.
    pub extra_client_ca_files: Vec<PathBuf>,
    /// Admission plugins explicitly enabled (`--enable-admission-plugins`).
    pub enable_admission_plugins: Vec<String>,
    /// Admission plugins explicitly disabled (`--disable-admission-plugins`;
    /// overlapping names with `--enable-admission-plugins` are rejected,
    /// matching upstream `kube-apiserver`).
    pub disable_admission_plugins: Vec<String>,
    /// Ordered external authorization modes (`--authorization-mode`; empty
    /// defaults to `[Node, RBAC]`).
    pub authorization_modes: Vec<AuthorizationMode>,
    /// Boxed optional file paths for upstream audit policy/webhook and external
    /// authn/authz configuration (`Box` keeps `ServerConfig` & async futures
    /// under the 4 KiB `large_futures` stack budget).
    pub auth_audit_files: Box<AuthAuditFilePaths>,
}

/// Optional external authentication, authorization, and audit file paths.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuthAuditFilePaths {
    /// Optional upstream `audit.k8s.io/v1` `Policy` file (`--audit-policy-file`).
    pub audit_policy_file: Option<PathBuf>,
    /// Optional audit webhook kubeconfig file (`--audit-webhook-config-file`).
    pub audit_webhook_config_file: Option<PathBuf>,
    /// Optional upstream `apiserver.config.k8s.io/v1` `AuthenticationConfiguration`
    /// file (`--authentication-config`).
    pub authentication_config: Option<PathBuf>,
    /// Optional `TokenReview` webhook kubeconfig file
    /// (`--authentication-token-webhook-config-file`).
    pub authentication_token_webhook_config_file: Option<PathBuf>,
    /// Optional upstream `apiserver.config.k8s.io/v1` `AuthorizationConfiguration`
    /// file (`--authorization-config`).
    pub authorization_config: Option<PathBuf>,
    /// Optional `SubjectAccessReview` webhook kubeconfig file
    /// (`--authorization-webhook-config-file`).
    pub authorization_webhook_config_file: Option<PathBuf>,
}

/// Upstream `--authorization-mode` choices supported on the external API listener.
///
/// Default when omitted is `[AuthorizationMode::Node, AuthorizationMode::Rbac]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AuthorizationMode {
    /// Node-scoped authorizer (`Node`).
    Node,
    /// Live RBAC authorizer (`RBAC`).
    Rbac,
    /// External `SubjectAccessReview` webhook authorizer (`Webhook`).
    Webhook,
    /// Unconditionally allow requests not previously denied (`AlwaysAllow`).
    AlwaysAllow,
    /// Unconditionally deny requests not previously allowed (`AlwaysDeny`).
    AlwaysDeny,
}

/// Default `--authorization-mode` list (`Node,RBAC`).
pub const DEFAULT_AUTHORIZATION_MODES: [AuthorizationMode; 2] =
    [AuthorizationMode::Node, AuthorizationMode::Rbac];

impl AuthorizationMode {
    /// Upstream canonical mode name (`Node`, `RBAC`, `Webhook`, `AlwaysAllow`, `AlwaysDeny`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "Node",
            Self::Rbac => "RBAC",
            Self::Webhook => "Webhook",
            Self::AlwaysAllow => "AlwaysAllow",
            Self::AlwaysDeny => "AlwaysDeny",
        }
    }
}

impl fmt::Display for AuthorizationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorizationMode {
    type Err = ServerError;

    fn from_str(s: &str) -> Result<Self, ServerError> {
        match s {
            "Node" => Ok(Self::Node),
            "RBAC" => Ok(Self::Rbac),
            "Webhook" => Ok(Self::Webhook),
            "AlwaysAllow" => Ok(Self::AlwaysAllow),
            "AlwaysDeny" => Ok(Self::AlwaysDeny),
            _ => Err(err_config(format!(
                "invalid --authorization-mode {s:?}: expected Node, RBAC, Webhook, AlwaysAllow, or AlwaysDeny"
            ))),
        }
    }
}

/// Which dynamic `admissionregistration.k8s.io/v1` families are active on the
/// external API pipeline (controlled via `--enable-admission-plugins` /
/// `--disable-admission-plugins`; all enabled by default).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicAdmissionMask {
    /// `MutatingAdmissionWebhook`.
    pub mutating_webhooks: bool,
    /// `ValidatingAdmissionWebhook`.
    pub validating_webhooks: bool,
    /// `MutatingAdmissionPolicy`.
    pub mutating_policies: bool,
    /// `ValidatingAdmissionPolicy`.
    pub validating_policies: bool,
}

impl DynamicAdmissionMask {
    /// Default mask with every dynamic admission family enabled.
    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            mutating_webhooks: true,
            validating_webhooks: true,
            mutating_policies: true,
            validating_policies: true,
        }
    }
}

impl Default for DynamicAdmissionMask {
    fn default() -> Self {
        Self::all_enabled()
    }
}

/// Resolves a Kubernetes admission plugin name to either a compiled-in
/// [`rk_admission::BuiltinPlugin`] or one of the four dynamic admission
/// registration plugins.
enum AdmissionPluginName {
    Builtin(rk_admission::BuiltinPlugin),
    MutatingWebhook,
    ValidatingWebhook,
    MutatingPolicy,
    ValidatingPolicy,
}

fn parse_admission_plugin_name(name: &str) -> Result<AdmissionPluginName, ServerError> {
    match name {
        "NamespaceLifecycle" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::NamespaceLifecycle,
        )),
        "LimitRanger" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::LimitRanger,
        )),
        "ServiceAccount" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::ServiceAccount,
        )),
        "TaintNodesByCondition" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::TaintNodesByCondition,
        )),
        "Priority" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::Priority,
        )),
        "DefaultTolerationSeconds" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::DefaultTolerationSeconds,
        )),
        "NodeRestriction" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::NodeRestriction,
        )),
        "StorageObjectInUseProtection" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::StorageObjectInUseProtection,
        )),
        "DefaultStorageClass" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::DefaultStorageClass,
        )),
        "PersistentVolumeClaimResize" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::PersistentVolumeClaimResize,
        )),
        "RuntimeClass" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::RuntimeClass,
        )),
        "CertificateSubjectRestriction" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::CertificateSubjectRestriction,
        )),
        "DefaultIngressClass" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::DefaultIngressClass,
        )),
        "PodSecurity" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::PodSecurity,
        )),
        "ResourceQuota" => Ok(AdmissionPluginName::Builtin(
            rk_admission::BuiltinPlugin::ResourceQuota,
        )),
        "MutatingAdmissionWebhook" => Ok(AdmissionPluginName::MutatingWebhook),
        "ValidatingAdmissionWebhook" => Ok(AdmissionPluginName::ValidatingWebhook),
        "MutatingAdmissionPolicy" => Ok(AdmissionPluginName::MutatingPolicy),
        "ValidatingAdmissionPolicy" => Ok(AdmissionPluginName::ValidatingPolicy),
        _ => Err(err_config(format!(
            "unknown admission plugin {name:?}: expected one of NamespaceLifecycle, LimitRanger, \
             ServiceAccount, TaintNodesByCondition, Priority, DefaultTolerationSeconds, \
             NodeRestriction, StorageObjectInUseProtection, DefaultStorageClass, \
             PersistentVolumeClaimResize, RuntimeClass, CertificateSubjectRestriction, \
             DefaultIngressClass, PodSecurity, ResourceQuota, MutatingAdmissionWebhook, \
             ValidatingAdmissionWebhook, MutatingAdmissionPolicy, ValidatingAdmissionPolicy"
        ))),
    }
}

/// Optional explicit node resource capacity and reservation overrides applied
/// on top of host/cgroup-derived [`rk_kubelet::config::NodeResources`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodeResourceOverrides {
    /// Override CPU capacity in millicores (`--node-cpu`).
    pub cpu_millis: Option<i64>,
    /// Override memory capacity in bytes (`--node-memory`).
    pub memory_bytes: Option<i64>,
    /// Override ephemeral storage capacity in bytes.
    pub ephemeral_storage_bytes: Option<i64>,
    /// Override max pods (`--max-pods`).
    pub pods: Option<u32>,
    /// Reserved CPU millicores (`--system-reserved-cpu`).
    pub reserved_cpu_millis: Option<i64>,
    /// Reserved memory bytes (`--system-reserved-memory`).
    pub reserved_memory_bytes: Option<i64>,
}

impl NodeResourceOverrides {
    /// Applies explicit overrides onto `base`.
    pub fn apply_to(&self, base: &mut rk_kubelet::config::NodeResources) {
        if let Some(c) = self.cpu_millis {
            base.cpu_millis = c;
        }
        if let Some(m) = self.memory_bytes {
            base.memory_bytes = m;
        }
        if let Some(e) = self.ephemeral_storage_bytes {
            base.ephemeral_storage_bytes = e;
        }
        if let Some(p) = self.pods {
            base.pods = p;
        }
        if let Some(rc) = self.reserved_cpu_millis {
            base.reserved_cpu_millis = rc;
        }
        if let Some(rm) = self.reserved_memory_bytes {
            base.reserved_memory_bytes = rm;
        }
    }
}

/// Default lifetime of kubelet client certificates issued to joined agents.
pub const DEFAULT_KUBELET_CERT_TTL: Duration = Duration::from_secs(24 * 3600);
/// Default age of a joined worker's `kube-node-lease` Lease after which it
/// is tainted `node.kubernetes.io/unreachable:NoSchedule` (upstream
/// `nodeLeaseDurationSeconds`).
pub const DEFAULT_NODE_LEASE_GRACE: Duration = Duration::from_secs(40);
/// Smallest `node_lease_grace` accepted while the controller manager runs:
/// it is NodeLifecycle's `node-monitor-grace-period`, and a grace under two
/// kubelet Lease renewals (every 10s: the 40s Lease / 4) would flap healthy
/// workers to `Unknown` and trigger NoExecute evictions.
pub const MIN_CONTROLLER_NODE_LEASE_GRACE: Duration = Duration::from_secs(20);
const _: () =
    assert!(MIN_CONTROLLER_NODE_LEASE_GRACE.as_secs() <= DEFAULT_NODE_LEASE_GRACE.as_secs());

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
    pub(crate) fn registry_config(&self) -> Result<rustkube_oci::RegistryConfig, ServerError> {
        rustkube_oci::RegistryConfig::for_loopback_http(&self.insecure_registries)
            .map_err(|e| err_config(e.to_string()))
    }

    /// The Node IPAM policy: [`Self::pod_cidr`] in
    /// [`Self::node_cidr_mask_size`] blocks.
    ///
    /// # Errors
    /// A message when the mask does not fit the pod CIDR.
    pub fn node_cidr_policy(&self) -> Result<crate::node_ipam::NodeCidrPolicy, String> {
        let mask = self
            .node_cidr_mask_size
            .unwrap_or_else(|| crate::node_ipam::NodeCidrPolicy::default_mask(self.pod_cidr));
        crate::node_ipam::NodeCidrPolicy::new(self.pod_cidr, mask)
    }

    /// The in-process CSR approver / signer configuration: present in
    /// agent-join mode and whenever the in-process controllers run
    /// (`None` only with `--no-controllers` and without
    /// `--enable-agent-join`). The control plane's own
    /// [`ServerConfig::node_name`] is RESERVED from the start, so a
    /// bootstrap token can never claim it, even before the local kubelet
    /// registers its `Node`.
    ///
    /// Without agent-join nothing is ever auto-approved for a bootstrap
    /// token (there are none); the controller still signs every **approved**
    /// `kubernetes.io/kubelet-serving` /
    /// `kubernetes.io/kube-apiserver-client-kubelet` /
    /// `kubernetes.io/kube-apiserver-client` request that is valid for its
    /// signer (upstream `csrsigning`, cluster signing CA), approves a node's own client
    /// renewal (`selfnodeclient`), and garbage-collects old requests
    /// (`csrcleaner`).
    #[must_use]
    pub fn csr_controller_config(&self) -> Option<rk_controller_manager::csr::CsrControllerConfig> {
        let join = self.agent_join.as_ref();
        if join.is_none() && !self.enable_controllers {
            return None;
        }
        Some(rk_controller_manager::csr::CsrControllerConfig {
            // `--kubelet-cert-ttl-secs` caps the kubelet signers only;
            // `kube-apiserver-client` keeps the default
            // `client_max_duration` (upstream `--cluster-signing-duration`).
            max_duration: join.map_or(rk_controller_manager::csr::DEFAULT_MAX_DURATION, |j| {
                j.kubelet_cert_ttl
            }),
            // Enrollment closed (no agent-join, or `--enable-agent-join`
            // without tokens): only `selfnodeclient` renewals are approved.
            approve_bootstrap: join.is_some_and(|j| !j.bootstrap_tokens.is_empty()),
            reserved_node_names: if self.disable_agent {
                Vec::new()
            } else {
                vec![self.node_name.clone()]
            },
            ..rk_controller_manager::csr::CsrControllerConfig::default()
        })
    }

    /// `true` when a stop of this server tears every pod's runtime state
    /// down before stopping the server-owned runtime: `--spawn-runtime`
    /// with `--stop-runtime-on-exit`. By default the managed runtime is
    /// detached from (pods keep running) and the next start adopts it.
    #[must_use]
    pub fn tears_down_pods_on_stop(&self) -> bool {
        self.managed_runtime
            .as_ref()
            .is_some_and(|m| m.stop_on_exit)
    }

    /// This node's socket-LB bpffs pin directory
    /// `<proxy_bpf_pin_root>/<bpffs-encoded node name>` (R3 P1-2: the node
    /// name is encoded injectively without `.`, which bpffs refuses), or
    /// `None` when the node name has no encoding (`hybrid` then runs
    /// nftables-only rather than rewriting without durable reverse
    /// translation).
    #[must_use]
    pub fn socket_lb_pin_dir(&self) -> Option<PathBuf> {
        rk_proxy::rk_proxy_ebpf::EbpfConfig::node_pin_dir_in(
            &self.proxy_bpf_pin_root,
            &self.node_name,
        )
    }

    /// R5 P1: the node pin directory the `rk-proxy` socket-LB loader can be
    /// handed by this configuration ([`Self::socket_lb_pin_dir`] when
    /// `rk-proxy` runs in-process on [`RuntimeMode::Rt`] in `hybrid` mode),
    /// whatever this euid may currently look up there: the managed runtime
    /// records it and releases its retired `cg-<id>` pins from it. `None`
    /// only when the loader is never given a pin directory (proxy disabled,
    /// nftables-only mode, or a node name without bpffs-safe encoding), so
    /// nothing this instance runs can ever pin.
    #[must_use]
    pub fn socket_lb_loader_pin_dir(&self) -> Option<PathBuf> {
        let hybrid = !self.disable_agent
            && self.enable_proxy
            && matches!(self.runtime, RuntimeMode::Rt { .. })
            && self.proxy_mode == rk_proxy::ProxyMode::Hybrid;
        if hybrid {
            self.socket_lb_pin_dir()
        } else {
            None
        }
    }

    /// Defaults rooted at `data_dir`: durable store, `rustkube-rt` runtime.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            bind_addr: DEFAULT_BIND_ADDR,
            #[cfg(feature = "console")]
            enable_console: false,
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
            secondary_service_cidr: None,
            service_node_port_range: rk_apiserver::alloc::NodePortRange::default(),
            pod_cidr: Ipv4Cidr {
                addr: Ipv4Addr::new(10, 244, 0, 0),
                prefix: 16,
            },
            node_cidr_mask_size: None,
            cluster_dns: None,
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_owned(),
            resolv_conf: PathBuf::from(DEFAULT_RESOLV_CONF),
            enable_controllers: true,
            coredns: true,
            dns_mode: crate::dns::DnsMode::CoreDns,
            in_process_dns_bind: None,
            hpa_metrics: None,
            enable_proxy: true,
            enable_metrics_api: true,
            proxy_mode: rk_proxy::ProxyMode::Nftables,
            network_policy: rk_proxy::NetworkPolicyMode::Native,
            lb: crate::lb::LbSettings::default(),
            proxy_bpf_pin_root: PathBuf::from(rk_proxy::rk_proxy_ebpf::DEFAULT_PIN_ROOT),
            runtime: RuntimeMode::Rt {
                socket: PathBuf::from(DEFAULT_RUNTIME_SOCKET),
            },
            audit_log_path: None,
            audit_capacity: 16_384,
            audit_ring: false,
            automount_default_sa_token: true,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            cni: CniSettings::default(),
            pod_overlay: Box::default(),
            insecure_registries: Vec::new(),
            device_plugin_dir: Some(PathBuf::from(rk_kubelet::devices::DEFAULT_PLUGIN_DIR)),
            eviction: rk_kubelet::eviction::EvictionConfig::default(),
            node_shutdown: rk_kubelet::node_shutdown::NodeShutdownConfig::rustkube_default(),
            managed_runtime: None,
            rt_pod_cgroup_parent: None,
            external_rt_cgroup_parent: None,
            rt_pod_cgroup_root: None,
            local_csi: true,
            k3s_storage_root: PathBuf::from(crate::csi::K3S_LOCAL_PATH_STORAGE_ROOT),
            adopt_k3s_local_path: false,
            agent_join: None,
            anonymous_auth: true,
            kubelet_port: 0,
            healthz_port: 0,
            proxy_backend_ca: None,
            service_account_issuers: Vec::new(),
            service_account_jwks_uri: None,
            allow_insecure_apiservice_tls: false,
            compaction: rk_apiserver::CompactionConfig::default(),
            history: crate::history::HistoryBudget::default(),
            event_ttl: DEFAULT_EVENT_TTL,
            enable_aggregation: true,
            aggregation_resolver: None,
            psa_exemptions: rk_admission::PodSecurityExemptions::default(),
            disable_agent: false,
            unprivileged_control_plane: false,
            pki_dir: None,
            kms: None,
            ha: None,
            node_resources: NodeResourceOverrides::default(),
            admission_webhook_client_cert: None,
            admission_webhook_client_key: None,
            token_auth_file: None,
            extra_client_ca_files: Vec::new(),
            enable_admission_plugins: Vec::new(),
            disable_admission_plugins: Vec::new(),
            authorization_modes: Vec::new(),
            auth_audit_files: Box::default(),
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
        // Like the proxy: suites opt in (it also reconciles a node RBAC grant).
        c.network_policy = rk_proxy::NetworkPolicyMode::Off;
        c.wal = WalTuning {
            segment_bytes: 4 << 20,
            slots: 4,
            sync: WalSync::Fdatasync,
            allow_volatile: true,
        };
        c.startup_timeout = Duration::from_secs(5);
        c.healthz_port = 0;
        c.audit_ring = true;
        c.k3s_storage_root = c.data_dir.join("absent-k3s-storage");
        c
    }

    /// In-memory audit ring capacity handed to `AuditSink::new`: `0` (no
    /// ring) unless [`Self::audit_ring`] is on.
    #[must_use]
    pub const fn audit_ring_capacity(&self) -> usize {
        if self.audit_ring {
            self.audit_capacity
        } else {
            0
        }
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

    /// Service ClusterIP / NodePort allocator configuration threaded into
    /// `rk-apiserver`'s [`rk_apiserver::ApiPipeline`].
    #[must_use]
    pub fn service_alloc_config(&self) -> rk_apiserver::alloc::ServiceAllocConfig {
        rk_apiserver::alloc::ServiceAllocConfig {
            primary_cidr: rk_apiserver::alloc::IpCidr::V4 {
                addr: self.service_cidr.addr,
                prefix: self.service_cidr.prefix,
            },
            secondary_cidr: self.secondary_service_cidr,
            node_port_range: self.service_node_port_range,
        }
    }

    /// Host of upstream's `ExternalAddress` (`ExternalHost`), the default
    /// `jwks_uri` authority of ServiceAccount issuer discovery:
    ///
    /// * Explicit `--advertise-host` (upstream `--external-hostname` /
    ///   `--advertise-address`), preserving any explicit `:port` and bracketing
    ///   bare IPv6 literals — unless it is a loopback host on a listener that
    ///   is not loopback-only ([`Self::is_kubeconfig_only_host`]): then the
    ///   `kubernetes` Service endpoint address
    ///   ([`Self::kubernetes_endpoint_ip`]) pods already reach the API server
    ///   at — when the listener accepts IPv4 (never for an IPv6-only `[::]`
    ///   with `bindv6only`) — falling back to the bind rules below.
    /// * Wildcard binds (`0.0.0.0` / `[::]`): resolves the host interface IP
    ///   per upstream `ResolveBindAddress` / `ChooseHostInterface`
    ///   (`staging/src/k8s.io/apimachinery/pkg/util/net/interface.go:490`):
    ///   `0.0.0.0` picks a non-loopback IPv4 (fallback `127.0.0.1`); `[::]`
    ///   prefers a global unicast IPv6, falling back to IPv4 on dual-stack
    ///   sockets (`!bindv6only`) or `[::1]` otherwise.
    /// * Loopback-only binds (`127.0.0.1` / `[::1]`): advertises that loopback
    ///   address so discovery never points clients at an interface the server
    ///   is not listening on.
    /// * Any other specific bind IP: advertises itself.
    #[must_use]
    pub fn external_host(&self) -> String {
        self.external_host_with(&ipv6_bindv6only)
    }

    /// [`Self::external_host`] with the host's `net.ipv6.bindv6only` probe
    /// injected (only consulted for an IPv6 wildcard listener).
    fn external_host_with(&self, v6_only: &dyn Fn() -> bool) -> String {
        if let Some(h) = &self.advertise_host {
            if !self.is_kubeconfig_only_host(h) {
                if has_explicit_port(h) {
                    return h.clone();
                }
                let stripped = h.trim_start_matches('[').trim_end_matches(']');
                if let Ok(IpAddr::V6(v6)) = stripped.parse::<IpAddr>() {
                    return format!("[{v6}]");
                }
                return h.clone();
            }
            // The `kubernetes` endpoint is IPv4: only advertise it when the
            // listener accepts IPv4 (an IPv4 bind, or `[::]` without
            // `bindv6only`).
            if listener_accepts_ipv4(self.bind_addr.ip(), v6_only) {
                if let Some(ip) = self.kubernetes_endpoint_ip() {
                    return ip.to_string();
                }
            }
        }
        let bind = self.bind_addr.ip();
        if bind.is_unspecified() {
            let v6 = if bind.is_ipv6() {
                choose_host_ipv6()
            } else {
                None
            };
            let v4 = choose_host_ipv4();
            let v6_only_socket = bind.is_ipv6() && v6_only();
            return resolve_wildcard_external_host(bind, v6, v4, v6_only_socket);
        }
        match bind {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        }
    }

    /// Whether `--advertise-host` value `h` only names the admin kubeconfig's
    /// server and must not become the cluster-facing `ExternalAddress`: a
    /// loopback host (`127.0.0.0/8`, `::1`, `localhost`, with or without a
    /// port) while the listener is not loopback-only. Pods have their own
    /// loopback, so a ServiceAccount issuer discovery `jwks_uri` of
    /// `https://127.0.0.1:6443/openid/v1/jwks` is unreachable in-cluster
    /// (conformance `ServiceAccountIssuerDiscovery should support OIDC
    /// discovery of service account issuer`, run with `--bind-addr
    /// 0.0.0.0:6443 --advertise-host 127.0.0.1`). The `kubernetes` Service
    /// endpoint ([`Self::kubernetes_endpoint_ip`]) already ignores such a host.
    #[must_use]
    pub fn is_kubeconfig_only_host(&self, h: &str) -> bool {
        if self.bind_addr.ip().is_loopback() {
            return false;
        }
        let host = strip_optional_port(h);
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        stripped.eq_ignore_ascii_case("localhost")
            || stripped.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Upstream `c.Generic.ExternalAddress` (`host:port`,
    /// `staging/src/k8s.io/apiserver/pkg/server/config.go:730-740`): appends
    /// `listen_port` only when [`Self::external_host`] does not already carry
    /// a port.
    #[must_use]
    pub fn external_address(&self, listen_port: u16) -> String {
        join_host_port_if_missing(&self.external_host(), listen_port)
    }

    /// Kubeconfig `server:` authority (`host:port`), appending `listen_port`
    /// only when [`Self::advertise_host`] does not already carry a port.
    #[must_use]
    pub fn server_authority(&self, listen_port: u16) -> String {
        join_host_port_if_missing(&self.advertise_host(), listen_port)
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

    /// Effective socket address the in-process `rk-dns-wire` server binds when
    /// `dns_mode == DnsMode::InProcess`: explicit `--in-process-dns-bind`, or
    /// `<node_ip>:53` (a host-bindable IP rather than the virtual Service VIP).
    #[must_use]
    pub fn effective_in_process_dns_bind(&self) -> SocketAddr {
        self.in_process_dns_bind
            .unwrap_or_else(|| SocketAddr::new(self.node_ip, 53))
    }

    /// Effective DNS server IP injected into `ClusterFirst` pods'
    /// `/etc/resolv.conf` (and published to joined workers via
    /// `kube-system/rustkube-node-config`): under `DnsMode::InProcess`
    /// (without an explicit `--cluster-dns` override), advertises the concrete
    /// reachable port-53 listener IP (substituting `node_ip` when binding
    /// wildcard `0.0.0.0:53` / `[::]:53`).
    #[must_use]
    pub fn effective_cluster_dns_ip(&self) -> IpAddr {
        if self.dns_mode == crate::dns::DnsMode::InProcess && self.cluster_dns.is_none() {
            let bind = self.effective_in_process_dns_bind();
            if bind.port() == 53 {
                return if bind.ip().is_unspecified() {
                    self.node_ip
                } else {
                    bind.ip()
                };
            }
        }
        self.cluster_dns_ip()
    }

    /// Configured Service ClusterIP CIDR(s) for the default `ServiceCIDR/kubernetes`
    /// object, in IP family priority order (upstream
    /// `pkg/controlplane/controller/defaultservicecidr/default_servicecidr_controller.go:65-68`).
    #[must_use]
    pub fn default_service_cidrs(&self) -> Vec<String> {
        let alloc = self.service_alloc_config();
        let mut cidrs = vec![alloc.primary_cidr.to_string()];
        if let Some(secondary) = alloc.secondary_cidr {
            cidrs.push(secondary.to_string());
        }
        cidrs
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
        // Validate primary/secondary Service ClusterIP CIDRs and NodePort range
        // per upstream `cmd/kube-apiserver/app/options/options.go:123-129`,
        // `validation.go:36-84`, and `pkg/controlplane/apiserver/options/options.go:364-384`.
        rk_apiserver::alloc::IpCidr::v4(self.service_cidr.addr, self.service_cidr.prefix)
            .map_err(|e| err_config(format!("--service-cidr: {e}")))?;
        self.service_alloc_config()
            .validate()
            .map_err(|e| err_config(format!("--service-cidr: {e}")))?;
        if self.startup_timeout.is_zero() {
            return Err(err_config("startup_timeout must be > 0"));
        }
        // Rendered verbatim into every pod's `/etc/resolv.conf` search line.
        if rk_kubelet::dns::normalize_cluster_domain(&self.cluster_domain).is_none() {
            return Err(err_config(format!(
                "--cluster-domain {:?} is not a valid DNS domain",
                self.cluster_domain
            )));
        }
        self.validate_in_process_dns()?;
        if self.pod_cidr.prefix > 30 {
            return Err(err_config("--pod-cidr is too small"));
        }
        self.node_cidr_policy().map_err(err_config)?;
        if self.audit_capacity == 0 {
            return Err(err_config("--audit-capacity must be >= 1"));
        }
        self.validate_runtime()?;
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
        self.registry_config()?;
        if let Some(join) = &self.agent_join {
            if join.node_lease_grace < Duration::from_secs(1) {
                return Err(err_config("agent join node lease grace must be >= 1s"));
            }
            if self.enable_controllers && join.node_lease_grace < MIN_CONTROLLER_NODE_LEASE_GRACE {
                return Err(err_config(format!(
                    "agent join node lease grace must be >= {}s with the controller manager \
                     (it is NodeLifecycle's node-monitor-grace-period)",
                    MIN_CONTROLLER_NODE_LEASE_GRACE.as_secs()
                )));
            }
            if join.kubelet_cert_ttl < Duration::from_secs(600) {
                return Err(err_config("--kubelet-cert-ttl-secs must be >= 600"));
            }
        }
        self.validate_wal()?;
        crate::lb::validate(self)?;
        self.validate_service_account_urls()?;
        self.validate_compaction()?;
        self.history.validate()?;
        if self.admission_webhook_client_cert.is_some()
            != self.admission_webhook_client_key.is_some()
        {
            return Err(err_config(
                "--admission-webhook-client-cert and --admission-webhook-client-key must be set together",
            ));
        }
        self.resolved_admission_config()?;
        self.validate_authorization_modes()?;
        self.validate_event_ttl()
    }

    /// Resolves `--enable-admission-plugins` and `--disable-admission-plugins`
    /// onto the default [`rk_admission::AdmissionConfig`] and
    /// [`DynamicAdmissionMask`], rejecting any plugin listed in both flags
    /// (matching upstream `staging/src/k8s.io/apiserver/pkg/server/options/admission.go:204-209`).
    ///
    /// # Errors
    /// [`ServerError`] if any plugin name is unrecognized or appears in both
    /// `--enable-admission-plugins` and `--disable-admission-plugins`.
    pub fn resolved_admission_config(
        &self,
    ) -> Result<(rk_admission::AdmissionConfig, DynamicAdmissionMask), ServerError> {
        let mut cfg = rk_admission::AdmissionConfig::default();
        if self.psa_exemptions != rk_admission::PodSecurityExemptions::default() {
            cfg = cfg.with_pod_security_exemptions(self.psa_exemptions.clone());
        }
        let mut mask = DynamicAdmissionMask::all_enabled();
        for name in &self.enable_admission_plugins {
            if self.disable_admission_plugins.iter().any(|d| d == name) {
                return Err(err_config(format!(
                    "admission plugin {name:?} is specified in both --enable-admission-plugins and --disable-admission-plugins"
                )));
            }
            match parse_admission_plugin_name(name)? {
                AdmissionPluginName::Builtin(p) => cfg = cfg.with_plugin(p, true),
                AdmissionPluginName::MutatingWebhook => mask.mutating_webhooks = true,
                AdmissionPluginName::ValidatingWebhook => mask.validating_webhooks = true,
                AdmissionPluginName::MutatingPolicy => mask.mutating_policies = true,
                AdmissionPluginName::ValidatingPolicy => mask.validating_policies = true,
            }
        }
        for name in &self.disable_admission_plugins {
            match parse_admission_plugin_name(name)? {
                AdmissionPluginName::Builtin(p) => cfg = cfg.with_plugin(p, false),
                AdmissionPluginName::MutatingWebhook => mask.mutating_webhooks = false,
                AdmissionPluginName::ValidatingWebhook => mask.validating_webhooks = false,
                AdmissionPluginName::MutatingPolicy => mask.mutating_policies = false,
                AdmissionPluginName::ValidatingPolicy => mask.validating_policies = false,
            }
        }
        Ok((cfg, mask))
    }

    /// Effective external `--authorization-mode` list (defaults to `[Node, RBAC]`).
    #[must_use]
    pub fn effective_authorization_modes(&self) -> &[AuthorizationMode] {
        if self.authorization_modes.is_empty() {
            &DEFAULT_AUTHORIZATION_MODES
        } else {
            &self.authorization_modes
        }
    }

    fn validate_authorization_modes(&self) -> Result<(), ServerError> {
        for (i, mode) in self.authorization_modes.iter().enumerate() {
            if let Some(rest) = self.authorization_modes.get(i + 1..) {
                if rest.contains(mode) {
                    return Err(err_config(format!("duplicate --authorization-mode {mode}")));
                }
            }
        }
        Ok(())
    }

    /// `--compaction-interval` / `--compaction-retention` range checks and
    /// the F-062 rule (retention never shorter than the interval).
    fn validate_compaction(&self) -> Result<(), ServerError> {
        if self.compaction.interval > rk_apiserver::MAX_COMPACTION_DURATION {
            return Err(err_config(
                "--compaction-interval exceeds maximum supported duration (365d)",
            ));
        }
        if self.compaction.retention > rk_apiserver::MAX_COMPACTION_DURATION {
            return Err(err_config(
                "--compaction-retention exceeds maximum supported duration (365d)",
            ));
        }
        if self.compaction.retention_shorter_than_interval() {
            // F-062: history always spans at least one interval (upstream's
            // minimum), so a shorter retention would be silently raised.
            return Err(err_config(format!(
                "--compaction-retention ({:?}) is shorter than --compaction-interval ({:?}): \
                 at least one interval of history is always kept; set the retention to at \
                 least the interval, or shorten the interval",
                self.compaction.retention, self.compaction.interval,
            )));
        }
        Ok(())
    }

    /// `--service-account-issuer` (each valid, none repeated) and
    /// `--service-account-jwks-uri`; a value is only ever echoed redacted
    /// (F-108: URL userinfo or a query may carry a credential).
    fn validate_service_account_urls(&self) -> Result<(), ServerError> {
        let mut seen_issuers: Vec<&str> = Vec::with_capacity(self.service_account_issuers.len());
        for iss in &self.service_account_issuers {
            rk_authn::validate_service_account_issuer(iss).map_err(|e| {
                err_config(format!(
                    "--service-account-issuer: {}",
                    scrub(&e.to_string(), iss)
                ))
            })?;
            if seen_issuers.contains(&iss.as_str()) {
                return Err(err_config(format!(
                    "service-account-issuer {:?} is already specified",
                    redact_value(iss)
                )));
            }
            seen_issuers.push(iss.as_str());
        }
        if let Some(uri) = self
            .service_account_jwks_uri
            .as_deref()
            .filter(|u| !u.is_empty())
        {
            rk_authn::validate_jwks_uri(uri).map_err(|e| {
                err_config(format!(
                    "--service-account-jwks-uri: {}",
                    scrub(&e.to_string(), uri)
                ))
            })?;
        }
        Ok(())
    }

    fn validate_wal(&self) -> Result<(), ServerError> {
        if self.wal.slots < 2 || self.wal.segment_bytes < (1 << 20) {
            return Err(err_config(
                "WAL ring needs >= 2 segments of >= 1 MiB (--wal-segment-mib)",
            ));
        }
        if self.wal.segment_bytes > rk_wal::MAX_SEGMENT_LEN {
            return Err(err_config(format!(
                "--wal-segment-mib must be <= {} (rk-wal MAX_SEGMENT_LEN)",
                rk_wal::MAX_SEGMENT_LEN >> 20
            )));
        }
        Ok(())
    }

    fn validate_event_ttl(&self) -> Result<(), ServerError> {
        if !self.event_ttl.is_zero()
            && (self.event_ttl < Duration::from_secs(1) || self.event_ttl.subsec_nanos() != 0)
        {
            return Err(err_config(
                "--event-ttl must be 0 or a whole number of seconds >= 1s (e.g. 1h, 30m, 60s)",
            ));
        }
        if self.event_ttl > MAX_EVENT_TTL {
            return Err(err_config("--event-ttl exceeds maximum supported duration"));
        }
        Ok(())
    }

    fn validate_in_process_dns(&self) -> Result<(), ServerError> {
        if self.dns_mode != crate::dns::DnsMode::InProcess {
            return Ok(());
        }
        let bind = self.effective_in_process_dns_bind();
        let consumers_need_port_53 = !self.disable_agent || self.agent_join.is_some();
        let hermetic_loopback_ephemeral =
            bind.port() == 0 && bind.ip().is_loopback() && self.agent_join.is_none();
        if consumers_need_port_53
            && self.cluster_dns.is_none()
            && bind.port() != 53
            && !hermetic_loopback_ephemeral
        {
            return Err(err_config(
                "--in-process-dns-bind must listen on port 53 (or pass --cluster-dns for an external forwarder) when local or joined kubelets consume cluster DNS",
            ));
        }
        if self.agent_join.is_some()
            && self.effective_cluster_dns_ip().is_loopback()
            && self.cluster_dns.is_none()
        {
            return Err(err_config(
                "--dns-mode=in-process with --agent-join requires a non-loopback --in-process-dns-bind or --node-ip reachable by joined workers",
            ));
        }
        Ok(())
    }

    fn validate_runtime(&self) -> Result<(), ServerError> {
        if self.managed_runtime.is_some() && self.runtime == RuntimeMode::Fake {
            return Err(err_config(
                "--spawn-runtime cannot be combined with --fake-runtime",
            ));
        }
        #[cfg(feature = "cri")]
        if let RuntimeMode::Cri {
            socket,
            staging_root,
        } = &self.runtime
        {
            if self.managed_runtime.is_some() {
                return Err(err_config(
                    "--spawn-runtime cannot be combined with --cri-endpoint",
                ));
            }
            rustkube_cri_client::CriEndpoint::parse(&format!("cri:{}", socket.display()))
                .map_err(|e| err_config(format!("invalid --cri-endpoint: {e}")))?;
            if !staging_root.is_absolute() {
                return Err(err_config("--cri-staging-root must be an absolute path"));
            }
        }
        if let Some(parent) = &self.external_rt_cgroup_parent {
            if self.managed_runtime.is_some() || !matches!(self.runtime, RuntimeMode::Rt { .. }) {
                return Err(err_config(
                    "an external runtime's --rt-cgroup-parent needs --runtime-socket \
                     (neither --spawn-runtime nor --fake-runtime)",
                ));
            }
            if !is_clean_absolute(parent) {
                return Err(err_config(format!(
                    "--rt-cgroup-parent {} must be an absolute path without `..`",
                    parent.display()
                )));
            }
        }
        Ok(())
    }
}

/// Returns `true` when `host_or_addr` already includes a `:port` suffix
/// (matching Go `net.SplitHostPort` in `k8s.io/apiserver/pkg/server/config.go:731`).
#[must_use]
pub(crate) fn has_explicit_port(host_or_addr: &str) -> bool {
    if let Some(after_open) = host_or_addr.strip_prefix('[') {
        return after_open
            .split_once(']')
            .is_some_and(|(_, tail)| tail.starts_with(':'));
    }
    if host_or_addr.parse::<Ipv6Addr>().is_ok() {
        return false;
    }
    host_or_addr.contains(':')
}

/// Strips an optional `:port` suffix from a host or `host:port` authority.
#[must_use]
pub(crate) fn strip_optional_port(host_or_addr: &str) -> &str {
    if let Some(bracketed) = host_or_addr
        .strip_prefix('[')
        .and_then(|after_open| after_open.find(']'))
        .and_then(|close_rel| host_or_addr.get(..=close_rel + 1))
    {
        return bracketed;
    }
    if host_or_addr.parse::<Ipv6Addr>().is_ok() {
        return host_or_addr;
    }
    match host_or_addr.rsplit_once(':') {
        Some((host, _)) => host,
        None => host_or_addr,
    }
}

/// Appends `:port` to `host` unless `host` already carries an explicit port
/// (matching upstream `k8s.io/apiserver/pkg/server/config.go:731-740`).
#[must_use]
pub(crate) fn join_host_port_if_missing(host: &str, port: u16) -> String {
    if has_explicit_port(host) {
        return host.to_owned();
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return format!("[{v6}]:{port}");
    }
    format!("{host}:{port}")
}

/// Pure host-selection policy for wildcard binds (`0.0.0.0` / `[::]`),
/// matching upstream `utilnet.ResolveBindAddress` / `chooseHostInterface`
/// (`staging/src/k8s.io/apimachinery/pkg/util/net/interface.go:490-504`).
#[must_use]
fn resolve_wildcard_external_host(
    bind: IpAddr,
    host_v6: Option<Ipv6Addr>,
    host_v4: Option<Ipv4Addr>,
    v6_only: bool,
) -> String {
    match bind {
        IpAddr::V6(_) => {
            if let Some(v6) = host_v6 {
                format!("[{v6}]")
            } else if !v6_only {
                host_v4.map_or_else(|| "[::1]".to_owned(), |v4| v4.to_string())
            } else {
                "[::1]".to_owned()
            }
        }
        IpAddr::V4(_) => host_v4.map_or_else(|| "127.0.0.1".to_owned(), |v4| v4.to_string()),
    }
}

/// Returns `Some(v6)` when `ip` is a global unicast IPv6 address (matching Go
/// `net.IP.IsGlobalUnicast`: not unspecified, loopback, multicast, or
/// link-local `fe80::/10`, and not an IPv4-mapped address).
#[must_use]
fn usable_global_ipv6(ip: Ipv6Addr) -> Option<Ipv6Addr> {
    let [seg0, ..] = ip.segments();
    let is_unicast_link_local = (seg0 & 0xffc0) == 0xfe80;
    if !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !is_unicast_link_local
        && ip.to_ipv4_mapped().is_none()
    {
        Some(ip)
    } else {
        None
    }
}

/// Resolves the host's primary global unicast IPv6 address without sending any
/// packets, matching upstream `chooseHostInterface(preferIPv6)`
/// (`staging/src/k8s.io/apimachinery/pkg/util/net/interface.go:144-179, :441-472`).
#[must_use]
fn choose_host_ipv6() -> Option<Ipv6Addr> {
    let routed = (|| -> Option<Ipv6Addr> {
        let sock = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
        sock.connect((Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 80))
            .ok()?;
        let IpAddr::V6(v6) = sock.local_addr().ok()?.ip() else {
            return None;
        };
        usable_global_ipv6(v6)
    })();
    if routed.is_some() {
        return routed;
    }
    #[cfg(target_os = "linux")]
    if let Ok(if_inet6) = std::fs::read_to_string("/proc/net/if_inet6") {
        let default_ifaces: Vec<String> = std::fs::read_to_string("/proc/net/ipv6_route")
            .ok()
            .map(|routes| {
                routes
                    .lines()
                    .filter_map(|line| {
                        let fields: Vec<&str> = line.split_whitespace().collect();
                        let dest = *fields.first()?;
                        let gw = *fields.get(4)?;
                        let iface = *fields.get(9)?;
                        // Default route: dest == :: and gw != :: (skip loopback routes).
                        if dest == "00000000000000000000000000000000"
                            && gw != "00000000000000000000000000000000"
                        {
                            Some(iface.to_owned())
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let entries: Vec<(Ipv6Addr, &str)> = if_inet6
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let hex = fields.next()?;
                let iface = fields.nth(4)?;
                let addr = parse_proc_ipv6_hex(hex)?;
                usable_global_ipv6(addr).map(|ip| (ip, iface))
            })
            .collect();

        for iface in &default_ifaces {
            if let Some((ip, _)) = entries.iter().find(|(_, name)| *name == iface.as_str()) {
                return Some(*ip);
            }
        }
        if let Some((ip, _)) = entries.iter().find(|(_, name)| *name != "lo") {
            return Some(*ip);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn parse_proc_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for (i, slot) in octets.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(Ipv6Addr::from(octets))
}

/// Returns `true` when Linux `net.ipv6.bindv6only` disables IPv4 connections
/// on a `[::]` wildcard socket.
#[must_use]
/// Whether a listener bound to `bind` accepts IPv4 connections: any IPv4
/// bind, or the IPv6 wildcard on a dual-stack socket (`bindv6only` off).
fn listener_accepts_ipv4(bind: IpAddr, v6_only: &dyn Fn() -> bool) -> bool {
    match bind {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.is_unspecified() && !v6_only(),
    }
}

fn ipv6_bindv6only() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only")
            .ok()
            .is_some_and(|s| s.trim() == "1")
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Whether `p` is absolute with only normal components (no `.` / `..`).
fn is_clean_absolute(p: &std::path::Path) -> bool {
    use std::path::Component;
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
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

/// What the split-out managed runtime (`crate::managed_rt`) reads from the
/// server configuration.
#[cfg(unix)]
impl crate::managed_rt::RuntimeHost for ServerConfig {
    fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn runtime(&self) -> &RuntimeMode {
        &self.runtime
    }

    fn socket_lb_pin_dir(&self) -> Option<PathBuf> {
        Self::socket_lb_pin_dir(self)
    }

    fn socket_lb_loader_pin_dir(&self) -> Option<PathBuf> {
        Self::socket_lb_loader_pin_dir(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R5 P1 (moved from `managed_rt` with the crate split): the loader pin
    /// directory exists only in hybrid mode with the proxy enabled.
    #[test]
    fn socket_lb_loader_pin_dir_rules() {
        let mut cfg = ServerConfig::new("/var/lib/rk");
        cfg.runtime = RuntimeMode::Rt {
            socket: PathBuf::from("/run/rk/rt.sock"),
        };
        cfg.node_name = "worker.example.org".to_owned();
        cfg.proxy_bpf_pin_root = PathBuf::from("/sys/fs/bpf/rk-test");
        let pins = cfg.socket_lb_pin_dir().expect("bpffs-safe node name");
        assert_eq!(cfg.socket_lb_loader_pin_dir(), None, "nftables never pins");
        cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
        assert_eq!(cfg.socket_lb_loader_pin_dir(), Some(pins));
        cfg.enable_proxy = false;
        assert_eq!(cfg.socket_lb_loader_pin_dir(), None, "no proxy, no pins");
        #[cfg(unix)]
        {
            use crate::managed_rt::RuntimeHost;
            cfg.enable_proxy = true;
            assert_eq!(
                RuntimeHost::socket_lb_loader_pin_dir(&cfg),
                ServerConfig::socket_lb_loader_pin_dir(&cfg),
                "the trait delegates to the inherent rule"
            );
        }
    }

    /// RC16FB-01-A: agent join (24 h default kubelet TTL, or
    /// `--kubelet-cert-ttl-secs`) caps only the kubelet signers; ordinary
    /// `kube-apiserver-client` certificates keep the cluster signing
    /// duration (upstream `--cluster-signing-duration`, 1 y).
    #[test]
    fn rc17_fb01a_agent_join_caps_only_kubelet_certificates() {
        use rk_controller_manager::csr::DEFAULT_MAX_DURATION;
        let mut c = ServerConfig::new("/var/lib/rk");
        c.enable_controllers = true;
        let off = c.csr_controller_config().unwrap();
        assert_eq!(off.max_duration, DEFAULT_MAX_DURATION);
        assert_eq!(off.client_max_duration, DEFAULT_MAX_DURATION);
        for ttl in [DEFAULT_KUBELET_CERT_TTL, Duration::from_secs(7200)] {
            c.agent_join = Some(AgentJoin {
                kubelet_cert_ttl: ttl,
                ..AgentJoin::default()
            });
            let on = c.csr_controller_config().unwrap();
            assert_eq!(
                on.max_duration, ttl,
                "kubelet signers follow the kubelet TTL"
            );
            assert_eq!(on.client_max_duration, DEFAULT_MAX_DURATION);
        }
    }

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
        // Upstream accepts arbitrary valid CIDRs with >= 8 addresses (e.g. /16, /28, /29).
        for ok in ["192.168.0.0/16", "10.100.0.0/28", "10.43.0.0/16"] {
            c.service_cidr = ok.parse().unwrap();
            assert!(c.validate().is_ok(), "{ok}");
        }
        // Dual-stack v4,v6 is accepted; same-family v4,v4 is rejected.
        c.secondary_service_cidr = Some("fd00:10:100::/112".parse().unwrap());
        assert!(c.validate().is_ok());
        c.secondary_service_cidr = Some("10.200.0.0/28".parse().unwrap());
        assert!(c.validate().is_err());
        c.secondary_service_cidr = Some("fd00::/48".parse().unwrap());
        assert!(c.validate().is_err());
        c.secondary_service_cidr = None;
        // Smaller than /29 (< 8 addresses) or non-zero host bits are rejected.
        c.service_cidr = "10.100.0.0/30".parse().unwrap();
        assert!(c.validate().is_err());
        c.service_cidr = "10.43.0.0/31".parse().unwrap();
        assert!(c.validate().is_err());
        c.service_cidr = Ipv4Cidr {
            addr: Ipv4Addr::new(10, 43, 0, 1),
            prefix: 16,
        };
        assert!(c.validate().is_err(), "host bits set");
        c.service_cidr = APISERVER_SERVICE_RANGE;
        c.compaction.interval = Duration::ZERO;
        assert!(c.validate().is_ok());
        c.compaction.interval = rk_apiserver::MAX_COMPACTION_DURATION + Duration::from_secs(1);
        assert!(c.validate().is_err());
        c.compaction = rk_apiserver::CompactionConfig::default();
        c.compaction.retention = rk_apiserver::MAX_COMPACTION_DURATION + Duration::from_secs(1);
        assert!(c.validate().is_err());
        // F-062: retention below the interval is a config error, never ignored.
        c.compaction =
            rk_apiserver::CompactionConfig::new(Duration::from_secs(600), Duration::from_secs(60));
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("--compaction-retention"), "{err}");
        c.compaction.retention = c.compaction.interval;
        assert!(c.validate().is_ok());
        c.compaction.interval = Duration::ZERO;
        c.compaction.retention = Duration::from_secs(1);
        assert!(
            c.validate().is_ok(),
            "disabled compaction ignores retention"
        );
        c.compaction = rk_apiserver::CompactionConfig::default();
    }

    /// Opus P2 (rk-controllers-workloads): with the controller manager the
    /// lease grace is NodeLifecycle's grace period and must outlast two
    /// kubelet Lease renewals; without it the server's own monitor keeps
    /// accepting short test graces.
    #[test]
    fn controller_node_lease_grace_has_a_floor() {
        let mut c = ServerConfig::for_tests("/tmp/x");
        c.agent_join = Some(AgentJoin {
            node_lease_grace: Duration::from_secs(3),
            ..AgentJoin::default()
        });
        c.enable_controllers = false;
        assert!(c.validate().is_ok());
        c.enable_controllers = true;
        assert!(c.validate().is_err());
        c.agent_join = Some(AgentJoin {
            node_lease_grace: MIN_CONTROLLER_NODE_LEASE_GRACE,
            ..AgentJoin::default()
        });
        assert!(c.validate().is_ok());
        c.agent_join = Some(AgentJoin::default());
        assert!(c.validate().is_ok());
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
    fn ha_election_ticks_default_validate_and_reach_the_voter() {
        let c = ha_test_config();
        let ha = c.ha.clone().unwrap();
        assert_eq!(ha.election_ticks, 20);
        let (data, pki) = (Path::new("/tmp/x"), Path::new("/tmp/x/pki"));
        let voter = ha.to_voter_config(data, pki, WalTuning::default());
        assert_eq!(voter.election_ticks, 20);
        let custom = HaClusterConfig {
            election_ticks: 30,
            ..ha
        };
        custom.validate().unwrap();
        let voter = custom.to_voter_config(data, pki, WalTuning::default());
        assert_eq!(voter.election_ticks, 30);
        for bad in [0, 1, 2, 601] {
            let mut bad_cfg = c.clone();
            if let Some(ha) = bad_cfg.ha.as_mut() {
                ha.election_ticks = bad;
            }
            let err = bad_cfg.validate().unwrap_err().to_string();
            assert!(err.contains("--raft-election-ticks"), "{bad}: {err}");
        }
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

    /// Audit round 2 DO1 / P1-3 / P1-4: external host & address selection:
    /// loopback binds stay loopback (never advertising an address the listener
    /// does not bind), wildcard `[::]` prefers IPv6 over IPv4 like upstream
    /// `ResolveBindAddress(::)`, and an explicit port on `--advertise-host` is
    /// never doubled.
    #[test]
    fn external_host_resolves_bind_like_upstream() {
        let mut c = ServerConfig::new("/x");
        // Loopback-only binds must advertise loopback, never a non-loopback host IP.
        c.bind_addr = "127.0.0.1:6443".parse().unwrap();
        assert_eq!(c.external_host(), "127.0.0.1");
        assert_eq!(c.external_address(6443), "127.0.0.1:6443");
        c.bind_addr = "[::1]:6443".parse().unwrap();
        assert_eq!(c.external_host(), "[::1]");
        assert_eq!(c.external_address(6443), "[::1]:6443");

        // Wildcard IPv4 resolves to host IPv4 (or 127.0.0.1 fallback).
        let want_v4 =
            choose_host_ipv4().map_or_else(|| "127.0.0.1".to_owned(), |ip| ip.to_string());
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        assert_eq!(c.external_host(), want_v4);

        // Pure wildcard selection rules for `[::]` (upstream preferIPv6) and `0.0.0.0`.
        let v6 = Some(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42));
        let v4 = Some(Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(
            resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6, v4, false),
            "[2001:db8::42]"
        );
        assert_eq!(
            resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None, v4, false),
            "10.0.0.5"
        );
        assert_eq!(
            resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None, v4, true),
            "[::1]"
        );
        assert_eq!(
            resolve_wildcard_external_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None, None, false),
            "[::1]"
        );
        assert_eq!(
            resolve_wildcard_external_host(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6, v4, false),
            "10.0.0.5"
        );
        assert_eq!(
            resolve_wildcard_external_host(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6, None, false),
            "127.0.0.1"
        );

        // Specific non-loopback binds advertise themselves.
        c.bind_addr = "10.9.8.7:6443".parse().unwrap();
        assert_eq!(c.external_host(), "10.9.8.7");
        c.bind_addr = "[2001:db8::5]:6443".parse().unwrap();
        assert_eq!(c.external_host(), "[2001:db8::5]");

        // Explicit --advertise-host without port gets listener port appended;
        // with port preserves that port without doubling.
        c.bind_addr = "127.0.0.1:6443".parse().unwrap();
        c.advertise_host = Some("api.example.test".into());
        assert_eq!(c.external_host(), "api.example.test");
        assert_eq!(c.external_address(6443), "api.example.test:6443");
        c.advertise_host = Some("api.example.test:9443".into());
        assert_eq!(c.external_host(), "api.example.test:9443");
        assert_eq!(c.external_address(6443), "api.example.test:9443");
        c.advertise_host = Some("[2001:db8::9]:9443".into());
        assert_eq!(c.external_host(), "[2001:db8::9]:9443");
        assert_eq!(c.external_address(6443), "[2001:db8::9]:9443");
        c.advertise_host = Some("2001:db8::9".into());
        assert_eq!(c.external_host(), "[2001:db8::9]");
        assert_eq!(c.external_address(6443), "[2001:db8::9]:6443");
    }

    /// Conformance `ServiceAccountIssuerDiscovery should support OIDC
    /// discovery of service account issuer`: the harness runs `--bind-addr
    /// 0.0.0.0:6443 --advertise-host 127.0.0.1 --node-ip <eth0>`; the
    /// discovery `jwks_uri` (and the serving-certificate SAN derived from it)
    /// must be the pod-reachable `kubernetes` endpoint, never loopback, while
    /// the admin kubeconfig keeps the loopback host.
    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn loopback_advertise_host_is_kubeconfig_only_on_cluster_listeners() {
        let mut c = ServerConfig::new("/x");
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        c.node_ip = "192.168.104.4".parse().unwrap();
        for adv in [
            "127.0.0.1",
            "127.0.0.1:6443",
            "localhost",
            "LOCALHOST:9443",
            "::1",
            "[::1]:6443",
        ] {
            c.advertise_host = Some(adv.to_owned());
            assert!(c.is_kubeconfig_only_host(adv), "{adv}");
            assert_eq!(c.external_host(), "192.168.104.4", "{adv}");
            assert_eq!(c.external_address(6443), "192.168.104.4:6443", "{adv}");
            assert_eq!(
                c.kubernetes_endpoint_ip(),
                Some(Ipv4Addr::new(192, 168, 104, 4)),
                "{adv}"
            );
        }
        c.advertise_host = Some("127.0.0.1".to_owned());
        assert_eq!(c.server_authority(6443), "127.0.0.1:6443");

        // Specific non-loopback listener: its own address.
        c.bind_addr = "10.9.8.7:6443".parse().unwrap();
        assert_eq!(c.external_host(), "10.9.8.7");

        // Non-loopback advertise hosts are used verbatim.
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        for adv in [
            "203.0.113.5",
            "api.example.test",
            "api.example.test:9443",
            "localhost.example",
        ] {
            c.advertise_host = Some(adv.to_owned());
            assert!(!c.is_kubeconfig_only_host(adv), "{adv}");
            assert_eq!(c.external_host(), adv);
        }

        // Loopback-only listeners keep advertising loopback.
        c.bind_addr = "127.0.0.1:6443".parse().unwrap();
        c.advertise_host = Some("127.0.0.1".to_owned());
        assert!(!c.is_kubeconfig_only_host("127.0.0.1"));
        assert_eq!(c.external_host(), "127.0.0.1");
        c.advertise_host = Some("localhost".to_owned());
        assert_eq!(c.external_host(), "localhost");

        // `[::]` with `bindv6only=1` accepts no IPv4: an IPv4 node IP is never
        // published; the IPv6 bind rules apply. Dual-stack `[::]` may use it.
        c.bind_addr = "[::]:6443".parse().unwrap();
        c.node_ip = "192.168.104.4".parse().unwrap();
        c.advertise_host = Some("127.0.0.1".to_owned());
        assert_eq!(
            c.kubernetes_endpoint_ip(),
            Some(Ipv4Addr::new(192, 168, 104, 4))
        );
        let v6_only_host = c.external_host_with(&|| true);
        assert_ne!(v6_only_host, "192.168.104.4");
        assert!(v6_only_host.parse::<Ipv4Addr>().is_err(), "{v6_only_host}");
        assert_eq!(
            v6_only_host,
            resolve_wildcard_external_host(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                choose_host_ipv6(),
                choose_host_ipv4(),
                true
            )
        );
        assert_eq!(c.external_host_with(&|| false), "192.168.104.4");
        // A specific IPv6 listener never takes the IPv4 endpoint either.
        c.bind_addr = "[2001:db8::5]:6443".parse().unwrap();
        assert_eq!(c.external_host_with(&|| false), "[2001:db8::5]");
        let yes: &dyn Fn() -> bool = &|| true;
        let no: &dyn Fn() -> bool = &|| false;
        assert!(listener_accepts_ipv4("0.0.0.0".parse().unwrap(), yes));
        assert!(!listener_accepts_ipv4("::".parse().unwrap(), yes));
        assert!(listener_accepts_ipv4("::".parse().unwrap(), no));
        assert!(!listener_accepts_ipv4("2001:db8::5".parse().unwrap(), no));

        // No usable `kubernetes` endpoint: fall back to the bind rules.
        c.bind_addr = "[::]:6443".parse().unwrap();
        c.node_ip = "127.0.0.1".parse().unwrap();
        c.advertise_host = Some("127.0.0.1".to_owned());
        assert_eq!(c.kubernetes_endpoint_ip(), None);
        c.advertise_host = None;
        let bind_rule = c.external_host();
        c.advertise_host = Some("127.0.0.1".to_owned());
        assert_eq!(c.external_host(), bind_rule);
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
