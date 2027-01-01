//! `rustkube agent`: a remote worker node joining a RustKube control plane.
//!
//! ```text
//! rustkube agent --server https://cp:6443 --ca-cert ca.crt --bootstrap-token abcdef.0123456789abcdef \
//!                --node-name worker-1 [--node-ip IP] [--kubelet-port PORT] [--data-dir DIR] \
//!                [--pod-cidr CIDR] [--fake-runtime | --runtime-socket PATH] [--cert-rotation-fraction F] \
//!                [--cert-expiration-secs N] [--enable-proxy | --disable-proxy]
//! rustkube agent --bootstrap-kubeconfig bootstrap.kubeconfig --node-name worker-1 …
//! rustkube agent --kubeconfig node.kubeconfig --node-name worker-1 \
//!                [--register-with-taints KEY[=VALUE]:EFFECT,…] [--node-labels KEY=VALUE,…] …
//! ```
//!
//! # Joining an upstream (K3s / kubeadm) control plane
//!
//! `--kubeconfig` (upstream kubelet `--kubeconfig` without a bootstrap
//! kubeconfig) joins with a pre-minted node credential instead of the TLS
//! bootstrap below: a kubeconfig whose user is a `CN=system:node:<name>`,
//! `O=system:nodes` `clientAuth` client certificate signed by the cluster's
//! client CA, e.g. a `kubernetes.io/kube-apiserver-client-kubelet` CSR an
//! operator approved with `kubectl certificate approve` (K3s does not
//! auto-approve bootstrap CSRs). The certificate is checked before anything
//! is written (subject, EKU, validity now); it is never rotated by the agent
//! (an operator replacing `client-certificate` / `client-key` files is
//! picked up live). `--register-with-taints` / `--node-labels` set the
//! registration taints / labels and are validated against what upstream
//! `NodeRestriction` lets a kubelet set, so a forbidden label fails at
//! startup instead of as a `403` from the API server.
//!
//! # Lifecycle
//!
//! 1. **TLS bootstrap** ([`enroll_client_certificate`]): unless a still
//!    valid `system:node:<name>` client certificate is already on disk, the
//!    agent authenticates with the bootstrap token (group
//!    `system:bootstrappers`), generates a fresh ECDSA P-256 key + PKCS#10
//!    request (`CN=system:node:<name>`, `O=system:nodes`), PERSISTS it with
//!    its CSR name as a [`PendingEnrollment`]
//!    (`<data-dir>/pki/kubelet-client-pending.pem`, `0600`, `O_NOFOLLOW`,
//!    fsync + rename), creates a `certificates.k8s.io/v1` CSR for
//!    `kubernetes.io/kube-apiserver-client-kubelet` and waits until the
//!    control plane's approver/signer issued it. After a crash or a lost
//!    response the restarted agent resumes that EXACT request (same name,
//!    same key; re-created if it vanished) instead of a new key the
//!    node-identity claim would refuse; the pending file is removed only
//!    after the certificate + key are installed, and discarded when the
//!    request is definitively `Denied` / `Failed`.
//!    Before anything is published the issued leaf must carry exactly the
//!    CSR's public key, the `clientAuth` EKU, the requested subject, and a
//!    validity window containing *now*.
//! 2. The certificate **and** key are written as ONE PEM file
//!    (`<data-dir>/pki/kubelet-client-current.pem`, `0600`, atomic rename) so
//!    a reader can never pair a new certificate with an old key. The `pki`
//!    directory is opened `O_NOFOLLOW` (never chmod-ed through a symlink) and
//!    an existing credential file is only trusted when it is a regular,
//!    non-symlink, owner-only file of bounded size.
//! 3. **mTLS**: every further request (kubelet Node registration, Lease
//!    heartbeat, Pod sync and status) uses an `rk-client-remote` client
//!    whose credential source is that file, re-read live on change.
//! 4. **Rotation** ([`rotation_deadline`]): at `issued_at + fraction *
//!    (not_after - issued_at)` (never sooner than [`MIN_ROTATION_INTERVAL`]
//!    after the previous attempt) the agent requests a new certificate,
//!    authenticated as itself (`selfnodeclient` auto-approval), and atomically
//!    replaces the file; the client swaps its connection pool on the next
//!    request, so the kubelet keeps syncing and heartbeating throughout.
//! 5. **Service proxy** ([`AgentProxy`]): `rk-proxy` watches Services and
//!    EndpointSlices over the same rotating mTLS client and programs the
//!    node's `nf_tables` ClusterIP/NodePort dataplane (on by default with a
//!    real runtime; `--enable-proxy` / `--disable-proxy` override). The
//!    table lifecycle is the embedded node's (`rustkube-server-single`):
//!    the per-`(netns, table)` [`TableOwnership`] lock is taken before any
//!    netlink write and held until teardown; the table's owner marker is
//!    the stable per-node marker persisted under `--data-dir`
//!    ([`rustkube_server_single::proxy_owner`], `0600` + `fsync`), so a
//!    restart after `SIGKILL` / power loss re-adopts the table its
//!    predecessor left behind while a table carrying any other marker is
//!    still refused untouched. RC16FC-07: every stop (`SIGTERM`, restart,
//!    upgrade, a proxy failure, a host shutdown) keeps the table for the
//!    pods the runtime keeps running, and the next start re-adopts it; a
//!    start without the proxy (`--disable-proxy`, or a fake runtime
//!    without `--enable-proxy`) retires it ([`AgentProxy::OffRetireStale`]),
//!    and `rustkube uninstall` removes it. A completed host shutdown
//!    discards it with the kernel state.
//! 6. **Kubelet endpoint** ([`kubelet_endpoint`]): `--node-ip`:`--kubelet-port`
//!    serves `/containerLogs`, `/exec`, `/attach`, `/portForward`,
//!    `/metrics/resource` and `/stats/summary` with a `kubelet-serving`
//!    certificate the node requests as itself (approved by a cluster admin,
//!    never automatically), to mTLS clients of its client CA authorized by
//!    `SubjectAccessReview`; the bound port is published in the Node's
//!    `status.daemonEndpoints.kubeletEndpoint`.
//!
//! The control plane must run in agent-join mode (`--enable-agent-join`
//! and/or `--bootstrap-token`):
//! the multi-node Node authorizer and `NodeRestriction` then confine this
//! agent to its own Node, Lease and the Secrets/ConfigMaps/PVCs/PVs of Pods
//! bound to it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_authn::csr::usages;
use rk_authn::{
    SIGNER_KUBE_APISERVER_CLIENT_KUBELET, decode_pem_all, generate_node_client_csr,
    parse_certificate, write_secret_file_atomic,
};
use rk_client_api::{
    CreateOptions, GetOptions, Identity, NamespaceScope, RequestContext, RkClient,
};
use rk_client_remote::{
    CaTrust, ClientAuth, ClientCertSource, ClientCertValidator, RemoteClient, RemoteClientConfig,
};
use rk_controller_manager::csr::CsrObj;
use rk_controller_manager::resource::Kube;
use rk_informer::{InformerConfig, SharedInformerFactory, ShutdownController, ShutdownSignal};
use rk_kubelet::adapters::{CniAddGate, CniNetwork, OciImageService};
use rk_kubelet::clock::SystemClock;
use rk_kubelet::config::TaintSpec;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::node_drain::CordonState;
use rk_kubelet::node_shutdown::LeaveMode;
use rk_kubelet::volumes::HostVolumeManager;
use rk_kubelet::{Deps, Kubelet, KubeletConfig, KubeletEnv};
use rk_proxy::bridge_nf::{self, BridgeNfOutcome, SysBridgeHost};
use rk_proxy::rk_netpol::Cidr;
use rk_proxy::rk_netpol_nft::{NETPOL_OWNER_PREFIX, NETPOL_TABLE, NetpolApplier};
use rk_proxy::rk_proxy_nft::{FakeNftBackend, NetlinkNftBackend, NftBackend, TableOwnership};
use rk_proxy::{
    NetpolController, NetpolControllerConfig, NetpolHandle, NetworkPolicyMode, ProxyController,
    ProxyControllerConfig, ProxyErrorKind, ProxyHandle, ProxyRunOutcome,
};
use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig};
use rustkube_oci::RegistryConfig;
use rustkube_server_single::netpol_addon::{self, BridgeWatch};
use rustkube_server_single::netpol_gate::{NodeCidrsWatch, gate_hold, netpol_gate_learner};
use rustkube_server_single::node_metrics::UsageMode;
use rustkube_server_single::pod_overlay::{self, PodNetworkSettings};
use rustkube_server_single::{
    NodeClient, NodeImageService, NodeNftBackend, NodePodNetwork, NodePodRuntime, NodeRuntime,
    NodeVolumeManager, UnifiedKubeletEnv, open_node_netlink_proxy,
};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

pub mod cluster_settings;
pub mod control;
mod cri;
mod cri_server;
mod cri_service;
mod cri_stats;
pub mod default_network;
mod kubelet_config;
pub mod kubelet_endpoint;
pub mod kubelet_webhook;
mod loopback_ports;
pub mod node_ip;
pub mod overlay_identity;
pub mod server_lb;
mod token_file;

use token_file::{read_bootstrap_token_file, read_private_file};

use kubelet_endpoint::EndpointState;

/// Usage of `rustkube agent`.
pub const USAGE: &str = "\
usage: rustkube agent [OPTIONS]
       rustkube agent drain|rejoin|status [OPTIONS]
       rustkube agent cri-service --cri-socket <PATH> [OPTIONS]

Joins this host to a RustKube control plane as a worker node.

options:
  --server <URL>[,<URL>...]       control-plane API URL(s) (https://HOST:PORT), repeatable;
                                  fails over to the CA-verified ones and the published ones
  --ca-cert <PATH>                cluster CA certificate (PEM)
  --bootstrap-token <ID.SECRET>   kubelet TLS bootstrap token
  --bootstrap-token-file <PATH>   read kubelet TLS bootstrap token from a private (0600,
                                  non-symlink) file when bootstrapping (keeps token off argv;
                                  an already-joined node restarts without reading it)
  --bootstrap-kubeconfig <PATH>   kubeconfig with server, CA and bootstrap token
                                  (instead of --server/--ca-cert/--bootstrap-token[-file])
  --kubeconfig <PATH>             node kubeconfig with server, CA and a pre-minted
                                  system:node:<NAME> client certificate (no TLS
                                  bootstrap, no rotation; e.g. K3s / kubeadm)
  --node-name <NAME>              Node name (identity system:node:<NAME>)
  --ipv6-node-network <IP,CIDR> Secondary IPv6 node address and routed local pod subnet
                                  Alternatively pair --node-ip IPv4,IPv6 with --pod-cidr v4CIDR,v6CIDR
  --node-ip <IP>                  Node InternalIP (default: this host's source address toward
                                  the API server, so peers can route to its pods)
  --kubelet-port <PORT>           kubelet HTTPS endpoint port on the node IP (logs, exec,
                                  attach, port-forward, stats; default: 0 = an ephemeral
                                  port); the bound port is published in the Node's
                                  status.daemonEndpoints.kubeletEndpoint.Port. With
                                  --bootstrap-kubeconfig / --kubeconfig it requires
                                  --client-ca-file (without both: no endpoint)
  --healthz-port <PORT>           loopback-only (127.0.0.1) kubelet /healthz HTTP port
                                  (default: 0 = disabled; upstream: 10248)
  --read-only-port <PORT>         loopback-only (127.0.0.1) restricted read-only HTTP port
                                  (/metrics, /metrics/cadvisor, /metrics/resource,
                                  /stats/summary, /healthz; default: 0 = disabled; upstream: 10255)
  --client-ca-file <PATH>         CA bundle (PEM) the API server's kubelet client
                                  certificate must chain to (default: --ca-cert in
                                  bootstrap-token mode; never the kubeconfig's server CA)
  --data-dir <PATH>               agent state root (default: /var/lib/rustkube-agent)
  --log-root <PATH>               CRI pod-log root (default: <data-dir>/logs; must match
                                  rustkube-rt --log-root)
  --kubelet-config <PATH>         v1beta1 file read on startup (fileCheckFrequency and
                                  seccompDefault, singleProcessOOMKill, kubeReserved.memory,
                                  authenticated loopback HTTPS with optional local TLS
                                  cert/key and client CA, other settings ignored)
  --pod-manifest-path <PATH>      directory or file of static Pod manifests (default: disabled)
  --volume-plugin-dir <PATH>      FlexVolume plugin directory (default: /usr/libexec/kubernetes/kubelet-plugins/volume/exec)
  --enable-system-log-query       let clients with get nodes/log read the node's journal and
                                  /var/log through the kubelet's /logs/?query= (default: off)
  --pod-cidr <CIDR>               spec.podCIDR registered for this Node
  --register-with-taints <LIST>   registration taints KEY[=VALUE]:EFFECT[,…]
                                  (EFFECT: NoSchedule, PreferNoSchedule, NoExecute)
  --node-labels <LIST>            extra Node labels KEY=VALUE[,…] (only labels upstream
                                  NodeRestriction lets a kubelet set)
  --fake-runtime                  in-memory fake container runtime (tests/sandboxes)
  --insecure-registry <HOST:PORT> use HTTP for this loopback registry only (localhost,
                                  127.0.0.0/8 or [::1], explicit port, repeatable).
                                  Image pulls use HTTPS by default.
  --allow-absolute-oci-tar-paths  opt in to stripping leading `/` from regular-file and
                                  directory OCI tar member paths before strict relative
                                  unpacking (default: off)
  --runtime-socket <PATH>         rustkube-rt API socket (default: /run/rustkube/rt.sock);
                                  run that rustkube-rt with --volume-root <data-dir>/kubelet/pods
                                  (hostPath volumes are passed as pinned SCM_RIGHTS fds)
  --cri-endpoint <PATH>           opt-in CRI v1 runtime Unix socket (requires --features cri;
                                  e.g. /run/containerd/containerd.sock); excludes --fake-runtime,
                                  --runtime-socket, --cgroup-parent, --cni-conf-dir, --cni-bin-dir
  --cri-staging-root <PATH>       kubelet-owned staging dir for non-private volumes with
                                  --cri-endpoint (default: /run/rustkube/cri-staging)
  --cni-conf-dir <PATH>           CNI network config dir (default: /etc/cni/net.d; when it has
                                  no config and ptp, host-local and portmap are installed, the
                                  agent writes <data-dir>/cni/net.d/10-rustkube.conflist over the
                                  Node's spec.podCIDR from the control plane and routes the other
                                  Nodes' podCIDRs via their InternalIPs: one L2 segment only)
  --no-default-cni                never write that default CNI config nor its routes
  --cluster-cidr <CIDR>           the cluster pod network (the control plane's --pod-cidr) the
                                  default CNI config trusts (default: read from
                                  kube-system/rustkube-node-config; required for the default
                                  network when the control plane does not publish it)
  --node-cidr-mask-size <N>       its per-Node block size (default: /24, or the --cluster-cidr
                                  prefix when smaller)
  --pod-network-backend <MODE>    how that default network reaches other Nodes: host-gw
                                  (default; one L2 segment), vxlan (a VXLAN overlay to every
                                  Node) or auto (host-gw on-link, VXLAN behind a router);
                                  with vxlan/auto new pods get the overlay MTU (underlay - 50)
                                  (default: the control plane's, else host-gw; workers
                                  that ran without it beside a vxlan control plane: pass
                                  host-gw while upgrading until every worker is upgraded)
  --vxlan-vni <N>                 VXLAN network id of that overlay (default: the control
                                  plane's, else 1; one differing from an overlay control
                                  plane's refuses to start)
  --vxlan-port <PORT>             its UDP port, open between Nodes (default: the control
                                  plane's, else 8472; one differing from an overlay control
                                  plane's refuses to start, as
                                  does vxlan when another vxlan device such as K3s flannel.1
                                  holds it on the same VNI)
  --vxlan-device <NAME>           its device (default: rk.vxlan)
  --cni-bin-dir <PATH>            CNI plugin dir (default: /opt/cni/bin, then /usr/libexec/cni
                                  and /usr/lib/cni for the default config)
  --cluster-dns <IP>[,<IP>…]      cluster DNS Service IP(s) written into ClusterFirst pods'
                                  resolv.conf (upstream kubelet --cluster-dns; repeatable;
                                  default: the control plane's --cluster-dns, read from
                                  kube-system/rustkube-node-config after joining; a
                                  --kubeconfig node falls back to the host's resolvers)
  --cluster-domain <DOMAIN>       cluster DNS domain for pod search paths (default: the
                                  control plane's --cluster-domain, else cluster.local)
  --resolv-conf <PATH>            host resolv.conf for dnsPolicy=Default and the upstream
                                  search suffixes (default: /etc/resolv.conf; on
                                  systemd-resolved hosts /run/systemd/resolve/resolv.conf)
  --cgroup-parent <PATH>          that rustkube-rt's --cgroup-parent: where pod usage is
                                  read (/metrics/resource, /stats/summary) and pods are
                                  stopped if rt died (default: /sys/fs/cgroup/rustkube)
  --cert-rotation-fraction <F>    rotate the client cert at F of its lifetime (default: 0.7)
  --cert-expiration-secs <N>      requested client-cert lifetime (CSR expirationSeconds)
  --shutdown-grace-period <DUR>   graceful node shutdown: a host shutdown/reboot
                                  (systemd-logind) waits up to this long while pods are
                                  terminated, critical pods last (default: 30s; 0 = off;
                                  off without logind); an agent stop never triggers it
  --shutdown-grace-period-critical-pods <DUR>
                                  the part of it kept for critical pods (default: a third)
  --shutdown-grace-period-by-pod-priority <PRIO=SECS,...>
                                  per-priority budgets instead (e.g. 2000000000=10,0=20)
  --eviction-hard <EXPR>          hard eviction thresholds, kubelet syntax; replaces the
                                  default (memory.available<100Mi,nodefs.available<10%,
                                  nodefs.inodesFree<5%,imagefs.available<15%,
                                  imagefs.inodesFree<5%)
  --eviction-soft <EXPR>          soft eviction thresholds (need a grace period each)
  --eviction-soft-grace-period <EXPR>
                                  their grace periods (memory.available=1m30s)
  --eviction-minimum-reclaim <EXPR>
                                  minimum reclaim per signal (memory.available=100Mi)
  --eviction-pressure-transition-period <DURATION>
                                  how long a pressure condition outlives its threshold
                                  (default: 5m)
  --eviction-max-pod-grace-period <SECS>
                                  max pod grace period for soft evictions (default: 0)
  --eviction-monitoring-period <DURATION>
                                  eviction housekeeping interval (default: 10s)
  --eviction-psi-accelerate <EXPR>
                                  PSI some avg10 % accelerating soft eviction
                                  (default: memory=20,io=20)
  --eviction-psi-min <EXPR>       minimum PSI some avg10 % required to evict (default: off)
  --no-local-csi                  do not run the built-in local.csi.rustkube.io node
                                  driver (its volumes then fail; external drivers still work)
  --adopt-k3s-local-path          serve K3s local-path volumes (Retain only) from an
                                  existing /var/lib/rancher/k3s/storage on this node;
                                  without it a host holding that root keeps CSI volumes
                                  held (never set up some other way)
  --no-drain-on-sleep             keep pods running across a suspend / lid close
                                  (default: drain before the host sleeps, within the
                                  shutdown grace period, and rejoin on resume)
  --enable-proxy                  run the rk-proxy nftables Service proxy
                                  (default with a real runtime)
  --disable-proxy                 do not run the Service proxy
                                  (default with --fake-runtime)
  --network-policy <native|off>   NetworkPolicy enforcement: native nftables (default;
                                  off with --fake-runtime; without the flag a RustKube
                                  control plane's --network-policy=off is followed), or
                                  off (the CNI enforces; a table left by a native run is
                                  removed)
  --lb-interface <IFACE>          interface answering ARP/NDP for this node's load-balancer
                                  addresses when the control plane runs --lb-mode=l2
                                  (default: the one routing to the first pool)
  --device-plugin-dir <PATH>      device plugin dir: kubelet.sock is served there while the
                                  runtime can create device nodes (default:
                                  /var/lib/kubelet/device-plugins; empty: no device plugins).
                                  On the default dir, pre-existing non-hidden *.sock sockets
                                  are unlinked after kubelet.sock binds so plugins watching
                                  their own socket restart and re-register; custom dirs leave
                                  other sockets alone unless --clear-device-plugin-sockets is
                                  set
  --clear-device-plugin-sockets   opt in to removing pre-existing non-hidden *.sock sockets
                                  on start in a custom dedicated --device-plugin-dir (never
                                  use on a shared directory such as /run; default: off for
                                  custom paths, always on for the default path)
  --memory-profile <MODE>         memory footprint preset: default or low (2 Tokio workers,
                                  12 blocking threads, 256 KiB/1 MiB HTTP/2 client windows,
                                  and 2 concurrent OCI layers)
  -h, --help                      show this help

preserved / imported Nodes (after `rustkube migrate import-snapshot`):
  Bootstrap tokens for existing Node names get NodeIdentityAlreadyClaimed. Do
  not delete/recreate Nodes or approve bootstrap CSRs. As `system:masters`,
  submit/approve a `kubernetes.io/kube-apiserver-client-kubelet` CSR for
  `CN=system:node:<NAME>, O=system:nodes` (usages `digital signature`, `client
  auth`; creates `kube-system/rk-node-claim-<NAME>`), pre-seed
  `<data-dir>/pki/kubelet-client-current.pem` (0600, cert+key PEM), and start
  with `--server`/`--ca-cert`/`--bootstrap-token-file` (unread once present) for
  `selfnodeclient` rotation (`--kubeconfig` stays static). Do not trust stale
  Ready; verify UID, newer `lastHeartbeatTime`, `kubeletVersion`, and Lease.

commands (talk to the running agent over <data-dir>/agent.sock, root only):
  drain [--grace <DUR>] [--critical <DUR>]
                                  leave but stay connected: cordon the node (it stays
                                  Ready), reject new pods and terminate running ones
                                  (replaced elsewhere at once); default budget: the
                                  agent's --shutdown-grace-period*, else 30s
  rejoin                          end a drain: admit pods again, lift the drain cordon
                                  (an operator's `kubectl cordon` is kept)
  status                          leave mode and cordon of the running agent
  common: --data-dir <PATH> (default /var/lib/rustkube-agent),
          --if-running (exit 0 when no agent is running)
";

/// Default state root.
pub const DEFAULT_AGENT_DATA_DIR: &str = "/var/lib/rustkube-agent";
/// Default `--cluster-domain` (the control plane's default too).
pub const DEFAULT_CLUSTER_DOMAIN: &str = "cluster.local";
/// Default `--resolv-conf`.
pub const DEFAULT_RESOLV_CONF: &str = "/etc/resolv.conf";
/// Default `--cert-rotation-fraction` (upstream kubelet rotates at 70-90 %).
pub const DEFAULT_ROTATION_FRACTION: f64 = 0.7;
/// File holding the current client certificate + key (one PEM).
pub const CLIENT_CERT_FILE: &str = "kubelet-client-current.pem";
/// File holding the pending (persisted before submission, not yet
/// installed) enrollment: CSR name, request and private key
/// ([`PendingEnrollment`]).
pub const PENDING_ENROLLMENT_FILE: &str = "kubelet-client-pending.pem";
/// Lock file (`0600`, `O_NOFOLLOW`) inside `<data-dir>/pki` whose exclusive
/// `flock` serializes every enrollment / rotation of that data dir across
/// processes ([`EnrollLock`]).
pub const ENROLL_LOCK_FILE: &str = ".enroll.lock";
/// How long a CSR may stay un-issued before bootstrap/rotation gives up.
pub const CSR_ISSUE_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval of `GET` polls while waiting for issuance.
const CSR_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Retry pause after a failed rotation attempt.
const ROTATION_RETRY: Duration = Duration::from_secs(1);
/// Minimum spacing between two scheduled rotation attempts, so a short or
/// backdated certificate can never drive a hot CSR loop.
pub const MIN_ROTATION_INTERVAL: Duration = Duration::from_secs(1);
/// Upper bound of the combined certificate + key file.
pub const MAX_CERT_FILE_BYTES: u64 = 64 * 1024;
/// Interval at which the mTLS client re-checks the credential file.
///
/// `rk-client-remote` stats the file before reading PEM/key bytes, so 2 s keeps
/// steady-state overhead negligible while still picking up rotated certs well
/// within renewal windows and live-rotation tests.
const CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(2);

/// Agent error (one boxed message: 8 bytes on the stack).
#[derive(Debug)]
pub struct AgentError(Box<str>);

const _: () = assert!(core::mem::size_of::<AgentError>() <= 24);

impl core::fmt::Display for AgentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AgentError {}

#[cold]
#[inline(never)]
fn agent_err(msg: impl Into<String>) -> AgentError {
    AgentError(msg.into().into_boxed_str())
}

/// Container runtime of the agent's kubelet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentRuntime {
    /// In-memory fake runtime, images, volumes and network.
    Fake,
    /// An already running `rustkube-rt` at `socket` (+ OCI images, host
    /// volumes, `rk-cni`).
    Rt {
        /// `rustkube-rt` API socket.
        socket: PathBuf,
        /// CNI config dir.
        cni_conf_dir: PathBuf,
        /// CNI plugin dir.
        cni_bin_dir: PathBuf,
        /// That `rustkube-rt`'s `--cgroup-parent` (pod cgroups are
        /// `<parent>/pod-<uid>`): pod / container usage of the kubelet
        /// endpoint and offline pod teardown.
        cgroup_parent: PathBuf,
    },
    /// Opt-in CRI v1 runtime (`--features cri`, `--cri-endpoint <socket>`):
    /// external `containerd` / CRI-O owns pod networking and container execution.
    #[cfg(feature = "cri")]
    Cri {
        /// Canonical Unix socket path of the CRI v1 runtime.
        socket: PathBuf,
        /// Kubelet-owned directory where non-private volumes are staged.
        staging_root: PathBuf,
    },
}

/// The bridge prerequisite check ([`bridge_nf::ensure`] where the enforcer
/// runs). [`AgentConfig::netpol_bridge_probe`] substitutes it for
/// [`AgentNetpol::Fake`] (tests, F-208).
#[derive(Clone)]
pub struct NetpolBridgeProbe(pub Arc<dyn Fn() -> BridgeNfOutcome + Send + Sync>);

impl core::fmt::Debug for NetpolBridgeProbe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NetpolBridgeProbe")
    }
}

/// NetworkPolicy enforcement of the agent (`--network-policy`).
#[derive(Clone, Default)]
pub enum AgentNetpol {
    /// Not enforced, nothing touched (`--fake-runtime` default).
    #[default]
    Off,
    /// `--network-policy=off`: not enforced; a `inet rustkube_netpol` table
    /// left by an earlier native run on this host is removed.
    OffRemoveStale,
    /// Native nftables enforcement on the host.
    Native,
    /// Native enforcement inside the network namespace at this path.
    NativeInNetns(PathBuf),
    /// Native enforcement into an in-memory `nf_tables` fake (tests).
    Fake(Arc<FakeNftBackend>),
}

impl core::fmt::Debug for AgentNetpol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Off => "Off",
            Self::OffRemoveStale => "OffRemoveStale",
            Self::Native => "Native",
            Self::NativeInNetns(_) => "NativeInNetns",
            Self::Fake(_) => "Fake",
        })
    }
}

/// Service proxy of the agent.
#[derive(Clone, Default)]
pub enum AgentProxy {
    /// No Service proxy.
    #[default]
    Off,
    /// `rk-proxy` programming the host's `nf_tables` over netlink.
    Nftables,
    /// `rk-proxy` programming the `nf_tables` of the network namespace at
    /// this path (e.g. `/proc/<pid>/ns/net` or `/run/netns/<name>`) while
    /// the agent itself runs in another one: the `NETLINK_NETFILTER` socket
    /// is opened inside that namespace and stays bound to it. The
    /// `healthCheckNodePort` server is disabled (it would listen in the
    /// agent's namespace, not the dataplane's).
    NftablesInNetns(PathBuf),
    /// `rk-proxy` programming an in-memory verifying `nf_tables` backend
    /// (tests/sandboxes: the dataplane state is inspectable via
    /// [`FakeNftBackend::state_snapshot`]).
    Fake(Arc<FakeNftBackend>),
    /// RC16FC-07-A2-1 / R3-5: every start without a Service proxy
    /// (`--disable-proxy`, or a fake runtime without `--enable-proxy`): the
    /// `inet rustkube_proxy` table a previous run from this `--data-dir`
    /// kept on the host (its persisted owner marker) is retired before the
    /// kubelet starts, since nothing reconciles it any more
    /// ([`rustkube_server_single::proxy_owner::retire_persisted_owner_table`]).
    /// Without a persisted marker nothing touches the host, so a fresh
    /// sandbox stays host-free.
    OffRetireStale,
    /// [`Self::OffRetireStale`] against an in-memory backend (tests).
    OffRetireStaleFake(Arc<FakeNftBackend>),
}

impl core::fmt::Debug for AgentProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Off => "Off",
            Self::Nftables => "Nftables",
            Self::NftablesInNetns(_) => "NftablesInNetns",
            Self::Fake(_) => "Fake",
            Self::OffRetireStale => "OffRetireStale",
            Self::OffRetireStaleFake(_) => "OffRetireStaleFake",
        })
    }
}

impl AgentProxy {
    /// `true` when a Service proxy runs (not [`AgentProxy::Off`] or a
    /// retiring variant).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !matches!(
            self,
            Self::Off | Self::OffRetireStale | Self::OffRetireStaleFake(_)
        )
    }
}

/// How the agent authenticates its TLS bootstrap.
#[derive(Clone)]
pub enum BootstrapSource {
    /// Explicit server URL + CA file + bootstrap token.
    Token {
        /// API server URL.
        server: String,
        /// Cluster CA certificate (PEM file).
        ca_cert: PathBuf,
        /// `<id>.<secret>`.
        token: Zeroizing<String>,
    },
    /// Explicit server URL + CA file + private (`0600`) file holding `<id>.<secret>`.
    /// Read only when the node has no usable client certificate yet.
    TokenFile {
        /// API server URL.
        server: String,
        /// Cluster CA certificate (PEM file).
        ca_cert: PathBuf,
        /// Path to the `0600` non-symlink file containing `<id>.<secret>`.
        token_file: PathBuf,
    },
    /// A bootstrap kubeconfig (server, CA and token inside).
    Kubeconfig(PathBuf),
    /// A ready node kubeconfig (`--kubeconfig`): server, CA and a
    /// pre-minted `system:node:<name>` client certificate + key. No TLS
    /// bootstrap and no CSR rotation (see the module docs).
    NodeKubeconfig(PathBuf),
}

impl core::fmt::Debug for BootstrapSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Token {
                server, ca_cert, ..
            } => f
                .debug_struct("Token")
                .field("server", server)
                .field("ca_cert", ca_cert)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::TokenFile {
                server,
                ca_cert,
                token_file,
            } => f
                .debug_struct("TokenFile")
                .field("server", server)
                .field("ca_cert", ca_cert)
                .field("token_file", token_file)
                .finish(),
            Self::Kubeconfig(p) => f.debug_tuple("Kubeconfig").field(p).finish(),
            Self::NodeKubeconfig(p) => f.debug_tuple("NodeKubeconfig").field(p).finish(),
        }
    }
}

/// `rustkube agent` configuration.
#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// TLS bootstrap credentials.
    pub bootstrap: BootstrapSource,
    /// Node name.
    pub node_name: String,
    /// Node `InternalIP`.
    pub node_ip: String,
    /// Secondary address and routed pod block on this node.
    pub ipv6_node_network: Option<rustkube_server_single::config::Ipv6NodeNetwork>,
    /// Replace [`Self::node_ip`] at start with the source address toward
    /// the API server ([`node_ip`], F-125): set by the command line when
    /// `--node-ip` is not given.
    pub node_ip_auto: bool,
    /// Kubelet endpoint port on [`Self::node_ip`] (`0`: an ephemeral port;
    /// the bound one is published, see [`kubelet_endpoint`]); `None`:
    /// [`kubelet_endpoint::DEFAULT_KUBELET_PORT`] in bootstrap-token mode,
    /// no endpoint otherwise ([`kubelet_endpoint::endpoint_plan`]).
    pub kubelet_port: Option<u16>,
    /// Optional loopback-only (`127.0.0.1`) `/healthz` port (`0`: disabled).
    pub healthz_port: u16,
    /// Optional loopback-only (`127.0.0.1`) read-only metrics/summary port (`0`: disabled).
    pub read_only_port: u16,
    /// CA bundle inbound kubelet-endpoint client certificates must chain to
    /// (`--client-ca-file`; see [`kubelet_endpoint::endpoint_plan`]).
    pub client_ca_file: Option<PathBuf>,
    /// State root (`pki/`, `kubelet/`, `logs/`).
    pub data_dir: PathBuf,
    /// Optional CRI pod-log root override (`--log-root`; default `<data-dir>/logs`).
    pub log_root: Option<PathBuf>,
    /// Optional static pod manifest directory or file (`--pod-manifest-path`;
    /// disabled by default).
    pub pod_manifest_path: Option<PathBuf>,
    /// Optional startup configuration for static scans and seccomp.
    pub kubelet_config: Option<PathBuf>,
    /// Optional FlexVolume plugin directory override (`--volume-plugin-dir`;
    /// default [`rk_kubelet::config::defaults::VOLUME_PLUGIN_DIR`]).
    pub volume_plugin_dir: Option<PathBuf>,
    /// Serve node log queries on the kubelet's `/logs/`
    /// (`--enable-system-log-query`; default off).
    pub enable_system_log_query: bool,
    /// `spec.podCIDR`.
    pub pod_cidr: Option<String>,
    /// Registration taints (`--register-with-taints`).
    pub taints: Vec<TaintSpec>,
    /// Extra Node labels (`--node-labels`).
    pub labels: BTreeMap<String, String>,
    /// Kubelet runtime.
    pub runtime: AgentRuntime,
    /// Opt-in read-only CRI v1 Unix socket exposure (`--expose-cri-socket`, default OFF).
    pub cri_server: cri_server::ExposeCriSocketConfig,
    /// CRI socket that `/metrics/cadvisor` takes pod and container metrics from
    /// (`--cri-stats-endpoint`; `None` = read cgroups directly).
    pub cri_stats_endpoint: Option<PathBuf>,
    /// Exact loopback registry authorities explicitly configured for HTTP.
    pub insecure_registries: Vec<String>,
    /// Explicitly opt in to stripping leading `/` from regular-file and
    /// directory tar member paths during OCI layer unpack (strictly rejected
    /// by default).
    pub allow_absolute_oci_tar_paths: bool,
    /// Use the default pod network when the CNI conf dir has no config
    /// ([`default_network`]; cleared by `--cni-conf-dir` / `--no-default-cni`).
    pub default_cni: bool,
    /// Rotate at this fraction of the certificate lifetime (`0 < f < 1`).
    pub rotation_fraction: f64,
    /// Requested certificate lifetime (`None`: the signer's maximum).
    pub cert_expiration: Option<Duration>,
    /// Service proxy.
    pub proxy: AgentProxy,
    /// NetworkPolicy enforcement.
    pub network_policy: AgentNetpol,
    /// `--network-policy` was given. F-189: otherwise an enforcing default
    /// follows the RustKube control plane's published mode
    /// ([`cluster_settings::apply_netpol`]): its `off` removes the node-wide
    /// read grant the enforcer needs.
    pub network_policy_explicit: bool,
    /// Node Lease renew interval override (`None`: kubelet default).
    pub lease_renew_interval: Option<Duration>,
    /// `--lb-interface`: where this node's layer-2 load-balancer speaker
    /// answers when the control plane runs `--lb-mode=l2` (default: the
    /// interface routing to the first pool).
    pub lb_interface: Option<String>,
    /// How the default pod network reaches other Nodes
    /// (`--pod-network-backend`, `--vxlan-*`).
    pub pod_overlay: PodNetworkSettings,
    /// Which of those were given (the rest come from the control plane,
    /// [`cluster_settings::apply_overlay`]).
    pub pod_overlay_given: cluster_settings::OverlayGiven,
    /// Cluster DNS Service IPs for `ClusterFirst` pods (`--cluster-dns`;
    /// empty: those pods fall back to the host's resolvers, as upstream).
    pub cluster_dns: Vec<String>,
    /// Cluster DNS domain (`--cluster-domain`).
    pub cluster_domain: String,
    /// `--cluster-domain` was given: kept over the published domain.
    pub cluster_domain_explicit: bool,
    /// The control plane's pod network policy (published, [`cluster_settings`]):
    /// every Node podCIDR the default pod network routes must fit it (F-126).
    pub pod_network: Option<rustkube_server_single::node_ipam::NodeCidrPolicy>,
    /// Cluster-wide Service NodePort range published by the control plane
    /// (`None`: use the Kubernetes default `30000-32767`).
    pub service_node_port_range: Option<rk_apiserver::alloc::NodePortRange>,
    /// Fill unset cluster settings from the control plane after enrollment
    /// ([`cluster_settings`], F-124): set by the command line for a real
    /// runtime joining a RustKube control plane (not `--kubeconfig`).
    pub cluster_settings_from_server: bool,
    /// Host `resolv.conf` (`--resolv-conf`).
    pub resolv_conf: PathBuf,
    /// API servers after the first `--server` (repeated or comma-separated
    /// `--server`): failover endpoints of the [`server_lb`] balancer (F-153).
    pub fallback_servers: Vec<String>,
    /// Graceful node shutdown (`--shutdown-grace-period*`; default on,
    /// see [`rk_kubelet::node_shutdown::DEFAULT_GRACE_PERIOD`]); armed over
    /// systemd-logind with a real runtime only.
    pub node_shutdown: rk_kubelet::node_shutdown::NodeShutdownConfig,
    /// Node-pressure eviction (`--eviction-*`; default: upstream's).
    pub eviction: rk_kubelet::eviction::EvictionConfig,
    /// Drain before the host sleeps (logind `PrepareForSleep`) and rejoin on
    /// resume (`--no-drain-on-sleep` turns it off); needs
    /// [`Self::node_shutdown`] on.
    pub drain_on_sleep: bool,
    /// Device-plugin directory (`--device-plugin-dir`; `None`: no device
    /// plugins): with a real runtime the kubelet serves `kubelet.sock`
    /// there while the runtime can create device nodes (F-300).
    pub device_plugin_dir: Option<PathBuf>,
    /// Opt in to removing pre-existing non-hidden `*.sock` sockets on start in
    /// a custom dedicated [`Self::device_plugin_dir`]
    /// (`--clear-device-plugin-sockets`). Always enabled for the default
    /// `/var/lib/kubelet/device-plugins`; never enable on a shared directory
    /// such as `/run`.
    pub clear_device_plugin_sockets: bool,
    /// The bridge prerequisite of [`AgentNetpol::Fake`] (tests; `None`:
    /// no bridge in use).
    pub netpol_bridge_probe: Option<NetpolBridgeProbe>,
    /// RC16FA-09 / RC16FC-01: run the built-in `local.csi.rustkube.io`
    /// node driver and the node CSI stack (`--no-local-csi` turns it off).
    pub local_csi: bool,
    /// Adopt an existing K3s local-path storage root
    /// (`--adopt-k3s-local-path`; Retain only), as on the server.
    pub adopt_k3s_local_path: bool,
    /// The K3s local-path storage root guarded by [`Self::local_csi`]
    /// ([`rustkube_server_single::csi::K3S_LOCAL_PATH_STORAGE_ROOT`]).
    pub k3s_storage_root: PathBuf,
    /// Memory-footprint tuning preset (`--memory-profile <default|low>`).
    pub memory_profile: rustkube_server_single::MemoryProfile,
}

impl AgentConfig {
    /// Defaults for `node_name` bootstrapping from `bootstrap`.
    #[must_use]
    pub fn new(bootstrap: BootstrapSource, node_name: impl Into<String>) -> Self {
        Self {
            bootstrap,
            node_name: node_name.into(),
            node_ip: "127.0.0.1".to_owned(),
            ipv6_node_network: None,
            node_ip_auto: false,
            kubelet_port: None,
            healthz_port: 0,
            read_only_port: 0,
            client_ca_file: None,
            data_dir: PathBuf::from(DEFAULT_AGENT_DATA_DIR),
            log_root: None,
            pod_manifest_path: None,
            kubelet_config: None,
            volume_plugin_dir: None,
            enable_system_log_query: false,
            pod_cidr: None,
            taints: Vec::new(),
            labels: BTreeMap::new(),
            runtime: AgentRuntime::Fake,
            cri_server: cri_server::ExposeCriSocketConfig::default(),
            cri_stats_endpoint: None,
            default_cni: true,
            rotation_fraction: DEFAULT_ROTATION_FRACTION,
            cert_expiration: None,
            proxy: AgentProxy::Off,
            network_policy: AgentNetpol::Off,
            network_policy_explicit: false,
            lb_interface: None,
            lease_renew_interval: None,
            pod_overlay: PodNetworkSettings::default(),
            pod_overlay_given: cluster_settings::OverlayGiven::default(),
            insecure_registries: Vec::new(),
            allow_absolute_oci_tar_paths: false,
            cluster_dns: Vec::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_owned(),
            cluster_domain_explicit: false,
            pod_network: None,
            service_node_port_range: None,
            cluster_settings_from_server: false,
            resolv_conf: PathBuf::from(DEFAULT_RESOLV_CONF),
            fallback_servers: Vec::new(),
            node_shutdown: rk_kubelet::node_shutdown::NodeShutdownConfig::rustkube_default(),
            eviction: rk_kubelet::eviction::EvictionConfig::default(),
            drain_on_sleep: true,
            device_plugin_dir: Some(PathBuf::from(rk_kubelet::devices::DEFAULT_PLUGIN_DIR)),
            clear_device_plugin_sockets: false,
            netpol_bridge_probe: None,
            local_csi: true,
            adopt_k3s_local_path: false,
            k3s_storage_root: PathBuf::from(
                rustkube_server_single::csi::K3S_LOCAL_PATH_STORAGE_ROOT,
            ),
            memory_profile: rustkube_server_single::MemoryProfile::Default,
        }
    }

    /// Path of the combined client certificate + key PEM.
    #[must_use]
    pub fn client_cert_path(&self) -> PathBuf {
        self.data_dir.join("pki").join(CLIENT_CERT_FILE)
    }

    /// Resolved CRI pod-log root (`--log-root`, defaulting to `<data-dir>/logs`).
    #[must_use]
    pub fn effective_log_root(&self) -> PathBuf {
        self.log_layout().pod_logs_dir
    }

    /// Resolved FlexVolume plugin directory (`--volume-plugin-dir`, defaulting
    /// to [`rk_kubelet::config::defaults::VOLUME_PLUGIN_DIR`]).
    #[must_use]
    pub fn effective_volume_plugin_dir(&self) -> PathBuf {
        self.volume_plugin_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(rk_kubelet::config::defaults::VOLUME_PLUGIN_DIR))
    }

    /// Unified pod and legacy container log layout propagated to the kubelet
    /// and kubelet endpoint.
    #[must_use]
    pub fn log_layout(&self) -> rk_kubelet::LogLayout {
        rk_kubelet::LogLayout::resolve(&self.data_dir, self.log_root.as_deref())
    }

    /// The kubelet root of an agent with this `--data-dir`.
    fn kubelet_root_of(data_dir: &Path) -> PathBuf {
        data_dir.join("kubelet")
    }

    fn registry_config(&self) -> Result<RegistryConfig, AgentError> {
        RegistryConfig::for_loopback_http(&self.insecure_registries)
            .map(RegistryConfig::with_loopback_http_by_default)
            .map_err(|e| agent_err(e.to_string()))
    }

    fn oci_unpack_options(&self) -> rustkube_oci::UnpackOptions {
        rustkube_oci::UnpackOptions {
            absolute_path_policy: if self.allow_absolute_oci_tar_paths {
                rustkube_oci::AbsoluteTarPathPolicy::StripLeadingSlashes
            } else {
                rustkube_oci::AbsoluteTarPathPolicy::Reject
            },
            ..rustkube_oci::UnpackOptions::default()
        }
    }

    /// Validates the configuration.
    ///
    /// # Errors
    /// A human-readable reason.
    pub fn validate(&self) -> Result<(), AgentError> {
        self.registry_config()?;
        if Identity::node(&self.node_name).is_err()
            || self.node_name.is_empty()
            || !self
                .node_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(agent_err(format!(
                "--node-name {:?} is not a lowercase RFC 1123 subdomain",
                self.node_name
            )));
        }
        // Canonical first: `::ffff:0.0.0.0` is the unspecified `0.0.0.0`.
        match self.node_ip.parse::<IpAddr>().map(rk_authn::canonical_ip) {
            Err(_) => {
                return Err(agent_err(format!(
                    "--node-ip {:?} is not an IP address",
                    self.node_ip
                )));
            }
            Ok(ip) if ip.is_unspecified() => {
                return Err(agent_err(format!(
                    "--node-ip {:?} is unspecified: the API server dials it and the serving \
                     certificate names it",
                    self.node_ip
                )));
            }
            Ok(_) => {}
        }
        if self.kubelet_port.is_some()
            && kubelet_endpoint::endpoint_plan(
                &self.bootstrap,
                self.client_ca_file.as_deref(),
                self.kubelet_port,
            )
            .is_err()
        {
            return Err(agent_err(
                "--kubelet-port with --bootstrap-kubeconfig / --kubeconfig requires \
                 --client-ca-file: the API server's CA is never trusted for kubelet clients",
            ));
        }
        if let Some(log_root) = &self.log_root {
            rk_kubelet::log_layout::LogLayout::validate_pod_logs_dir(log_root)
                .map_err(|e| agent_err(e.detail().to_owned()))?;
        }
        if let Some(manifest_path) = &self.pod_manifest_path {
            if manifest_path.as_os_str().is_empty()
                || manifest_path.to_string_lossy().contains('\0')
            {
                return Err(agent_err("--pod-manifest-path must be a non-empty path"));
            }
        }
        if let Some(plugin_dir) = &self.volume_plugin_dir {
            if plugin_dir.as_os_str().is_empty()
                || !plugin_dir.is_absolute()
                || plugin_dir.to_string_lossy().contains('\0')
            {
                return Err(agent_err(
                    "--volume-plugin-dir must be a non-empty absolute path",
                ));
            }
        }
        if let AgentRuntime::Rt { cgroup_parent, .. } = &self.runtime {
            if !cgroup_parent.is_absolute() {
                return Err(agent_err("--cgroup-parent must be an absolute path"));
            }
        }
        #[cfg(feature = "cri")]
        if let AgentRuntime::Cri {
            socket,
            staging_root,
        } = &self.runtime
        {
            cri::validate_cri_runtime(socket, staging_root)?;
        }
        if !(self.rotation_fraction > 0.0 && self.rotation_fraction < 1.0) {
            return Err(agent_err("--cert-rotation-fraction must be in (0, 1)"));
        }
        if self
            .cert_expiration
            .is_some_and(|d| d < Duration::from_secs(600))
        {
            return Err(agent_err("--cert-expiration-secs must be >= 600"));
        }
        if let BootstrapSource::Token { server, .. } | BootstrapSource::TokenFile { server, .. } =
            &self.bootstrap
        {
            for s in core::iter::once(server).chain(&self.fallback_servers) {
                server_lb::split_url(s)?;
            }
        } else if !self.fallback_servers.is_empty() {
            return Err(agent_err(
                "several --server URLs need --bootstrap-token or --bootstrap-token-file",
            ));
        }
        for t in &self.taints {
            validate_taint(t).map_err(agent_err)?;
        }
        for (k, v) in &self.labels {
            validate_node_label(k, v).map_err(agent_err)?;
        }
        Ok(())
    }
}

/// A boolean switch with the server's semantics (`rustkube-server-single`'s
/// `cli.rs`): `--flag` and `--flag=true` are on, `--flag=false` is off, any
/// other inline value is a usage error.
fn bool_switch(flag: &str, inline: Option<&str>) -> Result<bool, String> {
    match inline {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(v) => Err(format!(
            "invalid value {v:?} for {flag} (expected `{flag}`, `{flag}=true` or `{flag}=false`)"
        )),
    }
}

/// Parsed `rustkube agent` command line.
#[derive(Debug)]
pub enum AgentCommand {
    /// Run the agent.
    Run(Box<AgentConfig>),
    /// Print [`USAGE`].
    Help,
}

/// Parses `rustkube agent` arguments (after the `agent` word).
///
/// # Errors
/// A usage message.
#[allow(clippy::too_many_lines)]
pub fn parse_args(args: &[String]) -> Result<AgentCommand, String> {
    let mut servers: Vec<String> = Vec::new();
    let mut ca_cert = None;
    let mut token = None;
    let mut token_file = None;
    let mut kubeconfig = None;
    let mut node_kubeconfig = None;
    let mut taints = Vec::new();
    let mut labels = BTreeMap::new();
    let mut node_name = None;
    let mut network = rustkube_server_single::config::NodeNetworkPairs::default();
    let mut ipv6_node_network = None;
    let mut node_ip = None;
    let mut kubelet_port = None;
    let mut healthz_port = 0u16;
    let mut read_only_port = 0u16;
    let mut client_ca_file = None;
    let mut cgroup_parent = None;
    let mut data_dir = None;
    let mut log_root = None;
    let mut pod_manifest_path = None;
    let mut kubelet_config = None;
    let mut volume_plugin_dir = None;
    let mut pod_cidr = None;
    let mut fake = false;
    let mut no_default_cni = false;
    let mut pod_overlay = PodNetworkSettings::default();
    let mut overlay_given = cluster_settings::OverlayGiven::default();
    let mut proxy: Option<bool> = None;
    let mut network_policy: Option<NetworkPolicyMode> = None;
    let mut lb_interface: Option<String> = None;
    let mut socket = None;
    let mut cri_endpoint = None;
    let mut cri_staging_root = None;
    let mut cri_server = cri_server::ExposeCriSocketConfig::default();
    let mut cri_stats_endpoint = None;
    let mut cni_conf = None;
    let mut cni_bin = None;
    let mut insecure_registries = Vec::new();
    let mut allow_absolute_oci_tar_paths = false;
    let mut fraction = None;
    let mut expiration = None;
    let mut cluster_dns = Vec::new();
    let mut cluster_domain = None;
    let mut resolv_conf = None;
    let mut cluster_cidr = None;
    let mut node_cidr_mask = None;
    let mut shutdown: (Option<Duration>, Option<Duration>, Option<Vec<_>>) = (None, None, None);
    let mut eviction = rk_kubelet::eviction::EvictionFlags::default();
    let mut drain_on_sleep = true;
    let mut device_plugin_dir = Some(PathBuf::from(rk_kubelet::devices::DEFAULT_PLUGIN_DIR));
    let mut clear_device_plugin_sockets = false;
    let mut enable_system_log_query = false;
    let (mut local_csi, mut adopt_k3s_local_path) = (true, false);
    let mut memory_profile = rustkube_server_single::MemoryProfile::Default;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" => return Ok(AgentCommand::Help),
            "--fake-runtime" => {
                fake = true;
                i += 1;
                continue;
            }
            "--no-default-cni" => {
                no_default_cni = true;
                i += 1;
                continue;
            }
            "--no-drain-on-sleep" => {
                drain_on_sleep = false;
                i += 1;
                continue;
            }
            // RC16FA-09-A: the server's strict booleans; an inline value
            // other than true/false is an error, never "on".
            "--no-local-csi" => {
                local_csi = !bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--adopt-k3s-local-path" => {
                adopt_k3s_local_path = bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--allow-absolute-oci-tar-paths" => {
                allow_absolute_oci_tar_paths = bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--clear-device-plugin-sockets" => {
                clear_device_plugin_sockets = bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--enable-system-log-query" => {
                enable_system_log_query = bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--cri-socket-rw" => {
                cri_server.read_write = bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--cri-socket-allow-exec" => {
                cri_server.allow_exec = bool_switch(flag, inline.as_deref())?;
                i += 1;
                continue;
            }
            "--enable-proxy" | "--disable-proxy" => {
                let on = flag == "--enable-proxy";
                if proxy.is_some_and(|p| p != on) {
                    return Err("--enable-proxy excludes --disable-proxy".to_owned());
                }
                proxy = Some(on);
                i += 1;
                continue;
            }
            "--spawn-runtime" => {
                return Err(
                    "--spawn-runtime is not supported by `rustkube agent`: run rustkube-rt \
                     separately and pass --runtime-socket"
                        .to_owned(),
                );
            }
            _ => {}
        }
        let value = match inline {
            Some(v) => v,
            None => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with("--") => v.clone(),
                    _ => return Err(format!("missing value for {flag}")),
                }
            }
        };
        match flag {
            "--server" => {
                for s in value.split(',') {
                    let s = s.trim();
                    if s.is_empty() {
                        return Err(format!("empty URL in --server {value:?}"));
                    }
                    if !servers.iter().any(|known| known == s) {
                        servers.push(s.to_owned());
                    }
                }
            }
            "--ca-cert" => ca_cert = Some(PathBuf::from(value)),
            "--bootstrap-token" => token = Some(Zeroizing::new(value)),
            "--bootstrap-token-file" => token_file = Some(PathBuf::from(value)),
            "--bootstrap-kubeconfig" => kubeconfig = Some(PathBuf::from(value)),
            "--kubeconfig" => node_kubeconfig = Some(PathBuf::from(value)),
            "--register-with-taints" => taints.extend(parse_taints(&value)?),
            "--node-labels" => {
                for (k, v) in parse_node_labels(&value)? {
                    if labels.insert(k.clone(), v).is_some() {
                        return Err(format!("--node-labels: duplicate label {k:?}"));
                    }
                }
            }
            "--network-policy" => {
                network_policy = Some(NetworkPolicyMode::parse(&value).ok_or_else(|| {
                    format!("invalid --network-policy {value:?}: expected native or off")
                })?);
            }
            "--lb-interface" => lb_interface = Some(value),
            "--node-name" => node_name = Some(value),
            "--ipv6-node-network" => ipv6_node_network = Some(value.parse()?),
            "--node-ip" => node_ip = Some(network.node_ip(value)?),
            "--kubelet-port" => {
                kubelet_port = Some(
                    value
                        .parse::<u16>()
                        .map_err(|e| format!("invalid --kubelet-port {value:?}: {e}"))?,
                );
            }
            "--healthz-port" => {
                healthz_port = value
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --healthz-port {value:?}: {e}"))?;
            }
            "--read-only-port" => {
                read_only_port = value
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --read-only-port {value:?}: {e}"))?;
            }
            "--client-ca-file" => client_ca_file = Some(PathBuf::from(value)),
            "--cgroup-parent" => cgroup_parent = Some(PathBuf::from(value)),
            "--data-dir" => data_dir = Some(PathBuf::from(value)),
            "--log-root" => log_root = Some(PathBuf::from(value)),
            "--kubelet-config" => kubelet_config = Some(PathBuf::from(value)),
            "--pod-manifest-path" => {
                pod_manifest_path = (!value.is_empty()).then(|| PathBuf::from(value));
            }
            "--volume-plugin-dir" => volume_plugin_dir = Some(PathBuf::from(value)),
            "--pod-cidr" => pod_cidr = Some(network.pod_cidr(value)),
            "--runtime-socket" => socket = Some(PathBuf::from(value)),
            "--cri-endpoint" => cri_endpoint = Some(PathBuf::from(value)),
            "--cri-staging-root" => cri_staging_root = Some(PathBuf::from(value)),
            "--cri-stats-endpoint" => cri_stats_endpoint = Some(PathBuf::from(value)),
            "--expose-cri-socket" => cri_server.socket_path = Some(PathBuf::from(value)),
            "--cri-socket-mode" => {
                cri_server.socket_mode = Some(cri_server::parse_socket_mode(&value)?);
            }
            "--cri-socket-allowed-uid" => cri_server
                .allowed_uids
                .push(cri_server::parse_allowed_uid(&value)?),
            "--cni-conf-dir" => cni_conf = Some(PathBuf::from(value)),
            "--cni-bin-dir" => cni_bin = Some(PathBuf::from(value)),
            "--device-plugin-dir" => {
                device_plugin_dir = (!value.is_empty()).then(|| PathBuf::from(value));
            }
            "--memory-profile" => {
                memory_profile = rustkube_server_single::MemoryProfile::parse(&value)
                    .map_err(|e| e.to_string())?;
            }
            "--pod-network-backend" => {
                pod_overlay.backend = value.parse()?;
                overlay_given.backend = true;
            }
            "--vxlan-vni" => {
                pod_overlay.vxlan.vni = pod_overlay::parse_vni(&value)?;
                overlay_given.vni = true;
            }
            "--vxlan-port" => {
                pod_overlay.vxlan.port = pod_overlay::parse_port(&value)?;
                overlay_given.port = true;
            }
            "--vxlan-device" => pod_overlay.vxlan.device = pod_overlay::parse_device(&value)?,
            "--insecure-registry" => {
                if !insecure_registries.contains(&value) {
                    insecure_registries.push(value);
                }
            }
            "--cluster-dns" => {
                for ip in value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                    if ip.parse::<IpAddr>().is_err() {
                        return Err(format!("--cluster-dns {ip:?} is not an IP address"));
                    }
                    if !cluster_dns.iter().any(|x| x == ip) {
                        cluster_dns.push(ip.to_owned());
                    }
                }
            }
            "--cluster-domain" => {
                // F-138: the server's rule and spelling (lowercase, no
                // trailing dot), shared with the published node config.
                let d = rk_kubelet::dns::normalize_cluster_domain(&value).ok_or_else(|| {
                    format!("--cluster-domain {value:?} is not a valid DNS domain")
                })?;
                cluster_domain = Some(d);
            }
            "--resolv-conf" => resolv_conf = Some(PathBuf::from(value)),
            "--cluster-cidr" => {
                cluster_cidr = Some(
                    value
                        .parse::<rustkube_server_single::config::Ipv4Cidr>()
                        .map_err(|e| format!("--cluster-cidr {value:?}: {e}"))?,
                );
            }
            "--node-cidr-mask-size" => {
                node_cidr_mask = Some(
                    value
                        .parse::<u8>()
                        .map_err(|e| format!("--node-cidr-mask-size {value:?}: {e}"))?,
                );
            }
            "--shutdown-grace-period" => {
                shutdown.0 = Some(
                    rk_kubelet::node_shutdown::parse_grace(&value)
                        .map_err(|e| format!("--shutdown-grace-period: {e}"))?,
                );
            }
            "--shutdown-grace-period-critical-pods" => {
                shutdown.1 = Some(
                    rk_kubelet::node_shutdown::parse_grace(&value)
                        .map_err(|e| format!("--shutdown-grace-period-critical-pods: {e}"))?,
                );
            }
            "--shutdown-grace-period-by-pod-priority" => {
                shutdown.2 = Some(
                    rk_kubelet::node_shutdown::parse_by_pod_priority(&value)
                        .map_err(|e| format!("--shutdown-grace-period-by-pod-priority: {e}"))?,
                );
            }
            "--cert-rotation-fraction" => {
                fraction = Some(
                    value
                        .parse::<f64>()
                        .map_err(|e| format!("invalid --cert-rotation-fraction: {e}"))?,
                );
            }
            "--cert-expiration-secs" => {
                expiration =
                    Some(Duration::from_secs(value.parse::<u64>().map_err(|e| {
                        format!("invalid --cert-expiration-secs: {e}")
                    })?));
            }
            other => {
                if !eviction.apply(other, &value).map_err(|e| e.to_string())? {
                    return Err(format!("unrecognized flag {other:?}"));
                }
            }
        }
        i += 1;
    }
    let ipv6_node_network = network.resolve(ipv6_node_network)?;
    let eviction = eviction
        .build()
        .map_err(|e| format!("invalid --eviction-* flags: {e}"))?;
    let node_shutdown = rk_kubelet::node_shutdown::NodeShutdownConfig::from_flags(
        shutdown.0, shutdown.1, shutdown.2,
    )
    .map_err(|e| format!("invalid --shutdown-grace-period* flags: {e}"))?;
    if let Some(k) = node_kubeconfig {
        if kubeconfig.is_some()
            || !servers.is_empty()
            || ca_cert.is_some()
            || token.is_some()
            || token_file.is_some()
        {
            return Err(
                "--kubeconfig excludes --bootstrap-kubeconfig/--server/--ca-cert/--bootstrap-token/--bootstrap-token-file"
                    .to_owned(),
            );
        }
        if fraction.is_some() || expiration.is_some() {
            return Err(
                "--kubeconfig is a static credential: --cert-rotation-fraction and \
                 --cert-expiration-secs do not apply"
                    .to_owned(),
            );
        }
        let node_name = node_name.ok_or("missing --node-name")?;
        let mut cfg = AgentConfig::new(BootstrapSource::NodeKubeconfig(k), node_name);
        cfg.node_shutdown = node_shutdown;
        cfg.eviction = eviction;
        cfg.drain_on_sleep = drain_on_sleep;
        cfg.device_plugin_dir = device_plugin_dir;
        cfg.clear_device_plugin_sockets = clear_device_plugin_sockets;
        cfg.enable_system_log_query = enable_system_log_query;
        cfg.local_csi = local_csi;
        cfg.adopt_k3s_local_path = adopt_k3s_local_path;
        cfg.allow_absolute_oci_tar_paths = allow_absolute_oci_tar_paths;
        apply_common(
            &mut cfg,
            CommonFlags {
                ipv6_node_network,
                node_ip,
                kubelet_port,
                healthz_port,
                read_only_port,
                client_ca_file,
                cgroup_parent,
                data_dir,
                log_root,
                kubelet_config,
                pod_manifest_path,
                volume_plugin_dir,
                pod_cidr,
                taints,
                labels,
                fake,
                no_default_cni,
                pod_overlay,
                overlay_given,
                proxy,
                network_policy,
                lb_interface,
                socket,
                cri_endpoint,
                cri_staging_root,
                cri_server,
                cri_stats_endpoint,
                cni_conf,
                cni_bin,
                insecure_registries,
                cluster_dns,
                cluster_domain,
                resolv_conf,
                cluster_cidr,
                node_cidr_mask,
            },
        )?;
        return Ok(AgentCommand::Run(Box::new(cfg)));
    }
    let mut servers = servers.into_iter();
    let bootstrap = match (kubeconfig, servers.next(), ca_cert, token, token_file) {
        (Some(k), None, None, None, None) => BootstrapSource::Kubeconfig(k),
        (None, Some(server), Some(ca_cert), Some(token), None) => BootstrapSource::Token {
            server,
            ca_cert,
            token,
        },
        (None, Some(server), Some(ca_cert), None, Some(token_file)) => BootstrapSource::TokenFile {
            server,
            ca_cert,
            token_file,
        },
        (Some(_), ..) => {
            return Err(
                "--bootstrap-kubeconfig excludes --server/--ca-cert/--bootstrap-token/--bootstrap-token-file"
                    .to_owned(),
            );
        }
        (None, _, _, Some(_), Some(_)) => {
            return Err("--bootstrap-token excludes --bootstrap-token-file".to_owned());
        }
        _ => {
            return Err("need --server, --ca-cert and --bootstrap-token[-file] (or \
                 --bootstrap-kubeconfig, or --kubeconfig)"
                .to_owned());
        }
    };
    let node_name = node_name.ok_or("missing --node-name")?;
    let mut cfg = AgentConfig::new(bootstrap, node_name);
    cfg.fallback_servers = servers.collect();
    cfg.node_shutdown = node_shutdown;
    cfg.eviction = eviction;
    cfg.drain_on_sleep = drain_on_sleep;
    cfg.device_plugin_dir = device_plugin_dir;
    cfg.clear_device_plugin_sockets = clear_device_plugin_sockets;
    cfg.enable_system_log_query = enable_system_log_query;
    cfg.local_csi = local_csi;
    cfg.adopt_k3s_local_path = adopt_k3s_local_path;
    cfg.allow_absolute_oci_tar_paths = allow_absolute_oci_tar_paths;
    cfg.memory_profile = memory_profile;
    if let Some(f) = fraction {
        cfg.rotation_fraction = f;
    }
    cfg.cert_expiration = expiration;
    apply_common(
        &mut cfg,
        CommonFlags {
            ipv6_node_network,
            node_ip,
            kubelet_port,
            healthz_port,
            read_only_port,
            client_ca_file,
            cgroup_parent,
            data_dir,
            log_root,
            kubelet_config,
            pod_manifest_path,
            volume_plugin_dir,
            pod_cidr,
            taints,
            labels,
            fake,
            no_default_cni,
            pod_overlay,
            overlay_given,
            proxy,
            network_policy,
            lb_interface,
            socket,
            cri_endpoint,
            cri_staging_root,
            cri_server,
            cri_stats_endpoint,
            cni_conf,
            cni_bin,
            insecure_registries,
            cluster_dns,
            cluster_domain,
            resolv_conf,
            cluster_cidr,
            node_cidr_mask,
        },
    )?;
    Ok(AgentCommand::Run(Box::new(cfg)))
}

/// Flags shared by every credential mode of [`parse_args`].
struct CommonFlags {
    ipv6_node_network: Option<rustkube_server_single::config::Ipv6NodeNetwork>,
    node_ip: Option<String>,
    kubelet_port: Option<u16>,
    healthz_port: u16,
    read_only_port: u16,
    client_ca_file: Option<PathBuf>,
    cgroup_parent: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    log_root: Option<PathBuf>,
    kubelet_config: Option<PathBuf>,
    pod_manifest_path: Option<PathBuf>,
    volume_plugin_dir: Option<PathBuf>,
    pod_cidr: Option<String>,
    taints: Vec<TaintSpec>,
    labels: BTreeMap<String, String>,
    fake: bool,
    no_default_cni: bool,
    pod_overlay: PodNetworkSettings,
    overlay_given: cluster_settings::OverlayGiven,
    proxy: Option<bool>,
    network_policy: Option<NetworkPolicyMode>,
    lb_interface: Option<String>,
    socket: Option<PathBuf>,
    cri_endpoint: Option<PathBuf>,
    cri_staging_root: Option<PathBuf>,
    cri_server: cri_server::ExposeCriSocketConfig,
    cri_stats_endpoint: Option<PathBuf>,
    cni_conf: Option<PathBuf>,
    cni_bin: Option<PathBuf>,
    insecure_registries: Vec<String>,
    cluster_dns: Vec<String>,
    cluster_domain: Option<String>,
    resolv_conf: Option<PathBuf>,
    cluster_cidr: Option<rustkube_server_single::config::Ipv4Cidr>,
    node_cidr_mask: Option<u8>,
}

/// Applies [`CommonFlags`] to `cfg` and validates the result.
fn apply_common(cfg: &mut AgentConfig, f: CommonFlags) -> Result<(), String> {
    let runtime = cri::select_agent_runtime(&f)?;
    cri_server::validate_config(&f.cri_server)?;
    cfg.cri_server = f.cri_server;
    if let Some(socket) = &f.cri_stats_endpoint {
        cri_stats::validate(socket)?;
    }
    cfg.cri_stats_endpoint = f.cri_stats_endpoint;
    cfg.ipv6_node_network = f.ipv6_node_network;
    cfg.node_ip_auto = f.node_ip.is_none();
    if let Some(ip) = f.node_ip {
        cfg.node_ip = ip;
    }
    cfg.kubelet_port = f.kubelet_port;
    cfg.healthz_port = f.healthz_port;
    cfg.read_only_port = f.read_only_port;
    cfg.client_ca_file = f.client_ca_file;
    if let Some(d) = f.data_dir {
        cfg.data_dir = d;
    }
    cfg.log_root = f.log_root;
    cfg.kubelet_config = f.kubelet_config;
    cfg.pod_manifest_path = f.pod_manifest_path;
    cfg.volume_plugin_dir = f.volume_plugin_dir;
    cfg.pod_cidr = f.pod_cidr;
    if cfg.ipv6_node_network.is_some()
        && (cfg.node_ip_auto
            || cfg.node_ip.parse::<std::net::Ipv4Addr>().is_err()
            || cfg
                .pod_cidr
                .as_deref()
                .and_then(rustkube_server_single::node_ipam::parse_pod_cidr)
                .is_none())
    {
        return Err("--ipv6-node-network requires explicit IPv4 --node-ip and --pod-cidr".into());
    }
    cfg.pod_overlay = f.pod_overlay;
    cfg.pod_overlay_given = f.overlay_given;
    cfg.taints = f.taints;
    cfg.labels = f.labels;
    cfg.insecure_registries = f.insecure_registries;
    cfg.cluster_dns = f.cluster_dns;
    cfg.cluster_domain_explicit = f.cluster_domain.is_some();
    if let Some(d) = f.cluster_domain {
        cfg.cluster_domain = d;
    }
    cfg.cluster_settings_from_server =
        !f.fake && !matches!(cfg.bootstrap, BootstrapSource::NodeKubeconfig(_));
    if let Some(r) = f.resolv_conf {
        cfg.resolv_conf = r;
    }
    cfg.default_cni = f.cri_endpoint.is_none() && f.cni_conf.is_none() && !f.no_default_cni;
    // F-140: an independently configured pod network policy (the control
    // plane's --pod-cidr / --node-cidr-mask-size) for the default network.
    cfg.pod_network = match (f.cluster_cidr, f.node_cidr_mask) {
        (None, None) => None,
        (None, Some(_)) => return Err("--node-cidr-mask-size needs --cluster-cidr".to_owned()),
        (Some(cidr), mask) => Some(
            rustkube_server_single::node_ipam::NodeCidrPolicy::new(
                cidr,
                mask.unwrap_or_else(|| {
                    rustkube_server_single::node_ipam::NodeCidrPolicy::default_mask(cidr)
                }),
            )
            .map_err(|e| format!("--cluster-cidr / {e}"))?,
        ),
    };
    cfg.runtime = runtime;
    cfg.proxy = match f.proxy {
        Some(true) => AgentProxy::Nftables,
        None if !f.fake => AgentProxy::Nftables,
        // Without the proxy, a table an earlier proxy run from this data
        // dir kept is retired (RC16FC-07-A2-1), whatever the runtime: a
        // `--fake-runtime --enable-proxy` run programs the host too (R3-5).
        _ => AgentProxy::OffRetireStale,
    };
    cfg.network_policy = match f.network_policy {
        // Native by default on a real node (`rk_proxy::NetworkPolicyMode`);
        // a fake runtime has no host data plane to program.
        None if f.fake => AgentNetpol::Off,
        Some(NetworkPolicyMode::Native) | None => AgentNetpol::Native,
        Some(NetworkPolicyMode::Off) => AgentNetpol::OffRemoveStale,
    };
    cfg.network_policy_explicit = f.network_policy.is_some();
    cfg.lb_interface = f.lb_interface;
    cfg.validate().map_err(|e| e.to_string())
}

/// Taint effects a Node taint may carry.
pub const TAINT_EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];

/// Labels upstream `NodeRestriction` lets a kubelet set inside the
/// `kubernetes.io` / `k8s.io` namespaces (`kubeletapis.KubeletLabels`).
pub const KUBELET_LABELS: [&str; 11] = [
    "kubernetes.io/hostname",
    "topology.kubernetes.io/zone",
    "topology.kubernetes.io/region",
    "failure-domain.beta.kubernetes.io/zone",
    "failure-domain.beta.kubernetes.io/region",
    "beta.kubernetes.io/instance-type",
    "node.kubernetes.io/instance-type",
    "kubernetes.io/os",
    "kubernetes.io/arch",
    "beta.kubernetes.io/os",
    "beta.kubernetes.io/arch",
];

/// Label namespaces (and their subdomains) a kubelet may set freely
/// (`kubeletapis.KubeletLabelNamespaces`).
pub const KUBELET_LABEL_NAMESPACES: [&str; 2] = ["kubelet.kubernetes.io", "node.kubernetes.io"];

fn in_namespace(prefix: &str, ns: &str) -> bool {
    prefix == ns
        || prefix
            .strip_suffix(ns)
            .is_some_and(|head| head.ends_with('.'))
}

/// `true` when a kubelet may set label `key` on its own Node: anything
/// outside `kubernetes.io` / `k8s.io` (and their subdomains), plus
/// [`KUBELET_LABELS`] and [`KUBELET_LABEL_NAMESPACES`] (upstream
/// `ValidateKubeletFlags` + `NodeRestriction`; `node-role.kubernetes.io/*`
/// and `node-restriction.kubernetes.io/*` are refused).
#[must_use]
pub fn kubelet_may_set_label(key: &str) -> bool {
    let Some((prefix, _)) = key.split_once('/') else {
        return true;
    };
    let restricted = in_namespace(prefix, "kubernetes.io") || in_namespace(prefix, "k8s.io");
    !restricted
        || KUBELET_LABELS.contains(&key)
        || KUBELET_LABEL_NAMESPACES
            .iter()
            .any(|ns| in_namespace(prefix, ns))
}

/// RFC 1123 subdomain (lowercase), at most 253 bytes.
fn is_dns_subdomain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// Label name / value body: at most 63 bytes of `[A-Za-z0-9._-]`, starting
/// and ending alphanumeric (empty only when `allow_empty`).
fn is_label_token(s: &str, allow_empty: bool) -> bool {
    if s.is_empty() {
        return allow_empty;
    }
    let alnum = |b: u8| b.is_ascii_alphanumeric();
    s.len() <= 63
        && s.bytes()
            .all(|b| alnum(b) || b == b'-' || b == b'_' || b == b'.')
        && s.bytes().next().is_some_and(alnum)
        && s.bytes().last().is_some_and(alnum)
}

/// Qualified name (`[prefix/]name`) of a label or taint key.
fn is_qualified_name(key: &str) -> bool {
    match key.split_once('/') {
        Some((prefix, name)) => is_dns_subdomain(prefix) && is_label_token(name, false),
        None => is_label_token(key, false),
    }
}

/// Validates one registration taint.
///
/// # Errors
/// A human-readable reason.
pub fn validate_taint(t: &TaintSpec) -> Result<(), String> {
    if !is_qualified_name(&t.key) {
        return Err(format!("taint key {:?} is not a qualified name", t.key));
    }
    if !is_label_token(&t.value, true) {
        return Err(format!(
            "taint value {:?} is not a valid label value",
            t.value
        ));
    }
    if !TAINT_EFFECTS.contains(&t.effect.as_str()) {
        return Err(format!(
            "taint effect {:?} is not one of {TAINT_EFFECTS:?}",
            t.effect
        ));
    }
    Ok(())
}

/// Validates one `--node-labels` entry (syntax + [`kubelet_may_set_label`]).
///
/// # Errors
/// A human-readable reason.
pub fn validate_node_label(key: &str, value: &str) -> Result<(), String> {
    if !is_qualified_name(key) {
        return Err(format!("node label key {key:?} is not a qualified name"));
    }
    if !is_label_token(value, true) {
        return Err(format!(
            "node label {key:?} value {value:?} is not a valid label value"
        ));
    }
    if !kubelet_may_set_label(key) {
        return Err(format!(
            "node label {key:?} is in a kubernetes.io/k8s.io namespace a kubelet may not set \
             (NodeRestriction)"
        ));
    }
    Ok(())
}

/// Parses `--register-with-taints`: `KEY[=VALUE]:EFFECT[,…]` (upstream
/// kubelet syntax). A duplicate `KEY:EFFECT` is refused.
///
/// # Errors
/// A usage message.
pub fn parse_taints(spec: &str) -> Result<Vec<TaintSpec>, String> {
    let mut out: Vec<TaintSpec> = Vec::new();
    for item in spec.split(',').filter(|s| !s.is_empty()) {
        let (kv, effect) = item
            .rsplit_once(':')
            .ok_or_else(|| format!("--register-with-taints: {item:?} is not KEY[=VALUE]:EFFECT"))?;
        let (key, value) = kv.split_once('=').unwrap_or((kv, ""));
        let taint = TaintSpec {
            key: key.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
        };
        validate_taint(&taint).map_err(|e| format!("--register-with-taints: {e}"))?;
        if out
            .iter()
            .any(|t| t.key == taint.key && t.effect == taint.effect)
        {
            return Err(format!(
                "--register-with-taints: duplicate taint {key}:{effect}"
            ));
        }
        out.push(taint);
    }
    Ok(out)
}

/// Parses `--node-labels`: `KEY=VALUE[,…]`.
///
/// # Errors
/// A usage message.
pub fn parse_node_labels(spec: &str) -> Result<Vec<(String, String)>, String> {
    spec.split(',')
        .filter(|s| !s.is_empty())
        .map(|item| {
            let (k, v) = item
                .split_once('=')
                .ok_or_else(|| format!("--node-labels: {item:?} is not KEY=VALUE"))?;
            validate_node_label(k, v).map_err(|e| format!("--node-labels: {e}"))?;
            Ok((k.to_owned(), v.to_owned()))
        })
        .collect()
}

/// When to rotate a certificate issued (received) at `issued_at` and
/// expiring at `not_after` (unix seconds):
/// `issued_at + fraction * (not_after - issued_at)`, never after `not_after`.
///
/// Measuring from the issue time rather than `notBefore` keeps a backdated
/// certificate (signers backdate `notBefore` for clock skew) from being
/// considered due the instant it arrives.
#[must_use]
pub fn rotation_deadline(issued_at: i64, not_after: i64, fraction: f64) -> SystemTime {
    let lifetime = u64::try_from(not_after.saturating_sub(issued_at)).unwrap_or(0);
    let start = UNIX_EPOCH + Duration::from_secs(u64::try_from(issued_at).unwrap_or(0));
    let offset = Duration::from_secs(lifetime).mul_f64(fraction.clamp(0.0, 1.0));
    start + offset
}

/// Facts about the certificate currently on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// Hex serial.
    pub serial_hex: String,
    /// `notBefore` (unix seconds).
    pub not_before: i64,
    /// `notAfter` (unix seconds).
    pub not_after: i64,
    /// When this agent obtained the certificate (unix seconds, clamped to
    /// `[not_before, not_after]`): the issue time of a freshly issued
    /// certificate, the file's mtime of one loaded from disk.
    pub issued_at: i64,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ok = write!(s, "{b:02x}");
            s
        })
}

fn parse_node_leaf(pem: &str, node: &str) -> Result<rk_authn::ParsedCertificate, AgentError> {
    let ders = decode_pem_all(pem, "CERTIFICATE").map_err(|e| agent_err(format!("{e}")))?;
    let leaf = ders
        .first()
        .ok_or_else(|| agent_err("no certificate in PEM"))?;
    let cert = parse_certificate(leaf).map_err(|e| agent_err(format!("{e}")))?;
    let want = format!("system:node:{node}");
    if cert.subject_cn.as_deref() != Some(want.as_str()) || cert.subject_orgs != ["system:nodes"] {
        return Err(agent_err(format!(
            "certificate subject is not CN={want}, O=system:nodes"
        )));
    }
    if !cert.has_client_auth_eku() {
        return Err(agent_err(
            "certificate lacks the clientAuth extended key usage",
        ));
    }
    if cert.is_ca() {
        return Err(agent_err("node client certificate must not be a CA"));
    }
    Ok(cert)
}

/// Parses the leaf of a combined PEM and checks it is a node client
/// certificate (`clientAuth` EKU, not a CA) for `node`. `issued_at` is set
/// to `notBefore`.
///
/// # Errors
/// Unparseable PEM or a certificate for another identity or purpose.
pub fn inspect_client_cert(pem: &str, node: &str) -> Result<CertInfo, AgentError> {
    let cert = parse_node_leaf(pem, node)?;
    Ok(CertInfo {
        serial_hex: hex(&cert.serial),
        not_before: cert.not_before_unix,
        not_after: cert.not_after_unix,
        issued_at: cert.not_before_unix,
    })
}

/// Verifies a freshly issued certificate before it is published: a node
/// client certificate for `node` (see [`inspect_client_cert`]) whose
/// public key is exactly `public_key` (the CSR's key) and whose validity
/// window contains `now` (unix seconds).
///
/// # Errors
/// Any mismatch.
pub fn verify_issued_client_cert(
    pem: &str,
    node: &str,
    public_key: &[u8],
    now: i64,
) -> Result<CertInfo, AgentError> {
    let cert = parse_node_leaf(pem, node)?;
    if cert.subject_public_key != public_key {
        return Err(agent_err(
            "issued certificate does not carry the requested public key",
        ));
    }
    if now < cert.not_before_unix || now > cert.not_after_unix {
        return Err(agent_err(format!(
            "issued certificate is not valid now ({now} outside [{}, {}])",
            cert.not_before_unix, cert.not_after_unix
        )));
    }
    Ok(CertInfo {
        serial_hex: hex(&cert.serial),
        not_before: cert.not_before_unix,
        not_after: cert.not_after_unix,
        issued_at: now,
    })
}

/// A verified, freshly issued client credential.
pub struct IssuedCert {
    /// Certificate chain PEM.
    pub cert_pem: String,
    /// PKCS#8 private key PEM.
    pub key_pem: Zeroizing<String>,
    /// Verified facts about the leaf.
    pub info: CertInfo,
}

impl core::fmt::Debug for IssuedCert {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IssuedCert")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

/// A kubelet client enrollment that may already be submitted but whose
/// certificate is not installed yet: the CSR name, the PKCS#10 request and
/// its private key.
///
/// It is persisted ([`PENDING_ENROLLMENT_FILE`], `0600`, `O_NOFOLLOW`,
/// fsync + rename inside `<data-dir>/pki`) BEFORE the CSR is submitted and
/// removed only AFTER the issued certificate + key were installed, so an
/// agent that crashed (or lost the API response) after submission resumes
/// the EXACT request — same CSR name, same key — instead of generating a
/// new key the node-identity claim would reject.
pub struct PendingEnrollment {
    /// `metadata.name` of the CSR.
    pub csr_name: String,
    /// PEM `CERTIFICATE REQUEST`.
    pub csr_pem: String,
    /// PKCS#8 PEM private key.
    pub key_pem: Zeroizing<String>,
    /// The request's (self-signature verified) public key.
    pub public_key: Vec<u8>,
}

impl core::fmt::Debug for PendingEnrollment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingEnrollment")
            .field("csr_name", &self.csr_name)
            .field("key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// First line of a [`PENDING_ENROLLMENT_FILE`].
const PENDING_HEADER: &str = "rustkube-pending-enrollment v1";
/// Second-line prefix of a [`PENDING_ENROLLMENT_FILE`].
const PENDING_NAME_PREFIX: &str = "csr-name: ";
const CSR_PEM_END: &str = "-----END CERTIFICATE REQUEST-----";

impl PendingEnrollment {
    /// A fresh key + request for `node` under a new, unique CSR name.
    ///
    /// # Errors
    /// Key generation failure.
    pub fn generate(node: &str) -> Result<Self, AgentError> {
        let generated =
            generate_node_client_csr(node).map_err(|e| agent_err(format!("generate CSR: {e}")))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Ok(Self {
            csr_name: format!("node-csr-{node}-{nanos:x}"),
            csr_pem: generated.csr_pem,
            key_pem: generated.key_pem,
            public_key: generated.public_key,
        })
    }

    /// The on-disk encoding (header, `csr-name:` line, request PEM, key PEM).
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(
            self.csr_pem.len() + self.key_pem.len() + 128,
        ));
        out.push_str(PENDING_HEADER);
        out.push('\n');
        out.push_str(PENDING_NAME_PREFIX);
        out.push_str(&self.csr_name);
        out.push('\n');
        out.push_str(self.csr_pem.trim_end());
        out.push('\n');
        out.push_str(&self.key_pem);
        if !self.key_pem.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    /// Parses [`PendingEnrollment::encode`] output and checks the request
    /// is a valid self-signed node client request for `node`.
    ///
    /// # Errors
    /// Malformed content or a request for another identity.
    pub fn decode(text: &str, node: &str) -> Result<Self, AgentError> {
        let bad = |why: &str| agent_err(format!("pending enrollment: {why}"));
        let rest = text
            .strip_prefix(PENDING_HEADER)
            .and_then(|r| r.strip_prefix('\n'))
            .ok_or_else(|| bad("missing header"))?;
        let (name_line, rest) = rest.split_once('\n').ok_or_else(|| bad("truncated"))?;
        let csr_name = name_line
            .strip_prefix(PENDING_NAME_PREFIX)
            .ok_or_else(|| bad("missing csr-name"))?;
        if csr_name.is_empty()
            || csr_name.len() > 253
            || !csr_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(bad("invalid csr-name"));
        }
        let end = rest
            .find(CSR_PEM_END)
            .ok_or_else(|| bad("missing CERTIFICATE REQUEST"))?
            + CSR_PEM_END.len();
        let (csr_pem, key_pem) = (
            rest.get(..end).ok_or_else(|| bad("truncated request"))?,
            rest.get(end..)
                .ok_or_else(|| bad("truncated key"))?
                .trim_start(),
        );
        if !(key_pem.starts_with("-----BEGIN ") && key_pem.contains("PRIVATE KEY-----")) {
            return Err(bad("missing PRIVATE KEY"));
        }
        let parsed = rk_authn::parse_csr_pem(csr_pem.as_bytes())
            .map_err(|e| bad(&format!("invalid request: {e}")))?;
        rk_authn::validate_kubelet_client_csr(
            &parsed,
            &[
                usages::DIGITAL_SIGNATURE.to_owned(),
                usages::CLIENT_AUTH.to_owned(),
            ],
        )
        .ok()
        .filter(|n| *n == node)
        .ok_or_else(|| {
            bad(&format!(
                "request is not a node client request for {node:?}"
            ))
        })?;
        Ok(Self {
            csr_name: csr_name.to_owned(),
            csr_pem: format!("{csr_pem}\n"),
            key_pem: Zeroizing::new(key_pem.to_owned()),
            public_key: parsed.public_key,
        })
    }
}

/// Why driving an enrollment stopped.
enum EnrollFailure {
    /// Definitive: the request was `Denied` / `Failed`, the name is held by
    /// a different request, or the issued certificate is unusable. The
    /// pending enrollment is discarded (the next attempt rotates the key).
    Rejected(AgentError),
    /// Transient (API error, not issued in time): the pending enrollment is
    /// kept and resumed by the next attempt.
    Retry(AgentError),
}

impl EnrollFailure {
    fn into_error(self) -> AgentError {
        match self {
            Self::Rejected(e) | Self::Retry(e) => e,
        }
    }
}

fn enroll_ctx() -> RequestContext {
    // The server derives the requester from the authenticated caller; the
    // context identity is informational for remote transports.
    RequestContext::new(Identity::new("system:rustkube-agent"))
}

/// Makes sure the CSR of `pending` exists: an existing request of that
/// name must carry exactly `pending`'s PKCS#10 request (it is resumed, in
/// whatever state it is); a missing one (never submitted, response lost
/// before the create landed, or garbage-collected) is (re-)created with the
/// SAME name, request and key.
async fn ensure_submitted<C: RkClient>(
    client: &C,
    pending: &PendingEnrollment,
    expiration: Option<Duration>,
) -> Result<(), EnrollFailure> {
    let ctx = enroll_ctx();
    let name = pending.csr_name.as_str();
    for _ in 0..3 {
        match client
            .get_typed::<CsrObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
        {
            Ok(got) => {
                return if got.0.spec.request.as_deref() == Some(pending.csr_pem.as_bytes()) {
                    Ok(())
                } else {
                    Err(EnrollFailure::Rejected(agent_err(format!(
                        "CSR {name} exists but carries a different request"
                    ))))
                };
            }
            Err(e) if e.is_not_found() => {}
            Err(e) => {
                return Err(EnrollFailure::Retry(agent_err(format!(
                    "get CSR {name}: {e}"
                ))));
            }
        }
        let mut csr = CertificateSigningRequest::default();
        csr.metadata.name = name.to_owned();
        csr.spec = CertificateSigningRequestSpec {
            request: Some(pending.csr_pem.clone().into_bytes()),
            signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
            expiration_seconds: expiration.map(|d| i32::try_from(d.as_secs()).unwrap_or(i32::MAX)),
            usages: vec![
                usages::DIGITAL_SIGNATURE.to_owned(),
                usages::CLIENT_AUTH.to_owned(),
            ],
            ..CertificateSigningRequestSpec::default()
        };
        match client
            .create_typed(&ctx, &Kube::new(csr), &CreateOptions::default())
            .await
        {
            Ok(_) => return Ok(()),
            // Raced with an earlier create whose response was lost: re-read.
            Err(e) if e.is_already_exists() => {}
            Err(e) => {
                return Err(EnrollFailure::Retry(agent_err(format!(
                    "create CSR {name}: {e}"
                ))));
            }
        }
    }
    Err(EnrollFailure::Retry(agent_err(format!(
        "CSR {name}: create/get did not converge"
    ))))
}

/// Polls the CSR of `pending` until it is issued, then verifies the
/// certificate against `pending`'s key ([`verify_issued_client_cert`]).
async fn await_issued<C: RkClient>(
    client: &C,
    pending: &PendingEnrollment,
    node: &str,
) -> Result<IssuedCert, EnrollFailure> {
    let ctx = enroll_ctx();
    let name = pending.csr_name.as_str();
    let deadline = tokio::time::Instant::now() + CSR_ISSUE_TIMEOUT;
    loop {
        let got: CsrObj = match client
            .get_typed(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
        {
            Ok(got) => got,
            Err(e) => {
                return Err(EnrollFailure::Retry(agent_err(format!(
                    "get CSR {name}: {e}"
                ))));
            }
        };
        if let Some(c) = got
            .0
            .status
            .conditions
            .iter()
            .find(|c| (c.type_ == "Denied" || c.type_ == "Failed") && c.status == "True")
        {
            let hint = crate::migrate::preflight::preserved_node_denial_hint(&c.reason, node);
            return Err(EnrollFailure::Rejected(agent_err(format!(
                "CSR {name} {}: {} {}{hint}",
                c.type_, c.reason, c.message
            ))));
        }
        if let Some(cert) = got.0.status.certificate.filter(|c| !c.is_empty()) {
            let rejected =
                |e: String| EnrollFailure::Rejected(agent_err(format!("CSR {name}: {e}")));
            let pem = String::from_utf8(cert)
                .map_err(|e| rejected(format!("certificate is not UTF-8: {e}")))?;
            let info = verify_issued_client_cert(&pem, node, &pending.public_key, unix_now())
                .map_err(|e| rejected(e.to_string()))?;
            return Ok(IssuedCert {
                cert_pem: pem,
                key_pem: pending.key_pem.clone(),
                info,
            });
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(EnrollFailure::Retry(agent_err(format!(
                "CSR {name} not issued within {CSR_ISSUE_TIMEOUT:?}"
            ))));
        }
        tokio::time::sleep(CSR_POLL_INTERVAL).await;
    }
}

/// Creates a kubelet client CSR for `node` with `client`, waits until it is
/// issued, and returns the certificate after [`verify_issued_client_cert`].
/// Nothing is persisted (the agent itself uses [`enroll_client_certificate`]).
///
/// # Errors
/// API failures, a `Denied`/`Failed` request, or no issuance within
/// [`CSR_ISSUE_TIMEOUT`].
pub async fn request_node_client_certificate<C: RkClient>(
    client: &C,
    node: &str,
    expiration: Option<Duration>,
) -> Result<IssuedCert, AgentError> {
    let pending = PendingEnrollment::generate(node)?;
    ensure_submitted(client, &pending, expiration)
        .await
        .map_err(EnrollFailure::into_error)?;
    await_issued(client, &pending, node)
        .await
        .map_err(EnrollFailure::into_error)
}

/// An exclusive cross-process `flock` (`LOCK_EX`) on
/// `<data-dir>/pki/`[`ENROLL_LOCK_FILE`]: held from BEFORE the pending
/// enrollment is read straight through certificate installation (or
/// rejection cleanup), so two overlapping agent starts / rotations sharing
/// a data dir never both generate a key and overwrite each other's pending
/// enrollment. Released when dropped (the descriptor is closed).
///
/// Enrollment holds it as an `Arc<EnrollLock>` and moves a clone INTO
/// every blocking closure that reads, writes, installs or removes
/// enrollment files ([`locked_blocking`]): cancelling (dropping) the async
/// enrollment future therefore never releases the `flock` while such a
/// file operation is still running on the blocking pool.
///
/// Every acquisition also `fsync`s `pki` and its ancestor chain
/// ([`fsync_dir_chain`]), even when they already existed, before anything
/// is submitted.
#[derive(Debug)]
pub struct EnrollLock {
    _fd: rustix::fd::OwnedFd,
}

impl EnrollLock {
    /// Blocks until the lock of `data_dir` is held. The lock file is opened
    /// `O_NOFOLLOW` (never through a symlink) relative to the
    /// `O_NOFOLLOW`-opened `pki` directory and created `0600`. Once held,
    /// `pki`, `<data-dir>`, its parent and the rest of the ancestor chain
    /// are `fsync`ed ([`fsync_dir_chain`]).
    ///
    /// # Errors
    /// Filesystem failures.
    pub fn acquire(data_dir: &Path) -> Result<Self, AgentError> {
        Self::acquire_with(data_dir, &mut fsync_dir)
    }

    /// [`Self::acquire`] making directories durable with `sync`.
    fn acquire_with(
        data_dir: &Path,
        sync: &mut dyn FnMut(&Path) -> Result<(), AgentError>,
    ) -> Result<Self, AgentError> {
        use rustix::fs::{FlockOperation, Mode, OFlags};

        let (dir, pki_dir) = open_pki_dir(data_dir)?;
        let fd = rustix::fs::openat(
            &dir,
            ENROLL_LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| {
            agent_err(format!(
                "open {}/{ENROLL_LOCK_FILE} (must not be a symlink): {e}",
                pki_dir.display()
            ))
        })?;
        rustix::fs::flock(&fd, FlockOperation::LockExclusive).map_err(|e| {
            agent_err(format!(
                "lock {}/{ENROLL_LOCK_FILE}: {e}",
                pki_dir.display()
            ))
        })?;
        // An earlier process may have crashed after `mkdir(pki)` (or of
        // `<data-dir>`) but before `fsync`ing its parent: "already exists"
        // proves nothing about durability, so sync the chain every time.
        fsync_dir_chain(&pki_dir, sync)?;
        Ok(Self { _fd: fd })
    }
}

/// [`EnrollLock::acquire`] off the async workers.
async fn enroll_lock(data_dir: &Path) -> Result<Arc<EnrollLock>, AgentError> {
    let dir = data_dir.to_path_buf();
    blocking(move || EnrollLock::acquire(&dir).map(Arc::new)).await
}

/// [`blocking`] under `lock`: an `Arc` clone of the lock moves INTO the
/// blocking closure and is dropped only after `f` returned, so the kernel
/// `flock` stays held until the file operation finished even when the
/// awaiting enrollment future is dropped (cancelled) meanwhile.
async fn locked_blocking<T: Send + 'static>(
    lock: &Arc<EnrollLock>,
    f: impl FnOnce() -> Result<T, AgentError> + Send + 'static,
) -> Result<T, AgentError> {
    let held = Arc::clone(lock);
    blocking(move || {
        let out = f();
        drop(held);
        out
    })
    .await
}

/// First half of [`enroll_client_certificate`]: under the [`EnrollLock`],
/// resumes the persisted [`PendingEnrollment`] of `<data_dir>/pki` (or
/// generates one and persists it BEFORE submitting), then makes sure its
/// CSR exists ([`ensure_submitted`]). A definitively rejected pending
/// enrollment is discarded.
///
/// # Errors
/// Filesystem or API failures.
pub async fn submit_enrollment<C: RkClient>(
    client: &C,
    data_dir: &Path,
    node: &str,
    expiration: Option<Duration>,
) -> Result<PendingEnrollment, AgentError> {
    let lock = enroll_lock(data_dir).await?;
    Box::pin(submit_enrollment_locked(
        client, &lock, data_dir, node, expiration,
    ))
    .await
}

/// [`submit_enrollment`] with the [`EnrollLock`] already held (`lock`,
/// moved into every blocking file operation, see [`locked_blocking`]).
async fn submit_enrollment_locked<C: RkClient>(
    client: &C,
    lock: &Arc<EnrollLock>,
    data_dir: &Path,
    node: &str,
    expiration: Option<Duration>,
) -> Result<PendingEnrollment, AgentError> {
    let resumed = {
        let (dir, n) = (data_dir.to_path_buf(), node.to_owned());
        locked_blocking(lock, move || load_pending_enrollment(&dir, &n)).await?
    };
    let pending = match resumed {
        Some(p) => p,
        None => {
            let p = PendingEnrollment::generate(node)?;
            let (dir, text) = (data_dir.to_path_buf(), p.encode());
            locked_blocking(lock, move || save_pending_enrollment(&dir, &text)).await?;
            p
        }
    };
    match ensure_submitted(client, &pending, expiration).await {
        Ok(()) => Ok(pending),
        Err(EnrollFailure::Retry(e)) => Err(e),
        Err(EnrollFailure::Rejected(e)) => {
            let dir = data_dir.to_path_buf();
            locked_blocking(lock, move || clear_pending_enrollment(&dir)).await?;
            Err(e)
        }
    }
}

/// Obtains and INSTALLS a node client certificate crash-safely, holding
/// the [`EnrollLock`] throughout: resume or persist + submit the pending
/// enrollment ([`submit_enrollment`]), wait for issuance, verify the
/// certificate against the pending key, install certificate + key
/// atomically ([`CLIENT_CERT_FILE`]), and only THEN remove the pending
/// enrollment. A `Denied` / `Failed` request (or an unusable certificate)
/// discards the pending enrollment so the next attempt rotates the key;
/// any other failure keeps it for the next attempt to resume.
///
/// # Errors
/// See [`submit_enrollment`]; `Denied` / `Failed` requests, no issuance
/// within [`CSR_ISSUE_TIMEOUT`], or install failures.
pub async fn enroll_client_certificate<C: RkClient>(
    client: &C,
    data_dir: &Path,
    node: &str,
    expiration: Option<Duration>,
) -> Result<CertInfo, AgentError> {
    let lock = enroll_lock(data_dir).await?;
    Box::pin(enroll_locked(client, &lock, data_dir, node, expiration)).await
}

/// Bootstrap enrollment (no usable certificate at startup): under the
/// [`EnrollLock`], a still-valid certificate for `node` that a concurrent
/// agent start installed meanwhile is reused as is; otherwise the pending
/// enrollment is resumed (or created) and installed exactly like
/// [`enroll_client_certificate`].
///
/// # Errors
/// See [`enroll_client_certificate`].
pub async fn bootstrap_client_certificate<C: RkClient>(
    client: &C,
    data_dir: &Path,
    node: &str,
    expiration: Option<Duration>,
) -> Result<CertInfo, AgentError> {
    let lock = enroll_lock(data_dir).await?;
    let installed = {
        let (dir, n) = (data_dir.to_path_buf(), node.to_owned());
        locked_blocking(&lock, move || load_existing_cert(&dir, &n)).await?
    };
    if let Some(info) = installed {
        return Ok(info);
    }
    Box::pin(enroll_locked(client, &lock, data_dir, node, expiration)).await
}

/// [`enroll_client_certificate`] with the [`EnrollLock`] already held
/// (`lock`, moved into every blocking file operation).
async fn enroll_locked<C: RkClient>(
    client: &C,
    lock: &Arc<EnrollLock>,
    data_dir: &Path,
    node: &str,
    expiration: Option<Duration>,
) -> Result<CertInfo, AgentError> {
    let pending = Box::pin(submit_enrollment_locked(
        client, lock, data_dir, node, expiration,
    ))
    .await?;
    let issued = match await_issued(client, &pending, node).await {
        Ok(issued) => issued,
        Err(EnrollFailure::Retry(e)) => return Err(e),
        Err(EnrollFailure::Rejected(e)) => {
            let dir = data_dir.to_path_buf();
            locked_blocking(lock, move || clear_pending_enrollment(&dir)).await?;
            return Err(e);
        }
    };
    let info = issued.info.clone();
    let dir = data_dir.to_path_buf();
    locked_blocking(lock, move || {
        install_client_cert(&dir, &issued.cert_pem, &issued.key_pem)?;
        clear_pending_enrollment(&dir)
    })
    .await?;
    Ok(info)
}

/// Atomically writes `cert_pem` + `key_pem` to `path` (`0600`).
///
/// # Errors
/// Filesystem failures.
pub fn write_client_cert(path: &Path, cert_pem: &str, key_pem: &str) -> Result<(), AgentError> {
    let combined = combined_pem(cert_pem, key_pem);
    write_secret_file_atomic(path, combined.as_bytes())
        .map_err(|e| agent_err(format!("write {}: {e}", path.display())))
}

/// `cert_pem` followed by `key_pem` (one PEM, so a reader can never pair a
/// new certificate with an old key).
fn combined_pem(cert_pem: &str, key_pem: &str) -> Zeroizing<String> {
    let mut combined = Zeroizing::new(String::with_capacity(cert_pem.len() + key_pem.len() + 1));
    combined.push_str(cert_pem);
    if !cert_pem.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(key_pem);
    combined
}

fn bootstrap_client(
    src: &BootstrapSource,
    route: Option<&server_lb::ApiRoute>,
) -> Result<RemoteClient, AgentError> {
    let cfg = match src {
        BootstrapSource::Token {
            server,
            ca_cert,
            token,
        } => RemoteClientConfig::new(server.clone())
            .map_err(|e| agent_err(format!("--server: {e}")))?
            .with_ca_file(ca_cert.clone())
            .with_bearer_token(token.as_str()),
        BootstrapSource::TokenFile {
            server,
            ca_cert,
            token_file,
        } => {
            let token = read_bootstrap_token_file(token_file)?;
            RemoteClientConfig::new(server.clone())
                .map_err(|e| agent_err(format!("--server: {e}")))?
                .with_ca_file(ca_cert.clone())
                .with_bearer_token(token.as_str())
        }
        BootstrapSource::Kubeconfig(path) => RemoteClientConfig::from_kubeconfig_file(path)
            .map_err(|e| agent_err(format!("--bootstrap-kubeconfig: {e}")))?,
        BootstrapSource::NodeKubeconfig(_) => return Err(static_credential_has_no_bootstrap()),
    };
    let cfg = match route {
        Some(r) => r.apply(cfg),
        None => cfg,
    };
    RemoteClient::from_config(cfg.with_user_agent("rustkube-agent/bootstrap"))
        .map_err(|e| agent_err(format!("bootstrap client: {e}")))
}

fn mtls_client(
    src: &BootstrapSource,
    cert_path: &Path,
    route: Option<&server_lb::ApiRoute>,
    memory_profile: rustkube_server_single::MemoryProfile,
) -> Result<RemoteClient, AgentError> {
    let base = match src {
        BootstrapSource::Token {
            server, ca_cert, ..
        }
        | BootstrapSource::TokenFile {
            server, ca_cert, ..
        } => RemoteClientConfig::new(server.clone())
            .map_err(|e| agent_err(format!("--server: {e}")))?
            .with_ca_file(ca_cert.clone()),
        BootstrapSource::Kubeconfig(path) => {
            let mut c = RemoteClientConfig::from_kubeconfig_file(path)
                .map_err(|e| agent_err(format!("--bootstrap-kubeconfig: {e}")))?;
            c.auth = ClientAuth::default();
            c
        }
        BootstrapSource::NodeKubeconfig(_) => return Err(static_credential_has_no_bootstrap()),
    };
    let base = match route {
        Some(r) => r.apply(base),
        None => base,
    };
    let mut cfg = base
        // Private: the initial load and EVERY reload refuse a symlink, a
        // non-regular file and any group/other permission bit.
        .with_private_client_cert_files(cert_path, cert_path, CERT_RELOAD_INTERVAL)
        .with_user_agent("rustkube-agent");
    if let Some((sw, cw)) = memory_profile.agent_http2_windows() {
        cfg = cfg.with_http2_windows(sw, cw);
    }
    RemoteClient::from_config(cfg).map_err(|e| agent_err(format!("mTLS client: {e}")))
}

#[cold]
#[inline(never)]
fn static_credential_has_no_bootstrap() -> AgentError {
    agent_err("--kubeconfig is a static node credential: no TLS bootstrap / CSR rotation")
}

/// Reads a client-certificate file named by a node kubeconfig (bounded).
fn read_cert_file(path: &Path) -> Result<String, AgentError> {
    use std::io::Read as _;
    let shown = path.display();
    let file =
        std::fs::File::open(path).map_err(|e| agent_err(format!("--kubeconfig {shown}: {e}")))?;
    let mut pem = String::new();
    file.take(MAX_CERT_FILE_BYTES + 1)
        .read_to_string(&mut pem)
        .map_err(|e| agent_err(format!("--kubeconfig {shown}: {e}")))?;
    if u64::try_from(pem.len()).unwrap_or(u64::MAX) > MAX_CERT_FILE_BYTES {
        return Err(agent_err(format!(
            "--kubeconfig {shown}: client certificate exceeds {MAX_CERT_FILE_BYTES} bytes"
        )));
    }
    Ok(pem)
}

/// Checks the credential of a node kubeconfig (`--kubeconfig`) BEFORE any
/// API request: TLS-verified server, no impersonation, authentication by
/// client certificate only (no bearer token), and a leaf that is a
/// `system:node:<node>` / `system:nodes` `clientAuth` certificate valid now.
///
/// # Errors
/// A human-readable reason.
pub fn check_node_kubeconfig(cfg: &RemoteClientConfig, node: &str) -> Result<CertInfo, AgentError> {
    if !cfg.server_url.starts_with("https://") {
        return Err(agent_err("--kubeconfig: server must be an https:// URL"));
    }
    if matches!(cfg.ca_trust, CaTrust::InsecureSkipVerify) {
        return Err(agent_err(
            "--kubeconfig: insecure-skip-tls-verify is refused for a node credential",
        ));
    }
    if cfg.default_impersonate.is_some() {
        return Err(agent_err("--kubeconfig: impersonation (`as`) is refused"));
    }
    let pem = match &cfg.auth {
        ClientAuth::Mtls(ClientCertSource::InlinePem { cert_pem, .. }) => {
            String::from_utf8(cert_pem.clone())
                .map_err(|_err| agent_err("--kubeconfig: client certificate is not PEM"))?
        }
        ClientAuth::Mtls(ClientCertSource::Files { cert_path, .. }) => read_cert_file(cert_path)?,
        ClientAuth::Mtls(ClientCertSource::InlineDer { .. }) => {
            return Err(agent_err(
                "--kubeconfig: DER client certificates are unsupported",
            ));
        }
        ClientAuth::Bearer(_) | ClientAuth::MtlsAndBearer { .. } => {
            return Err(agent_err(format!(
                "--kubeconfig must authenticate with a system:node:{node} client certificate \
                 only (no token)"
            )));
        }
        ClientAuth::None => {
            return Err(agent_err(format!(
                "--kubeconfig has no client certificate (need a system:node:{node} \
                 client-certificate + client-key)"
            )));
        }
    };
    let info = inspect_client_cert(&pem, node)
        .map_err(|e| agent_err(format!("--kubeconfig client certificate: {e}")))?;
    let now = unix_now();
    if !reusable_cert(&info, now) {
        return Err(agent_err(format!(
            "--kubeconfig client certificate is not valid now ({now} outside [{}, {}])",
            info.not_before, info.not_after
        )));
    }
    Ok(info)
}

/// Checks that `pem` (leaf first) is a `system:node:<node>` /
/// `system:nodes` `clientAuth` certificate valid at `now`.
fn check_node_cert_at(pem: &str, node: &str, now: i64) -> Result<CertInfo, AgentError> {
    let info = inspect_client_cert(pem, node)?;
    if !reusable_cert(&info, now) {
        return Err(agent_err(format!(
            "certificate is not valid now ({now} outside [{}, {}])",
            info.not_before, info.not_after
        )));
    }
    Ok(info)
}

/// The identity pin of a `--kubeconfig` node credential, enforced by the
/// transport on the EXACT certificate bytes of the initial load and of EVERY
/// hot reload of a rotated `client-certificate` file, before a TLS pool is
/// built with them: anything but a currently valid `system:node:<node>` /
/// `system:nodes` `clientAuth` leaf (e.g. an admin `system:masters` pair or
/// another node's pair deployed by mistake) is refused, so a rotation can
/// never change the running agent's API privileges.
#[must_use]
pub fn node_cert_validator(node: &str) -> ClientCertValidator {
    let node = node.to_owned();
    Arc::new(move |raw: &[u8]| -> Result<(), String> {
        let pem = core::str::from_utf8(raw)
            .map_err(|e| format!("node client certificate is not PEM: {e}"))?;
        check_node_cert_at(pem, &node, unix_now())
            .map(|_info| ())
            .map_err(|e| e.to_string())
    })
}

/// The agent's client over a node kubeconfig, after
/// [`check_node_kubeconfig`]; every certificate it presents (including
/// rotated ones) is re-checked by [`node_cert_validator`].
async fn node_kubeconfig_client(
    path: &Path,
    node: &str,
    memory_profile: rustkube_server_single::MemoryProfile,
) -> Result<(RemoteClient, CertInfo), AgentError> {
    let node_name = node.to_owned();
    let (path, node) = (path.to_path_buf(), node.to_owned());
    let (cfg, info) = blocking(move || {
        let cfg = RemoteClientConfig::from_kubeconfig_file(&path)
            .map_err(|e| agent_err(format!("--kubeconfig {}: {e}", path.display())))?;
        let info = check_node_kubeconfig(&cfg, &node)?;
        Ok((cfg, info))
    })
    .await?;
    let mut cfg = cfg
        .with_client_cert_validator(node_cert_validator(&node_name))
        .with_user_agent("rustkube-agent");
    if let Some((sw, cw)) = memory_profile.agent_http2_windows() {
        cfg = cfg.with_http2_windows(sw, cw);
    }
    let client =
        RemoteClient::from_config(cfg).map_err(|e| agent_err(format!("node client: {e}")))?;
    Ok((client, info))
}

/// Live state of the certificate rotator.
#[derive(Debug, Default)]
pub struct RotationStatus {
    rotations: AtomicU64,
    failures: AtomicU64,
    current: std::sync::Mutex<Option<CertInfo>>,
}

impl RotationStatus {
    /// Successful rotations since start.
    #[must_use]
    pub fn rotations(&self) -> u64 {
        self.rotations.load(Ordering::Acquire)
    }

    /// Failed rotation attempts since start.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Acquire)
    }

    /// The certificate currently in use.
    #[must_use]
    pub fn current(&self) -> Option<CertInfo> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set(&self, info: CertInfo) {
        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(info);
    }
}

/// `KubeletCertRotator`: keeps the on-disk node client certificate fresh.
#[derive(Debug)]
pub struct KubeletCertRotator {
    node: String,
    data_dir: PathBuf,
    fraction: f64,
    expiration: Option<Duration>,
    status: Arc<RotationStatus>,
    trigger: Arc<Notify>,
}

impl KubeletCertRotator {
    /// One rotation: request a new certificate as the node itself and
    /// atomically replace the credential file, crash-safely (a pending
    /// renewal is persisted before submission and resumed after a restart,
    /// see [`enroll_client_certificate`]).
    ///
    /// # Errors
    /// See [`enroll_client_certificate`].
    pub async fn rotate_once<C: RkClient>(&self, client: &C) -> Result<CertInfo, AgentError> {
        let info = Box::pin(enroll_client_certificate(
            client,
            &self.data_dir,
            &self.node,
            self.expiration,
        ))
        .await?;
        self.status.set(info.clone());
        self.status.rotations.fetch_add(1, Ordering::AcqRel);
        Ok(info)
    }

    async fn run(self, client: RemoteClient, mut shutdown: ShutdownSignal) {
        let mut last_attempt: Option<tokio::time::Instant> = None;
        loop {
            let due = self.status.current().map_or(Duration::ZERO, |c| {
                rotation_deadline(c.issued_at, c.not_after, self.fraction)
                    .duration_since(SystemTime::now())
                    .unwrap_or(Duration::ZERO)
            });
            let spacing = last_attempt.map_or(Duration::ZERO, |t| {
                MIN_ROTATION_INTERVAL.saturating_sub(t.elapsed())
            });
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(due.max(spacing)) => {}
                () = self.trigger.notified() => {}
            }
            last_attempt = Some(tokio::time::Instant::now());
            if Box::pin(self.rotate_once(&client)).await.is_err() {
                self.status.failures.fetch_add(1, Ordering::AcqRel);
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(ROTATION_RETRY) => {}
                }
            }
        }
    }
}

/// Fake-runtime kubelet environment over the remote client.
#[derive(Debug)]
pub struct AgentFakeEnv;

impl KubeletEnv for AgentFakeEnv {
    type Client = RemoteClient;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

/// `rustkube-rt` kubelet environment over the remote client.
#[derive(Debug)]
pub struct AgentRtEnv;

impl KubeletEnv for AgentRtEnv {
    type Client = RemoteClient;
    type Runtime = RtPodRuntime;
    type Images = OciImageService;
    type Volumes = HostVolumeManager;
    type Network = CniNetwork;
}

struct AgentKubelet {
    kubelet: Kubelet<UnifiedKubeletEnv>,
    is_fake: bool,
    cri_server: cri_server::CriSocketGuard,
}

/// Pre-creates the standard kubelet subdirectories (`pods`, `plugins`,
/// `plugins_registry`) beneath `root_dir`, matching upstream kubelet
/// `setupDataDirs` (`pkg/kubelet/kubelet.go`).
///
/// Idempotent: existing directories, mounts, and files are untouched.
fn ensure_kubelet_dirs(root_dir: &Path) -> Result<(), AgentError> {
    for sub in ["pods", "plugins", "plugins_registry"] {
        let dir = root_dir.join(sub);
        std::fs::create_dir_all(&dir)
            .map_err(|e| agent_err(format!("create kubelet directory {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// Opens the agent's durable kubelet checkpoint directory and constructs the
/// `rustkube-rt` runtime adapter with `Request::Version` capability negotiation.
fn init_agent_rt(
    cfg: &AgentConfig,
    kubelet_root: &Path,
    socket: &Path,
) -> Result<
    (
        Arc<rk_kubelet::checkpoint::CheckpointDir>,
        Arc<RtPodRuntime>,
    ),
    AgentError,
> {
    ensure_kubelet_dirs(kubelet_root)?;
    let checkpoints =
        rk_kubelet::checkpoint::CheckpointDir::open(&kubelet_root.join("checkpoints"))
            .map_err(|e| agent_err(format!("open kubelet checkpoint directory: {e}")))?;
    let runtime = Arc::new(RtPodRuntime::new(rt_runtime_config(
        &cfg.data_dir,
        kubelet_root,
        socket,
        match &cfg.runtime {
            AgentRuntime::Rt { cgroup_parent, .. } => Some(cgroup_parent.clone()),
            AgentRuntime::Fake => None,
            #[cfg(feature = "cri")]
            AgentRuntime::Cri { .. } => None,
        },
    )));
    let _ = runtime.probe_capabilities();
    Ok((Arc::new(checkpoints), runtime))
}

/// The adapter configuration shared by the agent and its `cri-service`: both
/// address the same `rustkube-rt` and the same per-pod state.
fn rt_runtime_config(
    data_dir: &Path,
    kubelet_root: &Path,
    socket: &Path,
    pod_cgroup_parent: Option<PathBuf>,
) -> RtRuntimeConfig {
    let run_dir = socket
        .parent()
        .map_or_else(|| PathBuf::from("/run/rustkube"), Path::to_path_buf);
    RtRuntimeConfig {
        socket: socket.to_path_buf(),
        run_dir,
        state_dir: data_dir.join("kubelet-rt"),
        event_buffer: 1024,
        // rt's `--cgroup-parent`: a pod of a dead rt is still stopped.
        pod_cgroup_parent,
        pod_cgroup_root: None,
        // Negotiated via `Request::Version` (starts false until
        // `rustkube-rt` reports `--isolation full`).
        resource_update: false,
        // The kubelet pods directory (rt's `--volume-root`): kubelet volumes
        // live strictly beneath it; `hostPath` volumes are passed over
        // `SCM_RIGHTS` as pinned source fds (`source_fd: true`, zero host
        // staging).
        volume_root: Some(kubelet_root.join("pods")),
        // External CSI `NodePublishVolume` targets (`<root>/csi/pods/...`)
        // lie outside `--volume-root`: passed as pinned fds too.
        csi_publish_root: Some(kubelet_root.join("csi").join("pods")),
        ..RtRuntimeConfig::default()
    }
}

/// Installs the host eviction stats provider on a joined agent node so
/// node-pressure eviction (`memory.available`, `nodefs.*`, `imagefs.*`,
/// `pid.available`, PSI, and per-pod disk usage) is active on `rustkube agent`.
fn install_agent_eviction_provider(
    cfg: &AgentConfig,
    kcfg: &KubeletConfig,
    eviction: &rk_kubelet::eviction::EvictionManager,
    fake: bool,
) {
    let node_fs = kcfg.root_dir.clone();
    let images = cfg.data_dir.join("images");
    let node_fs_stat = if node_fs.exists() {
        node_fs.clone()
    } else {
        cfg.data_dir.clone()
    };
    let image_fs_stat = if images.exists() {
        images
    } else {
        node_fs_stat.clone()
    };
    let rt_state_dir = cfg.data_dir.join("kubelet-rt");
    let log_root = kcfg.log_root.clone();
    let provider = rk_kubelet::eviction::HostSummaryProvider::new(
        node_fs_stat,
        Some(image_fs_stat),
        move |pod| {
            if fake {
                return None;
            }
            rustkube_kubelet_rt::pod_eviction_usage(
                None,
                &rt_state_dir,
                &node_fs,
                &log_root,
                &pod.metadata.namespace,
                &pod.metadata.name,
                &pod.metadata.uid,
                &[],
            )
        },
    );
    eviction.set_provider(Arc::new(provider));
}

/// RC16FA-09-B: the server's read-only startup CSI preflight, before the
/// runtime or kubelet starts, for every real worker: one whose built-in
/// driver would open refuses to start while its `<data-dir>/csi-local/state`
/// records a writable publication or stage of an adopted volume whose root
/// this start would not enable (e.g. a restart without
/// `--adopt-k3s-local-path`); one started with `--no-local-csi` (no driver,
/// so every local root counts as disabled) refuses while the state records
/// any publication or stage at all. Both name drain and recovery steps.
/// Before, the worker started with the driver unavailable, reported no
/// volumes in use and could finish teardown over live mounts.
fn agent_csi_preflight(cfg: &AgentConfig) -> Result<(), AgentError> {
    if matches!(cfg.runtime, AgentRuntime::Fake) {
        return Ok(());
    }
    let checked = if cfg.local_csi {
        rustkube_server_single::csi::check_node_csi_preflight(
            &cfg.data_dir,
            &cfg.node_name,
            cfg.adopt_k3s_local_path,
            &cfg.k3s_storage_root,
        )
    } else {
        rustkube_server_single::csi::check_no_driver_csi_preflight(
            &cfg.data_dir,
            "--no-local-csi is set",
        )
    };
    checked.map_err(|why| agent_err(format!("rustkube agent: {why}")))
}

/// RC16FA-09 / RC16FC-01: the joined worker's volume manager, with the same
/// CSI volume host the server's own kubelet gets: the node's built-in
/// `local.csi.rustkube.io` driver (opened over `<data-dir>/csi-local` with
/// the server's K3s storage-root guard and Retain-only adoption), external
/// drivers through `<kubelet-root>/plugins_registry`, and their `CSINode`
/// entries published through the agent's own node client. Before, the
/// worker's manager had no CSI host at all: every PVC-bound CSI volume (and
/// every adopted local-path PV, a CSI plan too) failed `Unsupported`.
/// `--no-local-csi` turns off only the built-in driver: built-in volumes
/// then fail with that reason while external drivers keep working (F-321
/// A2-1). Must run inside a Tokio runtime.
///
/// RC16FA-09-B: a built-in driver that failed to open, or a CSI host that
/// cannot start (the volume manager or plugin registry could not be set
/// up), holds the affected volumes with the reason only on a node with no
/// recorded publication or stage; otherwise the start fails with drain and
/// recovery guidance
/// ([`rustkube_server_single::csi::check_no_driver_csi_preflight`]).
///
/// # Errors
/// The refusal above.
#[cfg(test)]
fn agent_volume_manager(
    cfg: &AgentConfig,
    kubelet_root: &Path,
    client: &RemoteClient,
) -> Result<HostVolumeManager, AgentError> {
    Ok(agent_volume_manager_with_driver(cfg, kubelet_root, client)?.0)
}

type AgentVolumes = (
    HostVolumeManager,
    Option<rk_csi_local::LocalDriver>,
    Option<rustkube_server_single::csi::NodePlugins>,
);

fn agent_volume_manager_with_driver(
    cfg: &AgentConfig,
    kubelet_root: &Path,
    client: &RemoteClient,
) -> Result<AgentVolumes, AgentError> {
    let volumes = HostVolumeManager::new(kubelet_root, true)
        .with_volume_plugin_dir(cfg.effective_volume_plugin_dir());
    let local = if cfg.local_csi {
        rustkube_server_single::csi::LocalCsi::open_node(
            &cfg.data_dir,
            &cfg.node_name,
            cfg.adopt_k3s_local_path,
            &cfg.k3s_storage_root,
        )
    } else {
        rustkube_server_single::csi::LocalCsi::Disabled
    };
    let driver = local.driver().cloned();
    if let Some(why) = local.failure_reason() {
        rustkube_server_single::csi::check_no_driver_csi_preflight(
            &cfg.data_dir,
            &format!("the built-in CSI driver failed to open ({why})"),
        )
        .map_err(|e| agent_err(format!("rustkube agent: {e}")))?;
        rustkube_server_single::log::warn(
            "agent",
            "local_csi_unavailable",
            format!(
                "node={} csi_volumes=held reason={}",
                rustkube_server_single::log::quote_value(&cfg.node_name),
                rustkube_server_single::log::quote_value(why)
            ),
        );
    }
    let started = rustkube_server_single::csi::start_node_csi_node_client(
        &local,
        kubelet_root,
        &cfg.node_name,
        client.clone(),
    );
    let why = match started {
        Ok(csi) => {
            let plugins = csi.node_plugins().clone();
            return Ok((volumes.with_csi(csi), driver, Some(plugins)));
        }
        Err(why) => why,
    };
    rustkube_server_single::csi::check_no_driver_csi_preflight(
        &cfg.data_dir,
        &format!("the node CSI host failed to start ({why})"),
    )
    .map_err(|e| agent_err(format!("rustkube agent: {e}")))?;
    rustkube_server_single::log::warn(
        "agent",
        "local_csi_unavailable",
        format!(
            "node={} csi_volumes=held reason={}",
            rustkube_server_single::log::quote_value(&cfg.node_name),
            rustkube_server_single::log::quote_value(&why)
        ),
    );
    Ok((
        volumes.with_csi(Arc::new(rustkube_server_single::csi::UnavailableCsi::over(
            why,
            &rustkube_server_single::csi::csi_root(kubelet_root),
        ))),
        driver,
        None,
    ))
}

impl AgentKubelet {
    /// The kubelet, the runtime its endpoint reaches and its CNI `ADD` gate
    /// (F-158, for [`default_network::spawn`]). `kubelet_port` is
    /// published in `status.daemonEndpoints.kubeletEndpoint.Port`.
    fn build(
        cfg: &AgentConfig,
        client: RemoteClient,
        kubelet_port: u16,
        loopback: &loopback_ports::ReservedLoopbackPorts,
        net: Option<&default_network::NetworkPlan>,
    ) -> Result<
        (
            Self,
            NodeRuntime,
            Option<CniAddGate>,
            Option<rk_csi_local::LocalDriver>,
        ),
        AgentError,
    > {
        let mut kcfg = KubeletConfig::new(&cfg.node_name);
        rustkube_server_single::config::configure_node_ips(
            &mut kcfg,
            cfg.node_ip.clone(),
            cfg.ipv6_node_network,
        );
        loopback.apply_ports(&mut kcfg, kubelet_port);
        kcfg.root_dir = AgentConfig::kubelet_root_of(&cfg.data_dir);
        kcfg.set_log_layout(&cfg.log_layout());
        kcfg.static_pod_path.clone_from(&cfg.pod_manifest_path);
        kcfg.resources = rk_kubelet::allocation::detect_host_resources(&cfg.data_dir, None);
        if let Some(path) = &cfg.kubelet_config {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| agent_err(format!("--kubelet-config {}: {e}", path.display())))?;
            kubelet_config::apply(&mut kcfg, &raw).map_err(agent_err)?;
        }
        kcfg.volume_plugin_dir = cfg.effective_volume_plugin_dir();
        kcfg.enable_system_log_query = cfg.enable_system_log_query;
        kcfg.pod_cidr.clone_from(&cfg.pod_cidr);
        kcfg.taints.clone_from(&cfg.taints);
        kcfg.labels.clone_from(&cfg.labels);
        if cfg.local_csi {
            kcfg.labels
                .insert(rk_csi_local::TOPOLOGY_KEY.to_owned(), cfg.node_name.clone());
        }
        kcfg.cluster_dns.clone_from(&cfg.cluster_dns);
        kcfg.cluster_domain.clone_from(&cfg.cluster_domain);
        kcfg.resolv_conf_path.clone_from(&cfg.resolv_conf);
        kcfg.node_shutdown.clone_from(&cfg.node_shutdown);
        kcfg.eviction.clone_from(&cfg.eviction);
        if let Some(every) = cfg.lease_renew_interval {
            kcfg.lease_renew_interval = every;
        }
        let clock = Arc::new(SystemClock);
        match &cfg.runtime {
            AgentRuntime::Fake => cri::build_fake_kubelet(cfg, client, &kcfg, clock),
            AgentRuntime::Rt {
                socket,
                cni_conf_dir,
                cni_bin_dir,
                ..
            } => {
                rk_kubelet::log_layout::ensure_log_dirs(&cfg.log_layout())
                    .map_err(|e| agent_err(format!("create kubelet log directories: {e}")))?;
                let (checkpoints, runtime) = init_agent_rt(cfg, &kcfg.root_dir, socket)?;
                kcfg.checkpoints = Some(checkpoints);
                kcfg.device_plugins = cfg.device_plugin_dir.clone().map(|dir| {
                    rk_kubelet::devices::DevicePluginsHandle::serve_dir_with_cleanup(
                        dir,
                        cfg.clear_device_plugin_sockets,
                    )
                });
                let images = Arc::new(
                    OciImageService::new(cfg.data_dir.join("images"), cfg.registry_config()?)
                        .map(|s| {
                            s.with_unpack_options(cfg.oci_unpack_options())
                                .with_max_concurrent_layers(
                                    cfg.memory_profile.oci_max_concurrent_layers(),
                                )
                        })
                        .and_then(|s| s.with_kubelet_root(&kcfg.root_dir))
                        .map_err(|e| agent_err(format!("init OCI image service: {e}")))?,
                );
                let (volumes, csi_driver, plugins) =
                    agent_volume_manager_with_driver(cfg, &kcfg.root_dir, &client)?;
                if let Some(plugins) = plugins {
                    plugins.install(&mut kcfg);
                }
                kcfg.pod_resources_socket =
                    Some(kcfg.root_dir.join("pod-resources").join("kubelet.sock"));
                let volumes = Arc::new(volumes);
                let (conf_dir, bin_dirs) = net.map_or_else(
                    || (cni_conf_dir.clone(), vec![cni_bin_dir.clone()]),
                    |p| (p.conf_dir.clone(), p.bin_dirs.clone()),
                );
                let mut network = CniNetwork::new(default_network::cni_runtime(
                    &cfg.data_dir,
                    conf_dir,
                    bin_dirs,
                ));
                // F-158: no CNI ADD before the default network's first
                // ownership pass ([`default_network::add_gate`]).
                let add_gate = default_network::add_gate(cfg, net);
                if let Some(gate) = &add_gate {
                    network = network.with_add_gate(gate.clone());
                }
                let network = Arc::new(network);
                let rt = Arc::new(NodePodRuntime::Rt(Arc::clone(&runtime)));
                let imgs = Arc::new(NodeImageService::Oci(images));
                let deps = Deps::<UnifiedKubeletEnv> {
                    client: Arc::new(NodeClient::Remote(client)),
                    runtime: Arc::clone(&rt),
                    images: Arc::clone(&imgs),
                    volumes: Arc::new(NodeVolumeManager::Host(volumes)),
                    network: Arc::new(NodePodNetwork::Cni(network)),
                    clock,
                };
                let kubelet = Kubelet::new(deps, kcfg.clone())
                    .map_err(|e| agent_err(format!("init kubelet: {e}")))?;
                let cri_srv = cri_server::CriSocketGuard::maybe_start(
                    cfg,
                    rt,
                    imgs,
                    cfg.cri_server
                        .socket_path
                        .as_ref()
                        .map(|_| kubelet.pod_lookup()),
                )?;
                install_agent_eviction_provider(cfg, &kcfg, kubelet.eviction(), false);
                Ok((
                    Self {
                        kubelet,
                        is_fake: false,
                        cri_server: cri_srv,
                    },
                    NodeRuntime::Rt(runtime),
                    add_gate,
                    csi_driver,
                ))
            }
            #[cfg(feature = "cri")]
            AgentRuntime::Cri {
                socket,
                staging_root,
            } => cri::build_cri_kubelet(cfg, client, kcfg, clock, socket, staging_root),
        }
    }

    /// The kubelet's node health inputs.
    fn health(&self) -> &Arc<rk_kubelet::node::NodeHealth> {
        self.kubelet.health()
    }

    async fn start(&self) -> Result<(), AgentError> {
        Box::pin(self.kubelet.start())
            .await
            .map_err(|e| agent_err(format!("start kubelet: {e}")))
    }

    async fn shutdown(&self) {
        self.cri_server.shutdown().await;
        self.kubelet.shutdown().await;
    }

    /// Arms graceful node shutdown over systemd-logind (a real runtime only;
    /// the agent's runtime is external, so the kubelet releases the lock
    /// itself once the pods are drained); with `sleep` a suspend drains too.
    fn arm_node_shutdown(
        &self,
        sleep: bool,
    ) -> Option<rk_kubelet::node_shutdown::NodeShutdownHandle> {
        if self.is_fake {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            let mut opts = rk_kubelet::logind::LogindOptions::for_budget(
                self.kubelet.config().node_shutdown.total(),
            );
            if sleep {
                opts.sleep = true;
                "Terminating pods before the node shuts down or sleeps".clone_into(&mut opts.why);
            }
            self.kubelet.start_node_shutdown(
                Box::new(rk_kubelet::logind::LogindShutdownSource::new(opts)),
                true,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sleep;
            None
        }
    }

    async fn drain(
        &self,
        budget: &rk_kubelet::node_shutdown::NodeShutdownConfig,
    ) -> rk_kubelet::Result<rk_kubelet::node_drain::DrainReport> {
        Box::pin(self.kubelet.drain(budget)).await
    }

    async fn rejoin(&self) -> rk_kubelet::Result<rk_kubelet::node_drain::RejoinReport> {
        Box::pin(self.kubelet.rejoin()).await
    }

    fn leave_state(&self) -> (Option<LeaveMode>, Option<(bool, CordonState)>) {
        (self.kubelet.leave_mode(), self.kubelet.cordon_state())
    }

    fn published_ready(&self) -> bool {
        self.kubelet.last_published_ready()
    }

    /// The `/configz` document of this kubelet served on `address`: the
    /// endpoint authenticates client certificates only (no bearer tokens).
    fn configz(&self, cfg: &AgentConfig, address: std::net::IpAddr) -> Vec<u8> {
        use rustkube_server_single::kubelet_configz::{
            ConfigzRuntime, ConfigzServing, render, serving_address,
        };
        let kcfg = self.kubelet.config();
        let runtime = match &cfg.runtime {
            AgentRuntime::Fake => ConfigzRuntime::Fake,
            AgentRuntime::Rt { .. } => ConfigzRuntime::Native,
            #[cfg(feature = "cri")]
            AgentRuntime::Cri { socket, .. } => ConfigzRuntime::Cri { socket },
        };
        render(
            kcfg,
            &ConfigzServing {
                address: serving_address(kcfg, address),
                runtime,
                bearer_tokens: false,
            },
        )
    }

    fn pod_lookup(&self) -> rk_kubelet::KubeletPodLookup {
        self.kubelet.pod_lookup()
    }

    /// Where the endpoint reads pod / container usage: nowhere for the fake
    /// runtime, else the runtime's `--cgroup-parent` and API socket.
    fn usage_mode(cfg: &AgentConfig) -> UsageMode {
        match &cfg.runtime {
            AgentRuntime::Fake => UsageMode::Fake,
            AgentRuntime::Rt {
                cgroup_parent,
                socket,
                ..
            } => UsageMode::cgroup(cgroup_parent, socket),
            #[cfg(feature = "cri")]
            AgentRuntime::Cri { socket, .. } => {
                UsageMode::cgroup(rustkube_server_single::DEFAULT_RT_CGROUP_PARENT, socket)
            }
        }
    }
}

/// [`control::LeaveOps`] over the agent's kubelet.
pub struct AgentLeaveOps {
    node_name: String,
    client: RemoteClient,
    kubelet: Arc<AgentKubelet>,
}

impl core::fmt::Debug for AgentLeaveOps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentLeaveOps")
            .field("node_name", &self.node_name)
            .finish_non_exhaustive()
    }
}

/// Bound on the live Node read of `agent status`.
const STATUS_NODE_READ_TIMEOUT: Duration = Duration::from_secs(3);

impl control::LeaveOps for AgentLeaveOps {
    fn drain(
        &self,
        budget: rk_kubelet::node_shutdown::NodeShutdownConfig,
    ) -> control::BoxFuture<'_, Result<rk_kubelet::node_drain::DrainReport, String>> {
        Box::pin(async move { self.kubelet.drain(&budget).await.map_err(|e| e.to_string()) })
    }

    fn rejoin(
        &self,
    ) -> control::BoxFuture<'_, Result<rk_kubelet::node_drain::RejoinReport, String>> {
        Box::pin(async move { self.kubelet.rejoin().await.map_err(|e| e.to_string()) })
    }

    fn status(&self) -> control::BoxFuture<'_, String> {
        Box::pin(async move {
            let (mode, cordon) = self.kubelet.leave_state();
            let mode = match mode {
                None => "none",
                Some(LeaveMode::Drain) => "drain",
                Some(LeaveMode::Shutdown) => "shutdown",
            };
            let intent = match cordon {
                None => "none".to_owned(),
                Some((drained, state)) => format!(
                    "{} {}",
                    if drained { "cordon" } else { "uncordon" },
                    match state {
                        CordonState::Done => "done",
                        CordonState::Foreign => "left alone (foreign cordon)",
                        CordonState::Pending => "pending",
                    }
                ),
            };
            let ctx = match Identity::node(&self.node_name) {
                Ok(id) => RequestContext::new(id),
                Err(e) => return format!("node {}: mode={mode} {intent}; {e}", self.node_name),
            };
            let opts = GetOptions::default();
            let read = self.client.get_typed::<rk_kubelet::api::NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                &self.node_name,
                &opts,
            );
            let live = match tokio::time::timeout(STATUS_NODE_READ_TIMEOUT, read).await {
                Ok(Ok(n)) => {
                    let ours = n.0.metadata.annotations.as_ref().is_some_and(|a| {
                        a.contains_key(rk_kubelet::node_drain::DRAINED_ANNOTATION)
                    });
                    match (n.0.spec.unschedulable, ours) {
                        (false, _) => "schedulable".to_owned(),
                        (true, true) => "cordoned by an agent drain".to_owned(),
                        (true, false) => "cordoned (not by this agent)".to_owned(),
                    }
                }
                Ok(Err(e)) => format!("unknown ({e})"),
                Err(_) => "unknown (API unreachable)".to_owned(),
            };
            format!(
                "node {}: mode={mode}; last cordon intent: {intent}; node is {live}",
                self.node_name
            )
        })
    }
}

/// A running agent.
pub struct AgentHandle {
    node_name: String,
    client: RemoteClient,
    kubelet: Arc<AgentKubelet>,
    status: Arc<RotationStatus>,
    trigger: Arc<Notify>,
    cert_path: PathBuf,
    bg: ShutdownController,
    /// `None` with a static `--kubeconfig` credential.
    rotator: Option<JoinHandle<()>>,
    proxy: Option<ProxyTask>,
    /// Native NetworkPolicy enforcement (`None`: off).
    netpol: Option<NetpolTask>,
    /// F-208: the bridge-prerequisite watch behind the kubelet's pod
    /// network hold; stopped first on shutdown.
    bridge_watch: Option<BridgeWatch>,
    /// Node-local kube-proxy self-check URLs (`/healthz` :10256, `/proxyMode`
    /// :10249) while the Service proxy is active.
    proxy_status_servers: Option<rustkube_server_single::kube_proxy_urls::KubeProxyStatusServers>,
    /// The kubelet endpoint task (`None`: no endpoint).
    endpoint: Option<JoinHandle<()>>,
    endpoint_state: watch::Receiver<EndpointState>,
    /// Optional loopback-only `/healthz` and read-only metrics listeners.
    loopback_ports: Option<loopback_ports::RunningLoopbackPorts>,
    /// The default pod network task ([`default_network`]; `None`: a user
    /// CNI config or the in-memory runtime).
    network: Option<JoinHandle<()>>,
    /// This node's local CSI provisioner (present when the built-in driver
    /// opened).
    csi_provisioner: Option<JoinHandle<()>>,
    /// Graceful node shutdown (`None`: off, or the in-memory runtime).
    node_shutdown: Option<rk_kubelet::node_shutdown::NodeShutdownHandle>,
    /// The API server balancer every client goes through (dropped last).
    _route: Option<server_lb::ApiRoute>,
}

impl core::fmt::Debug for AgentHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentHandle")
            .field("node_name", &self.node_name)
            .field("cert_path", &self.cert_path)
            .finish_non_exhaustive()
    }
}

impl AgentHandle {
    /// Drain while staying connected ([`rk_kubelet::Kubelet::drain`]): the
    /// node cordons itself, stays `Ready`, rejects new pods and terminates
    /// its running pods within `budget`.
    ///
    /// # Errors
    ///
    /// An invalid budget, or a host shutdown in progress.
    pub async fn drain(
        &self,
        budget: &rk_kubelet::node_shutdown::NodeShutdownConfig,
    ) -> Result<rk_kubelet::node_drain::DrainReport, String> {
        Box::pin(self.kubelet.drain(budget))
            .await
            .map_err(|e| e.to_string())
    }

    /// Ends a drain ([`rk_kubelet::Kubelet::rejoin`]).
    ///
    /// # Errors
    ///
    /// A host shutdown is in progress.
    pub async fn rejoin(&self) -> Result<rk_kubelet::node_drain::RejoinReport, String> {
        Box::pin(self.kubelet.rejoin())
            .await
            .map_err(|e| e.to_string())
    }

    /// What the control socket ([`control`]) drives.
    #[must_use]
    pub fn leave_ops(&self) -> Arc<AgentLeaveOps> {
        Arc::new(AgentLeaveOps {
            node_name: self.node_name.clone(),
            client: self.client.clone(),
            kubelet: Arc::clone(&self.kubelet),
        })
    }

    /// Graceful node shutdown, when armed.
    #[must_use]
    pub fn node_shutdown(&self) -> Option<&rk_kubelet::node_shutdown::NodeShutdownHandle> {
        self.node_shutdown.as_ref()
    }

    /// Node name.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// The agent's mTLS client (authenticates as `system:node:<name>`).
    #[must_use]
    pub fn client(&self) -> &RemoteClient {
        &self.client
    }

    /// Certificate rotation state.
    #[must_use]
    pub fn rotation(&self) -> &Arc<RotationStatus> {
        &self.status
    }

    /// Path of the combined client certificate + key PEM (the node
    /// kubeconfig with a static `--kubeconfig` credential).
    #[must_use]
    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    /// `true` once the kubelet published a Ready node status.
    #[must_use]
    pub fn kubelet_ready(&self) -> bool {
        self.kubelet.published_ready()
    }

    /// NetworkPolicy enforcement, when native ([`AgentConfig::network_policy`]).
    #[must_use]
    pub fn netpol(&self) -> Option<&NetpolHandle> {
        self.netpol.as_ref().map(|(h, _, _)| h)
    }

    /// The Service proxy, when enabled ([`AgentConfig::proxy`]).
    #[must_use]
    pub fn proxy(&self) -> Option<&ProxyHandle> {
        self.proxy.as_ref().map(|(h, _, _)| h)
    }

    /// The proxy's terminal error once it failed while the agent runs
    /// (`None` while it runs, after a clean exit, or without a proxy).
    #[must_use]
    pub fn proxy_failure(&self) -> Option<String> {
        self.proxy
            .as_ref()
            .and_then(|(_, _, failed)| failed.borrow().clone())
    }

    /// Resolves with the proxy's terminal error as soon as it fails while
    /// the agent runs (never resolves without a proxy, or after a clean
    /// exit), so a permanent dataplane failure surfaces promptly instead of
    /// at shutdown.
    pub async fn proxy_failed(&self) -> String {
        let Some((_, _, failed)) = &self.proxy else {
            return core::future::pending().await;
        };
        wait_failure(failed.clone()).await
    }

    /// The kubelet endpoint's current state ([`kubelet_endpoint`]).
    #[must_use]
    pub fn kubelet_endpoint(&self) -> EndpointState {
        self.endpoint_state.borrow().clone()
    }

    /// A receiver of every kubelet endpoint state change.
    #[must_use]
    pub fn kubelet_endpoint_changes(&self) -> watch::Receiver<EndpointState> {
        self.endpoint_state.clone()
    }

    /// Requests an immediate certificate rotation (normally driven by
    /// `--cert-rotation-fraction`; a no-op with a static `--kubeconfig`
    /// credential, which is never rotated by the agent).
    pub fn rotate_now(&self) {
        self.trigger.notify_one();
    }

    /// Stops the proxy, the rotator and the kubelet (pods keep running on a
    /// real runtime). RC16FC-07: the proxy's owned `inet` table stays
    /// programmed, like the NetworkPolicy table, the routes and the
    /// conflist, so the pods that keep running keep their Service and
    /// ClusterIP traffic while no agent runs; a restart on the same
    /// `--data-dir` re-adopts it under the node's persisted owner marker
    /// and reconciles it with a generation cutover (never a flush).
    /// `rustkube uninstall` removes it.
    ///
    /// Returns the proxy's terminal error, if any.
    pub async fn shutdown(mut self) -> Option<String> {
        self.bg.shutdown();
        if let Some(w) = self.bridge_watch {
            w.stop().await;
        }
        let mut proxy_error = None;
        if let Some((handle, task, _)) = self.proxy {
            handle.shutdown();
            proxy_error = match task.await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(e) => Some(format!("proxy task: {e}")),
            };
        }
        if let Some(servers) = self.proxy_status_servers.take() {
            servers.shutdown().await;
        }
        if let Some((_, task, _)) = self.netpol {
            // Fail-closed: the netpol table is never deleted on shutdown.
            if let Ok(Err(e)) = task.await {
                proxy_error.get_or_insert_with(|| format!("netpol: {e}"));
            }
        }
        if let Some(rotator) = self.rotator {
            let _joined = rotator.await;
        }
        if let Some(endpoint) = self.endpoint {
            // Drains the endpoint's connections and streams.
            let _joined = endpoint.await;
        }
        if let Some(lp) = self.loopback_ports.take() {
            lp.shutdown().await;
        }
        if let Some(network) = self.network {
            // Routes and the conflist stay: running pods keep their network.
            let _joined = network.await;
        }
        if let Some(provisioner) = self.csi_provisioner {
            let _joined = provisioner.await;
        }
        self.kubelet.shutdown().await;
        proxy_error
    }

    /// Stops the agent the way a crash (`SIGKILL`, power loss) leaves the
    /// Service dataplane: the proxy task is aborted mid-run (no final
    /// reconcile), releasing its [`TableOwnership`] lock as process exit
    /// would; the rest stops as in [`Self::shutdown`]. The owned `inet`
    /// table stays programmed with the node's persisted owner marker,
    /// which a restart on the same `--data-dir` re-adopts.
    pub async fn abort(mut self) {
        if let Some((_, task, _)) = self.proxy.take() {
            task.abort();
            let _aborted = task.await;
        }
        drop(Box::pin(self.shutdown()).await);
    }
}

/// Runs filesystem work off the async workers.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, AgentError> + Send + 'static,
) -> Result<T, AgentError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| agent_err(format!("blocking task: {e}")))?
}

/// Within this many seconds of `notAfter`, a reused certificate is renewed
/// (over mTLS, as the node itself) immediately at startup.
const RENEW_IMMEDIATELY_WITHIN_SECS: i64 = 60;

/// A certificate found on disk is reused (and renewed over mTLS) for as
/// long as it is still valid at `now`, however short its remaining
/// lifetime: falling back to a bootstrap token for a still-valid identity
/// would needlessly depend on (and be refused by) bootstrap enrollment.
fn reusable_cert(c: &CertInfo, now: i64) -> bool {
    c.not_before <= now && c.not_after > now
}

/// `true` when `c` must be renewed right away rather than at its rotation
/// deadline.
fn renew_immediately(c: &CertInfo, now: i64) -> bool {
    c.not_after.saturating_sub(now) <= RENEW_IMMEDIATELY_WITHIN_SECS
}

/// `fsync`s the directory `dir`.
fn fsync_dir(dir: &Path) -> Result<(), AgentError> {
    use rustix::fs::{Mode, OFlags};

    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| agent_err(format!("open {} for fsync: {e}", dir.display())))?;
    rustix::fs::fsync(&fd).map_err(|e| agent_err(format!("fsync {}: {e}", dir.display())))
}

/// Creates `path` (mode `mode`) and every missing ancestor (`0755`), then
/// makes each of them durable with `sync`: every directory that did not
/// exist before this call AND its immediate parent directory (whose entry
/// for it would otherwise be lost on power loss). Returns the directories
/// this call created, outermost first.
fn create_dir_all_with(
    path: &Path,
    mode: rustix::fs::Mode,
    sync: &mut dyn FnMut(&Path) -> Result<(), AgentError>,
) -> Result<Vec<PathBuf>, AgentError> {
    let mut missing = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur.filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(p) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(p.to_path_buf());
                cur = p.parent();
            }
            Err(e) => return Err(agent_err(format!("stat {}: {e}", p.display()))),
        }
    }
    missing.reverse();
    let mut created = Vec::new();
    for dir in &missing {
        let m = if dir == path {
            mode
        } else {
            rustix::fs::Mode::from_raw_mode(0o755)
        };
        match rustix::fs::mkdir(dir, m) {
            Ok(()) => created.push(dir.clone()),
            // Raced with a concurrent creator: still made durable below.
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(agent_err(format!("create {}: {e}", dir.display()))),
        }
    }
    for dir in &missing {
        sync(dir)?;
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        sync(parent)?;
    }
    Ok(created)
}

/// [`create_dir_all_with`] `fsync`ing every newly created directory and
/// its parent ([`fsync_dir`]).
fn create_dir_all_fsync(path: &Path, mode: rustix::fs::Mode) -> Result<Vec<PathBuf>, AgentError> {
    create_dir_all_with(path, mode, &mut fsync_dir)
}

/// `true` when `dir` lives on a read-only mount (nothing to make durable).
fn on_read_only_mount(dir: &Path) -> bool {
    rustix::fs::statvfs(dir)
        .is_ok_and(|st| st.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY))
}

/// Makes `pki_dir` (`<data-dir>/pki`) and its ancestor chain durable with
/// `sync` UNCONDITIONALLY — also directories that already existed, since a
/// process that crashed after `mkdir` but before `fsync`ing the parent
/// leaves an entry that "exists" but is not durable. The chain is resolved
/// to real (canonical) directories and walked upwards: `pki`, `<data-dir>`
/// and `<data-dir>`'s parent must sync (unless on a read-only mount);
/// above them the walk is best-effort and stops at `/`, at a read-only
/// mount, or at the first directory that cannot be synced. Returns the
/// directories synced, innermost first.
fn fsync_dir_chain(
    pki_dir: &Path,
    sync: &mut dyn FnMut(&Path) -> Result<(), AgentError>,
) -> Result<Vec<PathBuf>, AgentError> {
    let real = std::fs::canonicalize(pki_dir)
        .map_err(|e| agent_err(format!("resolve {}: {e}", pki_dir.display())))?;
    let mut synced = Vec::new();
    for (depth, dir) in real.ancestors().enumerate() {
        if on_read_only_mount(dir) {
            break;
        }
        match sync(dir) {
            Ok(()) => synced.push(dir.to_path_buf()),
            // pki, <data-dir>, <data-dir>'s parent: mandatory.
            Err(e) if depth < 3 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(synced)
}

/// Creates `<data-dir>/pki` (`0700`; it, `<data-dir>` and any other newly
/// created ancestor are `fsync`ed together with their parent directories,
/// see [`create_dir_all_fsync`]) and opens it `O_NOFOLLOW | O_DIRECTORY`,
/// so a symlinked `pki` is refused instead of chmod-ed or written through.
/// Every credential file is then accessed relative to this descriptor.
fn open_pki_dir(data_dir: &Path) -> Result<(rustix::fd::OwnedFd, PathBuf), AgentError> {
    use rustix::fs::{Mode, OFlags};

    let pki_dir = data_dir.join("pki");
    create_dir_all_fsync(&pki_dir, Mode::RWXU)?;
    let dir = rustix::fs::open(
        &pki_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        agent_err(format!(
            "open {} (must be a real directory, not a symlink): {e}",
            pki_dir.display()
        ))
    })?;
    rustix::fs::fchmod(&dir, Mode::RWXU)
        .map_err(|e| agent_err(format!("chmod {}: {e}", pki_dir.display())))?;
    Ok((dir, pki_dir))
}

/// Atomically replaces `<pki>/<name>` with `data`: a fresh temporary file
/// is created `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600` inside the
/// (`O_NOFOLLOW`-opened) credential directory, written, `fsync`ed,
/// `renameat`-ed over `name`, and the directory is `fsync`ed.
fn write_private_file(
    dir: &rustix::fd::OwnedFd,
    pki_dir: &Path,
    name: &str,
    data: &[u8],
) -> Result<(), AgentError> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Write as _;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = format!(".{name}.{}.{nanos:x}.tmp", std::process::id());
    let io = |what: &str, e: &dyn core::fmt::Display| {
        agent_err(format!("{what} {}/{name}: {e}", pki_dir.display()))
    };
    let fd = rustix::fs::openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| io("create temporary for", &e))?;
    let mut file = std::fs::File::from(fd);
    let written = file
        .write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|e| io("write", &e))
        .and_then(|()| {
            rustix::fs::renameat(dir, tmp.as_str(), dir, name).map_err(|e| io("rename onto", &e))
        });
    if written.is_err() {
        let _removed = rustix::fs::unlinkat(dir, tmp.as_str(), rustix::fs::AtFlags::empty());
    }
    written?;
    rustix::fs::fsync(dir).map_err(|e| io("fsync directory of", &e))
}

/// Durably removes `<pki>/<name>` (absent is fine).
fn remove_private_file(
    dir: &rustix::fd::OwnedFd,
    pki_dir: &Path,
    name: &str,
) -> Result<(), AgentError> {
    match rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => {
            return Err(agent_err(format!(
                "remove {}/{name}: {e}",
                pki_dir.display()
            )));
        }
    }
    rustix::fs::fsync(dir).map_err(|e| agent_err(format!("fsync {}: {e}", pki_dir.display())))
}

/// The persisted [`PendingEnrollment`] of `node` (`None` when there is
/// none). A pending file that is not private (see [`read_private_file`]) is
/// refused; one that is malformed or for another node is discarded.
///
/// # Errors
/// Filesystem failures or a non-private pending file.
pub fn load_pending_enrollment(
    data_dir: &Path,
    node: &str,
) -> Result<Option<PendingEnrollment>, AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    let Some((text, _)) = read_private_file(&dir, &pki_dir, PENDING_ENROLLMENT_FILE)? else {
        return Ok(None);
    };
    match PendingEnrollment::decode(&text, node) {
        Ok(p) => Ok(Some(p)),
        Err(_) => {
            remove_private_file(&dir, &pki_dir, PENDING_ENROLLMENT_FILE)?;
            Ok(None)
        }
    }
}

/// Atomically persists an encoded [`PendingEnrollment`] (see
/// [`write_private_file`]).
fn save_pending_enrollment(data_dir: &Path, encoded: &str) -> Result<(), AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    write_private_file(&dir, &pki_dir, PENDING_ENROLLMENT_FILE, encoded.as_bytes())
}

/// Durably removes the pending enrollment.
fn clear_pending_enrollment(data_dir: &Path) -> Result<(), AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    remove_private_file(&dir, &pki_dir, PENDING_ENROLLMENT_FILE)
}

/// Atomically installs certificate + key as ONE `0600` PEM
/// ([`CLIENT_CERT_FILE`], see [`write_private_file`]).
fn install_client_cert(data_dir: &Path, cert_pem: &str, key_pem: &str) -> Result<(), AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    let combined = combined_pem(cert_pem, key_pem);
    write_private_file(&dir, &pki_dir, CLIENT_CERT_FILE, combined.as_bytes())
}

/// Opens (creating, `0700`, `O_NOFOLLOW`) `<data-dir>/pki` and returns the
/// on-disk client certificate when it belongs to `node` and is still valid
/// ([`reusable_cert`]). The credential file must be private (see
/// [`read_private_file`]).
fn load_existing_cert(data_dir: &Path, node: &str) -> Result<Option<CertInfo>, AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    let Some((pem, mtime)) = read_private_file(&dir, &pki_dir, CLIENT_CERT_FILE)? else {
        return Ok(None);
    };
    let now = unix_now();
    Ok(inspect_client_cert(&pem, node)
        .ok()
        .filter(|c| reusable_cert(c, now))
        .map(|mut c| {
            c.issued_at = mtime.clamp(c.not_before, c.not_after);
            c
        }))
}

/// A running Service proxy, its task (run loop, then
/// [`finish_proxy_run`], which keeps the owned table), and its failure channel
/// ([`supervised`]).
type ProxyTask = (
    ProxyHandle,
    JoinHandle<Result<(), AgentError>>,
    watch::Receiver<Option<String>>,
);

/// Spawns `fut` and publishes its terminal error (if it fails) on the
/// returned channel the moment it exits, so the owner can supervise it
/// while it runs instead of discovering the failure only when joining.
fn supervised<E>(
    fut: impl core::future::Future<Output = Result<(), E>> + Send + 'static,
) -> (JoinHandle<Result<(), E>>, watch::Receiver<Option<String>>)
where
    E: core::fmt::Display + Send + 'static,
{
    let (tx, rx) = watch::channel(None);
    let task = tokio::spawn(async move {
        let res = fut.await;
        if let Err(e) = &res {
            tx.send_replace(Some(e.to_string()));
        }
        res
    });
    (task, rx)
}

/// Resolves with the first published failure (pending forever after a
/// clean exit).
async fn wait_failure(mut rx: watch::Receiver<Option<String>>) -> String {
    match rx.wait_for(Option::is_some).await {
        Ok(v) => v.clone().unwrap_or_default(),
        Err(_) => core::future::pending().await,
    }
}

/// Runs `controller` until `shutdown` (or a terminal failure), then ends
/// the run ([`finish_proxy_run`]: the owned table stays programmed).
/// `ownership` lives inside the task until then, so aborting it
/// ([`AgentHandle::abort`]) releases the lock exactly as a crash would.
fn spawn_proxy(
    controller: ProxyController<NodeNftBackend>,
    ownership: TableOwnership,
    client: NodeClient,
    shutdown: ShutdownSignal,
) -> ProxyTask {
    let handle = controller.handle();
    let (task, failed) = supervised(async move {
        let factory = SharedInformerFactory::with_default_config(
            client,
            InformerConfig::new().with_strip_managed_fields(true),
        );
        let outcome = Box::pin(controller.run_retaining(&factory, shutdown)).await;
        let res = finish_proxy_run(outcome);
        drop(ownership);
        res
    });
    (handle, task, failed)
}

/// Ends a stopped proxy run (RC16FC-07). The agent never stops the node
/// runtime (`--spawn-runtime` is refused), so on every exit — `SIGTERM`,
/// restart, upgrade, or a failed run loop — the pods keep running and the
/// owned `inet` table stays programmed with its last reconciled state:
/// dropping the run loop's applier issues nothing. The next start
/// re-adopts it under the node's persisted owner marker
/// ([`launch_proxy`]) and reconciles it with a blue/green generation
/// cutover after its informers synced, so a Service never loses its DNAT.
/// It is deleted only by a later start without the proxy
/// ([`AgentProxy::OffRetireStale`]) or `rustkube uninstall`; a completed
/// host shutdown discards it with the kernel state. A same-named foreign
/// table was refused at sync and is never touched.
///
/// # Errors
/// The run error (a cancellation this shutdown requested is not one).
fn finish_proxy_run<B: NftBackend>(outcome: ProxyRunOutcome<B>) -> Result<(), AgentError> {
    let ProxyRunOutcome { applier, result } = outcome;
    drop(applier);
    match result {
        Err(e) if e.kind() != ProxyErrorKind::Cancelled => Err(agent_err(e.to_string())),
        _ => Ok(()),
    }
}

/// Adopts the node's owner marker persisted under `data_dir` into `ctl`
/// (durably persisting `ctl`'s fresh marker first on the node's first
/// start: [`rustkube_server_single::proxy_owner`]) — under the held
/// `ownership` and before the first sync can create the table — then
/// spawns the proxy ([`spawn_proxy`]).
async fn launch_proxy(
    ctl: ProxyController<NodeNftBackend>,
    ownership: TableOwnership,
    data_dir: &Path,
    client: &RemoteClient,
    shutdown: ShutdownSignal,
) -> Result<ProxyTask, AgentError> {
    let (dir, fresh) = (
        data_dir.to_path_buf(),
        ctl.applier().owner_marker().to_vec(),
    );
    let marker = blocking(move || {
        create_dir_all_fsync(&dir, rustix::fs::Mode::RWXU)?;
        rustkube_server_single::proxy_owner::load_or_persist_owner_marker(&dir, &fresh)
            .map_err(|e| agent_err(format!("proxy owner marker: {e}")))
    })
    .await?;
    let ctl = ctl
        .with_owner_marker(marker)
        .map_err(|e| agent_err(format!("adopt proxy owner marker: {e}")))?;
    Ok(spawn_proxy(
        ctl,
        ownership,
        NodeClient::Remote(client.clone()),
        shutdown,
    ))
}

/// A running NetworkPolicy controller: handle, task, failure channel.
type NetpolTask = (
    NetpolHandle,
    JoinHandle<Result<(), AgentError>>,
    watch::Receiver<Option<String>>,
);

/// How long the agent waits for the first NetworkPolicy sync.
const NETPOL_FIRST_SYNC_TIMEOUT: Duration = Duration::from_secs(60);

/// This node's netpol owner marker (stable per node; see
/// `rustkube_server_single::netpol_addon::netpol_owner_marker`).
fn netpol_marker(node: &str) -> Vec<u8> {
    let node: String = node
        .chars()
        .filter(char::is_ascii_graphic)
        .take(96)
        .collect();
    format!("{NETPOL_OWNER_PREFIX}{node}").into_bytes()
}

/// The address ranges of the fail-closed gate known at start (F-207):
/// [`AgentConfig::pod_network`]'s cluster pool plus this node's
/// `--pod-cidr`. The pool is set only by `--cluster-cidr` or, for the
/// RustKube-managed default network (which allocates every pod from it), by
/// the control plane's published object; an external CNI's real pod range
/// may differ, so it is never taken from the published object
/// ([`cluster_settings::needed`]). Empty: the gate is learned from this
/// Node's `spec.podCIDRs` ([`learn_netpol_gate`](rustkube_server_single::netpol_gate::learn_netpol_gate)) while new pod networks are
/// held. Otherwise the Node's podCIDRs of an IP family with no range here
/// are added once read (F-218: a dual-stack Node's IPv6 range), before any
/// new pod network is admitted (F-245).
fn netpol_gate_cidrs(cfg: &AgentConfig) -> Vec<Cidr> {
    let pool = cfg
        .pod_network
        .and_then(|p| Cidr::new(IpAddr::V4(p.cluster.addr), p.cluster.prefix));
    let node = cfg.pod_cidr.as_deref().and_then(Cidr::parse);
    let mut out: Vec<Cidr> = pool.into_iter().chain(node).collect();
    out.extend(
        cfg.ipv6_node_network
            .and_then(|n| Cidr::parse(&n.pods.to_string())),
    );
    out.dedup();
    out
}

/// Starts native NetworkPolicy enforcement ([`AgentConfig::network_policy`])
/// and waits for its first sync (`None` when off), with the F-208 bridge
/// watch that holds the kubelet's new pod networks while bridged traffic is
/// not filtered (owned by the caller: dropping or stopping it ends it).
/// `off` first removes a table an earlier native run left on this host.
async fn start_netpol(
    cfg: &AgentConfig,
    client: &RemoteClient,
    shutdown: ShutdownSignal,
    health: &Arc<rk_kubelet::node::NodeHealth>,
) -> Result<(Option<NetpolTask>, Option<BridgeWatch>), AgentError> {
    let conf_dir = match &cfg.runtime {
        AgentRuntime::Rt { cni_conf_dir, .. } => cni_conf_dir.clone(),
        AgentRuntime::Fake => PathBuf::new(),
        #[cfg(feature = "cri")]
        AgentRuntime::Cri { .. } => PathBuf::new(),
    };
    let retry_dir = conf_dir.clone();
    // The bridge sysctls are per netns: ensured where the enforcer runs.
    let ownership_and_backend = move |netns: Option<PathBuf>| {
        let open = move || {
            let own = TableOwnership::acquire(NETPOL_TABLE)?;
            let bridge = bridge_nf::ensure(&mut SysBridgeHost::new(conf_dir));
            Ok::<_, rk_proxy::rk_proxy_nft::NftError>((own, NetlinkNftBackend::open()?, bridge))
        };
        match netns {
            None => open().map_err(|e| agent_err(format!("netpol backend: {e}"))),
            Some(ns) => rk_cni::run_in_netns(&ns, move || {
                open().map_err(|e| rk_cni::CniError::netns("netpol backend", e.to_string()))
            })
            .map_err(|e| agent_err(format!("netpol backend in netns {}: {e}", ns.display()))),
        }
    };
    let mut ncfg = NetpolControllerConfig::for_node(cfg.node_name.clone());
    ncfg.extra_gate_cidrs = netpol_gate_cidrs(cfg);
    let configured = ncfg.extra_gate_cidrs.clone();
    let gate_stop = shutdown.clone();
    let marker = netpol_marker(&cfg.node_name);
    let ((handle, task, failed), bridge, probe): (_, BridgeNfOutcome, NetpolBridgeProbe) =
        match &cfg.network_policy {
            AgentNetpol::Off => return Ok((None, None)),
            AgentNetpol::OffRemoveStale => {
                let removed = blocking(|| {
                    let backend = NetlinkNftBackend::open()
                        .map_err(|e| agent_err(format!("netpol cleanup: {e}")))?;
                    NetpolApplier::remove_table(&backend)
                        .map_err(|e| agent_err(format!("netpol cleanup: {e}")))
                })
                .await;
                if let Err(e) = removed {
                    rustkube_server_single::log::warn("agent", "netpol_cleanup", e.to_string());
                }
                return Ok((None, None));
            }
            AgentNetpol::Native | AgentNetpol::NativeInNetns(_) => {
                let netns = match &cfg.network_policy {
                    AgentNetpol::NativeInNetns(p) => Some(p.clone()),
                    _ => None,
                };
                let probe = bridge_probe(retry_dir, netns.clone());
                let (own, backend, bridge) = blocking(move || ownership_and_backend(netns)).await?;
                let ctl = NetpolController::new(ncfg, backend, marker)
                    .map_err(|e| agent_err(format!("netpol: {e}")))?
                    .with_precondition_reason(
                        bridge.failure().map(netpol_addon::bridge_precondition),
                    );
                (
                    spawn_netpol(ctl, own, client.clone(), shutdown),
                    bridge,
                    probe,
                )
            }
            AgentNetpol::Fake(backend) => {
                let own = backend
                    .acquire_table_ownership(NETPOL_TABLE)
                    .map_err(|e| agent_err(format!("netpol ownership: {e}")))?;
                let ctl = NetpolController::new(ncfg, Arc::clone(backend), marker)
                    .map_err(|e| agent_err(format!("netpol: {e}")))?;
                let probe = cfg
                    .netpol_bridge_probe
                    .clone()
                    .unwrap_or_else(|| NetpolBridgeProbe(Arc::new(|| BridgeNfOutcome::NotNeeded)));
                let bridge = (probe.0)();
                (
                    spawn_netpol(ctl, own, client.clone(), shutdown),
                    bridge,
                    probe,
                )
            }
        };
    // F-208: bridged pod traffic this node cannot filter holds new pod
    // networks (node NotReady) while the prerequisite is retried; it is
    // re-checked after release. F-229: each outcome is also the
    // controller's precondition (NetworkPolicyDegraded follows it).
    #[cfg(target_os = "linux")]
    let watch = Some(netpol_addon::watch_bridge_filtering(
        &cfg.node_name,
        &bridge,
        probe.0,
        health,
        Some(handle.clone()),
        netpol_addon::BRIDGE_RETRY_BASE,
        netpol_addon::BRIDGE_RECHECK,
    ));
    #[cfg(not(target_os = "linux"))]
    let watch = {
        let _ = (bridge, probe, health);
        None
    };
    spawn_gate_learner(cfg, client, &handle, health, configured, gate_stop);
    match tokio::time::timeout(NETPOL_FIRST_SYNC_TIMEOUT, handle.wait_synced()).await {
        Ok(true) => Ok((Some((handle, task, failed)), watch)),
        Ok(false) => {
            let why = task
                .await
                .map_err(|e| agent_err(format!("netpol task: {e}")))?
                .err()
                .map_or_else(|| "exited".to_owned(), |e| e.to_string());
            Err(agent_err(format!(
                "NetworkPolicy controller failed before its first sync: {why}"
            )))
        }
        Err(_) => {
            task.abort();
            Err(agent_err(
                "timed out waiting for the first NetworkPolicy sync",
            ))
        }
    }
}

/// Starts [`learn_netpol_gate`](rustkube_server_single::netpol_gate::learn_netpol_gate) with new pod networks held
/// ([`gate_hold`]) until it has read this Node.
///
/// F-245: the hold is taken before the first sync is acknowledged, whatever
/// is configured, so a dual-stack Node's family set is part of workload
/// admission: no pod network starts between the first sync (configured
/// ranges) and the one that adds the Node's other family. F-207: with no
/// range configured the fix is named on `Ready=False` and logged.
fn spawn_gate_learner(
    cfg: &AgentConfig,
    client: &RemoteClient,
    handle: &NetpolHandle,
    health: &Arc<rk_kubelet::node::NodeHealth>,
    configured: Vec<Cidr>,
    stop: ShutdownSignal,
) {
    let Ok(id) = Identity::node(&cfg.node_name) else {
        // Unreachable for an enrolled node name; held (fail closed).
        health.hold_pod_network(gate_hold(&configured));
        return;
    };
    // F-255: one field-selector watch of this Node, not a GET every 2 s.
    let watch = Arc::new(NodeCidrsWatch::new(
        client.clone(),
        RequestContext::new(id),
        cfg.node_name.clone(),
    ));
    let read = move || {
        let watch = Arc::clone(&watch);
        async move { watch.read().await }
    };
    drop(tokio::spawn(netpol_gate_learner(
        read,
        handle.clone(),
        Arc::clone(health),
        cfg.node_name.clone(),
        configured,
        stop,
    )));
}

/// Re-runs the bridge prerequisite where the enforcer runs (host or netns).
fn bridge_probe(conf_dir: PathBuf, netns: Option<PathBuf>) -> NetpolBridgeProbe {
    NetpolBridgeProbe(Arc::new(move || {
        let dir = conf_dir.clone();
        match &netns {
            None => bridge_nf::ensure(&mut SysBridgeHost::new(dir)),
            Some(ns) => rk_cni::run_in_netns(ns, move || {
                Ok(bridge_nf::ensure(&mut SysBridgeHost::new(dir)))
            })
            .unwrap_or_else(|e| BridgeNfOutcome::Failed(e.to_string())),
        }
    }))
}

fn spawn_netpol<B: NftBackend + Send + 'static>(
    ctl: NetpolController<B>,
    ownership: TableOwnership,
    client: RemoteClient,
    shutdown: ShutdownSignal,
) -> NetpolTask {
    let handle = ctl.handle();
    let (task, failed) = supervised(async move {
        let _ownership = ownership;
        let factory = SharedInformerFactory::new(client);
        Box::pin(ctl.run(&factory, shutdown))
            .await
            .map_err(|e| agent_err(format!("netpol: {e}")))
    });
    (handle, task, failed)
}

/// RC16FC-07-A2-1: with [`AgentProxy::OffRetireStale`] (or its fake),
/// retires the `inet rustkube_proxy` table a previous proxy run from this
/// `--data-dir` kept: only a table carrying the persisted owner marker,
/// under the table lock (a running proxy refuses it), generation-pinned;
/// foreign and unmarked tables stay. A no-op for every other mode.
///
/// # Errors
/// The retirement failure (the table is then left in place).
async fn retire_disabled_proxy_table(cfg: &AgentConfig) -> Result<(), AgentError> {
    use rustkube_server_single::proxy_owner::{Retired, retire_persisted_owner_table};
    let table = ProxyControllerConfig::for_node(cfg.node_name.clone()).table_name;
    let dir = cfg.data_dir.clone();
    let fail =
        |e: rustkube_server_single::ServerError| agent_err(format!("retire proxy table: {e}"));
    let retired = match &cfg.proxy {
        AgentProxy::OffRetireStale => {
            blocking(move || {
                retire_persisted_owner_table(&dir, &table, || {
                    let own = TableOwnership::acquire(&table)?;
                    Ok((NetlinkNftBackend::open()?, own))
                })
                .map_err(fail)
            })
            .await?
        }
        AgentProxy::OffRetireStaleFake(backend) => {
            let backend = Arc::clone(backend);
            retire_persisted_owner_table(&dir, &table, || {
                let own = backend.acquire_table_ownership(&table)?;
                Ok((backend, own))
            })
            .map_err(fail)?
        }
        _ => return Ok(()),
    };
    if retired == Retired::Deleted {
        rustkube_server_single::log::info("agent", "proxy_table_retired", "reason=proxy_disabled");
    }
    Ok(())
}

/// Starts `rk-proxy` over the agent's mTLS client (`None` when disabled):
/// table ownership first (before any netlink write; a second live proxy
/// for the same table fails here), then the backend, then the persisted
/// owner marker ([`launch_proxy`]).
async fn start_proxy(
    cfg: &AgentConfig,
    client: &RemoteClient,
    shutdown: ShutdownSignal,
) -> Result<Option<ProxyTask>, AgentError> {
    let mut pcfg = ProxyControllerConfig::for_node(cfg.node_name.clone());
    if let Some(policy) = cfg.pod_network {
        if let Ok(cidr) =
            rk_proxy::rk_proxy_model::Ipv4Cidr::new(policy.cluster.addr, policy.cluster.prefix)
        {
            pcfg.proxy.cluster_cidrs = vec![rk_proxy::rk_proxy_model::IpCidr::V4(cidr)];
        }
    } else if let Some(raw) = cfg.pod_cidr.as_deref() {
        if let Ok(cidr) = rk_proxy::rk_proxy_model::IpCidr::parse(raw) {
            pcfg.proxy.cluster_cidrs = vec![cidr];
        }
    }
    if let Some(net) = cfg.ipv6_node_network {
        if let Ok(cidr) = rk_proxy::rk_proxy_model::IpCidr::parse(&net.pods.to_string()) {
            pcfg.proxy.cluster_cidrs.push(cidr);
        }
    }
    if let Some(range) = cfg.service_node_port_range {
        pcfg.proxy.node_port_range = (range.start(), range.end());
    }
    pcfg.proxy.node_zone = cfg
        .labels
        .get("topology.kubernetes.io/zone")
        .or_else(|| cfg.labels.get("failure-domain.beta.kubernetes.io/zone"))
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned);
    pcfg.watch_node_zone = true;
    let table = pcfg.table_name.clone();
    let data_dir = cfg.data_dir.as_path();
    let task = match &cfg.proxy {
        AgentProxy::Off | AgentProxy::OffRetireStale | AgentProxy::OffRetireStaleFake(_) => {
            return Ok(None);
        }
        AgentProxy::Nftables => {
            let ownership = TableOwnership::acquire(&table)
                .map_err(|e| agent_err(format!("proxy table ownership: {e}")))?;
            let ctl = open_node_netlink_proxy(pcfg)
                .map_err(|e| agent_err(format!("start proxy (nftables): {e}")))?;
            Box::pin(launch_proxy(ctl, ownership, data_dir, client, shutdown)).await?
        }
        AgentProxy::NftablesInNetns(netns) => {
            // Both inside the dataplane's netns: the abstract lock socket
            // is scoped to the netns it is created in.
            let (backend, ownership) = rk_cni::run_in_netns(netns, move || {
                let ownership = TableOwnership::acquire(&table)
                    .map_err(|e| rk_cni::CniError::netns("proxy table ownership", e.to_string()))?;
                let backend = NetlinkNftBackend::open().map_err(|e| {
                    rk_cni::CniError::netns("open NETLINK_NETFILTER", e.to_string())
                })?;
                Ok((backend, ownership))
            })
            .map_err(|e| {
                agent_err(format!(
                    "start proxy (nftables in netns {}): {e}",
                    netns.display()
                ))
            })?;
            let ctl = ProxyController::new(
                pcfg.without_host_listeners(),
                NodeNftBackend::Netlink(backend),
            )
            .map_err(|e| agent_err(format!("start proxy: {e}")))?;
            Box::pin(launch_proxy(ctl, ownership, data_dir, client, shutdown)).await?
        }
        AgentProxy::Fake(backend) => {
            let ownership = backend
                .acquire_table_ownership(&table)
                .map_err(|e| agent_err(format!("proxy table ownership: {e}")))?;
            let ctl = ProxyController::new(
                pcfg.without_host_listeners(),
                NodeNftBackend::Fake(Arc::clone(backend)),
            )
            .map_err(|e| agent_err(format!("start proxy: {e}")))?;
            Box::pin(launch_proxy(ctl, ownership, data_dir, client, shutdown)).await?
        }
    };
    Ok(Some(task))
}

/// The settings `cfg` takes from its control plane after enrollment:
/// published DNS / pod network policy (F-124, F-140, F-144) and the node
/// IP toward the API server (F-125). F-141: a managed network's persisted
/// default CNI config is removed before the kubelet starts; node-network
/// writes it again once this node's range is validated.
///
/// # Errors
/// An actionable [`AgentError`] when a needed setting is unavailable.
async fn resolve_from_server(
    cfg: &mut AgentConfig,
    client: &RemoteClient,
    route: Option<&server_lb::ApiRoute>,
    net: Option<&default_network::NetworkPlan>,
) -> Result<Option<rustkube_server_single::lb::PublishedLb>, AgentError> {
    // F-144: the CNI plan (CNI dirs only) decides first: only the
    // RustKube-managed default network needs the pod network policy.
    let managed = net.is_some_and(|p| p.default_network);
    let needs = cluster_settings::needed(cfg, managed);
    let netpol = cluster_settings::netpol_needed(cfg);
    let overlay_check = cluster_settings::overlay_check(cfg, managed);
    let mut lb = None;
    let published = if needs.any() {
        let s = Box::pin(cluster_settings::fetch(
            client,
            cluster_settings::WAIT,
            needs,
        ))
        .await?;
        cluster_settings::apply(cfg, &s, needs);
        if s.service_node_port_range.is_some() {
            cfg.service_node_port_range = s.service_node_port_range;
        }
        if netpol {
            cluster_settings::apply_netpol(cfg, &s)?;
        }
        rustkube_server_single::log::info(
            "agent",
            "cluster_settings",
            format!(
                "cluster_dns={} cluster_domain={}",
                cfg.cluster_dns.join(","),
                cfg.cluster_domain
            ),
        );
        let overlay = cluster_settings::take_overlay(cfg, &s, managed);
        lb = s.lb_invalid.is_none().then_some(s.lb);
        overlay
    } else if netpol || overlay_check {
        // Only the NetworkPolicy mode (F-189) and/or the overlay identity are
        // left to read: a control plane that cannot share them keeps this
        // node's flags (never fatal).
        let wait = if netpol {
            cluster_settings::WAIT
        } else {
            cluster_settings::OVERLAY_WAIT
        };
        match Box::pin(cluster_settings::fetch(client, wait, needs)).await {
            Ok(s) => {
                if s.service_node_port_range.is_some() {
                    cfg.service_node_port_range = s.service_node_port_range;
                }
                if netpol {
                    cluster_settings::apply_netpol(cfg, &s)?;
                }
                let overlay = cluster_settings::overlay_from_read(cfg, Ok(&s), overlay_check);
                lb = s.lb_invalid.is_none().then_some(s.lb);
                overlay
            }
            Err(e) => {
                if netpol {
                    rustkube_server_single::log::warn(
                        "agent",
                        "netpol_mode",
                        format!(
                            "the control plane's NetworkPolicy mode is unknown ({e}); keeping {:?}",
                            cfg.network_policy
                        ),
                    );
                }
                cluster_settings::overlay_from_read(cfg, Err(&e), overlay_check)
            }
        }
    } else {
        None
    };
    // F-239: kept across starts; reused when this start cannot read it.
    let published = overlay_identity::remember(&cfg.data_dir, published, overlay_check);
    if managed {
        if let Some(w) = overlay_identity::apply(cfg, published).map_err(agent_err)? {
            rustkube_server_single::log::warn("agent", "pod_network_backend", w);
        }
        // An explicit vxlan node refuses to start on a true UDP port clash
        // (K3s Flannel's flannel.1 on the same VNI and port during a
        // cutover); auto reports it per peer that needs the overlay instead.
        if cfg.pod_overlay.backend == pod_overlay::PodNetworkBackend::Vxlan {
            pod_overlay::probe_port_clash(&cfg.pod_overlay.vxlan).map_err(agent_err)?;
        }
        let o = &cfg.pod_overlay;
        rustkube_server_single::log::info(
            "agent",
            "pod_network",
            format!(
                "backend={} vxlan_vni={} vxlan_port={}",
                o.backend, o.vxlan.vni, o.vxlan.port
            ),
        );
    }
    // F-140: never program the managed network without a trusted policy.
    if managed && cfg.pod_network.is_none() {
        let hint = cluster_settings::Needs {
            dns: false,
            pod_network: true,
        }
        .flags_hint();
        return Err(agent_err(format!(
            "the default pod network needs the cluster pod network: pass {hint}"
        )));
    }
    if cfg.node_ip_auto {
        // F-162: every verified API server, not just the first seed.
        let ip = node_ip::detect(route, client.server_url(), managed)
            .await
            .map_err(agent_err)?;
        cfg.node_ip = ip.to_string();
        rustkube_server_single::log::info(
            "agent",
            "node_ip",
            format!("node_ip={ip} source=route-to-api-server"),
        );
    }
    if let Some(p) = net.filter(|p| p.default_network) {
        let removed = rustkube_server_single::default_cni::remove_owned(&p.conf_dir)
            .map_err(|e| agent_err(e.to_string()))?;
        if removed {
            rustkube_server_single::log::info(
                "agent",
                "default_cni_quiesced",
                "persisted default CNI config removed until this node's podCIDR is validated",
            );
        }
    }
    Ok(lb)
}

/// A worker may have already read the ConfigMap for DNS or networking.
/// Otherwise retry transient errors in the background until shutdown.
#[cfg(target_os = "linux")]
async fn lb_settings<C: RkClient>(
    client: &C,
    published: Option<rustkube_server_single::lb::PublishedLb>,
) -> Option<rustkube_server_single::lb::PublishedLb> {
    use rustkube_server_single::node_config::{NAME, NAMESPACE};
    if let Some(lb) = published {
        return Some(lb);
    }
    let ctx = enroll_ctx();
    let opts = GetOptions::default();
    let mut backoff = Duration::from_secs(1);
    loop {
        let read = client.get_typed::<Kube<rk_api_core::ConfigMap>>(
            &ctx,
            NamespaceScope::Namespaced(NAMESPACE.to_owned()),
            NAME,
            &opts,
        );
        let delay = match tokio::time::timeout(Duration::from_secs(10), read).await {
            Ok(Ok(cm)) => {
                return rustkube_server_single::lb::published(&cm.0.data.unwrap_or_default())
                    .map_err(|e| rustkube_server_single::log::warn("agent", "lb_settings", e))
                    .ok();
            }
            Ok(Err(e)) => {
                rustkube_server_single::log::warn("agent", "lb_settings", e.to_string());
                if !e.is_retryable() {
                    return None;
                }
                backoff.max(Duration::from_secs(u64::from(
                    e.retry_after_seconds().unwrap_or(0),
                )))
            }
            Err(_) => {
                rustkube_server_single::log::warn("agent", "lb_settings", "timed out");
                backoff
            }
        };
        tokio::time::sleep(delay).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// Start the speaker only after discovering L2 mode. The kubelet can
/// register and renew normally throughout a settings outage.
#[cfg(target_os = "linux")]
fn spawn_lb_speaker(
    kubelet: &AgentKubelet,
    cfg: &AgentConfig,
    client: &RemoteClient,
    published: Option<rustkube_server_single::lb::PublishedLb>,
    mut shutdown: ShutdownSignal,
) {
    let lease = Arc::clone(kubelet.kubelet.lease());
    let node_name = cfg.node_name.clone();
    let interface = cfg.lb_interface.clone();
    let client = client.clone();
    drop(tokio::spawn(async move {
        let lb = tokio::select! {
            () = shutdown.cancelled() => return,
            lb = lb_settings(&client, published) => lb,
        };
        let Some(lb) = lb.filter(|lb| lb.mode == rk_lb::LbMode::L2) else {
            return;
        };
        let failover_timeout = lb
            .failover_timeout
            .unwrap_or(rk_lb::mode::DEFAULT_FAILOVER_TIMEOUT);
        let (tx, ready) = tokio::sync::watch::channel(false);
        lease.track_l2_speaker(ready, rk_lb::mode::lease_renew_interval(failover_timeout));
        Box::pin(rustkube_server_single::lb::run_speaker(
            client,
            enroll_ctx(),
            rustkube_server_single::lb::SpeakerConfig {
                node_name,
                pools: lb.pools,
                interface,
                failover_timeout,
            },
            tx,
            shutdown,
        ))
        .await;
    }));
}

/// No layer-2 speaker off Linux (it needs `AF_PACKET`).
#[cfg(not(target_os = "linux"))]
fn spawn_lb_speaker(
    _kubelet: &AgentKubelet,
    _cfg: &AgentConfig,
    _client: &RemoteClient,
    _lb: Option<rustkube_server_single::lb::PublishedLb>,
    _shutdown: ShutdownSignal,
) {
}

/// Spawns this node's local CSI provisioner under the node certificate,
/// impersonating the least-privilege in-process provisioner identity.
fn spawn_agent_csi_provisioner(
    node_name: &str,
    client: &RemoteClient,
    driver: Option<rk_csi_local::LocalDriver>,
    shutdown: ShutdownSignal,
) -> Option<JoinHandle<()>> {
    let driver = driver?;
    Some(tokio::spawn(
        rustkube_server_single::csi_provisioner::run_local_csi_provisioner_impersonating(
            client.clone(),
            driver,
            node_name.to_owned(),
            shutdown,
        ),
    ))
}

/// Bootstraps credentials (if needed) and starts the kubelet + rotator.
///
/// # Errors
/// Invalid configuration, bootstrap/CSR failure, or kubelet start failure.
#[allow(clippy::too_many_lines)]
pub async fn start_agent(mut cfg: AgentConfig) -> Result<AgentHandle, AgentError> {
    cfg.validate()?;
    agent_csi_preflight(&cfg)?;
    let route = Box::pin(start_api_route(&cfg)).await?;
    // `renew_now`: `None` = static credential (no rotator).
    let (client, info, cert_path, renew_now) = match &cfg.bootstrap {
        BootstrapSource::NodeKubeconfig(path) => {
            let (client, info) = Box::pin(node_kubeconfig_client(
                path,
                &cfg.node_name,
                cfg.memory_profile,
            ))
            .await?;
            (client, info, path.clone(), None)
        }
        BootstrapSource::Token { .. }
        | BootstrapSource::TokenFile { .. }
        | BootstrapSource::Kubeconfig(_) => {
            let (client, info, renew_now) = Box::pin(enrolled_client(&cfg, route.as_ref())).await?;
            (client, info, cfg.client_cert_path(), Some(renew_now))
        }
    };
    let net = default_network::plan(&cfg);
    let published_lb = Box::pin(resolve_from_server(
        &mut cfg,
        &client,
        route.as_ref(),
        net.as_ref(),
    ))
    .await?;
    let status = Arc::new(RotationStatus::default());
    status.set(info);
    let trigger = Arc::new(Notify::new());
    if renew_now == Some(true) {
        // Stored permit: the rotator renews over mTLS on its first pass.
        trigger.notify_one();
    }
    // The endpoint socket is reserved first so the Node publishes the port
    // actually bound (`--kubelet-port 0`: ephemeral). Without a client CA
    // (or, kubeconfig modes, an explicit port) there is no endpoint at all.
    let node_ip: IpAddr = cfg
        .node_ip
        .parse()
        .map_err(|e| agent_err(format!("--node-ip {:?}: {e}", cfg.node_ip)))?;
    let plan = kubelet_endpoint::endpoint_plan(
        &cfg.bootstrap,
        cfg.client_ca_file.as_deref(),
        cfg.kubelet_port,
    );
    let listener = match &plan {
        Ok((_, port)) => kubelet_endpoint::reserve(node_ip, *port).await?,
        Err(_) => None,
    };
    let published_port = listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map_or_else(
            || {
                plan.as_ref()
                    .map_or(kubelet_endpoint::DEFAULT_KUBELET_PORT, |&(_, port)| port)
            },
            |a| a.port(),
        );
    let loopback =
        loopback_ports::ReservedLoopbackPorts::reserve(cfg.healthz_port, cfg.read_only_port)
            .await?;
    let (kubelet, runtime, add_gate, csi_driver) = AgentKubelet::build(
        &cfg,
        client.clone(),
        published_port,
        &loopback,
        net.as_ref(),
    )?;
    let bg = ShutdownController::new();
    let csi_provisioner =
        spawn_agent_csi_provisioner(&cfg.node_name, &client, csi_driver, bg.signal());
    // Before the kubelet starts any pod: the first NetworkPolicy sync (and
    // with it the fail-closed gate) is in place, or the agent does not start.
    let (netpol, bridge_watch) =
        Box::pin(start_netpol(&cfg, &client, bg.signal(), kubelet.health())).await?;
    // F-191: a failing sync becomes the `NetworkPolicyDegraded` condition;
    // F-219: so do pod addresses outside the gate ranges.
    #[cfg(target_os = "linux")]
    if let Some((handle, _, _)) = &netpol {
        netpol_addon::follow_netpol_health(&cfg.node_name, handle, kubelet.health());
    }
    // RC16FC-07-A2-1: before any pod (re)starts, a disabled proxy's kept
    // table goes, or the agent does not start.
    retire_disabled_proxy_table(&cfg).await?;
    kubelet.start().await?;
    if !kubelet.is_fake {
        drop(rustkube_server_single::iptables_hint::spawn(bg.signal()));
    }
    let loopback_ports = loopback.start_or_rollback(&cfg, &kubelet, &bg).await?;
    if let Some(r) = &route {
        r.learn_from(client.clone(), bg.signal());
    }
    let (endpoint, endpoint_state) = start_endpoint(
        &cfg, node_ip, plan, listener, &client, &kubelet, runtime, &bg,
    )
    .await;
    let rotator = renew_now.map(|_| {
        let rotator = KubeletCertRotator {
            node: cfg.node_name.clone(),
            data_dir: cfg.data_dir.clone(),
            fraction: cfg.rotation_fraction,
            expiration: cfg.cert_expiration,
            status: Arc::clone(&status),
            trigger: Arc::clone(&trigger),
        };
        tokio::spawn(rotator.run(client.clone(), bg.signal()))
    });
    let proxy = match Box::pin(start_proxy(&cfg, &client, bg.signal())).await {
        Ok(p) => p,
        Err(e) => {
            loopback_ports::rollback_after_proxy_err(
                &bg,
                rotator,
                endpoint,
                loopback_ports,
                &kubelet,
            )
            .await;
            return Err(e);
        }
    };
    let proxy_status_servers = if proxy.is_some() && matches!(cfg.proxy, AgentProxy::Nftables) {
        rustkube_server_single::kube_proxy_urls::KubeProxyStatusServers::start("nftables")
            .await
            .ok()
    } else {
        None
    };
    let network = default_network::spawn(&cfg, add_gate, &client, bg.signal());
    spawn_lb_speaker(&kubelet, &cfg, &client, published_lb, bg.signal());
    let node_shutdown = kubelet.arm_node_shutdown(cfg.drain_on_sleep);
    if let Some(ns) = node_shutdown.clone() {
        drop(tokio::spawn(log_node_shutdown(ns)));
    }
    Ok(AgentHandle {
        node_name: cfg.node_name,
        client,
        kubelet: Arc::new(kubelet),
        status,
        trigger,
        cert_path,
        bg,
        rotator,
        proxy,
        proxy_status_servers,
        netpol,
        bridge_watch,
        endpoint,
        endpoint_state,
        loopback_ports: Some(loopback_ports),
        network,
        csi_provisioner,
        node_shutdown,
        _route: route,
    })
}

/// Starts the [`server_lb`] balancer (F-153) for a bootstrap-token or
/// bootstrap-kubeconfig agent whose credential pins the cluster CA; `None`
/// (direct connection) for a static `--kubeconfig` node credential (K3s /
/// kubeadm) or a credential without a pinned CA.
async fn start_api_route(cfg: &AgentConfig) -> Result<Option<server_lb::ApiRoute>, AgentError> {
    let servers = match &cfg.bootstrap {
        BootstrapSource::NodeKubeconfig(_) => return Ok(None),
        BootstrapSource::Token { server, .. } | BootstrapSource::TokenFile { server, .. } => {
            core::iter::once(server.clone())
                .chain(cfg.fallback_servers.iter().cloned())
                .collect::<Vec<_>>()
        }
        BootstrapSource::Kubeconfig(path) => {
            let path = path.clone();
            let url = blocking(move || {
                RemoteClientConfig::from_kubeconfig_file(&path)
                    .map(|c| c.server_url)
                    .map_err(|e| agent_err(format!("--bootstrap-kubeconfig: {e}")))
            })
            .await?;
            if !url.starts_with("https://") {
                return Ok(None);
            }
            vec![url]
        }
    };
    // F-160: the CA is loaded ONCE, and a load failure fails enrollment:
    // never a silent fallback to a direct, unprobed seed.
    let src = cfg.bootstrap.clone();
    let cas = blocking(move || kubelet_endpoint::pinned_ca_ders(&src))
        .await
        .map_err(|e| {
            agent_err(format!(
                "API server failover needs the pinned cluster CA: {e}"
            ))
        })?;
    let Some(cas) = cas else {
        if servers.len() > 1 {
            return Err(agent_err(
                "several --server URLs need a pinned cluster CA (--ca-cert)",
            ));
        }
        rustkube_server_single::log::warn(
            "api-lb",
            "disabled",
            format!(
                "the credential pins no cluster CA: connecting to {} directly, without failover",
                servers.join(",")
            ),
        );
        return Ok(None);
    };
    Box::pin(server_lb::ApiRoute::start(&servers, &cas))
        .await
        .map(Some)
}

/// Logs each graceful-node-shutdown phase until the manager stops.
async fn log_node_shutdown(mut ns: rk_kubelet::node_shutdown::NodeShutdownHandle) {
    use rk_kubelet::node_shutdown::NodeShutdownPhase as P;
    let mut last = None;
    loop {
        let phase = ns.phase();
        if last.as_ref() != Some(&phase) {
            match &phase {
                P::Starting => {}
                P::Unavailable(why) => rustkube_server_single::log::warn(
                    "agent",
                    "node-shutdown",
                    format!("off: {why}"),
                ),
                P::Armed(detail) => rustkube_server_single::log::info(
                    "agent",
                    "node-shutdown",
                    format!("armed: {detail}"),
                ),
                P::ShuttingDown => rustkube_server_single::log::info(
                    "agent",
                    "node-shutdown",
                    "host shutdown announced: Node NotReady, terminating pods",
                ),
                P::Drained => rustkube_server_single::log::info(
                    "agent",
                    "node-shutdown",
                    "pods drained; logind delay lock released",
                ),
            }
            last = Some(phase);
        }
        if ns.changed().await.is_none() {
            return;
        }
    }
}

/// Starts the kubelet endpoint task on the reserved `listener` (see
/// [`kubelet_endpoint`]), trusting the `plan`'s client CA for client
/// certificates and the credential's pinned cluster CA for its own serving
/// certificate. Without a plan ([`kubelet_endpoint::endpoint_plan`]) or a
/// listener (the node IP is not an address of this host) the endpoint is
/// disabled; with an unreadable CA it failed. The state says why.
#[allow(clippy::too_many_arguments)]
async fn start_endpoint(
    cfg: &AgentConfig,
    node_ip: IpAddr,
    plan: Result<(PathBuf, u16), &'static str>,
    listener: Option<tokio::net::TcpListener>,
    client: &RemoteClient,
    kubelet: &AgentKubelet,
    runtime: NodeRuntime,
    bg: &ShutdownController,
) -> (Option<JoinHandle<()>>, watch::Receiver<EndpointState>) {
    let disabled = |why: &str| {
        (
            None,
            watch::channel(EndpointState::Disabled(why.to_owned())).1,
        )
    };
    let client_ca = match plan {
        Ok((client_ca, _)) => client_ca,
        Err(why) => return disabled(why),
    };
    let Some(listener) = listener else {
        return disabled("--node-ip is not an address of this host");
    };
    let src = cfg.bootstrap.clone();
    let cas = blocking(move || {
        Ok((
            kubelet_endpoint::ca_file_ders(&client_ca)?,
            kubelet_endpoint::serving_ca_ders(&src)?,
        ))
    });
    let (client_ca, serving_ca) = match cas.await {
        Ok(cas) => cas,
        Err(e) => {
            let why = format!("kubelet endpoint disabled: {e}");
            return (None, watch::channel(EndpointState::Failed(why)).1);
        }
    };
    let cadvisor = match cri_stats::source(cfg) {
        Ok(source) => source,
        Err(e) => return disabled(&e.to_string()),
    };
    let params = kubelet_endpoint::EndpointParams {
        node: cfg.node_name.clone(),
        ip: node_ip,
        data_dir: cfg.data_dir.clone(),
        fraction: cfg.rotation_fraction,
        expiration: cfg.cert_expiration,
        client: client.clone(),
        client_ca,
        serving_ca,
        runtime,
        usage: AgentKubelet::usage_mode(cfg),
        pods: kubelet.pod_lookup(),
        log_root: cfg.effective_log_root(),
        cadvisor,
        configz: kubelet.configz(cfg, node_ip),
        loopback: cfg.kubelet_config.is_some(),
        files: kubelet.kubelet.config().serving_files.clone(),
        node_log_query: cfg.enable_system_log_query,
        memory_profile: cfg.memory_profile,
    };
    let (task, state) = kubelet_endpoint::spawn(params, listener, bg.signal());
    (Some(task), state)
}

/// TLS bootstrap (or reuse of the on-disk certificate) and the rotating
/// mTLS client. The flag is `true` when the rotator must renew right away
/// (a pending renewal to resume, or a nearly expired certificate).
async fn enrolled_client(
    cfg: &AgentConfig,
    route: Option<&server_lb::ApiRoute>,
) -> Result<(RemoteClient, CertInfo, bool), AgentError> {
    let cert_path = cfg.client_cert_path();
    let existing = {
        let (dir, node) = (cfg.data_dir.clone(), cfg.node_name.clone());
        blocking(move || load_existing_cert(&dir, &node)).await?
    };
    let info = match existing {
        Some(info) => info,
        // No usable certificate: bootstrap (resuming a pending bootstrap
        // OR renewal enrollment with its exact CSR name and key).
        None => {
            let boot = bootstrap_client(&cfg.bootstrap, route)?;
            Box::pin(bootstrap_client_certificate(
                &boot,
                &cfg.data_dir,
                &cfg.node_name,
                cfg.cert_expiration,
            ))
            .await?
        }
    };
    // A renewal submitted before a crash / lost response (with a still
    // valid certificate) is resumed over mTLS by the rotator.
    let resume_pending = {
        let lock = enroll_lock(&cfg.data_dir).await?;
        let (dir, node) = (cfg.data_dir.clone(), cfg.node_name.clone());
        // (A malformed pending file is removed: a file mutation under the lock.)
        locked_blocking(&lock, move || load_pending_enrollment(&dir, &node))
            .await?
            .is_some()
    };
    let client = mtls_client(&cfg.bootstrap, &cert_path, route, cfg.memory_profile)?;
    // A still-valid certificate with a pending renewal resumes that renewal
    // (over mTLS) right away.
    let renew_now = resume_pending || renew_immediately(&info, unix_now());
    Ok((client, info, renew_now))
}

/// `rustkube agent …` entry point: runs until `SIGINT`/`SIGTERM`.
pub fn run(args: &[String], out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> u8 {
    if let Some(cmd @ ("drain" | "rejoin" | "status")) = args.first().map(String::as_str) {
        return control_command(cmd, args.get(1..).unwrap_or_default(), out, err);
    }
    if args.first().is_some_and(|a| a == "cri-service") {
        return cri_service::run(args.get(1..).unwrap_or_default(), out, err);
    }
    let cfg = match parse_args(args) {
        Ok(AgentCommand::Help) => return crate::help(out, USAGE),
        Ok(AgentCommand::Run(cfg)) => *cfg,
        Err(msg) => return crate::usage(err, &msg, USAGE),
    };
    let socket = cfg.data_dir.join(control::SOCKET_FILE);
    let drain_default = if cfg.node_shutdown.enabled() {
        cfg.node_shutdown.clone()
    } else {
        rk_kubelet::node_shutdown::NodeShutdownConfig::rustkube_default()
    };
    rustkube_server_single::heap_trim::keep_heap_on_small_pages();
    // Soft `RLIMIT_NOFILE` -> hard before the kubelet / proxy open their fds.
    #[cfg(unix)]
    match rustkube_server_single::rlimit::raise_nofile_limit() {
        Some(r) => rustkube_server_single::log::info("agent", "rlimit-nofile", r.detail()),
        None => rustkube_server_single::log::warn(
            "agent",
            "rlimit-nofile",
            "setrlimit failed; keeping the inherited soft limit",
        ),
    }
    let (worker_threads, blocking_threads) = cfg.memory_profile.agent_runtime_threads();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(blocking_threads)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            drop(writeln!(err, "rustkube agent: tokio runtime: {e}"));
            return 1;
        }
    };
    rt.block_on(async move {
        let _trim = rustkube_server_single::heap_trim::spawn_periodic_heap_trim();
        // Acquire non-blocking exclusive ownership of `data_dir` BEFORE
        // starting the kubelet/proxy/CSI managers, and keep `ownership_lock`
        // alive until AFTER `handle.shutdown().await` completes so aborting
        // `control_task` cannot let a second agent start mid-shutdown.
        if let Err(e) = create_dir_all_fsync(&cfg.data_dir, rustix::fs::Mode::RWXU) {
            drop(writeln!(err, "rustkube agent: create data dir: {e}"));
            return 1;
        }
        let ownership_lock = match control::ControlServer::acquire_lock(&socket) {
            Ok(lock) => std::sync::Arc::new(lock),
            Err(e) => {
                drop(writeln!(err, "rustkube agent: {e}"));
                return 1;
            }
        };
        let handle = match Box::pin(start_agent(cfg)).await {
            Ok(h) => h,
            Err(e) => {
                drop(writeln!(err, "rustkube agent: {e}"));
                return 1;
            }
        };
        drop(writeln!(
            out,
            "rustkube agent: node {} joined (cert {})",
            handle.node_name(),
            handle.cert_path().display()
        ));
        // `rustkube agent drain|rejoin|status`. A bind failure only loses the
        // commands, never the node; `ownership_lock` stays held either way.
        let control_task = match control::ControlServer::bind_with_lock(
            std::sync::Arc::clone(&ownership_lock),
            &socket,
        ) {
            Ok(server) => Some(tokio::spawn(
                server.serve(handle.leave_ops(), drain_default),
            )),
            Err(e) => {
                drop(writeln!(
                    err,
                    "rustkube agent: control socket disabled: {e}"
                ));
                None
            }
        };
        // Supervise the proxy while running: a permanent dataplane failure
        // stops the agent with an error right away. Kubelet endpoint state
        // changes are reported as they happen.
        let signal = wait_for_signal();
        tokio::pin!(signal);
        let mut endpoint = handle.kubelet_endpoint_changes();
        report_endpoint(&endpoint.borrow_and_update(), out, err);
        let mut watching = true;
        let proxy_failed = loop {
            tokio::select! {
                () = &mut signal => break None,
                e = handle.proxy_failed() => break Some(e),
                changed = endpoint.changed(), if watching => {
                    if changed.is_ok() {
                        report_endpoint(&endpoint.borrow_and_update(), out, err);
                    } else {
                        watching = false;
                    }
                }
            }
        };
        if let Some(task) = control_task {
            // Drops the server (removes the socket file); an in-flight drain
            // command is cut short, its client gets EOF.
            task.abort();
            drop(task.await);
        }
        let exit = if let Some(e) = proxy_failed {
            drop(writeln!(err, "rustkube agent: proxy failed: {e}"));
            drop(handle.shutdown().await);
            1
        } else if let Some(e) = handle.shutdown().await {
            drop(writeln!(err, "rustkube agent: proxy: {e}"));
            1
        } else {
            0
        };
        drop(ownership_lock);
        exit
    })
}

/// Options of the control commands.
#[derive(Debug, Default)]
struct ControlArgs {
    data_dir: Option<PathBuf>,
    grace: Option<Duration>,
    critical: Option<Duration>,
    if_running: bool,
}

/// Parses `--data-dir`, `--grace`, `--critical`, `--if-running`; `allowed`
/// lists the flags the command takes.
fn parse_control_args(args: &[String], allowed: &[&str]) -> Result<ControlArgs, String> {
    let mut out = ControlArgs::default();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        if !allowed.contains(&flag) {
            return Err(format!("unrecognized flag {flag:?}"));
        }
        i += 1;
        if flag == "--if-running" {
            out.if_running = true;
            continue;
        }
        let value = match inline {
            Some(v) => v,
            None => {
                let v = args
                    .get(i)
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                i += 1;
                v.clone()
            }
        };
        let dur =
            |v: &str| rk_kubelet::node_shutdown::parse_grace(v).map_err(|e| format!("{flag}: {e}"));
        match flag {
            "--data-dir" => out.data_dir = Some(PathBuf::from(value)),
            "--grace" => out.grace = Some(dur(&value)?),
            "--critical" => out.critical = Some(dur(&value)?),
            other => return Err(format!("unrecognized flag {other:?}")),
        }
    }
    Ok(out)
}

/// `rustkube agent drain|rejoin|status`: one request to the running agent.
fn control_command(
    cmd: &str,
    args: &[String],
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return crate::help(out, USAGE);
    }
    let allowed: &[&str] = if cmd == "drain" {
        &["--data-dir", "--grace", "--critical", "--if-running"]
    } else {
        &["--data-dir", "--if-running"]
    };
    let a = match parse_control_args(args, allowed) {
        Ok(a) => a,
        Err(msg) => return crate::usage(err, &msg, USAGE),
    };
    let req = match cmd {
        "drain" => match (a.grace, a.critical) {
            (None, None) => control::Request::Drain(None),
            (None, Some(_)) => return crate::usage(err, "--critical needs --grace", USAGE),
            (Some(g), c) => match control::drain_budget(g, c.unwrap_or_default()) {
                Ok(b) => control::Request::Drain(Some(b)),
                Err(e) => return crate::usage(err, &format!("--grace: {e}"), USAGE),
            },
        },
        "rejoin" => control::Request::Rejoin,
        _ => control::Request::Status,
    };
    let socket = a
        .data_dir
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AGENT_DATA_DIR))
        .join(control::SOCKET_FILE);
    match control::request(&socket, &req) {
        Ok(control::Response::Ok(text)) => {
            drop(writeln!(out, "{text}"));
            0
        }
        Ok(control::Response::Err(text)) => {
            drop(writeln!(err, "rustkube agent {cmd}: {text}"));
            1
        }
        Err(control::ClientError::NotRunning) if a.if_running => {
            drop(writeln!(
                out,
                "rustkube agent {cmd}: no agent running; nothing to do"
            ));
            0
        }
        Err(control::ClientError::NotRunning) => {
            drop(writeln!(
                err,
                "rustkube agent {cmd}: no agent is running on {}",
                socket.display()
            ));
            3
        }
        Err(control::ClientError::Io(e)) => {
            drop(writeln!(err, "rustkube agent {cmd}: {e}"));
            1
        }
    }
}

/// One line per kubelet endpoint state change (`Pending` is silent).
fn report_endpoint(
    state: &EndpointState,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) {
    match state {
        EndpointState::Pending => {}
        EndpointState::Disabled(why) => {
            drop(writeln!(out, "rustkube agent: no kubelet endpoint ({why})"));
        }
        EndpointState::Serving(addr) => {
            drop(writeln!(
                out,
                "rustkube agent: kubelet endpoint serving on {addr}"
            ));
        }
        EndpointState::Failed(e) => drop(writeln!(err, "rustkube agent: kubelet endpoint: {e}")),
    }
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(_) => {
            drop(tokio::signal::ctrl_c().await);
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    drop(tokio::signal::ctrl_c().await);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_kubelet::node::PodNetworkHold;
    use rustkube_server_single::netpol_gate::{
        GateTarget, NETPOL_GATE_FIRST_RETRY, gate_with_node_families, node_pod_cidrs,
    };

    fn cidrs(v: &[&str]) -> Vec<Cidr> {
        v.iter()
            .map(|c| Cidr::parse(c).unwrap_or_else(|| panic!("{c}")))
            .collect()
    }

    /// F-242 (RC7-01): a parsed real token-enrolled agent (DNS inherited
    /// from the control plane) with an external CNI whose IPAM allocates
    /// the Node range outside the published pool. The DNS-only read must
    /// not set the published pool, so the fail-closed gate is learned from
    /// the Node's real range (new pod networks held until then) instead of
    /// gating the published pool and leaving the Node's pods ungated.
    #[test]
    #[allow(clippy::unreachable)]
    fn a_dns_only_read_never_gates_the_published_pool_for_an_external_cni() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("net.d");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&conf).expect("conf dir");
        std::fs::create_dir_all(&bin).expect("bin dir");
        std::fs::write(
            conf.join("10-external.conflist"),
            r#"{"cniVersion":"1.0.0","name":"external","plugins":[{"type":"external-ipam-cni"}]}"#,
        )
        .expect("conflist");
        let (conf, bin) = (conf.display().to_string(), bin.display().to_string());
        let cmd = parse_args(&args(&[
            "--server",
            "https://10.0.0.1:6443",
            "--ca-cert",
            "/ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "w1",
            "--node-ip",
            "10.0.0.2",
            "--cni-conf-dir",
            &conf,
            "--cni-bin-dir",
            &bin,
        ]));
        let Ok(AgentCommand::Run(cfg)) = cmd else {
            unreachable!("unexpected parse result: {cmd:?}");
        };
        let mut cfg = *cfg;
        assert!(
            cfg.cluster_settings_from_server,
            "a real runtime inherits DNS"
        );
        assert!(cfg.pod_network.is_none() && cfg.pod_cidr.is_none());
        let plan = default_network::plan(&cfg);
        let managed = plan.as_ref().is_some_and(|p| p.default_network);
        assert!(!managed, "an external CNI: {plan:?}");
        let needs = cluster_settings::needed(&cfg, managed);
        assert!(needs.dns && !needs.pod_network, "{needs:?}");

        let mut data = std::collections::BTreeMap::new();
        for (k, v) in [
            ("clusterDNS", "10.43.0.10"),
            ("clusterDomain", "rk.internal"),
            ("clusterCIDR", "10.42.0.0/16"),
            ("nodeCIDRMaskSize", "24"),
        ] {
            data.insert(k.to_owned(), v.to_owned());
        }
        let published = rustkube_server_single::node_config::NodeClusterConfig::from_data(&data)
            .unwrap_or_else(|e| panic!("{e}"));
        cluster_settings::apply(&mut cfg, &published, needs);
        assert_eq!(cfg.cluster_dns, ["10.43.0.10"], "DNS is inherited");
        assert_eq!(cfg.cluster_domain, "rk.internal");

        // The external IPAM allocated this Node's range outside the pool.
        let mut node = rk_api_core::core_v1::Node::default();
        node.spec.pod_cidrs = vec!["10.200.7.0/24".to_owned()];
        let configured = netpol_gate_cidrs(&cfg);
        let learned = gate_with_node_families(&configured, &node_pod_cidrs(&node));
        assert_eq!(
            (configured, learned),
            (Vec::new(), cidrs(&["10.200.7.0/24"])),
            "a DNS-only read must not make the published pool the gate: pod networks are held \
             until the Node's real range is gated"
        );
        assert!(cfg.pod_network.is_none(), "{:?}", cfg.pod_network);
    }

    /// [`GateTarget`] whose syncs the test acknowledges: every requested
    /// gate is recorded, and `applied` is what the last sync programmed.
    #[derive(Clone)]
    struct FakeGate {
        requested: Arc<std::sync::Mutex<Vec<Vec<Cidr>>>>,
        applied: Arc<watch::Sender<Vec<Cidr>>>,
    }

    impl FakeGate {
        fn new(first_sync: Vec<Cidr>) -> Self {
            Self {
                requested: Arc::default(),
                applied: Arc::new(watch::channel(first_sync).0),
            }
        }

        fn last_requested(&self) -> Option<Vec<Cidr>> {
            self.requested.lock().ok()?.last().cloned()
        }
    }

    impl GateTarget for FakeGate {
        fn set_gate(&self, gate: Vec<Cidr>) {
            if let Ok(mut r) = self.requested.lock() {
                r.push(gate);
            }
        }

        fn gate_applied(&self, gate: &[Cidr]) -> impl Future<Output = bool> + Send {
            let mut rx = self.applied.subscribe();
            let want = gate.to_vec();
            async move { rx.wait_for(|g| *g == want).await.is_ok() }
        }
    }

    /// This Node's podCIDRs as the learner reads them (`None`: the read
    /// fails, e.g. the Node is not registered yet).
    type NodeCidrs = Arc<std::sync::Mutex<Option<Vec<Cidr>>>>;

    type NodeRead = std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<Cidr>>> + Send>>;

    /// A `read` with [`NodeCidrsWatch::read`](rustkube_server_single::netpol_gate::NodeCidrsWatch::read)'s
    /// contract (F-255): the current podCIDRs on the first call and after a
    /// failed one (`None`), then only once they changed.
    fn node_reader(cidrs: &NodeCidrs) -> impl FnMut() -> NodeRead + Send + use<> {
        let cidrs = Arc::clone(cidrs);
        let last: NodeCidrs = Arc::default();
        move || {
            let (cidrs, last) = (Arc::clone(&cidrs), Arc::clone(&last));
            Box::pin(async move {
                loop {
                    let now = cidrs.lock().ok().and_then(|c| c.clone());
                    if let Ok(mut prev) = last.lock() {
                        if prev.is_none() || *prev != now {
                            prev.clone_from(&now);
                            return now;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        }
    }

    fn gate_held(health: &rk_kubelet::node::NodeHealth) -> bool {
        let holds = health.snapshot().pod_network_holds;
        holds.contains(PodNetworkHold::NetpolGate)
            || holds.contains(PodNetworkHold::NetpolGateFamilies)
    }

    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// `volumes_in_use` clears before the disk record a restart reads: waits for both.
    async fn until_released(mgr: &impl rk_kubelet::volumes::VolumeManager, data_dir: &Path) {
        let read = || rustkube_server_single::csi::recorded_csi_publications(data_dir);
        until("stage released and its record persisted", || {
            mgr.volumes_in_use().is_empty() && read().is_ok_and(|p| p.is_empty())
        })
        .await;
    }

    /// F-245: on a dual-stack Node with an IPv4-only configured gate, new
    /// pod networks are held from before the first sync is acknowledged
    /// (which covered IPv4 only), through failed Node reads and the
    /// interval before the sync that adds the IPv6 range, and released only
    /// once that sync programmed both families.
    #[tokio::test]
    async fn a_dual_stack_node_holds_pod_networks_until_its_second_family_is_gated() {
        let v4 = cidrs(&["10.77.0.0/16"]);
        let both = cidrs(&["10.77.0.0/16", "fd00:77:5::/64"]);
        let health = Arc::new(rk_kubelet::node::NodeHealth::default());
        let gate = FakeGate::new(v4.clone());
        let node: NodeCidrs = Arc::default();
        let stop = ShutdownController::new();
        let learner = netpol_gate_learner(
            node_reader(&node),
            gate.clone(),
            Arc::clone(&health),
            "n".to_owned(),
            v4.clone(),
            stop.signal(),
        );
        assert!(
            gate_held(&health),
            "held before the first (IPv4-only) sync is acknowledged"
        );
        // Ranges are configured: the Ready message names no flag to pass.
        let first = health.snapshot().pod_network_holds.first();
        assert_eq!(first, Some(PodNetworkHold::NetpolGateFamilies));
        assert!(
            !rk_kubelet::node::NETPOL_GATE_FAMILIES_HELD_MESSAGE.contains("--pod-cidr"),
            "no flag fix while ranges are configured"
        );
        let task = tokio::spawn(learner);
        tokio::time::sleep(NETPOL_GATE_FIRST_RETRY * 3).await;
        assert!(gate_held(&health), "held while the Node cannot be read");
        if let Ok(mut c) = node.lock() {
            *c = Some(cidrs(&["10.77.5.0/24", "fd00:77:5::/64"]));
        }
        until("the IPv6 range is requested", || {
            gate.last_requested().as_ref() == Some(&both)
        })
        .await;
        tokio::time::sleep(NETPOL_GATE_FIRST_RETRY * 3).await;
        assert!(
            gate_held(&health),
            "held in the interval before the sync that adds IPv6"
        );
        gate.applied.send_replace(both);
        until("released once both families are gated", || {
            !gate_held(&health)
        })
        .await;
        assert!(task.await.is_ok());
        stop.shutdown();
    }

    /// F-245 / F-207: with a configured range and no podCIDRs yet the hold
    /// is released (nothing more is known) and taken again while a family
    /// the Node gets later is programmed; with nothing configured it stays
    /// held until the Node's range is gated.
    #[tokio::test]
    async fn the_gate_hold_follows_what_the_node_allocates() {
        for configured in [cidrs(&["10.77.0.0/16"]), Vec::new()] {
            let health = Arc::new(rk_kubelet::node::NodeHealth::default());
            let gate = FakeGate::new(configured.clone());
            let node: NodeCidrs = Arc::new(std::sync::Mutex::new(Some(Vec::new())));
            let stop = ShutdownController::new();
            let task = tokio::spawn(netpol_gate_learner(
                node_reader(&node),
                gate.clone(),
                Arc::clone(&health),
                "n".to_owned(),
                configured.clone(),
                stop.signal(),
            ));
            if configured.is_empty() {
                tokio::time::sleep(NETPOL_GATE_FIRST_RETRY * 3).await;
                assert!(gate_held(&health), "F-207: no range to gate yet");
            } else {
                until("released on the configured range", || !gate_held(&health)).await;
            }
            let node_cidrs = cidrs(&["10.77.5.0/24", "fd00:77:5::/64"]);
            if let Ok(mut c) = node.lock() {
                *c = Some(node_cidrs.clone());
            }
            let want = gate_with_node_families(&configured, &node_cidrs);
            until("the Node's new family is requested", || {
                gate.last_requested().as_ref() == Some(&want)
            })
            .await;
            assert!(
                gate_held(&health),
                "held again while the new family is programmed: {configured:?}"
            );
            gate.applied.send_replace(want);
            until("released once applied", || !gate_held(&health)).await;
            assert!(task.await.is_ok());
            stop.shutdown();
        }
    }

    /// F-218: the Node's podCIDR of a family the configured gate lacks is
    /// added (IPv6 next to an IPv4 range and the reverse); a configured
    /// family keeps its explicit range; nothing configured takes the Node's
    /// ranges (F-207).
    #[test]
    fn gate_adds_the_node_pod_cidr_of_each_unconfigured_family() {
        let dual = cidrs(&["10.77.5.0/24", "fd00:77:5::/64"]);
        assert_eq!(
            gate_with_node_families(&cidrs(&["10.77.0.0/16"]), &dual),
            cidrs(&["10.77.0.0/16", "fd00:77:5::/64"])
        );
        assert_eq!(
            gate_with_node_families(&cidrs(&["fd00:99::/56"]), &dual),
            cidrs(&["fd00:99::/56", "10.77.5.0/24"])
        );
        assert_eq!(gate_with_node_families(&[], &dual), dual);
        let both = cidrs(&["10.1.0.0/16", "fd00:1::/56"]);
        assert_eq!(gate_with_node_families(&both, &dual), both);
        let v4 = cidrs(&["10.77.0.0/16"]);
        assert_eq!(gate_with_node_families(&v4, &cidrs(&["10.77.5.0/24"])), v4);
    }

    /// R4 P1-6: every directory created on the way to `<data-dir>/pki` is
    /// `fsync`ed together with its parent BEFORE persistence returns; an
    /// existing tree creates nothing (and its directories are not synced).
    #[test]
    fn fresh_directories_and_their_parents_are_fsynced() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base =
            std::env::temp_dir().join(format!("rk-agent-fsync-{}-{nanos:x}", std::process::id()));
        std::fs::create_dir_all(&base).expect("base");
        let data = base.join("data");
        let pki = data.join("pki");
        let mut synced: Vec<PathBuf> = Vec::new();
        let created = create_dir_all_with(&pki, rustix::fs::Mode::RWXU, &mut |p| {
            synced.push(p.to_path_buf());
            fsync_dir(p)
        })
        .expect("create");
        assert_eq!(created, vec![data.clone(), pki.clone()]);
        for (dir, parent) in [(&data, &base), (&pki, &data)] {
            let at = synced.iter().position(|p| p == dir);
            assert!(at.is_some(), "{} not fsynced: {synced:?}", dir.display());
            assert!(
                synced.iter().skip(at.unwrap_or(0)).any(|p| p == parent),
                "parent {} of new {} not fsynced: {synced:?}",
                parent.display(),
                dir.display()
            );
        }
        let mode = std::fs::metadata(&pki).map(|m| {
            use std::os::unix::fs::PermissionsExt as _;
            m.permissions().mode() & 0o777
        });
        assert_eq!(mode.ok(), Some(0o700));
        // Nothing new: nothing created, nothing synced.
        synced.clear();
        let again = create_dir_all_with(&pki, rustix::fs::Mode::RWXU, &mut |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })
        .expect("again");
        assert!(again.is_empty() && synced.is_empty(), "{synced:?}");
        // The real `open_pki_dir` path goes through the fsyncing creator.
        let fresh = base.join("fresh-data");
        let (_fd, got) = open_pki_dir(&fresh).expect("open_pki_dir");
        assert_eq!(got, fresh.join("pki"));
        drop(std::fs::remove_dir_all(&base));
    }

    /// F-160: a CA the balancer cannot load fails enrollment; the agent never
    /// silently falls back to a direct, unprobed seed. That covers an
    /// oversized bundle (over the agent's bound, but under the API client's
    /// own 512 KiB) and a missing file. With a usable CA, the clients trust
    /// exactly the certificates the probes verify against.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn api_route_fails_closed_without_a_usable_pinned_ca() {
        let dir = scratch("api-route-ca");
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .expect("ca");
        let cfg = |ca_cert: PathBuf| {
            AgentConfig::new(
                BootstrapSource::Token {
                    server: "https://127.0.0.1:1".to_owned(),
                    ca_cert,
                    token: Zeroizing::new("abcdef.0123456789abcdef".to_owned()),
                },
                "w",
            )
        };
        let big = dir.join("big-ca.crt");
        let mut pem = ca.cert_pem().to_owned();
        while u64::try_from(pem.len()).unwrap() <= MAX_CERT_FILE_BYTES {
            pem.push_str("# padding outside any PEM block\n");
        }
        std::fs::write(&big, &pem).expect("write");
        for bad in [big, dir.join("missing.crt")] {
            let got = Box::pin(start_api_route(&cfg(bad.clone()))).await;
            assert!(got.is_err(), "{}: {got:?}", bad.display());
        }
        let good = dir.join("ca.crt");
        std::fs::write(&good, ca.cert_pem()).expect("write");
        let route = Box::pin(start_api_route(&cfg(good)))
            .await
            .expect("route")
            .expect("a pinned CA starts the balancer");
        let client = route.apply(
            RemoteClientConfig::new("https://192.0.2.1:6443")
                .expect("url")
                .with_ca_file("/nonexistent/ca.crt"),
        );
        assert!(
            matches!(&client.ca_trust, CaTrust::Der(d) if *d == vec![ca.cert_der().to_vec()]),
            "{:?}",
            client.ca_trust
        );
        let _cleanup = std::fs::remove_dir_all(&dir);
    }

    /// A fresh per-test directory under the system temp dir.
    fn scratch(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base =
            std::env::temp_dir().join(format!("rk-agent-{tag}-{}-{nanos:x}", std::process::id()));
        std::fs::create_dir_all(&base).expect("scratch");
        base
    }

    /// R5 P1-5: EVERY enrollment lock acquisition `fsync`s `pki`,
    /// `<data-dir>` and `<data-dir>`'s parent (and further ancestors) even
    /// when they ALREADY existed (an earlier process may have crashed after
    /// `mkdir` but before syncing the parent).
    #[test]
    fn lock_acquisition_fsyncs_existing_pki_and_its_ancestor_chain() {
        let base = scratch("chain");
        let data = base.join("data");
        let pki = data.join("pki");
        std::fs::create_dir_all(&pki).expect("pre-existing pki");
        let mut synced: Vec<PathBuf> = Vec::new();
        let lock = EnrollLock::acquire_with(&data, &mut |p| {
            synced.push(p.to_path_buf());
            fsync_dir(p)
        })
        .expect("acquire");
        let real = |p: &Path| std::fs::canonicalize(p).expect("canonicalize");
        for dir in [real(&pki), real(&data), real(&base)] {
            assert!(
                synced.contains(&dir),
                "{} not fsynced: {synced:?}",
                dir.display()
            );
        }
        // Innermost first: pki, then <data-dir>, then its parent.
        assert_eq!(
            synced.get(..3),
            Some(&[real(&pki), real(&data), real(&base)][..])
        );
        // A second acquisition (everything exists) syncs the chain again.
        drop(lock);
        synced.clear();
        let _again = EnrollLock::acquire_with(&data, &mut |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })
        .expect("again");
        assert!(synced.contains(&real(&pki)) && synced.contains(&real(&base)));
        drop(std::fs::remove_dir_all(&base));
    }

    /// `true` when another open file description can take the enrollment
    /// lock of `data` right now (non-blocking `flock`).
    fn lock_free(data: &Path) -> bool {
        use rustix::fs::{FlockOperation, Mode, OFlags};
        let fd = rustix::fs::open(
            data.join("pki").join(ENROLL_LOCK_FILE),
            OFlags::RDWR | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open lock file");
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => true,
            Err(rustix::io::Errno::WOULDBLOCK) => false,
            Err(e) => panic!("flock: {e}"),
        }
    }

    /// R5 P1-4: dropping (cancelling) an enrollment future while one of its
    /// blocking file operations is in flight does NOT release the `flock`:
    /// the closure owns an `Arc` of the lock until it finishes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_enrollment_keeps_the_flock_until_its_file_op_finishes() {
        let base = scratch("cancel");
        let data = base.join("data");
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let dir = data.clone();
        let enrollment = tokio::spawn(async move {
            let lock = enroll_lock(&dir).await?;
            // Stands in for an in-flight pending-enrollment write.
            locked_blocking(&lock, move || {
                let _sent = started_tx.send(());
                let _released = release_rx.recv();
                let _sent = done_tx.send(());
                Ok(())
            })
            .await
        });
        let started =
            tokio::task::spawn_blocking(move || started_rx.recv_timeout(Duration::from_secs(30)))
                .await
                .expect("join");
        assert!(started.is_ok(), "blocking file op never started");
        enrollment.abort();
        let cancelled = enrollment.await.expect_err("aborted");
        assert!(cancelled.is_cancelled());
        // The async future is gone; the file op is still running: the lock
        // must still be held.
        assert!(
            !lock_free(&data),
            "flock released while the blocking file op is in flight"
        );
        release_tx.send(()).expect("release");
        let finished =
            tokio::task::spawn_blocking(move || done_rx.recv_timeout(Duration::from_secs(30)))
                .await
                .expect("join");
        assert!(finished.is_ok());
        // Released once the closure returned: a blocking acquire succeeds.
        let d = data.clone();
        let reacquired = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || EnrollLock::acquire(&d)),
        )
        .await
        .expect("lock released after the file op")
        .expect("join");
        assert!(reacquired.is_ok());
        drop(reacquired);
        drop(std::fs::remove_dir_all(&base));
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    mod insecure_registry_tests;

    #[test]
    #[allow(clippy::unreachable)]
    fn parses_token_bootstrap_flags() {
        let cmd = parse_args(&args(&[
            "--server",
            "https://127.0.0.1:6443",
            "--ca-cert=/tmp/ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "worker-1",
            "--pod-cidr",
            "10.244.1.0/24",
            "--fake-runtime",
            "--cert-rotation-fraction",
            "0.5",
        ]));
        let Ok(AgentCommand::Run(cfg)) = cmd else {
            unreachable!("unexpected parse result: {cmd:?}");
        };
        assert_eq!(cfg.node_name, "worker-1");
        assert_eq!(cfg.runtime, AgentRuntime::Fake);
        assert_eq!(cfg.pod_cidr.as_deref(), Some("10.244.1.0/24"));
        assert!((cfg.rotation_fraction - 0.5).abs() < f64::EPSILON);
        assert!(!cfg.proxy.is_enabled(), "fake runtime defaults to no proxy");
        assert!(!format!("{cfg:?}").contains("0123456789abcdef"));
    }

    /// Several API servers (F-153): repeated and comma-separated `--server`
    /// keep their order (the first is preferred), duplicates collapse, and
    /// every URL must be `https://`.
    #[test]
    #[allow(clippy::unreachable)]
    fn parses_several_servers_in_order() {
        let parse = |servers: &[&str]| {
            let mut a = vec![
                "--ca-cert",
                "c",
                "--bootstrap-token",
                "a.b",
                "--node-name",
                "w",
            ];
            for s in servers {
                a.extend_from_slice(&["--server", s]);
            }
            parse_args(&args(&a)).and_then(|c| match c {
                AgentCommand::Run(cfg) => cfg.validate().map(|()| cfg).map_err(|e| e.to_string()),
                AgentCommand::Help => Err("help".to_owned()),
            })
        };
        let cfg = parse(&[
            "https://192.0.2.1:6443,https://192.0.2.2:6443",
            "https://192.0.2.3:6443",
        ])
        .expect("several servers");
        let BootstrapSource::Token { server, .. } = &cfg.bootstrap else {
            unreachable!("token bootstrap");
        };
        assert_eq!(server, "https://192.0.2.1:6443");
        assert_eq!(
            cfg.fallback_servers,
            ["https://192.0.2.2:6443", "https://192.0.2.3:6443"]
        );
        let one = parse(&["https://192.0.2.1:6443", "https://192.0.2.1:6443"]).expect("dup");
        assert!(one.fallback_servers.is_empty());
        for bad in [
            &["https://192.0.2.1:6443,http://192.0.2.2:6443"][..],
            &["https://192.0.2.1:6443,"][..],
            &["http://192.0.2.1:6443"][..],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let kc = parse_args(&args(&[
            "--bootstrap-kubeconfig",
            "k",
            "--server",
            "https://192.0.2.1:6443",
            "--node-name",
            "w",
        ]));
        assert!(kc.is_err(), "--bootstrap-kubeconfig excludes --server");
    }

    #[test]
    #[allow(clippy::unreachable)]
    fn proxy_defaults_on_with_a_real_runtime() {
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            match parse_args(&args(&a)) {
                Ok(AgentCommand::Run(cfg)) => cfg.proxy.is_enabled(),
                other => unreachable!("unexpected parse result: {other:?}"),
            }
        };
        assert!(parse(&[]));
        assert!(!parse(&["--disable-proxy"]));
        assert!(!parse(&["--fake-runtime"]));
        assert!(parse(&["--fake-runtime", "--enable-proxy"]));
        let mut both = base.to_vec();
        both.extend_from_slice(&["--enable-proxy", "--disable-proxy"]);
        assert!(parse_args(&args(&both)).is_err());
        // RC16FC-07-A2-1 / R3-5: every start without the proxy retires a
        // kept table (a host operation only when a marker is persisted).
        let mode = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            match parse_args(&args(&a)) {
                Ok(AgentCommand::Run(cfg)) => format!("{:?}", cfg.proxy),
                other => unreachable!("unexpected parse result: {other:?}"),
            }
        };
        assert_eq!(mode(&["--disable-proxy"]), "OffRetireStale");
        assert_eq!(
            mode(&["--fake-runtime", "--disable-proxy"]),
            "OffRetireStale"
        );
        assert_eq!(mode(&["--fake-runtime"]), "OffRetireStale");
        assert_eq!(mode(&["--fake-runtime", "--enable-proxy"]), "Nftables");
    }

    #[test]
    #[allow(clippy::unreachable)]
    fn network_policy_defaults_native() {
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            match parse_args(&args(&a)) {
                Ok(AgentCommand::Run(cfg)) => format!("{:?}", cfg.network_policy),
                other => unreachable!("unexpected parse result: {other:?}"),
            }
        };
        assert_eq!(parse(&[]), "Native");
        assert_eq!(parse(&["--network-policy", "native"]), "Native");
        assert_eq!(parse(&["--fake-runtime"]), "Off");
        assert_eq!(parse(&["--network-policy", "off"]), "OffRemoveStale");
        assert_eq!(
            parse(&["--fake-runtime", "--network-policy=native"]),
            "Native"
        );
        let mut bad = base.to_vec();
        bad.extend_from_slice(&["--network-policy", "calico"]);
        assert!(parse_args(&args(&bad)).is_err());
        assert!(USAGE.contains("--network-policy"));
        // F-189: only the flag makes the mode explicit.
        let explicit = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            match parse_args(&args(&a)) {
                Ok(AgentCommand::Run(cfg)) => cfg.network_policy_explicit,
                other => unreachable!("unexpected parse result: {other:?}"),
            }
        };
        assert!(!explicit(&[]));
        assert!(explicit(&["--network-policy", "native"]));
        assert!(explicit(&["--network-policy", "off"]));
    }

    /// `--cluster-dns` / `--cluster-domain` / `--resolv-conf` (upstream
    /// kubelet flags): without them a worker's `ClusterFirst` pods fall back
    /// to the host's resolvers and never see the cluster DNS Service.
    #[test]
    #[allow(clippy::unreachable)]
    fn parses_shutdown_grace_flags_default_on() {
        use rk_kubelet::node_shutdown::NodeShutdownConfig;
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a)).map(|c| match c {
                AgentCommand::Run(cfg) => cfg.node_shutdown,
                other => unreachable!("unexpected parse result: {other:?}"),
            })
        };
        let secs = Duration::from_secs;
        assert_eq!(parse(&[]), Ok(NodeShutdownConfig::new(secs(30), secs(10))));
        assert_eq!(
            parse(&[
                "--shutdown-grace-period=2m",
                "--shutdown-grace-period-critical-pods",
                "30s"
            ]),
            Ok(NodeShutdownConfig::new(secs(120), secs(30)))
        );
        assert!(!parse(&["--shutdown-grace-period", "0"]).unwrap().enabled());
        assert_eq!(
            parse(&["--shutdown-grace-period-by-pod-priority=0=12"])
                .unwrap()
                .total(),
            secs(12)
        );
        assert!(
            parse(&[
                "--shutdown-grace-period=5s",
                "--shutdown-grace-period-critical-pods=9s"
            ])
            .is_err()
        );
        assert!(parse(&["--shutdown-grace-period=abc"]).is_err());
        assert!(USAGE.contains("--shutdown-grace-period-critical-pods <DUR>"));
    }

    mod device_plugin_tests;
    mod eviction_flag_tests;

    #[test]
    #[allow(clippy::unreachable)]
    fn parses_cluster_dns_flags() {
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a))
        };
        let cfg = match parse(&[]) {
            Ok(AgentCommand::Run(cfg)) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        };
        assert!(cfg.cluster_dns.is_empty());
        assert_eq!(cfg.cluster_domain, "cluster.local");
        assert_eq!(cfg.resolv_conf, PathBuf::from("/etc/resolv.conf"));
        let cfg = match parse(&[
            "--cluster-dns",
            "10.248.0.10, fd00::a",
            "--cluster-dns=10.248.0.11",
            "--cluster-dns",
            "10.248.0.10",
            "--cluster-domain",
            "example.internal.",
            "--resolv-conf=/run/systemd/resolve/resolv.conf",
        ]) {
            Ok(AgentCommand::Run(cfg)) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        };
        assert_eq!(cfg.cluster_dns, ["10.248.0.10", "fd00::a", "10.248.0.11"]);
        assert_eq!(cfg.cluster_domain, "example.internal");
        // F-138: every spelling the server accepts, normalized like it.
        for (given, want) in [
            ("K8s.Example.", "k8s.example"),
            ("corp_zone.local", "corp_zone.local"),
        ] {
            match parse(&["--cluster-domain", given]) {
                Ok(AgentCommand::Run(c)) => assert_eq!(c.cluster_domain, want),
                other => unreachable!("{given}: {other:?}"),
            }
        }
        assert_eq!(
            cfg.resolv_conf,
            PathBuf::from("/run/systemd/resolve/resolv.conf")
        );
        for bad in [
            &["--cluster-dns", "kube-dns"][..],
            &["--cluster-dns", "10.0.0.1;nameserver 1.1.1.1"][..],
            &["--cluster-domain", "-bad.example"][..],
            &["--cluster-domain", "bad..example"][..],
            &["--cluster-domain", "a\nnameserver 1.1.1.1"][..],
        ] {
            assert!(parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    /// Inbound client CAs: `--client-ca-file` when given, else the
    /// bootstrap token's `--ca-cert`; a (bootstrap) kubeconfig agent never
    /// reuses its outbound CA, so `--kubelet-port` there needs
    /// `--client-ca-file`, and it serves only with BOTH (no port: no
    /// endpoint, even with `--client-ca-file`).
    #[test]
    #[allow(clippy::unreachable)]
    fn client_ca_is_explicit_for_kubeconfig_agents() {
        let run = |a: &[&str]| {
            parse_args(&args(a)).map(|c| match c {
                AgentCommand::Run(cfg) => *cfg,
                other => unreachable!("unexpected parse result: {other:?}"),
            })
        };
        let plan = |cfg: &AgentConfig| {
            kubelet_endpoint::endpoint_plan(
                &cfg.bootstrap,
                cfg.client_ca_file.as_deref(),
                cfg.kubelet_port,
            )
        };
        let clients = PathBuf::from("clients.crt");
        let token = [
            "--server",
            "https://cp:6443",
            "--ca-cert",
            "ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "w",
            "--fake-runtime",
        ];
        let cfg = run(&token).expect("token");
        assert_eq!(
            plan(&cfg),
            Ok((
                PathBuf::from("ca.crt"),
                kubelet_endpoint::DEFAULT_KUBELET_PORT
            ))
        );
        let mut with_file = token.to_vec();
        with_file.extend_from_slice(&["--client-ca-file", "clients.crt", "--kubelet-port", "7"]);
        let cfg = run(&with_file).expect("token + client CA");
        assert_eq!(plan(&cfg), Ok((clients.clone(), 7)));
        for mode in [
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--fake-runtime",
            ][..],
            &["--kubeconfig", "k", "--node-name", "w", "--fake-runtime"][..],
        ] {
            // No --client-ca-file: no endpoint, never the outbound CA.
            let cfg = run(mode).expect("no port");
            assert_eq!(plan(&cfg), Err(kubelet_endpoint::NO_CLIENT_CA), "{mode:?}");
            let mut port = mode.to_vec();
            port.extend_from_slice(&["--kubelet-port", "20251"]);
            let e = run(&port).expect_err("port without client CA");
            assert!(e.contains("--client-ca-file"), "{mode:?}: {e}");
            // --client-ca-file without an explicit port: still no endpoint.
            let mut file = mode.to_vec();
            file.extend_from_slice(&["--client-ca-file", "clients.crt"]);
            let cfg = run(&file).expect("client CA, no port");
            assert_eq!(cfg.kubelet_port, None);
            assert_eq!(
                plan(&cfg),
                Err(kubelet_endpoint::NO_KUBELET_PORT),
                "{mode:?}"
            );
            port.extend_from_slice(&["--client-ca-file", "clients.crt"]);
            let cfg = run(&port).expect("port + client CA");
            assert_eq!(plan(&cfg), Ok((clients.clone(), 20251)));
        }
    }

    /// `--cgroup-parent` (rt's) feeds the endpoint's usage reader and the
    /// offline teardown; default rt's default; absolute; not with the fake
    /// runtime.
    #[test]
    #[allow(clippy::unreachable)]
    fn cgroup_parent_selects_the_usage_parent() {
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let run = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a)).map(|c| match c {
                AgentCommand::Run(cfg) => *cfg,
                other => unreachable!("unexpected parse result: {other:?}"),
            })
        };
        let parent = |cfg: &AgentConfig| match AgentKubelet::usage_mode(cfg) {
            UsageMode::Cgroup { pod_parent, .. } => Some(pod_parent),
            UsageMode::Fake => None,
        };
        let cfg = run(&[]).expect("default");
        assert_eq!(
            parent(&cfg),
            Some(PathBuf::from(
                rustkube_server_single::DEFAULT_RT_CGROUP_PARENT
            ))
        );
        let cg = "/sys/fs/cgroup/rk-run-1/agent";
        let cfg = run(&["--cgroup-parent", cg, "--runtime-socket", "/r.sock"]).expect("custom");
        let want = UsageMode::cgroup(cg, "/r.sock");
        assert_eq!(AgentKubelet::usage_mode(&cfg), want);
        assert!(run(&["--cgroup-parent", "relative/agent"]).is_err());
        assert!(run(&["--fake-runtime", "--cgroup-parent", "/sys/fs/cgroup/x"]).is_err());
        let fake = run(&["--fake-runtime"]).expect("fake");
        assert_eq!(parent(&fake), None);
    }

    #[test]
    fn rejects_bad_flags() {
        for bad in [
            &["--node-name", "w"][..],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--server",
                "https://x",
                "--node-name",
                "w",
            ],
            &["--bootstrap-kubeconfig", "k", "--node-name", "W_bad"],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--cert-rotation-fraction",
                "1.5",
            ],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--spawn-runtime",
            ],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--bogus",
                "1",
            ],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
        assert!(matches!(
            parse_args(&args(&["--help"])),
            Ok(AgentCommand::Help)
        ));
    }

    #[test]
    fn rotation_deadline_is_a_fraction_of_remaining_lifetime_since_issue() {
        // A certificate backdated to 0 but received at 1_000 rotates at
        // 1_000 + 0.7 * (2_000 - 1_000), not at 0.7 * 2_000.
        assert_eq!(
            rotation_deadline(1_000, 2_000, 0.7),
            UNIX_EPOCH + Duration::from_secs(1_700)
        );
    }

    #[test]
    fn rotation_deadline_is_a_fraction_of_lifetime() {
        let d = rotation_deadline(1_000, 2_000, 0.7);
        assert_eq!(d, UNIX_EPOCH + Duration::from_secs(1_700));
        assert_eq!(
            rotation_deadline(1_000, 2_000, 2.0),
            UNIX_EPOCH + Duration::from_secs(2_000)
        );
        assert_eq!(
            rotation_deadline(2_000, 1_000, 0.5),
            UNIX_EPOCH + Duration::from_secs(2_000)
        );
    }

    #[test]
    fn inspects_only_matching_node_certs() {
        assert!(inspect_client_cert("garbage", "a").is_err());
    }

    fn issue(ca: &rk_authn::ClusterCa, public_key: &[u8], cn: &str, client_auth: bool) -> String {
        let mut spec = rk_authn::LeafCertSpec::client(cn, vec!["system:nodes".to_owned()]);
        if !client_auth {
            spec.usages = rk_authn::LeafKeyUsage::ServerAuth;
        }
        ca.sign_public_key(&spec, public_key, &rk_authn::SystemClock)
            .unwrap()
            .cert_pem
    }

    #[test]
    fn issued_certs_must_match_key_purpose_and_time() {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let mine = generate_node_client_csr("n1").unwrap();
        let other = generate_node_client_csr("n1").unwrap();
        let good = issue(&ca, &mine.public_key, "system:node:n1", true);
        let now = unix_now();
        let info = verify_issued_client_cert(&good, "n1", &mine.public_key, now).unwrap();
        assert_eq!(info.issued_at, now);
        // A certificate for a different key (e.g. a swapped CSR) is refused.
        assert!(verify_issued_client_cert(&good, "n1", &other.public_key, now).is_err());
        // Wrong subject.
        assert!(verify_issued_client_cert(&good, "n2", &mine.public_key, now).is_err());
        // Outside the validity window.
        assert!(
            verify_issued_client_cert(&good, "n1", &mine.public_key, info.not_after + 1).is_err()
        );
        assert!(
            verify_issued_client_cert(&good, "n1", &mine.public_key, info.not_before - 1).is_err()
        );
        // No clientAuth EKU.
        let server_only = issue(&ca, &mine.public_key, "system:node:n1", false);
        assert!(verify_issued_client_cert(&server_only, "n1", &mine.public_key, now).is_err());
    }

    /// P2-1: a still-valid certificate with under a minute left is reused
    /// (and renewed immediately over mTLS), never discarded for bootstrap.
    #[cfg(unix)]
    #[test]
    fn nearly_expired_but_valid_certificate_is_reused_and_renewed_now() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("rk-agent-near-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        assert_eq!(load_existing_cert(&root, "n1").unwrap(), None);
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let mine = generate_node_client_csr("n1").unwrap();
        let issued = ca
            .sign_public_key(
                &rk_authn::LeafCertSpec::client("system:node:n1", vec!["system:nodes".to_owned()])
                    .with_validity_secs(30),
                &mine.public_key,
                &rk_authn::SystemClock,
            )
            .unwrap();
        let path = root.join("pki").join(CLIENT_CERT_FILE);
        write_client_cert(&path, &issued.cert_pem, &mine.key_pem).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let info = load_existing_cert(&root, "n1")
            .unwrap()
            .expect("a still-valid certificate must be reused");
        let now = unix_now();
        assert!(info.not_after > now && info.not_after - now <= 60);
        assert!(renew_immediately(&info, now));
        // Expired or not-yet-valid: never reused.
        assert!(!reusable_cert(&info, info.not_after));
        assert!(!reusable_cert(&info, info.not_before - 1));
        // A comfortably valid certificate waits for its rotation deadline.
        let mut long = info;
        long.not_after = now + 3_600;
        assert!(reusable_cert(&long, now) && !renew_immediately(&long, now));
        drop(std::fs::remove_dir_all(&root));
    }

    /// P2-3: a proxy failure is published the moment the task exits, while
    /// the agent keeps running; a clean exit publishes nothing.
    #[tokio::test]
    async fn proxy_failure_is_surfaced_while_running() {
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let (task, failed) = supervised(async move {
            drop(gate_rx.await);
            Err::<(), String>("nftables: permission denied".to_owned())
        });
        assert_eq!(*failed.borrow(), None);
        gate_tx.send(()).unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(5), wait_failure(failed.clone()))
            .await
            .expect("failure must surface before any shutdown");
        assert_eq!(msg, "nftables: permission denied");
        assert!(task.await.unwrap().is_err());
        let (task, clean) = supervised(async { Ok::<(), String>(()) });
        task.await.unwrap().unwrap();
        assert_eq!(*clean.borrow(), None);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), wait_failure(clean))
                .await
                .is_err(),
            "a clean exit is not a failure"
        );
    }

    /// R3 P1-1: the pending enrollment round-trips through a private,
    /// atomically written file; foreign / malformed files are discarded,
    /// non-private ones refused, symlinks never followed.
    #[cfg(unix)]
    #[test]
    fn pending_enrollment_is_persisted_privately_and_validated() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("rk-agent-pending-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        assert!(load_pending_enrollment(&root, "n1").unwrap().is_none());
        let p = PendingEnrollment::generate("n1").unwrap();
        assert!(!format!("{p:?}").contains("PRIVATE"));
        save_pending_enrollment(&root, &p.encode()).unwrap();
        let path = root.join("pki").join(PENDING_ENROLLMENT_FILE);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(root.join("pki"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from(PENDING_ENROLLMENT_FILE)]
        );
        let back = load_pending_enrollment(&root, "n1").unwrap().unwrap();
        assert_eq!(back.csr_name, p.csr_name);
        assert_eq!(back.csr_pem, p.csr_pem);
        assert_eq!(*back.key_pem, *p.key_pem);
        assert_eq!(back.public_key, p.public_key);
        // The resumed key pairs with a certificate issued for the request.
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let cert = issue(&ca, &back.public_key, "system:node:n1", true);
        assert!(verify_issued_client_cert(&cert, "n1", &back.public_key, unix_now()).is_ok());
        // Another node's request: discarded (and removed).
        assert!(PendingEnrollment::decode(&p.encode(), "n2").is_err());
        assert!(load_pending_enrollment(&root, "n2").unwrap().is_none());
        assert!(!path.exists());
        // Garbage: discarded.
        save_pending_enrollment(&root, "garbage").unwrap();
        assert!(load_pending_enrollment(&root, "n1").unwrap().is_none());
        assert!(!path.exists());
        // Group-readable: refused, not trusted (and not discarded).
        save_pending_enrollment(&root, &p.encode()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_pending_enrollment(&root, "n1").is_err());
        assert!(path.exists());
        // A symlinked pending file: refused, never followed or replaced.
        std::fs::remove_file(&path).unwrap();
        let target = root.join("elsewhere.pem");
        std::fs::write(&target, p.encode().as_bytes()).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(load_pending_enrollment(&root, "n1").is_err());
        // Clearing removes only the link itself, never its target.
        clear_pending_enrollment(&root).unwrap();
        assert!(target.exists() && std::fs::symlink_metadata(&path).is_err());
        // Installing the credential is atomic and private too.
        install_client_cert(&root, &cert, &back.key_pem).unwrap();
        let cert_path = root.join("pki").join(CLIENT_CERT_FILE);
        let mode = std::fs::metadata(&cert_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(load_existing_cert(&root, "n1").unwrap().is_some());
        drop(std::fs::remove_dir_all(&root));
    }

    #[cfg(unix)]
    #[test]
    fn existing_credentials_must_be_private_regular_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("rk-agent-pki-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        // Fresh state: pki is created 0700, no credential yet.
        assert_eq!(load_existing_cert(&root, "n1").unwrap(), None);
        let pki = root.join("pki");
        let mode = std::fs::metadata(&pki).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let cert = pki.join(CLIENT_CERT_FILE);
        // Group/other readable: refused.
        std::fs::write(&cert, "x").unwrap();
        std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_existing_cert(&root, "n1").is_err());
        // Oversized: refused.
        std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&cert, vec![b'a'; 64 * 1024 + 1]).unwrap();
        assert!(load_existing_cert(&root, "n1").is_err());
        // A symlinked credential: refused (never followed).
        std::fs::remove_file(&cert).unwrap();
        let target = root.join("elsewhere.pem");
        std::fs::write(&target, "x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &cert).unwrap();
        assert!(load_existing_cert(&root, "n1").is_err());
        // A symlinked pki dir: refused, and its target is not chmod-ed.
        std::fs::remove_dir_all(&pki).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&outside, &pki).unwrap();
        assert!(load_existing_cert(&root, "n1").is_err());
        let mode = std::fs::metadata(&outside).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "symlink target must not be chmod-ed");
        // A valid regular-file credential with junk content is simply not reused.
        std::fs::remove_file(&pki).unwrap();
        std::fs::create_dir(&pki).unwrap();
        std::fs::write(&cert, "garbage").unwrap();
        std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_existing_cert(&root, "n1").unwrap(), None);
        drop(std::fs::remove_dir_all(&root));
    }

    #[test]
    #[allow(clippy::unreachable)]
    fn parses_node_kubeconfig_with_taints_and_labels() {
        let cmd = parse_args(&args(&[
            "--kubeconfig",
            "/etc/rustkube/node.kubeconfig",
            "--node-name",
            "rk-worker",
            "--fake-runtime",
            "--register-with-taints",
            "rustkube.io/interop=k3s:NoSchedule,dedicated:NoExecute",
            "--node-labels",
            "rustkube.io/pool=interop,node.kubernetes.io/exclude-from-external-load-balancers=",
            "--node-labels=topology.kubernetes.io/zone=lab-a",
        ]));
        let Ok(AgentCommand::Run(cfg)) = cmd else {
            unreachable!("unexpected parse result: {cmd:?}");
        };
        assert!(
            matches!(&cfg.bootstrap, BootstrapSource::NodeKubeconfig(p)
                if p == Path::new("/etc/rustkube/node.kubeconfig")),
            "{:?}",
            cfg.bootstrap
        );
        assert_eq!(
            cfg.taints,
            vec![
                TaintSpec {
                    key: "rustkube.io/interop".to_owned(),
                    value: "k3s".to_owned(),
                    effect: "NoSchedule".to_owned(),
                },
                TaintSpec {
                    key: "dedicated".to_owned(),
                    value: String::new(),
                    effect: "NoExecute".to_owned(),
                },
            ]
        );
        assert_eq!(
            cfg.labels.get("rustkube.io/pool").map(String::as_str),
            Some("interop")
        );
        assert_eq!(
            cfg.labels
                .get("node.kubernetes.io/exclude-from-external-load-balancers")
                .map(String::as_str),
            Some("")
        );
        assert_eq!(
            cfg.labels
                .get("topology.kubernetes.io/zone")
                .map(String::as_str),
            Some("lab-a")
        );
        assert_eq!(cfg.labels.len(), 3);
        assert_eq!(cfg.runtime, AgentRuntime::Fake);
        assert!(!cfg.proxy.is_enabled());
    }

    #[test]
    fn rejects_bad_node_kubeconfig_taint_and_label_flags() {
        let parse = |extra: &[&str]| {
            let mut a = vec!["--kubeconfig", "k", "--node-name", "w", "--fake-runtime"];
            a.extend_from_slice(extra);
            parse_args(&args(&a))
        };
        assert!(parse(&[]).is_ok());
        for bad in [
            &["--bootstrap-kubeconfig", "b"][..],
            &["--server", "https://x", "--ca-cert", "c"],
            &["--bootstrap-token", "abcdef.0123456789abcdef"],
            &["--cert-rotation-fraction", "0.5"],
            &["--cert-expiration-secs", "3600"],
            &["--register-with-taints", "a=b"],
            &["--register-with-taints", "a=b:Sometimes"],
            &["--register-with-taints", "a:NoSchedule,a=x:NoSchedule"],
            &["--register-with-taints", "-bad:NoSchedule"],
            &["--register-with-taints", "a=bad value:NoSchedule"],
            &["--node-labels", "node-role.kubernetes.io/worker="],
            &["--node-labels", "node-restriction.kubernetes.io/pool=a"],
            &["--node-labels", "k8s.io/x=y"],
            &["--node-labels", "a=b,a=c"],
            &["--node-labels", "novalue"],
            &["--node-labels", "a=bad value"],
            &["--node-labels", "UPPER.example/x=y"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // The same checks guard programmatic configurations.
        let mut cfg = AgentConfig::new(BootstrapSource::NodeKubeconfig("k".into()), "w");
        cfg.labels
            .insert("node-role.kubernetes.io/worker".to_owned(), String::new());
        assert!(cfg.validate().is_err());
        let mut cfg = AgentConfig::new(BootstrapSource::NodeKubeconfig("k".into()), "w");
        cfg.taints.push(TaintSpec {
            key: "k".to_owned(),
            value: String::new(),
            effect: "Never".to_owned(),
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn node_label_policy_matches_node_restriction() {
        for ok in [
            "plain",
            "rustkube.io/pool",
            "example.com/x",
            "notkubernetes.io/x",
            "kubernetes.io/hostname",
            "kubernetes.io/arch",
            "topology.kubernetes.io/zone",
            "node.kubernetes.io/instance-type",
            "node.kubernetes.io/anything",
            "sub.kubelet.kubernetes.io/x",
        ] {
            assert!(kubelet_may_set_label(ok), "{ok}");
        }
        for denied in [
            "node-role.kubernetes.io/worker",
            "node-restriction.kubernetes.io/x",
            "kubernetes.io/role",
            "topology.kubernetes.io/rack",
            "k8s.io/x",
            "x.k8s.io/y",
        ] {
            assert!(!kubelet_may_set_label(denied), "{denied}");
        }
    }

    #[test]
    fn node_kubeconfig_must_carry_a_valid_client_cert_for_this_node_only() {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let g = generate_node_client_csr("n1").unwrap();
        let cert = issue(&ca, &g.public_key, "system:node:n1", true);
        let key = g.key_pem.as_bytes().to_vec();
        let base = || {
            RemoteClientConfig::new("https://127.0.0.1:6443")
                .unwrap()
                .with_ca_pem(ca.cert_pem().as_bytes().to_vec())
        };
        let good = base().with_client_cert_pem(cert.clone().into_bytes(), key.clone());
        let info = check_node_kubeconfig(&good, "n1").unwrap();
        assert!(info.not_before <= unix_now() && info.not_after > unix_now());
        // Another node's name is refused before any request.
        let e = check_node_kubeconfig(&good, "n2").unwrap_err().to_string();
        assert!(e.contains("system:node:n2"), "{e}");
        // No client certificate, token-only, or certificate + token.
        assert!(check_node_kubeconfig(&base(), "n1").is_err());
        assert!(check_node_kubeconfig(&base().with_bearer_token("t"), "n1").is_err());
        assert!(check_node_kubeconfig(&good.clone().with_bearer_token("t"), "n1").is_err());
        // Unverified TLS, impersonation and plain HTTP are refused.
        assert!(
            check_node_kubeconfig(&good.clone().with_insecure_skip_tls_verify(true), "n1").is_err()
        );
        let as_other = good.with_default_impersonate(Identity::node("n9").unwrap());
        assert!(check_node_kubeconfig(&as_other, "n1").is_err());
        let http = RemoteClientConfig::new("http://127.0.0.1:6443")
            .unwrap()
            .with_client_cert_pem(cert.clone().into_bytes(), key.clone());
        assert!(check_node_kubeconfig(&http, "n1").is_err());
        // A serving (non-clientAuth) certificate is refused.
        let server_only = issue(&ca, &g.public_key, "system:node:n1", false);
        let serving = base().with_client_cert_pem(server_only.into_bytes(), key.clone());
        assert!(check_node_kubeconfig(&serving, "n1").is_err());
        // File-backed `client-certificate` / `client-key` (bounded read).
        let dir = scratch("node-kubeconfig");
        let (cert_file, key_file) = (dir.join("node.crt"), dir.join("node.key"));
        std::fs::write(&cert_file, &cert).unwrap();
        std::fs::write(&key_file, &key).unwrap();
        let files = base().with_client_cert_files(&cert_file, &key_file, Duration::from_secs(1));
        assert_eq!(
            check_node_kubeconfig(&files, "n1").unwrap().serial_hex,
            info.serial_hex
        );
        let huge = dir.join("huge.crt");
        let too_big = usize::try_from(MAX_CERT_FILE_BYTES).unwrap() + 1;
        std::fs::write(&huge, vec![b'A'; too_big]).unwrap();
        let huge = base().with_client_cert_files(&huge, &key_file, Duration::from_secs(1));
        let e = check_node_kubeconfig(&huge, "n1").unwrap_err().to_string();
        assert!(e.contains("exceeds"), "{e}");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R1 P1 (Rule 2): the node-identity check is re-run by the
    /// transport on EVERY certificate reload, not only at startup. A
    /// `--kubeconfig` whose `client-certificate` file is rotated to an admin
    /// (`system:masters`) pair, another node's pair or an expired pair is
    /// refused before a TLS pool is built with it: the request fails closed
    /// (nothing is sent), and a valid rotation for this node is accepted.
    #[tokio::test]
    async fn node_kubeconfig_reload_rejects_rotated_admin_or_foreign_cert() {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let sign = |cn: &str, org: &str| {
            let g = generate_node_client_csr("n1").unwrap();
            let spec = rk_authn::LeafCertSpec::client(cn, vec![org.to_owned()]);
            let cert = ca
                .sign_public_key(&spec, &g.public_key, &rk_authn::SystemClock)
                .unwrap()
                .cert_pem;
            combined_pem(&cert, g.key_pem.as_str())
        };
        let node = sign("system:node:n1", "system:nodes");
        let admin = sign("kubernetes-admin", "system:masters");
        let foreign = sign("system:node:n2", "system:nodes");
        let rotated = sign("system:node:n1", "system:nodes");

        // The validator itself.
        let validate = node_cert_validator("n1");
        assert!(validate(node.as_bytes()).is_ok());
        for (bad, what) in [
            (admin.as_bytes(), "admin"),
            (foreign.as_bytes(), "other node"),
            (b"not a certificate".as_slice(), "garbage"),
            (&[0xff_u8, 0xfe][..], "non-UTF-8"),
        ] {
            assert!(validate(bad).is_err(), "{what} accepted");
        }
        // Outside its validity window (expired / not yet valid): refused.
        let info = check_node_cert_at(node.as_str(), "n1", unix_now()).unwrap();
        for at in [info.not_after + 1, info.not_before - 1] {
            let e = check_node_cert_at(node.as_str(), "n1", at).unwrap_err();
            assert!(e.to_string().contains("not valid now"), "{e}");
        }

        // Wired through the transport: initial load and every reload.
        let dir = scratch("node-cert-reload");
        let path = dir.join("node.pem");
        let install = |pem: &str| {
            let staged = dir.join("node.pem.new");
            std::fs::write(&staged, pem).unwrap();
            std::fs::rename(&staged, &path).unwrap();
        };
        // Nothing listens here: a request that gets past the credential
        // check fails with a transport error instead.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = || {
            RemoteClientConfig::new(format!("https://127.0.0.1:{port}"))
                .unwrap()
                .with_ca_pem(ca.cert_pem().as_bytes().to_vec())
                .with_client_cert_files(&path, &path, Duration::ZERO)
                .with_client_cert_validator(node_cert_validator("n1"))
        };
        install(admin.as_str());
        let e = RemoteClient::from_config(cfg()).unwrap_err().to_string();
        assert!(e.contains("rejected by validator"), "{e}");
        install(node.as_str());
        let client = RemoteClient::from_config(cfg()).unwrap();
        let ctx = RequestContext::new(Identity::node("n1").unwrap());
        let target = rk_client_api::ObjectRef::new(
            rk_client_api::GroupVersionResource::new("", "v1", "nodes"),
            NamespaceScope::cluster(),
            "n1",
        );
        let get = || async { client.get(&ctx, &target, &GetOptions::default()).await };
        let refused = |e: &str| e.contains("refusing rotated client certificate");
        let e = get().await.unwrap_err().to_string();
        assert!(!refused(&e), "valid credential refused: {e}");
        for bad in [admin.as_str(), foreign.as_str()] {
            install(bad);
            let e = get().await.unwrap_err().to_string();
            assert!(refused(&e), "rotated foreign credential not refused: {e}");
        }
        install(rotated.as_str());
        let e = get().await.unwrap_err().to_string();
        assert!(!refused(&e), "valid rotation refused: {e}");
        drop(std::fs::remove_dir_all(&dir));
    }

    #[cfg(unix)]
    #[test]
    fn agent_rt_opens_durable_checkpoints_and_starts_fail_closed() {
        use rk_kubelet::runtime::PodRuntime as _;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("rk-agent-rt-cap-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        let sock = root.join("missing-rt.sock");

        let mut cfg = AgentConfig::new(
            BootstrapSource::Kubeconfig(root.join("boot.yaml")),
            "worker-1",
        );
        cfg.data_dir = root.clone();
        let kubelet_root = root.join("kubelet");
        let (cp, rt) = init_agent_rt(&cfg, &kubelet_root, &sock).unwrap();
        assert!(kubelet_root.join("checkpoints").is_dir());
        cp.store("allocated_pods_state", b"v1\n").unwrap();
        assert!(
            kubelet_root
                .join("checkpoints/allocated_pods_state")
                .is_file()
        );
        // Before `rustkube-rt` reports `--isolation full` via `Version`,
        // resource_update stays fail-closed (`false`).
        assert!(!rt.supports_resource_update());
        drop(std::fs::remove_dir_all(&root));
    }

    #[cfg(unix)]
    #[test]
    fn agent_rt_precreates_kubelet_csi_dirs_idempotently() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("rk-agent-rt-kdirs-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        let sock = root.join("missing-rt.sock");
        let mut cfg = AgentConfig::new(
            BootstrapSource::Kubeconfig(root.join("boot.yaml")),
            "worker-1",
        );
        cfg.data_dir = root.clone();
        let kubelet_root = root.join("kubelet");

        // Fresh boot: standard kubelet CSI hostPath mount roots must exist.
        let (_cp, _rt) = init_agent_rt(&cfg, &kubelet_root, &sock).unwrap();
        for sub in ["pods", "plugins", "plugins_registry"] {
            assert!(
                kubelet_root.join(sub).is_dir(),
                "init_agent_rt must pre-create kubelet/{sub} for CSI hostPath type: Directory mounts"
            );
        }

        // Restart over existing data: volume/plugin contents remain untouched.
        let sentinels = [
            (
                kubelet_root.join("pods/existing-pod/volumes/marker"),
                b"pod-vol-data".as_slice(),
            ),
            (
                kubelet_root.join("plugins/existing-driver/marker"),
                b"plugin-data".as_slice(),
            ),
            (
                kubelet_root.join("plugins_registry/marker"),
                b"registry-data".as_slice(),
            ),
        ];
        for (path, bytes) in &sentinels {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let (_cp2, _rt2) = init_agent_rt(&cfg, &kubelet_root, &sock).unwrap();
        for (path, bytes) in &sentinels {
            assert_eq!(
                std::fs::read(path).unwrap(),
                *bytes,
                "restart must not alter existing file {}",
                path.display()
            );
        }
        drop(std::fs::remove_dir_all(&root));
    }

    #[test]
    fn agent_installs_eviction_stats_provider() {
        use rk_kubelet::eviction::{EvictionConfig, EvictionManager, Signal};
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("rk-agent-evict-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        std::fs::create_dir_all(root.join("kubelet/pods/u1/volumes/v")).unwrap();
        std::fs::create_dir_all(root.join("images")).unwrap();
        std::fs::write(root.join("kubelet/pods/u1/volumes/v/f"), vec![1u8; 4096]).unwrap();
        let mut cfg = AgentConfig::new(
            BootstrapSource::Kubeconfig(root.join("bootstrap.kubeconfig")),
            "worker-1",
        );
        cfg.data_dir = root.clone();
        let mut kcfg = KubeletConfig::new("worker-1");
        kcfg.root_dir = root.join("kubelet");
        kcfg.log_root = root.join("logs");
        let mgr = EvictionManager::new(EvictionConfig::default());
        install_agent_eviction_provider(&cfg, &kcfg, &mgr, false);
        let prov = mgr.provider().expect("agent eviction provider installed");
        let summary = prov.summary().expect("summary");
        assert!(summary.observations.contains_key(&Signal::MemoryAvailable));
        assert!(summary.observations.contains_key(&Signal::NodeFsAvailable));
        assert!(summary.observations.contains_key(&Signal::ImageFsAvailable));
        let mut pod = rk_api_core::core_v1::Pod::default();
        pod.metadata.uid = "u1".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.name = "p".to_owned();
        let u = prov.pod_usage(&pod).expect("pod disk usage");
        assert!(u.disk_bytes.unwrap_or(0) >= 4096);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// RC16FC-07: the agent's proxy stop path ([`finish_proxy_run`], run on
    /// every proxy exit) issues nothing: the programmed table stays exactly
    /// as last reconciled — also when the run loop failed, whose error is
    /// still reported — a requested cancellation is no error, and a refused
    /// foreign same-named table is never touched.
    #[test]
    fn finish_proxy_run_keeps_the_owned_table() {
        use rk_proxy::ProxyError;
        use rk_proxy::rk_proxy_model::ProxyConfig;
        use rk_proxy::rk_proxy_nft::{NFPROTO_INET, OWNER_MARKER_PREFIX, ProxyNftApplier};

        let table = "rustkube_proxy";
        let backend = Arc::new(FakeNftBackend::new());
        let applier = || {
            ProxyNftApplier::with_proxy_config(
                Arc::clone(&backend),
                table,
                &ProxyConfig::for_node("n1"),
            )
            .unwrap()
        };
        let outcome = |applier, result| ProxyRunOutcome { applier, result };

        // Clean stop, the requested cancellation, a failed run loop or a
        // lost applier: nothing issued, table kept as programmed.
        let mut a = applier();
        a.bootstrap().unwrap();
        let (before, n) = (backend.state_snapshot(), backend.batch_count());
        assert!(
            before
                .tables
                .contains_key(&(NFPROTO_INET, table.to_owned()))
        );
        finish_proxy_run(outcome(Some(a), Ok(()))).unwrap();
        let cancelled = Err(ProxyError::new(ProxyErrorKind::Cancelled, "stop"));
        finish_proxy_run(outcome(Some(applier()), cancelled)).unwrap();
        let failed = Err(ProxyError::new(ProxyErrorKind::Dataplane, "boom"));
        let e = finish_proxy_run(outcome(Some(applier()), failed)).unwrap_err();
        assert!(e.to_string().contains("boom"), "{e}");
        finish_proxy_run::<Arc<FakeNftBackend>>(outcome(None, Ok(()))).unwrap();
        assert_eq!(backend.batch_count(), n, "a stop issues no batch");
        assert_eq!(backend.state_snapshot(), before, "table kept");

        // A foreign same-named table: refused, and untouched by the stop.
        let foreign = format!("{OWNER_MARKER_PREFIX}another-cluster").into_bytes();
        backend.seed_foreign_table(NFPROTO_INET, table, Some(foreign));
        let before = backend.state_snapshot();
        let mut a = applier();
        let refused = a.bootstrap().unwrap_err().to_string();
        assert!(
            refused.contains("refuse foreign nftables table"),
            "{refused}"
        );
        let failed = Err(ProxyError::new(ProxyErrorKind::Dataplane, refused));
        let e = finish_proxy_run(outcome(Some(a), failed)).unwrap_err();
        assert!(e.to_string().contains("refuse foreign"), "{e}");
        assert_eq!(backend.state_snapshot(), before, "foreign table untouched");
    }

    /// The bridge checks a PV again before both stage and publish. Give it
    /// the real API objects and a worker's own client, so the node authorizer
    /// and ownership-handoff check run on both operations.
    struct WorkerClaim {
        server: rustkube_server_single::ServerHandle<rustkube_server_single::ServerStore>,
        client: RemoteClient,
        plan: Vec<rk_kubelet::volumes::VolumePlan>,
        uid: String,
    }

    impl WorkerClaim {
        async fn create(data: &Path, path: &Path) -> Self {
            use rk_api_core::core_v1 as v1;
            use rk_api_meta::{Format, Quantity};
            use rk_kubelet::api::Typed;
            use rk_kubelet::volumes::{ClaimSource, VolumeKind, VolumePlan};
            use rustkube_server_single::{
                AgentJoin, ControlPlaneServer, ServerConfig, StorageMode,
            };

            let mut cfg = ServerConfig::for_tests(data.join("control"));
            cfg.storage = StorageMode::Ephemeral;
            cfg.disable_agent = true;
            cfg.enable_controllers = true;
            cfg.agent_join = Some(AgentJoin::default());
            let server = Box::pin(ControlPlaneServer::start(cfg))
                .await
                .expect("server");
            let admin =
                RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).expect("admin");
            let ctx = RequestContext::new(Identity::default());
            let opts = CreateOptions::default();
            let mut node = v1::Node::default();
            node.metadata.name = "worker-1".to_owned();
            Box::pin(admin.create_typed(&ctx, &Typed(node), &opts))
                .await
                .expect("worker Node");

            let capacity = BTreeMap::from([(
                "storage".to_owned(),
                Quantity::new(16 << 20, Format::BinarySI),
            )]);
            let mut pvc = v1::PersistentVolumeClaim::default();
            pvc.metadata.namespace = "default".to_owned();
            pvc.metadata.name = "data".to_owned();
            pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            pvc.spec.volume_name = "pvc-0a1b".to_owned();
            pvc.spec.storage_class_name = Some("local-path".to_owned());
            pvc.spec.resources.requests = Some(capacity.clone());
            let pvc = Box::pin(admin.create_typed(&ctx, &Typed(pvc), &opts))
                .await
                .expect("PVC")
                .0;

            let mut pv = v1::PersistentVolume::default();
            pv.metadata.name.clone_from(&pvc.spec.volume_name);
            pv.metadata.annotations = Some(BTreeMap::from([
                (
                    "pv.kubernetes.io/provisioned-by".to_owned(),
                    "rancher.io/local-path".to_owned(),
                ),
                (
                    "local.csi.rustkube.io/ownership-handoff".to_owned(),
                    "true".to_owned(),
                ),
            ]));
            pv.spec.storage_class_name = "local-path".to_owned();
            pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
            pv.spec.access_modes = pvc.spec.access_modes;
            pv.spec.capacity = Some(capacity);
            pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
                api_version: "v1".to_owned(),
                kind: "PersistentVolumeClaim".to_owned(),
                namespace: pvc.metadata.namespace,
                name: pvc.metadata.name,
                uid: pvc.metadata.uid,
                ..v1::ObjectReference::default()
            }));
            pv.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
                path: path.display().to_string(),
                type_: Some("DirectoryOrCreate".to_owned()),
            }));
            Box::pin(admin.create_typed(&ctx, &Typed(pv), &opts))
                .await
                .expect("PV");
            let pod = Box::pin(admin.create_typed(&ctx, &Typed(Self::consumer()), &opts))
                .await
                .expect("consumer");
            let cert = server
                .pki()
                .issue_client_cert("system:node:worker-1", vec!["system:nodes".to_owned()])
                .expect("worker certificate");
            let client = RemoteClient::from_config(
                RemoteClientConfig::new(server.server_url().to_owned())
                    .expect("server URL")
                    .with_ca_pem(server.pki().ca_cert_pem().as_bytes().to_vec())
                    .with_client_cert_pem(cert.cert_pem.clone(), cert.key_pem.as_bytes().to_vec()),
            )
            .expect("worker client");
            // Only a Bound claim whose PV names it back by UID grants the
            // assigned worker access. Wait for the real binder and use the
            // worker's view of the volume for the kubelet plan.
            let pv = Box::pin(Self::assigned_volume(&client, &ctx)).await;
            let ClaimSource::Csi(csi) = rk_kubelet::volumes::claim_source(&pv.metadata.name, &pv)
            else {
                panic!("the adopted PV must yield a CSI plan");
            };
            let plan = vec![VolumePlan {
                name: "data".to_owned(),
                kind: VolumeKind::Csi(csi),
            }];
            Self {
                server,
                client,
                plan,
                uid: pod.0.metadata.uid,
            }
        }

        async fn assigned_volume(
            client: &RemoteClient,
            ctx: &RequestContext,
        ) -> rk_api_core::PersistentVolume {
            tokio::time::timeout(Duration::from_secs(20), async {
                let mut tick = tokio::time::interval(Duration::from_millis(50));
                loop {
                    tick.tick().await;
                    let result = client
                        .get_typed::<rk_kubelet::api::PvObj>(
                            ctx,
                            NamespaceScope::Cluster,
                            "pvc-0a1b",
                            &GetOptions::default(),
                        )
                        .await;
                    if !result
                        .as_ref()
                        .is_err_and(rk_client_api::ClientError::is_forbidden)
                    {
                        return result.expect("read assigned PV").0;
                    }
                }
            })
            .await
            .expect("worker can read its bound PV")
        }

        fn consumer() -> rk_api_core::Pod {
            use rk_api_core::core_v1 as v1;
            let mut pod = v1::Pod::default();
            pod.metadata.namespace = "default".to_owned();
            pod.metadata.name = "consumer".to_owned();
            pod.spec.node_name = "worker-1".to_owned();
            pod.spec.automount_service_account_token = Some(false);
            pod.spec.containers = Some(vec![v1::Container {
                name: "app".to_owned(),
                image: "example.invalid/test:1".to_owned(),
                volume_mounts: vec![v1::VolumeMount {
                    name: "data".to_owned(),
                    mount_path: "/data".to_owned(),
                    ..v1::VolumeMount::default()
                }],
                ..v1::Container::default()
            }]);
            pod.spec.volumes = vec![v1::Volume {
                name: "data".to_owned(),
                volume_source: v1::VolumeSource {
                    persistent_volume_claim: Some(Box::new(
                        v1::PersistentVolumeClaimVolumeSource {
                            claim_name: "data".to_owned(),
                            read_only: false,
                        },
                    )),
                    ..v1::VolumeSource::default()
                },
            }];
            pod
        }
    }

    /// RC16FA-09 / RC16FC-01: the joined worker's real volume manager
    /// ([`agent_volume_manager`], what [`AgentKubelet::build`] installs) has
    /// the server's CSI volume host. A Retain `rancher.io/local-path`
    /// hostPath PV with its ownership handoff (converted by the kubelet's own
    /// `claim_source`) is published in place from the adopted K3s root (same
    /// inode, data intact); without `--adopt-k3s-local-path` that root keeps
    /// CSI volumes held with the reason, never set up as a host path;
    /// `--no-local-csi` holds built-in volumes. A restart on the same data dir
    /// that would abandon a live writable publication is refused before
    /// start (RC16FA-09-B), by both routes on which no driver would serve
    /// it: `--no-local-csi` (the preflight), and a CSI host that cannot
    /// start (its plugin registry is a regular file: the volume manager
    /// fails instead of holding volumes as `UnavailableCsi`); after teardown
    /// both start. Before, every CSI plan on a worker failed "none is
    /// configured", and a driverless restart forgot the publication.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::unreachable, clippy::too_many_lines)]
    async fn joined_worker_volume_manager_publishes_adopted_local_path_volumes() {
        use std::os::unix::fs::MetadataExt as _;

        use rk_kubelet::volumes::VolumeManager;

        let tmp = tempfile::tempdir().expect("tmp");
        let k3s = tmp.path().join("k3s-storage");
        let vol = k3s.join("pvc-0a1b_default_data");
        std::fs::create_dir_all(&vol).expect("k3s volume");
        std::fs::write(vol.join("payload"), b"rc16fa09").expect("payload");
        let WorkerClaim {
            server,
            client,
            plan,
            uid,
        } = Box::pin(WorkerClaim::create(tmp.path(), &vol)).await;
        let cfg_for = |name: &str, adopt: bool, local_csi: bool| {
            let mut cfg = AgentConfig::new(
                BootstrapSource::NodeKubeconfig(PathBuf::from("/nonexistent")),
                "worker-1",
            );
            cfg.data_dir = tmp.path().join(name);
            cfg.k3s_storage_root.clone_from(&k3s);
            cfg.adopt_k3s_local_path = adopt;
            cfg.local_csi = local_csi;
            cfg
        };
        let setup = |cfg: AgentConfig| {
            let mgr = Arc::new(
                agent_volume_manager(&cfg, &cfg.data_dir.join("kubelet"), &client)
                    .expect("no recorded publication blocks this volume manager"),
            );
            let plan = plan.clone();
            let uid = uid.clone();
            async move {
                let has_csi = mgr.has_csi();
                let m = Arc::clone(&mgr);
                let res = tokio::task::spawn_blocking(move || m.setup(&uid, &plan))
                    .await
                    .expect("join");
                (has_csi, mgr, res)
            }
        };

        // Adopted: published in place.
        let (has_csi, mgr, res) = setup(cfg_for("adopt", true, true)).await;
        assert!(has_csi);
        let vols = res.expect("the adopted volume is published on the worker");
        let path = vols.paths.get("data").cloned().expect("path");
        let ino = |p: &Path| {
            let m = std::fs::metadata(p).expect("stat");
            (m.dev(), m.ino())
        };
        assert_eq!(ino(&path), ino(&vol), "same directory, no copy");
        assert_eq!(
            std::fs::read(path.join("payload")).expect("read"),
            b"rc16fa09"
        );

        // RC16FA-09-B: restarting on the same data dir while that writable
        // publication is live: without the adoption opt-in the worker would
        // forget it (driver unavailable, nothing in use), so its start is
        // refused before any runtime or kubelet, with drain and recovery
        // steps; with the opt-in (the root stays enabled) it may start.
        let restart = |adopt: bool, rt: bool| {
            let mut cfg = cfg_for("adopt", adopt, true);
            if rt {
                cfg.runtime = AgentRuntime::Rt {
                    socket: PathBuf::from("/nonexistent/rt.sock"),
                    cni_conf_dir: PathBuf::from("/nonexistent/cni"),
                    cni_bin_dir: PathBuf::from("/nonexistent/bin"),
                    cgroup_parent: PathBuf::from("/nonexistent/cg"),
                };
            }
            agent_csi_preflight(&cfg)
        };
        let blocked = restart(false, true)
            .expect_err("a restart without the opt-in would abandon the publication")
            .to_string();
        for needle in [
            "startup blocked",
            "pvc-0a1b",
            "drain",
            "csi-clear-stale-publication",
        ] {
            assert!(blocked.contains(needle), "missing {needle:?}: {blocked}");
        }
        restart(true, true).expect("the adopted root stays enabled");
        restart(false, false).expect("a fake runtime opens no driver");
        // Route 1, `--no-local-csi`: no driver at all, so every local root
        // counts as disabled.
        let no_csi = || {
            let mut cfg = cfg_for("adopt", true, false);
            cfg.runtime = AgentRuntime::Rt {
                socket: PathBuf::from("/nonexistent/rt.sock"),
                cni_conf_dir: PathBuf::from("/nonexistent/cni"),
                cni_bin_dir: PathBuf::from("/nonexistent/bin"),
                cgroup_parent: PathBuf::from("/nonexistent/cg"),
            };
            agent_csi_preflight(&cfg)
        };
        let blocked = no_csi()
            .expect_err("--no-local-csi would abandon the publication")
            .to_string();
        for needle in [
            "startup blocked",
            "--no-local-csi",
            "pvc-0a1b",
            "drain",
            "csi-clear-stale-publication",
        ] {
            assert!(blocked.contains(needle), "missing {needle:?}: {blocked}");
        }
        // Route 2, the CSI host cannot start (plugins_registry is a regular
        // file): the volume manager refuses instead of `UnavailableCsi`.
        let broken = tmp.path().join("broken-kubelet");
        std::fs::create_dir_all(&broken).expect("kubelet root");
        std::fs::write(broken.join("plugins_registry"), b"not a dir").expect("file");
        let unavailable = || agent_volume_manager(&cfg_for("adopt", true, true), &broken, &client);
        let blocked = unavailable()
            .map(drop)
            .expect_err("an unavailable CSI host would abandon the publication")
            .to_string();
        for needle in [
            "startup blocked",
            "the node CSI host failed to start",
            "plugins_registry",
            "pvc-0a1b",
            "csi-clear-stale-publication",
        ] {
            assert!(blocked.contains(needle), "missing {needle:?}: {blocked}");
        }
        let m = Arc::clone(&mgr);
        let pod = uid.clone();
        tokio::task::spawn_blocking(move || m.teardown(&pod))
            .await
            .expect("join")
            .expect("teardown");
        until_released(&*mgr, &tmp.path().join("adopt")).await;
        restart(false, true).expect("nothing left to abandon after teardown");
        no_csi().expect("--no-local-csi starts after teardown");
        let held = unavailable().expect("CSI volumes held once nothing is recorded");
        assert!(held.has_csi(), "an UnavailableCsi host holds CSI volumes");
        assert_eq!(
            std::fs::read(vol.join("payload")).expect("kept"),
            b"rc16fa09"
        );

        // K3s root present with `--adopt-k3s-local-path=false` (RC16FA-09-A:
        // parsed, not just defaulted): held with the reason, the root never
        // scanned (no driver state was even created).
        let parsed_cfg = |extra: &[&str]| {
            let mut a = vec!["--kubeconfig", "/k", "--node-name", "worker-1"];
            a.extend_from_slice(extra);
            match parse_args(&args(&a)).expect("parse") {
                AgentCommand::Run(cfg) => *cfg,
                other => unreachable!("unexpected parse result: {other:?}"),
            }
        };
        let mut held = parsed_cfg(&["--adopt-k3s-local-path=false"]);
        held.data_dir = tmp.path().join("held");
        held.k3s_storage_root.clone_from(&k3s);
        let (has_csi, _, res) = setup(held).await;
        assert!(has_csi);
        let e = res.expect_err("published with --adopt-k3s-local-path=false");
        assert!(
            e.to_string().contains("K3s local-path storage exists"),
            "{e}"
        );
        assert!(
            !tmp.path().join("held").join("csi-local").exists(),
            "the K3s root was never scanned"
        );

        // --no-local-csi: the built-in driver is off (its volumes fail
        // with the reason), the external-driver stack still runs (F-321
        // A2-1).
        let (has_csi, _, res) = setup(cfg_for("off", true, false)).await;
        assert!(has_csi, "external CSI drivers keep a host");
        let e = res.expect_err("built-in volume without the built-in driver");
        assert!(e.to_string().contains("disabled (--no-local-csi)"), "{e}");
        assert_eq!(
            std::fs::read(vol.join("payload")).expect("kept"),
            b"rc16fa09"
        );

        Box::pin(server.shutdown()).await.expect("server shutdown");
        assert!(USAGE.contains("--adopt-k3s-local-path") && USAGE.contains("--no-local-csi"));
    }

    /// F-321 A2-1 x RC16FA-09-B (the r10e restack's merge of the two in
    /// [`agent_volume_manager`]), on the combined code: (1) with
    /// `--no-local-csi`, and with a built-in driver that failed to open (the
    /// K3s root without `--adopt-k3s-local-path`) on a node with nothing
    /// recorded, the external-driver stack still runs: the plugin watcher
    /// handshakes a plugin registered under `plugins_registry`, as on the
    /// upstream kubelet; (2) a built-in driver that failed to open while
    /// `<data-dir>/csi-local/state` records a publication refuses the start
    /// with drain and recovery steps (nothing could unpublish it); after
    /// teardown the same start runs the external stack again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::unreachable, clippy::too_many_lines)]
    async fn builtin_driver_off_keeps_external_drivers_but_never_abandons_publications() {
        use rk_csi_node::csi::NODE_GET_INFO;
        use rk_csi_node::mock::{MockCsiConfig, MockCsiDriver, MockRegistrar};
        use rk_kubelet::volumes::VolumeManager;

        const EXT: &str = "x.csi.example.com";
        let tmp = tempfile::tempdir().expect("tmp");
        let k3s = tmp.path().join("k3s-storage");
        let vol = k3s.join("pvc-0a1b_default_data");
        std::fs::create_dir_all(&vol).expect("k3s volume");
        std::fs::write(vol.join("payload"), b"f321").expect("payload");
        let WorkerClaim {
            server,
            client,
            plan,
            uid,
        } = Box::pin(WorkerClaim::create(tmp.path(), &vol)).await;
        let cfg_for = |name: &str, adopt: bool, local_csi: bool| {
            let mut cfg = AgentConfig::new(
                BootstrapSource::NodeKubeconfig(PathBuf::from("/nonexistent")),
                "worker-1",
            );
            cfg.data_dir = tmp.path().join(name);
            cfg.k3s_storage_root.clone_from(&k3s);
            cfg.adopt_k3s_local_path = adopt;
            cfg.local_csi = local_csi;
            cfg
        };
        // (1) The watcher of this volume manager reaches an external plugin
        // registered after it started (registrar `GetInfo`, then the
        // driver's `NodeGetInfo`). The registry directory is created here so
        // a manager without the external stack fails on the handshake, not
        // on the socket path.
        let external_stack_runs = |cfg: AgentConfig, key: &str, tag: &'static str| {
            let kubelet_root = cfg.data_dir.join("kubelet");
            let mgr = agent_volume_manager(&cfg, &kubelet_root, &client)
                .unwrap_or_else(|e| unreachable!("{tag}: nothing recorded blocks it: {e}"));
            let reg_dir = rustkube_server_single::csi::plugins_registry_dir(&kubelet_root);
            let drv_dir = kubelet_root.join("plugins").join(format!("drv-{key}"));
            async move {
                std::fs::create_dir_all(&reg_dir).expect("registry dir");
                std::fs::create_dir_all(&drv_dir).expect("driver dir");
                let endpoint = drv_dir.join("csi.sock");
                let driver = MockCsiDriver::new(MockCsiConfig::new(EXT));
                let _csi = driver.serve(&endpoint).expect("serve driver");
                let registrar = MockRegistrar::csi(EXT, &endpoint);
                let _reg = registrar
                    .serve(&reg_dir.join(format!("{EXT}-reg.sock")))
                    .expect("serve registrar");
                let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
                while registrar.get_info_calls() == 0 || driver.call_count(NODE_GET_INFO) == 0 {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "[F-321-A2-1] {tag}: the external-driver watcher never reached the \
                         plugin (registrar GetInfo {}, NodeGetInfo {})",
                        registrar.get_info_calls(),
                        driver.call_count(NODE_GET_INFO)
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let status = registrar
                    .wait_for_status(Duration::from_secs(20))
                    .await
                    .expect("registration status");
                assert!(status.plugin_registered, "{tag}: {status:?}");
                drop(mgr);
            }
        };
        Box::pin(external_stack_runs(
            cfg_for("nocsi", true, false),
            "a",
            "--no-local-csi",
        ))
        .await;
        Box::pin(external_stack_runs(
            cfg_for("failed", false, true),
            "b",
            "failed built-in driver",
        ))
        .await;

        // (2) Publish an adopted volume, then start on that data dir with the
        // built-in driver failing to open (no opt-in, K3s root present).
        let adopt = cfg_for("pub", true, true);
        let mgr = Arc::new(
            agent_volume_manager(&adopt, &adopt.data_dir.join("kubelet"), &client)
                .expect("a fresh node starts"),
        );
        let m = Arc::clone(&mgr);
        let pod = uid.clone();
        tokio::task::spawn_blocking(move || m.setup(&pod, &plan))
            .await
            .expect("join")
            .expect("the adopted volume is published");
        let failed = cfg_for("pub", false, true);
        let blocked = agent_volume_manager(&failed, &failed.data_dir.join("kubelet"), &client)
            .map(drop)
            .expect_err(
                "[RC16FA-09-B] a failed built-in driver must not abandon the recorded publication",
            )
            .to_string();
        for needle in [
            "startup blocked",
            "the built-in CSI driver failed to open",
            "K3s local-path storage exists",
            "pvc-0a1b",
            "drain",
            "csi-clear-stale-publication",
        ] {
            assert!(blocked.contains(needle), "missing {needle:?}: {blocked}");
        }
        let m = Arc::clone(&mgr);
        tokio::task::spawn_blocking(move || m.teardown(&uid))
            .await
            .expect("join")
            .expect("teardown");
        until_released(&*mgr, &failed.data_dir).await;
        drop(mgr);
        Box::pin(external_stack_runs(
            failed,
            "c",
            "failed built-in driver after teardown",
        ))
        .await;
        assert_eq!(std::fs::read(vol.join("payload")).expect("kept"), b"f321");
        Box::pin(server.shutdown()).await.expect("server shutdown");
    }

    /// RC16FA-09-A: `--no-local-csi` and `--adopt-k3s-local-path` take the
    /// server's strict booleans on both bootstrap paths (static kubeconfig
    /// and token enrolment): bare and `=true` are on, `=false` is off, and a
    /// malformed value is a usage error. Before, any inline value (`=false`
    /// included) turned the switch on.
    #[test]
    #[allow(clippy::unreachable)]
    fn local_csi_switches_are_strict_booleans_on_both_bootstrap_paths() {
        let bases: [&[&str]; 2] = [
            &["--kubeconfig", "/k", "--node-name", "w"],
            &[
                "--server",
                "https://127.0.0.1:6443",
                "--ca-cert",
                "/ca",
                "--bootstrap-token",
                "a.b",
                "--node-name",
                "w",
            ],
        ];
        for base in bases {
            let parsed = |extra: &[&str]| {
                let mut a = base.to_vec();
                a.extend_from_slice(extra);
                parse_args(&args(&a)).map(|c| match c {
                    AgentCommand::Run(cfg) => (cfg.local_csi, cfg.adopt_k3s_local_path),
                    other => unreachable!("unexpected parse result: {other:?}"),
                })
            };
            for (extra, want) in [
                (&[][..], (true, false)),
                (&["--no-local-csi"][..], (false, false)),
                (&["--no-local-csi=true"][..], (false, false)),
                (&["--no-local-csi=false"][..], (true, false)),
                (&["--adopt-k3s-local-path"][..], (true, true)),
                (&["--adopt-k3s-local-path=true"][..], (true, true)),
                (&["--adopt-k3s-local-path=false"][..], (true, false)),
            ] {
                assert_eq!(parsed(extra), Ok(want), "{base:?} {extra:?}");
            }
            for bad in [
                "--no-local-csi=yes",
                "--adopt-k3s-local-path=1",
                "--adopt-k3s-local-path=",
            ] {
                let e = parsed(&[bad]).expect_err(bad);
                assert!(
                    e.contains("invalid value") && e.contains("=false"),
                    "{bad}: {e}"
                );
            }
        }
    }
}
