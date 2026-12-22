//! Zero-dependency CLI parser for `rustkube-server-single server --single-node`
//! (and multicall `rustkube server --single-node`), the HA voter mode
//! `server --ha-voter` and the `ha-pki` peer-certificate generator.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::agent_join::{AgentJoin, JoinFlags};
use crate::config::{
    AuthorizationMode, DEFAULT_DATA_DIR, DEFAULT_RUNTIME_SOCKET, HaClusterConfig, Ipv4Cidr,
    ManagedRuntime, MemoryProfile, RuntimeMode, ServerConfig, StorageMode, WalSync, WalTuning,
};
use crate::error::{ErrorCode, ServerError, err_config};
use crate::ha_voter::{
    DEFAULT_HA_WAL_SLOTS, DEFAULT_RAFT_DNS_SUFFIX, HaVoterConfig, parse_initial_cluster,
};
use crate::store::{
    DEFAULT_LOCAL_KMS_KEY_ID, DEFAULT_LOCAL_KMS_PROVIDER, DEFAULT_SOCKET_KMS_PROVIDER, KmsConfig,
    parse_kms_config_file,
};
use crate::store_repair::StoreDeleteKeyConfig;

/// Parsed CLI command.
#[derive(Clone, Debug)]
pub enum Command {
    /// Run `server --single-node`.
    RunSingleNode(Box<ServerConfig>),
    /// `server <normal flags> --reseal-encryption-marker`: re-seal the durable
    /// cluster KMS canary under the current KMS write key, then exit without
    /// serving (`crate::reseal`).
    ResealEncryptionMarker(Box<ServerConfig>),
    /// Run `server --ha-voter`: one voter of a multi-voter `rk-raft-store-ha` cluster.
    RunHaVoter(Box<HaVoterConfig>),
    /// `ha-pki --out <DIR> --voters <IDS>`: mint the cluster's peer mTLS and shared cluster PKI.
    HaPki {
        /// Output directory (created `0700`).
        out: PathBuf,
        /// Voter IDs to mint leaves for.
        voters: Vec<u64>,
        /// SAN suffix (`node-<id>.<suffix>`).
        dns_suffix: String,
        /// Extra DNS/IP SANs for the shared `apiserver.crt`.
        extra_sans: Vec<String>,
    },
    /// Run offline `store delete-key --data-dir <PATH> [--dry-run] <KEY>`.
    StoreDeleteKey(Box<StoreDeleteKeyConfig>),
    /// `preflight [--data-dir <PATH>] [--adopt-k3s-local-path] [--no-local-csi]`:
    /// read-only offline upgrade preflight that runs the CSI adoption fence,
    /// prints every outstanding adopted publication, and exits non-zero while
    /// any remain.
    Preflight(Box<ServerConfig>),
    /// `csi-clear-stale-publication --data-dir <PATH> --volume <ID> --target <PATH> --confirm-consumers-stopped`:
    /// offline recovery clearing ONE named stale publication record while the
    /// server is stopped, preserving all other records and source data.
    CsiClearStalePublication {
        /// Server data directory (`<data-dir>/csi-local/state/publications.json`).
        data_dir: PathBuf,
        /// Volume id (`PublicationRecord::volume_id`).
        volume_id: String,
        /// Exact target path (`PublicationRecord::target`).
        target: PathBuf,
        /// Explicit operator confirmation that all consumers are stopped across
        /// every mount namespace.
        confirm_consumers_stopped: bool,
    },
    /// Print usage text and exit 0.
    Help,
    /// Print version string and exit 0.
    Version,
}

/// Quick-start lines printed above [`USAGE`] by `--help`.
pub const QUICKSTART: &str = "\
Quick start:
  sudo rustkube server                 one machine: API, controllers, kubelet and runtime
  rustkube server                      without root: control plane only, no node on this
                                       host (state under ~/.local/share/rustkube)
  rustkube server --no-agent           control plane only (no kubelet / pods on this host)
  rustkube server --fake-runtime       try the API without root (pods never really run)
  then run the `next:` line it prints once ready
Common: --data-dir, --node-name, --node-ip, --pod-cidr, --disable <LIST>, --error-format json

";

/// Usage summary printed for `--help`.
pub const USAGE: &str = "\
Usage: rustkube-server-single server [--single-node] [OPTIONS]
       rustkube-server-single server --disable-agent [OPTIONS]
       rustkube-server-single server --ha-cluster --disable-agent --node-id <ID> --initial-cluster <SPEC> --pki-dir <DIR> [OPTIONS]
       rustkube-server-single server --ha-voter --node-id <ID> --initial-cluster <SPEC> [HA VOTER OPTIONS]
       rustkube-server-single ha-pki --out <DIR> [--voters 1,2,3] [--dns-suffix <SUFFIX>] [--san <HOST|IP>]...
       rustkube-server-single store delete-key --data-dir <PATH> [--dry-run] <KEY>
       rustkube-server-single preflight [--data-dir <PATH>] [--adopt-k3s-local-path] [--no-local-csi]
       rustkube-server-single csi-clear-stale-publication --data-dir <PATH> --volume <ID> --target <PATH> --confirm-consumers-stopped

Offline Store Maintenance:
  store delete-key --data-dir <PATH> [--dry-run] [--wal-segment-mib <N>] [--wal-slots <N>] [--wal-fdatasync] [--allow-volatile-wal] [--] <KEY>
                               Inspect (--dry-run, read-only) or durably delete one raw KV key
                               from a stopped single-node store (refuses while locked or if any
                               expected WAL segment is missing/mismatched)

Options:
  --single-node                Run single-node control plane + kubelet (the default mode)
  --disable-agent              Control-plane only: skip kubelet, runtime, CNI, proxy, and local node
                               (mandatory with --ha-cluster)
  --no-agent                   Same as --disable-agent
  --disable <LIST>             Turn off built-in components, comma-separated / repeatable:
                               agent, proxy, controllers, metrics, metrics-api, csi, aggregation,
                               coredns, default-cni
  --data-dir <PATH>            Data root (default: /var/lib/rustkube as root, else
                               ~/.local/share/rustkube)
  --log-root <PATH>            CRI pod-log root (default: <data-dir>/logs; e.g. /var/log/pods
                               for upstream layout with sibling /var/log/containers symlinks)
  --pod-manifest-path <PATH>   Directory or file of static Pod manifests (default: disabled)
  --pki-dir <PATH>             Shared cluster PKI dir (default: <data-dir>/pki)
  --bind-addr <ADDR:PORT>      HTTPS API listen address (default: 0.0.0.0:6443 on a node with
                               a real runtime so pods reach the API, else 127.0.0.1:6443)
  --advertise-host <HOST>      Host written into admin.kubeconfig server URL
  --metrics-bind-addr <ADDR>   Dedicated HTTPS metrics address (default: 127.0.0.1:10260)
  --no-metrics                 Disable dedicated metrics listener
  --node-name <NAME>           Kubernetes Node name (default: the host name with a real runtime,
                               else rustkube-node)
  --node-ip <IP>               Node InternalIP (default: the default-route address with a real
                               runtime, else 127.0.0.1)
  --kubelet-port <PORT>        Kubelet HTTPS endpoint port on the node IP, serving
                               logs, exec, attach, port-forward and nodes/proxy to
                               the API server (default: 0 = ephemeral; upstream uses 10250)
  --healthz-port <PORT>        Loopback-only (127.0.0.1) kubelet HTTP /healthz port
                               serving GET/HEAD /healthz (default: 0 = disabled;
                               upstream uses 10248)
  --read-only-port <PORT>      Loopback-only (127.0.0.1) restricted kubelet read-only HTTP port
                               serving /metrics/cadvisor, /metrics/resource, /healthz,
                               /stats/summary (default: 0 = disabled; upstream uses 10255)
  --controller-manager-port <PORT>
                               Loopback-only (127.0.0.1) HTTPS controller-manager /metrics port
                               (default: 0 = disabled; upstream uses 10257)
  --scheduler-port <PORT>      Loopback-only (127.0.0.1) HTTPS scheduler /metrics port
                               (default: 0 = disabled; upstream uses 10259)
  --proxy-backend-ca <PATH>    PEM CA bundle that https node-port backends of nodes/proxy
                               may chain to, besides the cluster CA (always verified; https
                               pod/service backends are not verified, as upstream)
  --service-cidr <CIDR[,CIDR]> Service ClusterIP range, single or dual-stack v4,v6 (default: 10.96.0.0/12)
  --service-cluster-ip-range <CIDR[,CIDR]>
                               Alias for --service-cidr (upstream kube-apiserver flag name)
  --service-node-port-range <RANGE>
                               Inclusive Service NodePort range, e.g. 30000-32767 (default: 30000-32767)
  --pod-cidr <CIDR>            Pod network CIDR (default: 10.244.0.0/16); every Node gets its
                               own block of it as spec.podCIDR
  --node-cidr-mask-size <N>    Prefix of each Node's pod CIDR block (default: 24)
  --cluster-dns <IP>           Cluster DNS IP for pod /etc/resolv.conf (default: 10.96.0.10)
  --cluster-domain <DOMAIN>    Cluster DNS domain suffix (default: cluster.local)
  --resolv-conf <PATH>         Host resolv.conf for dnsPolicy=Default (default: /etc/resolv.conf)
  --no-controllers             Disable in-process rk-controller-manager core controllers
  --no-proxy                   Disable in-process rk-proxy nftables service proxy
  --no-coredns                 Do not create the built-in CoreDNS add-on (kube-system/coredns
                               + Service kube-dns at --cluster-dns), e.g. to deploy your own DNS
  --dns-mode <MODE>            Cluster DNS mode: coredns (default) or in-process (zero-alloc
                               rk-dns-wire server fed by shared Service/EndpointSlice informers)
  --in-process-dns-bind <ADDR> UDP/TCP bind address for --dns-mode=in-process (default:
                               <cluster-dns>:53)
  --network-policy <MODE>      NetworkPolicy enforcement: native (default; built-in
                               nftables) or off (the CNI enforces, e.g. Cilium/Calico)
  --lb-mode <MODE>             LoadBalancer Services: off (default; they stay <pending>),
                               l2 (addresses from --lb-pool, answered on the LAN by one
                               node each, moved when it fails) or node-ip (the nodes' own
                               addresses; one Service per port)
  --lb-pool <[NAME=]RANGE[,RANGE]>
                               l2 address pool (repeatable): CIDR, A-B or one IP, unused on
                               the nodes' LAN; pick one with the lb.rustkube.io/address-pool
                               (or metallb.io/address-pool) annotation (unnamed: default)
  --lb-interface <IFACE>       l2: interface answering ARP/NDP (default: the one routing to
                               the first pool)
  --lb-failover-timeout <DUR>  l2: how long a node may go silent before its addresses move
                               (default: 10s; 6s-40s; node leases renew every quarter)
  --lb-avoid-buggy-ips         l2: never hand out IPv4 .0 / .255 addresses
  --proxy-mode <MODE>          rk-proxy dataplane: nftables (default) or hybrid (cgroup
                               socket-LB fast path over nftables; falls back to nftables
                               when BPF is unavailable)
  --proxy-bpf-pin-root <PATH>  Absolute bpffs root for hybrid socket-LB pins (default:
                               /sys/fs/bpf/rustkube-proxy; node dir = <PATH>/<encoded node>)
  --enable-metrics-api         Serve the built-in metrics.k8s.io/v1beta1 (kubectl top) from
                               every node's kubelet (default: on; yields to a metrics-server APIService)
  --no-metrics-api             Do not serve the built-in metrics.k8s.io/v1beta1
  --no-aggregation             Do not serve apiregistration.k8s.io APIServices (no aggregated
                               extension API servers; built-in groups stay served)
  --kubeconfig <PATH>          Admin kubeconfig output path (default: <data-dir>/admin.kubeconfig)
  --ephemeral                  Use volatile in-memory storage instead of durable RaftStore
  --kms-key-file <PATH>        Encrypt Secrets at rest via rk-crypto-kms LocalKms (0600 32B/64-hex KEK)
  --kms-provider-name <NAME>   KMS v2 envelope provider name (default: local-kms / kmsv2)
  --kms-key-id <ID>            KMS KEK key_id for --kms-key-file (default: key-1)
  --kms-socket <PATH>          Encrypt Secrets at rest via external KMS v2 gRPC Unix socket
  --kms-config <PATH>          JSON KMS encryption-at-rest config file (local keyFile/keyId may
                               list decrypt-only `previousKeys` for a KEK rotation)
  --encryption-provider-config <PATH>
                               Upstream apiserver.config.k8s.io/v1 EncryptionConfiguration file
                               (mutually exclusive with --kms-key-file / --kms-socket / --kms-config)
  --reseal-encryption-marker   KMS key rotation: open the store with the same flags, re-seal the
                               cluster KMS canary under the CURRENT KMS write key, then exit
                               without serving (HA: stop every voter, run each once with this)
  --runtime-socket <PATH>      rustkube-rt API socket (default: /run/rustkube/rt.sock); with
                               --spawn-runtime its directory must be a dedicated 0700 dir
  --fake-runtime               Use in-memory fake kubelet runtime (tests/sandboxes)
  --spawn-runtime              Start and own rustkube-anchor + rustkube-rt; the default unless
                               --runtime-socket, --fake-runtime or --cri-endpoint is given
                               (--spawn-runtime=false to use an external runtime). A stop
                               detaches: pods keep running and the next start adopts them
  --stop-runtime-on-exit       With --spawn-runtime: on shutdown tear every pod down and stop
                               the runtime instead of detaching (uninstall / maintenance)
  --runtime-bin-dir <PATH>     Dir of rustkube-anchor/-rt/-launch (default: this binary's dir)
  --rt-cgroup-parent <PATH>    cgroup v2 parent (default: /sys/fs/cgroup/rustkube); with
                               --spawn-runtime the server creates and owns
                               <PATH>/rk-managed-<pid>-<nonce> for its pods; with an external
                               --runtime-socket runtime, that runtime's --cgroup-parent (read
                               by the built-in metrics.k8s.io for container usage)
  --cni-conf-dir <PATH>        CNI network config dir (default: /etc/cni/net.d; when it has no
                               config and ptp, host-local and portmap are installed, the server
                               writes and uses <data-dir>/cni/net.d/10-rustkube.conflist over
                               the Node's spec.podCIDR and, with joined workers, routes each
                               peer Node's podCIDR via its InternalIP: all Nodes on one L2 segment)
  --no-default-cni             Never write that default CNI config
  --cni-bin-dir <PATH>         CNI plugin dir, repeatable (default: /opt/cni/bin, then the
                               distro dirs /usr/libexec/cni and /usr/lib/cni for the default config)
  --pod-network-backend <MODE> How that default pod network reaches other Nodes: host-gw
                               (default; one L2 segment), vxlan (a VXLAN overlay to every Node)
                               or auto (host-gw on-link, VXLAN for Nodes behind a router);
                               with vxlan/auto new pods get the overlay MTU (underlay - 50)
  --vxlan-vni <N>              VXLAN network id of that overlay (default: 1); workers take the
                               backend, VNI and port from the server
  --vxlan-port <PORT>          Its UDP port, open between Nodes (default: 8472); vxlan refuses
                               to start when a vxlan device (K3s flannel.1) holds it on our VNI
  --vxlan-device <NAME>        Its device (default: rk.vxlan)
  --insecure-registry <HOST:PORT>
                               HTTP only for this loopback registry (localhost, 127.0.0.0/8
                               or [::1], explicit port, repeatable). Defaults to HTTPS.
  --allow-absolute-oci-tar-paths[=BOOL]  Strip leading `/` on regular/dir OCI tar paths (default: false).
  --device-plugin-dir <PATH>   Device plugin dir: kubelet.sock is served there while the
                               runtime can create device nodes (default:
                               /var/lib/kubelet/device-plugins; empty: no device plugins).
                               Only the default dir clears pre-existing non-hidden *.sock
                               sockets on start unless --clear-device-plugin-sockets is set.
  --clear-device-plugin-sockets[=BOOL]
                               Opt in to clearing pre-existing non-hidden *.sock sockets on
                               start in a custom dedicated --device-plugin-dir (never use on
                               a shared dir such as /run; default: false).
  --eviction-hard <EXPR>       Hard eviction thresholds, kubelet syntax (default:
                               memory.available<100Mi,nodefs.available<10%,
                               nodefs.inodesFree<5%,imagefs.available<15%,imagefs.inodesFree<5%)
  --eviction-soft <EXPR>       Soft eviction thresholds (need a grace period each)
  --eviction-soft-grace-period <EXPR>
                               Grace periods of the soft thresholds (memory.available=1m30s)
  --eviction-minimum-reclaim <EXPR>
                               Minimum reclaim per signal (memory.available=100Mi)
  --eviction-pressure-transition-period <DURATION>
                               How long a pressure condition outlives its threshold (default: 5m)
  --eviction-max-pod-grace-period <SECS>
                               Max pod grace period for soft-threshold evictions (default: 0)
  --eviction-monitoring-period <DURATION>
                               Eviction housekeeping interval (default: 10s)
  --eviction-psi-accelerate <EXPR>
                               PSI some avg10 % accelerating soft eviction (default: memory=20,io=20)
  --eviction-psi-min <EXPR>    Optional minimum PSI some avg10 % required to evict (default: off)
  --shutdown-grace-period <DUR>
                               Graceful node shutdown: a host shutdown/reboot (systemd-logind)
                               waits up to this long while pods are terminated, critical pods
                               last (default: 30s; 0 = off; off without logind). A server
                               stop, restart or upgrade never triggers it
  --shutdown-grace-period-critical-pods <DUR>
                               The part of it kept for critical pods (default: a third)
  --shutdown-grace-period-by-pod-priority <PRIO=SECS,...>
                               Per-priority budgets instead (e.g. 2000000000=10,0=20)
  --no-local-csi               Do not serve the built-in local.csi.rustkube.io CSI driver
  --adopt-k3s-local-path       Opt in to adopting /var/lib/rancher/k3s/storage into the
                               built-in local.csi.rustkube.io driver (Retain policy; requires
                               source PVs patched to Retain and per-PV ownership-handoff)
  --audit-log <PATH>           Append audit log to PATH (RustKube native JSON-lines schema, or
                               upstream audit.k8s.io/v1 Event when --audit-policy-file is set)
  --audit-policy-file <PATH>   Upstream audit.k8s.io/v1 Policy YAML/JSON filtering audit events
  --audit-webhook-config-file <PATH>
                               Kubeconfig file for batched async audit.k8s.io/v1 EventList POSTs
                               (defaults to Metadata level when --audit-policy-file is unset)
  --audit-capacity <N>         In-memory audit ring capacity (default: 16384)
  --wal-segment-mib <N>        WAL segment size in MiB (default: 64)
  --wal-slots <N>              Number of WAL ring slots (default: 4 single-node, 8 HA)
  --wal-fdatasync              Use buffered fdatasync instead of WAL startup probe
  --compaction-interval <DUR>  Periodic MVCC compaction interval, 0 disables (default: 5m)
  --compaction-retention <DUR> MVCC history retention before compaction, >= interval (default: 5m)
  --snapshot-interval <DUR>    Periodic online RKSNAP backup interval, 0 disables (default: 0)
  --snapshot-dir <PATH>        Directory for scheduled snapshots (default: <data-dir>/snapshots)
  --snapshot-retention <N>     Number of scheduled snapshots to retain after each save (default: 5)
  --event-ttl <DUR>            Amount of time to retain Events, 0 disables (default: 1h)
  --history-min-age <DUR>      Keep MVCC history this young past the soft caps, so watches
                               and list continues from it never get 410 (default: 75s,
                               capped at --compaction-retention; also `--ha-voter`)
  --history-soft-mib <N>       MVCC history soft byte cap (default: 64)
  --history-soft-events <N>    MVCC history soft revision cap (default: 65536)
  --history-hard-mib <N>       MVCC history hard byte cap, regardless of age (default: 512)
  --history-hard-events <N>    MVCC history hard revision cap, regardless of age
                               (default: 1048576)
  --memory-profile <MODE>      Memory footprint preset: default or low (tighter MVCC/Raft/
                               WatchFrameCache/HTTP2/Tokio/OCI defaults; explicit flags override)
  --enable-agent-join          Multi-node mode with zero bootstrap tokens: joined agents
                               keep renewing their certs, but no new node can enroll
  --bootstrap-token <ID.SECRET>
                               Admit remote `rustkube agent` workers that TLS-bootstrap
                               with this token (repeatable; enables multi-node join;
                               visible on argv: prefer --bootstrap-token-file)
  --bootstrap-token-file <PATH>
                               Read bootstrap tokens (one per line, `#` comments) from a
                               regular file without group/other access (repeatable)
  --kubelet-cert-ttl-secs <N>  Max lifetime of kubelet certs issued to agents (default: 86400)
  --auto-approve-serving-renewals
                               Approve a joined node's kubelet-serving request when it asks
                               for exactly the name and IPs a cluster admin approved for it
                               before; its first request always waits for an admin
  --allow-volatile-wal         Allow WAL on tmpfs/ramfs (tests only)
  --anonymous-auth[=BOOL]      Allow anonymous requests as system:anonymous (default: true)
  --service-account-issuer <URL>
                               ServiceAccount token issuer, repeatable: the first signs
                               new tokens, all are accepted (default:
                               https://kubernetes.default.svc.cluster.local)
  --service-account-jwks-uri <URL>
                               jwks_uri advertised at /.well-known/openid-configuration
                               (default: https://<external host>:<port>/openid/v1/jwks;
                               empty derives from the external address)
  --allow-insecure-apiservice-tls[=BOOL]
                               Dial APIServices with insecureSkipTLSVerify: true, sending the
                               front-proxy client cert over unverified TLS (default: false)
  --psa-exempt-usernames <A,B> Pod Security Admission: exempt authenticated usernames
                               (comma-separated, repeatable)
  --psa-exempt-namespaces <A,B>
                               Pod Security Admission: exempt namespaces (comma-separated,
                               repeatable)
  --psa-exempt-runtime-classes <A,B>
                               Pod Security Admission: exempt spec.runtimeClassName values
                               (comma-separated, repeatable)
  --node-cpu <QUANTITY>        Override advertised/enforced node CPU capacity (default: host/cgroup)
  --node-memory <QUANTITY>     Override advertised/enforced node memory capacity (default: host/cgroup)
  --max-pods <N>               Override max pods on this node (default: 110)
  --system-reserved-cpu <QTY>  CPU reserved from node allocatable (default: 0)
  --system-reserved-memory <Q> Memory reserved from node allocatable (default: 0)
  --admission-webhook-client-cert <PATH>
                               PEM client cert chain presented to mTLS webhooks
  --admission-webhook-client-key <PATH>
                               PEM private key for --admission-webhook-client-cert (0600)
  --token-auth-file <PATH>     CSV static bearer token file (`token,user,uid[,groups]`)
  --authentication-config <PATH>
                               Upstream AuthenticationConfiguration (OIDC JWT & anonymous rules)
  --authentication-token-webhook-config-file <PATH>
                               Kubeconfig for external TokenReview webhook authenticator
  --client-ca-file <PATH>      Extra PEM client CA bundle trusted for mTLS authn (repeatable)
  --enable-admission-plugins <LIST>
                               Admission plugins to enable, comma-separated / repeatable
  --disable-admission-plugins <LIST>
                               Admission plugins to disable, comma-separated / repeatable
                               (must not overlap --enable-admission-plugins)
  --authorization-mode <LIST>  Ordered modes: Node, RBAC, Webhook, AlwaysAllow, AlwaysDeny
                               (comma-separated / repeatable; default: Node,RBAC)
  --authorization-config <PATH>
                               Upstream apiserver.config.k8s.io/v1 AuthorizationConfiguration
  --authorization-webhook-config-file <PATH>
                               Kubeconfig file for an external authorization.k8s.io/v1
                               SubjectAccessReview webhook authorizer
  -h, --help                   Show this help message

HA control-plane & voter options (`--ha-cluster` / `--node-id` + `--initial-cluster`, or `--ha-voter`):
  --ha-cluster                 Enable 3-voter HA Kubernetes control plane over HaRaftStore.
                               REQUIRES --disable-agent: HA voters are control-plane only and
                               never run an in-process kubelet; worker nodes join via
                               `rustkube agent` (--bootstrap-token / --enable-agent-join).
                               REQUIRES the provisioned shared cluster PKI (`ha-pki --out <DIR>`:
                               ca.crt/ca.key, apiserver.crt/.key, admin.crt/.key, sa.key) in
                               --pki-dir on every voter; a voter never generates its own CA/sa.key.
                               Leader-election timings must be whole seconds (multiples of 1000 ms)
                               with lease > renew deadline > 1.2 x retry period.
  --node-id <ID>               This voter's id (a member of --initial-cluster)
  --initial-cluster <SPEC>     Every voter's peer address as seen by this voter:
                               `1=HOST:PORT,2=HOST:PORT,3=HOST:PORT`
  --cluster-id <TOKEN>         Cluster identity token (default: rustkube-ha)
  --raft-bind-addr <ADDR:PORT> Peer mTLS listener (default: own --initial-cluster entry)
  --raft-tls-dir <PATH>        `ha-pki` output (default: --pki-dir if ca.der exists, else <data-dir>/raft-tls)
  --raft-dns-suffix <SUFFIX>   Peer certificate SAN suffix (default: raft.rustkube.local)
  --raft-tick-ms <N>           Raft tick (default: 100)
  --raft-election-ticks <N>    Base Raft election timeout in ticks, randomized up to 2x
                               (default: 20; 3..=600)
  --leader-elect-lease-duration-ms <N>
                               HA controller/scheduler Lease duration ms (default: 15000)
  --leader-elect-renew-deadline-ms <N>
                               HA controller/scheduler Lease renew deadline ms (default: 10000)
  --leader-elect-retry-period-ms <N>
                               HA controller/scheduler Lease retry period ms (default: 2000)
  --client-bind-addr <ADDR>    (`--ha-voter` only) Loopback-only HTTP KV API (default: 127.0.0.1:2379)
  --write-timeout-ms <N>       (`--ha-voter` only) Client write deadline, then 504 (default: 5000)
  --config <FILE>              Read flags from a YAML file (keys are flag names without --;
                               default: RUSTKUBE_CONFIG, else /etc/rustkube/config.yaml if
                               present); command-line flags override it
  --error-format <text|json>   Startup errors as text (default) or one JSON line on stderr
                               with code/cause/fix (also RUSTKUBE_ERROR_FORMAT=json)
  --no-preflight               Skip the host checks (privileges, ports, data dir, runtime,
                               CNI, cgroup cpu controller) that run before startup; a cpu
                               controller that cannot be enabled is then only a warning
  -V, --version                Show version
";

/// Extra usage of a `--features console` build.
#[cfg(feature = "console")]
pub const CONSOLE_USAGE: &str = "\
Web console (opt-in `console` build)
  --enable-console             Serve the public web console at /console/ on the API listener
                               (default off). API access still requires normal permissions.
";

/// Extra usage of a `--features cri` build ([`RuntimeMode::Cri`]).
#[cfg(feature = "cri")]
pub const CRI_USAGE: &str = "\
CRI runtime (opt-in `cri` build):
  --cri-endpoint <PATH>        Run pods on the CRI v1 runtime (containerd, CRI-O) serving the
                               Unix socket PATH instead of rustkube-rt
  --cri-staging-root <PATH>    Kubelet-owned dir where non-private volumes are staged for the
                               CRI runtime (default: /run/rustkube/cri-staging)
";

/// Extra usage of a test build with the `ha-fault-hooks` feature (F-170): HA
/// fault-injection controls that a release build does not parse at all.
#[cfg(feature = "ha-fault-hooks")]
pub const FAULT_USAGE: &str = "\
HA fault injection (test-only `ha-fault-hooks` build):
  --fault-rbac-publish-delay-ms <N>
                               HA RBAC syncer publishes snapshots N ms late
";

#[cfg(feature = "cri")]
const CRI_TEXT: &str = CRI_USAGE;
#[cfg(not(feature = "cri"))]
const CRI_TEXT: &str = "";
#[cfg(feature = "ha-fault-hooks")]
const FAULT_TEXT: &str = FAULT_USAGE;
#[cfg(not(feature = "ha-fault-hooks"))]
const FAULT_TEXT: &str = "";

/// Accepted but never listed by `--help` (F-170, accepted by design for the
/// `test-ha-chaos` gate, which must qualify on the release binary):
/// `--fault-wal-stall-file <PATH>` makes every durable WAL write of an HA voter
/// block while `<PATH>` exists. It is refused unless `<PATH>` is inside the
/// node's data dir (outside its `ha/` store), and a voter started with it logs
/// a `WARN ha fault_injection_enabled` line naming the flag.
pub const HIDDEN_FLAGS: &[&str] = &["--fault-wal-stall-file"];

/// Every `--flag` the parser accepts: [`documented_flags`] plus [`HIDDEN_FLAGS`].
fn known_flags() -> Vec<&'static str> {
    let mut out = documented_flags();
    for &flag in HIDDEN_FLAGS {
        if !out.contains(&flag) {
            out.push(flag);
        }
    }
    out
}

/// Every `--flag` named in this build's help, in order of first appearance.
fn documented_flags() -> Vec<&'static str> {
    let texts = [
        USAGE,
        #[cfg(feature = "console")]
        CONSOLE_USAGE,
        CRI_TEXT,
        FAULT_TEXT,
    ];
    let mut out: Vec<&'static str> = Vec::new();
    for text in texts {
        for (start, _) in text.match_indices("--") {
            let rest = text.get(start..).unwrap_or_default();
            let end = rest
                .char_indices()
                .skip(2)
                .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '-'))
                .map_or(rest.len(), |(i, _)| i);
            let flag = rest.get(..end).unwrap_or_default();
            if flag.len() > 3 && !out.contains(&flag) {
                out.push(flag);
            }
        }
    }
    out
}

/// Levenshtein distance (ASCII flags only; tiny inputs).
fn edit_distance(a: &str, b: &str) -> usize {
    let b = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.bytes().enumerate() {
        let mut cur = Vec::with_capacity(b.len() + 1);
        cur.push(i + 1);
        for (j, &cb) in b.iter().enumerate() {
            let sub = prev
                .get(j)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(usize::from(ca != cb));
            let del = prev
                .get(j + 1)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let ins = cur.get(j).copied().unwrap_or(usize::MAX).saturating_add(1);
            cur.push(sub.min(del).min(ins));
        }
        prev = cur;
    }
    prev.last().copied().unwrap_or(usize::MAX)
}

/// The documented flag closest to `flag` (a unique prefix match, else the
/// nearest within a typo budget), for "did you mean" hints.
#[must_use]
pub fn suggest_flag(flag: &str) -> Option<&'static str> {
    // Hidden fault controls are never suggested (F-170).
    let known = documented_flags();
    let prefixed: Vec<&'static str> = known
        .iter()
        .copied()
        .filter(|k| flag.len() > 4 && k.starts_with(flag))
        .collect();
    if let [only] = prefixed.as_slice() {
        return Some(only);
    }
    let budget = (flag.len() / 4).clamp(1, 3);
    known
        .into_iter()
        .map(|k| (edit_distance(flag, k), k))
        .filter(|&(d, _)| d <= budget)
        .min_by_key(|&(d, _)| d)
        .map(|(_, k)| k)
}

/// Recognize the console switch even in a default build so a YAML setting
/// receives the same actionable build error as the command line.
pub(crate) fn is_known_flag(flag: &str) -> bool {
    flag == "--enable-console" || known_flags().contains(&flag)
}

/// An unknown-flag usage error for `flag`, with a "did you mean" hint.
#[cold]
#[inline(never)]
fn err_unknown_flag(flag: &str) -> ServerError {
    let hint = suggest_flag(flag).map_or_else(String::new, |s| format!("; did you mean {s}?"));
    err_config(format!("unrecognized flag {flag:?}{hint}")).with_code(ErrorCode::UnknownFlag)
}

/// Components `--disable` can turn off.
pub const DISABLE_ITEMS: [&str; 9] = [
    "agent",
    "proxy",
    "controllers",
    "metrics",
    "metrics-api",
    "csi",
    "aggregation",
    "coredns",
    "default-cni",
];

/// Applies one `--disable` item.
fn apply_disable(state: &mut ParseState, item: &str) -> Result<(), ServerError> {
    let cfg = &mut state.cfg;
    match item {
        "agent" => cfg.disable_agent = true,
        "proxy" => cfg.enable_proxy = false,
        "controllers" => cfg.enable_controllers = false,
        "metrics" => cfg.metrics_bind_addr = None,
        "metrics-api" => cfg.enable_metrics_api = false,
        "csi" => cfg.local_csi = false,
        "aggregation" => cfg.enable_aggregation = false,
        "coredns" => cfg.coredns = false,
        "default-cni" => cfg.cni.default_config = false,
        other => {
            let near = DISABLE_ITEMS
                .iter()
                .copied()
                .map(|k| (edit_distance(other, k), k))
                .filter(|&(d, _)| d <= 2)
                .min_by_key(|&(d, _)| d)
                .map_or_else(String::new, |(_, k)| format!("; did you mean {k}?"));
            return Err(err_config(format!(
                "unknown --disable item {other:?}{near} (valid: {})",
                DISABLE_ITEMS.join(", ")
            )));
        }
    }
    Ok(())
}

/// Quick-start defaults for flags the user did not give (`seen`):
/// no mode flag means `--single-node`; a single node on a real runtime
/// starts and owns its runtime (`--spawn-runtime`) unless an external
/// `--runtime-socket` / `--cri-endpoint` / `--fake-runtime` is chosen, and
/// is named after the host and addressed by its default-route IP.
fn apply_quickstart_defaults(
    state: &mut ParseState,
    seen: &[&str],
    spawn_runtime: &mut bool,
    reseal: bool,
) {
    let given = |f: &str| seen.contains(&f);
    if !given("--data-dir") {
        if let Some(dir) = user_data_dir() {
            state.cfg.data_dir = dir;
        }
    }
    let ha_mode = state.ha_cluster || state.ha_touched;
    if !state.single_node && !ha_mode && !state.cfg.disable_agent && !given("--single-node") {
        let node_choice = state.fake_runtime
            || state.runtime_socket_set
            || state.cri_endpoint.is_some()
            || NODE_CHOICE_FLAGS.iter().any(|f| given(f));
        if !reseal && !node_choice && !running_as_root() {
            // A normal user cannot run a node (runtime, CNI and Service proxy need root),
            // so the bare command runs what it can for real: the control plane, with no
            // node. Pods stay Pending; nothing pretends to run. An explicit
            // `--single-node` (or any runtime flag) keeps the node and fails preflight
            // with its fix hint instead.
            state.cfg.disable_agent = true;
            state.cfg.unprivileged_control_plane = true;
        } else {
            state.single_node = true;
        }
    }
    let real_node = !state.cfg.disable_agent && !state.fake_runtime;
    if !real_node || reseal {
        return;
    }
    if !given("--spawn-runtime") && !state.runtime_socket_set && state.cri_endpoint.is_none() {
        *spawn_runtime = true;
    }
    if !given("--node-name") {
        if let Some(name) = host_node_name() {
            state.cfg.node_name = name;
        }
    }
    if !given("--node-ip") {
        if let Some(ip) = default_route_ip() {
            state.cfg.node_ip = ip;
        }
    }
    // Pods reach the API through the `kubernetes` Service, whose endpoint is
    // this node's IP: a loopback-only listener would leave it empty and
    // in-cluster clients (CoreDNS first) could never sync. Like k3s, a real
    // node listens on all interfaces; admin.kubeconfig still uses 127.0.0.1.
    if !given("--bind-addr") {
        state.cfg.bind_addr = QUICKSTART_BIND_ADDR;
    }
}

/// Flags that choose how this host runs a node; with any of them (or `--single-node`) a
/// non-root `server` keeps the node instead of defaulting to control plane only.
const NODE_CHOICE_FLAGS: [&str; 6] = [
    "--fake-runtime",
    "--spawn-runtime",
    "--runtime-socket",
    "--cri-endpoint",
    "--runtime-bin-dir",
    "--rt-cgroup-parent",
];

#[cfg(test)]
thread_local! {
    /// Unit tests parse as root unless a test opts into the non-root defaults.
    static TEST_AS_ROOT: core::cell::Cell<bool> = const { core::cell::Cell::new(true) };
}

/// Whether the parse applies root defaults (effective uid 0).
fn running_as_root() -> bool {
    #[cfg(test)]
    {
        TEST_AS_ROOT.with(core::cell::Cell::get)
    }
    #[cfg(all(unix, not(test)))]
    {
        rustix::process::geteuid().is_root()
    }
    #[cfg(all(not(unix), not(test)))]
    {
        true
    }
}

/// API listen address of a real node when `--bind-addr` is not given.
const QUICKSTART_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 6443);

/// For a non-root user, `$XDG_DATA_HOME/rustkube` (else
/// `~/.local/share/rustkube`) instead of the root-only default data dir.
fn user_data_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if rustix::process::geteuid().is_root() {
        return None;
    }
    let xdg = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let base = xdg.or_else(|| {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|h| h.join(".local").join("share"))
    })?;
    Some(base.join("rustkube"))
}

/// This host's name as a valid Node name (lowercase DNS-1123 subdomain),
/// or `None` when it is unreadable or not a valid name.
fn host_node_name() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    node_name_from_hostname(&raw)
}

fn node_name_from_hostname(raw: &str) -> Option<String> {
    let name = raw.trim().to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    (!name.is_empty() && name.len() <= 253 && name != "localhost" && name.split('.').all(label_ok))
        .then_some(name)
}

/// The source address the kernel would use for the default route (a UDP
/// `connect`, which sends nothing), or `None` without a default route.
fn default_route_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // TEST-NET-1 (RFC 5737): never answered; only routing is consulted.
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

struct ParseState {
    cfg: ServerConfig,
    single_node: bool,
    ha_cluster: bool,
    ha_touched: bool,
    ha_cfg: HaClusterConfig,
    wal_slots_explicit: bool,
    kms_key_file: Option<PathBuf>,
    kms_socket: Option<PathBuf>,
    kms_config_file: Option<PathBuf>,
    encryption_provider_config: Option<PathBuf>,
    kms_provider_name: Option<String>,
    kms_key_id: Option<String>,
    fake_runtime: bool,
    runtime_socket: PathBuf,
    /// `--rt-cgroup-parent` (the managed subtree's parent with
    /// `--spawn-runtime`, else an external runtime's `--cgroup-parent`).
    rt_cgroup_parent: Option<PathBuf>,
    cni_bin_dirs: Vec<PathBuf>,
    join_flags: JoinFlags,
    /// `--runtime-socket` was given explicitly.
    runtime_socket_set: bool,
    /// `--cri-endpoint` ([`RuntimeMode::Cri`]).
    cri_endpoint: Option<PathBuf>,
    /// `--cri-staging-root`.
    cri_staging_root: Option<PathBuf>,
    eviction: rk_kubelet::eviction::EvictionFlags,
    /// `--shutdown-grace-period*` (resolved by
    /// [`rk_kubelet::node_shutdown::NodeShutdownConfig::from_flags`]).
    shutdown: ShutdownFlags,
    /// Tracks explicit history / compaction / event-ttl overrides so
    /// `--memory-profile=low` only tightens unset defaults regardless of order.
    memory_overrides: crate::memory_profile::MemoryOverrideFlags,
}

/// The `--shutdown-grace-period*` flags as given.
#[derive(Debug, Default)]
struct ShutdownFlags {
    period: Option<Duration>,
    critical: Option<Duration>,
    by_priority: Option<Vec<rk_kubelet::node_shutdown::PriorityGrace>>,
}

impl ParseState {
    fn new() -> Self {
        Self {
            cfg: ServerConfig::new(DEFAULT_DATA_DIR),
            single_node: false,
            ha_cluster: false,
            ha_touched: false,
            ha_cfg: HaClusterConfig::default(),
            wal_slots_explicit: false,
            kms_key_file: None,
            kms_socket: None,
            kms_config_file: None,
            encryption_provider_config: None,
            kms_provider_name: None,
            kms_key_id: None,
            fake_runtime: false,
            runtime_socket: PathBuf::from(DEFAULT_RUNTIME_SOCKET),
            rt_cgroup_parent: None,
            cni_bin_dirs: Vec::new(),
            join_flags: JoinFlags::default(),
            runtime_socket_set: false,
            cri_endpoint: None,
            cri_staging_root: None,
            eviction: rk_kubelet::eviction::EvictionFlags::default(),
            shutdown: ShutdownFlags::default(),
            memory_overrides: crate::memory_profile::MemoryOverrideFlags::default(),
        }
    }
}

fn managed(state: &mut ParseState) -> &mut ManagedRuntime {
    state
        .cfg
        .managed_runtime
        .get_or_insert_with(ManagedRuntime::default)
}

fn apply_service_cidr(cfg: &mut ServerConfig, flag: &str, value: &str) -> Result<(), ServerError> {
    let (primary, secondary) = rk_apiserver::alloc::ServiceAllocConfig::parse_service_cidrs(value)
        .map_err(|e| err_config(format!("invalid {flag} {value:?}: {e}")))?;
    match primary {
        rk_apiserver::alloc::IpCidr::V4 { addr, prefix } => {
            cfg.service_cidr = Ipv4Cidr { addr, prefix };
            cfg.secondary_service_cidr = secondary;
            Ok(())
        }
        rk_apiserver::alloc::IpCidr::V6 { .. } => Err(err_config(format!(
            "invalid {flag} {value:?}: primary Service CIDR must be IPv4 (use <v4>,<v6> for dual-stack)"
        ))),
    }
}

/// Adds the comma-separated, non-empty entries of `value` (a
/// `--psa-exempt-*` flag) to `set`; an empty entry is rejected.
fn extend_csv(
    set: &mut std::collections::BTreeSet<String>,
    flag: &str,
    value: &str,
) -> Result<(), ServerError> {
    for item in value.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(err_config(format!("invalid {flag} {value:?}: empty entry")));
        }
        set.insert(item.to_owned());
    }
    Ok(())
}

/// `--history-*` (F-075), shared by `server` and `server --ha-voter`.
fn apply_history_flag(
    h: &mut crate::history::HistoryBudget,
    flag: &str,
    value: &str,
) -> Option<Result<(), ServerError>> {
    let slot = match flag {
        "--history-min-age" => {
            return Some(parse_duration(flag, value).map(|d| h.min_age = d));
        }
        "--history-soft-mib" => &mut h.soft_mib,
        "--history-soft-events" => &mut h.soft_events,
        "--history-hard-mib" => &mut h.hard_mib,
        "--history-hard-events" => &mut h.hard_events,
        _ => return None,
    };
    Some(parse_num(flag, value).map(|v| *slot = v))
}

fn apply_extra_flag(
    cfg: &mut ServerConfig,
    flag: &str,
    value: &str,
) -> Option<Result<(), ServerError>> {
    if let Some(res) = apply_history_flag(&mut cfg.history, flag, value) {
        return Some(res);
    }
    if let Some(res) = crate::pod_overlay::apply_flag(&mut cfg.pod_overlay, flag, value) {
        return Some(res);
    }
    match flag {
        "--psa-exempt-usernames" => {
            Some(extend_csv(&mut cfg.psa_exemptions.usernames, flag, value))
        }
        "--psa-exempt-namespaces" => {
            Some(extend_csv(&mut cfg.psa_exemptions.namespaces, flag, value))
        }
        "--psa-exempt-runtime-classes" => Some(extend_csv(
            &mut cfg.psa_exemptions.runtime_classes,
            flag,
            value,
        )),
        "--service-account-issuer" => {
            if cfg.service_account_issuers.iter().any(|v| v == value) {
                return Some(Err(err_config(format!(
                    "service-account-issuer {:?} is already specified",
                    crate::redact::redact_value(value)
                ))));
            }
            cfg.service_account_issuers.push(value.to_owned());
            Some(Ok(()))
        }
        "--service-account-jwks-uri" => {
            cfg.service_account_jwks_uri = (!value.is_empty()).then(|| value.to_owned());
            Some(Ok(()))
        }
        f if f.starts_with("--compaction-") => crate::mvcc_compactor::apply(cfg, f, value),
        f if f.starts_with("--snapshot-") => crate::snapshot_scheduler::apply(cfg, f, value),
        "--event-ttl" => Some(parse_duration(flag, value).map(|d| cfg.event_ttl = d)),
        "--memory-profile" => Some(MemoryProfile::parse(value).map(|p| cfg.memory_profile = p)),
        "--dns-mode" => Some(crate::dns::DnsMode::parse(value).map(|m| cfg.dns_mode = m)),
        "--in-process-dns-bind" => Some(
            value
                .parse::<SocketAddr>()
                .map(|addr| cfg.in_process_dns_bind = Some(addr))
                .map_err(|e| err_config(format!("invalid --in-process-dns-bind {value:?}: {e}"))),
        ),
        flag if flag.starts_with("--lb-") => crate::lb::apply_flag(&mut cfg.lb, flag, value),
        "--network-policy" => Some(
            rk_proxy::NetworkPolicyMode::parse(value)
                .map(|m| cfg.network_policy = m)
                .ok_or_else(|| {
                    err_config(format!(
                        "invalid --network-policy {value:?}: expected native or off"
                    ))
                }),
        ),
        "--proxy-mode" => Some(
            rk_proxy::ProxyMode::parse(value)
                .map(|m| cfg.proxy_mode = m)
                .ok_or_else(|| {
                    err_config(format!(
                        "invalid --proxy-mode {value:?}: expected nftables or hybrid"
                    ))
                }),
        ),
        "--proxy-bpf-pin-root" => {
            let root = PathBuf::from(value);
            if !root.is_absolute() {
                return Some(Err(err_config(format!(
                    "invalid --proxy-bpf-pin-root {value:?}: must be an absolute path"
                ))));
            }
            cfg.proxy_bpf_pin_root = root;
            Some(Ok(()))
        }
        "--admission-webhook-client-cert" => {
            cfg.admission_webhook_client_cert = Some(PathBuf::from(value));
            Some(Ok(()))
        }
        "--admission-webhook-client-key" => {
            cfg.admission_webhook_client_key = Some(PathBuf::from(value));
            Some(Ok(()))
        }
        "--token-auth-file" => {
            if value.is_empty() {
                return Some(Err(err_config("--token-auth-file must not be empty")));
            }
            cfg.token_auth_file = Some(PathBuf::from(value));
            Some(Ok(()))
        }
        "--client-ca-file" => {
            if value.is_empty() {
                return Some(Err(err_config("--client-ca-file must not be empty")));
            }
            cfg.extra_client_ca_files.push(PathBuf::from(value));
            Some(Ok(()))
        }
        "--enable-admission-plugins" => Some(extend_plugin_csv(
            &mut cfg.enable_admission_plugins,
            flag,
            value,
        )),
        "--disable-admission-plugins" => Some(extend_plugin_csv(
            &mut cfg.disable_admission_plugins,
            flag,
            value,
        )),
        "--authorization-mode" => Some(extend_authz_modes(&mut cfg.authorization_modes, value)),
        _ => None,
    }
}

fn extend_plugin_csv(out: &mut Vec<String>, flag: &str, value: &str) -> Result<(), ServerError> {
    if value.trim().is_empty() {
        return Ok(());
    }
    for item in value.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(err_config(format!("invalid {flag} {value:?}: empty entry")));
        }
        out.push(item.to_owned());
    }
    Ok(())
}

fn extend_authz_modes(out: &mut Vec<AuthorizationMode>, value: &str) -> Result<(), ServerError> {
    if value.trim().is_empty() {
        return Err(err_config(
            "--authorization-mode must specify at least one mode",
        ));
    }
    for item in value.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(err_config(format!(
                "invalid --authorization-mode {value:?}: empty entry"
            )));
        }
        out.push(item.parse::<AuthorizationMode>()?);
    }
    Ok(())
}

fn apply_ha_cluster_flag(
    state: &mut ParseState,
    flag: &str,
    value: &str,
) -> Result<bool, ServerError> {
    match flag {
        "--node-id" => {
            state.ha_touched = true;
            state.ha_cfg.node_id = parse_num(flag, value)?;
        }
        "--initial-cluster" => {
            state.ha_touched = true;
            state.ha_cfg.initial_cluster = parse_initial_cluster(value)?;
        }
        "--cluster-id" => {
            state.ha_touched = true;
            value.clone_into(&mut state.ha_cfg.cluster_token);
        }
        "--raft-bind-addr" => {
            state.ha_touched = true;
            state.ha_cfg.raft_bind_addr = Some(parse_num(flag, value)?);
        }
        "--raft-tls-dir" => {
            state.ha_touched = true;
            state.ha_cfg.raft_tls_dir = Some(PathBuf::from(value));
        }
        "--raft-dns-suffix" => {
            state.ha_touched = true;
            value.clone_into(&mut state.ha_cfg.dns_suffix);
        }
        "--raft-tick-ms" => {
            state.ha_touched = true;
            state.ha_cfg.tick = std::time::Duration::from_millis(parse_num(flag, value)?);
        }
        "--raft-election-ticks" => {
            state.ha_touched = true;
            state.ha_cfg.election_ticks = parse_num(flag, value)?;
        }
        "--fault-wal-stall-file" => {
            state.ha_touched = true;
            state.ha_cfg.fault_wal_stall_file = Some(PathBuf::from(value));
        }
        // F-170: a test-only fault control; a release build rejects the flag.
        #[cfg(feature = "ha-fault-hooks")]
        "--fault-rbac-publish-delay-ms" => {
            state.ha_touched = true;
            state.ha_cfg.fault_rbac_publish_delay =
                Some(std::time::Duration::from_millis(parse_num(flag, value)?));
        }
        "--leader-elect-lease-duration-ms" => {
            state.ha_touched = true;
            state.ha_cfg.lease_duration = std::time::Duration::from_millis(parse_num(flag, value)?);
        }
        "--leader-elect-renew-deadline-ms" => {
            state.ha_touched = true;
            state.ha_cfg.renew_deadline = std::time::Duration::from_millis(parse_num(flag, value)?);
        }
        "--leader-elect-retry-period-ms" => {
            state.ha_touched = true;
            state.ha_cfg.retry_period = std::time::Duration::from_millis(parse_num(flag, value)?);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn apply_eviction_flag(
    eviction: &mut rk_kubelet::eviction::EvictionFlags,
    flag: &str,
    value: &str,
) -> Result<bool, ServerError> {
    match flag {
        "--eviction-hard" => eviction.hard = Some(value.to_owned()),
        "--eviction-soft" => value.clone_into(&mut eviction.soft),
        "--eviction-soft-grace-period" => value.clone_into(&mut eviction.soft_grace_period),
        "--eviction-minimum-reclaim" => value.clone_into(&mut eviction.minimum_reclaim),
        "--eviction-pressure-transition-period" => {
            eviction.pressure_transition_period = Some(value.to_owned());
        }
        "--eviction-max-pod-grace-period" => {
            let secs = value
                .parse::<i64>()
                .ok()
                .filter(|s| *s >= 0)
                .ok_or_else(|| {
                    err_config(format!("invalid --eviction-max-pod-grace-period {value:?}"))
                })?;
            eviction.max_pod_grace_period = Some(secs);
        }
        "--eviction-monitoring-period" => eviction.monitoring_interval = Some(value.to_owned()),
        "--eviction-psi-accelerate" => eviction.psi_accelerate = Some(value.to_owned()),
        "--eviction-psi-min" => eviction.psi_min = Some(value.to_owned()),
        _ => return Ok(false),
    }
    Ok(true)
}

/// `--shutdown-grace-period*`; `false` when `flag` is none of them.
fn apply_shutdown_flag(
    shutdown: &mut ShutdownFlags,
    flag: &str,
    value: &str,
) -> Result<bool, ServerError> {
    match flag {
        "--shutdown-grace-period" => shutdown.period = Some(parse_duration(flag, value)?),
        "--shutdown-grace-period-critical-pods" => {
            shutdown.critical = Some(parse_duration(flag, value)?);
        }
        "--shutdown-grace-period-by-pod-priority" => {
            let groups = rk_kubelet::node_shutdown::parse_by_pod_priority(value)
                .map_err(|e| err_config(format!("invalid {flag}: {e}")))?;
            shutdown.by_priority = Some(groups);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Container runtime, CNI and registry flags; `false` when `flag` is none of them.
fn apply_runtime_flag(state: &mut ParseState, flag: &str, value: &str) -> bool {
    match flag {
        "--runtime-socket" => {
            state.runtime_socket = PathBuf::from(value);
            state.runtime_socket_set = true;
        }
        "--cri-endpoint" => state.cri_endpoint = Some(PathBuf::from(value)),
        "--cri-staging-root" => state.cri_staging_root = Some(PathBuf::from(value)),
        "--runtime-bin-dir" => managed(state).bin_dir = Some(PathBuf::from(value)),
        "--rt-cgroup-parent" => state.rt_cgroup_parent = Some(PathBuf::from(value)),
        "--cni-conf-dir" => {
            state.cfg.cni.conf_dir = PathBuf::from(value);
            state.cfg.cni.default_config = false;
        }
        "--cni-bin-dir" => state.cni_bin_dirs.push(PathBuf::from(value)),
        "--insecure-registry" => state.cfg.insecure_registries.push(value.to_owned()),
        "--device-plugin-dir" => {
            state.cfg.device_plugin_dir = (!value.is_empty()).then(|| PathBuf::from(value));
        }
        _ => return false,
    }
    true
}

/// Plain boolean [`ServerConfig`] switches (`--flag[=BOOL]`, last wins).
fn cfg_switch(flag: &str) -> Option<fn(&mut ServerConfig, bool)> {
    let set: fn(&mut ServerConfig, bool) = match flag {
        "--disable-agent" | "--no-agent" => |c, on| c.disable_agent = on,
        "--no-controllers" => |c, on| c.enable_controllers = !on,
        "--no-proxy" => |c, on| c.enable_proxy = !on,
        "--no-coredns" => |c, on| c.coredns = !on,
        #[cfg(feature = "console")]
        "--enable-console" => |c, on| c.enable_console = on,
        "--enable-metrics-api" => |c, on| c.enable_metrics_api = on,
        "--no-metrics-api" => |c, on| c.enable_metrics_api = !on,
        "--no-aggregation" => |c, on| c.enable_aggregation = !on,
        "--allow-absolute-oci-tar-paths" => |c, on| c.allow_absolute_oci_tar_paths = on,
        "--clear-device-plugin-sockets" => |c, on| c.clear_device_plugin_sockets = on,
        "--allow-volatile-wal" => |c, on| c.wal.allow_volatile = on,
        "--anonymous-auth" => |c, on| {
            c.anonymous_auth = on;
            c.auth_audit_files.anonymous_auth_explicit = true;
        },
        "--allow-insecure-apiservice-tls" => |c, on| c.allow_insecure_apiservice_tls = on,
        "--no-local-csi" => |c, on| c.local_csi = !on,
        "--adopt-k3s-local-path" => |c, on| c.adopt_k3s_local_path = on,
        "--lb-avoid-buggy-ips" => |c, on| c.lb.avoid_buggy_ips = on,
        _ => return None,
    };
    Some(set)
}

#[allow(clippy::too_many_lines)]
fn apply_flag(state: &mut ParseState, flag: &str, value: String) -> Result<(), ServerError> {
    state.memory_overrides.record(flag);
    if let Some(res) = apply_extra_flag(&mut state.cfg, flag, &value) {
        return res;
    }
    if apply_runtime_flag(state, flag, &value)
        || apply_ha_cluster_flag(state, flag, &value)?
        || apply_eviction_flag(&mut state.eviction, flag, &value)?
        || apply_shutdown_flag(&mut state.shutdown, flag, &value)?
        || apply_node_resource_flag(state, flag, &value)?
        || apply_ux_flag(state, flag, &value)?
    {
        return Ok(());
    }
    match flag {
        "--data-dir" => state.cfg.data_dir = PathBuf::from(value),
        "--pki-dir" => state.cfg.pki_dir = Some(PathBuf::from(value)),
        "--kms-key-file" => state.kms_key_file = Some(PathBuf::from(value)),
        "--kms-socket" => state.kms_socket = Some(PathBuf::from(value)),
        "--kms-config" => state.kms_config_file = Some(PathBuf::from(value)),
        "--encryption-provider-config" => {
            state.encryption_provider_config = Some(PathBuf::from(value));
        }
        "--kms-provider-name" => state.kms_provider_name = Some(value),
        "--kms-key-id" => state.kms_key_id = Some(value),
        "--bind-addr" => {
            state.cfg.bind_addr = value
                .parse::<SocketAddr>()
                .map_err(|e| err_config(format!("invalid --bind-addr {value:?}: {e}")))?;
        }
        "--advertise-host" => state.cfg.advertise_host = Some(value),
        "--metrics-bind-addr" => {
            let addr = value
                .parse::<SocketAddr>()
                .map_err(|e| err_config(format!("invalid --metrics-bind-addr {value:?}: {e}")))?;
            state.cfg.metrics_bind_addr = Some(addr);
        }
        "--node-name" => state.cfg.node_name = value,
        "--node-ip" => {
            state.cfg.node_ip = value
                .parse::<IpAddr>()
                .map_err(|e| err_config(format!("invalid --node-ip {value:?}: {e}")))?;
        }
        "--kubelet-port" => {
            state.cfg.kubelet_port = value
                .parse::<u16>()
                .map_err(|e| err_config(format!("invalid --kubelet-port {value:?}: {e}")))?;
        }
        "--healthz-port" => {
            state.cfg.healthz_port = value
                .parse::<u16>()
                .map_err(|e| err_config(format!("invalid --healthz-port {value:?}: {e}")))?;
        }
        "--read-only-port" => {
            state.cfg.read_only_port = value
                .parse::<u16>()
                .map_err(|e| err_config(format!("invalid --read-only-port {value:?}: {e}")))?;
        }
        "--controller-manager-port" => {
            state.cfg.controller_manager_port = value.parse::<u16>().map_err(|e| {
                err_config(format!("invalid --controller-manager-port {value:?}: {e}"))
            })?;
        }
        "--scheduler-port" => {
            state.cfg.scheduler_port = value
                .parse::<u16>()
                .map_err(|e| err_config(format!("invalid --scheduler-port {value:?}: {e}")))?;
        }
        "--proxy-backend-ca" => state.cfg.proxy_backend_ca = Some(PathBuf::from(value)),
        "--service-cidr" | "--service-cluster-ip-range" => {
            apply_service_cidr(&mut state.cfg, flag, &value)?;
        }
        "--service-node-port-range" => {
            state.cfg.service_node_port_range = value
                .parse::<rk_apiserver::alloc::NodePortRange>()
                .map_err(|e| err_config(format!("invalid {flag} {value:?}: {e}")))?;
        }
        "--pod-cidr" => state.cfg.pod_cidr = value.parse::<Ipv4Cidr>()?,

        "--node-cidr-mask-size" => {
            state.cfg.node_cidr_mask_size = Some(value.parse::<u8>().map_err(|e| {
                err_config(format!("invalid --node-cidr-mask-size {value:?}: {e}"))
            })?);
        }
        "--cluster-dns" => {
            let ip = value
                .parse::<IpAddr>()
                .map_err(|e| err_config(format!("invalid --cluster-dns {value:?}: {e}")))?;
            state.cfg.cluster_dns = Some(ip);
        }
        "--cluster-domain" => {
            // F-138: one spelling everywhere (validated in `ServerConfig::validate`).
            state.cfg.cluster_domain =
                rk_kubelet::dns::normalize_cluster_domain(&value).unwrap_or(value);
        }
        "--resolv-conf" => state.cfg.resolv_conf = PathBuf::from(value),
        "--log-root" => state.cfg.log_root = Some(PathBuf::from(value)),
        "--pod-manifest-path" => {
            state.cfg.pod_manifest_path = (!value.is_empty()).then(|| PathBuf::from(value));
        }
        "--kubeconfig" => state.cfg.kubeconfig_out = Some(PathBuf::from(value)),
        "--audit-log" => state.cfg.audit_log_path = Some(PathBuf::from(value)),
        "--audit-policy-file" => {
            state.cfg.auth_audit_files.audit_policy_file = Some(PathBuf::from(value));
        }
        "--audit-webhook-config-file" => {
            state.cfg.auth_audit_files.audit_webhook_config_file = Some(PathBuf::from(value));
        }
        "--authentication-config" => {
            state.cfg.auth_audit_files.authentication_config = Some(PathBuf::from(value));
        }
        "--authentication-token-webhook-config-file" => {
            state
                .cfg
                .auth_audit_files
                .authentication_token_webhook_config_file = Some(PathBuf::from(value));
        }
        "--authorization-config" => {
            state.cfg.auth_audit_files.authorization_config = Some(PathBuf::from(value));
        }
        "--authorization-webhook-config-file" => {
            state.cfg.auth_audit_files.authorization_webhook_config_file =
                Some(PathBuf::from(value));
        }
        "--audit-capacity" => {
            state.cfg.audit_capacity = value
                .parse::<usize>()
                .map_err(|e| err_config(format!("invalid --audit-capacity {value:?}: {e}")))?;
            state.cfg.audit_ring = true;
        }
        "--wal-segment-mib" => {
            let mib: u64 = value
                .parse()
                .map_err(|e| err_config(format!("invalid --wal-segment-mib {value:?}: {e}")))?;
            state.cfg.wal.segment_bytes = mib
                .checked_mul(1u64 << 20)
                .ok_or_else(|| err_config("--wal-segment-mib overflow"))?;
        }
        "--bootstrap-token" => {
            rk_authn::BootstrapToken::parse(&value)
                .map_err(|e| err_config(format!("invalid --bootstrap-token: {e}")))?;
            state
                .cfg
                .agent_join
                .get_or_insert_with(AgentJoin::default)
                .bootstrap_tokens
                .push(value);
        }
        "--bootstrap-token-file" => {
            let tokens = read_bootstrap_token_file(std::path::Path::new(&value))?;
            state
                .cfg
                .agent_join
                .get_or_insert_with(AgentJoin::default)
                .bootstrap_tokens
                .extend(tokens);
        }
        "--kubelet-cert-ttl-secs" => {
            let secs: u64 = value.parse().map_err(|e| {
                err_config(format!("invalid --kubelet-cert-ttl-secs {value:?}: {e}"))
            })?;
            state.join_flags.kubelet_cert_ttl = Some(std::time::Duration::from_secs(secs));
        }
        "--wal-slots" => {
            state.wal_slots_explicit = true;
            state.cfg.wal.slots = value
                .parse::<u32>()
                .map_err(|e| err_config(format!("invalid --wal-slots {value:?}: {e}")))?;
        }
        other => return Err(err_unknown_flag(other)),
    }
    Ok(())
}

/// Quick-start / diagnostics value flags (`--disable`, `--error-format`);
/// `false` when `flag` is neither.
fn apply_ux_flag(state: &mut ParseState, flag: &str, value: &str) -> Result<bool, ServerError> {
    match flag {
        "--disable" => {
            for item in value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                apply_disable(state, item)?;
            }
        }
        "--error-format" => {
            // Consumed by `diagnose::OutputOptions::scan` before parsing.
            if !matches!(value, "text" | "json") {
                return Err(err_config(format!(
                    "invalid --error-format {value:?} (expected `text` or `json`)"
                )));
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Parses a non-negative duration: `0`, bare seconds (`300`), or one or more
/// `<digits><unit>` segments with units `ms`, `s`, `m`, `h` (e.g. `5m`, `300s`,
/// `1m30s`, `1h`, `500ms`).
pub(crate) fn parse_duration(flag: &str, raw: &str) -> Result<Duration, ServerError> {
    let bad = || {
        err_config(format!(
            "invalid {flag} {raw:?} (expected e.g. `5m`, `300s`, `300`, `1h`, `500ms`, or `0`)"
        ))
    };
    if raw.is_empty() {
        return Err(bad());
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        let Ok(secs) = raw.parse::<u64>() else {
            return Err(bad());
        };
        return Ok(Duration::from_secs(secs));
    }
    let mut rest = raw;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let digit_end = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digit_end == 0 {
            return Err(bad());
        }
        let (Some(num_str), Some(after_num)) = (rest.get(..digit_end), rest.get(digit_end..))
        else {
            return Err(bad());
        };
        let Ok(value) = num_str.parse::<u64>() else {
            return Err(bad());
        };
        let (seg, next) = if let Some(r) = after_num.strip_prefix("ms") {
            (Duration::from_millis(value), r)
        } else if let Some(r) = after_num.strip_prefix('s') {
            (Duration::from_secs(value), r)
        } else if let Some(r) = after_num.strip_prefix('m') {
            let secs = value.checked_mul(60).ok_or_else(bad)?;
            (Duration::from_secs(secs), r)
        } else if let Some(r) = after_num.strip_prefix('h') {
            let secs = value.checked_mul(3600).ok_or_else(bad)?;
            (Duration::from_secs(secs), r)
        } else {
            return Err(bad());
        };
        total = total.checked_add(seg).ok_or_else(bad)?;
        rest = next;
    }
    Ok(total)
}

fn apply_node_resource_flag(
    state: &mut ParseState,
    flag: &str,
    value: &str,
) -> Result<bool, ServerError> {
    match flag {
        "--node-cpu" => {
            let m = rk_api_meta::Quantity::parse(value)
                .ok()
                .and_then(|q| q.as_milli_i64())
                .filter(|&v| v > 0)
                .ok_or_else(|| err_config(format!("invalid --node-cpu {value:?}")))?;
            state.cfg.node_resources.cpu_millis = Some(m);
        }
        "--node-memory" => {
            let b = rk_api_meta::Quantity::parse(value)
                .ok()
                .and_then(|q| q.as_bytes_i64())
                .filter(|&v| v > 0)
                .ok_or_else(|| err_config(format!("invalid --node-memory {value:?}")))?;
            state.cfg.node_resources.memory_bytes = Some(b);
        }
        "--max-pods" => {
            let n = value
                .parse::<u32>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| err_config(format!("invalid --max-pods {value:?}")))?;
            state.cfg.node_resources.pods = Some(n);
        }
        "--system-reserved-cpu" => {
            let m = rk_api_meta::Quantity::parse(value)
                .ok()
                .and_then(|q| q.as_milli_i64())
                .filter(|&v| v >= 0)
                .ok_or_else(|| err_config(format!("invalid --system-reserved-cpu {value:?}")))?;
            state.cfg.node_resources.reserved_cpu_millis = Some(m);
        }
        "--system-reserved-memory" => {
            let b = rk_api_meta::Quantity::parse(value)
                .ok()
                .and_then(|q| q.as_bytes_i64())
                .filter(|&v| v >= 0)
                .ok_or_else(|| err_config(format!("invalid --system-reserved-memory {value:?}")))?;
            state.cfg.node_resources.reserved_memory_bytes = Some(b);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// A boolean switch: bare `--flag` (or `--flag=true`) enables it and
/// `--flag=false` disables it; any other inline value is rejected (so
/// `--spawn-runtime=false` can never silently enable managed mode).
fn bool_switch(flag: &str, inline_val: Option<&str>) -> Result<bool, ServerError> {
    match inline_val {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(v) => Err(err_config(format!(
            "invalid value {v:?} for {flag} (expected `{flag}`, `{flag}=true` or `{flag}=false`)"
        ))),
    }
}

/// Resolves who owns the runtime's cgroups: `--rt-cgroup-parent` names the
/// managed runtime's parent with `--spawn-runtime`, else an external
/// `rustkube-rt`'s (`--runtime-socket`) own `--cgroup-parent`, where the
/// built-in metrics API reads its pod cgroups (never with `--fake-runtime`).
fn apply_runtime_ownership(state: &mut ParseState, spawn_runtime: bool) -> Result<(), ServerError> {
    if state.cfg.managed_runtime.is_some() && !spawn_runtime {
        return Err(err_config("--runtime-bin-dir requires --spawn-runtime"));
    }
    if spawn_runtime {
        let parent = state.rt_cgroup_parent.take();
        let rt = managed(state);
        if let Some(parent) = parent {
            rt.cgroup_parent = parent;
        }
    } else if let Some(parent) = state.rt_cgroup_parent.take() {
        // An external `rustkube-rt` (`--runtime-socket`) started with its own
        // `--cgroup-parent`: the built-in metrics API reads its pod cgroups
        // there (never with --fake-runtime).
        if state.fake_runtime {
            return Err(err_config(
                "--rt-cgroup-parent requires --spawn-runtime or an external --runtime-socket \
                 runtime (not --fake-runtime)",
            ));
        }
        state.cfg.external_rt_cgroup_parent = Some(parent);
    }
    Ok(())
}

/// Parses command-line arguments (excluding argv[0]).
///
/// # Errors
/// [`ServerError`] on unrecognized flags or invalid values.
pub fn parse_args<I, S>(args: I) -> Result<Command, ServerError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let first = items.first().map_or("", String::as_str);
    if items.is_empty() || matches!(first, "-h" | "--help" | "help") {
        return Ok(Command::Help);
    }
    if matches!(first, "-V" | "--version" | "version") {
        return Ok(Command::Version);
    }
    if let Some(cmd) = parse_ha_modes(first, items.get(1..).unwrap_or_default())? {
        return Ok(cmd);
    }
    if first == "store" {
        return parse_store_args(items.get(1..).unwrap_or(&[]));
    }
    if first != "server" {
        return Err(err_config(format!(
            "unknown subcommand {first:?} (expected `server --single-node` or `store delete-key`)"
        )));
    }

    // Flags from `--config` / RUSTKUBE_CONFIG / /etc/rustkube/config.yaml
    // come first, so the command line overrides them.
    let env_config = std::env::var("RUSTKUBE_CONFIG").ok();
    let items: Vec<String> = core::iter::once("server".to_owned())
        .chain(crate::config_file::with_config_args(
            items.get(1..).unwrap_or_default().to_vec(),
            env_config.as_deref(),
            Path::new(crate::config_file::DEFAULT_CONFIG_PATH),
        )?)
        .collect();
    let mut state = ParseState::new();
    let mut spawn_runtime = false;
    let mut stop_runtime_on_exit = false;
    // Flags given explicitly, so quick-start defaults never override them.
    let mut seen: Vec<&str> = Vec::new();
    let mut no_metrics = false;
    let mut default_cni = true;
    let mut reseal = false;
    let mut i = 1usize;

    while let Some(arg) = items.get(i) {
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        let switch = || bool_switch(flag, inline_val);
        seen.push(flag);
        if let Some(set) = cfg_switch(flag) {
            set(&mut state.cfg, switch()?);
            i += 1;
            continue;
        }
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--single-node" => state.single_node = switch()?,
            #[cfg(not(feature = "console"))]
            "--enable-console" => {
                return Err(err_config(
                    "--enable-console requires the opt-in `console` feature (rebuild with `cargo build --features console`)",
                ));
            }
            "--reseal-encryption-marker" => reseal = switch()?,
            "--ha-cluster" => {
                let on = switch()?;
                state.ha_cluster = on;
                if on {
                    state.ha_touched = true;
                }
            }
            // Every boolean switch is last-wins: a later `--flag=false`
            // restores the default instead of being ignored.
            "--ephemeral" => {
                state.cfg.storage = if switch()? {
                    StorageMode::Ephemeral
                } else {
                    ServerConfig::new(DEFAULT_DATA_DIR).storage
                };
            }
            "--no-metrics" => no_metrics = switch()?,
            // Consumed by `diagnose::OutputOptions::scan` before parsing.
            "--no-preflight" => {
                let _skip = switch()?;
            }
            "--no-default-cni" => default_cni = !switch()?,
            "--fake-runtime" => state.fake_runtime = switch()?,
            "--spawn-runtime" => spawn_runtime = switch()?,
            "--stop-runtime-on-exit" => stop_runtime_on_exit = switch()?,
            "--wal-fdatasync" => {
                state.cfg.wal.sync = if switch()? {
                    WalSync::Fdatasync
                } else {
                    ServerConfig::new(DEFAULT_DATA_DIR).wal.sync
                };
            }
            "--auto-approve-serving-renewals" => {
                state.join_flags.approve_serving_renewals = switch()?;
            }
            "--enable-agent-join" => {
                if switch()? {
                    let _join = state.cfg.agent_join.get_or_insert_with(AgentJoin::default);
                } else {
                    state.cfg.agent_join = None;
                }
            }
            _ => {
                let value = flag_value(&items, &mut i, flag, inline_val)?;
                apply_flag(&mut state, flag, value)?;
            }
        }
        i += 1;
    }

    apply_quickstart_defaults(&mut state, &seen, &mut spawn_runtime, reseal);
    // An explicit `--cni-conf-dir` already cleared it.
    state.cfg.cni.default_config &= default_cni;
    let mut cmd = finalize_server_state(state, no_metrics, spawn_runtime)?;
    if stop_runtime_on_exit {
        apply_stop_runtime_on_exit(&mut cmd)?;
    }
    if reseal {
        return into_reseal(cmd, spawn_runtime);
    }
    Ok(cmd)
}

/// The value of a value-taking `flag`: `inline_val` (`--flag=V`) or the next
/// item (advancing `i`); a missing value names the flag, or says it is unknown.
fn flag_value(
    items: &[String],
    i: &mut usize,
    flag: &str,
    inline_val: Option<&str>,
) -> Result<String, ServerError> {
    if let Some(v) = inline_val {
        return Ok(v.to_owned());
    }
    *i += 1;
    items.get(*i).cloned().ok_or_else(|| {
        if is_known_flag(flag) {
            err_config(format!(
                "missing value for {flag} (write `{flag} VALUE` or `{flag}=VALUE`)"
            ))
            .with_code(ErrorCode::MissingFlagValue)
        } else {
            err_unknown_flag(flag)
        }
    })
}

/// `--stop-runtime-on-exit`: only meaningful for the server-owned runtime
/// (`--spawn-runtime`, explicit or the quick-start default).
fn apply_stop_runtime_on_exit(cmd: &mut Command) -> Result<(), ServerError> {
    match cmd {
        Command::RunSingleNode(cfg) => match cfg.managed_runtime.as_mut() {
            Some(m) => {
                m.stop_on_exit = true;
                Ok(())
            }
            None => Err(err_config(
                "--stop-runtime-on-exit requires the server-owned runtime (--spawn-runtime); an \
                 external --runtime-socket runtime is never stopped by the server",
            )),
        },
        _ => Ok(()),
    }
}

/// `--reseal-encryption-marker`: a single-node config with KMS becomes the reseal command.
fn into_reseal(cmd: Command, spawn_runtime: bool) -> Result<Command, ServerError> {
    let Command::RunSingleNode(cfg) = cmd else {
        return Ok(cmd);
    };
    if cfg.kms.is_none() {
        return Err(err_config(
            "--reseal-encryption-marker requires the cluster's KMS configuration (--kms-key-file / --kms-socket / --kms-config) with the NEW write key",
        ));
    }
    if spawn_runtime {
        return Err(err_config(
            "--reseal-encryption-marker never starts a runtime; drop --spawn-runtime",
        ));
    }
    Ok(Command::ResealEncryptionMarker(cfg))
}

fn finalize_server_state(
    mut state: ParseState,
    no_metrics: bool,
    spawn_runtime: bool,
) -> Result<Command, ServerError> {
    if no_metrics {
        state.cfg.metrics_bind_addr = None;
    }
    state
        .memory_overrides
        .apply_low_memory_server(&mut state.cfg);
    let ha_mode = state.ha_cluster || state.ha_touched;
    if state.single_node && ha_mode {
        return Err(err_config(
            "--single-node and HA cluster flags (--ha-cluster / --node-id / --initial-cluster) are mutually exclusive",
        ));
    }
    // Only an explicit `--single-node=false` gets here without a mode.
    if !state.single_node && !ha_mode && !state.cfg.disable_agent {
        return Err(err_config(
            "`--single-node=false` leaves `server` without a mode: drop it (one node is the default), or use `--no-agent` / `--ha-cluster` (with `--node-id` + `--initial-cluster`)",
        )
        .with_code(ErrorCode::MissingMode));
    }
    if ha_mode {
        if !state.wal_slots_explicit {
            state.cfg.wal.slots = DEFAULT_HA_WAL_SLOTS;
        }
        state.cfg.ha = Some(state.ha_cfg.clone());
    }
    // Resolve KMS encryption-at-rest flags (`--kms-key-file` / `--kms-socket` / `--kms-config` / `--encryption-provider-config`).
    let kms_sources = usize::from(state.kms_key_file.is_some())
        + usize::from(state.kms_socket.is_some())
        + usize::from(state.kms_config_file.is_some())
        + usize::from(state.encryption_provider_config.is_some());
    if kms_sources > 1 {
        return Err(err_config(
            "specify at most one of --kms-key-file, --kms-socket, --kms-config, or --encryption-provider-config",
        ));
    }
    if let Some(key_path) = state.kms_key_file.take() {
        state.cfg.kms = Some(KmsConfig::KeyFile {
            path: key_path,
            provider_name: state
                .kms_provider_name
                .take()
                .unwrap_or_else(|| DEFAULT_LOCAL_KMS_PROVIDER.to_owned()),
            key_id: state
                .kms_key_id
                .take()
                .unwrap_or_else(|| DEFAULT_LOCAL_KMS_KEY_ID.to_owned()),
            previous_keys: Vec::new(),
        });
    } else if let Some(sock_path) = state.kms_socket.take() {
        if state.kms_key_id.is_some() {
            return Err(err_config("--kms-key-id only applies to --kms-key-file"));
        }
        #[cfg(unix)]
        {
            state.cfg.kms = Some(KmsConfig::UnixSocket {
                socket: sock_path,
                provider_name: state
                    .kms_provider_name
                    .take()
                    .unwrap_or_else(|| DEFAULT_SOCKET_KMS_PROVIDER.to_owned()),
                timeout: rk_crypto_kms::DEFAULT_KMS_TIMEOUT,
            });
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err(err_config("--kms-socket is only supported on Unix"));
        }
    } else if let Some(cfg_path) = state.kms_config_file.take() {
        if state.kms_provider_name.is_some() || state.kms_key_id.is_some() {
            return Err(err_config(
                "--kms-provider-name / --kms-key-id cannot be combined with --kms-config",
            ));
        }
        state.cfg.kms = Some(parse_kms_config_file(&cfg_path)?);
    } else if let Some(ep_path) = state.encryption_provider_config.take() {
        if state.kms_provider_name.is_some() || state.kms_key_id.is_some() {
            return Err(err_config(
                "--kms-provider-name / --kms-key-id cannot be combined with --encryption-provider-config",
            ));
        }
        state.cfg.kms = Some(KmsConfig::EncryptionProviderConfig { path: ep_path });
    } else if state.kms_provider_name.is_some() || state.kms_key_id.is_some() {
        return Err(err_config(
            "--kms-provider-name / --kms-key-id require --kms-key-file or --kms-socket",
        ));
    }
    if !state.cni_bin_dirs.is_empty() {
        state.cfg.cni.bin_dirs = core::mem::take(&mut state.cni_bin_dirs);
    }
    apply_runtime_ownership(&mut state, spawn_runtime)?;
    state.join_flags.apply(state.cfg.agent_join.as_mut())?;
    state.cfg.runtime = runtime_mode(&mut state)?;
    state.cfg.eviction = state
        .eviction
        .build()
        .map_err(|e| err_config(format!("invalid --eviction-* flags: {e}")))?;
    state.cfg.node_shutdown = rk_kubelet::node_shutdown::NodeShutdownConfig::from_flags(
        state.shutdown.period,
        state.shutdown.critical,
        state.shutdown.by_priority.take(),
    )
    .map_err(|e| err_config(format!("invalid --shutdown-grace-period* flags: {e}")))?;
    state.cfg.validate()?;
    Ok(Command::RunSingleNode(Box::new(state.cfg)))
}

/// The kubelet runtime selected by `--fake-runtime` / `--cri-endpoint` /
/// `--runtime-socket` (mutually exclusive).
fn runtime_mode(state: &mut ParseState) -> Result<RuntimeMode, ServerError> {
    let cri = state.cri_endpoint.take();
    let staging = state.cri_staging_root.take();
    if cri.is_none() && staging.is_some() {
        return Err(err_config("--cri-staging-root requires --cri-endpoint"));
    }
    let Some(socket) = cri else {
        return Ok(if state.fake_runtime {
            RuntimeMode::Fake
        } else {
            RuntimeMode::Rt {
                socket: core::mem::take(&mut state.runtime_socket),
            }
        });
    };
    if state.fake_runtime || state.runtime_socket_set {
        return Err(err_config(
            "--cri-endpoint cannot be combined with --fake-runtime or --runtime-socket",
        ));
    }
    #[cfg(feature = "cri")]
    {
        Ok(RuntimeMode::Cri {
            socket,
            staging_root: staging
                .unwrap_or_else(|| PathBuf::from(crate::config::DEFAULT_CRI_STAGING_ROOT)),
        })
    }
    #[cfg(not(feature = "cri"))]
    {
        let _unused = (socket, staging);
        Err(err_config(
            "--cri-endpoint needs a rustkube-server-single built with the opt-in `cri` feature (`cargo build --features cri`)",
        ))
    }
}
fn parse_num<T: core::str::FromStr>(flag: &str, value: &str) -> Result<T, ServerError>
where
    T::Err: core::fmt::Display,
{
    value
        .parse::<T>()
        .map_err(|e| err_config(format!("invalid {flag} {value:?}: {e}")))
}

/// Splits `--flag=value` / `--flag value` pairs: `(flag, inline value)`.
fn split_flag(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) if k.starts_with("--") => (k, Some(v)),
        _ => (arg, None),
    }
}

fn take_value(
    items: &[String],
    i: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<String, ServerError> {
    if let Some(v) = inline {
        return Ok(v.to_owned());
    }
    *i += 1;
    items
        .get(*i)
        .cloned()
        .ok_or_else(|| err_config(format!("missing value for {flag}")))
}

fn apply_ha_flag(cfg: &mut HaVoterConfig, flag: &str, value: &str) -> Result<(), ServerError> {
    if let Some(res) = apply_history_flag(&mut cfg.history, flag, value) {
        return res;
    }
    match flag {
        "--data-dir" => cfg.data_dir = PathBuf::from(value),
        "--node-id" => cfg.node_id = parse_num(flag, value)?,
        "--initial-cluster" => cfg.initial_cluster = parse_initial_cluster(value)?,
        "--cluster-id" => value.clone_into(&mut cfg.cluster_token),
        "--raft-bind-addr" => cfg.raft_bind_addr = Some(parse_num(flag, value)?),
        "--raft-tls-dir" => cfg.tls_dir = Some(PathBuf::from(value)),
        "--raft-dns-suffix" => value.clone_into(&mut cfg.dns_suffix),
        "--client-bind-addr" => cfg.client_bind_addr = parse_num(flag, value)?,
        "--raft-tick-ms" => {
            cfg.tick = std::time::Duration::from_millis(parse_num(flag, value)?);
        }
        "--raft-election-ticks" => cfg.election_ticks = parse_num(flag, value)?,
        "--write-timeout-ms" => {
            cfg.write_timeout = std::time::Duration::from_millis(parse_num(flag, value)?);
        }
        "--fault-wal-stall-file" => cfg.fault_wal_stall_file = Some(PathBuf::from(value)),
        "--wal-segment-mib" => {
            let mib: u64 = parse_num(flag, value)?;
            cfg.wal.segment_bytes = mib
                .checked_shl(20)
                .filter(|b| b >> 20 == mib)
                .ok_or_else(|| err_config("--wal-segment-mib overflow"))?;
        }
        "--wal-slots" => cfg.wal.slots = parse_num(flag, value)?,
        "--memory-profile" => cfg.memory_profile = MemoryProfile::parse(value)?,
        other => {
            return Err(err_config(format!(
                "unrecognized flag {other:?} for `server --ha-voter`"
            )));
        }
    }
    Ok(())
}

/// `ha-pki ...`, `preflight ...`, `csi-clear-stale-publication ...`, and
/// `server --ha-voter ...`; `None` for every other invocation (the
/// `--single-node` parser runs unchanged).
fn parse_ha_modes(first: &str, rest: &[String]) -> Result<Option<Command>, ServerError> {
    if first == "ha-pki" {
        return parse_ha_pki(rest).map(Some);
    }
    if first == "preflight" {
        return parse_preflight(rest).map(Some);
    }
    if first == "csi-clear-stale-publication" {
        return parse_csi_clear_stale_publication(rest).map(Some);
    }
    let voter = rest
        .iter()
        .any(|a| a == "--ha-voter" || a.starts_with("--ha-voter="));
    if first == "server" && voter {
        return parse_ha_voter(rest).map(|c| Some(Command::RunHaVoter(Box::new(c))));
    }
    Ok(None)
}

/// Parses `preflight ...` (`items` excludes `preflight`).
fn parse_preflight(items: &[String]) -> Result<Command, ServerError> {
    let mut cfg = ServerConfig::new(DEFAULT_DATA_DIR);
    let mut i = 0usize;
    while let Some(arg) = items.get(i) {
        let (flag, inline) = split_flag(arg);
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--data-dir" => cfg.data_dir = PathBuf::from(take_value(items, &mut i, flag, inline)?),
            "--adopt-k3s-local-path" => cfg.adopt_k3s_local_path = bool_switch(flag, inline)?,
            "--no-local-csi" => cfg.local_csi = !bool_switch(flag, inline)?,
            "--disable-agent" => cfg.disable_agent = bool_switch(flag, inline)?,
            other => {
                return Err(err_config(format!(
                    "unrecognized flag {other:?} for `preflight`"
                )));
            }
        }
        i += 1;
    }
    Ok(Command::Preflight(Box::new(cfg)))
}

/// Parses `csi-clear-stale-publication ...` (`items` excludes subcommand name).
fn parse_csi_clear_stale_publication(items: &[String]) -> Result<Command, ServerError> {
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut volume_id: Option<String> = None;
    let mut target: Option<PathBuf> = None;
    let mut confirm_consumers_stopped = false;
    let mut i = 0usize;
    while let Some(arg) = items.get(i) {
        let (flag, inline) = split_flag(arg);
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--data-dir" => data_dir = PathBuf::from(take_value(items, &mut i, flag, inline)?),
            "--volume" => volume_id = Some(take_value(items, &mut i, flag, inline)?),
            "--target" => target = Some(PathBuf::from(take_value(items, &mut i, flag, inline)?)),
            "--confirm-consumers-stopped" => {
                confirm_consumers_stopped = bool_switch(flag, inline)?;
            }
            other => {
                return Err(err_config(format!(
                    "unrecognized flag {other:?} for `csi-clear-stale-publication`"
                )));
            }
        }
        i += 1;
    }
    let Some(volume_id) = volume_id.filter(|v| !v.is_empty()) else {
        return Err(err_config(
            "`csi-clear-stale-publication` requires --volume <VOLUME_ID>",
        ));
    };
    let Some(target) = target.filter(|p| !p.as_os_str().is_empty()) else {
        return Err(err_config(
            "`csi-clear-stale-publication` requires --target <TARGET_PATH>",
        ));
    };
    Ok(Command::CsiClearStalePublication {
        data_dir,
        volume_id,
        target,
        confirm_consumers_stopped,
    })
}

/// Parses `server --ha-voter ...` (`items` excludes `server`).
fn parse_ha_voter(items: &[String]) -> Result<HaVoterConfig, ServerError> {
    let mut cfg = HaVoterConfig::default();
    let mut overrides = crate::memory_profile::MemoryOverrideFlags::default();
    let mut voter = false;
    let mut i = 0usize;
    while let Some(arg) = items.get(i) {
        let (flag, inline) = split_flag(arg);
        match flag {
            "--ha-voter" => voter = bool_switch(flag, inline)?,
            "--single-node" => {
                return Err(err_config(
                    "--ha-voter and --single-node are mutually exclusive",
                ));
            }
            "--wal-fdatasync" => {
                cfg.wal.sync = if bool_switch(flag, inline)? {
                    WalSync::Fdatasync
                } else {
                    HaVoterConfig::default().wal.sync
                };
            }
            "--allow-volatile-wal" => cfg.wal.allow_volatile = bool_switch(flag, inline)?,
            _ => {
                let value = take_value(items, &mut i, flag, inline)?;
                overrides.record(flag);
                apply_ha_flag(&mut cfg, flag, &value)?;
            }
        }
        i += 1;
    }
    overrides.apply_low_memory_ha_voter(&mut cfg);
    if !voter {
        return Err(err_config("`--ha-voter=false` selects no server mode"));
    }
    if cfg.initial_cluster.is_empty() {
        return Err(err_config("`server --ha-voter` requires --initial-cluster"));
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Parses `ha-pki ...` (`items` excludes `ha-pki`).
fn parse_ha_pki(items: &[String]) -> Result<Command, ServerError> {
    let mut out = None;
    let mut voters = vec![1, 2, 3];
    let mut dns_suffix = DEFAULT_RAFT_DNS_SUFFIX.to_owned();
    let mut extra_sans = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = items.get(i) {
        let (flag, inline) = split_flag(arg);
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--out" => out = Some(PathBuf::from(take_value(items, &mut i, flag, inline)?)),
            "--dns-suffix" => dns_suffix = take_value(items, &mut i, flag, inline)?,
            "--san" => extra_sans.push(take_value(items, &mut i, flag, inline)?),
            "--voters" => {
                let raw = take_value(items, &mut i, flag, inline)?;
                voters = raw
                    .split(',')
                    .map(|v| parse_num::<u64>(flag, v.trim()))
                    .collect::<Result<_, _>>()?;
            }
            other => {
                return Err(err_config(format!(
                    "unrecognized flag {other:?} for `ha-pki`"
                )));
            }
        }
        i += 1;
    }
    let out = out.ok_or_else(|| err_config("`ha-pki` requires --out <DIR>"))?;
    let mut sorted = voters.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != voters.len() || sorted.contains(&0) {
        return Err(err_config("--voters must be unique non-zero ids"));
    }
    Ok(Command::HaPki {
        out,
        voters,
        dns_suffix,
        extra_sans,
    })
}

fn parse_store_args(items: &[String]) -> Result<Command, ServerError> {
    let sub = items.first().map_or("", String::as_str);
    if items.is_empty() || matches!(sub, "-h" | "--help" | "help") {
        return Ok(Command::Help);
    }
    if sub != "delete-key" {
        return Err(err_config(format!(
            "unknown `store` subcommand {sub:?} (expected `delete-key`)"
        )));
    }

    let mut data_dir: Option<PathBuf> = None;
    let mut key: Option<String> = None;
    let mut dry_run = false;
    let mut wal = WalTuning::default();
    let mut wal_slots_explicit = false;
    let mut wal_segment_mib_explicit = false;
    let mut end_of_flags = false;
    let mut i = 1usize;

    while let Some(arg) = items.get(i) {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && arg.starts_with('-') {
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                _ => (arg.as_str(), None),
            };
            match flag {
                "-h" | "--help" => return Ok(Command::Help),
                "-V" | "--version" => return Ok(Command::Version),
                "--dry-run" => dry_run = bool_switch(flag, inline_val)?,
                "--wal-fdatasync" => {
                    wal.sync = if bool_switch(flag, inline_val)? {
                        WalSync::Fdatasync
                    } else {
                        WalSync::Probe
                    };
                }
                "--allow-volatile-wal" => wal.allow_volatile = bool_switch(flag, inline_val)?,
                "--data-dir" | "--wal-segment-mib" | "--wal-slots" => {
                    let value = match inline_val {
                        Some(v) => v.to_owned(),
                        None => {
                            i += 1;
                            items
                                .get(i)
                                .cloned()
                                .ok_or_else(|| err_config(format!("missing value for {flag}")))?
                        }
                    };
                    if flag == "--data-dir" {
                        data_dir = Some(PathBuf::from(value));
                    } else if flag == "--wal-segment-mib" {
                        let mib: u64 = value.parse().map_err(|e| {
                            err_config(format!("invalid --wal-segment-mib {value:?}: {e}"))
                        })?;
                        wal.segment_bytes = mib
                            .checked_mul(1u64 << 20)
                            .ok_or_else(|| err_config("--wal-segment-mib overflow"))?;
                        wal_segment_mib_explicit = true;
                    } else {
                        wal.slots = value.parse::<u32>().map_err(|e| {
                            err_config(format!("invalid --wal-slots {value:?}: {e}"))
                        })?;
                        wal_slots_explicit = true;
                    }
                }
                other => return Err(err_config(format!("unrecognized flag {other:?}"))),
            }
        } else if key.is_none() {
            key = Some(arg.clone());
        } else {
            return Err(err_config(format!(
                "unexpected extra positional argument {arg:?} (`store delete-key` deletes exactly one key)"
            )));
        }
        i += 1;
    }

    let Some(data_dir) = data_dir else {
        return Err(err_config(
            "`store delete-key` requires `--data-dir <PATH>`",
        ));
    };
    let Some(key) = key else {
        return Err(err_config("`store delete-key` requires exactly one <KEY>"));
    };
    let cfg = StoreDeleteKeyConfig {
        data_dir,
        key,
        dry_run,
        wal,
        wal_slots_explicit,
        wal_segment_mib_explicit,
    };
    cfg.validate()?;
    Ok(Command::StoreDeleteKey(Box::new(cfg)))
}

/// Upper bound of a `--bootstrap-token-file`.
const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// Reads `--bootstrap-token-file`: a regular (never symlinked) file of at
/// most 64 KiB without group/other permission bits, one `<id>.<secret>` per
/// non-empty, non-`#` line.
fn read_bootstrap_token_file(path: &std::path::Path) -> Result<Vec<String>, ServerError> {
    use std::io::Read as _;
    let shown = path.display();
    #[cfg(unix)]
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(err_config(format!(
            "--bootstrap-token-file {shown} must be a regular file of at most 64 KiB"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(err_config(format!(
                "--bootstrap-token-file {shown} must not be accessible by group/other (chmod 600)"
            )));
        }
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    file.take(MAX_TOKEN_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| err_config(format!("--bootstrap-token-file {shown}: {e}")))?;
    let mut tokens = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        rk_authn::BootstrapToken::parse(line).map_err(|e| {
            err_config(format!(
                "--bootstrap-token-file {shown}: invalid token: {e}"
            ))
        })?;
        tokens.push(line.to_owned());
    }
    if tokens.is_empty() {
        return Err(err_config(format!(
            "--bootstrap-token-file {shown} contains no token"
        )));
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_policy_flag() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let mode = |extra: &[&str]| match parse_args(base.iter().chain(extra).copied()) {
            Ok(Command::RunSingleNode(cfg)) => Ok(cfg.network_policy),
            Ok(_) => panic!("expected RunSingleNode"),
            Err(e) => Err(e),
        };
        assert_eq!(mode(&[]).unwrap(), rk_proxy::NetworkPolicyMode::Native);
        assert_eq!(
            mode(&["--network-policy", "off"]).unwrap(),
            rk_proxy::NetworkPolicyMode::Off
        );
        assert_eq!(
            mode(&["--network-policy=native"]).unwrap(),
            rk_proxy::NetworkPolicyMode::Native
        );
        assert!(mode(&["--network-policy", "calico"]).is_err());
        assert!(USAGE.contains("--network-policy"));
    }

    #[test]
    fn proxy_mode_flag() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let mode = |extra: &[&str]| match parse_args(base.iter().chain(extra).copied()) {
            Ok(Command::RunSingleNode(cfg)) => Ok(cfg.proxy_mode),
            Ok(_) => panic!("expected RunSingleNode"),
            Err(e) => Err(e),
        };
        assert_eq!(mode(&[]).unwrap(), rk_proxy::ProxyMode::Nftables);
        assert_eq!(
            mode(&["--proxy-mode", "hybrid"]).unwrap(),
            rk_proxy::ProxyMode::Hybrid
        );
        assert_eq!(
            mode(&["--proxy-mode=nftables"]).unwrap(),
            rk_proxy::ProxyMode::Nftables
        );
        assert!(mode(&["--proxy-mode", "ipvs"]).is_err());
        assert!(USAGE.contains("--proxy-mode"));
    }

    /// R4 P1-2: the hybrid socket-LB pin root is a CLI flag (absolute only),
    /// defaulting to the shipped bpffs root.
    #[test]
    fn proxy_bpf_pin_root_flag() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let root = |extra: &[&str]| match parse_args(base.iter().chain(extra).copied()) {
            Ok(Command::RunSingleNode(cfg)) => Ok(cfg.proxy_bpf_pin_root),
            Ok(_) => panic!("expected RunSingleNode"),
            Err(e) => Err(e),
        };
        assert_eq!(
            root(&[]).unwrap(),
            PathBuf::from(rk_proxy::rk_proxy_ebpf::DEFAULT_PIN_ROOT)
        );
        assert_eq!(
            root(&["--proxy-bpf-pin-root", "/sys/fs/bpf/rk-test"]).unwrap(),
            PathBuf::from("/sys/fs/bpf/rk-test")
        );
        assert_eq!(
            root(&["--proxy-bpf-pin-root=/tmp/pins"]).unwrap(),
            PathBuf::from("/tmp/pins")
        );
        assert!(root(&["--proxy-bpf-pin-root", "relative/pins"]).is_err());
        assert!(root(&["--proxy-bpf-pin-root"]).is_err());
        assert!(USAGE.contains("--proxy-bpf-pin-root"));
    }

    #[test]
    fn enable_agent_join_and_token_file() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let Command::RunSingleNode(cfg) =
            parse_args(base.into_iter().chain(["--enable-agent-join"])).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        let join = cfg.agent_join.as_ref().unwrap();
        assert!(join.bootstrap_tokens.is_empty(), "enrollment closed");
        cfg.validate().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens");
        std::fs::write(&path, "# comment\n\nabcdef.0123456789abcdef\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let p = path.to_str().unwrap();
            assert!(
                parse_args(base.into_iter().chain(["--bootstrap-token-file", p])).is_err(),
                "group/other-readable token file must be refused"
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(
                parse_args(
                    base.into_iter()
                        .chain(["--bootstrap-token-file", link.to_str().unwrap()])
                )
                .is_err(),
                "symlinked token file must be refused"
            );
        }
        let p = path.to_str().unwrap();
        let Command::RunSingleNode(cfg) =
            parse_args(base.into_iter().chain(["--bootstrap-token-file", p])).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.agent_join.as_ref().unwrap().bootstrap_tokens,
            vec!["abcdef.0123456789abcdef".to_owned()]
        );
        std::fs::write(&path, "not-a-token\n").unwrap();
        assert!(parse_args(base.into_iter().chain(["--bootstrap-token-file", p])).is_err());
    }

    #[test]
    fn parses_agent_join_flags() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let cmd = parse_args(base.into_iter().chain([
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--bootstrap-token=ghijkl.0123456789abcdef",
            "--kubelet-cert-ttl-secs",
            "7200",
        ]))
        .unwrap();
        let Command::RunSingleNode(cfg) = cmd else {
            panic!("expected RunSingleNode");
        };
        let join = cfg.agent_join.as_ref().unwrap();
        assert_eq!(join.bootstrap_tokens.len(), 2);
        assert_eq!(join.kubelet_cert_ttl, std::time::Duration::from_secs(7200));
        assert!(!format!("{cfg:?}").contains("0123456789abcdef"));
        // Default: single-node only (no join).
        let Command::RunSingleNode(plain) = parse_args(base).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(plain.agent_join.is_none());
        for bad in [
            &["--bootstrap-token", "not-a-token"][..],
            &["--kubelet-cert-ttl-secs", "7200"],
            &[
                "--bootstrap-token",
                "abcdef.0123456789abcdef",
                "--kubelet-cert-ttl-secs",
                "60",
            ],
        ] {
            assert!(
                parse_args(base.iter().copied().chain(bad.iter().copied())).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn parses_single_node_flags() {
        let cmd = parse_args([
            "server",
            "--single-node",
            "--data-dir",
            "/tmp/rk",
            "--bind-addr=127.0.0.1:0",
            "--node-name",
            "node-a",
            "--ephemeral",
            "--fake-runtime",
            "--no-metrics",
        ])
        .unwrap();
        let Command::RunSingleNode(cfg) = cmd else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/rk"));
        assert_eq!(cfg.bind_addr.port(), 0);
        assert_eq!(cfg.node_name, "node-a");
        assert_eq!(cfg.storage, StorageMode::Ephemeral);
        assert_eq!(cfg.runtime, RuntimeMode::Fake);
        assert!(cfg.metrics_bind_addr.is_none());
    }

    /// R2 P2: boolean switches are last-wins — a later `=false` restores
    /// the default instead of being ignored.
    #[test]
    fn boolean_switches_honor_a_later_false() {
        let parse = |extra: &[&str]| {
            let mut a = vec!["server", "--single-node"];
            a.extend_from_slice(extra);
            match parse_args(a).unwrap() {
                Command::RunSingleNode(cfg) => cfg,
                _ => panic!("expected RunSingleNode"),
            }
        };
        let def = parse(&[]);
        let cfg = parse(&["--ephemeral", "--no-metrics", "--wal-fdatasync"]);
        assert_eq!(cfg.storage, StorageMode::Ephemeral);
        assert!(cfg.metrics_bind_addr.is_none());
        assert_eq!(cfg.wal.sync, WalSync::Fdatasync);
        let cfg = parse(&[
            "--ephemeral",
            "--no-metrics",
            "--wal-fdatasync",
            "--ephemeral=false",
            "--no-metrics=false",
            "--wal-fdatasync=false",
        ]);
        assert_eq!(cfg.storage, def.storage);
        assert_eq!(cfg.metrics_bind_addr, def.metrics_bind_addr);
        assert!(cfg.metrics_bind_addr.is_some());
        assert_eq!(cfg.wal.sync, def.wal.sync);
        assert_ne!(cfg.wal.sync, WalSync::Fdatasync);
    }

    /// Item 1: a stop detaches from the server-owned runtime by default;
    /// `--stop-runtime-on-exit` (flag or config key) restores the full stop
    /// and is refused without a server-owned runtime.
    #[test]
    fn stop_runtime_on_exit_selects_the_full_stop() {
        let stop_on_exit = |args: &[&str]| match parse_args(args.iter().copied()) {
            Ok(Command::RunSingleNode(c)) => (
                c.managed_runtime.as_ref().map(|m| m.stop_on_exit),
                c.tears_down_pods_on_stop(),
            ),
            other => panic!("expected RunSingleNode, got {other:?}"),
        };
        assert_eq!(stop_on_exit(&["server"]), (Some(false), false));
        assert_eq!(
            stop_on_exit(&["server", "--stop-runtime-on-exit"]),
            (Some(true), true)
        );
        assert_eq!(
            stop_on_exit(&["server", "--spawn-runtime", "--stop-runtime-on-exit=true"]),
            (Some(true), true)
        );
        assert_eq!(
            stop_on_exit(&["server", "--stop-runtime-on-exit=false"]),
            (Some(false), false)
        );
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("rk.yaml");
        std::fs::write(&f, "stop-runtime-on-exit: true\n").unwrap();
        let conf = format!("--config={}", f.display());
        assert_eq!(stop_on_exit(&["server", conf.as_str()]), (Some(true), true));
        let err = parse_args([
            "server",
            "--runtime-socket",
            "/run/ext/rt.sock",
            "--stop-runtime-on-exit",
        ])
        .unwrap_err();
        assert!(
            err.message().contains("requires the server-owned runtime"),
            "{err}"
        );
        assert!(USAGE.contains("--stop-runtime-on-exit"));
    }

    #[test]
    fn pod_network_backend_and_vxlan_flags() {
        use crate::pod_overlay::{PodNetworkBackend, VxlanSettings};
        let parse = |v: &[&str]| {
            let mut a = vec!["server", "--single-node"];
            a.extend_from_slice(v);
            parse_args(a).map(|c| match c {
                Command::RunSingleNode(c) => c.pod_overlay,
                other => panic!("expected RunSingleNode, got {other:?}"),
            })
        };
        let d = parse(&[]).unwrap();
        assert_eq!(d.backend, PodNetworkBackend::HostGw);
        assert_eq!(d.vxlan, VxlanSettings::default());
        let n = parse(&[
            "--pod-network-backend=auto",
            "--vxlan-vni",
            "4096",
            "--vxlan-port=8473",
            "--vxlan-device",
            "rk.vx2",
        ])
        .unwrap();
        assert_eq!(n.backend, PodNetworkBackend::Auto);
        assert_eq!(
            n.vxlan,
            VxlanSettings {
                device: "rk.vx2".to_owned(),
                vni: 4096,
                port: 8473
            }
        );
        for bad in [
            &["--pod-network-backend", "wireguard"][..],
            &["--vxlan-vni", "0"],
            &["--vxlan-port", "0"],
            &["--vxlan-device", "much-too-long-name"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        for flag in [
            "--pod-network-backend",
            "--vxlan-vni",
            "--vxlan-port",
            "--vxlan-device",
        ] {
            assert!(
                is_known_flag(flag),
                "{flag} (YAML config keys come from USAGE)"
            );
        }
    }

    #[test]
    fn parses_real_runtime_cni_and_registry_flags() {
        let cmd = parse_args([
            "server",
            "--single-node",
            "--spawn-runtime",
            "--runtime-socket=/run/rk/rt.sock",
            "--runtime-bin-dir",
            "/opt/rk/bin",
            "--rt-cgroup-parent",
            "/sys/fs/cgroup/rk",
            "--cni-conf-dir",
            "/etc/rk/cni",
            "--cni-bin-dir",
            "/opt/cni/bin",
            "--cni-bin-dir=/usr/lib/cni",
            "--insecure-registry",
            "127.0.0.1:5000",
        ])
        .unwrap();
        let Command::RunSingleNode(cfg) = cmd else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.runtime,
            RuntimeMode::Rt {
                socket: PathBuf::from("/run/rk/rt.sock")
            }
        );
        assert_eq!(
            cfg.managed_runtime,
            Some(ManagedRuntime {
                bin_dir: Some(PathBuf::from("/opt/rk/bin")),
                cgroup_parent: PathBuf::from("/sys/fs/cgroup/rk"),
                stop_on_exit: false,
            })
        );
        assert_eq!(cfg.cni.conf_dir, PathBuf::from("/etc/rk/cni"));
        assert_eq!(
            cfg.cni.bin_dirs,
            [PathBuf::from("/opt/cni/bin"), PathBuf::from("/usr/lib/cni")]
        );
        assert_eq!(cfg.insecure_registries, ["127.0.0.1:5000"]);

        // Defaults: the server owns its runtime, stock CNI dirs.
        let Command::RunSingleNode(cfg) = parse_args(["server", "--single-node"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_some());
        assert_eq!(cfg.cni.bin_dirs, [PathBuf::from("/opt/cni/bin")]);
        // An explicit external runtime is never replaced by a managed one.
        let Command::RunSingleNode(cfg) =
            parse_args(["server", "--runtime-socket", "/run/ext/rt.sock"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_none());
        assert!(cfg.cni.default_config && cfg.coredns);
        let flags = |v: &[&str]| {
            let mut a = vec!["server", "--single-node"];
            a.extend_from_slice(v);
            match parse_args(a) {
                Ok(Command::RunSingleNode(c)) => (c.cni.default_config, c.coredns),
                other => panic!("expected RunSingleNode, got {other:?}"),
            }
        };
        assert_eq!(flags(&["--no-default-cni"]), (false, true));
        assert_eq!(
            flags(&["--no-default-cni", "--no-default-cni=false"]),
            (true, true)
        );
        assert_eq!(
            flags(&["--cni-conf-dir=/etc/x", "--no-default-cni=false"]),
            (false, true)
        );
        assert_eq!(flags(&["--no-coredns"]), (true, false));
        assert!(USAGE.contains("--no-default-cni") && USAGE.contains("--no-coredns"));
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--single-node",
            "--pod-cidr",
            "10.42.0.0/16",
            "--node-cidr-mask-size=26",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.node_cidr_policy().map(|p| p.mask), Ok(26));
        assert!(parse_args(["server", "--node-cidr-mask-size", "x"]).is_err());

        // Managed-runtime knobs without --spawn-runtime, and with the fake runtime.
        assert!(
            parse_args([
                "server",
                "--single-node",
                "--spawn-runtime=false",
                "--runtime-bin-dir",
                "/x"
            ])
            .is_err()
        );
        assert!(
            parse_args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--rt-cgroup-parent=/sys/fs/cgroup/rk"
            ])
            .is_err()
        );
        assert!(
            parse_args([
                "server",
                "--single-node",
                "--spawn-runtime",
                "--fake-runtime"
            ])
            .is_err()
        );
        assert!(
            parse_args(["server", "--single-node", "--insecure-registry", "http://x"]).is_err()
        );
    }

    #[test]
    fn insecure_registry_requires_explicit_loopback_authorities() {
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--single-node",
            "--insecure-registry=localhost:9000",
            "--insecure-registry",
            "[::1]:80",
            "--insecure-registry",
            "127.1.2.3:123",
        ])
        .unwrap() else {
            panic!("expected single-node config")
        };
        assert_eq!(
            cfg.registry_config().unwrap().insecure_registries,
            ["localhost:9000", "[::1]:80", "127.1.2.3:123"]
        );
        for bad in [
            "registry.example:80",
            "10.0.0.1:80",
            "[::]:80",
            "localhost",
            "localhost:0",
            "user:registry-secret@localhost:80",
        ] {
            let err = parse_args(["server", "--single-node", "--insecure-registry", bad])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("--insecure-registry") && err.contains("loopback"),
                "{err}"
            );
            assert!(!err.contains("registry-secret"));
        }
    }

    /// Astra R1 P1 #4: an EXTERNAL runtime (`--runtime-socket`, no
    /// `--spawn-runtime`) started with a custom `--cgroup-parent` is
    /// described by `--rt-cgroup-parent`; it is never a managed runtime.
    #[test]
    fn rt_cgroup_parent_describes_an_external_runtime() {
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--single-node",
            "--runtime-socket=/run/ext/rt.sock",
            "--rt-cgroup-parent",
            "/sys/fs/cgroup/custom/rt",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_none());
        assert_eq!(
            cfg.runtime,
            RuntimeMode::Rt {
                socket: PathBuf::from("/run/ext/rt.sock")
            }
        );
        assert_eq!(
            cfg.external_rt_cgroup_parent,
            Some(PathBuf::from("/sys/fs/cgroup/custom/rt"))
        );
        // With --spawn-runtime it is the managed subtree's parent instead.
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--single-node",
            "--spawn-runtime",
            "--rt-cgroup-parent=/sys/fs/cgroup/custom/rt",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.external_rt_cgroup_parent, None);
        assert_eq!(
            cfg.managed_runtime.map(|m| m.cgroup_parent),
            Some(PathBuf::from("/sys/fs/cgroup/custom/rt"))
        );
        // Relative or `..` paths are refused for an external runtime (a
        // managed runtime takes a subtree name instead).
        for bad in ["custom/rt", "/sys/fs/cgroup/../rt", "../rt"] {
            let err = parse_args([
                "server",
                "--runtime-socket=/run/ext/rt.sock",
                "--rt-cgroup-parent",
                bad,
            ])
            .unwrap_err();
            assert!(err.message().contains("--rt-cgroup-parent"), "{bad}: {err}");
        }
    }

    #[test]
    fn no_aggregation_switch() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime"];
            v.extend_from_slice(extra);
            match parse_args(v).unwrap() {
                Command::RunSingleNode(cfg) => cfg.enable_aggregation,
                _ => panic!("expected RunSingleNode"),
            }
        };
        assert!(parse(&[]), "aggregation is on by default");
        assert!(!parse(&["--no-aggregation"]));
        assert!(parse(&["--no-aggregation", "--no-aggregation=false"]));
    }

    #[test]
    #[cfg(not(feature = "console"))]
    fn console_requires_an_opt_in_build() {
        assert!(!documented_flags().contains(&"--enable-console"));
        for flag in ["--enable-console", "--enable-console=true"] {
            let err = parse_args(["server", "--single-node", flag]).unwrap_err();
            assert!(err.message().contains("--features console"));
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "enable-console: true\n").unwrap();
        let err = parse_args(["server", "--config", path.to_str().unwrap()]).unwrap_err();
        assert!(err.message().contains("--features console"));
    }

    #[test]
    #[cfg(feature = "console")]
    fn console_is_opt_in_and_cli_overrides_yaml() {
        assert!(documented_flags().contains(&"--enable-console"));
        let parse = |extra: &[&str]| {
            let mut args = vec!["server", "--single-node", "--fake-runtime"];
            args.extend_from_slice(extra);
            let Command::RunSingleNode(cfg) = parse_args(args).unwrap() else {
                panic!("expected RunSingleNode");
            };
            cfg.enable_console
        };
        assert!(!parse(&[]));
        assert!(parse(&["--enable-console"]));
        assert!(parse_args(["server", "--enable-console=invalid"]).is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "enable-console: true\n").unwrap();
        let path = path.to_str().unwrap();
        assert!(parse(&["--config", path]));
        assert!(!parse(&["--config", path, "--enable-console=false"]));
    }

    #[test]
    fn metrics_api_is_on_by_default_and_no_metrics_api_turns_it_off() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime"];
            v.extend_from_slice(extra);
            match parse_args(v).unwrap() {
                Command::RunSingleNode(cfg) => cfg.enable_metrics_api,
                _ => panic!("expected RunSingleNode"),
            }
        };
        assert!(parse(&[]), "built-in metrics.k8s.io is on by default");
        assert!(ServerConfig::new(DEFAULT_DATA_DIR).enable_metrics_api);
        // `--enable-metrics-api` stays accepted (the release gates pass it).
        assert!(parse(&["--enable-metrics-api"]));
        assert!(parse(&["--enable-metrics-api=true"]));
        assert!(!parse(&[
            "--enable-metrics-api",
            "--enable-metrics-api=false"
        ]));
        assert!(!parse(&["--no-metrics-api"]));
        assert!(!parse(&["--no-metrics-api=true"]));
        assert!(parse(&["--no-metrics-api=false"]));
        assert!(!parse(&["--disable", "metrics-api"]));
        // Last wins.
        assert!(!parse(&["--enable-metrics-api", "--no-metrics-api"]));
        assert!(parse(&["--no-metrics-api", "--enable-metrics-api"]));
    }

    #[test]
    fn metrics_api_yaml_config_parity() {
        let dir = tempfile::TempDir::new().unwrap();
        let parse = |yaml: &str, extra: &[&str]| {
            let path = dir.path().join("config.yaml");
            std::fs::write(&path, yaml).unwrap();
            let path = path.to_str().unwrap().to_owned();
            let mut v = vec!["server", "--config", path.as_str(), "--fake-runtime"];
            v.extend_from_slice(extra);
            match parse_args(v).unwrap() {
                Command::RunSingleNode(cfg) => cfg.enable_metrics_api,
                _ => panic!("expected RunSingleNode"),
            }
        };
        assert!(parse("single-node: true\n", &[]));
        assert!(!parse("no-metrics-api: true\n", &[]));
        assert!(!parse("enable-metrics-api: false\n", &[]));
        assert!(parse("enable-metrics-api: true\n", &[]));
        assert!(!parse("disable:\n  - metrics-api\n", &[]));
        // The command line comes after the file, so it wins.
        assert!(parse("no-metrics-api: true\n", &["--enable-metrics-api"]));
        assert!(!parse("enable-metrics-api: true\n", &["--no-metrics-api"]));
    }

    mod auth_audit_tests;
    mod device_plugin_tests;

    #[test]
    fn shutdown_grace_flags_default_on_and_resolve_like_upstream() {
        use rk_kubelet::node_shutdown::{NodeShutdownConfig, PriorityGrace};
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node"];
            v.extend_from_slice(extra);
            match parse_args(v) {
                Ok(Command::RunSingleNode(cfg)) => Ok(cfg.node_shutdown),
                Ok(_) => panic!("expected RunSingleNode"),
                Err(e) => Err(e.to_string()),
            }
        };
        let secs = Duration::from_secs;
        assert_eq!(parse(&[]), Ok(NodeShutdownConfig::new(secs(30), secs(10))));
        assert_eq!(
            parse(&["--shutdown-grace-period=1m"]),
            Ok(NodeShutdownConfig::new(secs(60), secs(20)))
        );
        assert_eq!(
            parse(&[
                "--shutdown-grace-period",
                "45s",
                "--shutdown-grace-period-critical-pods=15s"
            ]),
            Ok(NodeShutdownConfig::new(secs(45), secs(15)))
        );
        assert!(!parse(&["--shutdown-grace-period=0"]).unwrap().enabled());
        let by = parse(&["--shutdown-grace-period-by-pod-priority=2000000000=10,0=20"]).unwrap();
        assert_eq!(
            by.groups(),
            vec![
                PriorityGrace {
                    priority: 0,
                    grace: secs(20)
                },
                PriorityGrace {
                    priority: 2_000_000_000,
                    grace: secs(10)
                }
            ]
        );
        assert!(
            parse(&[
                "--shutdown-grace-period=5s",
                "--shutdown-grace-period-critical-pods=6s"
            ])
            .unwrap_err()
            .contains("--shutdown-grace-period")
        );
        assert!(
            parse(&[
                "--shutdown-grace-period=30s",
                "--shutdown-grace-period-by-pod-priority=0=5"
            ])
            .is_err()
        );
        assert!(parse(&["--shutdown-grace-period-by-pod-priority=x"]).is_err());
        assert!(USAGE.contains("--shutdown-grace-period-critical-pods <DUR>"));
    }

    #[test]
    fn eviction_flags_are_parsed_in_kubelet_syntax() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(cfg) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.eviction,
            rk_kubelet::eviction::EvictionConfig::default()
        );
        let Command::RunSingleNode(cfg) = parse(&[
            "--eviction-hard=memory.available<1Gi",
            "--eviction-soft",
            "memory.available<2Gi",
            "--eviction-soft-grace-period=memory.available=30s",
            "--eviction-pressure-transition-period=20s",
            "--eviction-max-pod-grace-period=5",
            "--eviction-monitoring-period=2s",
            "--eviction-psi-accelerate=memory=25,io=off",
            "--eviction-psi-min=memory=5",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.eviction.thresholds.len(), 2);
        assert_eq!(
            cfg.eviction.pressure_transition_period,
            std::time::Duration::from_secs(20)
        );
        assert_eq!(cfg.eviction.max_pod_grace_period, 5);
        assert_eq!(
            cfg.eviction.monitoring_interval,
            std::time::Duration::from_secs(2)
        );
        assert_eq!(cfg.eviction.psi.accelerate_memory_some_avg10, Some(25.0));
        assert_eq!(cfg.eviction.psi.accelerate_io_some_avg10, None);
        assert_eq!(cfg.eviction.psi.min_memory_some_avg10, Some(5.0));
        assert!(parse(&["--eviction-hard=memory.bogus<1Gi"]).is_err());
        assert!(parse(&["--eviction-soft=memory.available<1Gi"]).is_err());
        assert!(parse(&["--eviction-max-pod-grace-period=-1"]).is_err());
        assert!(parse(&["--eviction-psi-accelerate=cpu=10"]).is_err());
        assert!(parse(&["--eviction-psi-min=memory=150"]).is_err());
    }

    #[test]
    fn boolean_switches_parse_inline_true_false_and_reject_other_values() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(cfg) = parse(&["--spawn-runtime=false"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(
            cfg.managed_runtime.is_none(),
            "=false must NOT enable managed mode"
        );
        let Command::RunSingleNode(cfg) = parse(&["--spawn-runtime=true"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_some());
        let Command::RunSingleNode(cfg) = parse(&["--spawn-runtime"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_some());
        for bad in [
            "--spawn-runtime=no",
            "--spawn-runtime=",
            "--spawn-runtime=0",
            "--fake-runtime=yes",
        ] {
            let err = parse(&[bad]).unwrap_err();
            assert!(err.message().contains("invalid value"), "{bad}: {err}");
        }
        // `=false` on a later flag overrides an earlier enable.
        let Command::RunSingleNode(cfg) =
            parse(&["--spawn-runtime", "--spawn-runtime=false"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_none());
        assert!(parse_args(["server", "--single-node=false"]).is_err());
        let Command::RunSingleNode(cfg) =
            parse(&["--ephemeral=false", "--fake-runtime=true"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.storage, ServerConfig::new("/x").storage);
        assert_eq!(cfg.runtime, RuntimeMode::Fake);
    }

    #[test]
    fn no_mode_flag_means_single_node_with_quickstart_defaults() {
        let Command::RunSingleNode(cfg) = parse_args(["server", "--data-dir", "/tmp/rk"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(!cfg.disable_agent);
        assert!(cfg.managed_runtime.is_some());
        // Pods must reach the API through the `kubernetes` Service.
        assert_eq!(cfg.bind_addr, QUICKSTART_BIND_ADDR);
        assert_eq!(cfg.healthz_port, 0);
        // Sandboxes keep the historical node identity and loopback listener.
        let Command::RunSingleNode(cfg) = parse_args(["server", "--fake-runtime"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.managed_runtime.is_none());
        assert_eq!(cfg.bind_addr, crate::config::DEFAULT_BIND_ADDR);
        assert_eq!(cfg.node_name, crate::config::DEFAULT_NODE_NAME);
        assert_eq!(cfg.node_ip, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(cfg.healthz_port, 0);
        // Explicit flags always win over the defaults.
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--node-name",
            "n1",
            "--node-ip",
            "10.0.0.9",
            "--healthz-port",
            "10248",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.node_name, "n1");
        assert_eq!(cfg.node_ip, IpAddr::from([10, 0, 0, 9]));
        assert_eq!(cfg.healthz_port, crate::config::DEFAULT_HEALTHZ_PORT);
        let Command::RunSingleNode(cfg) =
            parse_args(["server", "--fake-runtime", "--healthz-port=10248"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.healthz_port, 10248);
        let Command::RunSingleNode(cfg) = parse_args(["server", "--healthz-port=0"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.healthz_port, 0);
        assert!(parse_args(["server", "--healthz-port", "not-a-port"]).is_err());
        let Command::RunSingleNode(cfg) =
            parse_args(["server", "--bind-addr", "127.0.0.1:7443"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.bind_addr, "127.0.0.1:7443".parse().unwrap());
        // Reseal never starts a runtime, so no default --spawn-runtime.
        assert!(
            parse_args([
                "server",
                "--reseal-encryption-marker",
                "--kms-key-file",
                "/k"
            ])
            .is_ok_and(|c| matches!(c, Command::ResealEncryptionMarker(_)))
        );
    }

    /// Runs `f` with the parser's non-root defaults.
    fn as_user<T>(f: impl FnOnce() -> T) -> T {
        TEST_AS_ROOT.with(|c| c.set(false));
        let out = f();
        TEST_AS_ROOT.with(|c| c.set(true));
        out
    }

    #[test]
    fn non_root_bare_server_runs_the_control_plane_only() {
        let Command::RunSingleNode(cfg) =
            as_user(|| parse_args(["server", "--data-dir", "/tmp/rk"])).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.disable_agent, "no node without root");
        assert!(cfg.unprivileged_control_plane, "the start-up note is shown");
        assert!(cfg.managed_runtime.is_none(), "no runtime is spawned");
        assert_eq!(
            cfg.bind_addr,
            crate::config::DEFAULT_BIND_ADDR,
            "loopback API"
        );
        // Flags that are not about the node keep the default.
        let Command::RunSingleNode(cfg) = as_user(|| {
            parse_args([
                "server",
                "--data-dir",
                "/tmp/rk",
                "--no-metrics",
                "--event-ttl",
                "2h",
            ])
        })
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.disable_agent && cfg.unprivileged_control_plane);
    }

    #[test]
    fn non_root_with_an_explicit_node_choice_keeps_the_node() {
        for args in [
            &["server", "--single-node"][..],
            &["server", "--fake-runtime"],
            &["server", "--spawn-runtime"],
            &["server", "--runtime-socket", "/run/ext/rt.sock"],
            // `--cri-endpoint` counts as a node choice too; parsing it needs the
            // opt-in `cri` feature, so it is not exercised here.
        ] {
            let Command::RunSingleNode(cfg) = as_user(|| parse_args(args.iter().copied())).unwrap()
            else {
                panic!("expected RunSingleNode for {args:?}");
            };
            assert!(!cfg.disable_agent, "{args:?} asks for a node");
            assert!(!cfg.unprivileged_control_plane, "{args:?}");
        }
        // Explicit control plane only: same mode, no note.
        let Command::RunSingleNode(cfg) = as_user(|| parse_args(["server", "--no-agent"])).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.disable_agent && !cfg.unprivileged_control_plane);
        // `--single-node=false` is still a usage error, not a silent mode switch.
        let err = as_user(|| parse_args(["server", "--single-node=false"])).unwrap_err();
        assert!(err.to_string().contains("without a mode"), "{err}");
    }

    #[test]
    fn root_bare_server_still_runs_a_full_node() {
        let Command::RunSingleNode(cfg) = parse_args(["server", "--data-dir", "/tmp/rk"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(!cfg.disable_agent && !cfg.unprivileged_control_plane);
        assert!(cfg.managed_runtime.is_some());
    }

    #[test]
    fn quickstart_names_the_non_root_default() {
        assert!(QUICKSTART.contains("sudo rustkube server "), "{QUICKSTART}");
        assert!(
            QUICKSTART.contains("without root: control plane only"),
            "{QUICKSTART}"
        );
    }

    #[test]
    fn disable_list_and_no_agent_alias() {
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--disable",
            "proxy,metrics",
            "--disable=csi",
            "--fake-runtime",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(!cfg.enable_proxy && !cfg.local_csi && cfg.metrics_bind_addr.is_none());
        assert!(cfg.enable_controllers && cfg.coredns && cfg.cni.default_config);
        let Command::RunSingleNode(cfg) =
            parse_args(["server", "--disable=coredns,default-cni", "--fake-runtime"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(!cfg.coredns && !cfg.cni.default_config);
        let Command::RunSingleNode(cfg) = parse_args(["server", "--no-agent"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.disable_agent && cfg.managed_runtime.is_none());
        let err = parse_args(["server", "--disable", "proxi"]).unwrap_err();
        assert!(
            err.message().contains("did you mean proxy?"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn hostname_to_node_name() {
        assert_eq!(
            node_name_from_hostname("Build-Box-07\n").as_deref(),
            Some("build-box-07")
        );
        assert_eq!(
            node_name_from_hostname("a.b.example").as_deref(),
            Some("a.b.example")
        );
        assert_eq!(node_name_from_hostname("localhost"), None);
        assert_eq!(node_name_from_hostname("bad_name"), None);
        assert_eq!(node_name_from_hostname("-x"), None);
        assert_eq!(node_name_from_hostname(""), None);
    }

    #[test]
    fn unknown_flags_get_a_did_you_mean_hint_and_code() {
        // A trailing misspelt switch used to read "missing value for --spawn-runtim".
        let err = parse_args(["server", "--single-node", "--spawn-runtim"]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnknownFlag);
        assert!(
            err.message().contains("did you mean --spawn-runtime?"),
            "{}",
            err.message()
        );
        // A misspelt switch followed by another flag (its value slot swallowed it).
        let err =
            parse_args(["server", "--single-node", "--no-proxi", "--data-dir", "/x"]).unwrap_err();
        assert!(
            err.message().contains("did you mean --no-proxy?"),
            "{}",
            err.message()
        );
        let err = parse_args(["server", "--single-node", "--zzzzzzzz", "1"]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnknownFlag);
        assert!(!err.message().contains("did you mean"), "{}", err.message());
        assert_eq!(suggest_flag("--data-di"), Some("--data-dir"));
        // Within the typo budget (len / 4): "--bind-adress" is 4 edits away.
        assert_eq!(suggest_flag("--bind-addres"), Some("--bind-addr"));
    }

    #[test]
    fn known_value_flag_without_value_says_how_to_pass_it() {
        let err = parse_args(["server", "--single-node", "--data-dir"]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::MissingFlagValue);
        assert!(
            err.message().contains("--data-dir=VALUE"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn output_flags_are_accepted_and_validated() {
        assert!(matches!(
            parse_args([
                "server",
                "--single-node",
                "--error-format",
                "json",
                "--no-preflight"
            ]),
            Ok(Command::RunSingleNode(_))
        ));
        assert!(parse_args(["server", "--single-node", "--error-format=yaml"]).is_err());
        let flags = known_flags();
        for f in [
            "--single-node",
            "--data-dir",
            "--error-format",
            "--no-preflight",
            "--version",
        ] {
            assert!(flags.contains(&f), "{f} missing from USAGE scan");
        }
    }

    /// Astra R2 P1-2: PSA exemptions are operator-configurable.
    #[test]
    fn psa_exemption_flags_parse_comma_separated_and_repeatable() {
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--single-node",
            "--psa-exempt-usernames",
            "alice, system:serviceaccount:ci:deployer",
            "--psa-exempt-usernames=bob",
            "--psa-exempt-namespaces=kube-system,tools",
            "--psa-exempt-runtime-classes",
            "kata",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        let ex = &cfg.psa_exemptions;
        assert_eq!(
            ex.usernames.iter().map(String::as_str).collect::<Vec<_>>(),
            ["alice", "bob", "system:serviceaccount:ci:deployer"]
        );
        assert_eq!(
            ex.namespaces.iter().map(String::as_str).collect::<Vec<_>>(),
            ["kube-system", "tools"]
        );
        assert_eq!(
            ex.runtime_classes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["kata"]
        );
        let Command::RunSingleNode(cfg) = parse_args(["server", "--single-node"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.psa_exemptions,
            rk_admission::PodSecurityExemptions::default()
        );
        assert!(parse_args(["server", "--single-node", "--psa-exempt-namespaces=a,,b"]).is_err());
        assert!(parse_args(["server", "--single-node", "--psa-exempt-usernames"]).is_err());
    }

    #[test]
    fn anonymous_auth_flag_defaults_true_and_toggles() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(default_cfg) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(
            default_cfg.anonymous_auth,
            "--anonymous-auth must default to true (matching upstream kube-apiserver)"
        );

        let Command::RunSingleNode(off_cfg) = parse(&["--anonymous-auth=false"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(!off_cfg.anonymous_auth);

        let Command::RunSingleNode(on_cfg) =
            parse(&["--anonymous-auth=false", "--anonymous-auth=true"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(on_cfg.anonymous_auth);

        let Command::RunSingleNode(bare_cfg) =
            parse(&["--anonymous-auth=false", "--anonymous-auth"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(bare_cfg.anonymous_auth);

        assert!(parse(&["--anonymous-auth=maybe"]).is_err());
    }

    /// Audit round 2 DO1: upstream's `--service-account-issuer` (repeatable,
    /// duplicates rejected) and `--service-account-jwks-uri`.
    #[test]
    fn service_account_issuer_and_jwks_uri_flags() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(cfg) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.service_account_issuers.is_empty());
        assert!(cfg.service_account_jwks_uri.is_none());
        let Command::RunSingleNode(cfg) = parse(&[
            "--service-account-issuer",
            "https://a.example",
            "--service-account-issuer=https://b.example",
            "--service-account-jwks-uri=https://keys.example/jwks",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.service_account_issuers,
            ["https://a.example", "https://b.example"]
        );
        assert_eq!(
            cfg.service_account_jwks_uri.as_deref(),
            Some("https://keys.example/jwks")
        );
        let err = parse(&[
            "--service-account-issuer=https://a.example",
            "--service-account-issuer=https://a.example",
        ])
        .unwrap_err();
        assert!(err.message().contains("already specified"));

        // P1-1: non-URL issuer is accepted; unparseable additional URL issuer is rejected.
        let Command::RunSingleNode(cfg) = parse(&["--service-account-issuer=legacy-cluster"])
            .expect("non-URL issuer must parse and validate")
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.service_account_issuers, ["legacy-cluster"]);
        assert!(
            parse(&[
                "--service-account-issuer=https://a.example",
                "--service-account-issuer=https://old.example/%ZZ",
            ])
            .is_err()
        );

        // P1-2: empty --service-account-jwks-uri means derive from external address;
        // fragment (#v1) is allowed; http:// stays rejected.
        for empty_args in [
            &["--service-account-jwks-uri="][..],
            &["--service-account-jwks-uri", ""][..],
            &[
                "--service-account-jwks-uri=https://keys.example/jwks",
                "--service-account-jwks-uri=",
            ][..],
        ] {
            let Command::RunSingleNode(cfg) = parse(empty_args).unwrap() else {
                panic!("expected RunSingleNode");
            };
            assert_eq!(
                cfg.service_account_jwks_uri, None,
                "empty jwks_uri must derive: {empty_args:?}"
            );
        }
        let Command::RunSingleNode(cfg) =
            parse(&["--service-account-jwks-uri=https://keys.example/keys#v1"])
                .expect("fragment in jwks_uri must be allowed")
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.service_account_jwks_uri.as_deref(),
            Some("https://keys.example/keys#v1")
        );
        assert!(parse(&["--service-account-jwks-uri=http://keys.example/keys"]).is_err());
    }

    /// Astra R1 P1-6: the shipped server never dials an
    /// `insecureSkipTLSVerify: true` `APIService` unless explicitly allowed.
    #[test]
    fn allow_insecure_apiservice_tls_defaults_false() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            match parse_args(v).unwrap() {
                Command::RunSingleNode(cfg) => cfg.allow_insecure_apiservice_tls,
                _ => panic!("expected RunSingleNode"),
            }
        };
        assert!(!parse(&[]));
        assert!(parse(&["--allow-insecure-apiservice-tls"]));
        assert!(parse(&["--allow-insecure-apiservice-tls=true"]));
        assert!(!parse(&[
            "--allow-insecure-apiservice-tls=true",
            "--allow-insecure-apiservice-tls=false"
        ]));
        assert!(!ServerConfig::new("/tmp/rk").allow_insecure_apiservice_tls);
        assert!(!ServerConfig::for_tests("/tmp/rk").allow_insecure_apiservice_tls);
    }

    /// The in-memory audit ring is opt-in: off by default (no audit consumer
    /// unless `--audit-log`), on with an explicit `--audit-capacity`, whose
    /// value and `>= 1` validation are unchanged.
    #[test]
    fn audit_ring_is_opt_in() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            match parse_args(v) {
                Ok(Command::RunSingleNode(cfg)) => Ok((
                    cfg.audit_ring,
                    cfg.audit_ring_capacity(),
                    cfg.audit_log_path.is_some(),
                )),
                Ok(_) => panic!("expected RunSingleNode"),
                Err(e) => Err(e),
            }
        };
        assert_eq!(parse(&[]).unwrap(), (false, 0, false));
        assert_eq!(
            parse(&["--audit-log", "/tmp/rk-audit.jsonl"]).unwrap(),
            (false, 0, true)
        );
        assert_eq!(
            parse(&["--audit-capacity", "32"]).unwrap(),
            (true, 32, false)
        );
        assert!(parse(&["--audit-capacity", "0"]).is_err());
        assert_eq!(
            ServerConfig::for_tests("/tmp/rk").audit_ring_capacity(),
            16_384
        );
    }

    /// `--cri-endpoint` selects [`RuntimeMode::Cri`] only in a `cri` build;
    /// a default build refuses it (never silently runs `rustkube-rt`).
    #[test]
    fn cri_endpoint_selects_the_opt_in_cri_runtime() {
        let parse = |extra: &[&str]| {
            parse_args(
                ["server", "--single-node", "--ephemeral"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
        };
        let conflicts: [&[&str]; 3] = [
            &[
                "--cri-endpoint",
                "/run/containerd/containerd.sock",
                "--fake-runtime",
            ],
            &[
                "--cri-endpoint",
                "/run/containerd/containerd.sock",
                "--runtime-socket",
                "/run/rt.sock",
            ],
            &["--cri-staging-root", "/run/stage"],
        ];
        for args in conflicts {
            assert!(parse(args).is_err(), "{args:?}");
        }
        let res = parse(&["--cri-endpoint", "/run/containerd/containerd.sock"]);
        #[cfg(not(feature = "cri"))]
        assert!(
            res.as_ref()
                .is_err_and(|e| e.to_string().contains("opt-in `cri` feature")),
            "{res:?}"
        );
        #[cfg(feature = "cri")]
        {
            let cfg = match res {
                Ok(Command::RunSingleNode(cfg)) => cfg,
                other => panic!("expected RunSingleNode: {other:?}"),
            };
            assert_eq!(
                cfg.runtime,
                RuntimeMode::Cri {
                    socket: PathBuf::from("/run/containerd/containerd.sock"),
                    staging_root: PathBuf::from(crate::config::DEFAULT_CRI_STAGING_ROOT),
                }
            );
            let Ok(Command::RunSingleNode(cfg)) = parse(&[
                "--cri-endpoint=/run/containerd/containerd.sock",
                "--cri-staging-root=/run/rk-stage",
            ]) else {
                panic!("expected RunSingleNode");
            };
            assert!(matches!(
                &cfg.runtime,
                RuntimeMode::Cri { staging_root, .. } if staging_root == std::path::Path::new("/run/rk-stage")
            ));
            // Lexically invalid sockets / relative staging roots and
            // `--spawn-runtime` are refused up front.
            for bad in [
                &["--cri-endpoint", "run/containerd.sock"][..],
                &["--cri-endpoint", "/run/../containerd.sock"],
                &[
                    "--cri-endpoint",
                    "/run/c.sock",
                    "--cri-staging-root",
                    "stage",
                ],
                &["--cri-endpoint", "/run/c.sock", "--spawn-runtime"],
            ] {
                assert!(parse(bad).is_err(), "{bad:?}");
            }
        }
    }

    #[test]
    fn history_flags_parse_for_server_and_voter_and_reject_invalid() {
        use crate::history::HistoryBudget;
        let single = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let voter = |extra: &[&str]| {
            let mut v = vec![
                "server",
                "--ha-voter",
                "--node-id",
                "1",
                "--initial-cluster=1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003",
            ];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(def) = single(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(def.history, HistoryBudget::default());
        let custom = [
            "--history-min-age=2m",
            "--history-soft-mib",
            "32",
            "--history-soft-events=1000",
            "--history-hard-mib=128",
            "--history-hard-events",
            "5000",
        ];
        let want = HistoryBudget {
            min_age: Duration::from_secs(120),
            soft_mib: 32,
            soft_events: 1000,
            hard_mib: 128,
            hard_events: 5000,
        };
        let Command::RunSingleNode(c) = single(&custom).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(c.history, want);
        let Command::RunHaVoter(v) = voter(&custom).unwrap() else {
            panic!("expected RunHaVoter");
        };
        assert_eq!(v.history, want);
        for bad in [
            &["--history-soft-mib", "x"][..],
            &["--history-min-age", "soon"],
            &["--history-soft-mib", "1024"],
            &["--history-hard-events", "0"],
        ] {
            assert!(single(bad).is_err(), "single {bad:?}");
            assert!(voter(bad).is_err(), "voter {bad:?}");
        }
    }

    #[test]
    fn compaction_flags_default_parse_disable_and_reject_invalid() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };

        // Defaults: 5m interval and 5m retention.
        let Command::RunSingleNode(def) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(def.compaction.interval, Duration::from_secs(300));
        assert_eq!(def.compaction.retention, Duration::from_secs(300));
        assert!(def.compaction.is_enabled());

        // Custom durations (units, bare seconds, compound, ms).
        let Command::RunSingleNode(custom) = parse(&[
            "--compaction-interval",
            "1m30s",
            "--compaction-retention=600",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(custom.compaction.interval, Duration::from_secs(90));
        assert_eq!(custom.compaction.retention, Duration::from_secs(600));
        assert!(custom.compaction.is_enabled());

        let Command::RunSingleNode(hours_ms) = parse(&[
            "--compaction-interval=500ms",
            "--compaction-retention",
            "2h",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(hours_ms.compaction.interval, Duration::from_millis(500));
        assert_eq!(hours_ms.compaction.retention, Duration::from_secs(7200));

        // `0` / `0s` / `0m` disables periodic compaction.
        for zero in ["0", "0s", "0m", "0ms"] {
            let Command::RunSingleNode(off) = parse(&["--compaction-interval", zero]).unwrap()
            else {
                panic!("expected RunSingleNode");
            };
            assert!(!off.compaction.is_enabled(), "zero={zero}");
            assert_eq!(off.compaction.interval, Duration::ZERO);
        }

        // Invalid values are rejected with clear config errors.
        for bad in [
            &["--compaction-interval", ""][..],
            &["--compaction-interval", "-5m"],
            &["--compaction-interval", "+5m"],
            &["--compaction-interval", "abc"],
            &["--compaction-interval", "5min"],
            &["--compaction-interval", "5.5m"],
            &["--compaction-interval", "5m30"],
            &["--compaction-interval", "5d"],
            &["--compaction-interval", "99999999999999999999h"],
            &["--compaction-interval", "10000h"],
            &["--compaction-retention", ""],
            &["--compaction-retention", "-1s"],
            &["--compaction-retention", "notaduration"],
            &["--compaction-retention", "10000h"],
        ] {
            assert!(
                parse(bad).is_err(),
                "expected error for invalid compaction flag {bad:?}"
            );
        }
    }

    #[test]
    fn event_ttl_flag_parses_go_durations_and_validates() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node"];
            v.extend_from_slice(extra);
            parse_args(v)
        };

        // Default: 1h (upstream kube-apiserver --event-ttl=1h).
        let Command::RunSingleNode(def) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(def.event_ttl, Duration::from_secs(3600));

        for (raw, want) in [
            ("30m", Duration::from_secs(1800)),
            ("1h30m", Duration::from_secs(5400)),
            ("2s", Duration::from_secs(2)),
            ("120", Duration::from_secs(120)),
            ("0", Duration::ZERO),
            ("0s", Duration::ZERO),
        ] {
            let Command::RunSingleNode(cfg) = parse(&["--event-ttl", raw]).unwrap() else {
                panic!("expected RunSingleNode");
            };
            assert_eq!(cfg.event_ttl, want, "raw={raw}");
        }

        // Also accepted in --ha-cluster mode.
        let Command::RunSingleNode(ha) = parse_args([
            "server",
            "--ha-cluster",
            "--disable-agent",
            "--node-id",
            "1",
            "--initial-cluster",
            "1=127.0.0.1:2380,2=127.0.0.1:2381,3=127.0.0.1:2382",
            "--pki-dir",
            "/tmp/pki",
            "--event-ttl=15m",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode for --ha-cluster");
        };
        assert_eq!(ha.event_ttl, Duration::from_secs(900));

        // Invalid values: negative, sub-second nonzero, garbage.
        for bad in [
            &["--event-ttl", ""][..],
            &["--event-ttl", "-1h"],
            &["--event-ttl", "500ms"],
            &["--event-ttl", "1s500ms"],
            &["--event-ttl", "abc"],
        ] {
            assert!(
                parse(bad).is_err(),
                "expected error for invalid --event-ttl {bad:?}"
            );
        }
    }

    #[test]
    fn ha_voter_mode_parses_and_leaves_single_node_untouched() {
        let base = [
            "server",
            "--ha-voter",
            "--node-id",
            "2",
            "--initial-cluster=1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003",
            "--data-dir",
            "/tmp/rk-ha-2",
            "--wal-fdatasync",
            "--wal-segment-mib",
            "8",
            "--client-bind-addr",
            "127.0.0.1:0",
            "--raft-tick-ms=20",
            "--fault-wal-stall-file",
            "/tmp/stall-2",
        ];
        let Command::RunHaVoter(cfg) = parse_args(base).unwrap() else {
            panic!("expected RunHaVoter");
        };
        assert_eq!(cfg.node_id, 2);
        assert_eq!(cfg.voters(), vec![1, 2, 3]);
        assert_eq!(cfg.wal.sync, WalSync::Fdatasync);
        assert_eq!(cfg.wal.segment_bytes, 8 << 20);
        assert_eq!(cfg.wal.slots, crate::ha_voter::DEFAULT_HA_WAL_SLOTS);
        assert_eq!(cfg.tick, std::time::Duration::from_millis(20));
        assert_eq!(
            cfg.raft_listen_addr(),
            Some("127.0.0.1:7002".parse().unwrap())
        );
        assert!(cfg.fault_wal_stall_file.is_some());

        // Mutually exclusive with --single-node; single-node-only flags are refused.
        assert!(parse_args(base.into_iter().chain(["--single-node"])).is_err());
        assert!(parse_args(base.into_iter().chain(["--fake-runtime"])).is_err());
        // Required flags and loopback-only client API.
        assert!(parse_args(["server", "--ha-voter", "--node-id", "1"]).is_err());
        assert!(
            parse_args(
                base.into_iter()
                    .chain(["--client-bind-addr", "0.0.0.0:2379"])
            )
            .is_err()
        );
        assert!(parse_args(base.into_iter().chain(["--node-id", "9"])).is_err());
        assert!(
            parse_args(
                base.into_iter()
                    .chain(["--wal-segment-mib", "99999999999999"])
            )
            .is_err()
        );

        // `--single-node` parsing is unchanged by the HA mode.
        let Command::RunSingleNode(_) =
            parse_args(["server", "--single-node", "--fake-runtime", "--ephemeral"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
    }

    #[test]
    fn raft_election_ticks_flag_on_ha_cluster_and_ha_voter() {
        let cluster = |extra: &[&str]| {
            parse_args(
                [
                    "server",
                    "--ha-cluster",
                    "--disable-agent",
                    "--node-id",
                    "1",
                    "--initial-cluster",
                    "1=127.0.0.1:7101,2=127.0.0.1:7102,3=127.0.0.1:7103",
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            )
        };
        let voter = |extra: &[&str]| {
            parse_args(
                [
                    "server",
                    "--ha-voter",
                    "--node-id",
                    "1",
                    "--initial-cluster",
                    "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003",
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            )
        };
        let cluster_ticks = |extra: &[&str]| match cluster(extra).unwrap() {
            Command::RunSingleNode(cfg) => cfg.ha.unwrap().election_ticks,
            other => panic!("expected RunSingleNode (HA control plane), got {other:?}"),
        };
        let voter_ticks = |extra: &[&str]| match voter(extra).unwrap() {
            Command::RunHaVoter(cfg) => cfg.election_ticks,
            other => panic!("expected RunHaVoter, got {other:?}"),
        };
        assert_eq!(crate::ha_voter::DEFAULT_HA_ELECTION_TICKS, 20);
        assert_eq!(cluster_ticks(&[]), 20);
        assert_eq!(voter_ticks(&[]), 20);
        assert_eq!(cluster_ticks(&["--raft-election-ticks", "30"]), 30);
        assert_eq!(voter_ticks(&["--raft-election-ticks", "30"]), 30);
        // The F-042 chaos hook: off unless asked for.
        let delay = |extra: &[&str]| match cluster(extra).unwrap() {
            Command::RunSingleNode(cfg) => cfg.ha.unwrap().fault_rbac_publish_delay,
            other => panic!("expected RunSingleNode (HA control plane), got {other:?}"),
        };
        assert_eq!(delay(&[]), None);
        // F-170: test-only; a release build does not parse it.
        #[cfg(feature = "ha-fault-hooks")]
        assert_eq!(
            delay(&["--fault-rbac-publish-delay-ms", "1500"]),
            Some(std::time::Duration::from_millis(1500))
        );
        #[cfg(not(feature = "ha-fault-hooks"))]
        assert!(cluster(&["--fault-rbac-publish-delay-ms", "1500"]).is_err());
        assert_eq!(cluster_ticks(&["--raft-election-ticks=3"]), 3);
        assert_eq!(voter_ticks(&["--raft-election-ticks=600"]), 600);
        for bad in ["0", "1", "2", "601", "abc"] {
            let flag = ["--raft-election-ticks", bad];
            for parsed in [cluster(&flag), voter(&flag)] {
                let err = parsed.expect_err("out-of-range --raft-election-ticks accepted");
                let err = err.to_string();
                assert!(err.contains("--raft-election-ticks"), "{bad:?}: {err}");
            }
        }
        assert!(USAGE.contains("--raft-election-ticks <N>"));
    }

    #[test]
    fn ha_pki_subcommand() {
        let Command::HaPki {
            out,
            voters,
            dns_suffix,
            extra_sans,
        } = parse_args(["ha-pki", "--out", "/tmp/pki"]).unwrap()
        else {
            panic!("expected HaPki");
        };
        assert_eq!(out, PathBuf::from("/tmp/pki"));
        assert_eq!(voters, vec![1, 2, 3]);
        assert_eq!(dns_suffix, crate::ha_voter::DEFAULT_RAFT_DNS_SUFFIX);
        assert!(extra_sans.is_empty());
        let Command::HaPki {
            voters, extra_sans, ..
        } = parse_args([
            "ha-pki",
            "--out=/x",
            "--voters=1,2,3,4,5",
            "--san",
            "10.0.0.10",
            "--san=cp.example.local",
        ])
        .unwrap()
        else {
            panic!("expected HaPki");
        };
        assert_eq!(voters, vec![1, 2, 3, 4, 5]);
        assert_eq!(extra_sans, vec!["10.0.0.10", "cp.example.local"]);
        assert!(parse_args(["ha-pki"]).is_err(), "--out is required");
        assert!(parse_args(["ha-pki", "--out", "/x", "--voters", "1,1"]).is_err());
        assert!(parse_args(["ha-pki", "--out", "/x", "--voters", "0,1"]).is_err());
        assert!(parse_args(["ha-pki", "--out", "/x", "--bogus"]).is_err());
    }

    #[test]
    fn reseal_encryption_marker_flag_selects_the_offline_rotation_command() {
        let Command::ResealEncryptionMarker(cfg) = parse_args([
            "server",
            "--disable-agent",
            "--kms-key-file",
            "/etc/rk/kms.key",
            "--reseal-encryption-marker",
        ])
        .unwrap() else {
            panic!("expected ResealEncryptionMarker");
        };
        assert!(cfg.kms.is_some());
        let err =
            parse_args(["server", "--disable-agent", "--reseal-encryption-marker"]).unwrap_err();
        assert!(err.to_string().contains("--kms"), "{err}");
        assert!(matches!(
            parse_args([
                "server",
                "--disable-agent",
                "--kms-key-file",
                "/k",
                "--reseal-encryption-marker=false",
            ])
            .unwrap(),
            Command::RunSingleNode(_)
        ));
    }

    #[test]
    fn disable_agent_kms_and_ha_cluster_flags() {
        let Command::RunSingleNode(cfg) = parse_args(["server", "--disable-agent"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.disable_agent);
        assert!(cfg.ha.is_none());

        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--single-node",
            "--disable-agent",
            "--pki-dir",
            "/etc/rk/pki",
            "--kms-key-file",
            "/etc/rk/kms.key",
            "--kms-provider-name",
            "my-local",
            "--kms-key-id",
            "k9",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(cfg.disable_agent);
        assert_eq!(cfg.pki_dir, Some(PathBuf::from("/etc/rk/pki")));
        assert_eq!(
            cfg.kms,
            Some(KmsConfig::KeyFile {
                path: PathBuf::from("/etc/rk/kms.key"),
                provider_name: "my-local".to_owned(),
                key_id: "k9".to_owned(),
                previous_keys: Vec::new(),
            })
        );

        let Command::RunSingleNode(ha_cfg) = parse_args([
            "server",
            "--node-id",
            "1",
            "--initial-cluster",
            "1=127.0.0.1:7101,2=127.0.0.1:7102,3=127.0.0.1:7103",
            "--disable-agent",
            "--pki-dir",
            "/tmp/ha-pki",
            "--bind-addr",
            "127.0.0.1:16443",
            "--leader-elect-lease-duration-ms",
            "3000",
            "--leader-elect-renew-deadline-ms",
            "2000",
            "--leader-elect-retry-period-ms",
            "500",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode (HA control plane)");
        };
        assert!(ha_cfg.disable_agent);
        let ha = ha_cfg.ha.as_ref().unwrap();
        assert_eq!(ha.node_id, 1);
        assert_eq!(ha.voters(), vec![1, 2, 3]);
        assert_eq!(ha.lease_duration, std::time::Duration::from_millis(3000));
        assert_eq!(ha_cfg.wal.slots, DEFAULT_HA_WAL_SLOTS);

        // HA voters never run an agent: HA without `--disable-agent` is rejected
        // during parsing (before any startup side effect).
        for args in [
            &[
                "server",
                "--ha-cluster",
                "--node-id",
                "1",
                "--initial-cluster",
                "1=127.0.0.1:7101,2=127.0.0.1:7102,3=127.0.0.1:7103",
            ][..],
            &[
                "server",
                "--node-id",
                "1",
                "--initial-cluster",
                "1=127.0.0.1:7101",
                "--pki-dir",
                "/tmp/ha-pki",
            ][..],
        ] {
            let err = parse_args(args.iter().copied()).unwrap_err().to_string();
            assert!(err.contains("requires --disable-agent"), "{err}");
        }
        // Fractional-second Lease durations are rejected before startup.
        let err = parse_args([
            "server",
            "--ha-cluster",
            "--disable-agent",
            "--node-id",
            "1",
            "--initial-cluster",
            "1=127.0.0.1:7101",
            "--leader-elect-lease-duration-ms",
            "15500",
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("whole number of seconds"), "{err}");
        assert!(USAGE.contains("REQUIRES --disable-agent"));

        // Conflicts rejected cleanly.
        assert!(parse_args(["server", "--disable-agent", "--spawn-runtime"]).is_err());
        assert!(
            parse_args([
                "server",
                "--single-node",
                "--node-id",
                "1",
                "--initial-cluster",
                "1=127.0.0.1:7101",
            ])
            .is_err()
        );
        assert!(
            parse_args([
                "server",
                "--ha-cluster",
                "--ephemeral",
                "--node-id",
                "1",
                "--initial-cluster",
                "1=127.0.0.1:7101",
            ])
            .is_err()
        );
    }

    #[test]
    fn node_resource_override_flags_parse_and_validate() {
        let parse = |extra: &[&str]| {
            parse_args(
                ["server", "--single-node", "--fake-runtime", "--ephemeral"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
        };
        let Command::RunSingleNode(cfg) = parse(&[
            "--node-cpu",
            "4",
            "--node-memory",
            "8Gi",
            "--max-pods",
            "64",
            "--system-reserved-cpu",
            "250m",
            "--system-reserved-memory",
            "512Mi",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.node_resources.cpu_millis, Some(4_000));
        assert_eq!(cfg.node_resources.memory_bytes, Some(8 * (1 << 30)));
        assert_eq!(cfg.node_resources.pods, Some(64));
        assert_eq!(cfg.node_resources.reserved_cpu_millis, Some(250));
        assert_eq!(
            cfg.node_resources.reserved_memory_bytes,
            Some(512 * (1 << 20))
        );
        assert!(parse(&["--node-cpu", "0"]).is_err());
        assert!(parse(&["--node-memory", "-1Gi"]).is_err());
        assert!(parse(&["--max-pods", "0"]).is_err());
        assert!(parse(&["--system-reserved-cpu", "not-a-qty"]).is_err());
    }

    #[test]
    fn admission_webhook_client_cert_and_key_require_pair() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        assert!(parse(&["--admission-webhook-client-cert", "/tmp/c.crt"]).is_err());
        assert!(parse(&["--admission-webhook-client-key", "/tmp/c.key"]).is_err());
        let Command::RunSingleNode(cfg) = parse(&[
            "--admission-webhook-client-cert",
            "/tmp/c.crt",
            "--admission-webhook-client-key",
            "/tmp/c.key",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(
            cfg.admission_webhook_client_cert.as_deref(),
            Some(std::path::Path::new("/tmp/c.crt"))
        );
        assert_eq!(
            cfg.admission_webhook_client_key.as_deref(),
            Some(std::path::Path::new("/tmp/c.key"))
        );
    }

    /// Small-host WAL geometry (`--wal-segment-mib` / `--wal-slots`) is accepted down to the
    /// 2 x 1 MiB floor in both server modes; fewer than 2 slots, empty or over-`MAX_SEGMENT_LEN`
    /// segments and unparsable values are refused at parse time, before any WAL is touched.
    #[test]
    fn wal_geometry_flags_accept_small_hosts_and_refuse_unsafe_rings() {
        let voter = |extra: &[&str]| {
            let mut v = vec![
                "server",
                "--ha-voter",
                "--node-id",
                "1",
                "--initial-cluster=1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003",
                "--data-dir",
                "/tmp/rk-ha-1",
                "--client-bind-addr",
                "127.0.0.1:0",
            ];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let single = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunHaVoter(cfg) =
            voter(&["--wal-segment-mib", "4", "--wal-slots", "2"]).unwrap()
        else {
            panic!("expected RunHaVoter");
        };
        assert_eq!((cfg.wal.segment_bytes, cfg.wal.slots), (4 << 20, 2));
        let Command::RunSingleNode(cfg) =
            single(&["--wal-segment-mib", "1", "--wal-slots", "2"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!((cfg.wal.segment_bytes, cfg.wal.slots), (1 << 20, 2));
        // MiB granularity keeps every accepted size `O_DIRECT` block aligned.
        assert_eq!(
            cfg.wal.segment_bytes % u64::try_from(rk_wal::BLOCK).unwrap(),
            0
        );
        let max = (rk_wal::MAX_SEGMENT_LEN >> 20).to_string();
        let over = ((rk_wal::MAX_SEGMENT_LEN >> 20) + 1).to_string();
        assert!(voter(&["--wal-segment-mib", max.as_str()]).is_ok());
        assert!(single(&["--wal-segment-mib", max.as_str()]).is_ok());
        for bad in [
            ["--wal-slots", "1"],
            ["--wal-slots", "0"],
            ["--wal-slots", "-2"],
            ["--wal-segment-mib", "0"],
            ["--wal-segment-mib", "4k"],
            ["--wal-segment-mib", over.as_str()],
        ] {
            assert!(voter(&bad).is_err(), "--ha-voter accepted {bad:?}");
            assert!(single(&bad).is_err(), "--single-node accepted {bad:?}");
        }
    }

    #[test]
    fn parses_store_delete_key_flags_and_rejects_bad_invocations() {
        let Command::StoreDeleteKey(cfg) = parse_args([
            "store",
            "delete-key",
            "--data-dir",
            "/var/lib/rk",
            "--dry-run",
            "--wal-segment-mib",
            "4",
            "--wal-slots=6",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "/registry/clusterroles/bad",
        ])
        .unwrap() else {
            panic!("expected StoreDeleteKey");
        };
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/rk"));
        assert_eq!(cfg.key, "/registry/clusterroles/bad");
        assert!(cfg.dry_run);
        assert_eq!(cfg.wal.segment_bytes, 4 << 20);
        assert_eq!(cfg.wal.slots, 6);
        assert_eq!(cfg.wal.sync, WalSync::Fdatasync);
        assert!(cfg.wal.allow_volatile);

        // Defaults match ServerConfig / WalTuning::default() (4 slots x 64 MiB).
        let Command::StoreDeleteKey(def) = parse_args([
            "store",
            "delete-key",
            "--data-dir=/tmp/rk",
            "--dry-run",
            "--dry-run=false",
            "--",
            "-weird-key",
        ])
        .unwrap() else {
            panic!("expected StoreDeleteKey");
        };
        assert_eq!(def.key, "-weird-key");
        assert!(!def.dry_run);
        assert_eq!(def.wal, WalTuning::default());

        // Help variants.
        assert!(matches!(parse_args(["store"]).unwrap(), Command::Help));
        assert!(matches!(
            parse_args(["store", "delete-key", "--help"]).unwrap(),
            Command::Help
        ));

        // Reject missing --data-dir, missing key, extra keys, empty key, invalid WAL geometry, unknown subcommand.
        for bad in [
            &["store", "nope"][..],
            &["store", "delete-key", "/registry/clusterroles/a"],
            &["store", "delete-key", "--data-dir", "/tmp/rk"],
            &["store", "delete-key", "--data-dir", "/tmp/rk", ""],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--wal-slots",
                "1",
                "/registry/a",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--wal-segment-mib",
                "0",
                "/registry/a",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--wal-segment-mib",
                "17592186044416",
                "/registry/a",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "/registry/a",
                "/registry/b",
            ],
            &[
                "store",
                "delete-key",
                "--data-dir",
                "/tmp/rk",
                "--bogus",
                "/registry/a",
            ],
        ] {
            assert!(parse_args(bad.iter().copied()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn adopt_k3s_local_path_flag_is_opt_in() {
        let parse = |extra: &[&str]| {
            let mut v = vec!["server", "--single-node", "--fake-runtime", "--ephemeral"];
            v.extend_from_slice(extra);
            parse_args(v)
        };
        let Command::RunSingleNode(default_cfg) = parse(&[]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(
            !default_cfg.adopt_k3s_local_path,
            "--adopt-k3s-local-path must be off by default"
        );
        let Command::RunSingleNode(optin_cfg) = parse(&["--adopt-k3s-local-path"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert!(
            optin_cfg.adopt_k3s_local_path,
            "--adopt-k3s-local-path must enable opt-in K3s local-path adoption"
        );
        let Command::RunSingleNode(off_cfg) = parse(&["--adopt-k3s-local-path=false"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert!(!off_cfg.adopt_k3s_local_path);
        assert!(USAGE.contains("--adopt-k3s-local-path"));
    }

    #[test]
    fn preflight_and_clear_stale_publication_subcommands_parse() {
        let Command::Preflight(cfg) = parse_args(["preflight", "--data-dir", "data"]).unwrap()
        else {
            panic!("expected Preflight");
        };
        assert_eq!(cfg.data_dir, PathBuf::from("data"));
        assert!(!cfg.adopt_k3s_local_path);
        assert!(cfg.local_csi);

        let Command::Preflight(optin) = parse_args([
            "preflight",
            "--data-dir",
            "/tmp/d",
            "--adopt-k3s-local-path",
            "--no-local-csi",
        ])
        .unwrap() else {
            panic!("expected Preflight");
        };
        assert!(optin.adopt_k3s_local_path);
        assert!(!optin.local_csi);

        let Command::CsiClearStalePublication {
            data_dir,
            volume_id,
            target,
            confirm_consumers_stopped,
        } = parse_args([
            "csi-clear-stale-publication",
            "--data-dir",
            "/tmp/d",
            "--volume",
            "pvc-123",
            "--target",
            "/tmp/d/kubelet/csi/pods/u/mount",
            "--confirm-consumers-stopped",
        ])
        .unwrap()
        else {
            panic!("expected CsiClearStalePublication");
        };
        assert_eq!(data_dir, PathBuf::from("/tmp/d"));
        assert_eq!(volume_id, "pvc-123");
        assert_eq!(target, PathBuf::from("/tmp/d/kubelet/csi/pods/u/mount"));
        assert!(confirm_consumers_stopped);

        assert!(parse_args(["csi-clear-stale-publication", "--volume", "pvc-1"]).is_err());
        assert!(parse_args(["csi-clear-stale-publication", "--target", "/tmp/t"]).is_err());
    }

    #[test]
    fn upstream_authn_authz_and_admission_flags_parse_and_validate() {
        let Command::RunSingleNode(cfg) = parse_args([
            "server",
            "--no-agent",
            "--token-auth-file",
            "/tmp/tokens.csv",
            "--client-ca-file",
            "/tmp/extra-ca1.crt",
            "--client-ca-file=/tmp/extra-ca2.crt",
            "--enable-admission-plugins=LimitRanger,ResourceQuota",
            "--disable-admission-plugins=ServiceAccount,DefaultStorageClass,DefaultTolerationSeconds,MutatingAdmissionWebhook,ValidatingAdmissionWebhook,StorageObjectInUseProtection",
            "--authorization-mode=RBAC,AlwaysAllow",
        ])
        .unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.token_auth_file, Some(PathBuf::from("/tmp/tokens.csv")));
        assert_eq!(
            cfg.extra_client_ca_files,
            vec![
                PathBuf::from("/tmp/extra-ca1.crt"),
                PathBuf::from("/tmp/extra-ca2.crt"),
            ]
        );
        assert_eq!(
            cfg.effective_authorization_modes(),
            &[AuthorizationMode::Rbac, AuthorizationMode::AlwaysAllow]
        );
        let (adm, mask) = cfg.resolved_admission_config().unwrap();
        assert!(adm.is_enabled(rk_admission::BuiltinPlugin::LimitRanger));
        assert!(adm.is_enabled(rk_admission::BuiltinPlugin::ResourceQuota));
        assert!(!adm.is_enabled(rk_admission::BuiltinPlugin::ServiceAccount));
        assert!(!adm.is_enabled(rk_admission::BuiltinPlugin::DefaultStorageClass));
        assert!(!adm.is_enabled(rk_admission::BuiltinPlugin::DefaultTolerationSeconds));
        assert!(!adm.is_enabled(rk_admission::BuiltinPlugin::StorageObjectInUseProtection));
        assert!(!mask.mutating_webhooks);
        assert!(!mask.validating_webhooks);
        assert!(mask.mutating_policies);
        assert!(mask.validating_policies);

        // Overlapping --enable-admission-plugins and --disable-admission-plugins
        // must fail closed (matching upstream kube-apiserver options/admission.go:204).
        assert!(
            parse_args([
                "server",
                "--no-agent",
                "--enable-admission-plugins=ServiceAccount",
                "--disable-admission-plugins=ServiceAccount",
            ])
            .is_err()
        );

        // Empty --disable-admission-plugins= is an accepted no-op.
        assert!(parse_args(["server", "--no-agent", "--disable-admission-plugins="]).is_ok());

        // Unknown plugins, unknown modes, and duplicate modes fail closed.
        assert!(
            parse_args([
                "server",
                "--no-agent",
                "--disable-admission-plugins=NoSuchPlugin"
            ])
            .is_err()
        );
        assert!(parse_args(["server", "--no-agent", "--authorization-mode=Bogus"]).is_err());
        assert!(parse_args(["server", "--no-agent", "--authorization-mode=RBAC,RBAC"]).is_err());
        assert!(parse_args(["server", "--no-agent", "--authorization-mode="]).is_err());
    }

    #[test]
    fn parses_and_validates_log_root_flag_and_yaml_key() {
        assert!(is_known_flag("--log-root"));

        let Command::RunSingleNode(default_cfg) =
            parse_args(["server", "--data-dir", "/tmp/rk-data"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(default_cfg.log_root, None);
        assert_eq!(
            default_cfg.effective_log_root(),
            PathBuf::from("/tmp/rk-data/logs")
        );
        assert_eq!(
            default_cfg.log_layout(),
            rk_kubelet::LogLayout {
                pod_logs_dir: PathBuf::from("/tmp/rk-data/logs"),
                container_logs_dir: PathBuf::from("/tmp/rk-data/containers"),
            }
        );

        let Command::RunSingleNode(cfg) =
            parse_args(["server", "--log-root", "/var/log/pods"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.log_root, Some(PathBuf::from("/var/log/pods")));
        assert_eq!(cfg.effective_log_root(), PathBuf::from("/var/log/pods"));
        assert_eq!(
            cfg.log_layout(),
            rk_kubelet::LogLayout {
                pod_logs_dir: PathBuf::from("/var/log/pods"),
                container_logs_dir: PathBuf::from("/var/log/containers"),
            }
        );
        #[cfg(unix)]
        {
            use crate::managed_rt::RuntimeHost as _;
            assert_eq!(cfg.log_root(), PathBuf::from("/var/log/pods"));
        }

        // Rejects relative, `..`, `/`, and colliding `.../containers`.
        for bad in ["logs", "/var/log/../pods", "/", "/var/log/containers"] {
            assert!(
                parse_args(["server", "--log-root", bad]).is_err(),
                "--log-root {bad:?} must be rejected"
            );
        }
    }
}
