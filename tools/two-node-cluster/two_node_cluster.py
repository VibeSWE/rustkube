#!/usr/bin/env python3
"""Two-node RustKube test cluster: a control plane on node A plus a joined
`rustkube agent` worker on node B, which may also run a permanent test K3s.

    two_node_cluster.py run      --server-host A --agent-host B --server-bin-dir D --agent-bin-dir D \
                                 --server-cni-bin-dir C --agent-cni-bin-dir C [--kubectl K] \
                                 [--keep-alive] [--run-cmd CMD] [--conformance-focus multinode --e2e-test E]
    two_node_cluster.py up       ...same flags...   (leaves the cluster running, prints the teardown line)
    two_node_cluster.py teardown --server-host A --agent-host B --run-id ID
    two_node_cluster.py plan     ...same flags...   (offline: prints every rendered argv/config as JSON)

`A`/`B` are ssh targets (passwordless `sudo -n` there) or `local`. Nothing
about the test fleet is hardcoded: hosts, binary dirs and CNI plugin dirs
always come from flags. Every remote step runs THIS file through
`ssh <host> -- sudo -n python3 -I -` (program on stdin, so secrets never
reach argv); long-running processes are transient systemd units
`rk2n-<run>-<role>-<component>.service`.

Node A (role `server`) runs `rustkube-server-single server --single-node
--spawn-runtime` with a bootstrap-token file (agent join), private ports,
data/run/CNI dirs and pod CIDR. Node B (role `agent`) runs `rustkube-anchor
-- rustkube-rt` and `rustkube agent --bootstrap-kubeconfig` with private
dirs, cgroup, CNI config (`ptp`, no bridge, no masquerade, no portmap,
explicit host-local `dataDir`) and pod CIDR. Cross-node pod traffic uses one
static route per node (`proto 247`, peer /24 via the peer's interface IP,
L2-adjacent peers only), removed on teardown.

`--cni-profile conformance` (full CNCF conformance runs, never next to K3s:
preflight refuses a node with K3s state) switches both nodes to the
nightly-conformance CNI semantics: `ptp` with `ipMasq` (the host-local
subnet is the whole --cluster-cidr and the allocation range is the node's
/24, so only traffic leaving the cluster CIDR is masqueraded and pod-to-pod
source IPs survive across nodes) plus `portmap` (`snat`) for hostPort. Its
CNI network is named `rk2n-<run>`, so teardown removes exactly this run's
iptables nat rules (`cni-nat` step) even when a pod skipped CNI DEL. Its
NodePort range defaults to the upstream 30000-32767, which upstream e2e
asserts (the isolated profile keeps the K3s-safe 29000-29999).

Coexistence with K3s on node B is documented as code in `COEXISTENCE`
(no known gaps: `rustkube agent --kubelet-port` serves its own kubelet API
on a private port, so logs / exec / port-forward of node-B pods never reach
K3s's kubelet on 10250). As upstream, the control plane never auto-approves
a kubelet serving CSR: once node B is Ready the harness, as cluster admin,
waits for node B's pending `kubernetes.io/kubelet-serving` CSR, checks its
decoded subject (`CN=system:node:<B>`) and SANs (exactly `<B>` and node B's
IP), and submits a UID+resourceVersion-bound `/approval` update (`pending_serving_csr`).

Teardown (always, also on SIGINT/SIGTERM/SIGHUP and via `teardown`) runs
agent before server; per node: stop units, `cgroup.kill` the run's cgroup,
delete the `inet rustkube_proxy` and `inet rustkube_netpol` tables only
when this run created them (F-274: a netpol table left behind made the next
run, with a new node name, fail cluster-up),
delete only this run's `proto 247` route, restore a sysctl this run changed,
lazily unmount (`umount2(MNT_DETACH | UMOUNT_NOFOLLOW)`, deepest first)
mounts STRICTLY under the run's workdir, remove the workdir, then verify no
unit, process, mount, route or cgroup of the run is left.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import errno
import ipaddress
import itertools
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------
# Constants (the isolation contract).
# --------------------------------------------------------------------------

PREFIX = "rk2n"
ROLES = ("server", "agent")  # always present; `Plan.roles()` adds one `agent2`, `agent3`, ... per extra worker
MAX_EXTRA_AGENTS = 6
RUN_ID_RE = re.compile(r"^[a-z0-9]{8}$")
SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,252}$")
RESULT_MARK = "RK2N-RESULT "
# Route protocol number tagging the harness's static pod routes (unused by
# common routing daemons: zebra 11, bird 12, dhcp 16, keepalived 18,
# babel 42, bgp 186, isis 187, ospf 188, rip 189, eigrp 192).
ROUTE_PROTO = 247
PROXY_TABLE = ("inet", "rustkube_proxy")  # rk-proxy-nft RUSTKUBE_TABLE
NETPOL_TABLE = ("inet", "rustkube_netpol")  # rk-netpol-nft NETPOL_TABLE
# The nftables tables a run creates, with the state key recording that it did
# (preflight proves each absent first). Native NetworkPolicy runs on both nodes.
RUN_TABLES = ((PROXY_TABLE, "owns_proxy_table"), (NETPOL_TABLE, "owns_netpol_table"))
CNI_NETWORK = "rk2n"
CNI_CONF_NAME = "10-rk2n.conflist"
CNI_PLUGINS = ("ptp", "host-local", "loopback")
# `--cni-profile`: `isolated` (default; K3s-safe: no ipMasq, no portmap) or
# `conformance` (ipMasq for off-cluster egress + portmap for hostPort, as the
# nightly single-node conformance CNI; refused on a node with K3s state).
CNI_PROFILES = ("isolated", "conformance")
CONFORMANCE_CNI_PLUGINS = ("portmap",)
SERVER_BINS = ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
AGENT_BINS = ("rustkube", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC = Path("/proc")
DEFAULT_REMOTE_BASE = "/var/lib/rk-two-node"
# All bootstrap pods share this image. Pin the multi-platform Alpine 3.21
# index on the public mirror so cold starts don't depend on Docker Hub auth.
DEFAULT_IMAGE = "mirror.gcr.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"

DEFAULT_API_PORT = 16443
DEFAULT_METRICS_PORT = 16260
DEFAULT_KUBELET_PORT = 20250
# Upstream fixed control-plane metrics ports, loopback-only on the server node
# (MetricsGrabber discovers the synthetic control-plane pods and port-forwards
# to these).
DEFAULT_CONTROLLER_MANAGER_PORT = 10257
DEFAULT_SCHEDULER_PORT = 10259
# `rustkube agent --kubelet-port` on node B (its own kubelet API, published
# in the Node's status.daemonEndpoints; never K3s's 10250).
DEFAULT_AGENT_KUBELET_PORT = 20251
# Signer of node B's kubelet serving CSR (`rk_authn::SIGNER_KUBELET_SERVING`):
# never auto-approved; the harness approves it as cluster admin.
SIGNER_KUBELET_SERVING = "kubernetes.io/kubelet-serving"
# Bound on node B's serving CSR appearing (after node B is Ready).
SERVING_CSR_WAIT_SECS = 120
# Bound on the first `kubectl logs` per node (node B: until its approved
# serving certificate is signed and installed and the endpoint serves).
STREAMING_WAIT_SECS = 180
DEFAULT_CLUSTER_CIDR = "10.247.0.0/16"
DEFAULT_SERVER_POD_CIDR = "10.247.0.0/24"
DEFAULT_AGENT_POD_CIDR = "10.247.1.0/24"
DEFAULT_SERVICE_CIDR = "10.248.0.0/16"
DEFAULT_CLUSTER_DNS = "10.248.0.10"
DEFAULT_NODE_PORT_RANGE = "29000-29999"
# `--cni-profile conformance` default: the upstream default range. Upstream e2e hard-codes it
# (test/e2e/framework/service ServiceNodePortRange 30000-32767) and fails NodePort specs with
# "out-of-range nodePort" outside it; that profile never runs next to K3s, so nothing to avoid.
CONFORMANCE_NODE_PORT_RANGE = "30000-32767"

# K3s defaults on node B (`--k3s-cidrs` / `--k3s-node-port-range` override).
K3S_DEFAULT_CIDRS = ("10.42.0.0/16", "10.43.0.0/16")
K3S_DEFAULT_NODE_PORT_RANGE = "30000-32767"
# TCP ports K3s (server+agent) or its add-ons hold on a node: apiserver,
# supervisor, etcd, kubelet (+healthz), kube-proxy metrics/healthz,
# controller-manager, scheduler, embedded registry, metrics-server.
K3S_TCP_PORTS = (6443, 6444, 2379, 2380, 10250, 10248, 10249, 10256, 10257, 10259, 10010, 5001)
K3S_UDP_PORTS = (8472, 51820, 51821)  # flannel vxlan / wireguard
# Defaults of other RustKube instances (nightly conformance, gates): never reuse.
RUSTKUBE_DEFAULT_CIDRS = ("10.244.0.0/16", "10.96.0.0/12")
RUSTKUBE_DEFAULT_TCP_PORTS = (6443, 10260)
# Paths owned by K3s / containerd / kubelet / CNI defaults: the harness's
# base dir may not be one of them or inside one, nor contain one.
FOREIGN_PATHS = (
    "/var/lib/rancher",
    "/etc/rancher",
    "/run/k3s",
    "/var/lib/kubelet",
    "/var/lib/cni",
    "/etc/cni",
    "/opt/cni",
    "/run/flannel",
    "/var/log/pods",
    "/var/log/containers",
    "/run/containerd",
    "/var/lib/containerd",
    "/run/netns",
    "/var/lib/rustkube",
    "/var/lib/rustkube-agent",
    "/run/rustkube",
    "/var/lib/rk-conf",
)

# (resource, what K3s on node B uses, what the harness uses, verdict).
COEXISTENCE: tuple[tuple[str, str, str, str], ...] = (
    ("api-port", "K3s apiserver :6443, supervisor :6444", "node B listens on nothing; node A API on --api-port (16443)", "isolated"),
    (
        "kubelet-port",
        "K3s kubelet :10250 (+ healthz :10248)",
        "`rustkube agent --kubelet-port` (20251) on node B's IP, published in status.daemonEndpoints; its serving "
        "cert comes from a kubelet-serving CSR (SANs: the agent node's own name + IP), approved by the harness "
        "as cluster admin (`kubectl certificate approve`) after checking its subject and SANs, persisted 0600 under <agent-data>/pki; node A kubelet "
        "on --kubelet-port (20250)",
        "isolated (the API server dials only the published port and verifies the RustKube CA, node IP and "
        "system:node:<B>; the agent authenticates only --client-ca-file (RustKube CA) client certs, authorizes "
        "by SubjectAccessReview)",
    ),
    ("metrics-healthz", "kube-proxy :10249/:10256, controller-manager :10257, scheduler :10259", "agent: none; node A metrics 127.0.0.1:--metrics-port", "isolated"),
    (
        "netfilter",
        "kube-proxy iptables(-nft) KUBE-* chains, flannel FLANNEL-*, kube-router KUBE-ROUTER-*",
        "rk-proxy owns only table `inet rustkube_proxy`, native NetworkPolicy only `inet rustkube_netpol` (each refused if it "
        "pre-exists; deleted on teardown): ClusterIP rules match only --service-cidr, NodePort rules only --node-port-range; "
        "CNI uses no ipMasq/portmap",
        "isolated (shared-benign: both use the 0x4000 masquerade mark; K3s's nat binding at prio 100 precedes rk-proxy's 110)",
    ),
    ("cni-conf-dir", "/var/lib/rancher/k3s/agent/etc/cni/net.d", "<workdir>/cni/net.d (--cni-conf-dir)", "isolated"),
    ("cni-plugins", "flannel + bridge (cni0) + portmap", "ptp (per-pod veth + /32 host route, no bridge) + host-local + loopback, read-only from --agent-cni-bin-dir", "isolated"),
    ("cni-ipam-state", "/var/lib/cni/networks/cbr0", "<workdir>/cni/ipam (explicit host-local dataDir)", "isolated"),
    ("cni-results", "/var/lib/cni/results", "<agent-data>/cni (rk-cni journal)", "isolated"),
    ("pod-cidr", "10.42.0.0/16 (service 10.43.0.0/16)", "--cluster-cidr 10.247.0.0/16 (A 10.247.0.0/24, B 10.247.1.0/24), --service-cidr 10.248.0.0/16; preflight refuses any overlapping route/address", "isolated"),
    ("routes", "flannel 10.42.x routes via flannel.1/cni0", f"one route per node: peer pod /24 via peer IP, proto {ROUTE_PROTO}, deleted on teardown", "isolated (one tagged host route)"),
    ("runtime", "containerd /run/k3s/containerd/containerd.sock", "rustkube-anchor (abstract socket rk2n-<run>-<role>) + rustkube-rt --run-dir <workdir>/rt", "isolated"),
    ("kubelet-state", "/var/lib/kubelet, /var/log/pods", "<workdir>/agent-data/{kubelet,logs,images,cni}", "isolated"),
    ("cgroups", "/sys/fs/cgroup/kubepods*", "/sys/fs/cgroup/rk2n-<run>-<role> (cgroup.kill on teardown touches only it)", "isolated"),
    ("sysctls", "net.ipv4.ip_forward=1 (set by K3s)", "never written on node B (preflight requires ip_forward=1); node A may set ip_forward=1 and restores it", "isolated"),
    ("netns", "/run/netns/cni-*", "rustkube-rt pins sandbox namespaces under its run dir", "isolated"),
    ("node-ports", "30000-32767", "--node-port-range 29000-29999", "isolated"),
    ("mounts", "containerd/kubelet mounts", "teardown detaches only mounts strictly under <workdir>", "isolated"),
    ("host-resources", "kubelet eviction on host memory/disk", "small busybox pods; the agent's eviction manager only evicts RustKube pods", "shared-benign"),
)

MULTINODE_SPECS = (
    "[sig-apps] Daemon set should rollback without unnecessary restarts [Conformance] [Serial]",
    "[sig-architecture] Conformance Tests should have at least two untainted nodes [Conformance]",
)


def multinode_focus() -> str:
    """Ginkgo (RE2) focus matching exactly the 2 multi-node conformance specs."""
    return "|".join(re.escape(s) for s in MULTINODE_SPECS)


def log(msg: str) -> None:
    print(f"[two-node-cluster] {msg}", file=sys.stderr, flush=True)


class HarnessError(Exception):
    pass


class FatalCheck(HarnessError):
    """A check failure that polling must not retry (e.g. a pod went Failed)."""


class Interrupted(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(f"signal {signum}")
        self.signum = signum


def expect(cond: object, msg: str) -> None:
    if not cond:
        raise HarnessError(msg)


# --------------------------------------------------------------------------
# Plan: everything both nodes do, derived purely from flags.
# --------------------------------------------------------------------------


@dataclass
class Plan:
    run_id: str
    server_host: str
    agent_host: str
    server_bin_dir: str
    agent_bin_dir: str
    server_cni_bin_dir: str
    agent_cni_bin_dir: str
    kubectl: str = "kubectl"
    remote_base: str = DEFAULT_REMOTE_BASE
    iface: str = "eth0"
    server_ip: str | None = None
    agent_ip: str | None = None
    api_port: int = DEFAULT_API_PORT
    metrics_port: int = DEFAULT_METRICS_PORT
    kubelet_port: int = DEFAULT_KUBELET_PORT
    agent_kubelet_port: int = DEFAULT_AGENT_KUBELET_PORT
    cluster_cidr: str = DEFAULT_CLUSTER_CIDR
    server_pod_cidr: str = DEFAULT_SERVER_POD_CIDR
    agent_pod_cidr: str = DEFAULT_AGENT_POD_CIDR
    service_cidr: str = DEFAULT_SERVICE_CIDR
    cluster_dns: str = DEFAULT_CLUSTER_DNS
    node_port_range: str = DEFAULT_NODE_PORT_RANGE
    k3s_cidrs: list[str] = field(default_factory=lambda: list(K3S_DEFAULT_CIDRS))
    k3s_node_port_range: str = K3S_DEFAULT_NODE_PORT_RANGE
    agent_proxy: bool = True
    # Keep every node's built-in local.csi.rustkube.io driver (default off: `--no-local-csi`, so a
    # node that also hosts K3s never touches its local-path storage). Only for venues without
    # K3s (the nspawn storage e2e venue).
    local_csi: bool = False
    # Pass `--allow-insecure-apiservice-tls` so aggregated APIServices setting
    # `insecureSkipTLSVerify: true` (e.g. upstream HPA external-metrics e2e) are dialed like
    # upstream `kube-aggregator` (default off: preserves RustKube's strict TLS default).
    allow_insecure_apiservice_tls: bool = False
    # Opt-in built-in LoadBalancer controller (`--lb-mode`, `--lb-pool`), default off.
    lb_mode: str | None = None
    lb_pool: str | None = None
    # Opt-in API versions of node A's server (`--runtime-config`), default none.
    runtime_config: str | None = None
    # Node A's server `--terminated-pod-gc-threshold`, default RustKube's own (upstream's 12500).
    terminated_pod_gc_threshold: int | None = None
    image: str = DEFAULT_IMAGE
    e2e_test: str | None = None
    resolv_conf: str | None = None
    cni_profile: str = "isolated"
    # Server env RK_MVCC_STATS_SECS: log the watch-history window every N s (0 = off).
    mvcc_stats_secs: int = 0
    # Workers beyond node B (roles agent2, agent3, ...), each {"host", "ip", "pod_cidr"}; they share
    # node B's bin dirs, ports and flags. Default none: the two-node cluster.
    extra_agents: list[dict] = field(default_factory=list)
    # Workers answer to `systemctl <verb> kubelet` as an installed node does (KUBELET_ALIAS, restarted
    # when killed, `/healthz` on 10248), for the upstream specs that stop a node's kubelet over SSH.
    kubelet_service: bool = False
    # NodeLogQuery picks the first Linux node in list order. Both nodes need a real
    # kubelet.service journal, since a systemd alias does not change _SYSTEMD_UNIT.
    node_log_query: bool = False
    dual_stack: bool = False

    # ---- roles -----------------------------------------------------------
    def roles(self) -> tuple[str, ...]:
        """Every role of this plan in bring-up order: the control plane, then the workers."""
        return ROLES + tuple(f"agent{i + 2}" for i in range(len(self.extra_agents)))

    def workers(self) -> tuple[str, ...]:
        return self.roles()[1:]

    def _extra(self, role: str) -> dict | None:
        """The extra-worker entry of `role`; None for the server and node B."""
        if role in ROLES:
            return None
        expect(role in self.roles(), f"unknown role {role!r}")
        return self.extra_agents[int(role.removeprefix("agent")) - 2]

    # ---- names -----------------------------------------------------------
    def node_name(self, role: str) -> str:
        return f"{PREFIX}-{self.run_id}-{'cp' if role == 'server' else 'wk' + role.removeprefix('agent')}"

    def journal_hosts(self) -> str:
        """NodeExec sends node names to the SSH bastion, not the machine names."""
        expect(self.node_log_query and re.fullmatch("[a-z0-9]{8}", self.run_id), "invalid journal run")
        return "".join(f"{ipaddress.IPv4Address(self.ip(r))} {self.node_name(r)} # rk-journal-{self.run_id}\n"
                       for r in self.roles())

    def unit(self, role: str, comp: str) -> str:
        return f"{PREFIX}-{self.run_id}-{role}-{comp}.service"

    def units(self, role: str) -> list[str]:
        """Units of `role` in STOP order."""
        return [self.unit(role, "server")] if role == "server" else [self.unit(role, "agent"), self.unit(role, "rt")]

    def cgroup(self, role: str) -> str:
        return str(CGROUP_ROOT / f"{PREFIX}-{self.run_id}-{role}")

    def anchor_name(self, role: str) -> str:
        return f"{PREFIX}-{self.run_id}-{role}"

    def namespace(self) -> str:
        return f"{PREFIX}-{self.run_id}"

    def cni_network(self) -> str:
        """CNI network name: per run under the conformance profile (its
        iptables nat rules carry it, so teardown can find exactly them)."""
        return f"{CNI_NETWORK}-{self.run_id}" if self.cni_profile == "conformance" else CNI_NETWORK

    def ipv6_address(self, role: str) -> str:
        return f"fd77:1::{self.roles().index(role) + 1}"

    def ipv6_service_route_ok(self, role: str, routes: list) -> bool:
        return any(r.get("dev") == self.iface and r.get("prefsrc") == self.ipv6_address(role)
                   for r in routes)

    def ipv6_args(self, role: str) -> list[str]:
        if not self.dual_stack:
            return []
        index = self.roles().index(role) + 1
        return ["--ipv6-node-network", f"{self.ipv6_address(role)},fd77:2:0:{index}::/64"]

    def conflist(self, role: str) -> dict:
        config = cni_conflist(
            self.pod_cidr(role),
            self.paths(role)["cni_ipam_dir"],
            profile=self.cni_profile,
            cluster_cidr=self.cluster_cidr,
            network=self.cni_network(),
        )

        if self.dual_stack:
            # Keep cross-node source addresses intact under ptp ipMasq.
            index = self.roles().index(role) + 1
            ipam = config["plugins"][0]["ipam"]
            ipam["ranges"].append([{"subnet": "fd77:2::/56", "gateway": f"fd77:2:0:{index}::1",
                                    "rangeStart": f"fd77:2:0:{index}::2", "rangeEnd": f"fd77:2:0:{index}::ffff"}])
            ipam["routes"].append({"dst": "::/0"})
        return config

    # ---- paths -----------------------------------------------------------
    def workdir(self, role: str) -> str:
        return f"{self.remote_base.rstrip('/')}/{PREFIX}-{self.run_id}-{role}"

    def paths(self, role: str) -> dict[str, str]:
        wd = self.workdir(role)
        p = {
            "workdir": wd,
            "state": f"{wd}/state.json",
            "rt_dir": f"{wd}/rt",
            "rt_socket": f"{wd}/rt/rt.sock",
            "cni_conf_dir": f"{wd}/cni/net.d",
            "cni_ipam_dir": f"{wd}/cni/ipam",
            "kubectl_home": f"{wd}/kubectl-home",
        }
        if role == "server":
            data = f"{wd}/server-data"
            p.update(
                data=data,
                token_file=f"{wd}/bootstrap-token",
                admin_kubeconfig=f"{data}/admin.kubeconfig",
                ca=f"{data}/pki/ca.crt",
                log=f"{wd}/server.log",
                e2e_report=f"{wd}/e2e-report",
            )
        else:
            data = f"{wd}/agent-data"
            p.update(
                data=data,
                kubelet_root=f"{data}/kubelet",
                volume_root=f"{data}/kubelet/pods",
                log_root=f"{data}/logs",
                ca=f"{wd}/ca.crt",
                bootstrap_kubeconfig=f"{wd}/bootstrap.kubeconfig",
                log=f"{wd}/agent.log",
                rt_log=f"{wd}/rt.log",
            )
        return p

    def host(self, role: str) -> str:
        extra = self._extra(role)
        if extra is not None:
            return extra["host"]
        return self.server_host if role == "server" else self.agent_host

    def bin_dir(self, role: str) -> str:
        return self.server_bin_dir if role == "server" else self.agent_bin_dir

    def cni_bin_dir(self, role: str) -> str:
        return self.server_cni_bin_dir if role == "server" else self.agent_cni_bin_dir

    def pod_cidr(self, role: str) -> str:
        extra = self._extra(role)
        if extra is not None:
            return extra["pod_cidr"]
        return self.server_pod_cidr if role == "server" else self.agent_pod_cidr

    def ip(self, role: str) -> str | None:
        extra = self._extra(role)
        if extra is not None:
            return extra["ip"]
        return self.server_ip if role == "server" else self.agent_ip

    def set_ip(self, role: str, ip: str) -> None:
        extra = self._extra(role)
        if extra is not None:
            extra["ip"] = ip
        else:
            setattr(self, f"{role}_ip", ip)

    def peers(self, role: str) -> list[str]:
        """The other nodes: `role` needs one pod route to each."""
        return [r for r in self.roles() if r != role]

    def server_url(self) -> str:
        expect(self.server_ip, "server IP unknown")
        return f"https://{self.server_ip}:{self.api_port}"

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "Plan":
        return Plan(**d)


def new_run_id() -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))


def new_bootstrap_token() -> str:
    """`[a-z0-9]{6}.[a-z0-9]{16}` (rk_authn::BootstrapToken)."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    pick = lambda n: "".join(secrets.choice(alphabet) for _ in range(n))  # noqa: E731
    return f"{pick(6)}.{pick(16)}"


# --------------------------------------------------------------------------
# Plan invariants (offline): ports, CIDRs, paths never collide with K3s.
# --------------------------------------------------------------------------


def parse_port_range(spec: str) -> tuple[int, int]:
    m = re.fullmatch(r"(\d{1,5})-(\d{1,5})", spec.strip())
    expect(m is not None, f"invalid port range {spec!r} (want LO-HI)")
    lo, hi = int(m.group(1)), int(m.group(2))  # type: ignore[union-attr]
    expect(1024 < lo <= hi < 65536, f"port range {spec!r} must lie within 1025-65535 and LO <= HI")
    return lo, hi


def ranges_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def v4net(cidr: str, what: str) -> ipaddress.IPv4Network:
    try:
        n = ipaddress.ip_network(cidr, strict=True)
    except ValueError as e:
        raise HarnessError(f"invalid {what} {cidr!r}: {e}") from None
    expect(isinstance(n, ipaddress.IPv4Network), f"{what} {cidr!r} must be IPv4")
    return n  # type: ignore[return-value]


def is_within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def check_base_path(base: str) -> list[str]:
    errs = []
    if not base.startswith("/") or base == "/" or os.path.normpath(base) != base:
        return [f"--remote-base {base!r} must be a normalized absolute path other than /"]
    if any(c in ("..", ".") for c in base.split("/")):
        return [f"--remote-base {base!r} must not contain . or .."]
    if len(base.strip("/").split("/")) < 2:
        errs.append(f"--remote-base {base!r} must be at least two levels deep (e.g. /var/lib/rk-two-node)")
    for fp in FOREIGN_PATHS:
        if is_within(base, fp) or is_within(fp, base):
            errs.append(f"--remote-base {base!r} overlaps foreign/shared path {fp}")
    for tmp in ("/tmp", "/var/tmp", "/dev/shm"):
        if is_within(base, tmp):
            errs.append(f"--remote-base {base!r} is under world-writable {tmp} (hostPath staging refuses it)")
    return errs


def plan_violations(p: Plan) -> list[str]:
    """Every offline isolation invariant the plan breaks (empty = OK)."""
    v: list[str] = []
    if p.dual_stack and (p.cni_profile != "conformance" or p.extra_agents or p.iface != "host0"):
        v.append("--dual-stack requires two isolated conformance nodes on host0")
    if p.cni_profile not in CNI_PROFILES:
        v.append(f"unknown --cni-profile {p.cni_profile!r} (one of {', '.join(CNI_PROFILES)})")
    if not RUN_ID_RE.match(p.run_id):
        v.append(f"run id {p.run_id!r} must match {RUN_ID_RE.pattern}")
    if len(p.extra_agents) > MAX_EXTRA_AGENTS:
        v.append(f"at most {MAX_EXTRA_AGENTS} --extra-agent-host nodes")
    for role in p.roles():
        h = p.host(role)
        if h != "local" and (not SSH_TARGET_RE.match(h) or h.startswith("-")):
            v.append(f"invalid {role} host {h!r}")
        for what, d in (("bin dir", p.bin_dir(role)), ("CNI bin dir", p.cni_bin_dir(role))):
            if not d.startswith("/") or "\0" in d:
                v.append(f"{role} {what} {d!r} must be an absolute path")
    if p.server_host == p.agent_host and p.server_host != "local":
        v.append("--server-host and --agent-host must be different nodes")
    if p.extra_agents and len({p.host(r) for r in p.roles()}) != len(p.roles()):
        v.append("every --extra-agent-host must be a node of its own")
    v.extend(check_base_path(p.remote_base))
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", p.iface):
        v.append(f"invalid --iface {p.iface!r}")
    if p.kubelet_service and p.cni_profile != "conformance":
        v.append("--kubelet-service needs --cni-profile conformance (never next to K3s)")
    if p.node_log_query and not p.kubelet_service:
        v.append("--node-log-query needs --kubelet-service")
    if not (isinstance(p.mvcc_stats_secs, int) and 0 <= p.mvcc_stats_secs <= 3600):
        v.append(f"--mvcc-stats-secs {p.mvcc_stats_secs!r} must be an integer 0..3600")
    # ---- ports ----
    ports = {"api": p.api_port, "metrics": p.metrics_port, "kubelet": p.kubelet_port, "agent kubelet": p.agent_kubelet_port}
    # Upstream conformance e2e probes the node IP on the canonical kubelet port
    # 10250; the conformance profile never coexists with K3s, so both nodes may
    # share 10250 (they are distinct hosts with distinct IPs).
    shared_kubelet_10250 = (
        p.cni_profile == "conformance"
        and p.server_host != p.agent_host
        and p.kubelet_port == 10250
        and p.agent_kubelet_port == 10250
        and p.api_port != 10250
        and p.metrics_port != 10250
        and p.api_port != p.metrics_port
    )
    if len(set(ports.values())) != len(ports) and not shared_kubelet_10250:
        v.append(f"ports must be distinct: {ports}")
    try:
        npr = parse_port_range(p.node_port_range)
        k3s_npr = parse_port_range(p.k3s_node_port_range)
    except HarnessError as e:
        v.append(str(e))
        npr = k3s_npr = None
    if npr and k3s_npr and p.cni_profile != "conformance" and ranges_overlap(npr, k3s_npr):
        v.append(f"--node-port-range {p.node_port_range} overlaps K3s NodePort range {p.k3s_node_port_range}")
    for name, port in ports.items():
        if not 1024 < port < 65536:
            v.append(f"{name} port {port} must be in 1025-65535")
        if port in K3S_TCP_PORTS and p.cni_profile != "conformance":
            v.append(f"{name} port {port} collides with a K3s port")
        if port in RUSTKUBE_DEFAULT_TCP_PORTS:
            v.append(f"{name} port {port} collides with a default RustKube port (other instances)")
        for rng, what in ((npr, "--node-port-range"), (None if p.cni_profile == "conformance" else k3s_npr, "K3s NodePort range")):
            if rng and rng[0] <= port <= rng[1]:
                v.append(f"{name} port {port} lies inside {what}")
        if 32768 <= port <= 60999:
            v.append(f"{name} port {port} lies inside the Linux ephemeral port range")
    # ---- CIDRs ----
    try:
        cluster = v4net(p.cluster_cidr, "--cluster-cidr")
        a = v4net(p.server_pod_cidr, "--server-pod-cidr")
        b = v4net(p.agent_pod_cidr, "--agent-pod-cidr")
        extra = [v4net(e["pod_cidr"], "extra agent pod CIDR") for e in p.extra_agents]
        svc = v4net(p.service_cidr, "--service-cidr")
        k3s = [v4net(c, "--k3s-cidrs entry") for c in p.k3s_cidrs]
        rk_defaults = [v4net(c, "RustKube default") for c in RUSTKUBE_DEFAULT_CIDRS]
    except HarnessError as e:
        return v + [str(e)]
    if not (a.subnet_of(cluster) and b.subnet_of(cluster)):
        v.append("both pod CIDRs must lie inside --cluster-cidr")
    if a.overlaps(b):
        v.append("--server-pod-cidr and --agent-pod-cidr overlap")
    for k, n in enumerate(extra):
        if not n.subnet_of(cluster) or any(n.overlaps(m) for m in (a, b, *extra[:k])):
            v.append(f"extra agent pod CIDR {n} must lie inside --cluster-cidr and overlap no other node's")
    for n in (a, b, *extra):
        if n.prefixlen > 28:
            v.append(f"pod CIDR {n} is too small")
    if svc.overlaps(cluster):
        v.append("--service-cidr overlaps --cluster-cidr")
    for kn in k3s:
        for mine, what in ((cluster, "--cluster-cidr"), (svc, "--service-cidr")):
            if mine.overlaps(kn):
                v.append(f"{what} {mine} overlaps K3s CIDR {kn}")
    for dn in rk_defaults:
        for mine, what in ((cluster, "--cluster-cidr"), (svc, "--service-cidr")):
            if mine.overlaps(dn):
                v.append(f"{what} {mine} overlaps default RustKube CIDR {dn} (other instances)")
    try:
        dns = ipaddress.ip_address(p.cluster_dns)
        if dns not in svc or dns in (svc.network_address, svc.broadcast_address):
            v.append(f"--cluster-dns {p.cluster_dns} must be a host address inside --service-cidr")
    except ValueError:
        v.append(f"invalid --cluster-dns {p.cluster_dns!r}")
    for role in p.roles():
        ip = p.ip(role)
        if ip is None:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            v.append(f"invalid {role} IP {ip!r}")
            continue
        if addr.version != 4:
            v.append(f"{role} IP {ip} must be IPv4")
        elif addr in cluster or addr in svc or any(addr in kn for kn in k3s):
            v.append(f"{role} IP {ip} lies inside a pod/service CIDR")
    if p.server_ip and p.server_ip == p.agent_ip:
        v.append("server and agent IPs must differ")
    ips = [ip for ip in map(p.ip, p.roles()) if ip]
    if p.extra_agents and len(set(ips)) != len(ips):
        v.append("node IPs must differ")
    # ---- names ----
    names = {p.cgroup(r) for r in p.roles()} | {p.workdir(r) for r in p.roles()}
    if len(names) != 2 * len(p.roles()):
        v.append("per-role cgroup/workdir names must be distinct")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?", p.image):
        v.append(f"invalid --image {p.image!r}")
    return v


# --------------------------------------------------------------------------
# Rendering (pure): argv, configs, unit commands.
# --------------------------------------------------------------------------


def cni_conflist(
    subnet: str,
    ipam_dir: str,
    *,
    profile: str = "isolated",
    cluster_cidr: str | None = None,
    network: str = CNI_NETWORK,
) -> dict:
    """`ptp` (no bridge), host-local with a PRIVATE dataDir.

    `isolated`: no ipMasq, no portmap (K3s-safe). `conformance`: ipMasq with
    the host-local subnet = `cluster_cidr` and the range = this node's pod
    /24 (so ptp's masquerade exempts the whole cluster CIDR: cross-node pod
    traffic keeps its source IP; only off-cluster egress is NATed), plus
    `portmap` (`snat`) so hostPort works, as the nightly conformance CNI."""
    expect(profile in CNI_PROFILES, f"unknown CNI profile {profile!r}")
    net = v4net(subnet, "pod CIDR")
    gw = str(net.network_address + 1)
    rng: dict = {"subnet": str(net), "gateway": gw}
    if profile == "conformance":
        cl = v4net(cluster_cidr or "", "cluster CIDR")
        expect(net.subnet_of(cl), f"pod CIDR {net} is not inside cluster CIDR {cl}")
        rng = {
            "subnet": str(cl),
            "rangeStart": str(net.network_address + 2),
            "rangeEnd": str(net.broadcast_address - 1),
            "gateway": gw,
        }
    plugins: list[dict] = [
        {
            "type": "ptp",
            "ipMasq": profile == "conformance",
            "ipam": {
                "type": "host-local",
                "dataDir": ipam_dir,
                "ranges": [[rng]],
                "routes": [{"dst": "0.0.0.0/0"}],
            },
        },
    ]
    if profile == "conformance":
        plugins.append({"type": "portmap", "capabilities": {"portMappings": True}, "snat": True})
    plugins.append({"type": "loopback"})
    return {"cniVersion": "1.0.0", "name": network, "plugins": plugins}


def cni_nat_cleanup(iptables_nat_rules: str, network: str, tool: str = "iptables") -> tuple[list[list[str]], list[str]]:
    """From `iptables -t nat -S` text: the `-D` argvs for every rule tagged
    with CNI network `network` (ptp ipMasq / portmap comments carry
    `name: "<network>"`), and the CNI-* chains those rules jump to or live in
    (flushed and deleted afterwards when nothing else references them)."""
    tag = f'name: "{network}"'
    dels: list[list[str]] = []
    chains: list[str] = []
    for line in iptables_nat_rules.splitlines():
        if not line.startswith("-A "):
            continue
        try:
            tok = shlex.split(line)
        except ValueError:
            continue
        if not any(tag in t for t in tok):
            continue
        dels.append([tool, "-t", "nat", "-D", *tok[1:]])
        for i, t in enumerate(tok):
            if t in ("-j", "-g") and i + 1 < len(tok) and tok[i + 1].startswith("CNI-") and not tok[i + 1].startswith("CNI-HOSTPORT-"):
                chains.append(tok[i + 1])
        if tok[1].startswith("CNI-") and not tok[1].startswith("CNI-HOSTPORT-"):
            chains.append(tok[1])
    # Jumps into the per-pod chains (POSTROUTING / CNI-HOSTPORT-DNAT) first, then the chains' own rules.
    dels.sort(key=lambda a: a[4].startswith("CNI-") and not a[4].startswith("CNI-HOSTPORT-"))
    return dels, sorted(set(chains))


def bootstrap_kubeconfig(server: str, ca_pem: bytes, token: str, node: str) -> str:
    """Block-style kubeconfig (JSON-quoted scalars) for `rustkube agent --bootstrap-kubeconfig`."""
    q = json.dumps
    return (
        "apiVersion: v1\n"
        "kind: Config\n"
        "clusters:\n"
        "- name: rk2n\n"
        "  cluster:\n"
        f"    server: {q(server)}\n"
        f"    certificate-authority-data: {base64.b64encode(ca_pem).decode('ascii')}\n"
        "users:\n"
        f"- name: {q('bootstrap-' + node)}\n"
        "  user:\n"
        f"    token: {q(token)}\n"
        "contexts:\n"
        "- name: rk2n\n"
        "  context:\n"
        "    cluster: rk2n\n"
        f"    user: {q('bootstrap-' + node)}\n"
        "current-context: rk2n\n"
    )


def server_argv(p: Plan) -> list[str]:
    expect(p.server_ip, "server IP unknown")
    paths = p.paths("server")
    argv = [
        f"{p.server_bin_dir}/rustkube-server-single",
        "server",
        "--single-node",
        *([] if p.local_csi else ["--no-local-csi"]),
        *(["--allow-insecure-apiservice-tls"] if p.allow_insecure_apiservice_tls else []),
        "--spawn-runtime", "--stop-runtime-on-exit",
        "--no-coredns",  # nightly-2n applies its own coredns-2n.json
        "--enable-agent-join",
        "--bootstrap-token-file",
        paths["token_file"],
        "--data-dir",
        paths["data"],
        "--bind-addr",
        f"{p.server_ip}:{p.api_port}",
        "--advertise-host",
        str(p.server_ip),
        "--metrics-bind-addr",
        f"127.0.0.1:{p.metrics_port}",
        "--controller-manager-port",
        str(DEFAULT_CONTROLLER_MANAGER_PORT),
        "--scheduler-port",
        str(DEFAULT_SCHEDULER_PORT),
        "--node-name",
        p.node_name("server"),
        "--node-ip",
        str(p.server_ip),
        "--kubelet-port",
        str(p.kubelet_port),
        "--pod-cidr",
        p.server_pod_cidr,
        "--service-cidr",
        p.service_cidr + (",fd77:3::/112" if p.dual_stack else ""),
        "--cluster-dns",
        p.cluster_dns,
        "--service-node-port-range",
        p.node_port_range,
        "--runtime-socket",
        paths["rt_socket"],
        "--runtime-bin-dir",
        p.server_bin_dir,
        "--rt-cgroup-parent",
        p.cgroup("server"),
        "--cni-conf-dir",
        paths["cni_conf_dir"],
        "--cni-bin-dir",
        p.server_cni_bin_dir,
    ]
    if p.resolv_conf:
        argv += ["--resolv-conf", p.resolv_conf]
    if p.node_log_query:
        argv.append("--enable-system-log-query")
    if p.runtime_config:
        argv += ["--runtime-config", p.runtime_config]
    if p.terminated_pod_gc_threshold is not None:
        argv += ["--terminated-pod-gc-threshold", str(p.terminated_pod_gc_threshold)]
    if p.lb_mode:
        argv += ["--lb-mode", p.lb_mode]
        if p.lb_pool:
            argv += ["--lb-pool", p.lb_pool]
        if p.lb_mode == "l2" and p.iface:
            argv += ["--lb-interface", p.iface]
    return argv + p.ipv6_args("server")


def rt_argv(p: Plan, role: str = "agent") -> list[str]:
    """Agent-node runtime, wired exactly as `rustkube agent --help` asks."""
    paths = p.paths(role)
    anchor = p.anchor_name(role)
    b = p.agent_bin_dir
    return [
        f"{b}/rustkube-anchor",
        "--socket",
        anchor,
        "--",
        f"{b}/rustkube-rt",
        "--anchor",
        anchor,
        "--run-dir",
        paths["rt_dir"],
        "--launch",
        f"{b}/rustkube-launch",
        "--log-root",
        paths["log_root"],
        "--volume-root",
        paths["volume_root"],
        "--allow-host-path",
        paths["kubelet_root"],
        "--cgroup-parent",
        p.cgroup(role),
    ]


def agent_argv(p: Plan, role: str = "agent") -> list[str]:
    expect(p.ip(role), f"{role} IP unknown")
    paths = p.paths(role)
    argv = [
        f"{p.agent_bin_dir}/rustkube",
        "agent",
        "--bootstrap-kubeconfig",
        paths["bootstrap_kubeconfig"],
        "--node-name",
        p.node_name(role),
        "--node-ip",
        str(p.ip(role)),
        "--kubelet-port",
        str(p.agent_kubelet_port),
        # The API server's kubelet client certificate chains to the RustKube
        # CA (a bootstrap-kubeconfig agent never reuses its outbound CA).
        "--client-ca-file",
        paths["ca"],
        "--data-dir",
        paths["data"],
        "--pod-cidr",
        p.pod_cidr(role),
        "--runtime-socket",
        paths["rt_socket"],
        # The run's rustkube-rt `--cgroup-parent` (pod usage + offline kill).
        "--cgroup-parent",
        p.cgroup(role),
        "--cni-conf-dir",
        paths["cni_conf_dir"],
        "--cni-bin-dir",
        p.agent_cni_bin_dir,
        # Without the server-side CSI role, a worker provisioner would keep
        # retrying forbidden PV, PVC and StorageClass watches.
        *([] if p.local_csi else ["--no-local-csi"]),
        "--enable-proxy" if p.agent_proxy else "--disable-proxy",
        # Same cluster DNS as node A's kubelet: without it node B's ClusterFirst
        # pods fall back to the host's resolvers and cannot resolve Services.
        "--cluster-dns",
        p.cluster_dns,
    ]
    if p.resolv_conf:
        argv += ["--resolv-conf", p.resolv_conf]
    if p.lb_mode == "l2" and p.iface:
        argv += ["--lb-interface", p.iface]
    if p.kubelet_service:
        argv += ["--healthz-port", str(KUBELET_HEALTHZ_PORT)]
    if p.node_log_query:
        argv.append("--enable-system-log-query")
    return argv + p.ipv6_args(role)


def systemd_run_argv(
    unit: str, argv: list[str], log_path: str, workdir: str, description: str, env: dict[str, str] | None = None
) -> list[str]:
    expect(unit.endswith(".service") and unit.startswith(PREFIX + "-"), f"refusing foreign unit name {unit!r}")
    extra = []
    for k, val in sorted((env or {}).items()):
        expect(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", k) is not None and re.fullmatch(r"[A-Za-z0-9_.,:=/-]{0,256}", val) is not None, f"refusing unit env {k!r}")
        extra.append(f"--setenv={k}={val}")
    return [
        "systemd-run",
        f"--unit={unit}",
        f"--description={description}",
        "--collect",
        "--quiet",
        "--property=KillMode=control-group",
        "--property=TimeoutStopSec=60",
        f"--property=WorkingDirectory={workdir}",
        f"--property=StandardOutput=append:{log_path}",
        f"--property=StandardError=append:{log_path}",
        "--setenv=RUST_LOG=info",
        *extra,
        "--",
        *argv,
    ]


def server_env(p: Plan) -> dict[str, str]:
    """Extra server unit env: `RK_MVCC_STATS_SECS` only when `--mvcc-stats-secs` > 0."""
    return {"RK_MVCC_STATS_SECS": str(p.mvcc_stats_secs)} if p.mvcc_stats_secs > 0 else {}


def route_add_argv(cidr: str, via: str, iface: str) -> list[str]:
    return ["ip", "route", "add", cidr, "via", via, "dev", iface, "proto", str(ROUTE_PROTO)]


def route_del_argv(cidr: str) -> list[str]:
    return ["ip", "route", "del", cidr, "proto", str(ROUTE_PROTO)]


def ssh_argv(target: str, ssh_opts: list[str], remote_argv: list[str]) -> list[str]:
    """`ssh` (host keys verified, batch mode) running `remote_argv` shell-quoted."""
    expect(SSH_TARGET_RE.match(target) and not target.startswith("-"), f"invalid ssh target {target!r}")
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=6",
        *ssh_opts,
        target,
        "--",
        shlex.join(remote_argv),
    ]


def host_argv(target: str, ssh_opts: list[str], argv: list[str], *, sudo: bool = True) -> list[str]:
    cmd = (["sudo", "-n"] if sudo else []) + argv
    if target == "local":
        return cmd
    return ssh_argv(target, ssh_opts, cmd)


def remote_program(source: str, op: str, payload: dict) -> str:
    """This file + a trailer running `op` (fed on stdin to `python3 -I -`)."""
    blob = json.dumps({"op": op, "payload": payload})
    return f"{source}\n\nraise SystemExit(_node_entry({blob!r}))\n"


def parse_result(stdout: str) -> dict | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith(RESULT_MARK):
            try:
                out = json.loads(line[len(RESULT_MARK) :])
            except ValueError:
                return None
            return out if isinstance(out, dict) else None
    return None


def cluster_env(p: Plan) -> list[str]:
    paths = p.paths("server")
    return [
        f"KUBECONFIG={paths['admin_kubeconfig']}",
        f"HOME={paths['kubectl_home']}",
        f"RK2N_RUN_ID={p.run_id}",
        f"RK2N_SERVER_NODE={p.node_name('server')}",
        f"RK2N_AGENT_NODE={p.node_name('agent')}",
        f"RK2N_NAMESPACE={p.namespace()}",
        f"RK2N_WORKDIR={paths['workdir']}",
        f"RK2N_KUBECTL={p.kubectl}",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]


def run_cmd_argv(p: Plan, cmd: str) -> list[str]:
    """`--run-cmd` on the server node, as root, with only the cluster's env."""
    return ["env", "-i", *cluster_env(p), "bash", "-c", cmd]


def conformance_argv(p: Plan, focus: str) -> list[str]:
    expect(p.e2e_test, "--conformance-focus needs --e2e-test (path of upstream e2e.test on the server node)")
    paths = p.paths("server")
    return [
        "env",
        "-i",
        *cluster_env(p),
        str(p.e2e_test),
        f"--kubeconfig={paths['admin_kubeconfig']}",
        "--provider=skeleton",
        f"--kubectl-path={p.kubectl}",
        f"--ginkgo.focus={focus}",
        "--ginkgo.no-color",
        "--ginkgo.timeout=2h",
        f"--report-dir={paths['e2e_report']}",
    ]


# --------------------------------------------------------------------------
# Node-side parsers (pure).
# --------------------------------------------------------------------------


def listening_tcp_ports(proc_net_tcp: str) -> set[int]:
    """Ports in LISTEN (st 0A) from /proc/net/tcp{,6} text."""
    out = set()
    for line in proc_net_tcp.splitlines()[1:]:
        f = line.split()
        if len(f) < 4 or f[3] != "0A" or ":" not in f[1]:
            continue
        with contextlib.suppress(ValueError):
            out.add(int(f[1].rsplit(":", 1)[1], 16))
    return out


def bound_udp_ports(proc_net_udp: str) -> set[int]:
    out = set()
    for line in proc_net_udp.splitlines()[1:]:
        f = line.split()
        if len(f) < 2 or ":" not in f[1]:
            continue
        with contextlib.suppress(ValueError):
            out.add(int(f[1].rsplit(":", 1)[1], 16))
    return out


def _v4(dst: str) -> ipaddress.IPv4Network | None:
    if not dst or dst == "default":
        return None
    try:
        n = ipaddress.ip_network(dst if "/" in dst else dst + "/32", strict=False)
    except ValueError:
        return None
    return n if isinstance(n, ipaddress.IPv4Network) else None


def overlapping_routes(routes: list, cidrs: list[str]) -> list[str]:
    """`ip -j route show table all` entries whose dst overlaps any of `cidrs`
    (default routes ignored)."""
    nets = [ipaddress.ip_network(c) for c in cidrs]
    hits = []
    for r in routes if isinstance(routes, list) else []:
        if not isinstance(r, dict):
            continue
        n = _v4(str(r.get("dst", "")))
        if n is not None and any(n.overlaps(c) for c in nets):
            hits.append(f"{r.get('dst')} dev {r.get('dev', '?')} proto {r.get('protocol', '?')} table {r.get('table', 'main')}")
    return hits


def overlapping_addrs(addrs: list, cidrs: list[str]) -> list[str]:
    nets = [ipaddress.ip_network(c) for c in cidrs]
    hits = []
    for link in addrs if isinstance(addrs, list) else []:
        for a in link.get("addr_info", []) if isinstance(link, dict) else []:
            if a.get("family") != "inet":
                continue
            try:
                iface = ipaddress.ip_interface(f"{a.get('local')}/{a.get('prefixlen')}")
            except ValueError:
                continue
            if any(iface.network.overlaps(c) or iface.ip in c for c in nets):
                hits.append(f"{link.get('ifname')}: {iface}")
    return hits


def iface_ipv4(addrs: list, iface: str) -> str | None:
    for link in addrs if isinstance(addrs, list) else []:
        if not isinstance(link, dict) or link.get("ifname") != iface:
            continue
        for a in link.get("addr_info", []):
            if a.get("family") == "inet" and a.get("scope", "global") == "global":
                return str(a.get("local"))
    return None


def route_is_direct(route_get: list, iface: str) -> tuple[bool, str]:
    """`ip -j route get <peer>`: the peer must be on-link via `iface` (no gateway),
    or a static pod route `via <peer>` cannot be resolved."""
    if not isinstance(route_get, list) or not route_get or not isinstance(route_get[0], dict):
        return False, "no route to peer"
    r = route_get[0]
    if r.get("gateway"):
        return False, f"peer is reached via gateway {r['gateway']} (needs L2 adjacency)"
    if r.get("dev") != iface:
        return False, f"peer is reached via dev {r.get('dev')}, not {iface}"
    return True, f"on-link via {iface}"


def nft_table_listed(nft_tables_out: str, table: tuple[str, str]) -> bool:
    """`nft list tables` contains `table <family> <name>`."""
    want = f"table {table[0]} {table[1]}"
    return any(line.strip() == want for line in nft_tables_out.splitlines())


def proxy_table_listed(nft_tables_out: str) -> bool:
    """`nft list tables` contains `table inet rustkube_proxy`."""
    return nft_table_listed(nft_tables_out, PROXY_TABLE)


def our_route_present(route_show: list, cidr: str) -> bool:
    for r in route_show if isinstance(route_show, list) else []:
        if isinstance(r, dict) and r.get("dst") == cidr and str(r.get("protocol")) in (str(ROUTE_PROTO), "247"):
            return True
    return False


# --------------------------------------------------------------------------
# Mount cleanup (strictly under the workdir, deepest first, no symlinks).
# --------------------------------------------------------------------------

MOUNTINFO = Path("/proc/self/mountinfo")
_MNT_DETACH = 2
_UMOUNT_NOFOLLOW = 8
_MOUNTINFO_ESCAPE = re.compile(rb"\\([0-7]{3})")


def mountinfo_mountpoints(raw: bytes) -> list[bytes]:
    out = []
    for line in raw.split(b"\n"):
        fields = line.split(b" ")
        if len(fields) < 10 or b"-" not in fields[6:]:
            continue
        out.append(_MOUNTINFO_ESCAPE.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]), fields[4]))
    return out


def mounts_strictly_under(root: bytes, raw: bytes) -> list[bytes]:
    """Mount points STRICTLY inside `root` (never `root` itself or a sibling
    sharing its prefix), deepest first, then latest first."""
    if not root.startswith(b"/") or root == b"/" or root.endswith(b"/"):
        return []
    prefix = root + b"/"
    hits = []
    for idx, mp in enumerate(mountinfo_mountpoints(raw)):
        if not mp.startswith(prefix):
            continue
        rel = mp[len(prefix) :].split(b"/")
        if any(c in (b"", b".", b"..") for c in rel):
            continue
        hits.append((len(rel), idx, mp))
    hits.sort(key=lambda h: (-h[0], -h[1]))
    return [h[2] for h in hits]


def no_symlink_below(root: bytes, path: bytes) -> bool:
    if not path.startswith(root + b"/"):
        return False
    cur = root
    for comp in [b""] + path[len(root) + 1 :].split(b"/"):
        cur = cur + b"/" + comp if comp else cur
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return False
        except OSError:
            return False
    return True


def _umount2_detach(path: bytes) -> int:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.umount2
    except (OSError, AttributeError):
        return errno.ENOSYS
    fn.argtypes = (ctypes.c_char_p, ctypes.c_int)
    fn.restype = ctypes.c_int
    if fn(path, _MNT_DETACH | _UMOUNT_NOFOLLOW) == 0:
        return 0
    return ctypes.get_errno() or errno.EIO


def read_mountinfo() -> bytes | None:
    try:
        return MOUNTINFO.read_bytes()
    except OSError:
        return None


def detach_mounts_under(root: str, *, mountinfo=None, umount=None, passes: int = 4) -> tuple[bool, list[str]]:
    """Fail-safe lazy unmount of every mount strictly inside `root`; returns
    (nothing remains, warnings). Never touches anything outside `root`."""
    mountinfo = mountinfo or read_mountinfo
    umount = umount or _umount2_detach
    rb = os.fsencode(os.path.realpath(root))
    warnings: list[str] = []
    for _ in range(passes):
        raw = mountinfo()
        if raw is None:
            return False, warnings + [f"cannot read {MOUNTINFO}"]
        points = mounts_strictly_under(rb, raw)
        if not points:
            return True, warnings
        progress = False
        for mp in points:
            if not no_symlink_below(rb, mp):
                warnings.append(f"not unmounting {os.fsdecode(mp)}: missing or behind a symlink")
                continue
            rc = umount(mp)
            if rc == 0:
                progress = True
            elif rc not in (errno.EINVAL, errno.ENOENT):
                warnings.append(f"umount {os.fsdecode(mp)}: {os.strerror(rc)}")
        if not progress:
            break
    raw = mountinfo()
    if raw is None:
        return False, warnings + [f"cannot read {MOUNTINFO}"]
    left = mounts_strictly_under(rb, raw)
    if left:
        warnings.append(f"{len(left)} mount(s) still under {root}: {[os.fsdecode(m) for m in left][:8]}")
    return not left, warnings


# --------------------------------------------------------------------------
# Node side (runs as root on A or B via `python3 -I -`).
# --------------------------------------------------------------------------


def sh(argv: list[str], *, timeout: float = 60, input_text: str | None = None, env: dict | None = None) -> tuple[int, str, str]:
    try:
        r = subprocess.run(argv, input=input_text, capture_output=True, text=True, timeout=timeout, env=env)
    except FileNotFoundError:
        return 127, "", f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]}: timed out after {timeout:.0f}s"
    return r.returncode, r.stdout, r.stderr


def sh_json(argv: list[str]) -> list:
    rc, out, _ = sh(argv)
    if rc != 0:
        return []
    try:
        v = json.loads(out or "[]")
    except ValueError:
        return []
    return v if isinstance(v, list) else []


def _read(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def write_private(path: str, data: str | bytes, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data.encode() if isinstance(data, str) else data)
        f.flush()
        os.fsync(f.fileno())


def unit_state(unit: str) -> tuple[str, str]:
    rc, out, _ = sh(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "--value", unit])
    lines = out.splitlines() if rc == 0 else []
    return (lines[0] if lines else "unknown", lines[1] if len(lines) > 1 else "unknown")


def safe_dir_chain(path: str) -> str | None:
    """None when `path` and every ancestor are real dirs, root-owned, not
    group/other writable (PrivateDir requirement for hostPath staging)."""
    cur = Path(path)
    for p in [cur, *cur.parents]:
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        except OSError as e:
            return f"{p}: {e}"
        if not stat.S_ISDIR(st.st_mode):
            return f"{p} is not a real directory"
        if st.st_uid != 0:
            return f"{p} is not root-owned"
        if stat.S_IMODE(st.st_mode) & 0o022:
            return f"{p} is group/other writable"
    return None


def node_facts(plan: Plan, role: str) -> dict:
    addrs = sh_json(["ip", "-j", "addr", "show"])
    return {"role": role, "ip": iface_ipv4(addrs, plan.iface)}


def node_preflight(plan: Plan, role: str) -> dict:
    """Refuse anything that could collide with K3s or another RustKube."""
    viol: list[str] = []
    warn: list[str] = []
    facts: dict = {"role": role}
    paths = plan.paths(role)
    if os.geteuid() != 0:
        viol.append("must run as root (passwordless sudo -n)")
    if not (CGROUP_ROOT / "cgroup.controllers").is_file():
        viol.append(f"{CGROUP_ROOT} is not a cgroup v2 mount")
    for b in SERVER_BINS if role == "server" else AGENT_BINS:
        path = os.path.join(plan.bin_dir(role), b)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            viol.append(f"missing executable {path}")
    for plug in CNI_PLUGINS + (CONFORMANCE_CNI_PLUGINS if plan.cni_profile == "conformance" else ()):
        path = os.path.join(plan.cni_bin_dir(role), plug)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            viol.append(f"missing CNI plugin {path}")
    tools = ["ip", "nft", "systemd-run", "systemctl"] + ([plan.kubectl] if role == "server" else [])
    if plan.cni_profile == "conformance":
        tools.append("iptables")  # ptp ipMasq / portmap backend, and the cni-nat teardown sweep
    if plan.dual_stack:
        tools.append("ip6tables")
        if not plan.ipv6_service_route_ok(role, sh_json(["ip", "-j", "-6", "route", "get", "fd77:3::1"])):
            viol.append(f"IPv6 Service range fd77:3::/112 needs a route via {plan.iface} from {plan.ipv6_address(role)}")
        if _read(PROC / "sys/net/ipv6/conf/all/forwarding").strip() != "1":
            viol.append("dual-stack needs IPv6 forwarding")
    for t in tools:
        if not (shutil.which(t) or (os.path.isabs(t) and os.access(t, os.X_OK))):
            viol.append(f"missing tool {t}")
    if role == "server" and plan.e2e_test and not os.access(plan.e2e_test, os.X_OK):
        viol.append(f"missing e2e.test {plan.e2e_test}")
    addrs = sh_json(["ip", "-j", "addr", "show"])
    facts["iface_ip"] = iface_ipv4(addrs, plan.iface)
    if not facts["iface_ip"]:
        viol.append(f"no global IPv4 on {plan.iface}")
    ours = [plan.cluster_cidr, plan.service_cidr]
    for hit in overlapping_routes(sh_json(["ip", "-j", "route", "show", "table", "all"]), ours):
        viol.append(f"existing route overlaps the harness CIDRs: {hit}")
    for hit in overlapping_addrs(addrs, ours):
        viol.append(f"existing address overlaps the harness CIDRs: {hit}")
    tcp = listening_tcp_ports(_read(PROC / "net/tcp") + "\n" + "\n".join(_read(PROC / "net/tcp6").splitlines()[1:]))
    udp = bound_udp_ports(_read(PROC / "net/udp"))
    facts["k3s_tcp_listening"] = sorted(p for p in K3S_TCP_PORTS if p in tcp)
    facts["k3s_udp_bound"] = sorted(p for p in K3S_UDP_PORTS if p in udp)
    if role == "server":
        for name, port in (("api", plan.api_port), ("metrics", plan.metrics_port), ("kubelet", plan.kubelet_port)):
            if port in tcp:
                viol.append(f"{name} port {port} is already listening")
    if role != "server" and plan.agent_kubelet_port in tcp:
        viol.append(f"agent kubelet port {plan.agent_kubelet_port} is already listening")
    rc, out, err = sh(["nft", "list", "tables"])
    if rc != 0:
        viol.append(f"nft list tables failed: {err.strip()[:200]}")
    else:
        for table, _ in RUN_TABLES:
            if nft_table_listed(out, table):
                viol.append(
                    f"nft table {' '.join(table)} already exists (another RustKube on this node, or one an earlier "
                    f"run left: `nft delete table {' '.join(table)}` once no RustKube runs here)"
                )
    for unit in plan.units(role) + ([KUBELET_ALIAS] if plan.kubelet_service else []):
        load, active = unit_state(unit)
        if load not in ("not-found", "unknown") or active not in ("inactive", "unknown"):
            viol.append(f"unit {unit} already exists ({load}/{active})")
    for path in (paths["workdir"], plan.cgroup(role)):
        if os.path.lexists(path):
            viol.append(f"{path} already exists")
    bad = safe_dir_chain(plan.remote_base)
    if bad:
        viol.append(f"--remote-base chain unsafe: {bad}")
    fwd = _read(PROC / "sys/net/ipv4/ip_forward").strip()
    facts["ip_forward"] = fwd
    if role != "server" and fwd != "1":
        viol.append("net.ipv4.ip_forward is not 1 on the agent node (the harness never writes sysctls there)")
    rc, out, _ = sh(["systemctl", "is-active", "firewalld"])
    if out.strip() == "active":
        warn.append("firewalld is active: forwarded cross-node pod traffic may be rejected")
    facts["k3s_present"] = any(os.path.exists(p) for p in ("/run/k3s", "/var/lib/rancher/k3s"))
    if plan.cni_profile == "conformance" and (facts["k3s_present"] or facts["k3s_tcp_listening"]):
        viol.append("--cni-profile conformance adds ipMasq/portmap iptables rules: refused on a node with K3s")
    for peer in filter(None, map(plan.ip, plan.peers(role))):
        ok, why = route_is_direct(sh_json(["ip", "-j", "route", "get", peer]), plan.iface)
        facts.setdefault("peer_routes", []).append(why)
        if not ok:
            viol.append(f"cross-node pod routing impossible: {why}")
    facts["python"] = sys.version.split()[0]
    return {"ok": not viol, "violations": viol, "warnings": warn, "facts": facts}


def _mkdirs(*dirs: str, mode: int = 0o700) -> None:
    for d in dirs:
        os.makedirs(d, mode=mode, exist_ok=True)
        os.chmod(d, mode)


def _write_state(path: str, state: dict) -> None:
    tmp = path + ".tmp"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    write_private(tmp, json.dumps(state, indent=2))
    os.replace(tmp, path)


KUBELET_ALIAS = "kubelet.service"
KUBELET_HEALTHZ_PORT = 10248  # upstream ports.KubeletHealthzPort
UNIT_FILE_DIR = "/run/systemd/system"  # runtime units: gone at reboot, removed by teardown


def server_kill_mode(argv: list[str]) -> str:
    """KillMode for a server unit, as the shipped `rustkube install-service` unit: `process` when
    the server spawns a managed runtime it detaches on stop (`--spawn-runtime` without
    `--stop-runtime-on-exit`), so `systemctl stop` leaves rustkube-anchor / rustkube-rt and their
    pods running for the next start to adopt; `control-group` otherwise."""
    return "process" if "--spawn-runtime" in argv and "--stop-runtime-on-exit" not in argv else "control-group"


def unit_file_text(
    argv: list[str],
    log_path: str,
    workdir: str,
    description: str,
    env: dict[str, str] | None,
    kill_mode: str,
    argv0: str | None = None,
    restart: bool = False,
    journal_worker: bool = False,
) -> str:
    """A persistent unit equivalent to systemd_run_argv's transient one, with KillMode `kill_mode`.
    A transient unit whose stop leaves processes behind (KillMode=process) stays loaded and cannot be
    started again under the same name; a unit file can, as the installed service is. When `argv0`
    is set (e.g. `"kubelet"` under `--cni-profile conformance`), `ExecStart=@<exe> <argv0> ...`
    preserves the executable path while letting upstream `pidof kubelet` checks find the node's
    kubelet mount namespace."""
    expect(kill_mode in ("process", "control-group"), f"bad KillMode {kill_mode!r}")
    expect(len(argv) >= 1, "unit ExecStart requires at least an executable path")
    safe = re.compile(r"[A-Za-z0-9_.,:=/@+-]+")
    for a in [*argv, log_path, workdir]:
        expect(safe.fullmatch(a) is not None, f"refusing unit-file argument {a!r}")
    if argv0 is not None:
        expect(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", argv0) is not None, f"refusing unit argv0 {argv0!r}")
    expect(re.fullmatch(r"[A-Za-z0-9 _.:/()-]{1,200}", description) is not None, f"refusing unit description {description!r}")
    envs = ["RUST_LOG=info"]
    for k, val in sorted((env or {}).items()):
        expect(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", k) is not None and re.fullmatch(r"[A-Za-z0-9_.,:=/-]{0,256}", val) is not None, f"refusing unit env {k!r}")
        envs.append(f"{k}={val}")
    if argv0 is not None:
        exec_tokens = [f"@{argv[0]}", argv0, *argv[1:]]
    else:
        exec_tokens = argv
    return "".join([
        "[Unit]\n", f"Description={description}\n",
        *(["PartOf=kubelet.service\n"] if journal_worker else []),
        "\n[Service]\n", "Type=simple\n",
        f"ExecStart={' '.join(exec_tokens)}\n", f"KillMode={kill_mode}\n", "TimeoutStopSec=60\n",
        *(["Restart=always\n", "RestartSec=1\n"] if restart else []),
        f"WorkingDirectory={workdir}\n", f"StandardOutput=append:{log_path}\n", f"StandardError=append:{log_path}\n",
        *[f"Environment={e}\n" for e in envs],
    ])


def _unit_file(unit: str) -> str:
    expect(unit.endswith(".service") and unit.startswith(PREFIX + "-") and "/" not in unit, f"refusing foreign unit name {unit!r}")
    return os.path.join(UNIT_FILE_DIR, unit)


def _start_unit(
    unit: str,
    argv: list[str],
    log_path: str,
    workdir: str,
    desc: str,
    env: dict[str, str] | None = None,
    argv0: str | None = None,
    alias: str | None = None,
    journal_worker: bool = False,
) -> None:
    """Start `unit`: a transient systemd-run unit (KillMode=control-group), except a server whose
    stop detaches its managed runtime (server_kill_mode == process), a unit needing a custom
    `ExecStart=@` `argv0`, or whose unit file a previous start already wrote, which runs from a
    unit file (the default isolated harness argv keeps the transient path). `alias` is a second name
    for a unit that runs from a file; such a unit is also restarted when it exits by itself."""
    kill = server_kill_mode(argv)
    path = _unit_file(unit)
    expect(alias is None or argv0 is not None, "a unit alias needs a unit file")
    if kill == "process" or argv0 is not None or os.path.exists(path):
        tmp = path + ".tmp"
        if os.path.lexists(tmp):
            os.unlink(tmp)
        text = unit_file_text(argv, log_path, workdir, desc, env, kill, argv0=argv0,
                              restart=alias is not None or journal_worker, journal_worker=journal_worker)
        write_private(tmp, text, 0o644)
        os.replace(tmp, path)
        if alias is not None:
            link = os.path.join(UNIT_FILE_DIR, alias)
            if not (os.path.islink(link) and os.readlink(link) == path):  # an earlier start of this unit made it
                os.symlink(path, link)
        rc, out, err = sh(["systemctl", "daemon-reload"], timeout=60)
        expect(rc == 0, f"systemctl daemon-reload failed: {(out + err).strip()[-400:]}")
        rc, out, err = sh(["systemctl", "start", unit], timeout=60)
        expect(rc == 0, f"systemctl start {unit} failed: {(out + err).strip()[-400:]}")
        return
    rc, out, err = sh(systemd_run_argv(unit, argv, log_path, workdir, desc, env), timeout=60)
    expect(rc == 0, f"systemd-run {unit} failed: {(out + err).strip()[-400:]}")


def _kubelet_journal_head(run_id: str) -> str:
    """First lines of kubelet.service, which also mark it as this run's."""
    return f"[Unit]\nDescription=kubelet log of rk two-node {run_id}\n"


def kubelet_journal_unit(run_id: str, log_path: str, worker_unit: str | None = None) -> str:
    """Mirror the node agent file into the unit read by journalctl -u kubelet.
    Only the server log also contains control plane output. On workers, Wants
    and the agent's PartOf keep systemctl start/stop kubelet controlling the agent."""
    expect(re.fullmatch(r"[A-Za-z0-9_./-]+", log_path) is not None, f"refusing log path {log_path!r}")
    head = _kubelet_journal_head(run_id)
    if worker_unit:
        expect(re.fullmatch(r"[A-Za-z0-9_-]+\.service", worker_unit) is not None, "bad worker unit")
        head += f"Wants={worker_unit}\n"
        command = f"ExecStart=/usr/bin/tail -n +1 -F {log_path}\n"
    else:
        command = (
            f"ExecStart=/bin/sh -c 'tail -n +1 -F {log_path}"
            " | grep --line-buffered -E \"kubelet|component=(agent|cni|csi|node-network) \"'\n"
        )
    return head + "\n[Service]\nType=simple\nSyslogIdentifier=kubelet\nStandardOutput=journal\n" + command


def _start_kubelet_journal(plan: Plan, role: str) -> None:
    path = os.path.join(UNIT_FILE_DIR, KUBELET_ALIAS)
    expect(not os.path.lexists(path), f"{path} already exists")
    worker = None if role == "server" else plan.unit(role, "agent")
    write_private(path, kubelet_journal_unit(plan.run_id, plan.paths(role)["log"], worker), 0o644)
    for argv in (["systemctl", "daemon-reload"], ["systemctl", "start", KUBELET_ALIAS]):
        rc, out, err = sh(argv, timeout=60)
        expect(rc == 0, f"{' '.join(argv)} failed: {(out + err).strip()[-400:]}")


def _stop_kubelet_journal(run_id: str) -> str:
    path = os.path.join(UNIT_FILE_DIR, KUBELET_ALIAS)
    if os.path.islink(path) or not _read(path).startswith(_kubelet_journal_head(run_id)):
        return ""  # absent, or not this run's
    sh(["systemctl", "stop", KUBELET_ALIAS], timeout=120)
    os.unlink(path)
    sh(["systemctl", "daemon-reload"], timeout=60)
    return ", kubelet journal removed"


def _tail(path: str, n: int = 3000) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - n))
            return f.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _prepare_common(plan: Plan, role: str, state: dict) -> dict:
    """Workdir, state (BEFORE anything is started), CNI, cgroup, route."""
    paths = plan.paths(role)
    pre = node_preflight(plan, role)
    expect(pre["ok"], f"{role} preflight: {pre['violations']}")
    os.makedirs(plan.remote_base, mode=0o700, exist_ok=True)
    bad = safe_dir_chain(plan.remote_base)
    expect(bad is None, f"--remote-base unsafe: {bad}")
    os.mkdir(paths["workdir"], 0o700)  # exclusive: never adopt an existing run
    state.update(
        run_id=plan.run_id,
        role=role,
        plan=plan.to_dict(),
        # rk-proxy runs on the server node always, on the agent node unless --no-agent-proxy;
        # preflight proved the table absent, so this run creates it.
        owns_proxy_table=role == "server" or plan.agent_proxy,
        # F-274: native NetworkPolicy (the default) programs its table on both nodes.
        owns_netpol_table=True,
        route_added=False,
        cgroup_created=False,
        ip_forward_prev=pre["facts"].get("ip_forward"),
    )
    _write_state(paths["state"], state)
    _mkdirs(paths["cni_conf_dir"], paths["cni_ipam_dir"], paths["kubectl_home"])
    write_private(f"{paths['cni_conf_dir']}/{CNI_CONF_NAME}", json.dumps(plan.conflist(role), indent=2) + "\n")
    os.mkdir(plan.cgroup(role), 0o755)
    state["cgroup_created"] = True
    _write_state(paths["state"], state)
    for peer in plan.peers(role):
        peer_ip = plan.ip(peer)
        expect(peer_ip, "peer IP unknown")
        rc, out, err = sh(route_add_argv(plan.pod_cidr(peer), str(peer_ip), plan.iface))
        expect(rc == 0, f"ip route add failed: {(out + err).strip()}")
        state["route_added"] = True
        _write_state(paths["state"], state)
    return paths


def node_up_server(plan: Plan, token: str) -> dict:
    state: dict = {}
    paths = _prepare_common(plan, "server", state)
    if state.get("ip_forward_prev") == "0":
        Path(PROC / "sys/net/ipv4/ip_forward").write_text("1\n")
        state["ip_forward_set"] = True
        _write_state(paths["state"], state)
    write_private(paths["token_file"], token + "\n")
    _mkdirs(paths["e2e_report"])
    # Under `--cni-profile conformance`, expose argv[0]=kubelet so upstream
    # `e2e/node/mount_propagation.go` (`pidof kubelet` + `nsenter -t <pid> -m`)
    # resolves this node's kubelet/runtime mount namespace.
    kubelet_argv0 = "kubelet" if plan.cni_profile == "conformance" else None
    _start_unit(
        plan.unit("server", "server"),
        server_argv(plan),
        paths["log"],
        paths["workdir"],
        f"rk two-node {plan.run_id} server",
        server_env(plan),
        argv0=kubelet_argv0,
    )
    env = {"HOME": paths["kubectl_home"], "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    deadline = time.monotonic() + 180
    while True:
        _, active = unit_state(plan.unit("server", "server"))
        expect(active in ("active", "activating"), f"server unit {active}: {_tail(paths['log'])}")
        if os.path.isfile(paths["admin_kubeconfig"]):
            rc, out, _ = sh([plan.kubectl, "--kubeconfig", paths["admin_kubeconfig"], "--request-timeout=5s", "get", "--raw", "/readyz"], env=env, timeout=15)
            if rc == 0 and out.strip() == "ok":
                break
        expect(time.monotonic() < deadline, f"server not ready in 180s: {_tail(paths['log'])}")
        time.sleep(1)
    if plan.node_log_query:
        _start_kubelet_journal(plan, "server")
    ca = Path(paths["ca"]).read_bytes()
    return {"ca_b64": base64.b64encode(ca).decode("ascii"), "admin_kubeconfig": paths["admin_kubeconfig"]}


def _rt_socket_ready(path: str) -> bool:
    if not os.path.exists(path):
        return False
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.settimeout(1.0)
        try:
            s.connect(path)
        except OSError:
            return False
    return True


def node_up_agent(plan: Plan, role: str, token: str, ca_pem: bytes) -> dict:
    state: dict = {}
    paths = _prepare_common(plan, role, state)
    write_private(paths["ca"], ca_pem, 0o644)
    write_private(paths["bootstrap_kubeconfig"], bootstrap_kubeconfig(plan.server_url(), ca_pem, token, plan.node_name(role)))
    _mkdirs(paths["data"], paths["kubelet_root"], paths["volume_root"], paths["log_root"], paths["rt_dir"])
    return start_agent_units(plan, role)


def start_agent_units(plan: Plan, role: str) -> dict:
    """Start the runtime and kubelet after initial setup or a lab guest reboot."""
    paths = plan.paths(role)
    _start_unit(plan.unit(role, "rt"), rt_argv(plan, role), paths["rt_log"], paths["workdir"], f"rk two-node {plan.run_id} runtime")
    deadline = time.monotonic() + 60
    while not _rt_socket_ready(paths["rt_socket"]):
        _, active = unit_state(plan.unit(role, "rt"))
        expect(active in ("active", "activating"), f"runtime unit {active}: {_tail(paths['rt_log'])}")
        expect(time.monotonic() < deadline, f"rustkube-rt socket not ready in 60s: {_tail(paths['rt_log'])}")
        time.sleep(0.2)
    kubelet_argv0 = "kubelet" if plan.cni_profile == "conformance" else None
    argv = agent_argv(plan, role)
    if plan.kubelet_service:
        # `pgrep kubelet` matches the process name, which is the name the file was started under.
        link = os.path.join(paths["workdir"], "kubelet")
        if not os.path.lexists(link):
            os.symlink(argv[0], link)
        argv[0] = link
    _start_unit(
        plan.unit(role, "agent"),
        argv,
        paths["log"],
        paths["workdir"],
        f"rk two-node {plan.run_id} agent",
        argv0=kubelet_argv0,
        alias=KUBELET_ALIAS if plan.kubelet_service and not plan.node_log_query else None,
        journal_worker=plan.node_log_query,
    )
    if plan.node_log_query:
        _start_kubelet_journal(plan, role)
    time.sleep(2)
    _, active = unit_state(plan.unit(role, "agent"))
    expect(active in ("active", "activating"), f"agent unit {active}: {_tail(paths['log'])}")
    return {"started": True}


def node_kubectl(plan: Plan, args: list[str], stdin: str | None, timeout: float) -> dict:
    paths = plan.paths("server")
    env = {"HOME": paths["kubectl_home"], "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    rc, out, err = sh([plan.kubectl, "--kubeconfig", paths["admin_kubeconfig"], *args], input_text=stdin, timeout=timeout, env=env)
    return {"rc": rc, "stdout": out[-2_000_000:], "stderr": err[-20_000:]}


def node_status(plan: Plan, role: str) -> dict:
    return {u: unit_state(u)[1] for u in plan.units(role)}


def teardown_steps(role: str) -> list[str]:
    """Teardown order per node (agent node: kubelet before its runtime)."""
    stops = ["stop:server"] if role == "server" else ["stop:agent", "stop:rt"]
    tail = ["kill-cgroup", "cni-nat", "nft-table", "route"] + (["sysctl"] if role == "server" else []) + ["mounts", "workdir", "verify"]
    return stops + tail


def _remove_run_tables(state: dict, problems: list[str]) -> str:
    """Delete each nft table of RUN_TABLES this run recorded creating; keep
    (and report) one it has no ownership record for."""
    rc, out, err = sh(["nft", "list", "tables"])
    expect(rc == 0, f"nft list tables failed: {err.strip()[:200]}")
    done = []
    for table, key in RUN_TABLES:
        name = " ".join(table)
        if not nft_table_listed(out, table):
            done.append(f"{name}: absent")
        elif state.get(key):
            rc, o2, e2 = sh(["nft", "delete", "table", *table])
            if rc == 0:
                done.append(f"{name}: deleted (created by this run)")
            else:  # still try the next table
                done.append(f"{name}: delete failed")
                problems.append(f"nft delete table {name} failed: {(o2 + e2).strip()[:200]}")
        else:
            done.append(f"{name}: kept (not created by this run)")
            problems.append(f"nft table {name} exists but this run has no ownership record")
    return "; ".join(done)


def _sweep_cni_nat(network: str, tool: str = "iptables") -> str:
    """Remove this run's ptp-ipMasq / portmap nat rules (pods killed with the
    cgroup never ran CNI DEL) and their now-unreferenced CNI-* chains."""
    rc, out, err = sh([tool, "-t", "nat", "-S"])
    expect(rc == 0, f"{tool} -t nat -S failed: {err.strip()[:200]}")
    dels, chains = cni_nat_cleanup(out, network, tool)
    for argv in dels:
        rc, o2, e2 = sh(argv)
        expect(rc == 0, f"{' '.join(argv[:6])} failed: {(o2 + e2).strip()[:200]}")
    gone = 0
    for ch in chains:
        rc, out, _ = sh([tool, "-t", "nat", "-S"])
        if rc == 0 and re.search(rf"-[jg] {re.escape(ch)}(\s|$)", out):
            continue  # still referenced by something that is not ours
        if sh([tool, "-t", "nat", "-F", ch])[0] == 0 and sh([tool, "-t", "nat", "-X", ch])[0] == 0:
            gone += 1
    return f"deleted {len(dels)} rules, {gone} chains" if dels else "clean"


def _stop_unit(unit: str) -> str:
    load, active = unit_state(unit)
    if load == "not-found" and active == "inactive":
        return "absent"
    sh(["systemctl", "stop", unit], timeout=120)
    _, active = unit_state(unit)
    if active not in ("inactive", "failed", "unknown"):
        sh(["systemctl", "kill", "--signal=SIGKILL", unit], timeout=30)
        time.sleep(1)
    sh(["systemctl", "reset-failed", unit], timeout=30)
    path = _unit_file(unit)
    if os.path.exists(path):  # a KillMode=process server unit: kill what its stop left, drop the file
        sh(["systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", unit], timeout=30)
        time.sleep(1)
        alias = os.path.join(UNIT_FILE_DIR, KUBELET_ALIAS)
        if os.path.islink(alias) and os.readlink(alias) == path:
            os.unlink(alias)
        os.unlink(path)
        sh(["systemctl", "daemon-reload"], timeout=60)
        sh(["systemctl", "reset-failed", unit], timeout=30)
        return f"stopped ({unit_state(unit)[1]}), unit file removed"
    return f"stopped ({unit_state(unit)[1]})"


def _kill_cgroup(path: str, run_id: str) -> str:
    expect(re.fullmatch(rf"{re.escape(str(CGROUP_ROOT))}/{PREFIX}-{re.escape(run_id)}-(server|agent[2-9]?)", path), f"refusing foreign cgroup {path}")
    if not os.path.isdir(path):
        return "absent"
    with contextlib.suppress(OSError):  # never O_CREAT: only the kernel's own file
        fd = os.open(os.path.join(path, "cgroup.kill"), os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.write(fd, b"1\n")
        finally:
            os.close(fd)
    deadline = time.monotonic() + 20
    while os.path.isdir(path) and time.monotonic() < deadline:
        for root, dirs, _files in os.walk(path, topdown=False):
            for d in dirs:
                with contextlib.suppress(OSError):
                    os.rmdir(os.path.join(root, d))
        with contextlib.suppress(OSError):
            os.rmdir(path)
        if os.path.isdir(path):
            time.sleep(0.2)
    expect(not os.path.isdir(path), f"cgroup {path} could not be removed")
    return "removed"


def _remove_workdir(plan: Plan, role: str) -> str:
    wd = plan.paths(role)["workdir"]
    if not os.path.lexists(wd):
        return "absent"
    expect(not os.path.islink(wd), f"refusing to remove symlinked workdir {wd}")
    expect(os.path.realpath(os.path.dirname(wd)) == os.path.realpath(plan.remote_base), f"{wd} is not under --remote-base")
    expect(os.path.basename(wd) == f"{PREFIX}-{plan.run_id}-{role}", f"refusing to remove {wd}: not this run's workdir")
    clear, warns = detach_mounts_under(wd)
    expect(clear, f"mounts remain under {wd}, workdir left in place: {warns}")
    shutil.rmtree(wd)
    return "removed"


def stray_processes(plan: Plan, role: str, proc_root: Path = PROC) -> list[str]:
    """Live processes of this run: in its cgroup / units, or naming its workdir."""
    wd = plan.paths(role)["workdir"]
    tag = f"/{PREFIX}-{plan.run_id}-{role}"
    me = os.getpid()
    out = []
    try:
        pids = [int(d) for d in os.listdir(proc_root) if d.isdigit()]
    except OSError:
        return [f"cannot list {proc_root}"]
    for pid in pids:
        if pid == me:
            continue
        cg = _read(proc_root / str(pid) / "cgroup")
        try:
            cmd = (proc_root / str(pid) / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            cmd = ""
        if tag in cg or wd in cmd:
            out.append(f"{pid}: {cmd[:160]}")
    return out


def plan_for_teardown(plan: Plan, role: str, state: dict) -> Plan:
    """The plan recorded at `up` (exact CIDRs etc.) when it belongs to this
    run, role and base; otherwise the plan from the flags."""
    rec = state.get("plan")
    if not isinstance(rec, dict):
        return plan
    try:
        q = Plan.from_dict(rec)
    except TypeError:
        return plan
    if q.run_id != plan.run_id or q.remote_base != plan.remote_base or state.get("role") != role:
        return plan
    return q


def node_teardown(plan: Plan, role: str) -> dict:
    """Fail-safe: every step runs; problems are collected, never raised."""
    results: dict[str, str] = {}
    problems: list[str] = []
    try:
        state = json.loads(_read(plan.paths(role)["state"]) or "{}")
    except ValueError:
        state = {}
    if not isinstance(state, dict):
        state = {}
    plan = plan_for_teardown(plan, role, state)
    paths = plan.paths(role)
    for step in teardown_steps(role):
        try:
            if step.startswith("stop:"):
                results[step] = _stop_unit(plan.unit(role, step.split(":", 1)[1]))
                if step in ("stop:server", "stop:agent"):
                    results[step] += _stop_kubelet_journal(plan.run_id)
            elif step == "kill-cgroup":
                results[step] = _kill_cgroup(plan.cgroup(role), plan.run_id)
            elif step == "cni-nat":
                if plan.cni_profile != "conformance":
                    results[step] = "n/a (isolated profile)"
                else:
                    results[step] = _sweep_cni_nat(plan.cni_network())
                    if plan.dual_stack:
                        results[step] += ", IPv6 " + _sweep_cni_nat(plan.cni_network(), "ip6tables")
            elif step == "nft-table":
                results[step] = _remove_run_tables(state, problems)
            elif step == "route":
                gone = 0
                for cidr in map(plan.pod_cidr, plan.peers(role)):
                    if our_route_present(sh_json(["ip", "-j", "route", "show", cidr]), cidr):
                        rc, o2, e2 = sh(route_del_argv(cidr))
                        expect(rc == 0, f"ip route del failed: {(o2 + e2).strip()}")
                        gone += 1
                results[step] = "deleted" if gone else "absent"
            elif step == "sysctl":
                if state.get("ip_forward_set") and state.get("ip_forward_prev") == "0":
                    Path(PROC / "sys/net/ipv4/ip_forward").write_text("0\n")
                    results[step] = "restored ip_forward=0"
                else:
                    results[step] = "unchanged"
            elif step == "mounts":
                if os.path.isdir(paths["workdir"]):
                    clear, warns = detach_mounts_under(paths["workdir"])
                    results[step] = "clear" if clear else f"left: {warns}"
                    if not clear:
                        problems.append(f"mounts remain under {paths['workdir']}: {warns}")
                else:
                    results[step] = "absent"
            elif step == "workdir":
                results[step] = _remove_workdir(plan, role)
            elif step == "verify":
                left = []
                for u in plan.units(role):
                    if unit_state(u)[1] not in ("inactive", "unknown"):
                        left.append(f"unit {u} still {unit_state(u)[1]}")
                left += [f"process {p}" for p in stray_processes(plan, role)]
                if os.path.lexists(paths["workdir"]):
                    left.append(f"workdir {paths['workdir']} remains")
                if os.path.isdir(plan.cgroup(role)):
                    left.append(f"cgroup {plan.cgroup(role)} remains")
                for cidr in map(plan.pod_cidr, plan.peers(role)):
                    if our_route_present(sh_json(["ip", "-j", "route", "show", cidr]), cidr):
                        left.append(f"route {cidr} remains")
                if plan.cni_profile == "conformance":
                    for tool in (["iptables", "ip6tables"] if plan.dual_stack else ["iptables"]):
                        rc, out, _ = sh([tool, "-t", "nat", "-S"])
                        if rc == 0 and cni_nat_cleanup(out, plan.cni_network())[0]:
                            left.append(f"{tool} nat rules of CNI network {plan.cni_network()} remain")
                raw = read_mountinfo() or b""
                rb = os.fsencode(paths["workdir"])
                if mounts_strictly_under(rb, raw):
                    left.append("mounts remain under the workdir")
                problems += left
                results[step] = "clean" if not left else f"leftovers: {left}"
        except Exception as e:  # noqa: BLE001 -- fail-safe: keep tearing down
            results[step] = f"error: {e}"
            problems.append(f"{step}: {e}")
    return {"ok": not problems, "steps": results, "problems": problems}


def _node_entry(blob: str) -> int:
    """Entry point of a node-side call (`python3 -I -`): prints one result line."""
    try:
        req = json.loads(blob)
        op, pl = req["op"], req["payload"]
        plan = Plan.from_dict(pl["plan"])
        if op == "facts":
            res = node_facts(plan, pl["role"])
        elif op == "preflight":
            res = node_preflight(plan, pl["role"])
        elif op == "up-server":
            res = node_up_server(plan, pl["token"])
        elif op == "up-agent":
            res = node_up_agent(plan, pl["role"], pl["token"], base64.b64decode(pl["ca_b64"]))
        elif op == "kubectl":
            res = node_kubectl(plan, pl["args"], pl.get("stdin"), float(pl.get("timeout", 60)))
        elif op == "status":
            res = node_status(plan, pl["role"])
        elif op == "teardown":
            res = node_teardown(plan, pl["role"])
        else:
            raise HarnessError(f"unknown op {op!r}")
        print(RESULT_MARK + json.dumps({"ok": True, "result": res}), flush=True)
        return 0
    except Exception as e:  # noqa: BLE001
        print(RESULT_MARK + json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}), flush=True)
        return 1


# --------------------------------------------------------------------------
# Driver side.
# --------------------------------------------------------------------------


class Runner:
    """Executes argv locally (ssh or sudo); tests replace it."""

    def run(self, argv: list[str], *, input_text: str | None = None, timeout: float = 300, capture: bool = True) -> tuple[int, str, str]:
        if not capture:
            try:
                return subprocess.run(argv, timeout=timeout, stdin=subprocess.DEVNULL).returncode, "", ""
            except subprocess.TimeoutExpired:
                return 124, "", "timeout"
        return sh(argv, timeout=timeout, input_text=input_text)


class Cluster:
    def __init__(self, plan: Plan, ssh_opts: list[str], runner: Runner | None = None, source: str | None = None) -> None:
        self.plan = plan
        self.ssh_opts = ssh_opts
        self.runner = runner or Runner()
        self.source = source if source is not None else Path(__file__).read_text(encoding="utf-8")
        self.checks: list[dict] = []
        self.preflight: dict[str, dict] = {}
        self.teardown_results: dict[str, dict] = {}
        self.server_up = False
        self.agent_started = False
        self.in_keep_alive = False

    # ---- plumbing ----
    def _sudo(self, role: str) -> bool:
        return self.plan.host(role) != "local" or os.geteuid() != 0

    def node_call(self, role: str, op: str, payload: dict, timeout: float = 300) -> dict:
        payload = {"plan": self.plan.to_dict(), **payload}
        argv = host_argv(self.plan.host(role), self.ssh_opts, ["python3", "-I", "-"], sudo=self._sudo(role))
        rc, out, err = self.runner.run(argv, input_text=remote_program(self.source, op, payload), timeout=timeout)
        res = parse_result(out)
        if res is None:
            raise HarnessError(f"{role} {op}: no result (rc {rc}): {(err or out).strip()[-600:]}")
        if not res.get("ok"):
            raise HarnessError(f"{role} {op}: {res.get('error')}")
        return res["result"]

    def kubectl(self, *args: str, stdin: str | None = None, timeout: float = 60, check: bool = True) -> dict:
        r = self.node_call("server", "kubectl", {"args": list(args), "stdin": stdin, "timeout": timeout}, timeout=timeout + 60)
        if check and r["rc"] != 0:
            raise HarnessError(f"kubectl {' '.join(args)}: rc {r['rc']}: {r['stderr'].strip()[-400:]}")
        return r

    def kjson(self, *args: str) -> dict:
        return json.loads(self.kubectl(*args, "-o", "json")["stdout"])

    def check(self, name: str, fn, *, required: bool = True) -> object:
        t0 = time.monotonic()
        try:
            detail = fn()
            self.checks.append({"name": name, "status": "pass", "detail": detail, "secs": round(time.monotonic() - t0, 1)})
            log(f"PASS {name}: {detail}")
            return detail
        except HarnessError as e:
            status = "fail" if required else "known-gap"
            self.checks.append({"name": name, "status": status, "detail": str(e), "secs": round(time.monotonic() - t0, 1)})
            log(f"{status.upper()} {name}: {e}")
            if required:
                raise
            return None

    # ---- phases ----
    def discover_ips(self) -> None:
        for role in self.plan.roles():
            if self.plan.ip(role) is None:
                ip = self.node_call(role, "facts", {"role": role}, timeout=60).get("ip")
                expect(ip, f"no IPv4 on {self.plan.iface} of the {role} node (pass --{role}-ip)")
                self.plan.set_ip(role, ip)
        bad = plan_violations(self.plan)
        expect(not bad, f"plan invariants: {bad}")

    def run_preflight(self) -> None:
        for role in self.plan.roles():
            def one(role: str = role) -> str:
                r = self.node_call(role, "preflight", {"role": role}, timeout=120)
                self.preflight[role] = r
                for w in r.get("warnings", []):
                    log(f"WARNING ({role}): {w}")
                expect(r["ok"], f"{r['violations']}")
                return json.dumps(r["facts"], sort_keys=True)

            self.check(f"preflight-{role}", one)

    def up(self, token: str) -> None:
        def server() -> str:
            self.server_up = True  # teardown from here on, even if this fails
            r = self.node_call("server", "up-server", {"token": token}, timeout=400)
            self.ca_b64 = r["ca_b64"]
            return f"readyz ok at {self.plan.server_url()}"

        self.check("server-ready", server)

        for role in self.plan.workers():
            def agent(role: str = role) -> str:
                self.agent_started = True
                self.node_call(role, "up-agent", {"role": role, "token": token, "ca_b64": self.ca_b64}, timeout=300)
                return "rustkube-rt + rustkube agent units active"

            self.check(f"{role}-started", agent)

    def wait(self, desc: str, fn, timeout: float, interval: float = 2.0):
        deadline = time.monotonic() + timeout
        last = ""
        while True:
            try:
                v = fn()
                if v:
                    return v
            except FatalCheck:
                raise
            except HarnessError as e:
                last = str(e)
            if time.monotonic() >= deadline:
                raise HarnessError(f"timed out waiting for {desc} ({timeout:.0f}s){': ' + last if last else ''}")
            time.sleep(interval)

    def wait_for_startup_pods(self, desc: str, fn) -> str:
        try:
            return self.wait(desc, fn, timeout=300, interval=3)
        except HarnessError as failure:
            # A Ready node may start evicting pods after the initial node check.
            # Sample only on failure, without exposing messages or taint values.
            try:
                result = self.kubectl("get", "nodes", "-o", "json", timeout=5)
                nodes = {n["metadata"]["name"]: n for n in json.loads(result["stdout"])["items"]}
                pressure = []
                for role in self.plan.roles():
                    node = nodes.get(self.plan.node_name(role), {})
                    for condition in ("DiskPressure", "MemoryPressure", "PIDPressure", "NetworkUnavailable"):
                        if _cond(node, condition) == "True":
                            pressure.append(f"{role}={condition}")
            except (HarnessError, OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired):
                pressure = []
            if pressure:
                raise HarnessError(f"{failure} (node conditions: {', '.join(pressure)})") from failure
            raise

    def pod_warnings(self, ns: str, pods: dict[str, dict]) -> str:
        """One best-effort page. Never log raw events, URLs or command output."""
        path = f"/api/v1/namespaces/{ns}/events?limit=100&fieldSelector=type%3DWarning"
        try:
            res = self.node_call("server", "kubectl", {"args": ["get", "--raw", path], "stdin": None, "timeout": 4}, timeout=7)
            if res["rc"]:
                return "pod warnings unavailable"
            warnings = []
            for event in json.loads(res["stdout"])["items"][:100]:
                obj = event.get("involvedObject") or {}
                name = obj.get("name")
                if obj.get("kind") != "Pod" or name not in pods or event.get("type") != "Warning":
                    continue
                # Categorize common errors without echoing registry credentials
                # or signed download URLs from a runtime error.
                msg = event.get("message", "").lower()
                hints = ("failed to pull image", "auth.docker.io", "mirror.gcr.io", "unauthorized",
                         "rate limit", "timeout", "connection refused", "no such host", "certificate",
                         "sandbox", "cni", "mount")
                tags = [h for h in hints if h in msg]
                status = re.search(r"\b(?:401|403|404|429|5[0-9]{2})\b", msg)
                if status:
                    tags.append(status.group())
                reason = event.get("reason", "")
                warning = f"{name}: {reason}" + (f" ({', '.join(tags)})" if tags else "")
                warning = " ".join(warning.split())[:160]
                if warning not in warnings:
                    warnings.append(warning)
            return "warnings: " + "; ".join(warnings[-8:]) if warnings else ""
        except (HarnessError, OSError, ValueError, KeyError, TypeError, AttributeError):
            return "pod warnings unavailable"

    def run_checks(self) -> None:
        p = self.plan
        names = {r: p.node_name(r) for r in ROLES}

        self.check("discovery", lambda: check_discovery(self.kubectl("api-versions")["stdout"]))
        self.check("nodes-ready", lambda: self.wait("every node Ready", lambda: check_nodes(self.kjson("get", "nodes"), p), timeout=240, interval=3))

        for role in p.workers():
            def approve_serving_csr(node: str = p.node_name(role), ip: str | None = p.ip(role)) -> str:
                def inspect_and_approve() -> str | None:
                    items = self.kjson("get", "certificatesigningrequests").get("items", [])
                    csr = pending_serving_csr(items, node, ip)
                    if csr is None:
                        return None
                    name = csr["metadata"]["name"]
                    uid = csr["metadata"]["uid"]
                    rv = csr["metadata"]["resourceVersion"]
                    self.kubectl(*serving_approve_args(name), stdin=json.dumps(serving_approve_payload(csr)))
                    return f"approved {name} (uid={uid}, rv={rv}, CN=system:node:{node}, SANs {node}, {ip})"

                return self.wait(f"{node} kubelet-serving CSR", inspect_and_approve, timeout=SERVING_CSR_WAIT_SECS, interval=3)

            self.check(f"{role}-serving-approval", approve_serving_csr)
        ns = p.namespace()
        self.kubectl("apply", "-f", "-", stdin=json.dumps(namespace_manifest(ns, p.run_id)))
        self.wait("default ServiceAccount", lambda: self.kubectl("-n", ns, "get", "serviceaccount", "default", check=False)["rc"] == 0, timeout=60)
        api_direct = f"https://{p.server_ip}:{p.api_port}/version"
        manifests = [
            sleeper_pod(ns, "sleep-a", names["server"], "nodeSelector", p.image, p.run_id),
            sleeper_pod(ns, "sleep-b", names["agent"], "nodeSelector", p.image, p.run_id),
            web_pod(ns, "web-a", names["server"], p.image, p.run_id),
            web_pod(ns, "web-b", names["agent"], p.image, p.run_id),
            probe_pod(ns, "api-direct-a", names["server"], p.image, p.run_id, api_direct, "HTTP/"),
            probe_pod(ns, "api-direct-b", names["agent"], p.image, p.run_id, api_direct, "HTTP/"),
            probe_pod(ns, "api-svc-a", names["server"], p.image, p.run_id, SERVICE_URL, "HTTP/"),
        ]
        if p.agent_proxy:
            manifests.append(probe_pod(ns, "api-svc-b", names["agent"], p.image, p.run_id, SERVICE_URL, "HTTP/"))
        self.kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": manifests}))

        def pods() -> dict[str, dict]:
            return {i["metadata"]["name"]: i for i in self.kjson("-n", ns, "get", "pods").get("items", [])}

        def wait_pods(desc: str, predicate, *, startup: bool = False):
            latest = {}

            def poll():
                nonlocal latest
                latest = pods()
                return predicate(latest)

            try:
                if startup:
                    return self.wait_for_startup_pods(desc, poll)
                return self.wait(desc, poll, timeout=240, interval=3)
            except HarnessError as exc:
                # Failed `up` deletes the namespace before the nightly driver
                # can inspect it. Reuse the last poll and bound event collection
                # separately, including the SSH transport.
                detail = pod_snapshot(latest)
                warnings = self.pod_warnings(ns, latest)
                raise type(exc)(" | ".join(filter(None, (str(exc), detail, warnings)))) from exc

        def running(want: dict[str, str]):
            return lambda got: "; ".join(check_pod_running(got.get(n), n, node) for n, node in want.items())

        self.check("schedule-nodeselector", lambda: wait_pods("sleepers Running", running({"sleep-a": names["server"], "sleep-b": names["agent"]}), startup=True))
        self.check("schedule-nodename", lambda: wait_pods("web pods Running", running({"web-a": names["server"], "web-b": names["agent"]}), startup=True))

        def succeeded(name: str, node: str):
            return lambda: wait_pods(f"{name} Succeeded", lambda got: check_pod_succeeded(got.get(name), name, node))

        self.check("pod-to-api-direct-a", succeeded("api-direct-a", names["server"]))
        self.check("pod-to-api-direct-b", succeeded("api-direct-b", names["agent"]))
        self.check("pod-to-api-service-a", succeeded("api-svc-a", names["server"]))
        if p.agent_proxy:
            self.check("pod-to-api-service-b", succeeded("api-svc-b", names["agent"]))
        got = pods()
        ip_a, ip_b = pod_ip(got.get("web-a")), pod_ip(got.get("web-b"))
        self.kubectl(
            "apply",
            "-f",
            "-",
            stdin=json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "List",
                    "items": [
                        probe_pod(ns, "net-a-to-b", names["server"], p.image, p.run_id, f"http://{ip_b}:8080/", WEB_MARKER),
                        probe_pod(ns, "net-b-to-a", names["agent"], p.image, p.run_id, f"http://{ip_a}:8080/", WEB_MARKER),
                    ],
                }
            ),
        )
        self.check("pod-network-a-to-b", succeeded("net-a-to-b", names["server"]))
        self.check("pod-network-b-to-a", succeeded("net-b-to-a", names["agent"]))

        def streaming(pod: str) -> str:
            def logs_ok() -> str:
                logs = self.kubectl("-n", ns, "logs", pod, "--request-timeout=30s", check=False)
                expect(logs["rc"] == 0 and SLEEPER_MARKER in logs["stdout"], f"kubectl logs {pod}: {logs['stderr'].strip()[-300:]}")
                return "ok"

            # Bounded: node B serves only once its serving certificate was
            # approved (`agent-serving-approval`), signed and installed.
            self.wait(f"kubectl logs {pod}", logs_ok, timeout=STREAMING_WAIT_SECS, interval=3)
            ex = self.kubectl("-n", ns, "exec", pod, "--request-timeout=30s", "--", "echo", "rk2n-exec-ok", check=False)
            expect(ex["rc"] == 0 and "rk2n-exec-ok" in ex["stdout"], f"kubectl exec {pod}: {ex['stderr'].strip()[-300:]}")
            return "logs + exec ok"

        self.check("logs-exec-server-node", lambda: streaming("sleep-a"))
        # Through the API server to `rustkube agent --kubelet-port` on node B.
        self.check("logs-exec-agent-node", lambda: streaming("sleep-b"))

        def resource_metrics() -> str:
            raw = self.kubectl("get", "--raw", f"/api/v1/nodes/{names['agent']}/proxy/metrics/resource", "--request-timeout=30s", check=False)
            expect(raw["rc"] == 0, f"nodes/{names['agent']}/proxy/metrics/resource: {raw['stderr'].strip()[-300:]}")
            return check_resource_metrics(raw["stdout"], ns, "sleep-b")

        # Usage of node B's containers, read under the agent's --cgroup-parent.
        self.check("agent-node-resource-metrics", lambda: self.wait("sleep-b usage in /metrics/resource", resource_metrics, timeout=120, interval=5))

    def run_hooks(self, run_cmd: str | None, focus: str | None) -> None:
        p = self.plan
        if run_cmd:
            def go() -> str:
                argv = host_argv(p.server_host, self.ssh_opts, run_cmd_argv(p, run_cmd), sudo=self._sudo("server"))
                rc, _, _ = self.runner.run(argv, timeout=6 * 3600, capture=False)
                expect(rc == 0, f"--run-cmd exited {rc}")
                return "rc 0"

            self.check("run-cmd", go)
        if focus:
            def conf() -> str:
                argv = host_argv(p.server_host, self.ssh_opts, conformance_argv(p, focus), sudo=self._sudo("server"))
                rc, _, _ = self.runner.run(argv, timeout=3 * 3600, capture=False)
                expect(rc == 0, f"e2e.test exited {rc} (report in {p.paths('server')['e2e_report']} on the server node)")
                return f"focus {focus!r} passed"

            self.check("conformance", conf)

    def keep_alive(self, seconds: float, sleep=None) -> None:
        sleep = sleep or time.sleep
        p = self.plan
        log(f"cluster up: KUBECONFIG={p.paths('server')['admin_kubeconfig']} on the server node; Ctrl-C / SIGTERM tears down")
        deadline = time.monotonic() + seconds if seconds > 0 else None
        self.in_keep_alive = True
        while True:
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                return
            sleep(30.0 if left is None else min(30.0, left))

    def teardown(self) -> bool:
        """Agent nodes first, then the server node; every one always attempted."""
        ok = True
        if self.server_up:
            with contextlib.suppress(Exception):
                self.kubectl("delete", "namespace", self.plan.namespace(), "--wait=true", "--timeout=60s", "--ignore-not-found", timeout=90, check=False)
        for role in reversed(self.plan.roles()):
            try:
                r = self.node_call(role, "teardown", {"role": role}, timeout=400)
            except HarnessError as e:
                r = {"ok": False, "problems": [str(e)], "steps": {}}
            self.teardown_results[role] = r
            ok &= bool(r.get("ok"))
            log(f"teardown {role}: {'clean' if r.get('ok') else r.get('problems')}")
        return ok

    def report(self, teardown_ok: bool | None) -> dict:
        required_ok = all(c["status"] in ("pass", "known-gap") for c in self.checks)
        return {
            "harness": "two-node-cluster",
            "run_id": self.plan.run_id,
            "plan": {
                **{k: v for k, v in self.plan.to_dict().items() if k not in ("server_host", "agent_host")},
                "extra_agents": [{k: v for k, v in e.items() if k != "host"} for e in self.plan.extra_agents],
            },
            "checks": self.checks,
            "preflight": self.preflight,
            "coexistence": [dict(zip(("resource", "k3s", "harness", "verdict"), row)) for row in COEXISTENCE],
            "teardown": self.teardown_results,
            "teardown_ok": teardown_ok,
            "verdict": "pass" if required_ok and teardown_ok is not False else "fail",
        }


SERVICE_URL = None  # probe_pod: the in-pod `kubernetes` Service env (rk-proxy ClusterIP)
SLEEPER_MARKER = "RK2N-SLEEPER-READY"
WEB_MARKER = "rk2n-web-ok"


def _labels(run_id: str) -> dict:
    return {"app.kubernetes.io/part-of": "rk-two-node-cluster", "rustkube.io/rk2n-run": run_id}


def namespace_manifest(ns: str, run_id: str) -> dict:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": _labels(run_id)}}


def _pod(ns: str, name: str, node: str, how: str, image: str, run_id: str, script: str, restart: str, env: list | None = None) -> dict:
    expect(how in ("nodeSelector", "nodeName"), f"bad placement {how}")
    c: dict = {"name": "main", "image": image, "command": ["sh", "-c", script]}
    if env:
        c["env"] = env
    spec: dict = {"restartPolicy": restart, "terminationGracePeriodSeconds": 2, "containers": [c]}
    if how == "nodeSelector":
        spec["nodeSelector"] = {"kubernetes.io/hostname": node}
    else:
        spec["nodeName"] = node
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": _labels(run_id)}, "spec": spec}


def sleeper_pod(ns: str, name: str, node: str, how: str, image: str, run_id: str) -> dict:
    return _pod(ns, name, node, how, image, run_id, f"echo {SLEEPER_MARKER}; exec sleep 36000", "Always")


def web_pod(ns: str, name: str, node: str, image: str, run_id: str) -> dict:
    # `alpine:3.21` has working TLS `wget` against rustls (unlike busybox's
    # `ssl_client`) and BusyBox `nc -lk -p 8080 -e` (Alpine omits `httpd`).
    # Drain HTTP request headers before replying so the socket closes cleanly
    # without a kernel TCP RST on unread bytes.
    body_len = len(WEB_MARKER) + 1
    script = (
        'exec nc -lk -p 8080 -e sh -c '
        f'\'while IFS= read -r l; do case "$l" in ""|$(printf "\\r")) break;; esac; done; '
        f'printf "HTTP/1.0 200 OK\\r\\nContent-Length: {body_len}\\r\\nConnection: close\\r\\n\\r\\n{WEB_MARKER}\\n"\''
    )
    return _pod(ns, name, node, "nodeName", image, run_id, script, "Always")


PROBE_SCRIPT = (
    'U="${RK2N_URL:-https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}/version}"; '
    'i=0; while [ "$i" -lt 30 ]; do '
    'if wget -S -T 3 --no-check-certificate -O - "$U" 2>&1 | grep -q "$RK2N_MARK"; then echo "RK2N-PROBE-OK $U"; exit 0; fi; '
    'i=$((i+1)); sleep 2; done; echo "RK2N-PROBE-FAIL $U"; exit 1'
)


def probe_pod(ns: str, name: str, node: str, image: str, run_id: str, url: str | None, marker: str) -> dict:
    """restartPolicy Never; Succeeded iff `url` (None: the in-pod `kubernetes`
    Service env, i.e. the ClusterIP via rk-proxy) answered with `marker` within
    ~60s (`HTTP/` = any HTTP status line: connectivity, not authorization)."""
    env = [{"name": "RK2N_MARK", "value": marker}]
    if url is not None:
        expect(re.fullmatch(r"https?://[0-9.]+:\d+/[A-Za-z0-9/_.-]*", url), f"refusing probe URL {url!r}")
        env.insert(0, {"name": "RK2N_URL", "value": url})
    return _pod(ns, name, node, "nodeName", image, run_id, PROBE_SCRIPT, "Never", env)


def _cond(obj: dict, ty: str) -> str:
    for c in (obj.get("status") or {}).get("conditions") or []:
        if c.get("type") == ty:
            return str(c.get("status"))
    return "Unknown"


def _der_tlvs(buf: bytes) -> list[tuple[int, bytes]]:
    """The DER TLVs `(tag, contents)` concatenated in `buf` (single-byte tags,
    minimal definite lengths)."""
    out, i = [], 0
    while i < len(buf):
        expect(i + 2 <= len(buf), "truncated DER")
        tag, n = buf[i], buf[i + 1]
        expect((tag & 0x1F) != 0x1F, "multi-byte DER tag not supported")
        i += 2
        if n & 0x80:
            k = n & 0x7F
            expect(1 <= k <= 4 and i + k <= len(buf), "invalid DER length")
            expect(buf[i] != 0, "non-minimal DER length")
            n = int.from_bytes(buf[i : i + k], "big")
            expect(n >= 0x80, "non-minimal DER length")
            i += k
        expect(i + n <= len(buf), "truncated DER")
        out.append((tag, buf[i : i + n]))
        i += n
    return out


_OID_CN = bytes.fromhex("550403")  # 2.5.4.3
_OID_EXTENSION_REQUEST = bytes.fromhex("2a864886f70d01090e")  # 1.2.840.113549.1.9.14
_OID_SAN = bytes.fromhex("551d11")  # 2.5.29.17
_PEM_CSR_BEGIN = "-----BEGIN CERTIFICATE REQUEST-----"
_PEM_CSR_END = "-----END CERTIFICATE REQUEST-----"
_CSR_NAME_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$")


def _canonical_ip_str(raw: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    mapped = getattr(raw, "ipv4_mapped", None)
    return str(mapped if mapped is not None else raw)


def _decode_single_csr_pem(pem: bytes) -> bytes:
    """Decode exactly one canonical CERTIFICATE REQUEST PEM block consuming the
    entire input (matching the signer's line-boundary rules with no extra blocks
    or surrounding payload)."""
    try:
        text = pem.decode("ascii")
    except UnicodeDecodeError as e:
        raise HarnessError(f"non-ASCII PEM: {e}") from e
    norm = text.replace("\r\n", "\n")
    expect("\r" not in norm, "bare CR in PEM")
    lines = norm.split("\n")
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    expect(len(lines) >= 3 and lines[0] == _PEM_CSR_BEGIN and lines[-1] == _PEM_CSR_END, "expected exactly one canonical CERTIFICATE REQUEST PEM block")
    body = lines[1:-1]
    for ln in body:
        expect(re.fullmatch(r"[A-Za-z0-9+/=]+", ln), "invalid PEM body line")
    try:
        der = base64.b64decode("".join(body), validate=True)
    except ValueError as e:
        raise HarnessError(f"invalid PEM body: {e}") from e
    expect(der, "empty PEM body")
    return der


def csr_identity(pem: bytes) -> tuple[list[str], list[str], list[str]]:
    """`(subject CNs, DNS SANs, IP SANs)` of a single canonical PEM PKCS#10
    request. The signature is not checked here (the control plane verifies it
    before signing); malformed DER arity/tags, duplicate SAN extensions, and
    any SAN type other than DNS / IP are refused."""
    der = _decode_single_csr_pem(pem)
    outer = _der_tlvs(der)
    expect(len(outer) == 1 and outer[0][0] == 0x30, "not a PKCS#10 request")
    req = _der_tlvs(outer[0][1])
    expect(len(req) == 3 and req[0][0] == 0x30 and req[1][0] == 0x30 and req[2][0] == 0x03, "not a PKCS#10 request")
    info = _der_tlvs(req[0][1])
    expect(len(info) in (3, 4) and info[0][0] == 0x02 and info[1][0] == 0x30 and info[2][0] == 0x30, "invalid certificationRequestInfo")
    cns: list[str] = []
    for rtag, rdn in _der_tlvs(info[1][1]):
        expect(rtag == 0x31, "invalid RDN SET")
        for atag, atv in _der_tlvs(rdn):
            expect(atag == 0x30, "invalid AttributeTypeAndValue SEQUENCE")
            parts = _der_tlvs(atv)
            expect(len(parts) == 2 and parts[0][0] == 0x06, "invalid AttributeTypeAndValue")
            if parts[0][1] == _OID_CN:
                cns.append(parts[1][1].decode("utf-8"))
    dns: list[str] = []
    ips: list[str] = []
    seen_san = False
    if len(info) == 4:
        expect(info[3][0] == 0xA0, "invalid certificationRequestInfo attributes tag")
        for atag, attr in _der_tlvs(info[3][1]):
            expect(atag == 0x30, "invalid PKCS#10 attribute")
            parts = _der_tlvs(attr)
            expect(len(parts) == 2 and parts[0][0] == 0x06 and parts[1][0] == 0x31, "invalid PKCS#10 attribute fields")
            if parts[0][1] != _OID_EXTENSION_REQUEST:
                continue
            ext_sets = _der_tlvs(parts[1][1])
            expect(len(ext_sets) == 1 and ext_sets[0][0] == 0x30, "invalid extensionRequest value")
            for etag, ext in _der_tlvs(ext_sets[0][1]):
                expect(etag == 0x30, "invalid Extension SEQUENCE")
                e = _der_tlvs(ext)
                if len(e) == 2:
                    expect(e[0][0] == 0x06 and e[1][0] == 0x04, "invalid Extension fields")
                    extn_val = e[1][1]
                elif len(e) == 3:
                    expect(
                        e[0][0] == 0x06 and e[1][0] == 0x01 and len(e[1][1]) == 1 and e[1][1][0] in (0x00, 0xFF) and e[2][0] == 0x04,
                        "invalid critical Extension fields",
                    )
                    extn_val = e[2][1]
                else:
                    raise HarnessError(f"invalid Extension field count {len(e)}")
                if e[0][1] != _OID_SAN:
                    continue
                expect(not seen_san, "duplicate subjectAltName extension")
                seen_san = True
                names = _der_tlvs(extn_val)
                expect(len(names) == 1 and names[0][0] == 0x30, "invalid subjectAltName")
                for gtag, v in _der_tlvs(names[0][1]):
                    if gtag == 0x82:
                        dns.append(v.decode("ascii"))
                    elif gtag == 0x87:
                        expect(len(v) in (4, 16), "invalid iPAddress SAN")
                        ips.append(_canonical_ip_str(ipaddress.ip_address(v)))
                    else:
                        raise HarnessError(f"unexpected subjectAltName type {gtag:#x}")
    return cns, dns, ips


def pending_serving_csr(items: list[dict], node: str, node_ip: str | None) -> dict | None:
    """Validated pending (undecided) kubelet serving CSR object for `node`
    among `items` (`spec.signerName` kubelet-serving, `spec.username`
    `system:node:<node>`) once it exists. Its decoded request must name exactly
    `CN=system:node:<node>` and the SANs `<node>` (DNS) and `node_ip` (IP), and
    its metadata must carry `name`, `uid`, and `resourceVersion`; anything else
    is a `FatalCheck`: the harness never approves it."""
    expect(node_ip, "agent IP unknown")
    user = f"system:node:{node}"
    want_ip = _canonical_ip_str(ipaddress.ip_address(node_ip))
    for c in items:
        spec = c.get("spec") or {}
        if spec.get("signerName") != SIGNER_KUBELET_SERVING or spec.get("username") != user:
            continue
        status = c.get("status") or {}
        if status.get("conditions") or status.get("certificate"):
            continue
        meta = c.get("metadata") or {}
        name = meta.get("name") or ""
        uid = meta.get("uid") or ""
        rv = meta.get("resourceVersion") or ""
        if not (_CSR_NAME_RE.fullmatch(name) and uid and rv):
            raise FatalCheck(f"refusing to approve CSR with incomplete metadata: name={name!r} uid={uid!r} rv={rv!r}")
        try:
            cns, dns, ips = csr_identity(base64.b64decode(spec.get("request") or "", validate=True))
        except (HarnessError, ValueError, IndexError) as e:
            raise FatalCheck(f"refusing to approve {name}: undecodable request: {e}") from e
        if cns != [user] or dns != [node] or ips != [want_ip]:
            raise FatalCheck(f"refusing to approve {name}: CN {cns}, DNS {dns}, IP {ips}; want CN [{user}], DNS [{node}], IP [{want_ip}]")
        return c
    return None


def serving_approve_args(name: str) -> list[str]:
    """kubectl args PUTting the UID+RV-bound `/approval` update for CSR `name`."""
    expect(_CSR_NAME_RE.fullmatch(name), f"invalid CSR name {name!r}")
    return ["replace", "--raw", f"/apis/certificates.k8s.io/v1/certificatesigningrequests/{name}/approval", "-f", "-"]


def serving_approve_payload(csr: dict) -> dict:
    """`/approval` PUT payload preserving the inspected CSR's `uid` and
    `resourceVersion` so a deleted-and-recreated CSR of the same name fails with
    409 Conflict instead of inheriting approval."""
    out = json.loads(json.dumps(csr))
    meta = out.get("metadata") or {}
    expect(meta.get("name") and meta.get("uid") and meta.get("resourceVersion"), "CSR approval requires name, uid, and resourceVersion")
    out.setdefault("apiVersion", "certificates.k8s.io/v1")
    out.setdefault("kind", "CertificateSigningRequest")
    st = out.setdefault("status", {})
    conds = list(st.get("conditions") or [])
    conds.append(
        {
            "type": "Approved",
            "status": "True",
            "reason": "TwoNodeClusterHarness",
            "message": "approved after verifying subject CN and SANs",
        }
    )
    st["conditions"] = conds
    return out


def check_resource_metrics(text: str, ns: str, pod: str) -> str:
    """`/metrics/resource` must carry CPU and memory samples of `ns/pod`'s
    containers (memory > 0): usage is read under the agent's cgroup parent."""
    want = ("container_cpu_usage_seconds_total", "container_memory_working_set_bytes")
    got: dict[str, float] = {}
    for line in text.splitlines():
        name, brace, rest = line.partition("{")
        if not brace or name not in want:
            continue
        labels, _, sample = rest.partition("}")
        if f'namespace="{ns}"' not in labels or f'pod="{pod}"' not in labels:
            continue
        try:
            got[name] = float(sample.split()[0])
        except (IndexError, ValueError):
            continue
    missing = [m for m in want if m not in got]
    expect(not missing, f"no {', '.join(missing)} sample for {ns}/{pod}")
    expect(got["container_memory_working_set_bytes"] > 0, f"zero working set for {ns}/{pod}")
    return f"{pod}: cpu {got['container_cpu_usage_seconds_total']}s, memory {int(got['container_memory_working_set_bytes'])} B"


def check_discovery(api_versions: str) -> str:
    vs = set(api_versions.split())
    for want in ("v1", "apps/v1", "certificates.k8s.io/v1", "coordination.k8s.io/v1"):
        expect(want in vs, f"discovery lacks {want}")
    return f"{len(vs)} group-versions"


def check_nodes(nodes: dict, p: Plan) -> str:
    by = {n["metadata"]["name"]: n for n in nodes.get("items", [])}
    out = []
    for role in p.roles():
        name = p.node_name(role)
        n = by.get(name)
        expect(n is not None, f"node {name} not registered (have {sorted(by)})")
        expect(_cond(n, "Ready") == "True", f"node {name} not Ready")
        ips = [a.get("address") for a in (n.get("status") or {}).get("addresses") or [] if a.get("type") == "InternalIP"]
        expect(p.ip(role) in ips, f"node {name} InternalIP {ips} != {p.ip(role)}")
        cidr = (n.get("spec") or {}).get("podCIDR")
        expect(cidr == p.pod_cidr(role), f"node {name} podCIDR {cidr!r} != {p.pod_cidr(role)}")
        taints = [t for t in (n.get("spec") or {}).get("taints") or [] if t.get("effect") in ("NoSchedule", "NoExecute")]
        expect(not taints, f"node {name} is tainted: {taints}")
        out.append(f"{name} Ready {p.ip(role)} {cidr}")
    return "; ".join(out)


def pod_wait_detail(pod: dict) -> str:
    """Capture the last observed state before teardown removes the pods and node logs.

    Only report status codes, never free-form messages (e.g. registry URLs or
    mount arguments). Put the container reason first for truncated CI logs.
    """
    st = pod.get("status") or {}
    reasons = []
    for field in ("initContainerStatuses", "containerStatuses"):
        for container in st.get(field) or []:
            state = container.get("state") or {}
            for key in ("waiting", "terminated"):
                detail = state.get(key) or {}
                if detail:
                    reasons.append(detail.get("reason") or key)
    reasons.append(st.get("reason"))
    reasons.extend(c.get("reason") for c in st.get("conditions") or [] if c.get("status") != "True")
    codes = dict.fromkeys(r for r in reasons if isinstance(r, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", r))
    return " reasons=" + ",".join(list(codes)[:4]) if codes else ""


def pod_snapshot(pods: dict[str, dict]) -> str:
    """Bounded status-only view of the two nodes, including sibling probes."""
    rows = []
    for name in ("sleep-a", "sleep-b", "web-a", "web-b", "api-direct-a", "api-direct-b",
                 "api-svc-a", "api-svc-b", "net-a-to-b", "net-b-to-a"):
        if name not in pods:
            continue
        pod = pods[name]
        st = pod.get("status") or {}
        node = (pod.get("spec") or {}).get("nodeName") or "unbound"
        parts = [f"{name}@{node} {st.get('phase')} Ready={_cond(pod, 'Ready')} IP={st.get('podIP') or '-'}"]
        if st.get("reason"):
            parts.append(str(st["reason"]))
        for key in ("initContainerStatuses", "containerStatuses"):
            for container in (st.get(key) or [])[:2]:
                state = container.get("state") or {}
                for kind in ("waiting", "terminated"):
                    info = state.get(kind)
                    if info is not None:
                        parts.append(f"{container.get('name')} {kind} {info.get('reason', '')} {info.get('exitCode', '')}")
        for c in (st.get("conditions") or [])[:8]:
            if c.get("status") != "True" and c.get("reason"):
                parts.append(f"{c.get('type')}={c['reason']}")
        rows.append(" ".join(" ".join(parts).split())[:320])
    return " | ".join(rows)


def check_pod_running(pod: dict | None, name: str, node: str) -> str:
    expect(pod is not None, f"pod {name} missing")
    st = pod.get("status") or {}
    assigned = (pod.get("spec") or {}).get("nodeName")
    if assigned != node:
        raise HarnessError(f"pod {name} on {assigned!r}, want {node}{pod_wait_detail(pod)}")
    if st.get("phase") != "Running" or _cond(pod, "Ready") != "True":
        raise HarnessError(f"pod {name} {st.get('phase')} (Ready={_cond(pod, 'Ready')}){pod_wait_detail(pod)} on {node}")
    return f"{name}@{node} {st.get('podIP')}"


def check_pod_succeeded(pod: dict | None, name: str, node: str) -> str | None:
    """None while still running; raises on Failed or wrong node."""
    expect(pod is not None, f"pod {name} missing")
    expect((pod.get("spec") or {}).get("nodeName") == node, f"pod {name} on wrong node")
    phase = (pod.get("status") or {}).get("phase")
    if phase == "Failed":
        raise FatalCheck(f"pod {name} Failed{pod_wait_detail(pod)}")
    return f"{name}@{node} Succeeded" if phase == "Succeeded" else None


def pod_ip(pod: dict | None) -> str:
    ip = ((pod or {}).get("status") or {}).get("podIP")
    expect(ip, "pod has no IP")
    return str(ip)


# --------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------

SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _raise_interrupt(signum: int, _frame: object) -> None:
    raise Interrupted(signum)


def install_signal_handlers() -> None:
    for s in SIGNALS:
        signal.signal(s, _raise_interrupt)


def ignore_signals() -> None:
    """During teardown a second Ctrl-C must not abort the cleanup."""
    for s in SIGNALS:
        signal.signal(s, lambda *_: log("teardown in progress; signal ignored"))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="two_node_cluster.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--server-host", required=True, help="ssh target (or 'local') of node A: control plane")
        sp.add_argument("--agent-host", required=True, help="ssh target (or 'local') of node B: worker agent")
        sp.add_argument(
            "--extra-agent-host",
            action="append",
            default=[],
            metavar="HOST",
            help=f"ssh target of one more worker, set up like node B (repeatable, at most {MAX_EXTRA_AGENTS})",
        )
        sp.add_argument("--remote-base", default=DEFAULT_REMOTE_BASE, help=f"root-owned base dir on both nodes (default {DEFAULT_REMOTE_BASE})")
        sp.add_argument("--ssh-option", action="append", default=[], metavar="OPT", help="extra `ssh -o OPT` (repeatable)")
        sp.add_argument("--report", help="write the JSON report here")

    def full(sp: argparse.ArgumentParser) -> None:
        common(sp)
        sp.add_argument("--run-id", help="8 [a-z0-9] chars (default: random)")
        sp.add_argument("--server-bin-dir", required=True, help="dir on node A with rustkube-server-single, -anchor, -rt, -launch")
        sp.add_argument("--agent-bin-dir", required=True, help="dir on node B with rustkube, rustkube-anchor, -rt, -launch")
        sp.add_argument("--server-cni-bin-dir", required=True, help="CNI plugin dir on node A (ptp, host-local, loopback)")
        sp.add_argument("--agent-cni-bin-dir", required=True, help="CNI plugin dir on node B (read-only use)")
        sp.add_argument("--kubectl", default="kubectl", help="kubectl on node A")
        sp.add_argument("--iface", default="eth0", help="node interface carrying node IPs and pod routes (default eth0)")
        sp.add_argument("--server-ip", help="node A IPv4 (default: --iface address)")
        sp.add_argument("--agent-ip", help="node B IPv4 (default: --iface address)")
        sp.add_argument("--api-port", type=int, default=DEFAULT_API_PORT)
        sp.add_argument("--metrics-port", type=int, default=DEFAULT_METRICS_PORT)
        sp.add_argument(
            "--kubelet-port",
            type=int,
            default=None,
            help=f"node A kubelet API port (default {DEFAULT_KUBELET_PORT}; 10250 with --cni-profile conformance)",
        )
        sp.add_argument(
            "--agent-kubelet-port",
            type=int,
            default=None,
            help=f"node B `rustkube agent --kubelet-port` (default {DEFAULT_AGENT_KUBELET_PORT}; 10250 with --cni-profile conformance)",
        )
        sp.add_argument("--dual-stack", action="store_true", help="isolated nspawn dual-stack network")
        sp.add_argument("--cluster-cidr", default=DEFAULT_CLUSTER_CIDR)
        sp.add_argument("--server-pod-cidr", default=DEFAULT_SERVER_POD_CIDR)
        sp.add_argument("--agent-pod-cidr", default=DEFAULT_AGENT_POD_CIDR)
        sp.add_argument("--service-cidr", default=DEFAULT_SERVICE_CIDR)
        sp.add_argument("--cluster-dns", default=DEFAULT_CLUSTER_DNS)
        sp.add_argument(
            "--node-port-range",
            default=None,
            help=f"default {DEFAULT_NODE_PORT_RANGE}; {CONFORMANCE_NODE_PORT_RANGE} (upstream default) with --cni-profile conformance",
        )
        sp.add_argument("--k3s-cidrs", default=",".join(K3S_DEFAULT_CIDRS), help="K3s cluster+service CIDRs on node B (comma-separated)")
        sp.add_argument("--k3s-node-port-range", default=K3S_DEFAULT_NODE_PORT_RANGE)
        sp.add_argument("--no-agent-proxy", action="store_true", help="run `rustkube agent --disable-proxy` (no nftables on node B)")
        sp.add_argument(
            "--local-csi",
            action="store_true",
            help="keep every node's built-in local.csi.rustkube.io driver (default: --no-local-csi; never on a K3s host)",
        )
        sp.add_argument(
            "--allow-insecure-apiservice-tls",
            action="store_true",
            help="pass --allow-insecure-apiservice-tls to node A's server (for e2e venues matching upstream kube-aggregator)",
        )
        sp.add_argument(
            "--lb-mode",
            choices=["off", "l2", "node-ip"],
            default=None,
            help="pass --lb-mode to node A's server (opt-in LoadBalancer e2e probe)",
        )
        sp.add_argument(
            "--lb-pool",
            default=None,
            help="pass --lb-pool to node A's server when --lb-mode=l2",
        )
        sp.add_argument(
            "--runtime-config",
            default=None,
            help="pass --runtime-config to node A's server (e.g. resource.k8s.io/v1beta2=true)",
        )
        sp.add_argument(
            "--terminated-pod-gc-threshold",
            type=int,
            default=None,
            help="pass --terminated-pod-gc-threshold to node A's server (the upstream PodGarbageCollector spec needs 100)",
        )
        sp.add_argument(
            "--kubelet-service",
            action="store_true",
            help=f"workers: name the agent unit {KUBELET_ALIAS} too, restart it when killed, serve /healthz on {KUBELET_HEALTHZ_PORT}",
        )
        sp.add_argument(
            "--node-log-query",
            action="store_true",
            help=f"both kubelets: --enable-system-log-query; each node: a {KUBELET_ALIAS} with the kubelet's log in the journal",
        )
        sp.add_argument("--image", default=DEFAULT_IMAGE, help=f"Alpine-compatible image for test pods (default {DEFAULT_IMAGE})")
        sp.add_argument("--resolv-conf", help="host resolv.conf for both kubelets (server and agent --resolv-conf)")
        sp.add_argument(
            "--cni-profile",
            choices=CNI_PROFILES,
            default="isolated",
            help="isolated (default; K3s-safe: no ipMasq/portmap) or conformance (ptp ipMasq for off-cluster egress + portmap; refused next to K3s)",
        )
        sp.add_argument("--e2e-test", help="upstream e2e.test on node A (for --conformance-focus)")
        sp.add_argument("--run-cmd", help="shell command run as root on node A with KUBECONFIG + RK2N_* env, after the checks")
        sp.add_argument("--conformance-focus", help="ginkgo focus regex, or 'multinode' for the 2 multi-node conformance specs")
        sp.add_argument(
            "--mvcc-stats-secs",
            type=int,
            default=0,
            help="server logs an mvcc-stats sample (rev, compacted floor, ring events/bytes) every N s (0 = off, the default)",
        )
        sp.add_argument("--keep-alive", action="store_true", help="keep the cluster up until SIGINT/SIGTERM, then tear down")
        sp.add_argument("--keep-alive-secs", type=float, default=0, help="with --keep-alive: tear down after N seconds (0 = until signal)")

    for name in ("run", "up", "plan"):
        full(sub.add_parser(name))
    td = sub.add_parser("teardown")
    common(td)
    td.add_argument("--run-id", required=True)
    return ap


def extra_agents_from_args(a: argparse.Namespace) -> list[dict]:
    """One entry per --extra-agent-host; pod CIDRs are the /24s of --cluster-cidr after node B's default."""
    hosts = a.extra_agent_host
    if not hosts:
        return []
    try:
        nets = v4net(getattr(a, "cluster_cidr", DEFAULT_CLUSTER_CIDR), "--cluster-cidr").subnets(new_prefix=24)
        cidrs = [str(n) for n in itertools.islice(nets, 2, 2 + len(hosts))]
    except (HarnessError, ValueError):
        cidrs = []
    return [{"host": h, "ip": None, "pod_cidr": cidrs[i] if i < len(cidrs) else ""} for i, h in enumerate(hosts)]


def plan_from_args(a: argparse.Namespace) -> Plan:
    if a.cmd == "teardown":
        return Plan(run_id=a.run_id, server_host=a.server_host, agent_host=a.agent_host, server_bin_dir="/unused", agent_bin_dir="/unused", server_cni_bin_dir="/unused", agent_cni_bin_dir="/unused", remote_base=a.remote_base, extra_agents=extra_agents_from_args(a))
    profile = getattr(a, "cni_profile", "isolated")
    default_kubelet_port = 10250 if profile == "conformance" else DEFAULT_KUBELET_PORT
    default_agent_kubelet_port = 10250 if profile == "conformance" else DEFAULT_AGENT_KUBELET_PORT
    return Plan(
        run_id=a.run_id or new_run_id(),
        server_host=a.server_host,
        agent_host=a.agent_host,
        server_bin_dir=a.server_bin_dir.rstrip("/"),
        agent_bin_dir=a.agent_bin_dir.rstrip("/"),
        server_cni_bin_dir=a.server_cni_bin_dir.rstrip("/"),
        agent_cni_bin_dir=a.agent_cni_bin_dir.rstrip("/"),
        kubectl=a.kubectl,
        remote_base=a.remote_base,
        iface=a.iface,
        server_ip=a.server_ip,
        agent_ip=a.agent_ip,
        api_port=a.api_port,
        metrics_port=a.metrics_port,
        kubelet_port=default_kubelet_port if a.kubelet_port is None else a.kubelet_port,
        agent_kubelet_port=default_agent_kubelet_port if a.agent_kubelet_port is None else a.agent_kubelet_port,
        dual_stack=a.dual_stack,
        cluster_cidr=a.cluster_cidr,
        server_pod_cidr=a.server_pod_cidr,
        agent_pod_cidr=a.agent_pod_cidr,
        service_cidr=a.service_cidr,
        cluster_dns=a.cluster_dns,
        node_port_range=a.node_port_range
        or (CONFORMANCE_NODE_PORT_RANGE if profile == "conformance" else DEFAULT_NODE_PORT_RANGE),
        k3s_cidrs=[c.strip() for c in a.k3s_cidrs.split(",") if c.strip()],
        k3s_node_port_range=a.k3s_node_port_range,
        agent_proxy=not a.no_agent_proxy,
        local_csi=getattr(a, "local_csi", False),
        allow_insecure_apiservice_tls=getattr(a, "allow_insecure_apiservice_tls", False),
        lb_mode=getattr(a, "lb_mode", None),
        lb_pool=getattr(a, "lb_pool", None),
        runtime_config=getattr(a, "runtime_config", None),
        terminated_pod_gc_threshold=getattr(a, "terminated_pod_gc_threshold", None),
        image=a.image,
        e2e_test=a.e2e_test,
        resolv_conf=a.resolv_conf,
        cni_profile=profile,
        mvcc_stats_secs=getattr(a, "mvcc_stats_secs", 0),
        extra_agents=extra_agents_from_args(a),
        kubelet_service=getattr(a, "kubelet_service", False),
        node_log_query=getattr(a, "node_log_query", False),
    )


def resolve_focus(focus: str | None) -> str | None:
    if not focus:
        return None
    return multinode_focus() if focus == "multinode" else focus


def validate_args(a: argparse.Namespace, p: Plan) -> list[str]:
    errs = []
    if a.cmd == "teardown":
        if not RUN_ID_RE.match(p.run_id):
            errs.append(f"--run-id {p.run_id!r} must match {RUN_ID_RE.pattern}")
        for role in p.roles():
            h = p.host(role)
            if h != "local" and (not SSH_TARGET_RE.match(h) or h.startswith("-")):
                errs.append(f"invalid {role} host {h!r}")
        return errs + check_base_path(p.remote_base)
    errs += plan_violations(p)
    if a.conformance_focus and not a.e2e_test:
        errs.append("--conformance-focus needs --e2e-test")
    if a.keep_alive_secs and not a.keep_alive:
        errs.append("--keep-alive-secs needs --keep-alive")
    if a.keep_alive and a.cmd == "up":
        errs.append("--keep-alive is for `run` (`up` already leaves the cluster running)")
    for o in a.ssh_option:
        if o.split("=", 1)[0].strip().lower() in ("stricthostkeychecking", "userknownhostsfile", "proxycommand", "localcommand", "permitlocalcommand"):
            errs.append(f"--ssh-option {o!r} is not allowed (host keys are always verified)")
    return errs


def render_plan(p: Plan, focus: str | None, run_cmd: str | None) -> dict:
    q = Plan.from_dict(p.to_dict())
    q.server_ip = q.server_ip or "<server-ip>"
    for role in q.workers():
        q.set_ip(role, q.ip(role) or f"<{role}-ip>")
    return {
        "run_id": q.run_id,
        "paths": {r: q.paths(r) for r in q.roles()},
        "units": {r: q.units(r) for r in q.roles()},
        "cgroups": {r: q.cgroup(r) for r in q.roles()},
        "server_argv": server_argv(q),
        "rt_argv": rt_argv(q),
        "agent_argv": agent_argv(q),
        "cni": {r: q.conflist(r) for r in q.roles()},
        "routes": {r: [route_add_argv(q.pod_cidr(o), str(q.ip(o)), q.iface) for o in q.peers(r)] for r in q.roles()},
        "run_cmd": run_cmd_argv(q, run_cmd) if run_cmd else None,
        "conformance": conformance_argv(q, focus) if focus else None,
        "coexistence": [dict(zip(("resource", "k3s", "harness", "verdict"), row)) for row in COEXISTENCE],
    }


def write_report(path: str | None, rep: dict) -> None:
    text = json.dumps(rep, indent=2, sort_keys=True) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
        log(f"report written to {path}")
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None, runner: Runner | None = None) -> int:
    a = build_parser().parse_args(argv)
    p = plan_from_args(a)
    errs = validate_args(a, p)
    if errs:
        for e in errs:
            log(f"ERROR: {e}")
        return 2
    if a.cmd == "plan":
        write_report(a.report, render_plan(p, resolve_focus(a.conformance_focus), a.run_cmd))
        return 0
    cl = Cluster(p, [x for o in a.ssh_option for x in ("-o", o)], runner)
    install_signal_handlers()
    if a.cmd == "teardown":
        cl.server_up = True
        try:
            ok = cl.teardown()
        finally:
            ignore_signals()
        write_report(a.report, cl.report(ok))
        return 0 if ok else 1
    log(f"run id {p.run_id} (teardown: two_node_cluster.py teardown --server-host {p.server_host} --agent-host {p.agent_host} "
        + "".join(f"--extra-agent-host {e['host']} " for e in p.extra_agents)
        + f"--run-id {p.run_id})")
    token = new_bootstrap_token()
    teardown_ok: bool | None = None
    leave_running = False
    rc = 1
    try:
        try:
            cl.check("plan-invariants", lambda: (cl.discover_ips(), "ok")[1])
            cl.run_preflight()
            cl.up(token)
            cl.run_checks()
            cl.run_hooks(a.run_cmd, resolve_focus(a.conformance_focus))
            if a.keep_alive:
                cl.keep_alive(a.keep_alive_secs)
            leave_running = a.cmd == "up"
            rc = 0
        except HarnessError as e:
            log(f"FAILED: {e}")
        except Interrupted as e:
            log(f"interrupted ({e}); tearing down")
            # Ending --keep-alive with a signal is the normal way out.
            rc = 0 if cl.in_keep_alive and all(c["status"] in ("pass", "known-gap") for c in cl.checks) else 1
            if rc:
                cl.checks.append({"name": "interrupted", "status": "fail", "detail": str(e), "secs": 0})
    finally:
        ignore_signals()
        if leave_running:
            log(f"cluster left running (run id {p.run_id})")
        elif cl.server_up or cl.agent_started:
            teardown_ok = cl.teardown()
        else:
            teardown_ok = True
    rep = cl.report(teardown_ok)
    write_report(a.report, rep)
    if rep["verdict"] != "pass":
        return 1
    return rc


if __name__ == "__main__" and sys.argv[:1] != ["-"]:
    raise SystemExit(main())
