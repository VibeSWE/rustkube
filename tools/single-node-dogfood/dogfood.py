#!/usr/bin/env python3
"""Phase-1 exit node `single-node-dogfood`: a durable, systemd-managed RustKube
single-node install that hosts real workloads on a dedicated test node.

This file is the runbook: every operational step is an executable subcommand,
and the contract of each step is stated in its docstring and `--help` text
(the repository forbids standalone Markdown reports; see AGENTS.md).

Subcommands (each prints exactly one JSON report on stdout; logs go to stderr):

  deploy    Install the pinned `rustkube*` binaries into `--install-dir`, write
            the hardened `rustkube-single-node.service` unit, start it, and
            wait until `/readyz` answers 200 and the Node reports `Ready=True`.
  verify    Deploy real multi-pod workloads (stock CoreDNS, a multi-replica
            Deployment behind a ClusterIP Service, ConfigMap + Secret mounts,
            HTTP readiness/liveness probes, an exec liveness probe that is made
            to fail) and check logs, DNS, Service load-balancing, and that the
            workloads and every object survive `systemctl restart` AND a
            SIGKILL of the server followed by systemd's `Restart=on-failure`.
  status    Structured JSON health snapshot: systemd state, `/readyz`,
            `/metrics` summary, Node/Pod/Deployment state, cgroup + mount leak
            check, server RSS, and data-dir / WAL disk usage.
  teardown  Stop the service, remove the unit, and confirm the owned cgroups,
            mounts and proxy nftables table are gone. The data dir is removed
            ONLY with an explicit `--purge-data` (never silently).

Each subcommand runs either directly on the node as root (`--node-local`) or,
with `--ssh-host`, from a workstation: the harness (and, for `deploy`, the
binaries) is copied into an exclusive 0700 `mktemp -d` staging dir owned by the
SSH user, then ONE `sudo python3 <stage>/dogfood.py <cmd> --node-local ...`
process does all privileged work, and the staging dir is removed afterwards.

Safety contracts (each is covered by `test_unit.py`, including mutation checks
that revert the guard and prove a test fails):

  * Never touches a cluster that is not RustKube: `verify`/`status` refuse
    unless `/version` reports `gitCommit=rustkube`, `compiler=rustc` and the
    single Node runs `rustkube-rt://`. Every kubectl call passes an explicit
    `--kubeconfig` (the RustKube admin kubeconfig) and never inherits
    `$KUBECONFIG`.
  * Never overwrites or removes a systemd unit it did not generate (marker).
  * Never deploys next to an active k3s/k3s-agent/rke2/kubelet unit unless
    `--allow-coexist` is passed.
  * Never removes the data dir without `--purge-data`; even then it refuses a
    protected/system path, a dir without RustKube markers, a running service,
    or a dir with mounts still beneath it.
  * Never puts host names, IPs, keys or user paths in the repository: every
    such value is a flag.

Rollback (operational procedure):
  1. `dogfood.py teardown` (keeps the data dir and binaries).
  2. Either redeploy a previous build with `dogfood.py deploy --bin-dir
     <previous-build>` (the durable store in `--data-dir` is reopened), or
     return the node to its previous distribution (e.g. re-enable its k3s unit).
  3. Only once the data is no longer wanted: `dogfood.py teardown --purge-data`.

Exit codes: 0 success, 1 verification/health failure, 2 usage error,
3 refused for safety.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

HARNESS_DIR = pathlib.Path(__file__).resolve().parent

UNIT_NAME = "rustkube-single-node.service"
SERVICE = "rustkube-single-node"
RUNTIME_DIR_NAME = "rustkube-single-node"
UNIT_MARKER = "# rk-dogfood-managed: rustkube-single-node unit v1"
SYSCTL_FILE = "90-rustkube-single-node.conf"
SYSCTL_MARKER = "# rk-dogfood-managed: sysctl v1"
CNI_CONF_FILE = "10-rk-dogfood.conflist"
CNI_NET_NAME = "rk-dogfood"
MANIFEST_FILE = ".rk-dogfood-manifest.json"
STAGE_PREFIX = "rk-dogfood-stage-"
OWNED_CGROUP_PREFIX = "rk-managed-"
MANAGED_BY = "rk-dogfood"
PROXY_NFT_TABLE = ("inet", "rustkube_proxy")
REQUIRED_BINS = (
    "rustkube",
    "rustkube-server-single",
    "rustkube-anchor",
    "rustkube-rt",
    "rustkube-launch",
)
REQUIRED_CNI_PLUGINS = ("ptp", "host-local", "loopback")
CONFLICTING_UNITS = ("k3s.service", "k3s-agent.service", "rke2-server.service", "rke2-agent.service", "kubelet.service")
RESERVED_NAMESPACES = frozenset({"default", "kube-system", "kube-public", "kube-node-lease"})

# Data-dir paths `teardown --purge-data` never removes, whatever is passed.
PROTECTED_PATHS = frozenset({
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/media",
    "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr",
    "/usr/local", "/usr/lib", "/var", "/var/lib", "/var/log", "/var/tmp",
})

# Unmodified upstream images, pinned by multi-arch index digest.
DEFAULT_COREDNS_IMAGE = (
    "registry.k8s.io/coredns/coredns:v1.13.1"
    "@sha256:9b9128672209474da07c91439bf15ed704ae05ad918dd6454e5b6ae14e35fee6"
)
DEFAULT_WORKLOAD_IMAGE = (
    "registry.k8s.io/e2e-test-images/agnhost:2.67.0"
    "@sha256:dfdb3dcb0e7e6194b4df12ba3cfdd2ac77ec6260e9f966546ecee7ec2ce0b068"
)
DEFAULT_CLIENT_IMAGE = (
    "registry.k8s.io/e2e-test-images/busybox:1.37.0-1"
    "@sha256:0ffbe172f8d245c83f285c6992b452c53d085661e03ddfd3b484332026e6c8bb"
)

DEFAULTS = {
    "install_dir": "/opt/rustkube/bin",
    "data_dir": "/var/lib/rustkube",
    "unit_dir": "/etc/systemd/system",
    "rt_cgroup_parent": "/sys/fs/cgroup/rustkube",
    "cgroup_root": "/sys/fs/cgroup",
    "cni_conf_dir": "/etc/cni/net.d",
    "cni_bin_dir": "/opt/cni/bin",
    "sysctl_dir": "/etc/sysctl.d",
    "bind_addr": "127.0.0.1:6443",
    "node_name": "rustkube-node",
    "pod_cidr": "10.244.0.0/16",
    "service_cidr": "10.96.0.0/12",
    "cluster_dns": "10.96.0.10",
    "cluster_domain": "cluster.local",
    "namespace": "rk-dogfood",
    "stage_parent": "/tmp/rk-dogfood-stage",
}

PROBE_MARKER = "rk-dogfood-probe-ready"
LIVENESS_MARKER = "rk-dogfood-liveness-start"
RESTART_MODES = ("restart", "sigkill")

# Characters allowed in any value rendered into the unit file / remote argv
# (no whitespace, quotes, `%` specifiers, `$` expansion, `\`, or `;`).
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:@,=+\-\[\]]+$")
DNS1123_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
DNS1123_SUBDOMAIN_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
IMAGE_DIGEST_RE = re.compile(r"^[a-z0-9][a-z0-9.\-/:_]*@sha256:[0-9a-f]{64}$")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?(\S+)$")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# Indirection points so the unit tests can run every subcommand unprivileged.
_geteuid: Callable[[], int] = os.geteuid
_clock: Callable[[], float] = time.monotonic
_sleep: Callable[[float], None] = time.sleep


class VerificationError(RuntimeError):
    """A check failed (exit 1). Explicit raise: never elided by PYTHONOPTIMIZE."""


class FatalVerificationError(VerificationError):
    """A failure no amount of waiting fixes: [`wait_until`] re-raises it at once."""


class RefusedError(RuntimeError):
    """A safety guard refused the operation (exit 3)."""


class UsageError(RuntimeError):
    """Invalid flags (exit 2)."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def refuse(condition: bool, message: str) -> None:
    """Raise [`RefusedError`] unless `condition` holds (a safety guard)."""
    if not condition:
        raise RefusedError(message)


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [dogfood] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Process runner (mocked in tests)
# ---------------------------------------------------------------------------


class Runner:
    """Runs argv lists (never a shell string) with captured text output."""

    def run(
        self,
        argv: list[str],
        *,
        timeout: float = 60.0,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv,
                input=input_text,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
                env=env,
            )
        except FileNotFoundError as exc:
            return subprocess.CompletedProcess(argv, 127, "", str(exc))
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else ""
            return subprocess.CompletedProcess(argv, 124, out, f"timed out after {timeout}s")


def wait_until(desc: str, timeout: float, interval: float, fn: Callable[[], Any]) -> Any:
    """Poll `fn` until it returns a truthy value or `timeout` elapses."""
    deadline = _clock() + timeout
    last_err = ""
    while True:
        try:
            val = fn()
            if val:
                return val
        except FatalVerificationError:
            raise
        except (VerificationError, json.JSONDecodeError, KeyError, ValueError) as exc:
            last_err = str(exc)
        if _clock() >= deadline:
            raise VerificationError(f"timed out after {timeout:.0f}s waiting for {desc}" + (f": {last_err}" if last_err else ""))
        _sleep(interval)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def validate_ssh_host(host: str) -> str:
    """Reject empty, leading-dash (ssh option injection) or whitespace hosts."""
    if not host:
        raise UsageError("--ssh-host must not be empty")
    if host.startswith("-"):  # GUARD:ssh-dash
        raise UsageError(f"invalid --ssh-host {host!r}: must not start with '-' (ssh option injection)")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in host):
        raise UsageError(f"invalid --ssh-host {host!r}: whitespace or control characters")
    return host


def validate_token(name: str, value: str) -> str:
    """Values rendered into the unit file or a remote argv must be plain tokens."""
    if not value or not SAFE_TOKEN_RE.match(value):
        raise UsageError(f"invalid {name} {value!r}: only [A-Za-z0-9_./:@,=+-[]] allowed")
    return value


def validate_abs_path(name: str, value: str) -> str:
    validate_token(name, value)
    if not value.startswith("/") or value == "/":
        raise UsageError(f"{name} must be an absolute, non-root path (got {value!r})")
    if any(part in ("..", ".") for part in value.split("/")):
        raise UsageError(f"{name} must not contain '.' or '..' components (got {value!r})")
    return value.rstrip("/")


def validate_image(name: str, image: str) -> str:
    """Workload images must be digest-pinned (`repo[:tag]@sha256:<64 hex>`)."""
    if not IMAGE_DIGEST_RE.match(image):
        raise UsageError(f"{name} must be digest-pinned as repo[:tag]@sha256:<64-hex> (got {image!r})")
    return image


def validate_namespace(ns: str) -> str:
    if not DNS1123_LABEL_RE.match(ns):
        raise UsageError(f"invalid --namespace {ns!r}: must be a DNS-1123 label")
    if ns in RESERVED_NAMESPACES:  # GUARD:reserved-namespace
        raise RefusedError(f"refusing --namespace {ns!r}: system namespace (verify may delete its namespace)")
    return ns


def validate_network(pod_cidr: str, service_cidr: str, cluster_dns: str, node_ip: str = "") -> dict[str, str]:
    """Pod/Service CIDRs must be IPv4 and disjoint; cluster DNS inside the Service CIDR."""
    try:
        pod = ipaddress.IPv4Network(pod_cidr, strict=True)
        svc = ipaddress.IPv4Network(service_cidr, strict=True)
        dns = ipaddress.IPv4Address(cluster_dns)
        if node_ip:
            ipaddress.ip_address(node_ip)
    except ValueError as exc:
        raise UsageError(f"invalid network flags: {exc}") from exc
    if pod.overlaps(svc):
        raise UsageError(f"--pod-cidr {pod} overlaps --service-cidr {svc}")
    if dns not in svc:
        raise UsageError(f"--cluster-dns {dns} is not inside --service-cidr {svc}")
    if dns == svc.network_address or dns == next(svc.hosts()):
        raise UsageError(f"--cluster-dns {dns} collides with the network address or the kubernetes Service IP")
    if pod.prefixlen > 24:
        raise UsageError(f"--pod-cidr {pod} must be /24 or larger")
    return {"pod_cidr": str(pod), "service_cidr": str(svc), "cluster_dns": str(dns)}


def first_pod_subnet(pod_cidr: str) -> tuple[str, str]:
    """The node's /24 pod subnet (first /24 of `pod_cidr`) and its gateway."""
    net = ipaddress.IPv4Network(pod_cidr)
    sub = next(net.subnets(new_prefix=24)) if net.prefixlen < 24 else net
    return str(sub), str(next(sub.hosts()))


def is_protected_path(path: str) -> bool:
    norm = os.path.normpath(path)
    if norm in PROTECTED_PATHS:  # GUARD:purge-protected
        return True
    return norm.count("/") < 2  # top-level dirs such as /data are never purged


# ---------------------------------------------------------------------------
# Context (paths + runner), shared by all subcommands
# ---------------------------------------------------------------------------


@dataclass
class Ctx:
    runner: Runner
    data_dir: pathlib.Path
    kubeconfig: pathlib.Path
    install_dir: pathlib.Path
    unit_dir: pathlib.Path
    cgroup_root: pathlib.Path
    rt_cgroup_parent: pathlib.Path
    run_root: pathlib.Path
    sysctl_dir: pathlib.Path
    cni_conf_dir: pathlib.Path
    mountinfo: pathlib.Path
    proc_root: pathlib.Path
    kubectl: str
    node_name: str
    report: dict[str, Any] = field(default_factory=dict)

    @property
    def unit_path(self) -> pathlib.Path:
        return self.unit_dir / UNIT_NAME

    @property
    def runtime_dir(self) -> pathlib.Path:
        return self.run_root / RUNTIME_DIR_NAME

    @property
    def wal_dir(self) -> pathlib.Path:
        return self.data_dir / "store" / "wal"

    def kube(self) -> "Kube":
        return Kube(self.runner, self.kubectl, self.kubeconfig)


def ctx_from_args(args: argparse.Namespace, runner: Runner) -> Ctx:
    data_dir = validate_abs_path("--data-dir", args.data_dir)
    kubeconfig = validate_abs_path("--kubeconfig", args.kubeconfig) if args.kubeconfig else f"{data_dir}/admin.kubeconfig"
    cg_root = validate_abs_path("--cgroup-root", args.cgroup_root)
    cg_parent = validate_abs_path("--rt-cgroup-parent", args.rt_cgroup_parent)
    if not cg_parent.startswith(cg_root + "/"):
        raise UsageError(f"--rt-cgroup-parent {cg_parent} must be beneath --cgroup-root {cg_root}")
    if DNS1123_SUBDOMAIN_RE.match(args.node_name) is None:
        raise UsageError(f"invalid --node-name {args.node_name!r}")
    validate_token("--kubectl", args.kubectl)
    return Ctx(
        runner=runner,
        data_dir=pathlib.Path(data_dir),
        kubeconfig=pathlib.Path(kubeconfig),
        install_dir=pathlib.Path(validate_abs_path("--install-dir", args.install_dir)),
        unit_dir=pathlib.Path(validate_abs_path("--unit-dir", args.unit_dir)),
        cgroup_root=pathlib.Path(cg_root),
        rt_cgroup_parent=pathlib.Path(cg_parent),
        run_root=pathlib.Path(validate_abs_path("--run-root", args.run_root)),
        sysctl_dir=pathlib.Path(validate_abs_path("--sysctl-dir", args.sysctl_dir)),
        cni_conf_dir=pathlib.Path(validate_abs_path("--cni-conf-dir", args.cni_conf_dir)),
        mountinfo=pathlib.Path(args.mountinfo),
        proc_root=pathlib.Path(args.proc_root),
        kubectl=args.kubectl,
        node_name=args.node_name,
    )


def require_root() -> None:
    refuse(_geteuid() == 0, "--node-local requires root (systemd, cgroups, mounts); use --ssh-host for remote runs")


# ---------------------------------------------------------------------------
# kubectl wrapper (explicit --kubeconfig, never $KUBECONFIG)
# ---------------------------------------------------------------------------


def kubectl_env() -> dict[str, str]:
    """Child env without KUBECONFIG, so kubectl can only use the explicit file."""
    env = {k: v for k, v in os.environ.items() if k != "KUBECONFIG"}  # GUARD:kubeconfig-env
    return env


class Kube:
    def __init__(self, runner: Runner, kubectl: str, kubeconfig: pathlib.Path) -> None:
        self.runner = runner
        self.kubectl = kubectl
        self.kubeconfig = kubeconfig

    def argv(self, *args: str) -> list[str]:
        return [self.kubectl, f"--kubeconfig={self.kubeconfig}", "--request-timeout=20s", *args]  # GUARD:kubeconfig-flag

    def run(self, *args: str, input_text: str | None = None, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        return self.runner.run(self.argv(*args), input_text=input_text, timeout=timeout, env=kubectl_env())

    def ok(self, *args: str, input_text: str | None = None, timeout: float = 60.0) -> str:
        p = self.run(*args, input_text=input_text, timeout=timeout)
        check(p.returncode == 0, f"kubectl {' '.join(args)} failed (rc={p.returncode}): {p.stderr.strip()[-800:]}")
        return p.stdout

    def json(self, *args: str) -> dict[str, Any]:
        return json.loads(self.ok(*args, "-o", "json"))

    def raw(self, path: str) -> tuple[bool, str]:
        p = self.run("get", "--raw", path)
        return p.returncode == 0, (p.stdout if p.returncode == 0 else p.stderr)

    def apply(self, objs: list[dict[str, Any]]) -> str:
        doc = {"apiVersion": "v1", "kind": "List", "items": objs}
        return self.ok("apply", "-f", "-", input_text=json.dumps(doc))

    def exec(self, ns: str, pod: str, container: str, cmd: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        return self.run("exec", "-n", ns, pod, "-c", container, "--", *cmd, timeout=timeout)

    def logs(self, ns: str, pod: str, container: str, tail: int = 200) -> str:
        return self.ok("logs", "-n", ns, pod, "-c", container, f"--tail={tail}")


# ---------------------------------------------------------------------------
# RustKube identity (refuse anything else)
# ---------------------------------------------------------------------------


def is_rustkube_version(v: dict[str, Any]) -> bool:
    return v.get("gitCommit") == "rustkube" and v.get("compiler") == "rustc"  # GUARD:identity-version


def identity_problems(version: dict[str, Any], nodes: dict[str, Any], node_name: str) -> list[str]:
    """Why this cluster is NOT the RustKube single node we manage (empty = it is)."""
    problems = []
    if not is_rustkube_version(version):
        problems.append(
            f"/version is not RustKube (gitCommit={version.get('gitCommit')!r}, compiler={version.get('compiler')!r})"
        )
    items = nodes.get("items") or []
    if len(items) != 1:
        problems.append(f"expected exactly one Node (single-node), found {len(items)}")
    for n in items:
        name = (n.get("metadata") or {}).get("name", "")
        rt = ((n.get("status") or {}).get("nodeInfo") or {}).get("containerRuntimeVersion", "")
        if name != node_name:
            problems.append(f"Node {name!r} is not --node-name {node_name!r}")
        if not rt.startswith("rustkube-rt://"):
            problems.append(f"Node {name!r} runtime {rt!r} is not rustkube-rt")
    return problems


def ensure_rustkube_cluster(kube: Kube, node_name: str) -> dict[str, Any]:
    """Refuse (exit 3) unless the kubeconfig points at our RustKube single node."""
    refuse(kube.kubeconfig.is_file(), f"kubeconfig {kube.kubeconfig} does not exist (is RustKube deployed?)")
    ok, body = kube.raw("/version")
    refuse(ok, f"cannot read /version through {kube.kubeconfig}: {body.strip()[-300:]}")
    try:
        version = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RefusedError(f"/version is not JSON: {exc}") from exc
    nodes = kube.json("get", "nodes")
    problems = identity_problems(version, nodes, node_name)
    refuse(not problems, "refusing to operate on a non-RustKube cluster: " + "; ".join(problems))
    return {"gitVersion": version.get("gitVersion"), "platform": version.get("platform"), "node": node_name}


# ---------------------------------------------------------------------------
# systemd unit generation + validation
# ---------------------------------------------------------------------------


@dataclass
class UnitConfig:
    install_dir: str
    data_dir: str
    kubeconfig: str
    rt_cgroup_parent: str
    node_name: str
    bind_addr: str
    pod_cidr: str
    service_cidr: str
    cluster_dns: str
    cluster_domain: str
    cni_conf_dir: str
    cni_bin_dir: str
    node_ip: str = ""
    advertise_host: str = ""
    metrics_bind_addr: str = ""
    insecure_registries: tuple[str, ...] = ()


def server_argv(c: UnitConfig) -> list[str]:
    """`rustkube server --single-node` argv of the unit (durable WAL, owned runtime)."""
    argv = [
        f"{c.install_dir}/rustkube", "server", "--single-node", "--spawn-runtime",
        "--data-dir", c.data_dir,
        "--kubeconfig", c.kubeconfig,
        "--bind-addr", c.bind_addr,
        "--node-name", c.node_name,
        "--pod-cidr", c.pod_cidr,
        "--service-cidr", c.service_cidr,
        "--cluster-dns", c.cluster_dns,
        "--cluster-domain", c.cluster_domain,
        "--runtime-socket", f"/run/{RUNTIME_DIR_NAME}/rt.sock",
        "--runtime-bin-dir", c.install_dir,
        "--rt-cgroup-parent", c.rt_cgroup_parent,
        "--cni-conf-dir", c.cni_conf_dir,
        "--cni-bin-dir", c.cni_bin_dir,
        "--wal-fdatasync",
    ]
    if c.node_ip:
        argv += ["--node-ip", c.node_ip]
    if c.advertise_host:
        argv += ["--advertise-host", c.advertise_host]
    if c.metrics_bind_addr:
        argv += ["--metrics-bind-addr", c.metrics_bind_addr]
    for reg in c.insecure_registries:
        argv += ["--insecure-registry", reg]
    for tok in argv:
        validate_token("unit ExecStart value", tok)
    return argv


def group_flags(argv: list[str]) -> list[str]:
    """`--flag value` pairs joined onto one line each (unit readability)."""
    out: list[str] = []
    for tok in argv:
        if out and out[-1].startswith("--") and " " not in out[-1] and not tok.startswith("--") and out[-1] not in FLAG_ONLY:
            out[-1] += " " + tok
        else:
            out.append(tok)
    return out


FLAG_ONLY = frozenset({"--single-node", "--spawn-runtime", "--wal-fdatasync"})


def render_unit(c: UnitConfig) -> str:
    """Hardened unit text.

    No mount-namespace sandboxing (ProtectSystem/PrivateTmp/...): pod rootfs,
    volume and netns mounts must live in the host mount namespace so that
    `status`/`teardown` can see (and prove the absence of) them. The pod
    cgroup subtree lives under `--rt-cgroup-parent` (outside the unit's own
    cgroup); the server removes it on SIGTERM and `teardown` verifies that.
    The runtime dir survives automatic restarts so a SIGKILLed server can
    re-adopt live pods (`RuntimeDirectoryPreserve=restart`).
    """
    exec_lines = " \\\n    ".join(group_flags(server_argv(c)))
    return (
        f"{UNIT_MARKER}\n"
        "# Generated by tools/single-node-dogfood/dogfood.py deploy; regenerate with\n"
        "# `dogfood.py deploy`, remove with `dogfood.py teardown`. Do not hand-edit.\n"
        "[Unit]\n"
        "Description=RustKube single-node control plane + kubelet (dogfood)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "StartLimitIntervalSec=600\n"
        "StartLimitBurst=10\n"
        "\n"
        "[Service]\n"
        "Type=exec\n"
        f"ExecStartPre=/bin/mkdir -p {c.rt_cgroup_parent}\n"
        f"ExecStart={exec_lines}\n"
        "Restart=on-failure\n"
        "RestartSec=5s\n"
        "TimeoutStartSec=300\n"
        "TimeoutStopSec=120\n"
        "KillMode=mixed\n"
        "KillSignal=SIGTERM\n"
        "LimitNOFILE=1048576\n"
        "LimitNPROC=infinity\n"
        "LimitCORE=infinity\n"
        "TasksMax=infinity\n"
        "OOMScoreAdjust=-900\n"
        "UMask=0022\n"
        f"RuntimeDirectory={RUNTIME_DIR_NAME}\n"
        "RuntimeDirectoryMode=0700\n"
        "RuntimeDirectoryPreserve=restart\n"
        "Environment=RUST_BACKTRACE=1\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
        f"SyslogIdentifier={SERVICE}\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def parse_unit(text: str) -> dict[str, dict[str, list[str]]]:
    """Minimal systemd unit parser (sections -> key -> values, `\\` continuations joined)."""
    sections: dict[str, dict[str, list[str]]] = {}
    cur: dict[str, list[str]] | None = None
    pending = ""
    for raw in text.splitlines():
        line = pending + raw.strip() if pending else raw.strip()
        if line.endswith("\\"):
            pending = line[:-1].rstrip() + " "
            continue
        pending = ""
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = sections.setdefault(line[1:-1], {})
            continue
        if cur is None or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cur.setdefault(k.strip(), []).append(v.strip())
    return sections


REQUIRED_SERVICE_KEYS = {
    "Restart": "on-failure",  # GUARD:unit-restart
    "LimitNOFILE": "1048576",
    "KillMode": "mixed",
    "RuntimeDirectory": RUNTIME_DIR_NAME,
    "RuntimeDirectoryMode": "0700",
    "RuntimeDirectoryPreserve": "restart",
}
REQUIRED_EXEC_FLAGS = ("--single-node", "--spawn-runtime", "--wal-fdatasync", "--data-dir", "--rt-cgroup-parent", "--runtime-socket", "--kubeconfig")
FORBIDDEN_EXEC_FLAGS = ("--ephemeral", "--fake-runtime", "--allow-volatile-wal", "--bootstrap-token", "--no-controllers", "--no-proxy")


def validate_unit_text(text: str) -> list[str]:
    """Problems with a unit (empty = acceptable dogfood unit)."""
    problems = []
    if not text.startswith(UNIT_MARKER):
        problems.append("missing rk-dogfood marker on line 1")
    units = parse_unit(text)
    svc = units.get("Service", {})
    for key, want in REQUIRED_SERVICE_KEYS.items():
        got = svc.get(key, [])
        if got != [want]:
            problems.append(f"[Service] {key}={want} required (got {got})")
    execs = svc.get("ExecStart", [])
    if len(execs) != 1:
        problems.append(f"exactly one ExecStart required (got {len(execs)})")
    toks = shlex.split(execs[0]) if execs else []
    if len(toks) < 3 or not toks[0].endswith("/rustkube") or toks[1:3] != ["server", "--single-node"]:
        problems.append(f"ExecStart must run '<install-dir>/rustkube server --single-node' (got {toks[:3]})")
    for flag in REQUIRED_EXEC_FLAGS:
        if flag not in toks:
            problems.append(f"ExecStart missing {flag}")
    for flag in FORBIDDEN_EXEC_FLAGS:
        if any(t == flag or t.startswith(flag + "=") for t in toks):
            problems.append(f"ExecStart must not use {flag} (dogfood is durable, full-featured, no secrets on argv)")
    if "--runtime-socket" in toks:
        idx = toks.index("--runtime-socket")
        sock = toks[idx + 1] if idx + 1 < len(toks) else ""
        if sock != f"/run/{RUNTIME_DIR_NAME}/rt.sock":
            problems.append(f"--runtime-socket must be /run/{RUNTIME_DIR_NAME}/rt.sock (the 0700 RuntimeDirectory), got {sock!r}")
    if units.get("Install", {}).get("WantedBy") != ["multi-user.target"]:
        problems.append("[Install] WantedBy=multi-user.target required")
    return problems


def unit_is_ours(text: str) -> bool:
    return text.startswith(UNIT_MARKER)  # GUARD:unit-marker


# ---------------------------------------------------------------------------
# systemd helpers
# ---------------------------------------------------------------------------

SHOW_PROPS = ("LoadState", "ActiveState", "SubState", "Result", "MainPID", "NRestarts", "UnitFileState", "ExecMainStartTimestamp")


def parse_show(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def systemctl_show(runner: Runner, unit: str = UNIT_NAME) -> dict[str, str]:
    p = runner.run(["systemctl", "show", unit, "--no-pager", "--property=" + ",".join(SHOW_PROPS)])
    check(p.returncode == 0, f"systemctl show {unit} failed: {p.stderr.strip()}")
    return parse_show(p.stdout)


def systemctl(runner: Runner, *args: str, timeout: float = 180.0) -> None:
    p = runner.run(["systemctl", *args], timeout=timeout)
    check(p.returncode == 0, f"systemctl {' '.join(args)} failed (rc={p.returncode}): {p.stderr.strip()}")


def journal_tail(runner: Runner, lines: int = 60) -> str:
    p = runner.run(["journalctl", "-u", UNIT_NAME, "-n", str(lines), "--no-pager", "-o", "cat"])
    return p.stdout[-6000:] if p.returncode == 0 else ""


def active_conflicts(runner: Runner) -> list[str]:
    """Other Kubernetes distributions/kubelets active on this host."""
    found = []
    for unit in CONFLICTING_UNITS:
        p = runner.run(["systemctl", "is-active", "--quiet", unit])
        if p.returncode == 0:
            found.append(unit)
    return found


# ---------------------------------------------------------------------------
# Host inspection (cgroups, mounts, disk, memory)
# ---------------------------------------------------------------------------


def _unescape_mount(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def parse_mountinfo(text: str) -> list[dict[str, str]]:
    mounts = []
    for line in text.splitlines():
        parts = line.split(" ")
        try:
            sep = parts.index("-", 6)
        except ValueError:
            continue
        if sep + 2 >= len(parts):
            continue
        mounts.append({
            "mountpoint": _unescape_mount(parts[4]),
            "fstype": parts[sep + 1],
            "source": _unescape_mount(parts[sep + 2]),
        })
    return mounts


def mounts_beneath(mounts: list[dict[str, str]], prefixes: Iterable[pathlib.Path]) -> list[str]:
    """Mountpoints strictly beneath any prefix (the prefix itself may be a mount)."""
    out = []
    for m in mounts:
        mp = m["mountpoint"]
        for pre in prefixes:
            p = str(pre).rstrip("/")
            if mp.startswith(p + "/"):
                out.append(mp)
                break
    return sorted(set(out))


def read_mounts(ctx: Ctx) -> list[dict[str, str]]:
    try:
        return parse_mountinfo(ctx.mountinfo.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


def classify_cgroups(parent: pathlib.Path, main_pid: int, active: bool) -> dict[str, Any]:
    """Owned `rk-managed-<pid>-<nonce>` subtrees: the live one vs stale leaks."""
    try:
        names = sorted(p.name for p in parent.iterdir() if p.is_dir() and p.name.startswith(OWNED_CGROUP_PREFIX))
    except OSError:
        names = []
    live, stale = [], []
    for n in names:
        pid_part = n[len(OWNED_CGROUP_PREFIX):].split("-", 1)[0]
        if active and main_pid > 0 and pid_part == str(main_pid):
            live.append(n)
        else:
            stale.append(n)
    return {"parent": str(parent), "parent_exists": parent.is_dir(), "live": live, "stale": stale}


def dir_usage(path: pathlib.Path) -> dict[str, int]:
    """Allocated bytes + file count beneath `path` (never follows symlinks or crosses mounts)."""
    total = files = 0
    try:
        root_dev = path.lstat().st_dev
    except OSError:
        return {"bytes": 0, "files": 0}
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        keep = []
        for d in dirnames:
            try:
                if os.lstat(os.path.join(dirpath, d)).st_dev == root_dev:
                    keep.append(d)
            except OSError:
                pass
        dirnames[:] = keep
        for f in filenames:
            try:
                st = os.lstat(os.path.join(dirpath, f))
            except OSError:
                continue
            files += 1
            total += getattr(st, "st_blocks", 0) * 512 or st.st_size
    return {"bytes": total, "files": files}


def disk_report(ctx: Ctx) -> dict[str, Any]:
    out: dict[str, Any] = {"data_dir": str(ctx.data_dir), "exists": ctx.data_dir.is_dir()}
    if not out["exists"]:
        return out
    try:
        du = shutil.disk_usage(ctx.data_dir)
        out["fs"] = {"total": du.total, "used": du.used, "free": du.free, "used_pct": round(100.0 * du.used / du.total, 2) if du.total else 0.0}
    except OSError:
        out["fs"] = None
    out["data"] = dir_usage(ctx.data_dir)
    out["wal"] = dir_usage(ctx.wal_dir) if ctx.wal_dir.is_dir() else {"bytes": 0, "files": 0}
    return out


def process_rss_kib(proc_root: pathlib.Path, pid: int) -> int | None:
    if pid <= 0:
        return None
    try:
        for line in (proc_root / str(pid) / "status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def nft_table_present(runner: Runner) -> bool | None:
    p = runner.run(["nft", "list", "table", *PROXY_NFT_TABLE])
    if p.returncode == 127:
        return None
    return p.returncode == 0


# ---------------------------------------------------------------------------
# /metrics + workload summaries
# ---------------------------------------------------------------------------

METRIC_SAMPLE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(\S+)")
METRICS_OF_INTEREST = ("process_resident_memory_bytes", "process_open_fds", "apiserver_request_total", "go_goroutines")


def summarize_metrics(text: str) -> dict[str, Any]:
    families = set()
    samples = 0
    selected: dict[str, float] = {}
    prefixes: dict[str, int] = {}
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            parts = line.split()
            if len(parts) >= 3:
                families.add(parts[2])
            continue
        if not line or line.startswith("#"):
            continue
        m = METRIC_SAMPLE_RE.match(line)
        if not m:
            continue
        try:
            value = float(m.group(3))
        except ValueError:
            continue
        samples += 1
        name = m.group(1)
        prefixes[name.split("_", 1)[0]] = prefixes.get(name.split("_", 1)[0], 0) + 1
        if name in METRICS_OF_INTEREST:
            selected[name] = selected.get(name, 0.0) + value
    return {"families": len(families), "samples": samples, "selected": selected, "by_prefix": dict(sorted(prefixes.items()))}


def condition(obj: dict[str, Any], ctype: str) -> str:
    for c in (obj.get("status") or {}).get("conditions") or []:
        if c.get("type") == ctype:
            return str(c.get("status", ""))
    return ""


def node_summary(nodes: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for n in nodes.get("items") or []:
        info = (n.get("status") or {}).get("nodeInfo") or {}
        out.append({
            "name": n["metadata"]["name"],
            "ready": condition(n, "Ready") == "True",
            "kubeletVersion": info.get("kubeletVersion"),
            "containerRuntimeVersion": info.get("containerRuntimeVersion"),
        })
    return out


def pod_ready(pod: dict[str, Any]) -> bool:
    return (pod.get("status") or {}).get("phase") == "Running" and condition(pod, "Ready") == "True"


def pod_restarts(pod: dict[str, Any]) -> int:
    return sum(int(cs.get("restartCount", 0)) for cs in (pod.get("status") or {}).get("containerStatuses") or [])


def pod_summary(pods: dict[str, Any]) -> dict[str, Any]:
    phases: dict[str, int] = {}
    not_ready, crashloop = [], []
    restarts = 0
    for p in pods.get("items") or []:
        md = p.get("metadata") or {}
        key = f"{md.get('namespace')}/{md.get('name')}"
        phase = (p.get("status") or {}).get("phase", "Unknown")
        phases[phase] = phases.get(phase, 0) + 1
        restarts += pod_restarts(p)
        if phase != "Succeeded" and not pod_ready(p):
            not_ready.append(key)
        for cs in (p.get("status") or {}).get("containerStatuses") or []:
            if ((cs.get("state") or {}).get("waiting") or {}).get("reason") == "CrashLoopBackOff":
                crashloop.append(key)
    return {"total": len(pods.get("items") or []), "phases": phases, "not_ready": sorted(not_ready), "crashloop": sorted(set(crashloop)), "restarts": restarts}


def deployment_ready(d: dict[str, Any]) -> bool:
    spec = (d.get("spec") or {}).get("replicas", 1)
    st = d.get("status") or {}
    md = d.get("metadata") or {}
    return (
        st.get("observedGeneration", 0) >= md.get("generation", 0)
        and st.get("readyReplicas", 0) == spec
        and st.get("updatedReplicas", 0) == spec
        and st.get("availableReplicas", 0) == spec
    )


def deployment_summary(deps: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for d in deps.get("items") or []:
        md = d["metadata"]
        out.append({
            "name": f"{md.get('namespace')}/{md.get('name')}",
            "replicas": (d.get("spec") or {}).get("replicas", 1),
            "ready": (d.get("status") or {}).get("readyReplicas", 0),
            "ok": deployment_ready(d),
        })
    return out


# ---------------------------------------------------------------------------
# Workload manifests
# ---------------------------------------------------------------------------


def _labels(app: str) -> dict[str, str]:
    return {"app.kubernetes.io/name": app, "app.kubernetes.io/part-of": "rk-dogfood", "app.kubernetes.io/managed-by": MANAGED_BY}


def render_corefile(cluster_domain: str) -> str:
    return (
        ".:53 {\n    errors\n    health {\n        lameduck 5s\n    }\n    ready\n"
        f"    kubernetes {cluster_domain} in-addr.arpa ip6.arpa {{\n"
        "        pods insecure\n        fallthrough in-addr.arpa ip6.arpa\n        ttl 30\n    }\n"
        "    prometheus :9153\n    forward . /etc/resolv.conf {\n        max_concurrent 1000\n    }\n"
        "    cache 30\n    loop\n    reload\n    loadbalance\n}\n"
    )


def coredns_manifests(image: str, cluster_dns: str, cluster_domain: str) -> list[dict[str, Any]]:
    """Upstream CoreDNS add-on (RBAC, Corefile, Deployment, kube-dns Service), unmodified image."""
    labels = {"k8s-app": "kube-dns", "app.kubernetes.io/managed-by": MANAGED_BY}
    return [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "coredns", "namespace": "kube-system", "labels": labels}},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": "system:coredns", "labels": labels},
            "rules": [
                {"apiGroups": [""], "resources": ["endpoints", "services", "pods", "namespaces"], "verbs": ["list", "watch"]},
                {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": ["list", "watch"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": {"name": "system:coredns", "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:coredns"},
            "subjects": [{"kind": "ServiceAccount", "name": "coredns", "namespace": "kube-system"}],
        },
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "coredns", "namespace": "kube-system", "labels": labels}, "data": {"Corefile": render_corefile(cluster_domain)}},
        {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "coredns", "namespace": "kube-system", "labels": labels},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"k8s-app": "kube-dns"}},
                "template": {
                    "metadata": {"labels": {"k8s-app": "kube-dns"}},
                    "spec": {
                        "serviceAccountName": "coredns",
                        "dnsPolicy": "Default",
                        "priorityClassName": "system-cluster-critical",
                        "securityContext": {"runAsUser": 65532, "runAsGroup": 65532, "runAsNonRoot": True},
                        "containers": [{
                            "name": "coredns",
                            "image": image,
                            "imagePullPolicy": "IfNotPresent",
                            "args": ["-conf", "/etc/coredns/Corefile"],
                            "ports": [
                                {"containerPort": 53, "name": "dns", "protocol": "UDP"},
                                {"containerPort": 53, "name": "dns-tcp", "protocol": "TCP"},
                                {"containerPort": 9153, "name": "metrics", "protocol": "TCP"},
                            ],
                            "resources": {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"memory": "170Mi"}},
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
                                "readOnlyRootFilesystem": True,
                            },
                            "livenessProbe": {"httpGet": {"path": "/health", "port": 8080}, "initialDelaySeconds": 5, "periodSeconds": 10, "failureThreshold": 5},
                            "readinessProbe": {"httpGet": {"path": "/ready", "port": 8181}, "periodSeconds": 2},
                            "volumeMounts": [{"name": "config-volume", "mountPath": "/etc/coredns", "readOnly": True}],
                        }],
                        "volumes": [{"name": "config-volume", "configMap": {"name": "coredns", "items": [{"key": "Corefile", "path": "Corefile"}]}}],
                    },
                },
            },
        },
        {
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "kube-dns", "namespace": "kube-system", "labels": labels},
            "spec": {
                "selector": {"k8s-app": "kube-dns"},
                "clusterIP": cluster_dns,
                "ports": [
                    {"name": "dns", "port": 53, "protocol": "UDP", "targetPort": 53},
                    {"name": "dns-tcp", "port": 53, "protocol": "TCP", "targetPort": 53},
                    {"name": "metrics", "port": 9153, "protocol": "TCP", "targetPort": 9153},
                ],
            },
        },
    ]


@dataclass
class WorkloadSpec:
    namespace: str
    replicas: int
    workload_image: str
    client_image: str
    message: str
    secret_token: str
    durability_objects: int


def workload_manifests(w: WorkloadSpec) -> list[dict[str, Any]]:
    ns = w.namespace
    mounts = [
        {"name": "config", "mountPath": "/etc/rk-dogfood/config", "readOnly": True},
        {"name": "secret", "mountPath": "/etc/rk-dogfood/secret", "readOnly": True},
    ]
    volumes = [
        {"name": "config", "configMap": {"name": "web-config"}},
        {"name": "secret", "secret": {"secretName": "web-secret", "defaultMode": 0o400}},
    ]
    objs: list[dict[str, Any]] = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": _labels("namespace")}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "web-config", "namespace": ns, "labels": _labels("web")}, "data": {"message": w.message}},
        {
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
            "metadata": {"name": "web-secret", "namespace": ns, "labels": _labels("web")},
            "data": {"token": base64.b64encode(w.secret_token.encode()).decode()},
        },
        {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": ns, "labels": _labels("web")},
            "spec": {
                "replicas": w.replicas,
                "selector": {"matchLabels": {"app.kubernetes.io/name": "web"}},
                "template": {
                    "metadata": {"labels": _labels("web")},
                    "spec": {
                        "terminationGracePeriodSeconds": 5,
                        "containers": [{
                            "name": "netexec",
                            "image": w.workload_image,
                            "imagePullPolicy": "IfNotPresent",
                            "args": ["netexec", "--http-port=8080"],
                            "ports": [{"containerPort": 8080, "name": "http"}],
                            "env": [{"name": "MESSAGE", "valueFrom": {"configMapKeyRef": {"name": "web-config", "key": "message"}}}],
                            "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"memory": "64Mi"}},
                            "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 2, "failureThreshold": 3},
                            "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "initialDelaySeconds": 3, "periodSeconds": 5, "failureThreshold": 3},
                            "volumeMounts": mounts,
                        }],
                        "volumes": volumes,
                    },
                },
            },
        },
        {
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "web", "namespace": ns, "labels": _labels("web")},
            "spec": {"type": "ClusterIP", "selector": {"app.kubernetes.io/name": "web"}, "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}]},
        },
        {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "probe", "namespace": ns, "labels": _labels("probe")},
            "spec": {
                "terminationGracePeriodSeconds": 2,
                "containers": [{
                    "name": "probe",
                    "image": w.client_image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["sh", "-c", f"echo {PROBE_MARKER}; while true; do sleep 3600; done"],
                    "volumeMounts": mounts,
                }],
                "volumes": volumes,
            },
        },
    ]
    for i in range(w.durability_objects):
        objs.append({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": f"ack-{i:04d}", "namespace": ns, "labels": _labels("durability")},
            "data": {"seq": str(i), "digest": hashlib.sha256(f"{ns}/{i}".encode()).hexdigest()},
        })
    return objs


def liveness_pod(ns: str, image: str) -> dict[str, Any]:
    """Pod whose exec liveness probe fails once `/tmp/healthy` is removed."""
    probe = {"exec": {"command": ["cat", "/tmp/healthy"]}, "periodSeconds": 2, "failureThreshold": 2, "initialDelaySeconds": 1}
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "liveness", "namespace": ns, "labels": _labels("liveness")},
        "spec": {
            "terminationGracePeriodSeconds": 1,
            "restartPolicy": "Always",
            "containers": [{
                "name": "liveness",
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["sh", "-c", f"touch /tmp/healthy; echo {LIVENESS_MARKER}; while true; do sleep 3600; done"],
                "livenessProbe": probe,
                "readinessProbe": dict(probe, failureThreshold=1),
            }],
        },
    }


# ---------------------------------------------------------------------------
# Restart-survival snapshots
# ---------------------------------------------------------------------------


def _digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


def fingerprint(obj: dict[str, Any]) -> dict[str, Any]:
    """Identity + content of one object that must survive a restart unchanged."""
    md = obj.get("metadata") or {}
    kind = obj.get("kind", "")
    fp: dict[str, Any] = {"uid": md.get("uid", "")}
    if kind in ("ConfigMap", "Secret"):
        fp["data"] = _digest(obj.get("data") or {})
    elif kind == "Service":
        spec = obj.get("spec") or {}
        fp["clusterIP"] = spec.get("clusterIP", "")
        fp["ports"] = _digest(spec.get("ports") or [])
    elif kind == "Deployment":
        fp["generation"] = md.get("generation", 0)
        fp["replicas"] = (obj.get("spec") or {}).get("replicas", 1)
        fp["template"] = _digest(((obj.get("spec") or {}).get("template") or {}).get("spec") or {})
    elif kind == "Pod":
        fp["node"] = (obj.get("spec") or {}).get("nodeName", "")
    return fp


def snapshot_items(items: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    snap = {}
    for obj in items:
        md = obj.get("metadata") or {}
        snap[f"{obj.get('kind')}/{md.get('namespace', '')}/{md.get('name')}"] = fingerprint(obj)
    return snap


def take_snapshot(kube: Kube, ns: str) -> dict[str, dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for kind in ("configmaps", "secrets", "services", "deployments", "pods"):
        lst = kube.json("get", kind, "-n", ns)
        items += [dict(i, kind=lst_kind(kind)) for i in lst.get("items") or []]
    for kind, name in (("deployments", "coredns"), ("services", "kube-dns"), ("configmaps", "coredns")):
        obj = kube.json("get", kind, "-n", "kube-system", name)
        items.append(dict(obj, kind=lst_kind(kind)))
    svc = kube.json("get", "services", "-n", "default", "kubernetes")
    items.append(dict(svc, kind="Service"))
    # The liveness pod is restarted on purpose; its container state is excluded.
    return {k: v for k, v in snapshot_items(items).items() if not k.startswith("Pod/") or "/liveness" not in k}


def lst_kind(resource: str) -> str:
    return {"configmaps": "ConfigMap", "secrets": "Secret", "services": "Service", "deployments": "Deployment", "pods": "Pod"}[resource]


def compare_snapshots(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> list[str]:
    """Objects that did not survive a restart intact (empty = all survived)."""
    problems = []
    for key, fp in sorted(before.items()):
        got = after.get(key)
        if got is None:
            problems.append(f"{key}: missing after restart")
            continue
        if got.get("uid") != fp.get("uid"):  # GUARD:snapshot-uid
            problems.append(f"{key}: uid changed {fp.get('uid')} -> {got.get('uid')} (object was recreated)")
        for field_name, val in fp.items():
            if field_name != "uid" and got.get(field_name) != val:
                problems.append(f"{key}: {field_name} changed {val!r} -> {got.get(field_name)!r}")
    for key in sorted(set(after) - set(before)):
        if key.startswith("Pod/"):
            problems.append(f"{key}: new pod appeared after restart (workload pod was replaced)")
    return problems


def restart_observed(mode: str, before: dict[str, str], after: dict[str, str]) -> bool:
    """True once systemd shows a NEW main process that is active (and, for
    `sigkill`, that the restart came from `Restart=on-failure`)."""
    if after.get("ActiveState") != "active" or after.get("SubState") != "running":
        return False
    pid0, pid1 = before.get("MainPID", "0"), after.get("MainPID", "0")
    if pid1 in ("", "0") or pid1 == pid0:
        return False
    if mode == "sigkill":
        try:
            return int(after.get("NRestarts", "0")) > int(before.get("NRestarts", "0"))
        except ValueError:
            return False
    return True


# ---------------------------------------------------------------------------
# In-pod checks (pure parsers)
# ---------------------------------------------------------------------------


def parse_nslookup(out: str) -> list[str]:
    """IPv4 answers of busybox `nslookup` (the server's own address excluded)."""
    ips: list[str] = []
    seen_name = False
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Name:"):
            seen_name = True
            continue
        if seen_name and s.startswith("Address"):
            val = s.split(":", 1)[1].strip() if ":" in s else ""
            tok = val.split()[0] if val.split() else ""
            if IPV4_RE.match(tok) and tok not in ips:
                ips.append(tok)
    return ips


def parse_resolv_conf(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"nameserver": [], "search": [], "options": []}
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] in out:
            out[parts[0]] += parts[1:]
    return out


def parse_http_loop(out: str) -> tuple[list[str], int]:
    """(hostnames answered, error count) of the probe's wget loop output."""
    names, errors = [], 0
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        if s == "__ERR__":
            errors += 1
        else:
            names.append(s)
    return names, errors


def evaluate_lb(names: list[str], errors: int, pods: list[str], replicas: int) -> list[str]:
    problems = []
    if errors:
        problems.append(f"{errors} Service HTTP request(s) failed")
    foreign = sorted(set(names) - set(pods))
    if foreign:
        problems.append(f"Service answered from unknown backends {foreign}")
    need = min(2, replicas)
    if len(set(names) & set(pods)) < need:
        problems.append(f"Service reached {len(set(names))} distinct backend(s), need >= {need}")
    return problems


# ---------------------------------------------------------------------------
# deploy
# ---------------------------------------------------------------------------


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pin_file(text: str) -> dict[str, str]:
    """`sha256sum` format: `<64-hex>  <name>` per line (path prefix ignored)."""
    pins = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = SHA256_LINE_RE.match(line)
        if not m:
            raise UsageError(f"malformed --pin-file line: {line!r}")
        pins[os.path.basename(m.group(2))] = m.group(1)
    return pins


def verify_source_binaries(bin_dir: pathlib.Path, pins: dict[str, str] | None) -> dict[str, str]:
    """sha256 of every required binary; with pins, every one must match."""
    digests = {}
    for name in REQUIRED_BINS:
        p = bin_dir / name
        check(p.is_file() and not p.is_symlink(), f"missing binary {p}")
        check(os.access(p, os.X_OK), f"binary {p} is not executable")
        digests[name] = sha256_file(p)
    if pins is not None:
        for name in REQUIRED_BINS:
            refuse(pins.get(name) == digests[name], f"{name} sha256 {digests[name]} does not match --pin-file ({pins.get(name)})")
    return digests


def safe_dir(path: pathlib.Path, mode: int) -> None:
    """Create `path` (root-owned) or check an existing one is a real, non-group/world-writable dir."""
    if not path.exists():
        path.mkdir(parents=True, mode=mode)
        os.chmod(path, mode)
    refuse(not path.is_symlink() and path.is_dir(), f"{path} must be a real directory (not a symlink)")
    st = path.stat()
    refuse(st.st_mode & 0o022 == 0, f"{path} is group/world-writable ({oct(st.st_mode & 0o777)})")


def atomic_write(path: pathlib.Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.rk-dogfood-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, data)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def install_binaries(bin_dir: pathlib.Path, install_dir: pathlib.Path, digests: dict[str, str]) -> dict[str, str]:
    safe_dir(install_dir, 0o755)
    for name in REQUIRED_BINS:
        atomic_write(install_dir / name, (bin_dir / name).read_bytes(), 0o755)
        check(sha256_file(install_dir / name) == digests[name], f"installed {name} digest mismatch")
    manifest = {"binaries": digests, "installed_by": MANAGED_BY}
    atomic_write(install_dir / MANIFEST_FILE, (json.dumps(manifest, indent=2) + "\n").encode(), 0o644)
    return digests


def cni_conflist(pod_cidr: str, ipam_dir: str) -> dict[str, Any]:
    subnet, gw = first_pod_subnet(pod_cidr)
    return {
        "cniVersion": "1.0.0",
        "name": CNI_NET_NAME,
        "plugins": [{
            "type": "ptp",
            "ipMasq": True,
            "ipam": {"type": "host-local", "dataDir": ipam_dir, "ranges": [[{"subnet": subnet, "gateway": gw}]], "routes": [{"dst": "0.0.0.0/0"}]},
        }],
    }


def ensure_cni(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    conf_dir = ctx.cni_conf_dir
    existing = sorted(p.name for p in conf_dir.glob("*.conf*")) if conf_dir.is_dir() else []
    ours = conf_dir / CNI_CONF_FILE
    out: dict[str, Any] = {"conf_dir": str(conf_dir), "existing": existing}
    if args.write_cni_config:
        foreign = [n for n in existing if n != CNI_CONF_FILE]
        refuse(not foreign, f"--write-cni-config: {conf_dir} already has CNI configs {foreign}; not overriding them")
        for plugin in REQUIRED_CNI_PLUGINS:
            check((pathlib.Path(args.cni_bin_dir) / plugin).is_file(), f"CNI plugin {plugin} missing in {args.cni_bin_dir}")
        safe_dir(conf_dir, 0o755)
        conf = cni_conflist(args.pod_cidr, str(ctx.data_dir / "cni-ipam"))
        atomic_write(ours, (json.dumps(conf, indent=2) + "\n").encode(), 0o644)
        out["written"] = str(ours)
    else:
        check(bool(existing), f"no CNI config in {conf_dir}; pass --write-cni-config to generate a ptp/host-local one")
    return out


def ensure_ip_forward(ctx: Ctx, args: argparse.Namespace, ip_forward_path: pathlib.Path) -> dict[str, Any]:
    try:
        cur = ip_forward_path.read_text(encoding="utf-8").strip()
    except OSError:
        cur = ""
    if cur == "1":
        return {"ip_forward": "1", "changed": False}
    check(args.enable_ip_forward, "net.ipv4.ip_forward is not 1 (pods cannot reach ClusterIPs); pass --enable-ip-forward to persist it")
    safe_dir(ctx.sysctl_dir, 0o755)
    atomic_write(ctx.sysctl_dir / SYSCTL_FILE, f"{SYSCTL_MARKER}\nnet.ipv4.ip_forward = 1\n".encode(), 0o644)
    ip_forward_path.write_text("1\n", encoding="utf-8")
    return {"ip_forward": "1", "changed": True, "persisted": str(ctx.sysctl_dir / SYSCTL_FILE)}


def unit_config_from_args(ctx: Ctx, args: argparse.Namespace) -> UnitConfig:
    net = validate_network(args.pod_cidr, args.service_cidr, args.cluster_dns, args.node_ip)
    if not DNS1123_SUBDOMAIN_RE.match(args.cluster_domain):
        raise UsageError(f"invalid --cluster-domain {args.cluster_domain!r}")
    for name in ("bind_addr", "advertise_host", "metrics_bind_addr", "node_ip"):
        val = getattr(args, name)
        if val:
            validate_token("--" + name.replace("_", "-"), val)
    regs = tuple(validate_token("--insecure-registry", r) for r in args.insecure_registry or [])
    return UnitConfig(
        install_dir=str(ctx.install_dir),
        data_dir=str(ctx.data_dir),
        kubeconfig=str(ctx.kubeconfig),
        rt_cgroup_parent=str(ctx.rt_cgroup_parent),
        node_name=ctx.node_name,
        bind_addr=args.bind_addr,
        pod_cidr=net["pod_cidr"],
        service_cidr=net["service_cidr"],
        cluster_dns=net["cluster_dns"],
        cluster_domain=args.cluster_domain,
        cni_conf_dir=str(ctx.cni_conf_dir),
        cni_bin_dir=validate_abs_path("--cni-bin-dir", args.cni_bin_dir),
        node_ip=args.node_ip,
        advertise_host=args.advertise_host,
        metrics_bind_addr=args.metrics_bind_addr,
        insecure_registries=regs,
    )


def wait_ready(ctx: Ctx, timeout: float) -> dict[str, Any]:
    """Wait for `/readyz` == 200 ("ok") and Node Ready=True; fail fast if the unit dies."""
    kube = ctx.kube()
    t0 = _clock()

    def readyz() -> bool:
        show = systemctl_show(ctx.runner)
        if show.get("ActiveState") == "failed":
            raise FatalVerificationError(f"{UNIT_NAME} failed during startup:\n{journal_tail(ctx.runner)}")
        if not ctx.kubeconfig.is_file():
            return False
        ok, body = kube.raw("/readyz")
        return ok and body.strip() == "ok"

    wait_until("/readyz == 200", timeout, 1.0, readyz)
    t_ready = _clock() - t0

    def node_ready() -> bool:
        node = kube.json("get", "node", ctx.node_name)
        return condition(node, "Ready") == "True"

    wait_until(f"Node {ctx.node_name} Ready=True", timeout, 1.0, node_ready)
    return {"readyz_s": round(t_ready, 2), "node_ready_s": round(_clock() - t0, 2)}


def cmd_deploy(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    """Install pinned binaries + hardened unit; start; wait /readyz + Node Ready."""
    require_root()
    rep = ctx.report
    unit_cfg = unit_config_from_args(ctx, args)
    check((ctx.cgroup_root / "cgroup.controllers").is_file(), f"cgroup v2 not mounted at {ctx.cgroup_root}")

    conflicts = active_conflicts(ctx.runner)
    if conflicts:
        refuse(args.allow_coexist, f"other Kubernetes units are active: {conflicts}; stop them first (or --allow-coexist)")  # GUARD:coexist
    rep["conflicting_units"] = conflicts

    existing = ctx.unit_path.read_text(encoding="utf-8") if ctx.unit_path.exists() else None
    if existing is not None:
        refuse(unit_is_ours(existing), f"{ctx.unit_path} exists and was not generated by rk-dogfood; refusing to overwrite")

    pins = parse_pin_file(pathlib.Path(args.pin_file).read_text(encoding="utf-8")) if args.pin_file else None
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    digests = verify_source_binaries(bin_dir, pins)
    rep["binaries"] = {"pinned": pins is not None, "sha256": digests}

    unit_text = render_unit(unit_cfg)
    problems = validate_unit_text(unit_text)
    check(not problems, f"generated unit failed validation: {problems}")

    if ctx.data_dir.exists():
        refuse(not ctx.data_dir.is_symlink() and ctx.data_dir.is_dir(), f"--data-dir {ctx.data_dir} must be a real directory")
    else:
        ctx.data_dir.mkdir(parents=True, mode=0o700)
    install_binaries(bin_dir, ctx.install_dir, digests)
    rep["install_dir"] = str(ctx.install_dir)
    rep["cni"] = ensure_cni(ctx, args)
    rep["sysctl"] = ensure_ip_forward(ctx, args, pathlib.Path(args.ip_forward_path))

    safe_dir(ctx.unit_dir, 0o755)
    atomic_write(ctx.unit_path, unit_text.encode(), 0o644)
    rep["unit"] = {"path": str(ctx.unit_path), "sha256": hashlib.sha256(unit_text.encode()).hexdigest(), "changed": existing != unit_text}
    va = ctx.runner.run(["systemd-analyze", "verify", str(ctx.unit_path)])
    rep["unit"]["systemd_analyze"] = {"rc": va.returncode, "output": (va.stdout + va.stderr).strip()[-1500:]}

    systemctl(ctx.runner, "daemon-reload")
    systemctl(ctx.runner, "enable", UNIT_NAME)
    systemctl(ctx.runner, "restart", UNIT_NAME)
    log(f"started {UNIT_NAME}; waiting for /readyz and Node Ready")
    rep["ready"] = wait_ready(ctx, args.ready_timeout)
    rep["identity"] = ensure_rustkube_cluster(ctx.kube(), ctx.node_name)
    show = systemctl_show(ctx.runner)
    rep["systemd"] = show
    rep["server_rss_kib"] = process_rss_kib(ctx.proc_root, int(show.get("MainPID", "0") or 0))
    return rep


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------


def collect_status(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    rep = ctx.report
    problems: list[str] = []
    show = systemctl_show(ctx.runner)
    rep["systemd"] = show
    active = show.get("ActiveState") == "active"
    main_pid = int(show.get("MainPID", "0") or 0)
    if not active:
        problems.append(f"{UNIT_NAME} is {show.get('ActiveState')}/{show.get('SubState')}")
    rep["cgroups"] = classify_cgroups(ctx.rt_cgroup_parent, main_pid, active)
    if rep["cgroups"]["stale"]:
        problems.append(f"stale owned cgroups (leak): {rep['cgroups']['stale']}")
    if active and not rep["cgroups"]["live"]:
        problems.append("no live rk-managed cgroup for the running server")
    leaked = mounts_beneath(read_mounts(ctx), (ctx.data_dir, ctx.runtime_dir))
    rep["mounts"] = {"beneath_data_or_runtime": len(leaked), "leaked": [] if active else leaked}
    if not active and leaked:
        problems.append(f"{len(leaked)} mount(s) left beneath data/runtime dirs while stopped")
    rss = process_rss_kib(ctx.proc_root, main_pid) if active else None
    rep["memory"] = {"server_rss_kib": rss}
    if args.max_idle_rss_mib and rss is not None and rss > args.max_idle_rss_mib * 1024:
        problems.append(f"server RSS {rss} KiB exceeds --max-idle-rss-mib {args.max_idle_rss_mib}")
    rep["disk"] = disk_report(ctx)
    if active:
        kube = ctx.kube()
        rep["identity"] = ensure_rustkube_cluster(kube, ctx.node_name)
        ok, body = kube.raw("/readyz")
        rep["readyz"] = {"ok": ok and body.strip() == "ok", "body": body.strip()[-300:]}
        if not rep["readyz"]["ok"]:
            problems.append("/readyz is not 200")
        okm, metrics = kube.raw("/metrics")
        rep["metrics"] = summarize_metrics(metrics) if okm else {"error": metrics.strip()[-300:]}
        if not okm:
            problems.append("/metrics scrape failed")
        rep["nodes"] = node_summary(kube.json("get", "nodes"))
        if not all(n["ready"] for n in rep["nodes"]):
            problems.append("Node not Ready")
        rep["pods"] = pod_summary(kube.json("get", "pods", "-A"))
        if rep["pods"]["crashloop"]:
            problems.append(f"CrashLoopBackOff pods: {rep['pods']['crashloop']}")
        if rep["pods"]["not_ready"]:
            problems.append(f"pods not Ready: {rep['pods']['not_ready']}")
        rep["deployments"] = deployment_summary(kube.json("get", "deployments", "-A"))
        bad = [d["name"] for d in rep["deployments"] if not d["ok"]]
        if bad:
            problems.append(f"deployments not fully ready: {bad}")
    rep["problems"] = problems
    rep["healthy"] = not problems
    return rep


def cmd_status(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    """Structured health snapshot. Exit 1 when `healthy` is false."""
    require_root()
    rep = collect_status(ctx, args)
    check(rep["healthy"], "unhealthy: " + "; ".join(rep["problems"]))
    return rep


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------


def server_rss(ctx: Ctx) -> int | None:
    show = systemctl_show(ctx.runner)
    return process_rss_kib(ctx.proc_root, int(show.get("MainPID", "0") or 0))


def ensure_coredns(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    kube = ctx.kube()
    p = kube.run("get", "service", "-n", "kube-system", "kube-dns", "-o", "json")
    if p.returncode == 0:
        svc = json.loads(p.stdout)
        ip = (svc.get("spec") or {}).get("clusterIP")
        check(ip == args.cluster_dns, f"existing kube-dns ClusterIP {ip} != --cluster-dns {args.cluster_dns}")
        if ((svc.get("metadata") or {}).get("labels") or {}).get("app.kubernetes.io/managed-by") != MANAGED_BY:
            log("kube-dns already exists (not managed by rk-dogfood); reusing it unchanged")
            return {"managed": False, "clusterIP": ip}
    kube.apply(coredns_manifests(args.coredns_image, args.cluster_dns, args.cluster_domain))
    return {"managed": True, "clusterIP": args.cluster_dns, "image": args.coredns_image}


def wait_workloads(ctx: Ctx, ns: str, replicas: int, timeout: float) -> list[str]:
    """Wait for CoreDNS + web Deployment, endpoints, and the probe pod; return web pod names."""
    kube = ctx.kube()
    wait_until("CoreDNS Deployment ready", timeout, 2.0, lambda: deployment_ready(kube.json("get", "deployment", "-n", "kube-system", "coredns")))
    wait_until("web Deployment ready", timeout, 2.0, lambda: deployment_ready(kube.json("get", "deployment", "-n", ns, "web")))
    wait_until("probe pod Ready", timeout, 2.0, lambda: pod_ready(kube.json("get", "pod", "-n", ns, "probe")))

    def web_pods() -> list[str]:
        pods = kube.json("get", "pods", "-n", ns, "-l", "app.kubernetes.io/name=web")
        live = [p for p in pods.get("items") or [] if not (p.get("metadata") or {}).get("deletionTimestamp")]
        names = sorted(p["metadata"]["name"] for p in live if pod_ready(p))
        return names if len(names) == replicas and len(live) == replicas else []

    names = wait_until(f"{replicas} Ready web pods", timeout, 2.0, web_pods)

    def endpoints_ready() -> bool:
        sl = kube.json("get", "endpointslices", "-n", ns, "-l", "kubernetes.io/service-name=web")
        ready = sum(
            1 for s in sl.get("items") or [] for e in s.get("endpoints") or []
            if (e.get("conditions") or {}).get("ready") is not False
        )
        return ready == replicas

    wait_until("web Service EndpointSlice has all replicas", timeout, 2.0, endpoints_ready)
    return names


def functional_checks(ctx: Ctx, args: argparse.Namespace, w: WorkloadSpec, web_pods: list[str]) -> dict[str, Any]:
    """DNS, Service load-balancing, ConfigMap/Secret mounts, env, and logs."""
    kube = ctx.kube()
    ns = w.namespace
    dom = args.cluster_domain
    res: dict[str, Any] = {}

    rc = kube.exec(ns, "probe", "probe", ["cat", "/etc/resolv.conf"])
    check(rc.returncode == 0, f"read probe resolv.conf failed: {rc.stderr.strip()}")
    rcp = parse_resolv_conf(rc.stdout)
    check(rcp["nameserver"][:1] == [args.cluster_dns], f"probe resolv.conf nameserver {rcp['nameserver']} != [{args.cluster_dns}]")
    check(f"{ns}.svc.{dom}" in rcp["search"], f"probe resolv.conf search {rcp['search']} lacks {ns}.svc.{dom}")
    res["resolv_conf"] = rcp

    web_ip = kube.json("get", "service", "-n", ns, "web")["spec"]["clusterIP"]
    k8s_ip = kube.json("get", "service", "-n", "default", "kubernetes")["spec"]["clusterIP"]
    dns: dict[str, Any] = {}
    for fqdn, want in ((f"web.{ns}.svc.{dom}", web_ip), (f"kubernetes.default.svc.{dom}", k8s_ip)):
        def lookup(fqdn: str = fqdn, want: str = want) -> list[str]:
            p = kube.exec(ns, "probe", "probe", ["nslookup", fqdn, args.cluster_dns])
            ips = parse_nslookup(p.stdout)
            return ips if want in ips else []
        dns[fqdn] = wait_until(f"DNS {fqdn} -> {want}", args.check_timeout, 2.0, lookup)
    res["dns"] = dns

    n = args.http_requests
    loop = (
        f"i=0; while [ $i -lt {n} ]; do "
        f"wget -qO- -T 5 http://web.{ns}.svc.{dom}/hostname || echo __ERR__; echo; i=$((i+1)); done"
    )
    hp = kube.exec(ns, "probe", "probe", ["sh", "-c", loop], timeout=30 + 6 * n)
    names, errors = parse_http_loop(hp.stdout)
    lb_problems = evaluate_lb(names, errors, web_pods, w.replicas)
    check(not lb_problems, "Service load-balancing: " + "; ".join(lb_problems))
    res["service_http"] = {"requests": n, "errors": errors, "distinct_backends": sorted(set(names))}

    want_token_digest = hashlib.sha256(w.secret_token.encode()).hexdigest()
    mounts = {}
    for pod, ctr in [("probe", "probe")] + [(p, "netexec") for p in web_pods]:
        cm = kube.exec(ns, pod, ctr, ["cat", "/etc/rk-dogfood/config/message"])
        check(cm.returncode == 0 and cm.stdout == w.message, f"{pod}: ConfigMap mount content mismatch")
        sec = kube.exec(ns, pod, ctr, ["cat", "/etc/rk-dogfood/secret/token"])
        got = hashlib.sha256(sec.stdout.encode()).hexdigest()
        check(sec.returncode == 0 and got == want_token_digest, f"{pod}: Secret mount content mismatch (value not logged)")
        mounts[pod] = "ok"
    for pod in web_pods:
        env = kube.exec(ns, pod, "netexec", ["sh", "-c", 'printf %s "$MESSAGE"'])
        check(env.returncode == 0 and env.stdout == w.message, f"{pod}: MESSAGE env from ConfigMap mismatch")
    res["mounts"] = mounts

    probe_logs = kube.logs(ns, "probe", "probe")
    check(PROBE_MARKER in probe_logs, "kubectl logs probe lacks its startup marker")
    web_logs = {p: kube.logs(ns, p, "netexec") for p in web_pods}
    check(all("8080" in t for t in web_logs.values()), "kubectl logs of a web pod lacks the netexec startup line")
    cd_pods = kube.json("get", "pods", "-n", "kube-system", "-l", "k8s-app=kube-dns")
    cd_names = [p["metadata"]["name"] for p in cd_pods.get("items") or [] if pod_ready(p)]
    check(bool(cd_names), "no Ready CoreDNS pod")
    cd_logs = kube.logs("kube-system", cd_names[0], "coredns")
    check("CoreDNS-" in cd_logs, "CoreDNS logs lack its version banner")
    res["logs"] = {"probe": "ok", "web": len(web_logs), "coredns": cd_names[0]}
    return res


def liveness_check(ctx: Ctx, ns: str, image: str, timeout: float) -> dict[str, Any]:
    """Break the exec liveness probe and require a kubelet container restart."""
    kube = ctx.kube()
    kube.run("delete", "pod", "-n", ns, "liveness", "--ignore-not-found", "--wait=true", timeout=120)
    kube.apply([liveness_pod(ns, image)])
    wait_until("liveness pod Ready", timeout, 2.0, lambda: pod_ready(kube.json("get", "pod", "-n", ns, "liveness")))
    r0 = pod_restarts(kube.json("get", "pod", "-n", ns, "liveness"))
    p = kube.exec(ns, "liveness", "liveness", ["rm", "-f", "/tmp/healthy"])
    check(p.returncode == 0, f"could not break liveness probe: {p.stderr.strip()}")

    def restarted() -> bool:
        pod = kube.json("get", "pod", "-n", ns, "liveness")
        return pod_restarts(pod) > r0 and pod_ready(pod)

    wait_until("liveness-triggered container restart", timeout, 2.0, restarted)
    logs = kube.logs(ns, "liveness", "liveness")
    check(LIVENESS_MARKER in logs, "restarted liveness container did not log its marker")
    return {"restarts_before": r0, "restarted": True}


def restart_service(ctx: Ctx, mode: str, timeout: float) -> dict[str, Any]:
    before = systemctl_show(ctx.runner)
    check(before.get("ActiveState") == "active", f"{UNIT_NAME} not active before {mode}")
    if mode == "restart":
        systemctl(ctx.runner, "restart", UNIT_NAME)
    else:
        systemctl(ctx.runner, "kill", "--kill-who=main", "--signal=SIGKILL", UNIT_NAME)

    def back() -> dict[str, str] | None:
        cur = systemctl_show(ctx.runner)
        if cur.get("ActiveState") == "failed":
            raise FatalVerificationError(f"{UNIT_NAME} not back after {mode}: unit is failed (Restart=on-failure did not restart it)\n{journal_tail(ctx.runner)}")
        return cur if restart_observed(mode, before, cur) else None

    after = wait_until(f"{UNIT_NAME} back after {mode}", timeout, 1.0, back)
    ready = wait_ready(ctx, timeout)
    return {"mode": mode, "main_pid": [before.get("MainPID"), after.get("MainPID")], "n_restarts": [before.get("NRestarts"), after.get("NRestarts")], "ready": ready}


def cmd_verify(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    """Real workloads + restart survival. Refuses non-RustKube clusters."""
    require_root()
    rep = ctx.report
    ns = validate_namespace(args.namespace)
    for flag, img in (("--coredns-image", args.coredns_image), ("--workload-image", args.workload_image), ("--client-image", args.client_image)):
        validate_image(flag, img)
    check(args.replicas >= 2, "--replicas must be >= 2 (multi-replica Deployment)")
    modes = [m for m in args.restart_modes.split(",") if m] if not args.skip_restart else []
    for m in modes:
        if m not in RESTART_MODES:
            raise UsageError(f"unknown restart mode {m!r} (allowed: {','.join(RESTART_MODES)})")

    show = systemctl_show(ctx.runner)
    refuse(show.get("LoadState") == "loaded" and ctx.unit_path.is_file() and unit_is_ours(ctx.unit_path.read_text(encoding="utf-8")),
           f"{UNIT_NAME} is not an rk-dogfood unit; run `dogfood.py deploy` first")
    check(show.get("ActiveState") == "active", f"{UNIT_NAME} is not active")
    kube = ctx.kube()
    rep["identity"] = ensure_rustkube_cluster(kube, ctx.node_name)  # GUARD:verify-identity

    w = WorkloadSpec(
        namespace=ns, replicas=args.replicas, workload_image=args.workload_image, client_image=args.client_image,
        message=f"rk-dogfood {secrets.token_hex(4)}", secret_token=secrets.token_urlsafe(24), durability_objects=args.durability_objects,
    )
    existing_ns = kube.run("get", "namespace", ns, "-o", "json")
    if existing_ns.returncode == 0:
        labels = (json.loads(existing_ns.stdout).get("metadata") or {}).get("labels") or {}
        refuse(labels.get("app.kubernetes.io/managed-by") == MANAGED_BY, f"namespace {ns} exists and is not managed by rk-dogfood")

    pods_before = pod_summary(kube.json("get", "pods", "-A"))["total"]
    rss_before = server_rss(ctx)
    rep["coredns"] = ensure_coredns(ctx, args)
    # A re-run rotates the ConfigMap/Secret contents: recreate the probe pod and
    # roll the web pods so their env + mounts reflect this run's values.
    web_existed = kube.run("get", "deployment", "-n", ns, "web", "-o", "name").returncode == 0
    kube.run("delete", "pod", "-n", ns, "probe", "--ignore-not-found", "--wait=true", timeout=120)
    kube.apply(workload_manifests(w))
    if web_existed:
        kube.ok("rollout", "restart", "-n", ns, "deployment/web")
    web_pods = wait_workloads(ctx, ns, w.replicas, args.ready_timeout)
    rep["workloads"] = {"namespace": ns, "replicas": w.replicas, "web_pods": web_pods, "secret_sha256_prefix": hashlib.sha256(w.secret_token.encode()).hexdigest()[:12]}
    rep["liveness"] = liveness_check(ctx, ns, w.client_image, args.ready_timeout)
    rep["functional"] = functional_checks(ctx, args, w, web_pods)

    pods_after = pod_summary(kube.json("get", "pods", "-A"))["total"]
    rss_after = server_rss(ctx)
    mem: dict[str, Any] = {"rss_before_kib": rss_before, "rss_after_kib": rss_after, "pods_before": pods_before, "pods_after": pods_after}
    if rss_before is not None and rss_after is not None and pods_after > pods_before:
        mem["per_pod_kib"] = round((rss_after - rss_before) / (pods_after - pods_before), 1)
    rep["memory"] = mem
    if args.enforce_memory_gates:
        check(rss_before is not None and rss_before <= args.max_idle_rss_mib * 1024, f"idle RSS {rss_before} KiB > {args.max_idle_rss_mib} MiB")
        check(mem.get("per_pod_kib") is not None, "per-pod RSS not measurable: no pods were added (workloads already present; run `verify --cleanup` first)")
        check(mem["per_pod_kib"] < args.max_per_pod_kib, f"per-pod RSS {mem['per_pod_kib']} KiB >= {args.max_per_pod_kib} KiB")

    survival = []
    for mode in modes:
        before = take_snapshot(kube, ns)
        log(f"restart survival: {mode} ({len(before)} objects snapshotted)")
        info = restart_service(ctx, mode, args.ready_timeout)
        web_after = wait_workloads(ctx, ns, w.replicas, args.ready_timeout)
        after = take_snapshot(kube, ns)
        diff = compare_snapshots(before, after)
        check(not diff, f"objects did not survive {mode}: {diff[:20]}")
        info["objects"] = len(before)
        info["functional"] = functional_checks(ctx, args, w, web_after)
        survival.append(info)
    rep["restart_survival"] = survival

    if args.cleanup:
        kube.ok("delete", "namespace", ns, "--wait=true", timeout=300)
        rep["cleanup"] = f"namespace {ns} deleted"
    return rep


# ---------------------------------------------------------------------------
# teardown
# ---------------------------------------------------------------------------


def rustkube_data_markers(data_dir: pathlib.Path) -> list[str]:
    return [m for m in ("store", "admin.kubeconfig", "kubelet", "logs") if (data_dir / m).exists()]


def purge_refusals(ctx: Ctx, active: bool, mounts: list[str]) -> list[str]:
    """Reasons `--purge-data` must NOT remove the data dir (empty = safe)."""
    reasons = []
    d = str(ctx.data_dir)
    if is_protected_path(d):
        reasons.append(f"{d} is a protected system path")
    if ctx.data_dir.is_symlink():
        reasons.append(f"{d} is a symlink")
    if active:
        reasons.append(f"{UNIT_NAME} is still active")
    if mounts:  # GUARD:purge-mounts
        reasons.append(f"{len(mounts)} mount(s) still beneath {d}: {mounts[:5]}")
    if ctx.data_dir.is_dir() and not rustkube_data_markers(ctx.data_dir):
        reasons.append(f"{d} has no RustKube markers (store/, admin.kubeconfig, kubelet/, logs/)")
    return reasons


def purge_data_dir(ctx: Ctx, mounts_all: list[dict[str, str]]) -> str:
    is_mountpoint = any(m["mountpoint"] == str(ctx.data_dir) for m in mounts_all)
    for child in ctx.data_dir.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    if is_mountpoint:
        return "contents removed (data dir is a mount point; kept)"
    ctx.data_dir.rmdir()
    return "removed"


def remove_binaries(install_dir: pathlib.Path) -> dict[str, Any]:
    mf = install_dir / MANIFEST_FILE
    if not mf.is_file():
        return {"removed": [], "note": "no rk-dogfood manifest; binaries left untouched"}
    manifest = json.loads(mf.read_text(encoding="utf-8"))
    removed, kept = [], []
    for name, digest in (manifest.get("binaries") or {}).items():
        p = install_dir / name
        if name in REQUIRED_BINS and p.is_file() and not p.is_symlink() and sha256_file(p) == digest:
            p.unlink()
            removed.append(name)
        else:
            kept.append(name)
    mf.unlink()
    try:
        install_dir.rmdir()
    except OSError:
        pass
    return {"removed": removed, "kept_modified_or_missing": kept}


def cmd_teardown(ctx: Ctx, args: argparse.Namespace) -> dict[str, Any]:
    """Stop + remove the unit; prove cgroups/mounts/nft gone; purge ONLY with --purge-data."""
    require_root()
    rep = ctx.report
    problems: list[str] = []
    if ctx.unit_path.exists():
        refuse(unit_is_ours(ctx.unit_path.read_text(encoding="utf-8")), f"{ctx.unit_path} was not generated by rk-dogfood; refusing to remove it")
        systemctl(ctx.runner, "stop", UNIT_NAME, timeout=args.stop_timeout)
        wait_until(f"{UNIT_NAME} inactive", args.stop_timeout, 1.0, lambda: systemctl_show(ctx.runner).get("ActiveState") in ("inactive", "failed"))
        ctx.runner.run(["systemctl", "disable", UNIT_NAME])
        ctx.unit_path.unlink()
        systemctl(ctx.runner, "daemon-reload")
        ctx.runner.run(["systemctl", "reset-failed", UNIT_NAME])
        rep["unit"] = "stopped, disabled, removed"
    else:
        rep["unit"] = "absent"
    show = systemctl_show(ctx.runner)
    active = show.get("ActiveState") in ("active", "activating", "deactivating", "reloading")
    rep["systemd"] = show
    if active:
        problems.append(f"{UNIT_NAME} still {show.get('ActiveState')}")

    cg = classify_cgroups(ctx.rt_cgroup_parent, 0, False)
    rep["cgroups"] = cg
    if cg["stale"]:
        problems.append(f"owned cgroups left behind: {cg['stale']}")
    elif cg["parent_exists"]:
        try:
            ctx.rt_cgroup_parent.rmdir()  # non-recursive: only an empty parent
            rep["cgroups"]["parent_removed"] = True
        except OSError as exc:
            rep["cgroups"]["parent_removed"] = f"kept: {exc.strerror}"
    mounts_all = read_mounts(ctx)
    leaked = mounts_beneath(mounts_all, (ctx.data_dir, ctx.runtime_dir))
    rep["mounts"] = {"leaked": leaked}
    if leaked:
        problems.append(f"{len(leaked)} mount(s) left beneath data/runtime dirs")
    nft = nft_table_present(ctx.runner)
    rep["nft_proxy_table"] = "unknown (nft missing)" if nft is None else ("present" if nft else "absent")
    if nft:
        problems.append("nftables table inet rustkube_proxy still present")

    sysctl = ctx.sysctl_dir / SYSCTL_FILE
    if sysctl.is_file() and sysctl.read_text(encoding="utf-8").startswith(SYSCTL_MARKER):
        sysctl.unlink()
        rep["sysctl"] = "drop-in removed (runtime ip_forward left as is)"
    cni = ctx.cni_conf_dir / CNI_CONF_FILE
    if cni.is_file():
        try:
            if json.loads(cni.read_text(encoding="utf-8")).get("name") == CNI_NET_NAME:
                cni.unlink()
                rep["cni"] = "rk-dogfood conflist removed"
        except json.JSONDecodeError:
            rep["cni"] = "conflist not JSON; left untouched"

    if args.remove_binaries:
        rep["binaries"] = remove_binaries(ctx.install_dir)

    if not args.purge_data:  # GUARD:purge-flag
        rep["data_dir"] = {"path": str(ctx.data_dir), "action": "kept (pass --purge-data to remove)"}
    else:
        refuse(not problems, "refusing --purge-data: teardown left state behind: " + "; ".join(problems))  # GUARD:purge-unclean
        mounts_under = mounts_beneath(mounts_all, (ctx.data_dir,))
        reasons = purge_refusals(ctx, active, mounts_under)
        refuse(not reasons, "refusing --purge-data: " + "; ".join(reasons))
        action = purge_data_dir(ctx, mounts_all) if ctx.data_dir.exists() else "absent"
        rep["data_dir"] = {"path": str(ctx.data_dir), "action": action}
    rep["problems"] = problems
    rep["clean"] = not problems
    check(not problems, "teardown left state behind: " + "; ".join(problems))
    return rep


# ---------------------------------------------------------------------------
# Remote (SSH) orchestration: exclusive 0700 stage + ONE sudo process
# ---------------------------------------------------------------------------

LOCAL_ONLY_DESTS = frozenset({
    "ssh_host", "ssh_config", "node_local", "stage_parent", "keep_stage", "remote_timeout", "report_out", "command", "help", "self_test",
})


def remote_stage_script(parent: str) -> str:
    """Shell snippet run as the SSH user: create an exclusive 0700 `mktemp -d`
    stage under `parent` (a real, user-owned, not group/world-writable dir)
    and print its path. Nobody else can swap the files `sudo` then runs."""
    q = shlex.quote(parent.rstrip("/"))
    return (
        "set -eu; umask 077; "
        f"p={q}; "
        'mkdir -p -m 0700 -- "$p"; '
        'if [ -L "$p" ] || [ ! -d "$p" ]; then echo "stage parent is not a real directory" >&2; exit 3; fi; '
        'if [ "$(stat -c %u -- "$p")" != "$(id -u)" ]; then echo "stage parent not owned by $(id -un)" >&2; exit 3; fi; '
        'm=$(stat -c %a -- "$p"); if [ $(( 0$m & 022 )) -ne 0 ]; then echo "stage parent is group/world-writable ($m)" >&2; exit 3; fi; '
        f'd=$(mktemp -d -- "$p/{STAGE_PREFIX}XXXXXXXXXX"); chmod 0700 -- "$d"; '
        'mkdir -m 0700 -- "$d/bin"; printf "%s\\n" "$d"'
    )


def validate_stage_dir(stage: str, parent: str) -> str:
    parent = parent.rstrip("/")
    stage = stage.strip().rstrip("/")
    prefix = f"{parent}/{STAGE_PREFIX}"
    if not stage.startswith(prefix) or "/" in stage[len(parent) + 1:] or ".." in stage:
        raise RefusedError(f"unexpected stage dir {stage!r} (want {prefix}*)")
    validate_token("stage dir", stage)
    return stage


def forward_argv(sub: argparse.ArgumentParser, args: argparse.Namespace, overrides: dict[str, str]) -> list[str]:
    """Rebuild the node-local argv of a subcommand from parsed args (SSH options dropped)."""
    out: list[str] = []
    for act in sub._actions:  # noqa: SLF001 - argparse has no public action iterator
        if not act.option_strings or act.dest in LOCAL_ONLY_DESTS:
            continue
        val = overrides.get(act.dest, getattr(args, act.dest, None))
        opt = act.option_strings[-1]
        if isinstance(act, argparse._StoreTrueAction):  # noqa: SLF001
            if val:
                out.append(opt)
        elif isinstance(act, argparse._AppendAction):  # noqa: SLF001
            for v in val or []:
                out.append(f"{opt}={v}")
        elif val is not None and val != "":
            out.append(f"{opt}={val}")
    return out


def ssh_base(args: argparse.Namespace) -> list[str]:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    if args.ssh_config:
        cmd += ["-F", args.ssh_config]
    return cmd + ["--", validate_ssh_host(args.ssh_host)]


def scp_base(args: argparse.Namespace) -> list[str]:
    cmd = ["scp", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    if args.ssh_config:
        cmd += ["-F", args.ssh_config]
    return cmd


def run_remote(args: argparse.Namespace, sub: argparse.ArgumentParser, runner: Runner) -> dict[str, Any]:
    host = validate_ssh_host(args.ssh_host)
    parent = validate_abs_path("--stage-parent", args.stage_parent)
    ssh = ssh_base(args)
    files = [str(pathlib.Path(__file__).resolve())]
    bins: list[str] = []
    overrides: dict[str, str] = {}
    if args.command == "deploy":
        bin_dir = pathlib.Path(args.bin_dir).resolve()
        pins = parse_pin_file(pathlib.Path(args.pin_file).read_text(encoding="utf-8")) if args.pin_file else None
        verify_source_binaries(bin_dir, pins)  # fail fast before copying anything
        bins = [str(bin_dir / b) for b in REQUIRED_BINS]
        if args.pin_file:
            bins.append(str(pathlib.Path(args.pin_file).resolve()))
    stage = ""
    try:
        p = runner.run([*ssh, remote_stage_script(parent)])
        check(p.returncode == 0, f"remote staging failed: {p.stderr.strip()}")
        stage = validate_stage_dir(p.stdout, parent)
        log(f"staged into exclusive 0700 {host}:{stage}")
        p = runner.run([*scp_base(args), *files, f"{host}:{stage}/"], timeout=300)
        check(p.returncode == 0, f"scp harness failed: {p.stderr.strip()}")
        if bins:
            p = runner.run([*scp_base(args), *bins, f"{host}:{stage}/bin/"], timeout=900)
            check(p.returncode == 0, f"scp binaries failed: {p.stderr.strip()}")
            overrides["bin_dir"] = f"{stage}/bin"
            if args.pin_file:  # local path: the staged copy is what the node verifies against
                overrides["pin_file"] = f"{stage}/bin/{pathlib.Path(args.pin_file).name}"
        remote = ["sudo", "-n", "python3", f"{stage}/dogfood.py", args.command, "--node-local", *forward_argv(sub, args, overrides)]
        p = runner.run([*ssh, " ".join(shlex.quote(x) for x in remote)], timeout=args.remote_timeout)
        sys.stderr.write(p.stderr)
        try:
            report = json.loads(p.stdout)
        except json.JSONDecodeError:
            report = {"ok": False, "error": f"remote produced no JSON (rc={p.returncode})", "stdout_tail": p.stdout[-2000:]}
        report["remote_rc"] = p.returncode
        return report
    finally:
        if stage and not args.keep_stage:
            runner.run([*ssh, f"sudo -n rm -rf -- {shlex.quote(stage)}"])


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

EPILOG = """\
runbook (dedicated test node, root via --node-local or sudo via --ssh-host):
  1. deploy    --bin-dir <release-build-dir> [--pin-file SHA256SUMS] \\
               --node-ip <node-ip> --write-cni-config --enable-ip-forward
  2. verify    (CoreDNS + multi-replica Deployment + Service + probes + DNS +
               restart/SIGKILL survival)
  3. status    on a timer during the 14-day soak (exit 1 = unhealthy);
               add --max-idle-rss-mib 90 for the Phase-1 memory gate
  4. teardown  (keeps data); teardown --purge-data only when data is unwanted
rollback: teardown, then deploy --bin-dir <previous-build> (data dir reused),
          or re-enable the node's previous Kubernetes unit.
exit codes: 0 ok, 1 check failed, 2 usage, 3 refused for safety.
"""


def add_common(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("target")
    g.add_argument("--node-local", action="store_true", help="run on this node as root")
    g.add_argument("--ssh-host", default="", help="run on this SSH host (alias/target; never hardcoded)")
    g.add_argument("--ssh-config", default="", help="ssh -F config file")
    g.add_argument("--stage-parent", default=DEFAULTS["stage_parent"], help="remote parent of the exclusive 0700 stage dir")
    g.add_argument("--keep-stage", action="store_true", help="keep the remote stage dir (debugging)")
    g.add_argument("--remote-timeout", type=float, default=3600.0, help="seconds for the remote sudo process")
    g.add_argument("--report-out", default="", help="also write the JSON report to this local path")
    g = p.add_argument_group("node layout")
    g.add_argument("--data-dir", default=DEFAULTS["data_dir"], help="RustKube data root (durable store, WAL, logs)")
    g.add_argument("--kubeconfig", default="", help="admin kubeconfig (default: <data-dir>/admin.kubeconfig)")
    g.add_argument("--install-dir", default=DEFAULTS["install_dir"], help="where pinned rustkube* binaries are installed")
    g.add_argument("--unit-dir", default=DEFAULTS["unit_dir"], help="systemd unit directory")
    g.add_argument("--rt-cgroup-parent", default=DEFAULTS["rt_cgroup_parent"], help="cgroup v2 parent of the server-owned pod subtree")
    g.add_argument("--cgroup-root", default=DEFAULTS["cgroup_root"], help="cgroup v2 mount point")
    g.add_argument("--cni-conf-dir", default=DEFAULTS["cni_conf_dir"], help="CNI config dir")
    g.add_argument("--sysctl-dir", default=DEFAULTS["sysctl_dir"], help="sysctl.d drop-in dir")
    g.add_argument("--node-name", default=DEFAULTS["node_name"], help="Kubernetes Node name")
    g.add_argument("--kubectl", default="kubectl", help="kubectl binary on the node")
    g.add_argument("--run-root", default="/run", help=argparse.SUPPRESS)
    g.add_argument("--mountinfo", default="/proc/self/mountinfo", help=argparse.SUPPRESS)
    g.add_argument("--proc-root", default="/proc", help=argparse.SUPPRESS)


def add_network(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("cluster network")
    g.add_argument("--pod-cidr", default=DEFAULTS["pod_cidr"])
    g.add_argument("--service-cidr", default=DEFAULTS["service_cidr"])
    g.add_argument("--cluster-dns", default=DEFAULTS["cluster_dns"], help="kube-dns ClusterIP (inside --service-cidr)")
    g.add_argument("--cluster-domain", default=DEFAULTS["cluster_domain"])


def build_parser() -> tuple[argparse.ArgumentParser, dict[str, argparse.ArgumentParser]]:
    fmt = argparse.RawDescriptionHelpFormatter
    p = argparse.ArgumentParser(
        prog="dogfood.py",
        description="Phase-1 exit `single-node-dogfood`: deploy, verify, monitor and tear down a durable systemd-managed RustKube single node.",
        epilog=EPILOG,
        formatter_class=fmt,
    )
    p.add_argument("--self-test", action="store_true", help="run the offline unit suite (test_unit.py) and exit")
    sp = p.add_subparsers(dest="command", metavar="{deploy,verify,status,teardown}")
    subs: dict[str, argparse.ArgumentParser] = {}

    d = sp.add_parser("deploy", help="install pinned binaries + hardened unit, start, wait Ready", description=cmd_deploy.__doc__, formatter_class=fmt)
    add_common(d)
    add_network(d)
    g = d.add_argument_group("deploy")
    g.add_argument("--bin-dir", default="target/release", help="local dir with rustkube, rustkube-server-single, -anchor, -rt, -launch")
    g.add_argument("--pin-file", default="", help="sha256sum-format pins; every binary must match")
    g.add_argument("--bind-addr", default=DEFAULTS["bind_addr"], help="HTTPS API listen ADDR:PORT")
    g.add_argument("--advertise-host", default="", help="host written into admin.kubeconfig")
    g.add_argument("--metrics-bind-addr", default="", help="dedicated metrics ADDR:PORT (server default when empty)")
    g.add_argument("--node-ip", default="", help="Node InternalIP (server default when empty)")
    g.add_argument("--cni-bin-dir", default=DEFAULTS["cni_bin_dir"], help="CNI plugin dir")
    g.add_argument("--write-cni-config", action="store_true", help=f"write {CNI_CONF_FILE} (ptp + host-local) when no CNI config exists")
    g.add_argument("--insecure-registry", action="append", default=[], help="plain-HTTP registry HOST[:PORT] (repeatable)")
    g.add_argument("--enable-ip-forward", action="store_true", help="persist net.ipv4.ip_forward=1 via a sysctl.d drop-in")
    g.add_argument("--allow-coexist", action="store_true", help="deploy even if k3s/rke2/kubelet units are active")
    g.add_argument("--ready-timeout", type=float, default=300.0)
    g.add_argument("--ip-forward-path", default="/proc/sys/net/ipv4/ip_forward", help=argparse.SUPPRESS)
    subs["deploy"] = d

    v = sp.add_parser("verify", help="real workloads, DNS, probes, logs, restart survival", description=cmd_verify.__doc__, formatter_class=fmt)
    add_common(v)
    add_network(v)
    g = v.add_argument_group("verify")
    g.add_argument("--namespace", default=DEFAULTS["namespace"], help="workload namespace (never a system namespace)")
    g.add_argument("--replicas", type=int, default=3)
    g.add_argument("--coredns-image", default=DEFAULT_COREDNS_IMAGE)
    g.add_argument("--workload-image", default=DEFAULT_WORKLOAD_IMAGE)
    g.add_argument("--client-image", default=DEFAULT_CLIENT_IMAGE)
    g.add_argument("--restart-modes", default=",".join(RESTART_MODES), help="comma list of: restart (systemctl restart), sigkill (SIGKILL main + Restart=on-failure)")
    g.add_argument("--skip-restart", action="store_true")
    g.add_argument("--durability-objects", type=int, default=20, help="extra ConfigMaps that must survive every restart")
    g.add_argument("--http-requests", type=int, default=30)
    g.add_argument("--ready-timeout", type=float, default=300.0)
    g.add_argument("--check-timeout", type=float, default=60.0)
    g.add_argument("--cleanup", action="store_true", help="delete the rk-dogfood namespace afterwards (default: keep workloads running)")
    g.add_argument("--enforce-memory-gates", action="store_true")
    g.add_argument("--max-idle-rss-mib", type=float, default=90.0)
    g.add_argument("--max-per-pod-kib", type=float, default=1024.0)
    subs["verify"] = v

    s = sp.add_parser("status", help="structured JSON health snapshot", description=cmd_status.__doc__, formatter_class=fmt)
    add_common(s)
    s.add_argument("--max-idle-rss-mib", type=float, default=0.0, help="fail when server RSS exceeds this (0 = report only)")
    subs["status"] = s

    t = sp.add_parser("teardown", help="stop + remove unit; data kept unless --purge-data", description=cmd_teardown.__doc__, formatter_class=fmt)
    add_common(t)
    t.add_argument("--purge-data", action="store_true", help="ALSO delete --data-dir (refused for system paths, foreign dirs, live mounts)")
    t.add_argument("--remove-binaries", action="store_true", help="remove installed binaries whose sha256 matches the deploy manifest")
    t.add_argument("--stop-timeout", type=float, default=180.0)
    subs["teardown"] = t
    return p, subs


COMMANDS: dict[str, Callable[[Ctx, argparse.Namespace], dict[str, Any]]] = {
    "deploy": cmd_deploy,
    "verify": cmd_verify,
    "status": cmd_status,
    "teardown": cmd_teardown,
}


def run_self_test() -> int:
    import unittest  # noqa: PLC0415

    if str(HARNESS_DIR) not in sys.path:
        sys.path.insert(0, str(HARNESS_DIR))
    suite = unittest.defaultTestLoader.loadTestsFromName("test_unit")
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if res.wasSuccessful() else 1


def emit(report: dict[str, Any], out_path: str) -> None:
    text = json.dumps(report, indent=2, sort_keys=True)
    if out_path:
        pathlib.Path(out_path).write_text(text + "\n", encoding="utf-8")
    print(text)


def main(argv: list[str] | None = None, runner: Runner | None = None) -> int:
    parser, subs = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    if args.self_test:
        return run_self_test()
    if not args.command:
        parser.print_help(sys.stderr)
        return 2
    runner = runner or Runner()
    report: dict[str, Any] = {"command": args.command, "ok": False}
    try:
        if bool(args.node_local) == bool(args.ssh_host):
            raise UsageError("pass exactly one of --node-local or --ssh-host")
        ctx = ctx_from_args(args, runner)  # validates every path/name flag locally too
        if args.ssh_host:
            report = run_remote(args, subs[args.command], runner)
            emit(report, args.report_out)
            return 0 if report.get("remote_rc") == 0 else int(report.get("remote_rc") or 1)
        ctx.report = report
        COMMANDS[args.command](ctx, args)
        report["ok"] = True
        emit(report, args.report_out)
        return 0
    except UsageError as exc:
        log(f"usage: {exc}")
        report["error"] = {"kind": "usage", "message": str(exc)}
        emit(report, args.report_out)
        return 2
    except RefusedError as exc:
        log(f"REFUSED: {exc}")
        report["error"] = {"kind": "refused", "message": str(exc)}
        emit(report, args.report_out)
        return 3
    except VerificationError as exc:
        log(f"FAIL: {exc}")
        report["error"] = {"kind": "failed", "message": str(exc)}
        emit(report, args.report_out)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
