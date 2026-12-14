#!/usr/bin/env python3
"""F-087 same-venue K3s / RustKube capture: pure helpers + VM-side subcommands.

The cutover gate `test-bench-vs-k3s-baseline` (../run.sh, ../compare_baseline.py) compares RustKube against a
K3s baseline. That baseline must come from the SAME gboat venue as RustKube, never from homelab numbers: every
run is one fresh privileged gboat VM of the same type, K3s v1.37.2+k3s1 and the RC-verified RustKube binaries
run the identical workload, and every node is captured by tools/baseline-harness/measure.py (schema_version 1)
with identical flags. Modes, venue and measure.py flags: run-venue.sh header. Usage, exit codes and the
compare_baseline inputs: orchestrate.sh header.

Runs as root ON the gboat VM (called by run-venue.sh); the pure helpers are unit-tested offline
(test_venue.py, run by ../run.sh --self-test). Every check is an explicit `if ... raise VenueError`, never
`assert`, so the behaviour is identical under `python3 -O` / `-OO`. Anything that cannot be measured fails
closed: no value is guessed.

Workload (`pods`, `workload`), identical on both systems: PODS pause pods (registry.k8s.io/pause:3.10) per node,
bound with spec.nodeName, plus a paced HTTPS client per node apiserver: RATE cycles/s, each cycle a ConfigMap
create, get, label-selected list and delete (2 writes + 2 reads), at a fixed rate with no catch-up bursts. The
run fails if a node drops below 90 % of the rate or above 1 % failed operations. compare_baseline needs
equivalent observed write throughput on both sides, within 10 %.

three-node-measurement.json (`rustkube.three-node-measurement/v2`; `idle-probe`, `three-node-file`,
`validate-three-node`) is written by BOTH 3-node modes, with `target` rustkube or k3s. The idle probe runs
identically in three-k3s and three-rustkube: after the workload stops and SETTLE seconds pass, over IDLE_WINDOW
seconds, with the PODS pause pods still running. Each file records the venue facts (VENUE_KEYS: vm_type,
cpu_model, vcpus, kernel, ...), the workload parameters, the scope and the bpftool used. Sources:
  * Scope (F-095 ruling 2026-12-09; SCOPE_DOC, scope_role and the comment above them): only control-plane
    processes count, like for like: the RustKube voter `rustkube-server-single server` PLUS the out-of-process
    `rustkube agent` (K3s runs its kubelet in-process) vs the `k3s server` process only. Roles are matched on
    comm and argv; exactly one process per role per node is required, otherwise the run fails.
  * pss_mib: measure.py by_role.control_plane.pss_bytes, from exact smaps_rollup.
  * idle_wakeups_per_s: schedstat nr_wakeups summed over every task of the scope processes. The window is
    retried if a task exits; the run fails after 3 tries. `wakeup_breakdown` splits it per process and thread.
  * sched_yield: an `strace -c -f` count over a separate window. strace writes no summary when there were zero
    calls, so 0 is accepted only when every task showed strace as its TracerPid.
  * bpf_maps_mib (F-095 ruling 2: "not measured" is never written). run-venue.sh looks for a bpftool whose
    `bpftool version` really runs, in this order: a) on PATH or in /usr/lib/linux-tools*/, then after
    `apt-get install linux-tools-$(uname -r)`, then linux-tools-gcp; b) the pinned static release
    libbpf/bpftool v7.8.1, its tarball sha256 taken from the release's published .sha256sum asset (a mismatch
    fails the run); c) none. bpftool.json records source, version and sha256. Method c always runs as well, as
    a cross-check: it sums `memlock:` over every bpf-map fd in /proc/<pid>/fdinfo of the scope pids, plus the
    maps pinned under /sys/fs/bpf (host and the node's view), opened with raw bpf(BPF_OBJ_GET); an unreadable
    pinned memlock fails the run. With bpftool (maps owned by the scope pids, or pinned) the value is the
    larger of the two, without bpftool it is method c. A config that loads no maps yields a measured 0, and
    nodes[].bpf.method says so. If both fail, the probe fails.

The rc2 gate (F-095) compares the two files: `package_rc.py three-node --measurement <rk>
--baseline-measurement <k3s>` refuses a pair from a different venue (vm_type, cpu_model, vcpus, kernel) or with
different pods, settle or window. For every node pair, matched by sorted node name, RustKube idle wakeups/s must
be <= K3s's. The ADR-024 `< 6/s` goal is reported (adr_goal_6_per_s_met) but does not block.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import glob
import hashlib
import http.client
import importlib.util
import json
import math
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[1]
MIB = 1024 * 1024
MODES = ("single-k3s", "single-rustkube", "three-k3s", "three-rustkube")
K3S_VERSION_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\+k3s[0-9]+$")
# Informational A/B env for the rustkube-server-single unit (e.g. MALLOC_ARENA_MAX=2); never gate evidence.
SERVER_ENV_RE = re.compile(r"[A-Z_][A-Z0-9_]{0,63}=[A-Za-z0-9._:/,-]{0,256}")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DURATION_RE = re.compile(r"^([0-9]+)(s|m|h)$")
RK_BINS = ("rustkube-server-single", "rustkube", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
CNI_URL = "https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz"
CNI_SHA256 = "58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
PAUSE_IMAGE = "registry.k8s.io/pause:3.10"
# F-095 ruling (2026-12-09) idle-probe SCOPE = the control-plane process(es) of each system, like for like:
#  * RustKube: the voter `rustkube-server-single server` (raft + apiserver + controllers) PLUS the `rustkube agent`.
#    In the 3-node venue the agent (kubelet role) runs out of process; K3s's server process runs its kubelet
#    in-process, so leaving the agent out would flatter RustKube. rustkube-rt, rustkube-anchor, rustkube-launch,
#    shims and pod processes are excluded.
#  * K3s: the `k3s server` process only (/proc comm "k3s-server" after its re-exec; measure.py
#    K3S_CONTROL_NAMES). containerd, containerd-shim* and pod processes are excluded.
# Roles come from /proc comm (15-char truncated: "rustkube-server") AND argv (subcommand), so a multicall
# `rustkube rt ...` or a renamed process never slips into the scope. Exactly one process per role per node.
RK_VOTER_COMM = "rustkube-server"
SCOPE_ROLES = {"rustkube": ("voter", "agent"), "k3s": ("server",)}
SCOPE_DOC = {
    "rustkube": ("rustkube-server-single server (voter: raft + apiserver + controllers) + rustkube agent (out-of-process "
                 "kubelet role); excludes rustkube-rt, rustkube-anchor, rustkube-launch, shims and pod processes"),
    "k3s": ("k3s server (apiserver + controllers + embedded etcd + in-process kubelet/agent); excludes containerd, "
            "containerd-shim* and pod processes"),
}
NSPAWN_CGROUP_RE = re.compile(r"/systemd-nspawn@([A-Za-z0-9_.-]+)\.service(?:/|$)")
# v2 (F-095): one file per system (target rustkube | k3s) from the same venue, carrying venue facts, the idle
# workload parameters, the scope, the per-process/thread wakeup breakdown and the BPF method per node.
THREE_NODE_SCHEMA = "rustkube.three-node-measurement/v2"
VENUE_KEYS = ("vm_type", "cpu_model", "vcpus", "kernel", "mem_total_bytes", "os", "arch", "dmi_product")
# Static bpftool fallback (F-095 ruling 2 b). The sha256 is of the release tarball and was taken from the
# release's own published checksum asset bpftool-v7.8.1-amd64.tar.gz.sha256sum (it equals the GitHub asset
# digest); fetched 2026-12-08. A mismatch at download time fails the run (never an unverified binary).
BPFTOOL_RELEASE = "v7.8.1"
BPFTOOL_URL = "https://github.com/libbpf/bpftool/releases/download/v7.8.1/bpftool-v7.8.1-amd64.tar.gz"
BPFTOOL_SHA256 = "112026bbdf48d0d00ccfc4926e59878d47943f97c197f959f110abe29c898ddc"
BPFTOOL_GLOBS = ("/usr/lib/linux-tools-*/bpftool", "/usr/lib/linux-tools*/*/bpftool")
BPFTOOL_VERSION_RE = re.compile(r"^bpftool v[0-9]")
BPF_MAP_LINK = "anon_inode:bpf-map"
MAX_DOWNLOAD = 512 * MIB


class VenueError(Exception):
    pass


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise VenueError(msg)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def duration_secs(spec: str) -> int:
    m = DURATION_RE.match(spec or "")
    need(m is not None, f"bad duration {spec!r} (want <N>s|m|h)")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


# --------------------------------------------------------------------------- parameters
def read_env(text: str) -> dict[str, str]:
    """params.env written by orchestrate.sh: KEY=VALUE lines (printf %q values, which are plain here)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        k, eq, v = line.partition("=")
        need(eq == "=" and re.fullmatch(r"[A-Z][A-Z0-9_]*", k) is not None, f"bad params line {line!r}")
        vals = shlex.split(v)
        need(len(vals) <= 1, f"bad params value for {k}")
        out[k] = vals[0] if vals else ""
    return out


def check_params(p: dict[str, str]) -> list[str]:
    """Usage errors of a run's parameters (identical workload for both systems is enforced upstream:
    orchestrate.sh writes the same keys for every mode)."""
    errs: list[str] = []

    def ival(key: str, lo: float, hi: float, conv: Any = int) -> None:
        try:
            v = conv(p.get(key, ""))
        except (TypeError, ValueError):
            errs.append(f"{key}={p.get(key)!r} is not a number")
            return
        if not (lo <= v <= hi) or (isinstance(v, float) and not math.isfinite(v)):
            errs.append(f"{key}={v} outside [{lo}, {hi}]")

    if p.get("MODE") not in MODES:
        errs.append(f"MODE={p.get('MODE')!r} not one of {', '.join(MODES)}")
    try:
        d = duration_secs(p.get("DURATION", ""))
        i = duration_secs(p.get("INTERVAL", ""))
        if d < 300 or d > 24 * 3600:
            errs.append(f"DURATION {d}s outside [300s, 24h]")
        if i < 5 or i * 4 > d:
            errs.append(f"INTERVAL {i}s must be >= 5s and give >= 4 samples in DURATION")
    except VenueError as exc:
        errs.append(str(exc))
    ival("PODS", 1, 100)
    ival("RATE", 0.5, 50.0, float)
    ival("WARMUP", 30, 600)
    ival("SETTLE", 10, 600)
    ival("IDLE_WINDOW", 30, 600)
    if not K3S_VERSION_RE.match(p.get("K3S_VERSION", "")):
        errs.append(f"K3S_VERSION={p.get('K3S_VERSION')!r} is not vX.Y.Z+k3sN")
    if not re.fullmatch(r"[a-z0-9-]{1,32}", p.get("VM_TYPE", "")):
        errs.append("VM_TYPE missing/invalid")
    if not HEX40.match(p.get("TOOLS_COMMIT", "")):
        errs.append("TOOLS_COMMIT must be the 40-hex commit the tools were archived from")
    env = p.get("SERVER_ENV", "")
    if env and not SERVER_ENV_RE.fullmatch(env):
        errs.append(f"SERVER_ENV {env!r} is not one KEY=VALUE (A-Z0-9_ key, plain value)")
    if env and not str(p.get("MODE", "")).endswith("-rustkube"):
        errs.append("SERVER_ENV is for RustKube modes only (informational A/B runs)")
    return errs


# --------------------------------------------------------------------------- downloads + checksums
def k3s_release_urls(version: str) -> tuple[str, str]:
    need(K3S_VERSION_RE.match(version) is not None, f"bad K3s version {version!r}")
    base = f"https://github.com/k3s-io/k3s/releases/download/{urllib.parse.quote(version, safe='')}"
    return f"{base}/k3s", f"{base}/sha256sum-amd64.txt"


def parse_sha256sums(text: str, name: str) -> str:
    """The digest of `name` in a sha256sum(1) listing; missing, malformed or conflicting entries fail."""
    found: set[str] = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        need(len(parts) == 2 and HEX64.match(parts[0].lower()) is not None, f"malformed checksum line {line[:80]!r}")
        fname = parts[1].lstrip("*")
        if fname in (name, f"./{name}"):
            found.add(parts[0].lower())
    need(len(found) == 1, f"{name}: {'no' if not found else 'conflicting'} sha256 entry in checksum file")
    return found.pop()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(path: Path, expected: str) -> str:
    need(HEX64.match(expected) is not None, f"expected digest {expected!r} is not 64-hex")
    got = sha256_file(path)
    need(got == expected, f"sha256 mismatch for {path.name}: expected {expected}, got {got}")
    return got


def download(url: str, dest: Path) -> None:
    need(url.startswith("https://"), f"refusing non-https download {url}")
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "rkbench-venue"})
    with urllib.request.urlopen(req, timeout=300) as resp, open(tmp, "wb") as out:
        total = 0
        for chunk in iter(lambda: resp.read(1 << 20), b""):
            total += len(chunk)
            need(total <= MAX_DOWNLOAD, f"download {url} exceeds {MAX_DOWNLOAD} bytes")
            out.write(chunk)
    os.replace(tmp, dest)


def fetch_pinned(url: str, sha: str, dest: Path) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    download(url, dest)
    try:
        return verify_sha256(dest, sha)
    except VenueError:
        dest.unlink(missing_ok=True)
        raise


def pinned_kubectl() -> tuple[str, str, str]:
    """(version, url, sha256) of the kubectl 1.37 pin in tools/kubectl-skew-harness/versions.json."""
    spec = json.loads((TOOLS / "kubectl-skew-harness" / "versions.json").read_text())["kubectl"]["1.37"]
    art = spec["artifacts"]["linux/amd64"]
    return spec["version"], art["url"], art["sha256"]


# --------------------------------------------------------------------------- RC verification
def _hook() -> Any:
    spec = importlib.util.spec_from_file_location("rk_rc_hook", TOOLS / "release-candidate" / "hook.py")
    need(spec is not None and spec.loader is not None, "cannot load tools/release-candidate/hook.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rc_verify(manifest: Path, bin_dir: Path) -> dict[str, Any]:
    try:
        res = _hook().verify_rc(manifest, bin_dir, required_binaries=list(RK_BINS))
    except Exception as exc:  # RcError or any manifest problem: fail closed
        raise VenueError(f"RC verification failed: {exc}") from exc
    need(res.get("ok") is True and sorted(res.get("verified_binaries") or []) == sorted(RK_BINS),
         "RC verification did not cover every RustKube binary")
    return {k: res[k] for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "binaries")}


# --------------------------------------------------------------------------- kubeconfig / manifests
def kubeconfig_creds(text: str, base_dir: Path) -> dict[str, Any]:
    """server URL + CA / client cert / client key PEM bytes of a single-cluster, single-user kubeconfig
    (inline `*-data` or file paths). Several different values for one field fail closed."""
    keys = ("server", "certificate-authority", "client-certificate", "client-key")
    seen: dict[str, set[str]] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*-?\s*([a-z-]+):\s*(\S.*)?$", line)
        if not m or not m.group(2):
            continue
        k, v = m.group(1), m.group(2).strip()
        if v.startswith('"'):
            v = json.loads(v)
        elif v.startswith("'"):
            v = v.strip("'")
        if k in keys or (k.endswith("-data") and k[:-5] in keys):
            seen.setdefault(k, set()).add(v)
    out: dict[str, Any] = {}
    for k in keys:
        inline, path = seen.get(f"{k}-data", set()), seen.get(k, set())
        need(len(inline) + len(path) == 1, f"kubeconfig needs exactly one {k} value (multi-context kubeconfigs unsupported)")
        if k == "server":
            out[k] = path.pop()
        elif inline:
            out[k] = base64.b64decode(inline.pop(), validate=True)
        else:
            out[k] = (base_dir / path.pop()).read_bytes()
    need(out["server"].startswith("https://"), "kubeconfig server is not https")
    for k, marker in (("certificate-authority", b"CERTIFICATE"), ("client-certificate", b"CERTIFICATE"),
                      ("client-key", b"PRIVATE KEY")):
        need(marker in out[k], f"kubeconfig {k} is not PEM {marker.decode()}")
    return out


def write_creds(kubeconfig: Path, out_dir: Path) -> str:
    c = kubeconfig_creds(kubeconfig.read_text(), kubeconfig.parent)
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    for name, key in (("ca.pem", "certificate-authority"), ("cert.pem", "client-certificate"), ("key.pem", "client-key")):
        fd = os.open(out_dir / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(c[key])
    return c["server"]


def pods_manifest(node: str, count: int) -> dict[str, Any]:
    """`count` pause pods bound to `node` (spec.nodeName: no scheduler involvement on either system)."""
    need(re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?", node) is not None, f"bad node name {node!r}")
    need(1 <= count <= 100, "pod count outside [1, 100]")
    items = [{
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"bench-pause-{node.replace('.', '-')}-{i}", "namespace": "default",
                     "labels": {"rkbench": "pause"}},
        "spec": {"nodeName": node, "terminationGracePeriodSeconds": 0, "tolerations": [{"operator": "Exists"}],
                 "containers": [{"name": "pause", "image": PAUSE_IMAGE}]},
    } for i in range(count)]
    return {"apiVersion": "v1", "kind": "List", "items": items}


def bootstrap_kubeconfig(server: str, ca_pem: bytes, token: str) -> str:
    need(re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", token) is not None, "invalid bootstrap token")
    need(re.fullmatch(r"https://[0-9.]+:[0-9]+", server) is not None, f"bad server URL {server!r}")
    need(b"BEGIN CERTIFICATE" in ca_pem, "CA is not PEM")
    return ("apiVersion: v1\nkind: Config\nclusters:\n- name: rkbench\n  cluster:\n"
            f"    server: {server}\n    certificate-authority-data: {base64.b64encode(ca_pem).decode()}\n"
            "contexts:\n- name: rkbench\n  context:\n    cluster: rkbench\n    user: bootstrap\n"
            f"current-context: rkbench\nusers:\n- name: bootstrap\n  user:\n    token: {token}\n")


def cni_conflist(subnet: str, ipam_dir: str) -> dict[str, Any]:
    net = re.fullmatch(r"10\.244\.([0-9]{1,3})\.0/24", subnet)
    need(net is not None and int(net.group(1)) < 255, f"bad pod subnet {subnet!r}")
    return {"cniVersion": "1.0.0", "name": "rkbench", "plugins": [
        {"type": "ptp", "ipMasq": True, "ipam": {
            "type": "host-local", "dataDir": ipam_dir,
            "ranges": [[{"subnet": subnet, "gateway": subnet.replace(".0/24", ".1")}]],
            "routes": [{"dst": "0.0.0.0/0"}]}},
        {"type": "portmap", "capabilities": {"portMappings": True}, "snat": True}]}


# --------------------------------------------------------------------------- paced API workload
def workload_verdict(stats: dict[str, Any], rate: float, seconds: float) -> list[str]:
    """Fail closed unless the endpoint kept >= 90% of its paced cycle rate with < 1% failed operations:
    compare_baseline's write-throughput equivalence needs both systems to really carry the workload."""
    errs: list[str] = []
    ok, bad = int(stats.get("ok_ops", 0)), int(stats.get("failed_ops", 0))
    if ok + bad == 0 or bad * 100 > ok + bad:
        errs.append(f"{stats.get('endpoint')}: {bad} of {ok + bad} API operations failed (>= 1%)")
    achieved = stats.get("cycles", 0) / seconds if seconds > 0 else 0.0
    if achieved < 0.9 * rate:
        errs.append(f"{stats.get('endpoint')}: {achieved:.2f} cycles/s < 90% of the paced {rate} cycles/s")
    return errs


def parse_endpoint(spec: str) -> tuple[str, Path, str]:
    """`NAME=CREDS_DIR@https://HOST:PORT` (CREDS_DIR as written by `venue.py creds`)."""
    name, eq, rest = spec.partition("=")
    creds, at, url = rest.rpartition("@")
    need(eq == "=" and at == "@" and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name) is not None and creds != "",
         f"bad --endpoint {spec!r} (want NAME=CREDS_DIR@https://HOST:PORT)")
    need(re.fullmatch(r"https://[A-Za-z0-9.-]+:[0-9]+", url) is not None, f"bad endpoint URL {url!r}")
    return name, Path(creds), url


def _endpoint_loop(name: str, creds: Path, url: str, rate: float, stop: threading.Event,
                   stats: dict[str, Any]) -> None:
    u = urllib.parse.urlsplit(url)
    ctx = ssl.create_default_context(cafile=str(creds / "ca.pem"))
    ctx.load_cert_chain(str(creds / "cert.pem"), str(creds / "key.pem"))
    ctx.check_hostname = False  # nodes are dialled by IP; the chain is still verified against the cluster CA
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # py>=3.13 strict mode rejects CAs without keyUsage
    conn: http.client.HTTPSConnection | None = None
    tag = re.sub(r"[^a-z0-9-]", "-", name.lower())
    base = "/api/v1/namespaces/default/configmaps"
    period, seq, nxt = 1.0 / rate, 0, time.monotonic()
    while not stop.is_set():
        seq += 1
        cm = f"wl-{tag}-{seq}"
        body = json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                           "metadata": {"name": cm, "labels": {"rkbench-wl": tag}}, "data": {"v": str(seq)}})
        for method, path, data, want in (("POST", base, body, 201), ("GET", f"{base}/{cm}", None, 200),
                                         ("GET", f"{base}?labelSelector=rkbench-wl%3D{tag}&limit=50", None, 200),
                                         ("DELETE", f"{base}/{cm}", None, 200)):
            try:
                if conn is None:
                    conn = http.client.HTTPSConnection(u.hostname or "", u.port or 443, context=ctx, timeout=10)
                    conn.connect()
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conn.request(method, path, body=data, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                resp.read()
                good = resp.status == want or (method == "DELETE" and resp.status == 202)
            except (OSError, http.client.HTTPException):
                good, conn = False, None
            stats["ok_ops" if good else "failed_ops"] += 1
        stats["cycles"] += 1
        nxt += period
        delay = nxt - time.monotonic()
        if delay > 0:
            stop.wait(delay)
        elif -delay > period:  # behind schedule: never burst to catch up (keeps the offered rate honest)
            stats["late_cycles"] += 1
            nxt = time.monotonic()


def run_workload(endpoints: list[str], rate: float, max_seconds: float, out: Path) -> int:
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    threads, all_stats = [], []
    for spec in endpoints:
        name, creds, url = parse_endpoint(spec)
        st = {"endpoint": name, "ok_ops": 0, "failed_ops": 0, "cycles": 0, "late_cycles": 0}
        all_stats.append(st)
        threads.append(threading.Thread(target=_endpoint_loop, args=(name, creds, url, rate, stop, st), daemon=True))
    t0 = time.monotonic()
    for t in threads:
        t.start()
    stop.wait(max_seconds)
    stop.set()
    for t in threads:
        t.join(30)
    secs = time.monotonic() - t0
    errs = [e for st in all_stats for e in workload_verdict(st, rate, secs)]
    doc = {"rate_cycles_per_s": rate, "ops_per_cycle": {"writes": 2, "reads": 2}, "seconds": round(secs, 1),
           "endpoints": all_stats, "errors": errs}
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print(json.dumps(errs or "workload OK"))
    return 1 if errs else 0


# --------------------------------------------------------------------------- idle probe (host side)
def machine_of_cgroup(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("0::"):
            m = NSPAWN_CGROUP_RE.search(line[3:])
            return m.group(1) if m else None
    return None


def parse_sched_wakeups(text: str) -> int | None:
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if sep and k.strip() in ("nr_wakeups", "se.statistics.nr_wakeups"):
            try:
                return int(float(v.strip()))
            except ValueError:
                return None
    return None


def parse_strace_count(text: str, attach_verified: bool, syscall: str = "sched_yield") -> int:
    """Call count of `syscall` from an `strace -c` summary. strace writes NO summary at all when the traced
    syscall never happened, so an empty summary means 0 only when the attach was verified in the kernel
    (`attach_verified`: every task showed strace as its TracerPid); otherwise it fails closed."""
    header = total = False
    for line in text.splitlines():
        parts = line.split()
        if parts[:2] == ["%", "time"]:
            header = True
        elif header and parts and parts[-1] == syscall:
            need(len(parts) >= 5 and parts[3].isdigit(), f"malformed strace row {line!r}")
            return int(parts[3])
        elif header and parts and parts[-1] == "total":
            total = True
    need(header == total, "truncated strace -c summary")
    need(header or (attach_verified and not text.strip()),
         "no strace -c summary and no verified attach (or strace reported errors)")
    return 0


def tracer_pid(status_text: str) -> int | None:
    m = re.search(r"^TracerPid:\s*([0-9]+)\s*$", status_text, re.M)
    return int(m.group(1)) if m else None


def wakeup_delta(t0: dict[int, int], t1: dict[int, int]) -> tuple[int, list[int]]:
    """Wakeups inside the window over every task; tasks born in the window count fully. A task that
    vanished takes its in-window wakeups with it, so it is reported (the caller retries / fails)."""
    vanished = sorted(set(t0) - set(t1))
    total = 0
    for tid, n in t1.items():
        d = n - t0.get(tid, 0)
        need(d >= 0, f"task {tid}: nr_wakeups went backwards (tid reuse?)")
        total += d
    return total, vanished


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _argv(cmdline: str) -> list[str]:
    return [a for a in cmdline.split("\0") if a]


def scope_role(target: str, comm: str, argv: list[str]) -> str | None:
    """The F-095 scope role of one process (see SCOPE_DOC), or None when it is outside the scope."""
    base = os.path.basename(argv[0]) if argv else ""
    sub = argv[1] if len(argv) > 1 else ""
    if target == "rustkube":
        # `rustkube server` is the single-binary spelling of the same voter (old names stay aliases).
        if (comm in (RK_VOTER_COMM, "rustkube") or base in ("rustkube-server-single", "rustkube")) and sub == "server":
            return "voter"
        if (comm == "rustkube" or base == "rustkube") and sub == "agent":
            return "agent"
        return None
    need(target == "k3s", f"unknown target {target!r}")
    if comm.startswith("containerd") or base.startswith("containerd"):
        return None
    # K3s re-execs itself as `k3s-server` (comm) and may rewrite its argv to `k3s server`.
    if comm == "k3s-server" or ((comm == "k3s" or base in ("k3s", "k3s-server")) and sub == "server"):
        return "server"
    return None


def machine_pids(target: str, proc: str = "/proc") -> dict[str, dict[str, Any]]:
    """{machine: {"scope": pids, "roles": {role: pids}, "all": pids}} for every systemd-nspawn@ machine."""
    out: dict[str, dict[str, Any]] = {}
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        m = machine_of_cgroup(_read(f"{proc}/{d}/cgroup"))
        if m is None:
            continue
        e = out.setdefault(m, {"scope": set(), "roles": {r: set() for r in SCOPE_ROLES[target]}, "all": set()})
        e["all"].add(int(d))
        role = scope_role(target, _read(f"{proc}/{d}/comm").strip(), _argv(_read(f"{proc}/{d}/cmdline")))
        if role is not None:
            e["roles"][role].add(int(d))
            e["scope"].add(int(d))
    return out


def check_scope(target: str, machines: list[str], found: dict[str, dict[str, Any]]) -> None:
    for m in machines:
        e = found.get(m)
        need(e is not None, f"{m}: no processes found in systemd-nspawn@{m}.service")
        for role in SCOPE_ROLES[target]:
            n = len(e["roles"][role])
            need(n == 1, f"{m}: expected exactly one {target} {role} process in the idle-probe scope, found {n}")


def task_wakeups(pids: set[int]) -> dict[int, int]:
    out: dict[int, int] = {}
    for pid in pids:
        for tid in os.listdir(f"/proc/{pid}/task"):
            n = parse_sched_wakeups(_read(f"/proc/{pid}/task/{tid}/sched"))
            need(n is not None, f"/proc/{pid}/task/{tid}/sched has no nr_wakeups (CONFIG_SCHED_DEBUG/SCHEDSTATS?)")
            out[int(tid)] = n
    return out


def wakeup_breakdown(pids: set[int], t0: dict[int, int], t1: dict[int, int], window: int,
                     proc: str = "/proc", top: int = 8) -> dict[str, Any]:
    """Attribution of one window's scope wakeups: per process (comm) and the busiest threads (comm), so a
    node total can be split into e.g. voter / agent. Carried into the three-node evidence for both systems."""
    by_proc: dict[str, float] = {}
    threads: list[tuple[float, str]] = []
    for pid in sorted(pids):
        pcomm = _read(f"{proc}/{pid}/comm").strip() or f"pid{pid}"
        try:
            tids = os.listdir(f"{proc}/{pid}/task")
        except OSError:
            continue
        for t in tids:
            tid = int(t)
            if tid not in t0 or tid not in t1:
                continue
            rate = (t1[tid] - t0[tid]) / window
            by_proc[pcomm] = by_proc.get(pcomm, 0.0) + rate
            tcomm = _read(f"{proc}/{pid}/task/{t}/comm").strip() or f"tid{tid}"
            threads.append((rate, f"{pcomm}/{tcomm}"))
    threads.sort(key=lambda x: (-x[0], x[1]))
    return {"per_process_per_s": {k: round(v, 3) for k, v in sorted(by_proc.items())},
            "top_threads_per_s": [[name, round(r, 3)] for r, name in threads[:top]]}


# --------------------------------------------------------------------------- BPF maps (F-095 ruling 2)
def bpftool_version(path: str, run: Any = subprocess.run) -> str | None:
    """First line of `<path> version` when the binary really runs (the Ubuntu /usr/sbin/bpftool wrapper exists
    without a kernel-matched binary and exits non-zero), else None."""
    try:
        r = run([path, "version"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    first = (r.stdout or "").strip().splitlines()[:1]
    return first[0] if r.returncode == 0 and first and BPFTOOL_VERSION_RE.match(first[0]) else None


def extract_bpftool(tgz: Path, dest_dir: Path) -> Path:
    """The single regular `bpftool` file of the (already sha256-verified) release tarball, written 0755."""
    with tarfile.open(tgz, "r:gz") as tf:
        cands = [ti for ti in tf.getmembers() if ti.isreg() and os.path.basename(ti.name) == "bpftool"]
        need(len(cands) == 1, f"{tgz.name}: expected exactly one regular 'bpftool' member, found {len(cands)}")
        need(0 < cands[0].size <= 64 * MIB, f"{tgz.name}: implausible bpftool size {cands[0].size}")
        f = tf.extractfile(cands[0])
        need(f is not None, f"{tgz.name}: cannot read the bpftool member")
        data = f.read()
    out = dest_dir / "bpftool"
    out.write_bytes(data)
    os.chmod(out, 0o755)
    return out


def locate_bpftool(allow_download: bool, dest_dir: Path, run: Any = subprocess.run, which: Any = shutil.which,
                   globber: Any = glob.glob, fetch: Any = None) -> dict[str, Any]:
    """F-095 ruling 2 a) / b): a working bpftool, preferring (1) the one on PATH, (2) a binary inside the kernel's
    linux-tools dirs (the image ships linux-tools-<kernel> while the wrapper on PATH may not find it), (3) the pinned
    static release (only with allow_download; sha256 verified, a mismatch raises = fail closed). Returns
    {"available": False, "attempts": [...]} when none works: the idle probe then uses method c (fdinfo)."""
    attempts: list[str] = []
    kernel = platform.release()
    local: list[tuple[str, str]] = []
    on_path = which("bpftool")
    if on_path:
        local.append(("path", on_path))
    found = sorted({p for g in BPFTOOL_GLOBS for p in globber(g)}, key=lambda p: (kernel not in p, p))
    local += [("linux-tools-dir", p) for p in found]
    for source, path in local:
        ver = bpftool_version(path, run)
        attempts.append(f"{source} {path}: {'OK ' + ver if ver else 'does not run'}")
        if ver:
            return {"available": True, "source": source, "path": path, "version": ver,
                    "sha256": sha256_file(Path(path)), "attempts": attempts}
    if not allow_download:
        return {"available": False, "attempts": attempts}
    dest_dir.mkdir(parents=True, exist_ok=True)
    tgz = dest_dir / f"bpftool-{BPFTOOL_RELEASE}-amd64.tar.gz"
    try:
        (fetch or fetch_pinned)(BPFTOOL_URL, BPFTOOL_SHA256, tgz)  # VenueError on sha256 mismatch: propagates
    except OSError as exc:  # network: fall through to method c
        attempts.append(f"static {BPFTOOL_URL}: download failed: {exc}")
        return {"available": False, "attempts": attempts}
    path = extract_bpftool(tgz, dest_dir)
    ver = bpftool_version(str(path), run)
    attempts.append(f"static {BPFTOOL_RELEASE}: {'OK ' + ver if ver else 'does not run'}")
    if not ver:
        return {"available": False, "attempts": attempts}
    return {"available": True, "source": "static-github", "path": str(path), "version": ver,
            "sha256": sha256_file(path), "release": BPFTOOL_RELEASE, "url": BPFTOOL_URL,
            "tarball_sha256": BPFTOOL_SHA256, "attempts": attempts}


def bpf_memlock_for_pids(maps: Any, pids: set[int]) -> dict[int, int]:
    """{map id: bytes_memlock} of `bpftool -j -f map show` maps owned by `pids` or pinned on a bpffs."""
    need(isinstance(maps, list), "bpftool map show JSON is not a list")
    out: dict[int, int] = {}
    for m in maps:
        owners = {p.get("pid") for p in (m.get("pids") or []) if isinstance(p, dict)}
        if owners & pids or m.get("pinned"):
            mem = m.get("bytes_memlock")
            need(isinstance(mem, int) and not isinstance(mem, bool) and mem >= 0, f"map {m.get('id')}: no bytes_memlock")
            out[int(m.get("id", -1))] = mem
    return out


def parse_fdinfo_map(text: str) -> tuple[int | None, int | None]:
    """(map_id, memlock bytes) of a bpf-map fd's /proc/<pid>/fdinfo/<fd>."""
    vals: dict[str, int] = {}
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if sep and k.strip() in ("map_id", "memlock") and v.strip().isdigit():
            vals[k.strip()] = int(v.strip())
    return vals.get("map_id"), vals.get("memlock")


def _merge_map(out: dict[int, int], mid: int, mem: int, where: str) -> None:
    need(out.get(mid, mem) == mem, f"{where}: map {mid} reports two different memlock values")
    out[mid] = mem


def fd_bpf_maps(pids: set[int], proc: str = "/proc") -> dict[int, int]:
    """{map id: memlock} over every bpf-map fd of `pids` (method c; maps shared by fds are counted once)."""
    out: dict[int, int] = {}
    for pid in sorted(pids):
        try:
            fds = os.listdir(f"{proc}/{pid}/fd")
        except OSError as exc:
            raise VenueError(f"cannot list /proc/{pid}/fd: {exc}") from exc
        for fd in fds:
            try:
                link = os.readlink(f"{proc}/{pid}/fd/{fd}")
            except OSError:
                continue  # fd closed between listdir and readlink
            if link != BPF_MAP_LINK:
                continue
            mid, mem = parse_fdinfo_map(_read(f"{proc}/{pid}/fdinfo/{fd}"))
            need(mid is not None and mem is not None, f"/proc/{pid}/fdinfo/{fd}: bpf-map without map_id/memlock")
            _merge_map(out, mid, mem, f"pid {pid}")
    return out


BPF_OBJ_GET = 7
BPF_SYSCALL_NR = {"x86_64": 321, "aarch64": 280}


def bpf_obj_get_info(path: str) -> tuple[str, int | None, int | None]:
    """(kind, map_id, memlock) of a pinned bpffs object via the raw bpf(BPF_OBJ_GET) syscall (no bpftool):
    kind is "map" or "other". Raises OSError when the object cannot be opened."""
    import ctypes
    nr = BPF_SYSCALL_NR.get(platform.machine())
    if nr is None:
        raise OSError(38, f"no bpf syscall number for {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    cpath = ctypes.create_string_buffer(os.fsencode(path))
    attr = ctypes.create_string_buffer(24)  # union bpf_attr, BPF_OBJ_GET: u64 pathname, u32 bpf_fd, u32 file_flags, s32 path_fd
    struct.pack_into("=QIIi", attr, 0, ctypes.addressof(cpath), 0, 0, 0)
    fd = libc.syscall(ctypes.c_long(nr), ctypes.c_int(BPF_OBJ_GET), attr, ctypes.c_uint(24))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"bpf(BPF_OBJ_GET, {path}): {os.strerror(err)}")
    try:
        if os.readlink(f"/proc/self/fd/{fd}") != BPF_MAP_LINK:
            return "other", None, None
        mid, mem = parse_fdinfo_map(_read(f"/proc/self/fdinfo/{fd}"))
        return "map", mid, mem
    finally:
        os.close(fd)


def pinned_bpf_maps(roots: list[str], obj_get: Any = bpf_obj_get_info) -> tuple[dict[int, int], int]:
    """({map id: memlock}, other pinned objects) under the bpffs roots. A pinned object whose memlock cannot be
    obtained without bpftool is an explicit failure (F-095 ruling 2 c)."""
    maps: dict[int, int] = {}
    other = 0
    seen: set[tuple[int, int]] = set()  # the host bpffs and a node's view of it can be the same mount
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for f in sorted(files):
                path = os.path.join(dirpath, f)
                try:
                    st = os.stat(path)
                except OSError as exc:
                    raise VenueError(f"pinned BPF object {path}: {exc}") from exc
                if (st.st_dev, st.st_ino) in seen:
                    continue
                seen.add((st.st_dev, st.st_ino))
                try:
                    kind, mid, mem = obj_get(path)
                except OSError as exc:
                    raise VenueError(f"pinned BPF object {path}: memlock not obtainable without bpftool ({exc})") from exc
                if kind != "map":
                    other += 1
                    continue
                need(mid is not None and mem is not None, f"pinned BPF map {path}: no map_id/memlock in fdinfo")
                _merge_map(maps, mid, mem, path)
    return maps, other


def bpf_node_measure(scope_pids: set[int], bpffs_roots: list[str], bpftool_maps: Any, bpftool_desc: str,
                     proc: str = "/proc", obj_get: Any = bpf_obj_get_info) -> dict[str, Any]:
    """BPF-map memlock of one node's scope processes + pinned maps. Primary: bpftool (a/b) when it ran; method c
    (fdinfo memlock + pinned maps, no bpftool) always runs as the cross-check and is the value without bpftool.
    With both, the reported value is the larger (conservative). Neither => VenueError: never a silent 0."""
    errors: list[str] = []
    c: dict[int, int] | None = None
    pinned_maps = pinned_other = 0
    try:
        fdm = fd_bpf_maps(scope_pids, proc)
        pm, pinned_other = pinned_bpf_maps(bpffs_roots, obj_get)
        c = dict(fdm)
        for mid, mem in pm.items():
            _merge_map(c, mid, mem, "pinned vs fd")
        pinned_maps = len(pm)
    except VenueError as exc:
        errors.append(f"fdinfo: {exc}")
    b: dict[int, int] | None = None
    if bpftool_maps is not None:
        try:
            b = bpf_memlock_for_pids(bpftool_maps, scope_pids)
        except (VenueError, ValueError, TypeError) as exc:
            errors.append(f"bpftool: {exc}")
    need(b is not None or c is not None, "BPF maps unmeasurable (bpftool and fdinfo both failed): " + "; ".join(errors))
    cb = sum(c.values()) if c is not None else None
    bb = sum(b.values()) if b is not None else None
    total = max(v for v in (bb, cb) if v is not None)
    count = max(len(x) for x in (b, c) if x is not None)
    if b is not None and c is not None:
        method = (f"{bpftool_desc}: bytes_memlock of maps owned by the scope pids or pinned, cross-checked by "
                  f"/proc fdinfo memlock + bpffs pinned maps (method c); value = max of both")
    elif b is not None:
        method = f"{bpftool_desc}: bytes_memlock of maps owned by the scope pids or pinned (fdinfo cross-check failed)"
    else:
        method = "method c (no working bpftool): /proc/<pid>/fdinfo memlock of every bpf-map fd of the scope pids + bpffs pinned maps via bpf(BPF_OBJ_GET)"
    if count == 0:
        method += "; no BPF maps loaded by the scope processes and none pinned: 0 is a measured value"
    return {"bytes": total, "map_count": count, "bpftool_bytes": bb, "fdinfo_bytes": cb, "pinned_maps": pinned_maps,
            "pinned_other_objects": pinned_other, "method": method, "errors": errors}


def bpftool_maps_json(info: dict[str, Any]) -> tuple[Any, str]:
    """(`bpftool -j -f map show` JSON or None, description) for the located bpftool (bpftool-locate output)."""
    if not info.get("available"):
        return None, "no working bpftool"
    path = str(info["path"])
    desc = f"bpftool {info.get('version')} ({info.get('source')}, sha256 {info.get('sha256')})"
    try:
        ver = json.loads(subprocess.run([path, "-j", "version"], capture_output=True, text=True, timeout=30,
                                        check=True).stdout)
        if (ver.get("features") or {}).get("skeletons") is not True:
            return None, desc + " lacks skeleton (pid attribution) support"
        maps = json.loads(subprocess.run([path, "-j", "-f", "map", "show"], capture_output=True, text=True,
                                         timeout=60, check=True).stdout or "[]")
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError) as exc:
        return None, f"{desc} failed: {exc}"
    return maps, desc


# --------------------------------------------------------------------------- idle probe
def idle_probe(target: str, machines: list[str], window: int, bpftool_info: dict[str, Any]) -> dict[str, Any]:
    need(_read("/proc/sys/kernel/sched_schedstats").strip() == "1",
         "kernel.sched_schedstats is not 1: nr_wakeups would not count (run-venue.sh enables it at start)")
    found = machine_pids(target)
    check_scope(target, machines, found)
    res: dict[str, Any] = {"target": target, "scope": SCOPE_DOC[target], "window_s": window, "nodes": {}}
    scope = {m: found[m]["scope"] for m in machines}
    # 1) wakeups: nr_wakeups summed over every task of the scope processes, one shared window
    for attempt in range(3):
        t0 = {m: task_wakeups(scope[m]) for m in machines}
        time.sleep(window)
        t1 = {m: task_wakeups(scope[m]) for m in machines}
        deltas = {m: wakeup_delta(t0[m], t1[m]) for m in machines}
        if not any(v for _d, v in deltas.values()):
            break
        need(attempt < 2, f"scope tasks kept exiting inside the wakeup window: {deltas}")
    for m in machines:
        res["nodes"][m] = {"scope_pids": {r: sorted(p) for r, p in sorted(found[m]["roles"].items())},
                           "idle_wakeups_per_s": round(deltas[m][0] / window, 3),
                           "breakdown": wakeup_breakdown(scope[m], t0[m], t1[m], window)}
    # 2) sched_yield: strace -c on the same processes (separate window: ptrace stops would inflate wakeups)
    procs = {}
    with tempfile.TemporaryDirectory() as td:
        for m in machines:
            args = ["strace", "-c", "-f", "-q", "-e", "trace=sched_yield", "-o", f"{td}/{m}"]
            for pid in sorted(scope[m]):
                args += ["-p", str(pid)]
            procs[m] = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(3)
        attached = {}
        for m, p in procs.items():  # kernel-level proof that EVERY task is traced by this strace
            tids = [(pid, t) for pid in scope[m] for t in os.listdir(f"/proc/{pid}/task")]
            attached[m] = bool(tids) and all(tracer_pid(_read(f"/proc/{pid}/task/{t}/status")) == p.pid
                                             for pid, t in tids)
        time.sleep(window)
        for m, p in procs.items():
            p.send_signal(signal.SIGINT)
        for m, p in procs.items():
            _out, err = p.communicate(timeout=60)
            res["nodes"][m]["sched_yield"] = parse_strace_count(_read(f"{td}/{m}") + (err or ""), attached[m])
            res["nodes"][m]["strace_attach_verified"] = attached[m]
    # 3) BPF maps of the scope processes + pinned maps (host bpffs and the node's own view of it)
    maps, desc = bpftool_maps_json(bpftool_info)
    res["bpftool"] = {k: bpftool_info.get(k) for k in ("available", "source", "version", "sha256", "release",
                                                       "tarball_sha256") if k in bpftool_info}
    for m in machines:
        roots = ["/sys/fs/bpf"] + [f"/proc/{p}/root/sys/fs/bpf" for p in sorted(scope[m])]
        res["nodes"][m]["bpf"] = bpf_node_measure(scope[m], roots, maps, desc)
    return res


# --------------------------------------------------------------------------- three-node measurement file
def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _bpf_method_ok(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip()) and "not measured" not in v.lower()


def validate_three_node(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["not a JSON object"]
    want = {"schema", "target", "commit", "k3s_version", "binaries", "venue", "workload", "scope", "bpftool",
            "nodes", "captured_at", "method"}
    if set(doc) != want:
        errs.append(f"keys {sorted(doc)} != {sorted(want)}")
    if doc.get("schema") != THREE_NODE_SCHEMA:
        errs.append(f"schema must be {THREE_NODE_SCHEMA}")
    target = doc.get("target")
    bins = doc.get("binaries")
    main_bin = {"rustkube": "rustkube-server-single", "k3s": "k3s"}.get(target)  # type: ignore[arg-type]
    if main_bin is None:
        errs.append("target must be rustkube or k3s")
    elif not (isinstance(bins, dict) and main_bin in bins
              and all(isinstance(k, str) and isinstance(v, str) and HEX64.match(v) for k, v in bins.items())):
        errs.append(f"binaries must map names (incl. {main_bin}) to sha256 hex")
    if target == "rustkube" and not (isinstance(doc.get("commit"), str) and HEX40.match(doc["commit"])
                                     and doc.get("k3s_version") is None):
        errs.append("rustkube: commit must be 40-hex and k3s_version null")
    if target == "k3s" and not (doc.get("commit") is None and isinstance(doc.get("k3s_version"), str)
                                and K3S_VERSION_RE.match(doc["k3s_version"])):
        errs.append("k3s: commit must be null and k3s_version vX.Y.Z+k3sN")
    venue = doc.get("venue")
    if not (isinstance(venue, dict) and set(venue) == set(VENUE_KEYS) and isinstance(venue.get("vm_type"), str)
            and isinstance(venue.get("vcpus"), int) and not isinstance(venue.get("vcpus"), bool)):
        errs.append(f"venue must hold {list(VENUE_KEYS)} (vm_type string, vcpus int)")
    wl = doc.get("workload")
    ints = ("pods_per_node", "settle_s", "idle_window_s")
    if not (isinstance(wl, dict) and set(wl) == {*ints, "workload_stopped"} and wl.get("workload_stopped") is True
            and all(isinstance(wl.get(k), int) and not isinstance(wl.get(k), bool) and wl[k] > 0 for k in ints)):
        errs.append("workload must be {pods_per_node, settle_s, idle_window_s > 0, workload_stopped: true}")
    if target in SCOPE_DOC and doc.get("scope") != SCOPE_DOC[target]:
        errs.append("scope must be the F-095 scope of the target")
    if not isinstance(doc.get("bpftool"), dict):
        errs.append("bpftool must be an object")
    for k in ("captured_at", "method"):
        if not (isinstance(doc.get(k), str) and doc[k].strip()):
            errs.append(f"{k} must be a non-empty string")
    nodes = doc.get("nodes")
    if not (isinstance(nodes, list) and len(nodes) == 3):
        return errs + ["nodes must be a list of exactly 3"]
    names = set()
    node_keys = {"node", "pss_mib", "bpf_maps_mib", "bpf", "idle_wakeups_per_s", "wakeup_breakdown", "sched_yield"}
    for i, n in enumerate(nodes):
        if not isinstance(n, dict) or set(n) != node_keys:
            errs.append(f"node #{i}: wrong keys")
            continue
        if not (isinstance(n["node"], str) and n["node"]):
            errs.append(f"node #{i}: empty name")
        names.add(n["node"])
        if not (_num(n["pss_mib"]) and n["pss_mib"] > 0):
            errs.append(f"node #{i}: pss_mib must be a finite number > 0")
        for k in ("bpf_maps_mib", "idle_wakeups_per_s"):
            if not (_num(n[k]) and n[k] >= 0):
                errs.append(f"node #{i}: {k} must be a finite number >= 0")
        if not (isinstance(n["sched_yield"], int) and not isinstance(n["sched_yield"], bool) and n["sched_yield"] >= 0):
            errs.append(f"node #{i}: sched_yield must be an int >= 0")
        if not (isinstance(n["bpf"], dict) and _bpf_method_ok(n["bpf"].get("method"))):
            errs.append(f"node #{i}: bpf.method must name a real measurement method (a 'not measured' marker is refused)")
        wb = n["wakeup_breakdown"]
        if not (isinstance(wb, dict) and isinstance(wb.get("per_process_per_s"), dict)
                and isinstance(wb.get("top_threads_per_s"), list)):
            errs.append(f"node #{i}: wakeup_breakdown must hold per_process_per_s and top_threads_per_s")
    if len(names) != 3:
        errs.append("node names must be distinct")
    return errs


def control_plane_pss_mib(report: Any, target: str = "rustkube") -> float:
    mem = (((report or {}).get("summary") or {}).get("memory_process") or {})
    pss = ((mem.get("by_role") or {}).get("control_plane") or {}).get("pss_bytes")
    need(_num(pss) and pss > 0, "measure.py report has no control-plane PSS")
    need(mem.get("pss_approximate") is not True, "measure.py control-plane PSS is approximate (no smaps_rollup)")
    need((report.get("target") or {}).get("detected") == target, f"report is not a {target} capture")
    return float(pss) / MIB


def build_three_node(target: str, sysv: dict[str, Any], idle: dict[str, Any], reports: dict[str, Any],
                     facts: dict[str, Any], pods: int, settle: int) -> dict[str, Any]:
    """`sysv` is rc-verify.json (rustkube) or k3s-verify.json (k3s); `facts` is venue-facts.json."""
    need(idle.get("target") == target, f"idle probe target {idle.get('target')!r} is not {target!r}")
    need(sorted(reports) == sorted(idle.get("nodes", {})) and len(reports) == 3, "reports and idle probe cover different nodes")
    nodes = []
    for name in sorted(reports):
        hn = ((reports[name].get("host") or {}).get("hostname") or "").split(".")[0]
        need(hn == name, f"report for {name} was captured on host {hn!r}")
        i = idle["nodes"][name]
        bpf = dict(i["bpf"])
        nodes.append({"node": name, "pss_mib": round(control_plane_pss_mib(reports[name], target), 3),
                      "bpf_maps_mib": round(bpf["bytes"] / MIB, 4), "bpf": bpf,
                      "idle_wakeups_per_s": float(i["idle_wakeups_per_s"]), "wakeup_breakdown": i["breakdown"],
                      "sched_yield": int(i["sched_yield"])})
    if target == "rustkube":
        commit, k3s_version = sysv["commit"], None
        binaries = {k: v["sha256"] for k, v in sorted(sysv["binaries"].items())}
        topo = "3 HA voters (rustkube-server-single server --ha-cluster) + rustkube agent + rustkube-rt"
    else:
        commit, k3s_version, binaries = None, sysv["version"], {"k3s": sysv["sha256"]}
        topo = "3 K3s servers (embedded etcd)"
    doc = {"schema": THREE_NODE_SCHEMA, "target": target, "commit": commit, "k3s_version": k3s_version,
           "binaries": binaries, "venue": {k: facts.get(k) for k in VENUE_KEYS},
           "workload": {"pods_per_node": pods, "settle_s": settle, "idle_window_s": idle["window_s"],
                        "workload_stopped": True},
           "scope": idle["scope"], "bpftool": idle.get("bpftool") or {}, "nodes": nodes, "captured_at": utc_now(),
           "method": (f"{topo}, one systemd-nspawn node each on one privileged gboat VM; pss_mib = measure.py "
                      "summary by_role.control_plane.pss_bytes (smaps_rollup) under the paced workload; idle "
                      f"(workload stopped, {pods} pause pods/node running, {settle} s settle): idle_wakeups_per_s = "
                      "schedstat nr_wakeups summed over every task of the F-095 scope processes "
                      f"({idle['scope']}) over {idle['window_s']} s; sched_yield = strace -c -f count over a separate "
                      f"{idle['window_s']} s window; bpf_maps_mib per node: see nodes[].bpf.method")}
    errs = validate_three_node(doc)
    need(not errs, "three-node measurement invalid: " + "; ".join(errs))
    return doc


# --------------------------------------------------------------------------- venue facts
def venue_facts(mode: str, vm_type: str, measure_py: Path, tools_commit: str) -> dict[str, Any]:
    cpu = next((ln.split(":", 1)[1].strip() for ln in _read("/proc/cpuinfo").splitlines()
                if ln.startswith("model name")), None)
    mem = next((int(ln.split()[1]) * 1024 for ln in _read("/proc/meminfo").splitlines()
                if ln.startswith("MemTotal:")), None)
    osr = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', _read("/etc/os-release"), re.M))
    return {"mode": mode, "vm_type": vm_type, "cpu_model": cpu, "vcpus": os.cpu_count(), "mem_total_bytes": mem,
            "kernel": platform.release(), "os": osr.get("PRETTY_NAME"), "arch": platform.machine(),
            "dmi_product": _read("/sys/class/dmi/id/product_name").strip() or None,
            "measure_py_sha256": sha256_file(measure_py), "tools_commit": tools_commit, "captured_at": utc_now()}


# --------------------------------------------------------------------------- disk facts + fsync baseline
# Bench tail investigation (rc17): the venue records the disk under the node data and a short
# write+fdatasync baseline BEFORE bring-up, identically for both systems, so a storage-latency gap can
# be split into "this runner's disk" and "the code". Shape of etcd's documented disk check
# (fio --rw=write --ioengine=sync --fdatasync=1 --size=22m --bs=2300): the python probe always runs
# (FSYNC_PROBE_WRITES writes, fails closed), fio runs too when it is installed (recorded either way).
FSYNC_PROBE_WRITES = 1000
FSYNC_PROBE_BS = 2300
FIO_ARGS = ("--name=rkvenue-fsync", "--rw=write", "--ioengine=sync", "--fdatasync=1", "--size=22m", "--bs=2300",
            "--output-format=json")
LSBLK_COLS = "NAME,KNAME,PKNAME,TYPE,SIZE,MODEL,VENDOR,ROTA,TRAN,SCHED,DISC-GRAN,LOG-SEC,PHY-SEC,FSTYPE"
QUEUE_FILES = ("rotational", "scheduler", "write_cache", "nr_requests", "logical_block_size", "max_hw_sectors_kb")


def _pct(sorted_vals: list[int], q: float) -> int:
    return sorted_vals[min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))]


def fsync_probe(directory: Path, writes: int = FSYNC_PROBE_WRITES, bs: int = FSYNC_PROBE_BS) -> dict[str, Any]:
    """Sequential `bs`-byte writes, each followed by fdatasync, in a fresh file under `directory`."""
    need(writes > 0 and bs > 0, "fsync probe needs writes > 0 and bs > 0")
    fd, name = tempfile.mkstemp(prefix=".rkvenue-fsync-", dir=directory)
    lat: list[int] = []
    try:
        buf = b"\0" * bs
        for _ in range(writes):
            t0 = time.perf_counter_ns()
            need(os.write(fd, buf) == bs, "short write in the fsync probe")
            os.fdatasync(fd)
            lat.append((time.perf_counter_ns() - t0) // 1000)
    finally:
        os.close(fd)
        os.unlink(name)
    s = sorted(lat)
    return {"method": "python: sequential write + fdatasync per write", "writes": writes, "bs": bs,
            "p50_us": _pct(s, 0.50), "p95_us": _pct(s, 0.95), "p99_us": _pct(s, 0.99), "max_us": s[-1],
            "mean_us": round(sum(s) / len(s), 1)}


def fio_summary(doc: Any) -> dict[str, Any]:
    """fdatasync latency + write rate from `fio --output-format=json` (FIO_ARGS)."""
    job = doc["jobs"][0]
    sync = job["sync"]["lat_ns"]
    pct = sync.get("percentile") or {}

    def us(key: str) -> float | None:
        v = pct.get(key)
        return None if v is None else round(v / 1000.0, 1)
    return {"fio_version": doc.get("fio version"), "args": list(FIO_ARGS),
            "fdatasync_p50_us": us("50.000000"), "fdatasync_p99_us": us("99.000000"),
            "fdatasync_p99_9_us": us("99.900000"), "fdatasync_max_us": round(sync["max"] / 1000.0, 1),
            "fdatasync_mean_us": round(sync["mean"] / 1000.0, 1), "write_iops": round(job["write"]["iops"], 1)}


def _cmd_json(argv: list[str], run: Any) -> Any:
    try:
        r = run(argv, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"{argv[0]}: {exc}"}
    if r.returncode != 0:
        return {"error": f"{argv[0]} exit {r.returncode}: {r.stderr.strip()[:200]}"}
    try:
        return json.loads(r.stdout)
    except ValueError as exc:
        return {"error": f"{argv[0]}: not JSON ({exc})"}


def backing_disk(source: str, run: Any = subprocess.run) -> str | None:
    """The whole-disk kernel name under a mount source (/dev/root, /dev/sda1, a dm device, ...)."""
    source = re.sub(r"\[[^\]]*\]$", "", source)  # btrfs subvolume suffix: /dev/mapper/root[/@]
    dev = os.path.realpath(source) if source.startswith("/dev/") else source
    try:  # -s: the device and everything under it (partition -> disk, dm/crypt -> partition -> disk)
        r = run(["lsblk", "-nso", "KNAME,TYPE", dev], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    disks = [ln.split()[0] for ln in r.stdout.splitlines() if len(ln.split()) == 2 and ln.split()[1] == "disk"]
    return disks[0] if r.returncode == 0 and disks else None


def disk_facts(directory: Path, fio: str | None, run: Any = subprocess.run,
               sys_block: str = "/sys/block") -> dict[str, Any]:
    need(directory.is_dir(), f"disk-facts: {directory} is not a directory")
    mnt = _cmd_json(["findmnt", "-J", "-o", "SOURCE,FSTYPE,OPTIONS,TARGET", "-T", str(directory)], run)
    fs = (mnt.get("filesystems") or [{}])[0] if isinstance(mnt, dict) else {}
    disk = backing_disk(str(fs.get("source") or ""), run) if fs.get("source") else None
    queue: dict[str, Any] = {}
    if disk:
        for f in QUEUE_FILES:
            queue[f] = _read(f"{sys_block}/{disk}/queue/{f}").strip() or None
        queue["model"] = _read(f"{sys_block}/{disk}/device/model").strip() or None
        queue["vendor"] = _read(f"{sys_block}/{disk}/device/vendor").strip() or None
    out: dict[str, Any] = {"dir": str(directory), "mount": fs or mnt, "backing_disk": disk, "queue": queue,
                           "lsblk": _cmd_json(["lsblk", "-J", "-b", "-o", LSBLK_COLS], run),
                           "fsync_probe": fsync_probe(directory), "fio": None, "captured_at": utc_now()}
    if fio:
        # fio writes into a private directory under `directory`, removed whatever happens (nothing else touched).
        with tempfile.TemporaryDirectory(prefix=".rkvenue-fio-", dir=directory) as fio_dir:
            doc = _cmd_json([fio, f"--directory={fio_dir}", *FIO_ARGS], run)
        if isinstance(doc, dict) and "error" not in doc:
            try:
                out["fio"] = fio_summary(doc)
            except (KeyError, IndexError, TypeError) as exc:
                out["fio"] = {"error": f"unexpected fio JSON: {exc}"}
        else:
            out["fio"] = doc
    else:
        out["fio"] = {"error": "fio not installed"}
    return out


# --------------------------------------------------------------------------- CLI
def _dump(obj: Any, out: str | None) -> None:
    text = json.dumps(obj, indent=2) + "\n"
    if out:
        Path(out).write_text(text)
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="venue.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-params").add_argument("params")
    s = sub.add_parser("k3s-fetch"); s.add_argument("--version", required=True); s.add_argument("--dest", required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("fetch"); s.add_argument("what", choices=("cni", "kubectl")); s.add_argument("--dest", required=True)
    s = sub.add_parser("rc-verify"); s.add_argument("--rc", required=True); s.add_argument("--bin-dir", required=True); s.add_argument("--out")
    s = sub.add_parser("creds"); s.add_argument("--kubeconfig", required=True); s.add_argument("--out-dir", required=True)
    s = sub.add_parser("pods"); s.add_argument("--node", required=True); s.add_argument("--count", type=int, required=True)
    s = sub.add_parser("bootstrap-kubeconfig"); s.add_argument("--server", required=True); s.add_argument("--ca", required=True); s.add_argument("--token-file", required=True)
    s = sub.add_parser("cni-conf"); s.add_argument("--subnet", required=True); s.add_argument("--ipam-dir", required=True)
    s = sub.add_parser("workload"); s.add_argument("--endpoint", action="append", required=True, help="NAME=KUBECONFIG[@https://IP:PORT]")
    s.add_argument("--rate", type=float, required=True); s.add_argument("--max-seconds", type=float, required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("bpftool-locate"); s.add_argument("--local-only", action="store_true"); s.add_argument("--dest-dir", required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("idle-probe"); s.add_argument("--target", choices=("rustkube", "k3s"), required=True); s.add_argument("--machines", required=True)
    s.add_argument("--window", type=int, required=True); s.add_argument("--bpftool", required=True, help="bpftool-locate output"); s.add_argument("--out", required=True)
    s = sub.add_parser("three-node-file"); s.add_argument("--target", choices=("rustkube", "k3s"), required=True)
    s.add_argument("--verify", required=True, help="rc-verify.json (rustkube) | k3s-verify.json (k3s)"); s.add_argument("--idle", required=True)
    s.add_argument("--facts", required=True, help="venue-facts.json"); s.add_argument("--pods", type=int, required=True); s.add_argument("--settle", type=int, required=True)
    s.add_argument("--report", action="append", required=True, help="NODE=measure.py report"); s.add_argument("--out", required=True)
    sub.add_parser("validate-three-node").add_argument("file")
    s = sub.add_parser("facts"); s.add_argument("--mode", required=True); s.add_argument("--vm-type", required=True)
    s.add_argument("--measure-py", required=True); s.add_argument("--tools-commit", required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("disk-facts"); s.add_argument("--dir", required=True); s.add_argument("--fio"); s.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check-params":
            errs = check_params(read_env(Path(a.params).read_text()))
            for e in errs:
                print(f"params: {e}", file=sys.stderr)
            return 64 if errs else 0
        if a.cmd == "k3s-fetch":
            bin_url, sums_url = k3s_release_urls(a.version)
            dest = Path(a.dest)
            dest.mkdir(parents=True, exist_ok=True)
            download(sums_url, dest / "sha256sum-amd64.txt")
            want = parse_sha256sums((dest / "sha256sum-amd64.txt").read_text(), "k3s")
            got = fetch_pinned(bin_url, want, dest / "k3s")
            os.chmod(dest / "k3s", 0o755)
            _dump({"version": a.version, "url": bin_url, "checksums_url": sums_url, "sha256": got}, a.out)
        elif a.cmd == "fetch":
            if a.what == "cni":
                fetch_pinned(CNI_URL, CNI_SHA256, Path(a.dest))
            else:
                _v, url, sha = pinned_kubectl()
                fetch_pinned(url, sha, Path(a.dest))
                os.chmod(a.dest, 0o755)
        elif a.cmd == "rc-verify":
            _dump(rc_verify(Path(a.rc), Path(a.bin_dir)), a.out)
        elif a.cmd == "creds":
            print(write_creds(Path(a.kubeconfig), Path(a.out_dir)))
        elif a.cmd == "pods":
            _dump(pods_manifest(a.node, a.count), None)
        elif a.cmd == "bootstrap-kubeconfig":
            tok = [t for t in Path(a.token_file).read_text().split() if not t.startswith("#")][-1]
            sys.stdout.write(bootstrap_kubeconfig(a.server, Path(a.ca).read_bytes(), tok))
        elif a.cmd == "cni-conf":
            _dump(cni_conflist(a.subnet, a.ipam_dir), None)
        elif a.cmd == "workload":
            need(0.5 <= a.rate <= 50, "rate outside [0.5, 50]")
            return run_workload(a.endpoint, a.rate, a.max_seconds, Path(a.out))
        elif a.cmd == "bpftool-locate":
            info = locate_bpftool(not a.local_only, Path(a.dest_dir))
            _dump(info, a.out)
            for line in info["attempts"]:
                print(f"bpftool-locate: {line}", file=sys.stderr)
            return 0 if info["available"] else 3  # 3: none works -> idle probe uses method c
        elif a.cmd == "idle-probe":
            machines = a.machines.split(",")
            need(len(machines) == 3 and len(set(machines)) == 3, "idle-probe needs 3 distinct machines")
            _dump(idle_probe(a.target, machines, a.window, json.loads(Path(a.bpftool).read_text())), a.out)
        elif a.cmd == "three-node-file":
            reports = {}
            for spec in a.report:
                node, _, path = spec.partition("=")
                reports[node] = json.loads(Path(path).read_text())
            doc = build_three_node(a.target, json.loads(Path(a.verify).read_text()), json.loads(Path(a.idle).read_text()),
                                   reports, json.loads(Path(a.facts).read_text()), a.pods, a.settle)
            _dump(doc, a.out)
        elif a.cmd == "validate-three-node":
            errs = validate_three_node(json.loads(Path(a.file).read_text()))
            for e in errs:
                print(f"invalid: {e}", file=sys.stderr)
            return 1 if errs else 0
        elif a.cmd == "facts":
            _dump(venue_facts(a.mode, a.vm_type, Path(a.measure_py), a.tools_commit), a.out)
        elif a.cmd == "disk-facts":
            doc = disk_facts(Path(a.dir), a.fio)
            _dump(doc, a.out)
            fp, fio = doc["fsync_probe"], doc["fio"] or {}
            print(f"disk-facts: {doc['backing_disk']} model={doc['queue'].get('model')} "
                  f"fs={(doc['mount'] or {}).get('fstype')} probe p50={fp['p50_us']}us p99={fp['p99_us']}us "
                  f"fio p99={fio.get('fdatasync_p99_us', fio.get('error'))}", file=sys.stderr)
    except (VenueError, OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"venue.py {a.cmd}: FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
