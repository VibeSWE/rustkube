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

three-node-measurement.json (`rustkube.three-node-measurement/v1`, three-rustkube only; `idle-probe`,
`three-node-file`, `validate-three-node`) sources:
  * pss_mib: measure.py by_role.control_plane.pss_bytes, from exact smaps_rollup (voter plus agent).
  * idle_wakeups_per_s: after the workload stops and SETTLE seconds pass, schedstat nr_wakeups summed over every
    task of each node's control-plane processes, over IDLE_WINDOW seconds. The window is retried if a task
    exits; the run fails after 3 tries.
  * sched_yield: an `strace -c -f` count over a separate window. strace writes no summary when there were zero
    calls, so 0 is accepted only when every task showed strace as its TracerPid.
  * bpf_maps_mib: `bpftool -j map show` bytes_memlock of maps owned by the node's processes. This needs bpftool
    skeleton (pid) support, otherwise the run FAILS. If bpftool is absent, the value is 0 and the `method`
    field says it was NOT measured.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import http.client
import importlib.util
import json
import math
import os
import platform
import re
import shlex
import signal
import socket
import ssl
import subprocess
import sys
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
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DURATION_RE = re.compile(r"^([0-9]+)(s|m|h)$")
RK_BINS = ("rustkube-server-single", "rustkube", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
CNI_URL = "https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz"
CNI_SHA256 = "58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
PAUSE_IMAGE = "registry.k8s.io/pause:3.10"
# measure.py RUSTKUBE_CONTROL_NAMES as seen in /proc/<pid>/comm (15-char truncation of rustkube-server-single).
RK_CONTROL_COMMS = frozenset({"rustkube-server", "rustkube"})
RK_VOTER_COMM = "rustkube-server"
NSPAWN_CGROUP_RE = re.compile(r"/systemd-nspawn@([A-Za-z0-9_.-]+)\.service(?:/|$)")
THREE_NODE_SCHEMA = "rustkube.three-node-measurement/v1"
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


def bpf_memlock_for_pids(maps: Any, pids: set[int]) -> tuple[int, int]:
    need(isinstance(maps, list), "bpftool map show JSON is not a list")
    total = count = 0
    for m in maps:
        owners = {p.get("pid") for p in (m.get("pids") or []) if isinstance(p, dict)}
        if owners & pids:
            mem = m.get("bytes_memlock")
            need(isinstance(mem, int) and not isinstance(mem, bool) and mem >= 0, f"map {m.get('id')}: no bytes_memlock")
            total, count = total + mem, count + 1
    return total, count


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def machine_pids(proc: str = "/proc") -> dict[str, dict[str, set[int]]]:
    """{machine: {"control": pids, "all": pids}} for every process inside a systemd-nspawn@ machine."""
    out: dict[str, dict[str, set[int]]] = {}
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        m = machine_of_cgroup(_read(f"{proc}/{d}/cgroup"))
        if m is None:
            continue
        e = out.setdefault(m, {"control": set(), "voter": set(), "all": set()})
        e["all"].add(int(d))
        comm = _read(f"{proc}/{d}/comm").strip()
        if comm in RK_CONTROL_COMMS:
            e["control"].add(int(d))
        if comm == RK_VOTER_COMM:
            e["voter"].add(int(d))
    return out


def task_wakeups(pids: set[int]) -> dict[int, int]:
    out: dict[int, int] = {}
    for pid in pids:
        for tid in os.listdir(f"/proc/{pid}/task"):
            n = parse_sched_wakeups(_read(f"/proc/{pid}/task/{tid}/sched"))
            need(n is not None, f"/proc/{pid}/task/{tid}/sched has no nr_wakeups (CONFIG_SCHED_DEBUG/SCHEDSTATS?)")
            out[int(tid)] = n
    return out


def idle_probe(machines: list[str], window: int) -> dict[str, Any]:
    need(_read("/proc/sys/kernel/sched_schedstats").strip() == "1",
         "kernel.sched_schedstats is not 1: nr_wakeups would not count (run-venue.sh enables it at start)")
    found = machine_pids()
    res: dict[str, Any] = {"window_s": window, "nodes": {}}
    for m in machines:
        e = found.get(m)
        need(e is not None and len(e["voter"]) == 1 and e["control"], f"{m}: expected one rustkube voter + control processes")
    # 1) wakeups: nr_wakeups summed over every task of the control-plane processes, one shared window
    for attempt in range(3):
        t0 = {m: task_wakeups(found[m]["control"]) for m in machines}
        time.sleep(window)
        t1 = {m: task_wakeups(found[m]["control"]) for m in machines}
        deltas = {m: wakeup_delta(t0[m], t1[m]) for m in machines}
        if not any(v for _d, v in deltas.values()):
            break
        need(attempt < 2, f"control-plane tasks kept exiting inside the wakeup window: {deltas}")
    for m in machines:
        res["nodes"][m] = {"control_pids": sorted(found[m]["control"]),
                           "idle_wakeups_per_s": round(deltas[m][0] / window, 3)}
    # 2) sched_yield: strace -c on the same processes (separate window: ptrace stops would inflate wakeups)
    procs = {}
    with tempfile.TemporaryDirectory() as td:
        for m in machines:
            args = ["strace", "-c", "-f", "-q", "-e", "trace=sched_yield", "-o", f"{td}/{m}"]
            for pid in sorted(found[m]["control"]):
                args += ["-p", str(pid)]
            procs[m] = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(3)
        attached = {}
        for m, p in procs.items():  # kernel-level proof that EVERY task is traced by this strace
            tids = [(pid, t) for pid in found[m]["control"] for t in os.listdir(f"/proc/{pid}/task")]
            attached[m] = bool(tids) and all(tracer_pid(_read(f"/proc/{pid}/task/{t}/status")) == p.pid
                                             for pid, t in tids)
        time.sleep(window)
        for m, p in procs.items():
            p.send_signal(signal.SIGINT)
        for m, p in procs.items():
            _out, err = p.communicate(timeout=60)
            res["nodes"][m]["sched_yield"] = parse_strace_count(_read(f"{td}/{m}") + (err or ""), attached[m])
            res["nodes"][m]["strace_attach_verified"] = attached[m]
    # 3) BPF maps owned by any process of the node (bpftool needs pid attribution = skeleton support)
    try:
        ver = json.loads(subprocess.run(["bpftool", "-j", "version"], capture_output=True, text=True,
                                        timeout=30, check=True).stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        ver = None
    if ver is None:
        res["bpf_method"] = "bpftool unavailable on the VM: bpf_maps_mib reported as 0 (NOT measured)"
        for m in machines:
            res["nodes"][m]["bpf_maps_mib"] = 0.0
    else:
        need((ver.get("features") or {}).get("skeletons") is True,
             "bpftool lacks skeleton (pid attribution) support: per-node BPF memory cannot be attributed")
        maps = json.loads(subprocess.run(["bpftool", "-j", "map", "show"], capture_output=True, text=True,
                                         timeout=60, check=True).stdout or "[]")
        res["bpf_method"] = "bpftool -j map show: bytes_memlock of maps whose owner pids are in the node's machine cgroup"
        for m in machines:
            b, n = bpf_memlock_for_pids(maps, found[m]["all"])
            res["nodes"][m].update(bpf_maps_mib=round(b / MIB, 4), bpf_map_count=n)
    return res


# --------------------------------------------------------------------------- three-node measurement file
def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def validate_three_node(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["not a JSON object"]
    want = {"schema", "commit", "binaries", "nodes", "captured_at", "method"}
    if set(doc) != want:
        errs.append(f"keys {sorted(doc)} != {sorted(want)}")
    if doc.get("schema") != THREE_NODE_SCHEMA:
        errs.append(f"schema must be {THREE_NODE_SCHEMA}")
    if not (isinstance(doc.get("commit"), str) and HEX40.match(doc["commit"])):
        errs.append("commit must be 40-hex")
    bins = doc.get("binaries")
    if not (isinstance(bins, dict) and "rustkube-server-single" in bins
            and all(isinstance(k, str) and isinstance(v, str) and HEX64.match(v) for k, v in bins.items())):
        errs.append("binaries must map names (incl. rustkube-server-single) to sha256 hex")
    for k in ("captured_at", "method"):
        if not (isinstance(doc.get(k), str) and doc[k].strip()):
            errs.append(f"{k} must be a non-empty string")
    nodes = doc.get("nodes")
    if not (isinstance(nodes, list) and len(nodes) == 3):
        return errs + ["nodes must be a list of exactly 3"]
    names = set()
    for i, n in enumerate(nodes):
        if not isinstance(n, dict) or set(n) != {"node", "pss_mib", "bpf_maps_mib", "idle_wakeups_per_s", "sched_yield"}:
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
    if len(names) != 3:
        errs.append("node names must be distinct")
    return errs


def control_plane_pss_mib(report: Any) -> float:
    mem = (((report or {}).get("summary") or {}).get("memory_process") or {})
    pss = ((mem.get("by_role") or {}).get("control_plane") or {}).get("pss_bytes")
    need(_num(pss) and pss > 0, "measure.py report has no control-plane PSS")
    need(mem.get("pss_approximate") is not True, "measure.py control-plane PSS is approximate (no smaps_rollup)")
    need((report.get("target") or {}).get("detected") == "rustkube", "report is not a rustkube capture")
    return float(pss) / MIB


def build_three_node(rc: dict[str, Any], idle: dict[str, Any], reports: dict[str, Any]) -> dict[str, Any]:
    need(sorted(reports) == sorted(idle.get("nodes", {})) and len(reports) == 3, "reports and idle probe cover different nodes")
    nodes = []
    for name in sorted(reports):
        hn = ((reports[name].get("host") or {}).get("hostname") or "").split(".")[0]
        need(hn == name, f"report for {name} was captured on host {hn!r}")
        i = idle["nodes"][name]
        nodes.append({"node": name, "pss_mib": round(control_plane_pss_mib(reports[name]), 3),
                      "bpf_maps_mib": float(i["bpf_maps_mib"]), "idle_wakeups_per_s": float(i["idle_wakeups_per_s"]),
                      "sched_yield": int(i["sched_yield"])})
    doc = {"schema": THREE_NODE_SCHEMA, "commit": rc["commit"],
           "binaries": {k: v["sha256"] for k, v in sorted(rc["binaries"].items())},
           "nodes": nodes, "captured_at": utc_now(),
           "method": ("3 HA voters (rustkube-server-single server --ha-cluster) + rustkube agent, one systemd-nspawn "
                      "node each on one privileged gboat VM; pss_mib = measure.py summary by_role.control_plane.pss_bytes "
                      "(smaps_rollup, voter + agent) under the paced workload; idle (workload stopped, pods running): "
                      f"idle_wakeups_per_s = schedstat nr_wakeups summed over every task of the control-plane processes "
                      f"over {idle['window_s']} s; sched_yield = strace -c -f count over a separate {idle['window_s']} s "
                      f"window; {idle['bpf_method']}")}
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
    s = sub.add_parser("idle-probe"); s.add_argument("--machines", required=True); s.add_argument("--window", type=int, required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("three-node-file"); s.add_argument("--rc-verify", required=True); s.add_argument("--idle", required=True)
    s.add_argument("--report", action="append", required=True, help="NODE=measure.py report"); s.add_argument("--out", required=True)
    sub.add_parser("validate-three-node").add_argument("file")
    s = sub.add_parser("facts"); s.add_argument("--mode", required=True); s.add_argument("--vm-type", required=True)
    s.add_argument("--measure-py", required=True); s.add_argument("--tools-commit", required=True); s.add_argument("--out", required=True)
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
        elif a.cmd == "idle-probe":
            machines = a.machines.split(",")
            need(len(machines) == 3 and len(set(machines)) == 3, "idle-probe needs 3 distinct machines")
            _dump(idle_probe(machines, a.window), a.out)
        elif a.cmd == "three-node-file":
            reports = {}
            for spec in a.report:
                node, _, path = spec.partition("=")
                reports[node] = json.loads(Path(path).read_text())
            doc = build_three_node(json.loads(Path(a.rc_verify).read_text()), json.loads(Path(a.idle).read_text()), reports)
            _dump(doc, a.out)
        elif a.cmd == "validate-three-node":
            errs = validate_three_node(json.loads(Path(a.file).read_text()))
            for e in errs:
                print(f"invalid: {e}", file=sys.stderr)
            return 1 if errs else 0
        elif a.cmd == "facts":
            _dump(venue_facts(a.mode, a.vm_type, Path(a.measure_py), a.tools_commit), a.out)
    except (VenueError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"venue.py {a.cmd}: FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
