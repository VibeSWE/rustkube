#!/usr/bin/env python3
"""Build-graph test gate `dogfood-scheduler-on-k3s`.

`rustkube scheduler` (the shipped `rustkube` binary) runs `rk-scheduler`
against a cluster as a SECONDARY scheduler (`schedulerName: rustkube`) plus a
read-only SHADOW of `default-scheduler`. Exit criteria checked here:

  1. A `schedulerName: rustkube` Deployment is placed by rk-scheduler: its pods
     are bound (by the scheduler's own ServiceAccount, seen in the audit log /
     its `Scheduled` Events) and Running.
  2. Shadow decisions are feasible in 100% of cases: the binary's own oracle
     reports `infeasible == 0` / `feasiblePpm == 1000000`, AND this harness
     re-checks every shadow pick with a third, independent Python oracle
     against the live Node / Pod objects, AND each fixture pod's pick lies in
     its hand-computed feasible node set (tainted, cordoned, full,
     affinity-filtered and resource-filtered nodes included).
  3. Zero writes for default-scheduler pods: no `pods/binding`, `pods/status`
     or Event by the scheduler identities for any of them (sandbox: the API
     server audit log, keyed by the ServiceAccount username; both modes: the
     Events and pod conditions). The `--shadow-only` identity makes zero
     writes of any kind.
  4. RSS and wakeups recorded: the final report carries `process.rssKiB`,
     `peakRssKiB`, context switches and the event-loop `stats.wakeups`; an
     idle window's wakeup delta is recorded too.

Modes
-----
  --self-test                  offline checks (oracle, report / audit / event
                               parsing, signal + process-group teardown,
                               private tempdir confinement, report / exit-code
                               agreement); no binaries, no network.
  --bin-dir DIR                sandbox: the release `rustkube-server-single`
                               (`--fake-runtime --enable-agent-join`) plus
                               fixture Nodes, all in a private tempdir.
  --bin-dir DIR --kubeconfig KC --confirm-context CTX
                               an EXISTING test cluster (e.g. a test-VM K3s).
                               Never creates Nodes; everything lives in a fresh
                               namespace that is deleted afterwards. Refuses to
                               run unless CTX is the kubeconfig's current
                               context. Never point this at a production /
                               homelab cluster without an explicit go-ahead.

Every check uses `expect()` (never `assert`), so the gate behaves identically
under `python3`, `python3 -O` and `python3 -B -OO`. Exit status: 0 pass, 1
fail, 2 usage, 130 / 143 interrupted (SIGINT / SIGTERM, after tearing down
every child process group and the private tempdir). The final summary line
(`{"gate": ..., "ok": ..., "exitCode": ...}`) always agrees with the exit
status.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

GATE = "dogfood-scheduler-on-k3s"
TOOL_DIR = Path(__file__).resolve().parent
RBAC_READ = TOOL_DIR / "rbac-shadow-readonly.yaml"
RBAC_SECONDARY = TOOL_DIR / "rbac-secondary.yaml"
SYSTEM_NS = "rustkube-system"
SA_SECONDARY = "rustkube-scheduler"
SA_SHADOW = "rustkube-scheduler-shadow"
PROFILE = "rustkube"
ZONE = "dogfood.rustkube.io/zone"
GEN = "dogfood.rustkube.io/gen"
DEDICATED = "dogfood.rustkube.io/dedicated"
CP_NODE = "rk-dogfood-cp"
STARTUP_TIMEOUT_S = 90.0
# Event-loop wakeups tolerated during the idle window (node heartbeats and
# informer resyncs may wake it; a polling loop would blow far past this).
IDLE_WAKEUP_BUDGET = 200
IDLE_WINDOW_S = 5.0
WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection"}
NOT_READY_TOLERATIONS = [
    {"key": "node.kubernetes.io/not-ready", "operator": "Exists"},
    {"key": "node.kubernetes.io/unreachable", "operator": "Exists"},
]


class Interrupted(Exception):
    """SIGINT / SIGTERM received; carries the conventional exit status."""

    def __init__(self, code: int) -> None:
        super().__init__(f"interrupted (exit {code})")
        self.code = code


def expect(cond: object, msg: object = "check failed") -> None:
    """Always-on check that `python3 -O` / `-OO` cannot strip."""
    if not cond:
        raise AssertionError(str(msg))


def log(msg: str) -> None:
    print(f"==> [{GATE}] {msg}", file=sys.stderr, flush=True)


# ===========================================================================
# Signals and process groups
# ===========================================================================


class SignalGuard:
    """Turns SIGINT / SIGTERM into `Interrupted` (so every `with` block tears
    down its children), and lets cleanup run with the signals deferred."""

    def __init__(self) -> None:
        self._old: dict[int, object] = {}
        self._deferred: int | None = None
        self._defer_depth = 0

    def _handler(self, signum: int, _frame) -> None:
        code = 130 if signum == signal.SIGINT else 143
        if self._defer_depth:
            self._deferred = self._deferred or code
            return
        raise Interrupted(code)

    def __enter__(self) -> SignalGuard:
        for s in (signal.SIGINT, signal.SIGTERM):
            self._old[s] = signal.signal(s, self._handler)
        return self

    def __exit__(self, *exc) -> None:
        for s, h in self._old.items():
            signal.signal(s, h)

    @contextlib.contextmanager
    def deferred(self):
        self._defer_depth += 1
        try:
            yield
        finally:
            self._defer_depth -= 1
            if not self._defer_depth and self._deferred is not None:
                code, self._deferred = self._deferred, None
                raise Interrupted(code)


GUARD = SignalGuard()


def group_alive(pgid: int) -> bool:
    """`True` while any non-zombie process is in process group `pgid`."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        out = subprocess.run(["ps", "-e", "-o", "pgid=,stat="], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return True
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == str(pgid) and not parts[1].startswith("Z"):
            return True
    return False


class ProcGroup:
    """A child started in its own session / process group; `stop()` sends
    `sig` to the WHOLE group, escalates to SIGKILL after `grace` seconds and
    reaps it. Never signals anything outside that group."""

    def __init__(self, argv: list[str], *, stdout, stderr, env: dict | None = None) -> None:
        with GUARD.deferred():
            self.proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=env, start_new_session=True
            )
            self.pgid = self.proc.pid
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.proc.poll()

    def stop(self, sig: int = signal.SIGTERM, grace: float = 30.0) -> int | None:
        with GUARD.deferred():
            if self.proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.pgid, sig)
                try:
                    self.proc.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    pass
            self.returncode = self.proc.poll()
            # The leader may be gone while grandchildren linger.
            deadline = time.monotonic() + 5
            while group_alive(self.pgid) and time.monotonic() < deadline:
                time.sleep(0.05)
            if group_alive(self.pgid):
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.pgid, signal.SIGKILL)
            if self.proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.pgid, signal.SIGKILL)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.proc.wait(timeout=10)
            if self.returncode is None:
                self.returncode = self.proc.poll()
            return self.returncode


# ===========================================================================
# Private work directory
# ===========================================================================


class Workdir:
    """A fresh `0700` directory created by `mkdtemp` under `$TMPDIR`. Cleanup
    removes exactly that directory (verified by device + inode and that it is
    still a real directory, never a symlink), so nothing that existed before
    the run, or lives beside it, is ever deleted."""

    def __init__(self, prefix: str = "rk-dogfood-sched-", keep: bool = False) -> None:
        self.base = Path(tempfile.gettempdir()).resolve()
        self.path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(self.base)))
        st = os.lstat(self.path)
        self._ident = (st.st_dev, st.st_ino)
        self.keep = keep
        expect(stat.S_IMODE(st.st_mode) == 0o700, f"workdir {self.path} mode {oct(st.st_mode)}")

    def __enter__(self) -> Workdir:
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()

    def cleanup(self) -> bool:
        if self.keep:
            log(f"keeping workdir {self.path}")
            return False
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self._ident:
            log(f"refusing to remove {self.path}: no longer the directory this run created")
            return False
        if self.path.parent != self.base:
            return False
        shutil.rmtree(self.path, ignore_errors=True)
        return True


# ===========================================================================
# Quantities and the independent feasibility oracle (third implementation)
# ===========================================================================

_BIN = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}
_DEC = {"n": -9, "u": -6, "m": -3, "": 0, "k": 3, "M": 6, "G": 9, "T": 12, "P": 15, "E": 18}
_QTY = re.compile(r"^([+-]?[0-9.]+)(?:[eE]([+-]?[0-9]+))?([a-zA-Z]*)$")


def milli(q: object) -> int:
    """Kubernetes quantity -> milli-units (rounded up)."""
    if isinstance(q, (int, float)):
        return int(q * 1000)
    m = _QTY.match(str(q).strip())
    expect(m is not None, f"bad quantity {q!r}")
    num, exp, suffix = m.group(1), m.group(2), m.group(3)
    from decimal import ROUND_CEILING, Decimal

    v = Decimal(num) * 1000
    if exp:
        v = v.scaleb(int(exp))
    if suffix in _BIN:
        v *= _BIN[suffix]
    else:
        expect(suffix in _DEC, f"bad quantity suffix {q!r}")
        v = v.scaleb(_DEC[suffix])
    return int(v.to_integral_value(rounding=ROUND_CEILING))


def tolerates(t: dict, taint: dict) -> bool:
    if t.get("effect") and t["effect"] != taint.get("effect"):
        return False
    if t.get("key") and t["key"] != taint.get("key"):
        return False
    op = t.get("operator") or "Equal"
    if op == "Exists":
        return True
    return op == "Equal" and bool(t.get("key")) and (t.get("value") or "") == (taint.get("value") or "")


def _req_ok(r: dict, value: str | None) -> bool:
    op, vals = r.get("operator"), r.get("values") or []
    if op == "In":
        return value is not None and value in vals
    if op == "NotIn":
        return value is None or value not in vals
    if op == "Exists":
        return value is not None
    if op == "DoesNotExist":
        return value is None
    if op in ("Gt", "Lt") and value is not None and len(vals) == 1:
        try:
            a, b = int(value), int(vals[0])
        except ValueError:
            return False
        return a > b if op == "Gt" else a < b
    return False


def pod_requests(pod: dict) -> dict[str, int]:
    spec = pod.get("spec", {})

    def reqs(c: dict) -> dict[str, int]:
        return {k: milli(v) for k, v in ((c.get("resources") or {}).get("requests") or {}).items()}

    total: dict[str, int] = {}
    for c in spec.get("containers") or []:
        for k, v in reqs(c).items():
            total[k] = total.get(k, 0) + v
    side: dict[str, int] = {}
    init_max: dict[str, int] = {}
    for c in spec.get("initContainers") or []:
        r = reqs(c)
        if c.get("restartPolicy") == "Always":
            for k, v in r.items():
                side[k] = side.get(k, 0) + v
            peak = dict(side)
        else:
            peak = dict(side)
            for k, v in r.items():
                peak[k] = peak.get(k, 0) + v
        for k, v in peak.items():
            init_max[k] = max(init_max.get(k, 0), v)
    for k, v in side.items():
        total[k] = total.get(k, 0) + v
    for k, v in init_max.items():
        total[k] = max(total.get(k, 0), v)
    for k, v in ((spec.get("resources") or {}).get("requests") or {}).items():
        total[k] = milli(v)
    for k, v in (spec.get("overhead") or {}).items():
        total[k] = total.get(k, 0) + milli(v)
    return total


def _host_ports(pod: dict) -> list[tuple[str, str, int]]:
    spec = pod.get("spec", {})
    out = []
    for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
        for p in c.get("ports") or []:
            if int(p.get("hostPort") or 0) > 0:
                out.append((p.get("protocol") or "TCP", p.get("hostIP") or "0.0.0.0", int(p["hostPort"])))
    return out


def node_admits(pod: dict, node: dict, node_pods: list[dict]) -> str | None:
    """`None` when kube-scheduler's node-local Filter plugins admit `node`,
    else the first failing plugin. `node_pods`: assigned, non-terminal pods
    on `node` (excluding `pod`)."""
    spec, name = pod.get("spec", {}), node["metadata"]["name"]
    tols = spec.get("tolerations") or []
    if spec.get("nodeName") and spec["nodeName"] != name:
        return "NodeName"
    if (node.get("spec") or {}).get("unschedulable"):
        cordon = {"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"}
        if not any(tolerates(t, cordon) for t in tols):
            return "NodeUnschedulable"
    for taint in (node.get("spec") or {}).get("taints") or []:
        if taint.get("effect") in ("NoSchedule", "NoExecute") and not any(tolerates(t, taint) for t in tols):
            return f"TaintToleration({taint.get('key')})"
    labels = node["metadata"].get("labels") or {}
    for k, v in (spec.get("nodeSelector") or {}).items():
        if labels.get(k) != v:
            return f"NodeAffinity(nodeSelector {k})"
    req = (((spec.get("affinity") or {}).get("nodeAffinity") or {}).get("requiredDuringSchedulingIgnoredDuringExecution"))
    if req is not None:
        def term_ok(t: dict) -> bool:
            exprs, fields = t.get("matchExpressions") or [], t.get("matchFields") or []
            if not exprs and not fields:
                return False
            return all(_req_ok(r, labels.get(r["key"])) for r in exprs) and all(
                r.get("key") == "metadata.name" and r.get("operator") in ("In", "NotIn") and _req_ok(r, name)
                for r in fields
            )

        if not any(term_ok(t) for t in req.get("nodeSelectorTerms") or []):
            return "NodeAffinity(required)"
    want_ports = _host_ports(pod)
    for other in node_pods:
        for up, uip, uport in _host_ports(other):
            for wp, wip, wport in want_ports:
                if uport == wport and up == wp and ("0.0.0.0" in (uip, wip) or uip == wip):
                    return "NodePorts"
    alloc = {k: milli(v) for k, v in ((node.get("status") or {}).get("allocatable") or {}).items()}
    if len(node_pods) + 1 > alloc.get("pods", 0) // 1000:
        return "NodeResourcesFit(pods)"
    used: dict[str, int] = {}
    for p in node_pods:
        for k, v in pod_requests(p).items():
            used[k] = used.get(k, 0) + v
    for k, v in pod_requests(pod).items():
        checked = k in ("cpu", "memory", "ephemeral-storage") or k.startswith("hugepages-") or "/" in k
        if v > 0 and checked and v > alloc.get(k, 0) - used.get(k, 0):
            return f"NodeResourcesFit({k})"
    return None


def as_pending(pod: dict) -> dict:
    """`pod` as the scheduler saw it before binding (no `spec.nodeName`)."""
    spec = {k: v for k, v in (pod.get("spec") or {}).items() if k != "nodeName"}
    return {**pod, "spec": spec}


def feasible_set(pod: dict, nodes: list[dict], pods: list[dict]) -> set[str]:
    key = (pod["metadata"].get("namespace"), pod["metadata"]["name"])
    out = set()
    for n in nodes:
        name = n["metadata"]["name"]
        on = [
            p
            for p in pods
            if (p.get("spec") or {}).get("nodeName") == name
            and (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")
            and (p["metadata"].get("namespace"), p["metadata"]["name"]) != key
        ]
        if node_admits(pod, n, on) is None:
            out.add(name)
    return out


# ===========================================================================
# Fixtures (sandbox)
# ===========================================================================


def fixture_nodes() -> list[dict]:
    """Fake Nodes (no kubelet) that each exclude the others for some pod
    shape. `dogfood-full` admits no pod at all (`pods: 0`)."""

    def mk(name, labels, cpu="4", pods="110", taints=None, unschedulable=False):
        return {
            "name": name,
            "labels": labels,
            "taints": taints or [],
            "unschedulable": unschedulable,
            "allocatable": {"cpu": cpu, "memory": "8Gi", "pods": pods, "ephemeral-storage": "20Gi"},
        }

    return [
        mk("dogfood-zone-b", {ZONE: "b", GEN: "3"}),
        mk("dogfood-gpu", {ZONE: "c", GEN: "4"}, taints=[{"key": DEDICATED, "value": "gpu", "effect": "NoSchedule"}]),
        mk("dogfood-cordoned", {ZONE: "b", GEN: "3"}, unschedulable=True),
        mk("dogfood-big", {ZONE: "d", GEN: "9"}, cpu="256"),
        mk("dogfood-full", {ZONE: "b", GEN: "3"}, pods="0"),
    ]


def affinity(*exprs: dict) -> dict:
    return {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": list(exprs)}]}}}


def default_pod(name: str, ns: str, *, cpu: str = "10m", extra_tol=(), node_selector=None, aff=None) -> dict:
    spec: dict = {
        "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10", "resources": {"requests": {"cpu": cpu, "memory": "16Mi"}}}],
        "tolerations": NOT_READY_TOLERATIONS + list(extra_tol),
        "terminationGracePeriodSeconds": 0,
    }
    if node_selector:
        spec["nodeSelector"] = node_selector
    if aff:
        spec["affinity"] = aff
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": {"dogfood": "default"}}, "spec": spec}


def sandbox_default_pods(ns: str, cp: str) -> dict[str, tuple[dict, set[str]]]:
    """name -> (manifest, hand-computed feasible node set)."""
    gpu_tol = {"key": DEDICATED, "operator": "Equal", "value": "gpu", "effect": "NoSchedule"}
    cordon_tol = {"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "effect": "NoSchedule"}
    return {
        "d-any": (default_pod("d-any", ns), {cp, "dogfood-zone-b", "dogfood-big"}),
        "d-zone-b": (default_pod("d-zone-b", ns, node_selector={ZONE: "b"}), {"dogfood-zone-b"}),
        "d-gpu": (default_pod("d-gpu", ns, extra_tol=[gpu_tol], aff=affinity({"key": ZONE, "operator": "In", "values": ["c"]})), {"dogfood-gpu"}),
        "d-big": (default_pod("d-big", ns, cpu="200"), {"dogfood-big"}),
        "d-cordon-ok": (default_pod("d-cordon-ok", ns, extra_tol=[cordon_tol], node_selector={ZONE: "b"}), {"dogfood-zone-b", "dogfood-cordoned"}),
        "d-unlabeled": (default_pod("d-unlabeled", ns, aff=affinity({"key": ZONE, "operator": "DoesNotExist"})), {cp}),
        "d-gen-gt": (default_pod("d-gen-gt", ns, aff=affinity({"key": GEN, "operator": "Gt", "values": ["5"]})), {"dogfood-big"}),
        "d-nowhere": (default_pod("d-nowhere", ns, node_selector={ZONE: "nowhere"}), set()),
        "d-untolerated": (default_pod("d-untolerated", ns, aff=affinity({"key": ZONE, "operator": "In", "values": ["c"]})), set()),
    }


def rustkube_deployment(ns: str, cp: str, replicas: int = 2) -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "rk-dogfood-web", "namespace": ns},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": "rk-dogfood-web"}},
            "template": {
                "metadata": {"labels": {"app": "rk-dogfood-web", "dogfood": "rustkube"}},
                "spec": {
                    "schedulerName": PROFILE,
                    "terminationGracePeriodSeconds": 0,
                    "affinity": {
                        "nodeAffinity": {
                            "requiredDuringSchedulingIgnoredDuringExecution": {
                                "nodeSelectorTerms": [{"matchFields": [{"key": "metadata.name", "operator": "In", "values": [cp]}]}]
                            }
                        }
                    },
                    "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10", "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}}}],
                },
            },
        },
    }


def rustkube_unschedulable_pod(ns: str) -> dict:
    p = default_pod("r-unschedulable", ns, node_selector={ZONE: "nowhere"})
    p["spec"]["schedulerName"] = PROFILE
    p["metadata"]["labels"] = {"dogfood": "rustkube"}
    return p


# ===========================================================================
# Report, event-log and audit verification (pure; covered by --self-test)
# ===========================================================================


def parse_event_lines(text: str) -> list[dict]:
    """The scheduler's stderr: one JSON object per line (others ignored)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            with contextlib.suppress(ValueError):
                obj = json.loads(line)
                if isinstance(obj, dict) and "event" in obj:
                    out.append(obj)
    return out


def verify_final_report(report: dict, rc: int | None, *, mode: str, min_evaluated: int, min_bound: int) -> list[str]:
    """Problems with a scheduler's final report (empty = good)."""
    errs: list[str] = []
    if rc is None:
        return ["scheduler did not exit"]
    if report.get("phase") != "final":
        errs.append(f"phase {report.get('phase')!r} != 'final'")
    if report.get("exitCode") != rc:
        errs.append(f"report exitCode {report.get('exitCode')} != process exit {rc}")
    if report.get("ok") is not (rc == 0):
        errs.append(f"report ok={report.get('ok')} disagrees with exit {rc}")
    if rc != 0:
        errs.append(f"scheduler exited {rc}: {report.get('error')}")
    if report.get("mode") != mode:
        errs.append(f"mode {report.get('mode')!r} != {mode!r}")
    if report.get("stopReason") != "signal":
        errs.append(f"stopReason {report.get('stopReason')!r} != 'signal'")
    if not report.get("synced"):
        errs.append("never synced")
    sh = report.get("shadow") or {}
    if sh.get("infeasible") != 0 or sh.get("allFeasible") is not True or sh.get("feasiblePpm") != 1_000_000:
        errs.append(f"shadow feasibility not 100%: {sh}")
    if (sh.get("evaluated") or 0) < min_evaluated:
        errs.append(f"shadow evaluated {sh.get('evaluated')} < {min_evaluated}")
    if sh.get("droppedDecisions", 1) != 0:
        errs.append(f"shadow decisions dropped: {sh.get('droppedDecisions')}")
    if report.get("violations"):
        errs.append(f"violations: {report['violations']}")
    st = report.get("stats") or {}
    if (st.get("bound") or 0) < min_bound:
        errs.append(f"bound {st.get('bound')} < {min_bound}")
    if not isinstance(st.get("wakeups"), int) or st["wakeups"] <= 0:
        errs.append(f"wakeups not recorded: {st.get('wakeups')}")
    pr = report.get("process") or {}
    for k in ("rssKiB", "peakRssKiB", "threads", "voluntaryCtxtSwitches"):
        if not isinstance(pr.get(k), int) or pr[k] <= 0:
            errs.append(f"process.{k} not recorded: {pr.get(k)}")
    if isinstance(pr.get("peakRssKiB"), int) and isinstance(pr.get("rssKiB"), int) and pr["peakRssKiB"] < pr["rssKiB"]:
        errs.append("peakRssKiB < rssKiB")
    return errs


def audit_writes(lines: list[str], username: str, since_ms: int = 0) -> list[dict]:
    """Write requests by `username` in a JSON-lines audit log, at or after
    `since_ms` (the gate's own `kubectl auth can-i --as` probes, which run
    before the schedulers start, are SelfSubjectAccessReview creates
    attributed to the same identities)."""
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict) or ((r.get("user") or {}).get("username")) != username or r.get("verb") not in WRITE_VERBS:
            continue
        ts = r.get("timestampUnixMs")
        if since_ms and isinstance(ts, int) and ts < since_ms:
            continue  # fail closed: a record without a timestamp is kept
        out.append(r)
    return out


def forbidden_writes(writes: list[dict], own_pods: set[str], default_pods: set[str]) -> list[str]:
    """Writes outside the allowed set: `pods/binding` + `pods/status` of OWN
    pods and Event creates/patches. Any write naming a default pod, any other
    resource, or any failed (non-2xx) write attempt is reported."""
    bad = []
    for w in writes:
        res, sub, name, code = w.get("resource"), w.get("subresource") or "", w.get("name") or "", int(w.get("statusCode") or 0)
        desc = f"{w.get('verb')} {res}/{sub} {w.get('namespace')}/{name} -> {code}"
        if name in default_pods or any(name.startswith(p + ".") for p in default_pods):
            bad.append("touches default pod: " + desc)
        elif res == "pods" and sub in ("binding", "status") and name in own_pods and w.get("verb") in ("create", "patch"):
            pass
        elif res == "events" and w.get("verb") in ("create", "patch", "update") and (not name or any(name.startswith(p + ".") for p in own_pods)):
            pass
        else:
            bad.append("unexpected write: " + desc)
        if not (200 <= code < 300) and code != 0:
            bad.append("failed write: " + desc)
    return bad


def summarize(results: list[tuple[str, bool, str]], interrupted: int | None = None) -> tuple[int, dict]:
    """(exit code, summary) — `ok` is true exactly when the exit code is 0."""
    failed = [n for n, ok, _ in results if not ok]
    if interrupted is not None:
        code = interrupted
    elif not results:
        code = 1
    else:
        code = 1 if failed else 0
    summary = {
        "gate": GATE,
        "ok": code == 0,
        "exitCode": code,
        "passed": sum(1 for _, ok, _ in results if ok),
        "failed": failed,
        "details": {n: d for n, _, d in results},
    }
    return code, summary


# ===========================================================================
# Cluster access
# ===========================================================================


class Kube:
    def __init__(self, kubectl: str, kubeconfig: Path, context: str | None = None) -> None:
        self.kubectl, self.kubeconfig, self.context = kubectl, kubeconfig, context

    def run(self, *args: str, stdin: str | None = None, timeout: float = 60, check: bool = True, as_user: str | None = None) -> subprocess.CompletedProcess:
        argv = [self.kubectl, "--kubeconfig", str(self.kubeconfig)]
        if self.context:
            argv += ["--context", self.context]
        if as_user:
            argv += ["--as", as_user]
        argv += list(args)
        with GUARD.deferred():
            res = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, start_new_session=True)
        if check:
            expect(res.returncode == 0, f"kubectl {' '.join(args)} -> rc={res.returncode}: {res.stderr.strip()[:2000]}")
        return res

    def json(self, *args: str) -> dict:
        return json.loads(self.run(*args, "-o", "json").stdout)

    def apply(self, obj: dict | str) -> None:
        self.run("apply", "-f", "-", stdin=obj if isinstance(obj, str) else json.dumps(obj))

    def create(self, obj: dict) -> None:
        self.run("create", "-f", "-", stdin=json.dumps(obj))

    def items(self, *args: str) -> list[dict]:
        return self.json("get", *args).get("items", [])


def wait_for(desc: str, fn, timeout: float = 60.0, interval: float = 0.25):
    deadline = time.monotonic() + timeout
    while True:
        got = fn()
        if got:
            return got
        expect(time.monotonic() < deadline, f"timed out after {timeout:.0f}s waiting for {desc}")
        time.sleep(interval)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _yaml_scalar(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str) and v.isascii() and v.isprintable():
        return json.dumps(v)  # a JSON string of printable ASCII is a YAML double-quoted scalar
    raise ValueError(f"unsupported kubeconfig scalar {v!r}")


def kubeconfig_yaml(kc: dict) -> str:
    """Block-style YAML for a flat kubeconfig. `rustkube`'s kubeconfig parser
    (like a strict reading of kubectl's) fails closed on flow style / JSON, so
    the gate never hands it `json.dump` output."""
    lines = [f"{k}: {_yaml_scalar(kc[k])}" for k in ("apiVersion", "kind", "current-context")]
    for section, inner in (("clusters", "cluster"), ("contexts", "context"), ("users", "user")):
        lines.append(f"{section}:")
        for item in kc[section]:
            lines.append(f"- name: {_yaml_scalar(item['name'])}")
            lines.append(f"  {inner}:")
            for k, v in item[inner].items():
                lines.append(f"    {k}: {_yaml_scalar(v)}")
    return "\n".join(lines) + "\n"


def sa_kubeconfig(admin_kc: dict, token: str, path: Path, context: str | None = None) -> Path:
    """A kubeconfig for a ServiceAccount token, reusing the admin context's
    cluster (server URL + CA). Written 0600 inside the private workdir."""
    ctx_name = context or admin_kc.get("current-context")
    ctx = next(c["context"] for c in admin_kc["contexts"] if c["name"] == ctx_name)
    cluster = next(c["cluster"] for c in admin_kc["clusters"] if c["name"] == ctx["cluster"])
    kc = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": "c", "cluster": dict(cluster)}],
        "users": [{"name": "sa", "user": {"token": token}}],
        "contexts": [{"name": "sa", "context": {"cluster": "c", "user": "sa"}}],
        "current-context": "sa",
    }
    text = kubeconfig_yaml(kc)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def view_kubeconfig(kube: Kube) -> dict:
    return json.loads(kube.run("config", "view", "--raw", "--flatten", "-o", "json").stdout)


class SchedulerProc:
    """`rustkube scheduler …` as its own process group, stdout/stderr in files."""

    def __init__(self, rustkube: Path, wd: Path, tag: str, kubeconfig: Path, extra: list[str]) -> None:
        self.report = wd / f"{tag}-report.json"
        self.stdout_path, self.stderr_path = wd / f"{tag}.stdout", wd / f"{tag}.stderr"
        self.argv = [str(rustkube), "scheduler", "--kubeconfig", str(kubeconfig), "--report", str(self.report), "--report-interval-secs", "1", *extra]
        self._out = open(self.stdout_path, "wb")
        self._err = open(self.stderr_path, "wb")
        self.group = ProcGroup(self.argv, stdout=self._out, stderr=self._err)

    def events(self) -> list[dict]:
        return parse_event_lines(self.stderr_path.read_text(encoding="utf-8", errors="replace"))

    def running_report(self) -> dict | None:
        with contextlib.suppress(OSError, ValueError):
            return json.loads(self.report.read_text(encoding="utf-8"))
        return None

    def wait_synced(self) -> None:
        def synced():
            expect(self.group.poll() is None, f"scheduler exited early rc={self.group.poll()}: {self.tail()}")
            return any(e.get("event") == "synced" for e in self.events())

        wait_for("scheduler cache sync", synced, timeout=STARTUP_TIMEOUT_S)

    def tail(self) -> str:
        return self.stderr_path.read_text(encoding="utf-8", errors="replace")[-3000:]

    def stop(self) -> tuple[int | None, dict]:
        rc = self.group.stop(signal.SIGTERM, grace=30)
        self._out.close()
        self._err.close()
        final = {}
        lines = [l for l in self.stdout_path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        if lines:
            with contextlib.suppress(ValueError):
                final = json.loads(lines[-1])
        return rc, final


# ===========================================================================
# Gate flow (shared by sandbox and external modes)
# ===========================================================================


class Gate:
    def __init__(self, kube: Kube, rustkube: Path, wd: Path, ns: str, *, sandbox: bool, cp: str | None) -> None:
        self.kube, self.rustkube, self.wd, self.ns = kube, rustkube, wd, ns
        self.sandbox, self.cp = sandbox, cp
        self.results: list[tuple[str, bool, str]] = []
        self.audit_since_ms = 0

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn() or "ok"
            self.results.append((name, True, str(detail)))
            log(f"PASS {name} ({time.monotonic() - t0:.1f}s): {detail}")
        except Interrupted:
            raise
        except Exception as e:  # noqa: BLE001 - every failure is reported
            self.results.append((name, False, f"{type(e).__name__}: {e}"))
            log(f"FAIL {name}: {type(e).__name__}: {e}")

    # -- setup -------------------------------------------------------------

    def setup_rbac(self) -> tuple[Path, Path]:
        self.kube.apply(RBAC_READ.read_text(encoding="utf-8"))
        self.kube.apply(RBAC_SECONDARY.read_text(encoding="utf-8"))
        admin = view_kubeconfig(self.kube)
        out = []
        for sa in (SA_SECONDARY, SA_SHADOW):
            token = wait_for(
                f"token for {sa}",
                lambda sa=sa: self.kube.run("create", "token", sa, "-n", SYSTEM_NS, "--duration=2h", check=False).stdout.strip(),
                timeout=30,
            )
            out.append(sa_kubeconfig(admin, token, self.wd / f"{sa}.kubeconfig", self.kube.context))
        return out[0], out[1]

    def check_least_privilege(self) -> str:
        sec = f"system:serviceaccount:{SYSTEM_NS}:{SA_SECONDARY}"
        sh = f"system:serviceaccount:{SYSTEM_NS}:{SA_SHADOW}"
        cases = [
            (sec, ("create", "pods", "--subresource=binding"), True),
            (sec, ("patch", "pods", "--subresource=status"), True),
            (sec, ("create", "events"), True),
            (sec, ("watch", "pods"), True),
            (sec, ("update", "pods"), False),
            (sec, ("delete", "pods"), False),
            (sec, ("patch", "nodes"), False),
            (sec, ("get", "secrets"), False),
            (sh, ("list", "nodes"), True),
            (sh, ("create", "pods", "--subresource=binding"), False),
            (sh, ("patch", "pods", "--subresource=status"), False),
            (sh, ("create", "events"), False),
            (sh, ("get", "secrets"), False),
        ]
        for user, verb_res, want in cases:
            res = self.kube.run("auth", "can-i", *verb_res, "-A", check=False, as_user=user)
            got = res.stdout.strip() == "yes"
            expect(got == want, f"can-i {' '.join(verb_res)} as {user}: {res.stdout.strip()!r} (want {'yes' if want else 'no'})")
        return f"{len(cases)} can-i checks"

    def create_fixture_nodes(self) -> str:
        for n in fixture_nodes():
            obj = {
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {"name": n["name"], "labels": n["labels"]},
                "spec": {"taints": n["taints"], "unschedulable": n["unschedulable"]},
            }
            self.kube.create(obj)
            status = {"status": {"capacity": n["allocatable"], "allocatable": n["allocatable"]}}
            self.kube.run("patch", "node", n["name"], "--subresource=status", "--type=merge", "-p", json.dumps(status))
        return f"{len(fixture_nodes())} fake nodes"

    # -- run ---------------------------------------------------------------

    def run_main(self, kc_secondary: Path, kc_shadow: Path) -> None:
        sandbox = self.sandbox
        cp = self.cp
        self.kube.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": self.ns}})
        # Audit window: everything the scheduler identities do from here on.
        self.audit_since_ms = int(time.time() * 1000)
        shadow_only = SchedulerProc(self.rustkube, self.wd, "shadow-only", kc_shadow, ["--shadow-only", "--shadow-default-scheduler"])
        main = SchedulerProc(self.rustkube, self.wd, "secondary", kc_secondary, ["--scheduler-name", PROFILE, "--shadow-default-scheduler"])
        procs = [main, shadow_only]
        finals: dict[str, tuple[int | None, dict]] = {}
        try:
            for p in procs:
                p.wait_synced()
            log("both schedulers synced")
            if sandbox:
                pods = sandbox_default_pods(self.ns, cp)
            else:
                pods = external_default_pods(self.ns)
            for _, (manifest, _) in pods.items():
                self.kube.create(manifest)
            self.kube.create(rustkube_deployment(self.ns, cp or "", replicas=2) if sandbox else external_deployment(self.ns))
            self.kube.create(rustkube_unschedulable_pod(self.ns))
            # Default pods settle (bound by default-scheduler, or reported
            # unschedulable by it).
            def default_settled():
                items = {p["metadata"]["name"]: p for p in self.kube.items("pods", "-n", self.ns, "-l", "dogfood=default")}
                if set(items) != set(pods):
                    return None
                for name, p in items.items():
                    bound = bool(p["spec"].get("nodeName"))
                    unsched = any(
                        c.get("type") == "PodScheduled" and c.get("status") == "False" and c.get("reason") == "Unschedulable"
                        for c in (p.get("status") or {}).get("conditions") or []
                    )
                    if not (bound or unsched):
                        return None
                return items

            default_items = wait_for("default-scheduler pods to settle", default_settled, timeout=90)

            def own_running():
                items = self.kube.items("pods", "-n", self.ns, "-l", "app=rk-dogfood-web")
                if len(items) != 2:
                    return None
                ok = all(p["spec"].get("nodeName") and (p.get("status") or {}).get("phase") == "Running" for p in items)
                return items if ok else None

            own_items = wait_for("rustkube Deployment pods Running", own_running, timeout=120)

            def own_unsched():
                p = self.kube.json("get", "pod", "r-unschedulable", "-n", self.ns)
                conds = (p.get("status") or {}).get("conditions") or []
                return p if any(c.get("type") == "PodScheduled" and c.get("status") == "False" and c.get("reason") == "Unschedulable" for c in conds) else None

            wait_for("rustkube pod reported Unschedulable by rk-scheduler", own_unsched, timeout=60)
            # Wait for every shadow decision to be logged by both processes.
            for p in procs:
                wait_for(
                    f"{p.report.name}: all default pods shadow-evaluated",
                    lambda p=p: {e["pod"].split("/", 1)[1] for e in p.events() if e.get("event") == "shadow" and e.get("pod", "").startswith(self.ns + "/")} >= set(pods),
                    timeout=60,
                )
            # Idle window: wakeups must not grow like a polling loop.
            time.sleep(1.5)
            r0 = main.running_report() or {}
            time.sleep(IDLE_WINDOW_S)
            r1 = main.running_report() or {}
            idle = ((r1.get("stats") or {}).get("wakeups", 0)) - ((r0.get("stats") or {}).get("wakeups", 0))
            snapshot_nodes = self.kube.items("nodes")
            snapshot_pods = self.kube.items("pods", "-A")
            events = self.kube.items("events", "-n", self.ns)
        finally:
            for p in procs:
                finals[p.report.name] = p.stop()
        own_names = {p["metadata"]["name"] for p in own_items} | {"r-unschedulable"}
        self.check("rustkube Deployment bound by rk-scheduler and Running", lambda: self._check_own(own_items, events, cp))
        self.check("shadow decisions 100% feasible (binary oracle + Python oracle + fixture sets)", lambda: self._check_shadow(main, pods, snapshot_nodes, snapshot_pods, default_items))
        self.check("shadow-only process decisions match and are feasible", lambda: self._check_shadow(shadow_only, pods, snapshot_nodes, snapshot_pods, default_items))
        self.check("zero writes for default-scheduler pods (events + conditions)", lambda: self._check_no_default_writes(events, default_items))
        if sandbox:
            self.check("audit: secondary identity writes only own pods", lambda: self._check_audit(SA_SECONDARY, own_names, set(pods), allow=True))
            self.check("audit: shadow-only identity writes nothing", lambda: self._check_audit(SA_SHADOW, own_names, set(pods), allow=False))
        rc, final = finals[main.report.name]
        self.check(
            "secondary+shadow final report (RSS, wakeups, feasibility, exit code)",
            lambda: self._check_final(main, rc, final, "secondary+shadow", len(pods), 2, idle),
        )
        rc2, final2 = finals[shadow_only.report.name]
        self.check(
            "shadow-only final report (RSS, wakeups, zero binds, exit code)",
            lambda: self._check_final(shadow_only, rc2, final2, "shadow-only", len(pods), 0, None),
        )

    # -- checks ------------------------------------------------------------

    def _check_own(self, own_items, events, cp) -> str:
        for p in own_items:
            if cp:
                expect(p["spec"]["nodeName"] == cp, f"{p['metadata']['name']} on {p['spec']['nodeName']}")
            expect(p["spec"].get("schedulerName") == PROFILE, "schedulerName")
        sched = [
            e
            for e in events
            if e.get("reason") == "Scheduled" and (e.get("involvedObject") or {}).get("name") in {p["metadata"]["name"] for p in own_items}
        ]
        comps = {(e.get("source") or {}).get("component") or e.get("reportingComponent") for e in sched}
        expect(len(sched) >= len(own_items) and comps == {PROFILE}, f"Scheduled events by {comps}: {len(sched)}")
        return f"{len(own_items)} pods Running on {sorted({p['spec']['nodeName'] for p in own_items})}"

    def _check_shadow(self, proc: SchedulerProc, pods, nodes, all_pods, default_items) -> str:
        decisions = {}
        for e in proc.events():
            if e.get("event") == "shadow" and e.get("pod", "").startswith(self.ns + "/"):
                decisions[e["pod"].split("/", 1)[1]] = e
        expect(set(decisions) == set(pods), f"decisions for {sorted(decisions)} != {sorted(pods)}")
        for name, d in decisions.items():
            expect(d["verdict"] in ("feasible", "unschedulable"), f"{name}: verdict {d['verdict']} {d.get('message')}")
        node_by_name = {n["metadata"]["name"]: n for n in nodes}
        checked = 0
        for name, (manifest, want) in pods.items():
            d = decisions[name]
            pod_obj = default_items[name]
            # Independent Python oracle over the live objects. The shadow
            # decision was made while the pod was still pending, so it is
            # re-evaluated with the default-scheduler's `nodeName` cleared
            # (otherwise the NodeName filter pins it to the bound node); the
            # pod itself is excluded from the per-node usage.
            py_set = feasible_set(as_pending(pod_obj), nodes, all_pods)
            if want is not None and self.sandbox:
                expect(py_set == want, f"{name}: Python oracle {sorted(py_set)} != fixture {sorted(want)}")
            if d["verdict"] == "feasible":
                expect(d["node"] in node_by_name, f"{name}: unknown node {d['node']}")
                expect(d["node"] in py_set, f"{name}: shadow picked {d['node']} not in feasible {sorted(py_set)}")
                checked += 1
            else:
                expect(not py_set, f"{name}: shadow unschedulable but feasible on {sorted(py_set)}: {d.get('message')}")
            actual = pod_obj["spec"].get("nodeName")
            if actual:
                expect(actual in py_set, f"{name}: default-scheduler bound to {actual}, oracle set {sorted(py_set)}")
        return f"{checked} picks re-checked, {len(decisions) - checked} unschedulable confirmed"

    def _check_no_default_writes(self, events, default_items) -> str:
        names = set(default_items)
        mine = [
            e
            for e in events
            if (e.get("involvedObject") or {}).get("name") in names
            and PROFILE in ((e.get("source") or {}).get("component", ""), e.get("reportingComponent", ""))
        ]
        expect(not mine, f"rustkube Events for default pods: {[(e['involvedObject']['name'], e['reason']) for e in mine]}")
        for name, p in default_items.items():
            for c in (p.get("status") or {}).get("conditions") or []:
                expect(PROFILE not in (c.get("message") or ""), f"{name}: condition mentions rustkube: {c}")
        return f"{len(names)} default pods untouched"

    def _check_audit(self, sa: str, own: set[str], default: set[str], *, allow: bool) -> str:
        path = self.wd / "audit.jsonl"
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        user = f"system:serviceaccount:{SYSTEM_NS}:{sa}"
        reads = sum(1 for l in lines if f'"username":"{user}"' in l.replace(" ", ""))
        expect(reads > 0, f"no audit records for {user} (audit not attributing the scheduler?)")
        writes = audit_writes(lines, user, self.audit_since_ms)
        if not allow:
            expect(not writes, f"{user} wrote: {writes[:5]}")
            return f"{reads} requests, 0 writes"
        bad = forbidden_writes(writes, own, default)
        expect(not bad, "; ".join(bad[:10]))
        binds = {w.get("name") for w in writes if w.get("subresource") == "binding"}
        expect(binds >= own - {"r-unschedulable"}, f"bindings {sorted(binds)} missing own pods {sorted(own)}")
        return f"{len(writes)} writes, all for own pods ({len(binds)} bindings)"

    def _check_final(self, proc: SchedulerProc, rc, final, mode, n_default, min_bound, idle) -> str:
        expect(final, f"no final report on stdout: {proc.tail()}")
        on_disk = json.loads(proc.report.read_text(encoding="utf-8"))
        expect(on_disk == final, "report file and stdout differ")
        errs = verify_final_report(final, rc, mode=mode, min_evaluated=n_default, min_bound=min_bound)
        expect(not errs, "; ".join(errs))
        if idle is not None:
            expect(0 <= idle <= IDLE_WAKEUP_BUDGET, f"idle wakeups {idle} over {IDLE_WINDOW_S}s > {IDLE_WAKEUP_BUDGET}")
        p, s = final["process"], final["stats"]
        sh = final["shadow"]
        return (
            f"rss={p['rssKiB']}KiB peak={p['peakRssKiB']}KiB threads={p['threads']} "
            f"ctxsw={p['voluntaryCtxtSwitches']}+{p['nonvoluntaryCtxtSwitches']} wakeups={s['wakeups']}"
            + (f" idle_wakeups/{IDLE_WINDOW_S:.0f}s={idle}" if idle is not None else "")
            + f" shadow={sh['evaluated']} feasible={sh['feasible']} unsched={sh['unschedulable']} "
            f"agreed={sh['agreed']} disagreed={sh['disagreed']} ppm={sh['feasiblePpm']} bound={s['bound']}"
        )


def external_default_pods(ns: str) -> dict[str, tuple[dict, set[str] | None]]:
    """Shapes valid on any cluster (no fixture Nodes): `None` = feasible set
    computed by the Python oracle only."""
    return {
        "d-any": (default_pod("d-any", ns), None),
        "d-nowhere": (default_pod("d-nowhere", ns, node_selector={ZONE: "nowhere"}), set()),
        "d-huge": (default_pod("d-huge", ns, cpu="100000"), set()),
    }


def external_deployment(ns: str) -> dict:
    d = rustkube_deployment(ns, "", replicas=2)
    del d["spec"]["template"]["spec"]["affinity"]
    return d


# ===========================================================================
# Modes
# ===========================================================================


def server_argv(bin_dir: Path, wd: Path, port: int) -> list[str]:
    single = bin_dir / "rustkube-server-single"
    base = [str(single)] if single.is_file() else [str(bin_dir / "rustkube")]
    return base + [
        "server",
        "--single-node",
        "--fake-runtime",
        "--no-proxy",
        "--enable-agent-join",
        "--data-dir",
        str(wd / "data"),
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--advertise-host",
        "127.0.0.1",
        "--metrics-bind-addr",
        f"127.0.0.1:{free_port()}",
        "--node-name",
        CP_NODE,
        "--node-ip",
        "127.0.0.1",
        "--wal-fdatasync",
        "--allow-volatile-wal",
        "--audit-log",
        str(wd / "audit.jsonl"),
    ]


def run_sandbox(args) -> int:
    bin_dir = Path(args.bin_dir).resolve()
    rustkube = bin_dir / "rustkube"
    expect(rustkube.is_file(), f"missing {rustkube}")
    kubectl = args.kubectl or shutil.which("kubectl")
    expect(kubectl, "kubectl not found (use --kubectl)")
    results: list[tuple[str, bool, str]] = []
    interrupted = None
    with GUARD, Workdir(keep=args.keep_workdir) as wd:
        log(f"workdir {wd.path}")
        server_log = open(wd.path / "server.log", "wb")
        port = free_port()
        server = ProcGroup(server_argv(bin_dir, wd.path, port), stdout=server_log, stderr=subprocess.STDOUT)
        try:
            kube = Kube(kubectl, wd.path / "data" / "admin.kubeconfig")

            def ready():
                expect(server.poll() is None, f"server exited rc={server.poll()}")
                if not kube.kubeconfig.is_file():
                    return False
                r = kube.run("get", "--raw", "/readyz", check=False, timeout=10)
                return r.returncode == 0 and r.stdout.strip() == "ok"

            wait_for("server /readyz", ready, timeout=STARTUP_TIMEOUT_S)

            def cp_ready():
                r = kube.run("get", "node", CP_NODE, "-o", "json", check=False)
                if r.returncode:
                    return False
                n = json.loads(r.stdout)
                return any(c.get("type") == "Ready" and c.get("status") == "True" for c in n["status"].get("conditions") or [])

            wait_for(f"node {CP_NODE} Ready", cp_ready, timeout=STARTUP_TIMEOUT_S)
            log("release server ready")
            gate = Gate(kube, rustkube, wd.path, "rk-dogfood", sandbox=True, cp=CP_NODE)
            results = gate.results
            gate.check("fixture nodes created", gate.create_fixture_nodes)
            kcs = []
            gate.check("least-privilege RBAC applied, SA tokens minted", lambda: kcs.extend(gate.setup_rbac()) or "2 kubeconfigs")
            gate.check("least-privilege RBAC (kubectl auth can-i)", gate.check_least_privilege)
            if len(kcs) == 2:
                gate.check("secondary + shadow-only schedulers end to end", lambda: gate.run_main(kcs[0], kcs[1]) or "completed")
        except Interrupted as e:
            interrupted = e.code
        except Exception as e:  # noqa: BLE001
            results.append(("sandbox setup", False, f"{type(e).__name__}: {e}"))
            log(f"FAIL sandbox setup: {e}")
        finally:
            src = server.stop(signal.SIGTERM, grace=45)
            server_log.close()
            if any(not ok for _, ok, _ in results) or interrupted:
                keep = Path(tempfile.mkdtemp(prefix="rk-dogfood-sched-kept-"))
                for f in wd.path.iterdir():
                    if f.is_file() and f.suffix in (".log", ".stderr", ".stdout", ".json", ".jsonl"):
                        shutil.copy(f, keep / f.name)
                log(f"logs kept at {keep}")
            results.append(("release server clean shutdown", src == 0 or interrupted is not None, f"rc={src}"))
    return finish(results, interrupted, args)


def run_external(args) -> int:
    bin_dir = Path(args.bin_dir).resolve()
    rustkube = bin_dir / "rustkube"
    expect(rustkube.is_file(), f"missing {rustkube}")
    kubectl = args.kubectl or shutil.which("kubectl")
    expect(kubectl, "kubectl not found (use --kubectl)")
    kc = Path(args.kubeconfig).resolve()
    kube = Kube(kubectl, kc)
    current = kube.run("config", "current-context").stdout.strip()
    expect(args.confirm_context == current, f"--confirm-context {args.confirm_context!r} != current-context {current!r}: refusing")
    log(f"EXTERNAL cluster context {current!r}: writes confined to a fresh namespace + rustkube-system RBAC")
    results: list[tuple[str, bool, str]] = []
    interrupted = None
    ns = f"rk-dogfood-{os.getpid()}"
    with GUARD, Workdir(keep=args.keep_workdir) as wd:
        gate = Gate(kube, rustkube, wd.path, ns, sandbox=False, cp=None)
        try:
            kcs = []
            gate.check("least-privilege RBAC applied, SA tokens minted", lambda: kcs.extend(gate.setup_rbac()) or "2 kubeconfigs")
            gate.check("least-privilege RBAC (kubectl auth can-i)", gate.check_least_privilege)
            if len(kcs) == 2:
                gate.check("secondary + shadow-only schedulers end to end", lambda: gate.run_main(kcs[0], kcs[1]) or "completed")
        except Interrupted as e:
            interrupted = e.code
        finally:
            with GUARD.deferred():
                kube.run("delete", "namespace", ns, "--wait=false", "--ignore-not-found", check=False)
                if not args.keep_rbac:
                    for f in (RBAC_SECONDARY, RBAC_READ):
                        kube.run("delete", "-f", str(f), "--ignore-not-found", "--wait=false", check=False)
        results = gate.results
    return finish(results, interrupted, args)


def finish(results, interrupted, args) -> int:
    code, summary = summarize(results, interrupted)
    line = json.dumps(summary, sort_keys=True)
    if getattr(args, "summary", None):
        Path(args.summary).write_text(line + "\n", encoding="utf-8")
    print(line, flush=True)
    log(f"{'PASS' if code == 0 else 'FAIL'}: {summary['passed']} passed, {len(summary['failed'])} failed (exit {code})")
    return code


# ===========================================================================
# Self-test
# ===========================================================================


def _node(name, labels=None, taints=None, unschedulable=False, alloc=None) -> dict:
    return {
        "metadata": {"name": name, "labels": labels or {}},
        "spec": {"taints": taints or [], "unschedulable": unschedulable},
        "status": {"allocatable": alloc or {"cpu": "4", "memory": "8Gi", "pods": "110"}},
    }


def _self_test_oracle() -> None:
    expect(milli("100m") == 100 and milli("2") == 2000 and milli("1Ki") == 1024000, "milli basics")
    expect(milli("1.5") == 1500 and milli("1e3") == 1_000_000 and milli("0.5Gi") == 2**29 * 1000, "milli forms")
    expect(milli("1n") == 1, "milli rounds up")
    cp = "cp"
    nodes = [_node(cp)] + [
        _node(n["name"], n["labels"], n["taints"], n["unschedulable"], n["allocatable"]) for n in fixture_nodes()
    ]
    for name, (manifest, want) in sandbox_default_pods("ns", cp).items():
        got = feasible_set(manifest, nodes, [])
        expect(got == want, f"oracle {name}: {sorted(got)} != {sorted(want)}")
    # Resources and pod count account bound pods; ports conflict.
    busy = default_pod("busy", "ns", cpu="3900m")
    busy["spec"]["nodeName"] = cp
    small = _node(cp)
    expect(node_admits(default_pod("x", "ns", cpu="200m"), small, [busy]) == "NodeResourcesFit(cpu)", "cpu fit")
    done = dict(busy, status={"phase": "Succeeded"})
    expect(feasible_set(default_pod("x", "ns", cpu="200m"), [small], [done]) == {cp}, "terminal pods free resources")
    hp = default_pod("hp", "ns")
    hp["spec"]["containers"][0]["ports"] = [{"containerPort": 80, "hostPort": 8080}]
    other = json.loads(json.dumps(hp))
    other["metadata"]["name"] = "hp2"
    expect(node_admits(hp, small, [other]) == "NodePorts", "host port conflict")
    expect(tolerates({"operator": "Exists"}, {"key": "k", "effect": "NoSchedule"}), "empty-key Exists")
    expect(not tolerates({"key": "", "value": "v"}, {"key": "k", "value": "v"}), "empty-key Equal")
    side = default_pod("s", "ns", cpu="500m")
    side["spec"]["initContainers"] = [
        {"name": "sc", "restartPolicy": "Always", "resources": {"requests": {"cpu": "100m"}}},
        {"name": "init", "resources": {"requests": {"cpu": "2"}}},
    ]
    side["spec"]["overhead"] = {"cpu": "10m"}
    expect(pod_requests(side)["cpu"] == 2110, f"sidecar math {pod_requests(side)}")


def _good_report(**over) -> dict:
    r = {
        "ok": True,
        "phase": "final",
        "exitCode": 0,
        "mode": "secondary+shadow",
        "stopReason": "signal",
        "synced": True,
        "stats": {"bound": 2, "wakeups": 40},
        "shadow": {"evaluated": 9, "infeasible": 0, "allFeasible": True, "feasiblePpm": 1_000_000, "droppedDecisions": 0},
        "process": {"rssKiB": 9000, "peakRssKiB": 12000, "threads": 5, "voluntaryCtxtSwitches": 80},
        "violations": [],
    }
    r.update(over)
    return r


def _self_test_reports() -> None:
    ok = verify_final_report(_good_report(), 0, mode="secondary+shadow", min_evaluated=9, min_bound=2)
    expect(ok == [], f"good report rejected: {ok}")
    bad_cases = {
        "infeasible": (_good_report(shadow={"evaluated": 9, "infeasible": 1, "allFeasible": False, "feasiblePpm": 888888, "droppedDecisions": 0}), 0),
        "exit mismatch": (_good_report(exitCode=6, ok=False), 0),
        "ok mismatch": (_good_report(ok=True, exitCode=6), 6),
        "no rss": (_good_report(process={"rssKiB": 0, "peakRssKiB": 1, "threads": 1, "voluntaryCtxtSwitches": 1}), 0),
        "no wakeups": (_good_report(stats={"bound": 2}), 0),
        "few evaluated": (_good_report(shadow={"evaluated": 3, "infeasible": 0, "allFeasible": True, "feasiblePpm": 1_000_000, "droppedDecisions": 0}), 0),
        "dropped": (_good_report(shadow={"evaluated": 9, "infeasible": 0, "allFeasible": True, "feasiblePpm": 1_000_000, "droppedDecisions": 2}), 0),
        "not final": (_good_report(phase="running"), 0),
        "wrong mode": (_good_report(mode="shadow-only"), 0),
        "unsynced": (_good_report(synced=False), 0),
        "no bind": (_good_report(stats={"bound": 0, "wakeups": 3}), 0),
        "duration stop": (_good_report(stopReason="duration"), 0),
    }
    for what, (rep, rc) in bad_cases.items():
        expect(verify_final_report(rep, rc, mode="secondary+shadow", min_evaluated=9, min_bound=2), f"accepted bad report: {what}")
    expect(verify_final_report(_good_report(), None, mode="secondary+shadow", min_evaluated=1, min_bound=0), "unexited accepted")
    # Event lines.
    text = '{"event":"started"}\nnoise\n{"event":"shadow","pod":"ns/a","node":"n","verdict":"feasible"}\n{"event":"shadow",'
    ev = parse_event_lines(text)
    expect([e["event"] for e in ev] == ["started", "shadow"], f"event parse {ev}")


def _self_test_audit() -> None:
    u = "system:serviceaccount:rustkube-system:rustkube-scheduler"

    def rec(verb, res, sub, name, code=201, user=u, ts=None):
        r = {"user": {"username": user}, "verb": verb, "resource": res, "subresource": sub, "namespace": "ns", "name": name, "statusCode": code}
        if ts is not None:
            r["timestampUnixMs"] = ts
        return json.dumps(r)

    # Window: pre-run `auth can-i` probes are excluded, untimestamped records kept.
    probe = rec("create", "selfsubjectaccessreviews", "", "", ts=999)
    late = rec("create", "selfsubjectaccessreviews", "", "", ts=1000)
    undated = rec("create", "selfsubjectaccessreviews", "", "")
    expect(len(audit_writes([probe, late, undated], u, 1000)) == 2, "audit window")
    expect(len(audit_writes([probe], u)) == 1, "audit without window")

    lines = [
        rec("watch", "pods", "", ""),
        rec("create", "pods", "binding", "web-1"),
        rec("patch", "pods", "status", "r-unschedulable", 200),
        rec("create", "events", "", ""),
        rec("create", "events", "", "web-1.18a2"),
        rec("create", "pods", "binding", "d-any", user="system:kube-scheduler"),
    ]
    w = audit_writes(lines, u)
    expect(len(w) == 4, f"audit writes {w}")
    expect(forbidden_writes(w, {"web-1", "r-unschedulable"}, {"d-any"}) == [], "allowed writes flagged")
    for bad in (
        rec("create", "pods", "binding", "d-any"),
        rec("patch", "pods", "status", "d-zone-b", 200),
        rec("create", "events", "", "d-any.1f"),
        rec("delete", "pods", "", "web-1", 200),
        rec("update", "pods", "", "web-1", 200),
        rec("patch", "nodes", "", "cp", 200),
        rec("create", "pods", "binding", "web-1", 403),
    ):
        got = forbidden_writes(audit_writes([bad], u), {"web-1", "r-unschedulable"}, {"d-any", "d-zone-b"})
        expect(got, f"forbidden write accepted: {bad}")


def _self_test_as_pending() -> None:
    nodes = [_node("n1"), _node("n2")]
    bound = {"metadata": {"name": "p", "namespace": "ns"}, "spec": {"nodeName": "n2", "containers": []}}
    expect(feasible_set(bound, nodes, [bound]) == {"n2"}, "bound pod pinned by NodeName")
    expect(feasible_set(as_pending(bound), nodes, [bound]) == {"n1", "n2"}, "as_pending clears nodeName")
    expect(bound["spec"]["nodeName"] == "n2", "as_pending mutated its input")


def _self_test_summary() -> None:
    for results, interrupted, want in (
        ([("a", True, "")], None, 0),
        ([("a", True, ""), ("b", False, "x")], None, 1),
        ([], None, 1),
        ([("a", True, "")], 143, 143),
        ([("a", True, "")], 130, 130),
    ):
        code, s = summarize(results, interrupted)
        expect(code == want and s["exitCode"] == code and s["ok"] is (code == 0), f"summary {results} {interrupted}: {code} {s}")


def _self_test_kubeconfig_yaml() -> None:
    kc = {
        "apiVersion": "v1", "kind": "Config", "current-context": "sa",
        "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:6443", "certificate-authority-data": "QUJD+/=", "insecure-skip-tls-verify": False}}],
        "contexts": [{"name": "sa", "context": {"cluster": "c", "user": "sa"}}],
        "users": [{"name": "sa", "user": {"token": "eyJhbGciOi.x-y_z"}}],
    }
    text = kubeconfig_yaml(kc)
    expect("{" not in text and "}" not in text and "[" not in text, f"flow style in kubeconfig: {text}")
    expect('current-context: "sa"\n' in text and '    token: "eyJhbGciOi.x-y_z"\n' in text, text)
    expect("    insecure-skip-tls-verify: false\n" in text, text)
    for bad in ("multi\nline", {"nested": "map"}, None):
        try:
            _yaml_scalar(bad)
        except ValueError:
            continue
        expect(False, f"unsafe kubeconfig scalar accepted: {bad!r}")


def _self_test_workdir() -> None:
    base = Path(tempfile.gettempdir())
    sentinel = base / f"rk-dogfood-sentinel-{os.getpid()}"
    sentinel.write_text("keep", encoding="utf-8")
    try:
        with Workdir(prefix="rk-dogfood-selftest-") as wd:
            expect(wd.path.parent.resolve() == base.resolve(), "workdir not under TMPDIR")
            (wd.path / "f").write_text("x", encoding="utf-8")
            created = wd.path
        expect(not created.exists(), "workdir not removed")
        expect(sentinel.read_text(encoding="utf-8") == "keep", "pre-existing file touched")
        # A workdir replaced by a symlink is never followed / removed.
        wd = Workdir(prefix="rk-dogfood-selftest-")
        victim = Path(tempfile.mkdtemp(prefix="rk-dogfood-victim-"))
        (victim / "precious").write_text("p", encoding="utf-8")
        wd.path.rmdir()
        wd.path.symlink_to(victim)
        expect(wd.cleanup() is False, "symlinked workdir removed")
        expect((victim / "precious").exists(), "symlink target deleted")
        wd.path.unlink()
        shutil.rmtree(victim)
    finally:
        sentinel.unlink()


SIGNAL_CHILD_FLAG = "--self-test-signal-child"


def _signal_child(pidfile: str) -> int:
    """Self-test helper: start a process group of sleepers, report its pgid,
    then block until SIGTERM / SIGINT tears it down."""
    with GUARD:
        try:
            g = ProcGroup(["sh", "-c", "sleep 300 & sleep 300 & wait"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            Path(pidfile + ".tmp").write_text(str(g.pgid), encoding="utf-8")
            os.replace(pidfile + ".tmp", pidfile)
            try:
                while True:
                    time.sleep(0.05)
            finally:
                g.stop(signal.SIGTERM, grace=5)
        except Interrupted as e:
            return e.code
    return 1


def _self_test_signals() -> None:
    for sig, want in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
        with Workdir(prefix="rk-dogfood-selftest-sig-") as wd:
            pidfile = str(wd.path / "pgid")
            argv = [sys.executable]
            if sys.flags.optimize:
                argv.append("-" + "O" * sys.flags.optimize)
            if sys.flags.dont_write_bytecode:
                argv.append("-B")
            argv += [str(Path(__file__).resolve()), SIGNAL_CHILD_FLAG, pidfile]
            child = subprocess.Popen(argv, start_new_session=True)
            try:
                pgid = int(wait_for("signal child pgid", lambda: Path(pidfile).is_file() and Path(pidfile).read_text(encoding="utf-8"), timeout=20))
                expect(group_alive(pgid), "grandchild group not running")
                child.send_signal(sig)
                rc = child.wait(timeout=30)
                expect(rc == want, f"{signal.Signals(sig).name}: child exit {rc} != {want}")
                expect(not group_alive(pgid), f"{signal.Signals(sig).name}: grandchild group {pgid} survived")
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


def _self_test_expect_survives_optimize() -> None:
    try:
        expect(False, "x")
    except AssertionError:
        return
    raise SystemExit("expect() was stripped")


def self_test() -> int:
    _self_test_expect_survives_optimize()
    _self_test_oracle()
    _self_test_reports()
    _self_test_audit()
    _self_test_summary()
    _self_test_as_pending()
    _self_test_kubeconfig_yaml()
    _self_test_workdir()
    _self_test_signals()
    for f in (RBAC_READ, RBAC_SECONDARY):
        text = f.read_text(encoding="utf-8")
        expect("secrets" not in text and '"*"' not in text and "'*'" not in text, f"{f.name}: over-broad rule")
    read = RBAC_READ.read_text(encoding="utf-8")
    expect(not re.search(r"verbs:.*\b(create|update|patch|delete)\b", read), "read-only RBAC grants a write verb")
    print(f"{GATE}: self-test OK (python {sys.version.split()[0]}, optimize={sys.flags.optimize}, B={sys.flags.dont_write_bytecode})", flush=True)
    return 0


# ===========================================================================
# Entry point
# ===========================================================================


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="test_dogfood_scheduler.py", description=f"{GATE} gate")
    ap.add_argument("--self-test", action="store_true", help="offline checks only")
    ap.add_argument("--bin-dir", help="dir with release rustkube (+ rustkube-server-single)")
    ap.add_argument("--kubeconfig", help="EXISTING test cluster (requires --confirm-context)")
    ap.add_argument("--confirm-context", help="must equal the kubeconfig's current-context")
    ap.add_argument("--keep-rbac", action="store_true", help="external mode: keep the RBAC objects")
    ap.add_argument("--kubectl", help="kubectl binary (default: PATH)")
    ap.add_argument("--keep-workdir", action="store_true")
    ap.add_argument("--summary", help="also write the summary JSON line here")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] == SIGNAL_CHILD_FLAG:
        return _signal_child(argv[1])
    args = parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.bin_dir:
        print(f"{GATE}: --bin-dir is required (or --self-test)", file=sys.stderr)
        return 2
    if args.kubeconfig:
        if not args.confirm_context:
            print(f"{GATE}: --kubeconfig requires --confirm-context <current-context>", file=sys.stderr)
            return 2
        return run_external(args)
    return run_sandbox(args)


if __name__ == "__main__":
    sys.exit(main())
