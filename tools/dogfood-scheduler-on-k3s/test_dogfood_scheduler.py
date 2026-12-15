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
     strictly against the DECISION-TIME node the decision event carries
     (`nodeState`: labels, taints, cordon, allocatable, occupancy; the picked
     node must still exist by name). Later live changes to that node
     (labels, taints, cordon, allocatable) are reported separately as
     informational, never as a failure of a pick that was feasible when made
     (external mode: likewise for a default-scheduler binding onto the very
     node the shadow picked, judged by that pick's `nodeState`);
     AND each fixture pod lies in its hand-computed feasible node set
     (tainted, cordoned, full, affinity-filtered and resource-filtered nodes
     included).
  3. Zero writes for default-scheduler pods, proven by REQUEST-LEVEL
     evidence: the API server audit log, keyed by the ServiceAccount
     username (sandbox: the release server's own log; external: only with
     `--audit-log`). Each identity must first be OBSERVED: at least one
     in-window, successful resource read (`get` / `list` / `watch`, never an
     access review) whose authenticated `user.username` is exactly that
     ServiceAccount (an `impersonatedUser` or a substring never counts). Then:
     no `pods/binding`, `pods/status` or Event for any default pod, every
     secondary write inside the fixture namespace, and zero writes of any
     kind by, or impersonating, the `--shadow-only` identity. Without an audit log
     the criterion is reported UNVERIFIED (`zeroWrites: "unverified"`,
     `countsForGate: false`); Events / conditions are only supplementary.
  4. RSS and wakeups recorded: the final report carries `process.rssKiB`,
     `peakRssKiB`, context switches and the event-loop `stats.wakeups`; an
     idle window's wakeup delta between two FRESH periodic reports
     (`uptimeMs` advancing) is recorded too.

Isolation: each run creates a fresh, uniquely named, run-labelled namespace
`rk-sched-dogfood-<run_id>` (create-only, UID recorded), run-named read-only
cluster RBAC, and a namespace-scoped write Role; the secondary runs as
`--scheduler-name rk-dogfood-<run_id>`. Every fixture Pod and Deployment is
created through the same run-labelled, create-only ledger. Cleanup deletes
only objects whose create returned a UID and whose live copy carries this
run's label and that UID, with a raw API DELETE whose
`DeleteOptions.preconditions` carry that UID and the checked
`resourceVersion` (a replacement made between the check and the DELETE gets
a 409 Conflict and survives); nothing pre-existing is touched. Workloads go
first (a Deployment with `propagationPolicy: Background`: the garbage
collector removes only its own ReplicaSets / Pods, by owner UID), then the
RBAC objects and ServiceAccounts (invalidating their bound tokens).

Namespaces: a namespace DELETE cascades onto EVERY child, and its
preconditions check only the Namespace's own UID / resourceVersion, which a
child created by another actor leaves unchanged. So:
  * external mode (`--kubeconfig`): NO DELETE is ever sent for a Namespace.
    The run's namespace is retained (empty of run objects) with an
    informational note; the cleanup passes iff every other run object was
    cleanly handled.
  * sandbox mode (the harness's own ephemeral loopback server): the
    namespace is deleted only when every tracked child was proven gone AND a
    re-check right before the namespace DELETE finds no replacement under
    any tracked child's name. A kept child (replaced, relabelled, no recorded
    UID, unverifiable, failed / 409-exhausted DELETE) or a replacement
    retains the namespace, and the cleanup fails.

Modes
-----
  --self-test                  offline checks (oracle, report / audit / event
                               parsing, signal + process-group teardown,
                               private tempdir confinement, report / exit-code
                               agreement); no binaries, no network.
  --bin-dir DIR                sandbox: the release `rustkube-server-single`
                               (`--fake-runtime --enable-agent-join`) plus
                               fixture Nodes, all in a private tempdir.
  --bin-dir DIR --kubeconfig KC --confirm-context CTX [--audit-log FILE]
                               an EXISTING test cluster (e.g. a test-VM K3s).
                               Never creates Nodes. Refuses to run unless CTX is
                               the kubeconfig's current context, then snapshots
                               ONLY that context into a 0600 file in the private
                               workdir and pins every kubectl call (setup through
                               cleanup) to it. Never point this at a production /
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
import urllib.parse
from pathlib import Path

GATE = "dogfood-scheduler-on-k3s"
TOOL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOL_DIR.parent))
import dogfood_server

RBAC_READ = TOOL_DIR / "rbac-shadow-readonly.yaml"
RBAC_SECONDARY = TOOL_DIR / "rbac-secondary.yaml"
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
    """Host ports held by `pod`: its containers and its RESTARTABLE
    (`restartPolicy: Always`, sidecar) init containers only, like upstream
    `GetHostPorts`; a regular init container has exited before the app
    containers start and holds no port."""
    spec = pod.get("spec", {})
    out = []
    inits = [c for c in spec.get("initContainers") or [] if c.get("restartPolicy") == "Always"]
    for c in (spec.get("containers") or []) + inits:
        for p in c.get("ports") or []:
            if int(p.get("hostPort") or 0) > 0:
                out.append((p.get("protocol") or "TCP", p.get("hostIP") or "0.0.0.0", int(p["hostPort"])))
    return out


def node_admits(pod: dict, node: dict, node_pods: list[dict]) -> str | None:
    """`None` when kube-scheduler's node-local Filter plugins admit `node`,
    else the first failing plugin. `node_pods`: assigned, non-terminal pods
    on `node` (excluding `pod`)."""
    used: dict[str, int] = {}
    for p in node_pods:
        for k, v in pod_requests(p).items():
            used[k] = used.get(k, 0) + v
    ports = [hp for p in node_pods for hp in _host_ports(p)]
    return _admits(pod, node, used, len(node_pods), ports)


def _admits(pod: dict, node: dict, used: dict[str, int], n_pods: int, used_ports: list[tuple[str, str, int]]) -> str | None:
    """`node_admits` over an occupancy: `used` milli-unit requests, `n_pods`
    resident pods and the host ports they hold."""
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
    for up, uip, uport in used_ports:
        for wp, wip, wport in want_ports:
            if uport == wport and up == wp and ("0.0.0.0" in (uip, wip) or uip == wip):
                return "NodePorts"
    alloc = {k: milli(v) for k, v in ((node.get("status") or {}).get("allocatable") or {}).items()}
    if n_pods + 1 > alloc.get("pods", 0) // 1000:
        return "NodeResourcesFit(pods)"
    for k, v in pod_requests(pod).items():
        checked = k in ("cpu", "memory", "ephemeral-storage") or k.startswith("hugepages-") or "/" in k
        if v > 0 and checked and v > alloc.get(k, 0) - used.get(k, 0):
            return f"NodeResourcesFit({k})"
    return None


def as_pending(pod: dict) -> dict:
    """`pod` as the scheduler saw it before binding (no `spec.nodeName`)."""
    spec = {k: v for k, v in (pod.get("spec") or {}).items() if k != "nodeName"}
    return {**pod, "spec": spec}


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def node_from_state(name: str, st: dict) -> dict:
    """The Node a shadow decision's `nodeState` describes (decision time)."""
    return {
        "metadata": {"name": name, "labels": dict(st.get("labels") or {})},
        "spec": {"taints": [dict(t) for t in st.get("taints") or []], "unschedulable": st.get("unschedulable") is True},
        "status": {"allocatable": {k: f"{int(v)}m" for k, v in (st.get("allocatableMilli") or {}).items()}},
    }


def admits_at_decision(pod: dict, name: str, st: dict) -> str | None:
    """`node_admits` against the decision-time occupancy in `nodeState`
    (requests, pod count, host ports of the pods resident when the shadow
    decided), never a later cluster snapshot."""
    expect(isinstance(st, dict), f"no decision-time nodeState for {name}")
    for k in ("allocatableMilli", "requestedMilli"):
        expect(isinstance(st.get(k), dict) and all(_is_int(v) for v in st[k].values()), f"nodeState.{k} malformed: {st.get(k)!r}")
    expect(_is_int(st.get("pods")) and st["pods"] >= 0, f"nodeState.pods malformed: {st.get('pods')!r}")
    expect(isinstance(st.get("hostPorts"), list), "nodeState.hostPorts malformed")
    ports = [(p.get("protocol") or "TCP", p.get("hostIP") or "0.0.0.0", int(p["hostPort"])) for p in st["hostPorts"]]
    return _admits(pod, node_from_state(name, st), dict(st["requestedMilli"]), st["pods"], ports)


def post_decision_changes(st: dict, live: dict) -> list[str]:
    """INFORMATIONAL: how the live Node differs from the decision-time
    `nodeState` (labels, taints, cordon, allocatable). Empty when unchanged.
    A live node keeps changing after a decision (heartbeats, label / taint /
    cordon updates); such drift never invalidates a pick that was feasible
    at decision time, so it is reported beside the verdict, never as one."""

    def taints(ts) -> list[tuple[str, str, str]]:
        return sorted((t.get("key") or "", t.get("value") or "", t.get("effect") or "") for t in ts or [])

    def keyed(what: str, then: dict, now: dict) -> str | None:
        keys = sorted(k for k in set(then) | set(now) if then.get(k) != now.get(k))
        if not keys:
            return None
        return f"{what} " + ", ".join(f"{k}: {then.get(k)!r} -> {now.get(k)!r}" for k in keys)

    live_alloc = {k: milli(v) for k, v in ((live.get("status") or {}).get("allocatable") or {}).items()}
    out = [
        keyed("labels", dict(st.get("labels") or {}), dict((live.get("metadata") or {}).get("labels") or {})),
        keyed("allocatableMilli", dict(st.get("allocatableMilli") or {}), live_alloc),
    ]
    then_t, now_t = taints(st.get("taints")), taints((live.get("spec") or {}).get("taints"))
    if then_t != now_t:
        out.append(f"taints {then_t!r} -> {now_t!r}")
    then_u, now_u = st.get("unschedulable") is True, bool((live.get("spec") or {}).get("unschedulable"))
    if then_u != now_u:
        out.append(f"unschedulable {then_u} -> {now_u}")
    return [o for o in out if o]


def verify_shadow_decisions(
    decisions: dict, pods: dict, nodes: list[dict], all_pods: list[dict], default_items: dict, *, sandbox: bool, drift: dict | None = None
) -> str:
    """Third, independent re-check of every shadow decision (`decisions`:
    pod name -> `shadow` event). A pick is re-checked STRICTLY against the
    decision-time node the event carries (`nodeState`: labels, taints,
    cordon, allocatable and occupancy), after the static identity
    cross-check that the picked node exists (by name) in the live snapshot:
    neither a later pod filling the picked node nor a later label / taint /
    cordon / allocatable update turns a pick that was feasible when made into
    a false failure. Such post-decision node changes are recorded in `drift`
    (pod name -> description) and in the returned detail as INFORMATIONAL
    only. Unschedulable verdicts, the default-scheduler's actual bindings and
    (sandbox) the hand-computed fixture sets are checked on the final
    snapshot, except (external mode) a binding onto the node the shadow
    picked: it is judged by that pick's decision-time `nodeState`, and a
    final-snapshot disagreement on it is reported as informational drift."""
    expect(set(decisions) == set(pods), f"decisions for {sorted(decisions)} != {sorted(pods)}")
    for name, d in decisions.items():
        expect(d.get("verdict") in ("feasible", "unschedulable"), f"{name}: verdict {d.get('verdict')} {d.get('message')}")
    node_by_name = {n["metadata"]["name"]: n for n in nodes}
    notes: dict[str, str] = {} if drift is None else drift
    checked = 0
    for name, (_manifest, want) in pods.items():
        d = decisions[name]
        pod_obj = default_items[name]
        # The shadow decided while the pod was pending: its `nodeName` is
        # cleared and the pod itself is excluded from the per-node usage.
        pending = as_pending(pod_obj)
        py_set = feasible_set(pending, nodes, all_pods)
        if want is not None and sandbox:
            expect(py_set == want, f"{name}: Python oracle {sorted(py_set)} != fixture {sorted(want)}")
        if d["verdict"] == "feasible":
            node = d.get("node")
            expect(isinstance(node, str) and node in node_by_name, f"{name}: unknown node {node}")
            st = d.get("nodeState")
            expect(isinstance(st, dict), f"{name}: feasible pick without decision-time nodeState")
            why = admits_at_decision(pending, node, st)
            expect(why is None, f"{name}: shadow picked {node}, infeasible at decision time: {why}")
            changes = post_decision_changes(st, node_by_name[node])
            if changes:
                notes[name] = f"{node}: " + "; ".join(changes)
            checked += 1
        else:
            expect(not py_set, f"{name}: shadow unschedulable but feasible on {sorted(py_set)}: {d.get('message')}")
        actual = pod_obj["spec"].get("nodeName")
        if actual and actual not in py_set:
            # External mode: when default-scheduler bound to the very node
            # the shadow picked, that node's DECISION-TIME `nodeState` (just
            # checked above: feasible) is the evidence for the binding too;
            # a later cordon / taint / relabel / fill of it is drift.
            same = not sandbox and d["verdict"] == "feasible" and d.get("node") == actual
            expect(same, f"{name}: default-scheduler bound to {actual}, oracle set {sorted(py_set)}")
            extra = f"default-scheduler binding on {actual} judged at decision time (final-snapshot oracle set {sorted(py_set)})"
            notes[name] = f"{notes[name]}; {extra}" if name in notes else f"{actual}: {extra}"
    out = f"{checked} picks re-checked at decision time, {len(decisions) - checked} unschedulable confirmed"
    if notes:
        out += "; post-decision live node changes (informational, not failures): " + " | ".join(f"{p}@{d}" for p, d in sorted(notes.items()))
    return out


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


def rustkube_deployment(ns: str, cp: str, replicas: int = 2, sched: str = PROFILE) -> dict:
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
                    "schedulerName": sched,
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


def rustkube_unschedulable_pod(ns: str, sched: str = PROFILE) -> dict:
    p = default_pod("r-unschedulable", ns, node_selector={ZONE: "nowhere"})
    p["spec"]["schedulerName"] = sched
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


def can_i_matches(returncode: int, stdout: str, want: bool) -> bool:
    """`True` only for an EXPLICIT authorizer answer equal to `want`:
    `yes` with exit 0 for an allow, `no` (optionally `no - <reason>`, how
    kubectl prints a denial reason) with exit 1 for a denial. An error exit,
    empty output or anything else never counts as a denial."""
    out = (stdout or "").strip()
    if want:
        return returncode == 0 and out == "yes"
    return returncode == 1 and (out == "no" or out.startswith("no - "))


def idle_wakeups(r0: object, r1: object) -> int:
    """Event-loop wakeups between two periodic (`phase: running`) reports.
    Both must exist, parse, carry integer `uptimeMs` / `stats.wakeups`, and
    `uptimeMs` must advance (a stale report reused for both samples, or a
    scheduler that stopped writing, fails instead of yielding delta 0)."""
    for tag, r in (("sample 1", r0), ("sample 2", r1)):
        expect(isinstance(r, dict), f"idle {tag}: periodic report missing or unreadable")
        expect(r.get("phase") == "running", f"idle {tag}: phase {r.get('phase')!r} != 'running'")
        expect(_is_int(r.get("uptimeMs")), f"idle {tag}: uptimeMs {r.get('uptimeMs')!r}")
        expect(_is_int((r.get("stats") or {}).get("wakeups")), f"idle {tag}: stats.wakeups {(r.get('stats') or {}).get('wakeups')!r}")
    expect(r1["uptimeMs"] > r0["uptimeMs"], f"idle samples stale: uptimeMs {r0['uptimeMs']} -> {r1['uptimeMs']} did not advance")
    delta = r1["stats"]["wakeups"] - r0["stats"]["wakeups"]
    expect(delta >= 0, f"wakeups went backwards: {delta}")
    return delta


def _rfc3339_ms(ts: object) -> int | None:
    if not isinstance(ts, str) or not ts:
        return None
    from datetime import datetime

    try:
        head, _, frac = ts.rstrip("Z").partition(".")
        base = datetime.fromisoformat(head + "+00:00")
    except ValueError:
        return None
    ms = int((frac + "000")[:3]) if frac.isdigit() else 0
    return int(base.timestamp()) * 1000 + ms


def normalize_audit(r: dict) -> dict:
    """A flat audit record (`rustkube-server-single`'s format) from either
    that format or an upstream `audit.k8s.io/v1` Event (`objectRef`,
    `responseStatus`, `requestReceivedTimestamp`)."""
    ref = r.get("objectRef")
    if not isinstance(ref, dict):
        return r
    out = {
        "user": r.get("user") or {},
        "impersonatedUser": r.get("impersonatedUser") or {},
        "verb": r.get("verb"),
        "resource": ref.get("resource"),
        "subresource": ref.get("subresource") or "",
        "namespace": ref.get("namespace") or "",
        "name": ref.get("name") or "",
        "statusCode": (r.get("responseStatus") or {}).get("code") or 0,
    }
    ts = _rfc3339_ms(r.get("requestReceivedTimestamp"))
    if ts is not None:
        out["timestampUnixMs"] = ts
    return out


def parse_audit(lines: list[str]) -> list[dict]:
    """Every JSON-object line of an audit log, `normalize_audit`ed (other
    lines are ignored)."""
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict):
            out.append(normalize_audit(r))
    return out


def _audit_name(r: dict, field: str) -> str | None:
    """`r[field].username` when it is a string (exact field, never a
    substring of the raw line)."""
    who = r.get(field)
    name = who.get("username") if isinstance(who, dict) else None
    return name if isinstance(name, str) else None


# Access / token reviews say nothing about what a scheduler did: an admin's
# `kubectl auth can-i --as <sa>` is one of these.
REVIEW_RESOURCES = {
    "selfsubjectaccessreviews",
    "subjectaccessreviews",
    "localsubjectaccessreviews",
    "selfsubjectrulesreviews",
    "selfsubjectreviews",
    "tokenreviews",
}
READ_VERBS = {"get", "list", "watch"}


def audit_writes(lines: list[str], username: str, since_ms: int = 0) -> list[dict]:
    """Write requests in a JSON-lines audit log made BY `username` (the
    authenticated `user.username`) or ON ITS BEHALF (`impersonatedUser
    .username`), at or after `since_ms` (the gate's own `kubectl auth can-i
    --as` probes, which run before the schedulers start, are
    SelfSubjectAccessReview creates naming the same identities)."""
    out = []
    for r in parse_audit(lines):
        if username not in (_audit_name(r, "user"), _audit_name(r, "impersonatedUser")) or r.get("verb") not in WRITE_VERBS:
            continue
        ts = r.get("timestampUnixMs")
        if since_ms and isinstance(ts, int) and ts < since_ms:
            continue  # fail closed: a record without a timestamp is kept
        out.append(r)
    return out


def audit_reads(lines: list[str], username: str, since_ms: int = 0) -> list[dict]:
    """Positive evidence that `username` itself talked to the API server in
    the audit window: successful (2xx) resource reads (`get` / `list` /
    `watch`, never an access / token review) whose AUTHENTICATED
    `user.username` is exactly `username`. An `impersonatedUser` naming it
    (an admin's `can-i --as`), a substring match, a non-resource request or a
    denied request never counts. With `since_ms`, a record must carry a
    timestamp at or after it (fail closed: an undated read is not evidence)."""
    out = []
    for r in parse_audit(lines):
        if _audit_name(r, "user") != username or r.get("verb") not in READ_VERBS:
            continue
        res = r.get("resource")
        if not isinstance(res, str) or not res or res in REVIEW_RESOURCES or r.get("resourceRequest") is False:
            continue
        code = r.get("statusCode")
        if not _is_int(code) or not 200 <= code < 300:
            continue
        ts = r.get("timestampUnixMs")
        if since_ms and not (_is_int(ts) and ts >= since_ms):
            continue
        out.append(r)
    return out


def forbidden_writes(writes: list[dict], own_pods: set[str], default_pods: set[str], ns: str | None = None) -> list[str]:
    """Writes outside the allowed set: `pods/binding` + `pods/status` of OWN
    pods and Event creates/patches, all in the fixture namespace `ns` (when
    given). Any write naming a default pod, outside `ns`, any other resource,
    or any failed (non-2xx) write attempt is reported."""
    bad = []
    for w in writes:
        res, sub, name, code = w.get("resource"), w.get("subresource") or "", w.get("name") or "", int(w.get("statusCode") or 0)
        desc = f"{w.get('verb')} {res}/{sub} {w.get('namespace')}/{name} -> {code}"
        if name in default_pods or any(name.startswith(p + ".") for p in default_pods):
            bad.append("touches default pod: " + desc)
        elif ns is not None and (w.get("namespace") or "") != ns:
            bad.append("write outside the fixture namespace: " + desc)
        elif res == "pods" and sub in ("binding", "status") and name in own_pods and w.get("verb") in ("create", "patch"):
            pass
        elif res == "events" and w.get("verb") in ("create", "patch", "update") and (not name or any(name.startswith(p + ".") for p in own_pods)):
            pass
        else:
            bad.append("unexpected write: " + desc)
        if not (200 <= code < 300) and code != 0:
            bad.append("failed write: " + desc)
    return bad


def summarize(results: list[tuple[str, bool, str]], interrupted: int | None = None, unverified: list[tuple[str, str]] | tuple = ()) -> tuple[int, dict]:
    """(exit code, summary) — `ok` is true exactly when the exit code is 0.
    `unverified`: exit criteria this run could not prove (e.g. zero writes
    without a request-level audit log); they never count as passed, and
    `countsForGate` is false while any exists."""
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
    audit = [ok for n, ok, _ in results if n.startswith("audit:")]
    if any(n.startswith("audit:") for n, _ in unverified):
        zero_writes = "unverified"
    elif audit:
        zero_writes = "verified" if all(audit) else "failed"
    else:
        zero_writes = "not-run"
    summary["unverified"] = [n for n, _ in unverified]
    summary["details"].update({n: f"UNVERIFIED: {d}" for n, d in unverified})
    summary["zeroWrites"] = zero_writes
    summary["countsForGate"] = code == 0 and not unverified and zero_writes == "verified"
    return code, summary


# ===========================================================================
# Cluster access
# ===========================================================================


def kubectl_env() -> dict[str, str]:
    """The environment of every kubectl call: no ambient `KUBECONFIG`
    (the kubeconfig is always the explicit `--kubeconfig`), and kuberc
    preferences (aliases / default flags) disabled."""
    env = {k: v for k, v in os.environ.items() if k not in ("KUBECONFIG", "KUBERC", "KUBECTL_KUBERC")}
    env["KUBERC"] = "off"
    return env


class Kube:
    """kubectl pinned to ONE kubeconfig file and (when set) ONE context:
    both are passed explicitly on every call, the ambient environment cannot
    redirect it."""

    def __init__(self, kubectl: str, kubeconfig: Path, context: str | None = None) -> None:
        self.kubectl, self.kubeconfig, self.context = kubectl, kubeconfig, context

    def argv(self, *args: str, as_user: str | None = None) -> list[str]:
        argv = [self.kubectl, "--kubeconfig", str(self.kubeconfig)]
        if self.context:
            argv += ["--context", self.context]
        if as_user:
            argv += ["--as", as_user]
        return argv + list(args)

    def run(self, *args: str, stdin: str | None = None, timeout: float = 60, check: bool = True, as_user: str | None = None) -> subprocess.CompletedProcess:
        argv = self.argv(*args, as_user=as_user)
        with GUARD.deferred():
            res = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, start_new_session=True, env=kubectl_env())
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


def pinned_view_problem(view: object, context: str) -> str | None:
    """`None` when `view` (a `config view --minify --flatten` result) holds
    exactly the confirmed `context`, its one cluster and at most one user."""
    if not isinstance(view, dict):
        return "not a kubeconfig object"
    ctxs, clusters, users = view.get("contexts") or [], view.get("clusters") or [], view.get("users") or []
    if [c.get("name") for c in ctxs] != [context]:
        return f"contexts {[c.get('name') for c in ctxs]} != [{context!r}]"
    if view.get("current-context") != context:
        return f"current-context {view.get('current-context')!r} != {context!r}"
    if len(clusters) != 1 or clusters[0].get("name") != ((ctxs[0].get("context") or {}).get("cluster")):
        return "not exactly the context's one cluster"
    if len(users) > 1:
        return "more than one user"
    return None


def pin_context(kubectl: str, user_kubeconfig: Path, confirmed: str, wd: Path) -> Kube:
    """Refuses unless `confirmed` is `user_kubeconfig`'s current-context,
    then snapshots ONLY that context (`config view --raw --minify --flatten
    --context`) into a fresh `0600` file inside the private workdir — before
    any API call. Every later kubectl call (setup, checks, cleanup) uses
    that snapshot plus `--context confirmed`, so a `kubectl config
    use-context` (or an edited kubeconfig) during the run can never redirect
    a write to another cluster."""
    current = Kube(kubectl, user_kubeconfig).run("config", "current-context").stdout.strip()
    expect(current == confirmed, f"--confirm-context {confirmed!r} != current-context {current!r}: refusing")
    raw = Kube(kubectl, user_kubeconfig, confirmed).run("config", "view", "--raw", "--minify", "--flatten", "-o", "json").stdout
    view = json.loads(raw)
    problem = pinned_view_problem(view, confirmed)
    expect(problem is None, f"pinned kubeconfig for {confirmed!r}: {problem}")
    path = wd / "admin-pinned.kubeconfig"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(view))
    expect(stat.S_IMODE(os.lstat(path).st_mode) == 0o600, f"{path} not 0600")
    return Kube(kubectl, path, confirmed)


# ===========================================================================
# Per-run objects (create-only, owned by UID + run label)
# ===========================================================================

RUN_LABEL = "rustkube.io/dogfood-sched-run"
_RESOURCE = {
    "Namespace": "namespace",
    "ServiceAccount": "serviceaccount",
    "Role": "role.rbac.authorization.k8s.io",
    "RoleBinding": "rolebinding.rbac.authorization.k8s.io",
    "ClusterRole": "clusterrole.rbac.authorization.k8s.io",
    "ClusterRoleBinding": "clusterrolebinding.rbac.authorization.k8s.io",
    "Pod": "pod",
    "Deployment": "deployment.apps",
}
_READ = ["get", "list", "watch"]
READ_RULES = [
    {"apiGroups": [""], "resources": ["pods", "nodes", "namespaces", "services", "replicationcontrollers"], "verbs": _READ},
    {"apiGroups": ["apps"], "resources": ["replicasets", "statefulsets"], "verbs": _READ},
    {"apiGroups": [""], "resources": ["persistentvolumeclaims", "persistentvolumes"], "verbs": _READ},
    {
        "apiGroups": ["storage.k8s.io"],
        "resources": ["storageclasses", "csinodes", "csidrivers", "csistoragecapacities", "volumeattachments"],
        "verbs": _READ,
    },
]
BIND_RULES = [
    {"apiGroups": [""], "resources": ["pods/binding"], "verbs": ["create"]},
    {"apiGroups": [""], "resources": ["pods/status"], "verbs": ["patch"]},
    {"apiGroups": ["", "events.k8s.io"], "resources": ["events"], "verbs": ["create", "patch", "update"]},
]


def new_run_id() -> str:
    import secrets

    return secrets.token_hex(5)


def run_names(run_id: str) -> tuple[str, str]:
    """(fixture namespace, unique `--scheduler-name`) of one run."""
    return f"rk-sched-dogfood-{run_id}", f"rk-dogfood-{run_id}"


def run_objects(ns: str, run_id: str) -> list[dict]:
    """Every object one run creates, in creation order (namespace first).
    Reads are cluster-wide (a scheduler must see every Node and Pod); the
    ONLY writes (`pods/binding`, `pods/status`, Events) are granted by a
    namespace-scoped Role inside the run's own fixture namespace, so the
    secondary can never write for any other namespace's pods."""
    meta = lambda name, namespaced=True: {  # noqa: E731
        "name": name,
        **({"namespace": ns} if namespaced else {}),
        "labels": {RUN_LABEL: run_id},
    }
    cr = f"rk-sched-dogfood-{run_id}:read"
    sa_subject = lambda sa: {"kind": "ServiceAccount", "name": sa, "namespace": ns}  # noqa: E731
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": meta(ns, False)},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta(SA_SECONDARY)},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta(SA_SHADOW)},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": meta(cr, False), "rules": READ_RULES},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": meta(cr, False),
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": cr},
            "subjects": [sa_subject(SA_SECONDARY), sa_subject(SA_SHADOW)],
        },
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": meta("rk-sched-dogfood-bind"), "rules": BIND_RULES},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": meta("rk-sched-dogfood-bind"),
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "rk-sched-dogfood-bind"},
            "subjects": [sa_subject(SA_SECONDARY)],
        },
    ]


def owned_by_run(live: object, run_id: str, uid: str | None) -> bool:
    """`True` only when this run's create RECORDED a UID and `live` carries
    both this run's label and exactly that UID. A label alone (e.g. after a
    failed or unconfirmed create that recorded no UID) never authorizes a
    delete."""
    if not isinstance(live, dict) or not isinstance(uid, str) or not uid:
        return False
    md = live.get("metadata") or {}
    if (md.get("labels") or {}).get(RUN_LABEL) != run_id:
        return False
    return md.get("uid") == uid


# kind -> (API prefix, plural, namespaced): the REST path of each run object.
_API_PATH = {
    "Namespace": ("/api/v1", "namespaces", False),
    "ServiceAccount": ("/api/v1", "serviceaccounts", True),
    "Role": ("/apis/rbac.authorization.k8s.io/v1", "roles", True),
    "RoleBinding": ("/apis/rbac.authorization.k8s.io/v1", "rolebindings", True),
    "ClusterRole": ("/apis/rbac.authorization.k8s.io/v1", "clusterroles", False),
    "ClusterRoleBinding": ("/apis/rbac.authorization.k8s.io/v1", "clusterrolebindings", False),
    "Pod": ("/api/v1", "pods", True),
    "Deployment": ("/apis/apps/v1", "deployments", True),
}
DELETE_ATTEMPTS = 3
# Kinds whose DELETE must also remove their dependents (by owner UID only).
_PROPAGATE_BACKGROUND = {"Deployment"}
EXTERNAL_NS_NOTE = "retained in external mode (cascade-free cleanup; concurrent child creation cannot be excluded)"


def with_run_label(obj: dict, run_id: str) -> dict:
    """A copy of `obj` carrying this run's label (workload manifests are
    created through `OwnedObjects` like every other run object)."""
    out = json.loads(json.dumps(obj))
    md = out.setdefault("metadata", {})
    md["labels"] = {**(md.get("labels") or {}), RUN_LABEL: run_id}
    return out


def object_path(kind: str, name: str, namespace: str | None) -> str:
    """The REST path of one run object (for a raw, preconditioned DELETE)."""
    prefix, plural, namespaced = _API_PATH[kind]
    q = lambda s: urllib.parse.quote(s, safe=":")  # noqa: E731
    expect(bool(name) and (bool(namespace) == namespaced), f"{kind}/{name}: namespace {namespace!r}")
    return f"{prefix}/namespaces/{q(namespace or '')}/{plural}/{q(name)}" if namespaced else f"{prefix}/{plural}/{q(name)}"


def delete_options(uid: str, resource_version: str, propagation: str | None = None) -> dict:
    """`DeleteOptions` whose preconditions make the API server refuse (409
    Conflict) the DELETE unless the object still has exactly this UID AND
    this resourceVersion (`metav1.Preconditions`, enforced atomically by the
    storage layer). `kubectl delete` has no flag for them, hence
    `kubectl delete --raw <path> -f -` with this body. `propagation` (e.g.
    `Background` for a Deployment) lets the garbage collector remove the
    object's dependents, matched by owner UID (never by name)."""
    expect(bool(uid) and bool(resource_version), "delete preconditions need a uid and a resourceVersion")
    body = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid, "resourceVersion": resource_version}}
    if propagation:
        body["propagationPolicy"] = propagation
    return body


class OwnedObjects:
    """Ledger of the objects this run created. `create` is create-only (an
    existing object fails it; nothing is ever applied over a pre-existing
    one); the intent is recorded BEFORE the request and the UID after it.
    `cleanup` deletes, in reverse order, only objects whose create recorded
    a UID and whose live copy is `owned_by_run`, with a raw DELETE carrying
    that UID and the checked `resourceVersion` as preconditions, so an object
    deleted and recreated (or modified) between the check and the DELETE is
    refused by the API server (409) and left alone. Everything else
    (pre-existing, replaced, no recorded UID, unknown) is left untouched.

    `delete_namespaces` (required, no default) decides whether a Namespace
    DELETE may be sent at all: `False` in external mode (never: its cascade
    cannot be confined to this run's children, see `cleanup`), `True` only
    in the sandbox, whose ephemeral API server the harness owns."""

    def __init__(self, kube: Kube, run_id: str, *, delete_namespaces: bool) -> None:
        self.kube, self.run_id = kube, run_id
        self.delete_namespaces = bool(delete_namespaces)
        self.entries: list[dict] = []

    def create(self, obj: dict) -> dict:
        md = obj["metadata"]
        expect((md.get("labels") or {}).get(RUN_LABEL) == self.run_id, f"{obj['kind']}/{md['name']} lacks the run label")
        entry = {"kind": obj["kind"], "name": md["name"], "namespace": md.get("namespace"), "uid": None}
        with GUARD.deferred():
            self.entries.append(entry)
            res = self.kube.run("create", "-f", "-", "-o", "json", stdin=json.dumps(obj))
            entry["uid"] = (json.loads(res.stdout).get("metadata") or {}).get("uid") or None
        return entry

    def _delete_one(self, e: dict) -> tuple[bool, str, bool]:
        """(ok, note, survives): `survives` is `True` unless the object is
        PROVEN gone (deleted by this pass, or not found): every kept,
        replaced, relabelled, unrecorded, unreadable or failed-to-delete
        object (may) still exist."""
        res = _RESOURCE[e["kind"]]
        ns_args = ["-n", e["namespace"]] if e["namespace"] else []
        what = f"{e['kind']}/{e['name']}"
        uid = e.get("uid")
        path = object_path(e["kind"], e["name"], e["namespace"])
        for _attempt in range(DELETE_ATTEMPTS):
            got = self.kube.run("get", res, e["name"], *ns_args, "-o", "json", "--ignore-not-found", check=False)
            if got.returncode != 0:
                return False, f"{what}: lookup failed ({got.stderr.strip()[:200]}), NOT deleted", True
            if not got.stdout.strip():
                return True, f"{what}: gone", False
            try:
                live = json.loads(got.stdout)
            except ValueError:
                return False, f"{what}: unreadable, NOT deleted", True
            md = (live.get("metadata") or {}) if isinstance(live, dict) else {}
            if not uid:
                # The create failed (or its response was lost): no UID was
                # recorded, so nothing can prove this object is ours.
                if (md.get("labels") or {}).get(RUN_LABEL) == self.run_id:
                    return False, f"{what}: carries the run label but its create recorded no UID: NOT deleted (possible leak, inspect manually)", True
                return True, f"{what}: create recorded no UID, not this run's object: kept", True
            if not owned_by_run(live, self.run_id, uid):
                return True, f"{what}: not created by this run (label / UID differ), kept", True
            rv = md.get("resourceVersion")
            if not isinstance(rv, str) or not rv:
                return False, f"{what}: live copy has no resourceVersion, NOT deleted", True
            body = delete_options(uid, rv, "Background" if e["kind"] in _PROPAGATE_BACKGROUND else None)
            rm = self.kube.run("delete", "--raw", path, "-f", "-", stdin=json.dumps(body), check=False)
            if rm.returncode == 0:
                return True, f"{what}: deleted (preconditions uid={uid} resourceVersion={rv})", False
            err = rm.stderr.strip()
            if "(NotFound)" in err:
                return True, f"{what}: gone", False
            if "(Conflict)" not in err:
                return False, f"{what}: delete failed: {err[:200]}", True
            # 409: replaced or modified since the check. Re-check ownership
            # (a replacement now fails it and is kept) and retry once more.
        return False, f"{what}: preconditions conflicted {DELETE_ATTEMPTS} times, NOT deleted", True

    def _replacements(self, ns: str) -> list[str]:
        """Sandbox only, right before a Namespace DELETE: re-GETs every
        tracked child of `ns` by name. Anything there now that is not our own
        (recorded-UID) object already being deleted — a replacement created
        after our child DELETE, or an unreadable lookup — is reported, and
        the namespace must be retained."""
        found = []
        for e in self.entries:
            if e["kind"] == "Namespace" or e.get("namespace") != ns:
                continue
            what = f"{e['kind']}/{e['name']}"
            ns_args = ["-n", ns]
            got = self.kube.run("get", _RESOURCE[e["kind"]], e["name"], *ns_args, "-o", "json", "--ignore-not-found", check=False)
            if got.returncode != 0:
                found.append(f"{what} (re-check lookup failed)")
                continue
            if not got.stdout.strip():
                continue
            try:
                md = json.loads(got.stdout).get("metadata") or {}
            except (ValueError, AttributeError):
                found.append(f"{what} (re-check unreadable)")
                continue
            if not (e.get("uid") and md.get("uid") == e["uid"] and md.get("deletionTimestamp")):
                found.append(f"{what} (uid {md.get('uid')!r}, recreated after our DELETE)")
        return found

    def cleanup(self) -> tuple[bool, str]:
        """(all clean, detail); never raises for one object, so a failure
        never skips another. Signals stay deferred across the whole pass.

        Every non-Namespace entry is handled first (reverse creation order:
        workloads, then RBAC, then ServiceAccounts), then the Namespaces.
        Namespace termination cascade-deletes EVERYTHING inside it, and its
        DELETE preconditions cover only the Namespace's own UID /
        resourceVersion — a child another actor creates (even under a
        deleted child's name) leaves both unchanged. Hence:

        * `delete_namespaces=False` (external mode): no DELETE is ever sent
          for a Namespace; it is retained with an informational note, and
          `ok` reflects only the non-Namespace objects.
        * `delete_namespaces=True` (sandbox): a Namespace that still holds
          (or may hold) a tracked child this pass did not prove gone — kept
          because replaced, relabelled, created without a recorded UID,
          unverifiable, or a failed / 409-exhausted DELETE — or that holds a
          replacement found by the pre-DELETE re-check (`_replacements`) is
          RETAINED: no DELETE is sent for it, and the cleanup fails."""
        ok, notes = True, []
        survivors: dict[str, list[str]] = {}
        order = [e for e in reversed(self.entries) if e["kind"] != "Namespace"]
        order += [e for e in reversed(self.entries) if e["kind"] == "Namespace"]
        with GUARD.deferred():
            for e in order:
                what = f"{e['kind']}/{e['name']}"
                kept = survivors.get(e["name"]) if e["kind"] == "Namespace" else None
                if e["kind"] == "Namespace" and not self.delete_namespaces:
                    one_ok, note = True, f"{what}: {EXTERNAL_NS_NOTE}"
                    if kept:
                        note += f"; still holds preserved child(ren) {', '.join(kept)}"
                elif kept:
                    one_ok, note = False, f"{what}: RETAINED, NOT deleted (namespace deletion would cascade onto preserved child(ren) {', '.join(kept)})"
                elif e["kind"] == "Namespace" and (fresh := self._replacements(e["name"])):
                    one_ok, note = False, f"{what}: RETAINED, NOT deleted (namespace deletion would cascade onto child(ren) found by the pre-DELETE re-check: {', '.join(fresh)})"
                else:
                    try:
                        one_ok, note, survives = self._delete_one(e)
                    except Exception as ex:  # noqa: BLE001 - keep cleaning the rest
                        one_ok, note, survives = False, f"{what}: {type(ex).__name__}: {ex}", True
                    if survives and e.get("namespace"):
                        survivors.setdefault(e["namespace"], []).append(what)
                ok = ok and one_ok
                notes.append(note)
        return ok, "; ".join(notes) or "nothing created"


def spawn_registered(procs: list, factory) -> None:
    """Starts one process via `factory()` and registers it in `procs` with
    SIGINT / SIGTERM deferred across BOTH steps: a signal can never land
    between the spawn and the registration (leaking an untracked child). A
    deferred signal is raised right after registration, so the caller's
    `finally: stop_all(procs)` tears it down."""
    with GUARD.deferred():
        procs.append(factory())


def stop_all(procs: list, stop=None) -> list[tuple[str, object]]:
    """Stops and reaps EVERY started process (reverse start order) with the
    signals deferred across the whole group; each stop is isolated, so an
    error or a signal while stopping one never skips another. Returns
    `("ok", result)` / `("error", message)` per process, in `procs` order; a
    deferred signal is raised only after the last one is reaped."""
    stop = stop or (lambda p: p.stop())
    out: list[tuple[str, object]] = [("error", "not stopped")] * len(procs)
    with GUARD.deferred():
        for i in reversed(range(len(procs))):
            try:
                out[i] = ("ok", stop(procs[i]))
            except Exception as e:  # noqa: BLE001 - keep stopping the rest
                out[i] = ("error", f"{type(e).__name__}: {e}")
    return out


class SchedulerProc:
    """`rustkube scheduler …` as its own process group, stdout/stderr in files."""

    def __init__(self, rustkube: Path, wd: Path, tag: str, kubeconfig: Path, extra: list[str]) -> None:
        self.report = wd / f"{tag}-report.json"
        self.stdout_path, self.stderr_path = wd / f"{tag}.stdout", wd / f"{tag}.stderr"
        self.argv = [str(rustkube), "scheduler", "--kubeconfig", str(kubeconfig), "--report", str(self.report), "--report-interval-secs", "1", *extra]
        self._out = open(self.stdout_path, "wb")
        self._err = open(self.stderr_path, "wb")
        try:
            self.group = ProcGroup(self.argv, stdout=self._out, stderr=self._err)
        except BaseException:
            self._out.close()
            self._err.close()
            raise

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


AUDIT_SECONDARY = "audit: secondary identity writes only own pods in its namespace"
AUDIT_SHADOW = "audit: shadow-only identity writes nothing"


class Gate:
    """One gate run. Everything it creates lives in a fresh, uniquely named,
    run-labelled namespace (`rk-sched-dogfood-<run_id>`) plus run-named
    cluster-scoped read RBAC (see `run_objects`); the secondary runs as
    `--scheduler-name rk-dogfood-<run_id>`, so it can never match another
    namespace's `schedulerName: rustkube` pod, and its writes are granted
    only inside that namespace."""

    def __init__(
        self,
        kube: Kube,
        rustkube: Path,
        wd: Path,
        *,
        run_id: str,
        sandbox: bool,
        cp: str | None,
        audit_path: Path | None,
        sched_extra: tuple[str, ...] = (),
    ) -> None:
        self.kube, self.rustkube, self.wd = kube, rustkube, wd
        self.run_id = run_id
        self.ns, self.sched_name = run_names(run_id)
        self.sandbox, self.cp = sandbox, cp
        self.audit_path = audit_path
        self.sched_extra = list(sched_extra)
        self.results: list[tuple[str, bool, str]] = []
        self.unverified: list[tuple[str, str]] = []
        self.owned = OwnedObjects(kube, run_id, delete_namespaces=sandbox)
        self.audit_since_ms = 0

    def user(self, sa: str) -> str:
        return f"system:serviceaccount:{self.ns}:{sa}"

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

    def run_flow(self) -> None:
        kcs: list[Path] = []
        self.check(
            "per-run namespace + least-privilege RBAC created, SA tokens minted",
            lambda: kcs.extend(self.setup_rbac()) or f"namespace {self.ns}, scheduler {self.sched_name}, 2 kubeconfigs",
        )
        self.check("least-privilege RBAC (kubectl auth can-i, explicit yes/no)", self.check_least_privilege)
        if len(kcs) == 2:
            self.check("secondary + shadow-only schedulers end to end", lambda: self.run_main(kcs[0], kcs[1]) or "completed")

    def cleanup(self) -> None:
        ok, detail = self.owned.cleanup()
        how = "namespace deleted only after a replacement re-check" if self.sandbox else "namespace retained, never cascade-deleted"
        self.results.append((f"cleanup: only objects this run created (recorded UID + run label, uid+resourceVersion DELETE preconditions; {how})", ok, detail))
        log(f"{'PASS' if ok else 'FAIL'} cleanup: {detail}")

    # -- setup -------------------------------------------------------------

    def setup_rbac(self) -> tuple[Path, Path]:
        for obj in run_objects(self.ns, self.run_id):
            self.owned.create(obj)
        admin = view_kubeconfig(self.kube)
        out = []
        for sa in (SA_SECONDARY, SA_SHADOW):
            token = wait_for(
                f"token for {sa}",
                lambda sa=sa: self.kube.run("create", "token", sa, "-n", self.ns, "--duration=2h", check=False).stdout.strip(),
                timeout=30,
            )
            out.append(sa_kubeconfig(admin, token, self.wd / f"{sa}.kubeconfig", self.kube.context))
        return out[0], out[1]

    def least_privilege_cases(self) -> list[tuple[str, tuple[str, ...], bool]]:
        sec, sh, ns = self.user(SA_SECONDARY), self.user(SA_SHADOW), self.ns
        return [
            (sec, ("create", "pods", "--subresource=binding", "-n", ns), True),
            (sec, ("patch", "pods", "--subresource=status", "-n", ns), True),
            (sec, ("create", "events", "-n", ns), True),
            (sec, ("watch", "pods", "-A"), True),
            (sec, ("list", "persistentvolumeclaims", "-A"), True),
            # Writes are confined to the fixture namespace.
            (sec, ("create", "pods", "--subresource=binding", "-A"), False),
            (sec, ("create", "pods", "--subresource=binding", "-n", "default"), False),
            (sec, ("patch", "pods", "--subresource=status", "-n", "kube-system"), False),
            (sec, ("create", "events", "-n", "default"), False),
            (sec, ("update", "pods", "-n", ns), False),
            (sec, ("delete", "pods", "-n", ns), False),
            (sec, ("patch", "nodes"), False),
            (sec, ("update", "persistentvolumes"), False),
            (sec, ("get", "secrets", "-A"), False),
            (sh, ("list", "nodes"), True),
            (sh, ("create", "pods", "--subresource=binding", "-n", ns), False),
            (sh, ("patch", "pods", "--subresource=status", "-n", ns), False),
            (sh, ("create", "events", "-n", ns), False),
            (sh, ("get", "secrets", "-A"), False),
        ]

    def check_least_privilege(self) -> str:
        cases = self.least_privilege_cases()
        for user, verb_res, want in cases:
            res = self.kube.run("auth", "can-i", *verb_res, check=False, as_user=user)
            expect(
                can_i_matches(res.returncode, res.stdout, want),
                f"can-i {' '.join(verb_res)} as {user}: rc={res.returncode} out={res.stdout.strip()!r} "
                f"err={res.stderr.strip()[:200]!r} (want explicit {'yes' if want else 'no'})",
            )
        return f"{len(cases)} explicit can-i answers"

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
        # Audit window: everything the scheduler identities do from here on.
        self.audit_since_ms = int(time.time() * 1000)
        procs: list[SchedulerProc] = []
        finals: dict[str, tuple[int | None, dict]] = {}
        try:
            # Each launch is registered under deferred signals INSIDE this
            # try: a failed second launch or a signal mid-startup still stops
            # the first one in `finally`.
            spawn_registered(
                procs,
                lambda: SchedulerProc(self.rustkube, self.wd, "shadow-only", kc_shadow, ["--shadow-only", "--shadow-default-scheduler", *self.sched_extra]),
            )
            spawn_registered(
                procs,
                lambda: SchedulerProc(
                    self.rustkube, self.wd, "secondary", kc_secondary, ["--scheduler-name", self.sched_name, "--shadow-default-scheduler", *self.sched_extra]
                ),
            )
            shadow_only, main = procs
            for p in procs:
                p.wait_synced()
            log("both schedulers synced")
            pods = sandbox_default_pods(self.ns, cp) if sandbox else external_default_pods(self.ns)
            # Every workload goes through the run ledger (run label + recorded
            # UID), so cleanup deletes it by UID without a namespace cascade.
            for _, (manifest, _) in pods.items():
                self.owned.create(with_run_label(manifest, self.run_id))
            if sandbox:
                deployment = rustkube_deployment(self.ns, cp or "", replicas=2, sched=self.sched_name)
            else:
                deployment = external_deployment(self.ns, self.sched_name)
            self.owned.create(with_run_label(deployment, self.run_id))
            self.owned.create(with_run_label(rustkube_unschedulable_pod(self.ns, self.sched_name), self.run_id))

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
            # Idle window: wakeups must not grow like a polling loop. Both
            # samples must be fresh periodic reports (checked below).
            time.sleep(1.5)
            idle_r0 = main.running_report()
            time.sleep(IDLE_WINDOW_S)
            idle_r1 = main.running_report()
            snapshot_nodes = self.kube.items("nodes")
            snapshot_pods = self.kube.items("pods", "-A")
            events = self.kube.items("events", "-n", self.ns)
        finally:
            stopped = stop_all(procs)
            for p, (status, val) in zip(procs, stopped):
                finals[p.report.name] = val if status == "ok" else (None, {"stopError": val})
        own_names = {p["metadata"]["name"] for p in own_items} | {"r-unschedulable"}
        self.check("rustkube Deployment bound by rk-scheduler and Running", lambda: self._check_own(own_items, events, cp))
        self.check(
            "shadow decisions 100% feasible (binary oracle + decision-time Python oracle + fixture sets)",
            lambda: self._check_shadow(main, pods, snapshot_nodes, snapshot_pods, default_items),
        )
        self.check("shadow-only process decisions match and are feasible", lambda: self._check_shadow(shadow_only, pods, snapshot_nodes, snapshot_pods, default_items))
        self.check("no rustkube Events / conditions on default-scheduler pods (supplementary, not write proof)", lambda: self._check_no_default_writes(events, default_items))
        self.check_zero_writes(own_names, set(pods))
        self.check("secondary idle wakeups over two fresh periodic reports", lambda: self._check_idle(idle_r0, idle_r1))
        rc, final = finals[main.report.name]
        self.check(
            "secondary+shadow final report (RSS, wakeups, feasibility, exit code)",
            lambda: self._check_final(main, rc, final, "secondary+shadow", len(pods), 2),
        )
        rc2, final2 = finals[shadow_only.report.name]
        self.check(
            "shadow-only final report (RSS, wakeups, zero binds, exit code)",
            lambda: self._check_final(shadow_only, rc2, final2, "shadow-only", len(pods), 0),
        )

    def check_zero_writes(self, own_names: set[str], default_names: set[str]) -> None:
        """Exit criterion 3 needs REQUEST-LEVEL evidence: a denied Binding or
        status patch leaves no Event, and a Binding carries no scheduler
        identity in `spec.nodeName`. Without an API audit log the criterion
        is reported UNVERIFIED (never passed; `countsForGate: false`)."""
        if self.audit_path is None:
            for name in (AUDIT_SECONDARY, AUDIT_SHADOW):
                why = "no request-level API audit log (--audit-log); Events / conditions are not write proof"
                self.unverified.append((name, why))
                log(f"UNVERIFIED {name}: {why}")
            return
        self.check(AUDIT_SECONDARY, lambda: self._check_audit(SA_SECONDARY, own_names, default_names, allow=True))
        self.check(AUDIT_SHADOW, lambda: self._check_audit(SA_SHADOW, own_names, default_names, allow=False))

    # -- checks ------------------------------------------------------------

    def _check_own(self, own_items, events, cp) -> str:
        for p in own_items:
            if cp:
                expect(p["spec"]["nodeName"] == cp, f"{p['metadata']['name']} on {p['spec']['nodeName']}")
            expect(p["spec"].get("schedulerName") == self.sched_name, "schedulerName")
        sched = [
            e
            for e in events
            if e.get("reason") == "Scheduled" and (e.get("involvedObject") or {}).get("name") in {p["metadata"]["name"] for p in own_items}
        ]
        comps = {(e.get("source") or {}).get("component") or e.get("reportingComponent") for e in sched}
        expect(len(sched) >= len(own_items) and comps == {self.sched_name}, f"Scheduled events by {comps}: {len(sched)}")
        return f"{len(own_items)} pods Running on {sorted({p['spec']['nodeName'] for p in own_items})}"

    def _check_shadow(self, proc: SchedulerProc, pods, nodes, all_pods, default_items) -> str:
        decisions = {}
        for e in proc.events():
            if e.get("event") == "shadow" and e.get("pod", "").startswith(self.ns + "/"):
                decisions[e["pod"].split("/", 1)[1]] = e
        return verify_shadow_decisions(decisions, pods, nodes, all_pods, default_items, sandbox=self.sandbox)

    def _check_no_default_writes(self, events, default_items) -> str:
        names = set(default_items)
        mine = [
            e
            for e in events
            if (e.get("involvedObject") or {}).get("name") in names
            and self.sched_name in ((e.get("source") or {}).get("component", ""), e.get("reportingComponent", ""))
        ]
        expect(not mine, f"rustkube Events for default pods: {[(e['involvedObject']['name'], e['reason']) for e in mine]}")
        for name, p in default_items.items():
            for c in (p.get("status") or {}).get("conditions") or []:
                expect(self.sched_name not in (c.get("message") or ""), f"{name}: condition mentions {self.sched_name}: {c}")
        return f"{len(names)} default pods without rustkube Events / conditions"

    def _check_audit(self, sa: str, own: set[str], default: set[str], *, allow: bool) -> str:
        expect(self.audit_path is not None, "no audit log")
        lines = Path(self.audit_path).read_text(encoding="utf-8", errors="replace").splitlines()
        user = self.user(sa)
        # The identity must be OBSERVED before "zero writes" means anything:
        # an empty or mis-attributed log would otherwise "verify" it.
        reads = len(audit_reads(lines, user, self.audit_since_ms))
        expect(
            reads > 0,
            f"no in-window successful read authenticated as {user} (exact user.username; impersonatedUser, "
            "access reviews and substring matches never count): the scheduler was not observed",
        )
        writes = audit_writes(lines, user, self.audit_since_ms)
        if not allow:
            expect(not writes, f"{user} wrote (or was impersonated writing): {writes[:5]}")
            return f"{reads} in-window reads as {user}, 0 writes"
        bad = forbidden_writes(writes, own, default, self.ns)
        expect(not bad, "; ".join(bad[:10]))
        binds = {w.get("name") for w in writes if w.get("subresource") == "binding"}
        expect(binds >= own - {"r-unschedulable"}, f"bindings {sorted(binds)} missing own pods {sorted(own)}")
        return f"{reads} in-window reads as {user}; {len(writes)} writes, all for own pods in {self.ns} ({len(binds)} bindings)"

    def _check_idle(self, r0, r1) -> str:
        idle = idle_wakeups(r0, r1)
        expect(idle <= IDLE_WAKEUP_BUDGET, f"idle wakeups {idle} over {IDLE_WINDOW_S}s > {IDLE_WAKEUP_BUDGET}")
        return f"idle_wakeups={idle} over uptimeMs {r0['uptimeMs']}->{r1['uptimeMs']}"

    def _check_final(self, proc: SchedulerProc, rc, final, mode, n_default, min_bound) -> str:
        expect(final, f"no final report on stdout: {proc.tail()}")
        expect("stopError" not in final, f"stopping the scheduler failed: {final.get('stopError')}")
        on_disk = json.loads(proc.report.read_text(encoding="utf-8"))
        expect(on_disk == final, "report file and stdout differ")
        errs = verify_final_report(final, rc, mode=mode, min_evaluated=n_default, min_bound=min_bound)
        expect(not errs, "; ".join(errs))
        p, s = final["process"], final["stats"]
        sh = final["shadow"]
        return (
            f"rss={p['rssKiB']}KiB peak={p['peakRssKiB']}KiB threads={p['threads']} "
            f"ctxsw={p['voluntaryCtxtSwitches']}+{p['nonvoluntaryCtxtSwitches']} wakeups={s['wakeups']}"
            f" shadow={sh['evaluated']} feasible={sh['feasible']} unsched={sh['unschedulable']} "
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


def external_deployment(ns: str, sched: str) -> dict:
    d = rustkube_deployment(ns, "", replicas=2, sched=sched)
    del d["spec"]["template"]["spec"]["affinity"]
    return d


# ===========================================================================
# Modes
# ===========================================================================


def server_argv(bin_dir: Path, wd: Path, port: int) -> list[str]:
    single = bin_dir / "rustkube-server-single"
    binary = single if single.is_file() else bin_dir / "rustkube"
    return dogfood_server.server_command(binary) + [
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
    unverified: list[tuple[str, str]] = []
    interrupted = None
    with GUARD, Workdir(keep=args.keep_workdir) as wd:
        log(f"workdir {wd.path}")
        server_log = open(wd.path / "server.log", "wb")
        servers: list[ProcGroup] = []
        gate = None
        try:
            port = free_port()
            spawn_registered(servers, lambda: ProcGroup(server_argv(bin_dir, wd.path, port), stdout=server_log, stderr=subprocess.STDOUT))
            server = servers[0]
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
            # The single-node server does not serve storage.k8s.io: claims
            # are declined (never placed by kernel-only plugins).
            gate = Gate(
                kube,
                rustkube,
                wd.path,
                run_id=new_run_id(),
                sandbox=True,
                cp=CP_NODE,
                audit_path=wd.path / "audit.jsonl",
                sched_extra=("--volume-binding", "decline"),
            )
            results = gate.results
            unverified = gate.unverified
            gate.check("fixture nodes created", gate.create_fixture_nodes)
            gate.run_flow()
            gate.cleanup()
        except Interrupted as e:
            interrupted = e.code
        except Exception as e:  # noqa: BLE001
            results.append(("sandbox setup", False, f"{type(e).__name__}: {e}"))
            log(f"FAIL sandbox setup: {e}")
        finally:
            try:
                stopped = stop_all(servers, lambda g: g.stop(signal.SIGTERM, grace=45))
            except Interrupted as e:
                interrupted = interrupted or e.code
                stopped = [("error", "interrupted")] * len(servers)
            server_log.close()
            if any(not ok for _, ok, _ in results) or interrupted:
                keep = Path(tempfile.mkdtemp(prefix="rk-dogfood-sched-kept-"))
                for f in wd.path.iterdir():
                    if f.is_file() and f.suffix in (".log", ".stderr", ".stdout", ".json", ".jsonl"):
                        shutil.copy(f, keep / f.name)
                log(f"logs kept at {keep}")
            src = stopped[0][1] if stopped and stopped[0][0] == "ok" else None
            results.append(("release server clean shutdown", src == 0 or interrupted is not None, f"rc={src}"))
    return finish(results, interrupted, args, unverified)


def run_external(args) -> int:
    bin_dir = Path(args.bin_dir).resolve()
    rustkube = bin_dir / "rustkube"
    expect(rustkube.is_file(), f"missing {rustkube}")
    kubectl = args.kubectl or shutil.which("kubectl")
    expect(kubectl, "kubectl not found (use --kubectl)")
    user_kc = Path(args.kubeconfig).resolve()
    audit = Path(args.audit_log).resolve() if args.audit_log else None
    results: list[tuple[str, bool, str]] = []
    unverified: list[tuple[str, str]] = []
    interrupted = None
    with GUARD, Workdir(keep=args.keep_workdir) as wd:
        gate = None
        try:
            # Before ANY API call: the confirmed context, snapshotted.
            kube = pin_context(kubectl, user_kc, args.confirm_context, wd.path)
            gate = Gate(kube, rustkube, wd.path, run_id=new_run_id(), sandbox=False, cp=None, audit_path=audit)
            results = gate.results
            unverified = gate.unverified
            log(
                f"EXTERNAL cluster context {args.confirm_context!r} (pinned snapshot {kube.kubeconfig}): "
                f"run {gate.run_id}, namespace {gate.ns}, scheduler {gate.sched_name}"
                + ("" if audit else "; NO --audit-log: zero-writes will be UNVERIFIED")
            )
            gate.run_flow()
        except Interrupted as e:
            interrupted = e.code
        except Exception as e:  # noqa: BLE001
            results.append(("external setup", False, f"{type(e).__name__}: {e}"))
            log(f"FAIL external setup: {e}")
        finally:
            if gate is not None and not args.keep_rbac:
                try:
                    gate.cleanup()
                except Interrupted as e:
                    interrupted = interrupted or e.code
            elif gate is not None:
                log(f"--keep-rbac: keeping run {gate.run_id} objects: {gate.owned.entries}")
    return finish(results, interrupted, args, unverified)


def finish(results, interrupted, args, unverified=()) -> int:
    code, summary = summarize(results, interrupted, list(unverified))
    line = json.dumps(summary, sort_keys=True)
    if getattr(args, "summary", None):
        Path(args.summary).write_text(line + "\n", encoding="utf-8")
    print(line, flush=True)
    note = "" if summary["countsForGate"] else f" — does NOT count for the gate (zeroWrites={summary['zeroWrites']}, unverified={summary['unverified']})"
    log(f"{'PASS' if code == 0 else 'FAIL'}: {summary['passed']} passed, {len(summary['failed'])} failed (exit {code}){note}")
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
    # Astra R1: a resident pod's completed REGULAR init container holds no
    # host port (upstream GetHostPorts); a sidecar init container does.
    init_hp = default_pod("init-hp", "ns")
    init_hp["spec"]["nodeName"] = cp
    init_hp["spec"]["initContainers"] = [{"name": "init", "ports": [{"containerPort": 8080, "hostPort": 8080}]}]
    expect(node_admits(hp, small, [init_hp]) is None, "regular init container host port counted")
    expect(feasible_set(hp, [small], [init_hp]) == {cp}, "regular init container host port counted (feasible_set)")
    init_hp["spec"]["initContainers"][0]["restartPolicy"] = "Always"
    expect(node_admits(hp, small, [init_hp]) == "NodePorts", "sidecar host port ignored")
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


def _decision(node: str | None, st: dict | None, verdict: str = "feasible") -> dict:
    return {"event": "shadow", "pod": "ns/p", "node": node, "verdict": verdict, "nodeState": st}


def _state(node: dict, resident: list[dict]) -> dict:
    """What the binary emits as `nodeState` for `node` with `resident` pods."""
    used: dict[str, int] = {}
    for p in resident:
        for k, v in pod_requests(p).items():
            used[k] = used.get(k, 0) + v
    return {
        "labels": dict(node["metadata"].get("labels") or {}),
        "taints": [{"key": t.get("key", ""), "value": t.get("value", ""), "effect": t.get("effect", "")} for t in node["spec"].get("taints") or []],
        "unschedulable": bool(node["spec"].get("unschedulable")),
        "allocatableMilli": {k: milli(v) for k, v in node["status"]["allocatable"].items()},
        "requestedMilli": used,
        "pods": len(resident),
        "hostPorts": [{"protocol": pr, "hostIP": ip, "hostPort": hp} for p in resident for pr, ip, hp in _host_ports(p)],
    }


def _self_test_decision_time() -> None:
    """Astra R1 (exact case): two eligible one-slot nodes; the shadow picks
    A, the default scheduler binds B, a later pod takes A's last slot. The
    pick was feasible when made and must still pass."""
    one_slot = {"cpu": "4", "memory": "8Gi", "pods": "1"}
    a, b = _node("A", alloc=one_slot), _node("B", alloc=one_slot)
    p = default_pod("p", "ns")
    p["metadata"]["uid"] = "u-p"
    p_bound = json.loads(json.dumps(p))
    p_bound["spec"]["nodeName"] = "B"
    later = default_pod("later", "ns")
    later["spec"]["nodeName"] = "A"
    nodes, all_pods = [a, b], [p_bound, later]
    pods = {"p": (p, None)}
    # The trap: re-checking against the final snapshot rejects A.
    expect(feasible_set(as_pending(p_bound), nodes, all_pods) == {"B"}, "fixture setup")
    ok = verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, nodes, all_pods, {"p": p_bound}, sandbox=False)
    expect("1 picks re-checked at decision time" in ok, ok)
    # A pick that was infeasible AT DECISION TIME still fails.
    for bad, why in (
        (_decision("A", _state(a, [later])), "full at decision time"),
        (_decision("A", None), "no nodeState"),
        (_decision("A", dict(_state(a, []), allocatableMilli={"cpu": 64000, "memory": 1, "pods": 110000})), "no memory at decision time"),
        (_decision("A", dict(_state(a, []), pods="0")), "malformed pods"),
        (_decision("Z", _state(a, [])), "unknown node"),
        (_decision(None, None, verdict="infeasible"), "infeasible verdict"),
    ):
        try:
            verify_shadow_decisions({"p": bad}, pods, nodes, all_pods, {"p": p_bound}, sandbox=False)
        except AssertionError:
            continue
        expect(False, f"decision-time re-check accepted: {why}")
    # Host ports and taints are part of the decision-time state too.
    hp = default_pod("hp", "ns")
    hp["spec"]["containers"][0]["ports"] = [{"containerPort": 80, "hostPort": 8080}]
    holder = json.loads(json.dumps(hp))
    expect(admits_at_decision(hp, "A", _state(a, [holder])) == "NodePorts", "decision-time host ports")
    tainted = _node("T", taints=[{"key": "k", "value": "v", "effect": "NoSchedule"}])
    expect(str(admits_at_decision(p, "T", _state(tainted, []))).startswith("TaintToleration"), "decision-time taints")
    expect(post_decision_changes(_state(tainted, []), tainted) == [], "changes reported for an unchanged node")

    # Astra R2 (exact case): a feasible pick, then an UNRELATED label is
    # added to the live node. The gate passes and reports the change
    # separately (informational), instead of failing the pick.
    relabelled = json.loads(json.dumps(a))
    relabelled["metadata"]["labels"]["example.com/unrelated"] = "x"
    drift: dict = {}
    ok = verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, [relabelled, b], all_pods, {"p": p_bound}, sandbox=False, drift=drift)
    expect("1 picks re-checked at decision time" in ok and "informational" in ok and "example.com/unrelated" in ok, ok)
    expect(set(drift) == {"p"} and "labels" in drift["p"] and "example.com/unrelated" in drift["p"], f"drift {drift}")
    # The same for routine taint / cordon / allocatable updates after the decision.
    for what, mutate in (
        ("taint added", lambda n: n["spec"]["taints"].append({"key": "k", "value": "v", "effect": "NoSchedule"})),
        ("cordoned", lambda n: n["spec"].update(unschedulable=True)),
        ("allocatable shrank", lambda n: n["status"].update(allocatable={"cpu": "1m", "memory": "1", "pods": "0"})),
    ):
        live_a = json.loads(json.dumps(a))
        mutate(live_a)
        drift = {}
        ok = verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, [live_a, b], all_pods, {"p": p_bound}, sandbox=False, drift=drift)
        expect("informational" in ok and set(drift) == {"p"}, f"{what}: {ok} {drift}")
    # No drift -> nothing reported.
    drift = {}
    ok = verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, nodes, all_pods, {"p": p_bound}, sandbox=False, drift=drift)
    expect(drift == {} and "informational" not in ok, f"drift reported for an unchanged node: {ok}")
    # Feasibility is judged STRICTLY on the decision-time state: a pick onto
    # a node tainted AT DECISION TIME fails even if the live taint is gone.
    t_live = _node("T")
    try:
        verify_shadow_decisions({"p": _decision("T", _state(tainted, []))}, pods, [t_live, b], all_pods, {"p": p_bound}, sandbox=False)
    except AssertionError as e:
        expect("infeasible at decision time" in str(e), str(e))
    else:
        expect(False, "pick onto a node tainted at decision time accepted because the live node changed")

    # Astra R3 (Rule 5, exact case, external mode): default-scheduler AND
    # the shadow both pick A while A is feasible; A is then cordoned (or
    # tainted / shrunk) before the final snapshot. The binding is judged by
    # the decision-time nodeState and the change is informational drift,
    # never "default-scheduler bound to A, oracle set []".
    p_on_a = json.loads(json.dumps(p))
    p_on_a["spec"]["nodeName"] = "A"
    for what, mutate in (
        ("cordoned", lambda n: n["spec"].update(unschedulable=True)),
        ("taint added", lambda n: n["spec"]["taints"].append({"key": "k", "value": "v", "effect": "NoSchedule"})),
        ("allocatable shrank", lambda n: n["status"].update(allocatable={"cpu": "1m", "memory": "1", "pods": "0"})),
    ):
        live_a = json.loads(json.dumps(a))
        mutate(live_a)
        only_a = [live_a]
        expect(feasible_set(as_pending(p_on_a), only_a, [p_on_a]) == set(), f"{what}: fixture setup")
        drift = {}
        ok = verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, only_a, [p_on_a], {"p": p_on_a}, sandbox=False, drift=drift)
        expect("1 picks re-checked at decision time" in ok and "informational" in ok, f"{what}: {ok}")
        expect(set(drift) == {"p"} and drift["p"].startswith("A: ") and "default-scheduler binding on A judged at decision time" in drift["p"], f"{what}: drift {drift}")
        if what == "cordoned":
            expect("unschedulable False -> True" in drift["p"], drift["p"])
        # The sandbox's static fixture nodes never drift: there it still fails.
        try:
            verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, only_a, [p_on_a], {"p": p_on_a}, sandbox=True)
        except AssertionError as e:
            expect("default-scheduler bound to A, oracle set []" in str(e), str(e))
        else:
            expect(False, f"{what}: sandbox accepted a binding outside the final-snapshot oracle set")
    # A binding onto a node the shadow did NOT pick has no decision-time
    # evidence: a final-snapshot rejection of it still fails.
    cordoned_b = json.loads(json.dumps(b))
    cordoned_b["spec"]["unschedulable"] = True
    try:
        verify_shadow_decisions({"p": _decision("A", _state(a, []))}, pods, [a, cordoned_b], [p_bound], {"p": p_bound}, sandbox=False)
    except AssertionError as e:
        expect("default-scheduler bound to B" in str(e), str(e))
    else:
        expect(False, "binding onto an unpicked, infeasible node accepted")
    # Same node, but the pick was infeasible at decision time: still fails.
    try:
        verify_shadow_decisions({"p": _decision("A", dict(_state(a, []), unschedulable=True))}, pods, [a], [p_on_a], {"p": p_on_a}, sandbox=False)
    except AssertionError as e:
        expect("infeasible at decision time" in str(e), str(e))
    else:
        expect(False, "same-node binding accepted although the pick was infeasible at decision time")


def _self_test_can_i() -> None:
    """Astra R1: only an explicit `yes` / `no` answer counts."""
    for rc, out, want, ok in (
        (0, "yes\n", True, True),
        (1, "no\n", False, True),
        (1, "no - RBAC: access denied\n", False, True),
        (1, "", False, False),  # error exit, empty stdout
        (2, "", False, False),
        (0, "no", False, False),
        (1, "yes", True, False),
        (0, "", True, False),
        (1, "nope", False, False),
        (1, "error: You must be logged in", False, False),
    ):
        expect(can_i_matches(rc, out, want) is ok, f"can_i_matches({rc}, {out!r}, {want}) != {ok}")

    class FakeKube:
        context = None

        def __init__(self, answer) -> None:
            self.answer = answer

        def run(self, *args, check=True, as_user=None, **_kw):
            rc, out = self.answer(args, as_user)
            return subprocess.CompletedProcess(list(args), rc, out, "" if out else "error: Unauthorized")

    with Workdir(prefix="rk-dogfood-selftest-cani-") as wd:
        gate = Gate(FakeKube(lambda *_: (0, "")), Path("/nonexistent"), wd.path, run_id="t", sandbox=False, cp=None, audit_path=None)
        want = {(u, args): w for u, args, w in gate.least_privilege_cases()}

        def honest(args, user):
            allowed = want[(user, tuple(args[2:]))]
            return (0, "yes\n") if allowed else (1, "no\n")

        gate.kube = FakeKube(honest)
        expect("explicit can-i answers" in gate.check_least_privilege(), "honest answers rejected")
        for name, broken in (
            ("empty stdout + error exit for every denial", lambda args, user: honest(args, user) if want[(user, tuple(args[2:]))] else (1, "")),
            ("transport error exit for every denial", lambda args, user: honest(args, user) if want[(user, tuple(args[2:]))] else (2, "")),
            ("empty stdout for every allow", lambda args, user: (0, "") if want[(user, tuple(args[2:]))] else honest(args, user)),
        ):
            gate.kube = FakeKube(broken)
            try:
                gate.check_least_privilege()
            except AssertionError:
                continue
            expect(False, f"least-privilege check passed with {name}")


def _self_test_idle() -> None:
    """Astra R1: two FRESH periodic reports or the idle check fails."""

    def rep(uptime, wakeups, phase="running"):
        return {"phase": phase, "uptimeMs": uptime, "stats": {"wakeups": wakeups}}

    expect(idle_wakeups(rep(1000, 10), rep(6000, 14)) == 4, "idle delta")
    for what, r0, r1 in (
        ("both missing", None, None),
        ("first missing", None, rep(6000, 14)),
        ("second missing", rep(1000, 10), None),
        ("stale (same report twice)", rep(1000, 10), rep(1000, 10)),
        ("uptime went backwards", rep(6000, 10), rep(1000, 12)),
        ("final, not periodic", rep(1000, 10), rep(6000, 14, phase="final")),
        ("wakeups not an int", rep(1000, "10"), rep(6000, 14)),
        ("uptime a bool", rep(True, 10), rep(6000, 14)),
        ("no stats", {"phase": "running", "uptimeMs": 1}, rep(6000, 14)),
    ):
        try:
            idle_wakeups(r0, r1)
        except AssertionError:
            continue
        expect(False, f"idle check accepted: {what}")
    # Missing / unreadable report files read as None (-> the check fails).
    with Workdir(prefix="rk-dogfood-selftest-idle-") as wd:
        proc = object.__new__(SchedulerProc)
        proc.report = wd.path / "missing.json"
        expect(proc.running_report() is None, "missing report")
        proc.report.write_text("{not json", encoding="utf-8")
        expect(proc.running_report() is None, "unreadable report")


def _self_test_zero_writes() -> None:
    """Astra R1: without request-level audit evidence the zero-writes
    criterion is UNVERIFIED, never passed."""
    with Workdir(prefix="rk-dogfood-selftest-zw-") as wd:

        def gate_with(audit: Path | None) -> Gate:
            return Gate(None, Path("/nonexistent"), wd.path, run_id="zw", sandbox=False, cp=None, audit_path=audit)

        g = gate_with(None)
        g.check_zero_writes({"web-1", "r-unschedulable"}, {"d-any"})
        expect(not any(n.startswith("audit:") for n, _, _ in g.results), f"audit check claimed without audit: {g.results}")
        code, summ = summarize(g.results + [("other", True, "")], None, g.unverified)
        expect(summ["zeroWrites"] == "unverified" and summ["countsForGate"] is False, f"unverified run counted: {summ}")
        expect(set(summ["unverified"]) == {AUDIT_SECONDARY, AUDIT_SHADOW}, summ)
        expect(code == 0 and summ["ok"] is True, "summary/exit agreement")

        sec, sh = g.user(SA_SECONDARY), g.user(SA_SHADOW)

        def rec(user, verb, res, sub, name, ns=g.ns, code=201):
            return json.dumps({"user": {"username": user}, "verb": verb, "resource": res, "subresource": sub, "namespace": ns, "name": name, "statusCode": code})

        def k8s(user, verb, res, sub, name, ns=g.ns, code=201):
            return json.dumps(
                {
                    "kind": "Event",
                    "apiVersion": "audit.k8s.io/v1",
                    "verb": verb,
                    "user": {"username": user},
                    "objectRef": {"resource": res, "subresource": sub, "namespace": ns, "name": name},
                    "responseStatus": {"code": code},
                    "requestReceivedTimestamp": "2026-12-06T10:00:00.123456Z",
                }
            )

        clean = [rec(sec, "watch", "pods", "", ""), rec(sh, "watch", "pods", "", ""), rec(sec, "create", "pods", "binding", "web-1")]
        for verdict, extra in (
            ("verified", []),
            ("failed", [rec(sec, "create", "pods", "binding", "d-any")]),
            ("failed", [rec(sh, "create", "pods", "binding", "web-1", code=403)]),  # denied write attempt
            ("failed", [rec(sec, "create", "pods", "binding", "web-1", ns="default")]),  # outside the fixture namespace
            ("failed", [k8s(sec, "patch", "pods", "status", "d-any", code=200)]),  # upstream audit format
        ):
            path = wd.path / f"audit-{len(extra)}-{abs(hash(tuple(extra))) % 10_000}.jsonl"
            path.write_text("\n".join(clean + extra) + "\n", encoding="utf-8")
            g = gate_with(path)
            g.check_zero_writes({"web-1", "r-unschedulable"}, {"d-any"})
            _, summ = summarize(g.results, None, g.unverified)
            expect(summ["zeroWrites"] == verdict, f"{extra}: zeroWrites {summ['zeroWrites']} != {verdict}")
        expect(_rfc3339_ms("1970-01-01T00:00:01.5Z") == 1500, "audit timestamp")
        norm = normalize_audit(json.loads(k8s(sec, "create", "pods", "binding", "web-1")))
        expect(norm["resource"] == "pods" and norm["subresource"] == "binding" and norm["statusCode"] == 201, f"normalize {norm}")


def _self_test_audit_observed() -> None:
    """Astra R2 (Rule 5): "zero shadow writes" is certified only after an
    in-window read AUTHENTICATED as the shadow ServiceAccount (exact
    `user.username`); an admin's `can-i --as` record naming it in
    `impersonatedUser` (Astra's exact offline case) never counts."""
    since = 1_000_000
    with Workdir(prefix="rk-dogfood-selftest-obs-") as wd:
        g0 = Gate(None, Path("/nonexistent"), wd.path, run_id="obs", sandbox=False, cp=None, audit_path=None)
        sec, sh, admin = g0.user(SA_SECONDARY), g0.user(SA_SHADOW), "kubernetes-admin"

        def k8s(user, verb, res, sub="", name="", ns=g0.ns, code=200, ts=since + 5, imp=None):
            r = {
                "kind": "Event",
                "apiVersion": "audit.k8s.io/v1",
                "verb": verb,
                "user": {"username": user, "groups": ["system:authenticated"]},
                "objectRef": {"resource": res, "subresource": sub, "namespace": ns, "name": name},
                "responseStatus": {"code": code},
                "requestReceivedTimestamp": f"1970-01-01T00:16:{ts // 1000 - 960:02d}.{ts % 1000:03d}Z",
            }
            if imp:
                r["impersonatedUser"] = {"username": imp, "groups": ["system:serviceaccounts"]}
            return json.dumps(r)

        def flat(user, verb, res, code=200, ts=since + 5, imp=None):
            r = {"timestampUnixMs": ts, "user": {"username": user}, "verb": verb, "resourceRequest": True, "resource": res,
                 "subresource": "", "namespace": "", "name": "", "statusCode": code}
            if imp:
                r["impersonatedUser"] = {"username": imp}
            return json.dumps(r)

        expect(_rfc3339_ms(json.loads(k8s(sec, "list", "pods"))["requestReceivedTimestamp"]) == since + 5, "fixture timestamp")
        # Astra's case: preflight can-i by the admin impersonating the shadow
        # SA (before the window), plus the secondary's expected traffic.
        preflight = k8s(admin, "create", "selfsubjectaccessreviews", ns="", code=201, ts=since - 500, imp=sh)
        secondary = [k8s(sec, "watch", "pods", ns=""), k8s(sec, "create", "pods", "binding", "web-1", code=201)]
        sh_read = k8s(sh, "list", "nodes", ns="")
        cases = (
            ("astra: impersonated can-i only", [preflight] + secondary, "failed"),
            ("astra: same, in the window", [k8s(admin, "create", "selfsubjectaccessreviews", ns="", code=201, imp=sh)] + secondary, "failed"),
            ("astra: flat format can-i", [flat(admin, "create", "selfsubjectaccessreviews", 201, since - 500, imp=sh)] + secondary, "failed"),
            ("admin reads impersonating the shadow", [k8s(admin, "list", "pods", ns="", imp=sh)] + secondary, "failed"),
            ("shadow's own access review only", [k8s(sh, "create", "selfsubjectaccessreviews", ns="", code=201, ts=since - 1)] + secondary, "failed"),
            ("shadow read before the window", [k8s(sh, "list", "nodes", ns="", ts=since - 1)] + secondary, "failed"),
            ("shadow read denied", [k8s(sh, "list", "secrets", ns="", code=403)] + secondary, "failed"),
            ("undated shadow read", [flat(sh, "list", "nodes").replace(f'"timestampUnixMs": {since + 5}, ', "")] + secondary, "failed"),
            ("username prefix is not the SA", [k8s(sh + "-impostor", "list", "nodes", ns="")] + secondary, "failed"),
            ("impersonated shadow write in window", [preflight, sh_read, k8s(admin, "create", "pods", "binding", "web-1", code=201, imp=sh)] + secondary, "failed"),
            ("observed shadow, zero writes", [preflight, sh_read] + secondary, "verified"),
            ("observed shadow (flat format)", [preflight, flat(sh, "watch", "pods")] + secondary, "verified"),
        )
        for i, (what, lines, verdict) in enumerate(cases):
            path = wd.path / f"audit-obs-{i}.jsonl"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            g = Gate(None, Path("/nonexistent"), wd.path, run_id="obs", sandbox=False, cp=None, audit_path=path)
            g.audit_since_ms = since
            g.check_zero_writes({"web-1", "r-unschedulable"}, {"d-any"})
            _, summ = summarize(g.results + [("other", True, "")], None, g.unverified)
            expect(summ["zeroWrites"] == verdict, f"{what}: zeroWrites {summ['zeroWrites']} != {verdict}: {summ['details']}")
            expect(summ["countsForGate"] is (verdict == "verified"), f"{what}: countsForGate {summ['countsForGate']}")
            if verdict == "failed" and what.startswith("astra"):
                expect(AUDIT_SHADOW in summ["failed"] and "not observed" in summ["details"][AUDIT_SHADOW], f"{what}: {summ}")
        # The raw substring the R1 check counted IS present in Astra's record.
        expect(f'"username":"{sh}"' in preflight.replace(" ", ""), "fixture: substring present")
        expect(audit_reads([preflight], sh) == [] and len(audit_writes([preflight], sh)) == 1, "impersonated record classification")


def _self_test_run_objects() -> None:
    """Astra R1: the gate never touches `rustkube-system` or any shared
    object; its write Role is namespace-scoped; its scheduler name is unique."""
    run = new_run_id()
    ns, sched = run_names(run)
    expect(run in ns and run in sched and sched not in (PROFILE, "default-scheduler"), (ns, sched))
    expect(re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", sched) is not None and len(ns) <= 63, (ns, sched))
    objs = run_objects(ns, run)
    expect(objs[0]["kind"] == "Namespace" and objs[0]["metadata"]["name"] == ns, "namespace first")
    for o in objs:
        md = o["metadata"]
        expect(md["labels"] == {RUN_LABEL: run}, f"{o['kind']}/{md['name']} not run-labelled")
        expect(o["kind"] in _RESOURCE, o["kind"])
        expect("rustkube-system" not in json.dumps(o), f"{o['kind']} references rustkube-system")
        if o["kind"] in ("ServiceAccount", "Role", "RoleBinding"):
            expect(md.get("namespace") == ns, f"{o['kind']} outside {ns}")
        else:
            expect(run in md["name"], f"cluster-scoped {o['kind']} {md['name']} not run-named")
        if o["kind"] == "ClusterRole":
            for r in o["rules"]:
                expect(set(r["verbs"]) <= {"get", "list", "watch"}, f"cluster-wide write verb: {r}")
                expect("secrets" not in r["resources"], "secrets readable")
        if o["kind"] == "ClusterRoleBinding":
            expect(o["roleRef"]["name"] == md["name"] and o["roleRef"]["kind"] == "ClusterRole", "CRB binds only the read role")
    writes = [r for o in objs if o["kind"] == "Role" for r in o["rules"]]
    expect(writes == BIND_RULES, "write rules only in the namespaced Role")
    live = {"metadata": {"uid": "u1", "labels": {RUN_LABEL: run}}}
    expect(owned_by_run(live, run, "u1"), "own object")
    # Astra R2: without a recorded create UID the run label alone never
    # authorizes a delete.
    expect(not owned_by_run(live, run, None) and not owned_by_run(live, run, ""), "label alone (no recorded UID) treated as ours")
    expect(object_path("Namespace", ns, None) == f"/api/v1/namespaces/{ns}", object_path("Namespace", ns, None))
    expect(
        object_path("ClusterRole", f"rk-sched-dogfood-{run}:read", None) == f"/apis/rbac.authorization.k8s.io/v1/clusterroles/rk-sched-dogfood-{run}:read",
        "clusterrole path",
    )
    expect(object_path("RoleBinding", "b", ns) == f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/b", "rolebinding path")
    expect(object_path("ServiceAccount", SA_SHADOW, ns) == f"/api/v1/namespaces/{ns}/serviceaccounts/{SA_SHADOW}", "serviceaccount path")
    expect(set(_API_PATH) == set(_RESOURCE), "every run kind has a REST path")
    expect(
        delete_options("u1", "42") == {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": "u1", "resourceVersion": "42"}},
        "delete preconditions body",
    )
    for uid, rv in (("", "1"), ("u", ""), (None, "1")):
        try:
            delete_options(uid, rv)  # type: ignore[arg-type]
        except AssertionError:
            continue
        expect(False, f"delete_options accepted uid={uid!r} rv={rv!r}")
    expect(not owned_by_run(live, run, "u2"), "replaced object (other UID) treated as ours")
    expect(not owned_by_run({"metadata": {"uid": "u1"}}, run, "u1"), "unlabelled object treated as ours")
    expect(not owned_by_run(live, "other", "u1"), "another run's object treated as ours")


FAKE_KUBECTL = r"""
import json, sys, os, urllib.parse
STATE, LOG, RES, PLURALS = {state!r}, {log!r}, {res!r}, {plurals!r}
args = sys.argv[1:]
flags = {{}}
rest = []
i = 0
while i < len(args):
    if args[i] in ("--kubeconfig", "--context", "--as"):
        flags[args[i]] = args[i + 1]
        i += 2
        continue
    rest.append(args[i])
    i += 1
with open(LOG, "a") as f:
    f.write(json.dumps({{"argv": args, "flags": flags, "KUBECONFIG": os.environ.get("KUBECONFIG"), "KUBERC": os.environ.get("KUBERC")}}) + "\n")
st = json.load(open(STATE))
for f in ("ops", "deleted", "conflicts", "cascaded"):
    st.setdefault(f, [])
for f in ("races", "commit_then_fail", "fail_get", "fail_delete", "always_touch", "after_delete"):
    st.setdefault(f, {{}})
kinds = {{v: k for k, v in RES.items()}}
def save():
    json.dump(st, open(STATE, "w"))
def key(kind, ns, name):
    return f"{{kind}}/{{ns or ''}}/{{name}}"
def bump(md):
    st["n"] += 1; md["resourceVersion"] = str(st["n"])
def race(k):
    # A concurrent actor changes the object right AFTER the gate's GET.
    act = st["races"].pop(k, None)
    if act is None and st["always_touch"].get(k):  # touched after EVERY GET
        act = "touch"
    o = st["objects"].get(k)
    if act is None or o is None:
        return
    md = o["metadata"]
    if act == "replace":  # deleted + recreated: same name AND run label, new UID
        st["n"] += 1; md["uid"] = "replacement-%d" % st["n"]
    elif act == "relabel":  # modified: run label removed
        md["labels"] = {{}}
    bump(md)  # "touch" (and every change above): a new resourceVersion
    st["ops"].append({{"op": "race", "key": k, "act": act, "uid": md.get("uid"), "rv": md["resourceVersion"]}})
ns = None
if "-n" in rest:
    j = rest.index("-n"); ns = rest[j + 1]; del rest[j:j + 2]
if rest[:2] == ["config", "current-context"]:
    print(st["current"]); sys.exit(0)
if rest[:2] == ["config", "view"]:
    ctx = flags.get("--context") or st["current"]
    print(json.dumps({{"apiVersion": "v1", "kind": "Config", "current-context": ctx,
        "contexts": [{{"name": ctx, "context": {{"cluster": "c-" + ctx, "user": "u"}}}}],
        "clusters": [{{"name": "c-" + ctx, "cluster": {{"server": "https://" + ctx}}}}],
        "users": [{{"name": "u", "user": {{"token": "t"}}}}]}})); sys.exit(0)
if rest[:1] == ["create"]:
    obj = json.load(sys.stdin); md = obj["metadata"]
    k = key(obj["kind"], md.get("namespace"), md["name"])
    if k in st["objects"]:
        print("Error from server (AlreadyExists): exists", file=sys.stderr); sys.exit(1)
    st["n"] += 1; md["uid"] = "uid-%d" % st["n"]; bump(md); st["objects"][k] = obj
    if st["commit_then_fail"].pop(k, None):  # committed, but the response is lost
        save(); print("Unable to connect to the server: EOF", file=sys.stderr); sys.exit(1)
    save(); print(json.dumps(obj)); sys.exit(0)
if rest[:1] == ["get"]:
    k = key(kinds[rest[1]], ns, rest[2])
    if st["fail_get"].get(k):
        st["ops"].append({{"op": "get", "key": k, "result": "error"}}); save()
        print("Unable to connect to the server: EOF", file=sys.stderr); sys.exit(1)
    o = st["objects"].get(k)
    st["ops"].append({{"op": "get", "key": k, "uid": o and o["metadata"].get("uid"), "rv": o and o["metadata"].get("resourceVersion")}})
    print(json.dumps(o) if o else "")
    race(k); save(); sys.exit(0)
if rest[:2] == ["delete", "--raw"] and rest[3:] == ["-f", "-"] and ns is None:
    segs = [urllib.parse.unquote(s) for s in rest[2].strip("/").split("/")]
    tail = segs[2:] if segs[0] == "api" else segs[3:]
    if len(tail) == 2:
        dns, plural, name = None, tail[0], tail[1]
    else:
        dns, plural, name = tail[1], tail[2], tail[3]
    k = key(PLURALS[plural], dns, name)
    body = json.load(sys.stdin)
    pre = body.get("preconditions") or {{}}
    op = {{"op": "delete", "key": k, "path": rest[2], "body": body}}
    st["ops"].append(op)
    o = st["objects"].get(k)
    if body.get("kind") != "DeleteOptions" or not pre.get("uid") or not pre.get("resourceVersion"):
        op["result"] = "refused"; save()
        print("fake: DELETE without uid + resourceVersion preconditions", file=sys.stderr); sys.exit(3)
    if o is None:
        op["result"] = 404; save()
        print("Error from server (NotFound): not found", file=sys.stderr); sys.exit(1)
    md = o["metadata"]
    if pre["uid"] != md.get("uid") or pre["resourceVersion"] != md.get("resourceVersion"):
        op["result"] = 409; st["conflicts"].append(k); save()
        print("Error from server (Conflict): Operation cannot be fulfilled: Precondition failed", file=sys.stderr); sys.exit(1)
    if st["fail_delete"].get(k):
        op["result"] = 500; save()
        print("Error from server (InternalError): etcdserver: request timed out", file=sys.stderr); sys.exit(1)
    op["result"] = 200; st["objects"].pop(k); st["deleted"].append(k)
    rep = st["after_delete"].pop(k, None)
    if rep is not None:
        # A second actor recreates the name right after our DELETE: new UID.
        st["n"] += 1; rep["metadata"]["uid"] = "replacement-%d" % st["n"]; bump(rep["metadata"]); st["objects"][k] = rep
        st["ops"].append({{"op": "race", "key": k, "act": "recreate", "uid": rep["metadata"]["uid"]}})
    if plural == "namespaces":
        # Namespace termination cascade-deletes everything inside it.
        for ck in [c for c in st["objects"] if c.split("/", 2)[1] == name]:
            st["objects"].pop(ck); st["cascaded"].append(ck)
    save()
    print(json.dumps({{"kind": "Status", "status": "Success"}})); sys.exit(0)
if rest[:1] == ["delete"]:
    print("fake: name-only DELETE refused (no preconditions)", file=sys.stderr); sys.exit(3)
print("unsupported " + " ".join(args), file=sys.stderr); sys.exit(3)
"""


def _fake_kubectl(wd: Path, objects: dict, **extra) -> tuple[Path, Path, Path]:
    """(fake kubectl, its state file, its call log) in `wd`."""
    state, calls = wd / "state.json", wd / "calls.jsonl"
    state.write_text(json.dumps({"current": "test-vm", "objects": objects, "deleted": [], "n": 100, **extra}), encoding="utf-8")
    fake = wd / "kubectl"
    plurals = {plural: kind for kind, (_, plural, _) in _API_PATH.items()}
    fake.write_text(f"#!{sys.executable}\n" + FAKE_KUBECTL.format(state=str(state), log=str(calls), res=_RESOURCE, plurals=plurals), encoding="utf-8")
    fake.chmod(0o700)
    return fake, state, calls


def _self_test_pinned_owned_cleanup() -> None:
    """Astra R1: (a) every kubectl call — setup through cleanup — carries
    the pinned 0600 single-context snapshot + `--context`, never the ambient
    `KUBECONFIG`, even after a `use-context`; (b) cleanup deletes only what
    this run created (never `rustkube-system`, never a pre-existing object
    whose create failed)."""
    with Workdir(prefix="rk-dogfood-selftest-kc-") as wd:
        run = new_run_id()
        ns, _ = run_names(run)
        cr = f"rk-sched-dogfood-{run}:read"
        pre_ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "rustkube-system", "uid": "pre-1"}}
        pre_cr = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": cr, "uid": "pre-2"}}
        objects = {"Namespace//rustkube-system": pre_ns, f"ClusterRole//{cr}": pre_cr}
        fake, state, calls = _fake_kubectl(wd.path, objects)
        user_kc = wd.path / "user.kubeconfig"
        user_kc.write_text("unused by the fake\n", encoding="utf-8")
        try:
            pin_context(str(fake), user_kc, "prod", wd.path)
        except AssertionError:
            pass
        else:
            expect(False, "unconfirmed context accepted")
        expect(not (wd.path / "admin-pinned.kubeconfig").exists(), "snapshot written for an unconfirmed context")
        old_env = os.environ.get("KUBECONFIG")
        os.environ["KUBECONFIG"] = "/ambient/prod.kubeconfig"
        try:
            kube = pin_context(str(fake), user_kc, "test-vm", wd.path)
            pinned = wd.path / "admin-pinned.kubeconfig"
            expect(kube.kubeconfig == pinned and stat.S_IMODE(os.lstat(pinned).st_mode) == 0o600, "pinned snapshot")
            expect(pinned_view_problem(json.loads(pinned.read_text(encoding="utf-8")), "test-vm") is None, "snapshot content")
            # An ordinary `kubectl config use-context prod` mid-run.
            st = json.loads(state.read_text(encoding="utf-8"))
            st["current"] = "prod"
            state.write_text(json.dumps(st), encoding="utf-8")
            n_before = len(calls.read_text(encoding="utf-8").splitlines())
            owned = OwnedObjects(kube, run, delete_namespaces=False)
            created = 0
            try:
                for obj in run_objects(ns, run):
                    owned.create(obj)
                    created += 1
            except AssertionError:
                pass  # the pre-existing ClusterRole: create-only refuses it
            expect(created == 3, f"created {created} objects before the collision")
            ok, detail = owned.cleanup()
            expect(ok, detail)
        finally:
            if old_env is None:
                os.environ.pop("KUBECONFIG", None)
            else:
                os.environ["KUBECONFIG"] = old_env
        st = json.loads(state.read_text(encoding="utf-8"))
        expect("Namespace//rustkube-system" in st["objects"], "pre-existing rustkube-system touched")
        expect(st["objects"].get(f"ClusterRole//{cr}", {}).get("metadata", {}).get("uid") == "pre-2", "pre-existing ClusterRole deleted")
        expect(
            sorted(st["deleted"]) == sorted([f"ServiceAccount/{ns}/{SA_SECONDARY}", f"ServiceAccount/{ns}/{SA_SHADOW}"]),
            f"deleted {st['deleted']}",
        )
        # External mode: the run's namespace is retained, never DELETEd.
        expect(f"Namespace//{ns}" in st["objects"] and not any(o["op"] == "delete" and o["key"] == f"Namespace//{ns}" for o in st["ops"]), "external namespace DELETE")
        for line in calls.read_text(encoding="utf-8").splitlines()[n_before:]:
            c = json.loads(line)
            expect(c["flags"].get("--kubeconfig") == str(pinned) and c["flags"].get("--context") == "test-vm", f"unpinned call {c}")
            expect(c["KUBECONFIG"] is None and c["KUBERC"] == "off", f"ambient kubeconfig env leaked: {c}")


def _self_test_cleanup_preconditions() -> None:
    """Astra R2 (Rule 1): (a) a create that recorded no UID is never
    deleted, even when the live object carries the run label; (b) every
    DELETE carries the recorded UID and the resourceVersion just checked as
    API preconditions, so an object replaced (new UID, same name + label) or
    modified between the check and the DELETE gets 409 and survives."""
    # (a) The create is committed server-side but its response is lost.
    with Workdir(prefix="rk-dogfood-selftest-pre-a-") as wd:
        run = new_run_id()
        ns, _ = run_names(run)
        sa_key = f"ServiceAccount/{ns}/{SA_SECONDARY}"
        fake, state, _ = _fake_kubectl(wd.path, {}, commit_then_fail={sa_key: True})
        kc = wd.path / "kc"
        kc.write_text("unused by the fake\n", encoding="utf-8")
        owned = OwnedObjects(Kube(str(fake), kc, "test-vm"), run, delete_namespaces=True)
        try:
            for obj in run_objects(ns, run):
                owned.create(obj)
        except AssertionError:
            pass
        else:
            expect(False, "lost create response not surfaced")
        expect([e["uid"] is None for e in owned.entries] == [False, True], f"ledger {owned.entries}")
        ok, detail = owned.cleanup()
        st = json.loads(state.read_text(encoding="utf-8"))
        live = st["objects"].get(sa_key) or {}
        expect((live.get("metadata") or {}).get("labels", {}).get(RUN_LABEL) == run, "fixture: live object carries the run label")
        expect(sa_key in st["objects"], "object without a recorded create UID deleted (label alone authorized it)")
        expect(not any(o["op"] == "delete" and o["key"] == sa_key for o in st["ops"]), "DELETE sent for an object without a recorded UID")
        expect(not ok and "recorded no UID" in detail, f"possible leak not reported: {detail}")
        # Astra R3 (Rule 1): deleting the namespace would cascade onto the
        # preserved SA, so the namespace is retained (no DELETE at all).
        expect(f"Namespace//{ns}" in st["objects"] and "RETAINED" in detail, f"namespace not retained: {detail}")
        expect(not any(o["op"] == "delete" and o["key"] == f"Namespace//{ns}" for o in st["ops"]), "DELETE sent for a namespace holding a preserved child")
        expect(st["deleted"] == [] and st["cascaded"] == [], f"deleted {st['deleted']} cascaded {st['cascaded']}")

    # (b) Races between the ownership check and the DELETE.
    with Workdir(prefix="rk-dogfood-selftest-pre-b-") as wd:
        run = new_run_id()
        ns, _ = run_names(run)
        cr = f"rk-sched-dogfood-{run}:read"
        k_ns, k_cr = f"Namespace//{ns}", f"ClusterRole//{cr}"
        k_sec, k_sh = f"ServiceAccount/{ns}/{SA_SECONDARY}", f"ServiceAccount/{ns}/{SA_SHADOW}"
        fake, state, _ = _fake_kubectl(wd.path, {})
        kc = wd.path / "kc"
        kc.write_text("unused by the fake\n", encoding="utf-8")
        owned = OwnedObjects(Kube(str(fake), kc, "test-vm"), run, delete_namespaces=True)
        for obj in run_objects(ns, run):
            owned.create(obj)
        uids = {f"{e['kind']}/{e['namespace'] or ''}/{e['name']}": e["uid"] for e in owned.entries}
        expect(all(uids.values()) and len(uids) == 7, f"ledger {owned.entries}")
        st = json.loads(state.read_text(encoding="utf-8"))
        # Namespace + ClusterRole: deleted and recreated with the SAME name
        # and run label (only the UID differs); one SA is merely updated (a
        # new resourceVersion, still ours). (A kept namespaced child retains
        # its namespace: `_self_test_namespace_retained`.)
        st["races"] = {k_ns: "replace", k_cr: "replace", k_sh: "touch"}
        state.write_text(json.dumps(st), encoding="utf-8")
        ok, detail = owned.cleanup()
        st = json.loads(state.read_text(encoding="utf-8"))
        expect(ok, detail)
        for k in (k_ns, k_cr):
            got = (st["objects"].get(k) or {}).get("metadata") or {}
            expect(got.get("uid", "").startswith("replacement-") and got.get("labels", {}).get(RUN_LABEL) == run, f"replacement {k} not preserved: {got}")
        expect(sorted(st["conflicts"]) == sorted([k_ns, k_cr, k_sh]), f"409s {st['conflicts']}")
        expect(sorted(st["deleted"]) == sorted(set(uids) - {k_ns, k_cr}), f"deleted {st['deleted']}")
        # Every DELETE carried the recorded UID + the resourceVersion of the
        # GET right before it, as DeleteOptions preconditions.
        last_get: dict[str, dict] = {}
        n_deletes = 0
        for op in st["ops"]:
            if op["op"] == "get":
                last_get[op["key"]] = op
            elif op["op"] == "delete":
                n_deletes += 1
                k, body = op["key"], op["body"]
                want = {"uid": uids[k], "resourceVersion": last_get[k]["rv"]}
                expect(body.get("apiVersion") == "v1" and body.get("kind") == "DeleteOptions", f"{k}: body {body}")
                expect(body.get("preconditions") == want, f"{k}: preconditions {body.get('preconditions')} != {want}")
                expect(op["result"] in (200, 409), f"{k}: {op}")
        expect(n_deletes == 8, f"{n_deletes} DELETEs (7 objects + 1 retry of the touched SA)")
        expect("not created by this run" in detail and "deleted (preconditions" in detail, detail)


def _self_test_namespace_retained() -> None:
    """Astra R3 (Rule 1), sandbox (`delete_namespaces=True`): namespace
    termination cascade-deletes everything inside it (the fake kubectl
    models that), so whenever a tracked ServiceAccount / Role / RoleBinding
    is preserved — replaced, relabelled, created with a lost response (no
    recorded UID), unverifiable, a failed DELETE or a 409-exhausted DELETE —
    its namespace is retained (no DELETE sent), the preserved child
    survives, and the cleanup fails. External mode (`delete_namespaces=False`)
    never sends a namespace DELETE in any of these cases either. With every
    child gone, the sandbox namespace is deleted and its untracked contents
    cascade with it."""
    children = {
        "ServiceAccount": SA_SECONDARY,
        "Role": "rk-sched-dogfood-bind",
        "RoleBinding": "rk-sched-dogfood-bind",
    }

    def scenario(tag: str, kind: str, *, sandbox: bool = True, want_ok: bool | None = None, **inject) -> None:
        with Workdir(prefix="rk-dogfood-selftest-nsr-") as wd:
            run = new_run_id()
            ns, _ = run_names(run)
            k_ns, k_child = f"Namespace//{ns}", f"{kind}/{ns}/{children[kind]}"
            lost = inject.pop("lost", False)
            fake, state, _ = _fake_kubectl(wd.path, {}, commit_then_fail={k_child: True} if lost else {})
            kc = wd.path / "kc"
            kc.write_text("unused by the fake\n", encoding="utf-8")
            owned = OwnedObjects(Kube(str(fake), kc, "test-vm"), run, delete_namespaces=sandbox)
            try:
                for obj in run_objects(ns, run):
                    owned.create(obj)
            except AssertionError:
                expect(lost, f"{tag}: unexpected create failure")
            st = json.loads(state.read_text(encoding="utf-8"))
            ns_uid = st["objects"][k_ns]["metadata"]["uid"]
            for field, what in inject.items():
                st[field] = {k_child: what}
            state.write_text(json.dumps(st), encoding="utf-8")
            ok, detail = owned.cleanup()
            st = json.loads(state.read_text(encoding="utf-8"))
            expect(f"{kind}/{children[kind]}" in detail, f"{tag}: {detail}")
            if sandbox:
                expect(not ok and f"Namespace/{ns}: RETAINED" in detail, f"{tag}: {detail}")
            else:
                expect(f"Namespace/{ns}: {EXTERNAL_NS_NOTE}" in detail, f"{tag}: {detail}")
                if want_ok is not None:
                    expect(ok == want_ok, f"{tag}: ok={ok}: {detail}")
            expect((st["objects"].get(k_ns) or {}).get("metadata", {}).get("uid") == ns_uid, f"{tag}: namespace deleted under a preserved child")
            expect(not any(o["op"] == "delete" and o["key"] == k_ns for o in st["ops"]), f"{tag}: DELETE sent for the namespace")
            expect(k_child in st["objects"] and st["cascaded"] == [], f"{tag}: preserved child lost: cascaded {st['cascaded']}")
            # Every other run object (none of them a preserved child) is deleted.
            created = {f"{e['kind']}/{e['namespace'] or ''}/{e['name']}" for e in owned.entries}
            expect(sorted(st["deleted"]) == sorted(created - {k_ns, k_child}), f"{tag}: deleted {st['deleted']}")
            if inject.get("always_touch"):
                expect(f"preconditions conflicted {DELETE_ATTEMPTS} times" in detail, f"{tag}: {detail}")
                expect(st["conflicts"] == [k_child] * DELETE_ATTEMPTS, f"{tag}: 409s {st['conflicts']}")

    for sandbox in (True, False):
        m = "sandbox" if sandbox else "external"
        for kind in children:
            # A replaced / relabelled child is not ours any more: kept, and
            # (external) the cleanup itself is clean.
            scenario(f"{m}: {kind} replaced", kind, sandbox=sandbox, want_ok=True, races="replace")
            scenario(f"{m}: {kind} relabelled", kind, sandbox=sandbox, want_ok=True, races="relabel")
            scenario(f"{m}: {kind} lost create response", kind, sandbox=sandbox, want_ok=False, lost=True)
            # Astra R4 (P2 scope): every retry hits 409 (touched after each GET).
            scenario(f"{m}: {kind} 409 exhausted", kind, sandbox=sandbox, want_ok=False, always_touch=True)
        scenario(f"{m}: ServiceAccount unverifiable", "ServiceAccount", sandbox=sandbox, want_ok=False, fail_get=True)
        scenario(f"{m}: RoleBinding delete failed", "RoleBinding", sandbox=sandbox, want_ok=False, fail_delete=True)

    # Control: every tracked child deleted -> the namespace is deleted, and
    # its untracked contents (controller-made pods, ...) cascade with it.
    with Workdir(prefix="rk-dogfood-selftest-nsr-ok-") as wd:
        run = new_run_id()
        ns, _ = run_names(run)
        fake, state, _ = _fake_kubectl(wd.path, {})
        kc = wd.path / "kc"
        kc.write_text("unused by the fake\n", encoding="utf-8")
        owned = OwnedObjects(Kube(str(fake), kc, "test-vm"), run, delete_namespaces=True)
        for obj in run_objects(ns, run):
            owned.create(obj)
        st = json.loads(state.read_text(encoding="utf-8"))
        st["objects"][f"Pod/{ns}/fixture"] = {"kind": "Pod", "metadata": {"name": "fixture", "namespace": ns}}
        st["objects"]["Pod/other-ns/fixture"] = {"kind": "Pod", "metadata": {"name": "fixture", "namespace": "other-ns"}}
        state.write_text(json.dumps(st), encoding="utf-8")
        ok, detail = owned.cleanup()
        st = json.loads(state.read_text(encoding="utf-8"))
        expect(ok and "RETAINED" not in detail, detail)
        expect(st["deleted"][-1] == f"Namespace//{ns}" and len(st["deleted"]) == 7, f"deleted {st['deleted']}")
        expect(st["cascaded"] == [f"Pod/{ns}/fixture"] and "Pod/other-ns/fixture" in st["objects"], f"cascade {st['cascaded']}")


def _self_test_replacement_after_delete() -> None:
    """Astra R4 (Rule 1), exact reproduction: cleanup deletes the run's Role,
    then a second actor at once creates a Role with the SAME name, a new UID
    and a different label. The namespace DELETE's preconditions (its own UID
    + resourceVersion) cannot see that, so:

    * external mode: NO namespace DELETE is ever sent; the replacement Role
      survives untouched; every run object (workloads, RBAC, SAs,
      cluster-scoped RBAC) is deleted by UID; the cleanup passes and reports
      the retained namespace.
    * sandbox mode: the pre-DELETE re-check finds the replacement, the
      namespace is retained (no DELETE), the replacement survives, and the
      cleanup fails."""
    for sandbox in (False, True):
        m = "sandbox" if sandbox else "external"
        with Workdir(prefix="rk-dogfood-selftest-rad-") as wd:
            run = new_run_id()
            ns, sched = run_names(run)
            k_ns, k_role = f"Namespace//{ns}", f"Role/{ns}/rk-sched-dogfood-bind"
            fake, state, _ = _fake_kubectl(wd.path, {})
            kc = wd.path / "kc"
            kc.write_text("unused by the fake\n", encoding="utf-8")
            owned = OwnedObjects(Kube(str(fake), kc, "test-vm"), run, delete_namespaces=sandbox)
            for obj in run_objects(ns, run):
                owned.create(obj)
            # The workloads, created exactly as `Gate.run_main` does.
            pods = sandbox_default_pods(ns, CP_NODE) if sandbox else external_default_pods(ns)
            for manifest, _ in pods.values():
                owned.create(with_run_label(manifest, run))
            dep = rustkube_deployment(ns, CP_NODE, sched=sched) if sandbox else external_deployment(ns, sched)
            owned.create(with_run_label(dep, run))
            owned.create(with_run_label(rustkube_unschedulable_pod(ns, sched), run))
            created = {f"{e['kind']}/{e['namespace'] or ''}/{e['name']}" for e in owned.entries}
            expect(len(created) == 7 + len(pods) + 2 and all(e["uid"] for e in owned.entries), f"{m}: ledger {owned.entries}")
            replacement = {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "rk-sched-dogfood-bind", "namespace": ns, "labels": {"team": "someone-else"}},
                "rules": [],
            }
            st = json.loads(state.read_text(encoding="utf-8"))
            st["after_delete"] = {k_role: replacement}
            state.write_text(json.dumps(st), encoding="utf-8")
            ok, detail = owned.cleanup()
            st = json.loads(state.read_text(encoding="utf-8"))
            races = [o for o in st["ops"] if o["op"] == "race"]
            expect(len(races) == 1 and races[0]["key"] == k_role, f"{m}: fixture race not fired: {races}")
            role = (st["objects"].get(k_role) or {}).get("metadata") or {}
            expect(role.get("uid") == races[0]["uid"] and role.get("labels") == {"team": "someone-else"}, f"{m}: replacement Role lost: {role}")
            expect(not any(o["op"] == "delete" and o["key"] == k_ns for o in st["ops"]), f"{m}: namespace DELETE sent")
            expect(k_ns in st["objects"] and st["cascaded"] == [], f"{m}: cascaded {st['cascaded']}")
            # Every run object except the namespace was deleted (the Role
            # once: ours, before the replacement appeared).
            expect(sorted(st["deleted"]) == sorted(created - {k_ns}), f"{m}: deleted {st['deleted']}")
            left = sorted(k for k in st["objects"] if k != k_ns and k != k_role)
            expect(left == [], f"{m}: run objects left behind: {left}")
            deletes = [o for o in st["ops"] if o["op"] == "delete"]
            expect(all(o["result"] == 200 for o in deletes), f"{m}: {deletes}")
            dep_del = [o for o in deletes if o["key"].startswith("Deployment/")]
            expect(len(dep_del) == 1 and dep_del[0]["body"].get("propagationPolicy") == "Background", f"{m}: deployment DELETE {dep_del}")
            expect(all("propagationPolicy" not in o["body"] for o in deletes if not o["key"].startswith("Deployment/")), f"{m}: propagation")
            # Workloads go first, then RBAC / SAs.
            order = [o["key"].split("/", 1)[0] for o in deletes]
            expect(order.index("Role") > max(i for i, k in enumerate(order) if k in ("Pod", "Deployment")), f"{m}: order {order}")
            if sandbox:
                expect(not ok and f"Namespace/{ns}: RETAINED" in detail and "pre-DELETE re-check" in detail and "Role/rk-sched-dogfood-bind" in detail, f"{m}: {detail}")
            else:
                expect(ok and f"Namespace/{ns}: {EXTERNAL_NS_NOTE}" in detail and "RETAINED" not in detail, f"{m}: {detail}")

    # Sandbox re-check: our own Pod still terminating (same UID,
    # deletionTimestamp set) is not a replacement; the namespace is deleted.
    with Workdir(prefix="rk-dogfood-selftest-rad-term-") as wd:
        run = new_run_id()
        ns, _ = run_names(run)
        fake, state, _ = _fake_kubectl(wd.path, {})
        kc = wd.path / "kc"
        kc.write_text("unused by the fake\n", encoding="utf-8")
        owned = OwnedObjects(Kube(str(fake), kc, "test-vm"), run, delete_namespaces=True)
        for obj in run_objects(ns, run):
            owned.create(obj)
        pod = owned.create(with_run_label(default_pod("d-any", ns), run))
        k_pod = f"Pod/{ns}/d-any"
        st = json.loads(state.read_text(encoding="utf-8"))
        terminating = json.loads(json.dumps(st["objects"][k_pod]))
        terminating["metadata"]["deletionTimestamp"] = "2026-12-06T00:00:00Z"
        st["after_delete"] = {k_pod: terminating}
        state.write_text(json.dumps(st), encoding="utf-8")
        ok, detail = owned.cleanup()
        st = json.loads(state.read_text(encoding="utf-8"))
        # The fake gives the re-added copy a new UID: fix it up to model a
        # graceful deletion, then re-run only the re-check.
        st["objects"][k_pod]["metadata"]["uid"] = pod["uid"]
        state.write_text(json.dumps(st), encoding="utf-8")
        expect(not ok and "pre-DELETE re-check" in detail, f"new-UID copy not flagged: {detail}")
        expect(owned._replacements(ns) == [], "own terminating pod (same UID + deletionTimestamp) flagged as a replacement")
        st["objects"][k_pod]["metadata"].pop("deletionTimestamp")
        state.write_text(json.dumps(st), encoding="utf-8")
        expect(len(owned._replacements(ns)) == 1, "same-UID object without deletionTimestamp not flagged")


def _self_test_group_lifecycle() -> None:
    """Astra R1: every started process is stopped and reaped when a later
    launch fails, when SIGTERM lands mid-startup, and when SIGTERM lands (or
    a stop fails) mid-teardown."""

    def sleeper():
        return ProcGroup(["sh", "-c", "sleep 300 & sleep 300 & wait"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def quick_stop(p):
        return p.stop(signal.SIGTERM, grace=5)

    def all_reaped(groups):
        return all(g.proc.poll() is not None and not group_alive(g.pgid) for g in groups)

    # (a) the second launch raises.
    with GUARD:
        procs: list = []
        try:
            try:
                spawn_registered(procs, sleeper)
                spawn_registered(procs, lambda: ProcGroup(["/nonexistent/rk-dogfood-no-such-binary"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            finally:
                stop_all(procs, quick_stop)
        except OSError:
            pass
        else:
            expect(False, "failed launch swallowed")
        expect(len(procs) == 1 and all_reaped(procs), "first process survived a failed second launch")
    # (b) SIGTERM lands while the second process is being started.
    with GUARD:
        procs = []
        got = None

        def spawn_then_sigterm():
            g = sleeper()
            os.kill(os.getpid(), signal.SIGTERM)
            return g

        try:
            try:
                spawn_registered(procs, sleeper)
                spawn_registered(procs, spawn_then_sigterm)
                time.sleep(1)  # a deferred signal must have surfaced by now
            finally:
                stop_all(procs, quick_stop)
        except Interrupted as e:
            got = e.code
        expect(got == 143, f"mid-startup SIGTERM not surfaced: {got}")
        expect(len(procs) == 2 and all_reaped(procs), "a process survived SIGTERM mid-startup")

    # (c) SIGTERM mid-teardown AND a stop that raises: the rest still stop.
    class Flaky:
        def __init__(self, g) -> None:
            self.g = g

        def stop(self, *a, **kw):
            os.kill(os.getpid(), signal.SIGTERM)
            self.g.stop(signal.SIGTERM, grace=5)
            raise RuntimeError("stop failed after signalling")

    with GUARD:
        procs = []
        got = None
        spawn_registered(procs, sleeper)
        spawn_registered(procs, sleeper)
        spawn_registered(procs, lambda: Flaky(sleeper()))
        res = None
        try:
            res = stop_all(procs, lambda p: p.stop() if isinstance(p, Flaky) else quick_stop(p))
        except Interrupted as e:
            got = e.code
        expect(got == 143, f"mid-teardown SIGTERM not surfaced after teardown: {got}")
        groups = [p.g if isinstance(p, Flaky) else p for p in procs]
        expect(all_reaped(groups), "a process survived SIGTERM / a failed stop mid-teardown")
        expect(res is None, "teardown result leaked past the deferred signal")
    # (d) Isolation without signals: a failing stop is reported for that
    # process only; every other process is still stopped and reaped.
    with GUARD:
        procs = []
        for _ in range(3):
            spawn_registered(procs, sleeper)

        def fail_middle(p):
            if p is procs[1]:
                quick_stop(p)
                raise RuntimeError("boom")
            return quick_stop(p)

        res = stop_all(procs, fail_middle)
        expect([r[0] for r in res] == ["ok", "error", "ok"] and "boom" in str(res[1][1]), f"per-process results {res}")
        expect(all_reaped(procs), "teardown isolation")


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
        expect(s["countsForGate"] is False, "a run without audit checks counted for the gate")
    _, s = summarize([("a", True, ""), (AUDIT_SECONDARY, True, ""), (AUDIT_SHADOW, True, "")], None)
    expect(s["zeroWrites"] == "verified" and s["countsForGate"] is True, s)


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
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for name in ("rustkube", "rustkube-server-single"):
            (root / name).touch()
            dogfood_server.check_server_command(lambda: server_argv(root, root, 12345), root / name)
    _self_test_expect_survives_optimize()
    _self_test_oracle()
    _self_test_reports()
    _self_test_audit()
    _self_test_summary()
    _self_test_decision_time()
    _self_test_can_i()
    _self_test_idle()
    _self_test_zero_writes()
    _self_test_audit_observed()
    _self_test_run_objects()
    _self_test_pinned_owned_cleanup()
    _self_test_cleanup_preconditions()
    _self_test_namespace_retained()
    _self_test_replacement_after_delete()
    _self_test_group_lifecycle()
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
    ap.add_argument("--keep-rbac", action="store_true", help="external mode: keep this run's workloads + RBAC objects (its namespace is always retained)")
    ap.add_argument(
        "--audit-log",
        help="external mode: the test cluster's API audit log (JSON lines, read locally); "
        "without it the zero-writes criterion is UNVERIFIED and the run does not count for the gate",
    )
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
    if args.audit_log and not args.kubeconfig:
        print(f"{GATE}: --audit-log is for external mode (--kubeconfig); the sandbox uses its own server's audit log", file=sys.stderr)
        return 2
    if args.kubeconfig:
        if not args.confirm_context:
            print(f"{GATE}: --kubeconfig requires --confirm-context <current-context>", file=sys.stderr)
            return 2
        return run_external(args)
    return run_sandbox(args)


if __name__ == "__main__":
    sys.exit(main())
